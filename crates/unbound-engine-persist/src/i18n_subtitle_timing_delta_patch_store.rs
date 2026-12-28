//! 本地化字幕与口型时序增量补丁原子存储引擎。
//!
//! 本模块提供零新增外部依赖、全量确定性（`BTreeMap`/`BTreeSet`、零浮点、零墙钟、零随机源、
//! 生产路径零 `unwrap`/`expect`）的本地化字幕与口型时序增量补丁持久化、双层域分离 BLAKE3
//! 摘要与审计链、原子落盘与崩溃恢复引擎：
//! - **双层域分离 BLAKE3 摘要**：内层内容摘要 `content_blake3_hex` + 外层审计链哈希
//!   `prev_audit_hash -> audit_hash`
//! - **原子持久化与崩溃恢复**：`.tmp` + `sync_all` + `.bak` + 原子替换 + 写后回读校验；
//!   内置 5 类确定性故障注入钩子与有界 `quarantine/` 损坏文件隔离淘汰
//! - **有界历史环、精确回滚、结构化 Diff 与重放**：`history/seq_{sequence:020}.ron`，支持按
//!   `sequence` 或 `patch_id` 精确回滚、两版本结构化 diff、全量历史审计链校验与基线重放
//! - **受保护区域零副作用审批门禁**：对受保护场景（`protected_scene_ids`）与锁定语言
//!   （`locked_locales`）越权修改或删除强制校验显式审批令牌；对字幕时间倒置/重叠/越界/
//!   最小间隔违规/阅读速率（`max_cps_bps`）超限、口型权重（`weight_permille`）超限强制拦截，
//!   未授权或违规时零副作用拒绝（不写盘、不推进序列号、不污染审计链）
//! - **规范化编解码**：规范 LF 换行 RON 读写 + 手写确定性 JSON 编解码（含 `*_into(&mut String)`
//!   缓冲复用，无 `serde_json` 依赖，严格拒绝未知字段、重复键、浮点数与摘要篡改）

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

pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_SCHEMA_VERSION: u32 = 1;
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_DIR_NAME: &str =
    "i18n_subtitle_timing_delta_patches";
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_ACTIVE_FILE_NAME: &str =
    "active_i18n_subtitle_timing_delta_patch.ron";
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_HISTORY_DIR_NAME: &str = "history";
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_QUARANTINE_DIR_NAME: &str = "quarantine";
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_FILE_EXTENSION: &str = "ron";
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_TEMP_SUFFIX: &str = ".tmp";
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_BACKUP_SUFFIX: &str = ".bak";
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_QUARANTINE_SUFFIX: &str = ".corrupt";
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_DEFAULT_MAX_HISTORY: usize = 32;
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_HISTORY_LIMIT: usize = 512;
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_DEFAULT_MAX_QUARANTINE: usize = 32;
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_QUARANTINE_LIMIT: usize = 256;
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_LINES: usize = 4096;
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_TRACKS_PER_LINE: usize = 64;
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_SUBTITLE_CUES_PER_TRACK: usize = 512;
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_LIP_SYNC_CUES_PER_TRACK: usize = 4096;
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_PROTECTED_SCENES: usize = 256;
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_LOCKED_LOCALES: usize = 64;
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_DELTAS: usize = 2048;
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_AUDIT_FINDINGS: usize = 256;
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_MIN_ID_LEN: usize = 3;
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_ID_LEN: usize = 64;
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_WORKSPACE_ID_LEN: usize = 128;
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_LINE_KEY_LEN: usize = 128;
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_SCENE_ID_LEN: usize = 128;
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_SPEAKER_ID_LEN: usize = 128;
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_LOCALE_LEN: usize = 32;
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_ACTOR_LEN: usize = 128;
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_TEXT_LEN: usize = 512;
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_MIN_APPROVAL_TOKEN_LEN: usize = 8;
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_APPROVAL_TOKEN_LEN: usize = 128;
pub const I18N_SUBTITLE_TIMING_DEFAULT_MAX_LINES: u8 = 2;
pub const I18N_SUBTITLE_TIMING_MAX_LINE_COUNT: u8 = 8;
/// 默认最大阅读速率（基点：`100 bps = 1.00 字符/秒`，`2000` 表示 `20.00 字符/秒`）。
pub const I18N_SUBTITLE_TIMING_DEFAULT_MAX_CPS_BPS: u32 = 2000;
/// 允许配置的最大阅读速率上限（`100.00 字符/秒`）。
pub const I18N_SUBTITLE_TIMING_MAX_CPS_BPS_LIMIT: u32 = 10_000;
pub const I18N_SUBTITLE_TIMING_DEFAULT_MIN_GAP_MS: u32 = 40;
pub const I18N_SUBTITLE_TIMING_MAX_MIN_GAP_MS: u32 = 10_000;
pub const I18N_SUBTITLE_TIMING_MAX_TRACK_DURATION_MS: u32 = 3_600_000;
pub const I18N_SUBTITLE_TIMING_MAX_LIP_SYNC_WEIGHT_PERMILLE: u16 = 1000;

pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_BASELINE_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.i18n_subtitle_timing_baseline.v1\0";
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_CONTENT_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.i18n_subtitle_timing_delta_patch.content.v1\0";
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_AUDIT_CHAIN_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.i18n_subtitle_timing_delta_patch.audit_chain.v1\0";
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.i18n_subtitle_timing_delta_patch.diff.v1\0";
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_GENESIS_AUDIT_HASH_HEX: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

const MAX_KV_COUNT: usize = 64;
const MAX_KV_KEY_LEN: usize = 64;
const MAX_KV_VALUE_LEN: usize = 256;
const ATOMIC_PERSIST_MAX_ATTEMPTS: usize = 8;

// ============================================================================
// Domain Types: Subtitle & Lip-Sync Timing Baseline
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nSubtitleLipSyncViseme {
    Silence,
    AA,
    EE,
    IH,
    OH,
    OU,
    FV,
    TH,
    MBP,
    LNTD,
    CHSH,
    KG,
}

impl I18nSubtitleLipSyncViseme {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Silence => "Silence",
            Self::AA => "AA",
            Self::EE => "EE",
            Self::IH => "IH",
            Self::OH => "OH",
            Self::OU => "OU",
            Self::FV => "FV",
            Self::TH => "TH",
            Self::MBP => "MBP",
            Self::LNTD => "LNTD",
            Self::CHSH => "CHSH",
            Self::KG => "KG",
        }
    }

    fn from_exact_str(raw: &str) -> Option<Self> {
        match raw {
            "Silence" => Some(Self::Silence),
            "AA" => Some(Self::AA),
            "EE" => Some(Self::EE),
            "IH" => Some(Self::IH),
            "OH" => Some(Self::OH),
            "OU" => Some(Self::OU),
            "FV" => Some(Self::FV),
            "TH" => Some(Self::TH),
            "MBP" => Some(Self::MBP),
            "LNTD" => Some(Self::LNTD),
            "CHSH" => Some(Self::CHSH),
            "KG" => Some(Self::KG),
            _ => None,
        }
    }
}

/// 单条本地化字幕 Cue 及其排版/阅读速率元数据（毫秒整数、零浮点）。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nSubtitleCueSpec {
    pub start_ms: u32,
    pub end_ms: u32,
    pub subtitle_key: String,
    pub line_count: u8,
    pub char_count: u32,
}

impl I18nSubtitleCueSpec {
    #[must_use]
    pub fn new(
        start_ms: u32,
        end_ms: u32,
        subtitle_key: impl Into<String>,
        line_count: u8,
        char_count: u32,
    ) -> Self {
        Self {
            start_ms,
            end_ms,
            subtitle_key: subtitle_key.into(),
            line_count,
            char_count,
        }
    }

    #[must_use]
    pub const fn duration_ms(&self) -> u32 {
        self.end_ms.saturating_sub(self.start_ms)
    }

    /// 以整数基点（`100 bps = 1.00 字符/秒`，向下取整）计算阅读速率；若时长为 0 返回 `None`。
    #[must_use]
    pub const fn reading_speed_cps_bps(&self) -> Option<u32> {
        let dur = self.end_ms.saturating_sub(self.start_ms);
        if dur == 0 {
            return None;
        }
        let bps = (self.char_count as u128).saturating_mul(100_000) / (dur as u128);
        if bps > u32::MAX as u128 {
            Some(u32::MAX)
        } else {
            Some(bps as u32)
        }
    }
}

/// 单条口型同步 Cue（毫秒整数与千分比权重）。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nSubtitleLipSyncCueSpec {
    pub at_ms: u32,
    pub duration_ms: u32,
    pub viseme: I18nSubtitleLipSyncViseme,
    pub weight_permille: u16,
}

impl I18nSubtitleLipSyncCueSpec {
    #[must_use]
    pub const fn new(
        at_ms: u32,
        duration_ms: u32,
        viseme: I18nSubtitleLipSyncViseme,
        weight_permille: u16,
    ) -> Self {
        Self {
            at_ms,
            duration_ms,
            viseme,
            weight_permille,
        }
    }
}

/// 单条台词在单一语言轨上的字幕与口型时序规格。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nSubtitleTrackTimingSpec {
    pub locale_tag: String,
    pub track_duration_ms: u32,
    pub max_lines: u8,
    pub max_cps_bps: u32,
    pub min_gap_ms: u32,
    pub subtitle_cues: Vec<I18nSubtitleCueSpec>,
    pub lip_sync_cues: Vec<I18nSubtitleLipSyncCueSpec>,
}

impl I18nSubtitleTrackTimingSpec {
    #[must_use]
    pub fn new(locale_tag: impl Into<String>, track_duration_ms: u32) -> Self {
        Self {
            locale_tag: locale_tag.into(),
            track_duration_ms,
            max_lines: I18N_SUBTITLE_TIMING_DEFAULT_MAX_LINES,
            max_cps_bps: I18N_SUBTITLE_TIMING_DEFAULT_MAX_CPS_BPS,
            min_gap_ms: I18N_SUBTITLE_TIMING_DEFAULT_MIN_GAP_MS,
            subtitle_cues: Vec::new(),
            lip_sync_cues: Vec::new(),
        }
    }

    pub fn validate(&self, line_key: &str) -> Result<(), I18nSubtitleTimingDeltaPatchStoreError> {
        validate_i18n_subtitle_timing_locale_tag(&self.locale_tag)?;
        if self.track_duration_ms > I18N_SUBTITLE_TIMING_MAX_TRACK_DURATION_MS {
            return Err(I18nSubtitleTimingDeltaPatchStoreError::InvalidTrackTiming {
                line_key: line_key.to_owned(),
                locale_tag: self.locale_tag.clone(),
                reason: format!(
                    "track_duration_ms {} exceeds limit {I18N_SUBTITLE_TIMING_MAX_TRACK_DURATION_MS}",
                    self.track_duration_ms
                ),
            });
        }
        if self.max_lines == 0 || self.max_lines > I18N_SUBTITLE_TIMING_MAX_LINE_COUNT {
            return Err(I18nSubtitleTimingDeltaPatchStoreError::InvalidTrackTiming {
                line_key: line_key.to_owned(),
                locale_tag: self.locale_tag.clone(),
                reason: format!(
                    "max_lines {} outside 1..={I18N_SUBTITLE_TIMING_MAX_LINE_COUNT}",
                    self.max_lines
                ),
            });
        }
        if self.max_cps_bps == 0 || self.max_cps_bps > I18N_SUBTITLE_TIMING_MAX_CPS_BPS_LIMIT {
            return Err(I18nSubtitleTimingDeltaPatchStoreError::InvalidTrackTiming {
                line_key: line_key.to_owned(),
                locale_tag: self.locale_tag.clone(),
                reason: format!(
                    "max_cps_bps {} outside 1..={I18N_SUBTITLE_TIMING_MAX_CPS_BPS_LIMIT}",
                    self.max_cps_bps
                ),
            });
        }
        if self.min_gap_ms > I18N_SUBTITLE_TIMING_MAX_MIN_GAP_MS {
            return Err(I18nSubtitleTimingDeltaPatchStoreError::InvalidTrackTiming {
                line_key: line_key.to_owned(),
                locale_tag: self.locale_tag.clone(),
                reason: format!(
                    "min_gap_ms {} exceeds limit {I18N_SUBTITLE_TIMING_MAX_MIN_GAP_MS}",
                    self.min_gap_ms
                ),
            });
        }
        if self.subtitle_cues.len() > I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_SUBTITLE_CUES_PER_TRACK {
            return Err(I18nSubtitleTimingDeltaPatchStoreError::LimitExceeded {
                field: "track.subtitle_cues",
                actual: self.subtitle_cues.len(),
                max_allowed: I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_SUBTITLE_CUES_PER_TRACK,
            });
        }
        if self.lip_sync_cues.len() > I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_LIP_SYNC_CUES_PER_TRACK {
            return Err(I18nSubtitleTimingDeltaPatchStoreError::LimitExceeded {
                field: "track.lip_sync_cues",
                actual: self.lip_sync_cues.len(),
                max_allowed: I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_LIP_SYNC_CUES_PER_TRACK,
            });
        }
        if self.track_duration_ms == 0
            && (!self.subtitle_cues.is_empty() || !self.lip_sync_cues.is_empty())
        {
            return Err(I18nSubtitleTimingDeltaPatchStoreError::InvalidTrackTiming {
                line_key: line_key.to_owned(),
                locale_tag: self.locale_tag.clone(),
                reason: String::from("track_duration_ms must be > 0 when cues are present"),
            });
        }

        let mut prev_end_ms: Option<u32> = None;
        for (idx, cue) in self.subtitle_cues.iter().enumerate() {
            validate_ascii_identifier(
                "subtitle_cue.subtitle_key",
                &cue.subtitle_key,
                I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_LINE_KEY_LEN,
            )?;
            if cue.start_ms >= cue.end_ms {
                return Err(I18nSubtitleTimingDeltaPatchStoreError::InvalidTrackTiming {
                    line_key: line_key.to_owned(),
                    locale_tag: self.locale_tag.clone(),
                    reason: format!(
                        "subtitle cue #{idx} has inverted or zero range {}..{}",
                        cue.start_ms, cue.end_ms
                    ),
                });
            }
            if cue.end_ms > self.track_duration_ms {
                return Err(I18nSubtitleTimingDeltaPatchStoreError::InvalidTrackTiming {
                    line_key: line_key.to_owned(),
                    locale_tag: self.locale_tag.clone(),
                    reason: format!(
                        "subtitle cue #{idx} end_ms {} exceeds track_duration_ms {}",
                        cue.end_ms, self.track_duration_ms
                    ),
                });
            }
            if cue.line_count == 0 || cue.line_count > self.max_lines {
                return Err(I18nSubtitleTimingDeltaPatchStoreError::InvalidTrackTiming {
                    line_key: line_key.to_owned(),
                    locale_tag: self.locale_tag.clone(),
                    reason: format!(
                        "subtitle cue #{idx} line_count {} outside 1..={}",
                        cue.line_count, self.max_lines
                    ),
                });
            }
            let duration_ms = u128::from(cue.end_ms - cue.start_ms);
            let lhs = u128::from(cue.char_count).saturating_mul(100_000);
            let rhs = u128::from(self.max_cps_bps).saturating_mul(duration_ms);
            if lhs > rhs {
                return Err(I18nSubtitleTimingDeltaPatchStoreError::InvalidTrackTiming {
                    line_key: line_key.to_owned(),
                    locale_tag: self.locale_tag.clone(),
                    reason: format!(
                        "subtitle cue #{idx} exceeds max_cps_bps {} (char_count={}, duration_ms={duration_ms})",
                        self.max_cps_bps, cue.char_count
                    ),
                });
            }
            if let Some(prev_end) = prev_end_ms {
                if cue.start_ms < prev_end {
                    return Err(I18nSubtitleTimingDeltaPatchStoreError::InvalidTrackTiming {
                        line_key: line_key.to_owned(),
                        locale_tag: self.locale_tag.clone(),
                        reason: format!(
                            "subtitle cue #{idx} start_ms {} overlaps previous end_ms {prev_end}",
                            cue.start_ms
                        ),
                    });
                }
                let gap = cue.start_ms - prev_end;
                if gap < self.min_gap_ms {
                    return Err(I18nSubtitleTimingDeltaPatchStoreError::InvalidTrackTiming {
                        line_key: line_key.to_owned(),
                        locale_tag: self.locale_tag.clone(),
                        reason: format!(
                            "subtitle cue #{idx} gap {gap}ms is smaller than min_gap_ms {}ms",
                            self.min_gap_ms
                        ),
                    });
                }
            }
            prev_end_ms = Some(cue.end_ms);
        }

        let mut prev_lip_at_ms: Option<u32> = None;
        for (idx, lip) in self.lip_sync_cues.iter().enumerate() {
            if lip.duration_ms == 0 {
                return Err(I18nSubtitleTimingDeltaPatchStoreError::InvalidTrackTiming {
                    line_key: line_key.to_owned(),
                    locale_tag: self.locale_tag.clone(),
                    reason: format!("lip_sync cue #{idx} duration_ms must be > 0"),
                });
            }
            if lip.weight_permille > I18N_SUBTITLE_TIMING_MAX_LIP_SYNC_WEIGHT_PERMILLE {
                return Err(I18nSubtitleTimingDeltaPatchStoreError::InvalidTrackTiming {
                    line_key: line_key.to_owned(),
                    locale_tag: self.locale_tag.clone(),
                    reason: format!(
                        "lip_sync cue #{idx} weight_permille {} exceeds {I18N_SUBTITLE_TIMING_MAX_LIP_SYNC_WEIGHT_PERMILLE}",
                        lip.weight_permille
                    ),
                });
            }
            let end_ms = lip.at_ms.checked_add(lip.duration_ms).ok_or_else(|| {
                I18nSubtitleTimingDeltaPatchStoreError::InvalidTrackTiming {
                    line_key: line_key.to_owned(),
                    locale_tag: self.locale_tag.clone(),
                    reason: format!("lip_sync cue #{idx} timestamp overflow"),
                }
            })?;
            if end_ms > self.track_duration_ms {
                return Err(I18nSubtitleTimingDeltaPatchStoreError::InvalidTrackTiming {
                    line_key: line_key.to_owned(),
                    locale_tag: self.locale_tag.clone(),
                    reason: format!(
                        "lip_sync cue #{idx} end_ms {end_ms} exceeds track_duration_ms {}",
                        self.track_duration_ms
                    ),
                });
            }
            if let Some(prev_at) = prev_lip_at_ms
                && lip.at_ms < prev_at
            {
                return Err(I18nSubtitleTimingDeltaPatchStoreError::InvalidTrackTiming {
                    line_key: line_key.to_owned(),
                    locale_tag: self.locale_tag.clone(),
                    reason: format!(
                        "lip_sync cue #{idx} at_ms {} is earlier than previous at_ms {prev_at}",
                        lip.at_ms
                    ),
                });
            }
            prev_lip_at_ms = Some(lip.at_ms);
        }

        Ok(())
    }
}

/// 单条叙事台词的多语言字幕与口型时序条目。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nSubtitleTimingLineSpec {
    pub line_key: String,
    pub scene_id: String,
    pub speaker_id: Option<String>,
    pub tracks: BTreeMap<String, I18nSubtitleTrackTimingSpec>,
}

impl I18nSubtitleTimingLineSpec {
    pub fn validate(&self) -> Result<(), I18nSubtitleTimingDeltaPatchStoreError> {
        validate_i18n_subtitle_timing_line_key(&self.line_key)?;
        validate_i18n_subtitle_timing_scene_id(&self.scene_id)?;
        if let Some(speaker_id) = &self.speaker_id {
            validate_ascii_identifier(
                "line.speaker_id",
                speaker_id,
                I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_SPEAKER_ID_LEN,
            )?;
        }
        if self.tracks.len() > I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_TRACKS_PER_LINE {
            return Err(I18nSubtitleTimingDeltaPatchStoreError::LimitExceeded {
                field: "line.tracks",
                actual: self.tracks.len(),
                max_allowed: I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_TRACKS_PER_LINE,
            });
        }
        for (locale_key, track) in &self.tracks {
            if locale_key != &track.locale_tag {
                return Err(I18nSubtitleTimingDeltaPatchStoreError::InvalidField {
                    field: "line.tracks",
                    reason: format!(
                        "track map key {locale_key:?} does not match track.locale_tag {:?}",
                        track.locale_tag
                    ),
                });
            }
            track.validate(&self.line_key)?;
        }
        Ok(())
    }
}

// ============================================================================
// Baseline Snapshot
// ============================================================================

/// 本地化字幕与口型时序基线快照。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nSubtitleTimingBaselineSnapshot {
    pub workspace_id: String,
    pub default_locale: String,
    pub revision: u64,
    pub protected_scene_ids: BTreeSet<String>,
    pub locked_locales: BTreeSet<String>,
    pub lines: BTreeMap<String, I18nSubtitleTimingLineSpec>,
}

impl I18nSubtitleTimingBaselineSnapshot {
    pub fn validate(&self) -> Result<(), I18nSubtitleTimingDeltaPatchStoreError> {
        validate_workspace_id(&self.workspace_id)?;
        validate_i18n_subtitle_timing_locale_tag(&self.default_locale)?;
        if self.revision == 0 {
            return Err(I18nSubtitleTimingDeltaPatchStoreError::InvalidSequence {
                field: "revision",
                value: self.revision,
            });
        }
        if self.protected_scene_ids.len() > I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_PROTECTED_SCENES {
            return Err(I18nSubtitleTimingDeltaPatchStoreError::LimitExceeded {
                field: "protected_scene_ids",
                actual: self.protected_scene_ids.len(),
                max_allowed: I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_PROTECTED_SCENES,
            });
        }
        for scene_id in &self.protected_scene_ids {
            validate_i18n_subtitle_timing_scene_id(scene_id)?;
        }
        if self.locked_locales.len() > I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_LOCKED_LOCALES {
            return Err(I18nSubtitleTimingDeltaPatchStoreError::LimitExceeded {
                field: "locked_locales",
                actual: self.locked_locales.len(),
                max_allowed: I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_LOCKED_LOCALES,
            });
        }
        for locale in &self.locked_locales {
            validate_i18n_subtitle_timing_locale_tag(locale)?;
        }
        if self.lines.len() > I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_LINES {
            return Err(I18nSubtitleTimingDeltaPatchStoreError::LimitExceeded {
                field: "lines",
                actual: self.lines.len(),
                max_allowed: I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_LINES,
            });
        }
        for (line_key, line) in &self.lines {
            if line_key != &line.line_key {
                return Err(I18nSubtitleTimingDeltaPatchStoreError::InvalidField {
                    field: "lines",
                    reason: format!(
                        "line map key {line_key:?} does not match line.line_key {:?}",
                        line.line_key
                    ),
                });
            }
            line.validate()?;
        }
        Ok(())
    }

    pub fn compute_digest_hex(&self) -> Result<String, I18nSubtitleTimingDeltaPatchStoreError> {
        self.validate()?;
        let encoded =
            ron::ser::to_string_pretty(self, canonical_pretty_config()).map_err(|err| {
                I18nSubtitleTimingDeltaPatchStoreError::RonCodec {
                    context: String::from("I18nSubtitleTimingBaselineSnapshot::compute_digest_hex"),
                    message: err.to_string(),
                }
            })?;
        let digest = compute_domain_digest(
            I18N_SUBTITLE_TIMING_DELTA_PATCH_BASELINE_DIGEST_DOMAIN,
            encoded.as_bytes(),
        );
        Ok(encode_hex(&digest))
    }

    #[must_use]
    pub fn is_scene_protected(&self, scene_id: &str) -> bool {
        self.protected_scene_ids.contains(scene_id)
    }

    #[must_use]
    pub fn is_locale_locked(&self, locale_tag: &str) -> bool {
        self.locked_locales.contains(locale_tag)
    }
}

// ============================================================================
// Delta Operations, Preflight Audit & Approval Governance
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nSubtitleTimingDeltaOpKind {
    Add,
    Update,
    Remove,
}

impl I18nSubtitleTimingDeltaOpKind {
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
pub enum I18nSubtitleTimingProtectedOpKind {
    Add,
    Remove,
}

impl I18nSubtitleTimingProtectedOpKind {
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
pub struct I18nSubtitleDefaultLocaleDelta {
    pub before: String,
    pub after: String,
}

impl I18nSubtitleDefaultLocaleDelta {
    pub fn validate(&self) -> Result<(), I18nSubtitleTimingDeltaPatchStoreError> {
        validate_i18n_subtitle_timing_locale_tag(&self.before)?;
        validate_i18n_subtitle_timing_locale_tag(&self.after)?;
        if self.before == self.after {
            return Err(I18nSubtitleTimingDeltaPatchStoreError::InvalidField {
                field: "default_locale_delta",
                reason: String::from("before and after default_locale must differ"),
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nSubtitleTimingLineDelta {
    pub line_key: String,
    pub kind: I18nSubtitleTimingDeltaOpKind,
    pub before: Option<I18nSubtitleTimingLineSpec>,
    pub after: Option<I18nSubtitleTimingLineSpec>,
}

impl I18nSubtitleTimingLineDelta {
    pub fn validate(&self) -> Result<(), I18nSubtitleTimingDeltaPatchStoreError> {
        validate_i18n_subtitle_timing_line_key(&self.line_key)?;
        match self.kind {
            I18nSubtitleTimingDeltaOpKind::Add => {
                if self.before.is_some() {
                    return Err(I18nSubtitleTimingDeltaPatchStoreError::InvalidField {
                        field: "line_delta.before",
                        reason: String::from("Add line delta must have before = None"),
                    });
                }
                let Some(after) = &self.after else {
                    return Err(I18nSubtitleTimingDeltaPatchStoreError::InvalidField {
                        field: "line_delta.after",
                        reason: String::from("Add line delta must have after = Some"),
                    });
                };
                after.validate()?;
                if after.line_key != self.line_key {
                    return Err(I18nSubtitleTimingDeltaPatchStoreError::InvalidField {
                        field: "line_delta.after",
                        reason: format!(
                            "after.line_key {:?} does not match {:?}",
                            after.line_key, self.line_key
                        ),
                    });
                }
            }
            I18nSubtitleTimingDeltaOpKind::Update => {
                let Some(before) = &self.before else {
                    return Err(I18nSubtitleTimingDeltaPatchStoreError::InvalidField {
                        field: "line_delta.before",
                        reason: String::from("Update line delta must have before = Some"),
                    });
                };
                let Some(after) = &self.after else {
                    return Err(I18nSubtitleTimingDeltaPatchStoreError::InvalidField {
                        field: "line_delta.after",
                        reason: String::from("Update line delta must have after = Some"),
                    });
                };
                before.validate()?;
                after.validate()?;
                if before.line_key != self.line_key || after.line_key != self.line_key {
                    return Err(I18nSubtitleTimingDeltaPatchStoreError::InvalidField {
                        field: "line_delta",
                        reason: format!("before/after line_key must match {:?}", self.line_key),
                    });
                }
                if before == after {
                    return Err(I18nSubtitleTimingDeltaPatchStoreError::InvalidField {
                        field: "line_delta",
                        reason: format!(
                            "Update line delta for {:?} has identical before and after",
                            self.line_key
                        ),
                    });
                }
            }
            I18nSubtitleTimingDeltaOpKind::Remove => {
                let Some(before) = &self.before else {
                    return Err(I18nSubtitleTimingDeltaPatchStoreError::InvalidField {
                        field: "line_delta.before",
                        reason: String::from("Remove line delta must have before = Some"),
                    });
                };
                if self.after.is_some() {
                    return Err(I18nSubtitleTimingDeltaPatchStoreError::InvalidField {
                        field: "line_delta.after",
                        reason: String::from("Remove line delta must have after = None"),
                    });
                }
                before.validate()?;
                if before.line_key != self.line_key {
                    return Err(I18nSubtitleTimingDeltaPatchStoreError::InvalidField {
                        field: "line_delta.before",
                        reason: format!(
                            "before.line_key {:?} does not match {:?}",
                            before.line_key, self.line_key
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
pub struct I18nSubtitleProtectedSceneDelta {
    pub scene_id: String,
    pub kind: I18nSubtitleTimingProtectedOpKind,
}

impl I18nSubtitleProtectedSceneDelta {
    pub fn validate(&self) -> Result<(), I18nSubtitleTimingDeltaPatchStoreError> {
        validate_i18n_subtitle_timing_scene_id(&self.scene_id)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nSubtitleLockedLocaleDelta {
    pub locale_tag: String,
    pub kind: I18nSubtitleTimingProtectedOpKind,
}

impl I18nSubtitleLockedLocaleDelta {
    pub fn validate(&self) -> Result<(), I18nSubtitleTimingDeltaPatchStoreError> {
        validate_i18n_subtitle_timing_locale_tag(&self.locale_tag)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nSubtitleTimingDeltaPreflightVerdict {
    Approved,
    Warning,
    Blocked,
}

impl I18nSubtitleTimingDeltaPreflightVerdict {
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
pub enum I18nSubtitleTimingDeltaAuditSeverity {
    Info,
    Warning,
    Blocked,
}

impl I18nSubtitleTimingDeltaAuditSeverity {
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
pub struct I18nSubtitleTimingDeltaAuditFinding {
    pub code: String,
    pub severity: I18nSubtitleTimingDeltaAuditSeverity,
    pub target: String,
    pub message: String,
}

impl I18nSubtitleTimingDeltaAuditFinding {
    pub fn validate(&self) -> Result<(), I18nSubtitleTimingDeltaPatchStoreError> {
        validate_required_text(
            "audit_finding.code",
            &self.code,
            I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_ACTOR_LEN,
        )?;
        validate_required_text(
            "audit_finding.target",
            &self.target,
            I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_LINE_KEY_LEN,
        )?;
        validate_required_text(
            "audit_finding.message",
            &self.message,
            I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_TEXT_LEN,
        )?;
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nSubtitleTimingDeltaPreflightAudit {
    pub verdict: I18nSubtitleTimingDeltaPreflightVerdict,
    pub findings: Vec<I18nSubtitleTimingDeltaAuditFinding>,
}

impl I18nSubtitleTimingDeltaPreflightAudit {
    pub fn validate(&self) -> Result<(), I18nSubtitleTimingDeltaPatchStoreError> {
        if self.findings.len() > I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_AUDIT_FINDINGS {
            return Err(I18nSubtitleTimingDeltaPatchStoreError::LimitExceeded {
                field: "preflight_audit.findings",
                actual: self.findings.len(),
                max_allowed: I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_AUDIT_FINDINGS,
            });
        }
        for finding in &self.findings {
            finding.validate()?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct I18nSubtitleTimingDeltaApprovalOptions {
    pub allow_protected_scene_mutation: bool,
    pub allow_locked_locale_mutation: bool,
    pub approved_protected_scene_ids: BTreeSet<String>,
    pub approved_locked_locales: BTreeSet<String>,
    pub approval_token: Option<String>,
    pub required_approval_token: Option<String>,
    pub allow_revision_regression: bool,
    pub allow_noop_patch: bool,
}

impl I18nSubtitleTimingDeltaApprovalOptions {
    #[must_use]
    pub fn with_approval_token(mut self, token: impl Into<String>) -> Self {
        self.allow_protected_scene_mutation = true;
        self.allow_locked_locale_mutation = true;
        self.approval_token = Some(token.into());
        self
    }

    #[must_use]
    pub fn with_protected_scene_approval(mut self, token: impl Into<String>) -> Self {
        self.allow_protected_scene_mutation = true;
        self.approval_token = Some(token.into());
        self
    }

    #[must_use]
    pub fn with_locked_locale_approval(mut self, token: impl Into<String>) -> Self {
        self.allow_locked_locale_mutation = true;
        self.approval_token = Some(token.into());
        self
    }

    #[must_use]
    pub fn allow_all() -> Self {
        Self {
            allow_protected_scene_mutation: true,
            allow_locked_locale_mutation: true,
            approved_protected_scene_ids: BTreeSet::new(),
            approved_locked_locales: BTreeSet::new(),
            approval_token: Some(String::from("approval-subtitle-timing-all")),
            required_approval_token: None,
            allow_revision_regression: true,
            allow_noop_patch: true,
        }
    }

    fn validate_token_if_present(&self) -> Result<bool, I18nSubtitleTimingDeltaPatchStoreError> {
        let global_flag = self.allow_protected_scene_mutation
            || self.allow_locked_locale_mutation
            || !self.approved_protected_scene_ids.is_empty()
            || !self.approved_locked_locales.is_empty();
        match &self.approval_token {
            Some(token) => {
                validate_i18n_subtitle_timing_approval_token(token).map_err(|err| {
                    I18nSubtitleTimingDeltaPatchStoreError::ApprovalRejected {
                        code: "INVALID_APPROVAL_TOKEN",
                        target: String::from("approval_token"),
                        reason: err.to_string(),
                    }
                })?;
                if let Some(required) = &self.required_approval_token
                    && token != required
                {
                    return Err(I18nSubtitleTimingDeltaPatchStoreError::ApprovalRejected {
                        code: "APPROVAL_TOKEN_MISMATCH",
                        target: String::from("approval_token"),
                        reason: String::from(
                            "approval_token does not match required_approval_token",
                        ),
                    });
                }
                Ok(true)
            }
            None if global_flag => Err(I18nSubtitleTimingDeltaPatchStoreError::ApprovalRejected {
                code: "INVALID_APPROVAL_TOKEN",
                target: String::from("approval_token"),
                reason: String::from(
                    "protected scene or locked locale mutation requires a valid approval_token (8..=128 ASCII [A-Za-z0-9-_:.])",
                ),
            }),
            None => Ok(false),
        }
    }

    fn is_protected_scene_approved(&self, scene_id: &str, token_valid: bool) -> bool {
        token_valid
            && (self.allow_protected_scene_mutation
                || self.approved_protected_scene_ids.contains(scene_id))
    }

    fn is_locked_locale_approved(&self, locale_tag: &str, token_valid: bool) -> bool {
        token_valid
            && (self.allow_locked_locale_mutation
                || self.approved_locked_locales.contains(locale_tag))
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nSubtitleTimingDeltaPatchStats {
    pub default_locale_changed: bool,
    pub lines_added: usize,
    pub lines_updated: usize,
    pub lines_removed: usize,
    pub tracks_upserted: usize,
    pub tracks_removed: usize,
    pub protected_scenes_added: usize,
    pub protected_scenes_removed: usize,
    pub locked_locales_added: usize,
    pub locked_locales_removed: usize,
    pub total_changes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nSubtitleTimingDeltaPatchBuildParams {
    pub patch_id: String,
    pub sequence: u64,
    pub workspace_id: String,
    pub base_revision: u64,
    pub target_revision: u64,
    pub base_snapshot_blake3_hex: String,
    pub target_snapshot_blake3_hex: String,
    pub prev_audit_hash: Option<String>,
    pub author: String,
    pub reason: String,
    pub protected_scene_ids: BTreeSet<String>,
    pub locked_locales: BTreeSet<String>,
    pub default_locale_delta: Option<I18nSubtitleDefaultLocaleDelta>,
    pub line_deltas: BTreeMap<String, I18nSubtitleTimingLineDelta>,
    pub protected_scene_deltas: BTreeMap<String, I18nSubtitleProtectedSceneDelta>,
    pub locked_locale_deltas: BTreeMap<String, I18nSubtitleLockedLocaleDelta>,
    pub approval_notes: BTreeMap<String, String>,
}

#[derive(Serialize)]
struct ContentDigestView<'a> {
    schema_version: u32,
    workspace_id: &'a str,
    base_revision: u64,
    target_revision: u64,
    base_snapshot_blake3_hex: &'a str,
    target_snapshot_blake3_hex: &'a str,
    protected_scene_ids: &'a BTreeSet<String>,
    locked_locales: &'a BTreeSet<String>,
    default_locale_delta: &'a Option<I18nSubtitleDefaultLocaleDelta>,
    line_deltas: &'a BTreeMap<String, I18nSubtitleTimingLineDelta>,
    protected_scene_deltas: &'a BTreeMap<String, I18nSubtitleProtectedSceneDelta>,
    locked_locale_deltas: &'a BTreeMap<String, I18nSubtitleLockedLocaleDelta>,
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
    stats: &'a I18nSubtitleTimingDeltaPatchStats,
    preflight_audit: &'a I18nSubtitleTimingDeltaPreflightAudit,
    content_blake3_hex: &'a str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nSubtitleTimingDeltaPatchSnapshot {
    pub schema_version: u32,
    pub patch_id: String,
    pub sequence: u64,
    pub workspace_id: String,
    pub base_revision: u64,
    pub target_revision: u64,
    pub base_snapshot_blake3_hex: String,
    pub target_snapshot_blake3_hex: String,
    pub prev_audit_hash: Option<String>,
    pub author: String,
    pub reason: String,
    pub protected_scene_ids: BTreeSet<String>,
    pub locked_locales: BTreeSet<String>,
    pub default_locale_delta: Option<I18nSubtitleDefaultLocaleDelta>,
    pub line_deltas: BTreeMap<String, I18nSubtitleTimingLineDelta>,
    pub protected_scene_deltas: BTreeMap<String, I18nSubtitleProtectedSceneDelta>,
    pub locked_locale_deltas: BTreeMap<String, I18nSubtitleLockedLocaleDelta>,
    pub approval_notes: BTreeMap<String, String>,
    pub stats: I18nSubtitleTimingDeltaPatchStats,
    pub preflight_audit: I18nSubtitleTimingDeltaPreflightAudit,
    pub content_blake3_hex: String,
    pub audit_hash: String,
}

impl I18nSubtitleTimingDeltaPatchSnapshot {
    pub fn build(
        params: I18nSubtitleTimingDeltaPatchBuildParams,
    ) -> Result<Self, I18nSubtitleTimingDeltaPatchStoreError> {
        let stats = compute_stats(
            params.default_locale_delta.as_ref(),
            &params.line_deltas,
            &params.protected_scene_deltas,
            &params.locked_locale_deltas,
        );
        let preflight_audit = compute_preflight_audit(
            &params.protected_scene_ids,
            &params.locked_locales,
            &params.line_deltas,
            &params.protected_scene_deltas,
            &params.locked_locale_deltas,
        );
        let mut snapshot = Self {
            schema_version: I18N_SUBTITLE_TIMING_DELTA_PATCH_SCHEMA_VERSION,
            patch_id: params.patch_id,
            sequence: params.sequence,
            workspace_id: params.workspace_id,
            base_revision: params.base_revision,
            target_revision: params.target_revision,
            base_snapshot_blake3_hex: params.base_snapshot_blake3_hex,
            target_snapshot_blake3_hex: params.target_snapshot_blake3_hex,
            prev_audit_hash: params.prev_audit_hash,
            author: params.author,
            reason: params.reason,
            protected_scene_ids: params.protected_scene_ids,
            locked_locales: params.locked_locales,
            default_locale_delta: params.default_locale_delta,
            line_deltas: params.line_deltas,
            protected_scene_deltas: params.protected_scene_deltas,
            locked_locale_deltas: params.locked_locale_deltas,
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
        base: &I18nSubtitleTimingBaselineSnapshot,
        target: &I18nSubtitleTimingBaselineSnapshot,
        approval_notes: BTreeMap<String, String>,
    ) -> Result<Self, I18nSubtitleTimingDeltaPatchStoreError> {
        base.validate()?;
        target.validate()?;
        if base.workspace_id != target.workspace_id {
            return Err(I18nSubtitleTimingDeltaPatchStoreError::WorkspaceMismatch {
                expected: base.workspace_id.clone(),
                actual: target.workspace_id.clone(),
            });
        }
        let base_digest = base.compute_digest_hex()?;
        let target_digest = target.compute_digest_hex()?;

        let default_locale_delta = if base.default_locale != target.default_locale {
            Some(I18nSubtitleDefaultLocaleDelta {
                before: base.default_locale.clone(),
                after: target.default_locale.clone(),
            })
        } else {
            None
        };

        let mut line_deltas = BTreeMap::new();
        let mut all_line_keys = BTreeSet::new();
        for key in base.lines.keys() {
            all_line_keys.insert(key.clone());
        }
        for key in target.lines.keys() {
            all_line_keys.insert(key.clone());
        }
        for line_key in all_line_keys {
            match (base.lines.get(&line_key), target.lines.get(&line_key)) {
                (None, Some(after)) => {
                    line_deltas.insert(
                        line_key.clone(),
                        I18nSubtitleTimingLineDelta {
                            line_key,
                            kind: I18nSubtitleTimingDeltaOpKind::Add,
                            before: None,
                            after: Some(after.clone()),
                        },
                    );
                }
                (Some(before), None) => {
                    line_deltas.insert(
                        line_key.clone(),
                        I18nSubtitleTimingLineDelta {
                            line_key,
                            kind: I18nSubtitleTimingDeltaOpKind::Remove,
                            before: Some(before.clone()),
                            after: None,
                        },
                    );
                }
                (Some(before), Some(after)) if before != after => {
                    line_deltas.insert(
                        line_key.clone(),
                        I18nSubtitleTimingLineDelta {
                            line_key,
                            kind: I18nSubtitleTimingDeltaOpKind::Update,
                            before: Some(before.clone()),
                            after: Some(after.clone()),
                        },
                    );
                }
                _ => {}
            }
        }

        let mut protected_scene_deltas = BTreeMap::new();
        for scene_id in target
            .protected_scene_ids
            .difference(&base.protected_scene_ids)
        {
            protected_scene_deltas.insert(
                scene_id.clone(),
                I18nSubtitleProtectedSceneDelta {
                    scene_id: scene_id.clone(),
                    kind: I18nSubtitleTimingProtectedOpKind::Add,
                },
            );
        }
        for scene_id in base
            .protected_scene_ids
            .difference(&target.protected_scene_ids)
        {
            protected_scene_deltas.insert(
                scene_id.clone(),
                I18nSubtitleProtectedSceneDelta {
                    scene_id: scene_id.clone(),
                    kind: I18nSubtitleTimingProtectedOpKind::Remove,
                },
            );
        }

        let mut locked_locale_deltas = BTreeMap::new();
        for locale in target.locked_locales.difference(&base.locked_locales) {
            locked_locale_deltas.insert(
                locale.clone(),
                I18nSubtitleLockedLocaleDelta {
                    locale_tag: locale.clone(),
                    kind: I18nSubtitleTimingProtectedOpKind::Add,
                },
            );
        }
        for locale in base.locked_locales.difference(&target.locked_locales) {
            locked_locale_deltas.insert(
                locale.clone(),
                I18nSubtitleLockedLocaleDelta {
                    locale_tag: locale.clone(),
                    kind: I18nSubtitleTimingProtectedOpKind::Remove,
                },
            );
        }

        Self::build(I18nSubtitleTimingDeltaPatchBuildParams {
            patch_id: patch_id.into(),
            sequence,
            workspace_id: base.workspace_id.clone(),
            base_revision: base.revision,
            target_revision: target.revision,
            base_snapshot_blake3_hex: base_digest,
            target_snapshot_blake3_hex: target_digest,
            prev_audit_hash,
            author: author.into(),
            reason: reason.into(),
            protected_scene_ids: base.protected_scene_ids.clone(),
            locked_locales: base.locked_locales.clone(),
            default_locale_delta,
            line_deltas,
            protected_scene_deltas,
            locked_locale_deltas,
            approval_notes,
        })
    }

    pub fn compute_content_blake3_hex(
        &self,
    ) -> Result<String, I18nSubtitleTimingDeltaPatchStoreError> {
        self.validate_fields()?;
        let view = ContentDigestView {
            schema_version: self.schema_version,
            workspace_id: &self.workspace_id,
            base_revision: self.base_revision,
            target_revision: self.target_revision,
            base_snapshot_blake3_hex: &self.base_snapshot_blake3_hex,
            target_snapshot_blake3_hex: &self.target_snapshot_blake3_hex,
            protected_scene_ids: &self.protected_scene_ids,
            locked_locales: &self.locked_locales,
            default_locale_delta: &self.default_locale_delta,
            line_deltas: &self.line_deltas,
            protected_scene_deltas: &self.protected_scene_deltas,
            locked_locale_deltas: &self.locked_locale_deltas,
        };
        let encoded =
            ron::ser::to_string_pretty(&view, canonical_pretty_config()).map_err(|err| {
                I18nSubtitleTimingDeltaPatchStoreError::RonCodec {
                    context: String::from(
                        "I18nSubtitleTimingDeltaPatchSnapshot::compute_content_blake3_hex",
                    ),
                    message: err.to_string(),
                }
            })?;
        let digest = compute_domain_digest(
            I18N_SUBTITLE_TIMING_DELTA_PATCH_CONTENT_DIGEST_DOMAIN,
            encoded.as_bytes(),
        );
        Ok(encode_hex(&digest))
    }

    pub fn compute_audit_hash(&self) -> Result<String, I18nSubtitleTimingDeltaPatchStoreError> {
        self.validate_fields()?;
        validate_digest_hex("content_blake3_hex", &self.content_blake3_hex)?;
        let prev_ref = self
            .prev_audit_hash
            .as_deref()
            .unwrap_or(I18N_SUBTITLE_TIMING_DELTA_PATCH_GENESIS_AUDIT_HASH_HEX);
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
                I18nSubtitleTimingDeltaPatchStoreError::RonCodec {
                    context: String::from(
                        "I18nSubtitleTimingDeltaPatchSnapshot::compute_audit_hash",
                    ),
                    message: err.to_string(),
                }
            })?;
        let digest = compute_domain_digest(
            I18N_SUBTITLE_TIMING_DELTA_PATCH_AUDIT_CHAIN_DIGEST_DOMAIN,
            encoded.as_bytes(),
        );
        Ok(encode_hex(&digest))
    }

    pub fn validate(&self) -> Result<(), I18nSubtitleTimingDeltaPatchStoreError> {
        self.validate_fields()?;
        validate_digest_hex("content_blake3_hex", &self.content_blake3_hex)?;
        validate_digest_hex("audit_hash", &self.audit_hash)?;

        let expected_stats = compute_stats(
            self.default_locale_delta.as_ref(),
            &self.line_deltas,
            &self.protected_scene_deltas,
            &self.locked_locale_deltas,
        );
        if self.stats != expected_stats {
            return Err(I18nSubtitleTimingDeltaPatchStoreError::IntegrityMismatch {
                context: format!("patch {:?} stats consistency", self.patch_id),
                expected: format!("{expected_stats:?}"),
                actual: format!("{:?}", self.stats),
            });
        }

        let actual_content = self.compute_content_blake3_hex()?;
        if actual_content != self.content_blake3_hex {
            return Err(I18nSubtitleTimingDeltaPatchStoreError::IntegrityMismatch {
                context: format!("patch {:?} content_blake3_hex", self.patch_id),
                expected: self.content_blake3_hex.clone(),
                actual: actual_content,
            });
        }

        let actual_audit = self.compute_audit_hash()?;
        if actual_audit != self.audit_hash {
            return Err(I18nSubtitleTimingDeltaPatchStoreError::IntegrityMismatch {
                context: format!("patch {:?} audit_hash", self.patch_id),
                expected: self.audit_hash.clone(),
                actual: actual_audit,
            });
        }
        Ok(())
    }

    /// 校验当前补丁的受保护区域门禁（受保护场景 `protected_scene_ids` 与锁定语言
    /// `locked_locales` 越权修改或删除）。未获审批时零副作用返回 `Err(ApprovalRejected)`。
    pub fn check_protected_approval(
        &self,
        options: &I18nSubtitleTimingDeltaApprovalOptions,
    ) -> Result<(), I18nSubtitleTimingDeltaPatchStoreError> {
        let token_valid = options.validate_token_if_present()?;

        for (scene_id, delta) in &self.protected_scene_deltas {
            if delta.kind == I18nSubtitleTimingProtectedOpKind::Remove
                && !options.is_protected_scene_approved(scene_id, token_valid)
            {
                return Err(I18nSubtitleTimingDeltaPatchStoreError::ApprovalRejected {
                    code: "PROTECTED_SCENE_SET_REMOVAL_BLOCKED",
                    target: scene_id.clone(),
                    reason: format!(
                        "removing {scene_id:?} from protected_scene_ids requires explicit approval_token"
                    ),
                });
            }
        }

        for (locale_tag, delta) in &self.locked_locale_deltas {
            if delta.kind == I18nSubtitleTimingProtectedOpKind::Remove
                && !options.is_locked_locale_approved(locale_tag, token_valid)
            {
                return Err(I18nSubtitleTimingDeltaPatchStoreError::ApprovalRejected {
                    code: "LOCKED_LOCALE_SET_REMOVAL_BLOCKED",
                    target: locale_tag.clone(),
                    reason: format!(
                        "removing {locale_tag:?} from locked_locales requires explicit approval_token"
                    ),
                });
            }
        }

        for (line_key, delta) in &self.line_deltas {
            if let Some(before) = &delta.before
                && self.protected_scene_ids.contains(&before.scene_id)
                && !options.is_protected_scene_approved(&before.scene_id, token_valid)
            {
                return Err(I18nSubtitleTimingDeltaPatchStoreError::ApprovalRejected {
                    code: "PROTECTED_SCENE_MUTATION_BLOCKED",
                    target: format!("{}/{}", before.scene_id, line_key),
                    reason: format!(
                        "{} on line {line_key:?} in protected scene {:?} requires explicit approval_token",
                        delta.kind.as_str(),
                        before.scene_id
                    ),
                });
            }
            if let Some(after) = &delta.after
                && self.protected_scene_ids.contains(&after.scene_id)
                && !options.is_protected_scene_approved(&after.scene_id, token_valid)
            {
                return Err(I18nSubtitleTimingDeltaPatchStoreError::ApprovalRejected {
                    code: "PROTECTED_SCENE_MUTATION_BLOCKED",
                    target: format!("{}/{}", after.scene_id, line_key),
                    reason: format!(
                        "{} on line {line_key:?} targeting protected scene {:?} requires explicit approval_token",
                        delta.kind.as_str(),
                        after.scene_id
                    ),
                });
            }

            let mut touched_locales = BTreeSet::new();
            match delta.kind {
                I18nSubtitleTimingDeltaOpKind::Add => {
                    if let Some(after) = &delta.after {
                        for loc in after.tracks.keys() {
                            if self.locked_locales.contains(loc) {
                                touched_locales.insert(loc.clone());
                            }
                        }
                    }
                }
                I18nSubtitleTimingDeltaOpKind::Remove => {
                    if let Some(before) = &delta.before {
                        for loc in before.tracks.keys() {
                            if self.locked_locales.contains(loc) {
                                touched_locales.insert(loc.clone());
                            }
                        }
                    }
                }
                I18nSubtitleTimingDeltaOpKind::Update => {
                    if let (Some(before), Some(after)) = (&delta.before, &delta.after) {
                        let mut all_locs = BTreeSet::new();
                        all_locs.extend(before.tracks.keys().cloned());
                        all_locs.extend(after.tracks.keys().cloned());
                        for loc in all_locs {
                            if self.locked_locales.contains(&loc)
                                && before.tracks.get(&loc) != after.tracks.get(&loc)
                            {
                                touched_locales.insert(loc);
                            }
                        }
                    }
                }
            }

            for locale_tag in touched_locales {
                if !options.is_locked_locale_approved(&locale_tag, token_valid) {
                    return Err(I18nSubtitleTimingDeltaPatchStoreError::ApprovalRejected {
                        code: "LOCKED_LOCALE_MUTATION_BLOCKED",
                        target: format!("{line_key}@{locale_tag}"),
                        reason: format!(
                            "{} on locked locale {locale_tag:?} for line {line_key:?} requires explicit approval_token",
                            delta.kind.as_str()
                        ),
                    });
                }
            }
        }

        Ok(())
    }

    fn validate_fields(&self) -> Result<(), I18nSubtitleTimingDeltaPatchStoreError> {
        if self.schema_version != I18N_SUBTITLE_TIMING_DELTA_PATCH_SCHEMA_VERSION {
            return Err(
                I18nSubtitleTimingDeltaPatchStoreError::UnsupportedSchemaVersion {
                    found: self.schema_version,
                    expected: I18N_SUBTITLE_TIMING_DELTA_PATCH_SCHEMA_VERSION,
                },
            );
        }
        validate_i18n_subtitle_timing_delta_patch_id(&self.patch_id)?;
        if self.sequence == 0 {
            return Err(I18nSubtitleTimingDeltaPatchStoreError::InvalidSequence {
                field: "sequence",
                value: self.sequence,
            });
        }
        validate_workspace_id(&self.workspace_id)?;
        if self.base_revision == 0 {
            return Err(I18nSubtitleTimingDeltaPatchStoreError::InvalidSequence {
                field: "base_revision",
                value: self.base_revision,
            });
        }
        if self.target_revision == 0 {
            return Err(I18nSubtitleTimingDeltaPatchStoreError::InvalidSequence {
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
            I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_ACTOR_LEN,
        )?;
        validate_required_text(
            "reason",
            &self.reason,
            I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_TEXT_LEN,
        )?;
        if self.protected_scene_ids.len() > I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_PROTECTED_SCENES {
            return Err(I18nSubtitleTimingDeltaPatchStoreError::LimitExceeded {
                field: "protected_scene_ids",
                actual: self.protected_scene_ids.len(),
                max_allowed: I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_PROTECTED_SCENES,
            });
        }
        for scene_id in &self.protected_scene_ids {
            validate_i18n_subtitle_timing_scene_id(scene_id)?;
        }
        if self.locked_locales.len() > I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_LOCKED_LOCALES {
            return Err(I18nSubtitleTimingDeltaPatchStoreError::LimitExceeded {
                field: "locked_locales",
                actual: self.locked_locales.len(),
                max_allowed: I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_LOCKED_LOCALES,
            });
        }
        for locale in &self.locked_locales {
            validate_i18n_subtitle_timing_locale_tag(locale)?;
        }
        if let Some(def_delta) = &self.default_locale_delta {
            def_delta.validate()?;
        }

        let total_deltas = usize::from(self.default_locale_delta.is_some())
            + self.line_deltas.len()
            + self.protected_scene_deltas.len()
            + self.locked_locale_deltas.len();
        if total_deltas > I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_DELTAS {
            return Err(I18nSubtitleTimingDeltaPatchStoreError::LimitExceeded {
                field: "total_deltas",
                actual: total_deltas,
                max_allowed: I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_DELTAS,
            });
        }

        for (k, d) in &self.line_deltas {
            if k != &d.line_key {
                return Err(I18nSubtitleTimingDeltaPatchStoreError::InvalidField {
                    field: "line_deltas",
                    reason: format!(
                        "map key {k:?} does not match delta.line_key {:?}",
                        d.line_key
                    ),
                });
            }
            d.validate()?;
        }
        for (k, d) in &self.protected_scene_deltas {
            if k != &d.scene_id {
                return Err(I18nSubtitleTimingDeltaPatchStoreError::InvalidField {
                    field: "protected_scene_deltas",
                    reason: format!(
                        "map key {k:?} does not match delta.scene_id {:?}",
                        d.scene_id
                    ),
                });
            }
            d.validate()?;
        }
        for (k, d) in &self.locked_locale_deltas {
            if k != &d.locale_tag {
                return Err(I18nSubtitleTimingDeltaPatchStoreError::InvalidField {
                    field: "locked_locale_deltas",
                    reason: format!(
                        "map key {k:?} does not match delta.locale_tag {:?}",
                        d.locale_tag
                    ),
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
        base: &I18nSubtitleTimingBaselineSnapshot,
        options: &I18nSubtitleTimingDeltaApprovalOptions,
    ) -> Result<I18nSubtitleTimingBaselineSnapshot, I18nSubtitleTimingDeltaPatchStoreError> {
        self.validate()?;
        base.validate()?;

        if self.workspace_id != base.workspace_id {
            return Err(I18nSubtitleTimingDeltaPatchStoreError::WorkspaceMismatch {
                expected: self.workspace_id.clone(),
                actual: base.workspace_id.clone(),
            });
        }
        if self.base_revision != base.revision {
            return Err(
                I18nSubtitleTimingDeltaPatchStoreError::BaselineRevisionMismatch {
                    expected: self.base_revision,
                    actual: base.revision,
                },
            );
        }
        if self.target_revision <= self.base_revision && !options.allow_revision_regression {
            return Err(I18nSubtitleTimingDeltaPatchStoreError::ApprovalRejected {
                code: "REVISION_REGRESSION_BLOCKED",
                target: self.patch_id.clone(),
                reason: format!(
                    "target_revision {} is not greater than base_revision {}",
                    self.target_revision, self.base_revision
                ),
            });
        }
        if self.stats.total_changes == 0 && !options.allow_noop_patch {
            return Err(I18nSubtitleTimingDeltaPatchStoreError::ApprovalRejected {
                code: "NOOP_PATCH_BLOCKED",
                target: self.patch_id.clone(),
                reason: String::from("patch contains zero delta operations"),
            });
        }
        let actual_base_digest = base.compute_digest_hex()?;
        if actual_base_digest != self.base_snapshot_blake3_hex {
            return Err(
                I18nSubtitleTimingDeltaPatchStoreError::BaselineDigestMismatch {
                    expected: self.base_snapshot_blake3_hex.clone(),
                    actual: actual_base_digest,
                },
            );
        }

        // Protected-scene & locked-locale gate runs BEFORE applying any mutation.
        self.check_protected_approval(options)?;

        let mut next = base.clone();
        next.revision = self.target_revision;

        if let Some(def_delta) = &self.default_locale_delta {
            if next.default_locale != def_delta.before {
                return Err(I18nSubtitleTimingDeltaPatchStoreError::ApplyConflict {
                    target: String::from("default_locale"),
                    reason: format!(
                        "expected default_locale {:?}, found {:?}",
                        def_delta.before, next.default_locale
                    ),
                });
            }
            next.default_locale = def_delta.after.clone();
        }

        for (line_key, delta) in &self.line_deltas {
            match delta.kind {
                I18nSubtitleTimingDeltaOpKind::Add => {
                    if next.lines.contains_key(line_key) {
                        return Err(I18nSubtitleTimingDeltaPatchStoreError::ApplyConflict {
                            target: line_key.clone(),
                            reason: String::from("cannot Add line that already exists"),
                        });
                    }
                    let Some(after) = &delta.after else {
                        return Err(I18nSubtitleTimingDeltaPatchStoreError::ApplyConflict {
                            target: line_key.clone(),
                            reason: String::from("missing after record in Add line delta"),
                        });
                    };
                    next.lines.insert(line_key.clone(), after.clone());
                }
                I18nSubtitleTimingDeltaOpKind::Update => {
                    let Some(existing) = next.lines.get(line_key) else {
                        return Err(I18nSubtitleTimingDeltaPatchStoreError::ApplyConflict {
                            target: line_key.clone(),
                            reason: String::from("cannot Update non-existent line"),
                        });
                    };
                    let Some(expected_before) = &delta.before else {
                        return Err(I18nSubtitleTimingDeltaPatchStoreError::ApplyConflict {
                            target: line_key.clone(),
                            reason: String::from("missing before record in Update line delta"),
                        });
                    };
                    if existing != expected_before {
                        return Err(I18nSubtitleTimingDeltaPatchStoreError::ApplyConflict {
                            target: line_key.clone(),
                            reason: String::from(
                                "existing line does not match delta before snapshot",
                            ),
                        });
                    }
                    let Some(after) = &delta.after else {
                        return Err(I18nSubtitleTimingDeltaPatchStoreError::ApplyConflict {
                            target: line_key.clone(),
                            reason: String::from("missing after record in Update line delta"),
                        });
                    };
                    next.lines.insert(line_key.clone(), after.clone());
                }
                I18nSubtitleTimingDeltaOpKind::Remove => {
                    let Some(existing) = next.lines.get(line_key) else {
                        return Err(I18nSubtitleTimingDeltaPatchStoreError::ApplyConflict {
                            target: line_key.clone(),
                            reason: String::from("cannot Remove non-existent line"),
                        });
                    };
                    let Some(expected_before) = &delta.before else {
                        return Err(I18nSubtitleTimingDeltaPatchStoreError::ApplyConflict {
                            target: line_key.clone(),
                            reason: String::from("missing before record in Remove line delta"),
                        });
                    };
                    if existing != expected_before {
                        return Err(I18nSubtitleTimingDeltaPatchStoreError::ApplyConflict {
                            target: line_key.clone(),
                            reason: String::from(
                                "existing line does not match Remove before snapshot",
                            ),
                        });
                    }
                    next.lines.remove(line_key);
                }
            }
        }

        for (scene_id, delta) in &self.protected_scene_deltas {
            match delta.kind {
                I18nSubtitleTimingProtectedOpKind::Add => {
                    if !next.protected_scene_ids.insert(scene_id.clone()) {
                        return Err(I18nSubtitleTimingDeltaPatchStoreError::ApplyConflict {
                            target: scene_id.clone(),
                            reason: String::from("scene_id already exists in protected_scene_ids"),
                        });
                    }
                }
                I18nSubtitleTimingProtectedOpKind::Remove => {
                    if !next.protected_scene_ids.remove(scene_id) {
                        return Err(I18nSubtitleTimingDeltaPatchStoreError::ApplyConflict {
                            target: scene_id.clone(),
                            reason: String::from("scene_id not found in protected_scene_ids"),
                        });
                    }
                }
            }
        }

        for (locale_tag, delta) in &self.locked_locale_deltas {
            match delta.kind {
                I18nSubtitleTimingProtectedOpKind::Add => {
                    if !next.locked_locales.insert(locale_tag.clone()) {
                        return Err(I18nSubtitleTimingDeltaPatchStoreError::ApplyConflict {
                            target: locale_tag.clone(),
                            reason: String::from("locale_tag already exists in locked_locales"),
                        });
                    }
                }
                I18nSubtitleTimingProtectedOpKind::Remove => {
                    if !next.locked_locales.remove(locale_tag) {
                        return Err(I18nSubtitleTimingDeltaPatchStoreError::ApplyConflict {
                            target: locale_tag.clone(),
                            reason: String::from("locale_tag not found in locked_locales"),
                        });
                    }
                }
            }
        }

        next.validate()?;
        let actual_target_digest = next.compute_digest_hex()?;
        if actual_target_digest != self.target_snapshot_blake3_hex {
            return Err(I18nSubtitleTimingDeltaPatchStoreError::IntegrityMismatch {
                context: format!("apply patch {:?} target_snapshot_blake3_hex", self.patch_id),
                expected: self.target_snapshot_blake3_hex.clone(),
                actual: actual_target_digest,
            });
        }
        Ok(next)
    }

    pub fn to_canonical_ron(&self) -> Result<String, I18nSubtitleTimingDeltaPatchStoreError> {
        to_canonical_i18n_subtitle_timing_delta_patch_ron(self)
    }

    pub fn to_canonical_ron_into(
        &self,
        out: &mut String,
    ) -> Result<(), I18nSubtitleTimingDeltaPatchStoreError> {
        to_canonical_i18n_subtitle_timing_delta_patch_ron_into(self, out)
    }

    pub fn to_canonical_json(&self) -> Result<String, I18nSubtitleTimingDeltaPatchStoreError> {
        to_canonical_i18n_subtitle_timing_delta_patch_json(self)
    }

    pub fn to_canonical_json_into(
        &self,
        out: &mut String,
    ) -> Result<(), I18nSubtitleTimingDeltaPatchStoreError> {
        to_canonical_i18n_subtitle_timing_delta_patch_json_into(self, out)
    }
}

// ============================================================================
// Store Config, Fault Injection, Reports & Errors
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct I18nSubtitleTimingDeltaPatchStoreConfig {
    pub max_history: usize,
    pub max_quarantine: usize,
    pub max_payload_bytes: usize,
}

impl Default for I18nSubtitleTimingDeltaPatchStoreConfig {
    fn default() -> Self {
        Self {
            max_history: I18N_SUBTITLE_TIMING_DELTA_PATCH_DEFAULT_MAX_HISTORY,
            max_quarantine: I18N_SUBTITLE_TIMING_DELTA_PATCH_DEFAULT_MAX_QUARANTINE,
            max_payload_bytes: I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        }
    }
}

impl I18nSubtitleTimingDeltaPatchStoreConfig {
    pub const fn validate(&self) -> Result<(), I18nSubtitleTimingDeltaPatchStoreError> {
        if self.max_history > I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_HISTORY_LIMIT {
            return Err(I18nSubtitleTimingDeltaPatchStoreError::InvalidConfig {
                field: "max_history",
                value: self.max_history,
                max_allowed: I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_HISTORY_LIMIT,
            });
        }
        if self.max_quarantine > I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_QUARANTINE_LIMIT {
            return Err(I18nSubtitleTimingDeltaPatchStoreError::InvalidConfig {
                field: "max_quarantine",
                value: self.max_quarantine,
                max_allowed: I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_QUARANTINE_LIMIT,
            });
        }
        if self.max_payload_bytes == 0
            || self.max_payload_bytes > I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_PAYLOAD_BYTES
        {
            return Err(I18nSubtitleTimingDeltaPatchStoreError::InvalidConfig {
                field: "max_payload_bytes",
                value: self.max_payload_bytes,
                max_allowed: I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_PAYLOAD_BYTES,
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum I18nSubtitleTimingDeltaPatchFaultInjection {
    #[default]
    None,
    FailBeforeWrite,
    FailAfterTempSync,
    FailDuringBackupSwap,
    FailReadbackVerify,
    SimulateHalfWriteCrash,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum I18nSubtitleTimingDeltaPatchRecoverySource {
    Active,
    Backup,
    History,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nSubtitleTimingDeltaPatchQuarantineRecord {
    pub original_path: String,
    pub quarantined_path: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nSubtitleTimingDeltaPatchSummary {
    pub patch_id: String,
    pub sequence: u64,
    pub workspace_id: String,
    pub base_revision: u64,
    pub target_revision: u64,
    pub total_changes: usize,
    pub verdict: I18nSubtitleTimingDeltaPreflightVerdict,
    pub content_blake3_hex: String,
    pub audit_hash: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum I18nSubtitleTimingDeltaPatchDiffKind {
    Added,
    Removed,
    Modified,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nSubtitleTimingDeltaPatchDiffEntry {
    pub scope: String,
    pub key: String,
    pub kind: I18nSubtitleTimingDeltaPatchDiffKind,
    pub from_summary: Option<String>,
    pub to_summary: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nSubtitleTimingDeltaPatchDiff {
    pub from_sequence: u64,
    pub to_sequence: u64,
    pub from_patch_id: String,
    pub to_patch_id: String,
    pub entries: Vec<I18nSubtitleTimingDeltaPatchDiffEntry>,
    pub diff_blake3_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nSubtitleTimingDeltaPatchSaveReport {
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
pub struct I18nSubtitleTimingDeltaPatchRecoveryReport {
    pub removed_temp_files: Vec<String>,
    pub cleaned_backups: Vec<String>,
    pub quarantined_files: Vec<I18nSubtitleTimingDeltaPatchQuarantineRecord>,
    pub pruned_quarantine_files: Vec<String>,
    pub restored_from: Option<I18nSubtitleTimingDeltaPatchRecoverySource>,
    pub active_sequence: Option<u64>,
}

impl I18nSubtitleTimingDeltaPatchRecoveryReport {
    #[must_use]
    pub fn had_recovery_actions(&self) -> bool {
        !self.removed_temp_files.is_empty()
            || !self.cleaned_backups.is_empty()
            || !self.quarantined_files.is_empty()
            || !self.pruned_quarantine_files.is_empty()
            || matches!(
                self.restored_from,
                Some(
                    I18nSubtitleTimingDeltaPatchRecoverySource::Backup
                        | I18nSubtitleTimingDeltaPatchRecoverySource::History
                )
            )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nSubtitleTimingDeltaPatchSafeLoadOutcome {
    pub snapshot: Option<I18nSubtitleTimingDeltaPatchSnapshot>,
    pub source: Option<I18nSubtitleTimingDeltaPatchRecoverySource>,
    pub recovery: I18nSubtitleTimingDeltaPatchRecoveryReport,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nSubtitleTimingDeltaPatchRollbackReport {
    pub previous_sequence: u64,
    pub restored_from_sequence: u64,
    pub restored_from_patch_id: String,
    pub new_sequence: u64,
    pub snapshot: I18nSubtitleTimingDeltaPatchSnapshot,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nSubtitleTimingAuditChainReport {
    pub verified_sequences: Vec<u64>,
    pub verified_patch_ids: Vec<String>,
    pub head_audit_hash: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nSubtitleTimingDeltaPatchReplayReport {
    pub initial_revision: u64,
    pub final_revision: u64,
    pub applied_sequences: Vec<u64>,
    pub applied_patch_ids: Vec<String>,
    pub head_audit_hash: String,
    pub resulting_snapshot: I18nSubtitleTimingBaselineSnapshot,
    pub resulting_digest_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum I18nSubtitleTimingDeltaPatchStoreError {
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
    InvalidTrackTiming {
        line_key: String,
        locale_tag: String,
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

impl I18nSubtitleTimingDeltaPatchStoreError {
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
            Self::UnsupportedSchemaVersion { .. } => {
                "I18N_SUBTITLE_TIMING_DELTA_UNSUPPORTED_SCHEMA"
            }
            Self::InvalidSequence { .. } => "I18N_SUBTITLE_TIMING_DELTA_INVALID_SEQUENCE",
            Self::NonMonotonicSequence { .. } => {
                "I18N_SUBTITLE_TIMING_DELTA_NON_MONOTONIC_SEQUENCE"
            }
            Self::DuplicatePatchId { .. } => "I18N_SUBTITLE_TIMING_DELTA_DUPLICATE_PATCH_ID",
            Self::InvalidField { .. } => "I18N_SUBTITLE_TIMING_DELTA_INVALID_FIELD",
            Self::InvalidTrackTiming { .. } => "I18N_SUBTITLE_TIMING_DELTA_INVALID_TRACK_TIMING",
            Self::LimitExceeded { .. } => "I18N_SUBTITLE_TIMING_DELTA_LIMIT_EXCEEDED",
            Self::InvalidDigestHex { .. } => "I18N_SUBTITLE_TIMING_DELTA_INVALID_DIGEST_HEX",
            Self::IntegrityMismatch { .. } => "I18N_SUBTITLE_TIMING_DELTA_INTEGRITY_MISMATCH",
            Self::AuditChainBroken { .. } => "I18N_SUBTITLE_TIMING_DELTA_AUDIT_CHAIN_BROKEN",
            Self::WorkspaceMismatch { .. } => "I18N_SUBTITLE_TIMING_DELTA_WORKSPACE_MISMATCH",
            Self::BaselineRevisionMismatch { .. } => {
                "I18N_SUBTITLE_TIMING_DELTA_BASELINE_REVISION_MISMATCH"
            }
            Self::BaselineDigestMismatch { .. } => {
                "I18N_SUBTITLE_TIMING_DELTA_BASELINE_DIGEST_MISMATCH"
            }
            Self::ApprovalRejected { .. } => "I18N_SUBTITLE_TIMING_DELTA_APPROVAL_REJECTED",
            Self::ApplyConflict { .. } => "I18N_SUBTITLE_TIMING_DELTA_APPLY_CONFLICT",
            Self::InvalidConfig { .. } => "I18N_SUBTITLE_TIMING_DELTA_INVALID_CONFIG",
            Self::NotFound { .. } => "I18N_SUBTITLE_TIMING_DELTA_NOT_FOUND",
            Self::InvalidUtf8 { .. } => "I18N_SUBTITLE_TIMING_DELTA_INVALID_UTF8",
            Self::NestingDepthExceeded { .. } => {
                "I18N_SUBTITLE_TIMING_DELTA_NESTING_DEPTH_EXCEEDED"
            }
            Self::RonCodec { .. } => "I18N_SUBTITLE_TIMING_DELTA_RON_CODEC_ERROR",
            Self::JsonCodec { .. } => "I18N_SUBTITLE_TIMING_DELTA_JSON_CODEC_ERROR",
            Self::RolledBack { .. } => "I18N_SUBTITLE_TIMING_DELTA_ROLLED_BACK",
            Self::CrashSimulated { .. } => "I18N_SUBTITLE_TIMING_DELTA_CRASH_SIMULATED",
            Self::RecoveryFailed { .. } => "I18N_SUBTITLE_TIMING_DELTA_RECOVERY_FAILED",
            Self::Io { .. } => "I18N_SUBTITLE_TIMING_DELTA_IO_ERROR",
        }
    }
}

impl fmt::Display for I18nSubtitleTimingDeltaPatchStoreError {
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
            Self::InvalidTrackTiming {
                line_key,
                locale_tag,
                reason,
            } => write!(
                f,
                "invalid subtitle/lip-sync timing for line {line_key:?} locale {locale_tag:?}: {reason}"
            ),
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

impl std::error::Error for I18nSubtitleTimingDeltaPatchStoreError {}

// ============================================================================
// Atomic Persistent Store
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nSubtitleTimingDeltaPatchStore {
    root_dir: PathBuf,
    config: I18nSubtitleTimingDeltaPatchStoreConfig,
}

impl I18nSubtitleTimingDeltaPatchStore {
    pub fn open(
        root_dir: impl Into<PathBuf>,
    ) -> Result<Self, I18nSubtitleTimingDeltaPatchStoreError> {
        Self::open_with_config(root_dir, I18nSubtitleTimingDeltaPatchStoreConfig::default())
    }

    pub fn open_with_config(
        root_dir: impl Into<PathBuf>,
        config: I18nSubtitleTimingDeltaPatchStoreConfig,
    ) -> Result<Self, I18nSubtitleTimingDeltaPatchStoreError> {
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
            .join(I18N_SUBTITLE_TIMING_DELTA_PATCH_ACTIVE_FILE_NAME)
    }

    #[must_use]
    pub fn active_backup_path(&self) -> PathBuf {
        backup_path_for(&self.active_path())
    }

    #[must_use]
    pub fn history_dir(&self) -> PathBuf {
        self.root_dir
            .join(I18N_SUBTITLE_TIMING_DELTA_PATCH_HISTORY_DIR_NAME)
    }

    #[must_use]
    pub fn quarantine_dir(&self) -> PathBuf {
        self.root_dir
            .join(I18N_SUBTITLE_TIMING_DELTA_PATCH_QUARANTINE_DIR_NAME)
    }

    #[must_use]
    pub const fn config(&self) -> I18nSubtitleTimingDeltaPatchStoreConfig {
        self.config
    }

    pub fn history_path(
        &self,
        sequence: u64,
    ) -> Result<PathBuf, I18nSubtitleTimingDeltaPatchStoreError> {
        if sequence == 0 {
            return Err(I18nSubtitleTimingDeltaPatchStoreError::InvalidSequence {
                field: "sequence",
                value: sequence,
            });
        }
        Ok(self.history_dir().join(format!(
            "seq_{sequence:020}.{I18N_SUBTITLE_TIMING_DELTA_PATCH_FILE_EXTENSION}"
        )))
    }

    /// 原子保存快照（默认受保护场景与锁定语言门禁，未授权时零副作用拒绝）。
    pub fn save_snapshot(
        &self,
        snapshot: &I18nSubtitleTimingDeltaPatchSnapshot,
    ) -> Result<I18nSubtitleTimingDeltaPatchSaveReport, I18nSubtitleTimingDeltaPatchStoreError>
    {
        self.save_snapshot_with_options_and_fault(
            snapshot,
            &I18nSubtitleTimingDeltaApprovalOptions::default(),
            I18nSubtitleTimingDeltaPatchFaultInjection::None,
        )
    }

    /// 带显式审批选项的原子保存快照（未获审批时零副作用拒绝：不写盘、不推进序列号、不污染审计链）。
    pub fn save_snapshot_with_options(
        &self,
        snapshot: &I18nSubtitleTimingDeltaPatchSnapshot,
        options: &I18nSubtitleTimingDeltaApprovalOptions,
    ) -> Result<I18nSubtitleTimingDeltaPatchSaveReport, I18nSubtitleTimingDeltaPatchStoreError>
    {
        self.save_snapshot_with_options_and_fault(
            snapshot,
            options,
            I18nSubtitleTimingDeltaPatchFaultInjection::None,
        )
    }

    /// 带确定性故障注入的原子保存快照（默认审批门禁）。
    pub fn save_snapshot_with_fault(
        &self,
        snapshot: &I18nSubtitleTimingDeltaPatchSnapshot,
        fault: I18nSubtitleTimingDeltaPatchFaultInjection,
    ) -> Result<I18nSubtitleTimingDeltaPatchSaveReport, I18nSubtitleTimingDeltaPatchStoreError>
    {
        self.save_snapshot_with_options_and_fault(
            snapshot,
            &I18nSubtitleTimingDeltaApprovalOptions::default(),
            fault,
        )
    }

    /// 带显式审批选项与故障注入的原子保存快照。
    pub fn save_snapshot_with_options_and_fault(
        &self,
        snapshot: &I18nSubtitleTimingDeltaPatchSnapshot,
        options: &I18nSubtitleTimingDeltaApprovalOptions,
        fault: I18nSubtitleTimingDeltaPatchFaultInjection,
    ) -> Result<I18nSubtitleTimingDeltaPatchSaveReport, I18nSubtitleTimingDeltaPatchStoreError>
    {
        snapshot.validate()?;
        // Protected-scene & locked-locale gate runs BEFORE any disk write,
        // sequence advance, or audit chain mutation.
        snapshot.check_protected_approval(options)?;
        self.ensure_layout()?;

        let active_path = self.active_path();
        let existing = match fs::read(&active_path) {
            Ok(bytes) => {
                self.check_payload_size("active_snapshot", bytes.len())?;
                let ctx = active_path.display().to_string();
                let doc = parse_i18n_subtitle_timing_delta_patch_ron_bytes(&bytes, &ctx)?;
                if snapshot.sequence <= doc.sequence {
                    return Err(
                        I18nSubtitleTimingDeltaPatchStoreError::NonMonotonicSequence {
                            current: doc.sequence,
                            proposed: snapshot.sequence,
                        },
                    );
                }
                if doc.patch_id == snapshot.patch_id {
                    return Err(I18nSubtitleTimingDeltaPatchStoreError::DuplicatePatchId {
                        patch_id: snapshot.patch_id.clone(),
                    });
                }
                match &snapshot.prev_audit_hash {
                    Some(prev_hex) if prev_hex == &doc.audit_hash => {}
                    Some(prev_hex) => {
                        return Err(I18nSubtitleTimingDeltaPatchStoreError::AuditChainBroken {
                            sequence: snapshot.sequence,
                            expected_prev_audit_hash: doc.audit_hash.clone(),
                            actual_prev_audit_hash: prev_hex.clone(),
                        });
                    }
                    None => {
                        return Err(I18nSubtitleTimingDeltaPatchStoreError::AuditChainBroken {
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
                    && prev_hex != I18N_SUBTITLE_TIMING_DELTA_PATCH_GENESIS_AUDIT_HASH_HEX
                {
                    return Err(I18nSubtitleTimingDeltaPatchStoreError::AuditChainBroken {
                        sequence: snapshot.sequence,
                        expected_prev_audit_hash: String::from(
                            I18N_SUBTITLE_TIMING_DELTA_PATCH_GENESIS_AUDIT_HASH_HEX,
                        ),
                        actual_prev_audit_hash: prev_hex.clone(),
                    });
                }
                None
            }
            Err(err) => {
                return Err(I18nSubtitleTimingDeltaPatchStoreError::io(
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
                return Err(I18nSubtitleTimingDeltaPatchStoreError::DuplicatePatchId {
                    patch_id: snapshot.patch_id.clone(),
                });
            }
        }

        let encoded = to_canonical_i18n_subtitle_timing_delta_patch_ron(snapshot)?;
        let encoded_bytes = encoded.as_bytes();
        self.check_payload_size("encoded_snapshot", encoded_bytes.len())?;

        atomic_replace_with_backup(
            &active_path,
            encoded_bytes,
            "save_snapshot",
            fault,
            |written_bytes, path| {
                let ctx = path.display().to_string();
                let parsed = parse_i18n_subtitle_timing_delta_patch_ron_bytes(written_bytes, &ctx)?;
                if parsed.content_blake3_hex != snapshot.content_blake3_hex
                    || parsed.audit_hash != snapshot.audit_hash
                    || parsed.sequence != snapshot.sequence
                {
                    return Err(I18nSubtitleTimingDeltaPatchStoreError::IntegrityMismatch {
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

        Ok(I18nSubtitleTimingDeltaPatchSaveReport {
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
    ) -> Result<Option<I18nSubtitleTimingDeltaPatchSnapshot>, I18nSubtitleTimingDeltaPatchStoreError>
    {
        let path = self.active_path();
        match fs::read(&path) {
            Ok(bytes) => {
                self.check_payload_size("active_snapshot", bytes.len())?;
                let ctx = path.display().to_string();
                let doc = parse_i18n_subtitle_timing_delta_patch_ron_bytes(&bytes, &ctx)?;
                Ok(Some(doc))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(I18nSubtitleTimingDeltaPatchStoreError::io(
                "read_active_snapshot",
                &path,
                &err,
            )),
        }
    }

    pub fn load_active_safe(
        &self,
    ) -> Result<I18nSubtitleTimingDeltaPatchSafeLoadOutcome, I18nSubtitleTimingDeltaPatchStoreError>
    {
        let recovery = self.recover()?;
        let snapshot = self.load_active()?;
        let source = if snapshot.is_some() {
            recovery
                .restored_from
                .or(Some(I18nSubtitleTimingDeltaPatchRecoverySource::Active))
        } else {
            None
        };
        Ok(I18nSubtitleTimingDeltaPatchSafeLoadOutcome {
            snapshot,
            source,
            recovery,
        })
    }

    pub fn recover_from_backup_strict(
        &self,
    ) -> Result<I18nSubtitleTimingDeltaPatchSnapshot, I18nSubtitleTimingDeltaPatchStoreError> {
        let active_path = self.active_path();
        let bak_path = self.active_backup_path();
        if !bak_path.exists() {
            return Err(I18nSubtitleTimingDeltaPatchStoreError::RecoveryFailed {
                path: bak_path.display().to_string(),
                reason: String::from("backup file does not exist"),
            });
        }
        let bak_bytes = fs::read(&bak_path).map_err(|err| {
            I18nSubtitleTimingDeltaPatchStoreError::io("read_backup_strict", &bak_path, &err)
        })?;
        self.check_payload_size("backup_snapshot", bak_bytes.len())?;
        let bak_ctx = bak_path.display().to_string();
        let doc = parse_i18n_subtitle_timing_delta_patch_ron_bytes(&bak_bytes, &bak_ctx).map_err(
            |err| I18nSubtitleTimingDeltaPatchStoreError::RecoveryFailed {
                path: bak_ctx,
                reason: format!("backup file is corrupted: {err}"),
            },
        )?;
        atomic_write_new_file(&active_path, &bak_bytes)?;
        sync_file_path(&active_path)?;
        fs::remove_file(&bak_path).map_err(|err| {
            I18nSubtitleTimingDeltaPatchStoreError::io("remove_restored_backup", &bak_path, &err)
        })?;
        Ok(doc)
    }

    pub fn recover(
        &self,
    ) -> Result<I18nSubtitleTimingDeltaPatchRecoveryReport, I18nSubtitleTimingDeltaPatchStoreError>
    {
        let mut report = I18nSubtitleTimingDeltaPatchRecoveryReport::default();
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
                            I18nSubtitleTimingDeltaPatchStoreError::io(
                                "remove_stale_backup",
                                &bak_path,
                                &err,
                            )
                        })?;
                        report.cleaned_backups.push(bak_path.display().to_string());
                    }
                    report.restored_from = Some(I18nSubtitleTimingDeltaPatchRecoverySource::Active);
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
                            parse_i18n_subtitle_timing_delta_patch_ron_bytes(&bak_bytes, &bak_ctx)
                        }) {
                        Ok(doc) => {
                            atomic_write_new_file(&active_path, &bak_bytes)?;
                            sync_file_path(&active_path)?;
                            fs::remove_file(&bak_path).map_err(|err| {
                                I18nSubtitleTimingDeltaPatchStoreError::io(
                                    "remove_restored_backup",
                                    &bak_path,
                                    &err,
                                )
                            })?;
                            report.restored_from =
                                Some(I18nSubtitleTimingDeltaPatchRecoverySource::Backup);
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
                    return Err(I18nSubtitleTimingDeltaPatchStoreError::io(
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
                .and_then(|()| parse_i18n_subtitle_timing_delta_patch_ron_bytes(&bytes, &ctx))
                .is_ok_and(|doc| doc.sequence == seq)
            {
                atomic_write_new_file(&active_path, &bytes)?;
                sync_file_path(&active_path)?;
                report.restored_from = Some(I18nSubtitleTimingDeltaPatchRecoverySource::History);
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
    ) -> Result<Vec<I18nSubtitleTimingDeltaPatchSummary>, I18nSubtitleTimingDeltaPatchStoreError>
    {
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
    ) -> Result<Option<I18nSubtitleTimingDeltaPatchSnapshot>, I18nSubtitleTimingDeltaPatchStoreError>
    {
        let path = self.history_path(sequence)?;
        match fs::read(&path) {
            Ok(bytes) => {
                self.check_payload_size("history_snapshot", bytes.len())?;
                let ctx = path.display().to_string();
                let doc = parse_i18n_subtitle_timing_delta_patch_ron_bytes(&bytes, &ctx)?;
                if doc.sequence != sequence {
                    return Err(I18nSubtitleTimingDeltaPatchStoreError::IntegrityMismatch {
                        context: format!("history sequence binding {}", path.display()),
                        expected: sequence.to_string(),
                        actual: doc.sequence.to_string(),
                    });
                }
                Ok(Some(doc))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(I18nSubtitleTimingDeltaPatchStoreError::io(
                "read_history_sequence",
                &path,
                &err,
            )),
        }
    }

    pub fn load_by_patch_id(
        &self,
        patch_id: &str,
    ) -> Result<Option<I18nSubtitleTimingDeltaPatchSnapshot>, I18nSubtitleTimingDeltaPatchStoreError>
    {
        validate_i18n_subtitle_timing_delta_patch_id(patch_id)?;
        if let Some(active) = self.load_active()?
            && active.patch_id == patch_id
        {
            return Ok(Some(active));
        }
        for seq in list_history_sequences_in_dir(&self.history_dir())? {
            if let Some(doc) = self.load_history_sequence(seq)?
                && doc.patch_id == patch_id
            {
                return Ok(Some(doc));
            }
        }
        Ok(None)
    }

    pub fn list_quarantine(&self) -> Result<Vec<String>, I18nSubtitleTimingDeltaPatchStoreError> {
        let qdir = self.quarantine_dir();
        if !qdir.exists() {
            return Ok(Vec::new());
        }
        let mut names = Vec::new();
        for entry in fs::read_dir(&qdir).map_err(|err| {
            I18nSubtitleTimingDeltaPatchStoreError::io("read_quarantine_dir", &qdir, &err)
        })? {
            let entry = entry.map_err(|err| {
                I18nSubtitleTimingDeltaPatchStoreError::io("read_quarantine_entry", &qdir, &err)
            })?;
            if entry.path().is_file()
                && let Some(name) = entry.file_name().to_str()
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
    ) -> Result<I18nSubtitleTimingDeltaPatchRollbackReport, I18nSubtitleTimingDeltaPatchStoreError>
    {
        self.rollback_to_sequence_with_options(
            target_sequence,
            rollback_patch_id,
            author,
            reason,
            &I18nSubtitleTimingDeltaApprovalOptions::allow_all(),
        )
    }

    pub fn rollback_to_sequence_with_options(
        &self,
        target_sequence: u64,
        rollback_patch_id: impl Into<String>,
        author: impl Into<String>,
        reason: impl Into<String>,
        options: &I18nSubtitleTimingDeltaApprovalOptions,
    ) -> Result<I18nSubtitleTimingDeltaPatchRollbackReport, I18nSubtitleTimingDeltaPatchStoreError>
    {
        if target_sequence == 0 {
            return Err(I18nSubtitleTimingDeltaPatchStoreError::InvalidSequence {
                field: "target_sequence",
                value: target_sequence,
            });
        }
        let Some(current) = self.load_active()? else {
            return Err(I18nSubtitleTimingDeltaPatchStoreError::NotFound {
                target: String::from("active_snapshot"),
            });
        };
        let Some(historical) = self.load_history_sequence(target_sequence)? else {
            return Err(I18nSubtitleTimingDeltaPatchStoreError::NotFound {
                target: format!("history sequence {target_sequence}"),
            });
        };
        let next_sequence = current.sequence.checked_add(1).ok_or(
            I18nSubtitleTimingDeltaPatchStoreError::InvalidSequence {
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
            I18nSubtitleTimingDeltaPatchSnapshot::build(I18nSubtitleTimingDeltaPatchBuildParams {
                patch_id: rollback_patch_id.into(),
                sequence: next_sequence,
                workspace_id: historical.workspace_id,
                base_revision: historical.base_revision,
                target_revision: historical.target_revision,
                base_snapshot_blake3_hex: historical.base_snapshot_blake3_hex,
                target_snapshot_blake3_hex: historical.target_snapshot_blake3_hex,
                prev_audit_hash: Some(current.audit_hash.clone()),
                author: author.into(),
                reason: reason.into(),
                protected_scene_ids: historical.protected_scene_ids,
                locked_locales: historical.locked_locales,
                default_locale_delta: historical.default_locale_delta,
                line_deltas: historical.line_deltas,
                protected_scene_deltas: historical.protected_scene_deltas,
                locked_locale_deltas: historical.locked_locale_deltas,
                approval_notes: notes,
            })?;

        self.save_snapshot_with_options(&restored, options)?;
        Ok(I18nSubtitleTimingDeltaPatchRollbackReport {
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
    ) -> Result<I18nSubtitleTimingDeltaPatchRollbackReport, I18nSubtitleTimingDeltaPatchStoreError>
    {
        self.rollback_to_patch_id_with_options(
            target_patch_id,
            rollback_patch_id,
            author,
            reason,
            &I18nSubtitleTimingDeltaApprovalOptions::allow_all(),
        )
    }

    pub fn rollback_to_patch_id_with_options(
        &self,
        target_patch_id: &str,
        rollback_patch_id: impl Into<String>,
        author: impl Into<String>,
        reason: impl Into<String>,
        options: &I18nSubtitleTimingDeltaApprovalOptions,
    ) -> Result<I18nSubtitleTimingDeltaPatchRollbackReport, I18nSubtitleTimingDeltaPatchStoreError>
    {
        validate_i18n_subtitle_timing_delta_patch_id(target_patch_id)?;
        for seq in list_history_sequences_in_dir(&self.history_dir())? {
            if let Some(hist) = self.load_history_sequence(seq)?
                && hist.patch_id == target_patch_id
            {
                return self.rollback_to_sequence_with_options(
                    seq,
                    rollback_patch_id,
                    author,
                    reason,
                    options,
                );
            }
        }
        Err(I18nSubtitleTimingDeltaPatchStoreError::NotFound {
            target: format!("history patch_id {target_patch_id:?}"),
        })
    }

    pub fn diff_sequences(
        &self,
        from_sequence: u64,
        to_sequence: u64,
    ) -> Result<I18nSubtitleTimingDeltaPatchDiff, I18nSubtitleTimingDeltaPatchStoreError> {
        let from_doc = self.load_sequence_any(from_sequence)?.ok_or_else(|| {
            I18nSubtitleTimingDeltaPatchStoreError::NotFound {
                target: format!("sequence {from_sequence}"),
            }
        })?;
        let to_doc = self.load_sequence_any(to_sequence)?.ok_or_else(|| {
            I18nSubtitleTimingDeltaPatchStoreError::NotFound {
                target: format!("sequence {to_sequence}"),
            }
        })?;
        diff_i18n_subtitle_timing_delta_patch_snapshots(&from_doc, &to_doc)
    }

    pub fn apply_active_to_baseline(
        &self,
        base: &I18nSubtitleTimingBaselineSnapshot,
    ) -> Result<I18nSubtitleTimingBaselineSnapshot, I18nSubtitleTimingDeltaPatchStoreError> {
        self.apply_active_to_baseline_with_options(
            base,
            &I18nSubtitleTimingDeltaApprovalOptions::default(),
        )
    }

    pub fn apply_active_to_baseline_with_options(
        &self,
        base: &I18nSubtitleTimingBaselineSnapshot,
        options: &I18nSubtitleTimingDeltaApprovalOptions,
    ) -> Result<I18nSubtitleTimingBaselineSnapshot, I18nSubtitleTimingDeltaPatchStoreError> {
        let Some(active) = self.load_active()? else {
            return Err(I18nSubtitleTimingDeltaPatchStoreError::NotFound {
                target: String::from("active_snapshot"),
            });
        };
        active.apply_to_baseline(base, options)
    }

    /// 全量历史审计链重放与篡改检测（校验历史环与 active 的双层 BLAKE3 摘要及
    /// `prev_audit_hash -> audit_hash` 连续性）。
    pub fn verify_audit_chain(
        &self,
    ) -> Result<I18nSubtitleTimingAuditChainReport, I18nSubtitleTimingDeltaPatchStoreError> {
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
                    return Err(I18nSubtitleTimingDeltaPatchStoreError::AuditChainBroken {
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

        Ok(I18nSubtitleTimingAuditChainReport {
            verified_sequences,
            verified_patch_ids,
            head_audit_hash: prev_hash,
        })
    }

    pub fn replay_history_onto_baseline(
        &self,
        initial_base: &I18nSubtitleTimingBaselineSnapshot,
        up_to_sequence: Option<u64>,
        options: &I18nSubtitleTimingDeltaApprovalOptions,
    ) -> Result<I18nSubtitleTimingDeltaPatchReplayReport, I18nSubtitleTimingDeltaPatchStoreError>
    {
        initial_base.validate()?;
        if let Some(limit) = up_to_sequence
            && limit == 0
        {
            return Err(I18nSubtitleTimingDeltaPatchStoreError::InvalidSequence {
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
            return Err(I18nSubtitleTimingDeltaPatchStoreError::NotFound {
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
                    return Err(I18nSubtitleTimingDeltaPatchStoreError::AuditChainBroken {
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
        Ok(I18nSubtitleTimingDeltaPatchReplayReport {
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
    ) -> Result<Option<I18nSubtitleTimingDeltaPatchSnapshot>, I18nSubtitleTimingDeltaPatchStoreError>
    {
        if sequence == 0 {
            return Err(I18nSubtitleTimingDeltaPatchStoreError::InvalidSequence {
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

    fn ensure_layout(&self) -> Result<(), I18nSubtitleTimingDeltaPatchStoreError> {
        fs::create_dir_all(&self.root_dir).map_err(|err| {
            I18nSubtitleTimingDeltaPatchStoreError::io("create_root_dir", &self.root_dir, &err)
        })?;
        fs::create_dir_all(self.history_dir()).map_err(|err| {
            I18nSubtitleTimingDeltaPatchStoreError::io(
                "create_history_dir",
                &self.history_dir(),
                &err,
            )
        })?;
        fs::create_dir_all(self.quarantine_dir()).map_err(|err| {
            I18nSubtitleTimingDeltaPatchStoreError::io(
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
        bytes: usize,
    ) -> Result<(), I18nSubtitleTimingDeltaPatchStoreError> {
        if bytes > self.config.max_payload_bytes {
            return Err(I18nSubtitleTimingDeltaPatchStoreError::LimitExceeded {
                field,
                actual: bytes,
                max_allowed: self.config.max_payload_bytes,
            });
        }
        Ok(())
    }

    fn prune_history(&self) -> Result<Vec<u64>, I18nSubtitleTimingDeltaPatchStoreError> {
        let sequences = list_history_sequences_in_dir(&self.history_dir())?;
        if sequences.len() <= self.config.max_history {
            return Ok(Vec::new());
        }
        let excess = sequences.len() - self.config.max_history;
        let mut pruned = Vec::with_capacity(excess);
        for &seq in sequences.iter().take(excess) {
            let path = self.history_path(seq)?;
            if path.exists() {
                fs::remove_file(&path).map_err(|err| {
                    I18nSubtitleTimingDeltaPatchStoreError::io("prune_history_entry", &path, &err)
                })?;
                pruned.push(seq);
            }
        }
        Ok(pruned)
    }

    fn quarantine_corrupt_file(
        &self,
        corrupt_path: &Path,
        reason: &str,
    ) -> Result<I18nSubtitleTimingDeltaPatchQuarantineRecord, I18nSubtitleTimingDeltaPatchStoreError>
    {
        let raw_bytes = fs::read(corrupt_path).map_err(|err| {
            I18nSubtitleTimingDeltaPatchStoreError::io("read_corrupt_file", corrupt_path, &err)
        })?;
        let digest = blake3::hash(&raw_bytes);
        let short_hex = &encode_hex(digest.as_bytes())[..16];
        let base_name = corrupt_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("unknown");
        let existing_count = self.list_quarantine()?.len();
        let qdir = self.quarantine_dir();
        let mut dest = qdir.join(format!(
            "q_{existing_count:06}_{short_hex}_{base_name}{I18N_SUBTITLE_TIMING_DELTA_PATCH_QUARANTINE_SUFFIX}"
        ));
        let mut suffix_idx = 0_u32;
        while dest.exists() {
            suffix_idx = suffix_idx.saturating_add(1);
            dest = qdir.join(format!(
                "q_{existing_count:06}_{suffix_idx:04}_{short_hex}_{base_name}{I18N_SUBTITLE_TIMING_DELTA_PATCH_QUARANTINE_SUFFIX}"
            ));
        }

        atomic_write_new_file(&dest, &raw_bytes)?;
        fs::remove_file(corrupt_path).map_err(|err| {
            I18nSubtitleTimingDeltaPatchStoreError::io(
                "remove_quarantined_source",
                corrupt_path,
                &err,
            )
        })?;
        Ok(I18nSubtitleTimingDeltaPatchQuarantineRecord {
            original_path: corrupt_path.display().to_string(),
            quarantined_path: dest.display().to_string(),
            reason: reason.to_owned(),
        })
    }

    fn prune_quarantine(&self) -> Result<Vec<String>, I18nSubtitleTimingDeltaPatchStoreError> {
        let names = self.list_quarantine()?;
        if names.len() <= self.config.max_quarantine {
            return Ok(Vec::new());
        }
        let excess = names.len() - self.config.max_quarantine;
        let qdir = self.quarantine_dir();
        let mut pruned = Vec::with_capacity(excess);
        for name in names.into_iter().take(excess) {
            let path = qdir.join(&name);
            if path.exists() {
                fs::remove_file(&path).map_err(|err| {
                    I18nSubtitleTimingDeltaPatchStoreError::io("prune_quarantine_file", &path, &err)
                })?;
                pruned.push(name);
            }
        }
        Ok(pruned)
    }
}

// ============================================================================
// Free Functions: Apply, Diff, Codecs & Validators
// ============================================================================

pub fn apply_i18n_subtitle_timing_delta_patch_to_baseline(
    base: &I18nSubtitleTimingBaselineSnapshot,
    patch: &I18nSubtitleTimingDeltaPatchSnapshot,
) -> Result<I18nSubtitleTimingBaselineSnapshot, I18nSubtitleTimingDeltaPatchStoreError> {
    patch.apply_to_baseline(base, &I18nSubtitleTimingDeltaApprovalOptions::default())
}

pub fn apply_i18n_subtitle_timing_delta_patch_to_baseline_with_options(
    base: &I18nSubtitleTimingBaselineSnapshot,
    patch: &I18nSubtitleTimingDeltaPatchSnapshot,
    options: &I18nSubtitleTimingDeltaApprovalOptions,
) -> Result<I18nSubtitleTimingBaselineSnapshot, I18nSubtitleTimingDeltaPatchStoreError> {
    patch.apply_to_baseline(base, options)
}

pub fn diff_i18n_subtitle_timing_delta_patch_snapshots(
    from: &I18nSubtitleTimingDeltaPatchSnapshot,
    to: &I18nSubtitleTimingDeltaPatchSnapshot,
) -> Result<I18nSubtitleTimingDeltaPatchDiff, I18nSubtitleTimingDeltaPatchStoreError> {
    from.validate()?;
    to.validate()?;

    let mut entries = Vec::new();

    if from.default_locale_delta != to.default_locale_delta {
        let kind = match (&from.default_locale_delta, &to.default_locale_delta) {
            (None, Some(_)) => I18nSubtitleTimingDeltaPatchDiffKind::Added,
            (Some(_), None) => I18nSubtitleTimingDeltaPatchDiffKind::Removed,
            _ => I18nSubtitleTimingDeltaPatchDiffKind::Modified,
        };
        entries.push(I18nSubtitleTimingDeltaPatchDiffEntry {
            scope: String::from("default_locale"),
            key: String::from("default_locale"),
            kind,
            from_summary: from
                .default_locale_delta
                .as_ref()
                .map(|d| format!("{} -> {}", d.before, d.after)),
            to_summary: to
                .default_locale_delta
                .as_ref()
                .map(|d| format!("{} -> {}", d.before, d.after)),
        });
    }

    let mut all_lines = BTreeSet::new();
    all_lines.extend(from.line_deltas.keys().cloned());
    all_lines.extend(to.line_deltas.keys().cloned());
    for line_key in all_lines {
        match (
            from.line_deltas.get(&line_key),
            to.line_deltas.get(&line_key),
        ) {
            (None, Some(td)) => entries.push(I18nSubtitleTimingDeltaPatchDiffEntry {
                scope: String::from("line"),
                key: line_key,
                kind: I18nSubtitleTimingDeltaPatchDiffKind::Added,
                from_summary: None,
                to_summary: Some(summarize_line_delta(td)),
            }),
            (Some(fd), None) => entries.push(I18nSubtitleTimingDeltaPatchDiffEntry {
                scope: String::from("line"),
                key: line_key,
                kind: I18nSubtitleTimingDeltaPatchDiffKind::Removed,
                from_summary: Some(summarize_line_delta(fd)),
                to_summary: None,
            }),
            (Some(fd), Some(td)) if fd != td => {
                entries.push(I18nSubtitleTimingDeltaPatchDiffEntry {
                    scope: String::from("line"),
                    key: line_key,
                    kind: I18nSubtitleTimingDeltaPatchDiffKind::Modified,
                    from_summary: Some(summarize_line_delta(fd)),
                    to_summary: Some(summarize_line_delta(td)),
                });
            }
            _ => {}
        }
    }

    let mut all_scenes = BTreeSet::new();
    all_scenes.extend(from.protected_scene_deltas.keys().cloned());
    all_scenes.extend(to.protected_scene_deltas.keys().cloned());
    for scene_id in all_scenes {
        match (
            from.protected_scene_deltas.get(&scene_id),
            to.protected_scene_deltas.get(&scene_id),
        ) {
            (None, Some(td)) => entries.push(I18nSubtitleTimingDeltaPatchDiffEntry {
                scope: String::from("protected_scene"),
                key: scene_id,
                kind: I18nSubtitleTimingDeltaPatchDiffKind::Added,
                from_summary: None,
                to_summary: Some(td.kind.as_str().to_owned()),
            }),
            (Some(fd), None) => entries.push(I18nSubtitleTimingDeltaPatchDiffEntry {
                scope: String::from("protected_scene"),
                key: scene_id,
                kind: I18nSubtitleTimingDeltaPatchDiffKind::Removed,
                from_summary: Some(fd.kind.as_str().to_owned()),
                to_summary: None,
            }),
            (Some(fd), Some(td)) if fd != td => {
                entries.push(I18nSubtitleTimingDeltaPatchDiffEntry {
                    scope: String::from("protected_scene"),
                    key: scene_id,
                    kind: I18nSubtitleTimingDeltaPatchDiffKind::Modified,
                    from_summary: Some(fd.kind.as_str().to_owned()),
                    to_summary: Some(td.kind.as_str().to_owned()),
                });
            }
            _ => {}
        }
    }

    let mut all_locales = BTreeSet::new();
    all_locales.extend(from.locked_locale_deltas.keys().cloned());
    all_locales.extend(to.locked_locale_deltas.keys().cloned());
    for locale_tag in all_locales {
        match (
            from.locked_locale_deltas.get(&locale_tag),
            to.locked_locale_deltas.get(&locale_tag),
        ) {
            (None, Some(td)) => entries.push(I18nSubtitleTimingDeltaPatchDiffEntry {
                scope: String::from("locked_locale"),
                key: locale_tag,
                kind: I18nSubtitleTimingDeltaPatchDiffKind::Added,
                from_summary: None,
                to_summary: Some(td.kind.as_str().to_owned()),
            }),
            (Some(fd), None) => entries.push(I18nSubtitleTimingDeltaPatchDiffEntry {
                scope: String::from("locked_locale"),
                key: locale_tag,
                kind: I18nSubtitleTimingDeltaPatchDiffKind::Removed,
                from_summary: Some(fd.kind.as_str().to_owned()),
                to_summary: None,
            }),
            (Some(fd), Some(td)) if fd != td => {
                entries.push(I18nSubtitleTimingDeltaPatchDiffEntry {
                    scope: String::from("locked_locale"),
                    key: locale_tag,
                    kind: I18nSubtitleTimingDeltaPatchDiffKind::Modified,
                    from_summary: Some(fd.kind.as_str().to_owned()),
                    to_summary: Some(td.kind.as_str().to_owned()),
                });
            }
            _ => {}
        }
    }

    entries.sort();

    #[derive(Serialize)]
    struct DiffDigestView<'a> {
        from_sequence: u64,
        to_sequence: u64,
        from_patch_id: &'a str,
        to_patch_id: &'a str,
        entries: &'a [I18nSubtitleTimingDeltaPatchDiffEntry],
    }

    let view = DiffDigestView {
        from_sequence: from.sequence,
        to_sequence: to.sequence,
        from_patch_id: &from.patch_id,
        to_patch_id: &to.patch_id,
        entries: &entries,
    };
    let encoded = ron::ser::to_string_pretty(&view, canonical_pretty_config()).map_err(|err| {
        I18nSubtitleTimingDeltaPatchStoreError::RonCodec {
            context: String::from("diff_i18n_subtitle_timing_delta_patch_snapshots"),
            message: err.to_string(),
        }
    })?;
    let diff_digest = compute_domain_digest(
        I18N_SUBTITLE_TIMING_DELTA_PATCH_DIFF_DIGEST_DOMAIN,
        encoded.as_bytes(),
    );

    Ok(I18nSubtitleTimingDeltaPatchDiff {
        from_sequence: from.sequence,
        to_sequence: to.sequence,
        from_patch_id: from.patch_id.clone(),
        to_patch_id: to.patch_id.clone(),
        entries,
        diff_blake3_hex: encode_hex(&diff_digest),
    })
}

pub fn to_canonical_i18n_subtitle_timing_delta_patch_ron(
    snapshot: &I18nSubtitleTimingDeltaPatchSnapshot,
) -> Result<String, I18nSubtitleTimingDeltaPatchStoreError> {
    let mut out = String::new();
    to_canonical_i18n_subtitle_timing_delta_patch_ron_into(snapshot, &mut out)?;
    Ok(out)
}

pub fn to_canonical_i18n_subtitle_timing_delta_patch_ron_into(
    snapshot: &I18nSubtitleTimingDeltaPatchSnapshot,
    out: &mut String,
) -> Result<(), I18nSubtitleTimingDeltaPatchStoreError> {
    snapshot.validate()?;
    let encoded =
        ron::ser::to_string_pretty(snapshot, canonical_pretty_config()).map_err(|err| {
            I18nSubtitleTimingDeltaPatchStoreError::RonCodec {
                context: String::from("to_canonical_i18n_subtitle_timing_delta_patch_ron_into"),
                message: err.to_string(),
            }
        })?;
    out.clear();
    out.reserve(encoded.len() + 1);
    for ch in encoded.chars() {
        if ch != '\r' {
            out.push(ch);
        }
    }
    if !out.ends_with('\n') {
        out.push('\n');
    }
    Ok(())
}

pub fn parse_i18n_subtitle_timing_delta_patch_ron_str(
    input: &str,
    context: &str,
) -> Result<I18nSubtitleTimingDeltaPatchSnapshot, I18nSubtitleTimingDeltaPatchStoreError> {
    if input.len() > I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(I18nSubtitleTimingDeltaPatchStoreError::LimitExceeded {
            field: "ron_payload_bytes",
            actual: input.len(),
            max_allowed: I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        });
    }
    validate_ron_text_safety(input, context, DEFAULT_MAX_NESTING_DEPTH).map_err(
        |err| match err {
            PersistError::NestingDepthExceeded { depth, max_depth } => {
                I18nSubtitleTimingDeltaPatchStoreError::NestingDepthExceeded { depth, max_depth }
            }
            other => I18nSubtitleTimingDeltaPatchStoreError::RonCodec {
                context: context.to_owned(),
                message: other.to_string(),
            },
        },
    )?;
    let snapshot: I18nSubtitleTimingDeltaPatchSnapshot =
        ron::from_str(input).map_err(|err| I18nSubtitleTimingDeltaPatchStoreError::RonCodec {
            context: context.to_owned(),
            message: err.to_string(),
        })?;
    snapshot.validate()?;
    Ok(snapshot)
}

pub fn parse_i18n_subtitle_timing_delta_patch_ron_bytes(
    bytes: &[u8],
    context: &str,
) -> Result<I18nSubtitleTimingDeltaPatchSnapshot, I18nSubtitleTimingDeltaPatchStoreError> {
    if bytes.len() > I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(I18nSubtitleTimingDeltaPatchStoreError::LimitExceeded {
            field: "ron_payload_bytes",
            actual: bytes.len(),
            max_allowed: I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        });
    }
    let text = std::str::from_utf8(bytes).map_err(|err| {
        I18nSubtitleTimingDeltaPatchStoreError::InvalidUtf8 {
            context: context.to_owned(),
            valid_up_to: err.valid_up_to(),
            message: err.to_string(),
        }
    })?;
    parse_i18n_subtitle_timing_delta_patch_ron_str(text, context)
}

pub fn to_canonical_i18n_subtitle_timing_delta_patch_json(
    snapshot: &I18nSubtitleTimingDeltaPatchSnapshot,
) -> Result<String, I18nSubtitleTimingDeltaPatchStoreError> {
    let mut out = String::new();
    to_canonical_i18n_subtitle_timing_delta_patch_json_into(snapshot, &mut out)?;
    Ok(out)
}

pub fn to_canonical_i18n_subtitle_timing_delta_patch_json_into(
    snapshot: &I18nSubtitleTimingDeltaPatchSnapshot,
    out: &mut String,
) -> Result<(), I18nSubtitleTimingDeltaPatchStoreError> {
    snapshot.validate()?;
    out.clear();
    write_snapshot_json(out, snapshot);
    if !out.ends_with('\n') {
        out.push('\n');
    }
    if out.len() > I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(I18nSubtitleTimingDeltaPatchStoreError::LimitExceeded {
            field: "json_payload_bytes",
            actual: out.len(),
            max_allowed: I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        });
    }
    Ok(())
}

pub fn parse_i18n_subtitle_timing_delta_patch_json_str(
    input: &str,
    context: &str,
) -> Result<I18nSubtitleTimingDeltaPatchSnapshot, I18nSubtitleTimingDeltaPatchStoreError> {
    if input.len() > I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(I18nSubtitleTimingDeltaPatchStoreError::LimitExceeded {
            field: "json_payload_bytes",
            actual: input.len(),
            max_allowed: I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        });
    }
    let mut parser = StrictJsonParser::new(input, context);
    let root = parser.parse_root()?;
    let snapshot = parse_snapshot_from_json(&root, context)?;
    snapshot.validate()?;
    Ok(snapshot)
}

pub fn parse_i18n_subtitle_timing_delta_patch_json_bytes(
    bytes: &[u8],
    context: &str,
) -> Result<I18nSubtitleTimingDeltaPatchSnapshot, I18nSubtitleTimingDeltaPatchStoreError> {
    if bytes.len() > I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(I18nSubtitleTimingDeltaPatchStoreError::LimitExceeded {
            field: "json_payload_bytes",
            actual: bytes.len(),
            max_allowed: I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        });
    }
    let text = std::str::from_utf8(bytes).map_err(|err| {
        I18nSubtitleTimingDeltaPatchStoreError::InvalidUtf8 {
            context: context.to_owned(),
            valid_up_to: err.valid_up_to(),
            message: err.to_string(),
        }
    })?;
    parse_i18n_subtitle_timing_delta_patch_json_str(text, context)
}

// ============================================================================
// Public Validators
// ============================================================================

pub fn validate_i18n_subtitle_timing_delta_patch_id(
    patch_id: &str,
) -> Result<(), I18nSubtitleTimingDeltaPatchStoreError> {
    if patch_id.len() < I18N_SUBTITLE_TIMING_DELTA_PATCH_MIN_ID_LEN
        || patch_id.len() > I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_ID_LEN
    {
        return Err(I18nSubtitleTimingDeltaPatchStoreError::InvalidField {
            field: "patch_id",
            reason: format!(
                "length must be in {I18N_SUBTITLE_TIMING_DELTA_PATCH_MIN_ID_LEN}..={I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_ID_LEN}"
            ),
        });
    }
    validate_ascii_identifier(
        "patch_id",
        patch_id,
        I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_ID_LEN,
    )
}

pub fn validate_i18n_subtitle_timing_locale_tag(
    locale_tag: &str,
) -> Result<(), I18nSubtitleTimingDeltaPatchStoreError> {
    if locale_tag.is_empty() || locale_tag.len() > I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_LOCALE_LEN {
        return Err(I18nSubtitleTimingDeltaPatchStoreError::InvalidField {
            field: "locale_tag",
            reason: format!(
                "length must be in 1..={I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_LOCALE_LEN}"
            ),
        });
    }
    let canonical = validate_bcp47_locale(locale_tag, "locale_tag").map_err(|err| {
        I18nSubtitleTimingDeltaPatchStoreError::InvalidField {
            field: "locale_tag",
            reason: err.to_string(),
        }
    })?;
    if canonical != locale_tag {
        return Err(I18nSubtitleTimingDeltaPatchStoreError::InvalidField {
            field: "locale_tag",
            reason: format!("expected canonical BCP-47 tag {canonical:?}, got {locale_tag:?}"),
        });
    }
    Ok(())
}

pub fn validate_i18n_subtitle_timing_line_key(
    line_key: &str,
) -> Result<(), I18nSubtitleTimingDeltaPatchStoreError> {
    validate_ascii_identifier(
        "line_key",
        line_key,
        I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_LINE_KEY_LEN,
    )
}

pub fn validate_i18n_subtitle_timing_scene_id(
    scene_id: &str,
) -> Result<(), I18nSubtitleTimingDeltaPatchStoreError> {
    validate_ascii_identifier(
        "scene_id",
        scene_id,
        I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_SCENE_ID_LEN,
    )
}

pub fn validate_i18n_subtitle_timing_approval_token(
    token: &str,
) -> Result<(), I18nSubtitleTimingDeltaPatchStoreError> {
    if token.len() < I18N_SUBTITLE_TIMING_DELTA_PATCH_MIN_APPROVAL_TOKEN_LEN
        || token.len() > I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_APPROVAL_TOKEN_LEN
    {
        return Err(I18nSubtitleTimingDeltaPatchStoreError::InvalidField {
            field: "approval_token",
            reason: format!(
                "length must be in {I18N_SUBTITLE_TIMING_DELTA_PATCH_MIN_APPROVAL_TOKEN_LEN}..={I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_APPROVAL_TOKEN_LEN}"
            ),
        });
    }
    if !token
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':' | b'.'))
    {
        return Err(I18nSubtitleTimingDeltaPatchStoreError::InvalidField {
            field: "approval_token",
            reason: String::from("must contain only ASCII [A-Za-z0-9-_:.]"),
        });
    }
    Ok(())
}

// ============================================================================
// Internal Helpers: Stats, Preflight Audit, Validation & Digests
// ============================================================================

fn compute_domain_digest(domain: &[u8], payload: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(payload);
    *hasher.finalize().as_bytes()
}

fn compute_stats(
    default_locale_delta: Option<&I18nSubtitleDefaultLocaleDelta>,
    line_deltas: &BTreeMap<String, I18nSubtitleTimingLineDelta>,
    protected_scene_deltas: &BTreeMap<String, I18nSubtitleProtectedSceneDelta>,
    locked_locale_deltas: &BTreeMap<String, I18nSubtitleLockedLocaleDelta>,
) -> I18nSubtitleTimingDeltaPatchStats {
    let mut stats = I18nSubtitleTimingDeltaPatchStats {
        default_locale_changed: default_locale_delta.is_some(),
        ..I18nSubtitleTimingDeltaPatchStats::default()
    };

    for delta in line_deltas.values() {
        match delta.kind {
            I18nSubtitleTimingDeltaOpKind::Add => {
                stats.lines_added += 1;
                if let Some(after) = &delta.after {
                    stats.tracks_upserted += after.tracks.len();
                }
            }
            I18nSubtitleTimingDeltaOpKind::Update => {
                stats.lines_updated += 1;
                if let (Some(before), Some(after)) = (&delta.before, &delta.after) {
                    for (loc, track) in &after.tracks {
                        if before.tracks.get(loc) != Some(track) {
                            stats.tracks_upserted += 1;
                        }
                    }
                    for loc in before.tracks.keys() {
                        if !after.tracks.contains_key(loc) {
                            stats.tracks_removed += 1;
                        }
                    }
                }
            }
            I18nSubtitleTimingDeltaOpKind::Remove => {
                stats.lines_removed += 1;
                if let Some(before) = &delta.before {
                    stats.tracks_removed += before.tracks.len();
                }
            }
        }
    }

    for delta in protected_scene_deltas.values() {
        match delta.kind {
            I18nSubtitleTimingProtectedOpKind::Add => stats.protected_scenes_added += 1,
            I18nSubtitleTimingProtectedOpKind::Remove => stats.protected_scenes_removed += 1,
        }
    }

    for delta in locked_locale_deltas.values() {
        match delta.kind {
            I18nSubtitleTimingProtectedOpKind::Add => stats.locked_locales_added += 1,
            I18nSubtitleTimingProtectedOpKind::Remove => stats.locked_locales_removed += 1,
        }
    }

    stats.total_changes = usize::from(stats.default_locale_changed)
        + stats.lines_added
        + stats.lines_updated
        + stats.lines_removed
        + stats.protected_scenes_added
        + stats.protected_scenes_removed
        + stats.locked_locales_added
        + stats.locked_locales_removed;
    stats
}

fn compute_preflight_audit(
    protected_scene_ids: &BTreeSet<String>,
    locked_locales: &BTreeSet<String>,
    line_deltas: &BTreeMap<String, I18nSubtitleTimingLineDelta>,
    protected_scene_deltas: &BTreeMap<String, I18nSubtitleProtectedSceneDelta>,
    locked_locale_deltas: &BTreeMap<String, I18nSubtitleLockedLocaleDelta>,
) -> I18nSubtitleTimingDeltaPreflightAudit {
    let mut findings = Vec::new();
    let mut has_blocked = false;

    for (scene_id, delta) in protected_scene_deltas {
        if delta.kind == I18nSubtitleTimingProtectedOpKind::Remove {
            has_blocked = true;
            findings.push(I18nSubtitleTimingDeltaAuditFinding {
                code: String::from("PROTECTED_SCENE_SET_REMOVAL"),
                severity: I18nSubtitleTimingDeltaAuditSeverity::Blocked,
                target: scene_id.clone(),
                message: format!("removes protected scene {scene_id:?} (requires approval_token)"),
            });
        }
    }

    for (locale_tag, delta) in locked_locale_deltas {
        if delta.kind == I18nSubtitleTimingProtectedOpKind::Remove {
            has_blocked = true;
            findings.push(I18nSubtitleTimingDeltaAuditFinding {
                code: String::from("LOCKED_LOCALE_SET_REMOVAL"),
                severity: I18nSubtitleTimingDeltaAuditSeverity::Blocked,
                target: locale_tag.clone(),
                message: format!("unlocks locked locale {locale_tag:?} (requires approval_token)"),
            });
        }
    }

    for (line_key, delta) in line_deltas {
        let mut scene_flagged = false;
        if let Some(before) = &delta.before
            && protected_scene_ids.contains(&before.scene_id)
        {
            has_blocked = true;
            scene_flagged = true;
            findings.push(I18nSubtitleTimingDeltaAuditFinding {
                code: String::from("PROTECTED_SCENE_MUTATION"),
                severity: I18nSubtitleTimingDeltaAuditSeverity::Blocked,
                target: format!("{}/{}", before.scene_id, line_key),
                message: format!(
                    "{} touches line {line_key:?} in protected scene {:?}",
                    delta.kind.as_str(),
                    before.scene_id
                ),
            });
        }
        if !scene_flagged
            && let Some(after) = &delta.after
            && protected_scene_ids.contains(&after.scene_id)
        {
            has_blocked = true;
            findings.push(I18nSubtitleTimingDeltaAuditFinding {
                code: String::from("PROTECTED_SCENE_MUTATION"),
                severity: I18nSubtitleTimingDeltaAuditSeverity::Blocked,
                target: format!("{}/{}", after.scene_id, line_key),
                message: format!(
                    "{} targets line {line_key:?} in protected scene {:?}",
                    delta.kind.as_str(),
                    after.scene_id
                ),
            });
        }

        let mut touched_locked = BTreeSet::new();
        match delta.kind {
            I18nSubtitleTimingDeltaOpKind::Add => {
                if let Some(after) = &delta.after {
                    for loc in after.tracks.keys() {
                        if locked_locales.contains(loc) {
                            touched_locked.insert(loc.clone());
                        }
                    }
                }
            }
            I18nSubtitleTimingDeltaOpKind::Remove => {
                if let Some(before) = &delta.before {
                    for loc in before.tracks.keys() {
                        if locked_locales.contains(loc) {
                            touched_locked.insert(loc.clone());
                        }
                    }
                }
            }
            I18nSubtitleTimingDeltaOpKind::Update => {
                if let (Some(before), Some(after)) = (&delta.before, &delta.after) {
                    let mut all_locs = BTreeSet::new();
                    all_locs.extend(before.tracks.keys().cloned());
                    all_locs.extend(after.tracks.keys().cloned());
                    for loc in all_locs {
                        if locked_locales.contains(&loc)
                            && before.tracks.get(&loc) != after.tracks.get(&loc)
                        {
                            touched_locked.insert(loc);
                        }
                    }
                }
            }
        }
        for loc in touched_locked {
            has_blocked = true;
            findings.push(I18nSubtitleTimingDeltaAuditFinding {
                code: String::from("LOCKED_LOCALE_MUTATION"),
                severity: I18nSubtitleTimingDeltaAuditSeverity::Blocked,
                target: format!("{line_key}@{loc}"),
                message: format!(
                    "{} modifies locked locale {loc:?} on line {line_key:?}",
                    delta.kind.as_str()
                ),
            });
        }
    }

    findings.sort();
    let verdict = if has_blocked {
        I18nSubtitleTimingDeltaPreflightVerdict::Blocked
    } else if findings
        .iter()
        .any(|f| f.severity == I18nSubtitleTimingDeltaAuditSeverity::Warning)
    {
        I18nSubtitleTimingDeltaPreflightVerdict::Warning
    } else {
        I18nSubtitleTimingDeltaPreflightVerdict::Approved
    };

    I18nSubtitleTimingDeltaPreflightAudit { verdict, findings }
}

fn summary_from_snapshot(
    doc: &I18nSubtitleTimingDeltaPatchSnapshot,
) -> I18nSubtitleTimingDeltaPatchSummary {
    I18nSubtitleTimingDeltaPatchSummary {
        patch_id: doc.patch_id.clone(),
        sequence: doc.sequence,
        workspace_id: doc.workspace_id.clone(),
        base_revision: doc.base_revision,
        target_revision: doc.target_revision,
        total_changes: doc.stats.total_changes,
        verdict: doc.preflight_audit.verdict,
        content_blake3_hex: doc.content_blake3_hex.clone(),
        audit_hash: doc.audit_hash.clone(),
    }
}

fn summarize_line_delta(delta: &I18nSubtitleTimingLineDelta) -> String {
    let before_tracks = delta.before.as_ref().map_or(0, |l| l.tracks.len());
    let after_tracks = delta.after.as_ref().map_or(0, |l| l.tracks.len());
    format!(
        "{}(tracks:{}->{})",
        delta.kind.as_str(),
        before_tracks,
        after_tracks
    )
}

fn validate_workspace_id(value: &str) -> Result<(), I18nSubtitleTimingDeltaPatchStoreError> {
    validate_ascii_identifier(
        "workspace_id",
        value,
        I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_WORKSPACE_ID_LEN,
    )
}

fn validate_ascii_identifier(
    field: &'static str,
    value: &str,
    max_len: usize,
) -> Result<(), I18nSubtitleTimingDeltaPatchStoreError> {
    if value.is_empty() || value.len() > max_len {
        return Err(I18nSubtitleTimingDeltaPatchStoreError::InvalidField {
            field,
            reason: format!("length must be in 1..={max_len}"),
        });
    }
    if value.starts_with('/') || value.ends_with('/') || value.contains("..") {
        return Err(I18nSubtitleTimingDeltaPatchStoreError::InvalidField {
            field,
            reason: String::from("must not contain leading/trailing '/' or '..'"),
        });
    }
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/' | b':'))
    {
        return Err(I18nSubtitleTimingDeltaPatchStoreError::InvalidField {
            field,
            reason: String::from("must contain only ASCII alphanumeric or '_', '-', '.', '/', ':'"),
        });
    }
    Ok(())
}

fn validate_required_text(
    field: &'static str,
    value: &str,
    max_len: usize,
) -> Result<(), I18nSubtitleTimingDeltaPatchStoreError> {
    let trimmed = value.trim();
    if trimmed.is_empty() || value.len() > max_len {
        return Err(I18nSubtitleTimingDeltaPatchStoreError::InvalidField {
            field,
            reason: format!("must be non-empty and <= {max_len} bytes"),
        });
    }
    if value.bytes().any(|b| b < 0x20 && b != b'\t') {
        return Err(I18nSubtitleTimingDeltaPatchStoreError::InvalidField {
            field,
            reason: String::from("must not contain ASCII control characters"),
        });
    }
    Ok(())
}

fn validate_digest_hex(
    field: &'static str,
    value: &str,
) -> Result<(), I18nSubtitleTimingDeltaPatchStoreError> {
    if value.len() != DIGEST_HEX_LEN
        || !value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(I18nSubtitleTimingDeltaPatchStoreError::InvalidDigestHex {
            field,
            value: value.to_owned(),
        });
    }
    Ok(())
}

fn validate_metadata_map(
    field: &'static str,
    map: &BTreeMap<String, String>,
) -> Result<(), I18nSubtitleTimingDeltaPatchStoreError> {
    if map.len() > MAX_KV_COUNT {
        return Err(I18nSubtitleTimingDeltaPatchStoreError::LimitExceeded {
            field,
            actual: map.len(),
            max_allowed: MAX_KV_COUNT,
        });
    }
    for (k, v) in map {
        validate_required_text(field, k, MAX_KV_KEY_LEN)?;
        validate_required_text(field, v, MAX_KV_VALUE_LEN)?;
    }
    Ok(())
}

// ============================================================================
// Atomic File I/O, Windows-Safe Sync & Directory Helpers
// ============================================================================

fn backup_path_for(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(I18N_SUBTITLE_TIMING_DELTA_PATCH_BACKUP_SUFFIX);
    PathBuf::from(os)
}

/// Windows 兼容的文件刷盘辅助函数：始终以 `read(true).write(true)` 打开后再 `sync_all()`，
/// 避免 Windows 上只读句柄 `sync_all()` 触发 `os error 5 Access is denied`。
fn sync_file_path(path: &Path) -> Result<(), I18nSubtitleTimingDeltaPatchStoreError> {
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map_err(|err| I18nSubtitleTimingDeltaPatchStoreError::io("open_for_sync", path, &err))?;
    file.sync_all()
        .map_err(|err| I18nSubtitleTimingDeltaPatchStoreError::io("sync_file_path", path, &err))
}

fn create_temp_file_with_bytes(
    parent: &Path,
    bytes: &[u8],
) -> Result<NamedTempFile, I18nSubtitleTimingDeltaPatchStoreError> {
    let mut temp = Builder::new()
        .prefix(".i18n_subtitle_timing_delta_")
        .suffix(I18N_SUBTITLE_TIMING_DELTA_PATCH_TEMP_SUFFIX)
        .tempfile_in(parent)
        .map_err(|err| {
            I18nSubtitleTimingDeltaPatchStoreError::io("create_temp_file", parent, &err)
        })?;
    temp.as_file_mut().write_all(bytes).map_err(|err| {
        I18nSubtitleTimingDeltaPatchStoreError::io("write_temp_file", temp.path(), &err)
    })?;
    temp.as_file().sync_all().map_err(|err| {
        I18nSubtitleTimingDeltaPatchStoreError::io("sync_temp_file", temp.path(), &err)
    })?;
    Ok(temp)
}

fn persist_temp_file_atomic(
    mut temp: NamedTempFile,
    target: &Path,
) -> Result<(), I18nSubtitleTimingDeltaPatchStoreError> {
    for attempt in 0..ATOMIC_PERSIST_MAX_ATTEMPTS {
        match temp.persist(target) {
            Ok(_) => return Ok(()),
            Err(err) => {
                let kind = err.error.kind();
                let retryable = matches!(
                    kind,
                    std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::AlreadyExists
                );
                if retryable && attempt + 1 < ATOMIC_PERSIST_MAX_ATTEMPTS {
                    temp = err.file;
                    continue;
                }
                return Err(I18nSubtitleTimingDeltaPatchStoreError::io(
                    "persist_temp_file",
                    target,
                    &err.error,
                ));
            }
        }
    }
    Err(I18nSubtitleTimingDeltaPatchStoreError::Io {
        operation: "persist_temp_file",
        path: target.display().to_string(),
        message: String::from("exhausted atomic persist retry attempts"),
    })
}

fn atomic_write_new_file(
    target: &Path,
    bytes: &[u8],
) -> Result<(), I18nSubtitleTimingDeltaPatchStoreError> {
    let parent = target
        .parent()
        .ok_or_else(|| I18nSubtitleTimingDeltaPatchStoreError::Io {
            operation: "resolve_parent_dir",
            path: target.display().to_string(),
            message: String::from("target path has no parent directory"),
        })?;
    fs::create_dir_all(parent).map_err(|err| {
        I18nSubtitleTimingDeltaPatchStoreError::io("create_parent_dir", parent, &err)
    })?;
    let temp = create_temp_file_with_bytes(parent, bytes)?;
    persist_temp_file_atomic(temp, target)
}

fn rollback_from_backup(
    target: &Path,
    bak_path: &Path,
    previous_bytes: Option<&[u8]>,
) -> Result<(), I18nSubtitleTimingDeltaPatchStoreError> {
    if let Some(prev) = previous_bytes {
        atomic_write_new_file(target, prev)?;
        sync_file_path(target)?;
    } else if target.exists() {
        fs::remove_file(target).map_err(|err| {
            I18nSubtitleTimingDeltaPatchStoreError::io("remove_uncommitted_target", target, &err)
        })?;
    }
    if bak_path.exists() {
        fs::remove_file(bak_path).map_err(|err| {
            I18nSubtitleTimingDeltaPatchStoreError::io("remove_rollback_backup", bak_path, &err)
        })?;
    }
    Ok(())
}

fn atomic_replace_with_backup<F>(
    target: &Path,
    new_bytes: &[u8],
    operation: &'static str,
    fault: I18nSubtitleTimingDeltaPatchFaultInjection,
    verify_readback: F,
) -> Result<(), I18nSubtitleTimingDeltaPatchStoreError>
where
    F: Fn(&[u8], &Path) -> Result<(), I18nSubtitleTimingDeltaPatchStoreError>,
{
    if fault == I18nSubtitleTimingDeltaPatchFaultInjection::FailBeforeWrite {
        return Err(I18nSubtitleTimingDeltaPatchStoreError::RolledBack {
            operation,
            path: target.display().to_string(),
            reason: String::from("injected failure before temp write"),
        });
    }

    let parent = target
        .parent()
        .ok_or_else(|| I18nSubtitleTimingDeltaPatchStoreError::Io {
            operation: "resolve_parent_dir",
            path: target.display().to_string(),
            message: String::from("target path has no parent directory"),
        })?;
    fs::create_dir_all(parent).map_err(|err| {
        I18nSubtitleTimingDeltaPatchStoreError::io("create_parent_dir", parent, &err)
    })?;

    let temp = create_temp_file_with_bytes(parent, new_bytes)?;

    if fault == I18nSubtitleTimingDeltaPatchFaultInjection::FailAfterTempSync {
        drop(temp);
        return Err(I18nSubtitleTimingDeltaPatchStoreError::RolledBack {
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
            return Err(I18nSubtitleTimingDeltaPatchStoreError::io(
                "read_previous_target",
                target,
                &err,
            ));
        }
    };

    if fault == I18nSubtitleTimingDeltaPatchFaultInjection::SimulateHalfWriteCrash {
        let (_file, _kept_tmp) = temp.keep().map_err(|err| {
            I18nSubtitleTimingDeltaPatchStoreError::io("keep_simulated_tmp", parent, &err.error)
        })?;
        let half_len = (new_bytes.len() / 2).max(1).min(new_bytes.len());
        fs::write(target, &new_bytes[..half_len]).map_err(|err| {
            I18nSubtitleTimingDeltaPatchStoreError::io("write_simulated_half_write", target, &err)
        })?;
        return Err(I18nSubtitleTimingDeltaPatchStoreError::CrashSimulated {
            operation,
            path: target.display().to_string(),
            reason: String::from("simulated half-write crash with retained .bak and .tmp"),
        });
    }

    if fault == I18nSubtitleTimingDeltaPatchFaultInjection::FailDuringBackupSwap {
        drop(temp);
        rollback_from_backup(target, &bak_path, previous_bytes.as_deref())?;
        return Err(I18nSubtitleTimingDeltaPatchStoreError::RolledBack {
            operation,
            path: target.display().to_string(),
            reason: String::from("injected failure during backup swap; restored from .bak"),
        });
    }

    if let Err(persist_err) = persist_temp_file_atomic(temp, target) {
        rollback_from_backup(target, &bak_path, previous_bytes.as_deref())?;
        return Err(I18nSubtitleTimingDeltaPatchStoreError::RolledBack {
            operation,
            path: target.display().to_string(),
            reason: format!("atomic replace failed and rolled back: {persist_err}"),
        });
    }

    if fault == I18nSubtitleTimingDeltaPatchFaultInjection::FailReadbackVerify {
        rollback_from_backup(target, &bak_path, previous_bytes.as_deref())?;
        return Err(I18nSubtitleTimingDeltaPatchStoreError::RolledBack {
            operation,
            path: target.display().to_string(),
            reason: String::from("injected readback verification failure; rolled back"),
        });
    }

    let readback = fs::read(target)
        .map_err(|err| I18nSubtitleTimingDeltaPatchStoreError::io("readback_target", target, &err))
        .and_then(|bytes| verify_readback(&bytes, target));
    if let Err(verify_err) = readback {
        rollback_from_backup(target, &bak_path, previous_bytes.as_deref())?;
        return Err(I18nSubtitleTimingDeltaPatchStoreError::RolledBack {
            operation,
            path: target.display().to_string(),
            reason: format!("readback verification failed and rolled back: {verify_err}"),
        });
    }

    if bak_path.exists() {
        fs::remove_file(&bak_path).map_err(|err| {
            I18nSubtitleTimingDeltaPatchStoreError::io("remove_stale_backup", &bak_path, &err)
        })?;
    }
    Ok(())
}

fn cleanup_temp_files_in_dir(
    dir: &Path,
    removed: &mut Vec<String>,
) -> Result<(), I18nSubtitleTimingDeltaPatchStoreError> {
    if !dir.exists() {
        return Ok(());
    }
    for entry in fs::read_dir(dir).map_err(|err| {
        I18nSubtitleTimingDeltaPatchStoreError::io("read_dir_for_tmp_cleanup", dir, &err)
    })? {
        let entry = entry.map_err(|err| {
            I18nSubtitleTimingDeltaPatchStoreError::io("read_entry_for_tmp_cleanup", dir, &err)
        })?;
        let path = entry.path();
        if path.is_file()
            && let Some(name) = path.file_name().and_then(|n| n.to_str())
            && name.ends_with(I18N_SUBTITLE_TIMING_DELTA_PATCH_TEMP_SUFFIX)
        {
            fs::remove_file(&path).map_err(|err| {
                I18nSubtitleTimingDeltaPatchStoreError::io("remove_stale_tmp_file", &path, &err)
            })?;
            removed.push(path.display().to_string());
        }
    }
    Ok(())
}

fn list_history_sequences_in_dir(
    dir: &Path,
) -> Result<Vec<u64>, I18nSubtitleTimingDeltaPatchStoreError> {
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut seqs = Vec::new();
    let suffix = format!(".{I18N_SUBTITLE_TIMING_DELTA_PATCH_FILE_EXTENSION}");
    for entry in fs::read_dir(dir)
        .map_err(|err| I18nSubtitleTimingDeltaPatchStoreError::io("read_history_dir", dir, &err))?
    {
        let entry = entry.map_err(|err| {
            I18nSubtitleTimingDeltaPatchStoreError::io("read_history_entry", dir, &err)
        })?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        if let Some(name) = path.file_name().and_then(|n| n.to_str())
            && let Some(rest) = name.strip_prefix("seq_")
            && let Some(digits) = rest.strip_suffix(&suffix)
            && let Ok(seq) = digits.parse::<u64>()
            && seq > 0
        {
            seqs.push(seq);
        }
    }
    seqs.sort_unstable();
    seqs.dedup();
    Ok(seqs)
}

// ============================================================================
// Hand-Written Deterministic JSON Writer (Zero serde_json Dependency)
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
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_json_opt_str(out: &mut String, value: Option<&str>) {
    match value {
        Some(text) => write_json_str(out, text),
        None => out.push_str("null"),
    }
}

fn write_json_str_set(out: &mut String, set: &BTreeSet<String>) {
    out.push('[');
    for (idx, item) in set.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(out, item);
    }
    out.push(']');
}

fn write_json_str_map(out: &mut String, map: &BTreeMap<String, String>) {
    out.push('{');
    for (idx, (k, v)) in map.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(out, k);
        out.push(':');
        write_json_str(out, v);
    }
    out.push('}');
}

fn write_subtitle_cue_json(out: &mut String, cue: &I18nSubtitleCueSpec) {
    out.push_str("{\"char_count\":");
    let _ = write!(out, "{}", cue.char_count);
    out.push_str(",\"end_ms\":");
    let _ = write!(out, "{}", cue.end_ms);
    out.push_str(",\"line_count\":");
    let _ = write!(out, "{}", cue.line_count);
    out.push_str(",\"start_ms\":");
    let _ = write!(out, "{}", cue.start_ms);
    out.push_str(",\"subtitle_key\":");
    write_json_str(out, &cue.subtitle_key);
    out.push('}');
}

fn write_lip_sync_cue_json(out: &mut String, cue: &I18nSubtitleLipSyncCueSpec) {
    out.push_str("{\"at_ms\":");
    let _ = write!(out, "{}", cue.at_ms);
    out.push_str(",\"duration_ms\":");
    let _ = write!(out, "{}", cue.duration_ms);
    out.push_str(",\"viseme\":");
    write_json_str(out, cue.viseme.as_str());
    out.push_str(",\"weight_permille\":");
    let _ = write!(out, "{}", cue.weight_permille);
    out.push('}');
}

fn write_track_json(out: &mut String, track: &I18nSubtitleTrackTimingSpec) {
    out.push_str("{\"lip_sync_cues\":[");
    for (idx, lip) in track.lip_sync_cues.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_lip_sync_cue_json(out, lip);
    }
    out.push_str("],\"locale_tag\":");
    write_json_str(out, &track.locale_tag);
    out.push_str(",\"max_cps_bps\":");
    let _ = write!(out, "{}", track.max_cps_bps);
    out.push_str(",\"max_lines\":");
    let _ = write!(out, "{}", track.max_lines);
    out.push_str(",\"min_gap_ms\":");
    let _ = write!(out, "{}", track.min_gap_ms);
    out.push_str(",\"subtitle_cues\":[");
    for (idx, cue) in track.subtitle_cues.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_subtitle_cue_json(out, cue);
    }
    out.push_str("],\"track_duration_ms\":");
    let _ = write!(out, "{}", track.track_duration_ms);
    out.push('}');
}

fn write_line_spec_json(out: &mut String, line: &I18nSubtitleTimingLineSpec) {
    out.push_str("{\"line_key\":");
    write_json_str(out, &line.line_key);
    out.push_str(",\"scene_id\":");
    write_json_str(out, &line.scene_id);
    out.push_str(",\"speaker_id\":");
    write_json_opt_str(out, line.speaker_id.as_deref());
    out.push_str(",\"tracks\":{");
    for (idx, (locale, track)) in line.tracks.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(out, locale);
        out.push(':');
        write_track_json(out, track);
    }
    out.push_str("}}");
}

fn write_line_delta_json(out: &mut String, delta: &I18nSubtitleTimingLineDelta) {
    out.push_str("{\"after\":");
    match &delta.after {
        Some(line) => write_line_spec_json(out, line),
        None => out.push_str("null"),
    }
    out.push_str(",\"before\":");
    match &delta.before {
        Some(line) => write_line_spec_json(out, line),
        None => out.push_str("null"),
    }
    out.push_str(",\"kind\":");
    write_json_str(out, delta.kind.as_str());
    out.push_str(",\"line_key\":");
    write_json_str(out, &delta.line_key);
    out.push('}');
}

fn write_stats_json(out: &mut String, stats: &I18nSubtitleTimingDeltaPatchStats) {
    out.push_str("{\"default_locale_changed\":");
    out.push_str(if stats.default_locale_changed {
        "true"
    } else {
        "false"
    });
    out.push_str(",\"lines_added\":");
    let _ = write!(out, "{}", stats.lines_added);
    out.push_str(",\"lines_removed\":");
    let _ = write!(out, "{}", stats.lines_removed);
    out.push_str(",\"lines_updated\":");
    let _ = write!(out, "{}", stats.lines_updated);
    out.push_str(",\"locked_locales_added\":");
    let _ = write!(out, "{}", stats.locked_locales_added);
    out.push_str(",\"locked_locales_removed\":");
    let _ = write!(out, "{}", stats.locked_locales_removed);
    out.push_str(",\"protected_scenes_added\":");
    let _ = write!(out, "{}", stats.protected_scenes_added);
    out.push_str(",\"protected_scenes_removed\":");
    let _ = write!(out, "{}", stats.protected_scenes_removed);
    out.push_str(",\"total_changes\":");
    let _ = write!(out, "{}", stats.total_changes);
    out.push_str(",\"tracks_removed\":");
    let _ = write!(out, "{}", stats.tracks_removed);
    out.push_str(",\"tracks_upserted\":");
    let _ = write!(out, "{}", stats.tracks_upserted);
    out.push('}');
}

fn write_preflight_audit_json(out: &mut String, audit: &I18nSubtitleTimingDeltaPreflightAudit) {
    out.push_str("{\"findings\":[");
    for (idx, finding) in audit.findings.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"code\":");
        write_json_str(out, &finding.code);
        out.push_str(",\"message\":");
        write_json_str(out, &finding.message);
        out.push_str(",\"severity\":");
        write_json_str(out, finding.severity.as_str());
        out.push_str(",\"target\":");
        write_json_str(out, &finding.target);
        out.push('}');
    }
    out.push_str("],\"verdict\":");
    write_json_str(out, audit.verdict.as_str());
    out.push('}');
}

fn write_snapshot_json(out: &mut String, snapshot: &I18nSubtitleTimingDeltaPatchSnapshot) {
    out.push_str("{\"approval_notes\":");
    write_json_str_map(out, &snapshot.approval_notes);
    out.push_str(",\"audit_hash\":");
    write_json_str(out, &snapshot.audit_hash);
    out.push_str(",\"author\":");
    write_json_str(out, &snapshot.author);
    out.push_str(",\"base_revision\":");
    let _ = write!(out, "{}", snapshot.base_revision);
    out.push_str(",\"base_snapshot_blake3_hex\":");
    write_json_str(out, &snapshot.base_snapshot_blake3_hex);
    out.push_str(",\"content_blake3_hex\":");
    write_json_str(out, &snapshot.content_blake3_hex);
    out.push_str(",\"default_locale_delta\":");
    match &snapshot.default_locale_delta {
        Some(d) => {
            out.push_str("{\"after\":");
            write_json_str(out, &d.after);
            out.push_str(",\"before\":");
            write_json_str(out, &d.before);
            out.push('}');
        }
        None => out.push_str("null"),
    }
    out.push_str(",\"line_deltas\":{");
    for (idx, (k, d)) in snapshot.line_deltas.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(out, k);
        out.push(':');
        write_line_delta_json(out, d);
    }
    out.push_str("},\"locked_locale_deltas\":{");
    for (idx, (k, d)) in snapshot.locked_locale_deltas.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(out, k);
        out.push_str(":{\"kind\":");
        write_json_str(out, d.kind.as_str());
        out.push_str(",\"locale_tag\":");
        write_json_str(out, &d.locale_tag);
        out.push('}');
    }
    out.push_str("},\"locked_locales\":");
    write_json_str_set(out, &snapshot.locked_locales);
    out.push_str(",\"patch_id\":");
    write_json_str(out, &snapshot.patch_id);
    out.push_str(",\"preflight_audit\":");
    write_preflight_audit_json(out, &snapshot.preflight_audit);
    out.push_str(",\"prev_audit_hash\":");
    write_json_opt_str(out, snapshot.prev_audit_hash.as_deref());
    out.push_str(",\"protected_scene_deltas\":{");
    for (idx, (k, d)) in snapshot.protected_scene_deltas.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(out, k);
        out.push_str(":{\"kind\":");
        write_json_str(out, d.kind.as_str());
        out.push_str(",\"scene_id\":");
        write_json_str(out, &d.scene_id);
        out.push('}');
    }
    out.push_str("},\"protected_scene_ids\":");
    write_json_str_set(out, &snapshot.protected_scene_ids);
    out.push_str(",\"reason\":");
    write_json_str(out, &snapshot.reason);
    out.push_str(",\"schema_version\":");
    let _ = write!(out, "{}", snapshot.schema_version);
    out.push_str(",\"sequence\":");
    let _ = write!(out, "{}", snapshot.sequence);
    out.push_str(",\"stats\":");
    write_stats_json(out, &snapshot.stats);
    out.push_str(",\"target_revision\":");
    let _ = write!(out, "{}", snapshot.target_revision);
    out.push_str(",\"target_snapshot_blake3_hex\":");
    write_json_str(out, &snapshot.target_snapshot_blake3_hex);
    out.push_str(",\"workspace_id\":");
    write_json_str(out, &snapshot.workspace_id);
    out.push('}');
}

// ============================================================================
// Hand-Written Strict JSON Parser (Rejects Unknown Fields, Dup Keys & Floats)
// ============================================================================

enum JsonValue {
    Null,
    Bool(bool),
    UInt(u64),
    String(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

struct StrictJsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
    context: &'a str,
}

impl<'a> StrictJsonParser<'a> {
    const fn new(input: &'a str, context: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
            depth: 0,
            context,
        }
    }

    fn err(&self, message: impl Into<String>) -> I18nSubtitleTimingDeltaPatchStoreError {
        I18nSubtitleTimingDeltaPatchStoreError::JsonCodec {
            context: self.context.to_owned(),
            message: format!("at byte {}: {}", self.pos, message.into()),
        }
    }

    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\n' | b'\r' | b'\t') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_root(&mut self) -> Result<JsonValue, I18nSubtitleTimingDeltaPatchStoreError> {
        self.skip_ws();
        let value = self.parse_value()?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(self.err("unexpected trailing bytes after root JSON value"));
        }
        Ok(value)
    }

    fn parse_value(&mut self) -> Result<JsonValue, I18nSubtitleTimingDeltaPatchStoreError> {
        self.skip_ws();
        let &byte = self
            .bytes
            .get(self.pos)
            .ok_or_else(|| self.err("unexpected end of JSON input"))?;
        match byte {
            b'{' => self.parse_object(),
            b'[' => self.parse_array(),
            b'"' => self.parse_string().map(JsonValue::String),
            b't' => self.parse_literal(b"true", JsonValue::Bool(true)),
            b'f' => self.parse_literal(b"false", JsonValue::Bool(false)),
            b'n' => self.parse_literal(b"null", JsonValue::Null),
            b'0'..=b'9' => self.parse_uint().map(JsonValue::UInt),
            b'-' => Err(self.err("negative numbers are forbidden in unsigned timing schema")),
            _ => Err(self.err(format!("unexpected byte '{}'", byte as char))),
        }
    }

    fn parse_literal(
        &mut self,
        expected: &[u8],
        value: JsonValue,
    ) -> Result<JsonValue, I18nSubtitleTimingDeltaPatchStoreError> {
        if self.bytes.get(self.pos..self.pos + expected.len()) == Some(expected) {
            self.pos += expected.len();
            Ok(value)
        } else {
            Err(self.err("invalid JSON literal"))
        }
    }

    fn parse_uint(&mut self) -> Result<u64, I18nSubtitleTimingDeltaPatchStoreError> {
        let start = self.pos;
        if self.bytes.get(self.pos) == Some(&b'0') {
            self.pos += 1;
            if let Some(&next) = self.bytes.get(self.pos)
                && (next.is_ascii_digit() || matches!(next, b'.' | b'e' | b'E'))
            {
                return Err(self.err("leading zeros and floating-point numbers are forbidden"));
            }
            return Ok(0);
        }
        while let Some(&b) = self.bytes.get(self.pos) {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else if matches!(b, b'.' | b'e' | b'E') {
                return Err(self.err("floating-point numbers are strictly forbidden"));
            } else {
                break;
            }
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| self.err("invalid UTF-8 in integer literal"))?;
        slice
            .parse::<u64>()
            .map_err(|_| self.err(format!("invalid u64 literal '{slice}'")))
    }

    fn parse_string(&mut self) -> Result<String, I18nSubtitleTimingDeltaPatchStoreError> {
        if self.bytes.get(self.pos) != Some(&b'"') {
            return Err(self.err("expected '\"'"));
        }
        self.pos += 1;
        let mut out = String::new();
        while let Some(&b) = self.bytes.get(self.pos) {
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let &esc = self
                    .bytes
                    .get(self.pos)
                    .ok_or_else(|| self.err("unterminated escape sequence"))?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex4()?;
                        let ch = char::from_u32(u32::from(code))
                            .ok_or_else(|| self.err("invalid unicode scalar in \\u escape"))?;
                        out.push(ch);
                    }
                    _ => return Err(self.err("invalid JSON escape sequence")),
                }
            } else if b < 0x20 {
                return Err(self.err("unescaped control character in JSON string"));
            } else {
                let rest = std::str::from_utf8(&self.bytes[self.pos..])
                    .map_err(|_| self.err("invalid UTF-8 in JSON string"))?;
                let ch = rest
                    .chars()
                    .next()
                    .ok_or_else(|| self.err("unexpected end of JSON string"))?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err(self.err("unterminated JSON string"))
    }

    fn parse_hex4(&mut self) -> Result<u16, I18nSubtitleTimingDeltaPatchStoreError> {
        let slice = self
            .bytes
            .get(self.pos..self.pos + 4)
            .ok_or_else(|| self.err("incomplete \\uXXXX escape"))?;
        self.pos += 4;
        let s = std::str::from_utf8(slice).map_err(|_| self.err("invalid \\uXXXX escape"))?;
        u16::from_str_radix(s, 16).map_err(|_| self.err("invalid hex in \\uXXXX escape"))
    }

    fn parse_array(&mut self) -> Result<JsonValue, I18nSubtitleTimingDeltaPatchStoreError> {
        self.depth += 1;
        if self.depth > DEFAULT_MAX_NESTING_DEPTH {
            return Err(
                I18nSubtitleTimingDeltaPatchStoreError::NestingDepthExceeded {
                    depth: self.depth,
                    max_depth: DEFAULT_MAX_NESTING_DEPTH,
                },
            );
        }
        self.pos += 1; // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(&b',') => {
                    self.pos += 1;
                }
                Some(&b']') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => return Err(self.err("expected ',' or ']' in JSON array")),
            }
        }
    }

    fn parse_object(&mut self) -> Result<JsonValue, I18nSubtitleTimingDeltaPatchStoreError> {
        self.depth += 1;
        if self.depth > DEFAULT_MAX_NESTING_DEPTH {
            return Err(
                I18nSubtitleTimingDeltaPatchStoreError::NestingDepthExceeded {
                    depth: self.depth,
                    max_depth: DEFAULT_MAX_NESTING_DEPTH,
                },
            );
        }
        self.pos += 1; // '{'
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            self.depth -= 1;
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
            let value = self.parse_value()?;
            if map.insert(key.clone(), value).is_some() {
                return Err(self.err(format!("duplicate JSON object key '{key}'")));
            }
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(&b',') => {
                    self.pos += 1;
                }
                Some(&b'}') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonValue::Object(map));
                }
                _ => return Err(self.err("expected ',' or '}' in JSON object")),
            }
        }
    }
}

fn json_err(context: &str, message: impl Into<String>) -> I18nSubtitleTimingDeltaPatchStoreError {
    I18nSubtitleTimingDeltaPatchStoreError::JsonCodec {
        context: context.to_owned(),
        message: message.into(),
    }
}

fn as_object<'a>(
    val: &'a JsonValue,
    context: &str,
    label: &str,
) -> Result<&'a BTreeMap<String, JsonValue>, I18nSubtitleTimingDeltaPatchStoreError> {
    match val {
        JsonValue::Object(map) => Ok(map),
        _ => Err(json_err(
            context,
            format!("expected JSON object for {label}"),
        )),
    }
}

fn check_allowed_keys(
    map: &BTreeMap<String, JsonValue>,
    allowed: &[&str],
    context: &str,
    label: &str,
) -> Result<(), I18nSubtitleTimingDeltaPatchStoreError> {
    for key in map.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(json_err(
                context,
                format!("unknown field '{key}' in {label}"),
            ));
        }
    }
    Ok(())
}

fn req_field<'a>(
    map: &'a BTreeMap<String, JsonValue>,
    key: &str,
    context: &str,
) -> Result<&'a JsonValue, I18nSubtitleTimingDeltaPatchStoreError> {
    map.get(key)
        .ok_or_else(|| json_err(context, format!("missing required field '{key}'")))
}

fn parse_str(
    val: &JsonValue,
    context: &str,
    field: &str,
) -> Result<String, I18nSubtitleTimingDeltaPatchStoreError> {
    match val {
        JsonValue::String(s) => Ok(s.clone()),
        _ => Err(json_err(context, format!("expected string for '{field}'"))),
    }
}

fn parse_opt_str(
    val: &JsonValue,
    context: &str,
    field: &str,
) -> Result<Option<String>, I18nSubtitleTimingDeltaPatchStoreError> {
    match val {
        JsonValue::Null => Ok(None),
        JsonValue::String(s) => Ok(Some(s.clone())),
        _ => Err(json_err(
            context,
            format!("expected string or null for '{field}'"),
        )),
    }
}

fn parse_bool(
    val: &JsonValue,
    context: &str,
    field: &str,
) -> Result<bool, I18nSubtitleTimingDeltaPatchStoreError> {
    match val {
        JsonValue::Bool(b) => Ok(*b),
        _ => Err(json_err(context, format!("expected bool for '{field}'"))),
    }
}

fn parse_u64(
    val: &JsonValue,
    context: &str,
    field: &str,
) -> Result<u64, I18nSubtitleTimingDeltaPatchStoreError> {
    match val {
        JsonValue::UInt(n) => Ok(*n),
        _ => Err(json_err(context, format!("expected u64 for '{field}'"))),
    }
}

fn parse_u32(
    val: &JsonValue,
    context: &str,
    field: &str,
) -> Result<u32, I18nSubtitleTimingDeltaPatchStoreError> {
    let n = parse_u64(val, context, field)?;
    u32::try_from(n).map_err(|_| json_err(context, format!("'{field}' out of u32 range: {n}")))
}

fn parse_u16(
    val: &JsonValue,
    context: &str,
    field: &str,
) -> Result<u16, I18nSubtitleTimingDeltaPatchStoreError> {
    let n = parse_u64(val, context, field)?;
    u16::try_from(n).map_err(|_| json_err(context, format!("'{field}' out of u16 range: {n}")))
}

fn parse_u8(
    val: &JsonValue,
    context: &str,
    field: &str,
) -> Result<u8, I18nSubtitleTimingDeltaPatchStoreError> {
    let n = parse_u64(val, context, field)?;
    u8::try_from(n).map_err(|_| json_err(context, format!("'{field}' out of u8 range: {n}")))
}

fn parse_usize(
    val: &JsonValue,
    context: &str,
    field: &str,
) -> Result<usize, I18nSubtitleTimingDeltaPatchStoreError> {
    let n = parse_u64(val, context, field)?;
    usize::try_from(n).map_err(|_| json_err(context, format!("'{field}' out of usize range: {n}")))
}

fn parse_str_set(
    val: &JsonValue,
    context: &str,
    field: &str,
) -> Result<BTreeSet<String>, I18nSubtitleTimingDeltaPatchStoreError> {
    let JsonValue::Array(items) = val else {
        return Err(json_err(context, format!("expected array for '{field}'")));
    };
    let mut set = BTreeSet::new();
    for item in items {
        let s = parse_str(item, context, field)?;
        if !set.insert(s.clone()) {
            return Err(json_err(
                context,
                format!("duplicate entry '{s}' in set '{field}'"),
            ));
        }
    }
    Ok(set)
}

fn parse_str_map(
    val: &JsonValue,
    context: &str,
    field: &str,
) -> Result<BTreeMap<String, String>, I18nSubtitleTimingDeltaPatchStoreError> {
    let map = as_object(val, context, field)?;
    let mut out = BTreeMap::new();
    for (k, v) in map {
        out.insert(k.clone(), parse_str(v, context, k)?);
    }
    Ok(out)
}

fn parse_subtitle_cue_json(
    val: &JsonValue,
    context: &str,
) -> Result<I18nSubtitleCueSpec, I18nSubtitleTimingDeltaPatchStoreError> {
    let map = as_object(val, context, "subtitle_cue")?;
    check_allowed_keys(
        map,
        &[
            "start_ms",
            "end_ms",
            "subtitle_key",
            "line_count",
            "char_count",
        ],
        context,
        "subtitle_cue",
    )?;
    Ok(I18nSubtitleCueSpec {
        start_ms: parse_u32(req_field(map, "start_ms", context)?, context, "start_ms")?,
        end_ms: parse_u32(req_field(map, "end_ms", context)?, context, "end_ms")?,
        subtitle_key: parse_str(
            req_field(map, "subtitle_key", context)?,
            context,
            "subtitle_key",
        )?,
        line_count: parse_u8(
            req_field(map, "line_count", context)?,
            context,
            "line_count",
        )?,
        char_count: parse_u32(
            req_field(map, "char_count", context)?,
            context,
            "char_count",
        )?,
    })
}

fn parse_lip_sync_cue_json(
    val: &JsonValue,
    context: &str,
) -> Result<I18nSubtitleLipSyncCueSpec, I18nSubtitleTimingDeltaPatchStoreError> {
    let map = as_object(val, context, "lip_sync_cue")?;
    check_allowed_keys(
        map,
        &["at_ms", "duration_ms", "viseme", "weight_permille"],
        context,
        "lip_sync_cue",
    )?;
    let viseme_str = parse_str(req_field(map, "viseme", context)?, context, "viseme")?;
    let viseme = I18nSubtitleLipSyncViseme::from_exact_str(&viseme_str)
        .ok_or_else(|| json_err(context, format!("unknown viseme '{viseme_str}'")))?;
    Ok(I18nSubtitleLipSyncCueSpec {
        at_ms: parse_u32(req_field(map, "at_ms", context)?, context, "at_ms")?,
        duration_ms: parse_u32(
            req_field(map, "duration_ms", context)?,
            context,
            "duration_ms",
        )?,
        viseme,
        weight_permille: parse_u16(
            req_field(map, "weight_permille", context)?,
            context,
            "weight_permille",
        )?,
    })
}

fn parse_track_json(
    val: &JsonValue,
    context: &str,
) -> Result<I18nSubtitleTrackTimingSpec, I18nSubtitleTimingDeltaPatchStoreError> {
    let map = as_object(val, context, "track")?;
    check_allowed_keys(
        map,
        &[
            "locale_tag",
            "track_duration_ms",
            "max_lines",
            "max_cps_bps",
            "min_gap_ms",
            "subtitle_cues",
            "lip_sync_cues",
        ],
        context,
        "track",
    )?;
    let JsonValue::Array(raw_subs) = req_field(map, "subtitle_cues", context)? else {
        return Err(json_err(context, "expected array for 'subtitle_cues'"));
    };
    let mut subtitle_cues = Vec::with_capacity(raw_subs.len());
    for item in raw_subs {
        subtitle_cues.push(parse_subtitle_cue_json(item, context)?);
    }
    let JsonValue::Array(raw_lips) = req_field(map, "lip_sync_cues", context)? else {
        return Err(json_err(context, "expected array for 'lip_sync_cues'"));
    };
    let mut lip_sync_cues = Vec::with_capacity(raw_lips.len());
    for item in raw_lips {
        lip_sync_cues.push(parse_lip_sync_cue_json(item, context)?);
    }
    Ok(I18nSubtitleTrackTimingSpec {
        locale_tag: parse_str(
            req_field(map, "locale_tag", context)?,
            context,
            "locale_tag",
        )?,
        track_duration_ms: parse_u32(
            req_field(map, "track_duration_ms", context)?,
            context,
            "track_duration_ms",
        )?,
        max_lines: parse_u8(req_field(map, "max_lines", context)?, context, "max_lines")?,
        max_cps_bps: parse_u32(
            req_field(map, "max_cps_bps", context)?,
            context,
            "max_cps_bps",
        )?,
        min_gap_ms: parse_u32(
            req_field(map, "min_gap_ms", context)?,
            context,
            "min_gap_ms",
        )?,
        subtitle_cues,
        lip_sync_cues,
    })
}

fn parse_line_spec_json(
    val: &JsonValue,
    context: &str,
) -> Result<I18nSubtitleTimingLineSpec, I18nSubtitleTimingDeltaPatchStoreError> {
    let map = as_object(val, context, "line_spec")?;
    check_allowed_keys(
        map,
        &["line_key", "scene_id", "speaker_id", "tracks"],
        context,
        "line_spec",
    )?;
    let tracks_obj = as_object(req_field(map, "tracks", context)?, context, "tracks")?;
    let mut tracks = BTreeMap::new();
    for (k, v) in tracks_obj {
        tracks.insert(k.clone(), parse_track_json(v, context)?);
    }
    Ok(I18nSubtitleTimingLineSpec {
        line_key: parse_str(req_field(map, "line_key", context)?, context, "line_key")?,
        scene_id: parse_str(req_field(map, "scene_id", context)?, context, "scene_id")?,
        speaker_id: parse_opt_str(
            req_field(map, "speaker_id", context)?,
            context,
            "speaker_id",
        )?,
        tracks,
    })
}

fn parse_line_delta_json(
    val: &JsonValue,
    context: &str,
) -> Result<I18nSubtitleTimingLineDelta, I18nSubtitleTimingDeltaPatchStoreError> {
    let map = as_object(val, context, "line_delta")?;
    check_allowed_keys(
        map,
        &["line_key", "kind", "before", "after"],
        context,
        "line_delta",
    )?;
    let kind_str = parse_str(req_field(map, "kind", context)?, context, "kind")?;
    let kind = I18nSubtitleTimingDeltaOpKind::from_exact_str(&kind_str)
        .ok_or_else(|| json_err(context, format!("unknown delta kind '{kind_str}'")))?;
    let before = match req_field(map, "before", context)? {
        JsonValue::Null => None,
        other => Some(parse_line_spec_json(other, context)?),
    };
    let after = match req_field(map, "after", context)? {
        JsonValue::Null => None,
        other => Some(parse_line_spec_json(other, context)?),
    };
    Ok(I18nSubtitleTimingLineDelta {
        line_key: parse_str(req_field(map, "line_key", context)?, context, "line_key")?,
        kind,
        before,
        after,
    })
}

fn parse_stats_json(
    val: &JsonValue,
    context: &str,
) -> Result<I18nSubtitleTimingDeltaPatchStats, I18nSubtitleTimingDeltaPatchStoreError> {
    let map = as_object(val, context, "stats")?;
    check_allowed_keys(
        map,
        &[
            "default_locale_changed",
            "lines_added",
            "lines_updated",
            "lines_removed",
            "tracks_upserted",
            "tracks_removed",
            "protected_scenes_added",
            "protected_scenes_removed",
            "locked_locales_added",
            "locked_locales_removed",
            "total_changes",
        ],
        context,
        "stats",
    )?;
    Ok(I18nSubtitleTimingDeltaPatchStats {
        default_locale_changed: parse_bool(
            req_field(map, "default_locale_changed", context)?,
            context,
            "default_locale_changed",
        )?,
        lines_added: parse_usize(
            req_field(map, "lines_added", context)?,
            context,
            "lines_added",
        )?,
        lines_updated: parse_usize(
            req_field(map, "lines_updated", context)?,
            context,
            "lines_updated",
        )?,
        lines_removed: parse_usize(
            req_field(map, "lines_removed", context)?,
            context,
            "lines_removed",
        )?,
        tracks_upserted: parse_usize(
            req_field(map, "tracks_upserted", context)?,
            context,
            "tracks_upserted",
        )?,
        tracks_removed: parse_usize(
            req_field(map, "tracks_removed", context)?,
            context,
            "tracks_removed",
        )?,
        protected_scenes_added: parse_usize(
            req_field(map, "protected_scenes_added", context)?,
            context,
            "protected_scenes_added",
        )?,
        protected_scenes_removed: parse_usize(
            req_field(map, "protected_scenes_removed", context)?,
            context,
            "protected_scenes_removed",
        )?,
        locked_locales_added: parse_usize(
            req_field(map, "locked_locales_added", context)?,
            context,
            "locked_locales_added",
        )?,
        locked_locales_removed: parse_usize(
            req_field(map, "locked_locales_removed", context)?,
            context,
            "locked_locales_removed",
        )?,
        total_changes: parse_usize(
            req_field(map, "total_changes", context)?,
            context,
            "total_changes",
        )?,
    })
}

fn parse_preflight_audit_json(
    val: &JsonValue,
    context: &str,
) -> Result<I18nSubtitleTimingDeltaPreflightAudit, I18nSubtitleTimingDeltaPatchStoreError> {
    let map = as_object(val, context, "preflight_audit")?;
    check_allowed_keys(map, &["verdict", "findings"], context, "preflight_audit")?;
    let verdict_str = parse_str(req_field(map, "verdict", context)?, context, "verdict")?;
    let verdict = I18nSubtitleTimingDeltaPreflightVerdict::from_exact_str(&verdict_str)
        .ok_or_else(|| json_err(context, format!("unknown verdict '{verdict_str}'")))?;
    let JsonValue::Array(raw_findings) = req_field(map, "findings", context)? else {
        return Err(json_err(context, "expected array for 'findings'"));
    };
    let mut findings = Vec::with_capacity(raw_findings.len());
    for item in raw_findings {
        let f_map = as_object(item, context, "audit_finding")?;
        check_allowed_keys(
            f_map,
            &["code", "severity", "target", "message"],
            context,
            "audit_finding",
        )?;
        let sev_str = parse_str(req_field(f_map, "severity", context)?, context, "severity")?;
        let severity = I18nSubtitleTimingDeltaAuditSeverity::from_exact_str(&sev_str)
            .ok_or_else(|| json_err(context, format!("unknown severity '{sev_str}'")))?;
        findings.push(I18nSubtitleTimingDeltaAuditFinding {
            code: parse_str(req_field(f_map, "code", context)?, context, "code")?,
            severity,
            target: parse_str(req_field(f_map, "target", context)?, context, "target")?,
            message: parse_str(req_field(f_map, "message", context)?, context, "message")?,
        });
    }
    Ok(I18nSubtitleTimingDeltaPreflightAudit { verdict, findings })
}

fn parse_snapshot_from_json(
    val: &JsonValue,
    context: &str,
) -> Result<I18nSubtitleTimingDeltaPatchSnapshot, I18nSubtitleTimingDeltaPatchStoreError> {
    let map = as_object(val, context, "snapshot")?;
    check_allowed_keys(
        map,
        &[
            "schema_version",
            "patch_id",
            "sequence",
            "workspace_id",
            "base_revision",
            "target_revision",
            "base_snapshot_blake3_hex",
            "target_snapshot_blake3_hex",
            "prev_audit_hash",
            "author",
            "reason",
            "protected_scene_ids",
            "locked_locales",
            "default_locale_delta",
            "line_deltas",
            "protected_scene_deltas",
            "locked_locale_deltas",
            "approval_notes",
            "stats",
            "preflight_audit",
            "content_blake3_hex",
            "audit_hash",
        ],
        context,
        "snapshot",
    )?;

    let default_locale_delta = match req_field(map, "default_locale_delta", context)? {
        JsonValue::Null => None,
        other => {
            let d_map = as_object(other, context, "default_locale_delta")?;
            check_allowed_keys(d_map, &["before", "after"], context, "default_locale_delta")?;
            Some(I18nSubtitleDefaultLocaleDelta {
                before: parse_str(req_field(d_map, "before", context)?, context, "before")?,
                after: parse_str(req_field(d_map, "after", context)?, context, "after")?,
            })
        }
    };

    let line_deltas_obj = as_object(
        req_field(map, "line_deltas", context)?,
        context,
        "line_deltas",
    )?;
    let mut line_deltas = BTreeMap::new();
    for (k, v) in line_deltas_obj {
        line_deltas.insert(k.clone(), parse_line_delta_json(v, context)?);
    }

    let scene_deltas_obj = as_object(
        req_field(map, "protected_scene_deltas", context)?,
        context,
        "protected_scene_deltas",
    )?;
    let mut protected_scene_deltas = BTreeMap::new();
    for (k, v) in scene_deltas_obj {
        let s_map = as_object(v, context, "protected_scene_delta")?;
        check_allowed_keys(
            s_map,
            &["scene_id", "kind"],
            context,
            "protected_scene_delta",
        )?;
        let kind_str = parse_str(req_field(s_map, "kind", context)?, context, "kind")?;
        let kind = I18nSubtitleTimingProtectedOpKind::from_exact_str(&kind_str)
            .ok_or_else(|| json_err(context, format!("unknown protected op kind '{kind_str}'")))?;
        protected_scene_deltas.insert(
            k.clone(),
            I18nSubtitleProtectedSceneDelta {
                scene_id: parse_str(req_field(s_map, "scene_id", context)?, context, "scene_id")?,
                kind,
            },
        );
    }

    let locale_deltas_obj = as_object(
        req_field(map, "locked_locale_deltas", context)?,
        context,
        "locked_locale_deltas",
    )?;
    let mut locked_locale_deltas = BTreeMap::new();
    for (k, v) in locale_deltas_obj {
        let l_map = as_object(v, context, "locked_locale_delta")?;
        check_allowed_keys(
            l_map,
            &["locale_tag", "kind"],
            context,
            "locked_locale_delta",
        )?;
        let kind_str = parse_str(req_field(l_map, "kind", context)?, context, "kind")?;
        let kind = I18nSubtitleTimingProtectedOpKind::from_exact_str(&kind_str)
            .ok_or_else(|| json_err(context, format!("unknown protected op kind '{kind_str}'")))?;
        locked_locale_deltas.insert(
            k.clone(),
            I18nSubtitleLockedLocaleDelta {
                locale_tag: parse_str(
                    req_field(l_map, "locale_tag", context)?,
                    context,
                    "locale_tag",
                )?,
                kind,
            },
        );
    }

    Ok(I18nSubtitleTimingDeltaPatchSnapshot {
        schema_version: parse_u32(
            req_field(map, "schema_version", context)?,
            context,
            "schema_version",
        )?,
        patch_id: parse_str(req_field(map, "patch_id", context)?, context, "patch_id")?,
        sequence: parse_u64(req_field(map, "sequence", context)?, context, "sequence")?,
        workspace_id: parse_str(
            req_field(map, "workspace_id", context)?,
            context,
            "workspace_id",
        )?,
        base_revision: parse_u64(
            req_field(map, "base_revision", context)?,
            context,
            "base_revision",
        )?,
        target_revision: parse_u64(
            req_field(map, "target_revision", context)?,
            context,
            "target_revision",
        )?,
        base_snapshot_blake3_hex: parse_str(
            req_field(map, "base_snapshot_blake3_hex", context)?,
            context,
            "base_snapshot_blake3_hex",
        )?,
        target_snapshot_blake3_hex: parse_str(
            req_field(map, "target_snapshot_blake3_hex", context)?,
            context,
            "target_snapshot_blake3_hex",
        )?,
        prev_audit_hash: parse_opt_str(
            req_field(map, "prev_audit_hash", context)?,
            context,
            "prev_audit_hash",
        )?,
        author: parse_str(req_field(map, "author", context)?, context, "author")?,
        reason: parse_str(req_field(map, "reason", context)?, context, "reason")?,
        protected_scene_ids: parse_str_set(
            req_field(map, "protected_scene_ids", context)?,
            context,
            "protected_scene_ids",
        )?,
        locked_locales: parse_str_set(
            req_field(map, "locked_locales", context)?,
            context,
            "locked_locales",
        )?,
        default_locale_delta,
        line_deltas,
        protected_scene_deltas,
        locked_locale_deltas,
        approval_notes: parse_str_map(
            req_field(map, "approval_notes", context)?,
            context,
            "approval_notes",
        )?,
        stats: parse_stats_json(req_field(map, "stats", context)?, context)?,
        preflight_audit: parse_preflight_audit_json(
            req_field(map, "preflight_audit", context)?,
            context,
        )?,
        content_blake3_hex: parse_str(
            req_field(map, "content_blake3_hex", context)?,
            context,
            "content_blake3_hex",
        )?,
        audit_hash: parse_str(
            req_field(map, "audit_hash", context)?,
            context,
            "audit_hash",
        )?,
    })
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn sample_track(locale: &str, duration_ms: u32, key: &str) -> I18nSubtitleTrackTimingSpec {
        let mut track = I18nSubtitleTrackTimingSpec::new(locale, duration_ms);
        track
            .subtitle_cues
            .push(I18nSubtitleCueSpec::new(100, 1500, key, 1, 20));
        track.lip_sync_cues.push(I18nSubtitleLipSyncCueSpec::new(
            120,
            250,
            I18nSubtitleLipSyncViseme::AA,
            800,
        ));
        track
    }

    fn sample_baseline() -> I18nSubtitleTimingBaselineSnapshot {
        let mut lines = BTreeMap::new();
        let mut tracks_open = BTreeMap::new();
        tracks_open.insert(
            String::from("en-US"),
            sample_track("en-US", 3000, "sub.open.01"),
        );
        tracks_open.insert(
            String::from("zh-CN"),
            sample_track("zh-CN", 3000, "sub.open.01"),
        );
        lines.insert(
            String::from("dlg.open.01"),
            I18nSubtitleTimingLineSpec {
                line_key: String::from("dlg.open.01"),
                scene_id: String::from("scene_intro"),
                speaker_id: Some(String::from("npc_guide")),
                tracks: tracks_open,
            },
        );

        let mut tracks_boss = BTreeMap::new();
        tracks_boss.insert(
            String::from("en-US"),
            sample_track("en-US", 4000, "sub.boss.01"),
        );
        lines.insert(
            String::from("dlg.boss.01"),
            I18nSubtitleTimingLineSpec {
                line_key: String::from("dlg.boss.01"),
                scene_id: String::from("scene_finale"),
                speaker_id: Some(String::from("boss_warden")),
                tracks: tracks_boss,
            },
        );

        let mut protected_scene_ids = BTreeSet::new();
        protected_scene_ids.insert(String::from("scene_finale"));
        let mut locked_locales = BTreeSet::new();
        locked_locales.insert(String::from("en-US"));

        I18nSubtitleTimingBaselineSnapshot {
            workspace_id: String::from("ws_campaign_main"),
            default_locale: String::from("en-US"),
            revision: 1,
            protected_scene_ids,
            locked_locales,
            lines,
        }
    }

    #[test]
    fn cue_reading_speed_and_timing_validation_reject_violations() {
        let cue = I18nSubtitleCueSpec::new(0, 1000, "sub.test.01", 1, 15);
        assert_eq!(cue.duration_ms(), 1000);
        assert_eq!(cue.reading_speed_cps_bps(), Some(1500));

        // Inverted range
        let mut bad_inv = I18nSubtitleTrackTimingSpec::new("zh-CN", 2000);
        bad_inv
            .subtitle_cues
            .push(I18nSubtitleCueSpec::new(500, 500, "sub.inv", 1, 5));
        assert!(matches!(
            bad_inv.validate("dlg.1"),
            Err(I18nSubtitleTimingDeltaPatchStoreError::InvalidTrackTiming { .. })
        ));

        // Overlap
        let mut bad_overlap = I18nSubtitleTrackTimingSpec::new("zh-CN", 3000);
        bad_overlap
            .subtitle_cues
            .push(I18nSubtitleCueSpec::new(0, 1000, "sub.a", 1, 5));
        bad_overlap
            .subtitle_cues
            .push(I18nSubtitleCueSpec::new(900, 2000, "sub.b", 1, 5));
        assert!(matches!(
            bad_overlap.validate("dlg.1"),
            Err(I18nSubtitleTimingDeltaPatchStoreError::InvalidTrackTiming { .. })
        ));

        // Min gap violation
        let mut bad_gap = I18nSubtitleTrackTimingSpec::new("zh-CN", 3000);
        bad_gap.min_gap_ms = 100;
        bad_gap
            .subtitle_cues
            .push(I18nSubtitleCueSpec::new(0, 1000, "sub.a", 1, 5));
        bad_gap
            .subtitle_cues
            .push(I18nSubtitleCueSpec::new(1050, 2000, "sub.b", 1, 5));
        assert!(matches!(
            bad_gap.validate("dlg.1"),
            Err(I18nSubtitleTimingDeltaPatchStoreError::InvalidTrackTiming { .. })
        ));

        // Out of bounds
        let mut bad_oob = I18nSubtitleTrackTimingSpec::new("zh-CN", 1000);
        bad_oob
            .subtitle_cues
            .push(I18nSubtitleCueSpec::new(0, 1200, "sub.oob", 1, 5));
        assert!(matches!(
            bad_oob.validate("dlg.1"),
            Err(I18nSubtitleTimingDeltaPatchStoreError::InvalidTrackTiming { .. })
        ));

        // Reading speed exceeded
        let mut bad_cps = I18nSubtitleTrackTimingSpec::new("zh-CN", 2000);
        bad_cps.max_cps_bps = 1500;
        bad_cps
            .subtitle_cues
            .push(I18nSubtitleCueSpec::new(0, 1000, "sub.fast", 1, 25));
        assert!(matches!(
            bad_cps.validate("dlg.1"),
            Err(I18nSubtitleTimingDeltaPatchStoreError::InvalidTrackTiming { .. })
        ));

        // Lip-sync weight exceeded
        let mut bad_lip = I18nSubtitleTrackTimingSpec::new("zh-CN", 2000);
        bad_lip.lip_sync_cues.push(I18nSubtitleLipSyncCueSpec::new(
            100,
            200,
            I18nSubtitleLipSyncViseme::OH,
            1001,
        ));
        assert!(matches!(
            bad_lip.validate("dlg.1"),
            Err(I18nSubtitleTimingDeltaPatchStoreError::InvalidTrackTiming { .. })
        ));
    }

    #[test]
    fn dual_layer_digest_and_ron_json_roundtrip_and_adversarial_rejection() {
        let base = sample_baseline();
        let mut target = base.clone();
        target.revision = 2;
        if let Some(line) = target.lines.get_mut("dlg.open.01") {
            line.tracks.insert(
                String::from("ja-JP"),
                sample_track("ja-JP", 3000, "sub.open.01"),
            );
        }

        let snap = I18nSubtitleTimingDeltaPatchSnapshot::from_baselines(
            "patch-sub-001",
            1,
            "loc-engineer",
            "add ja-JP subtitle timing",
            None,
            &base,
            &target,
            BTreeMap::new(),
        )
        .expect("build patch snapshot");
        assert!(snap.validate().is_ok());

        // RON canonical roundtrip
        let mut ron_buf = String::from("stale");
        snap.to_canonical_ron_into(&mut ron_buf)
            .expect("ron encode");
        assert!(!ron_buf.contains('\r'));
        assert!(ron_buf.ends_with('\n'));
        let ron_parsed = parse_i18n_subtitle_timing_delta_patch_ron_str(&ron_buf, "test.ron")
            .expect("ron decode");
        assert_eq!(ron_parsed, snap);

        // JSON canonical roundtrip
        let mut json_buf = String::from("stale");
        snap.to_canonical_json_into(&mut json_buf)
            .expect("json encode");
        assert!(!json_buf.contains('\r'));
        assert!(json_buf.ends_with('\n'));
        let json_parsed = parse_i18n_subtitle_timing_delta_patch_json_str(&json_buf, "test.json")
            .expect("json decode");
        assert_eq!(json_parsed, snap);

        // Adversarial JSON: unknown field
        let bad_unknown =
            json_buf.replacen("{\"approval_notes\":", "{\"evil\":1,\"approval_notes\":", 1);
        assert!(matches!(
            parse_i18n_subtitle_timing_delta_patch_json_str(&bad_unknown, "unknown.json"),
            Err(I18nSubtitleTimingDeltaPatchStoreError::JsonCodec { .. })
        ));

        // Adversarial JSON: duplicate key
        let bad_dup = json_buf.replacen(
            "\"schema_version\":1",
            "\"schema_version\":1,\"schema_version\":1",
            1,
        );
        assert!(matches!(
            parse_i18n_subtitle_timing_delta_patch_json_str(&bad_dup, "dup.json"),
            Err(I18nSubtitleTimingDeltaPatchStoreError::JsonCodec { .. })
        ));

        // Adversarial JSON: float rejected
        let bad_float = json_buf.replacen("\"sequence\":1", "\"sequence\":1.5", 1);
        assert!(matches!(
            parse_i18n_subtitle_timing_delta_patch_json_str(&bad_float, "float.json"),
            Err(I18nSubtitleTimingDeltaPatchStoreError::JsonCodec { .. })
        ));

        // Tampered digest rejected
        let mut tampered = snap.clone();
        tampered.reason = String::from("tampered reason");
        assert!(matches!(
            tampered.validate(),
            Err(I18nSubtitleTimingDeltaPatchStoreError::IntegrityMismatch { .. })
        ));
    }

    #[test]
    fn store_save_load_and_protected_gate_zero_side_effects() {
        let tmp = TempDir::new().expect("tempdir");
        let store = I18nSubtitleTimingDeltaPatchStore::open(tmp.path()).expect("open store");
        let base = sample_baseline();

        let mut safe_target = base.clone();
        safe_target.revision = 2;
        if let Some(line) = safe_target.lines.get_mut("dlg.open.01") {
            line.tracks.insert(
                String::from("ja-JP"),
                sample_track("ja-JP", 3000, "sub.open.01"),
            );
        }

        let p1 = I18nSubtitleTimingDeltaPatchSnapshot::from_baselines(
            "patch-sub-001",
            1,
            "loc-lead",
            "add ja-JP track",
            None,
            &base,
            &safe_target,
            BTreeMap::new(),
        )
        .expect("build p1");
        let r1 = store.save_snapshot(&p1).expect("save p1");
        assert_eq!(r1.saved_sequence, 1);

        // Unauthorized protected scene mutation -> rejected with zero side effects
        let mut protected_target = safe_target.clone();
        protected_target.revision = 3;
        if let Some(boss) = protected_target.lines.get_mut("dlg.boss.01") {
            boss.tracks.insert(
                String::from("fr-FR"),
                sample_track("fr-FR", 4000, "sub.boss.01"),
            );
        }
        let p2_blocked = I18nSubtitleTimingDeltaPatchSnapshot::from_baselines(
            "patch-sub-002",
            2,
            "loc-editor",
            "touch protected finale",
            Some(p1.audit_hash.clone()),
            &safe_target,
            &protected_target,
            BTreeMap::new(),
        )
        .expect("build p2_blocked");

        assert!(matches!(
            store.save_snapshot(&p2_blocked),
            Err(I18nSubtitleTimingDeltaPatchStoreError::ApprovalRejected {
                code: "PROTECTED_SCENE_MUTATION_BLOCKED",
                ..
            })
        ));
        // Active must still be p1, history empty, audit chain intact
        let active = store.load_active().expect("load active").expect("some");
        assert_eq!(active.sequence, 1);
        assert_eq!(active.patch_id, "patch-sub-001");
        assert!(store.list_history().expect("history").is_empty());
        let chain = store.verify_audit_chain().expect("verify chain");
        assert_eq!(chain.verified_sequences, vec![1]);
    }
}

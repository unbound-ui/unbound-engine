//! 本地化字幕与口型时序增量补丁存储离线运维 CLI 模块（Spec `#297`）。
//!
//! 对齐 `unbound_engine_persist::i18n_subtitle_timing_delta_patch_store`（PR `#621`）与
//! `unbound_engine_assets::i18n_subtitle_timing_delta_patch`（PR `#605`）的纯离线、零浮点、
//! 零时钟、确定性字节级契约，覆盖 `inspect | verify | diff | audit | replay | rollback | quarantine`
//! 完整离线运维生命周期，支持 `text | json | ron` 输出与 `--out` 原子 LF 落盘。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};
use std::fs;
use std::path::{Path, PathBuf};

use unbound_engine_core::{Blake3Hasher, hash_to_hex};

use crate::doctor::normalize_display_path;
use crate::json::ParsedJson;
use crate::{
    EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_AUDIT_VIOLATION,
    EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
    EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_VERIFY_FAILED, EXIT_OK, HubError,
};

// ============================================================================
// Constants & Persist Contract Alignment (PR #621)
// ============================================================================

/// 离线运维 CLI JSON 报告协议版本。
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION: u32 = 1;

/// 本地化字幕与口型时序增量补丁快照 Schema 版本。
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_SCHEMA_VERSION: u32 = 1;

/// 补丁存储默认子目录名。
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_DIR_NAME: &str =
    "i18n_subtitle_timing_delta_patches";

/// 活跃补丁快照文件名。
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_ACTIVE_FILE_NAME: &str =
    "active_i18n_subtitle_timing_delta_patch.ron";

/// 历史快照子目录名。
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_HISTORY_DIR_NAME: &str = "history";

/// 隔离损坏文件子目录名。
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_QUARANTINE_DIR_NAME: &str = "quarantine";

/// 补丁文件扩展名。
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_FILE_EXTENSION: &str = "ron";

/// 原子写临时文件后缀。
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_TEMP_SUFFIX: &str = ".tmp";

/// 活跃快照备份后缀。
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_BACKUP_SUFFIX: &str = ".bak";

/// 隔离区损坏文件后缀。
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_QUARANTINE_SUFFIX: &str = ".corrupt";

/// 默认保留的历史快照数量上限。
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_DEFAULT_MAX_HISTORY: usize = 32;

/// 历史快照数量绝对上限。
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_HISTORY_LIMIT: usize = 512;

/// 默认保留的隔离文件数量上限。
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_DEFAULT_MAX_QUARANTINE: usize = 32;

/// 隔离文件数量绝对上限。
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_QUARANTINE_LIMIT: usize = 256;

/// 单个补丁或基线文件最大字节数（4 MiB）。
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;

/// 基线中台词条目上限。
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_LINES: usize = 4096;

/// 单条台词的最大语种轨道数。
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_TRACKS_PER_LINE: usize = 64;

/// 单条轨道的字幕 Cue 上限。
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_SUBTITLE_CUES_PER_TRACK: usize = 512;

/// 单条轨道的口型同步 Cue 上限。
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_LIP_SYNC_CUES_PER_TRACK: usize = 4096;

/// 受保护场景集合上限。
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_PROTECTED_SCENES: usize = 256;

/// 锁定语种集合上限。
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_LOCKED_LOCALES: usize = 64;

/// 单个补丁中的差异条目上限。
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_DELTAS: usize = 2048;

/// 单次预检审计发现上限。
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_AUDIT_FINDINGS: usize = 256;

/// 补丁 ID 最小长度。
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_MIN_ID_LEN: usize = 3;

/// 补丁 ID 最大长度。
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_ID_LEN: usize = 64;

/// 工作区 ID 最大长度。
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_WORKSPACE_ID_LEN: usize = 128;

/// 台词键最大长度。
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_LINE_KEY_LEN: usize = 128;

/// 场景 ID 最大长度。
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_SCENE_ID_LEN: usize = 128;

/// 说话人 ID 最大长度。
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_SPEAKER_ID_LEN: usize = 128;

/// BCP-47 语种标签最大长度。
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_LOCALE_LEN: usize = 32;

/// 操作人字段最大长度。
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_ACTOR_LEN: usize = 128;

/// 原因与文本字段最大长度。
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_TEXT_LEN: usize = 512;

/// 审批令牌最小长度。
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_MIN_APPROVAL_TOKEN_LEN: usize = 8;

/// 审批令牌最大长度。
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_APPROVAL_TOKEN_LEN: usize = 128;

/// 默认字幕最大行数。
pub const I18N_SUBTITLE_TIMING_DEFAULT_MAX_LINES: u8 = 2;

/// 字幕最大行数绝对上限。
pub const I18N_SUBTITLE_TIMING_MAX_LINE_COUNT: u8 = 8;

/// 默认最大字符速率（百分之一字符/秒，2000 = 20.00 CPS）。
pub const I18N_SUBTITLE_TIMING_DEFAULT_MAX_CPS_BPS: u32 = 2000;

/// 最大字符速率绝对上限（100.00 CPS）。
pub const I18N_SUBTITLE_TIMING_MAX_CPS_BPS_LIMIT: u32 = 10_000;

/// 默认相邻字幕最小间隔（毫秒）。
pub const I18N_SUBTITLE_TIMING_DEFAULT_MIN_GAP_MS: u32 = 40;

/// 相邻字幕最小间隔绝对上限（毫秒）。
pub const I18N_SUBTITLE_TIMING_MAX_MIN_GAP_MS: u32 = 10_000;

/// 单条轨道最大时长（毫秒，1 小时）。
pub const I18N_SUBTITLE_TIMING_MAX_TRACK_DURATION_MS: u32 = 3_600_000;

/// 口型同步权重上限（千分比，1000 = 1.000）。
pub const I18N_SUBTITLE_TIMING_MAX_LIP_SYNC_WEIGHT_PERMILLE: u16 = 1000;

const DIGEST_HEX_LEN: usize = 64;
const MAX_KV_COUNT: usize = 64;
const MAX_KV_KEY_LEN: usize = 64;
const MAX_KV_VALUE_LEN: usize = 256;
const MAX_RON_NESTING_DEPTH: usize = 64;

/// 基线快照 BLAKE3 域分离前缀。
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_BASELINE_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.i18n_subtitle_timing_baseline.v1\0";

/// 补丁内容 BLAKE3 域分离前缀。
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_CONTENT_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.i18n_subtitle_timing_delta_patch.content.v1\0";

/// 补丁审计链 BLAKE3 域分离前缀。
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_AUDIT_CHAIN_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.i18n_subtitle_timing_delta_patch.audit_chain.v1\0";

/// 补丁差异报告 BLAKE3 域分离前缀。
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.i18n_subtitle_timing_delta_patch.diff.v1\0";

/// 创世审计链锚点哈希（64 个 `'0'`）。
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_GENESIS_AUDIT_HASH_HEX: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

// ============================================================================
// Domain Model (Mirrors Persist PR #621)
// ============================================================================

/// 口型同步音素（Viseme）枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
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

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "Silence" => Ok(Self::Silence),
            "AA" => Ok(Self::AA),
            "EE" => Ok(Self::EE),
            "IH" => Ok(Self::IH),
            "OH" => Ok(Self::OH),
            "OU" => Ok(Self::OU),
            "FV" => Ok(Self::FV),
            "TH" => Ok(Self::TH),
            "MBP" => Ok(Self::MBP),
            "LNTD" => Ok(Self::LNTD),
            "CHSH" => Ok(Self::CHSH),
            "KG" => Ok(Self::KG),
            _ => Err(format!("unknown I18nSubtitleLipSyncViseme `{raw}`")),
        }
    }
}

/// 单条字幕时间段规格。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nSubtitleCueSpec {
    pub start_ms: u32,
    pub end_ms: u32,
    pub subtitle_key: String,
    pub line_count: u8,
    pub char_count: u32,
}

/// 单条口型同步时间点规格。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nSubtitleLipSyncCueSpec {
    pub at_ms: u32,
    pub duration_ms: u32,
    pub viseme: I18nSubtitleLipSyncViseme,
    pub weight_permille: u16,
}

/// 单语种字幕与口型时序轨道规格。
#[derive(Debug, Clone, PartialEq, Eq)]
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
    pub fn validate(&self, line_key: &str) -> Result<(), String> {
        validate_i18n_subtitle_timing_locale_tag(&self.locale_tag)?;
        if self.track_duration_ms > I18N_SUBTITLE_TIMING_MAX_TRACK_DURATION_MS {
            return Err(format!(
                "line `{line_key}` locale `{}`: track_duration_ms {} exceeds limit {I18N_SUBTITLE_TIMING_MAX_TRACK_DURATION_MS}",
                self.locale_tag, self.track_duration_ms
            ));
        }
        if self.max_lines == 0 || self.max_lines > I18N_SUBTITLE_TIMING_MAX_LINE_COUNT {
            return Err(format!(
                "line `{line_key}` locale `{}`: max_lines {} outside 1..={I18N_SUBTITLE_TIMING_MAX_LINE_COUNT}",
                self.locale_tag, self.max_lines
            ));
        }
        if self.max_cps_bps == 0 || self.max_cps_bps > I18N_SUBTITLE_TIMING_MAX_CPS_BPS_LIMIT {
            return Err(format!(
                "line `{line_key}` locale `{}`: max_cps_bps {} outside 1..={I18N_SUBTITLE_TIMING_MAX_CPS_BPS_LIMIT}",
                self.locale_tag, self.max_cps_bps
            ));
        }
        if self.min_gap_ms > I18N_SUBTITLE_TIMING_MAX_MIN_GAP_MS {
            return Err(format!(
                "line `{line_key}` locale `{}`: min_gap_ms {} exceeds limit {I18N_SUBTITLE_TIMING_MAX_MIN_GAP_MS}",
                self.locale_tag, self.min_gap_ms
            ));
        }
        if self.subtitle_cues.len() > I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_SUBTITLE_CUES_PER_TRACK {
            return Err(format!(
                "track.subtitle_cues exceeds limit {I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_SUBTITLE_CUES_PER_TRACK}"
            ));
        }
        if self.lip_sync_cues.len() > I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_LIP_SYNC_CUES_PER_TRACK {
            return Err(format!(
                "track.lip_sync_cues exceeds limit {I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_LIP_SYNC_CUES_PER_TRACK}"
            ));
        }
        if self.track_duration_ms == 0
            && (!self.subtitle_cues.is_empty() || !self.lip_sync_cues.is_empty())
        {
            return Err(format!(
                "line `{line_key}` locale `{}`: track_duration_ms must be > 0 when cues are present",
                self.locale_tag
            ));
        }

        let mut prev_end_ms: Option<u32> = None;
        for (idx, cue) in self.subtitle_cues.iter().enumerate() {
            validate_ascii_identifier(
                "subtitle_cue.subtitle_key",
                &cue.subtitle_key,
                I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_LINE_KEY_LEN,
            )?;
            if cue.start_ms >= cue.end_ms {
                return Err(format!(
                    "line `{line_key}` locale `{}`: subtitle cue #{idx} has inverted or zero range {}..{}",
                    self.locale_tag, cue.start_ms, cue.end_ms
                ));
            }
            if cue.end_ms > self.track_duration_ms {
                return Err(format!(
                    "line `{line_key}` locale `{}`: subtitle cue #{idx} end_ms {} exceeds track_duration_ms {}",
                    self.locale_tag, cue.end_ms, self.track_duration_ms
                ));
            }
            if cue.line_count == 0 || cue.line_count > self.max_lines {
                return Err(format!(
                    "line `{line_key}` locale `{}`: subtitle cue #{idx} line_count {} outside 1..={}",
                    self.locale_tag, cue.line_count, self.max_lines
                ));
            }
            let duration_ms = u128::from(cue.end_ms - cue.start_ms);
            let lhs = u128::from(cue.char_count).saturating_mul(100_000);
            let rhs = u128::from(self.max_cps_bps).saturating_mul(duration_ms);
            if lhs > rhs {
                return Err(format!(
                    "line `{line_key}` locale `{}`: subtitle cue #{idx} exceeds max_cps_bps {} (char_count={}, duration_ms={duration_ms})",
                    self.locale_tag, self.max_cps_bps, cue.char_count
                ));
            }
            if let Some(prev_end) = prev_end_ms {
                if cue.start_ms < prev_end {
                    return Err(format!(
                        "line `{line_key}` locale `{}`: subtitle cue #{idx} start_ms {} overlaps previous end_ms {prev_end}",
                        self.locale_tag, cue.start_ms
                    ));
                }
                let gap = cue.start_ms - prev_end;
                if gap < self.min_gap_ms {
                    return Err(format!(
                        "line `{line_key}` locale `{}`: subtitle cue #{idx} gap {gap}ms is smaller than min_gap_ms {}ms",
                        self.locale_tag, self.min_gap_ms
                    ));
                }
            }
            prev_end_ms = Some(cue.end_ms);
        }

        let mut prev_lip_at_ms: Option<u32> = None;
        for (idx, lip) in self.lip_sync_cues.iter().enumerate() {
            if lip.duration_ms == 0 {
                return Err(format!(
                    "line `{line_key}` locale `{}`: lip_sync cue #{idx} duration_ms must be > 0",
                    self.locale_tag
                ));
            }
            if lip.weight_permille > I18N_SUBTITLE_TIMING_MAX_LIP_SYNC_WEIGHT_PERMILLE {
                return Err(format!(
                    "line `{line_key}` locale `{}`: lip_sync cue #{idx} weight_permille {} exceeds {I18N_SUBTITLE_TIMING_MAX_LIP_SYNC_WEIGHT_PERMILLE}",
                    self.locale_tag, lip.weight_permille
                ));
            }
            let end_ms = lip.at_ms.checked_add(lip.duration_ms).ok_or_else(|| {
                format!(
                    "line `{line_key}` locale `{}`: lip_sync cue #{idx} timestamp overflow",
                    self.locale_tag
                )
            })?;
            if end_ms > self.track_duration_ms {
                return Err(format!(
                    "line `{line_key}` locale `{}`: lip_sync cue #{idx} end_ms {end_ms} exceeds track_duration_ms {}",
                    self.locale_tag, self.track_duration_ms
                ));
            }
            if let Some(prev_at) = prev_lip_at_ms
                && lip.at_ms < prev_at
            {
                return Err(format!(
                    "line `{line_key}` locale `{}`: lip_sync cue #{idx} at_ms {} is earlier than previous at_ms {prev_at}",
                    self.locale_tag, lip.at_ms
                ));
            }
            prev_lip_at_ms = Some(lip.at_ms);
        }
        Ok(())
    }
}

/// 单条叙事台词的多语种字幕与口型时序规格。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nSubtitleTimingLineSpec {
    pub line_key: String,
    pub scene_id: String,
    pub speaker_id: Option<String>,
    pub tracks: BTreeMap<String, I18nSubtitleTrackTimingSpec>,
}

impl I18nSubtitleTimingLineSpec {
    pub fn validate(&self) -> Result<(), String> {
        validate_i18n_subtitle_timing_line_key(&self.line_key)?;
        validate_i18n_subtitle_timing_scene_id(&self.scene_id)?;
        if let Some(speaker) = &self.speaker_id {
            validate_ascii_identifier(
                "speaker_id",
                speaker,
                I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_SPEAKER_ID_LEN,
            )?;
        }
        if self.tracks.len() > I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_TRACKS_PER_LINE {
            return Err(format!(
                "line `{}` tracks exceeds limit {I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_TRACKS_PER_LINE}",
                self.line_key
            ));
        }
        for (loc, track) in &self.tracks {
            validate_i18n_subtitle_timing_locale_tag(loc)?;
            if track.locale_tag != *loc {
                return Err(format!(
                    "line `{}` track map key `{loc}` mismatches track.locale_tag `{}`",
                    self.line_key, track.locale_tag
                ));
            }
            track.validate(&self.line_key)?;
        }
        Ok(())
    }
}

/// 字幕与口型时序基线快照。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nSubtitleTimingBaselineSnapshot {
    pub workspace_id: String,
    pub default_locale: String,
    pub revision: u64,
    pub protected_scene_ids: BTreeSet<String>,
    pub locked_locales: BTreeSet<String>,
    pub lines: BTreeMap<String, I18nSubtitleTimingLineSpec>,
}

impl I18nSubtitleTimingBaselineSnapshot {
    pub fn validate(&self) -> Result<(), String> {
        validate_workspace_id(&self.workspace_id)?;
        validate_i18n_subtitle_timing_locale_tag(&self.default_locale)?;
        if self.protected_scene_ids.len() > I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_PROTECTED_SCENES {
            return Err(format!(
                "protected_scene_ids exceeds limit {I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_PROTECTED_SCENES}"
            ));
        }
        for scene_id in &self.protected_scene_ids {
            validate_i18n_subtitle_timing_scene_id(scene_id)?;
        }
        if self.locked_locales.len() > I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_LOCKED_LOCALES {
            return Err(format!(
                "locked_locales exceeds limit {I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_LOCKED_LOCALES}"
            ));
        }
        for loc in &self.locked_locales {
            validate_i18n_subtitle_timing_locale_tag(loc)?;
        }
        if self.lines.len() > I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_LINES {
            return Err(format!(
                "lines exceeds limit {I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_LINES}"
            ));
        }
        for (key, line) in &self.lines {
            if line.line_key != *key {
                return Err(format!(
                    "baseline line map key `{key}` mismatches line.line_key `{}`",
                    line.line_key
                ));
            }
            line.validate()?;
        }
        Ok(())
    }

    pub fn compute_digest_hex(&self) -> Result<String, String> {
        self.validate()?;
        let mut encoded = String::new();
        write_baseline_ron(&mut encoded, self, 0);
        Ok(compute_domain_digest_hex(
            I18N_SUBTITLE_TIMING_DELTA_PATCH_BASELINE_DIGEST_DOMAIN,
            encoded.as_bytes(),
        ))
    }
}

/// 增量差异操作类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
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

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "Add" => Ok(Self::Add),
            "Update" => Ok(Self::Update),
            "Remove" => Ok(Self::Remove),
            _ => Err(format!("unknown I18nSubtitleTimingDeltaOpKind `{raw}`")),
        }
    }
}

/// 受保护集合差异操作类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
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

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "Add" => Ok(Self::Add),
            "Remove" => Ok(Self::Remove),
            _ => Err(format!("unknown I18nSubtitleTimingProtectedOpKind `{raw}`")),
        }
    }
}

/// 默认语种变更差异。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nSubtitleDefaultLocaleDelta {
    pub before: String,
    pub after: String,
}

impl I18nSubtitleDefaultLocaleDelta {
    pub fn validate(&self) -> Result<(), String> {
        validate_i18n_subtitle_timing_locale_tag(&self.before)?;
        validate_i18n_subtitle_timing_locale_tag(&self.after)?;
        if self.before == self.after {
            return Err(String::from(
                "default_locale_delta before and after must differ",
            ));
        }
        Ok(())
    }
}

/// 单条台词时序差异。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nSubtitleTimingLineDelta {
    pub line_key: String,
    pub kind: I18nSubtitleTimingDeltaOpKind,
    pub before: Option<I18nSubtitleTimingLineSpec>,
    pub after: Option<I18nSubtitleTimingLineSpec>,
}

impl I18nSubtitleTimingLineDelta {
    pub fn validate(&self) -> Result<(), String> {
        validate_i18n_subtitle_timing_line_key(&self.line_key)?;
        match self.kind {
            I18nSubtitleTimingDeltaOpKind::Add => {
                if self.before.is_some() {
                    return Err(format!(
                        "line_delta `{}` Add must have before=None",
                        self.line_key
                    ));
                }
                let Some(after) = &self.after else {
                    return Err(format!(
                        "line_delta `{}` Add must have after=Some",
                        self.line_key
                    ));
                };
                if after.line_key != self.line_key {
                    return Err(format!(
                        "line_delta `{}` after.line_key mismatch",
                        self.line_key
                    ));
                }
                after.validate()?;
            }
            I18nSubtitleTimingDeltaOpKind::Update => {
                let (Some(before), Some(after)) = (&self.before, &self.after) else {
                    return Err(format!(
                        "line_delta `{}` Update must have both before and after",
                        self.line_key
                    ));
                };
                if before.line_key != self.line_key || after.line_key != self.line_key {
                    return Err(format!(
                        "line_delta `{}` before/after line_key mismatch",
                        self.line_key
                    ));
                }
                before.validate()?;
                after.validate()?;
                if before == after {
                    return Err(format!(
                        "line_delta `{}` Update before and after must differ",
                        self.line_key
                    ));
                }
            }
            I18nSubtitleTimingDeltaOpKind::Remove => {
                if self.after.is_some() {
                    return Err(format!(
                        "line_delta `{}` Remove must have after=None",
                        self.line_key
                    ));
                }
                let Some(before) = &self.before else {
                    return Err(format!(
                        "line_delta `{}` Remove must have before=Some",
                        self.line_key
                    ));
                };
                if before.line_key != self.line_key {
                    return Err(format!(
                        "line_delta `{}` before.line_key mismatch",
                        self.line_key
                    ));
                }
                before.validate()?;
            }
        }
        Ok(())
    }
}

/// 受保护场景集合变更差异。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nSubtitleProtectedSceneDelta {
    pub scene_id: String,
    pub kind: I18nSubtitleTimingProtectedOpKind,
}

impl I18nSubtitleProtectedSceneDelta {
    pub fn validate(&self) -> Result<(), String> {
        validate_i18n_subtitle_timing_scene_id(&self.scene_id)
    }
}

/// 锁定语种集合变更差异。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nSubtitleLockedLocaleDelta {
    pub locale_tag: String,
    pub kind: I18nSubtitleTimingProtectedOpKind,
}

impl I18nSubtitleLockedLocaleDelta {
    pub fn validate(&self) -> Result<(), String> {
        validate_i18n_subtitle_timing_locale_tag(&self.locale_tag)
    }
}

/// 预检审计结论等级。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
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

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "Approved" => Ok(Self::Approved),
            "Warning" => Ok(Self::Warning),
            "Blocked" => Ok(Self::Blocked),
            _ => Err(format!(
                "unknown I18nSubtitleTimingDeltaPreflightVerdict `{raw}`"
            )),
        }
    }

    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Approved => 0,
            Self::Warning => 1,
            Self::Blocked => 2,
        }
    }
}

/// 预检审计发现严重级别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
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

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "Info" => Ok(Self::Info),
            "Warning" => Ok(Self::Warning),
            "Blocked" => Ok(Self::Blocked),
            _ => Err(format!(
                "unknown I18nSubtitleTimingDeltaAuditSeverity `{raw}`"
            )),
        }
    }
}

/// 单条预检审计发现。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct I18nSubtitleTimingDeltaAuditFinding {
    pub code: String,
    pub severity: I18nSubtitleTimingDeltaAuditSeverity,
    pub target: String,
    pub message: String,
}

impl I18nSubtitleTimingDeltaAuditFinding {
    pub fn validate(&self) -> Result<(), String> {
        validate_required_text("finding.code", &self.code, 64)?;
        validate_required_text("finding.target", &self.target, 256)?;
        validate_required_text(
            "finding.message",
            &self.message,
            I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_TEXT_LEN,
        )
    }
}

/// 补丁预检审计结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nSubtitleTimingDeltaPreflightAudit {
    pub verdict: I18nSubtitleTimingDeltaPreflightVerdict,
    pub findings: Vec<I18nSubtitleTimingDeltaAuditFinding>,
}

impl I18nSubtitleTimingDeltaPreflightAudit {
    pub fn validate(&self) -> Result<(), String> {
        if self.findings.len() > I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_AUDIT_FINDINGS {
            return Err(format!(
                "preflight_audit.findings exceeds limit {I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_AUDIT_FINDINGS}"
            ));
        }
        for finding in &self.findings {
            finding.validate()?;
        }
        Ok(())
    }
}

/// 受保护区域审批门禁选项。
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
    fn validate_token_if_present(&self) -> Result<bool, I18nSubtitleTimingApplyError> {
        if let Some(required) = &self.required_approval_token {
            validate_i18n_subtitle_timing_approval_token(required).map_err(|reason| {
                I18nSubtitleTimingApplyError::ApprovalRejected {
                    code: "INVALID_REQUIRED_APPROVAL_TOKEN",
                    target: String::from("required_approval_token"),
                    reason,
                }
            })?;
        }
        let Some(token) = &self.approval_token else {
            return Ok(false);
        };
        validate_i18n_subtitle_timing_approval_token(token).map_err(|reason| {
            I18nSubtitleTimingApplyError::ApprovalRejected {
                code: "INVALID_APPROVAL_TOKEN",
                target: String::from("approval_token"),
                reason,
            }
        })?;
        if let Some(required) = &self.required_approval_token
            && token != required
        {
            return Err(I18nSubtitleTimingApplyError::ApprovalRejected {
                code: "APPROVAL_TOKEN_MISMATCH",
                target: String::from("approval_token"),
                reason: String::from("provided approval_token does not match required token"),
            });
        }
        Ok(true)
    }

    #[must_use]
    pub fn is_protected_scene_approved(&self, scene_id: &str, token_valid: bool) -> bool {
        token_valid
            && (self.allow_protected_scene_mutation
                || self.approved_protected_scene_ids.contains(scene_id))
    }

    #[must_use]
    pub fn is_locked_locale_approved(&self, locale_tag: &str, token_valid: bool) -> bool {
        token_valid
            && (self.allow_locked_locale_mutation
                || self.approved_locked_locales.contains(locale_tag))
    }
}

/// 补丁统计摘要。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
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

/// 构造补丁快照的辅助参数。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nSubtitleTimingDeltaPatchBuildParams {
    pub patch_id: String,
    pub sequence: u64,
    pub author: String,
    pub reason: String,
    pub prev_audit_hash: Option<String>,
    pub approval_notes: BTreeMap<String, String>,
}

/// 本地化字幕与口型时序增量补丁持久化快照。
#[derive(Debug, Clone, PartialEq, Eq)]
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

/// 补丁重放/应用错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum I18nSubtitleTimingApplyError {
    ApprovalRejected {
        code: &'static str,
        target: String,
        reason: String,
    },
    IntegrityOrBaselineMismatch(String),
}

impl fmt::Display for I18nSubtitleTimingApplyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ApprovalRejected {
                code,
                target,
                reason,
            } => write!(f, "{code} ({target}): {reason}"),
            Self::IntegrityOrBaselineMismatch(msg) => write!(f, "{msg}"),
        }
    }
}

/// 补丁摘要视图。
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

impl I18nSubtitleTimingDeltaPatchSnapshot {
    /// 从两个基线快照构造双层 BLAKE3 闭环的增量补丁快照。
    #[allow(clippy::too_many_arguments)]
    pub fn from_baselines(
        patch_id: &str,
        sequence: u64,
        author: &str,
        reason: &str,
        prev_audit_hash: Option<&str>,
        base: &I18nSubtitleTimingBaselineSnapshot,
        target: &I18nSubtitleTimingBaselineSnapshot,
        approval_notes: BTreeMap<String, String>,
    ) -> Result<Self, String> {
        validate_i18n_subtitle_timing_delta_patch_id(patch_id)?;
        if sequence == 0 {
            return Err(String::from("sequence must be >= 1"));
        }
        validate_required_text(
            "author",
            author,
            I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_ACTOR_LEN,
        )?;
        validate_required_text(
            "reason",
            reason,
            I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_TEXT_LEN,
        )?;
        if let Some(prev) = prev_audit_hash {
            validate_digest_hex("prev_audit_hash", prev)?;
        }
        validate_metadata_map("approval_notes", &approval_notes)?;
        base.validate()?;
        target.validate()?;
        if base.workspace_id != target.workspace_id {
            return Err(format!(
                "workspace_id mismatch: base `{}` vs target `{}`",
                base.workspace_id, target.workspace_id
            ));
        }

        let base_snapshot_blake3_hex = base.compute_digest_hex()?;
        let target_snapshot_blake3_hex = target.compute_digest_hex()?;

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
        all_line_keys.extend(base.lines.keys().cloned());
        all_line_keys.extend(target.lines.keys().cloned());
        for key in all_line_keys {
            match (base.lines.get(&key), target.lines.get(&key)) {
                (None, Some(after)) => {
                    line_deltas.insert(
                        key.clone(),
                        I18nSubtitleTimingLineDelta {
                            line_key: key,
                            kind: I18nSubtitleTimingDeltaOpKind::Add,
                            before: None,
                            after: Some(after.clone()),
                        },
                    );
                }
                (Some(before), None) => {
                    line_deltas.insert(
                        key.clone(),
                        I18nSubtitleTimingLineDelta {
                            line_key: key,
                            kind: I18nSubtitleTimingDeltaOpKind::Remove,
                            before: Some(before.clone()),
                            after: None,
                        },
                    );
                }
                (Some(before), Some(after)) if before != after => {
                    line_deltas.insert(
                        key.clone(),
                        I18nSubtitleTimingLineDelta {
                            line_key: key,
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
        for scene in target
            .protected_scene_ids
            .difference(&base.protected_scene_ids)
        {
            protected_scene_deltas.insert(
                scene.clone(),
                I18nSubtitleProtectedSceneDelta {
                    scene_id: scene.clone(),
                    kind: I18nSubtitleTimingProtectedOpKind::Add,
                },
            );
        }
        for scene in base
            .protected_scene_ids
            .difference(&target.protected_scene_ids)
        {
            protected_scene_deltas.insert(
                scene.clone(),
                I18nSubtitleProtectedSceneDelta {
                    scene_id: scene.clone(),
                    kind: I18nSubtitleTimingProtectedOpKind::Remove,
                },
            );
        }

        let mut locked_locale_deltas = BTreeMap::new();
        for loc in target.locked_locales.difference(&base.locked_locales) {
            locked_locale_deltas.insert(
                loc.clone(),
                I18nSubtitleLockedLocaleDelta {
                    locale_tag: loc.clone(),
                    kind: I18nSubtitleTimingProtectedOpKind::Add,
                },
            );
        }
        for loc in base.locked_locales.difference(&target.locked_locales) {
            locked_locale_deltas.insert(
                loc.clone(),
                I18nSubtitleLockedLocaleDelta {
                    locale_tag: loc.clone(),
                    kind: I18nSubtitleTimingProtectedOpKind::Remove,
                },
            );
        }

        let stats = compute_stats(
            default_locale_delta.as_ref(),
            &line_deltas,
            &protected_scene_deltas,
            &locked_locale_deltas,
        );
        let preflight_audit = compute_preflight_audit(
            &base.protected_scene_ids,
            &base.locked_locales,
            &line_deltas,
            &protected_scene_deltas,
            &locked_locale_deltas,
        );

        let mut snap = Self {
            schema_version: I18N_SUBTITLE_TIMING_DELTA_PATCH_SCHEMA_VERSION,
            patch_id: patch_id.to_owned(),
            sequence,
            workspace_id: base.workspace_id.clone(),
            base_revision: base.revision,
            target_revision: target.revision,
            base_snapshot_blake3_hex,
            target_snapshot_blake3_hex,
            prev_audit_hash: prev_audit_hash.map(ToOwned::to_owned),
            author: author.to_owned(),
            reason: reason.to_owned(),
            protected_scene_ids: base.protected_scene_ids.clone(),
            locked_locales: base.locked_locales.clone(),
            default_locale_delta,
            line_deltas,
            protected_scene_deltas,
            locked_locale_deltas,
            approval_notes,
            stats,
            preflight_audit,
            content_blake3_hex: String::new(),
            audit_hash: String::new(),
        };
        snap.content_blake3_hex = snap.compute_content_blake3_hex()?;
        snap.audit_hash = snap.compute_audit_hash()?;
        snap.validate()?;
        Ok(snap)
    }

    pub fn compute_content_blake3_hex(&self) -> Result<String, String> {
        self.validate_fields()?;
        let mut encoded = String::new();
        write_content_digest_view_ron(&mut encoded, self);
        Ok(compute_domain_digest_hex(
            I18N_SUBTITLE_TIMING_DELTA_PATCH_CONTENT_DIGEST_DOMAIN,
            encoded.as_bytes(),
        ))
    }

    pub fn compute_audit_hash(&self) -> Result<String, String> {
        self.validate_fields()?;
        validate_digest_hex("content_blake3_hex", &self.content_blake3_hex)?;
        let mut encoded = String::new();
        write_audit_chain_digest_view_ron(&mut encoded, self);
        Ok(compute_domain_digest_hex(
            I18N_SUBTITLE_TIMING_DELTA_PATCH_AUDIT_CHAIN_DIGEST_DOMAIN,
            encoded.as_bytes(),
        ))
    }

    fn validate_fields(&self) -> Result<(), String> {
        if self.schema_version != I18N_SUBTITLE_TIMING_DELTA_PATCH_SCHEMA_VERSION {
            return Err(format!(
                "unsupported schema_version {} (expected {I18N_SUBTITLE_TIMING_DELTA_PATCH_SCHEMA_VERSION})",
                self.schema_version
            ));
        }
        validate_i18n_subtitle_timing_delta_patch_id(&self.patch_id)?;
        if self.sequence == 0 {
            return Err(String::from("sequence must be >= 1"));
        }
        validate_workspace_id(&self.workspace_id)?;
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
            return Err(format!(
                "protected_scene_ids exceeds limit {I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_PROTECTED_SCENES}"
            ));
        }
        for s in &self.protected_scene_ids {
            validate_i18n_subtitle_timing_scene_id(s)?;
        }
        if self.locked_locales.len() > I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_LOCKED_LOCALES {
            return Err(format!(
                "locked_locales exceeds limit {I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_LOCKED_LOCALES}"
            ));
        }
        for l in &self.locked_locales {
            validate_i18n_subtitle_timing_locale_tag(l)?;
        }
        if let Some(d) = &self.default_locale_delta {
            d.validate()?;
        }
        let total_delta_entries = self.line_deltas.len()
            + self.protected_scene_deltas.len()
            + self.locked_locale_deltas.len();
        if total_delta_entries > I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_DELTAS {
            return Err(format!(
                "delta entries {total_delta_entries} exceed limit {I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_DELTAS}"
            ));
        }
        for (k, d) in &self.line_deltas {
            if d.line_key != *k {
                return Err(format!("line_deltas map key `{k}` mismatches line_key"));
            }
            d.validate()?;
        }
        for (k, d) in &self.protected_scene_deltas {
            if d.scene_id != *k {
                return Err(format!(
                    "protected_scene_deltas map key `{k}` mismatches scene_id"
                ));
            }
            d.validate()?;
        }
        for (k, d) in &self.locked_locale_deltas {
            if d.locale_tag != *k {
                return Err(format!(
                    "locked_locale_deltas map key `{k}` mismatches locale_tag"
                ));
            }
            d.validate()?;
        }
        validate_metadata_map("approval_notes", &self.approval_notes)?;
        self.preflight_audit.validate()?;
        Ok(())
    }

    pub fn validate(&self) -> Result<(), String> {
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
            return Err(format!(
                "patch `{}` stats mismatch: expected {expected_stats:?}, actual {:?}",
                self.patch_id, self.stats
            ));
        }

        let actual_content = self.compute_content_blake3_hex()?;
        if actual_content != self.content_blake3_hex {
            return Err(format!(
                "patch `{}` content_blake3_hex mismatch: expected {}, actual {actual_content}",
                self.patch_id, self.content_blake3_hex
            ));
        }

        let actual_audit = self.compute_audit_hash()?;
        if actual_audit != self.audit_hash {
            return Err(format!(
                "patch `{}` audit_hash mismatch: expected {}, actual {actual_audit}",
                self.patch_id, self.audit_hash
            ));
        }
        Ok(())
    }

    /// 校验当前补丁的受保护区域门禁。
    pub fn check_protected_approval(
        &self,
        options: &I18nSubtitleTimingDeltaApprovalOptions,
    ) -> Result<(), I18nSubtitleTimingApplyError> {
        let token_valid = options.validate_token_if_present()?;

        for (scene_id, delta) in &self.protected_scene_deltas {
            if delta.kind == I18nSubtitleTimingProtectedOpKind::Remove
                && !options.is_protected_scene_approved(scene_id, token_valid)
            {
                return Err(I18nSubtitleTimingApplyError::ApprovalRejected {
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
                return Err(I18nSubtitleTimingApplyError::ApprovalRejected {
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
                return Err(I18nSubtitleTimingApplyError::ApprovalRejected {
                    code: "PROTECTED_SCENE_MUTATION_BLOCKED",
                    target: format!("{}/{line_key}", before.scene_id),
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
                return Err(I18nSubtitleTimingApplyError::ApprovalRejected {
                    code: "PROTECTED_SCENE_MUTATION_BLOCKED",
                    target: format!("{}/{line_key}", after.scene_id),
                    reason: format!(
                        "{} on line {line_key:?} targeting protected scene {:?} requires explicit approval_token",
                        delta.kind.as_str(),
                        after.scene_id
                    ),
                });
            }

            let touched_locales = collect_touched_locked_locales(delta, &self.locked_locales);
            for loc in touched_locales {
                if !options.is_locked_locale_approved(&loc, token_valid) {
                    return Err(I18nSubtitleTimingApplyError::ApprovalRejected {
                        code: "LOCKED_LOCALE_MUTATION_BLOCKED",
                        target: format!("{line_key}@{loc}"),
                        reason: format!(
                            "{} modifies locked locale {loc:?} on line {line_key:?} without approval_token",
                            delta.kind.as_str()
                        ),
                    });
                }
            }
        }

        Ok(())
    }

    /// 零副作用将补丁重放到给定基线快照并校验目标 BLAKE3。
    pub fn apply_to_baseline(
        &self,
        base: &I18nSubtitleTimingBaselineSnapshot,
        options: &I18nSubtitleTimingDeltaApprovalOptions,
    ) -> Result<I18nSubtitleTimingBaselineSnapshot, I18nSubtitleTimingApplyError> {
        self.validate()
            .map_err(I18nSubtitleTimingApplyError::IntegrityOrBaselineMismatch)?;
        base.validate()
            .map_err(I18nSubtitleTimingApplyError::IntegrityOrBaselineMismatch)?;

        if base.workspace_id != self.workspace_id {
            return Err(I18nSubtitleTimingApplyError::IntegrityOrBaselineMismatch(
                format!(
                    "workspace_id mismatch: baseline `{}` vs patch `{}`",
                    base.workspace_id, self.workspace_id
                ),
            ));
        }
        if base.revision != self.base_revision {
            return Err(I18nSubtitleTimingApplyError::IntegrityOrBaselineMismatch(
                format!(
                    "base_revision mismatch: baseline {} vs patch {}",
                    base.revision, self.base_revision
                ),
            ));
        }
        if !options.allow_revision_regression && self.target_revision < self.base_revision {
            return Err(I18nSubtitleTimingApplyError::ApprovalRejected {
                code: "REVISION_REGRESSION_BLOCKED",
                target: self.patch_id.clone(),
                reason: format!(
                    "target_revision {} < base_revision {}",
                    self.target_revision, self.base_revision
                ),
            });
        }
        if !options.allow_noop_patch && self.stats.total_changes == 0 {
            return Err(I18nSubtitleTimingApplyError::ApprovalRejected {
                code: "NOOP_PATCH_BLOCKED",
                target: self.patch_id.clone(),
                reason: String::from("patch has 0 changes and allow_noop_patch=false"),
            });
        }

        let actual_base_digest = base
            .compute_digest_hex()
            .map_err(I18nSubtitleTimingApplyError::IntegrityOrBaselineMismatch)?;
        if actual_base_digest != self.base_snapshot_blake3_hex {
            return Err(I18nSubtitleTimingApplyError::IntegrityOrBaselineMismatch(
                format!(
                    "base_snapshot_blake3_hex mismatch: expected {}, actual {actual_base_digest}",
                    self.base_snapshot_blake3_hex
                ),
            ));
        }

        self.check_protected_approval(options)?;

        let mut next = base.clone();
        next.revision = self.target_revision;

        if let Some(d) = &self.default_locale_delta {
            if next.default_locale != d.before {
                return Err(I18nSubtitleTimingApplyError::IntegrityOrBaselineMismatch(
                    format!(
                        "default_locale before mismatch: baseline `{}` vs patch `{}`",
                        next.default_locale, d.before
                    ),
                ));
            }
            next.default_locale = d.after.clone();
        }

        for (scene_id, delta) in &self.protected_scene_deltas {
            match delta.kind {
                I18nSubtitleTimingProtectedOpKind::Add => {
                    next.protected_scene_ids.insert(scene_id.clone());
                }
                I18nSubtitleTimingProtectedOpKind::Remove => {
                    next.protected_scene_ids.remove(scene_id);
                }
            }
        }

        for (locale_tag, delta) in &self.locked_locale_deltas {
            match delta.kind {
                I18nSubtitleTimingProtectedOpKind::Add => {
                    next.locked_locales.insert(locale_tag.clone());
                }
                I18nSubtitleTimingProtectedOpKind::Remove => {
                    next.locked_locales.remove(locale_tag);
                }
            }
        }

        for (line_key, delta) in &self.line_deltas {
            match delta.kind {
                I18nSubtitleTimingDeltaOpKind::Add => {
                    if next.lines.contains_key(line_key) {
                        return Err(I18nSubtitleTimingApplyError::IntegrityOrBaselineMismatch(
                            format!("line `{line_key}` already exists for Add delta"),
                        ));
                    }
                    if let Some(after) = &delta.after {
                        next.lines.insert(line_key.clone(), after.clone());
                    }
                }
                I18nSubtitleTimingDeltaOpKind::Update => {
                    let existing = next.lines.get(line_key);
                    if existing != delta.before.as_ref() {
                        return Err(I18nSubtitleTimingApplyError::IntegrityOrBaselineMismatch(
                            format!("line `{line_key}` before snapshot mismatch for Update delta"),
                        ));
                    }
                    if let Some(after) = &delta.after {
                        next.lines.insert(line_key.clone(), after.clone());
                    }
                }
                I18nSubtitleTimingDeltaOpKind::Remove => {
                    let existing = next.lines.get(line_key);
                    if existing != delta.before.as_ref() {
                        return Err(I18nSubtitleTimingApplyError::IntegrityOrBaselineMismatch(
                            format!("line `{line_key}` before snapshot mismatch for Remove delta"),
                        ));
                    }
                    next.lines.remove(line_key);
                }
            }
        }

        let actual_target_digest = next
            .compute_digest_hex()
            .map_err(I18nSubtitleTimingApplyError::IntegrityOrBaselineMismatch)?;
        if actual_target_digest != self.target_snapshot_blake3_hex {
            return Err(I18nSubtitleTimingApplyError::IntegrityOrBaselineMismatch(
                format!(
                    "target_snapshot_blake3_hex mismatch: expected {}, actual {actual_target_digest}",
                    self.target_snapshot_blake3_hex
                ),
            ));
        }

        Ok(next)
    }

    #[must_use]
    pub fn summary(&self) -> I18nSubtitleTimingDeltaPatchSummary {
        I18nSubtitleTimingDeltaPatchSummary {
            patch_id: self.patch_id.clone(),
            sequence: self.sequence,
            workspace_id: self.workspace_id.clone(),
            base_revision: self.base_revision,
            target_revision: self.target_revision,
            total_changes: self.stats.total_changes,
            verdict: self.preflight_audit.verdict,
            content_blake3_hex: self.content_blake3_hex.clone(),
            audit_hash: self.audit_hash.clone(),
        }
    }
}

// ============================================================================
// Stats, Preflight Audit, Digests & Validators
// ============================================================================

fn collect_touched_locked_locales(
    delta: &I18nSubtitleTimingLineDelta,
    locked_locales: &BTreeSet<String>,
) -> BTreeSet<String> {
    let mut touched = BTreeSet::new();
    match delta.kind {
        I18nSubtitleTimingDeltaOpKind::Add => {
            if let Some(after) = &delta.after {
                for loc in after.tracks.keys() {
                    if locked_locales.contains(loc) {
                        touched.insert(loc.clone());
                    }
                }
            }
        }
        I18nSubtitleTimingDeltaOpKind::Remove => {
            if let Some(before) = &delta.before {
                for loc in before.tracks.keys() {
                    if locked_locales.contains(loc) {
                        touched.insert(loc.clone());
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
                        touched.insert(loc);
                    }
                }
            }
        }
    }
    touched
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
                target: format!("{}/{line_key}", before.scene_id),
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
                target: format!("{}/{line_key}", after.scene_id),
                message: format!(
                    "{} targets line {line_key:?} in protected scene {:?}",
                    delta.kind.as_str(),
                    after.scene_id
                ),
            });
        }

        for loc in collect_touched_locked_locales(delta, locked_locales) {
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

fn compute_domain_digest_hex(domain: &[u8], payload: &[u8]) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(domain);
    hasher.write_bytes(payload);
    hash_to_hex(&hasher.finalize())
}

#[must_use]
pub fn i18n_subtitle_timing_delta_patch_history_file_name(sequence: u64) -> String {
    format!("seq_{sequence:020}.{I18N_SUBTITLE_TIMING_DELTA_PATCH_FILE_EXTENSION}")
}

#[must_use]
pub fn parse_i18n_subtitle_timing_delta_patch_history_sequence(file_name: &str) -> Option<u64> {
    let rest = file_name.strip_prefix("seq_")?;
    let digits = rest.strip_suffix(".ron")?;
    if digits.len() != 20 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse::<u64>().ok().filter(|&s| s >= 1)
}

pub fn validate_i18n_subtitle_timing_delta_patch_id(patch_id: &str) -> Result<(), String> {
    if patch_id.len() < I18N_SUBTITLE_TIMING_DELTA_PATCH_MIN_ID_LEN
        || patch_id.len() > I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_ID_LEN
    {
        return Err(format!(
            "patch_id: length must be in {I18N_SUBTITLE_TIMING_DELTA_PATCH_MIN_ID_LEN}..={I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_ID_LEN}"
        ));
    }
    validate_ascii_identifier(
        "patch_id",
        patch_id,
        I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_ID_LEN,
    )
}

pub fn validate_i18n_subtitle_timing_locale_tag(locale_tag: &str) -> Result<(), String> {
    if locale_tag.is_empty() || locale_tag.len() > I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_LOCALE_LEN {
        return Err(format!(
            "locale_tag: length must be in 1..={I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_LOCALE_LEN}"
        ));
    }
    let normalized_sep = locale_tag.trim().replace('_', "-");
    let parts: Vec<&str> = normalized_sep.split('-').collect();
    if parts.is_empty() || parts.len() > 4 {
        return Err(format!(
            "locale_tag: {locale_tag:?} must contain 1..=4 hyphen-separated subtags"
        ));
    }
    let lang = parts[0];
    if !(2..=3).contains(&lang.len()) || !lang.bytes().all(|b| b.is_ascii_alphabetic()) {
        return Err(format!(
            "locale_tag: primary language subtag in {locale_tag:?} must be 2..=3 ASCII letters"
        ));
    }
    let mut canonical = String::with_capacity(normalized_sep.len());
    canonical.push_str(&lang.to_ascii_lowercase());
    for subtag in &parts[1..] {
        if subtag.is_empty()
            || subtag.len() > 8
            || !subtag.bytes().all(|b| b.is_ascii_alphanumeric())
        {
            return Err(format!(
                "locale_tag: invalid subtag {subtag:?} in {locale_tag:?}"
            ));
        }
        canonical.push('-');
        if subtag.len() == 4 && subtag.bytes().all(|b| b.is_ascii_alphabetic()) {
            let mut chars = subtag.chars();
            if let Some(first) = chars.next() {
                canonical.push(first.to_ascii_uppercase());
                for ch in chars {
                    canonical.push(ch.to_ascii_lowercase());
                }
            }
        } else if (subtag.len() == 2 && subtag.bytes().all(|b| b.is_ascii_alphabetic()))
            || (subtag.len() == 3 && subtag.bytes().all(|b| b.is_ascii_digit()))
        {
            canonical.push_str(&subtag.to_ascii_uppercase());
        } else {
            canonical.push_str(&subtag.to_ascii_lowercase());
        }
    }
    if canonical != locale_tag {
        return Err(format!(
            "locale_tag: expected canonical BCP-47 tag {canonical:?}, got {locale_tag:?}"
        ));
    }
    Ok(())
}

pub fn validate_i18n_subtitle_timing_line_key(line_key: &str) -> Result<(), String> {
    validate_ascii_identifier(
        "line_key",
        line_key,
        I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_LINE_KEY_LEN,
    )
}

pub fn validate_i18n_subtitle_timing_scene_id(scene_id: &str) -> Result<(), String> {
    validate_ascii_identifier(
        "scene_id",
        scene_id,
        I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_SCENE_ID_LEN,
    )
}

pub fn validate_i18n_subtitle_timing_approval_token(token: &str) -> Result<(), String> {
    if token.len() < I18N_SUBTITLE_TIMING_DELTA_PATCH_MIN_APPROVAL_TOKEN_LEN
        || token.len() > I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_APPROVAL_TOKEN_LEN
    {
        return Err(format!(
            "approval_token: length must be in {I18N_SUBTITLE_TIMING_DELTA_PATCH_MIN_APPROVAL_TOKEN_LEN}..={I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_APPROVAL_TOKEN_LEN}"
        ));
    }
    if !token
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':' | b'.'))
    {
        return Err(String::from(
            "approval_token: must contain only ASCII [A-Za-z0-9-_:.]",
        ));
    }
    Ok(())
}

fn validate_workspace_id(value: &str) -> Result<(), String> {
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
) -> Result<(), String> {
    if value.is_empty() || value.len() > max_len {
        return Err(format!("{field}: length must be in 1..={max_len}"));
    }
    if value.starts_with('/') || value.ends_with('/') || value.contains("..") {
        return Err(format!(
            "{field}: must not contain leading/trailing '/' or '..'"
        ));
    }
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/' | b':'))
    {
        return Err(format!(
            "{field}: must contain only ASCII alphanumeric or '_', '-', '.', '/', ':'"
        ));
    }
    Ok(())
}

fn validate_required_text(field: &'static str, value: &str, max_len: usize) -> Result<(), String> {
    let trimmed = value.trim();
    if trimmed.is_empty() || value.len() > max_len {
        return Err(format!("{field}: must be non-empty and <= {max_len} bytes"));
    }
    if value.bytes().any(|b| b < 0x20 && b != b'\t') {
        return Err(format!(
            "{field}: must not contain ASCII control characters"
        ));
    }
    Ok(())
}

fn validate_digest_hex(field: &'static str, value: &str) -> Result<(), String> {
    if value.len() != DIGEST_HEX_LEN
        || !value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(format!(
            "{field}: expected 64 lowercase hex chars, got `{value}`"
        ));
    }
    Ok(())
}

fn validate_metadata_map(
    field: &'static str,
    map: &BTreeMap<String, String>,
) -> Result<(), String> {
    if map.len() > MAX_KV_COUNT {
        return Err(format!(
            "{field}: count {} exceeds limit {MAX_KV_COUNT}",
            map.len()
        ));
    }
    for (k, v) in map {
        validate_required_text(field, k, MAX_KV_KEY_LEN)?;
        validate_required_text(field, v, MAX_KV_VALUE_LEN)?;
    }
    Ok(())
}

// ============================================================================
// Atomic File I/O & Store Persistence Helpers
// ============================================================================

/// 原子写入 LF 文本文件（写 `.tmp` 并重命名覆盖目标）。
pub fn write_i18n_subtitle_timing_delta_patch_atomic_lf(
    path: &Path,
    content: &str,
) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|err| format!("failed to create directory `{}`: {err}", parent.display()))?;
    }
    let normalized = content.replace("\r\n", "\n");
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("output");
    let tmp_path = path.with_file_name(format!(
        "{file_name}{I18N_SUBTITLE_TIMING_DELTA_PATCH_TEMP_SUFFIX}"
    ));
    fs::write(&tmp_path, normalized.as_bytes())
        .map_err(|err| format!("failed to write temp file `{}`: {err}", tmp_path.display()))?;
    fs::rename(&tmp_path, path).map_err(|err| {
        let _ = fs::remove_file(&tmp_path);
        format!(
            "failed to rename `{}` -> `{}`: {err}",
            tmp_path.display(),
            path.display()
        )
    })
}

/// 将已校验的补丁快照原子写入存储目录（同步更新活跃文件、备份文件与历史目录）。
pub fn save_i18n_subtitle_timing_delta_patch_snapshot(
    store_dir: &Path,
    snap: &I18nSubtitleTimingDeltaPatchSnapshot,
) -> Result<PathBuf, String> {
    let ron_text = serialize_i18n_subtitle_timing_snapshot_to_canonical_ron(snap)?;
    let history_dir = store_dir.join(I18N_SUBTITLE_TIMING_DELTA_PATCH_HISTORY_DIR_NAME);
    let quarantine_dir = store_dir.join(I18N_SUBTITLE_TIMING_DELTA_PATCH_QUARANTINE_DIR_NAME);
    fs::create_dir_all(&history_dir)
        .map_err(|err| format!("failed to create history dir: {err}"))?;
    fs::create_dir_all(&quarantine_dir)
        .map_err(|err| format!("failed to create quarantine dir: {err}"))?;

    let active_path = store_dir.join(I18N_SUBTITLE_TIMING_DELTA_PATCH_ACTIVE_FILE_NAME);
    if active_path.is_file() {
        let bak_path = store_dir.join(format!(
            "{I18N_SUBTITLE_TIMING_DELTA_PATCH_ACTIVE_FILE_NAME}{I18N_SUBTITLE_TIMING_DELTA_PATCH_BACKUP_SUFFIX}"
        ));
        let prev_bytes = fs::read_to_string(&active_path)
            .map_err(|err| format!("failed to read previous active snapshot: {err}"))?;
        write_i18n_subtitle_timing_delta_patch_atomic_lf(&bak_path, &prev_bytes)?;
    }
    let history_path = history_dir.join(i18n_subtitle_timing_delta_patch_history_file_name(
        snap.sequence,
    ));
    write_i18n_subtitle_timing_delta_patch_atomic_lf(&history_path, &ron_text)?;
    write_i18n_subtitle_timing_delta_patch_atomic_lf(&active_path, &ron_text)?;
    Ok(active_path)
}

// ============================================================================
// Canonical RON Serialization (Exact Match to Persist canonical_pretty_config)
// ============================================================================

/// 将补丁快照序列化为规范 LF RON 文本。
pub fn serialize_i18n_subtitle_timing_snapshot_to_canonical_ron(
    snap: &I18nSubtitleTimingDeltaPatchSnapshot,
) -> Result<String, String> {
    snap.validate()?;
    let mut out = String::new();
    write_snapshot_ron(&mut out, snap, 0);
    out.push('\n');
    Ok(out)
}

/// 将基线快照序列化为规范 LF RON 文本。
pub fn serialize_i18n_subtitle_timing_baseline_to_canonical_ron(
    base: &I18nSubtitleTimingBaselineSnapshot,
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

fn write_subtitle_cue_ron(out: &mut String, cue: &I18nSubtitleCueSpec, depth: usize) {
    out.push_str("(\n");
    push_indent(out, depth + 1);
    let _ = writeln!(out, "start_ms: {},", cue.start_ms);
    push_indent(out, depth + 1);
    let _ = writeln!(out, "end_ms: {},", cue.end_ms);
    push_indent(out, depth + 1);
    let _ = writeln!(out, "subtitle_key: {},", ron_escape_str(&cue.subtitle_key));
    push_indent(out, depth + 1);
    let _ = writeln!(out, "line_count: {},", cue.line_count);
    push_indent(out, depth + 1);
    let _ = writeln!(out, "char_count: {},", cue.char_count);
    push_indent(out, depth);
    out.push(')');
}

fn write_lip_sync_cue_ron(out: &mut String, cue: &I18nSubtitleLipSyncCueSpec, depth: usize) {
    out.push_str("(\n");
    push_indent(out, depth + 1);
    let _ = writeln!(out, "at_ms: {},", cue.at_ms);
    push_indent(out, depth + 1);
    let _ = writeln!(out, "duration_ms: {},", cue.duration_ms);
    push_indent(out, depth + 1);
    let _ = writeln!(out, "viseme: {},", cue.viseme.as_str());
    push_indent(out, depth + 1);
    let _ = writeln!(out, "weight_permille: {},", cue.weight_permille);
    push_indent(out, depth);
    out.push(')');
}

fn write_track_timing_ron(out: &mut String, track: &I18nSubtitleTrackTimingSpec, depth: usize) {
    out.push_str("(\n");
    push_indent(out, depth + 1);
    let _ = writeln!(out, "locale_tag: {},", ron_escape_str(&track.locale_tag));
    push_indent(out, depth + 1);
    let _ = writeln!(out, "track_duration_ms: {},", track.track_duration_ms);
    push_indent(out, depth + 1);
    let _ = writeln!(out, "max_lines: {},", track.max_lines);
    push_indent(out, depth + 1);
    let _ = writeln!(out, "max_cps_bps: {},", track.max_cps_bps);
    push_indent(out, depth + 1);
    let _ = writeln!(out, "min_gap_ms: {},", track.min_gap_ms);
    push_indent(out, depth + 1);
    out.push_str("subtitle_cues: ");
    if track.subtitle_cues.is_empty() {
        out.push_str("[],\n");
    } else {
        out.push_str("[\n");
        for cue in &track.subtitle_cues {
            push_indent(out, depth + 2);
            write_subtitle_cue_ron(out, cue, depth + 2);
            out.push_str(",\n");
        }
        push_indent(out, depth + 1);
        out.push_str("],\n");
    }
    push_indent(out, depth + 1);
    out.push_str("lip_sync_cues: ");
    if track.lip_sync_cues.is_empty() {
        out.push_str("[],\n");
    } else {
        out.push_str("[\n");
        for cue in &track.lip_sync_cues {
            push_indent(out, depth + 2);
            write_lip_sync_cue_ron(out, cue, depth + 2);
            out.push_str(",\n");
        }
        push_indent(out, depth + 1);
        out.push_str("],\n");
    }
    push_indent(out, depth);
    out.push(')');
}

fn write_line_spec_ron(out: &mut String, line: &I18nSubtitleTimingLineSpec, depth: usize) {
    out.push_str("(\n");
    push_indent(out, depth + 1);
    let _ = writeln!(out, "line_key: {},", ron_escape_str(&line.line_key));
    push_indent(out, depth + 1);
    let _ = writeln!(out, "scene_id: {},", ron_escape_str(&line.scene_id));
    push_indent(out, depth + 1);
    match &line.speaker_id {
        Some(s) => {
            let _ = writeln!(out, "speaker_id: Some({}),", ron_escape_str(s));
        }
        None => out.push_str("speaker_id: None,\n"),
    }
    push_indent(out, depth + 1);
    out.push_str("tracks: ");
    if line.tracks.is_empty() {
        out.push_str("{},\n");
    } else {
        out.push_str("{\n");
        for (loc, track) in &line.tracks {
            push_indent(out, depth + 2);
            out.push_str(&ron_escape_str(loc));
            out.push_str(": ");
            write_track_timing_ron(out, track, depth + 2);
            out.push_str(",\n");
        }
        push_indent(out, depth + 1);
        out.push_str("},\n");
    }
    push_indent(out, depth);
    out.push(')');
}

fn write_baseline_ron(out: &mut String, b: &I18nSubtitleTimingBaselineSnapshot, depth: usize) {
    out.push_str("(\n");
    push_indent(out, depth + 1);
    let _ = writeln!(out, "workspace_id: {},", ron_escape_str(&b.workspace_id));
    push_indent(out, depth + 1);
    let _ = writeln!(
        out,
        "default_locale: {},",
        ron_escape_str(&b.default_locale)
    );
    push_indent(out, depth + 1);
    let _ = writeln!(out, "revision: {},", b.revision);
    push_indent(out, depth + 1);
    out.push_str("protected_scene_ids: ");
    write_string_set_ron(out, &b.protected_scene_ids, depth + 1);
    out.push_str(",\n");
    push_indent(out, depth + 1);
    out.push_str("locked_locales: ");
    write_string_set_ron(out, &b.locked_locales, depth + 1);
    out.push_str(",\n");
    push_indent(out, depth + 1);
    out.push_str("lines: ");
    if b.lines.is_empty() {
        out.push_str("{},\n");
    } else {
        out.push_str("{\n");
        for (k, line) in &b.lines {
            push_indent(out, depth + 2);
            out.push_str(&ron_escape_str(k));
            out.push_str(": ");
            write_line_spec_ron(out, line, depth + 2);
            out.push_str(",\n");
        }
        push_indent(out, depth + 1);
        out.push_str("},\n");
    }
    push_indent(out, depth);
    out.push(')');
}

fn write_default_locale_delta_ron(
    out: &mut String,
    d: &I18nSubtitleDefaultLocaleDelta,
    depth: usize,
) {
    out.push_str("(\n");
    push_indent(out, depth + 1);
    let _ = writeln!(out, "before: {},", ron_escape_str(&d.before));
    push_indent(out, depth + 1);
    let _ = writeln!(out, "after: {},", ron_escape_str(&d.after));
    push_indent(out, depth);
    out.push(')');
}

fn write_line_delta_ron(out: &mut String, d: &I18nSubtitleTimingLineDelta, depth: usize) {
    out.push_str("(\n");
    push_indent(out, depth + 1);
    let _ = writeln!(out, "line_key: {},", ron_escape_str(&d.line_key));
    push_indent(out, depth + 1);
    let _ = writeln!(out, "kind: {},", d.kind.as_str());
    push_indent(out, depth + 1);
    out.push_str("before: ");
    match &d.before {
        Some(line) => {
            out.push_str("Some(");
            write_line_spec_ron(out, line, depth + 1);
            out.push(')');
        }
        None => out.push_str("None"),
    }
    out.push_str(",\n");
    push_indent(out, depth + 1);
    out.push_str("after: ");
    match &d.after {
        Some(line) => {
            out.push_str("Some(");
            write_line_spec_ron(out, line, depth + 1);
            out.push(')');
        }
        None => out.push_str("None"),
    }
    out.push_str(",\n");
    push_indent(out, depth);
    out.push(')');
}

fn write_protected_scene_delta_ron(
    out: &mut String,
    d: &I18nSubtitleProtectedSceneDelta,
    depth: usize,
) {
    out.push_str("(\n");
    push_indent(out, depth + 1);
    let _ = writeln!(out, "scene_id: {},", ron_escape_str(&d.scene_id));
    push_indent(out, depth + 1);
    let _ = writeln!(out, "kind: {},", d.kind.as_str());
    push_indent(out, depth);
    out.push(')');
}

fn write_locked_locale_delta_ron(
    out: &mut String,
    d: &I18nSubtitleLockedLocaleDelta,
    depth: usize,
) {
    out.push_str("(\n");
    push_indent(out, depth + 1);
    let _ = writeln!(out, "locale_tag: {},", ron_escape_str(&d.locale_tag));
    push_indent(out, depth + 1);
    let _ = writeln!(out, "kind: {},", d.kind.as_str());
    push_indent(out, depth);
    out.push(')');
}

fn write_stats_ron(out: &mut String, s: &I18nSubtitleTimingDeltaPatchStats, depth: usize) {
    out.push_str("(\n");
    push_indent(out, depth + 1);
    let _ = writeln!(out, "default_locale_changed: {},", s.default_locale_changed);
    push_indent(out, depth + 1);
    let _ = writeln!(out, "lines_added: {},", s.lines_added);
    push_indent(out, depth + 1);
    let _ = writeln!(out, "lines_updated: {},", s.lines_updated);
    push_indent(out, depth + 1);
    let _ = writeln!(out, "lines_removed: {},", s.lines_removed);
    push_indent(out, depth + 1);
    let _ = writeln!(out, "tracks_upserted: {},", s.tracks_upserted);
    push_indent(out, depth + 1);
    let _ = writeln!(out, "tracks_removed: {},", s.tracks_removed);
    push_indent(out, depth + 1);
    let _ = writeln!(out, "protected_scenes_added: {},", s.protected_scenes_added);
    push_indent(out, depth + 1);
    let _ = writeln!(
        out,
        "protected_scenes_removed: {},",
        s.protected_scenes_removed
    );
    push_indent(out, depth + 1);
    let _ = writeln!(out, "locked_locales_added: {},", s.locked_locales_added);
    push_indent(out, depth + 1);
    let _ = writeln!(out, "locked_locales_removed: {},", s.locked_locales_removed);
    push_indent(out, depth + 1);
    let _ = writeln!(out, "total_changes: {},", s.total_changes);
    push_indent(out, depth);
    out.push(')');
}

fn write_audit_finding_ron(
    out: &mut String,
    f: &I18nSubtitleTimingDeltaAuditFinding,
    depth: usize,
) {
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
    a: &I18nSubtitleTimingDeltaPreflightAudit,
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
    default_locale_delta: Option<&I18nSubtitleDefaultLocaleDelta>,
    line_deltas: &BTreeMap<String, I18nSubtitleTimingLineDelta>,
    protected_scene_deltas: &BTreeMap<String, I18nSubtitleProtectedSceneDelta>,
    locked_locale_deltas: &BTreeMap<String, I18nSubtitleLockedLocaleDelta>,
    depth: usize,
) {
    push_indent(out, depth + 1);
    out.push_str("default_locale_delta: ");
    match default_locale_delta {
        Some(d) => {
            out.push_str("Some(");
            write_default_locale_delta_ron(out, d, depth + 1);
            out.push(')');
        }
        None => out.push_str("None"),
    }
    out.push_str(",\n");

    push_indent(out, depth + 1);
    out.push_str("line_deltas: ");
    if line_deltas.is_empty() {
        out.push_str("{},\n");
    } else {
        out.push_str("{\n");
        for (k, d) in line_deltas {
            push_indent(out, depth + 2);
            out.push_str(&ron_escape_str(k));
            out.push_str(": ");
            write_line_delta_ron(out, d, depth + 2);
            out.push_str(",\n");
        }
        push_indent(out, depth + 1);
        out.push_str("},\n");
    }

    push_indent(out, depth + 1);
    out.push_str("protected_scene_deltas: ");
    if protected_scene_deltas.is_empty() {
        out.push_str("{},\n");
    } else {
        out.push_str("{\n");
        for (k, d) in protected_scene_deltas {
            push_indent(out, depth + 2);
            out.push_str(&ron_escape_str(k));
            out.push_str(": ");
            write_protected_scene_delta_ron(out, d, depth + 2);
            out.push_str(",\n");
        }
        push_indent(out, depth + 1);
        out.push_str("},\n");
    }

    push_indent(out, depth + 1);
    out.push_str("locked_locale_deltas: ");
    if locked_locale_deltas.is_empty() {
        out.push_str("{},\n");
    } else {
        out.push_str("{\n");
        for (k, d) in locked_locale_deltas {
            push_indent(out, depth + 2);
            out.push_str(&ron_escape_str(k));
            out.push_str(": ");
            write_locked_locale_delta_ron(out, d, depth + 2);
            out.push_str(",\n");
        }
        push_indent(out, depth + 1);
        out.push_str("},\n");
    }
}

fn write_content_digest_view_ron(out: &mut String, s: &I18nSubtitleTimingDeltaPatchSnapshot) {
    out.push_str("(\n");
    push_indent(out, 1);
    let _ = writeln!(out, "schema_version: {},", s.schema_version);
    push_indent(out, 1);
    let _ = writeln!(out, "workspace_id: {},", ron_escape_str(&s.workspace_id));
    push_indent(out, 1);
    let _ = writeln!(out, "base_revision: {},", s.base_revision);
    push_indent(out, 1);
    let _ = writeln!(out, "target_revision: {},", s.target_revision);
    push_indent(out, 1);
    let _ = writeln!(
        out,
        "base_snapshot_blake3_hex: {},",
        ron_escape_str(&s.base_snapshot_blake3_hex)
    );
    push_indent(out, 1);
    let _ = writeln!(
        out,
        "target_snapshot_blake3_hex: {},",
        ron_escape_str(&s.target_snapshot_blake3_hex)
    );
    push_indent(out, 1);
    out.push_str("protected_scene_ids: ");
    write_string_set_ron(out, &s.protected_scene_ids, 1);
    out.push_str(",\n");
    push_indent(out, 1);
    out.push_str("locked_locales: ");
    write_string_set_ron(out, &s.locked_locales, 1);
    out.push_str(",\n");
    write_delta_maps_ron(
        out,
        s.default_locale_delta.as_ref(),
        &s.line_deltas,
        &s.protected_scene_deltas,
        &s.locked_locale_deltas,
        0,
    );
    out.push(')');
}

fn write_audit_chain_digest_view_ron(out: &mut String, s: &I18nSubtitleTimingDeltaPatchSnapshot) {
    let prev_ref = s
        .prev_audit_hash
        .as_deref()
        .unwrap_or(I18N_SUBTITLE_TIMING_DELTA_PATCH_GENESIS_AUDIT_HASH_HEX);
    out.push_str("(\n");
    push_indent(out, 1);
    let _ = writeln!(out, "schema_version: {},", s.schema_version);
    push_indent(out, 1);
    let _ = writeln!(out, "patch_id: {},", ron_escape_str(&s.patch_id));
    push_indent(out, 1);
    let _ = writeln!(out, "sequence: {},", s.sequence);
    push_indent(out, 1);
    let _ = writeln!(out, "workspace_id: {},", ron_escape_str(&s.workspace_id));
    push_indent(out, 1);
    let _ = writeln!(out, "base_revision: {},", s.base_revision);
    push_indent(out, 1);
    let _ = writeln!(out, "target_revision: {},", s.target_revision);
    push_indent(out, 1);
    let _ = writeln!(out, "prev_audit_hash: {},", ron_escape_str(prev_ref));
    push_indent(out, 1);
    let _ = writeln!(out, "author: {},", ron_escape_str(&s.author));
    push_indent(out, 1);
    let _ = writeln!(out, "reason: {},", ron_escape_str(&s.reason));
    push_indent(out, 1);
    out.push_str("approval_notes: ");
    write_string_map_ron(out, &s.approval_notes, 1);
    out.push_str(",\n");
    push_indent(out, 1);
    out.push_str("stats: ");
    write_stats_ron(out, &s.stats, 1);
    out.push_str(",\n");
    push_indent(out, 1);
    out.push_str("preflight_audit: ");
    write_preflight_audit_ron(out, &s.preflight_audit, 1);
    out.push_str(",\n");
    push_indent(out, 1);
    let _ = writeln!(
        out,
        "content_blake3_hex: {},",
        ron_escape_str(&s.content_blake3_hex)
    );
    out.push(')');
}

fn write_snapshot_ron(out: &mut String, s: &I18nSubtitleTimingDeltaPatchSnapshot, depth: usize) {
    out.push_str("(\n");
    push_indent(out, depth + 1);
    let _ = writeln!(out, "schema_version: {},", s.schema_version);
    push_indent(out, depth + 1);
    let _ = writeln!(out, "patch_id: {},", ron_escape_str(&s.patch_id));
    push_indent(out, depth + 1);
    let _ = writeln!(out, "sequence: {},", s.sequence);
    push_indent(out, depth + 1);
    let _ = writeln!(out, "workspace_id: {},", ron_escape_str(&s.workspace_id));
    push_indent(out, depth + 1);
    let _ = writeln!(out, "base_revision: {},", s.base_revision);
    push_indent(out, depth + 1);
    let _ = writeln!(out, "target_revision: {},", s.target_revision);
    push_indent(out, depth + 1);
    let _ = writeln!(
        out,
        "base_snapshot_blake3_hex: {},",
        ron_escape_str(&s.base_snapshot_blake3_hex)
    );
    push_indent(out, depth + 1);
    let _ = writeln!(
        out,
        "target_snapshot_blake3_hex: {},",
        ron_escape_str(&s.target_snapshot_blake3_hex)
    );
    push_indent(out, depth + 1);
    match &s.prev_audit_hash {
        Some(prev) => {
            let _ = writeln!(out, "prev_audit_hash: Some({}),", ron_escape_str(prev));
        }
        None => out.push_str("prev_audit_hash: None,\n"),
    }
    push_indent(out, depth + 1);
    let _ = writeln!(out, "author: {},", ron_escape_str(&s.author));
    push_indent(out, depth + 1);
    let _ = writeln!(out, "reason: {},", ron_escape_str(&s.reason));
    push_indent(out, depth + 1);
    out.push_str("protected_scene_ids: ");
    write_string_set_ron(out, &s.protected_scene_ids, depth + 1);
    out.push_str(",\n");
    push_indent(out, depth + 1);
    out.push_str("locked_locales: ");
    write_string_set_ron(out, &s.locked_locales, depth + 1);
    out.push_str(",\n");
    write_delta_maps_ron(
        out,
        s.default_locale_delta.as_ref(),
        &s.line_deltas,
        &s.protected_scene_deltas,
        &s.locked_locale_deltas,
        depth,
    );
    push_indent(out, depth + 1);
    out.push_str("approval_notes: ");
    write_string_map_ron(out, &s.approval_notes, depth + 1);
    out.push_str(",\n");
    push_indent(out, depth + 1);
    out.push_str("stats: ");
    write_stats_ron(out, &s.stats, depth + 1);
    out.push_str(",\n");
    push_indent(out, depth + 1);
    out.push_str("preflight_audit: ");
    write_preflight_audit_ron(out, &s.preflight_audit, depth + 1);
    out.push_str(",\n");
    push_indent(out, depth + 1);
    let _ = writeln!(
        out,
        "content_blake3_hex: {},",
        ron_escape_str(&s.content_blake3_hex)
    );
    push_indent(out, depth + 1);
    let _ = writeln!(out, "audit_hash: {},", ron_escape_str(&s.audit_hash));
    push_indent(out, depth);
    out.push(')');
}

// ============================================================================
// Strict Offline RON Parser (Zero External RON Crate Dependency)
// ============================================================================

#[derive(Debug, Clone)]
enum RonValue {
    Bool(bool),
    Int(u64),
    Str(String),
    Ident(String),
    OptionSome(Box<RonValue>),
    OptionNone,
    List(Vec<RonValue>),
    Map(Vec<(RonValue, RonValue)>),
    Struct(BTreeMap<String, RonValue>),
}

struct RonParser<'a> {
    src: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> RonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            src: input.as_bytes(),
            pos: 0,
            depth: 0,
        }
    }

    fn skip_ws_and_comments(&mut self) -> Result<(), String> {
        while self.pos < self.src.len() {
            let b = self.src[self.pos];
            if b.is_ascii_whitespace() {
                self.pos += 1;
                continue;
            }
            if b == b'/' && self.pos + 1 < self.src.len() {
                if self.src[self.pos + 1] == b'/' {
                    self.pos += 2;
                    while self.pos < self.src.len() && self.src[self.pos] != b'\n' {
                        self.pos += 1;
                    }
                    continue;
                }
                if self.src[self.pos + 1] == b'*' {
                    self.pos += 2;
                    let mut comment_depth = 1usize;
                    while self.pos < self.src.len() && comment_depth > 0 {
                        if self.pos + 1 < self.src.len()
                            && self.src[self.pos] == b'/'
                            && self.src[self.pos + 1] == b'*'
                        {
                            comment_depth += 1;
                            self.pos += 2;
                        } else if self.pos + 1 < self.src.len()
                            && self.src[self.pos] == b'*'
                            && self.src[self.pos + 1] == b'/'
                        {
                            comment_depth -= 1;
                            self.pos += 2;
                        } else {
                            self.pos += 1;
                        }
                    }
                    if comment_depth != 0 {
                        return Err(String::from("unterminated block comment in RON"));
                    }
                    continue;
                }
            }
            break;
        }
        Ok(())
    }

    fn peek(&self) -> Option<u8> {
        self.src.get(self.pos).copied()
    }

    fn bump_depth(&mut self) -> Result<(), String> {
        self.depth += 1;
        if self.depth > MAX_RON_NESTING_DEPTH {
            return Err(format!(
                "RON nesting depth exceeds limit {MAX_RON_NESTING_DEPTH}"
            ));
        }
        Ok(())
    }

    fn parse_value(&mut self) -> Result<RonValue, String> {
        self.skip_ws_and_comments()?;
        let Some(b) = self.peek() else {
            return Err(String::from("unexpected EOF while parsing RON value"));
        };
        match b {
            b'"' => self.parse_string().map(RonValue::Str),
            b'(' => self.parse_struct(),
            b'[' => self.parse_list(),
            b'{' => self.parse_map(),
            b'0'..=b'9' => self.parse_uint(),
            b'+' | b'-' => Err(String::from("signed or float literals are not allowed")),
            c if c.is_ascii_alphabetic() || c == b'_' => self.parse_ident_or_variant(),
            other => Err(format!(
                "unexpected byte `{}` at offset {}",
                other as char, self.pos
            )),
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.pos += 1; // '"'
        let mut out = String::new();
        while self.pos < self.src.len() {
            let b = self.src[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                if self.pos >= self.src.len() {
                    return Err(String::from("unterminated escape sequence in RON string"));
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
                            return Err(String::from("expected `{` after `\\u` in RON string"));
                        }
                        self.pos += 1;
                        let start = self.pos;
                        while self.pos < self.src.len() && self.src[self.pos] != b'}' {
                            self.pos += 1;
                        }
                        if self.pos >= self.src.len() {
                            return Err(String::from("unterminated `\\u{...}` escape"));
                        }
                        let hex = std::str::from_utf8(&self.src[start..self.pos])
                            .map_err(|_| String::from("invalid UTF-8 in unicode escape"))?;
                        self.pos += 1;
                        let code = u32::from_str_radix(hex, 16)
                            .map_err(|_| format!("invalid unicode escape `\\u{{{hex}}}`"))?;
                        let ch = char::from_u32(code)
                            .ok_or_else(|| format!("invalid unicode scalar `{code}`"))?;
                        out.push(ch);
                    }
                    other => {
                        return Err(format!("unsupported RON escape `\\{}`", other as char));
                    }
                }
            } else {
                let rest = std::str::from_utf8(&self.src[self.pos..])
                    .map_err(|_| String::from("invalid UTF-8 in RON string"))?;
                let ch = rest
                    .chars()
                    .next()
                    .ok_or_else(|| String::from("unexpected EOF in RON string"))?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err(String::from("unterminated RON string"))
    }

    fn parse_uint(&mut self) -> Result<RonValue, String> {
        let start = self.pos;
        while self.pos < self.src.len()
            && (self.src[self.pos].is_ascii_digit() || self.src[self.pos] == b'_')
        {
            self.pos += 1;
        }
        if self.peek() == Some(b'.') {
            return Err(String::from("floating-point numbers are not allowed"));
        }
        let raw = std::str::from_utf8(&self.src[start..self.pos])
            .map_err(|_| String::from("invalid integer token"))?;
        let cleaned = raw.replace('_', "");
        let val = cleaned
            .parse::<u64>()
            .map_err(|_| format!("invalid u64 literal `{raw}`"))?;
        Ok(RonValue::Int(val))
    }

    fn parse_ident_str(&mut self) -> Result<String, String> {
        let start = self.pos;
        while self.pos < self.src.len()
            && (self.src[self.pos].is_ascii_alphanumeric() || self.src[self.pos] == b'_')
        {
            self.pos += 1;
        }
        if self.pos == start {
            return Err(format!("expected identifier at offset {}", self.pos));
        }
        std::str::from_utf8(&self.src[start..self.pos])
            .map(ToOwned::to_owned)
            .map_err(|_| String::from("invalid UTF-8 in identifier"))
    }

    fn parse_ident_or_variant(&mut self) -> Result<RonValue, String> {
        let ident = self.parse_ident_str()?;
        if ident.eq_ignore_ascii_case("nan")
            || ident.eq_ignore_ascii_case("inf")
            || ident.eq_ignore_ascii_case("infinity")
        {
            return Err(format!("non-finite float keyword `{ident}` is forbidden"));
        }
        match ident.as_str() {
            "true" => Ok(RonValue::Bool(true)),
            "false" => Ok(RonValue::Bool(false)),
            "None" => Ok(RonValue::OptionNone),
            "Some" => {
                self.skip_ws_and_comments()?;
                if self.peek() != Some(b'(') {
                    return Err(String::from("expected `(` after `Some`"));
                }
                self.pos += 1;
                self.bump_depth()?;
                let inner = self.parse_value()?;
                self.skip_ws_and_comments()?;
                if self.peek() == Some(b',') {
                    self.pos += 1;
                    self.skip_ws_and_comments()?;
                }
                if self.peek() != Some(b')') {
                    return Err(String::from("expected `)` after `Some(...)`"));
                }
                self.pos += 1;
                self.depth -= 1;
                Ok(RonValue::OptionSome(Box::new(inner)))
            }
            _ => {
                self.skip_ws_and_comments()?;
                if self.peek() == Some(b'(') {
                    // Named struct (e.g. `StructName(...)`)
                    self.parse_struct()
                } else {
                    Ok(RonValue::Ident(ident))
                }
            }
        }
    }

    fn parse_struct(&mut self) -> Result<RonValue, String> {
        self.pos += 1; // '('
        self.bump_depth()?;
        let mut fields = BTreeMap::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b')') {
                self.pos += 1;
                self.depth -= 1;
                return Ok(RonValue::Struct(fields));
            }
            let key = self.parse_ident_str()?;
            self.skip_ws_and_comments()?;
            if self.peek() != Some(b':') {
                return Err(format!("expected `:` after struct field `{key}`"));
            }
            self.pos += 1;
            let val = self.parse_value()?;
            if fields.insert(key.clone(), val).is_some() {
                return Err(format!("duplicate struct field `{key}` in RON"));
            }
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b')') => {}
                _ => {
                    return Err(format!(
                        "expected `,` or `)` after field `{key}` at offset {}",
                        self.pos
                    ));
                }
            }
        }
    }

    fn parse_list(&mut self) -> Result<RonValue, String> {
        self.pos += 1; // '['
        self.bump_depth()?;
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b']') {
                self.pos += 1;
                self.depth -= 1;
                return Ok(RonValue::List(items));
            }
            items.push(self.parse_value()?);
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {}
                _ => {
                    return Err(format!(
                        "expected `,` or `]` in RON list at offset {}",
                        self.pos
                    ));
                }
            }
        }
    }

    fn parse_map(&mut self) -> Result<RonValue, String> {
        self.pos += 1; // '{'
        self.bump_depth()?;
        let mut pairs = Vec::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b'}') {
                self.pos += 1;
                self.depth -= 1;
                return Ok(RonValue::Map(pairs));
            }
            let k = self.parse_value()?;
            self.skip_ws_and_comments()?;
            if self.peek() != Some(b':') {
                return Err(format!("expected `:` in RON map at offset {}", self.pos));
            }
            self.pos += 1;
            let v = self.parse_value()?;
            pairs.push((k, v));
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {}
                _ => {
                    return Err(format!(
                        "expected `,` or `}}` in RON map at offset {}",
                        self.pos
                    ));
                }
            }
        }
    }
}

fn parse_ron_root(input: &str) -> Result<RonValue, String> {
    if input.len() > I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(format!(
            "RON payload {} bytes exceeds limit {I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_PAYLOAD_BYTES}",
            input.len()
        ));
    }
    let mut parser = RonParser::new(input);
    let val = parser.parse_value()?;
    parser.skip_ws_and_comments()?;
    if parser.pos < parser.src.len() {
        return Err(format!("trailing bytes in RON at offset {}", parser.pos));
    }
    Ok(val)
}

fn ron_expect_struct<'a>(
    v: &'a RonValue,
    ctx: &str,
) -> Result<&'a BTreeMap<String, RonValue>, String> {
    match v {
        RonValue::Struct(m) => Ok(m),
        _ => Err(format!("{ctx}: expected RON struct")),
    }
}

fn ron_reject_unknown_fields(
    m: &BTreeMap<String, RonValue>,
    allowed: &[&str],
    ctx: &str,
) -> Result<(), String> {
    for k in m.keys() {
        if !allowed.contains(&k.as_str()) {
            return Err(format!("{ctx}: unknown field `{k}`"));
        }
    }
    Ok(())
}

fn ron_req<'a>(
    m: &'a BTreeMap<String, RonValue>,
    field: &str,
    ctx: &str,
) -> Result<&'a RonValue, String> {
    m.get(field)
        .ok_or_else(|| format!("{ctx}: missing required field `{field}`"))
}

fn ron_str(v: &RonValue, ctx: &str) -> Result<String, String> {
    match v {
        RonValue::Str(s) => Ok(s.clone()),
        _ => Err(format!("{ctx}: expected string")),
    }
}

fn ron_ident(v: &RonValue, ctx: &str) -> Result<String, String> {
    match v {
        RonValue::Ident(s) => Ok(s.clone()),
        _ => Err(format!("{ctx}: expected enum identifier")),
    }
}

fn ron_bool(v: &RonValue, ctx: &str) -> Result<bool, String> {
    match v {
        RonValue::Bool(b) => Ok(*b),
        _ => Err(format!("{ctx}: expected bool")),
    }
}

fn ron_u64(v: &RonValue, ctx: &str) -> Result<u64, String> {
    match v {
        RonValue::Int(n) => Ok(*n),
        _ => Err(format!("{ctx}: expected unsigned integer")),
    }
}

fn ron_u32(v: &RonValue, ctx: &str) -> Result<u32, String> {
    u32::try_from(ron_u64(v, ctx)?).map_err(|_| format!("{ctx}: integer out of u32 range"))
}

fn ron_u16(v: &RonValue, ctx: &str) -> Result<u16, String> {
    u16::try_from(ron_u64(v, ctx)?).map_err(|_| format!("{ctx}: integer out of u16 range"))
}

fn ron_u8(v: &RonValue, ctx: &str) -> Result<u8, String> {
    u8::try_from(ron_u64(v, ctx)?).map_err(|_| format!("{ctx}: integer out of u8 range"))
}

fn ron_usize(v: &RonValue, ctx: &str) -> Result<usize, String> {
    usize::try_from(ron_u64(v, ctx)?).map_err(|_| format!("{ctx}: integer out of usize range"))
}

fn ron_string_set(v: &RonValue, ctx: &str) -> Result<BTreeSet<String>, String> {
    let RonValue::List(items) = v else {
        return Err(format!("{ctx}: expected list of strings"));
    };
    let mut set = BTreeSet::new();
    for item in items {
        set.insert(ron_str(item, ctx)?);
    }
    Ok(set)
}

fn ron_string_map(v: &RonValue, ctx: &str) -> Result<BTreeMap<String, String>, String> {
    let RonValue::Map(pairs) = v else {
        return Err(format!("{ctx}: expected string map"));
    };
    let mut map = BTreeMap::new();
    for (k, val) in pairs {
        let ks = ron_str(k, ctx)?;
        let vs = ron_str(val, ctx)?;
        if map.insert(ks.clone(), vs).is_some() {
            return Err(format!("{ctx}: duplicate map key `{ks}`"));
        }
    }
    Ok(map)
}

fn ron_decode_subtitle_cue(v: &RonValue) -> Result<I18nSubtitleCueSpec, String> {
    let m = ron_expect_struct(v, "I18nSubtitleCueSpec")?;
    ron_reject_unknown_fields(
        m,
        &[
            "start_ms",
            "end_ms",
            "subtitle_key",
            "line_count",
            "char_count",
        ],
        "I18nSubtitleCueSpec",
    )?;
    Ok(I18nSubtitleCueSpec {
        start_ms: ron_u32(ron_req(m, "start_ms", "subtitle_cue")?, "start_ms")?,
        end_ms: ron_u32(ron_req(m, "end_ms", "subtitle_cue")?, "end_ms")?,
        subtitle_key: ron_str(ron_req(m, "subtitle_key", "subtitle_cue")?, "subtitle_key")?,
        line_count: ron_u8(ron_req(m, "line_count", "subtitle_cue")?, "line_count")?,
        char_count: ron_u32(ron_req(m, "char_count", "subtitle_cue")?, "char_count")?,
    })
}

fn ron_decode_lip_sync_cue(v: &RonValue) -> Result<I18nSubtitleLipSyncCueSpec, String> {
    let m = ron_expect_struct(v, "I18nSubtitleLipSyncCueSpec")?;
    ron_reject_unknown_fields(
        m,
        &["at_ms", "duration_ms", "viseme", "weight_permille"],
        "I18nSubtitleLipSyncCueSpec",
    )?;
    Ok(I18nSubtitleLipSyncCueSpec {
        at_ms: ron_u32(ron_req(m, "at_ms", "lip_sync_cue")?, "at_ms")?,
        duration_ms: ron_u32(ron_req(m, "duration_ms", "lip_sync_cue")?, "duration_ms")?,
        viseme: I18nSubtitleLipSyncViseme::parse(&ron_ident(
            ron_req(m, "viseme", "lip_sync_cue")?,
            "viseme",
        )?)?,
        weight_permille: ron_u16(
            ron_req(m, "weight_permille", "lip_sync_cue")?,
            "weight_permille",
        )?,
    })
}

fn ron_decode_track(v: &RonValue) -> Result<I18nSubtitleTrackTimingSpec, String> {
    let m = ron_expect_struct(v, "I18nSubtitleTrackTimingSpec")?;
    ron_reject_unknown_fields(
        m,
        &[
            "locale_tag",
            "track_duration_ms",
            "max_lines",
            "max_cps_bps",
            "min_gap_ms",
            "subtitle_cues",
            "lip_sync_cues",
        ],
        "I18nSubtitleTrackTimingSpec",
    )?;
    let RonValue::List(sub_list) = ron_req(m, "subtitle_cues", "track")? else {
        return Err(String::from("track.subtitle_cues: expected list"));
    };
    let mut subtitle_cues = Vec::with_capacity(sub_list.len());
    for item in sub_list {
        subtitle_cues.push(ron_decode_subtitle_cue(item)?);
    }
    let RonValue::List(lip_list) = ron_req(m, "lip_sync_cues", "track")? else {
        return Err(String::from("track.lip_sync_cues: expected list"));
    };
    let mut lip_sync_cues = Vec::with_capacity(lip_list.len());
    for item in lip_list {
        lip_sync_cues.push(ron_decode_lip_sync_cue(item)?);
    }
    Ok(I18nSubtitleTrackTimingSpec {
        locale_tag: ron_str(ron_req(m, "locale_tag", "track")?, "locale_tag")?,
        track_duration_ms: ron_u32(
            ron_req(m, "track_duration_ms", "track")?,
            "track_duration_ms",
        )?,
        max_lines: ron_u8(ron_req(m, "max_lines", "track")?, "max_lines")?,
        max_cps_bps: ron_u32(ron_req(m, "max_cps_bps", "track")?, "max_cps_bps")?,
        min_gap_ms: ron_u32(ron_req(m, "min_gap_ms", "track")?, "min_gap_ms")?,
        subtitle_cues,
        lip_sync_cues,
    })
}

fn ron_decode_line_spec(v: &RonValue) -> Result<I18nSubtitleTimingLineSpec, String> {
    let m = ron_expect_struct(v, "I18nSubtitleTimingLineSpec")?;
    ron_reject_unknown_fields(
        m,
        &["line_key", "scene_id", "speaker_id", "tracks"],
        "I18nSubtitleTimingLineSpec",
    )?;
    let speaker_id = match ron_req(m, "speaker_id", "line")? {
        RonValue::OptionNone => None,
        RonValue::OptionSome(inner) => Some(ron_str(inner, "speaker_id")?),
        _ => return Err(String::from("line.speaker_id: expected Option<String>")),
    };
    let RonValue::Map(pairs) = ron_req(m, "tracks", "line")? else {
        return Err(String::from("line.tracks: expected map"));
    };
    let mut tracks = BTreeMap::new();
    for (k, val) in pairs {
        let loc = ron_str(k, "line.tracks key")?;
        let track = ron_decode_track(val)?;
        if tracks.insert(loc.clone(), track).is_some() {
            return Err(format!("line.tracks: duplicate locale key `{loc}`"));
        }
    }
    Ok(I18nSubtitleTimingLineSpec {
        line_key: ron_str(ron_req(m, "line_key", "line")?, "line_key")?,
        scene_id: ron_str(ron_req(m, "scene_id", "line")?, "scene_id")?,
        speaker_id,
        tracks,
    })
}

/// 从规范 RON 文本解析基线快照。
pub fn parse_i18n_subtitle_timing_baseline_from_ron(
    input: &str,
) -> Result<I18nSubtitleTimingBaselineSnapshot, String> {
    let root = parse_ron_root(input)?;
    let m = ron_expect_struct(&root, "I18nSubtitleTimingBaselineSnapshot")?;
    ron_reject_unknown_fields(
        m,
        &[
            "workspace_id",
            "default_locale",
            "revision",
            "protected_scene_ids",
            "locked_locales",
            "lines",
        ],
        "I18nSubtitleTimingBaselineSnapshot",
    )?;
    let RonValue::Map(line_pairs) = ron_req(m, "lines", "baseline")? else {
        return Err(String::from("baseline.lines: expected map"));
    };
    let mut lines = BTreeMap::new();
    for (k, val) in line_pairs {
        let key = ron_str(k, "baseline.lines key")?;
        let spec = ron_decode_line_spec(val)?;
        if lines.insert(key.clone(), spec).is_some() {
            return Err(format!("baseline.lines: duplicate line_key `{key}`"));
        }
    }
    let baseline = I18nSubtitleTimingBaselineSnapshot {
        workspace_id: ron_str(ron_req(m, "workspace_id", "baseline")?, "workspace_id")?,
        default_locale: ron_str(ron_req(m, "default_locale", "baseline")?, "default_locale")?,
        revision: ron_u64(ron_req(m, "revision", "baseline")?, "revision")?,
        protected_scene_ids: ron_string_set(
            ron_req(m, "protected_scene_ids", "baseline")?,
            "protected_scene_ids",
        )?,
        locked_locales: ron_string_set(
            ron_req(m, "locked_locales", "baseline")?,
            "locked_locales",
        )?,
        lines,
    };
    baseline.validate()?;
    Ok(baseline)
}

/// 从规范 RON 文本解析增量补丁快照（不做完整性校验，便于 `verify` 报告精确原因）。
pub fn parse_i18n_subtitle_timing_snapshot_from_ron(
    input: &str,
) -> Result<I18nSubtitleTimingDeltaPatchSnapshot, String> {
    let root = parse_ron_root(input)?;
    let m = ron_expect_struct(&root, "I18nSubtitleTimingDeltaPatchSnapshot")?;
    ron_reject_unknown_fields(
        m,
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
        "I18nSubtitleTimingDeltaPatchSnapshot",
    )?;

    let prev_audit_hash = match ron_req(m, "prev_audit_hash", "snapshot")? {
        RonValue::OptionNone => None,
        RonValue::OptionSome(inner) => Some(ron_str(inner, "prev_audit_hash")?),
        _ => return Err(String::from("prev_audit_hash: expected Option<String>")),
    };

    let default_locale_delta = match ron_req(m, "default_locale_delta", "snapshot")? {
        RonValue::OptionNone => None,
        RonValue::OptionSome(inner) => {
            let dm = ron_expect_struct(inner, "I18nSubtitleDefaultLocaleDelta")?;
            ron_reject_unknown_fields(dm, &["before", "after"], "I18nSubtitleDefaultLocaleDelta")?;
            Some(I18nSubtitleDefaultLocaleDelta {
                before: ron_str(ron_req(dm, "before", "default_locale_delta")?, "before")?,
                after: ron_str(ron_req(dm, "after", "default_locale_delta")?, "after")?,
            })
        }
        _ => {
            return Err(String::from(
                "default_locale_delta: expected Option<I18nSubtitleDefaultLocaleDelta>",
            ));
        }
    };

    let RonValue::Map(ld_pairs) = ron_req(m, "line_deltas", "snapshot")? else {
        return Err(String::from("line_deltas: expected map"));
    };
    let mut line_deltas = BTreeMap::new();
    for (k, val) in ld_pairs {
        let key = ron_str(k, "line_deltas key")?;
        let dm = ron_expect_struct(val, "I18nSubtitleTimingLineDelta")?;
        ron_reject_unknown_fields(
            dm,
            &["line_key", "kind", "before", "after"],
            "I18nSubtitleTimingLineDelta",
        )?;
        let before = match ron_req(dm, "before", "line_delta")? {
            RonValue::OptionNone => None,
            RonValue::OptionSome(inner) => Some(ron_decode_line_spec(inner)?),
            _ => return Err(String::from("line_delta.before: expected Option")),
        };
        let after = match ron_req(dm, "after", "line_delta")? {
            RonValue::OptionNone => None,
            RonValue::OptionSome(inner) => Some(ron_decode_line_spec(inner)?),
            _ => return Err(String::from("line_delta.after: expected Option")),
        };
        let delta = I18nSubtitleTimingLineDelta {
            line_key: ron_str(ron_req(dm, "line_key", "line_delta")?, "line_key")?,
            kind: I18nSubtitleTimingDeltaOpKind::parse(&ron_ident(
                ron_req(dm, "kind", "line_delta")?,
                "kind",
            )?)?,
            before,
            after,
        };
        if line_deltas.insert(key.clone(), delta).is_some() {
            return Err(format!("line_deltas: duplicate key `{key}`"));
        }
    }

    let RonValue::Map(ps_pairs) = ron_req(m, "protected_scene_deltas", "snapshot")? else {
        return Err(String::from("protected_scene_deltas: expected map"));
    };
    let mut protected_scene_deltas = BTreeMap::new();
    for (k, val) in ps_pairs {
        let key = ron_str(k, "protected_scene_deltas key")?;
        let dm = ron_expect_struct(val, "I18nSubtitleProtectedSceneDelta")?;
        ron_reject_unknown_fields(dm, &["scene_id", "kind"], "I18nSubtitleProtectedSceneDelta")?;
        let delta = I18nSubtitleProtectedSceneDelta {
            scene_id: ron_str(ron_req(dm, "scene_id", "ps_delta")?, "scene_id")?,
            kind: I18nSubtitleTimingProtectedOpKind::parse(&ron_ident(
                ron_req(dm, "kind", "ps_delta")?,
                "kind",
            )?)?,
        };
        if protected_scene_deltas.insert(key.clone(), delta).is_some() {
            return Err(format!("protected_scene_deltas: duplicate key `{key}`"));
        }
    }

    let RonValue::Map(ll_pairs) = ron_req(m, "locked_locale_deltas", "snapshot")? else {
        return Err(String::from("locked_locale_deltas: expected map"));
    };
    let mut locked_locale_deltas = BTreeMap::new();
    for (k, val) in ll_pairs {
        let key = ron_str(k, "locked_locale_deltas key")?;
        let dm = ron_expect_struct(val, "I18nSubtitleLockedLocaleDelta")?;
        ron_reject_unknown_fields(dm, &["locale_tag", "kind"], "I18nSubtitleLockedLocaleDelta")?;
        let delta = I18nSubtitleLockedLocaleDelta {
            locale_tag: ron_str(ron_req(dm, "locale_tag", "ll_delta")?, "locale_tag")?,
            kind: I18nSubtitleTimingProtectedOpKind::parse(&ron_ident(
                ron_req(dm, "kind", "ll_delta")?,
                "kind",
            )?)?,
        };
        if locked_locale_deltas.insert(key.clone(), delta).is_some() {
            return Err(format!("locked_locale_deltas: duplicate key `{key}`"));
        }
    }

    let sm = ron_expect_struct(
        ron_req(m, "stats", "snapshot")?,
        "I18nSubtitleTimingDeltaPatchStats",
    )?;
    ron_reject_unknown_fields(
        sm,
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
        "I18nSubtitleTimingDeltaPatchStats",
    )?;
    let stats = I18nSubtitleTimingDeltaPatchStats {
        default_locale_changed: ron_bool(
            ron_req(sm, "default_locale_changed", "stats")?,
            "default_locale_changed",
        )?,
        lines_added: ron_usize(ron_req(sm, "lines_added", "stats")?, "lines_added")?,
        lines_updated: ron_usize(ron_req(sm, "lines_updated", "stats")?, "lines_updated")?,
        lines_removed: ron_usize(ron_req(sm, "lines_removed", "stats")?, "lines_removed")?,
        tracks_upserted: ron_usize(ron_req(sm, "tracks_upserted", "stats")?, "tracks_upserted")?,
        tracks_removed: ron_usize(ron_req(sm, "tracks_removed", "stats")?, "tracks_removed")?,
        protected_scenes_added: ron_usize(
            ron_req(sm, "protected_scenes_added", "stats")?,
            "protected_scenes_added",
        )?,
        protected_scenes_removed: ron_usize(
            ron_req(sm, "protected_scenes_removed", "stats")?,
            "protected_scenes_removed",
        )?,
        locked_locales_added: ron_usize(
            ron_req(sm, "locked_locales_added", "stats")?,
            "locked_locales_added",
        )?,
        locked_locales_removed: ron_usize(
            ron_req(sm, "locked_locales_removed", "stats")?,
            "locked_locales_removed",
        )?,
        total_changes: ron_usize(ron_req(sm, "total_changes", "stats")?, "total_changes")?,
    };

    let am = ron_expect_struct(
        ron_req(m, "preflight_audit", "snapshot")?,
        "I18nSubtitleTimingDeltaPreflightAudit",
    )?;
    ron_reject_unknown_fields(
        am,
        &["verdict", "findings"],
        "I18nSubtitleTimingDeltaPreflightAudit",
    )?;
    let RonValue::List(f_list) = ron_req(am, "findings", "preflight_audit")? else {
        return Err(String::from("preflight_audit.findings: expected list"));
    };
    let mut findings = Vec::with_capacity(f_list.len());
    for item in f_list {
        let fm = ron_expect_struct(item, "I18nSubtitleTimingDeltaAuditFinding")?;
        ron_reject_unknown_fields(
            fm,
            &["code", "severity", "target", "message"],
            "I18nSubtitleTimingDeltaAuditFinding",
        )?;
        findings.push(I18nSubtitleTimingDeltaAuditFinding {
            code: ron_str(ron_req(fm, "code", "finding")?, "code")?,
            severity: I18nSubtitleTimingDeltaAuditSeverity::parse(&ron_ident(
                ron_req(fm, "severity", "finding")?,
                "severity",
            )?)?,
            target: ron_str(ron_req(fm, "target", "finding")?, "target")?,
            message: ron_str(ron_req(fm, "message", "finding")?, "message")?,
        });
    }
    let preflight_audit = I18nSubtitleTimingDeltaPreflightAudit {
        verdict: I18nSubtitleTimingDeltaPreflightVerdict::parse(&ron_ident(
            ron_req(am, "verdict", "preflight_audit")?,
            "verdict",
        )?)?,
        findings,
    };

    Ok(I18nSubtitleTimingDeltaPatchSnapshot {
        schema_version: ron_u32(ron_req(m, "schema_version", "snapshot")?, "schema_version")?,
        patch_id: ron_str(ron_req(m, "patch_id", "snapshot")?, "patch_id")?,
        sequence: ron_u64(ron_req(m, "sequence", "snapshot")?, "sequence")?,
        workspace_id: ron_str(ron_req(m, "workspace_id", "snapshot")?, "workspace_id")?,
        base_revision: ron_u64(ron_req(m, "base_revision", "snapshot")?, "base_revision")?,
        target_revision: ron_u64(
            ron_req(m, "target_revision", "snapshot")?,
            "target_revision",
        )?,
        base_snapshot_blake3_hex: ron_str(
            ron_req(m, "base_snapshot_blake3_hex", "snapshot")?,
            "base_snapshot_blake3_hex",
        )?,
        target_snapshot_blake3_hex: ron_str(
            ron_req(m, "target_snapshot_blake3_hex", "snapshot")?,
            "target_snapshot_blake3_hex",
        )?,
        prev_audit_hash,
        author: ron_str(ron_req(m, "author", "snapshot")?, "author")?,
        reason: ron_str(ron_req(m, "reason", "snapshot")?, "reason")?,
        protected_scene_ids: ron_string_set(
            ron_req(m, "protected_scene_ids", "snapshot")?,
            "protected_scene_ids",
        )?,
        locked_locales: ron_string_set(
            ron_req(m, "locked_locales", "snapshot")?,
            "locked_locales",
        )?,
        default_locale_delta,
        line_deltas,
        protected_scene_deltas,
        locked_locale_deltas,
        approval_notes: ron_string_map(
            ron_req(m, "approval_notes", "snapshot")?,
            "approval_notes",
        )?,
        stats,
        preflight_audit,
        content_blake3_hex: ron_str(
            ron_req(m, "content_blake3_hex", "snapshot")?,
            "content_blake3_hex",
        )?,
        audit_hash: ron_str(ron_req(m, "audit_hash", "snapshot")?, "audit_hash")?,
    })
}

/// 自动识别 RON 或 JSON 文本并解析为基线快照。
pub fn parse_i18n_subtitle_timing_baseline_auto_str(
    input: &str,
) -> Result<I18nSubtitleTimingBaselineSnapshot, String> {
    let trimmed = input.trim_start();
    if trimmed.starts_with('{') {
        parse_baseline_from_json(input)
    } else {
        parse_i18n_subtitle_timing_baseline_from_ron(input)
    }
}

fn json_req<'a>(
    obj: &'a BTreeMap<String, ParsedJson>,
    field: &str,
    ctx: &str,
) -> Result<&'a ParsedJson, String> {
    obj.get(field)
        .ok_or_else(|| format!("{ctx}: missing required JSON field `{field}`"))
}

fn parse_baseline_from_json(input: &str) -> Result<I18nSubtitleTimingBaselineSnapshot, String> {
    if input.len() > I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(format!(
            "JSON baseline payload exceeds limit {I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_PAYLOAD_BYTES}"
        ));
    }
    let parsed = ParsedJson::parse(input).map_err(|e| format!("invalid baseline JSON: {e}"))?;
    let obj = parsed.as_object()?;

    let workspace_id = json_req(obj, "workspace_id", "baseline")?
        .as_str()?
        .to_owned();
    let default_locale = json_req(obj, "default_locale", "baseline")?
        .as_str()?
        .to_owned();
    let revision = json_req(obj, "revision", "baseline")?.as_u64()?;

    let mut protected_scene_ids = BTreeSet::new();
    for item in json_req(obj, "protected_scene_ids", "baseline")?.as_array()? {
        protected_scene_ids.insert(item.as_str()?.to_owned());
    }

    let mut locked_locales = BTreeSet::new();
    for item in json_req(obj, "locked_locales", "baseline")?.as_array()? {
        locked_locales.insert(item.as_str()?.to_owned());
    }

    let lines_obj = json_req(obj, "lines", "baseline")?.as_object()?;
    let mut lines = BTreeMap::new();
    for (k, v) in lines_obj {
        let lm = v.as_object()?;
        let line_key = json_req(lm, "line_key", "line")?.as_str()?.to_owned();
        let scene_id = json_req(lm, "scene_id", "line")?.as_str()?.to_owned();
        let speaker_id = match lm.get("speaker_id") {
            None | Some(ParsedJson::Null) => None,
            Some(sv) => Some(sv.as_str()?.to_owned()),
        };
        let tracks_obj = json_req(lm, "tracks", "line")?.as_object()?;
        let mut tracks = BTreeMap::new();
        for (loc, tv) in tracks_obj {
            let tm = tv.as_object()?;
            let locale_tag = json_req(tm, "locale_tag", "track")?.as_str()?.to_owned();
            let track_duration_ms =
                u32::try_from(json_req(tm, "track_duration_ms", "track")?.as_u64()?)
                    .map_err(|_| String::from("track.track_duration_ms overflow"))?;
            let max_lines = u8::try_from(json_req(tm, "max_lines", "track")?.as_u64()?)
                .map_err(|_| String::from("track.max_lines overflow"))?;
            let max_cps_bps = u32::try_from(json_req(tm, "max_cps_bps", "track")?.as_u64()?)
                .map_err(|_| String::from("track.max_cps_bps overflow"))?;
            let min_gap_ms = u32::try_from(json_req(tm, "min_gap_ms", "track")?.as_u64()?)
                .map_err(|_| String::from("track.min_gap_ms overflow"))?;

            let mut subtitle_cues = Vec::new();
            for cv in json_req(tm, "subtitle_cues", "track")?.as_array()? {
                let cm = cv.as_object()?;
                subtitle_cues.push(I18nSubtitleCueSpec {
                    start_ms: u32::try_from(json_req(cm, "start_ms", "cue")?.as_u64()?)
                        .map_err(|_| String::from("cue.start_ms overflow"))?,
                    end_ms: u32::try_from(json_req(cm, "end_ms", "cue")?.as_u64()?)
                        .map_err(|_| String::from("cue.end_ms overflow"))?,
                    subtitle_key: json_req(cm, "subtitle_key", "cue")?.as_str()?.to_owned(),
                    line_count: u8::try_from(json_req(cm, "line_count", "cue")?.as_u64()?)
                        .map_err(|_| String::from("cue.line_count overflow"))?,
                    char_count: u32::try_from(json_req(cm, "char_count", "cue")?.as_u64()?)
                        .map_err(|_| String::from("cue.char_count overflow"))?,
                });
            }

            let mut lip_sync_cues = Vec::new();
            for lv in json_req(tm, "lip_sync_cues", "track")?.as_array()? {
                let lcm = lv.as_object()?;
                lip_sync_cues.push(I18nSubtitleLipSyncCueSpec {
                    at_ms: u32::try_from(json_req(lcm, "at_ms", "lip_cue")?.as_u64()?)
                        .map_err(|_| String::from("lip_cue.at_ms overflow"))?,
                    duration_ms: u32::try_from(json_req(lcm, "duration_ms", "lip_cue")?.as_u64()?)
                        .map_err(|_| String::from("lip_cue.duration_ms overflow"))?,
                    viseme: I18nSubtitleLipSyncViseme::parse(
                        json_req(lcm, "viseme", "lip_cue")?.as_str()?,
                    )?,
                    weight_permille: u16::try_from(
                        json_req(lcm, "weight_permille", "lip_cue")?.as_u64()?,
                    )
                    .map_err(|_| String::from("lip_cue.weight_permille overflow"))?,
                });
            }

            tracks.insert(
                loc.clone(),
                I18nSubtitleTrackTimingSpec {
                    locale_tag,
                    track_duration_ms,
                    max_lines,
                    max_cps_bps,
                    min_gap_ms,
                    subtitle_cues,
                    lip_sync_cues,
                },
            );
        }

        lines.insert(
            k.clone(),
            I18nSubtitleTimingLineSpec {
                line_key,
                scene_id,
                speaker_id,
                tracks,
            },
        );
    }

    let baseline = I18nSubtitleTimingBaselineSnapshot {
        workspace_id,
        default_locale,
        revision,
        protected_scene_ids,
        locked_locales,
        lines,
    };
    baseline.validate()?;
    Ok(baseline)
}

// ============================================================================
// CLI Output Formats, Options & Report Models
// ============================================================================

/// 离线运维 CLI 输出格式。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum I18nSubtitleTimingDeltaPatchStoreOutputFormat {
    #[default]
    Text,
    Json,
    Ron,
}

impl I18nSubtitleTimingDeltaPatchStoreOutputFormat {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.to_ascii_lowercase().as_str() {
            "text" | "plain" => Ok(Self::Text),
            "json" => Ok(Self::Json),
            "ron" => Ok(Self::Ron),
            _ => Err(format!(
                "invalid --format `{raw}`, expected text | json | ron"
            )),
        }
    }
}

/// 单个文件完整性检查状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum I18nSubtitleTimingDeltaPatchStoreIntegrityStatus {
    Valid,
    Missing,
    Corrupt,
}

impl I18nSubtitleTimingDeltaPatchStoreIntegrityStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Valid => "valid",
            Self::Missing => "missing",
            Self::Corrupt => "corrupt",
        }
    }
}

/// 单个文件检查项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nSubtitleTimingDeltaPatchStoreFileCheck {
    pub role: String,
    pub path: String,
    pub status: I18nSubtitleTimingDeltaPatchStoreIntegrityStatus,
    pub sequence: Option<u64>,
    pub patch_id: Option<String>,
    pub audit_hash: Option<String>,
    pub error: Option<String>,
}

/// `inspect` 子命令选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nSubtitleTimingDeltaPatchStoreInspectOptions {
    pub store_dir: PathBuf,
    pub format: I18nSubtitleTimingDeltaPatchStoreOutputFormat,
    pub out_path: Option<PathBuf>,
}

/// `inspect` 子命令报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nSubtitleTimingDeltaPatchStoreInspectReport {
    pub store_dir: String,
    pub active_status: I18nSubtitleTimingDeltaPatchStoreIntegrityStatus,
    pub backup_status: I18nSubtitleTimingDeltaPatchStoreIntegrityStatus,
    pub active_summary: Option<I18nSubtitleTimingDeltaPatchSummary>,
    pub history_sequences: Vec<u64>,
    pub corrupt_history_files: Vec<String>,
    pub quarantine_files: Vec<String>,
    pub temp_files: Vec<String>,
    pub audit_chain_valid: bool,
    pub audit_chain_issues: Vec<String>,
}

/// `verify` 子命令选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nSubtitleTimingDeltaPatchStoreVerifyOptions {
    pub store_dir: PathBuf,
    pub strict: bool,
    pub seq: Option<u64>,
    pub format: I18nSubtitleTimingDeltaPatchStoreOutputFormat,
    pub out_path: Option<PathBuf>,
}

/// `verify` 子命令报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nSubtitleTimingDeltaPatchStoreVerifyReport {
    pub store_dir: String,
    pub strict: bool,
    pub passed: bool,
    pub checked_files: Vec<I18nSubtitleTimingDeltaPatchStoreFileCheck>,
    pub issues: Vec<String>,
}

/// 差异条目类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum I18nSubtitleTimingDeltaPatchDiffKind {
    MetadataChanged,
    DefaultLocaleDeltaChanged,
    LineDeltaAdded,
    LineDeltaModified,
    LineDeltaRemoved,
    ProtectedSceneDeltaChanged,
    LockedLocaleDeltaChanged,
    AuditVerdictChanged,
}

impl I18nSubtitleTimingDeltaPatchDiffKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MetadataChanged => "metadata_changed",
            Self::DefaultLocaleDeltaChanged => "default_locale_delta_changed",
            Self::LineDeltaAdded => "line_delta_added",
            Self::LineDeltaModified => "line_delta_modified",
            Self::LineDeltaRemoved => "line_delta_removed",
            Self::ProtectedSceneDeltaChanged => "protected_scene_delta_changed",
            Self::LockedLocaleDeltaChanged => "locked_locale_delta_changed",
            Self::AuditVerdictChanged => "audit_verdict_changed",
        }
    }
}

/// 单条补丁差异项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nSubtitleTimingDeltaPatchDiffEntry {
    pub kind: I18nSubtitleTimingDeltaPatchDiffKind,
    pub target: String,
    pub before: String,
    pub after: String,
}

/// `diff` 子命令选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nSubtitleTimingDeltaPatchStoreDiffOptions {
    pub store_dir: PathBuf,
    pub from_seq: Option<u64>,
    pub to_seq: Option<u64>,
    pub fail_on_change: bool,
    pub fail_on_removed: bool,
    pub fail_on_protected_change: bool,
    pub fail_on_locked_locale_change: bool,
    pub fail_on_default_locale_change: bool,
    pub fail_on_audit_regression: bool,
    pub fail_on_blocked: bool,
    pub format: I18nSubtitleTimingDeltaPatchStoreOutputFormat,
    pub out_path: Option<PathBuf>,
}

/// `diff` 子命令报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nSubtitleTimingDeltaPatchStoreDiffReport {
    pub store_dir: String,
    pub from_sequence: u64,
    pub to_sequence: u64,
    pub from_patch_id: String,
    pub to_patch_id: String,
    pub entries: Vec<I18nSubtitleTimingDeltaPatchDiffEntry>,
    pub diff_blake3_hex: String,
    pub gate_violations: Vec<String>,
    pub passed: bool,
}

/// `audit` 子命令选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nSubtitleTimingDeltaPatchStoreAuditOptions {
    pub store_dir: PathBuf,
    pub seq: Option<u64>,
    pub all_history: bool,
    pub require_clean: bool,
    pub fail_on_warnings: bool,
    pub fail_on_blocked: bool,
    pub disallow_protected_scene_change: bool,
    pub disallow_locked_locale_change: bool,
    pub disallow_default_locale_change: bool,
    pub disallow_line_removal: bool,
    pub max_findings: Option<usize>,
    pub max_cps_bps: Option<u32>,
    pub max_lines: Option<u8>,
    pub min_gap_ms: Option<u32>,
    pub require_lip_sync: bool,
    pub format: I18nSubtitleTimingDeltaPatchStoreOutputFormat,
    pub out_path: Option<PathBuf>,
}

/// `audit` 子命令报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nSubtitleTimingDeltaPatchStoreAuditReport {
    pub store_dir: String,
    pub inspected_sequences: Vec<u64>,
    pub worst_verdict: I18nSubtitleTimingDeltaPreflightVerdict,
    pub findings: Vec<I18nSubtitleTimingDeltaAuditFinding>,
    pub policy_violations: Vec<String>,
    pub passed: bool,
}

/// `replay` 子命令选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nSubtitleTimingDeltaPatchStoreReplayOptions {
    pub store_dir: PathBuf,
    pub baseline_path: Option<PathBuf>,
    pub to_seq: Option<u64>,
    pub approval: I18nSubtitleTimingDeltaApprovalOptions,
    pub format: I18nSubtitleTimingDeltaPatchStoreOutputFormat,
    pub out_path: Option<PathBuf>,
}

/// `replay` 子命令报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nSubtitleTimingDeltaPatchStoreReplayReport {
    pub store_dir: String,
    pub replayed_sequences: Vec<u64>,
    pub baseline_applied: bool,
    pub final_revision: Option<u64>,
    pub final_baseline_blake3_hex: Option<String>,
    pub final_audit_hash: Option<String>,
    pub issues: Vec<String>,
    pub passed: bool,
}

/// `rollback` 子命令选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nSubtitleTimingDeltaPatchStoreRollbackOptions {
    pub store_dir: PathBuf,
    pub target_seq: Option<u64>,
    pub target_patch_id: Option<String>,
    pub dry_run: bool,
    pub format: I18nSubtitleTimingDeltaPatchStoreOutputFormat,
    pub out_path: Option<PathBuf>,
}

/// `rollback` 子命令报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nSubtitleTimingDeltaPatchStoreRollbackReport {
    pub store_dir: String,
    pub dry_run: bool,
    pub applied: bool,
    pub previous_sequence: Option<u64>,
    pub target_sequence: u64,
    pub target_patch_id: String,
    pub target_audit_hash: String,
}

/// `quarantine` 子命令选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nSubtitleTimingDeltaPatchStoreQuarantineOptions {
    pub store_dir: PathBuf,
    pub recover: bool,
    pub clean_tmp: bool,
    pub max_history: Option<usize>,
    pub max_quarantine: Option<usize>,
    pub dry_run: bool,
    pub format: I18nSubtitleTimingDeltaPatchStoreOutputFormat,
    pub out_path: Option<PathBuf>,
}

/// `quarantine` 子命令报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nSubtitleTimingDeltaPatchStoreQuarantineReport {
    pub store_dir: String,
    pub dry_run: bool,
    pub quarantined_files: Vec<String>,
    pub recovered_active_from: Option<String>,
    pub cleaned_tmp_files: Vec<String>,
    pub pruned_history_files: Vec<String>,
    pub pruned_quarantine_files: Vec<String>,
}

// ============================================================================
// Store Discovery & Verification Internals
// ============================================================================

struct LoadedSnapshotFile {
    path: PathBuf,
    snapshot: Result<I18nSubtitleTimingDeltaPatchSnapshot, String>,
}

fn load_and_validate_snapshot_file(path: &Path) -> LoadedSnapshotFile {
    let raw = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(err) => {
            return LoadedSnapshotFile {
                path: path.to_path_buf(),
                snapshot: Err(format!("read failed: {err}")),
            };
        }
    };
    let parsed = parse_i18n_subtitle_timing_snapshot_from_ron(&raw).and_then(|snap| {
        snap.validate()?;
        Ok(snap)
    });
    LoadedSnapshotFile {
        path: path.to_path_buf(),
        snapshot: parsed,
    }
}

fn list_sorted_dir_entries(dir: &Path) -> Result<Vec<PathBuf>, String> {
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut entries = Vec::new();
    let rd = fs::read_dir(dir)
        .map_err(|err| format!("failed to read dir `{}`: {err}", dir.display()))?;
    for entry in rd {
        let entry = entry.map_err(|err| format!("dir entry error: {err}"))?;
        entries.push(entry.path());
    }
    entries.sort();
    Ok(entries)
}

fn scan_history_files(store_dir: &Path) -> Result<Vec<(u64, PathBuf)>, String> {
    let history_dir = store_dir.join(I18N_SUBTITLE_TIMING_DELTA_PATCH_HISTORY_DIR_NAME);
    let mut seqs = Vec::new();
    for path in list_sorted_dir_entries(&history_dir)? {
        if !path.is_file() {
            continue;
        }
        if let Some(name) = path.file_name().and_then(|n| n.to_str())
            && let Some(seq) = parse_i18n_subtitle_timing_delta_patch_history_sequence(name)
        {
            seqs.push((seq, path));
        }
    }
    seqs.sort_by_key(|(seq, _)| *seq);
    Ok(seqs)
}

fn collect_temp_files(store_dir: &Path) -> Result<Vec<PathBuf>, String> {
    let mut temps = Vec::new();
    for dir in [
        store_dir.to_path_buf(),
        store_dir.join(I18N_SUBTITLE_TIMING_DELTA_PATCH_HISTORY_DIR_NAME),
        store_dir.join(I18N_SUBTITLE_TIMING_DELTA_PATCH_QUARANTINE_DIR_NAME),
    ] {
        for path in list_sorted_dir_entries(&dir)? {
            if path.is_file()
                && let Some(name) = path.file_name().and_then(|n| n.to_str())
                && name.ends_with(I18N_SUBTITLE_TIMING_DELTA_PATCH_TEMP_SUFFIX)
            {
                temps.push(path);
            }
        }
    }
    temps.sort();
    Ok(temps)
}

fn verify_audit_chain(snaps: &[I18nSubtitleTimingDeltaPatchSnapshot]) -> Vec<String> {
    let mut issues = Vec::new();
    let mut prev: Option<&I18nSubtitleTimingDeltaPatchSnapshot> = None;
    for snap in snaps {
        if let Some(p) = prev {
            if snap.sequence <= p.sequence {
                issues.push(format!(
                    "non-monotonic sequence: seq {} follows seq {}",
                    snap.sequence, p.sequence
                ));
            }
            if snap.prev_audit_hash.as_deref() != Some(p.audit_hash.as_str()) {
                issues.push(format!(
                    "broken audit chain at seq {}: prev_audit_hash={:?}, expected Some({:?})",
                    snap.sequence, snap.prev_audit_hash, p.audit_hash
                ));
            }
        }
        prev = Some(snap);
    }
    issues
}

fn make_hub_error(
    exit_code: u8,
    code: &'static str,
    message: &str,
    fmt: I18nSubtitleTimingDeltaPatchStoreOutputFormat,
) -> HubError {
    let report = match fmt {
        I18nSubtitleTimingDeltaPatchStoreOutputFormat::Text => {
            format!("i18n-subtitle-timing-delta-patch-store: error={code} message={message}")
        }
        I18nSubtitleTimingDeltaPatchStoreOutputFormat::Json => format!(
            "{{\n  \"code\": {},\n  \"command\": \"i18n-subtitle-timing-delta-patch-store\",\n  \"exit_code\": {exit_code},\n  \"message\": {},\n  \"schema_version\": {I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},\n  \"status\": \"error\"\n}}",
            json_escape(code),
            json_escape(message)
        ),
        I18nSubtitleTimingDeltaPatchStoreOutputFormat::Ron => format!(
            "(\n    code: {},\n    command: \"i18n-subtitle-timing-delta-patch-store\",\n    exit_code: {exit_code},\n    message: {},\n    schema_version: {I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},\n    status: \"error\",\n)",
            ron_escape_str(code),
            ron_escape_str(message)
        ),
    };
    wrap_rendered_error(exit_code, code, report)
}

fn wrap_rendered_error(exit_code: u8, code: &'static str, report: String) -> HubError {
    match exit_code {
        EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_VERIFY_FAILED => {
            HubError::I18nSubtitleTimingDeltaPatchStoreVerifyFailed { code, report }
        }
        EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_AUDIT_VIOLATION => {
            HubError::I18nSubtitleTimingDeltaPatchStoreAuditViolation { code, report }
        }
        _ => HubError::I18nSubtitleTimingDeltaPatchStoreIoOrFormatError { code, report },
    }
}

fn maybe_write_out(
    out_path: Option<&Path>,
    rendered: &str,
    fmt: I18nSubtitleTimingDeltaPatchStoreOutputFormat,
) -> Result<(), HubError> {
    if let Some(p) = out_path {
        let mut with_nl = rendered.to_owned();
        if !with_nl.ends_with('\n') {
            with_nl.push('\n');
        }
        write_i18n_subtitle_timing_delta_patch_atomic_lf(p, &with_nl).map_err(|err| {
            make_hub_error(
                EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                "OUT_WRITE_FAILED",
                &err,
                fmt,
            )
        })?;
    }
    Ok(())
}

// ============================================================================
// Subcommand Implementations
// ============================================================================

/// 执行 `inspect` 子命令。
pub fn inspect_i18n_subtitle_timing_delta_patch_store_cli(
    opts: &I18nSubtitleTimingDeltaPatchStoreInspectOptions,
) -> Result<(I18nSubtitleTimingDeltaPatchStoreInspectReport, String), HubError> {
    if !opts.store_dir.is_dir() {
        return Err(make_hub_error(
            EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            "STORE_DIR_NOT_FOUND",
            &format!(
                "store directory `{}` does not exist",
                opts.store_dir.display()
            ),
            opts.format,
        ));
    }

    let active_path = opts
        .store_dir
        .join(I18N_SUBTITLE_TIMING_DELTA_PATCH_ACTIVE_FILE_NAME);
    let (active_status, active_summary) = if !active_path.exists() {
        (
            I18nSubtitleTimingDeltaPatchStoreIntegrityStatus::Missing,
            None,
        )
    } else {
        match load_and_validate_snapshot_file(&active_path).snapshot {
            Ok(s) => (
                I18nSubtitleTimingDeltaPatchStoreIntegrityStatus::Valid,
                Some(s.summary()),
            ),
            Err(_) => (
                I18nSubtitleTimingDeltaPatchStoreIntegrityStatus::Corrupt,
                None,
            ),
        }
    };

    let bak_path = opts.store_dir.join(format!(
        "{I18N_SUBTITLE_TIMING_DELTA_PATCH_ACTIVE_FILE_NAME}{I18N_SUBTITLE_TIMING_DELTA_PATCH_BACKUP_SUFFIX}"
    ));
    let backup_status = if !bak_path.exists() {
        I18nSubtitleTimingDeltaPatchStoreIntegrityStatus::Missing
    } else if load_and_validate_snapshot_file(&bak_path).snapshot.is_ok() {
        I18nSubtitleTimingDeltaPatchStoreIntegrityStatus::Valid
    } else {
        I18nSubtitleTimingDeltaPatchStoreIntegrityStatus::Corrupt
    };

    let hist_files = scan_history_files(&opts.store_dir).map_err(|e| {
        make_hub_error(
            EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            "SCAN_HISTORY_FAILED",
            &e,
            opts.format,
        )
    })?;
    let mut history_sequences = Vec::new();
    let mut valid_snaps = Vec::new();
    let mut corrupt_history_files = Vec::new();
    for (seq, path) in hist_files {
        match load_and_validate_snapshot_file(&path).snapshot {
            Ok(s) if s.sequence == seq => {
                history_sequences.push(seq);
                valid_snaps.push(s);
            }
            _ => {
                corrupt_history_files.push(normalize_display_path(&path));
            }
        }
    }

    let audit_chain_issues = verify_audit_chain(&valid_snaps);
    let audit_chain_valid = audit_chain_issues.is_empty() && corrupt_history_files.is_empty();

    let quarantine_dir = opts
        .store_dir
        .join(I18N_SUBTITLE_TIMING_DELTA_PATCH_QUARANTINE_DIR_NAME);
    let quarantine_files = list_sorted_dir_entries(&quarantine_dir)
        .map_err(|e| {
            make_hub_error(
                EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                "SCAN_QUARANTINE_FAILED",
                &e,
                opts.format,
            )
        })?
        .into_iter()
        .filter(|p| p.is_file())
        .map(|p| normalize_display_path(&p))
        .collect();

    let temp_files = collect_temp_files(&opts.store_dir)
        .map_err(|e| {
            make_hub_error(
                EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                "SCAN_TMP_FAILED",
                &e,
                opts.format,
            )
        })?
        .into_iter()
        .map(|p| normalize_display_path(&p))
        .collect();

    let report = I18nSubtitleTimingDeltaPatchStoreInspectReport {
        store_dir: normalize_display_path(&opts.store_dir),
        active_status,
        backup_status,
        active_summary,
        history_sequences,
        corrupt_history_files,
        quarantine_files,
        temp_files,
        audit_chain_valid,
        audit_chain_issues,
    };
    let rendered = render_inspect_report(&report, opts.format);
    maybe_write_out(opts.out_path.as_deref(), &rendered, opts.format)?;
    Ok((report, rendered))
}

/// 执行 `verify` 子命令。
pub fn verify_i18n_subtitle_timing_delta_patch_store_cli(
    opts: &I18nSubtitleTimingDeltaPatchStoreVerifyOptions,
) -> Result<(I18nSubtitleTimingDeltaPatchStoreVerifyReport, String), HubError> {
    if !opts.store_dir.is_dir() {
        return Err(make_hub_error(
            EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            "STORE_DIR_NOT_FOUND",
            &format!(
                "store directory `{}` does not exist",
                opts.store_dir.display()
            ),
            opts.format,
        ));
    }

    let mut checked_files = Vec::new();
    let mut issues = Vec::new();
    let mut valid_history = Vec::new();

    if let Some(target_seq) = opts.seq {
        let hist_path = opts
            .store_dir
            .join(I18N_SUBTITLE_TIMING_DELTA_PATCH_HISTORY_DIR_NAME)
            .join(i18n_subtitle_timing_delta_patch_history_file_name(
                target_seq,
            ));
        if !hist_path.is_file() {
            issues.push(format!("history seq {target_seq} not found"));
            checked_files.push(I18nSubtitleTimingDeltaPatchStoreFileCheck {
                role: format!("history:{target_seq}"),
                path: normalize_display_path(&hist_path),
                status: I18nSubtitleTimingDeltaPatchStoreIntegrityStatus::Missing,
                sequence: Some(target_seq),
                patch_id: None,
                audit_hash: None,
                error: Some(String::from("file not found")),
            });
        } else {
            let loaded = load_and_validate_snapshot_file(&hist_path);
            match loaded.snapshot {
                Ok(s) if s.sequence == target_seq => {
                    checked_files.push(I18nSubtitleTimingDeltaPatchStoreFileCheck {
                        role: format!("history:{target_seq}"),
                        path: normalize_display_path(&loaded.path),
                        status: I18nSubtitleTimingDeltaPatchStoreIntegrityStatus::Valid,
                        sequence: Some(s.sequence),
                        patch_id: Some(s.patch_id.clone()),
                        audit_hash: Some(s.audit_hash.clone()),
                        error: None,
                    });
                }
                Ok(s) => {
                    let msg = format!(
                        "history filename seq {target_seq} mismatches inner sequence {}",
                        s.sequence
                    );
                    issues.push(msg.clone());
                    checked_files.push(I18nSubtitleTimingDeltaPatchStoreFileCheck {
                        role: format!("history:{target_seq}"),
                        path: normalize_display_path(&loaded.path),
                        status: I18nSubtitleTimingDeltaPatchStoreIntegrityStatus::Corrupt,
                        sequence: Some(s.sequence),
                        patch_id: Some(s.patch_id),
                        audit_hash: Some(s.audit_hash),
                        error: Some(msg),
                    });
                }
                Err(err) => {
                    issues.push(format!("history seq {target_seq} corrupt: {err}"));
                    checked_files.push(I18nSubtitleTimingDeltaPatchStoreFileCheck {
                        role: format!("history:{target_seq}"),
                        path: normalize_display_path(&loaded.path),
                        status: I18nSubtitleTimingDeltaPatchStoreIntegrityStatus::Corrupt,
                        sequence: Some(target_seq),
                        patch_id: None,
                        audit_hash: None,
                        error: Some(err),
                    });
                }
            }
        }
    } else {
        let active_path = opts
            .store_dir
            .join(I18N_SUBTITLE_TIMING_DELTA_PATCH_ACTIVE_FILE_NAME);
        let mut active_snap: Option<I18nSubtitleTimingDeltaPatchSnapshot> = None;
        if !active_path.exists() {
            issues.push(String::from("active snapshot file is missing"));
            checked_files.push(I18nSubtitleTimingDeltaPatchStoreFileCheck {
                role: String::from("active"),
                path: normalize_display_path(&active_path),
                status: I18nSubtitleTimingDeltaPatchStoreIntegrityStatus::Missing,
                sequence: None,
                patch_id: None,
                audit_hash: None,
                error: Some(String::from("missing")),
            });
        } else {
            let loaded = load_and_validate_snapshot_file(&active_path);
            match loaded.snapshot {
                Ok(s) => {
                    checked_files.push(I18nSubtitleTimingDeltaPatchStoreFileCheck {
                        role: String::from("active"),
                        path: normalize_display_path(&loaded.path),
                        status: I18nSubtitleTimingDeltaPatchStoreIntegrityStatus::Valid,
                        sequence: Some(s.sequence),
                        patch_id: Some(s.patch_id.clone()),
                        audit_hash: Some(s.audit_hash.clone()),
                        error: None,
                    });
                    active_snap = Some(s);
                }
                Err(err) => {
                    issues.push(format!("active snapshot corrupt: {err}"));
                    checked_files.push(I18nSubtitleTimingDeltaPatchStoreFileCheck {
                        role: String::from("active"),
                        path: normalize_display_path(&loaded.path),
                        status: I18nSubtitleTimingDeltaPatchStoreIntegrityStatus::Corrupt,
                        sequence: None,
                        patch_id: None,
                        audit_hash: None,
                        error: Some(err),
                    });
                }
            }
        }

        let hist_files = scan_history_files(&opts.store_dir).map_err(|e| {
            make_hub_error(
                EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                "SCAN_HISTORY_FAILED",
                &e,
                opts.format,
            )
        })?;
        for (seq, path) in hist_files {
            let loaded = load_and_validate_snapshot_file(&path);
            match loaded.snapshot {
                Ok(s) if s.sequence == seq => {
                    checked_files.push(I18nSubtitleTimingDeltaPatchStoreFileCheck {
                        role: format!("history:{seq}"),
                        path: normalize_display_path(&loaded.path),
                        status: I18nSubtitleTimingDeltaPatchStoreIntegrityStatus::Valid,
                        sequence: Some(s.sequence),
                        patch_id: Some(s.patch_id.clone()),
                        audit_hash: Some(s.audit_hash.clone()),
                        error: None,
                    });
                    valid_history.push(s);
                }
                Ok(s) => {
                    let msg = format!(
                        "history filename seq {seq} mismatches inner sequence {}",
                        s.sequence
                    );
                    issues.push(msg.clone());
                    checked_files.push(I18nSubtitleTimingDeltaPatchStoreFileCheck {
                        role: format!("history:{seq}"),
                        path: normalize_display_path(&loaded.path),
                        status: I18nSubtitleTimingDeltaPatchStoreIntegrityStatus::Corrupt,
                        sequence: Some(s.sequence),
                        patch_id: Some(s.patch_id),
                        audit_hash: Some(s.audit_hash),
                        error: Some(msg),
                    });
                }
                Err(err) => {
                    issues.push(format!("history seq {seq} corrupt: {err}"));
                    checked_files.push(I18nSubtitleTimingDeltaPatchStoreFileCheck {
                        role: format!("history:{seq}"),
                        path: normalize_display_path(&loaded.path),
                        status: I18nSubtitleTimingDeltaPatchStoreIntegrityStatus::Corrupt,
                        sequence: Some(seq),
                        patch_id: None,
                        audit_hash: None,
                        error: Some(err),
                    });
                }
            }
        }

        issues.extend(verify_audit_chain(&valid_history));

        if let Some(active) = &active_snap
            && let Some(matching) = valid_history.iter().find(|h| h.sequence == active.sequence)
            && matching.audit_hash != active.audit_hash
        {
            issues.push(format!(
                "active snapshot audit_hash mismatches history seq {}",
                active.sequence
            ));
        }

        if opts.strict {
            let temps = collect_temp_files(&opts.store_dir).map_err(|e| {
                make_hub_error(
                    EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                    "SCAN_TMP_FAILED",
                    &e,
                    opts.format,
                )
            })?;
            if !temps.is_empty() {
                issues.push(format!(
                    "strict mode: found {} leftover .tmp file(s)",
                    temps.len()
                ));
            }
            let bak_path = opts.store_dir.join(format!(
                "{I18N_SUBTITLE_TIMING_DELTA_PATCH_ACTIVE_FILE_NAME}{I18N_SUBTITLE_TIMING_DELTA_PATCH_BACKUP_SUFFIX}"
            ));
            if bak_path.exists()
                && let Err(err) = load_and_validate_snapshot_file(&bak_path).snapshot
            {
                issues.push(format!("strict mode: backup snapshot corrupt: {err}"));
            }
        }
    }

    let passed = issues.is_empty();
    let exit_code = if passed {
        EXIT_OK
    } else {
        EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_VERIFY_FAILED
    };
    let report = I18nSubtitleTimingDeltaPatchStoreVerifyReport {
        store_dir: normalize_display_path(&opts.store_dir),
        strict: opts.strict,
        passed,
        checked_files,
        issues,
    };
    let rendered = render_verify_report(&report, exit_code, opts.format);
    maybe_write_out(opts.out_path.as_deref(), &rendered, opts.format)?;
    if !passed {
        return Err(wrap_rendered_error(
            EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_VERIFY_FAILED,
            "VERIFY_FAILED",
            rendered,
        ));
    }
    Ok((report, rendered))
}

/// 计算两个补丁快照的确定性结构化差异与 BLAKE3 摘要。
#[must_use]
pub fn compute_i18n_subtitle_timing_delta_patch_diff(
    from: &I18nSubtitleTimingDeltaPatchSnapshot,
    to: &I18nSubtitleTimingDeltaPatchSnapshot,
) -> (Vec<I18nSubtitleTimingDeltaPatchDiffEntry>, String) {
    let mut entries = Vec::new();

    if from.workspace_id != to.workspace_id {
        entries.push(I18nSubtitleTimingDeltaPatchDiffEntry {
            kind: I18nSubtitleTimingDeltaPatchDiffKind::MetadataChanged,
            target: String::from("workspace_id"),
            before: from.workspace_id.clone(),
            after: to.workspace_id.clone(),
        });
    }
    if from.base_revision != to.base_revision || from.target_revision != to.target_revision {
        entries.push(I18nSubtitleTimingDeltaPatchDiffEntry {
            kind: I18nSubtitleTimingDeltaPatchDiffKind::MetadataChanged,
            target: String::from("revisions"),
            before: format!("{}->{}", from.base_revision, from.target_revision),
            after: format!("{}->{}", to.base_revision, to.target_revision),
        });
    }
    if from.default_locale_delta != to.default_locale_delta {
        let fmt_dl = |d: Option<&I18nSubtitleDefaultLocaleDelta>| {
            d.map_or_else(
                || String::from("none"),
                |x| format!("{}->{}", x.before, x.after),
            )
        };
        entries.push(I18nSubtitleTimingDeltaPatchDiffEntry {
            kind: I18nSubtitleTimingDeltaPatchDiffKind::DefaultLocaleDeltaChanged,
            target: String::from("default_locale"),
            before: fmt_dl(from.default_locale_delta.as_ref()),
            after: fmt_dl(to.default_locale_delta.as_ref()),
        });
    }

    let mut all_lines = BTreeSet::new();
    all_lines.extend(from.line_deltas.keys().cloned());
    all_lines.extend(to.line_deltas.keys().cloned());
    for key in all_lines {
        match (from.line_deltas.get(&key), to.line_deltas.get(&key)) {
            (None, Some(after)) => {
                entries.push(I18nSubtitleTimingDeltaPatchDiffEntry {
                    kind: I18nSubtitleTimingDeltaPatchDiffKind::LineDeltaAdded,
                    target: key,
                    before: String::from("none"),
                    after: format_line_delta_brief(after),
                });
            }
            (Some(before), None) => {
                entries.push(I18nSubtitleTimingDeltaPatchDiffEntry {
                    kind: I18nSubtitleTimingDeltaPatchDiffKind::LineDeltaRemoved,
                    target: key,
                    before: format_line_delta_brief(before),
                    after: String::from("none"),
                });
            }
            (Some(before), Some(after)) if before != after => {
                entries.push(I18nSubtitleTimingDeltaPatchDiffEntry {
                    kind: I18nSubtitleTimingDeltaPatchDiffKind::LineDeltaModified,
                    target: key,
                    before: format_line_delta_brief(before),
                    after: format_line_delta_brief(after),
                });
            }
            _ => {}
        }
    }

    let mut all_ps = BTreeSet::new();
    all_ps.extend(from.protected_scene_deltas.keys().cloned());
    all_ps.extend(to.protected_scene_deltas.keys().cloned());
    for scene in all_ps {
        let b = from.protected_scene_deltas.get(&scene);
        let a = to.protected_scene_deltas.get(&scene);
        if b != a {
            entries.push(I18nSubtitleTimingDeltaPatchDiffEntry {
                kind: I18nSubtitleTimingDeltaPatchDiffKind::ProtectedSceneDeltaChanged,
                target: scene,
                before: b.map_or_else(|| String::from("none"), |d| d.kind.as_str().to_owned()),
                after: a.map_or_else(|| String::from("none"), |d| d.kind.as_str().to_owned()),
            });
        }
    }

    let mut all_ll = BTreeSet::new();
    all_ll.extend(from.locked_locale_deltas.keys().cloned());
    all_ll.extend(to.locked_locale_deltas.keys().cloned());
    for loc in all_ll {
        let b = from.locked_locale_deltas.get(&loc);
        let a = to.locked_locale_deltas.get(&loc);
        if b != a {
            entries.push(I18nSubtitleTimingDeltaPatchDiffEntry {
                kind: I18nSubtitleTimingDeltaPatchDiffKind::LockedLocaleDeltaChanged,
                target: loc,
                before: b.map_or_else(|| String::from("none"), |d| d.kind.as_str().to_owned()),
                after: a.map_or_else(|| String::from("none"), |d| d.kind.as_str().to_owned()),
            });
        }
    }

    if from.preflight_audit.verdict != to.preflight_audit.verdict {
        entries.push(I18nSubtitleTimingDeltaPatchDiffEntry {
            kind: I18nSubtitleTimingDeltaPatchDiffKind::AuditVerdictChanged,
            target: String::from("preflight_audit.verdict"),
            before: from.preflight_audit.verdict.as_str().to_owned(),
            after: to.preflight_audit.verdict.as_str().to_owned(),
        });
    }

    let mut canonical_payload = String::new();
    let _ = writeln!(
        canonical_payload,
        "from={}:{} to={}:{}",
        from.sequence, from.audit_hash, to.sequence, to.audit_hash
    );
    for e in &entries {
        let _ = writeln!(
            canonical_payload,
            "{}|{}|{}|{}",
            e.kind.as_str(),
            e.target,
            e.before,
            e.after
        );
    }
    let digest = compute_domain_digest_hex(
        I18N_SUBTITLE_TIMING_DELTA_PATCH_DIFF_DIGEST_DOMAIN,
        canonical_payload.as_bytes(),
    );
    (entries, digest)
}

fn format_line_delta_brief(delta: &I18nSubtitleTimingLineDelta) -> String {
    let b = delta.before.as_ref().map_or(0, |l| l.tracks.len());
    let a = delta.after.as_ref().map_or(0, |l| l.tracks.len());
    format!("{}(tracks:{b}->{a})", delta.kind.as_str())
}

/// 执行 `diff` 子命令。
pub fn diff_i18n_subtitle_timing_delta_patch_store_cli(
    opts: &I18nSubtitleTimingDeltaPatchStoreDiffOptions,
) -> Result<(I18nSubtitleTimingDeltaPatchStoreDiffReport, String), HubError> {
    if !opts.store_dir.is_dir() {
        return Err(make_hub_error(
            EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            "STORE_DIR_NOT_FOUND",
            &format!(
                "store directory `{}` does not exist",
                opts.store_dir.display()
            ),
            opts.format,
        ));
    }

    let hist_files = scan_history_files(&opts.store_dir).map_err(|e| {
        make_hub_error(
            EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            "SCAN_HISTORY_FAILED",
            &e,
            opts.format,
        )
    })?;
    if hist_files.len() < 2 && (opts.from_seq.is_none() || opts.to_seq.is_none()) {
        return Err(make_hub_error(
            EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            "INSUFFICIENT_HISTORY",
            "diff requires at least 2 history snapshots (or explicit --from and --to)",
            opts.format,
        ));
    }

    let from_seq = opts
        .from_seq
        .unwrap_or_else(|| hist_files[hist_files.len() - 2].0);
    let to_seq = opts
        .to_seq
        .unwrap_or_else(|| hist_files[hist_files.len() - 1].0);

    let load_seq = |seq: u64| -> Result<I18nSubtitleTimingDeltaPatchSnapshot, HubError> {
        let p = opts
            .store_dir
            .join(I18N_SUBTITLE_TIMING_DELTA_PATCH_HISTORY_DIR_NAME)
            .join(i18n_subtitle_timing_delta_patch_history_file_name(seq));
        if !p.is_file() {
            return Err(make_hub_error(
                EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                "HISTORY_SEQ_NOT_FOUND",
                &format!("history seq {seq} not found"),
                opts.format,
            ));
        }
        load_and_validate_snapshot_file(&p).snapshot.map_err(|err| {
            make_hub_error(
                EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_VERIFY_FAILED,
                "HISTORY_CORRUPT",
                &format!("history seq {seq} invalid: {err}"),
                opts.format,
            )
        })
    };

    let from_snap = load_seq(from_seq)?;
    let to_snap = load_seq(to_seq)?;
    let (entries, diff_blake3_hex) =
        compute_i18n_subtitle_timing_delta_patch_diff(&from_snap, &to_snap);

    let mut gate_violations = Vec::new();
    if opts.fail_on_change && !entries.is_empty() {
        gate_violations.push(format!(
            "fail_on_change triggered: {} diff entry(ies)",
            entries.len()
        ));
    }
    if opts.fail_on_removed
        && (to_snap.stats.lines_removed > 0
            || entries
                .iter()
                .any(|e| e.kind == I18nSubtitleTimingDeltaPatchDiffKind::LineDeltaRemoved))
    {
        gate_violations.push(String::from(
            "fail_on_removed triggered: line removal detected",
        ));
    }
    if opts.fail_on_protected_change
        && (to_snap.stats.protected_scenes_added > 0
            || to_snap.stats.protected_scenes_removed > 0
            || entries.iter().any(|e| {
                e.kind == I18nSubtitleTimingDeltaPatchDiffKind::ProtectedSceneDeltaChanged
            })
            || to_snap.preflight_audit.findings.iter().any(|f| {
                f.code == "PROTECTED_SCENE_MUTATION" || f.code == "PROTECTED_SCENE_SET_REMOVAL"
            }))
    {
        gate_violations.push(String::from(
            "fail_on_protected_change triggered: protected scene change detected",
        ));
    }
    if opts.fail_on_locked_locale_change
        && (to_snap.stats.locked_locales_added > 0
            || to_snap.stats.locked_locales_removed > 0
            || entries
                .iter()
                .any(|e| e.kind == I18nSubtitleTimingDeltaPatchDiffKind::LockedLocaleDeltaChanged)
            || to_snap.preflight_audit.findings.iter().any(|f| {
                f.code == "LOCKED_LOCALE_MUTATION" || f.code == "LOCKED_LOCALE_SET_REMOVAL"
            }))
    {
        gate_violations.push(String::from(
            "fail_on_locked_locale_change triggered: locked locale change detected",
        ));
    }
    if opts.fail_on_default_locale_change && to_snap.default_locale_delta.is_some() {
        gate_violations.push(String::from(
            "fail_on_default_locale_change triggered: default_locale changed",
        ));
    }
    if opts.fail_on_audit_regression
        && to_snap.preflight_audit.verdict.rank() > from_snap.preflight_audit.verdict.rank()
    {
        gate_violations.push(format!(
            "fail_on_audit_regression triggered: {} -> {}",
            from_snap.preflight_audit.verdict.as_str(),
            to_snap.preflight_audit.verdict.as_str()
        ));
    }
    if opts.fail_on_blocked
        && to_snap.preflight_audit.verdict == I18nSubtitleTimingDeltaPreflightVerdict::Blocked
    {
        gate_violations.push(String::from(
            "fail_on_blocked triggered: target patch preflight verdict is Blocked",
        ));
    }

    let passed = gate_violations.is_empty();
    let exit_code = if passed {
        EXIT_OK
    } else {
        EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_AUDIT_VIOLATION
    };
    let report = I18nSubtitleTimingDeltaPatchStoreDiffReport {
        store_dir: normalize_display_path(&opts.store_dir),
        from_sequence: from_snap.sequence,
        to_sequence: to_snap.sequence,
        from_patch_id: from_snap.patch_id,
        to_patch_id: to_snap.patch_id,
        entries,
        diff_blake3_hex,
        gate_violations,
        passed,
    };
    let rendered = render_diff_report(&report, exit_code, opts.format);
    maybe_write_out(opts.out_path.as_deref(), &rendered, opts.format)?;
    if !passed {
        return Err(wrap_rendered_error(
            EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_AUDIT_VIOLATION,
            "DIFF_GATE_VIOLATION",
            rendered,
        ));
    }
    Ok((report, rendered))
}

/// 执行 `audit` 子命令。
pub fn audit_i18n_subtitle_timing_delta_patch_store_cli(
    opts: &I18nSubtitleTimingDeltaPatchStoreAuditOptions,
) -> Result<(I18nSubtitleTimingDeltaPatchStoreAuditReport, String), HubError> {
    if !opts.store_dir.is_dir() {
        return Err(make_hub_error(
            EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            "STORE_DIR_NOT_FOUND",
            &format!(
                "store directory `{}` does not exist",
                opts.store_dir.display()
            ),
            opts.format,
        ));
    }

    let mut targets = Vec::new();
    if opts.all_history {
        let hist_files = scan_history_files(&opts.store_dir).map_err(|e| {
            make_hub_error(
                EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                "SCAN_HISTORY_FAILED",
                &e,
                opts.format,
            )
        })?;
        for (seq, path) in hist_files {
            let snap = load_and_validate_snapshot_file(&path)
                .snapshot
                .map_err(|err| {
                    make_hub_error(
                        EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_VERIFY_FAILED,
                        "HISTORY_CORRUPT",
                        &format!("history seq {seq} invalid: {err}"),
                        opts.format,
                    )
                })?;
            targets.push(snap);
        }
    } else if let Some(seq) = opts.seq {
        let p = opts
            .store_dir
            .join(I18N_SUBTITLE_TIMING_DELTA_PATCH_HISTORY_DIR_NAME)
            .join(i18n_subtitle_timing_delta_patch_history_file_name(seq));
        if !p.is_file() {
            return Err(make_hub_error(
                EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                "HISTORY_SEQ_NOT_FOUND",
                &format!("history seq {seq} not found"),
                opts.format,
            ));
        }
        let snap = load_and_validate_snapshot_file(&p)
            .snapshot
            .map_err(|err| {
                make_hub_error(
                    EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_VERIFY_FAILED,
                    "HISTORY_CORRUPT",
                    &format!("history seq {seq} invalid: {err}"),
                    opts.format,
                )
            })?;
        targets.push(snap);
    } else {
        let active_path = opts
            .store_dir
            .join(I18N_SUBTITLE_TIMING_DELTA_PATCH_ACTIVE_FILE_NAME);
        if !active_path.is_file() {
            return Err(make_hub_error(
                EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                "ACTIVE_NOT_FOUND",
                "active snapshot not found",
                opts.format,
            ));
        }
        let snap = load_and_validate_snapshot_file(&active_path)
            .snapshot
            .map_err(|err| {
                make_hub_error(
                    EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_VERIFY_FAILED,
                    "ACTIVE_CORRUPT",
                    &format!("active snapshot invalid: {err}"),
                    opts.format,
                )
            })?;
        targets.push(snap);
    }

    let mut inspected_sequences = Vec::new();
    let mut worst_verdict = I18nSubtitleTimingDeltaPreflightVerdict::Approved;
    let mut all_findings = Vec::new();
    let mut policy_violations = Vec::new();

    for snap in &targets {
        inspected_sequences.push(snap.sequence);
        if snap.preflight_audit.verdict.rank() > worst_verdict.rank() {
            worst_verdict = snap.preflight_audit.verdict;
        }
        all_findings.extend(snap.preflight_audit.findings.iter().cloned());

        if opts.disallow_default_locale_change && snap.default_locale_delta.is_some() {
            policy_violations.push(format!(
                "seq {}: default_locale mutation disallowed",
                snap.sequence
            ));
        }
        if opts.disallow_line_removal && snap.stats.lines_removed > 0 {
            policy_violations.push(format!(
                "seq {}: line removal ({}) disallowed",
                snap.sequence, snap.stats.lines_removed
            ));
        }
        if opts.disallow_protected_scene_change
            && (snap.stats.protected_scenes_added > 0
                || snap.stats.protected_scenes_removed > 0
                || snap.preflight_audit.findings.iter().any(|f| {
                    f.code == "PROTECTED_SCENE_MUTATION" || f.code == "PROTECTED_SCENE_SET_REMOVAL"
                }))
        {
            policy_violations.push(format!(
                "seq {}: protected scene change disallowed",
                snap.sequence
            ));
        }
        if opts.disallow_locked_locale_change
            && (snap.stats.locked_locales_added > 0
                || snap.stats.locked_locales_removed > 0
                || snap.preflight_audit.findings.iter().any(|f| {
                    f.code == "LOCKED_LOCALE_MUTATION" || f.code == "LOCKED_LOCALE_SET_REMOVAL"
                }))
        {
            policy_violations.push(format!(
                "seq {}: locked locale change disallowed",
                snap.sequence
            ));
        }

        // Extra subtitle timing / CPS / lip-sync policy thresholds
        for (line_key, delta) in &snap.line_deltas {
            if let Some(after) = &delta.after {
                for (loc, track) in &after.tracks {
                    if let Some(limit_cps) = opts.max_cps_bps
                        && track.max_cps_bps > limit_cps
                    {
                        policy_violations.push(format!(
                            "seq {} {line_key}@{loc}: track max_cps_bps {} exceeds policy limit {limit_cps}",
                            snap.sequence, track.max_cps_bps
                        ));
                    }
                    if let Some(limit_lines) = opts.max_lines
                        && track.max_lines > limit_lines
                    {
                        policy_violations.push(format!(
                            "seq {} {line_key}@{loc}: track max_lines {} exceeds policy limit {limit_lines}",
                            snap.sequence, track.max_lines
                        ));
                    }
                    if let Some(req_gap) = opts.min_gap_ms
                        && track.min_gap_ms < req_gap
                    {
                        policy_violations.push(format!(
                            "seq {} {line_key}@{loc}: track min_gap_ms {} below policy floor {req_gap}",
                            snap.sequence, track.min_gap_ms
                        ));
                    }
                    if opts.require_lip_sync
                        && !track.subtitle_cues.is_empty()
                        && track.lip_sync_cues.is_empty()
                    {
                        policy_violations.push(format!(
                            "seq {} {line_key}@{loc}: missing lip_sync_cues while require_lip_sync=true",
                            snap.sequence
                        ));
                    }
                }
            }
        }
    }

    all_findings.sort();
    if opts.require_clean && !all_findings.is_empty() {
        policy_violations.push(format!(
            "require_clean failed: {} audit finding(s)",
            all_findings.len()
        ));
    }
    if opts.fail_on_warnings
        && worst_verdict.rank() >= I18nSubtitleTimingDeltaPreflightVerdict::Warning.rank()
    {
        policy_violations.push(format!(
            "fail_on_warnings failed: worst verdict is {}",
            worst_verdict.as_str()
        ));
    }
    if opts.fail_on_blocked && worst_verdict == I18nSubtitleTimingDeltaPreflightVerdict::Blocked {
        policy_violations.push(String::from("fail_on_blocked failed: verdict is Blocked"));
    }
    if let Some(limit) = opts.max_findings
        && all_findings.len() > limit
    {
        policy_violations.push(format!(
            "findings count {} exceeds --max-findings {limit}",
            all_findings.len()
        ));
    }

    let passed = policy_violations.is_empty();
    let exit_code = if passed {
        EXIT_OK
    } else {
        EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_AUDIT_VIOLATION
    };
    let report = I18nSubtitleTimingDeltaPatchStoreAuditReport {
        store_dir: normalize_display_path(&opts.store_dir),
        inspected_sequences,
        worst_verdict,
        findings: all_findings,
        policy_violations,
        passed,
    };
    let rendered = render_audit_report(&report, exit_code, opts.format);
    maybe_write_out(opts.out_path.as_deref(), &rendered, opts.format)?;
    if !passed {
        return Err(wrap_rendered_error(
            EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_AUDIT_VIOLATION,
            "AUDIT_POLICY_VIOLATION",
            rendered,
        ));
    }
    Ok((report, rendered))
}

/// 执行 `replay` 子命令（支持可选 `--baseline` 零副作用链式重放与审批门禁校验）。
pub fn replay_i18n_subtitle_timing_delta_patch_store_cli(
    opts: &I18nSubtitleTimingDeltaPatchStoreReplayOptions,
) -> Result<(I18nSubtitleTimingDeltaPatchStoreReplayReport, String), HubError> {
    if !opts.store_dir.is_dir() {
        return Err(make_hub_error(
            EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            "STORE_DIR_NOT_FOUND",
            &format!(
                "store directory `{}` does not exist",
                opts.store_dir.display()
            ),
            opts.format,
        ));
    }

    let hist_files = scan_history_files(&opts.store_dir).map_err(|e| {
        make_hub_error(
            EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            "SCAN_HISTORY_FAILED",
            &e,
            opts.format,
        )
    })?;
    let mut snaps = Vec::new();
    for (seq, path) in hist_files {
        if let Some(limit) = opts.to_seq
            && seq > limit
        {
            break;
        }
        let snap = load_and_validate_snapshot_file(&path)
            .snapshot
            .map_err(|err| {
                make_hub_error(
                    EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_VERIFY_FAILED,
                    "HISTORY_CORRUPT",
                    &format!("history seq {seq} invalid: {err}"),
                    opts.format,
                )
            })?;
        snaps.push(snap);
    }

    let chain_issues = verify_audit_chain(&snaps);
    if !chain_issues.is_empty() {
        let report = I18nSubtitleTimingDeltaPatchStoreReplayReport {
            store_dir: normalize_display_path(&opts.store_dir),
            replayed_sequences: snaps.iter().map(|s| s.sequence).collect(),
            baseline_applied: false,
            final_revision: None,
            final_baseline_blake3_hex: None,
            final_audit_hash: snaps.last().map(|s| s.audit_hash.clone()),
            issues: chain_issues,
            passed: false,
        };
        let rendered = render_replay_report(
            &report,
            EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_VERIFY_FAILED,
            opts.format,
        );
        maybe_write_out(opts.out_path.as_deref(), &rendered, opts.format)?;
        return Err(wrap_rendered_error(
            EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_VERIFY_FAILED,
            "REPLAY_CHAIN_BROKEN",
            rendered,
        ));
    }

    let mut current_baseline = if let Some(bp) = &opts.baseline_path {
        let raw = fs::read_to_string(bp).map_err(|err| {
            make_hub_error(
                EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                "BASELINE_READ_FAILED",
                &format!("failed to read baseline `{}`: {err}", bp.display()),
                opts.format,
            )
        })?;
        Some(
            parse_i18n_subtitle_timing_baseline_auto_str(&raw).map_err(|err| {
                make_hub_error(
                    EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                    "BASELINE_PARSE_FAILED",
                    &err,
                    opts.format,
                )
            })?,
        )
    } else {
        None
    };

    let mut replayed_sequences = Vec::new();
    for snap in &snaps {
        if let Some(base) = current_baseline.as_ref() {
            match snap.apply_to_baseline(base, &opts.approval) {
                Ok(next) => {
                    current_baseline = Some(next);
                }
                Err(err) => {
                    let (exit_code, code) = match &err {
                        I18nSubtitleTimingApplyError::ApprovalRejected { .. } => (
                            EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_AUDIT_VIOLATION,
                            "REPLAY_APPROVAL_REJECTED",
                        ),
                        I18nSubtitleTimingApplyError::IntegrityOrBaselineMismatch(_) => (
                            EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_VERIFY_FAILED,
                            "REPLAY_BASELINE_MISMATCH",
                        ),
                    };
                    let report = I18nSubtitleTimingDeltaPatchStoreReplayReport {
                        store_dir: normalize_display_path(&opts.store_dir),
                        replayed_sequences,
                        baseline_applied: true,
                        final_revision: Some(base.revision),
                        final_baseline_blake3_hex: base.compute_digest_hex().ok(),
                        final_audit_hash: Some(snap.audit_hash.clone()),
                        issues: vec![format!("seq {}: {err}", snap.sequence)],
                        passed: false,
                    };
                    let rendered = render_replay_report(&report, exit_code, opts.format);
                    maybe_write_out(opts.out_path.as_deref(), &rendered, opts.format)?;
                    return Err(wrap_rendered_error(exit_code, code, rendered));
                }
            }
        } else if let Err(err) = snap.check_protected_approval(&opts.approval) {
            let report = I18nSubtitleTimingDeltaPatchStoreReplayReport {
                store_dir: normalize_display_path(&opts.store_dir),
                replayed_sequences,
                baseline_applied: false,
                final_revision: Some(snap.target_revision),
                final_baseline_blake3_hex: None,
                final_audit_hash: Some(snap.audit_hash.clone()),
                issues: vec![format!("seq {}: {err}", snap.sequence)],
                passed: false,
            };
            let rendered = render_replay_report(
                &report,
                EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_AUDIT_VIOLATION,
                opts.format,
            );
            maybe_write_out(opts.out_path.as_deref(), &rendered, opts.format)?;
            return Err(wrap_rendered_error(
                EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_AUDIT_VIOLATION,
                "REPLAY_APPROVAL_REJECTED",
                rendered,
            ));
        }
        replayed_sequences.push(snap.sequence);
    }

    let final_baseline_blake3_hex = match &current_baseline {
        Some(b) => Some(b.compute_digest_hex().map_err(|err| {
            make_hub_error(
                EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_VERIFY_FAILED,
                "FINAL_BASELINE_DIGEST_FAILED",
                &err,
                opts.format,
            )
        })?),
        None => None,
    };
    let final_revision = current_baseline
        .as_ref()
        .map(|b| b.revision)
        .or_else(|| snaps.last().map(|s| s.target_revision));
    let report = I18nSubtitleTimingDeltaPatchStoreReplayReport {
        store_dir: normalize_display_path(&opts.store_dir),
        replayed_sequences,
        baseline_applied: current_baseline.is_some(),
        final_revision,
        final_baseline_blake3_hex,
        final_audit_hash: snaps.last().map(|s| s.audit_hash.clone()),
        issues: Vec::new(),
        passed: true,
    };
    let rendered = render_replay_report(&report, EXIT_OK, opts.format);
    maybe_write_out(opts.out_path.as_deref(), &rendered, opts.format)?;
    Ok((report, rendered))
}

/// 执行 `rollback` 子命令（原子回滚活跃补丁到指定已校验历史序列号或补丁 ID）。
pub fn rollback_i18n_subtitle_timing_delta_patch_store_cli(
    opts: &I18nSubtitleTimingDeltaPatchStoreRollbackOptions,
) -> Result<(I18nSubtitleTimingDeltaPatchStoreRollbackReport, String), HubError> {
    if !opts.store_dir.is_dir() {
        return Err(make_hub_error(
            EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            "STORE_DIR_NOT_FOUND",
            &format!(
                "store directory `{}` does not exist",
                opts.store_dir.display()
            ),
            opts.format,
        ));
    }
    if opts.target_seq.is_none() && opts.target_patch_id.is_none() {
        return Err(make_hub_error(
            EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            "MISSING_ROLLBACK_TARGET",
            "rollback requires either --seq <n> or --patch-id <id>",
            opts.format,
        ));
    }

    let hist_files = scan_history_files(&opts.store_dir).map_err(|e| {
        make_hub_error(
            EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            "SCAN_HISTORY_FAILED",
            &e,
            opts.format,
        )
    })?;

    let mut target: Option<(PathBuf, I18nSubtitleTimingDeltaPatchSnapshot)> = None;
    for (seq, path) in hist_files {
        if let Some(want_seq) = opts.target_seq
            && seq != want_seq
        {
            continue;
        }
        let loaded = load_and_validate_snapshot_file(&path);
        match loaded.snapshot {
            Ok(snap) => {
                if let Some(want_id) = &opts.target_patch_id
                    && &snap.patch_id != want_id
                {
                    continue;
                }
                target = Some((path, snap));
                break;
            }
            Err(err) => {
                if opts.target_seq == Some(seq) {
                    return Err(make_hub_error(
                        EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_VERIFY_FAILED,
                        "ROLLBACK_TARGET_CORRUPT",
                        &format!("target history seq {seq} is corrupt: {err}"),
                        opts.format,
                    ));
                }
            }
        }
    }

    let Some((target_path, target_snap)) = target else {
        return Err(make_hub_error(
            EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            "ROLLBACK_TARGET_NOT_FOUND",
            "matching verified history snapshot not found for rollback",
            opts.format,
        ));
    };

    let active_path = opts
        .store_dir
        .join(I18N_SUBTITLE_TIMING_DELTA_PATCH_ACTIVE_FILE_NAME);
    let previous_sequence = if active_path.is_file() {
        load_and_validate_snapshot_file(&active_path)
            .snapshot
            .ok()
            .map(|s| s.sequence)
    } else {
        None
    };

    let mut applied = false;
    if !opts.dry_run {
        if active_path.is_file() {
            let bak_path = opts.store_dir.join(format!(
                "{I18N_SUBTITLE_TIMING_DELTA_PATCH_ACTIVE_FILE_NAME}{I18N_SUBTITLE_TIMING_DELTA_PATCH_BACKUP_SUFFIX}"
            ));
            let prev_raw = fs::read_to_string(&active_path).map_err(|err| {
                make_hub_error(
                    EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                    "ROLLBACK_BACKUP_FAILED",
                    &format!("failed to read active before rollback: {err}"),
                    opts.format,
                )
            })?;
            write_i18n_subtitle_timing_delta_patch_atomic_lf(&bak_path, &prev_raw).map_err(
                |err| {
                    make_hub_error(
                        EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                        "ROLLBACK_BACKUP_FAILED",
                        &err,
                        opts.format,
                    )
                },
            )?;
        }
        let target_raw = fs::read_to_string(&target_path).map_err(|err| {
            make_hub_error(
                EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                "ROLLBACK_READ_FAILED",
                &format!("failed to read target history snapshot: {err}"),
                opts.format,
            )
        })?;
        write_i18n_subtitle_timing_delta_patch_atomic_lf(&active_path, &target_raw).map_err(
            |err| {
                make_hub_error(
                    EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                    "ROLLBACK_WRITE_FAILED",
                    &err,
                    opts.format,
                )
            },
        )?;
        applied = true;
    }

    let report = I18nSubtitleTimingDeltaPatchStoreRollbackReport {
        store_dir: normalize_display_path(&opts.store_dir),
        dry_run: opts.dry_run,
        applied,
        previous_sequence,
        target_sequence: target_snap.sequence,
        target_patch_id: target_snap.patch_id,
        target_audit_hash: target_snap.audit_hash,
    };
    let rendered = render_rollback_report(&report, opts.format);
    maybe_write_out(opts.out_path.as_deref(), &rendered, opts.format)?;
    Ok((report, rendered))
}

/// 执行 `quarantine` 子命令（隔离损坏文件、从 `.bak` 或历史恢复活跃快照、清理 `.tmp` 与裁剪历史/隔离区）。
pub fn quarantine_i18n_subtitle_timing_delta_patch_store_cli(
    opts: &I18nSubtitleTimingDeltaPatchStoreQuarantineOptions,
) -> Result<(I18nSubtitleTimingDeltaPatchStoreQuarantineReport, String), HubError> {
    if !opts.store_dir.is_dir() {
        return Err(make_hub_error(
            EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            "STORE_DIR_NOT_FOUND",
            &format!(
                "store directory `{}` does not exist",
                opts.store_dir.display()
            ),
            opts.format,
        ));
    }
    if let Some(mh) = opts.max_history
        && mh > I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_HISTORY_LIMIT
    {
        return Err(make_hub_error(
            EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            "MAX_HISTORY_EXCEEDED",
            &format!(
                "--max-history {mh} exceeds limit {I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_HISTORY_LIMIT}"
            ),
            opts.format,
        ));
    }
    if let Some(mq) = opts.max_quarantine
        && mq > I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_QUARANTINE_LIMIT
    {
        return Err(make_hub_error(
            EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            "MAX_QUARANTINE_EXCEEDED",
            &format!(
                "--max-quarantine {mq} exceeds limit {I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_QUARANTINE_LIMIT}"
            ),
            opts.format,
        ));
    }

    let quarantine_dir = opts
        .store_dir
        .join(I18N_SUBTITLE_TIMING_DELTA_PATCH_QUARANTINE_DIR_NAME);
    if !opts.dry_run {
        fs::create_dir_all(&quarantine_dir).map_err(|err| {
            make_hub_error(
                EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                "QUARANTINE_DIR_CREATE_FAILED",
                &format!("failed to create quarantine dir: {err}"),
                opts.format,
            )
        })?;
    }

    let mut quarantined_files = Vec::new();
    let mut recovered_active_from = None;
    let mut cleaned_tmp_files = Vec::new();
    let mut pruned_history_files = Vec::new();
    let mut pruned_quarantine_files = Vec::new();

    let mut quarantine_one = |src: &Path, tag: &str| -> Result<(), HubError> {
        let base_name = src.file_name().and_then(|n| n.to_str()).unwrap_or("file");
        let dst = quarantine_dir.join(format!(
            "{tag}_{base_name}{I18N_SUBTITLE_TIMING_DELTA_PATCH_QUARANTINE_SUFFIX}"
        ));
        quarantined_files.push(normalize_display_path(&dst));
        if !opts.dry_run {
            fs::rename(src, &dst).map_err(|err| {
                make_hub_error(
                    EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                    "QUARANTINE_MOVE_FAILED",
                    &format!("failed to move corrupt file `{}`: {err}", src.display()),
                    opts.format,
                )
            })?;
        }
        Ok(())
    };

    if opts.recover {
        let active_path = opts
            .store_dir
            .join(I18N_SUBTITLE_TIMING_DELTA_PATCH_ACTIVE_FILE_NAME);
        let active_corrupt = active_path.is_file()
            && load_and_validate_snapshot_file(&active_path)
                .snapshot
                .is_err();
        let active_missing = !active_path.exists();
        if active_corrupt {
            quarantine_one(&active_path, "active")?;
        }

        let hist_files = scan_history_files(&opts.store_dir).map_err(|e| {
            make_hub_error(
                EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                "SCAN_HISTORY_FAILED",
                &e,
                opts.format,
            )
        })?;
        let mut latest_valid_hist: Option<PathBuf> = None;
        for (seq, path) in hist_files {
            match load_and_validate_snapshot_file(&path).snapshot {
                Ok(s) if s.sequence == seq => {
                    latest_valid_hist = Some(path);
                }
                _ => {
                    quarantine_one(&path, &format!("hist_{seq:020}"))?;
                }
            }
        }

        if active_corrupt || active_missing {
            let bak_path = opts.store_dir.join(format!(
                "{I18N_SUBTITLE_TIMING_DELTA_PATCH_ACTIVE_FILE_NAME}{I18N_SUBTITLE_TIMING_DELTA_PATCH_BACKUP_SUFFIX}"
            ));
            let recovery_src = if bak_path.is_file()
                && load_and_validate_snapshot_file(&bak_path).snapshot.is_ok()
            {
                Some(bak_path)
            } else {
                latest_valid_hist
            };
            if let Some(src) = recovery_src {
                recovered_active_from = Some(normalize_display_path(&src));
                if !opts.dry_run {
                    let raw = fs::read_to_string(&src).map_err(|err| {
                        make_hub_error(
                            EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                            "RECOVER_READ_FAILED",
                            &format!("failed to read recovery source: {err}"),
                            opts.format,
                        )
                    })?;
                    write_i18n_subtitle_timing_delta_patch_atomic_lf(&active_path, &raw).map_err(
                        |err| {
                            make_hub_error(
                                EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                                "RECOVER_WRITE_FAILED",
                                &err,
                                opts.format,
                            )
                        },
                    )?;
                }
            }
        }
    }

    if opts.clean_tmp {
        let temps = collect_temp_files(&opts.store_dir).map_err(|e| {
            make_hub_error(
                EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                "SCAN_TMP_FAILED",
                &e,
                opts.format,
            )
        })?;
        for t in temps {
            cleaned_tmp_files.push(normalize_display_path(&t));
            if !opts.dry_run {
                fs::remove_file(&t).map_err(|err| {
                    make_hub_error(
                        EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                        "TMP_REMOVE_FAILED",
                        &format!("failed to remove tmp `{}`: {err}", t.display()),
                        opts.format,
                    )
                })?;
            }
        }
    }

    if let Some(max_h) = opts.max_history {
        let hist_files = scan_history_files(&opts.store_dir).map_err(|e| {
            make_hub_error(
                EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                "SCAN_HISTORY_FAILED",
                &e,
                opts.format,
            )
        })?;
        if hist_files.len() > max_h {
            let to_remove = hist_files.len() - max_h;
            for (_, path) in hist_files.into_iter().take(to_remove) {
                pruned_history_files.push(normalize_display_path(&path));
                if !opts.dry_run {
                    fs::remove_file(&path).map_err(|err| {
                        make_hub_error(
                            EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                            "HISTORY_PRUNE_FAILED",
                            &format!("failed to prune `{}`: {err}", path.display()),
                            opts.format,
                        )
                    })?;
                }
            }
        }
    }

    if let Some(max_q) = opts.max_quarantine {
        let q_files: Vec<PathBuf> = list_sorted_dir_entries(&quarantine_dir)
            .map_err(|e| {
                make_hub_error(
                    EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                    "SCAN_QUARANTINE_FAILED",
                    &e,
                    opts.format,
                )
            })?
            .into_iter()
            .filter(|p| p.is_file())
            .collect();
        if q_files.len() > max_q {
            let to_remove = q_files.len() - max_q;
            for path in q_files.into_iter().take(to_remove) {
                pruned_quarantine_files.push(normalize_display_path(&path));
                if !opts.dry_run {
                    fs::remove_file(&path).map_err(|err| {
                        make_hub_error(
                            EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                            "QUARANTINE_PRUNE_FAILED",
                            &format!("failed to prune `{}`: {err}", path.display()),
                            opts.format,
                        )
                    })?;
                }
            }
        }
    }

    let report = I18nSubtitleTimingDeltaPatchStoreQuarantineReport {
        store_dir: normalize_display_path(&opts.store_dir),
        dry_run: opts.dry_run,
        quarantined_files,
        recovered_active_from,
        cleaned_tmp_files,
        pruned_history_files,
        pruned_quarantine_files,
    };
    let rendered = render_quarantine_report(&report, opts.format);
    maybe_write_out(opts.out_path.as_deref(), &rendered, opts.format)?;
    Ok((report, rendered))
}

// ============================================================================
// Report Rendering (Text / JSON / RON)
// ============================================================================

fn json_escape(s: &str) -> String {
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
    let parts: Vec<String> = items.iter().map(|s| json_escape(s)).collect();
    format!("[{}]", parts.join(", "))
}

fn json_u64_array(items: &[u64]) -> String {
    if items.is_empty() {
        return String::from("[]");
    }
    let parts: Vec<String> = items.iter().map(u64::to_string).collect();
    format!("[{}]", parts.join(", "))
}

fn render_inspect_report(
    r: &I18nSubtitleTimingDeltaPatchStoreInspectReport,
    fmt: I18nSubtitleTimingDeltaPatchStoreOutputFormat,
) -> String {
    match fmt {
        I18nSubtitleTimingDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(
                out,
                "i18n-subtitle-timing-delta-patch-store inspect: status=ok active={} backup={} history={} corrupt_history={} quarantine={} tmp={} chain_valid={}",
                r.active_status.as_str(),
                r.backup_status.as_str(),
                r.history_sequences.len(),
                r.corrupt_history_files.len(),
                r.quarantine_files.len(),
                r.temp_files.len(),
                r.audit_chain_valid
            );
            if let Some(sum) = &r.active_summary {
                let _ = writeln!(
                    out,
                    "  active_patch: id={} seq={} workspace={} rev={}->{} changes={} verdict={} audit_hash={}",
                    sum.patch_id,
                    sum.sequence,
                    sum.workspace_id,
                    sum.base_revision,
                    sum.target_revision,
                    sum.total_changes,
                    sum.verdict.as_str(),
                    sum.audit_hash
                );
            }
            for issue in &r.audit_chain_issues {
                let _ = writeln!(out, "  chain_issue: {issue}");
            }
            out.trim_end().to_owned()
        }
        I18nSubtitleTimingDeltaPatchStoreOutputFormat::Json => {
            let active_summary_json = match &r.active_summary {
                Some(sum) => format!(
                    "{{\"audit_hash\": {}, \"base_revision\": {}, \"content_blake3_hex\": {}, \"patch_id\": {}, \"sequence\": {}, \"target_revision\": {}, \"total_changes\": {}, \"verdict\": {}, \"workspace_id\": {}}}",
                    json_escape(&sum.audit_hash),
                    sum.base_revision,
                    json_escape(&sum.content_blake3_hex),
                    json_escape(&sum.patch_id),
                    sum.sequence,
                    sum.target_revision,
                    sum.total_changes,
                    json_escape(sum.verdict.as_str()),
                    json_escape(&sum.workspace_id)
                ),
                None => String::from("null"),
            };
            format!(
                "{{\n  \"action\": \"inspect\",\n  \"active_status\": {},\n  \"active_summary\": {active_summary_json},\n  \"audit_chain_issues\": {},\n  \"audit_chain_valid\": {},\n  \"backup_status\": {},\n  \"command\": \"i18n-subtitle-timing-delta-patch-store\",\n  \"corrupt_history_files\": {},\n  \"history_sequences\": {},\n  \"quarantine_files\": {},\n  \"schema_version\": {I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},\n  \"status\": \"ok\",\n  \"store_dir\": {},\n  \"temp_files\": {}\n}}",
                json_escape(r.active_status.as_str()),
                json_string_array(&r.audit_chain_issues),
                r.audit_chain_valid,
                json_escape(r.backup_status.as_str()),
                json_string_array(&r.corrupt_history_files),
                json_u64_array(&r.history_sequences),
                json_string_array(&r.quarantine_files),
                json_escape(&r.store_dir),
                json_string_array(&r.temp_files)
            )
        }
        I18nSubtitleTimingDeltaPatchStoreOutputFormat::Ron => {
            let seqs: Vec<String> = r.history_sequences.iter().map(u64::to_string).collect();
            format!(
                "(\n    action: \"inspect\",\n    active_status: {},\n    audit_chain_valid: {},\n    backup_status: {},\n    command: \"i18n-subtitle-timing-delta-patch-store\",\n    history_sequences: [{}],\n    schema_version: {I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},\n    status: \"ok\",\n    store_dir: {},\n)",
                ron_escape_str(r.active_status.as_str()),
                r.audit_chain_valid,
                ron_escape_str(r.backup_status.as_str()),
                seqs.join(", "),
                ron_escape_str(&r.store_dir)
            )
        }
    }
}

fn render_verify_report(
    r: &I18nSubtitleTimingDeltaPatchStoreVerifyReport,
    exit_code: u8,
    fmt: I18nSubtitleTimingDeltaPatchStoreOutputFormat,
) -> String {
    let status = if r.passed { "ok" } else { "failed" };
    match fmt {
        I18nSubtitleTimingDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(
                out,
                "i18n-subtitle-timing-delta-patch-store verify: status={status} strict={} checked={} issues={}",
                r.strict,
                r.checked_files.len(),
                r.issues.len()
            );
            for issue in &r.issues {
                let _ = writeln!(out, "  issue: {issue}");
            }
            out.trim_end().to_owned()
        }
        I18nSubtitleTimingDeltaPatchStoreOutputFormat::Json => {
            let files_json: Vec<String> = r
                .checked_files
                .iter()
                .map(|f| {
                    let seq_j = f
                        .sequence
                        .map_or_else(|| String::from("null"), |s| s.to_string());
                    let pid_j = f
                        .patch_id
                        .as_deref()
                        .map_or_else(|| String::from("null"), json_escape);
                    let ah_j = f
                        .audit_hash
                        .as_deref()
                        .map_or_else(|| String::from("null"), json_escape);
                    let err_j = f
                        .error
                        .as_deref()
                        .map_or_else(|| String::from("null"), json_escape);
                    format!(
                        "{{\"audit_hash\": {ah_j}, \"error\": {err_j}, \"patch_id\": {pid_j}, \"path\": {}, \"role\": {}, \"sequence\": {seq_j}, \"status\": {}}}",
                        json_escape(&f.path),
                        json_escape(&f.role),
                        json_escape(f.status.as_str())
                    )
                })
                .collect();
            format!(
                "{{\n  \"action\": \"verify\",\n  \"checked_files\": [{}],\n  \"command\": \"i18n-subtitle-timing-delta-patch-store\",\n  \"exit_code\": {exit_code},\n  \"issues\": {},\n  \"passed\": {},\n  \"schema_version\": {I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},\n  \"status\": \"{status}\",\n  \"store_dir\": {},\n  \"strict\": {}\n}}",
                files_json.join(", "),
                json_string_array(&r.issues),
                r.passed,
                json_escape(&r.store_dir),
                r.strict
            )
        }
        I18nSubtitleTimingDeltaPatchStoreOutputFormat::Ron => {
            let issues: Vec<String> = r.issues.iter().map(|s| ron_escape_str(s)).collect();
            format!(
                "(\n    action: \"verify\",\n    checked_count: {},\n    command: \"i18n-subtitle-timing-delta-patch-store\",\n    exit_code: {exit_code},\n    issues: [{}],\n    passed: {},\n    schema_version: {I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},\n    status: \"{status}\",\n    store_dir: {},\n    strict: {},\n)",
                r.checked_files.len(),
                issues.join(", "),
                r.passed,
                ron_escape_str(&r.store_dir),
                r.strict
            )
        }
    }
}

fn render_diff_report(
    r: &I18nSubtitleTimingDeltaPatchStoreDiffReport,
    exit_code: u8,
    fmt: I18nSubtitleTimingDeltaPatchStoreOutputFormat,
) -> String {
    let status = if r.passed { "ok" } else { "failed" };
    match fmt {
        I18nSubtitleTimingDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(
                out,
                "i18n-subtitle-timing-delta-patch-store diff: status={status} from={}({}) to={}({}) entries={} violations={} diff_blake3={}",
                r.from_sequence,
                r.from_patch_id,
                r.to_sequence,
                r.to_patch_id,
                r.entries.len(),
                r.gate_violations.len(),
                r.diff_blake3_hex
            );
            for e in &r.entries {
                let _ = writeln!(
                    out,
                    "  diff: kind={} target={} before={} after={}",
                    e.kind.as_str(),
                    e.target,
                    e.before,
                    e.after
                );
            }
            for v in &r.gate_violations {
                let _ = writeln!(out, "  violation: {v}");
            }
            out.trim_end().to_owned()
        }
        I18nSubtitleTimingDeltaPatchStoreOutputFormat::Json => {
            let entries_json: Vec<String> = r
                .entries
                .iter()
                .map(|e| {
                    format!(
                        "{{\"after\": {}, \"before\": {}, \"kind\": {}, \"target\": {}}}",
                        json_escape(&e.after),
                        json_escape(&e.before),
                        json_escape(e.kind.as_str()),
                        json_escape(&e.target)
                    )
                })
                .collect();
            format!(
                "{{\n  \"action\": \"diff\",\n  \"command\": \"i18n-subtitle-timing-delta-patch-store\",\n  \"diff_blake3_hex\": {},\n  \"entries\": [{}],\n  \"exit_code\": {exit_code},\n  \"from_patch_id\": {},\n  \"from_sequence\": {},\n  \"gate_violations\": {},\n  \"passed\": {},\n  \"schema_version\": {I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},\n  \"status\": \"{status}\",\n  \"store_dir\": {},\n  \"to_patch_id\": {},\n  \"to_sequence\": {}\n}}",
                json_escape(&r.diff_blake3_hex),
                entries_json.join(", "),
                json_escape(&r.from_patch_id),
                r.from_sequence,
                json_string_array(&r.gate_violations),
                r.passed,
                json_escape(&r.store_dir),
                json_escape(&r.to_patch_id),
                r.to_sequence
            )
        }
        I18nSubtitleTimingDeltaPatchStoreOutputFormat::Ron => {
            let gv: Vec<String> = r
                .gate_violations
                .iter()
                .map(|s| ron_escape_str(s))
                .collect();
            format!(
                "(\n    action: \"diff\",\n    command: \"i18n-subtitle-timing-delta-patch-store\",\n    diff_blake3_hex: {},\n    entry_count: {},\n    exit_code: {exit_code},\n    from_sequence: {},\n    gate_violations: [{}],\n    passed: {},\n    schema_version: {I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},\n    status: \"{status}\",\n    store_dir: {},\n    to_sequence: {},\n)",
                ron_escape_str(&r.diff_blake3_hex),
                r.entries.len(),
                r.from_sequence,
                gv.join(", "),
                r.passed,
                ron_escape_str(&r.store_dir),
                r.to_sequence
            )
        }
    }
}

fn render_audit_report(
    r: &I18nSubtitleTimingDeltaPatchStoreAuditReport,
    exit_code: u8,
    fmt: I18nSubtitleTimingDeltaPatchStoreOutputFormat,
) -> String {
    let status = if r.passed { "ok" } else { "failed" };
    match fmt {
        I18nSubtitleTimingDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(
                out,
                "i18n-subtitle-timing-delta-patch-store audit: status={status} inspected={} verdict={} findings={} violations={}",
                r.inspected_sequences.len(),
                r.worst_verdict.as_str(),
                r.findings.len(),
                r.policy_violations.len()
            );
            for f in &r.findings {
                let _ = writeln!(
                    out,
                    "  finding: [{}] {} target={} msg={}",
                    f.severity.as_str(),
                    f.code,
                    f.target,
                    f.message
                );
            }
            for v in &r.policy_violations {
                let _ = writeln!(out, "  violation: {v}");
            }
            out.trim_end().to_owned()
        }
        I18nSubtitleTimingDeltaPatchStoreOutputFormat::Json => {
            let findings_json: Vec<String> = r
                .findings
                .iter()
                .map(|f| {
                    format!(
                        "{{\"code\": {}, \"message\": {}, \"severity\": {}, \"target\": {}}}",
                        json_escape(&f.code),
                        json_escape(&f.message),
                        json_escape(f.severity.as_str()),
                        json_escape(&f.target)
                    )
                })
                .collect();
            format!(
                "{{\n  \"action\": \"audit\",\n  \"command\": \"i18n-subtitle-timing-delta-patch-store\",\n  \"exit_code\": {exit_code},\n  \"findings\": [{}],\n  \"inspected_sequences\": {},\n  \"passed\": {},\n  \"policy_violations\": {},\n  \"schema_version\": {I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},\n  \"status\": \"{status}\",\n  \"store_dir\": {},\n  \"worst_verdict\": {}\n}}",
                findings_json.join(", "),
                json_u64_array(&r.inspected_sequences),
                r.passed,
                json_string_array(&r.policy_violations),
                json_escape(&r.store_dir),
                json_escape(r.worst_verdict.as_str())
            )
        }
        I18nSubtitleTimingDeltaPatchStoreOutputFormat::Ron => {
            let pv: Vec<String> = r
                .policy_violations
                .iter()
                .map(|s| ron_escape_str(s))
                .collect();
            format!(
                "(\n    action: \"audit\",\n    command: \"i18n-subtitle-timing-delta-patch-store\",\n    exit_code: {exit_code},\n    finding_count: {},\n    passed: {},\n    policy_violations: [{}],\n    schema_version: {I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},\n    status: \"{status}\",\n    store_dir: {},\n    worst_verdict: {},\n)",
                r.findings.len(),
                r.passed,
                pv.join(", "),
                ron_escape_str(&r.store_dir),
                ron_escape_str(r.worst_verdict.as_str())
            )
        }
    }
}

fn render_replay_report(
    r: &I18nSubtitleTimingDeltaPatchStoreReplayReport,
    exit_code: u8,
    fmt: I18nSubtitleTimingDeltaPatchStoreOutputFormat,
) -> String {
    let status = if r.passed { "ok" } else { "failed" };
    match fmt {
        I18nSubtitleTimingDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(
                out,
                "i18n-subtitle-timing-delta-patch-store replay: status={status} replayed={} baseline_applied={} final_rev={} final_audit_hash={}",
                r.replayed_sequences.len(),
                r.baseline_applied,
                r.final_revision
                    .map_or_else(|| String::from("-"), |v| v.to_string()),
                r.final_audit_hash.as_deref().unwrap_or("-")
            );
            for issue in &r.issues {
                let _ = writeln!(out, "  issue: {issue}");
            }
            out.trim_end().to_owned()
        }
        I18nSubtitleTimingDeltaPatchStoreOutputFormat::Json => {
            let rev_json = r
                .final_revision
                .map_or_else(|| String::from("null"), |v| v.to_string());
            let bd_json = r
                .final_baseline_blake3_hex
                .as_deref()
                .map_or_else(|| String::from("null"), json_escape);
            let ah_json = r
                .final_audit_hash
                .as_deref()
                .map_or_else(|| String::from("null"), json_escape);
            format!(
                "{{\n  \"action\": \"replay\",\n  \"baseline_applied\": {},\n  \"command\": \"i18n-subtitle-timing-delta-patch-store\",\n  \"exit_code\": {exit_code},\n  \"final_audit_hash\": {ah_json},\n  \"final_baseline_blake3_hex\": {bd_json},\n  \"final_revision\": {rev_json},\n  \"issues\": {},\n  \"passed\": {},\n  \"replayed_sequences\": {},\n  \"schema_version\": {I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},\n  \"status\": \"{status}\",\n  \"store_dir\": {}\n}}",
                r.baseline_applied,
                json_string_array(&r.issues),
                r.passed,
                json_u64_array(&r.replayed_sequences),
                json_escape(&r.store_dir)
            )
        }
        I18nSubtitleTimingDeltaPatchStoreOutputFormat::Ron => {
            let seqs: Vec<String> = r.replayed_sequences.iter().map(u64::to_string).collect();
            let issues: Vec<String> = r.issues.iter().map(|s| ron_escape_str(s)).collect();
            format!(
                "(\n    action: \"replay\",\n    baseline_applied: {},\n    command: \"i18n-subtitle-timing-delta-patch-store\",\n    exit_code: {exit_code},\n    issues: [{}],\n    passed: {},\n    replayed_sequences: [{}],\n    schema_version: {I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},\n    status: \"{status}\",\n    store_dir: {},\n)",
                r.baseline_applied,
                issues.join(", "),
                r.passed,
                seqs.join(", "),
                ron_escape_str(&r.store_dir)
            )
        }
    }
}

fn render_rollback_report(
    r: &I18nSubtitleTimingDeltaPatchStoreRollbackReport,
    fmt: I18nSubtitleTimingDeltaPatchStoreOutputFormat,
) -> String {
    match fmt {
        I18nSubtitleTimingDeltaPatchStoreOutputFormat::Text => format!(
            "i18n-subtitle-timing-delta-patch-store rollback: status=ok dry_run={} applied={} prev_seq={} target_seq={} patch_id={} audit_hash={}",
            r.dry_run,
            r.applied,
            r.previous_sequence
                .map_or_else(|| String::from("-"), |s| s.to_string()),
            r.target_sequence,
            r.target_patch_id,
            r.target_audit_hash
        ),
        I18nSubtitleTimingDeltaPatchStoreOutputFormat::Json => {
            let prev = r
                .previous_sequence
                .map_or_else(|| String::from("null"), |s| s.to_string());
            format!(
                "{{\n  \"action\": \"rollback\",\n  \"applied\": {},\n  \"command\": \"i18n-subtitle-timing-delta-patch-store\",\n  \"dry_run\": {},\n  \"previous_sequence\": {prev},\n  \"schema_version\": {I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},\n  \"status\": \"ok\",\n  \"store_dir\": {},\n  \"target_audit_hash\": {},\n  \"target_patch_id\": {},\n  \"target_sequence\": {}\n}}",
                r.applied,
                r.dry_run,
                json_escape(&r.store_dir),
                json_escape(&r.target_audit_hash),
                json_escape(&r.target_patch_id),
                r.target_sequence
            )
        }
        I18nSubtitleTimingDeltaPatchStoreOutputFormat::Ron => format!(
            "(\n    action: \"rollback\",\n    applied: {},\n    command: \"i18n-subtitle-timing-delta-patch-store\",\n    dry_run: {},\n    schema_version: {I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},\n    status: \"ok\",\n    store_dir: {},\n    target_audit_hash: {},\n    target_patch_id: {},\n    target_sequence: {},\n)",
            r.applied,
            r.dry_run,
            ron_escape_str(&r.store_dir),
            ron_escape_str(&r.target_audit_hash),
            ron_escape_str(&r.target_patch_id),
            r.target_sequence
        ),
    }
}

fn render_quarantine_report(
    r: &I18nSubtitleTimingDeltaPatchStoreQuarantineReport,
    fmt: I18nSubtitleTimingDeltaPatchStoreOutputFormat,
) -> String {
    match fmt {
        I18nSubtitleTimingDeltaPatchStoreOutputFormat::Text => format!(
            "i18n-subtitle-timing-delta-patch-store quarantine: status=ok dry_run={} quarantined={} recovered_from={} cleaned_tmp={} pruned_history={} pruned_quarantine={}",
            r.dry_run,
            r.quarantined_files.len(),
            r.recovered_active_from.as_deref().unwrap_or("-"),
            r.cleaned_tmp_files.len(),
            r.pruned_history_files.len(),
            r.pruned_quarantine_files.len()
        ),
        I18nSubtitleTimingDeltaPatchStoreOutputFormat::Json => {
            let rec = r
                .recovered_active_from
                .as_deref()
                .map_or_else(|| String::from("null"), json_escape);
            format!(
                "{{\n  \"action\": \"quarantine\",\n  \"cleaned_tmp_files\": {},\n  \"command\": \"i18n-subtitle-timing-delta-patch-store\",\n  \"dry_run\": {},\n  \"pruned_history_files\": {},\n  \"pruned_quarantine_files\": {},\n  \"quarantined_files\": {},\n  \"recovered_active_from\": {rec},\n  \"schema_version\": {I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},\n  \"status\": \"ok\",\n  \"store_dir\": {}\n}}",
                json_string_array(&r.cleaned_tmp_files),
                r.dry_run,
                json_string_array(&r.pruned_history_files),
                json_string_array(&r.pruned_quarantine_files),
                json_string_array(&r.quarantined_files),
                json_escape(&r.store_dir)
            )
        }
        I18nSubtitleTimingDeltaPatchStoreOutputFormat::Ron => {
            let qf: Vec<String> = r
                .quarantined_files
                .iter()
                .map(|s| ron_escape_str(s))
                .collect();
            let ct: Vec<String> = r
                .cleaned_tmp_files
                .iter()
                .map(|s| ron_escape_str(s))
                .collect();
            let ph: Vec<String> = r
                .pruned_history_files
                .iter()
                .map(|s| ron_escape_str(s))
                .collect();
            let pq: Vec<String> = r
                .pruned_quarantine_files
                .iter()
                .map(|s| ron_escape_str(s))
                .collect();
            format!(
                "(\n    action: \"quarantine\",\n    cleaned_tmp_files: [{}],\n    command: \"i18n-subtitle-timing-delta-patch-store\",\n    dry_run: {},\n    pruned_history_files: [{}],\n    pruned_quarantine_files: [{}],\n    quarantined_files: [{}],\n    schema_version: {I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},\n    status: \"ok\",\n    store_dir: {},\n)",
                ct.join(", "),
                r.dry_run,
                ph.join(", "),
                pq.join(", "),
                qf.join(", "),
                ron_escape_str(&r.store_dir)
            )
        }
    }
}

// ============================================================================
// CLI Usage & Argument Dispatcher
// ============================================================================

/// 返回 `i18n-subtitle-timing-delta-patch-store` 子命令帮助文本。
#[must_use]
pub fn i18n_subtitle_timing_delta_patch_store_usage_text() -> &'static str {
    "Usage:
  unbound-engine-hub i18n-subtitle-timing-delta-patch-store <action> [store_dir] [options]

Actions:
  inspect      Inspect store layout, active/backup/history/quarantine status & audit chain
  verify       Verify schema, unknown fields, timing/CPS/lip-sync invariants, BLAKE3 & audit chain (--strict, --seq <n>)
  diff         Compare two history snapshots (--from <n> --to <n> + policy gate flags)
  audit        Run preflight, protected scene/locked locale, subtitle CPS/line/gap & lip-sync policy audit
  replay       Dry-run replay patch history chain with optional --baseline <path> & approval flags
  rollback     Atomically roll back active snapshot to verified history (--seq <n> | --patch-id <id>, --dry-run)
  quarantine   Isolate corrupted files, recover active from .bak/history, clean .tmp & prune bounded history/quarantine

Common Options:
  --store <dir>            Target store directory (alternative to positional <store_dir>)
  --format <text|json|ron> Output format (default: text)
  --json                   Shorthand for --format json
  --ron                    Shorthand for --format ron
  --out <path>             Atomically write LF output report to <path>
  -h, --help               Show this help text"
}

fn detect_requested_format(args: &[String]) -> I18nSubtitleTimingDeltaPatchStoreOutputFormat {
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => return I18nSubtitleTimingDeltaPatchStoreOutputFormat::Json,
            "--ron" => return I18nSubtitleTimingDeltaPatchStoreOutputFormat::Ron,
            "--format" => {
                if let Some(val) = args.get(i + 1)
                    && let Ok(fmt) = I18nSubtitleTimingDeltaPatchStoreOutputFormat::parse(val)
                {
                    return fmt;
                }
                i += 1;
            }
            _ => {}
        }
        i += 1;
    }
    I18nSubtitleTimingDeltaPatchStoreOutputFormat::Text
}

fn next_arg_value<'a>(
    args: &'a [String],
    idx: &mut usize,
    flag: &str,
    fmt: I18nSubtitleTimingDeltaPatchStoreOutputFormat,
) -> Result<&'a str, HubError> {
    *idx += 1;
    args.get(*idx).map(String::as_str).ok_or_else(|| {
        make_hub_error(
            EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            "MISSING_FLAG_VALUE",
            &format!("flag `{flag}` requires a value"),
            fmt,
        )
    })
}

fn parse_u64_flag(
    raw: &str,
    flag: &str,
    fmt: I18nSubtitleTimingDeltaPatchStoreOutputFormat,
) -> Result<u64, HubError> {
    raw.parse::<u64>().map_err(|_| {
        make_hub_error(
            EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            "INVALID_INTEGER_ARG",
            &format!("flag `{flag}` expects an unsigned integer, got `{raw}`"),
            fmt,
        )
    })
}

fn parse_u32_flag(
    raw: &str,
    flag: &str,
    fmt: I18nSubtitleTimingDeltaPatchStoreOutputFormat,
) -> Result<u32, HubError> {
    raw.parse::<u32>().map_err(|_| {
        make_hub_error(
            EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            "INVALID_INTEGER_ARG",
            &format!("flag `{flag}` expects a u32 integer, got `{raw}`"),
            fmt,
        )
    })
}

fn parse_u8_flag(
    raw: &str,
    flag: &str,
    fmt: I18nSubtitleTimingDeltaPatchStoreOutputFormat,
) -> Result<u8, HubError> {
    raw.parse::<u8>().map_err(|_| {
        make_hub_error(
            EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            "INVALID_INTEGER_ARG",
            &format!("flag `{flag}` expects a u8 integer, got `{raw}`"),
            fmt,
        )
    })
}

fn parse_usize_flag(
    raw: &str,
    flag: &str,
    fmt: I18nSubtitleTimingDeltaPatchStoreOutputFormat,
) -> Result<usize, HubError> {
    raw.parse::<usize>().map_err(|_| {
        make_hub_error(
            EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            "INVALID_INTEGER_ARG",
            &format!("flag `{flag}` expects a non-negative integer, got `{raw}`"),
            fmt,
        )
    })
}

/// 分发并执行 `unbound-engine-hub i18n-subtitle-timing-delta-patch-store` 子命令。
pub fn run_i18n_subtitle_timing_delta_patch_store_subcommand(
    args: &[String],
) -> Result<String, HubError> {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        return Ok(i18n_subtitle_timing_delta_patch_store_usage_text().to_owned());
    }
    let action = args[0].as_str();
    let rest = &args[1..];
    if rest.iter().any(|a| matches!(a.as_str(), "-h" | "--help")) {
        return Ok(i18n_subtitle_timing_delta_patch_store_usage_text().to_owned());
    }

    let fmt_hint = detect_requested_format(rest);
    let mut store_dir: Option<PathBuf> = None;
    let mut format = I18nSubtitleTimingDeltaPatchStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;

    // Action-specific flags
    let mut strict = false;
    let mut seq: Option<u64> = None;
    let mut from_seq: Option<u64> = None;
    let mut to_seq: Option<u64> = None;
    let mut fail_on_change = false;
    let mut fail_on_removed = false;
    let mut fail_on_protected_change = false;
    let mut fail_on_locked_locale_change = false;
    let mut fail_on_default_locale_change = false;
    let mut fail_on_audit_regression = false;
    let mut fail_on_blocked = false;
    let mut all_history = false;
    let mut require_clean = false;
    let mut fail_on_warnings = false;
    let mut disallow_protected_scene_change = false;
    let mut disallow_locked_locale_change = false;
    let mut disallow_default_locale_change = false;
    let mut disallow_line_removal = false;
    let mut max_findings: Option<usize> = None;
    let mut max_cps_bps: Option<u32> = None;
    let mut max_lines: Option<u8> = None;
    let mut min_gap_ms: Option<u32> = None;
    let mut require_lip_sync = false;
    let mut baseline_path: Option<PathBuf> = None;
    let mut approval = I18nSubtitleTimingDeltaApprovalOptions::default();
    let mut target_patch_id: Option<String> = None;
    let mut dry_run = false;
    let mut recover = false;
    let mut clean_tmp = false;
    let mut max_history: Option<usize> = None;
    let mut max_quarantine: Option<usize> = None;

    let mut idx = 0usize;
    while idx < rest.len() {
        let arg = rest[idx].as_str();
        match arg {
            "--store" => {
                let v = next_arg_value(rest, &mut idx, "--store", fmt_hint)?;
                store_dir = Some(PathBuf::from(v));
            }
            "--format" => {
                let v = next_arg_value(rest, &mut idx, "--format", fmt_hint)?;
                format =
                    I18nSubtitleTimingDeltaPatchStoreOutputFormat::parse(v).map_err(|err| {
                        make_hub_error(
                            EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                            "INVALID_FORMAT",
                            &err,
                            fmt_hint,
                        )
                    })?;
            }
            "--json" => format = I18nSubtitleTimingDeltaPatchStoreOutputFormat::Json,
            "--ron" => format = I18nSubtitleTimingDeltaPatchStoreOutputFormat::Ron,
            "--out" => {
                let v = next_arg_value(rest, &mut idx, "--out", fmt_hint)?;
                out_path = Some(PathBuf::from(v));
            }
            "--strict" => strict = true,
            "--seq" => {
                let v = next_arg_value(rest, &mut idx, "--seq", fmt_hint)?;
                seq = Some(parse_u64_flag(v, "--seq", fmt_hint)?);
            }
            "--from" | "--from-seq" => {
                let v = next_arg_value(rest, &mut idx, arg, fmt_hint)?;
                from_seq = Some(parse_u64_flag(v, arg, fmt_hint)?);
            }
            "--to" | "--to-seq" => {
                let v = next_arg_value(rest, &mut idx, arg, fmt_hint)?;
                to_seq = Some(parse_u64_flag(v, arg, fmt_hint)?);
            }
            "--fail-on-change" => fail_on_change = true,
            "--fail-on-removed" => fail_on_removed = true,
            "--fail-on-protected-change" => fail_on_protected_change = true,
            "--fail-on-locked-locale-change" => fail_on_locked_locale_change = true,
            "--fail-on-default-locale-change" => fail_on_default_locale_change = true,
            "--fail-on-audit-regression" => fail_on_audit_regression = true,
            "--fail-on-blocked" => fail_on_blocked = true,
            "--all-history" => all_history = true,
            "--require-clean" => require_clean = true,
            "--fail-on-warnings" => fail_on_warnings = true,
            "--disallow-protected-scene-change" => disallow_protected_scene_change = true,
            "--disallow-locked-locale-change" => disallow_locked_locale_change = true,
            "--disallow-default-locale-change" => disallow_default_locale_change = true,
            "--disallow-line-removal" => disallow_line_removal = true,
            "--max-findings" => {
                let v = next_arg_value(rest, &mut idx, "--max-findings", fmt_hint)?;
                max_findings = Some(parse_usize_flag(v, "--max-findings", fmt_hint)?);
            }
            "--max-cps-bps" => {
                let v = next_arg_value(rest, &mut idx, "--max-cps-bps", fmt_hint)?;
                max_cps_bps = Some(parse_u32_flag(v, "--max-cps-bps", fmt_hint)?);
            }
            "--max-lines" => {
                let v = next_arg_value(rest, &mut idx, "--max-lines", fmt_hint)?;
                max_lines = Some(parse_u8_flag(v, "--max-lines", fmt_hint)?);
            }
            "--min-gap-ms" => {
                let v = next_arg_value(rest, &mut idx, "--min-gap-ms", fmt_hint)?;
                min_gap_ms = Some(parse_u32_flag(v, "--min-gap-ms", fmt_hint)?);
            }
            "--require-lip-sync" => require_lip_sync = true,
            "--baseline" => {
                let v = next_arg_value(rest, &mut idx, "--baseline", fmt_hint)?;
                baseline_path = Some(PathBuf::from(v));
            }
            "--allow-protected-scene-mutation" => approval.allow_protected_scene_mutation = true,
            "--allow-locked-locale-mutation" => approval.allow_locked_locale_mutation = true,
            "--approve-scene" => {
                let v = next_arg_value(rest, &mut idx, "--approve-scene", fmt_hint)?;
                approval.approved_protected_scene_ids.insert(v.to_owned());
            }
            "--approve-locale" => {
                let v = next_arg_value(rest, &mut idx, "--approve-locale", fmt_hint)?;
                approval.approved_locked_locales.insert(v.to_owned());
            }
            "--approval-token" => {
                let v = next_arg_value(rest, &mut idx, "--approval-token", fmt_hint)?;
                approval.approval_token = Some(v.to_owned());
            }
            "--required-approval-token" => {
                let v = next_arg_value(rest, &mut idx, "--required-approval-token", fmt_hint)?;
                approval.required_approval_token = Some(v.to_owned());
            }
            "--allow-revision-regression" => approval.allow_revision_regression = true,
            "--allow-noop" => approval.allow_noop_patch = true,
            "--patch-id" => {
                let v = next_arg_value(rest, &mut idx, "--patch-id", fmt_hint)?;
                target_patch_id = Some(v.to_owned());
            }
            "--dry-run" => dry_run = true,
            "--recover" => recover = true,
            "--clean-tmp" => clean_tmp = true,
            "--max-history" => {
                let v = next_arg_value(rest, &mut idx, "--max-history", fmt_hint)?;
                max_history = Some(parse_usize_flag(v, "--max-history", fmt_hint)?);
            }
            "--max-quarantine" => {
                let v = next_arg_value(rest, &mut idx, "--max-quarantine", fmt_hint)?;
                max_quarantine = Some(parse_usize_flag(v, "--max-quarantine", fmt_hint)?);
            }
            other if !other.starts_with('-') && store_dir.is_none() => {
                store_dir = Some(PathBuf::from(other));
            }
            other => {
                return Err(make_hub_error(
                    EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                    "UNKNOWN_FLAG",
                    &format!("unknown or unexpected argument `{other}`"),
                    fmt_hint,
                ));
            }
        }
        idx += 1;
    }

    let Some(store_dir) = store_dir else {
        return Err(make_hub_error(
            EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            "MISSING_STORE_DIR",
            "missing required <store_dir> or --store <dir>",
            format,
        ));
    };

    match action {
        "inspect" => inspect_i18n_subtitle_timing_delta_patch_store_cli(
            &I18nSubtitleTimingDeltaPatchStoreInspectOptions {
                store_dir,
                format,
                out_path,
            },
        )
        .map(|(_, s)| s),
        "verify" => verify_i18n_subtitle_timing_delta_patch_store_cli(
            &I18nSubtitleTimingDeltaPatchStoreVerifyOptions {
                store_dir,
                strict,
                seq,
                format,
                out_path,
            },
        )
        .map(|(_, s)| s),
        "diff" => diff_i18n_subtitle_timing_delta_patch_store_cli(
            &I18nSubtitleTimingDeltaPatchStoreDiffOptions {
                store_dir,
                from_seq,
                to_seq,
                fail_on_change,
                fail_on_removed,
                fail_on_protected_change,
                fail_on_locked_locale_change,
                fail_on_default_locale_change,
                fail_on_audit_regression,
                fail_on_blocked,
                format,
                out_path,
            },
        )
        .map(|(_, s)| s),
        "audit" => audit_i18n_subtitle_timing_delta_patch_store_cli(
            &I18nSubtitleTimingDeltaPatchStoreAuditOptions {
                store_dir,
                seq,
                all_history,
                require_clean,
                fail_on_warnings,
                fail_on_blocked,
                disallow_protected_scene_change,
                disallow_locked_locale_change,
                disallow_default_locale_change,
                disallow_line_removal,
                max_findings,
                max_cps_bps,
                max_lines,
                min_gap_ms,
                require_lip_sync,
                format,
                out_path,
            },
        )
        .map(|(_, s)| s),
        "replay" => replay_i18n_subtitle_timing_delta_patch_store_cli(
            &I18nSubtitleTimingDeltaPatchStoreReplayOptions {
                store_dir,
                baseline_path,
                to_seq,
                approval,
                format,
                out_path,
            },
        )
        .map(|(_, s)| s),
        "rollback" => rollback_i18n_subtitle_timing_delta_patch_store_cli(
            &I18nSubtitleTimingDeltaPatchStoreRollbackOptions {
                store_dir,
                target_seq: seq,
                target_patch_id,
                dry_run,
                format,
                out_path,
            },
        )
        .map(|(_, s)| s),
        "quarantine" => quarantine_i18n_subtitle_timing_delta_patch_store_cli(
            &I18nSubtitleTimingDeltaPatchStoreQuarantineOptions {
                store_dir,
                recover,
                clean_tmp,
                max_history,
                max_quarantine,
                dry_run,
                format,
                out_path,
            },
        )
        .map(|(_, s)| s),
        unknown => Err(make_hub_error(
            EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            "UNKNOWN_ACTION",
            &format!(
                "unknown action `{unknown}` (expected inspect|verify|diff|audit|replay|rollback|quarantine)"
            ),
            format,
        )),
    }
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_track(
        locale: &str,
        char_count: u32,
        with_lip_sync: bool,
    ) -> I18nSubtitleTrackTimingSpec {
        let lip_sync_cues = if with_lip_sync {
            vec![
                I18nSubtitleLipSyncCueSpec {
                    at_ms: 100,
                    duration_ms: 150,
                    viseme: I18nSubtitleLipSyncViseme::AA,
                    weight_permille: 850,
                },
                I18nSubtitleLipSyncCueSpec {
                    at_ms: 300,
                    duration_ms: 120,
                    viseme: I18nSubtitleLipSyncViseme::MBP,
                    weight_permille: 700,
                },
            ]
        } else {
            Vec::new()
        };
        I18nSubtitleTrackTimingSpec {
            locale_tag: locale.to_owned(),
            track_duration_ms: 3000,
            max_lines: I18N_SUBTITLE_TIMING_DEFAULT_MAX_LINES,
            max_cps_bps: I18N_SUBTITLE_TIMING_DEFAULT_MAX_CPS_BPS,
            min_gap_ms: I18N_SUBTITLE_TIMING_DEFAULT_MIN_GAP_MS,
            subtitle_cues: vec![
                I18nSubtitleCueSpec {
                    start_ms: 0,
                    end_ms: 1200,
                    subtitle_key: String::from("sub.intro.a"),
                    line_count: 1,
                    char_count,
                },
                I18nSubtitleCueSpec {
                    start_ms: 1300,
                    end_ms: 2600,
                    subtitle_key: String::from("sub.intro.b"),
                    line_count: 2,
                    char_count: 18,
                },
            ],
            lip_sync_cues,
        }
    }

    fn sample_baseline() -> I18nSubtitleTimingBaselineSnapshot {
        let line_normal = I18nSubtitleTimingLineSpec {
            line_key: String::from("dlg.ch01.l001"),
            scene_id: String::from("scene.ch01.tavern"),
            speaker_id: Some(String::from("npc.innkeeper")),
            tracks: BTreeMap::from([
                (String::from("en-US"), sample_track("en-US", 16, true)),
                (String::from("zh-Hans"), sample_track("zh-Hans", 12, true)),
            ]),
        };
        let line_protected = I18nSubtitleTimingLineSpec {
            line_key: String::from("dlg.boss.l001"),
            scene_id: String::from("scene.finale.boss"),
            speaker_id: Some(String::from("boss.warden")),
            tracks: BTreeMap::from([
                (String::from("en-US"), sample_track("en-US", 14, true)),
                (String::from("ja-JP"), sample_track("ja-JP", 10, true)),
            ]),
        };
        I18nSubtitleTimingBaselineSnapshot {
            workspace_id: String::from("ws.narrative.main"),
            default_locale: String::from("en-US"),
            revision: 1,
            protected_scene_ids: BTreeSet::from([String::from("scene.finale.boss")]),
            locked_locales: BTreeSet::from([String::from("ja-JP")]),
            lines: BTreeMap::from([
                (line_normal.line_key.clone(), line_normal),
                (line_protected.line_key.clone(), line_protected),
            ]),
        }
    }

    #[test]
    fn canonical_ron_roundtrip_and_dual_blake3_verification() {
        let base1 = sample_baseline();
        let mut base2 = base1.clone();
        base2.revision = 2;
        base2
            .lines
            .get_mut("dlg.ch01.l001")
            .expect("line")
            .tracks
            .get_mut("en-US")
            .expect("en-US")
            .subtitle_cues[0]
            .char_count = 20;

        let snap = I18nSubtitleTimingDeltaPatchSnapshot::from_baselines(
            "patch-sub-001",
            1,
            "loc-ops",
            "adjust tavern timing",
            None,
            &base1,
            &base2,
            BTreeMap::from([(String::from("ticket"), String::from("SPEC-297"))]),
        )
        .expect("build snapshot");

        let ron_text = serialize_i18n_subtitle_timing_snapshot_to_canonical_ron(&snap)
            .expect("serialize snapshot");
        let parsed =
            parse_i18n_subtitle_timing_snapshot_from_ron(&ron_text).expect("parse snapshot");
        assert_eq!(parsed, snap);
        parsed.validate().expect("validate parsed snapshot");

        let base_ron = serialize_i18n_subtitle_timing_baseline_to_canonical_ron(&base1)
            .expect("serialize baseline");
        let parsed_base =
            parse_i18n_subtitle_timing_baseline_auto_str(&base_ron).expect("parse baseline");
        assert_eq!(parsed_base, base1);
    }

    #[test]
    fn track_timing_rejects_cps_overlap_and_lip_sync_overflow() {
        let mut bad_cps = sample_track("en-US", 40, true);
        bad_cps.subtitle_cues[0].end_ms = 500; // 40 chars in 0.5s = 80 CPS > 20 CPS
        assert!(bad_cps.validate("dlg.x").is_err());

        let mut bad_gap = sample_track("en-US", 10, true);
        bad_gap.subtitle_cues[1].start_ms = 1210; // gap 10ms < min_gap_ms 40ms
        assert!(bad_gap.validate("dlg.x").is_err());

        let mut bad_lip = sample_track("en-US", 10, true);
        bad_lip.lip_sync_cues[1].at_ms = 2950;
        bad_lip.lip_sync_cues[1].duration_ms = 100; // 3050 > 3000
        assert!(bad_lip.validate("dlg.x").is_err());
    }

    #[test]
    fn protected_scene_and_locked_locale_require_explicit_approval_token() {
        let base1 = sample_baseline();
        let mut base2 = base1.clone();
        base2.revision = 2;
        base2
            .lines
            .get_mut("dlg.boss.l001")
            .expect("boss line")
            .tracks
            .get_mut("ja-JP")
            .expect("ja-JP")
            .subtitle_cues[0]
            .char_count = 12;

        let snap = I18nSubtitleTimingDeltaPatchSnapshot::from_baselines(
            "patch-boss-001",
            1,
            "loc-ops",
            "boss ja timing fix",
            None,
            &base1,
            &base2,
            BTreeMap::new(),
        )
        .expect("build blocked snapshot");

        assert_eq!(
            snap.preflight_audit.verdict,
            I18nSubtitleTimingDeltaPreflightVerdict::Blocked
        );
        assert!(
            snap.apply_to_baseline(&base1, &I18nSubtitleTimingDeltaApprovalOptions::default())
                .is_err()
        );

        let approved_opts = I18nSubtitleTimingDeltaApprovalOptions {
            approved_protected_scene_ids: BTreeSet::from([String::from("scene.finale.boss")]),
            approved_locked_locales: BTreeSet::from([String::from("ja-JP")]),
            approval_token: Some(String::from("APPROVE-SPEC-297-01")),
            required_approval_token: Some(String::from("APPROVE-SPEC-297-01")),
            ..I18nSubtitleTimingDeltaApprovalOptions::default()
        };
        let replayed = snap
            .apply_to_baseline(&base1, &approved_opts)
            .expect("approved replay must succeed");
        assert_eq!(replayed, base2);
    }

    #[test]
    fn ron_parser_rejects_unknown_fields_and_non_finite_floats() {
        let bad_unknown = "(workspace_id: \"w\", default_locale: \"en-US\", revision: 1, protected_scene_ids: [], locked_locales: [], lines: {}, extra_field: 1)";
        assert!(parse_i18n_subtitle_timing_baseline_from_ron(bad_unknown).is_err());

        let bad_nan = "(workspace_id: \"w\", default_locale: \"en-US\", revision: NaN, protected_scene_ids: [], locked_locales: [], lines: {})";
        assert!(parse_i18n_subtitle_timing_baseline_from_ron(bad_nan).is_err());
    }
}

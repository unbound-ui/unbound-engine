//! 本地化配音与音轨对齐增量补丁原子存储引擎。
//!
//! 本模块提供零新增外部依赖、全量确定性（`BTreeMap`/`BTreeSet`、零浮点、零墙钟、零随机源、
//! 生产路径零 `unwrap`/`expect`）的本地化配音与音轨对齐增量补丁持久化、双层域分离 BLAKE3
//! 摘要与防篡改审计链、原子落盘与崩溃恢复引擎：
//! - **双层域分离 BLAKE3 摘要**：内层内容摘要 `content_blake3_hex` + 外层审计链哈希
//!   `prev_audit_hash -> audit_hash`
//! - **原子持久化与崩溃恢复**：`.tmp` + `sync_all` + `.bak` + 原子替换 + 写后回读校验；
//!   内置 4 阶段故障注入钩子与半写崩溃模拟，支持 `active.ron` / `.bak` / `history/` 多级恢复
//!   及有界 `quarantine/` 损坏文件隔离淘汰
//! - **有界历史环、精确回滚、结构化 Diff 与重放**：`history/seq_{sequence:020}.ron`，支持按
//!   `sequence` 或 `patch_id` 精确回滚、两版本结构化 diff、全量历史审计链校验与基线重放
//! - **受保护区域与预算零副作用门控**：对锁定主语种（`locked_master_locales`）与受保护角色声优
//!   （`protected_speaker_voices`）越权修改或删除强制校验显式审批开关与审批令牌；对口型同步偏差、
//!   音轨时长预算、压缩/拉伸基点比例、口型视素权重与时间序列单调性强制拦截，未授权或违规时零副作用拒绝
//! - **规范化编解码**：规范 LF 换行 RON 读写 + 手写严格确定性 JSON 编解码（含 `*_into(&mut String)`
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
use crate::i18n_ron_bundle::validate_bcp47_locale;
use crate::mod_fingerprint::DIGEST_HEX_LEN;

pub const I18N_VOICEOVER_DUBBING_DELTA_PATCH_SCHEMA_VERSION: u32 = 1;
pub const I18N_VOICEOVER_DUBBING_DELTA_PATCH_STORE_DIR_NAME: &str =
    "i18n_voiceover_dubbing_delta_patches";
pub const I18N_VOICEOVER_DUBBING_DELTA_PATCH_ACTIVE_FILE_NAME: &str =
    "active_i18n_voiceover_dubbing_delta_patch.ron";
pub const I18N_VOICEOVER_DUBBING_DELTA_PATCH_HISTORY_DIR_NAME: &str = "history";
pub const I18N_VOICEOVER_DUBBING_DELTA_PATCH_QUARANTINE_DIR_NAME: &str = "quarantine";
pub const I18N_VOICEOVER_DUBBING_DELTA_PATCH_FILE_EXTENSION: &str = "ron";
pub const I18N_VOICEOVER_DUBBING_DELTA_PATCH_TEMP_SUFFIX: &str = ".tmp";
pub const I18N_VOICEOVER_DUBBING_DELTA_PATCH_BACKUP_SUFFIX: &str = ".bak";
pub const I18N_VOICEOVER_DUBBING_DELTA_PATCH_QUARANTINE_SUFFIX: &str = ".corrupt";
pub const I18N_VOICEOVER_DUBBING_DELTA_PATCH_DEFAULT_MAX_HISTORY: usize = 32;
pub const I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_HISTORY_LIMIT: usize = 512;
pub const I18N_VOICEOVER_DUBBING_DELTA_PATCH_DEFAULT_MAX_QUARANTINE: usize = 32;
pub const I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_QUARANTINE_LIMIT: usize = 256;
pub const I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;
pub const I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_CUES: usize = 4096;
pub const I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_TRACKS_PER_CUE: usize = 64;
pub const I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_LIP_SYNC_CUES_PER_TRACK: usize = 2048;
pub const I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_LOCKED_MASTER_LOCALES: usize = 64;
pub const I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_PROTECTED_SPEAKERS: usize = 1024;
pub const I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_PROTECTED_VOICES_PER_SPEAKER: usize = 64;
pub const I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_DELTAS: usize = 2048;
pub const I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_AUDIT_FINDINGS: usize = 256;
pub const I18N_VOICEOVER_DUBBING_DELTA_PATCH_MIN_ID_LEN: usize = 3;
pub const I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_ID_LEN: usize = 64;
pub const I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_WORKSPACE_ID_LEN: usize = 128;
pub const I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_CUE_ID_LEN: usize = 128;
pub const I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_SCENE_ID_LEN: usize = 128;
pub const I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_SPEAKER_ID_LEN: usize = 128;
pub const I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_VOICE_ACTOR_ID_LEN: usize = 128;
pub const I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_AUDIO_PATH_LEN: usize = 512;
pub const I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_LOCALE_LEN: usize = 32;
pub const I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_ACTOR_LEN: usize = 128;
pub const I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_TEXT_LEN: usize = 512;
pub const I18N_VOICEOVER_DUBBING_DELTA_PATCH_MIN_APPROVAL_TOKEN_LEN: usize = 8;
pub const I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_APPROVAL_TOKEN_LEN: usize = 128;

pub const I18N_VOICEOVER_DUBBING_BPS_DENOMINATOR: u32 = 10_000;
pub const I18N_VOICEOVER_DUBBING_DEFAULT_LIP_SYNC_TOLERANCE_MS: u32 = 120;
pub const I18N_VOICEOVER_DUBBING_MAX_LIP_SYNC_TOLERANCE_MS: u32 = 5_000;
pub const I18N_VOICEOVER_DUBBING_DEFAULT_MAX_EXPANSION_BPS: u32 = 1_500;
pub const I18N_VOICEOVER_DUBBING_DEFAULT_MAX_COMPRESSION_BPS: u32 = 1_500;
pub const I18N_VOICEOVER_DUBBING_MAX_DURATION_EXPANSION_BPS: u32 = 50_000;
pub const I18N_VOICEOVER_DUBBING_MAX_DURATION_COMPRESSION_BPS: u32 = 9_999;
pub const I18N_VOICEOVER_DUBBING_DEFAULT_MAX_TRACK_DURATION_MS: u32 = 300_000;
pub const I18N_VOICEOVER_DUBBING_MAX_TRACK_DURATION_MS: u32 = 600_000;
pub const I18N_VOICEOVER_DUBBING_MAX_LIP_SYNC_WEIGHT_PERMILLE: u16 = 1000;

pub const I18N_VOICEOVER_DUBBING_DELTA_PATCH_BASELINE_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.i18n_voiceover_dubbing_baseline.v1\0";
pub const I18N_VOICEOVER_DUBBING_DELTA_PATCH_CONTENT_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.i18n_voiceover_dubbing_delta_patch.content.v1\0";
pub const I18N_VOICEOVER_DUBBING_DELTA_PATCH_AUDIT_CHAIN_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.i18n_voiceover_dubbing_delta_patch.audit_chain.v1\0";
pub const I18N_VOICEOVER_DUBBING_DELTA_PATCH_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.i18n_voiceover_dubbing_delta_patch.diff.v1\0";
pub const I18N_VOICEOVER_DUBBING_DELTA_PATCH_GENESIS_AUDIT_HASH_HEX: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

const MAX_KV_COUNT: usize = 64;
const MAX_KV_KEY_LEN: usize = 64;
const MAX_KV_VALUE_LEN: usize = 256;
const ATOMIC_PERSIST_MAX_ATTEMPTS: usize = 8;

// ============================================================================
// Domain Types: Voiceover Dubbing & Track Alignment Baseline
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nVoiceoverLipSyncViseme {
    Silence,
    AA,
    EE,
    IH,
    OH,
    OU,
    FV,
    L,
    MBP,
    TH,
    WQ,
}

impl I18nVoiceoverLipSyncViseme {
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
            Self::L => "L",
            Self::MBP => "MBP",
            Self::TH => "TH",
            Self::WQ => "WQ",
        }
    }

    pub fn from_str_strict(raw: &str) -> Result<Self, I18nVoiceoverDubbingDeltaPatchStoreError> {
        match raw {
            "Silence" => Ok(Self::Silence),
            "AA" => Ok(Self::AA),
            "EE" => Ok(Self::EE),
            "IH" => Ok(Self::IH),
            "OH" => Ok(Self::OH),
            "OU" => Ok(Self::OU),
            "FV" => Ok(Self::FV),
            "L" => Ok(Self::L),
            "MBP" => Ok(Self::MBP),
            "TH" => Ok(Self::TH),
            "WQ" => Ok(Self::WQ),
            other => Err(I18nVoiceoverDubbingDeltaPatchStoreError::InvalidField {
                field: "lip_sync_viseme",
                message: format!("unknown viseme {other:?}"),
            }),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nVoiceoverLipSyncCueSpec {
    pub at_ms: u32,
    pub duration_ms: u32,
    pub viseme: I18nVoiceoverLipSyncViseme,
    pub weight_permille: u16,
}

impl I18nVoiceoverLipSyncCueSpec {
    #[must_use]
    pub const fn new(
        at_ms: u32,
        duration_ms: u32,
        viseme: I18nVoiceoverLipSyncViseme,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nVoiceoverBudgetPolicy {
    pub lip_sync_tolerance_ms: u32,
    pub max_duration_expansion_bps: u32,
    pub max_duration_compression_bps: u32,
    pub max_track_duration_ms: u32,
}

impl Default for I18nVoiceoverBudgetPolicy {
    fn default() -> Self {
        Self {
            lip_sync_tolerance_ms: I18N_VOICEOVER_DUBBING_DEFAULT_LIP_SYNC_TOLERANCE_MS,
            max_duration_expansion_bps: I18N_VOICEOVER_DUBBING_DEFAULT_MAX_EXPANSION_BPS,
            max_duration_compression_bps: I18N_VOICEOVER_DUBBING_DEFAULT_MAX_COMPRESSION_BPS,
            max_track_duration_ms: I18N_VOICEOVER_DUBBING_DEFAULT_MAX_TRACK_DURATION_MS,
        }
    }
}

impl I18nVoiceoverBudgetPolicy {
    pub fn validate(&self) -> Result<(), I18nVoiceoverDubbingDeltaPatchStoreError> {
        if self.lip_sync_tolerance_ms > I18N_VOICEOVER_DUBBING_MAX_LIP_SYNC_TOLERANCE_MS {
            return Err(
                I18nVoiceoverDubbingDeltaPatchStoreError::InvalidBudgetPolicy {
                    reason: format!(
                        "lip_sync_tolerance_ms {} exceeds max {}",
                        self.lip_sync_tolerance_ms,
                        I18N_VOICEOVER_DUBBING_MAX_LIP_SYNC_TOLERANCE_MS
                    ),
                },
            );
        }
        if self.max_duration_expansion_bps > I18N_VOICEOVER_DUBBING_MAX_DURATION_EXPANSION_BPS {
            return Err(
                I18nVoiceoverDubbingDeltaPatchStoreError::InvalidBudgetPolicy {
                    reason: format!(
                        "max_duration_expansion_bps {} exceeds max {}",
                        self.max_duration_expansion_bps,
                        I18N_VOICEOVER_DUBBING_MAX_DURATION_EXPANSION_BPS
                    ),
                },
            );
        }
        if self.max_duration_compression_bps > I18N_VOICEOVER_DUBBING_MAX_DURATION_COMPRESSION_BPS {
            return Err(
                I18nVoiceoverDubbingDeltaPatchStoreError::InvalidBudgetPolicy {
                    reason: format!(
                        "max_duration_compression_bps {} exceeds max {}",
                        self.max_duration_compression_bps,
                        I18N_VOICEOVER_DUBBING_MAX_DURATION_COMPRESSION_BPS
                    ),
                },
            );
        }
        if self.max_track_duration_ms == 0
            || self.max_track_duration_ms > I18N_VOICEOVER_DUBBING_MAX_TRACK_DURATION_MS
        {
            return Err(
                I18nVoiceoverDubbingDeltaPatchStoreError::InvalidBudgetPolicy {
                    reason: format!(
                        "max_track_duration_ms {} must be in 1..={}",
                        self.max_track_duration_ms, I18N_VOICEOVER_DUBBING_MAX_TRACK_DURATION_MS
                    ),
                },
            );
        }
        Ok(())
    }

    #[must_use]
    pub fn allowed_duration_bounds_ms(
        &self,
        master_duration_ms: u32,
        expansion_override_bps: Option<u32>,
    ) -> (u32, u32) {
        let expansion_bps = expansion_override_bps.unwrap_or(self.max_duration_expansion_bps);
        let denom = u64::from(I18N_VOICEOVER_DUBBING_BPS_DENOMINATOR);
        let master = u64::from(master_duration_ms);
        let min_bps = u64::from(
            I18N_VOICEOVER_DUBBING_BPS_DENOMINATOR
                .saturating_sub(self.max_duration_compression_bps),
        );
        let max_bps = u64::from(I18N_VOICEOVER_DUBBING_BPS_DENOMINATOR) + u64::from(expansion_bps);
        let min_ms = (master * min_bps) / denom;
        let max_ms = ((master * max_bps) / denom).min(u64::from(self.max_track_duration_ms));
        (
            u32::try_from(min_ms).unwrap_or(u32::MAX),
            u32::try_from(max_ms).unwrap_or(self.max_track_duration_ms),
        )
    }

    #[must_use]
    pub fn allowed_compression_ratio_bounds_bps(
        &self,
        expansion_override_bps: Option<u32>,
    ) -> (u32, u32) {
        let expansion_bps = expansion_override_bps.unwrap_or(self.max_duration_expansion_bps);
        let min_ratio = I18N_VOICEOVER_DUBBING_BPS_DENOMINATOR
            .saturating_sub(self.max_duration_compression_bps);
        let max_ratio = I18N_VOICEOVER_DUBBING_BPS_DENOMINATOR.saturating_add(expansion_bps);
        (min_ratio, max_ratio)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nVoiceoverTrackBindingSpec {
    pub locale_tag: String,
    pub audio_asset_path: String,
    pub audio_content_blake3_hex: String,
    pub voice_actor_id: String,
    pub start_ms: u32,
    pub end_ms: u32,
    pub duration_ms: u32,
    pub lip_sync_offset_ms: u32,
    pub lip_sync_tolerance_override_ms: Option<u32>,
    pub duration_margin_bps_override: Option<u32>,
    pub compression_ratio_bps: u32,
    pub lip_sync_cues: Vec<I18nVoiceoverLipSyncCueSpec>,
}

impl I18nVoiceoverTrackBindingSpec {
    pub fn validate(
        &self,
        cue_id: &str,
        expected_locale: &str,
        master_duration_ms: u32,
        policy: &I18nVoiceoverBudgetPolicy,
    ) -> Result<(), I18nVoiceoverDubbingDeltaPatchStoreError> {
        validate_i18n_voiceover_dubbing_locale_tag(&self.locale_tag)?;
        if self.locale_tag != expected_locale {
            return Err(
                I18nVoiceoverDubbingDeltaPatchStoreError::InvalidTrackBinding {
                    cue_id: cue_id.to_owned(),
                    locale: expected_locale.to_owned(),
                    reason: format!(
                        "track locale_tag `{}` does not match map key `{expected_locale}`",
                        self.locale_tag
                    ),
                },
            );
        }
        validate_i18n_voiceover_dubbing_audio_asset_path(&self.audio_asset_path)?;
        validate_digest_hex("audio_content_blake3_hex", &self.audio_content_blake3_hex)?;
        validate_identifier(
            "voice_actor_id",
            &self.voice_actor_id,
            1,
            I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_VOICE_ACTOR_ID_LEN,
        )?;
        if self.end_ms <= self.start_ms {
            return Err(
                I18nVoiceoverDubbingDeltaPatchStoreError::InvalidTrackBinding {
                    cue_id: cue_id.to_owned(),
                    locale: expected_locale.to_owned(),
                    reason: format!(
                        "end_ms {} must be greater than start_ms {}",
                        self.end_ms, self.start_ms
                    ),
                },
            );
        }
        let span_ms = self.end_ms - self.start_ms;
        if self.duration_ms != span_ms {
            return Err(
                I18nVoiceoverDubbingDeltaPatchStoreError::InvalidTrackBinding {
                    cue_id: cue_id.to_owned(),
                    locale: expected_locale.to_owned(),
                    reason: format!(
                        "duration_ms {} does not match end_ms - start_ms ({span_ms})",
                        self.duration_ms
                    ),
                },
            );
        }
        if self.duration_ms > policy.max_track_duration_ms {
            return Err(
                I18nVoiceoverDubbingDeltaPatchStoreError::InvalidTrackBinding {
                    cue_id: cue_id.to_owned(),
                    locale: expected_locale.to_owned(),
                    reason: format!(
                        "duration_ms {} exceeds max_track_duration_ms {}",
                        self.duration_ms, policy.max_track_duration_ms
                    ),
                },
            );
        }
        if let Some(tol_override) = self.lip_sync_tolerance_override_ms
            && tol_override > I18N_VOICEOVER_DUBBING_MAX_LIP_SYNC_TOLERANCE_MS
        {
            return Err(
                I18nVoiceoverDubbingDeltaPatchStoreError::InvalidTrackBinding {
                    cue_id: cue_id.to_owned(),
                    locale: expected_locale.to_owned(),
                    reason: format!(
                        "lip_sync_tolerance_override_ms {tol_override} exceeds max {}",
                        I18N_VOICEOVER_DUBBING_MAX_LIP_SYNC_TOLERANCE_MS
                    ),
                },
            );
        }
        if let Some(margin_override) = self.duration_margin_bps_override
            && margin_override > I18N_VOICEOVER_DUBBING_MAX_DURATION_EXPANSION_BPS
        {
            return Err(
                I18nVoiceoverDubbingDeltaPatchStoreError::InvalidTrackBinding {
                    cue_id: cue_id.to_owned(),
                    locale: expected_locale.to_owned(),
                    reason: format!(
                        "duration_margin_bps_override {margin_override} exceeds max {}",
                        I18N_VOICEOVER_DUBBING_MAX_DURATION_EXPANSION_BPS
                    ),
                },
            );
        }

        let effective_tolerance_ms = self
            .lip_sync_tolerance_override_ms
            .unwrap_or(policy.lip_sync_tolerance_ms);
        if self.lip_sync_offset_ms > effective_tolerance_ms {
            return Err(
                I18nVoiceoverDubbingDeltaPatchStoreError::LipSyncToleranceExceeded {
                    cue_id: cue_id.to_owned(),
                    locale: expected_locale.to_owned(),
                    offset_ms: self.lip_sync_offset_ms,
                    max_tolerance_ms: effective_tolerance_ms,
                },
            );
        }

        let (min_allowed_ms, max_allowed_ms) = policy
            .allowed_duration_bounds_ms(master_duration_ms, self.duration_margin_bps_override);
        if self.duration_ms < min_allowed_ms || self.duration_ms > max_allowed_ms {
            return Err(
                I18nVoiceoverDubbingDeltaPatchStoreError::DurationBudgetExceeded {
                    cue_id: cue_id.to_owned(),
                    locale: expected_locale.to_owned(),
                    duration_ms: self.duration_ms,
                    min_allowed_ms,
                    max_allowed_ms,
                },
            );
        }

        let (min_ratio_bps, max_ratio_bps) =
            policy.allowed_compression_ratio_bounds_bps(self.duration_margin_bps_override);
        if self.compression_ratio_bps < min_ratio_bps || self.compression_ratio_bps > max_ratio_bps
        {
            return Err(
                I18nVoiceoverDubbingDeltaPatchStoreError::CompressionRatioOutOfRange {
                    cue_id: cue_id.to_owned(),
                    locale: expected_locale.to_owned(),
                    ratio_bps: self.compression_ratio_bps,
                    min_ratio_bps,
                    max_ratio_bps,
                },
            );
        }

        if self.lip_sync_cues.len() > I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_LIP_SYNC_CUES_PER_TRACK
        {
            return Err(I18nVoiceoverDubbingDeltaPatchStoreError::LimitExceeded {
                field: "lip_sync_cues",
                found: self.lip_sync_cues.len(),
                max_allowed: I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_LIP_SYNC_CUES_PER_TRACK,
            });
        }
        let max_cue_end = u64::from(self.duration_ms) + u64::from(effective_tolerance_ms);
        let mut prev_at_ms = 0_u32;
        for (idx, cue) in self.lip_sync_cues.iter().enumerate() {
            if cue.duration_ms == 0 {
                return Err(
                    I18nVoiceoverDubbingDeltaPatchStoreError::InvalidTrackBinding {
                        cue_id: cue_id.to_owned(),
                        locale: expected_locale.to_owned(),
                        reason: format!("lip_sync_cues[{idx}] duration_ms must be > 0"),
                    },
                );
            }
            if cue.weight_permille > I18N_VOICEOVER_DUBBING_MAX_LIP_SYNC_WEIGHT_PERMILLE {
                return Err(
                    I18nVoiceoverDubbingDeltaPatchStoreError::InvalidTrackBinding {
                        cue_id: cue_id.to_owned(),
                        locale: expected_locale.to_owned(),
                        reason: format!(
                            "lip_sync_cues[{idx}] weight_permille {} exceeds {}",
                            cue.weight_permille,
                            I18N_VOICEOVER_DUBBING_MAX_LIP_SYNC_WEIGHT_PERMILLE
                        ),
                    },
                );
            }
            if idx > 0 && cue.at_ms < prev_at_ms {
                return Err(
                    I18nVoiceoverDubbingDeltaPatchStoreError::InvalidTrackBinding {
                        cue_id: cue_id.to_owned(),
                        locale: expected_locale.to_owned(),
                        reason: format!(
                            "lip_sync_cues[{idx}] at_ms {} is earlier than previous {prev_at_ms}",
                            cue.at_ms
                        ),
                    },
                );
            }
            let cue_end = u64::from(cue.at_ms) + u64::from(cue.duration_ms);
            if cue_end > max_cue_end {
                return Err(
                    I18nVoiceoverDubbingDeltaPatchStoreError::InvalidTrackBinding {
                        cue_id: cue_id.to_owned(),
                        locale: expected_locale.to_owned(),
                        reason: format!(
                            "lip_sync_cues[{idx}] end {cue_end}ms exceeds track duration + tolerance ({max_cue_end}ms)"
                        ),
                    },
                );
            }
            prev_at_ms = cue.at_ms;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nVoiceoverDubbingCueSpec {
    pub cue_id: String,
    pub scene_id: String,
    pub speaker_id: String,
    pub master_duration_ms: u32,
    pub tracks: BTreeMap<String, I18nVoiceoverTrackBindingSpec>,
}

impl I18nVoiceoverDubbingCueSpec {
    pub fn validate(
        &self,
        policy: &I18nVoiceoverBudgetPolicy,
    ) -> Result<(), I18nVoiceoverDubbingDeltaPatchStoreError> {
        validate_i18n_voiceover_dubbing_cue_id(&self.cue_id)?;
        validate_i18n_voiceover_dubbing_scene_id(&self.scene_id)?;
        validate_identifier(
            "speaker_id",
            &self.speaker_id,
            1,
            I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_SPEAKER_ID_LEN,
        )?;
        if self.master_duration_ms == 0 || self.master_duration_ms > policy.max_track_duration_ms {
            return Err(I18nVoiceoverDubbingDeltaPatchStoreError::InvalidField {
                field: "master_duration_ms",
                message: format!(
                    "cue `{}` master_duration_ms {} must be in 1..={}",
                    self.cue_id, self.master_duration_ms, policy.max_track_duration_ms
                ),
            });
        }
        if self.tracks.is_empty() {
            return Err(I18nVoiceoverDubbingDeltaPatchStoreError::InvalidField {
                field: "tracks",
                message: format!("cue `{}` tracks must not be empty", self.cue_id),
            });
        }
        if self.tracks.len() > I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_TRACKS_PER_CUE {
            return Err(I18nVoiceoverDubbingDeltaPatchStoreError::LimitExceeded {
                field: "tracks_per_cue",
                found: self.tracks.len(),
                max_allowed: I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_TRACKS_PER_CUE,
            });
        }
        for (locale, track) in &self.tracks {
            validate_i18n_voiceover_dubbing_locale_tag(locale)?;
            track.validate(&self.cue_id, locale, self.master_duration_ms, policy)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nVoiceoverDubbingBaselineSnapshot {
    pub workspace_id: String,
    pub revision: u64,
    pub master_locale: String,
    pub budget_policy: I18nVoiceoverBudgetPolicy,
    pub locked_master_locales: BTreeSet<String>,
    pub protected_speaker_voices: BTreeMap<String, BTreeSet<String>>,
    pub cues: BTreeMap<String, I18nVoiceoverDubbingCueSpec>,
}

impl I18nVoiceoverDubbingBaselineSnapshot {
    pub fn validate(&self) -> Result<(), I18nVoiceoverDubbingDeltaPatchStoreError> {
        validate_identifier(
            "workspace_id",
            &self.workspace_id,
            1,
            I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_WORKSPACE_ID_LEN,
        )?;
        validate_i18n_voiceover_dubbing_locale_tag(&self.master_locale)?;
        self.budget_policy.validate()?;

        if self.locked_master_locales.len()
            > I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_LOCKED_MASTER_LOCALES
        {
            return Err(I18nVoiceoverDubbingDeltaPatchStoreError::LimitExceeded {
                field: "locked_master_locales",
                found: self.locked_master_locales.len(),
                max_allowed: I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_LOCKED_MASTER_LOCALES,
            });
        }
        for locale in &self.locked_master_locales {
            validate_i18n_voiceover_dubbing_locale_tag(locale)?;
        }

        if self.protected_speaker_voices.len()
            > I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_PROTECTED_SPEAKERS
        {
            return Err(I18nVoiceoverDubbingDeltaPatchStoreError::LimitExceeded {
                field: "protected_speaker_voices",
                found: self.protected_speaker_voices.len(),
                max_allowed: I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_PROTECTED_SPEAKERS,
            });
        }
        for (speaker_id, voices) in &self.protected_speaker_voices {
            validate_identifier(
                "speaker_id",
                speaker_id,
                1,
                I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_SPEAKER_ID_LEN,
            )?;
            if voices.len() > I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_PROTECTED_VOICES_PER_SPEAKER {
                return Err(I18nVoiceoverDubbingDeltaPatchStoreError::LimitExceeded {
                    field: "protected_voices_per_speaker",
                    found: voices.len(),
                    max_allowed:
                        I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_PROTECTED_VOICES_PER_SPEAKER,
                });
            }
            for actor_id in voices {
                validate_identifier(
                    "voice_actor_id",
                    actor_id,
                    1,
                    I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_VOICE_ACTOR_ID_LEN,
                )?;
            }
        }

        if self.cues.len() > I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_CUES {
            return Err(I18nVoiceoverDubbingDeltaPatchStoreError::LimitExceeded {
                field: "cues",
                found: self.cues.len(),
                max_allowed: I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_CUES,
            });
        }
        for (cue_id, cue) in &self.cues {
            if cue.cue_id != *cue_id {
                return Err(I18nVoiceoverDubbingDeltaPatchStoreError::InvalidField {
                    field: "cues",
                    message: format!(
                        "cue map key `{cue_id}` does not match spec cue_id `{}`",
                        cue.cue_id
                    ),
                });
            }
            cue.validate(&self.budget_policy)?;
        }
        Ok(())
    }

    pub fn compute_digest_hex(&self) -> Result<String, I18nVoiceoverDubbingDeltaPatchStoreError> {
        self.validate()?;
        let mut hasher = blake3::Hasher::new();
        hasher.update(I18N_VOICEOVER_DUBBING_DELTA_PATCH_BASELINE_DIGEST_DOMAIN);
        hash_str(&mut hasher, &self.workspace_id);
        hash_u64(&mut hasher, self.revision);
        hash_str(&mut hasher, &self.master_locale);
        hash_budget_policy(&mut hasher, &self.budget_policy);
        hash_str_set(&mut hasher, &self.locked_master_locales);
        hash_protected_speaker_voices(&mut hasher, &self.protected_speaker_voices);
        hash_u64(&mut hasher, self.cues.len() as u64);
        for (cue_id, cue) in &self.cues {
            hash_str(&mut hasher, cue_id);
            hash_cue_spec(&mut hasher, cue);
        }
        Ok(encode_hex(hasher.finalize().as_bytes()))
    }

    #[must_use]
    pub fn is_master_locale_locked(&self, locale: &str) -> bool {
        self.locked_master_locales.contains(locale)
    }

    #[must_use]
    pub fn is_speaker_voice_protected(&self, speaker_id: &str, voice_actor_id: &str) -> bool {
        self.protected_speaker_voices
            .get(speaker_id)
            .is_some_and(|voices| voices.is_empty() || voices.contains(voice_actor_id))
    }
}

// ============================================================================
// Delta & Audit Types
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nVoiceoverDubbingDeltaOpKind {
    Add,
    Modify,
    Remove,
}

impl I18nVoiceoverDubbingDeltaOpKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "Add",
            Self::Modify => "Modify",
            Self::Remove => "Remove",
        }
    }

    pub fn from_str_strict(raw: &str) -> Result<Self, I18nVoiceoverDubbingDeltaPatchStoreError> {
        match raw {
            "Add" => Ok(Self::Add),
            "Modify" => Ok(Self::Modify),
            "Remove" => Ok(Self::Remove),
            other => Err(I18nVoiceoverDubbingDeltaPatchStoreError::InvalidField {
                field: "op",
                message: format!("unknown delta op {other:?}"),
            }),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nVoiceoverDubbingProtectedOpKind {
    Add,
    Remove,
}

impl I18nVoiceoverDubbingProtectedOpKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "Add",
            Self::Remove => "Remove",
        }
    }

    pub fn from_str_strict(raw: &str) -> Result<Self, I18nVoiceoverDubbingDeltaPatchStoreError> {
        match raw {
            "Add" => Ok(Self::Add),
            "Remove" => Ok(Self::Remove),
            other => Err(I18nVoiceoverDubbingDeltaPatchStoreError::InvalidField {
                field: "protected_op",
                message: format!("unknown protected op {other:?}"),
            }),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nVoiceoverMasterLocaleDelta {
    pub before_locale: String,
    pub after_locale: String,
}

impl I18nVoiceoverMasterLocaleDelta {
    pub fn validate(&self) -> Result<(), I18nVoiceoverDubbingDeltaPatchStoreError> {
        validate_i18n_voiceover_dubbing_locale_tag(&self.before_locale)?;
        validate_i18n_voiceover_dubbing_locale_tag(&self.after_locale)?;
        if self.before_locale == self.after_locale {
            return Err(I18nVoiceoverDubbingDeltaPatchStoreError::InvalidField {
                field: "master_locale_delta",
                message: String::from("before_locale and after_locale must differ"),
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nVoiceoverBudgetPolicyDelta {
    pub before_policy: I18nVoiceoverBudgetPolicy,
    pub after_policy: I18nVoiceoverBudgetPolicy,
}

impl I18nVoiceoverBudgetPolicyDelta {
    pub fn validate(&self) -> Result<(), I18nVoiceoverDubbingDeltaPatchStoreError> {
        self.before_policy.validate()?;
        self.after_policy.validate()?;
        if self.before_policy == self.after_policy {
            return Err(I18nVoiceoverDubbingDeltaPatchStoreError::InvalidField {
                field: "budget_policy_delta",
                message: String::from("before_policy and after_policy must differ"),
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nVoiceoverLockedMasterLocaleDelta {
    pub op: I18nVoiceoverDubbingProtectedOpKind,
    pub locale_tag: String,
}

impl I18nVoiceoverLockedMasterLocaleDelta {
    pub fn validate(&self) -> Result<(), I18nVoiceoverDubbingDeltaPatchStoreError> {
        validate_i18n_voiceover_dubbing_locale_tag(&self.locale_tag)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nVoiceoverProtectedSpeakerVoiceDelta {
    pub op: I18nVoiceoverDubbingDeltaOpKind,
    pub speaker_id: String,
    pub before_voices: Option<BTreeSet<String>>,
    pub after_voices: Option<BTreeSet<String>>,
}

impl I18nVoiceoverProtectedSpeakerVoiceDelta {
    pub fn validate(&self) -> Result<(), I18nVoiceoverDubbingDeltaPatchStoreError> {
        validate_identifier(
            "speaker_id",
            &self.speaker_id,
            1,
            I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_SPEAKER_ID_LEN,
        )?;
        let check_set =
            |voices: &BTreeSet<String>| -> Result<(), I18nVoiceoverDubbingDeltaPatchStoreError> {
                if voices.len()
                    > I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_PROTECTED_VOICES_PER_SPEAKER
                {
                    return Err(I18nVoiceoverDubbingDeltaPatchStoreError::LimitExceeded {
                        field: "protected_voices_per_speaker",
                        found: voices.len(),
                        max_allowed:
                            I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_PROTECTED_VOICES_PER_SPEAKER,
                    });
                }
                for actor in voices {
                    validate_identifier(
                        "voice_actor_id",
                        actor,
                        1,
                        I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_VOICE_ACTOR_ID_LEN,
                    )?;
                }
                Ok(())
            };
        match self.op {
            I18nVoiceoverDubbingDeltaOpKind::Add => {
                if self.before_voices.is_some() {
                    return Err(I18nVoiceoverDubbingDeltaPatchStoreError::InvalidField {
                        field: "protected_speaker_voice_deltas",
                        message: format!(
                            "Add delta for speaker `{}` must not carry before_voices",
                            self.speaker_id
                        ),
                    });
                }
                let Some(after) = &self.after_voices else {
                    return Err(I18nVoiceoverDubbingDeltaPatchStoreError::InvalidField {
                        field: "protected_speaker_voice_deltas",
                        message: format!(
                            "Add delta for speaker `{}` requires after_voices",
                            self.speaker_id
                        ),
                    });
                };
                check_set(after)?;
            }
            I18nVoiceoverDubbingDeltaOpKind::Modify => {
                let (Some(before), Some(after)) = (&self.before_voices, &self.after_voices) else {
                    return Err(I18nVoiceoverDubbingDeltaPatchStoreError::InvalidField {
                        field: "protected_speaker_voice_deltas",
                        message: format!(
                            "Modify delta for speaker `{}` requires both before_voices and after_voices",
                            self.speaker_id
                        ),
                    });
                };
                if before == after {
                    return Err(I18nVoiceoverDubbingDeltaPatchStoreError::InvalidField {
                        field: "protected_speaker_voice_deltas",
                        message: format!(
                            "Modify delta for speaker `{}` has identical before and after sets",
                            self.speaker_id
                        ),
                    });
                }
                check_set(before)?;
                check_set(after)?;
            }
            I18nVoiceoverDubbingDeltaOpKind::Remove => {
                if self.after_voices.is_some() {
                    return Err(I18nVoiceoverDubbingDeltaPatchStoreError::InvalidField {
                        field: "protected_speaker_voice_deltas",
                        message: format!(
                            "Remove delta for speaker `{}` must not carry after_voices",
                            self.speaker_id
                        ),
                    });
                }
                let Some(before) = &self.before_voices else {
                    return Err(I18nVoiceoverDubbingDeltaPatchStoreError::InvalidField {
                        field: "protected_speaker_voice_deltas",
                        message: format!(
                            "Remove delta for speaker `{}` requires before_voices",
                            self.speaker_id
                        ),
                    });
                };
                check_set(before)?;
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nVoiceoverDubbingCueDelta {
    pub op: I18nVoiceoverDubbingDeltaOpKind,
    pub cue_id: String,
    pub before: Option<I18nVoiceoverDubbingCueSpec>,
    pub after: Option<I18nVoiceoverDubbingCueSpec>,
}

impl I18nVoiceoverDubbingCueDelta {
    pub fn validate(
        &self,
        before_policy: &I18nVoiceoverBudgetPolicy,
        after_policy: &I18nVoiceoverBudgetPolicy,
    ) -> Result<(), I18nVoiceoverDubbingDeltaPatchStoreError> {
        validate_i18n_voiceover_dubbing_cue_id(&self.cue_id)?;
        match self.op {
            I18nVoiceoverDubbingDeltaOpKind::Add => {
                if self.before.is_some() {
                    return Err(I18nVoiceoverDubbingDeltaPatchStoreError::InvalidField {
                        field: "cue_deltas",
                        message: format!(
                            "Add delta for cue `{}` must not carry before",
                            self.cue_id
                        ),
                    });
                }
                let Some(after) = &self.after else {
                    return Err(I18nVoiceoverDubbingDeltaPatchStoreError::InvalidField {
                        field: "cue_deltas",
                        message: format!("Add delta for cue `{}` requires after", self.cue_id),
                    });
                };
                if after.cue_id != self.cue_id {
                    return Err(I18nVoiceoverDubbingDeltaPatchStoreError::InvalidField {
                        field: "cue_deltas",
                        message: format!(
                            "Add delta cue_id `{}` mismatches after.cue_id `{}`",
                            self.cue_id, after.cue_id
                        ),
                    });
                }
                after.validate(after_policy)?;
            }
            I18nVoiceoverDubbingDeltaOpKind::Modify => {
                let (Some(before), Some(after)) = (&self.before, &self.after) else {
                    return Err(I18nVoiceoverDubbingDeltaPatchStoreError::InvalidField {
                        field: "cue_deltas",
                        message: format!(
                            "Modify delta for cue `{}` requires both before and after",
                            self.cue_id
                        ),
                    });
                };
                if before.cue_id != self.cue_id || after.cue_id != self.cue_id {
                    return Err(I18nVoiceoverDubbingDeltaPatchStoreError::InvalidField {
                        field: "cue_deltas",
                        message: format!(
                            "Modify delta cue_id `{}` mismatches inner cue_id",
                            self.cue_id
                        ),
                    });
                }
                if before == after {
                    return Err(I18nVoiceoverDubbingDeltaPatchStoreError::InvalidField {
                        field: "cue_deltas",
                        message: format!("Modify delta for cue `{}` has no changes", self.cue_id),
                    });
                }
                before.validate(before_policy)?;
                after.validate(after_policy)?;
            }
            I18nVoiceoverDubbingDeltaOpKind::Remove => {
                if self.after.is_some() {
                    return Err(I18nVoiceoverDubbingDeltaPatchStoreError::InvalidField {
                        field: "cue_deltas",
                        message: format!(
                            "Remove delta for cue `{}` must not carry after",
                            self.cue_id
                        ),
                    });
                }
                let Some(before) = &self.before else {
                    return Err(I18nVoiceoverDubbingDeltaPatchStoreError::InvalidField {
                        field: "cue_deltas",
                        message: format!("Remove delta for cue `{}` requires before", self.cue_id),
                    });
                };
                if before.cue_id != self.cue_id {
                    return Err(I18nVoiceoverDubbingDeltaPatchStoreError::InvalidField {
                        field: "cue_deltas",
                        message: format!(
                            "Remove delta cue_id `{}` mismatches before.cue_id `{}`",
                            self.cue_id, before.cue_id
                        ),
                    });
                }
                before.validate(before_policy)?;
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nVoiceoverDubbingDeltaPreflightVerdict {
    Approved,
    RequiresApproval,
    Blocked,
}

impl I18nVoiceoverDubbingDeltaPreflightVerdict {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approved => "Approved",
            Self::RequiresApproval => "RequiresApproval",
            Self::Blocked => "Blocked",
        }
    }

    pub fn from_str_strict(raw: &str) -> Result<Self, I18nVoiceoverDubbingDeltaPatchStoreError> {
        match raw {
            "Approved" => Ok(Self::Approved),
            "RequiresApproval" => Ok(Self::RequiresApproval),
            "Blocked" => Ok(Self::Blocked),
            other => Err(I18nVoiceoverDubbingDeltaPatchStoreError::InvalidField {
                field: "verdict",
                message: format!("unknown preflight verdict {other:?}"),
            }),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nVoiceoverDubbingDeltaAuditSeverity {
    Info,
    Warning,
    Critical,
}

impl I18nVoiceoverDubbingDeltaAuditSeverity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "Info",
            Self::Warning => "Warning",
            Self::Critical => "Critical",
        }
    }

    pub fn from_str_strict(raw: &str) -> Result<Self, I18nVoiceoverDubbingDeltaPatchStoreError> {
        match raw {
            "Info" => Ok(Self::Info),
            "Warning" => Ok(Self::Warning),
            "Critical" => Ok(Self::Critical),
            other => Err(I18nVoiceoverDubbingDeltaPatchStoreError::InvalidField {
                field: "severity",
                message: format!("unknown audit severity {other:?}"),
            }),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nVoiceoverDubbingDeltaAuditFinding {
    pub code: String,
    pub severity: I18nVoiceoverDubbingDeltaAuditSeverity,
    pub target: String,
    pub message: String,
}

impl I18nVoiceoverDubbingDeltaAuditFinding {
    pub fn validate(&self) -> Result<(), I18nVoiceoverDubbingDeltaPatchStoreError> {
        validate_identifier("finding.code", &self.code, 1, 64)?;
        validate_text_field("finding.target", &self.target, 1, 256)?;
        validate_text_field(
            "finding.message",
            &self.message,
            1,
            I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_TEXT_LEN,
        )?;
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nVoiceoverDubbingDeltaPreflightAudit {
    pub verdict: I18nVoiceoverDubbingDeltaPreflightVerdict,
    pub findings: Vec<I18nVoiceoverDubbingDeltaAuditFinding>,
}

impl I18nVoiceoverDubbingDeltaPreflightAudit {
    pub fn validate(&self) -> Result<(), I18nVoiceoverDubbingDeltaPatchStoreError> {
        if self.findings.len() > I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_AUDIT_FINDINGS {
            return Err(I18nVoiceoverDubbingDeltaPatchStoreError::LimitExceeded {
                field: "preflight_audit.findings",
                found: self.findings.len(),
                max_allowed: I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_AUDIT_FINDINGS,
            });
        }
        for finding in &self.findings {
            finding.validate()?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct I18nVoiceoverDubbingDeltaApprovalOptions {
    pub allow_locked_master_locale_mutation: bool,
    pub allow_protected_speaker_voice_mutation: bool,
    pub approval_token: Option<String>,
    pub required_approval_token: Option<String>,
}

impl I18nVoiceoverDubbingDeltaApprovalOptions {
    #[must_use]
    pub fn with_approval_token(mut self, token: impl Into<String>) -> Self {
        self.approval_token = Some(token.into());
        self
    }

    #[must_use]
    pub fn with_locked_master_locale_approval(mut self, token: impl Into<String>) -> Self {
        self.allow_locked_master_locale_mutation = true;
        self.approval_token = Some(token.into());
        self
    }

    #[must_use]
    pub fn with_protected_speaker_voice_approval(mut self, token: impl Into<String>) -> Self {
        self.allow_protected_speaker_voice_mutation = true;
        self.approval_token = Some(token.into());
        self
    }

    #[must_use]
    pub fn require_approval_token(mut self, expected_token: impl Into<String>) -> Self {
        self.required_approval_token = Some(expected_token.into());
        self
    }

    #[must_use]
    pub fn allow_all() -> Self {
        Self {
            allow_locked_master_locale_mutation: true,
            allow_protected_speaker_voice_mutation: true,
            approval_token: Some(String::from("approved-all-voiceover-ops")),
            required_approval_token: None,
        }
    }

    fn verify_token(&self) -> Result<(), String> {
        let Some(token) = self.approval_token.as_deref() else {
            return Err(String::from("missing explicit approval_token"));
        };
        if let Err(err) = validate_i18n_voiceover_dubbing_approval_token(token) {
            return Err(err.to_string());
        }
        if let Some(expected) = self.required_approval_token.as_deref() {
            if let Err(err) = validate_i18n_voiceover_dubbing_approval_token(expected) {
                return Err(format!("invalid required_approval_token: {err}"));
            }
            if token != expected {
                return Err(String::from(
                    "approval_token does not match required_approval_token",
                ));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nVoiceoverDubbingDeltaPatchStats {
    pub master_locale_changed: bool,
    pub budget_policy_changed: bool,
    pub added_cues: usize,
    pub modified_cues: usize,
    pub removed_cues: usize,
    pub added_tracks: usize,
    pub modified_tracks: usize,
    pub removed_tracks: usize,
    pub locked_master_locale_changes: usize,
    pub protected_speaker_voice_changes: usize,
    pub total_changes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nVoiceoverDubbingDeltaPatchBuildParams {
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
    pub budget_policy: I18nVoiceoverBudgetPolicy,
    pub locked_master_locales: BTreeSet<String>,
    pub protected_speaker_voices: BTreeMap<String, BTreeSet<String>>,
    pub master_locale_delta: Option<I18nVoiceoverMasterLocaleDelta>,
    pub budget_policy_delta: Option<I18nVoiceoverBudgetPolicyDelta>,
    pub cue_deltas: BTreeMap<String, I18nVoiceoverDubbingCueDelta>,
    pub locked_master_locale_deltas: BTreeMap<String, I18nVoiceoverLockedMasterLocaleDelta>,
    pub protected_speaker_voice_deltas: BTreeMap<String, I18nVoiceoverProtectedSpeakerVoiceDelta>,
    pub approval_notes: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nVoiceoverDubbingDeltaPatchSnapshot {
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
    pub budget_policy: I18nVoiceoverBudgetPolicy,
    pub locked_master_locales: BTreeSet<String>,
    pub protected_speaker_voices: BTreeMap<String, BTreeSet<String>>,
    pub master_locale_delta: Option<I18nVoiceoverMasterLocaleDelta>,
    pub budget_policy_delta: Option<I18nVoiceoverBudgetPolicyDelta>,
    pub cue_deltas: BTreeMap<String, I18nVoiceoverDubbingCueDelta>,
    pub locked_master_locale_deltas: BTreeMap<String, I18nVoiceoverLockedMasterLocaleDelta>,
    pub protected_speaker_voice_deltas: BTreeMap<String, I18nVoiceoverProtectedSpeakerVoiceDelta>,
    pub approval_notes: BTreeMap<String, String>,
    pub stats: I18nVoiceoverDubbingDeltaPatchStats,
    pub preflight_audit: I18nVoiceoverDubbingDeltaPreflightAudit,
    pub content_blake3_hex: String,
    pub audit_hash: String,
}

impl I18nVoiceoverDubbingDeltaPatchSnapshot {
    pub fn build(
        params: I18nVoiceoverDubbingDeltaPatchBuildParams,
    ) -> Result<Self, I18nVoiceoverDubbingDeltaPatchStoreError> {
        let stats = compute_stats(
            params.master_locale_delta.as_ref(),
            params.budget_policy_delta.as_ref(),
            &params.cue_deltas,
            &params.locked_master_locale_deltas,
            &params.protected_speaker_voice_deltas,
        );
        let preflight_audit = compute_preflight_audit(
            &params.locked_master_locales,
            &params.protected_speaker_voices,
            params.master_locale_delta.as_ref(),
            &params.cue_deltas,
            &params.locked_master_locale_deltas,
            &params.protected_speaker_voice_deltas,
        );
        let mut snapshot = Self {
            schema_version: I18N_VOICEOVER_DUBBING_DELTA_PATCH_SCHEMA_VERSION,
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
            budget_policy: params.budget_policy,
            locked_master_locales: params.locked_master_locales,
            protected_speaker_voices: params.protected_speaker_voices,
            master_locale_delta: params.master_locale_delta,
            budget_policy_delta: params.budget_policy_delta,
            cue_deltas: params.cue_deltas,
            locked_master_locale_deltas: params.locked_master_locale_deltas,
            protected_speaker_voice_deltas: params.protected_speaker_voice_deltas,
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
        base: &I18nVoiceoverDubbingBaselineSnapshot,
        target: &I18nVoiceoverDubbingBaselineSnapshot,
        approval_notes: BTreeMap<String, String>,
    ) -> Result<Self, I18nVoiceoverDubbingDeltaPatchStoreError> {
        base.validate()?;
        target.validate()?;
        if base.workspace_id != target.workspace_id {
            return Err(
                I18nVoiceoverDubbingDeltaPatchStoreError::WorkspaceMismatch {
                    expected: base.workspace_id.clone(),
                    actual: target.workspace_id.clone(),
                },
            );
        }

        let base_digest = base.compute_digest_hex()?;
        let target_digest = target.compute_digest_hex()?;

        let master_locale_delta = if base.master_locale != target.master_locale {
            Some(I18nVoiceoverMasterLocaleDelta {
                before_locale: base.master_locale.clone(),
                after_locale: target.master_locale.clone(),
            })
        } else {
            None
        };

        let budget_policy_delta = if base.budget_policy != target.budget_policy {
            Some(I18nVoiceoverBudgetPolicyDelta {
                before_policy: base.budget_policy,
                after_policy: target.budget_policy,
            })
        } else {
            None
        };

        let mut locked_master_locale_deltas = BTreeMap::new();
        for locale in target
            .locked_master_locales
            .difference(&base.locked_master_locales)
        {
            locked_master_locale_deltas.insert(
                locale.clone(),
                I18nVoiceoverLockedMasterLocaleDelta {
                    op: I18nVoiceoverDubbingProtectedOpKind::Add,
                    locale_tag: locale.clone(),
                },
            );
        }
        for locale in base
            .locked_master_locales
            .difference(&target.locked_master_locales)
        {
            locked_master_locale_deltas.insert(
                locale.clone(),
                I18nVoiceoverLockedMasterLocaleDelta {
                    op: I18nVoiceoverDubbingProtectedOpKind::Remove,
                    locale_tag: locale.clone(),
                },
            );
        }

        let mut protected_speaker_voice_deltas = BTreeMap::new();
        let all_speakers: BTreeSet<&String> = base
            .protected_speaker_voices
            .keys()
            .chain(target.protected_speaker_voices.keys())
            .collect();
        for speaker_id in all_speakers {
            match (
                base.protected_speaker_voices.get(speaker_id),
                target.protected_speaker_voices.get(speaker_id),
            ) {
                (None, Some(after)) => {
                    protected_speaker_voice_deltas.insert(
                        speaker_id.clone(),
                        I18nVoiceoverProtectedSpeakerVoiceDelta {
                            op: I18nVoiceoverDubbingDeltaOpKind::Add,
                            speaker_id: speaker_id.clone(),
                            before_voices: None,
                            after_voices: Some(after.clone()),
                        },
                    );
                }
                (Some(before), None) => {
                    protected_speaker_voice_deltas.insert(
                        speaker_id.clone(),
                        I18nVoiceoverProtectedSpeakerVoiceDelta {
                            op: I18nVoiceoverDubbingDeltaOpKind::Remove,
                            speaker_id: speaker_id.clone(),
                            before_voices: Some(before.clone()),
                            after_voices: None,
                        },
                    );
                }
                (Some(before), Some(after)) if before != after => {
                    protected_speaker_voice_deltas.insert(
                        speaker_id.clone(),
                        I18nVoiceoverProtectedSpeakerVoiceDelta {
                            op: I18nVoiceoverDubbingDeltaOpKind::Modify,
                            speaker_id: speaker_id.clone(),
                            before_voices: Some(before.clone()),
                            after_voices: Some(after.clone()),
                        },
                    );
                }
                _ => {}
            }
        }

        let mut cue_deltas = BTreeMap::new();
        for (cue_id, base_cue) in &base.cues {
            match target.cues.get(cue_id) {
                None => {
                    cue_deltas.insert(
                        cue_id.clone(),
                        I18nVoiceoverDubbingCueDelta {
                            op: I18nVoiceoverDubbingDeltaOpKind::Remove,
                            cue_id: cue_id.clone(),
                            before: Some(base_cue.clone()),
                            after: None,
                        },
                    );
                }
                Some(target_cue) if target_cue != base_cue => {
                    cue_deltas.insert(
                        cue_id.clone(),
                        I18nVoiceoverDubbingCueDelta {
                            op: I18nVoiceoverDubbingDeltaOpKind::Modify,
                            cue_id: cue_id.clone(),
                            before: Some(base_cue.clone()),
                            after: Some(target_cue.clone()),
                        },
                    );
                }
                _ => {}
            }
        }
        for (cue_id, target_cue) in &target.cues {
            if !base.cues.contains_key(cue_id) {
                cue_deltas.insert(
                    cue_id.clone(),
                    I18nVoiceoverDubbingCueDelta {
                        op: I18nVoiceoverDubbingDeltaOpKind::Add,
                        cue_id: cue_id.clone(),
                        before: None,
                        after: Some(target_cue.clone()),
                    },
                );
            }
        }

        Self::build(I18nVoiceoverDubbingDeltaPatchBuildParams {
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
            budget_policy: base.budget_policy,
            locked_master_locales: base.locked_master_locales.clone(),
            protected_speaker_voices: base.protected_speaker_voices.clone(),
            master_locale_delta,
            budget_policy_delta,
            cue_deltas,
            locked_master_locale_deltas,
            protected_speaker_voice_deltas,
            approval_notes,
        })
    }

    pub fn compute_content_blake3_hex(
        &self,
    ) -> Result<String, I18nVoiceoverDubbingDeltaPatchStoreError> {
        let mut hasher = blake3::Hasher::new();
        hasher.update(I18N_VOICEOVER_DUBBING_DELTA_PATCH_CONTENT_DIGEST_DOMAIN);
        hash_u32(&mut hasher, self.schema_version);
        hash_str(&mut hasher, &self.patch_id);
        hash_u64(&mut hasher, self.sequence);
        hash_str(&mut hasher, &self.workspace_id);
        hash_u64(&mut hasher, self.base_revision);
        hash_u64(&mut hasher, self.target_revision);
        hash_str(&mut hasher, &self.base_snapshot_blake3_hex);
        hash_str(&mut hasher, &self.target_snapshot_blake3_hex);
        hash_str(&mut hasher, &self.author);
        hash_str(&mut hasher, &self.reason);
        hash_budget_policy(&mut hasher, &self.budget_policy);
        hash_str_set(&mut hasher, &self.locked_master_locales);
        hash_protected_speaker_voices(&mut hasher, &self.protected_speaker_voices);

        match &self.master_locale_delta {
            Some(d) => {
                hasher.update(&[1]);
                hash_str(&mut hasher, &d.before_locale);
                hash_str(&mut hasher, &d.after_locale);
            }
            None => {
                hasher.update(&[0]);
            }
        }
        match &self.budget_policy_delta {
            Some(d) => {
                hasher.update(&[1]);
                hash_budget_policy(&mut hasher, &d.before_policy);
                hash_budget_policy(&mut hasher, &d.after_policy);
            }
            None => {
                hasher.update(&[0]);
            }
        }
        hash_u64(&mut hasher, self.cue_deltas.len() as u64);
        for (cue_id, delta) in &self.cue_deltas {
            hash_str(&mut hasher, cue_id);
            hash_cue_delta(&mut hasher, delta);
        }
        hash_u64(&mut hasher, self.locked_master_locale_deltas.len() as u64);
        for (locale, delta) in &self.locked_master_locale_deltas {
            hash_str(&mut hasher, locale);
            hash_str(&mut hasher, delta.op.as_str());
            hash_str(&mut hasher, &delta.locale_tag);
        }
        hash_u64(
            &mut hasher,
            self.protected_speaker_voice_deltas.len() as u64,
        );
        for (speaker, delta) in &self.protected_speaker_voice_deltas {
            hash_str(&mut hasher, speaker);
            hash_str(&mut hasher, delta.op.as_str());
            hash_str(&mut hasher, &delta.speaker_id);
            hash_opt_str_set(&mut hasher, delta.before_voices.as_ref());
            hash_opt_str_set(&mut hasher, delta.after_voices.as_ref());
        }
        hash_kv_map(&mut hasher, &self.approval_notes);
        hash_stats(&mut hasher, &self.stats);
        hash_preflight_audit(&mut hasher, &self.preflight_audit);
        Ok(encode_hex(hasher.finalize().as_bytes()))
    }

    pub fn compute_audit_hash(&self) -> Result<String, I18nVoiceoverDubbingDeltaPatchStoreError> {
        validate_digest_hex("content_blake3_hex", &self.content_blake3_hex)?;
        let prev = self
            .prev_audit_hash
            .as_deref()
            .unwrap_or(I18N_VOICEOVER_DUBBING_DELTA_PATCH_GENESIS_AUDIT_HASH_HEX);
        validate_digest_hex("prev_audit_hash", prev)?;

        let mut hasher = blake3::Hasher::new();
        hasher.update(I18N_VOICEOVER_DUBBING_DELTA_PATCH_AUDIT_CHAIN_DIGEST_DOMAIN);
        hash_u32(&mut hasher, self.schema_version);
        hash_u64(&mut hasher, self.sequence);
        hash_str(&mut hasher, &self.patch_id);
        hash_str(&mut hasher, &self.workspace_id);
        hash_str(&mut hasher, prev);
        hash_str(&mut hasher, &self.content_blake3_hex);
        Ok(encode_hex(hasher.finalize().as_bytes()))
    }

    fn validate_fields(&self) -> Result<(), I18nVoiceoverDubbingDeltaPatchStoreError> {
        if self.schema_version != I18N_VOICEOVER_DUBBING_DELTA_PATCH_SCHEMA_VERSION {
            return Err(
                I18nVoiceoverDubbingDeltaPatchStoreError::UnsupportedSchemaVersion {
                    found: self.schema_version,
                    expected: I18N_VOICEOVER_DUBBING_DELTA_PATCH_SCHEMA_VERSION,
                },
            );
        }
        validate_i18n_voiceover_dubbing_delta_patch_id(&self.patch_id)?;
        if self.sequence == 0 {
            return Err(I18nVoiceoverDubbingDeltaPatchStoreError::InvalidSequence {
                field: "sequence",
                value: self.sequence,
            });
        }
        validate_identifier(
            "workspace_id",
            &self.workspace_id,
            1,
            I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_WORKSPACE_ID_LEN,
        )?;
        validate_digest_hex("base_snapshot_blake3_hex", &self.base_snapshot_blake3_hex)?;
        validate_digest_hex(
            "target_snapshot_blake3_hex",
            &self.target_snapshot_blake3_hex,
        )?;
        if let Some(prev) = &self.prev_audit_hash {
            validate_digest_hex("prev_audit_hash", prev)?;
        }
        validate_text_field(
            "author",
            &self.author,
            1,
            I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_ACTOR_LEN,
        )?;
        validate_text_field(
            "reason",
            &self.reason,
            1,
            I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_TEXT_LEN,
        )?;
        self.budget_policy.validate()?;

        if self.locked_master_locales.len()
            > I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_LOCKED_MASTER_LOCALES
        {
            return Err(I18nVoiceoverDubbingDeltaPatchStoreError::LimitExceeded {
                field: "locked_master_locales",
                found: self.locked_master_locales.len(),
                max_allowed: I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_LOCKED_MASTER_LOCALES,
            });
        }
        for locale in &self.locked_master_locales {
            validate_i18n_voiceover_dubbing_locale_tag(locale)?;
        }

        if self.protected_speaker_voices.len()
            > I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_PROTECTED_SPEAKERS
        {
            return Err(I18nVoiceoverDubbingDeltaPatchStoreError::LimitExceeded {
                field: "protected_speaker_voices",
                found: self.protected_speaker_voices.len(),
                max_allowed: I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_PROTECTED_SPEAKERS,
            });
        }
        for (speaker_id, voices) in &self.protected_speaker_voices {
            validate_identifier(
                "speaker_id",
                speaker_id,
                1,
                I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_SPEAKER_ID_LEN,
            )?;
            if voices.len() > I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_PROTECTED_VOICES_PER_SPEAKER {
                return Err(I18nVoiceoverDubbingDeltaPatchStoreError::LimitExceeded {
                    field: "protected_voices_per_speaker",
                    found: voices.len(),
                    max_allowed:
                        I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_PROTECTED_VOICES_PER_SPEAKER,
                });
            }
            for actor in voices {
                validate_identifier(
                    "voice_actor_id",
                    actor,
                    1,
                    I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_VOICE_ACTOR_ID_LEN,
                )?;
            }
        }

        if let Some(d) = &self.master_locale_delta {
            d.validate()?;
        }
        let after_policy = if let Some(d) = &self.budget_policy_delta {
            d.validate()?;
            if d.before_policy != self.budget_policy {
                return Err(I18nVoiceoverDubbingDeltaPatchStoreError::InvalidField {
                    field: "budget_policy_delta",
                    message: String::from(
                        "budget_policy_delta.before_policy must match snapshot budget_policy",
                    ),
                });
            }
            d.after_policy
        } else {
            self.budget_policy
        };

        let total_delta_entries = self.cue_deltas.len()
            + self.locked_master_locale_deltas.len()
            + self.protected_speaker_voice_deltas.len();
        if total_delta_entries > I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_DELTAS {
            return Err(I18nVoiceoverDubbingDeltaPatchStoreError::LimitExceeded {
                field: "deltas",
                found: total_delta_entries,
                max_allowed: I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_DELTAS,
            });
        }

        for (cue_id, delta) in &self.cue_deltas {
            if delta.cue_id != *cue_id {
                return Err(I18nVoiceoverDubbingDeltaPatchStoreError::InvalidField {
                    field: "cue_deltas",
                    message: format!(
                        "map key `{cue_id}` mismatches delta.cue_id `{}`",
                        delta.cue_id
                    ),
                });
            }
            delta.validate(&self.budget_policy, &after_policy)?;
        }
        for (locale, delta) in &self.locked_master_locale_deltas {
            if delta.locale_tag != *locale {
                return Err(I18nVoiceoverDubbingDeltaPatchStoreError::InvalidField {
                    field: "locked_master_locale_deltas",
                    message: format!(
                        "map key `{locale}` mismatches delta.locale_tag `{}`",
                        delta.locale_tag
                    ),
                });
            }
            delta.validate()?;
        }
        for (speaker_id, delta) in &self.protected_speaker_voice_deltas {
            if delta.speaker_id != *speaker_id {
                return Err(I18nVoiceoverDubbingDeltaPatchStoreError::InvalidField {
                    field: "protected_speaker_voice_deltas",
                    message: format!(
                        "map key `{speaker_id}` mismatches delta.speaker_id `{}`",
                        delta.speaker_id
                    ),
                });
            }
            delta.validate()?;
        }

        validate_kv_map("approval_notes", &self.approval_notes)?;
        self.preflight_audit.validate()?;

        let expected_stats = compute_stats(
            self.master_locale_delta.as_ref(),
            self.budget_policy_delta.as_ref(),
            &self.cue_deltas,
            &self.locked_master_locale_deltas,
            &self.protected_speaker_voice_deltas,
        );
        if self.stats != expected_stats {
            return Err(I18nVoiceoverDubbingDeltaPatchStoreError::InvalidField {
                field: "stats",
                message: String::from("snapshot stats do not match recomputed delta statistics"),
            });
        }
        let expected_audit = compute_preflight_audit(
            &self.locked_master_locales,
            &self.protected_speaker_voices,
            self.master_locale_delta.as_ref(),
            &self.cue_deltas,
            &self.locked_master_locale_deltas,
            &self.protected_speaker_voice_deltas,
        );
        if self.preflight_audit != expected_audit {
            return Err(I18nVoiceoverDubbingDeltaPatchStoreError::InvalidField {
                field: "preflight_audit",
                message: String::from(
                    "snapshot preflight_audit does not match recomputed policy audit",
                ),
            });
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<(), I18nVoiceoverDubbingDeltaPatchStoreError> {
        self.validate_fields()?;
        let computed_content = self.compute_content_blake3_hex()?;
        if computed_content != self.content_blake3_hex {
            return Err(
                I18nVoiceoverDubbingDeltaPatchStoreError::IntegrityMismatch {
                    context: format!("content_blake3_hex for patch `{}`", self.patch_id),
                    expected: self.content_blake3_hex.clone(),
                    actual: computed_content,
                },
            );
        }
        let computed_audit = self.compute_audit_hash()?;
        if computed_audit != self.audit_hash {
            return Err(
                I18nVoiceoverDubbingDeltaPatchStoreError::IntegrityMismatch {
                    context: format!("audit_hash for patch `{}`", self.patch_id),
                    expected: self.audit_hash.clone(),
                    actual: computed_audit,
                },
            );
        }
        Ok(())
    }

    pub fn check_protected_approval(
        &self,
        options: &I18nVoiceoverDubbingDeltaApprovalOptions,
    ) -> Result<(), I18nVoiceoverDubbingDeltaPatchStoreError> {
        let locked_locales = collect_touched_locked_master_locales(
            &self.locked_master_locales,
            self.master_locale_delta.as_ref(),
            &self.cue_deltas,
            &self.locked_master_locale_deltas,
        );
        if !locked_locales.is_empty() {
            if !options.allow_locked_master_locale_mutation {
                return Err(
                    I18nVoiceoverDubbingDeltaPatchStoreError::LockedMasterLocaleMutationDenied {
                        locales: locked_locales,
                        reason: String::from("allow_locked_master_locale_mutation is false"),
                    },
                );
            }
            if let Err(reason) = options.verify_token() {
                return Err(
                    I18nVoiceoverDubbingDeltaPatchStoreError::LockedMasterLocaleMutationDenied {
                        locales: locked_locales,
                        reason,
                    },
                );
            }
        }

        let protected_voices = collect_touched_protected_speaker_voices(
            &self.protected_speaker_voices,
            &self.cue_deltas,
            &self.protected_speaker_voice_deltas,
        );
        if !protected_voices.is_empty() {
            if !options.allow_protected_speaker_voice_mutation {
                return Err(
                    I18nVoiceoverDubbingDeltaPatchStoreError::ProtectedSpeakerVoiceMutationDenied {
                        speakers: protected_voices,
                        reason: String::from("allow_protected_speaker_voice_mutation is false"),
                    },
                );
            }
            if let Err(reason) = options.verify_token() {
                return Err(
                    I18nVoiceoverDubbingDeltaPatchStoreError::ProtectedSpeakerVoiceMutationDenied {
                        speakers: protected_voices,
                        reason,
                    },
                );
            }
        }
        Ok(())
    }

    pub fn apply_to_baseline(
        &self,
        base: &I18nVoiceoverDubbingBaselineSnapshot,
        options: &I18nVoiceoverDubbingDeltaApprovalOptions,
    ) -> Result<I18nVoiceoverDubbingBaselineSnapshot, I18nVoiceoverDubbingDeltaPatchStoreError>
    {
        self.validate()?;
        base.validate()?;
        if base.workspace_id != self.workspace_id {
            return Err(
                I18nVoiceoverDubbingDeltaPatchStoreError::WorkspaceMismatch {
                    expected: self.workspace_id.clone(),
                    actual: base.workspace_id.clone(),
                },
            );
        }
        let base_digest = base.compute_digest_hex()?;
        if base_digest != self.base_snapshot_blake3_hex {
            return Err(
                I18nVoiceoverDubbingDeltaPatchStoreError::BaseDigestMismatch {
                    expected: self.base_snapshot_blake3_hex.clone(),
                    actual: base_digest,
                },
            );
        }

        self.check_protected_approval(options)?;

        let mut next = base.clone();
        next.revision = self.target_revision;

        if let Some(delta) = &self.master_locale_delta {
            if next.master_locale != delta.before_locale {
                return Err(I18nVoiceoverDubbingDeltaPatchStoreError::ApplyConflict {
                    reason: format!(
                        "master_locale mismatch: expected `{}`, found `{}`",
                        delta.before_locale, next.master_locale
                    ),
                });
            }
            next.master_locale = delta.after_locale.clone();
        }

        if let Some(delta) = &self.budget_policy_delta {
            if next.budget_policy != delta.before_policy {
                return Err(I18nVoiceoverDubbingDeltaPatchStoreError::ApplyConflict {
                    reason: String::from("budget_policy does not match expected before_policy"),
                });
            }
            next.budget_policy = delta.after_policy;
        }

        for delta in self.locked_master_locale_deltas.values() {
            match delta.op {
                I18nVoiceoverDubbingProtectedOpKind::Add => {
                    if !next.locked_master_locales.insert(delta.locale_tag.clone()) {
                        return Err(I18nVoiceoverDubbingDeltaPatchStoreError::ApplyConflict {
                            reason: format!(
                                "locked master locale `{}` already exists",
                                delta.locale_tag
                            ),
                        });
                    }
                }
                I18nVoiceoverDubbingProtectedOpKind::Remove => {
                    if !next.locked_master_locales.remove(&delta.locale_tag) {
                        return Err(I18nVoiceoverDubbingDeltaPatchStoreError::ApplyConflict {
                            reason: format!(
                                "locked master locale `{}` not found for removal",
                                delta.locale_tag
                            ),
                        });
                    }
                }
            }
        }

        for delta in self.protected_speaker_voice_deltas.values() {
            match delta.op {
                I18nVoiceoverDubbingDeltaOpKind::Add => {
                    if next
                        .protected_speaker_voices
                        .contains_key(&delta.speaker_id)
                    {
                        return Err(I18nVoiceoverDubbingDeltaPatchStoreError::ApplyConflict {
                            reason: format!(
                                "protected speaker `{}` already exists",
                                delta.speaker_id
                            ),
                        });
                    }
                    if let Some(after) = &delta.after_voices {
                        next.protected_speaker_voices
                            .insert(delta.speaker_id.clone(), after.clone());
                    }
                }
                I18nVoiceoverDubbingDeltaOpKind::Modify => {
                    let Some(existing) = next.protected_speaker_voices.get(&delta.speaker_id)
                    else {
                        return Err(I18nVoiceoverDubbingDeltaPatchStoreError::ApplyConflict {
                            reason: format!(
                                "protected speaker `{}` not found for modification",
                                delta.speaker_id
                            ),
                        });
                    };
                    if delta.before_voices.as_ref() != Some(existing) {
                        return Err(I18nVoiceoverDubbingDeltaPatchStoreError::ApplyConflict {
                            reason: format!(
                                "protected speaker `{}` voice set mismatch on modification",
                                delta.speaker_id
                            ),
                        });
                    }
                    if let Some(after) = &delta.after_voices {
                        next.protected_speaker_voices
                            .insert(delta.speaker_id.clone(), after.clone());
                    }
                }
                I18nVoiceoverDubbingDeltaOpKind::Remove => {
                    let Some(existing) = next.protected_speaker_voices.get(&delta.speaker_id)
                    else {
                        return Err(I18nVoiceoverDubbingDeltaPatchStoreError::ApplyConflict {
                            reason: format!(
                                "protected speaker `{}` not found for removal",
                                delta.speaker_id
                            ),
                        });
                    };
                    if delta.before_voices.as_ref() != Some(existing) {
                        return Err(I18nVoiceoverDubbingDeltaPatchStoreError::ApplyConflict {
                            reason: format!(
                                "protected speaker `{}` voice set mismatch on removal",
                                delta.speaker_id
                            ),
                        });
                    }
                    next.protected_speaker_voices.remove(&delta.speaker_id);
                }
            }
        }

        for delta in self.cue_deltas.values() {
            match delta.op {
                I18nVoiceoverDubbingDeltaOpKind::Add => {
                    if next.cues.contains_key(&delta.cue_id) {
                        return Err(I18nVoiceoverDubbingDeltaPatchStoreError::ApplyConflict {
                            reason: format!("cue `{}` already exists", delta.cue_id),
                        });
                    }
                    if let Some(after) = &delta.after {
                        next.cues.insert(delta.cue_id.clone(), after.clone());
                    }
                }
                I18nVoiceoverDubbingDeltaOpKind::Modify => {
                    let Some(existing) = next.cues.get(&delta.cue_id) else {
                        return Err(I18nVoiceoverDubbingDeltaPatchStoreError::ApplyConflict {
                            reason: format!("cue `{}` not found for modification", delta.cue_id),
                        });
                    };
                    if delta.before.as_ref() != Some(existing) {
                        return Err(I18nVoiceoverDubbingDeltaPatchStoreError::ApplyConflict {
                            reason: format!(
                                "cue `{}` content mismatch on modification",
                                delta.cue_id
                            ),
                        });
                    }
                    if let Some(after) = &delta.after {
                        next.cues.insert(delta.cue_id.clone(), after.clone());
                    }
                }
                I18nVoiceoverDubbingDeltaOpKind::Remove => {
                    let Some(existing) = next.cues.get(&delta.cue_id) else {
                        return Err(I18nVoiceoverDubbingDeltaPatchStoreError::ApplyConflict {
                            reason: format!("cue `{}` not found for removal", delta.cue_id),
                        });
                    };
                    if delta.before.as_ref() != Some(existing) {
                        return Err(I18nVoiceoverDubbingDeltaPatchStoreError::ApplyConflict {
                            reason: format!("cue `{}` content mismatch on removal", delta.cue_id),
                        });
                    }
                    next.cues.remove(&delta.cue_id);
                }
            }
        }

        next.validate()?;
        let next_digest = next.compute_digest_hex()?;
        if next_digest != self.target_snapshot_blake3_hex {
            return Err(
                I18nVoiceoverDubbingDeltaPatchStoreError::TargetDigestMismatch {
                    expected: self.target_snapshot_blake3_hex.clone(),
                    actual: next_digest,
                },
            );
        }
        Ok(next)
    }

    pub fn to_canonical_ron(&self) -> Result<String, I18nVoiceoverDubbingDeltaPatchStoreError> {
        to_canonical_i18n_voiceover_dubbing_delta_patch_ron(self)
    }

    pub fn to_canonical_ron_into(
        &self,
        out: &mut String,
    ) -> Result<(), I18nVoiceoverDubbingDeltaPatchStoreError> {
        to_canonical_i18n_voiceover_dubbing_delta_patch_ron_into(self, out)
    }

    pub fn to_canonical_json(&self) -> Result<String, I18nVoiceoverDubbingDeltaPatchStoreError> {
        to_canonical_i18n_voiceover_dubbing_delta_patch_json(self)
    }

    pub fn to_canonical_json_into(
        &self,
        out: &mut String,
    ) -> Result<(), I18nVoiceoverDubbingDeltaPatchStoreError> {
        to_canonical_i18n_voiceover_dubbing_delta_patch_json_into(self, out)
    }
}

// ============================================================================
// Store Config, Fault Injection, Reports & Errors
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct I18nVoiceoverDubbingDeltaPatchStoreConfig {
    pub max_history: usize,
    pub max_quarantine: usize,
    pub max_payload_bytes: usize,
}

impl Default for I18nVoiceoverDubbingDeltaPatchStoreConfig {
    fn default() -> Self {
        Self {
            max_history: I18N_VOICEOVER_DUBBING_DELTA_PATCH_DEFAULT_MAX_HISTORY,
            max_quarantine: I18N_VOICEOVER_DUBBING_DELTA_PATCH_DEFAULT_MAX_QUARANTINE,
            max_payload_bytes: I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        }
    }
}

impl I18nVoiceoverDubbingDeltaPatchStoreConfig {
    pub const fn validate(&self) -> Result<(), I18nVoiceoverDubbingDeltaPatchStoreError> {
        if self.max_history > I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_HISTORY_LIMIT {
            return Err(I18nVoiceoverDubbingDeltaPatchStoreError::InvalidConfig {
                field: "max_history",
                value: self.max_history,
                max_allowed: I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_HISTORY_LIMIT,
            });
        }
        if self.max_quarantine > I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_QUARANTINE_LIMIT {
            return Err(I18nVoiceoverDubbingDeltaPatchStoreError::InvalidConfig {
                field: "max_quarantine",
                value: self.max_quarantine,
                max_allowed: I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_QUARANTINE_LIMIT,
            });
        }
        if self.max_payload_bytes == 0
            || self.max_payload_bytes > I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_PAYLOAD_BYTES
        {
            return Err(I18nVoiceoverDubbingDeltaPatchStoreError::InvalidConfig {
                field: "max_payload_bytes",
                value: self.max_payload_bytes,
                max_allowed: I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_PAYLOAD_BYTES,
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum I18nVoiceoverDubbingDeltaPatchFaultInjection {
    #[default]
    None,
    FailBeforeWrite,
    FailAfterTempSync,
    FailDuringBackupSwap,
    FailReadbackVerify,
    SimulateHalfWriteCrash,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum I18nVoiceoverDubbingDeltaPatchRecoverySource {
    Active,
    Backup,
    History,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nVoiceoverDubbingDeltaPatchQuarantineRecord {
    pub original_path: String,
    pub quarantined_path: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nVoiceoverDubbingDeltaPatchSummary {
    pub patch_id: String,
    pub sequence: u64,
    pub workspace_id: String,
    pub base_revision: u64,
    pub target_revision: u64,
    pub total_changes: usize,
    pub verdict: I18nVoiceoverDubbingDeltaPreflightVerdict,
    pub content_blake3_hex: String,
    pub audit_hash: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum I18nVoiceoverDubbingDeltaPatchDiffKind {
    Added,
    Removed,
    Modified,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nVoiceoverDubbingDeltaPatchDiffEntry {
    pub scope: String,
    pub key: String,
    pub kind: I18nVoiceoverDubbingDeltaPatchDiffKind,
    pub from_summary: Option<String>,
    pub to_summary: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nVoiceoverDubbingDeltaPatchDiff {
    pub from_sequence: u64,
    pub to_sequence: u64,
    pub from_patch_id: String,
    pub to_patch_id: String,
    pub entries: Vec<I18nVoiceoverDubbingDeltaPatchDiffEntry>,
    pub diff_blake3_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nVoiceoverDubbingDeltaPatchSaveReport {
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
pub struct I18nVoiceoverDubbingDeltaPatchRecoveryReport {
    pub removed_temp_files: Vec<String>,
    pub cleaned_backups: Vec<String>,
    pub quarantined_files: Vec<I18nVoiceoverDubbingDeltaPatchQuarantineRecord>,
    pub pruned_quarantine_files: Vec<String>,
    pub restored_from: Option<I18nVoiceoverDubbingDeltaPatchRecoverySource>,
    pub active_sequence: Option<u64>,
}

impl I18nVoiceoverDubbingDeltaPatchRecoveryReport {
    #[must_use]
    pub fn had_recovery_actions(&self) -> bool {
        !self.removed_temp_files.is_empty()
            || !self.cleaned_backups.is_empty()
            || !self.quarantined_files.is_empty()
            || !self.pruned_quarantine_files.is_empty()
            || matches!(
                self.restored_from,
                Some(
                    I18nVoiceoverDubbingDeltaPatchRecoverySource::Backup
                        | I18nVoiceoverDubbingDeltaPatchRecoverySource::History
                )
            )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nVoiceoverDubbingDeltaPatchSafeLoadOutcome {
    pub snapshot: Option<I18nVoiceoverDubbingDeltaPatchSnapshot>,
    pub source: Option<I18nVoiceoverDubbingDeltaPatchRecoverySource>,
    pub recovery: I18nVoiceoverDubbingDeltaPatchRecoveryReport,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nVoiceoverDubbingDeltaPatchRollbackReport {
    pub previous_sequence: u64,
    pub restored_from_sequence: u64,
    pub restored_from_patch_id: String,
    pub new_sequence: u64,
    pub snapshot: I18nVoiceoverDubbingDeltaPatchSnapshot,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nVoiceoverDubbingAuditChainReport {
    pub verified_sequences: Vec<u64>,
    pub verified_patch_ids: Vec<String>,
    pub head_audit_hash: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nVoiceoverDubbingDeltaPatchReplayReport {
    pub initial_revision: u64,
    pub final_revision: u64,
    pub applied_sequences: Vec<u64>,
    pub applied_patch_ids: Vec<String>,
    pub head_audit_hash: String,
    pub resulting_snapshot: I18nVoiceoverDubbingBaselineSnapshot,
    pub resulting_digest_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum I18nVoiceoverDubbingDeltaPatchStoreError {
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
    InvalidConfig {
        field: &'static str,
        value: usize,
        max_allowed: usize,
    },
    InvalidField {
        field: &'static str,
        message: String,
    },
    InvalidBudgetPolicy {
        reason: String,
    },
    InvalidTrackBinding {
        cue_id: String,
        locale: String,
        reason: String,
    },
    LipSyncToleranceExceeded {
        cue_id: String,
        locale: String,
        offset_ms: u32,
        max_tolerance_ms: u32,
    },
    DurationBudgetExceeded {
        cue_id: String,
        locale: String,
        duration_ms: u32,
        min_allowed_ms: u32,
        max_allowed_ms: u32,
    },
    CompressionRatioOutOfRange {
        cue_id: String,
        locale: String,
        ratio_bps: u32,
        min_ratio_bps: u32,
        max_ratio_bps: u32,
    },
    LimitExceeded {
        field: &'static str,
        found: usize,
        max_allowed: usize,
    },
    PayloadTooLarge {
        context: &'static str,
        bytes: usize,
        max_bytes: usize,
    },
    WorkspaceMismatch {
        expected: String,
        actual: String,
    },
    BaseDigestMismatch {
        expected: String,
        actual: String,
    },
    TargetDigestMismatch {
        expected: String,
        actual: String,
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
    LockedMasterLocaleMutationDenied {
        locales: Vec<String>,
        reason: String,
    },
    ProtectedSpeakerVoiceMutationDenied {
        speakers: Vec<String>,
        reason: String,
    },
    ApplyConflict {
        reason: String,
    },
    NotFound {
        target: String,
    },
    FaultInjected {
        stage: &'static str,
        operation: &'static str,
    },
    Serialize {
        format: &'static str,
        message: String,
    },
    Deserialize {
        format: &'static str,
        context: String,
        message: String,
    },
    Io {
        operation: &'static str,
        path: String,
        message: String,
    },
}

impl I18nVoiceoverDubbingDeltaPatchStoreError {
    fn io(operation: &'static str, path: &Path, err: &std::io::Error) -> Self {
        Self::Io {
            operation,
            path: path.display().to_string(),
            message: err.to_string(),
        }
    }
}

impl fmt::Display for I18nVoiceoverDubbingDeltaPatchStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedSchemaVersion { found, expected } => {
                write!(
                    f,
                    "unsupported schema version: found {found}, expected {expected}"
                )
            }
            Self::InvalidSequence { field, value } => {
                write!(f, "invalid sequence for {field}: {value}")
            }
            Self::NonMonotonicSequence { current, proposed } => write!(
                f,
                "non-monotonic sequence: current {current}, proposed {proposed}"
            ),
            Self::DuplicatePatchId { patch_id } => {
                write!(f, "duplicate patch_id `{patch_id}`")
            }
            Self::InvalidConfig {
                field,
                value,
                max_allowed,
            } => write!(
                f,
                "invalid store config {field}={value} (max allowed {max_allowed})"
            ),
            Self::InvalidField { field, message } => {
                write!(f, "invalid field `{field}`: {message}")
            }
            Self::InvalidBudgetPolicy { reason } => {
                write!(f, "invalid voiceover budget policy: {reason}")
            }
            Self::InvalidTrackBinding {
                cue_id,
                locale,
                reason,
            } => write!(
                f,
                "invalid voiceover track binding cue `{cue_id}` locale `{locale}`: {reason}"
            ),
            Self::LipSyncToleranceExceeded {
                cue_id,
                locale,
                offset_ms,
                max_tolerance_ms,
            } => write!(
                f,
                "lip-sync tolerance exceeded for cue `{cue_id}` locale `{locale}`: {offset_ms}ms > {max_tolerance_ms}ms"
            ),
            Self::DurationBudgetExceeded {
                cue_id,
                locale,
                duration_ms,
                min_allowed_ms,
                max_allowed_ms,
            } => write!(
                f,
                "duration budget exceeded for cue `{cue_id}` locale `{locale}`: {duration_ms}ms outside [{min_allowed_ms}ms, {max_allowed_ms}ms]"
            ),
            Self::CompressionRatioOutOfRange {
                cue_id,
                locale,
                ratio_bps,
                min_ratio_bps,
                max_ratio_bps,
            } => write!(
                f,
                "compression ratio out of range for cue `{cue_id}` locale `{locale}`: {ratio_bps} bps outside [{min_ratio_bps}, {max_ratio_bps}]"
            ),
            Self::LimitExceeded {
                field,
                found,
                max_allowed,
            } => write!(f, "{field} count {found} exceeds max {max_allowed}"),
            Self::PayloadTooLarge {
                context,
                bytes,
                max_bytes,
            } => write!(
                f,
                "payload too large in {context}: {bytes} bytes exceeds max {max_bytes}"
            ),
            Self::WorkspaceMismatch { expected, actual } => {
                write!(
                    f,
                    "workspace_id mismatch: expected `{expected}`, found `{actual}`"
                )
            }
            Self::BaseDigestMismatch { expected, actual } => write!(
                f,
                "base snapshot digest mismatch: expected `{expected}`, found `{actual}`"
            ),
            Self::TargetDigestMismatch { expected, actual } => write!(
                f,
                "target snapshot digest mismatch: expected `{expected}`, found `{actual}`"
            ),
            Self::IntegrityMismatch {
                context,
                expected,
                actual,
            } => write!(
                f,
                "integrity mismatch in {context}: expected `{expected}`, actual `{actual}`"
            ),
            Self::AuditChainBroken {
                sequence,
                expected_prev_audit_hash,
                actual_prev_audit_hash,
            } => write!(
                f,
                "audit chain broken at sequence {sequence}: expected prev `{expected_prev_audit_hash}`, found `{actual_prev_audit_hash}`"
            ),
            Self::LockedMasterLocaleMutationDenied { locales, reason } => write!(
                f,
                "locked master locale mutation denied for [{}]: {reason}",
                locales.join(", ")
            ),
            Self::ProtectedSpeakerVoiceMutationDenied { speakers, reason } => write!(
                f,
                "protected speaker voice mutation denied for [{}]: {reason}",
                speakers.join(", ")
            ),
            Self::ApplyConflict { reason } => write!(f, "apply conflict: {reason}"),
            Self::NotFound { target } => write!(f, "not found: {target}"),
            Self::FaultInjected { stage, operation } => {
                write!(f, "fault injected at stage `{stage}` during `{operation}`")
            }
            Self::Serialize { format, message } => {
                write!(f, "failed to serialize {format}: {message}")
            }
            Self::Deserialize {
                format,
                context,
                message,
            } => write!(f, "failed to deserialize {format} ({context}): {message}"),
            Self::Io {
                operation,
                path,
                message,
            } => write!(f, "I/O error during {operation} on `{path}`: {message}"),
        }
    }
}

impl std::error::Error for I18nVoiceoverDubbingDeltaPatchStoreError {}

// ============================================================================
// Atomic Persistent Store
// ============================================================================

#[derive(Debug, Clone)]
pub struct I18nVoiceoverDubbingDeltaPatchStore {
    root_dir: PathBuf,
    config: I18nVoiceoverDubbingDeltaPatchStoreConfig,
}

impl I18nVoiceoverDubbingDeltaPatchStore {
    pub fn open(
        root_dir: impl AsRef<Path>,
    ) -> Result<Self, I18nVoiceoverDubbingDeltaPatchStoreError> {
        Self::open_with_config(
            root_dir,
            I18nVoiceoverDubbingDeltaPatchStoreConfig::default(),
        )
    }

    pub fn open_with_config(
        root_dir: impl AsRef<Path>,
        config: I18nVoiceoverDubbingDeltaPatchStoreConfig,
    ) -> Result<Self, I18nVoiceoverDubbingDeltaPatchStoreError> {
        config.validate()?;
        let store = Self {
            root_dir: root_dir.as_ref().to_path_buf(),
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
            .join(I18N_VOICEOVER_DUBBING_DELTA_PATCH_ACTIVE_FILE_NAME)
    }

    #[must_use]
    pub fn active_backup_path(&self) -> PathBuf {
        backup_path_for(&self.active_path())
    }

    #[must_use]
    pub fn history_dir(&self) -> PathBuf {
        self.root_dir
            .join(I18N_VOICEOVER_DUBBING_DELTA_PATCH_HISTORY_DIR_NAME)
    }

    #[must_use]
    pub fn quarantine_dir(&self) -> PathBuf {
        self.root_dir
            .join(I18N_VOICEOVER_DUBBING_DELTA_PATCH_QUARANTINE_DIR_NAME)
    }

    pub fn history_path(
        &self,
        sequence: u64,
    ) -> Result<PathBuf, I18nVoiceoverDubbingDeltaPatchStoreError> {
        if sequence == 0 {
            return Err(I18nVoiceoverDubbingDeltaPatchStoreError::InvalidSequence {
                field: "sequence",
                value: sequence,
            });
        }
        Ok(self.history_dir().join(format!(
            "seq_{sequence:020}.{I18N_VOICEOVER_DUBBING_DELTA_PATCH_FILE_EXTENSION}"
        )))
    }

    pub fn save_snapshot(
        &self,
        snapshot: &I18nVoiceoverDubbingDeltaPatchSnapshot,
    ) -> Result<I18nVoiceoverDubbingDeltaPatchSaveReport, I18nVoiceoverDubbingDeltaPatchStoreError>
    {
        self.save_snapshot_with_options_and_fault(
            snapshot,
            &I18nVoiceoverDubbingDeltaApprovalOptions::default(),
            I18nVoiceoverDubbingDeltaPatchFaultInjection::None,
        )
    }

    pub fn save_snapshot_with_options(
        &self,
        snapshot: &I18nVoiceoverDubbingDeltaPatchSnapshot,
        options: &I18nVoiceoverDubbingDeltaApprovalOptions,
    ) -> Result<I18nVoiceoverDubbingDeltaPatchSaveReport, I18nVoiceoverDubbingDeltaPatchStoreError>
    {
        self.save_snapshot_with_options_and_fault(
            snapshot,
            options,
            I18nVoiceoverDubbingDeltaPatchFaultInjection::None,
        )
    }

    pub fn save_snapshot_with_fault(
        &self,
        snapshot: &I18nVoiceoverDubbingDeltaPatchSnapshot,
        fault: I18nVoiceoverDubbingDeltaPatchFaultInjection,
    ) -> Result<I18nVoiceoverDubbingDeltaPatchSaveReport, I18nVoiceoverDubbingDeltaPatchStoreError>
    {
        self.save_snapshot_with_options_and_fault(
            snapshot,
            &I18nVoiceoverDubbingDeltaApprovalOptions::default(),
            fault,
        )
    }

    pub fn save_snapshot_with_options_and_fault(
        &self,
        snapshot: &I18nVoiceoverDubbingDeltaPatchSnapshot,
        options: &I18nVoiceoverDubbingDeltaApprovalOptions,
        fault: I18nVoiceoverDubbingDeltaPatchFaultInjection,
    ) -> Result<I18nVoiceoverDubbingDeltaPatchSaveReport, I18nVoiceoverDubbingDeltaPatchStoreError>
    {
        snapshot.validate()?;
        // Pre-flight approval gate runs BEFORE any disk write, sequence advance, or audit chain mutation.
        snapshot.check_protected_approval(options)?;
        self.ensure_layout()?;

        let active_path = self.active_path();
        let existing = match fs::read(&active_path) {
            Ok(bytes) => {
                self.check_payload_size("active_snapshot", bytes.len())?;
                let ctx = active_path.display().to_string();
                let doc = parse_i18n_voiceover_dubbing_delta_patch_ron_bytes(&bytes, &ctx)?;
                if snapshot.sequence <= doc.sequence {
                    return Err(
                        I18nVoiceoverDubbingDeltaPatchStoreError::NonMonotonicSequence {
                            current: doc.sequence,
                            proposed: snapshot.sequence,
                        },
                    );
                }
                if doc.patch_id == snapshot.patch_id {
                    return Err(I18nVoiceoverDubbingDeltaPatchStoreError::DuplicatePatchId {
                        patch_id: snapshot.patch_id.clone(),
                    });
                }
                match &snapshot.prev_audit_hash {
                    Some(prev_hex) if prev_hex == &doc.audit_hash => {}
                    Some(prev_hex) => {
                        return Err(I18nVoiceoverDubbingDeltaPatchStoreError::AuditChainBroken {
                            sequence: snapshot.sequence,
                            expected_prev_audit_hash: doc.audit_hash.clone(),
                            actual_prev_audit_hash: prev_hex.clone(),
                        });
                    }
                    None => {
                        return Err(I18nVoiceoverDubbingDeltaPatchStoreError::AuditChainBroken {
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
                    && prev_hex != I18N_VOICEOVER_DUBBING_DELTA_PATCH_GENESIS_AUDIT_HASH_HEX
                {
                    return Err(I18nVoiceoverDubbingDeltaPatchStoreError::AuditChainBroken {
                        sequence: snapshot.sequence,
                        expected_prev_audit_hash: String::from(
                            I18N_VOICEOVER_DUBBING_DELTA_PATCH_GENESIS_AUDIT_HASH_HEX,
                        ),
                        actual_prev_audit_hash: prev_hex.clone(),
                    });
                }
                None
            }
            Err(err) => {
                return Err(I18nVoiceoverDubbingDeltaPatchStoreError::io(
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
                return Err(I18nVoiceoverDubbingDeltaPatchStoreError::DuplicatePatchId {
                    patch_id: snapshot.patch_id.clone(),
                });
            }
        }

        let encoded = to_canonical_i18n_voiceover_dubbing_delta_patch_ron(snapshot)?;
        let encoded_bytes = encoded.as_bytes();
        self.check_payload_size("encoded_snapshot", encoded_bytes.len())?;

        atomic_replace_with_backup(
            &active_path,
            encoded_bytes,
            "save_snapshot",
            fault,
            |written_bytes, path| {
                let ctx = path.display().to_string();
                let parsed =
                    parse_i18n_voiceover_dubbing_delta_patch_ron_bytes(written_bytes, &ctx)?;
                if parsed.content_blake3_hex != snapshot.content_blake3_hex
                    || parsed.audit_hash != snapshot.audit_hash
                    || parsed.sequence != snapshot.sequence
                {
                    return Err(
                        I18nVoiceoverDubbingDeltaPatchStoreError::IntegrityMismatch {
                            context: format!("readback verify {}", path.display()),
                            expected: snapshot.audit_hash.clone(),
                            actual: parsed.audit_hash,
                        },
                    );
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

        Ok(I18nVoiceoverDubbingDeltaPatchSaveReport {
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
    ) -> Result<
        Option<I18nVoiceoverDubbingDeltaPatchSnapshot>,
        I18nVoiceoverDubbingDeltaPatchStoreError,
    > {
        let path = self.active_path();
        match fs::read(&path) {
            Ok(bytes) => {
                self.check_payload_size("active_snapshot", bytes.len())?;
                let ctx = path.display().to_string();
                let doc = parse_i18n_voiceover_dubbing_delta_patch_ron_bytes(&bytes, &ctx)?;
                Ok(Some(doc))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(I18nVoiceoverDubbingDeltaPatchStoreError::io(
                "load_active",
                &path,
                &err,
            )),
        }
    }

    pub fn load_active_safe(
        &self,
    ) -> Result<
        I18nVoiceoverDubbingDeltaPatchSafeLoadOutcome,
        I18nVoiceoverDubbingDeltaPatchStoreError,
    > {
        let recovery = self.recover()?;
        let snapshot = self.load_active()?;
        Ok(I18nVoiceoverDubbingDeltaPatchSafeLoadOutcome {
            snapshot,
            source: recovery.restored_from,
            recovery,
        })
    }

    pub fn recover_from_backup_strict(
        &self,
    ) -> Result<I18nVoiceoverDubbingDeltaPatchSnapshot, I18nVoiceoverDubbingDeltaPatchStoreError>
    {
        let backup_path = self.active_backup_path();
        let bytes = fs::read(&backup_path).map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                I18nVoiceoverDubbingDeltaPatchStoreError::NotFound {
                    target: backup_path.display().to_string(),
                }
            } else {
                I18nVoiceoverDubbingDeltaPatchStoreError::io(
                    "read_active_backup",
                    &backup_path,
                    &err,
                )
            }
        })?;
        self.check_payload_size("active_backup", bytes.len())?;
        let ctx = backup_path.display().to_string();
        let doc = parse_i18n_voiceover_dubbing_delta_patch_ron_bytes(&bytes, &ctx)?;
        let active_path = self.active_path();
        atomic_replace_with_backup(
            &active_path,
            &bytes,
            "recover_from_backup_strict",
            I18nVoiceoverDubbingDeltaPatchFaultInjection::None,
            |written, path| {
                let pctx = path.display().to_string();
                let parsed = parse_i18n_voiceover_dubbing_delta_patch_ron_bytes(written, &pctx)?;
                if parsed.audit_hash != doc.audit_hash {
                    return Err(
                        I18nVoiceoverDubbingDeltaPatchStoreError::IntegrityMismatch {
                            context: format!("strict backup readback {}", path.display()),
                            expected: doc.audit_hash.clone(),
                            actual: parsed.audit_hash,
                        },
                    );
                }
                Ok(())
            },
        )?;
        Ok(doc)
    }

    pub fn recover(
        &self,
    ) -> Result<
        I18nVoiceoverDubbingDeltaPatchRecoveryReport,
        I18nVoiceoverDubbingDeltaPatchStoreError,
    > {
        self.ensure_layout()?;
        let mut report = I18nVoiceoverDubbingDeltaPatchRecoveryReport::default();

        for dir in [self.root_dir.as_path(), &self.history_dir()] {
            if let Ok(entries) = fs::read_dir(dir) {
                let mut paths = Vec::new();
                for entry in entries.flatten() {
                    let p = entry.path();
                    if let Some(name) = p.file_name().and_then(|n| n.to_str())
                        && name.ends_with(I18N_VOICEOVER_DUBBING_DELTA_PATCH_TEMP_SUFFIX)
                    {
                        paths.push(p);
                    }
                }
                paths.sort();
                for tmp_path in paths {
                    if fs::remove_file(&tmp_path).is_ok() {
                        report
                            .removed_temp_files
                            .push(tmp_path.display().to_string());
                    }
                }
            }
        }

        let active_path = self.active_path();
        let backup_path = self.active_backup_path();

        let active_valid = match fs::read(&active_path) {
            Ok(bytes) => {
                let ctx = active_path.display().to_string();
                if bytes.len() <= self.config.max_payload_bytes {
                    match parse_i18n_voiceover_dubbing_delta_patch_ron_bytes(&bytes, &ctx) {
                        Ok(doc) => Some(doc),
                        Err(err) => {
                            let qrec = self.quarantine_file(&active_path, &err.to_string())?;
                            report.quarantined_files.push(qrec);
                            None
                        }
                    }
                } else {
                    let reason = format!(
                        "payload size {} exceeds max {}",
                        bytes.len(),
                        self.config.max_payload_bytes
                    );
                    let qrec = self.quarantine_file(&active_path, &reason)?;
                    report.quarantined_files.push(qrec);
                    None
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
            Err(err) => {
                return Err(I18nVoiceoverDubbingDeltaPatchStoreError::io(
                    "recover_read_active",
                    &active_path,
                    &err,
                ));
            }
        };

        if let Some(doc) = active_valid {
            report.restored_from = Some(I18nVoiceoverDubbingDeltaPatchRecoverySource::Active);
            report.active_sequence = Some(doc.sequence);
            if backup_path.exists()
                && let Ok(bak_bytes) = fs::read(&backup_path)
            {
                let bctx = backup_path.display().to_string();
                let bak_ok = bak_bytes.len() <= self.config.max_payload_bytes
                    && parse_i18n_voiceover_dubbing_delta_patch_ron_bytes(&bak_bytes, &bctx)
                        .is_ok();
                if !bak_ok {
                    let qrec =
                        self.quarantine_file(&backup_path, "corrupted active backup file")?;
                    report.quarantined_files.push(qrec);
                }
            }
        } else {
            let mut restored: Option<(
                I18nVoiceoverDubbingDeltaPatchSnapshot,
                Vec<u8>,
                I18nVoiceoverDubbingDeltaPatchRecoverySource,
            )> = None;

            if backup_path.exists() {
                match fs::read(&backup_path) {
                    Ok(bak_bytes) => {
                        let bctx = backup_path.display().to_string();
                        if bak_bytes.len() <= self.config.max_payload_bytes {
                            match parse_i18n_voiceover_dubbing_delta_patch_ron_bytes(
                                &bak_bytes, &bctx,
                            ) {
                                Ok(doc) => {
                                    restored = Some((
                                        doc,
                                        bak_bytes,
                                        I18nVoiceoverDubbingDeltaPatchRecoverySource::Backup,
                                    ));
                                }
                                Err(err) => {
                                    let qrec =
                                        self.quarantine_file(&backup_path, &err.to_string())?;
                                    report.quarantined_files.push(qrec);
                                }
                            }
                        } else {
                            let qrec = self.quarantine_file(
                                &backup_path,
                                "backup payload exceeds configured size limit",
                            )?;
                            report.quarantined_files.push(qrec);
                        }
                    }
                    Err(err) => {
                        return Err(I18nVoiceoverDubbingDeltaPatchStoreError::io(
                            "recover_read_backup",
                            &backup_path,
                            &err,
                        ));
                    }
                }
            }

            if restored.is_none() {
                let mut seqs = list_history_sequences_in_dir(&self.history_dir())?;
                seqs.reverse();
                for seq in seqs {
                    let hist_path = self.history_path(seq)?;
                    if let Ok(hbytes) = fs::read(&hist_path) {
                        let hctx = hist_path.display().to_string();
                        if hbytes.len() <= self.config.max_payload_bytes {
                            match parse_i18n_voiceover_dubbing_delta_patch_ron_bytes(&hbytes, &hctx)
                            {
                                Ok(doc) => {
                                    restored = Some((
                                        doc,
                                        hbytes,
                                        I18nVoiceoverDubbingDeltaPatchRecoverySource::History,
                                    ));
                                    break;
                                }
                                Err(err) => {
                                    let qrec =
                                        self.quarantine_file(&hist_path, &err.to_string())?;
                                    report.quarantined_files.push(qrec);
                                }
                            }
                        } else {
                            let qrec = self.quarantine_file(
                                &hist_path,
                                "history payload exceeds configured size limit",
                            )?;
                            report.quarantined_files.push(qrec);
                        }
                    }
                }
            }

            if let Some((doc, bytes, source)) = restored {
                atomic_write_new_file(&active_path, &bytes)?;
                report.restored_from = Some(source);
                report.active_sequence = Some(doc.sequence);
                if source == I18nVoiceoverDubbingDeltaPatchRecoverySource::Backup
                    && backup_path.exists()
                    && fs::remove_file(&backup_path).is_ok()
                {
                    report
                        .cleaned_backups
                        .push(backup_path.display().to_string());
                }
            }
        }

        report.pruned_quarantine_files = self.prune_quarantine()?;
        Ok(report)
    }

    pub fn list_history(
        &self,
    ) -> Result<Vec<I18nVoiceoverDubbingDeltaPatchSummary>, I18nVoiceoverDubbingDeltaPatchStoreError>
    {
        let mut summaries = Vec::new();
        for seq in list_history_sequences_in_dir(&self.history_dir())? {
            if let Some(doc) = self.load_history_sequence(seq)? {
                summaries.push(summary_from_snapshot(&doc));
            }
        }
        Ok(summaries)
    }

    pub fn load_history_sequence(
        &self,
        sequence: u64,
    ) -> Result<
        Option<I18nVoiceoverDubbingDeltaPatchSnapshot>,
        I18nVoiceoverDubbingDeltaPatchStoreError,
    > {
        let path = self.history_path(sequence)?;
        match fs::read(&path) {
            Ok(bytes) => {
                self.check_payload_size("history_snapshot", bytes.len())?;
                let ctx = path.display().to_string();
                let doc = parse_i18n_voiceover_dubbing_delta_patch_ron_bytes(&bytes, &ctx)?;
                if doc.sequence != sequence {
                    return Err(
                        I18nVoiceoverDubbingDeltaPatchStoreError::IntegrityMismatch {
                            context: format!("history sequence file {}", path.display()),
                            expected: sequence.to_string(),
                            actual: doc.sequence.to_string(),
                        },
                    );
                }
                Ok(Some(doc))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(I18nVoiceoverDubbingDeltaPatchStoreError::io(
                "load_history_sequence",
                &path,
                &err,
            )),
        }
    }

    pub fn load_by_patch_id(
        &self,
        patch_id: &str,
    ) -> Result<
        Option<I18nVoiceoverDubbingDeltaPatchSnapshot>,
        I18nVoiceoverDubbingDeltaPatchStoreError,
    > {
        validate_i18n_voiceover_dubbing_delta_patch_id(patch_id)?;
        if let Some(active) = self.load_active()?
            && active.patch_id == patch_id
        {
            return Ok(Some(active));
        }
        let mut seqs = list_history_sequences_in_dir(&self.history_dir())?;
        seqs.reverse();
        for seq in seqs {
            if let Some(doc) = self.load_history_sequence(seq)?
                && doc.patch_id == patch_id
            {
                return Ok(Some(doc));
            }
        }
        Ok(None)
    }

    pub fn list_quarantine(&self) -> Result<Vec<String>, I18nVoiceoverDubbingDeltaPatchStoreError> {
        let qdir = self.quarantine_dir();
        if !qdir.exists() {
            return Ok(Vec::new());
        }
        let mut names = Vec::new();
        let entries = fs::read_dir(&qdir).map_err(|err| {
            I18nVoiceoverDubbingDeltaPatchStoreError::io("list_quarantine", &qdir, &err)
        })?;
        for entry in entries {
            let entry = entry.map_err(|err| {
                I18nVoiceoverDubbingDeltaPatchStoreError::io("list_quarantine_entry", &qdir, &err)
            })?;
            if let Some(name) = entry.file_name().to_str() {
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
    ) -> Result<
        I18nVoiceoverDubbingDeltaPatchRollbackReport,
        I18nVoiceoverDubbingDeltaPatchStoreError,
    > {
        self.rollback_to_sequence_with_options(
            target_sequence,
            rollback_patch_id,
            author,
            reason,
            &I18nVoiceoverDubbingDeltaApprovalOptions::allow_all(),
        )
    }

    pub fn rollback_to_sequence_with_options(
        &self,
        target_sequence: u64,
        rollback_patch_id: impl Into<String>,
        author: impl Into<String>,
        reason: impl Into<String>,
        options: &I18nVoiceoverDubbingDeltaApprovalOptions,
    ) -> Result<
        I18nVoiceoverDubbingDeltaPatchRollbackReport,
        I18nVoiceoverDubbingDeltaPatchStoreError,
    > {
        if target_sequence == 0 {
            return Err(I18nVoiceoverDubbingDeltaPatchStoreError::InvalidSequence {
                field: "target_sequence",
                value: target_sequence,
            });
        }
        let Some(current) = self.load_active()? else {
            return Err(I18nVoiceoverDubbingDeltaPatchStoreError::NotFound {
                target: String::from("active_snapshot"),
            });
        };
        let Some(historical) = self.load_history_sequence(target_sequence)? else {
            return Err(I18nVoiceoverDubbingDeltaPatchStoreError::NotFound {
                target: format!("history sequence {target_sequence}"),
            });
        };
        let next_sequence = current.sequence.checked_add(1).ok_or(
            I18nVoiceoverDubbingDeltaPatchStoreError::InvalidSequence {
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

        let restored = I18nVoiceoverDubbingDeltaPatchSnapshot::build(
            I18nVoiceoverDubbingDeltaPatchBuildParams {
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
                budget_policy: historical.budget_policy,
                locked_master_locales: historical.locked_master_locales,
                protected_speaker_voices: historical.protected_speaker_voices,
                master_locale_delta: historical.master_locale_delta,
                budget_policy_delta: historical.budget_policy_delta,
                cue_deltas: historical.cue_deltas,
                locked_master_locale_deltas: historical.locked_master_locale_deltas,
                protected_speaker_voice_deltas: historical.protected_speaker_voice_deltas,
                approval_notes: notes,
            },
        )?;

        self.save_snapshot_with_options(&restored, options)?;
        Ok(I18nVoiceoverDubbingDeltaPatchRollbackReport {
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
    ) -> Result<
        I18nVoiceoverDubbingDeltaPatchRollbackReport,
        I18nVoiceoverDubbingDeltaPatchStoreError,
    > {
        self.rollback_to_patch_id_with_options(
            target_patch_id,
            rollback_patch_id,
            author,
            reason,
            &I18nVoiceoverDubbingDeltaApprovalOptions::allow_all(),
        )
    }

    pub fn rollback_to_patch_id_with_options(
        &self,
        target_patch_id: &str,
        rollback_patch_id: impl Into<String>,
        author: impl Into<String>,
        reason: impl Into<String>,
        options: &I18nVoiceoverDubbingDeltaApprovalOptions,
    ) -> Result<
        I18nVoiceoverDubbingDeltaPatchRollbackReport,
        I18nVoiceoverDubbingDeltaPatchStoreError,
    > {
        validate_i18n_voiceover_dubbing_delta_patch_id(target_patch_id)?;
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
        Err(I18nVoiceoverDubbingDeltaPatchStoreError::NotFound {
            target: format!("history patch_id {target_patch_id:?}"),
        })
    }

    pub fn diff_sequences(
        &self,
        from_sequence: u64,
        to_sequence: u64,
    ) -> Result<I18nVoiceoverDubbingDeltaPatchDiff, I18nVoiceoverDubbingDeltaPatchStoreError> {
        let from_doc = self.load_sequence_any(from_sequence)?.ok_or_else(|| {
            I18nVoiceoverDubbingDeltaPatchStoreError::NotFound {
                target: format!("sequence {from_sequence}"),
            }
        })?;
        let to_doc = self.load_sequence_any(to_sequence)?.ok_or_else(|| {
            I18nVoiceoverDubbingDeltaPatchStoreError::NotFound {
                target: format!("sequence {to_sequence}"),
            }
        })?;
        diff_i18n_voiceover_dubbing_delta_patch_snapshots(&from_doc, &to_doc)
    }

    pub fn apply_active_to_baseline(
        &self,
        base: &I18nVoiceoverDubbingBaselineSnapshot,
    ) -> Result<I18nVoiceoverDubbingBaselineSnapshot, I18nVoiceoverDubbingDeltaPatchStoreError>
    {
        self.apply_active_to_baseline_with_options(
            base,
            &I18nVoiceoverDubbingDeltaApprovalOptions::default(),
        )
    }

    pub fn apply_active_to_baseline_with_options(
        &self,
        base: &I18nVoiceoverDubbingBaselineSnapshot,
        options: &I18nVoiceoverDubbingDeltaApprovalOptions,
    ) -> Result<I18nVoiceoverDubbingBaselineSnapshot, I18nVoiceoverDubbingDeltaPatchStoreError>
    {
        let Some(active) = self.load_active()? else {
            return Err(I18nVoiceoverDubbingDeltaPatchStoreError::NotFound {
                target: String::from("active_snapshot"),
            });
        };
        active.apply_to_baseline(base, options)
    }

    pub fn verify_audit_chain(
        &self,
    ) -> Result<I18nVoiceoverDubbingAuditChainReport, I18nVoiceoverDubbingDeltaPatchStoreError>
    {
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
                    return Err(I18nVoiceoverDubbingDeltaPatchStoreError::AuditChainBroken {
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

        Ok(I18nVoiceoverDubbingAuditChainReport {
            verified_sequences,
            verified_patch_ids,
            head_audit_hash: prev_hash,
        })
    }

    pub fn replay_history_onto_baseline(
        &self,
        initial_base: &I18nVoiceoverDubbingBaselineSnapshot,
        up_to_sequence: Option<u64>,
        options: &I18nVoiceoverDubbingDeltaApprovalOptions,
    ) -> Result<I18nVoiceoverDubbingDeltaPatchReplayReport, I18nVoiceoverDubbingDeltaPatchStoreError>
    {
        initial_base.validate()?;
        let mut ordered = BTreeMap::new();
        for seq in list_history_sequences_in_dir(&self.history_dir())? {
            if let Some(limit) = up_to_sequence
                && seq > limit
            {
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
            return Err(I18nVoiceoverDubbingDeltaPatchStoreError::NotFound {
                target: String::from("replayable_snapshots"),
            });
        }

        let initial_revision = initial_base.revision;
        let mut current = initial_base.clone();
        let mut applied_sequences = Vec::with_capacity(ordered.len());
        let mut applied_patch_ids = Vec::with_capacity(ordered.len());
        let mut prev_hash: Option<String> = None;

        for (seq, doc) in ordered {
            doc.validate()?;
            if let Some(expected_prev) = &prev_hash {
                let actual_prev = doc.prev_audit_hash.as_deref().unwrap_or("<none>");
                if actual_prev != expected_prev {
                    return Err(I18nVoiceoverDubbingDeltaPatchStoreError::AuditChainBroken {
                        sequence: seq,
                        expected_prev_audit_hash: expected_prev.clone(),
                        actual_prev_audit_hash: actual_prev.to_owned(),
                    });
                }
            }
            current = doc.apply_to_baseline(&current, options)?;
            prev_hash = Some(doc.audit_hash);
            applied_sequences.push(seq);
            applied_patch_ids.push(doc.patch_id);
        }

        let resulting_digest_hex = current.compute_digest_hex()?;
        let head_audit_hash = prev_hash.unwrap_or_else(|| {
            String::from(I18N_VOICEOVER_DUBBING_DELTA_PATCH_GENESIS_AUDIT_HASH_HEX)
        });
        Ok(I18nVoiceoverDubbingDeltaPatchReplayReport {
            initial_revision,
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
    ) -> Result<
        Option<I18nVoiceoverDubbingDeltaPatchSnapshot>,
        I18nVoiceoverDubbingDeltaPatchStoreError,
    > {
        if let Some(active) = self.load_active()?
            && active.sequence == sequence
        {
            return Ok(Some(active));
        }
        self.load_history_sequence(sequence)
    }

    fn ensure_layout(&self) -> Result<(), I18nVoiceoverDubbingDeltaPatchStoreError> {
        fs::create_dir_all(&self.root_dir).map_err(|err| {
            I18nVoiceoverDubbingDeltaPatchStoreError::io("create_root_dir", &self.root_dir, &err)
        })?;
        fs::create_dir_all(self.history_dir()).map_err(|err| {
            I18nVoiceoverDubbingDeltaPatchStoreError::io(
                "create_history_dir",
                &self.history_dir(),
                &err,
            )
        })?;
        fs::create_dir_all(self.quarantine_dir()).map_err(|err| {
            I18nVoiceoverDubbingDeltaPatchStoreError::io(
                "create_quarantine_dir",
                &self.quarantine_dir(),
                &err,
            )
        })?;
        Ok(())
    }

    fn check_payload_size(
        &self,
        context: &'static str,
        bytes: usize,
    ) -> Result<(), I18nVoiceoverDubbingDeltaPatchStoreError> {
        if bytes > self.config.max_payload_bytes {
            return Err(I18nVoiceoverDubbingDeltaPatchStoreError::PayloadTooLarge {
                context,
                bytes,
                max_bytes: self.config.max_payload_bytes,
            });
        }
        Ok(())
    }

    fn prune_history(&self) -> Result<Vec<u64>, I18nVoiceoverDubbingDeltaPatchStoreError> {
        let seqs = list_history_sequences_in_dir(&self.history_dir())?;
        if seqs.len() <= self.config.max_history {
            return Ok(Vec::new());
        }
        let excess = seqs.len() - self.config.max_history;
        let mut pruned = Vec::with_capacity(excess);
        for seq in seqs.into_iter().take(excess) {
            let p = self.history_path(seq)?;
            if p.exists() {
                fs::remove_file(&p).map_err(|err| {
                    I18nVoiceoverDubbingDeltaPatchStoreError::io("prune_history", &p, &err)
                })?;
            }
            pruned.push(seq);
        }
        Ok(pruned)
    }

    fn quarantine_file(
        &self,
        path: &Path,
        reason: &str,
    ) -> Result<
        I18nVoiceoverDubbingDeltaPatchQuarantineRecord,
        I18nVoiceoverDubbingDeltaPatchStoreError,
    > {
        self.ensure_layout()?;
        let base_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("unknown");
        let existing = self.list_quarantine()?;
        let next_idx = existing.len() + 1;
        let mut dest = self.quarantine_dir().join(format!(
            "q_{next_idx:08}_{base_name}{I18N_VOICEOVER_DUBBING_DELTA_PATCH_QUARANTINE_SUFFIX}"
        ));
        let mut bump = next_idx;
        while dest.exists() {
            bump += 1;
            dest = self.quarantine_dir().join(format!(
                "q_{bump:08}_{base_name}{I18N_VOICEOVER_DUBBING_DELTA_PATCH_QUARANTINE_SUFFIX}"
            ));
        }
        fs::rename(path, &dest).map_err(|err| {
            I18nVoiceoverDubbingDeltaPatchStoreError::io("quarantine_rename", path, &err)
        })?;
        Ok(I18nVoiceoverDubbingDeltaPatchQuarantineRecord {
            original_path: path.display().to_string(),
            quarantined_path: dest.display().to_string(),
            reason: reason.to_owned(),
        })
    }

    fn prune_quarantine(&self) -> Result<Vec<String>, I18nVoiceoverDubbingDeltaPatchStoreError> {
        let names = self.list_quarantine()?;
        if names.len() <= self.config.max_quarantine {
            return Ok(Vec::new());
        }
        let excess = names.len() - self.config.max_quarantine;
        let mut pruned = Vec::with_capacity(excess);
        for name in names.into_iter().take(excess) {
            let p = self.quarantine_dir().join(&name);
            if p.exists() {
                fs::remove_file(&p).map_err(|err| {
                    I18nVoiceoverDubbingDeltaPatchStoreError::io("prune_quarantine", &p, &err)
                })?;
            }
            pruned.push(name);
        }
        Ok(pruned)
    }
}

// ============================================================================
// Top-Level Apply, Diff, Canonical RON/JSON Codec & Validators
// ============================================================================

pub fn apply_i18n_voiceover_dubbing_delta_patch_to_baseline(
    base: &I18nVoiceoverDubbingBaselineSnapshot,
    patch: &I18nVoiceoverDubbingDeltaPatchSnapshot,
) -> Result<I18nVoiceoverDubbingBaselineSnapshot, I18nVoiceoverDubbingDeltaPatchStoreError> {
    patch.apply_to_baseline(base, &I18nVoiceoverDubbingDeltaApprovalOptions::default())
}

pub fn apply_i18n_voiceover_dubbing_delta_patch_to_baseline_with_options(
    base: &I18nVoiceoverDubbingBaselineSnapshot,
    patch: &I18nVoiceoverDubbingDeltaPatchSnapshot,
    options: &I18nVoiceoverDubbingDeltaApprovalOptions,
) -> Result<I18nVoiceoverDubbingBaselineSnapshot, I18nVoiceoverDubbingDeltaPatchStoreError> {
    patch.apply_to_baseline(base, options)
}

pub fn diff_i18n_voiceover_dubbing_delta_patch_snapshots(
    from: &I18nVoiceoverDubbingDeltaPatchSnapshot,
    to: &I18nVoiceoverDubbingDeltaPatchSnapshot,
) -> Result<I18nVoiceoverDubbingDeltaPatchDiff, I18nVoiceoverDubbingDeltaPatchStoreError> {
    from.validate()?;
    to.validate()?;
    let mut entries = Vec::new();

    if from.master_locale_delta != to.master_locale_delta {
        let kind = match (&from.master_locale_delta, &to.master_locale_delta) {
            (None, Some(_)) => I18nVoiceoverDubbingDeltaPatchDiffKind::Added,
            (Some(_), None) => I18nVoiceoverDubbingDeltaPatchDiffKind::Removed,
            _ => I18nVoiceoverDubbingDeltaPatchDiffKind::Modified,
        };
        entries.push(I18nVoiceoverDubbingDeltaPatchDiffEntry {
            scope: String::from("master_locale"),
            key: String::from("master_locale"),
            kind,
            from_summary: from
                .master_locale_delta
                .as_ref()
                .map(|d| format!("{} -> {}", d.before_locale, d.after_locale)),
            to_summary: to
                .master_locale_delta
                .as_ref()
                .map(|d| format!("{} -> {}", d.before_locale, d.after_locale)),
        });
    }

    if from.budget_policy_delta != to.budget_policy_delta {
        let kind = match (&from.budget_policy_delta, &to.budget_policy_delta) {
            (None, Some(_)) => I18nVoiceoverDubbingDeltaPatchDiffKind::Added,
            (Some(_), None) => I18nVoiceoverDubbingDeltaPatchDiffKind::Removed,
            _ => I18nVoiceoverDubbingDeltaPatchDiffKind::Modified,
        };
        let fmt_pol = |d: &I18nVoiceoverBudgetPolicyDelta| {
            format!(
                "tol={}->{}ms,exp={}->{}bps,cmp={}->{}bps",
                d.before_policy.lip_sync_tolerance_ms,
                d.after_policy.lip_sync_tolerance_ms,
                d.before_policy.max_duration_expansion_bps,
                d.after_policy.max_duration_expansion_bps,
                d.before_policy.max_duration_compression_bps,
                d.after_policy.max_duration_compression_bps
            )
        };
        entries.push(I18nVoiceoverDubbingDeltaPatchDiffEntry {
            scope: String::from("budget_policy"),
            key: String::from("budget_policy"),
            kind,
            from_summary: from.budget_policy_delta.as_ref().map(fmt_pol),
            to_summary: to.budget_policy_delta.as_ref().map(fmt_pol),
        });
    }

    let all_cues: BTreeSet<&String> = from.cue_deltas.keys().chain(to.cue_deltas.keys()).collect();
    for cue_id in all_cues {
        match (from.cue_deltas.get(cue_id), to.cue_deltas.get(cue_id)) {
            (None, Some(td)) => entries.push(I18nVoiceoverDubbingDeltaPatchDiffEntry {
                scope: String::from("cue"),
                key: cue_id.clone(),
                kind: I18nVoiceoverDubbingDeltaPatchDiffKind::Added,
                from_summary: None,
                to_summary: Some(format!("op={}", td.op.as_str())),
            }),
            (Some(fd), None) => entries.push(I18nVoiceoverDubbingDeltaPatchDiffEntry {
                scope: String::from("cue"),
                key: cue_id.clone(),
                kind: I18nVoiceoverDubbingDeltaPatchDiffKind::Removed,
                from_summary: Some(format!("op={}", fd.op.as_str())),
                to_summary: None,
            }),
            (Some(fd), Some(td)) if fd != td => {
                entries.push(I18nVoiceoverDubbingDeltaPatchDiffEntry {
                    scope: String::from("cue"),
                    key: cue_id.clone(),
                    kind: I18nVoiceoverDubbingDeltaPatchDiffKind::Modified,
                    from_summary: Some(format!("op={}", fd.op.as_str())),
                    to_summary: Some(format!("op={}", td.op.as_str())),
                });
            }
            _ => {}
        }
    }

    let all_locked: BTreeSet<&String> = from
        .locked_master_locale_deltas
        .keys()
        .chain(to.locked_master_locale_deltas.keys())
        .collect();
    for locale in all_locked {
        match (
            from.locked_master_locale_deltas.get(locale),
            to.locked_master_locale_deltas.get(locale),
        ) {
            (None, Some(td)) => entries.push(I18nVoiceoverDubbingDeltaPatchDiffEntry {
                scope: String::from("locked_master_locale"),
                key: locale.clone(),
                kind: I18nVoiceoverDubbingDeltaPatchDiffKind::Added,
                from_summary: None,
                to_summary: Some(format!("op={}", td.op.as_str())),
            }),
            (Some(fd), None) => entries.push(I18nVoiceoverDubbingDeltaPatchDiffEntry {
                scope: String::from("locked_master_locale"),
                key: locale.clone(),
                kind: I18nVoiceoverDubbingDeltaPatchDiffKind::Removed,
                from_summary: Some(format!("op={}", fd.op.as_str())),
                to_summary: None,
            }),
            (Some(fd), Some(td)) if fd != td => {
                entries.push(I18nVoiceoverDubbingDeltaPatchDiffEntry {
                    scope: String::from("locked_master_locale"),
                    key: locale.clone(),
                    kind: I18nVoiceoverDubbingDeltaPatchDiffKind::Modified,
                    from_summary: Some(format!("op={}", fd.op.as_str())),
                    to_summary: Some(format!("op={}", td.op.as_str())),
                });
            }
            _ => {}
        }
    }

    let all_protected: BTreeSet<&String> = from
        .protected_speaker_voice_deltas
        .keys()
        .chain(to.protected_speaker_voice_deltas.keys())
        .collect();
    for speaker in all_protected {
        match (
            from.protected_speaker_voice_deltas.get(speaker),
            to.protected_speaker_voice_deltas.get(speaker),
        ) {
            (None, Some(td)) => entries.push(I18nVoiceoverDubbingDeltaPatchDiffEntry {
                scope: String::from("protected_speaker_voice"),
                key: speaker.clone(),
                kind: I18nVoiceoverDubbingDeltaPatchDiffKind::Added,
                from_summary: None,
                to_summary: Some(format!("op={}", td.op.as_str())),
            }),
            (Some(fd), None) => entries.push(I18nVoiceoverDubbingDeltaPatchDiffEntry {
                scope: String::from("protected_speaker_voice"),
                key: speaker.clone(),
                kind: I18nVoiceoverDubbingDeltaPatchDiffKind::Removed,
                from_summary: Some(format!("op={}", fd.op.as_str())),
                to_summary: None,
            }),
            (Some(fd), Some(td)) if fd != td => {
                entries.push(I18nVoiceoverDubbingDeltaPatchDiffEntry {
                    scope: String::from("protected_speaker_voice"),
                    key: speaker.clone(),
                    kind: I18nVoiceoverDubbingDeltaPatchDiffKind::Modified,
                    from_summary: Some(format!("op={}", fd.op.as_str())),
                    to_summary: Some(format!("op={}", td.op.as_str())),
                });
            }
            _ => {}
        }
    }

    entries.sort();

    let mut hasher = blake3::Hasher::new();
    hasher.update(I18N_VOICEOVER_DUBBING_DELTA_PATCH_DIFF_DIGEST_DOMAIN);
    hash_u64(&mut hasher, from.sequence);
    hash_u64(&mut hasher, to.sequence);
    hash_str(&mut hasher, &from.patch_id);
    hash_str(&mut hasher, &to.patch_id);
    hash_u64(&mut hasher, entries.len() as u64);
    for entry in &entries {
        hash_str(&mut hasher, &entry.scope);
        hash_str(&mut hasher, &entry.key);
        let k = match entry.kind {
            I18nVoiceoverDubbingDeltaPatchDiffKind::Added => "Added",
            I18nVoiceoverDubbingDeltaPatchDiffKind::Removed => "Removed",
            I18nVoiceoverDubbingDeltaPatchDiffKind::Modified => "Modified",
        };
        hash_str(&mut hasher, k);
        hash_opt_str(&mut hasher, entry.from_summary.as_deref());
        hash_opt_str(&mut hasher, entry.to_summary.as_deref());
    }

    Ok(I18nVoiceoverDubbingDeltaPatchDiff {
        from_sequence: from.sequence,
        to_sequence: to.sequence,
        from_patch_id: from.patch_id.clone(),
        to_patch_id: to.patch_id.clone(),
        entries,
        diff_blake3_hex: encode_hex(hasher.finalize().as_bytes()),
    })
}

pub fn to_canonical_i18n_voiceover_dubbing_delta_patch_ron(
    snapshot: &I18nVoiceoverDubbingDeltaPatchSnapshot,
) -> Result<String, I18nVoiceoverDubbingDeltaPatchStoreError> {
    let mut out = String::new();
    to_canonical_i18n_voiceover_dubbing_delta_patch_ron_into(snapshot, &mut out)?;
    Ok(out)
}

pub fn to_canonical_i18n_voiceover_dubbing_delta_patch_ron_into(
    snapshot: &I18nVoiceoverDubbingDeltaPatchSnapshot,
    out: &mut String,
) -> Result<(), I18nVoiceoverDubbingDeltaPatchStoreError> {
    snapshot.validate()?;
    out.clear();
    let mut config = canonical_pretty_config();
    config.struct_names = false;
    let body = ron::ser::to_string_pretty(snapshot, config).map_err(|err| {
        I18nVoiceoverDubbingDeltaPatchStoreError::Serialize {
            format: "RON",
            message: err.to_string(),
        }
    })?;
    out.push_str(&body);
    if !out.ends_with('\n') {
        out.push('\n');
    }
    if out.len() > I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(I18nVoiceoverDubbingDeltaPatchStoreError::PayloadTooLarge {
            context: "canonical_ron",
            bytes: out.len(),
            max_bytes: I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        });
    }
    Ok(())
}

pub fn parse_i18n_voiceover_dubbing_delta_patch_ron_str(
    raw: &str,
    context: &str,
) -> Result<I18nVoiceoverDubbingDeltaPatchSnapshot, I18nVoiceoverDubbingDeltaPatchStoreError> {
    if raw.len() > I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(I18nVoiceoverDubbingDeltaPatchStoreError::PayloadTooLarge {
            context: "parse_ron",
            bytes: raw.len(),
            max_bytes: I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        });
    }
    validate_ron_text_safety(raw, context, DEFAULT_MAX_NESTING_DEPTH).map_err(|err| {
        I18nVoiceoverDubbingDeltaPatchStoreError::Deserialize {
            format: "RON",
            context: context.to_owned(),
            message: err.to_string(),
        }
    })?;
    let parsed: I18nVoiceoverDubbingDeltaPatchSnapshot = ron::from_str(raw).map_err(|err| {
        I18nVoiceoverDubbingDeltaPatchStoreError::Deserialize {
            format: "RON",
            context: context.to_owned(),
            message: err.to_string(),
        }
    })?;
    parsed.validate()?;
    Ok(parsed)
}

pub fn parse_i18n_voiceover_dubbing_delta_patch_ron_bytes(
    bytes: &[u8],
    context: &str,
) -> Result<I18nVoiceoverDubbingDeltaPatchSnapshot, I18nVoiceoverDubbingDeltaPatchStoreError> {
    if bytes.len() > I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(I18nVoiceoverDubbingDeltaPatchStoreError::PayloadTooLarge {
            context: "parse_ron_bytes",
            bytes: bytes.len(),
            max_bytes: I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        });
    }
    let raw = std::str::from_utf8(bytes).map_err(|err| {
        I18nVoiceoverDubbingDeltaPatchStoreError::Deserialize {
            format: "RON",
            context: context.to_owned(),
            message: format!("invalid UTF-8: {err}"),
        }
    })?;
    parse_i18n_voiceover_dubbing_delta_patch_ron_str(raw, context)
}

pub fn to_canonical_i18n_voiceover_dubbing_delta_patch_json(
    snapshot: &I18nVoiceoverDubbingDeltaPatchSnapshot,
) -> Result<String, I18nVoiceoverDubbingDeltaPatchStoreError> {
    let mut out = String::new();
    to_canonical_i18n_voiceover_dubbing_delta_patch_json_into(snapshot, &mut out)?;
    Ok(out)
}

pub fn to_canonical_i18n_voiceover_dubbing_delta_patch_json_into(
    snapshot: &I18nVoiceoverDubbingDeltaPatchSnapshot,
    out: &mut String,
) -> Result<(), I18nVoiceoverDubbingDeltaPatchStoreError> {
    snapshot.validate()?;
    out.clear();
    write_snapshot_json(snapshot, out);
    out.push('\n');
    if out.len() > I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(I18nVoiceoverDubbingDeltaPatchStoreError::PayloadTooLarge {
            context: "canonical_json",
            bytes: out.len(),
            max_bytes: I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        });
    }
    Ok(())
}

pub fn parse_i18n_voiceover_dubbing_delta_patch_json_str(
    raw: &str,
    context: &str,
) -> Result<I18nVoiceoverDubbingDeltaPatchSnapshot, I18nVoiceoverDubbingDeltaPatchStoreError> {
    if raw.len() > I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(I18nVoiceoverDubbingDeltaPatchStoreError::PayloadTooLarge {
            context: "parse_json",
            bytes: raw.len(),
            max_bytes: I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        });
    }
    let val = StrictJsonParser::parse(raw, context)?;
    let parsed = decode_snapshot_json(&val, context)?;
    parsed.validate()?;
    Ok(parsed)
}

pub fn parse_i18n_voiceover_dubbing_delta_patch_json_bytes(
    bytes: &[u8],
    context: &str,
) -> Result<I18nVoiceoverDubbingDeltaPatchSnapshot, I18nVoiceoverDubbingDeltaPatchStoreError> {
    if bytes.len() > I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(I18nVoiceoverDubbingDeltaPatchStoreError::PayloadTooLarge {
            context: "parse_json_bytes",
            bytes: bytes.len(),
            max_bytes: I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        });
    }
    let raw = std::str::from_utf8(bytes).map_err(|err| {
        I18nVoiceoverDubbingDeltaPatchStoreError::Deserialize {
            format: "JSON",
            context: context.to_owned(),
            message: format!("invalid UTF-8: {err}"),
        }
    })?;
    parse_i18n_voiceover_dubbing_delta_patch_json_str(raw, context)
}

pub fn validate_i18n_voiceover_dubbing_delta_patch_id(
    patch_id: &str,
) -> Result<(), I18nVoiceoverDubbingDeltaPatchStoreError> {
    validate_identifier(
        "patch_id",
        patch_id,
        I18N_VOICEOVER_DUBBING_DELTA_PATCH_MIN_ID_LEN,
        I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_ID_LEN,
    )
}

pub fn validate_i18n_voiceover_dubbing_locale_tag(
    locale_tag: &str,
) -> Result<(), I18nVoiceoverDubbingDeltaPatchStoreError> {
    if locale_tag.is_empty() || locale_tag.len() > I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_LOCALE_LEN
    {
        return Err(I18nVoiceoverDubbingDeltaPatchStoreError::InvalidField {
            field: "locale_tag",
            message: format!(
                "locale `{locale_tag}` length must be in 1..={}",
                I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_LOCALE_LEN
            ),
        });
    }
    let canonical = validate_bcp47_locale(locale_tag, "locale_tag").map_err(|err| {
        I18nVoiceoverDubbingDeltaPatchStoreError::InvalidField {
            field: "locale_tag",
            message: format!("invalid BCP-47 locale `{locale_tag}`: {err}"),
        }
    })?;
    if canonical != locale_tag {
        return Err(I18nVoiceoverDubbingDeltaPatchStoreError::InvalidField {
            field: "locale_tag",
            message: format!("locale `{locale_tag}` must be canonical `{canonical}`"),
        });
    }
    Ok(())
}

pub fn validate_i18n_voiceover_dubbing_cue_id(
    cue_id: &str,
) -> Result<(), I18nVoiceoverDubbingDeltaPatchStoreError> {
    validate_identifier(
        "cue_id",
        cue_id,
        1,
        I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_CUE_ID_LEN,
    )
}

pub fn validate_i18n_voiceover_dubbing_scene_id(
    scene_id: &str,
) -> Result<(), I18nVoiceoverDubbingDeltaPatchStoreError> {
    validate_identifier(
        "scene_id",
        scene_id,
        1,
        I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_SCENE_ID_LEN,
    )
}

pub fn validate_i18n_voiceover_dubbing_audio_asset_path(
    path: &str,
) -> Result<(), I18nVoiceoverDubbingDeltaPatchStoreError> {
    if path.is_empty() || path.len() > I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_AUDIO_PATH_LEN {
        return Err(I18nVoiceoverDubbingDeltaPatchStoreError::InvalidField {
            field: "audio_asset_path",
            message: format!(
                "length must be in 1..={}",
                I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_AUDIO_PATH_LEN
            ),
        });
    }
    if path.starts_with('/') || path.ends_with('/') || path.contains('\\') || path.contains("//") {
        return Err(I18nVoiceoverDubbingDeltaPatchStoreError::InvalidField {
            field: "audio_asset_path",
            message: format!("path `{path}` must be a normalized relative virtual path"),
        });
    }
    for segment in path.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(I18nVoiceoverDubbingDeltaPatchStoreError::InvalidField {
                field: "audio_asset_path",
                message: format!("path `{path}` contains forbidden segment `{segment}`"),
            });
        }
        if !segment
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        {
            return Err(I18nVoiceoverDubbingDeltaPatchStoreError::InvalidField {
                field: "audio_asset_path",
                message: format!("path `{path}` contains invalid characters in `{segment}`"),
            });
        }
    }
    Ok(())
}

pub fn validate_i18n_voiceover_dubbing_approval_token(
    token: &str,
) -> Result<(), I18nVoiceoverDubbingDeltaPatchStoreError> {
    if token.len() < I18N_VOICEOVER_DUBBING_DELTA_PATCH_MIN_APPROVAL_TOKEN_LEN
        || token.len() > I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_APPROVAL_TOKEN_LEN
    {
        return Err(I18nVoiceoverDubbingDeltaPatchStoreError::InvalidField {
            field: "approval_token",
            message: format!(
                "length must be in {}..={}",
                I18N_VOICEOVER_DUBBING_DELTA_PATCH_MIN_APPROVAL_TOKEN_LEN,
                I18N_VOICEOVER_DUBBING_DELTA_PATCH_MAX_APPROVAL_TOKEN_LEN
            ),
        });
    }
    if !token
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':' | b'/'))
    {
        return Err(I18nVoiceoverDubbingDeltaPatchStoreError::InvalidField {
            field: "approval_token",
            message: String::from(
                "only ASCII alphanumeric and '_', '-', '.', ':', '/' are allowed",
            ),
        });
    }
    Ok(())
}

// ============================================================================
// Internal Helpers: Stats, Preflight Audit, Validation & BLAKE3 Hashing
// ============================================================================

fn summary_from_snapshot(
    doc: &I18nVoiceoverDubbingDeltaPatchSnapshot,
) -> I18nVoiceoverDubbingDeltaPatchSummary {
    I18nVoiceoverDubbingDeltaPatchSummary {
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

fn compute_stats(
    master_locale_delta: Option<&I18nVoiceoverMasterLocaleDelta>,
    budget_policy_delta: Option<&I18nVoiceoverBudgetPolicyDelta>,
    cue_deltas: &BTreeMap<String, I18nVoiceoverDubbingCueDelta>,
    locked_master_locale_deltas: &BTreeMap<String, I18nVoiceoverLockedMasterLocaleDelta>,
    protected_speaker_voice_deltas: &BTreeMap<String, I18nVoiceoverProtectedSpeakerVoiceDelta>,
) -> I18nVoiceoverDubbingDeltaPatchStats {
    let mut added_cues = 0_usize;
    let mut modified_cues = 0_usize;
    let mut removed_cues = 0_usize;
    let mut added_tracks = 0_usize;
    let mut modified_tracks = 0_usize;
    let mut removed_tracks = 0_usize;

    for delta in cue_deltas.values() {
        match delta.op {
            I18nVoiceoverDubbingDeltaOpKind::Add => {
                added_cues += 1;
                if let Some(after) = &delta.after {
                    added_tracks += after.tracks.len();
                }
            }
            I18nVoiceoverDubbingDeltaOpKind::Remove => {
                removed_cues += 1;
                if let Some(before) = &delta.before {
                    removed_tracks += before.tracks.len();
                }
            }
            I18nVoiceoverDubbingDeltaOpKind::Modify => {
                modified_cues += 1;
                if let (Some(before), Some(after)) = (&delta.before, &delta.after) {
                    for (locale, btrack) in &before.tracks {
                        match after.tracks.get(locale) {
                            None => removed_tracks += 1,
                            Some(atrack) if atrack != btrack => modified_tracks += 1,
                            _ => {}
                        }
                    }
                    for locale in after.tracks.keys() {
                        if !before.tracks.contains_key(locale) {
                            added_tracks += 1;
                        }
                    }
                }
            }
        }
    }

    let master_locale_changed = master_locale_delta.is_some();
    let budget_policy_changed = budget_policy_delta.is_some();
    let locked_master_locale_changes = locked_master_locale_deltas.len();
    let protected_speaker_voice_changes = protected_speaker_voice_deltas.len();
    let total_changes = usize::from(master_locale_changed)
        + usize::from(budget_policy_changed)
        + added_cues
        + modified_cues
        + removed_cues
        + locked_master_locale_changes
        + protected_speaker_voice_changes;

    I18nVoiceoverDubbingDeltaPatchStats {
        master_locale_changed,
        budget_policy_changed,
        added_cues,
        modified_cues,
        removed_cues,
        added_tracks,
        modified_tracks,
        removed_tracks,
        locked_master_locale_changes,
        protected_speaker_voice_changes,
        total_changes,
    }
}

fn is_speaker_voice_protected_in(
    protected_speaker_voices: &BTreeMap<String, BTreeSet<String>>,
    speaker_id: &str,
    voice_actor_id: &str,
) -> bool {
    protected_speaker_voices
        .get(speaker_id)
        .is_some_and(|voices| voices.is_empty() || voices.contains(voice_actor_id))
}

fn collect_touched_locked_master_locales(
    locked_master_locales: &BTreeSet<String>,
    master_locale_delta: Option<&I18nVoiceoverMasterLocaleDelta>,
    cue_deltas: &BTreeMap<String, I18nVoiceoverDubbingCueDelta>,
    locked_master_locale_deltas: &BTreeMap<String, I18nVoiceoverLockedMasterLocaleDelta>,
) -> Vec<String> {
    let mut touched = BTreeSet::new();
    if let Some(d) = master_locale_delta
        && locked_master_locales.contains(&d.before_locale)
    {
        touched.insert(d.before_locale.clone());
    }
    for delta in locked_master_locale_deltas.values() {
        if delta.op == I18nVoiceoverDubbingProtectedOpKind::Remove
            && locked_master_locales.contains(&delta.locale_tag)
        {
            touched.insert(delta.locale_tag.clone());
        }
    }
    for delta in cue_deltas.values() {
        match delta.op {
            I18nVoiceoverDubbingDeltaOpKind::Add => {
                if let Some(after) = &delta.after {
                    for locale in after.tracks.keys() {
                        if locked_master_locales.contains(locale) {
                            touched.insert(locale.clone());
                        }
                    }
                }
            }
            I18nVoiceoverDubbingDeltaOpKind::Remove => {
                if let Some(before) = &delta.before {
                    for locale in before.tracks.keys() {
                        if locked_master_locales.contains(locale) {
                            touched.insert(locale.clone());
                        }
                    }
                }
            }
            I18nVoiceoverDubbingDeltaOpKind::Modify => {
                if let (Some(before), Some(after)) = (&delta.before, &delta.after) {
                    let meta_changed = before.scene_id != after.scene_id
                        || before.speaker_id != after.speaker_id
                        || before.master_duration_ms != after.master_duration_ms;
                    for locale in before.tracks.keys().chain(after.tracks.keys()) {
                        if !locked_master_locales.contains(locale) {
                            continue;
                        }
                        if meta_changed || before.tracks.get(locale) != after.tracks.get(locale) {
                            touched.insert(locale.clone());
                        }
                    }
                }
            }
        }
    }
    touched.into_iter().collect()
}

fn collect_touched_protected_speaker_voices(
    protected_speaker_voices: &BTreeMap<String, BTreeSet<String>>,
    cue_deltas: &BTreeMap<String, I18nVoiceoverDubbingCueDelta>,
    protected_speaker_voice_deltas: &BTreeMap<String, I18nVoiceoverProtectedSpeakerVoiceDelta>,
) -> Vec<String> {
    let mut touched = BTreeSet::new();

    for delta in protected_speaker_voice_deltas.values() {
        if matches!(
            delta.op,
            I18nVoiceoverDubbingDeltaOpKind::Remove | I18nVoiceoverDubbingDeltaOpKind::Modify
        ) && protected_speaker_voices.contains_key(&delta.speaker_id)
        {
            touched.insert(format!("{}:*", delta.speaker_id));
        }
    }

    for delta in cue_deltas.values() {
        match delta.op {
            I18nVoiceoverDubbingDeltaOpKind::Add => {
                if let Some(after) = &delta.after {
                    for track in after.tracks.values() {
                        if is_speaker_voice_protected_in(
                            protected_speaker_voices,
                            &after.speaker_id,
                            &track.voice_actor_id,
                        ) {
                            touched
                                .insert(format!("{}:{}", after.speaker_id, track.voice_actor_id));
                        }
                    }
                }
            }
            I18nVoiceoverDubbingDeltaOpKind::Remove => {
                if let Some(before) = &delta.before {
                    for track in before.tracks.values() {
                        if is_speaker_voice_protected_in(
                            protected_speaker_voices,
                            &before.speaker_id,
                            &track.voice_actor_id,
                        ) {
                            touched
                                .insert(format!("{}:{}", before.speaker_id, track.voice_actor_id));
                        }
                    }
                }
            }
            I18nVoiceoverDubbingDeltaOpKind::Modify => {
                if let (Some(before), Some(after)) = (&delta.before, &delta.after) {
                    if before.speaker_id != after.speaker_id {
                        if protected_speaker_voices.contains_key(&before.speaker_id) {
                            touched.insert(format!("{}:*", before.speaker_id));
                        }
                        if protected_speaker_voices.contains_key(&after.speaker_id) {
                            touched.insert(format!("{}:*", after.speaker_id));
                        }
                    }
                    let all_locales: BTreeSet<&String> =
                        before.tracks.keys().chain(after.tracks.keys()).collect();
                    for locale in all_locales {
                        let btrack = before.tracks.get(locale);
                        let atrack = after.tracks.get(locale);
                        if btrack == atrack {
                            continue;
                        }
                        if let Some(bt) = btrack
                            && is_speaker_voice_protected_in(
                                protected_speaker_voices,
                                &before.speaker_id,
                                &bt.voice_actor_id,
                            )
                        {
                            touched.insert(format!("{}:{}", before.speaker_id, bt.voice_actor_id));
                        }
                        if let Some(at) = atrack
                            && is_speaker_voice_protected_in(
                                protected_speaker_voices,
                                &after.speaker_id,
                                &at.voice_actor_id,
                            )
                        {
                            touched.insert(format!("{}:{}", after.speaker_id, at.voice_actor_id));
                        }
                    }
                }
            }
        }
    }

    touched.into_iter().collect()
}

fn compute_preflight_audit(
    locked_master_locales: &BTreeSet<String>,
    protected_speaker_voices: &BTreeMap<String, BTreeSet<String>>,
    master_locale_delta: Option<&I18nVoiceoverMasterLocaleDelta>,
    cue_deltas: &BTreeMap<String, I18nVoiceoverDubbingCueDelta>,
    locked_master_locale_deltas: &BTreeMap<String, I18nVoiceoverLockedMasterLocaleDelta>,
    protected_speaker_voice_deltas: &BTreeMap<String, I18nVoiceoverProtectedSpeakerVoiceDelta>,
) -> I18nVoiceoverDubbingDeltaPreflightAudit {
    let mut findings = Vec::new();

    for locale in collect_touched_locked_master_locales(
        locked_master_locales,
        master_locale_delta,
        cue_deltas,
        locked_master_locale_deltas,
    ) {
        findings.push(I18nVoiceoverDubbingDeltaAuditFinding {
            code: String::from("LOCKED_MASTER_LOCALE_TOUCHED"),
            severity: I18nVoiceoverDubbingDeltaAuditSeverity::Warning,
            target: locale.clone(),
            message: format!(
                "patch mutates locked master locale `{locale}`; explicit approval required"
            ),
        });
    }

    for speaker_voice in collect_touched_protected_speaker_voices(
        protected_speaker_voices,
        cue_deltas,
        protected_speaker_voice_deltas,
    ) {
        findings.push(I18nVoiceoverDubbingDeltaAuditFinding {
            code: String::from("PROTECTED_SPEAKER_VOICE_TOUCHED"),
            severity: I18nVoiceoverDubbingDeltaAuditSeverity::Warning,
            target: speaker_voice.clone(),
            message: format!(
                "patch mutates protected speaker voice `{speaker_voice}`; explicit approval required"
            ),
        });
    }

    findings.sort();
    let verdict = if findings
        .iter()
        .any(|f| f.severity == I18nVoiceoverDubbingDeltaAuditSeverity::Critical)
    {
        I18nVoiceoverDubbingDeltaPreflightVerdict::Blocked
    } else if !findings.is_empty() {
        I18nVoiceoverDubbingDeltaPreflightVerdict::RequiresApproval
    } else {
        I18nVoiceoverDubbingDeltaPreflightVerdict::Approved
    };

    I18nVoiceoverDubbingDeltaPreflightAudit { verdict, findings }
}

fn validate_identifier(
    field: &'static str,
    raw: &str,
    min_len: usize,
    max_len: usize,
) -> Result<(), I18nVoiceoverDubbingDeltaPatchStoreError> {
    if raw.len() < min_len || raw.len() > max_len {
        return Err(I18nVoiceoverDubbingDeltaPatchStoreError::InvalidField {
            field,
            message: format!("length {} must be in {min_len}..={max_len}", raw.len()),
        });
    }
    if !raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'))
    {
        return Err(I18nVoiceoverDubbingDeltaPatchStoreError::InvalidField {
            field,
            message: String::from("only ASCII alphanumeric and '_', '-', '.', ':' are allowed"),
        });
    }
    if raw.starts_with('.') || raw.ends_with('.') || raw.contains("..") {
        return Err(I18nVoiceoverDubbingDeltaPatchStoreError::InvalidField {
            field,
            message: String::from("cannot start/end with '.' or contain '..'"),
        });
    }
    Ok(())
}

fn validate_text_field(
    field: &'static str,
    raw: &str,
    min_len: usize,
    max_len: usize,
) -> Result<(), I18nVoiceoverDubbingDeltaPatchStoreError> {
    if raw.len() < min_len || raw.len() > max_len {
        return Err(I18nVoiceoverDubbingDeltaPatchStoreError::InvalidField {
            field,
            message: format!("length {} must be in {min_len}..={max_len}", raw.len()),
        });
    }
    if raw
        .chars()
        .any(|c| c.is_control() && c != '\n' && c != '\t')
    {
        return Err(I18nVoiceoverDubbingDeltaPatchStoreError::InvalidField {
            field,
            message: String::from("control characters are not allowed"),
        });
    }
    Ok(())
}

fn validate_digest_hex(
    field: &'static str,
    raw: &str,
) -> Result<(), I18nVoiceoverDubbingDeltaPatchStoreError> {
    if raw.len() != DIGEST_HEX_LEN
        || !raw
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(I18nVoiceoverDubbingDeltaPatchStoreError::InvalidField {
            field,
            message: format!("expected {DIGEST_HEX_LEN}-char lowercase hex digest"),
        });
    }
    Ok(())
}

fn validate_kv_map(
    field: &'static str,
    map: &BTreeMap<String, String>,
) -> Result<(), I18nVoiceoverDubbingDeltaPatchStoreError> {
    if map.len() > MAX_KV_COUNT {
        return Err(I18nVoiceoverDubbingDeltaPatchStoreError::LimitExceeded {
            field,
            found: map.len(),
            max_allowed: MAX_KV_COUNT,
        });
    }
    for (k, v) in map {
        validate_identifier(field, k, 1, MAX_KV_KEY_LEN)?;
        validate_text_field(field, v, 0, MAX_KV_VALUE_LEN)?;
    }
    Ok(())
}

fn hash_u32(hasher: &mut blake3::Hasher, value: u32) {
    hasher.update(&value.to_le_bytes());
}

fn hash_u64(hasher: &mut blake3::Hasher, value: u64) {
    hasher.update(&value.to_le_bytes());
}

fn hash_str(hasher: &mut blake3::Hasher, value: &str) {
    hash_u64(hasher, value.len() as u64);
    hasher.update(value.as_bytes());
}

fn hash_opt_str(hasher: &mut blake3::Hasher, value: Option<&str>) {
    match value {
        Some(s) => {
            hasher.update(&[1]);
            hash_str(hasher, s);
        }
        None => {
            hasher.update(&[0]);
        }
    }
}

fn hash_opt_u32(hasher: &mut blake3::Hasher, value: Option<u32>) {
    match value {
        Some(v) => {
            hasher.update(&[1]);
            hash_u32(hasher, v);
        }
        None => {
            hasher.update(&[0]);
        }
    }
}

fn hash_str_set(hasher: &mut blake3::Hasher, set: &BTreeSet<String>) {
    hash_u64(hasher, set.len() as u64);
    for item in set {
        hash_str(hasher, item);
    }
}

fn hash_opt_str_set(hasher: &mut blake3::Hasher, set: Option<&BTreeSet<String>>) {
    match set {
        Some(s) => {
            hasher.update(&[1]);
            hash_str_set(hasher, s);
        }
        None => {
            hasher.update(&[0]);
        }
    }
}

fn hash_kv_map(hasher: &mut blake3::Hasher, map: &BTreeMap<String, String>) {
    hash_u64(hasher, map.len() as u64);
    for (k, v) in map {
        hash_str(hasher, k);
        hash_str(hasher, v);
    }
}

fn hash_protected_speaker_voices(
    hasher: &mut blake3::Hasher,
    map: &BTreeMap<String, BTreeSet<String>>,
) {
    hash_u64(hasher, map.len() as u64);
    for (speaker, voices) in map {
        hash_str(hasher, speaker);
        hash_str_set(hasher, voices);
    }
}

fn hash_budget_policy(hasher: &mut blake3::Hasher, policy: &I18nVoiceoverBudgetPolicy) {
    hash_u32(hasher, policy.lip_sync_tolerance_ms);
    hash_u32(hasher, policy.max_duration_expansion_bps);
    hash_u32(hasher, policy.max_duration_compression_bps);
    hash_u32(hasher, policy.max_track_duration_ms);
}

fn hash_track_spec(hasher: &mut blake3::Hasher, track: &I18nVoiceoverTrackBindingSpec) {
    hash_str(hasher, &track.locale_tag);
    hash_str(hasher, &track.audio_asset_path);
    hash_str(hasher, &track.audio_content_blake3_hex);
    hash_str(hasher, &track.voice_actor_id);
    hash_u32(hasher, track.start_ms);
    hash_u32(hasher, track.end_ms);
    hash_u32(hasher, track.duration_ms);
    hash_u32(hasher, track.lip_sync_offset_ms);
    hash_opt_u32(hasher, track.lip_sync_tolerance_override_ms);
    hash_opt_u32(hasher, track.duration_margin_bps_override);
    hash_u32(hasher, track.compression_ratio_bps);
    hash_u64(hasher, track.lip_sync_cues.len() as u64);
    for cue in &track.lip_sync_cues {
        hash_u32(hasher, cue.at_ms);
        hash_u32(hasher, cue.duration_ms);
        hash_str(hasher, cue.viseme.as_str());
        hasher.update(&cue.weight_permille.to_le_bytes());
    }
}

fn hash_cue_spec(hasher: &mut blake3::Hasher, cue: &I18nVoiceoverDubbingCueSpec) {
    hash_str(hasher, &cue.cue_id);
    hash_str(hasher, &cue.scene_id);
    hash_str(hasher, &cue.speaker_id);
    hash_u32(hasher, cue.master_duration_ms);
    hash_u64(hasher, cue.tracks.len() as u64);
    for (locale, track) in &cue.tracks {
        hash_str(hasher, locale);
        hash_track_spec(hasher, track);
    }
}

fn hash_cue_delta(hasher: &mut blake3::Hasher, delta: &I18nVoiceoverDubbingCueDelta) {
    hash_str(hasher, delta.op.as_str());
    hash_str(hasher, &delta.cue_id);
    match &delta.before {
        Some(c) => {
            hasher.update(&[1]);
            hash_cue_spec(hasher, c);
        }
        None => {
            hasher.update(&[0]);
        }
    }
    match &delta.after {
        Some(c) => {
            hasher.update(&[1]);
            hash_cue_spec(hasher, c);
        }
        None => {
            hasher.update(&[0]);
        }
    }
}

fn hash_stats(hasher: &mut blake3::Hasher, stats: &I18nVoiceoverDubbingDeltaPatchStats) {
    hasher.update(&[
        u8::from(stats.master_locale_changed),
        u8::from(stats.budget_policy_changed),
    ]);
    hash_u64(hasher, stats.added_cues as u64);
    hash_u64(hasher, stats.modified_cues as u64);
    hash_u64(hasher, stats.removed_cues as u64);
    hash_u64(hasher, stats.added_tracks as u64);
    hash_u64(hasher, stats.modified_tracks as u64);
    hash_u64(hasher, stats.removed_tracks as u64);
    hash_u64(hasher, stats.locked_master_locale_changes as u64);
    hash_u64(hasher, stats.protected_speaker_voice_changes as u64);
    hash_u64(hasher, stats.total_changes as u64);
}

fn hash_preflight_audit(
    hasher: &mut blake3::Hasher,
    audit: &I18nVoiceoverDubbingDeltaPreflightAudit,
) {
    hash_str(hasher, audit.verdict.as_str());
    hash_u64(hasher, audit.findings.len() as u64);
    for f in &audit.findings {
        hash_str(hasher, &f.code);
        hash_str(hasher, f.severity.as_str());
        hash_str(hasher, &f.target);
        hash_str(hasher, &f.message);
    }
}

// ============================================================================
// Atomic I/O & History Enumeration Helpers
// ============================================================================

fn backup_path_for(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(I18N_VOICEOVER_DUBBING_DELTA_PATCH_BACKUP_SUFFIX);
    PathBuf::from(os)
}

fn list_history_sequences_in_dir(
    history_dir: &Path,
) -> Result<Vec<u64>, I18nVoiceoverDubbingDeltaPatchStoreError> {
    if !history_dir.exists() {
        return Ok(Vec::new());
    }
    let mut seqs = Vec::new();
    let entries = fs::read_dir(history_dir).map_err(|err| {
        I18nVoiceoverDubbingDeltaPatchStoreError::io("list_history", history_dir, &err)
    })?;
    for entry in entries {
        let entry = entry.map_err(|err| {
            I18nVoiceoverDubbingDeltaPatchStoreError::io("list_history_entry", history_dir, &err)
        })?;
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let suffix = format!(".{I18N_VOICEOVER_DUBBING_DELTA_PATCH_FILE_EXTENSION}");
        if let Some(rest) = name
            .strip_prefix("seq_")
            .and_then(|s| s.strip_suffix(&suffix))
            && let Ok(seq) = rest.parse::<u64>()
            && seq > 0
        {
            seqs.push(seq);
        }
    }
    seqs.sort_unstable();
    Ok(seqs)
}

fn create_temp_file_in(
    dir: &Path,
    prefix: &str,
) -> Result<NamedTempFile, I18nVoiceoverDubbingDeltaPatchStoreError> {
    Builder::new()
        .prefix(prefix)
        .suffix(I18N_VOICEOVER_DUBBING_DELTA_PATCH_TEMP_SUFFIX)
        .tempfile_in(dir)
        .map_err(|err| I18nVoiceoverDubbingDeltaPatchStoreError::io("create_temp_file", dir, &err))
}

fn persist_temp_file(
    tmp: NamedTempFile,
    dest: &Path,
) -> Result<(), I18nVoiceoverDubbingDeltaPatchStoreError> {
    let mut current = tmp;
    for attempt in 0..ATOMIC_PERSIST_MAX_ATTEMPTS {
        match current.persist(dest) {
            Ok(_) => return Ok(()),
            Err(persist_err) => {
                if attempt + 1 >= ATOMIC_PERSIST_MAX_ATTEMPTS {
                    return Err(I18nVoiceoverDubbingDeltaPatchStoreError::io(
                        "persist_temp_file",
                        dest,
                        &persist_err.error,
                    ));
                }
                current = persist_err.file;
            }
        }
    }
    Err(I18nVoiceoverDubbingDeltaPatchStoreError::Io {
        operation: "persist_temp_file",
        path: dest.display().to_string(),
        message: String::from("exceeded atomic persist attempts"),
    })
}

fn atomic_write_new_file(
    dest: &Path,
    bytes: &[u8],
) -> Result<(), I18nVoiceoverDubbingDeltaPatchStoreError> {
    let parent = dest.parent().unwrap_or_else(|| Path::new("."));
    let mut tmp = create_temp_file_in(parent, ".i18n_vo_write_")?;
    tmp.write_all(bytes).map_err(|err| {
        I18nVoiceoverDubbingDeltaPatchStoreError::io("write_temp_file", dest, &err)
    })?;
    tmp.as_file().sync_all().map_err(|err| {
        I18nVoiceoverDubbingDeltaPatchStoreError::io("sync_temp_file", dest, &err)
    })?;
    persist_temp_file(tmp, dest)
}

fn atomic_replace_with_backup<F>(
    target: &Path,
    bytes: &[u8],
    operation: &'static str,
    fault: I18nVoiceoverDubbingDeltaPatchFaultInjection,
    verify_readback: F,
) -> Result<(), I18nVoiceoverDubbingDeltaPatchStoreError>
where
    F: Fn(&[u8], &Path) -> Result<(), I18nVoiceoverDubbingDeltaPatchStoreError>,
{
    if fault == I18nVoiceoverDubbingDeltaPatchFaultInjection::FailBeforeWrite {
        return Err(I18nVoiceoverDubbingDeltaPatchStoreError::FaultInjected {
            stage: "before_write",
            operation,
        });
    }

    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    let mut tmp = create_temp_file_in(parent, ".i18n_vo_active_")?;
    tmp.write_all(bytes).map_err(|err| {
        I18nVoiceoverDubbingDeltaPatchStoreError::io("write_temp_active", target, &err)
    })?;
    tmp.as_file().sync_all().map_err(|err| {
        I18nVoiceoverDubbingDeltaPatchStoreError::io("sync_temp_active", target, &err)
    })?;

    if fault == I18nVoiceoverDubbingDeltaPatchFaultInjection::FailAfterTempSync {
        let _ = tmp.keep();
        return Err(I18nVoiceoverDubbingDeltaPatchStoreError::FaultInjected {
            stage: "after_temp_sync",
            operation,
        });
    }

    let backup_path = backup_path_for(target);
    let had_existing = target.exists();
    if had_existing {
        let old_bytes = fs::read(target).map_err(|err| {
            I18nVoiceoverDubbingDeltaPatchStoreError::io("read_for_backup", target, &err)
        })?;
        atomic_write_new_file(&backup_path, &old_bytes)?;
    }

    if fault == I18nVoiceoverDubbingDeltaPatchFaultInjection::FailDuringBackupSwap {
        return Err(I18nVoiceoverDubbingDeltaPatchStoreError::FaultInjected {
            stage: "during_backup_swap",
            operation,
        });
    }

    if fault == I18nVoiceoverDubbingDeltaPatchFaultInjection::SimulateHalfWriteCrash {
        let half = bytes.len() / 2;
        fs::write(target, &bytes[..half]).map_err(|err| {
            I18nVoiceoverDubbingDeltaPatchStoreError::io("simulate_half_write", target, &err)
        })?;
        return Err(I18nVoiceoverDubbingDeltaPatchStoreError::FaultInjected {
            stage: "simulate_half_write_crash",
            operation,
        });
    }

    persist_temp_file(tmp, target)?;

    if fault == I18nVoiceoverDubbingDeltaPatchFaultInjection::FailReadbackVerify {
        if had_existing && backup_path.exists() {
            let _ = fs::copy(&backup_path, target);
        } else {
            let _ = fs::remove_file(target);
        }
        return Err(I18nVoiceoverDubbingDeltaPatchStoreError::FaultInjected {
            stage: "readback_verify",
            operation,
        });
    }

    let written = fs::read(target).map_err(|err| {
        I18nVoiceoverDubbingDeltaPatchStoreError::io("readback_active", target, &err)
    })?;
    if let Err(err) = verify_readback(&written, target) {
        if had_existing && backup_path.exists() {
            let _ = fs::copy(&backup_path, target);
        }
        return Err(err);
    }

    Ok(())
}

// ============================================================================
// Hand-Written Deterministic Strict JSON Writer & Parser (Zero serde_json)
// ============================================================================

fn write_json_str(s: &str, out: &mut String) {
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

fn write_json_opt_str(opt: Option<&str>, out: &mut String) {
    match opt {
        Some(s) => write_json_str(s, out),
        None => out.push_str("null"),
    }
}

fn write_json_opt_u32(opt: Option<u32>, out: &mut String) {
    match opt {
        Some(v) => {
            let _ = write!(out, "{v}");
        }
        None => out.push_str("null"),
    }
}

fn write_json_str_set(set: &BTreeSet<String>, out: &mut String) {
    out.push('[');
    for (idx, item) in set.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(item, out);
    }
    out.push(']');
}

fn write_json_kv_map(map: &BTreeMap<String, String>, out: &mut String) {
    out.push('{');
    for (idx, (k, v)) in map.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(k, out);
        out.push(':');
        write_json_str(v, out);
    }
    out.push('}');
}

fn write_json_protected_speaker_voices(map: &BTreeMap<String, BTreeSet<String>>, out: &mut String) {
    out.push('{');
    for (idx, (k, v)) in map.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(k, out);
        out.push(':');
        write_json_str_set(v, out);
    }
    out.push('}');
}

fn write_json_budget_policy(policy: &I18nVoiceoverBudgetPolicy, out: &mut String) {
    let _ = write!(
        out,
        "{{\"lip_sync_tolerance_ms\":{},\"max_duration_expansion_bps\":{},\"max_duration_compression_bps\":{},\"max_track_duration_ms\":{}}}",
        policy.lip_sync_tolerance_ms,
        policy.max_duration_expansion_bps,
        policy.max_duration_compression_bps,
        policy.max_track_duration_ms
    );
}

fn write_json_track_spec(track: &I18nVoiceoverTrackBindingSpec, out: &mut String) {
    out.push_str("{\"locale_tag\":");
    write_json_str(&track.locale_tag, out);
    out.push_str(",\"audio_asset_path\":");
    write_json_str(&track.audio_asset_path, out);
    out.push_str(",\"audio_content_blake3_hex\":");
    write_json_str(&track.audio_content_blake3_hex, out);
    out.push_str(",\"voice_actor_id\":");
    write_json_str(&track.voice_actor_id, out);
    let _ = write!(
        out,
        ",\"start_ms\":{},\"end_ms\":{},\"duration_ms\":{},\"lip_sync_offset_ms\":{}",
        track.start_ms, track.end_ms, track.duration_ms, track.lip_sync_offset_ms
    );
    out.push_str(",\"lip_sync_tolerance_override_ms\":");
    write_json_opt_u32(track.lip_sync_tolerance_override_ms, out);
    out.push_str(",\"duration_margin_bps_override\":");
    write_json_opt_u32(track.duration_margin_bps_override, out);
    let _ = write!(
        out,
        ",\"compression_ratio_bps\":{},\"lip_sync_cues\":[",
        track.compression_ratio_bps
    );
    for (idx, cue) in track.lip_sync_cues.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "{{\"at_ms\":{},\"duration_ms\":{},\"viseme\":",
            cue.at_ms, cue.duration_ms
        );
        write_json_str(cue.viseme.as_str(), out);
        let _ = write!(out, ",\"weight_permille\":{}}}", cue.weight_permille);
    }
    out.push_str("]}");
}

fn write_json_cue_spec(cue: &I18nVoiceoverDubbingCueSpec, out: &mut String) {
    out.push_str("{\"cue_id\":");
    write_json_str(&cue.cue_id, out);
    out.push_str(",\"scene_id\":");
    write_json_str(&cue.scene_id, out);
    out.push_str(",\"speaker_id\":");
    write_json_str(&cue.speaker_id, out);
    let _ = write!(
        out,
        ",\"master_duration_ms\":{},\"tracks\":{{",
        cue.master_duration_ms
    );
    for (idx, (locale, track)) in cue.tracks.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(locale, out);
        out.push(':');
        write_json_track_spec(track, out);
    }
    out.push_str("}}");
}

fn write_snapshot_json(snapshot: &I18nVoiceoverDubbingDeltaPatchSnapshot, out: &mut String) {
    let _ = write!(
        out,
        "{{\"schema_version\":{},\"patch_id\":",
        snapshot.schema_version
    );
    write_json_str(&snapshot.patch_id, out);
    let _ = write!(out, ",\"sequence\":{},\"workspace_id\":", snapshot.sequence);
    write_json_str(&snapshot.workspace_id, out);
    let _ = write!(
        out,
        ",\"base_revision\":{},\"target_revision\":{},\"base_snapshot_blake3_hex\":",
        snapshot.base_revision, snapshot.target_revision
    );
    write_json_str(&snapshot.base_snapshot_blake3_hex, out);
    out.push_str(",\"target_snapshot_blake3_hex\":");
    write_json_str(&snapshot.target_snapshot_blake3_hex, out);
    out.push_str(",\"prev_audit_hash\":");
    write_json_opt_str(snapshot.prev_audit_hash.as_deref(), out);
    out.push_str(",\"author\":");
    write_json_str(&snapshot.author, out);
    out.push_str(",\"reason\":");
    write_json_str(&snapshot.reason, out);
    out.push_str(",\"budget_policy\":");
    write_json_budget_policy(&snapshot.budget_policy, out);
    out.push_str(",\"locked_master_locales\":");
    write_json_str_set(&snapshot.locked_master_locales, out);
    out.push_str(",\"protected_speaker_voices\":");
    write_json_protected_speaker_voices(&snapshot.protected_speaker_voices, out);

    out.push_str(",\"master_locale_delta\":");
    match &snapshot.master_locale_delta {
        Some(d) => {
            out.push_str("{\"before_locale\":");
            write_json_str(&d.before_locale, out);
            out.push_str(",\"after_locale\":");
            write_json_str(&d.after_locale, out);
            out.push('}');
        }
        None => out.push_str("null"),
    }

    out.push_str(",\"budget_policy_delta\":");
    match &snapshot.budget_policy_delta {
        Some(d) => {
            out.push_str("{\"before_policy\":");
            write_json_budget_policy(&d.before_policy, out);
            out.push_str(",\"after_policy\":");
            write_json_budget_policy(&d.after_policy, out);
            out.push('}');
        }
        None => out.push_str("null"),
    }

    out.push_str(",\"cue_deltas\":{");
    for (idx, (cue_id, d)) in snapshot.cue_deltas.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(cue_id, out);
        out.push_str(":{\"op\":");
        write_json_str(d.op.as_str(), out);
        out.push_str(",\"cue_id\":");
        write_json_str(&d.cue_id, out);
        out.push_str(",\"before\":");
        match &d.before {
            Some(c) => write_json_cue_spec(c, out),
            None => out.push_str("null"),
        }
        out.push_str(",\"after\":");
        match &d.after {
            Some(c) => write_json_cue_spec(c, out),
            None => out.push_str("null"),
        }
        out.push('}');
    }
    out.push('}');

    out.push_str(",\"locked_master_locale_deltas\":{");
    for (idx, (locale, d)) in snapshot.locked_master_locale_deltas.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(locale, out);
        out.push_str(":{\"op\":");
        write_json_str(d.op.as_str(), out);
        out.push_str(",\"locale_tag\":");
        write_json_str(&d.locale_tag, out);
        out.push('}');
    }
    out.push('}');

    out.push_str(",\"protected_speaker_voice_deltas\":{");
    for (idx, (speaker, d)) in snapshot.protected_speaker_voice_deltas.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(speaker, out);
        out.push_str(":{\"op\":");
        write_json_str(d.op.as_str(), out);
        out.push_str(",\"speaker_id\":");
        write_json_str(&d.speaker_id, out);
        out.push_str(",\"before_voices\":");
        match &d.before_voices {
            Some(s) => write_json_str_set(s, out),
            None => out.push_str("null"),
        }
        out.push_str(",\"after_voices\":");
        match &d.after_voices {
            Some(s) => write_json_str_set(s, out),
            None => out.push_str("null"),
        }
        out.push('}');
    }
    out.push('}');

    out.push_str(",\"approval_notes\":");
    write_json_kv_map(&snapshot.approval_notes, out);

    let s = &snapshot.stats;
    let _ = write!(
        out,
        ",\"stats\":{{\"master_locale_changed\":{},\"budget_policy_changed\":{},\"added_cues\":{},\"modified_cues\":{},\"removed_cues\":{},\"added_tracks\":{},\"modified_tracks\":{},\"removed_tracks\":{},\"locked_master_locale_changes\":{},\"protected_speaker_voice_changes\":{},\"total_changes\":{}}}",
        s.master_locale_changed,
        s.budget_policy_changed,
        s.added_cues,
        s.modified_cues,
        s.removed_cues,
        s.added_tracks,
        s.modified_tracks,
        s.removed_tracks,
        s.locked_master_locale_changes,
        s.protected_speaker_voice_changes,
        s.total_changes
    );

    out.push_str(",\"preflight_audit\":{\"verdict\":");
    write_json_str(snapshot.preflight_audit.verdict.as_str(), out);
    out.push_str(",\"findings\":[");
    for (idx, f) in snapshot.preflight_audit.findings.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"code\":");
        write_json_str(&f.code, out);
        out.push_str(",\"severity\":");
        write_json_str(f.severity.as_str(), out);
        out.push_str(",\"target\":");
        write_json_str(&f.target, out);
        out.push_str(",\"message\":");
        write_json_str(&f.message, out);
        out.push('}');
    }
    out.push_str("]}");

    out.push_str(",\"content_blake3_hex\":");
    write_json_str(&snapshot.content_blake3_hex, out);
    out.push_str(",\"audit_hash\":");
    write_json_str(&snapshot.audit_hash, out);
    out.push('}');
}

#[derive(Debug, Clone)]
enum JsonVal {
    Null,
    Bool(bool),
    Uint(u64),
    Str(String),
    Arr(Vec<JsonVal>),
    Obj(BTreeMap<String, JsonVal>),
}

struct StrictJsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    context: &'a str,
}

impl<'a> StrictJsonParser<'a> {
    fn parse(
        raw: &'a str,
        context: &'a str,
    ) -> Result<JsonVal, I18nVoiceoverDubbingDeltaPatchStoreError> {
        let mut p = Self {
            bytes: raw.as_bytes(),
            pos: 0,
            context,
        };
        let val = p.parse_value(0)?;
        p.skip_ws();
        if p.pos != p.bytes.len() {
            return Err(p.err("unexpected trailing bytes after JSON value"));
        }
        Ok(val)
    }

    fn err(&self, msg: impl Into<String>) -> I18nVoiceoverDubbingDeltaPatchStoreError {
        I18nVoiceoverDubbingDeltaPatchStoreError::Deserialize {
            format: "JSON",
            context: self.context.to_owned(),
            message: format!("at byte {}: {}", self.pos, msg.into()),
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\n' | b'\r' | b'\t')
        {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(
        &mut self,
        depth: usize,
    ) -> Result<JsonVal, I18nVoiceoverDubbingDeltaPatchStoreError> {
        if depth > DEFAULT_MAX_NESTING_DEPTH {
            return Err(self.err("JSON nesting depth exceeded"));
        }
        self.skip_ws();
        match self.peek() {
            Some(b'n') => {
                self.expect_literal(b"null")?;
                Ok(JsonVal::Null)
            }
            Some(b't') => {
                self.expect_literal(b"true")?;
                Ok(JsonVal::Bool(true))
            }
            Some(b'f') => {
                self.expect_literal(b"false")?;
                Ok(JsonVal::Bool(false))
            }
            Some(b'"') => self.parse_string().map(JsonVal::Str),
            Some(b'[') => self.parse_array(depth + 1),
            Some(b'{') => self.parse_object(depth + 1),
            Some(b'0'..=b'9') => self.parse_uint().map(JsonVal::Uint),
            Some(b'-') => Err(self.err("negative numbers are not allowed")),
            Some(other) => Err(self.err(format!("unexpected byte 0x{other:02x}"))),
            None => Err(self.err("unexpected EOF")),
        }
    }

    fn expect_literal(
        &mut self,
        lit: &[u8],
    ) -> Result<(), I18nVoiceoverDubbingDeltaPatchStoreError> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(self.err("invalid literal"))
        }
    }

    fn parse_uint(&mut self) -> Result<u64, I18nVoiceoverDubbingDeltaPatchStoreError> {
        let start = self.pos;
        if self.peek() == Some(b'0') {
            self.pos += 1;
            if matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.err("leading zeros are not allowed in JSON numbers"));
            }
        } else {
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err(self.err("floating-point numbers are strictly forbidden"));
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| self.err("invalid UTF-8 in integer"))?;
        slice
            .parse::<u64>()
            .map_err(|_| self.err("u64 integer overflow"))
    }

    fn parse_string(&mut self) -> Result<String, I18nVoiceoverDubbingDeltaPatchStoreError> {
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
                let esc = self.peek().ok_or_else(|| self.err("unterminated escape"))?;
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
                        if (0xD800..=0xDBFF).contains(&code) {
                            if !self.bytes[self.pos..].starts_with(b"\\u") {
                                return Err(self.err("unpaired high surrogate"));
                            }
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err(self.err("invalid low surrogate"));
                            }
                            let combined = 0x10000
                                + ((u32::from(code) - 0xD800) << 10)
                                + (u32::from(low) - 0xDC00);
                            let ch = char::from_u32(combined)
                                .ok_or_else(|| self.err("invalid unicode scalar"))?;
                            out.push(ch);
                        } else {
                            let ch = char::from_u32(u32::from(code))
                                .ok_or_else(|| self.err("invalid unicode escape"))?;
                            out.push(ch);
                        }
                    }
                    _ => return Err(self.err("invalid escape sequence")),
                }
            } else if b < 0x20 {
                return Err(self.err("unescaped control character in string"));
            } else if b < 0x80 {
                out.push(b as char);
                self.pos += 1;
            } else {
                let rest = std::str::from_utf8(&self.bytes[self.pos..])
                    .map_err(|_| self.err("invalid UTF-8 sequence in string"))?;
                let ch = rest
                    .chars()
                    .next()
                    .ok_or_else(|| self.err("unexpected EOF in UTF-8"))?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err(self.err("unterminated JSON string"))
    }

    fn parse_hex4(&mut self) -> Result<u16, I18nVoiceoverDubbingDeltaPatchStoreError> {
        if self.pos + 4 > self.bytes.len() {
            return Err(self.err("truncated \\uXXXX escape"));
        }
        let s = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
            .map_err(|_| self.err("invalid UTF-8 in \\uXXXX"))?;
        self.pos += 4;
        u16::from_str_radix(s, 16).map_err(|_| self.err("invalid hex in \\uXXXX"))
    }

    fn parse_array(
        &mut self,
        depth: usize,
    ) -> Result<JsonVal, I18nVoiceoverDubbingDeltaPatchStoreError> {
        self.pos += 1;
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonVal::Arr(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonVal::Arr(items));
                }
                _ => return Err(self.err("expected ',' or ']' in array")),
            }
        }
    }

    fn parse_object(
        &mut self,
        depth: usize,
    ) -> Result<JsonVal, I18nVoiceoverDubbingDeltaPatchStoreError> {
        self.pos += 1;
        self.skip_ws();
        let mut map = BTreeMap::new();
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
                return Err(self.err(format!("duplicate JSON key `{key}`")));
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonVal::Obj(map));
                }
                _ => return Err(self.err("expected ',' or '}' in object")),
            }
        }
    }
}

fn json_err(context: &str, msg: impl Into<String>) -> I18nVoiceoverDubbingDeltaPatchStoreError {
    I18nVoiceoverDubbingDeltaPatchStoreError::Deserialize {
        format: "JSON",
        context: context.to_owned(),
        message: msg.into(),
    }
}

fn as_obj<'a>(
    val: &'a JsonVal,
    ctx: &str,
    expected_keys: &[&str],
) -> Result<&'a BTreeMap<String, JsonVal>, I18nVoiceoverDubbingDeltaPatchStoreError> {
    let JsonVal::Obj(map) = val else {
        return Err(json_err(ctx, "expected JSON object"));
    };
    for key in map.keys() {
        if !expected_keys.contains(&key.as_str()) {
            return Err(json_err(ctx, format!("unknown JSON field `{key}`")));
        }
    }
    Ok(map)
}

fn req_field<'a>(
    obj: &'a BTreeMap<String, JsonVal>,
    key: &str,
    ctx: &str,
) -> Result<&'a JsonVal, I18nVoiceoverDubbingDeltaPatchStoreError> {
    obj.get(key)
        .ok_or_else(|| json_err(ctx, format!("missing required field `{key}`")))
}

fn as_str<'a>(
    val: &'a JsonVal,
    ctx: &str,
) -> Result<&'a str, I18nVoiceoverDubbingDeltaPatchStoreError> {
    match val {
        JsonVal::Str(s) => Ok(s.as_str()),
        _ => Err(json_err(ctx, "expected string")),
    }
}

fn as_opt_str(
    val: &JsonVal,
    ctx: &str,
) -> Result<Option<String>, I18nVoiceoverDubbingDeltaPatchStoreError> {
    match val {
        JsonVal::Null => Ok(None),
        JsonVal::Str(s) => Ok(Some(s.clone())),
        _ => Err(json_err(ctx, "expected string or null")),
    }
}

fn as_bool(val: &JsonVal, ctx: &str) -> Result<bool, I18nVoiceoverDubbingDeltaPatchStoreError> {
    match val {
        JsonVal::Bool(b) => Ok(*b),
        _ => Err(json_err(ctx, "expected bool")),
    }
}

fn as_u64(val: &JsonVal, ctx: &str) -> Result<u64, I18nVoiceoverDubbingDeltaPatchStoreError> {
    match val {
        JsonVal::Uint(n) => Ok(*n),
        _ => Err(json_err(ctx, "expected unsigned integer")),
    }
}

fn as_u32(val: &JsonVal, ctx: &str) -> Result<u32, I18nVoiceoverDubbingDeltaPatchStoreError> {
    let n = as_u64(val, ctx)?;
    u32::try_from(n).map_err(|_| json_err(ctx, "u32 overflow"))
}

fn as_u16(val: &JsonVal, ctx: &str) -> Result<u16, I18nVoiceoverDubbingDeltaPatchStoreError> {
    let n = as_u64(val, ctx)?;
    u16::try_from(n).map_err(|_| json_err(ctx, "u16 overflow"))
}

fn as_usize(val: &JsonVal, ctx: &str) -> Result<usize, I18nVoiceoverDubbingDeltaPatchStoreError> {
    let n = as_u64(val, ctx)?;
    usize::try_from(n).map_err(|_| json_err(ctx, "usize overflow"))
}

fn as_opt_u32(
    val: &JsonVal,
    ctx: &str,
) -> Result<Option<u32>, I18nVoiceoverDubbingDeltaPatchStoreError> {
    match val {
        JsonVal::Null => Ok(None),
        _ => as_u32(val, ctx).map(Some),
    }
}

fn decode_str_set(
    val: &JsonVal,
    ctx: &str,
) -> Result<BTreeSet<String>, I18nVoiceoverDubbingDeltaPatchStoreError> {
    let JsonVal::Arr(items) = val else {
        return Err(json_err(ctx, "expected string array"));
    };
    let mut set = BTreeSet::new();
    for item in items {
        let s = as_str(item, ctx)?.to_owned();
        if !set.insert(s.clone()) {
            return Err(json_err(ctx, format!("duplicate set entry `{s}`")));
        }
    }
    Ok(set)
}

fn decode_kv_map(
    val: &JsonVal,
    ctx: &str,
) -> Result<BTreeMap<String, String>, I18nVoiceoverDubbingDeltaPatchStoreError> {
    let JsonVal::Obj(map) = val else {
        return Err(json_err(ctx, "expected string map object"));
    };
    let mut out = BTreeMap::new();
    for (k, v) in map {
        out.insert(k.clone(), as_str(v, ctx)?.to_owned());
    }
    Ok(out)
}

fn decode_protected_speaker_voices(
    val: &JsonVal,
    ctx: &str,
) -> Result<BTreeMap<String, BTreeSet<String>>, I18nVoiceoverDubbingDeltaPatchStoreError> {
    let JsonVal::Obj(map) = val else {
        return Err(json_err(ctx, "expected protected_speaker_voices object"));
    };
    let mut out = BTreeMap::new();
    for (k, v) in map {
        out.insert(k.clone(), decode_str_set(v, ctx)?);
    }
    Ok(out)
}

fn decode_budget_policy(
    val: &JsonVal,
    ctx: &str,
) -> Result<I18nVoiceoverBudgetPolicy, I18nVoiceoverDubbingDeltaPatchStoreError> {
    let obj = as_obj(
        val,
        ctx,
        &[
            "lip_sync_tolerance_ms",
            "max_duration_expansion_bps",
            "max_duration_compression_bps",
            "max_track_duration_ms",
        ],
    )?;
    Ok(I18nVoiceoverBudgetPolicy {
        lip_sync_tolerance_ms: as_u32(req_field(obj, "lip_sync_tolerance_ms", ctx)?, ctx)?,
        max_duration_expansion_bps: as_u32(
            req_field(obj, "max_duration_expansion_bps", ctx)?,
            ctx,
        )?,
        max_duration_compression_bps: as_u32(
            req_field(obj, "max_duration_compression_bps", ctx)?,
            ctx,
        )?,
        max_track_duration_ms: as_u32(req_field(obj, "max_track_duration_ms", ctx)?, ctx)?,
    })
}

fn decode_track_spec(
    val: &JsonVal,
    ctx: &str,
) -> Result<I18nVoiceoverTrackBindingSpec, I18nVoiceoverDubbingDeltaPatchStoreError> {
    let obj = as_obj(
        val,
        ctx,
        &[
            "locale_tag",
            "audio_asset_path",
            "audio_content_blake3_hex",
            "voice_actor_id",
            "start_ms",
            "end_ms",
            "duration_ms",
            "lip_sync_offset_ms",
            "lip_sync_tolerance_override_ms",
            "duration_margin_bps_override",
            "compression_ratio_bps",
            "lip_sync_cues",
        ],
    )?;
    let JsonVal::Arr(cues_arr) = req_field(obj, "lip_sync_cues", ctx)? else {
        return Err(json_err(ctx, "expected lip_sync_cues array"));
    };
    let mut lip_sync_cues = Vec::with_capacity(cues_arr.len());
    for cval in cues_arr {
        let cobj = as_obj(
            cval,
            ctx,
            &["at_ms", "duration_ms", "viseme", "weight_permille"],
        )?;
        lip_sync_cues.push(I18nVoiceoverLipSyncCueSpec {
            at_ms: as_u32(req_field(cobj, "at_ms", ctx)?, ctx)?,
            duration_ms: as_u32(req_field(cobj, "duration_ms", ctx)?, ctx)?,
            viseme: I18nVoiceoverLipSyncViseme::from_str_strict(as_str(
                req_field(cobj, "viseme", ctx)?,
                ctx,
            )?)?,
            weight_permille: as_u16(req_field(cobj, "weight_permille", ctx)?, ctx)?,
        });
    }
    Ok(I18nVoiceoverTrackBindingSpec {
        locale_tag: as_str(req_field(obj, "locale_tag", ctx)?, ctx)?.to_owned(),
        audio_asset_path: as_str(req_field(obj, "audio_asset_path", ctx)?, ctx)?.to_owned(),
        audio_content_blake3_hex: as_str(req_field(obj, "audio_content_blake3_hex", ctx)?, ctx)?
            .to_owned(),
        voice_actor_id: as_str(req_field(obj, "voice_actor_id", ctx)?, ctx)?.to_owned(),
        start_ms: as_u32(req_field(obj, "start_ms", ctx)?, ctx)?,
        end_ms: as_u32(req_field(obj, "end_ms", ctx)?, ctx)?,
        duration_ms: as_u32(req_field(obj, "duration_ms", ctx)?, ctx)?,
        lip_sync_offset_ms: as_u32(req_field(obj, "lip_sync_offset_ms", ctx)?, ctx)?,
        lip_sync_tolerance_override_ms: as_opt_u32(
            req_field(obj, "lip_sync_tolerance_override_ms", ctx)?,
            ctx,
        )?,
        duration_margin_bps_override: as_opt_u32(
            req_field(obj, "duration_margin_bps_override", ctx)?,
            ctx,
        )?,
        compression_ratio_bps: as_u32(req_field(obj, "compression_ratio_bps", ctx)?, ctx)?,
        lip_sync_cues,
    })
}

fn decode_cue_spec(
    val: &JsonVal,
    ctx: &str,
) -> Result<I18nVoiceoverDubbingCueSpec, I18nVoiceoverDubbingDeltaPatchStoreError> {
    let obj = as_obj(
        val,
        ctx,
        &[
            "cue_id",
            "scene_id",
            "speaker_id",
            "master_duration_ms",
            "tracks",
        ],
    )?;
    let JsonVal::Obj(tracks_map) = req_field(obj, "tracks", ctx)? else {
        return Err(json_err(ctx, "expected tracks object"));
    };
    let mut tracks = BTreeMap::new();
    for (locale, tval) in tracks_map {
        tracks.insert(locale.clone(), decode_track_spec(tval, ctx)?);
    }
    Ok(I18nVoiceoverDubbingCueSpec {
        cue_id: as_str(req_field(obj, "cue_id", ctx)?, ctx)?.to_owned(),
        scene_id: as_str(req_field(obj, "scene_id", ctx)?, ctx)?.to_owned(),
        speaker_id: as_str(req_field(obj, "speaker_id", ctx)?, ctx)?.to_owned(),
        master_duration_ms: as_u32(req_field(obj, "master_duration_ms", ctx)?, ctx)?,
        tracks,
    })
}

fn decode_snapshot_json(
    val: &JsonVal,
    ctx: &str,
) -> Result<I18nVoiceoverDubbingDeltaPatchSnapshot, I18nVoiceoverDubbingDeltaPatchStoreError> {
    let obj = as_obj(
        val,
        ctx,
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
            "budget_policy",
            "locked_master_locales",
            "protected_speaker_voices",
            "master_locale_delta",
            "budget_policy_delta",
            "cue_deltas",
            "locked_master_locale_deltas",
            "protected_speaker_voice_deltas",
            "approval_notes",
            "stats",
            "preflight_audit",
            "content_blake3_hex",
            "audit_hash",
        ],
    )?;

    let master_locale_delta = match req_field(obj, "master_locale_delta", ctx)? {
        JsonVal::Null => None,
        v => {
            let m = as_obj(v, ctx, &["before_locale", "after_locale"])?;
            Some(I18nVoiceoverMasterLocaleDelta {
                before_locale: as_str(req_field(m, "before_locale", ctx)?, ctx)?.to_owned(),
                after_locale: as_str(req_field(m, "after_locale", ctx)?, ctx)?.to_owned(),
            })
        }
    };

    let budget_policy_delta = match req_field(obj, "budget_policy_delta", ctx)? {
        JsonVal::Null => None,
        v => {
            let m = as_obj(v, ctx, &["before_policy", "after_policy"])?;
            Some(I18nVoiceoverBudgetPolicyDelta {
                before_policy: decode_budget_policy(req_field(m, "before_policy", ctx)?, ctx)?,
                after_policy: decode_budget_policy(req_field(m, "after_policy", ctx)?, ctx)?,
            })
        }
    };

    let JsonVal::Obj(cue_deltas_map) = req_field(obj, "cue_deltas", ctx)? else {
        return Err(json_err(ctx, "expected cue_deltas object"));
    };
    let mut cue_deltas = BTreeMap::new();
    for (k, v) in cue_deltas_map {
        let m = as_obj(v, ctx, &["op", "cue_id", "before", "after"])?;
        let before = match req_field(m, "before", ctx)? {
            JsonVal::Null => None,
            bv => Some(decode_cue_spec(bv, ctx)?),
        };
        let after = match req_field(m, "after", ctx)? {
            JsonVal::Null => None,
            av => Some(decode_cue_spec(av, ctx)?),
        };
        cue_deltas.insert(
            k.clone(),
            I18nVoiceoverDubbingCueDelta {
                op: I18nVoiceoverDubbingDeltaOpKind::from_str_strict(as_str(
                    req_field(m, "op", ctx)?,
                    ctx,
                )?)?,
                cue_id: as_str(req_field(m, "cue_id", ctx)?, ctx)?.to_owned(),
                before,
                after,
            },
        );
    }

    let JsonVal::Obj(locked_deltas_map) = req_field(obj, "locked_master_locale_deltas", ctx)?
    else {
        return Err(json_err(ctx, "expected locked_master_locale_deltas object"));
    };
    let mut locked_master_locale_deltas = BTreeMap::new();
    for (k, v) in locked_deltas_map {
        let m = as_obj(v, ctx, &["op", "locale_tag"])?;
        locked_master_locale_deltas.insert(
            k.clone(),
            I18nVoiceoverLockedMasterLocaleDelta {
                op: I18nVoiceoverDubbingProtectedOpKind::from_str_strict(as_str(
                    req_field(m, "op", ctx)?,
                    ctx,
                )?)?,
                locale_tag: as_str(req_field(m, "locale_tag", ctx)?, ctx)?.to_owned(),
            },
        );
    }

    let JsonVal::Obj(prot_deltas_map) = req_field(obj, "protected_speaker_voice_deltas", ctx)?
    else {
        return Err(json_err(
            ctx,
            "expected protected_speaker_voice_deltas object",
        ));
    };
    let mut protected_speaker_voice_deltas = BTreeMap::new();
    for (k, v) in prot_deltas_map {
        let m = as_obj(
            v,
            ctx,
            &["op", "speaker_id", "before_voices", "after_voices"],
        )?;
        let before_voices = match req_field(m, "before_voices", ctx)? {
            JsonVal::Null => None,
            bv => Some(decode_str_set(bv, ctx)?),
        };
        let after_voices = match req_field(m, "after_voices", ctx)? {
            JsonVal::Null => None,
            av => Some(decode_str_set(av, ctx)?),
        };
        protected_speaker_voice_deltas.insert(
            k.clone(),
            I18nVoiceoverProtectedSpeakerVoiceDelta {
                op: I18nVoiceoverDubbingDeltaOpKind::from_str_strict(as_str(
                    req_field(m, "op", ctx)?,
                    ctx,
                )?)?,
                speaker_id: as_str(req_field(m, "speaker_id", ctx)?, ctx)?.to_owned(),
                before_voices,
                after_voices,
            },
        );
    }

    let stats_obj = as_obj(
        req_field(obj, "stats", ctx)?,
        ctx,
        &[
            "master_locale_changed",
            "budget_policy_changed",
            "added_cues",
            "modified_cues",
            "removed_cues",
            "added_tracks",
            "modified_tracks",
            "removed_tracks",
            "locked_master_locale_changes",
            "protected_speaker_voice_changes",
            "total_changes",
        ],
    )?;
    let stats = I18nVoiceoverDubbingDeltaPatchStats {
        master_locale_changed: as_bool(req_field(stats_obj, "master_locale_changed", ctx)?, ctx)?,
        budget_policy_changed: as_bool(req_field(stats_obj, "budget_policy_changed", ctx)?, ctx)?,
        added_cues: as_usize(req_field(stats_obj, "added_cues", ctx)?, ctx)?,
        modified_cues: as_usize(req_field(stats_obj, "modified_cues", ctx)?, ctx)?,
        removed_cues: as_usize(req_field(stats_obj, "removed_cues", ctx)?, ctx)?,
        added_tracks: as_usize(req_field(stats_obj, "added_tracks", ctx)?, ctx)?,
        modified_tracks: as_usize(req_field(stats_obj, "modified_tracks", ctx)?, ctx)?,
        removed_tracks: as_usize(req_field(stats_obj, "removed_tracks", ctx)?, ctx)?,
        locked_master_locale_changes: as_usize(
            req_field(stats_obj, "locked_master_locale_changes", ctx)?,
            ctx,
        )?,
        protected_speaker_voice_changes: as_usize(
            req_field(stats_obj, "protected_speaker_voice_changes", ctx)?,
            ctx,
        )?,
        total_changes: as_usize(req_field(stats_obj, "total_changes", ctx)?, ctx)?,
    };

    let audit_obj = as_obj(
        req_field(obj, "preflight_audit", ctx)?,
        ctx,
        &["verdict", "findings"],
    )?;
    let JsonVal::Arr(findings_arr) = req_field(audit_obj, "findings", ctx)? else {
        return Err(json_err(ctx, "expected preflight_audit.findings array"));
    };
    let mut findings = Vec::with_capacity(findings_arr.len());
    for fval in findings_arr {
        let fobj = as_obj(fval, ctx, &["code", "severity", "target", "message"])?;
        findings.push(I18nVoiceoverDubbingDeltaAuditFinding {
            code: as_str(req_field(fobj, "code", ctx)?, ctx)?.to_owned(),
            severity: I18nVoiceoverDubbingDeltaAuditSeverity::from_str_strict(as_str(
                req_field(fobj, "severity", ctx)?,
                ctx,
            )?)?,
            target: as_str(req_field(fobj, "target", ctx)?, ctx)?.to_owned(),
            message: as_str(req_field(fobj, "message", ctx)?, ctx)?.to_owned(),
        });
    }
    let preflight_audit = I18nVoiceoverDubbingDeltaPreflightAudit {
        verdict: I18nVoiceoverDubbingDeltaPreflightVerdict::from_str_strict(as_str(
            req_field(audit_obj, "verdict", ctx)?,
            ctx,
        )?)?,
        findings,
    };

    Ok(I18nVoiceoverDubbingDeltaPatchSnapshot {
        schema_version: as_u32(req_field(obj, "schema_version", ctx)?, ctx)?,
        patch_id: as_str(req_field(obj, "patch_id", ctx)?, ctx)?.to_owned(),
        sequence: as_u64(req_field(obj, "sequence", ctx)?, ctx)?,
        workspace_id: as_str(req_field(obj, "workspace_id", ctx)?, ctx)?.to_owned(),
        base_revision: as_u64(req_field(obj, "base_revision", ctx)?, ctx)?,
        target_revision: as_u64(req_field(obj, "target_revision", ctx)?, ctx)?,
        base_snapshot_blake3_hex: as_str(req_field(obj, "base_snapshot_blake3_hex", ctx)?, ctx)?
            .to_owned(),
        target_snapshot_blake3_hex: as_str(
            req_field(obj, "target_snapshot_blake3_hex", ctx)?,
            ctx,
        )?
        .to_owned(),
        prev_audit_hash: as_opt_str(req_field(obj, "prev_audit_hash", ctx)?, ctx)?,
        author: as_str(req_field(obj, "author", ctx)?, ctx)?.to_owned(),
        reason: as_str(req_field(obj, "reason", ctx)?, ctx)?.to_owned(),
        budget_policy: decode_budget_policy(req_field(obj, "budget_policy", ctx)?, ctx)?,
        locked_master_locales: decode_str_set(req_field(obj, "locked_master_locales", ctx)?, ctx)?,
        protected_speaker_voices: decode_protected_speaker_voices(
            req_field(obj, "protected_speaker_voices", ctx)?,
            ctx,
        )?,
        master_locale_delta,
        budget_policy_delta,
        cue_deltas,
        locked_master_locale_deltas,
        protected_speaker_voice_deltas,
        approval_notes: decode_kv_map(req_field(obj, "approval_notes", ctx)?, ctx)?,
        stats,
        preflight_audit,
        content_blake3_hex: as_str(req_field(obj, "content_blake3_hex", ctx)?, ctx)?.to_owned(),
        audit_hash: as_str(req_field(obj, "audit_hash", ctx)?, ctx)?.to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_hex(seed: u8) -> String {
        encode_hex(&[seed; 32])
    }

    fn sample_track(locale: &str, actor: &str, duration_ms: u32) -> I18nVoiceoverTrackBindingSpec {
        I18nVoiceoverTrackBindingSpec {
            locale_tag: locale.to_owned(),
            audio_asset_path: format!("audio/vo/{locale}/line_01.ogg"),
            audio_content_blake3_hex: sample_hex(0x11),
            voice_actor_id: actor.to_owned(),
            start_ms: 0,
            end_ms: duration_ms,
            duration_ms,
            lip_sync_offset_ms: 20,
            lip_sync_tolerance_override_ms: None,
            duration_margin_bps_override: None,
            compression_ratio_bps: 10_000,
            lip_sync_cues: vec![
                I18nVoiceoverLipSyncCueSpec::new(0, 120, I18nVoiceoverLipSyncViseme::AA, 800),
                I18nVoiceoverLipSyncCueSpec::new(120, 180, I18nVoiceoverLipSyncViseme::OH, 650),
            ],
        }
    }

    fn sample_baseline() -> I18nVoiceoverDubbingBaselineSnapshot {
        let mut tracks = BTreeMap::new();
        tracks.insert(
            String::from("en-US"),
            sample_track("en-US", "actor_en_01", 2000),
        );
        tracks.insert(
            String::from("zh-CN"),
            sample_track("zh-CN", "actor_zh_01", 2100),
        );

        let mut cues = BTreeMap::new();
        cues.insert(
            String::from("dlg.intro.01"),
            I18nVoiceoverDubbingCueSpec {
                cue_id: String::from("dlg.intro.01"),
                scene_id: String::from("scene_prologue"),
                speaker_id: String::from("speaker_hero"),
                master_duration_ms: 2000,
                tracks,
            },
        );

        let mut locked = BTreeSet::new();
        locked.insert(String::from("en-US"));

        let mut protected = BTreeMap::new();
        let mut hero_actors = BTreeSet::new();
        hero_actors.insert(String::from("actor_en_01"));
        protected.insert(String::from("speaker_hero"), hero_actors);

        I18nVoiceoverDubbingBaselineSnapshot {
            workspace_id: String::from("ws_narrative_vo"),
            revision: 1,
            master_locale: String::from("en-US"),
            budget_policy: I18nVoiceoverBudgetPolicy::default(),
            locked_master_locales: locked,
            protected_speaker_voices: protected,
            cues,
        }
    }

    #[test]
    fn unit_roundtrip_ron_and_json_with_buffer_reuse() {
        let base = sample_baseline();
        let mut target = base.clone();
        target.revision = 2;
        if let Some(cue) = target.cues.get_mut("dlg.intro.01") {
            cue.tracks.insert(
                String::from("ja-JP"),
                sample_track("ja-JP", "actor_ja_01", 2050),
            );
        }

        let Ok(patch) = I18nVoiceoverDubbingDeltaPatchSnapshot::from_baselines(
            "vo_patch_001",
            1,
            "qa_bot",
            "add ja-JP dubbing track",
            None,
            &base,
            &target,
            BTreeMap::new(),
        ) else {
            panic!("failed to build patch");
        };
        assert_eq!(
            patch.preflight_audit.verdict,
            I18nVoiceoverDubbingDeltaPreflightVerdict::Approved
        );

        let mut ron_buf = String::from("stale_ron");
        assert!(patch.to_canonical_ron_into(&mut ron_buf).is_ok());
        let Ok(from_ron) = parse_i18n_voiceover_dubbing_delta_patch_ron_str(&ron_buf, "unit")
        else {
            panic!("ron roundtrip failed");
        };
        assert_eq!(from_ron, patch);

        let mut json_buf = String::from("stale_json");
        assert!(patch.to_canonical_json_into(&mut json_buf).is_ok());
        let Ok(from_json) = parse_i18n_voiceover_dubbing_delta_patch_json_str(&json_buf, "unit")
        else {
            panic!("json roundtrip failed");
        };
        assert_eq!(from_json, patch);
    }

    #[test]
    fn unit_strict_json_rejects_float_and_duplicate_keys() {
        let dup = r#"{"a":1,"a":2}"#;
        assert!(matches!(
            parse_i18n_voiceover_dubbing_delta_patch_json_str(dup, "dup"),
            Err(I18nVoiceoverDubbingDeltaPatchStoreError::Deserialize { .. })
        ));
        let flt = r#"{"schema_version":1.5}"#;
        assert!(matches!(
            parse_i18n_voiceover_dubbing_delta_patch_json_str(flt, "flt"),
            Err(I18nVoiceoverDubbingDeltaPatchStoreError::Deserialize { .. })
        ));
    }
}

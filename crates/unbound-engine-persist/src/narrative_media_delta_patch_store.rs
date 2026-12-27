//! 叙事多语言媒体包增量补丁原子存储引擎。
//!
//! 面向 `unbound-engine-persist` 提供配对叙事语音轨道、字幕轨、立绘/过场媒体资源变体、
//! 语种覆盖率、BLAKE3 内容指纹与预检审计状态的确定性原子持久化存储引擎：
//!
//! - **零非确定性**：全程采用 `BTreeMap`/`BTreeSet`、整数基点（`BPS_SCALE = 10_000`）与逻辑时钟，
//!   无墙上时钟、无浮点、无新增外部依赖（含手写确定性 JSON 编解码，零 `serde_json`）。
//! - **双层域隔离 BLAKE3 摘要**：载荷摘要（`payload_blake3_hex`）与存储信封完整性摘要
//!   （`content_blake3_hex`）双层校验，所有结构体与枚举强制 `#[serde(deny_unknown_fields)]` 与严格 Schema 版本校验。
//! - **原子落盘与自愈恢复**：`NamedTempFile` + `sync_all` + `.bak` 备份 + 原子替换 + 回读校验 +
//!   故障注入回滚钩子；损坏/篡改文件自动隔离至 `quarantine/` 并按 `.bak` → 最近有效历史快照 → 安全空状态降级恢复。
//! - **有界历史与确定性回滚/差异对比**：支持有界历史环裁剪、按序号或 `patch_id` 检视与回滚、
//!   结构化快照差异报告（含 `diff_blake3_hex`）、孤儿临时文件清理与规范 LF RON/JSON 往返。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tempfile::Builder;

use crate::canonical_ron::{canonical_pretty_config, validate_ron_text_safety};
use crate::envelope::{DEFAULT_MAX_NESTING_DEPTH, encode_hex};
use crate::error::PersistError;
use crate::i18n_ron_bundle::validate_bcp47_locale;
use crate::mod_fingerprint::DIGEST_HEX_LEN;

/// 叙事多语言媒体增量补丁快照 Schema 版本号。
pub const NARRATIVE_MEDIA_DELTA_PATCH_SCHEMA_VERSION: u32 = 1;
/// 覆盖率百分比基点分母（`10_000 = 100.00%`）。
pub const NARRATIVE_MEDIA_DELTA_PATCH_BPS_SCALE: u32 = 10_000;
/// 载荷层域隔离 BLAKE3 前缀。
pub const NARRATIVE_MEDIA_DELTA_PATCH_PAYLOAD_DIGEST_DOMAIN: &[u8] =
    b"unbound.persist.narrative_media_delta_patch.payload.v1";
/// 存储信封层域隔离 BLAKE3 前缀。
pub const NARRATIVE_MEDIA_DELTA_PATCH_ENVELOPE_DIGEST_DOMAIN: &[u8] =
    b"unbound.persist.narrative_media_delta_patch.envelope.v1";
/// 快照结构化差异报告域隔离 BLAKE3 前缀。
pub const NARRATIVE_MEDIA_DELTA_PATCH_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound.persist.narrative_media_delta_patch.diff.v1";

/// 存储根目录默认子目录名。
pub const NARRATIVE_MEDIA_DELTA_PATCH_STORE_DIR_NAME: &str = "narrative_media_delta_patches";
/// 当前激活快照文件名。
pub const NARRATIVE_MEDIA_DELTA_PATCH_ACTIVE_FILE_NAME: &str = "active_patch.nmdp.ron";
/// 快照文件扩展名。
pub const NARRATIVE_MEDIA_DELTA_PATCH_FILE_EXTENSION: &str = "nmdp.ron";
/// 历史快照子目录名。
pub const NARRATIVE_MEDIA_DELTA_PATCH_HISTORY_DIR_NAME: &str = "history";
/// 损坏/篡改文件隔离区子目录名。
pub const NARRATIVE_MEDIA_DELTA_PATCH_QUARANTINE_DIR_NAME: &str = "quarantine";
/// 原子写入备份后缀。
pub const NARRATIVE_MEDIA_DELTA_PATCH_BACKUP_SUFFIX: &str = ".bak";
/// 原子写入临时文件后缀。
pub const NARRATIVE_MEDIA_DELTA_PATCH_TEMP_SUFFIX: &str = ".tmp";
/// 隔离区文件后缀。
pub const NARRATIVE_MEDIA_DELTA_PATCH_QUARANTINE_SUFFIX: &str = ".corrupt";

/// 默认保留的历史快照上限。
pub const NARRATIVE_MEDIA_DELTA_PATCH_DEFAULT_MAX_HISTORY: usize = 16;
/// 允许配置的最大历史快照上限。
pub const NARRATIVE_MEDIA_DELTA_PATCH_MAX_HISTORY_LIMIT: usize = 256;
/// 默认隔离区保留文件上限。
pub const NARRATIVE_MEDIA_DELTA_PATCH_DEFAULT_MAX_QUARANTINE: usize = 16;
/// 允许配置的最大隔离区文件上限。
pub const NARRATIVE_MEDIA_DELTA_PATCH_MAX_QUARANTINE_LIMIT: usize = 256;
/// 单份快照允许的最大字节数（4 MiB）。
pub const NARRATIVE_MEDIA_DELTA_PATCH_MAX_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;
/// 单份快照允许的最大语音轨增量条目数。
pub const NARRATIVE_MEDIA_DELTA_PATCH_MAX_VOICEOVER_DELTAS: usize = 4_096;
/// 单份快照允许的最大字幕轨增量条目数。
pub const NARRATIVE_MEDIA_DELTA_PATCH_MAX_SUBTITLE_DELTAS: usize = 4_096;
/// 单份快照允许的最大立绘/过场变体增量条目数。
pub const NARRATIVE_MEDIA_DELTA_PATCH_MAX_VARIANT_DELTAS: usize = 4_096;
/// 单份快照允许的最大语种覆盖条目数。
pub const NARRATIVE_MEDIA_DELTA_PATCH_MAX_LOCALES: usize = 128;

const PATCH_ID_MIN_LEN: usize = 2;
const PATCH_ID_MAX_LEN: usize = 64;
const IDENTIFIER_MAX_LEN: usize = 128;
const VIRTUAL_PATH_MAX_LEN: usize = 256;
const RESERVED_PATH_PREFIXES: &[&str] = &[
    "engine/",
    "system/",
    "internal/",
    ".git/",
    "__unbound_internal__/",
];

/// 叙事媒体增量操作类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum NarrativeMediaDeltaOpKind {
    /// 新增条目。
    Add,
    /// 修改已有条目。
    Modify,
    /// 移除已有条目。
    Remove,
}

impl NarrativeMediaDeltaOpKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Add => "Add",
            Self::Modify => "Modify",
            Self::Remove => "Remove",
        }
    }

    fn from_str_strict(raw: &str) -> Result<Self, String> {
        match raw {
            "Add" => Ok(Self::Add),
            "Modify" => Ok(Self::Modify),
            "Remove" => Ok(Self::Remove),
            other => Err(format!("unknown NarrativeMediaDeltaOpKind '{other}'")),
        }
    }
}

/// 叙事媒体资源层级。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum NarrativeMediaDeltaLayerTier {
    /// 基础游戏包层。
    Base,
    /// 官方增量补丁层。
    Patch,
    /// 第三方 Mod 覆盖层。
    Mod,
}

impl NarrativeMediaDeltaLayerTier {
    fn as_str(self) -> &'static str {
        match self {
            Self::Base => "Base",
            Self::Patch => "Patch",
            Self::Mod => "Mod",
        }
    }

    fn from_str_strict(raw: &str) -> Result<Self, String> {
        match raw {
            "Base" => Ok(Self::Base),
            "Patch" => Ok(Self::Patch),
            "Mod" => Ok(Self::Mod),
            other => Err(format!("unknown NarrativeMediaDeltaLayerTier '{other}'")),
        }
    }
}

/// 叙事媒体变体资源类型（立绘、过场动画、CG 插画、氛围音效）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum NarrativeMediaDeltaAssetVariantKind {
    /// 角色立绘变体。
    Portrait,
    /// 过场演出视频/序列帧变体。
    Cutscene,
    /// 剧情 CG 插画变体。
    CgIllustration,
    /// 叙事场景提示音/氛围音变体。
    AudioStinger,
}

impl NarrativeMediaDeltaAssetVariantKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Portrait => "Portrait",
            Self::Cutscene => "Cutscene",
            Self::CgIllustration => "CgIllustration",
            Self::AudioStinger => "AudioStinger",
        }
    }

    fn from_str_strict(raw: &str) -> Result<Self, String> {
        match raw {
            "Portrait" => Ok(Self::Portrait),
            "Cutscene" => Ok(Self::Cutscene),
            "CgIllustration" => Ok(Self::CgIllustration),
            "AudioStinger" => Ok(Self::AudioStinger),
            other => Err(format!(
                "unknown NarrativeMediaDeltaAssetVariantKind '{other}'"
            )),
        }
    }
}

/// 叙事媒体增量补丁预检审计状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum NarrativeMediaDeltaAuditStatus {
    /// 预检全部通过（零阻断、零告警）。
    Passed,
    /// 存在非阻断告警，可按策略继续。
    Warning,
    /// 存在阻断性问题，禁止应用。
    Failed,
    /// 尚未完成预检。
    Pending,
}

impl NarrativeMediaDeltaAuditStatus {
    fn as_str(self) -> &'static str {
        match self {
            Self::Passed => "Passed",
            Self::Warning => "Warning",
            Self::Failed => "Failed",
            Self::Pending => "Pending",
        }
    }

    fn from_str_strict(raw: &str) -> Result<Self, String> {
        match raw {
            "Passed" => Ok(Self::Passed),
            "Warning" => Ok(Self::Warning),
            "Failed" => Ok(Self::Failed),
            "Pending" => Ok(Self::Pending),
            other => Err(format!("unknown NarrativeMediaDeltaAuditStatus '{other}'")),
        }
    }
}

/// 预检审计阻断项记录。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeMediaDeltaAuditFinding {
    /// 稳定机器可读诊断码。
    pub code: String,
    /// 关联 BCP-47 语种标识（全局问题可为 `None`）。
    pub locale: Option<String>,
    /// 受影响的台词 ID 或变体 ID。
    pub target_id: String,
    /// 人类可读的详细说明。
    pub detail: String,
}

/// 叙事媒体增量补丁预检审计报告。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeMediaDeltaPreflightAudit {
    /// 审计器标识。
    pub auditor: String,
    /// 确定性逻辑审计刻度（非墙上时间）。
    pub audit_logical_tick: u64,
    /// 预检审计最终状态。
    pub audit_status: NarrativeMediaDeltaAuditStatus,
    /// 语音轨增量条目数。
    pub voiceover_delta_count: u32,
    /// 字幕轨增量条目数。
    pub subtitle_delta_count: u32,
    /// 媒体变体增量条目数。
    pub asset_variant_delta_count: u32,
    /// 受影响语种数。
    pub affected_locale_count: u32,
    /// 阻断项数量。
    pub blocking_issue_count: u32,
    /// 告警数量。
    pub warning_count: u32,
    /// 阻断项明细列表。
    pub blocking_issues: Vec<NarrativeMediaDeltaAuditFinding>,
    /// 告警明细列表。
    pub warnings: Vec<String>,
}

impl NarrativeMediaDeltaPreflightAudit {
    /// 根据补丁增量集合构建并校验预检审计报告。
    #[allow(clippy::too_many_arguments)]
    pub fn from_deltas(
        auditor: impl Into<String>,
        audit_logical_tick: u64,
        voiceover_deltas: &[NarrativeMediaVoiceoverTrackDelta],
        subtitle_deltas: &[NarrativeMediaSubtitleTrackDelta],
        asset_variant_deltas: &[NarrativeMediaAssetVariantDelta],
        locale_coverage: &BTreeMap<String, NarrativeMediaLocaleCoverageDelta>,
        blocking_issues: Vec<NarrativeMediaDeltaAuditFinding>,
        warnings: Vec<String>,
        audit_status: NarrativeMediaDeltaAuditStatus,
    ) -> Result<Self, NarrativeMediaDeltaPatchStoreError> {
        let audit = Self {
            auditor: auditor.into(),
            audit_logical_tick,
            audit_status,
            voiceover_delta_count: u32::try_from(voiceover_deltas.len()).unwrap_or(u32::MAX),
            subtitle_delta_count: u32::try_from(subtitle_deltas.len()).unwrap_or(u32::MAX),
            asset_variant_delta_count: u32::try_from(asset_variant_deltas.len())
                .unwrap_or(u32::MAX),
            affected_locale_count: u32::try_from(locale_coverage.len()).unwrap_or(u32::MAX),
            blocking_issue_count: u32::try_from(blocking_issues.len()).unwrap_or(u32::MAX),
            warning_count: u32::try_from(warnings.len()).unwrap_or(u32::MAX),
            blocking_issues,
            warnings,
        };
        audit.validate_against(
            voiceover_deltas.len(),
            subtitle_deltas.len(),
            asset_variant_deltas.len(),
            locale_coverage.len(),
        )?;
        Ok(audit)
    }

    fn validate_against(
        &self,
        expected_vo: usize,
        expected_sub: usize,
        expected_var: usize,
        expected_locales: usize,
    ) -> Result<(), NarrativeMediaDeltaPatchStoreError> {
        if self.auditor.trim().is_empty() || self.auditor.len() > IDENTIFIER_MAX_LEN {
            return Err(NarrativeMediaDeltaPatchStoreError::InvalidPreflightAudit {
                reason: String::from("auditor must be non-empty and <= 128 chars"),
            });
        }
        if self.voiceover_delta_count as usize != expected_vo {
            return Err(NarrativeMediaDeltaPatchStoreError::InvalidPreflightAudit {
                reason: format!(
                    "voiceover_delta_count ({}) does not match actual count ({expected_vo})",
                    self.voiceover_delta_count
                ),
            });
        }
        if self.subtitle_delta_count as usize != expected_sub {
            return Err(NarrativeMediaDeltaPatchStoreError::InvalidPreflightAudit {
                reason: format!(
                    "subtitle_delta_count ({}) does not match actual count ({expected_sub})",
                    self.subtitle_delta_count
                ),
            });
        }
        if self.asset_variant_delta_count as usize != expected_var {
            return Err(NarrativeMediaDeltaPatchStoreError::InvalidPreflightAudit {
                reason: format!(
                    "asset_variant_delta_count ({}) does not match actual count ({expected_var})",
                    self.asset_variant_delta_count
                ),
            });
        }
        if self.affected_locale_count as usize != expected_locales {
            return Err(NarrativeMediaDeltaPatchStoreError::InvalidPreflightAudit {
                reason: format!(
                    "affected_locale_count ({}) does not match actual count ({expected_locales})",
                    self.affected_locale_count
                ),
            });
        }
        if self.blocking_issue_count as usize != self.blocking_issues.len() {
            return Err(NarrativeMediaDeltaPatchStoreError::InvalidPreflightAudit {
                reason: String::from("blocking_issue_count does not match blocking_issues length"),
            });
        }
        if self.warning_count as usize != self.warnings.len() {
            return Err(NarrativeMediaDeltaPatchStoreError::InvalidPreflightAudit {
                reason: String::from("warning_count does not match warnings length"),
            });
        }
        for finding in &self.blocking_issues {
            if finding.code.trim().is_empty()
                || finding.target_id.trim().is_empty()
                || finding.detail.trim().is_empty()
            {
                return Err(NarrativeMediaDeltaPatchStoreError::InvalidPreflightAudit {
                    reason: String::from(
                        "blocking_issue code, target_id, and detail must be non-empty",
                    ),
                });
            }
            if let Some(locale) = &finding.locale {
                validate_locale_field("blocking_issue.locale", locale)?;
            }
        }
        for warn in &self.warnings {
            if warn.trim().is_empty() {
                return Err(NarrativeMediaDeltaPatchStoreError::InvalidPreflightAudit {
                    reason: String::from("warning message must be non-empty"),
                });
            }
        }
        if !self.blocking_issues.is_empty()
            && self.audit_status != NarrativeMediaDeltaAuditStatus::Failed
        {
            return Err(NarrativeMediaDeltaPatchStoreError::InvalidPreflightAudit {
                reason: String::from("blocking issues present requires audit_status == Failed"),
            });
        }
        if self.audit_status == NarrativeMediaDeltaAuditStatus::Passed
            && (!self.blocking_issues.is_empty() || !self.warnings.is_empty())
        {
            return Err(NarrativeMediaDeltaPatchStoreError::InvalidPreflightAudit {
                reason: String::from(
                    "audit_status == Passed cannot contain blocking issues or warnings",
                ),
            });
        }
        Ok(())
    }
}

/// 叙事语音轨道增量条目。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeMediaVoiceoverTrackDelta {
    /// 对话台词唯一标识。
    pub line_id: String,
    /// BCP-47 语种标识。
    pub locale: String,
    /// 增量操作类型。
    pub op_kind: NarrativeMediaDeltaOpKind,
    /// 资源所属层级。
    pub layer_tier: NarrativeMediaDeltaLayerTier,
    /// 变更前音频虚拟路径（`Add` 时为 `None`）。
    pub previous_audio_path: Option<String>,
    /// 变更后音频虚拟路径（`Remove` 时为 `None`）。
    pub next_audio_path: Option<String>,
    /// 变更前音频 BLAKE3 十六进制指纹。
    pub previous_audio_blake3_hex: Option<String>,
    /// 变更后音频 BLAKE3 十六进制指纹。
    pub next_audio_blake3_hex: Option<String>,
    /// 变更前音频字节大小。
    pub previous_byte_len: u64,
    /// 变更后音频字节大小。
    pub next_byte_len: u64,
    /// 变更前音频时长（毫秒）。
    pub previous_duration_ms: u64,
    /// 变更后音频时长（毫秒）。
    pub next_duration_ms: u64,
    /// 变更前口型同步关键帧数量。
    pub previous_lip_sync_cues: u32,
    /// 变更后口型同步关键帧数量。
    pub next_lip_sync_cues: u32,
}

impl NarrativeMediaVoiceoverTrackDelta {
    fn validate(&self) -> Result<(), NarrativeMediaDeltaPatchStoreError> {
        validate_identifier("voiceover.line_id", &self.line_id)?;
        validate_locale_field("voiceover.locale", &self.locale)?;
        validate_op_pair(
            "voiceover",
            self.op_kind,
            self.previous_audio_path.as_deref(),
            self.next_audio_path.as_deref(),
            self.previous_audio_blake3_hex.as_deref(),
            self.next_audio_blake3_hex.as_deref(),
            self.previous_byte_len,
            self.next_byte_len,
        )?;
        Ok(())
    }
}

/// 叙事字幕轨增量条目。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeMediaSubtitleTrackDelta {
    /// 对话台词唯一标识。
    pub line_id: String,
    /// BCP-47 语种标识。
    pub locale: String,
    /// 增量操作类型。
    pub op_kind: NarrativeMediaDeltaOpKind,
    /// 变更前本地化字幕键（`Add` 时为 `None`）。
    pub previous_subtitle_key: Option<String>,
    /// 变更后本地化字幕键（`Remove` 时为 `None`）。
    pub next_subtitle_key: Option<String>,
    /// 变更前字幕内容 BLAKE3 十六进制指纹。
    pub previous_text_blake3_hex: Option<String>,
    /// 变更后字幕内容 BLAKE3 十六进制指纹。
    pub next_text_blake3_hex: Option<String>,
    /// 变更前字幕分片条数。
    pub previous_cue_count: u32,
    /// 变更后字幕分片条数。
    pub next_cue_count: u32,
    /// 变更前字幕总时长（毫秒）。
    pub previous_duration_ms: u64,
    /// 变更后字幕总时长（毫秒）。
    pub next_duration_ms: u64,
}

impl NarrativeMediaSubtitleTrackDelta {
    fn validate(&self) -> Result<(), NarrativeMediaDeltaPatchStoreError> {
        validate_identifier("subtitle.line_id", &self.line_id)?;
        validate_locale_field("subtitle.locale", &self.locale)?;
        match self.op_kind {
            NarrativeMediaDeltaOpKind::Add => {
                if self.previous_subtitle_key.is_some() || self.previous_text_blake3_hex.is_some() {
                    return Err(NarrativeMediaDeltaPatchStoreError::InvalidDeltaEntry {
                        reason: String::from(
                            "subtitle Add must not set previous_subtitle_key/hash",
                        ),
                    });
                }
                let next_key = self.next_subtitle_key.as_deref().ok_or_else(|| {
                    NarrativeMediaDeltaPatchStoreError::InvalidDeltaEntry {
                        reason: String::from("subtitle Add requires next_subtitle_key"),
                    }
                })?;
                validate_identifier("subtitle.next_subtitle_key", next_key)?;
                let next_hash = self.next_text_blake3_hex.as_deref().ok_or_else(|| {
                    NarrativeMediaDeltaPatchStoreError::InvalidDeltaEntry {
                        reason: String::from("subtitle Add requires next_text_blake3_hex"),
                    }
                })?;
                validate_digest_hex("subtitle.next_text_blake3_hex", next_hash)?;
            }
            NarrativeMediaDeltaOpKind::Modify => {
                let prev_key = self.previous_subtitle_key.as_deref().ok_or_else(|| {
                    NarrativeMediaDeltaPatchStoreError::InvalidDeltaEntry {
                        reason: String::from("subtitle Modify requires previous_subtitle_key"),
                    }
                })?;
                validate_identifier("subtitle.previous_subtitle_key", prev_key)?;
                let next_key = self.next_subtitle_key.as_deref().ok_or_else(|| {
                    NarrativeMediaDeltaPatchStoreError::InvalidDeltaEntry {
                        reason: String::from("subtitle Modify requires next_subtitle_key"),
                    }
                })?;
                validate_identifier("subtitle.next_subtitle_key", next_key)?;
                let prev_hash = self.previous_text_blake3_hex.as_deref().ok_or_else(|| {
                    NarrativeMediaDeltaPatchStoreError::InvalidDeltaEntry {
                        reason: String::from("subtitle Modify requires previous_text_blake3_hex"),
                    }
                })?;
                validate_digest_hex("subtitle.previous_text_blake3_hex", prev_hash)?;
                let next_hash = self.next_text_blake3_hex.as_deref().ok_or_else(|| {
                    NarrativeMediaDeltaPatchStoreError::InvalidDeltaEntry {
                        reason: String::from("subtitle Modify requires next_text_blake3_hex"),
                    }
                })?;
                validate_digest_hex("subtitle.next_text_blake3_hex", next_hash)?;
            }
            NarrativeMediaDeltaOpKind::Remove => {
                if self.next_subtitle_key.is_some() || self.next_text_blake3_hex.is_some() {
                    return Err(NarrativeMediaDeltaPatchStoreError::InvalidDeltaEntry {
                        reason: String::from("subtitle Remove must not set next_subtitle_key/hash"),
                    });
                }
                let prev_key = self.previous_subtitle_key.as_deref().ok_or_else(|| {
                    NarrativeMediaDeltaPatchStoreError::InvalidDeltaEntry {
                        reason: String::from("subtitle Remove requires previous_subtitle_key"),
                    }
                })?;
                validate_identifier("subtitle.previous_subtitle_key", prev_key)?;
                let prev_hash = self.previous_text_blake3_hex.as_deref().ok_or_else(|| {
                    NarrativeMediaDeltaPatchStoreError::InvalidDeltaEntry {
                        reason: String::from("subtitle Remove requires previous_text_blake3_hex"),
                    }
                })?;
                validate_digest_hex("subtitle.previous_text_blake3_hex", prev_hash)?;
            }
        }
        Ok(())
    }
}

/// 立绘/过场等叙事媒体资源变体增量条目。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeMediaAssetVariantDelta {
    /// 媒体变体唯一标识（如 `portrait.hero.happy`、`cutscene.ch1_intro`）。
    pub variant_id: String,
    /// BCP-47 语种标识。
    pub locale: String,
    /// 媒体变体类型。
    pub variant_kind: NarrativeMediaDeltaAssetVariantKind,
    /// 增量操作类型。
    pub op_kind: NarrativeMediaDeltaOpKind,
    /// 资源所属层级。
    pub layer_tier: NarrativeMediaDeltaLayerTier,
    /// 变更前资源虚拟路径（`Add` 时为 `None`）。
    pub previous_asset_path: Option<String>,
    /// 变更后资源虚拟路径（`Remove` 时为 `None`）。
    pub next_asset_path: Option<String>,
    /// 变更前资源 BLAKE3 十六进制指纹。
    pub previous_asset_blake3_hex: Option<String>,
    /// 变更后资源 BLAKE3 十六进制指纹。
    pub next_asset_blake3_hex: Option<String>,
    /// 变更前资源字节大小。
    pub previous_byte_len: u64,
    /// 变更后资源字节大小。
    pub next_byte_len: u64,
}

impl NarrativeMediaAssetVariantDelta {
    fn validate(&self) -> Result<(), NarrativeMediaDeltaPatchStoreError> {
        validate_identifier("asset_variant.variant_id", &self.variant_id)?;
        validate_locale_field("asset_variant.locale", &self.locale)?;
        validate_op_pair(
            "asset_variant",
            self.op_kind,
            self.previous_asset_path.as_deref(),
            self.next_asset_path.as_deref(),
            self.previous_asset_blake3_hex.as_deref(),
            self.next_asset_blake3_hex.as_deref(),
            self.previous_byte_len,
            self.next_byte_len,
        )?;
        Ok(())
    }
}

/// 单个语种在增量补丁应用后的覆盖率与体积指标。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeMediaLocaleCoverageDelta {
    /// BCP-47 语种标识。
    pub locale: String,
    /// 目标清单中该语种的叙事台词总数。
    pub total_lines: u32,
    /// 已覆盖语音轨的台词数。
    pub voiceover_covered_lines: u32,
    /// 已覆盖字幕轨的台词数。
    pub subtitle_covered_lines: u32,
    /// 已覆盖立绘/过场变体条目数。
    pub variant_covered_entries: u32,
    /// 语音覆盖率基点（`0..=10_000`）。
    pub voiceover_coverage_bps: u32,
    /// 字幕覆盖率基点（`0..=10_000`）。
    pub subtitle_coverage_bps: u32,
    /// 本次补丁净新增字节数。
    pub net_added_bytes: u64,
    /// 本次补丁净移除字节数。
    pub net_removed_bytes: u64,
    /// 该语种增量载荷内容指纹（64 位小写十六进制 BLAKE3）。
    pub content_blake3_hex: String,
}

impl NarrativeMediaLocaleCoverageDelta {
    /// 自动按基点公式构建单个语种的覆盖率指标。
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        locale: impl Into<String>,
        total_lines: u32,
        voiceover_covered_lines: u32,
        subtitle_covered_lines: u32,
        variant_covered_entries: u32,
        net_added_bytes: u64,
        net_removed_bytes: u64,
        content_blake3_hex: impl Into<String>,
    ) -> Result<Self, NarrativeMediaDeltaPatchStoreError> {
        let entry = Self {
            locale: locale.into(),
            total_lines,
            voiceover_covered_lines,
            subtitle_covered_lines,
            variant_covered_entries,
            voiceover_coverage_bps: compute_narrative_media_coverage_bps(
                voiceover_covered_lines,
                total_lines,
            ),
            subtitle_coverage_bps: compute_narrative_media_coverage_bps(
                subtitle_covered_lines,
                total_lines,
            ),
            net_added_bytes,
            net_removed_bytes,
            content_blake3_hex: content_blake3_hex.into(),
        };
        entry.validate()?;
        Ok(entry)
    }

    fn validate(&self) -> Result<(), NarrativeMediaDeltaPatchStoreError> {
        validate_locale_field("locale_coverage.locale", &self.locale)?;
        if self.voiceover_covered_lines > self.total_lines {
            return Err(NarrativeMediaDeltaPatchStoreError::InvalidLocaleCoverage {
                locale: self.locale.clone(),
                reason: String::from("voiceover_covered_lines exceeds total_lines"),
            });
        }
        if self.subtitle_covered_lines > self.total_lines {
            return Err(NarrativeMediaDeltaPatchStoreError::InvalidLocaleCoverage {
                locale: self.locale.clone(),
                reason: String::from("subtitle_covered_lines exceeds total_lines"),
            });
        }
        let expected_vo =
            compute_narrative_media_coverage_bps(self.voiceover_covered_lines, self.total_lines);
        if self.voiceover_coverage_bps != expected_vo
            || self.voiceover_coverage_bps > NARRATIVE_MEDIA_DELTA_PATCH_BPS_SCALE
        {
            return Err(NarrativeMediaDeltaPatchStoreError::InvalidLocaleCoverage {
                locale: self.locale.clone(),
                reason: format!(
                    "voiceover_coverage_bps ({}) does not match expected ({expected_vo})",
                    self.voiceover_coverage_bps
                ),
            });
        }
        let expected_sub =
            compute_narrative_media_coverage_bps(self.subtitle_covered_lines, self.total_lines);
        if self.subtitle_coverage_bps != expected_sub
            || self.subtitle_coverage_bps > NARRATIVE_MEDIA_DELTA_PATCH_BPS_SCALE
        {
            return Err(NarrativeMediaDeltaPatchStoreError::InvalidLocaleCoverage {
                locale: self.locale.clone(),
                reason: format!(
                    "subtitle_coverage_bps ({}) does not match expected ({expected_sub})",
                    self.subtitle_coverage_bps
                ),
            });
        }
        validate_digest_hex(
            "locale_coverage.content_blake3_hex",
            &self.content_blake3_hex,
        )?;
        Ok(())
    }
}

/// 叙事多语言媒体包增量补丁完整快照（带双层域隔离 BLAKE3 校验）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeMediaDeltaPatchSnapshot {
    /// 快照 Schema 版本号。
    pub schema_version: u32,
    /// 存储层单调递增序号（从 1 开始）。
    pub snapshot_seq: u64,
    /// 逻辑补丁版本号（从 1 开始）。
    pub logical_patch_version: u64,
    /// 补丁唯一标识（2..=64 字符，小写字母/数字开头，允许 `.`、`_`、`-`）。
    pub patch_id: String,
    /// 基准清单默认语种（BCP-47）。
    pub base_default_locale: String,
    /// 目标清单默认语种（BCP-47）。
    pub target_default_locale: String,
    /// 基准叙事媒体清单 BLAKE3 指纹。
    pub base_manifest_blake3_hex: String,
    /// 目标叙事媒体清单 BLAKE3 指纹。
    pub target_manifest_blake3_hex: String,
    /// 语音轨道增量条目列表（按 `(line_id, locale)` 确定性排序）。
    pub voiceover_deltas: Vec<NarrativeMediaVoiceoverTrackDelta>,
    /// 字幕轨道增量条目列表（按 `(line_id, locale)` 确定性排序）。
    pub subtitle_deltas: Vec<NarrativeMediaSubtitleTrackDelta>,
    /// 立绘/过场等媒体变体增量条目列表（按 `(variant_id, locale)` 确定性排序）。
    pub asset_variant_deltas: Vec<NarrativeMediaAssetVariantDelta>,
    /// 按 BCP-47 语种索引的覆盖率与体积指标表。
    pub locale_coverage: BTreeMap<String, NarrativeMediaLocaleCoverageDelta>,
    /// 预检审计状态与明细。
    pub preflight_audit: NarrativeMediaDeltaPreflightAudit,
    /// 自定义确定性标签集合。
    pub tags: BTreeSet<String>,
    /// 自定义确定性键值元数据。
    pub metadata: BTreeMap<String, String>,
    /// 第一层：域隔离载荷 BLAKE3 摘要（64 位小写十六进制）。
    pub payload_blake3_hex: String,
    /// 第二层：域隔离存储信封完整性 BLAKE3 摘要（64 位小写十六进制）。
    pub content_blake3_hex: String,
}

impl NarrativeMediaDeltaPatchSnapshot {
    /// 构建包含标签与元数据的规范快照，自动排序条目并计算双层 BLAKE3 摘要。
    #[allow(clippy::too_many_arguments)]
    pub fn with_metadata(
        snapshot_seq: u64,
        logical_patch_version: u64,
        patch_id: impl Into<String>,
        base_default_locale: impl Into<String>,
        target_default_locale: impl Into<String>,
        base_manifest_blake3_hex: impl Into<String>,
        target_manifest_blake3_hex: impl Into<String>,
        mut voiceover_deltas: Vec<NarrativeMediaVoiceoverTrackDelta>,
        mut subtitle_deltas: Vec<NarrativeMediaSubtitleTrackDelta>,
        mut asset_variant_deltas: Vec<NarrativeMediaAssetVariantDelta>,
        locale_coverage: BTreeMap<String, NarrativeMediaLocaleCoverageDelta>,
        preflight_audit: NarrativeMediaDeltaPreflightAudit,
        tags: BTreeSet<String>,
        metadata: BTreeMap<String, String>,
    ) -> Result<Self, NarrativeMediaDeltaPatchStoreError> {
        voiceover_deltas.sort_by(|a, b| (&a.line_id, &a.locale).cmp(&(&b.line_id, &b.locale)));
        subtitle_deltas.sort_by(|a, b| (&a.line_id, &a.locale).cmp(&(&b.line_id, &b.locale)));
        asset_variant_deltas
            .sort_by(|a, b| (&a.variant_id, &a.locale).cmp(&(&b.variant_id, &b.locale)));

        let mut snapshot = Self {
            schema_version: NARRATIVE_MEDIA_DELTA_PATCH_SCHEMA_VERSION,
            snapshot_seq,
            logical_patch_version,
            patch_id: patch_id.into(),
            base_default_locale: base_default_locale.into(),
            target_default_locale: target_default_locale.into(),
            base_manifest_blake3_hex: base_manifest_blake3_hex.into(),
            target_manifest_blake3_hex: target_manifest_blake3_hex.into(),
            voiceover_deltas,
            subtitle_deltas,
            asset_variant_deltas,
            locale_coverage,
            preflight_audit,
            tags,
            metadata,
            payload_blake3_hex: String::new(),
            content_blake3_hex: String::new(),
        };
        snapshot.payload_blake3_hex = snapshot.compute_payload_blake3_hex();
        snapshot.content_blake3_hex = snapshot.compute_content_blake3_hex();
        snapshot.validate()?;
        Ok(snapshot)
    }

    /// 计算第一层域隔离载荷 BLAKE3 十六进制摘要。
    pub fn compute_payload_blake3_hex(&self) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(NARRATIVE_MEDIA_DELTA_PATCH_PAYLOAD_DIGEST_DOMAIN);
        hasher.update(&[0x00]);
        hash_u32(&mut hasher, self.schema_version);
        hash_u64(&mut hasher, self.logical_patch_version);
        hash_str(&mut hasher, &self.base_default_locale);
        hash_str(&mut hasher, &self.target_default_locale);
        hash_str(&mut hasher, &self.base_manifest_blake3_hex);
        hash_str(&mut hasher, &self.target_manifest_blake3_hex);

        hash_u64(&mut hasher, self.voiceover_deltas.len() as u64);
        for item in &self.voiceover_deltas {
            hash_str(&mut hasher, &item.line_id);
            hash_str(&mut hasher, &item.locale);
            hash_str(&mut hasher, item.op_kind.as_str());
            hash_str(&mut hasher, item.layer_tier.as_str());
            hash_opt_str(&mut hasher, item.previous_audio_path.as_deref());
            hash_opt_str(&mut hasher, item.next_audio_path.as_deref());
            hash_opt_str(&mut hasher, item.previous_audio_blake3_hex.as_deref());
            hash_opt_str(&mut hasher, item.next_audio_blake3_hex.as_deref());
            hash_u64(&mut hasher, item.previous_byte_len);
            hash_u64(&mut hasher, item.next_byte_len);
            hash_u64(&mut hasher, item.previous_duration_ms);
            hash_u64(&mut hasher, item.next_duration_ms);
            hash_u32(&mut hasher, item.previous_lip_sync_cues);
            hash_u32(&mut hasher, item.next_lip_sync_cues);
        }

        hash_u64(&mut hasher, self.subtitle_deltas.len() as u64);
        for item in &self.subtitle_deltas {
            hash_str(&mut hasher, &item.line_id);
            hash_str(&mut hasher, &item.locale);
            hash_str(&mut hasher, item.op_kind.as_str());
            hash_opt_str(&mut hasher, item.previous_subtitle_key.as_deref());
            hash_opt_str(&mut hasher, item.next_subtitle_key.as_deref());
            hash_opt_str(&mut hasher, item.previous_text_blake3_hex.as_deref());
            hash_opt_str(&mut hasher, item.next_text_blake3_hex.as_deref());
            hash_u32(&mut hasher, item.previous_cue_count);
            hash_u32(&mut hasher, item.next_cue_count);
            hash_u64(&mut hasher, item.previous_duration_ms);
            hash_u64(&mut hasher, item.next_duration_ms);
        }

        hash_u64(&mut hasher, self.asset_variant_deltas.len() as u64);
        for item in &self.asset_variant_deltas {
            hash_str(&mut hasher, &item.variant_id);
            hash_str(&mut hasher, &item.locale);
            hash_str(&mut hasher, item.variant_kind.as_str());
            hash_str(&mut hasher, item.op_kind.as_str());
            hash_str(&mut hasher, item.layer_tier.as_str());
            hash_opt_str(&mut hasher, item.previous_asset_path.as_deref());
            hash_opt_str(&mut hasher, item.next_asset_path.as_deref());
            hash_opt_str(&mut hasher, item.previous_asset_blake3_hex.as_deref());
            hash_opt_str(&mut hasher, item.next_asset_blake3_hex.as_deref());
            hash_u64(&mut hasher, item.previous_byte_len);
            hash_u64(&mut hasher, item.next_byte_len);
        }

        hash_u64(&mut hasher, self.locale_coverage.len() as u64);
        for (locale_key, cov) in &self.locale_coverage {
            hash_str(&mut hasher, locale_key);
            hash_str(&mut hasher, &cov.locale);
            hash_u32(&mut hasher, cov.total_lines);
            hash_u32(&mut hasher, cov.voiceover_covered_lines);
            hash_u32(&mut hasher, cov.subtitle_covered_lines);
            hash_u32(&mut hasher, cov.variant_covered_entries);
            hash_u32(&mut hasher, cov.voiceover_coverage_bps);
            hash_u32(&mut hasher, cov.subtitle_coverage_bps);
            hash_u64(&mut hasher, cov.net_added_bytes);
            hash_u64(&mut hasher, cov.net_removed_bytes);
            hash_str(&mut hasher, &cov.content_blake3_hex);
        }

        hash_str(&mut hasher, &self.preflight_audit.auditor);
        hash_u64(&mut hasher, self.preflight_audit.audit_logical_tick);
        hash_str(&mut hasher, self.preflight_audit.audit_status.as_str());
        hash_u32(&mut hasher, self.preflight_audit.voiceover_delta_count);
        hash_u32(&mut hasher, self.preflight_audit.subtitle_delta_count);
        hash_u32(&mut hasher, self.preflight_audit.asset_variant_delta_count);
        hash_u32(&mut hasher, self.preflight_audit.affected_locale_count);
        hash_u32(&mut hasher, self.preflight_audit.blocking_issue_count);
        hash_u32(&mut hasher, self.preflight_audit.warning_count);
        for finding in &self.preflight_audit.blocking_issues {
            hash_str(&mut hasher, &finding.code);
            hash_opt_str(&mut hasher, finding.locale.as_deref());
            hash_str(&mut hasher, &finding.target_id);
            hash_str(&mut hasher, &finding.detail);
        }
        for warning in &self.preflight_audit.warnings {
            hash_str(&mut hasher, warning);
        }

        encode_hex(hasher.finalize().as_bytes())
    }

    /// 计算第二层域隔离存储信封完整性 BLAKE3 十六进制摘要。
    pub fn compute_content_blake3_hex(&self) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(NARRATIVE_MEDIA_DELTA_PATCH_ENVELOPE_DIGEST_DOMAIN);
        hasher.update(&[0x00]);
        hash_u32(&mut hasher, self.schema_version);
        hash_u64(&mut hasher, self.snapshot_seq);
        hash_u64(&mut hasher, self.logical_patch_version);
        hash_str(&mut hasher, &self.patch_id);
        hash_str(&mut hasher, &self.payload_blake3_hex);
        hash_u64(&mut hasher, self.tags.len() as u64);
        for tag in &self.tags {
            hash_str(&mut hasher, tag);
        }
        hash_u64(&mut hasher, self.metadata.len() as u64);
        for (k, v) in &self.metadata {
            hash_str(&mut hasher, k);
            hash_str(&mut hasher, v);
        }
        encode_hex(hasher.finalize().as_bytes())
    }

    /// 全面校验快照结构、Schema 版本、唯一键、覆盖率与双层 BLAKE3 完整性。
    pub fn validate(&self) -> Result<(), NarrativeMediaDeltaPatchStoreError> {
        if self.schema_version != NARRATIVE_MEDIA_DELTA_PATCH_SCHEMA_VERSION {
            return Err(
                NarrativeMediaDeltaPatchStoreError::UnsupportedSchemaVersion {
                    found: self.schema_version,
                    expected: NARRATIVE_MEDIA_DELTA_PATCH_SCHEMA_VERSION,
                },
            );
        }
        if self.snapshot_seq == 0 {
            return Err(NarrativeMediaDeltaPatchStoreError::InvalidDeltaEntry {
                reason: String::from("snapshot_seq must be >= 1"),
            });
        }
        if self.logical_patch_version == 0 {
            return Err(NarrativeMediaDeltaPatchStoreError::InvalidDeltaEntry {
                reason: String::from("logical_patch_version must be >= 1"),
            });
        }
        validate_narrative_media_delta_patch_id(&self.patch_id)?;
        validate_locale_field("base_default_locale", &self.base_default_locale)?;
        validate_locale_field("target_default_locale", &self.target_default_locale)?;
        validate_digest_hex("base_manifest_blake3_hex", &self.base_manifest_blake3_hex)?;
        validate_digest_hex(
            "target_manifest_blake3_hex",
            &self.target_manifest_blake3_hex,
        )?;

        if self.voiceover_deltas.len() > NARRATIVE_MEDIA_DELTA_PATCH_MAX_VOICEOVER_DELTAS {
            return Err(NarrativeMediaDeltaPatchStoreError::LimitExceeded {
                field: "voiceover_deltas",
                actual: self.voiceover_deltas.len(),
                max: NARRATIVE_MEDIA_DELTA_PATCH_MAX_VOICEOVER_DELTAS,
            });
        }
        if self.subtitle_deltas.len() > NARRATIVE_MEDIA_DELTA_PATCH_MAX_SUBTITLE_DELTAS {
            return Err(NarrativeMediaDeltaPatchStoreError::LimitExceeded {
                field: "subtitle_deltas",
                actual: self.subtitle_deltas.len(),
                max: NARRATIVE_MEDIA_DELTA_PATCH_MAX_SUBTITLE_DELTAS,
            });
        }
        if self.asset_variant_deltas.len() > NARRATIVE_MEDIA_DELTA_PATCH_MAX_VARIANT_DELTAS {
            return Err(NarrativeMediaDeltaPatchStoreError::LimitExceeded {
                field: "asset_variant_deltas",
                actual: self.asset_variant_deltas.len(),
                max: NARRATIVE_MEDIA_DELTA_PATCH_MAX_VARIANT_DELTAS,
            });
        }
        if self.locale_coverage.len() > NARRATIVE_MEDIA_DELTA_PATCH_MAX_LOCALES {
            return Err(NarrativeMediaDeltaPatchStoreError::LimitExceeded {
                field: "locale_coverage",
                actual: self.locale_coverage.len(),
                max: NARRATIVE_MEDIA_DELTA_PATCH_MAX_LOCALES,
            });
        }

        let mut seen_vo = BTreeSet::new();
        for item in &self.voiceover_deltas {
            item.validate()?;
            if !seen_vo.insert((item.line_id.as_str(), item.locale.as_str())) {
                return Err(NarrativeMediaDeltaPatchStoreError::InvalidDeltaEntry {
                    reason: format!(
                        "duplicate voiceover delta for ({}, {})",
                        item.line_id, item.locale
                    ),
                });
            }
        }

        let mut seen_sub = BTreeSet::new();
        for item in &self.subtitle_deltas {
            item.validate()?;
            if !seen_sub.insert((item.line_id.as_str(), item.locale.as_str())) {
                return Err(NarrativeMediaDeltaPatchStoreError::InvalidDeltaEntry {
                    reason: format!(
                        "duplicate subtitle delta for ({}, {})",
                        item.line_id, item.locale
                    ),
                });
            }
        }

        let mut seen_var = BTreeSet::new();
        for item in &self.asset_variant_deltas {
            item.validate()?;
            if !seen_var.insert((item.variant_id.as_str(), item.locale.as_str())) {
                return Err(NarrativeMediaDeltaPatchStoreError::InvalidDeltaEntry {
                    reason: format!(
                        "duplicate asset_variant delta for ({}, {})",
                        item.variant_id, item.locale
                    ),
                });
            }
        }

        for (key, cov) in &self.locale_coverage {
            if key != &cov.locale {
                return Err(NarrativeMediaDeltaPatchStoreError::InvalidLocaleCoverage {
                    locale: key.clone(),
                    reason: format!(
                        "map key '{key}' does not match entry locale '{}'",
                        cov.locale
                    ),
                });
            }
            cov.validate()?;
        }

        self.preflight_audit.validate_against(
            self.voiceover_deltas.len(),
            self.subtitle_deltas.len(),
            self.asset_variant_deltas.len(),
            self.locale_coverage.len(),
        )?;

        for tag in &self.tags {
            if tag.trim().is_empty() || tag.len() > IDENTIFIER_MAX_LEN {
                return Err(NarrativeMediaDeltaPatchStoreError::InvalidDeltaEntry {
                    reason: String::from("tag must be non-empty and <= 128 chars"),
                });
            }
        }
        for (k, v) in &self.metadata {
            if k.trim().is_empty() || k.len() > IDENTIFIER_MAX_LEN || v.len() > 1024 {
                return Err(NarrativeMediaDeltaPatchStoreError::InvalidDeltaEntry {
                    reason: String::from("metadata key/value out of allowed bounds"),
                });
            }
        }

        let expected_payload = self.compute_payload_blake3_hex();
        if self.payload_blake3_hex != expected_payload {
            return Err(NarrativeMediaDeltaPatchStoreError::IntegrityMismatch {
                layer: "payload",
                expected: expected_payload,
                actual: self.payload_blake3_hex.clone(),
            });
        }
        let expected_content = self.compute_content_blake3_hex();
        if self.content_blake3_hex != expected_content {
            return Err(NarrativeMediaDeltaPatchStoreError::IntegrityMismatch {
                layer: "envelope",
                expected: expected_content,
                actual: self.content_blake3_hex.clone(),
            });
        }

        Ok(())
    }

    /// 生成轻量摘要记录。
    pub fn summary(&self) -> NarrativeMediaDeltaPatchSummary {
        NarrativeMediaDeltaPatchSummary {
            snapshot_seq: self.snapshot_seq,
            logical_patch_version: self.logical_patch_version,
            patch_id: self.patch_id.clone(),
            base_default_locale: self.base_default_locale.clone(),
            target_default_locale: self.target_default_locale.clone(),
            voiceover_delta_count: self.voiceover_deltas.len(),
            subtitle_delta_count: self.subtitle_deltas.len(),
            asset_variant_delta_count: self.asset_variant_deltas.len(),
            affected_locale_count: self.locale_coverage.len(),
            audit_status: self.preflight_audit.audit_status,
            payload_blake3_hex: self.payload_blake3_hex.clone(),
            content_blake3_hex: self.content_blake3_hex.clone(),
        }
    }

    /// 序列化为规范 LF 换行 RON 文本。
    pub fn to_canonical_ron(&self) -> Result<String, NarrativeMediaDeltaPatchStoreError> {
        to_canonical_narrative_media_delta_patch_snapshot_ron(self)
    }

    /// 序列化为规范 LF 换行确定性 JSON 文本。
    pub fn to_canonical_json(&self) -> Result<String, NarrativeMediaDeltaPatchStoreError> {
        to_canonical_narrative_media_delta_patch_snapshot_json(self)
    }
}

/// 历史快照列表摘要。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeMediaDeltaPatchSummary {
    /// 存储层序号。
    pub snapshot_seq: u64,
    /// 逻辑补丁版本号。
    pub logical_patch_version: u64,
    /// 补丁唯一标识。
    pub patch_id: String,
    /// 基准默认语种。
    pub base_default_locale: String,
    /// 目标默认语种。
    pub target_default_locale: String,
    /// 语音轨增量条目数。
    pub voiceover_delta_count: usize,
    /// 字幕轨增量条目数。
    pub subtitle_delta_count: usize,
    /// 立绘/过场变体增量条目数。
    pub asset_variant_delta_count: usize,
    /// 受影响语种数。
    pub affected_locale_count: usize,
    /// 预检审计状态。
    pub audit_status: NarrativeMediaDeltaAuditStatus,
    /// 载荷 BLAKE3 摘要。
    pub payload_blake3_hex: String,
    /// 信封 BLAKE3 摘要。
    pub content_blake3_hex: String,
}

/// 快照差异分类。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum NarrativeMediaDeltaPatchDiffKind {
    /// 目标快照新增。
    Added,
    /// 源快照移除。
    Removed,
    /// 字段发生变化。
    Modified,
}

/// 语音轨或字幕轨增量差异条目。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeMediaTrackDeltaDiff {
    /// 台词标识。
    pub line_id: String,
    /// BCP-47 语种标识。
    pub locale: String,
    /// 差异类型。
    pub kind: NarrativeMediaDeltaPatchDiffKind,
    /// 变更前操作类型。
    pub previous_op: Option<NarrativeMediaDeltaOpKind>,
    /// 变更后操作类型。
    pub next_op: Option<NarrativeMediaDeltaOpKind>,
}

/// 媒体变体增量差异条目。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeMediaVariantDeltaDiff {
    /// 变体标识。
    pub variant_id: String,
    /// BCP-47 语种标识。
    pub locale: String,
    /// 差异类型。
    pub kind: NarrativeMediaDeltaPatchDiffKind,
    /// 变更前操作类型。
    pub previous_op: Option<NarrativeMediaDeltaOpKind>,
    /// 变更后操作类型。
    pub next_op: Option<NarrativeMediaDeltaOpKind>,
}

/// 单语种覆盖率指标差异条目。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeMediaLocaleCoverageDeltaDiff {
    /// BCP-47 语种标识。
    pub locale: String,
    /// 差异类型。
    pub kind: NarrativeMediaDeltaPatchDiffKind,
    /// 语音覆盖率基点变化量（`next - prev`）。
    pub voiceover_coverage_bps_delta: i32,
    /// 字幕覆盖率基点变化量（`next - prev`）。
    pub subtitle_coverage_bps_delta: i32,
    /// 变体覆盖条目数变化量（`next - prev`）。
    pub variant_covered_entries_delta: i32,
}

/// 两份叙事媒体增量补丁快照之间的结构化差异报告。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeMediaDeltaPatchDiff {
    /// 源快照序号。
    pub from_seq: u64,
    /// 目标快照序号。
    pub to_seq: u64,
    /// 源逻辑补丁版本号。
    pub from_logical_patch_version: u64,
    /// 目标逻辑补丁版本号。
    pub to_logical_patch_version: u64,
    /// 源补丁 ID。
    pub from_patch_id: String,
    /// 目标补丁 ID。
    pub to_patch_id: String,
    /// 基准清单指纹是否变化。
    pub base_manifest_changed: bool,
    /// 目标清单指纹是否变化。
    pub target_manifest_changed: bool,
    /// 默认语种是否变化。
    pub default_locale_changed: bool,
    /// 预检审计状态是否变化。
    pub audit_status_changed: bool,
    /// 语音轨增量差异列表。
    pub voiceover_diffs: Vec<NarrativeMediaTrackDeltaDiff>,
    /// 字幕轨增量差异列表。
    pub subtitle_diffs: Vec<NarrativeMediaTrackDeltaDiff>,
    /// 媒体变体增量差异列表。
    pub asset_variant_diffs: Vec<NarrativeMediaVariantDeltaDiff>,
    /// 语种覆盖率差异列表。
    pub locale_coverage_diffs: Vec<NarrativeMediaLocaleCoverageDeltaDiff>,
    /// 新增标签集合。
    pub added_tags: BTreeSet<String>,
    /// 移除标签集合。
    pub removed_tags: BTreeSet<String>,
    /// 变更的元数据键集合。
    pub changed_metadata_keys: BTreeSet<String>,
    /// 结构化差异报告的确定性域隔离 BLAKE3 摘要。
    pub diff_blake3_hex: String,
}

impl NarrativeMediaDeltaPatchDiff {
    /// 返回两份快照在业务内容与元数据上是否完全无差异。
    pub fn is_empty(&self) -> bool {
        !self.base_manifest_changed
            && !self.target_manifest_changed
            && !self.default_locale_changed
            && !self.audit_status_changed
            && self.voiceover_diffs.is_empty()
            && self.subtitle_diffs.is_empty()
            && self.asset_variant_diffs.is_empty()
            && self.locale_coverage_diffs.is_empty()
            && self.added_tags.is_empty()
            && self.removed_tags.is_empty()
            && self.changed_metadata_keys.is_empty()
    }
}

/// 原子写入故障注入钩子。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NarrativeMediaDeltaPatchFaultInjection {
    /// 正常执行，不注入故障。
    None,
    /// 临时文件落盘后、原子替换前注入失败并触发回滚。
    FailBeforeReplace,
    /// 原子替换阶段注入失败并从 `.bak` 恢复原激活文件。
    FailDuringReplaceRollback,
    /// 模拟写半截崩溃（保留 `.bak` 与孤儿 `.tmp`，向激活文件写入截断垃圾）。
    SimulateHalfWriteCrash,
}

/// 激活快照恢复来源。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NarrativeMediaDeltaPatchRecoverySource {
    /// 存储目录为空，无需恢复。
    Empty,
    /// 主激活快照完好，直接加载。
    PrimaryIntact,
    /// 主文件损坏，已从 `.bak` 备份恢复。
    BackupFile,
    /// 主文件与 `.bak` 均不可用，已从最近有效历史快照降级恢复。
    LatestValidHistory,
    /// 所有主文件/备份/历史快照均损坏，已安全降级为空状态。
    DegradedToEmpty,
}

/// 损坏/篡改文件隔离记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaDeltaPatchQuarantineRecord {
    /// 原始文件路径。
    pub original_path: PathBuf,
    /// 隔离后的归档路径。
    pub quarantined_path: PathBuf,
    /// 触发隔离的原因描述。
    pub reason: String,
}

/// 自愈恢复执行报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaDeltaPatchRecoveryReport {
    /// 激活快照最终恢复来源。
    pub active_recovery_source: NarrativeMediaDeltaPatchRecoverySource,
    /// 恢复后的激活快照序号（若降级为空则为 `None`）。
    pub active_seq: Option<u64>,
    /// 本次清理的孤儿临时文件路径列表。
    pub removed_temp_files: Vec<PathBuf>,
    /// 本次隔离的损坏/篡改文件记录列表。
    pub quarantined_files: Vec<NarrativeMediaDeltaPatchQuarantineRecord>,
    /// 因超过 `max_quarantine_files` 上限而被裁剪的旧隔离文件路径列表。
    pub pruned_quarantine_files: Vec<PathBuf>,
}

impl NarrativeMediaDeltaPatchRecoveryReport {
    /// 是否实际执行了清理、隔离或降级恢复动作。
    pub fn had_recovery_actions(&self) -> bool {
        !self.removed_temp_files.is_empty()
            || !self.quarantined_files.is_empty()
            || !matches!(
                self.active_recovery_source,
                NarrativeMediaDeltaPatchRecoverySource::Empty
                    | NarrativeMediaDeltaPatchRecoverySource::PrimaryIntact
            )
    }
}

/// 原子保存结果报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaDeltaPatchSaveReport {
    /// 本次保存的快照序号。
    pub saved_seq: u64,
    /// 本次保存的逻辑补丁版本号。
    pub logical_patch_version: u64,
    /// 本次保存的补丁 ID。
    pub patch_id: String,
    /// 覆盖前的激活快照序号。
    pub previous_active_seq: Option<u64>,
    /// 裁剪后当前保留的历史快照数量。
    pub retained_history_count: usize,
    /// 因超出有界历史上限而被裁剪的旧序号列表。
    pub pruned_sequences: Vec<u64>,
    /// 写入的字节数。
    pub bytes_written: usize,
}

/// 确定性回滚结果报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaDeltaPatchRollbackReport {
    /// 回滚前的激活快照序号。
    pub previous_active_seq: Option<u64>,
    /// 回滚后激活的快照序号。
    pub restored_seq: u64,
    /// 回滚后激活的逻辑补丁版本号。
    pub restored_logical_patch_version: u64,
    /// 回滚后激活的补丁 ID。
    pub restored_patch_id: String,
}

/// 安全加载结果（包含快照本体与可选的自愈恢复报告）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaDeltaPatchSafeLoadOutcome {
    /// 最终可用的激活快照（空库或安全降级为空时为 `None`）。
    pub snapshot: Option<NarrativeMediaDeltaPatchSnapshot>,
    /// 若触发了自愈恢复流程，则附带恢复报告。
    pub recovery_report: Option<NarrativeMediaDeltaPatchRecoveryReport>,
}

/// 存储引擎配置。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NarrativeMediaDeltaPatchStoreConfig {
    /// 有界历史快照保留上限（`1..=256`）。
    pub max_history: usize,
    /// 损坏文件隔离区保留上限（`1..=256`）。
    pub max_quarantine_files: usize,
}

impl Default for NarrativeMediaDeltaPatchStoreConfig {
    fn default() -> Self {
        Self {
            max_history: NARRATIVE_MEDIA_DELTA_PATCH_DEFAULT_MAX_HISTORY,
            max_quarantine_files: NARRATIVE_MEDIA_DELTA_PATCH_DEFAULT_MAX_QUARANTINE,
        }
    }
}

impl NarrativeMediaDeltaPatchStoreConfig {
    fn validate(&self) -> Result<(), NarrativeMediaDeltaPatchStoreError> {
        if self.max_history == 0 || self.max_history > NARRATIVE_MEDIA_DELTA_PATCH_MAX_HISTORY_LIMIT
        {
            return Err(NarrativeMediaDeltaPatchStoreError::InvalidConfig {
                reason: format!(
                    "max_history must be in 1..={NARRATIVE_MEDIA_DELTA_PATCH_MAX_HISTORY_LIMIT}"
                ),
            });
        }
        if self.max_quarantine_files == 0
            || self.max_quarantine_files > NARRATIVE_MEDIA_DELTA_PATCH_MAX_QUARANTINE_LIMIT
        {
            return Err(NarrativeMediaDeltaPatchStoreError::InvalidConfig {
                reason: format!(
                    "max_quarantine_files must be in 1..={NARRATIVE_MEDIA_DELTA_PATCH_MAX_QUARANTINE_LIMIT}"
                ),
            });
        }
        Ok(())
    }
}

/// 叙事多语言媒体增量补丁存储引擎错误类型。
#[derive(Debug)]
pub enum NarrativeMediaDeltaPatchStoreError {
    /// 存储配置非法。
    InvalidConfig {
        /// 错误说明。
        reason: String,
    },
    /// 不支持的 Schema 版本。
    UnsupportedSchemaVersion {
        /// 实际版本号。
        found: u32,
        /// 期望版本号。
        expected: u32,
    },
    /// 补丁 ID 非法。
    InvalidPatchId {
        /// 非法补丁 ID。
        patch_id: String,
        /// 错误原因。
        reason: String,
    },
    /// 虚拟路径非法。
    InvalidVirtualPath {
        /// 非法路径。
        path: String,
        /// 错误原因。
        reason: String,
    },
    /// 语种标识非法。
    InvalidLocale {
        /// 字段名。
        field: &'static str,
        /// 非法语种。
        locale: String,
        /// 错误原因。
        reason: String,
    },
    /// 增量条目字段非法。
    InvalidDeltaEntry {
        /// 错误原因。
        reason: String,
    },
    /// 语种覆盖率指标非法。
    InvalidLocaleCoverage {
        /// 语种标识。
        locale: String,
        /// 错误原因。
        reason: String,
    },
    /// 预检审计信息非法。
    InvalidPreflightAudit {
        /// 错误原因。
        reason: String,
    },
    /// 数量或字节长度超出安全上限。
    LimitExceeded {
        /// 字段名。
        field: &'static str,
        /// 实际值。
        actual: usize,
        /// 最大允许值。
        max: usize,
    },
    /// BLAKE3 完整性校验不匹配。
    IntegrityMismatch {
        /// 校验层级（`payload` 或 `envelope`）。
        layer: &'static str,
        /// 期望摘要。
        expected: String,
        /// 实际摘要。
        actual: String,
    },
    /// 快照序号未单调递增。
    NonMonotonicSequence {
        /// 当前激活序号。
        current: u64,
        /// 拟写入序号。
        proposed: u64,
    },
    /// 历史中已存在相同的 `patch_id`。
    DuplicatePatchId {
        /// 冲突的补丁 ID。
        patch_id: String,
        /// 已有记录的快照序号。
        existing_seq: u64,
    },
    /// 未找到目标历史快照序号。
    HistorySequenceNotFound {
        /// 查询的快照序号。
        seq: u64,
    },
    /// 未找到目标 `patch_id` 对应的历史快照。
    HistoryPatchIdNotFound {
        /// 查询的补丁 ID。
        patch_id: String,
    },
    /// 故障注入触发的原子回滚。
    RolledBack {
        /// 阶段描述。
        stage: &'static str,
        /// 原因说明。
        reason: String,
    },
    /// 故障注入模拟的半写崩溃（供自愈恢复测试验证）。
    CrashSimulated {
        /// 阶段描述。
        stage: &'static str,
    },
    /// RON 编解码错误。
    RonCodec {
        /// 错误说明。
        message: String,
    },
    /// JSON 编解码错误。
    JsonCodec {
        /// 错误说明。
        message: String,
    },
    /// 文件系统 I/O 错误。
    Io {
        /// 操作名称。
        operation: &'static str,
        /// 相关路径。
        path: PathBuf,
        /// 底层错误。
        source: std::io::Error,
    },
}

impl fmt::Display for NarrativeMediaDeltaPatchStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig { reason } => write!(f, "invalid store config: {reason}"),
            Self::UnsupportedSchemaVersion { found, expected } => {
                write!(
                    f,
                    "unsupported narrative media delta patch schema version {found} (expected {expected})"
                )
            }
            Self::InvalidPatchId { patch_id, reason } => {
                write!(f, "invalid patch_id '{patch_id}': {reason}")
            }
            Self::InvalidVirtualPath { path, reason } => {
                write!(f, "invalid virtual path '{path}': {reason}")
            }
            Self::InvalidLocale {
                field,
                locale,
                reason,
            } => write!(f, "invalid locale for {field} ('{locale}'): {reason}"),
            Self::InvalidDeltaEntry { reason } => write!(f, "invalid delta entry: {reason}"),
            Self::InvalidLocaleCoverage { locale, reason } => {
                write!(f, "invalid locale coverage for '{locale}': {reason}")
            }
            Self::InvalidPreflightAudit { reason } => {
                write!(f, "invalid preflight audit: {reason}")
            }
            Self::LimitExceeded { field, actual, max } => {
                write!(f, "limit exceeded for {field}: {actual} > {max}")
            }
            Self::IntegrityMismatch {
                layer,
                expected,
                actual,
            } => write!(
                f,
                "BLAKE3 integrity mismatch at {layer} layer: expected {expected}, got {actual}"
            ),
            Self::NonMonotonicSequence { current, proposed } => write!(
                f,
                "snapshot_seq must be strictly monotonic: current={current}, proposed={proposed}"
            ),
            Self::DuplicatePatchId {
                patch_id,
                existing_seq,
            } => write!(
                f,
                "duplicate patch_id '{patch_id}' already present at snapshot_seq {existing_seq}"
            ),
            Self::HistorySequenceNotFound { seq } => {
                write!(f, "history snapshot sequence {seq} not found")
            }
            Self::HistoryPatchIdNotFound { patch_id } => {
                write!(f, "history snapshot for patch_id '{patch_id}' not found")
            }
            Self::RolledBack { stage, reason } => {
                write!(f, "atomic write rolled back at {stage}: {reason}")
            }
            Self::CrashSimulated { stage } => {
                write!(f, "simulated half-write crash at {stage}")
            }
            Self::RonCodec { message } => write!(f, "RON codec error: {message}"),
            Self::JsonCodec { message } => write!(f, "JSON codec error: {message}"),
            Self::Io {
                operation,
                path,
                source,
            } => write!(
                f,
                "I/O error during {operation} on '{}': {source}",
                path.display()
            ),
        }
    }
}

impl std::error::Error for NarrativeMediaDeltaPatchStoreError {}

impl From<PersistError> for NarrativeMediaDeltaPatchStoreError {
    fn from(err: PersistError) -> Self {
        Self::RonCodec {
            message: err.to_string(),
        }
    }
}

/// 叙事多语言媒体包增量补丁原子存储引擎。
#[derive(Debug, Clone)]
pub struct NarrativeMediaDeltaPatchStore {
    root: PathBuf,
    config: NarrativeMediaDeltaPatchStoreConfig,
}

impl NarrativeMediaDeltaPatchStore {
    /// 使用默认配置在 `base_dir/narrative_media_delta_patches` 创建存储引擎实例。
    pub fn new(base_dir: impl AsRef<Path>) -> Self {
        Self {
            root: base_dir
                .as_ref()
                .join(NARRATIVE_MEDIA_DELTA_PATCH_STORE_DIR_NAME),
            config: NarrativeMediaDeltaPatchStoreConfig::default(),
        }
    }

    /// 使用自定义有界历史与隔离区配置创建存储引擎实例。
    pub fn with_config(
        base_dir: impl AsRef<Path>,
        config: NarrativeMediaDeltaPatchStoreConfig,
    ) -> Result<Self, NarrativeMediaDeltaPatchStoreError> {
        config.validate()?;
        Ok(Self {
            root: base_dir
                .as_ref()
                .join(NARRATIVE_MEDIA_DELTA_PATCH_STORE_DIR_NAME),
            config,
        })
    }

    /// 返回存储根目录路径。
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// 返回当前生效的存储配置。
    pub fn config(&self) -> NarrativeMediaDeltaPatchStoreConfig {
        self.config
    }

    /// 返回当前激活快照文件路径。
    pub fn active_snapshot_path(&self) -> PathBuf {
        self.root.join(NARRATIVE_MEDIA_DELTA_PATCH_ACTIVE_FILE_NAME)
    }

    /// 返回当前激活快照 `.bak` 备份文件路径。
    pub fn active_backup_path(&self) -> PathBuf {
        backup_path_for(&self.active_snapshot_path())
    }

    /// 返回历史快照目录路径。
    pub fn history_dir(&self) -> PathBuf {
        self.root.join(NARRATIVE_MEDIA_DELTA_PATCH_HISTORY_DIR_NAME)
    }

    /// 返回损坏/篡改文件隔离区目录路径。
    pub fn quarantine_dir(&self) -> PathBuf {
        self.root
            .join(NARRATIVE_MEDIA_DELTA_PATCH_QUARANTINE_DIR_NAME)
    }

    /// 返回指定序号历史快照的文件路径。
    pub fn history_snapshot_path(&self, seq: u64) -> PathBuf {
        self.history_dir().join(format!(
            "patch_{seq:020}.{NARRATIVE_MEDIA_DELTA_PATCH_FILE_EXTENSION}"
        ))
    }

    /// 原子保存一份新的叙事媒体增量补丁快照。
    pub fn save_snapshot(
        &self,
        snapshot: &NarrativeMediaDeltaPatchSnapshot,
    ) -> Result<NarrativeMediaDeltaPatchSaveReport, NarrativeMediaDeltaPatchStoreError> {
        self.save_snapshot_with_fault(snapshot, NarrativeMediaDeltaPatchFaultInjection::None)
    }

    /// 带故障注入钩子的原子保存接口（用于验证失败回滚与崩溃自愈）。
    pub fn save_snapshot_with_fault(
        &self,
        snapshot: &NarrativeMediaDeltaPatchSnapshot,
        fault: NarrativeMediaDeltaPatchFaultInjection,
    ) -> Result<NarrativeMediaDeltaPatchSaveReport, NarrativeMediaDeltaPatchStoreError> {
        snapshot.validate()?;
        self.ensure_directories()?;

        let previous_active = self.load_active()?;
        let previous_active_seq = previous_active.as_ref().map(|s| s.snapshot_seq);
        if let Some(current) = previous_active_seq
            && snapshot.snapshot_seq <= current
        {
            return Err(NarrativeMediaDeltaPatchStoreError::NonMonotonicSequence {
                current,
                proposed: snapshot.snapshot_seq,
            });
        }

        let existing_history = self.list_history()?;
        if let Some(dup) = existing_history
            .iter()
            .find(|item| item.patch_id == snapshot.patch_id)
        {
            return Err(NarrativeMediaDeltaPatchStoreError::DuplicatePatchId {
                patch_id: snapshot.patch_id.clone(),
                existing_seq: dup.snapshot_seq,
            });
        }

        let ron_text = snapshot.to_canonical_ron()?;
        let bytes_written = ron_text.len();

        let history_path = self.history_snapshot_path(snapshot.snapshot_seq);
        atomic_write_verified(&history_path, ron_text.as_bytes(), snapshot)?;

        let active_path = self.active_snapshot_path();
        if let Err(err) =
            atomic_replace_with_backup(&active_path, ron_text.as_bytes(), snapshot, fault)
        {
            if !matches!(
                fault,
                NarrativeMediaDeltaPatchFaultInjection::SimulateHalfWriteCrash
            ) {
                let _ = fs::remove_file(&history_path);
            }
            return Err(err);
        }

        let pruned_sequences = self.prune_history()?;
        let retained_history_count = self.list_history()?.len();

        Ok(NarrativeMediaDeltaPatchSaveReport {
            saved_seq: snapshot.snapshot_seq,
            logical_patch_version: snapshot.logical_patch_version,
            patch_id: snapshot.patch_id.clone(),
            previous_active_seq,
            retained_history_count,
            pruned_sequences,
            bytes_written,
        })
    }

    /// 严格加载当前激活快照（若文件损坏或被篡改则直接返回错误）。
    pub fn load_active(
        &self,
    ) -> Result<Option<NarrativeMediaDeltaPatchSnapshot>, NarrativeMediaDeltaPatchStoreError> {
        let path = self.active_snapshot_path();
        if !path.exists() {
            return Ok(None);
        }
        let snapshot = read_and_validate_snapshot(&path)?;
        Ok(Some(snapshot))
    }

    /// 安全加载当前激活快照：遇到孤儿临时文件或损坏/篡改文件时自动隔离并按
    /// `.bak` → 最近有效历史快照 → 安全空状态降级恢复。
    pub fn load_active_safe(
        &self,
    ) -> Result<NarrativeMediaDeltaPatchSafeLoadOutcome, NarrativeMediaDeltaPatchStoreError> {
        let active_path = self.active_snapshot_path();
        let has_orphan_tmps =
            has_temp_files_in(&self.root) || has_temp_files_in(&self.history_dir());

        if !has_orphan_tmps && !active_path.exists() && !self.active_backup_path().exists() {
            return Ok(NarrativeMediaDeltaPatchSafeLoadOutcome {
                snapshot: None,
                recovery_report: None,
            });
        }

        if !has_orphan_tmps
            && active_path.exists()
            && let Ok(snapshot) = read_and_validate_snapshot(&active_path)
        {
            return Ok(NarrativeMediaDeltaPatchSafeLoadOutcome {
                snapshot: Some(snapshot),
                recovery_report: None,
            });
        }

        let report = self.recover()?;
        let snapshot = self.load_active()?;
        Ok(NarrativeMediaDeltaPatchSafeLoadOutcome {
            snapshot,
            recovery_report: Some(report),
        })
    }

    /// 按存储序号读取指定历史快照。
    pub fn load_history_sequence(
        &self,
        seq: u64,
    ) -> Result<NarrativeMediaDeltaPatchSnapshot, NarrativeMediaDeltaPatchStoreError> {
        let path = self.history_snapshot_path(seq);
        if !path.exists() {
            return Err(NarrativeMediaDeltaPatchStoreError::HistorySequenceNotFound { seq });
        }
        read_and_validate_snapshot(&path)
    }

    /// 按 `patch_id` 检视对应的历史快照。
    pub fn load_history_by_patch_id(
        &self,
        patch_id: &str,
    ) -> Result<NarrativeMediaDeltaPatchSnapshot, NarrativeMediaDeltaPatchStoreError> {
        validate_narrative_media_delta_patch_id(patch_id)?;
        for seq in self.list_history_sequences()? {
            let path = self.history_snapshot_path(seq);
            let snap = read_and_validate_snapshot(&path)?;
            if snap.patch_id == patch_id {
                return Ok(snap);
            }
        }
        Err(NarrativeMediaDeltaPatchStoreError::HistoryPatchIdNotFound {
            patch_id: patch_id.to_owned(),
        })
    }

    /// 列出所有有效历史快照的确定性有序摘要（按 `snapshot_seq` 升序）。
    pub fn list_history(
        &self,
    ) -> Result<Vec<NarrativeMediaDeltaPatchSummary>, NarrativeMediaDeltaPatchStoreError> {
        let mut summaries = Vec::new();
        for seq in self.list_history_sequences()? {
            let snap = self.load_history_sequence(seq)?;
            summaries.push(snap.summary());
        }
        Ok(summaries)
    }

    /// 确定性回滚当前激活快照到指定历史序号。
    pub fn rollback_to_sequence(
        &self,
        seq: u64,
    ) -> Result<NarrativeMediaDeltaPatchRollbackReport, NarrativeMediaDeltaPatchStoreError> {
        self.rollback_to_sequence_with_fault(seq, NarrativeMediaDeltaPatchFaultInjection::None)
    }

    /// 带故障注入钩子的按序号确定性回滚。
    pub fn rollback_to_sequence_with_fault(
        &self,
        seq: u64,
        fault: NarrativeMediaDeltaPatchFaultInjection,
    ) -> Result<NarrativeMediaDeltaPatchRollbackReport, NarrativeMediaDeltaPatchStoreError> {
        let target = self.load_history_sequence(seq)?;
        self.apply_rollback_snapshot(&target, fault)
    }

    /// 确定性回滚当前激活快照到指定 `patch_id`。
    pub fn rollback_to_patch_id(
        &self,
        patch_id: &str,
    ) -> Result<NarrativeMediaDeltaPatchRollbackReport, NarrativeMediaDeltaPatchStoreError> {
        self.rollback_to_patch_id_with_fault(patch_id, NarrativeMediaDeltaPatchFaultInjection::None)
    }

    /// 带故障注入钩子的按 `patch_id` 确定性回滚。
    pub fn rollback_to_patch_id_with_fault(
        &self,
        patch_id: &str,
        fault: NarrativeMediaDeltaPatchFaultInjection,
    ) -> Result<NarrativeMediaDeltaPatchRollbackReport, NarrativeMediaDeltaPatchStoreError> {
        let target = self.load_history_by_patch_id(patch_id)?;
        self.apply_rollback_snapshot(&target, fault)
    }

    /// 对比两个历史序号对应快照之间的结构化差异。
    pub fn diff_sequences(
        &self,
        from_seq: u64,
        to_seq: u64,
    ) -> Result<NarrativeMediaDeltaPatchDiff, NarrativeMediaDeltaPatchStoreError> {
        let from = self.load_history_sequence(from_seq)?;
        let to = self.load_history_sequence(to_seq)?;
        diff_narrative_media_delta_patch_snapshots(&from, &to)
    }

    /// 列出当前隔离区中的全部文件路径（按文件名升序）。
    pub fn list_quarantined_files(
        &self,
    ) -> Result<Vec<PathBuf>, NarrativeMediaDeltaPatchStoreError> {
        let dir = self.quarantine_dir();
        if !dir.exists() {
            return Ok(Vec::new());
        }
        let mut files = Vec::new();
        for entry in
            fs::read_dir(&dir).map_err(|source| NarrativeMediaDeltaPatchStoreError::Io {
                operation: "read_dir",
                path: dir.clone(),
                source,
            })?
        {
            let entry = entry.map_err(|source| NarrativeMediaDeltaPatchStoreError::Io {
                operation: "read_dir_entry",
                path: dir.clone(),
                source,
            })?;
            let path = entry.path();
            if path.is_file() {
                files.push(path);
            }
        }
        files.sort();
        Ok(files)
    }

    /// 执行确定性存储自愈恢复：清理孤儿 `.tmp`、隔离损坏文件并按
    /// `.bak` → 最近有效历史快照 → 安全空状态恢复激活快照。
    pub fn recover(
        &self,
    ) -> Result<NarrativeMediaDeltaPatchRecoveryReport, NarrativeMediaDeltaPatchStoreError> {
        self.ensure_directories()?;

        let mut removed_temp_files = Vec::new();
        cleanup_temp_files_in(&self.root, &mut removed_temp_files)?;
        cleanup_temp_files_in(&self.history_dir(), &mut removed_temp_files)?;
        removed_temp_files.sort();

        let mut quarantined_files = Vec::new();
        let active_path = self.active_snapshot_path();
        let backup_path = self.active_backup_path();

        // 1. 优先检查主激活文件
        if active_path.exists() {
            match read_and_validate_snapshot(&active_path) {
                Ok(snap) => {
                    if backup_path.exists() {
                        let _ = fs::remove_file(&backup_path);
                    }
                    let pruned_quarantine_files = self.prune_quarantine()?;
                    return Ok(NarrativeMediaDeltaPatchRecoveryReport {
                        active_recovery_source:
                            NarrativeMediaDeltaPatchRecoverySource::PrimaryIntact,
                        active_seq: Some(snap.snapshot_seq),
                        removed_temp_files,
                        quarantined_files,
                        pruned_quarantine_files,
                    });
                }
                Err(err) => {
                    let record = self.quarantine_file(&active_path, &err.to_string())?;
                    quarantined_files.push(record);
                }
            }
        }

        // 2. 尝试从 .bak 备份恢复
        if backup_path.exists() {
            match read_and_validate_snapshot(&backup_path) {
                Ok(snap) => {
                    let canonical = snap.to_canonical_ron()?;
                    atomic_write_verified(&active_path, canonical.as_bytes(), &snap)?;
                    let _ = fs::remove_file(&backup_path);
                    let pruned_quarantine_files = self.prune_quarantine()?;
                    return Ok(NarrativeMediaDeltaPatchRecoveryReport {
                        active_recovery_source: NarrativeMediaDeltaPatchRecoverySource::BackupFile,
                        active_seq: Some(snap.snapshot_seq),
                        removed_temp_files,
                        quarantined_files,
                        pruned_quarantine_files,
                    });
                }
                Err(err) => {
                    let record = self.quarantine_file(&backup_path, &err.to_string())?;
                    quarantined_files.push(record);
                }
            }
        }

        // 3. 按序号倒序扫描历史快照，隔离损坏历史并从最近有效历史恢复
        let mut seqs = self.list_history_sequences()?;
        seqs.reverse();
        for seq in seqs {
            let path = self.history_snapshot_path(seq);
            match read_and_validate_snapshot(&path) {
                Ok(snap) => {
                    let canonical = snap.to_canonical_ron()?;
                    atomic_write_verified(&active_path, canonical.as_bytes(), &snap)?;
                    let pruned_quarantine_files = self.prune_quarantine()?;
                    return Ok(NarrativeMediaDeltaPatchRecoveryReport {
                        active_recovery_source:
                            NarrativeMediaDeltaPatchRecoverySource::LatestValidHistory,
                        active_seq: Some(snap.snapshot_seq),
                        removed_temp_files,
                        quarantined_files,
                        pruned_quarantine_files,
                    });
                }
                Err(err) => {
                    let record = self.quarantine_file(&path, &err.to_string())?;
                    quarantined_files.push(record);
                }
            }
        }

        // 4. 安全降级为空状态
        let source = if quarantined_files.is_empty() && removed_temp_files.is_empty() {
            NarrativeMediaDeltaPatchRecoverySource::Empty
        } else {
            NarrativeMediaDeltaPatchRecoverySource::DegradedToEmpty
        };
        let pruned_quarantine_files = self.prune_quarantine()?;
        Ok(NarrativeMediaDeltaPatchRecoveryReport {
            active_recovery_source: source,
            active_seq: None,
            removed_temp_files,
            quarantined_files,
            pruned_quarantine_files,
        })
    }

    fn apply_rollback_snapshot(
        &self,
        target: &NarrativeMediaDeltaPatchSnapshot,
        fault: NarrativeMediaDeltaPatchFaultInjection,
    ) -> Result<NarrativeMediaDeltaPatchRollbackReport, NarrativeMediaDeltaPatchStoreError> {
        target.validate()?;
        self.ensure_directories()?;
        let previous_active_seq = self.load_active()?.map(|s| s.snapshot_seq);
        let ron_text = target.to_canonical_ron()?;
        let active_path = self.active_snapshot_path();
        atomic_replace_with_backup(&active_path, ron_text.as_bytes(), target, fault)?;

        Ok(NarrativeMediaDeltaPatchRollbackReport {
            previous_active_seq,
            restored_seq: target.snapshot_seq,
            restored_logical_patch_version: target.logical_patch_version,
            restored_patch_id: target.patch_id.clone(),
        })
    }

    fn ensure_directories(&self) -> Result<(), NarrativeMediaDeltaPatchStoreError> {
        for dir in [self.root.clone(), self.history_dir(), self.quarantine_dir()] {
            fs::create_dir_all(&dir).map_err(|source| NarrativeMediaDeltaPatchStoreError::Io {
                operation: "create_dir_all",
                path: dir,
                source,
            })?;
        }
        Ok(())
    }

    fn list_history_sequences(&self) -> Result<Vec<u64>, NarrativeMediaDeltaPatchStoreError> {
        let dir = self.history_dir();
        if !dir.exists() {
            return Ok(Vec::new());
        }
        let mut seqs = Vec::new();
        for entry in
            fs::read_dir(&dir).map_err(|source| NarrativeMediaDeltaPatchStoreError::Io {
                operation: "read_dir",
                path: dir.clone(),
                source,
            })?
        {
            let entry = entry.map_err(|source| NarrativeMediaDeltaPatchStoreError::Io {
                operation: "read_dir_entry",
                path: dir.clone(),
                source,
            })?;
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            if let Some(name) = path.file_name().and_then(|n| n.to_str())
                && let Some(seq) = parse_history_sequence_filename(name)
            {
                seqs.push(seq);
            }
        }
        seqs.sort_unstable();
        Ok(seqs)
    }

    fn prune_history(&self) -> Result<Vec<u64>, NarrativeMediaDeltaPatchStoreError> {
        let seqs = self.list_history_sequences()?;
        if seqs.len() <= self.config.max_history {
            return Ok(Vec::new());
        }
        let prune_count = seqs.len() - self.config.max_history;
        let mut pruned = Vec::with_capacity(prune_count);
        for &seq in &seqs[..prune_count] {
            let path = self.history_snapshot_path(seq);
            if path.exists() {
                fs::remove_file(&path).map_err(|source| {
                    NarrativeMediaDeltaPatchStoreError::Io {
                        operation: "remove_file",
                        path,
                        source,
                    }
                })?;
            }
            pruned.push(seq);
        }
        Ok(pruned)
    }

    fn quarantine_file(
        &self,
        corrupt_path: &Path,
        reason: &str,
    ) -> Result<NarrativeMediaDeltaPatchQuarantineRecord, NarrativeMediaDeltaPatchStoreError> {
        self.ensure_directories()?;
        let bytes = fs::read(corrupt_path).unwrap_or_default();
        let digest_prefix = &encode_hex(blake3::hash(&bytes).as_bytes())[..16];
        let stem = corrupt_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("unknown");

        let mut attempt = 0_u32;
        let dest = loop {
            let candidate = self.quarantine_dir().join(format!(
                "{attempt:04}_{stem}_{digest_prefix}{NARRATIVE_MEDIA_DELTA_PATCH_QUARANTINE_SUFFIX}"
            ));
            if !candidate.exists() {
                break candidate;
            }
            attempt = attempt.saturating_add(1);
        };

        fs::rename(corrupt_path, &dest)
            .or_else(|_| {
                fs::write(&dest, &bytes)?;
                fs::remove_file(corrupt_path)
            })
            .map_err(|source| NarrativeMediaDeltaPatchStoreError::Io {
                operation: "quarantine_move",
                path: corrupt_path.to_path_buf(),
                source,
            })?;

        Ok(NarrativeMediaDeltaPatchQuarantineRecord {
            original_path: corrupt_path.to_path_buf(),
            quarantined_path: dest,
            reason: reason.to_owned(),
        })
    }

    fn prune_quarantine(&self) -> Result<Vec<PathBuf>, NarrativeMediaDeltaPatchStoreError> {
        let files = self.list_quarantined_files()?;
        if files.len() <= self.config.max_quarantine_files {
            return Ok(Vec::new());
        }
        let prune_count = files.len() - self.config.max_quarantine_files;
        let mut pruned = Vec::with_capacity(prune_count);
        for path in &files[..prune_count] {
            if path.exists() {
                fs::remove_file(path).map_err(|source| NarrativeMediaDeltaPatchStoreError::Io {
                    operation: "remove_quarantine_file",
                    path: path.clone(),
                    source,
                })?;
            }
            pruned.push(path.clone());
        }
        Ok(pruned)
    }
}

/// 按整数基点公式计算覆盖率（`0..=10_000`；当 `total == 0` 时返回 `10_000`）。
pub fn compute_narrative_media_coverage_bps(covered: u32, total: u32) -> u32 {
    if total == 0 {
        return NARRATIVE_MEDIA_DELTA_PATCH_BPS_SCALE;
    }
    let clamped = covered.min(total);
    let numerator = u64::from(clamped) * u64::from(NARRATIVE_MEDIA_DELTA_PATCH_BPS_SCALE);
    (numerator / u64::from(total)) as u32
}

/// 校验叙事媒体增量补丁唯一标识（2..=64 字符，以小写字母或数字开头，仅允许 `[a-z0-9._-]`）。
pub fn validate_narrative_media_delta_patch_id(
    patch_id: &str,
) -> Result<(), NarrativeMediaDeltaPatchStoreError> {
    if patch_id.len() < PATCH_ID_MIN_LEN || patch_id.len() > PATCH_ID_MAX_LEN {
        return Err(NarrativeMediaDeltaPatchStoreError::InvalidPatchId {
            patch_id: patch_id.to_owned(),
            reason: format!("length must be in {PATCH_ID_MIN_LEN}..={PATCH_ID_MAX_LEN}"),
        });
    }
    let mut chars = patch_id.chars();
    let Some(first) = chars.next() else {
        return Err(NarrativeMediaDeltaPatchStoreError::InvalidPatchId {
            patch_id: patch_id.to_owned(),
            reason: String::from("patch_id cannot be empty"),
        });
    };
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return Err(NarrativeMediaDeltaPatchStoreError::InvalidPatchId {
            patch_id: patch_id.to_owned(),
            reason: String::from("patch_id must start with lowercase ASCII letter or digit"),
        });
    }
    if !chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'))
    {
        return Err(NarrativeMediaDeltaPatchStoreError::InvalidPatchId {
            patch_id: patch_id.to_owned(),
            reason: String::from("patch_id may only contain [a-z0-9._-]"),
        });
    }
    Ok(())
}

/// 校验叙事媒体虚拟路径（禁止反斜杠、首尾斜杠、盘符冒号、`.`/`..` 遍历段与引擎保留前缀）。
pub fn validate_narrative_media_delta_virtual_path(
    path: &str,
) -> Result<(), NarrativeMediaDeltaPatchStoreError> {
    if path.is_empty() || path.len() > VIRTUAL_PATH_MAX_LEN {
        return Err(NarrativeMediaDeltaPatchStoreError::InvalidVirtualPath {
            path: path.to_owned(),
            reason: format!("length must be in 1..={VIRTUAL_PATH_MAX_LEN}"),
        });
    }
    if path.contains('\\')
        || path.starts_with('/')
        || path.ends_with('/')
        || path.contains(':')
        || path.contains("//")
        || path.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(NarrativeMediaDeltaPatchStoreError::InvalidVirtualPath {
            path: path.to_owned(),
            reason: String::from("path contains forbidden separators, whitespace, or drive colon"),
        });
    }
    for prefix in RESERVED_PATH_PREFIXES {
        if path.starts_with(prefix) {
            return Err(NarrativeMediaDeltaPatchStoreError::InvalidVirtualPath {
                path: path.to_owned(),
                reason: format!("path uses reserved engine prefix '{prefix}'"),
            });
        }
    }
    for segment in path.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(NarrativeMediaDeltaPatchStoreError::InvalidVirtualPath {
                path: path.to_owned(),
                reason: String::from("path contains empty or traversal segment"),
            });
        }
    }
    Ok(())
}

/// 计算两份叙事多语言媒体增量补丁快照之间的确定性结构化差异报告。
pub fn diff_narrative_media_delta_patch_snapshots(
    from: &NarrativeMediaDeltaPatchSnapshot,
    to: &NarrativeMediaDeltaPatchSnapshot,
) -> Result<NarrativeMediaDeltaPatchDiff, NarrativeMediaDeltaPatchStoreError> {
    from.validate()?;
    to.validate()?;

    let base_manifest_changed = from.base_manifest_blake3_hex != to.base_manifest_blake3_hex;
    let target_manifest_changed = from.target_manifest_blake3_hex != to.target_manifest_blake3_hex;
    let default_locale_changed = from.base_default_locale != to.base_default_locale
        || from.target_default_locale != to.target_default_locale;
    let audit_status_changed = from.preflight_audit.audit_status != to.preflight_audit.audit_status;

    let from_vo: BTreeMap<(&str, &str), &NarrativeMediaVoiceoverTrackDelta> = from
        .voiceover_deltas
        .iter()
        .map(|d| ((d.line_id.as_str(), d.locale.as_str()), d))
        .collect();
    let to_vo: BTreeMap<(&str, &str), &NarrativeMediaVoiceoverTrackDelta> = to
        .voiceover_deltas
        .iter()
        .map(|d| ((d.line_id.as_str(), d.locale.as_str()), d))
        .collect();
    let mut vo_keys: BTreeSet<(&str, &str)> = BTreeSet::new();
    vo_keys.extend(from_vo.keys().copied());
    vo_keys.extend(to_vo.keys().copied());
    let mut voiceover_diffs = Vec::new();
    for (line_id, locale) in vo_keys {
        match (
            from_vo.get(&(line_id, locale)),
            to_vo.get(&(line_id, locale)),
        ) {
            (None, Some(next)) => voiceover_diffs.push(NarrativeMediaTrackDeltaDiff {
                line_id: line_id.to_owned(),
                locale: locale.to_owned(),
                kind: NarrativeMediaDeltaPatchDiffKind::Added,
                previous_op: None,
                next_op: Some(next.op_kind),
            }),
            (Some(prev), None) => voiceover_diffs.push(NarrativeMediaTrackDeltaDiff {
                line_id: line_id.to_owned(),
                locale: locale.to_owned(),
                kind: NarrativeMediaDeltaPatchDiffKind::Removed,
                previous_op: Some(prev.op_kind),
                next_op: None,
            }),
            (Some(prev), Some(next)) if prev != next => {
                voiceover_diffs.push(NarrativeMediaTrackDeltaDiff {
                    line_id: line_id.to_owned(),
                    locale: locale.to_owned(),
                    kind: NarrativeMediaDeltaPatchDiffKind::Modified,
                    previous_op: Some(prev.op_kind),
                    next_op: Some(next.op_kind),
                });
            }
            _ => {}
        }
    }

    let from_sub: BTreeMap<(&str, &str), &NarrativeMediaSubtitleTrackDelta> = from
        .subtitle_deltas
        .iter()
        .map(|d| ((d.line_id.as_str(), d.locale.as_str()), d))
        .collect();
    let to_sub: BTreeMap<(&str, &str), &NarrativeMediaSubtitleTrackDelta> = to
        .subtitle_deltas
        .iter()
        .map(|d| ((d.line_id.as_str(), d.locale.as_str()), d))
        .collect();
    let mut sub_keys: BTreeSet<(&str, &str)> = BTreeSet::new();
    sub_keys.extend(from_sub.keys().copied());
    sub_keys.extend(to_sub.keys().copied());
    let mut subtitle_diffs = Vec::new();
    for (line_id, locale) in sub_keys {
        match (
            from_sub.get(&(line_id, locale)),
            to_sub.get(&(line_id, locale)),
        ) {
            (None, Some(next)) => subtitle_diffs.push(NarrativeMediaTrackDeltaDiff {
                line_id: line_id.to_owned(),
                locale: locale.to_owned(),
                kind: NarrativeMediaDeltaPatchDiffKind::Added,
                previous_op: None,
                next_op: Some(next.op_kind),
            }),
            (Some(prev), None) => subtitle_diffs.push(NarrativeMediaTrackDeltaDiff {
                line_id: line_id.to_owned(),
                locale: locale.to_owned(),
                kind: NarrativeMediaDeltaPatchDiffKind::Removed,
                previous_op: Some(prev.op_kind),
                next_op: None,
            }),
            (Some(prev), Some(next)) if prev != next => {
                subtitle_diffs.push(NarrativeMediaTrackDeltaDiff {
                    line_id: line_id.to_owned(),
                    locale: locale.to_owned(),
                    kind: NarrativeMediaDeltaPatchDiffKind::Modified,
                    previous_op: Some(prev.op_kind),
                    next_op: Some(next.op_kind),
                });
            }
            _ => {}
        }
    }

    let from_var: BTreeMap<(&str, &str), &NarrativeMediaAssetVariantDelta> = from
        .asset_variant_deltas
        .iter()
        .map(|d| ((d.variant_id.as_str(), d.locale.as_str()), d))
        .collect();
    let to_var: BTreeMap<(&str, &str), &NarrativeMediaAssetVariantDelta> = to
        .asset_variant_deltas
        .iter()
        .map(|d| ((d.variant_id.as_str(), d.locale.as_str()), d))
        .collect();
    let mut var_keys: BTreeSet<(&str, &str)> = BTreeSet::new();
    var_keys.extend(from_var.keys().copied());
    var_keys.extend(to_var.keys().copied());
    let mut asset_variant_diffs = Vec::new();
    for (variant_id, locale) in var_keys {
        match (
            from_var.get(&(variant_id, locale)),
            to_var.get(&(variant_id, locale)),
        ) {
            (None, Some(next)) => asset_variant_diffs.push(NarrativeMediaVariantDeltaDiff {
                variant_id: variant_id.to_owned(),
                locale: locale.to_owned(),
                kind: NarrativeMediaDeltaPatchDiffKind::Added,
                previous_op: None,
                next_op: Some(next.op_kind),
            }),
            (Some(prev), None) => asset_variant_diffs.push(NarrativeMediaVariantDeltaDiff {
                variant_id: variant_id.to_owned(),
                locale: locale.to_owned(),
                kind: NarrativeMediaDeltaPatchDiffKind::Removed,
                previous_op: Some(prev.op_kind),
                next_op: None,
            }),
            (Some(prev), Some(next)) if prev != next => {
                asset_variant_diffs.push(NarrativeMediaVariantDeltaDiff {
                    variant_id: variant_id.to_owned(),
                    locale: locale.to_owned(),
                    kind: NarrativeMediaDeltaPatchDiffKind::Modified,
                    previous_op: Some(prev.op_kind),
                    next_op: Some(next.op_kind),
                });
            }
            _ => {}
        }
    }

    let mut loc_keys: BTreeSet<&str> = BTreeSet::new();
    loc_keys.extend(from.locale_coverage.keys().map(String::as_str));
    loc_keys.extend(to.locale_coverage.keys().map(String::as_str));
    let mut locale_coverage_diffs = Vec::new();
    for locale in loc_keys {
        match (
            from.locale_coverage.get(locale),
            to.locale_coverage.get(locale),
        ) {
            (None, Some(next)) => {
                locale_coverage_diffs.push(NarrativeMediaLocaleCoverageDeltaDiff {
                    locale: locale.to_owned(),
                    kind: NarrativeMediaDeltaPatchDiffKind::Added,
                    voiceover_coverage_bps_delta: next.voiceover_coverage_bps as i32,
                    subtitle_coverage_bps_delta: next.subtitle_coverage_bps as i32,
                    variant_covered_entries_delta: next.variant_covered_entries as i32,
                })
            }
            (Some(prev), None) => {
                locale_coverage_diffs.push(NarrativeMediaLocaleCoverageDeltaDiff {
                    locale: locale.to_owned(),
                    kind: NarrativeMediaDeltaPatchDiffKind::Removed,
                    voiceover_coverage_bps_delta: -(prev.voiceover_coverage_bps as i32),
                    subtitle_coverage_bps_delta: -(prev.subtitle_coverage_bps as i32),
                    variant_covered_entries_delta: -(prev.variant_covered_entries as i32),
                })
            }
            (Some(prev), Some(next)) if prev != next => {
                locale_coverage_diffs.push(NarrativeMediaLocaleCoverageDeltaDiff {
                    locale: locale.to_owned(),
                    kind: NarrativeMediaDeltaPatchDiffKind::Modified,
                    voiceover_coverage_bps_delta: next.voiceover_coverage_bps as i32
                        - prev.voiceover_coverage_bps as i32,
                    subtitle_coverage_bps_delta: next.subtitle_coverage_bps as i32
                        - prev.subtitle_coverage_bps as i32,
                    variant_covered_entries_delta: next.variant_covered_entries as i32
                        - prev.variant_covered_entries as i32,
                });
            }
            _ => {}
        }
    }

    let added_tags: BTreeSet<String> = to.tags.difference(&from.tags).cloned().collect();
    let removed_tags: BTreeSet<String> = from.tags.difference(&to.tags).cloned().collect();

    let mut meta_keys: BTreeSet<&str> = BTreeSet::new();
    meta_keys.extend(from.metadata.keys().map(String::as_str));
    meta_keys.extend(to.metadata.keys().map(String::as_str));
    let mut changed_metadata_keys = BTreeSet::new();
    for key in meta_keys {
        if from.metadata.get(key) != to.metadata.get(key) {
            changed_metadata_keys.insert(key.to_owned());
        }
    }

    let mut diff = NarrativeMediaDeltaPatchDiff {
        from_seq: from.snapshot_seq,
        to_seq: to.snapshot_seq,
        from_logical_patch_version: from.logical_patch_version,
        to_logical_patch_version: to.logical_patch_version,
        from_patch_id: from.patch_id.clone(),
        to_patch_id: to.patch_id.clone(),
        base_manifest_changed,
        target_manifest_changed,
        default_locale_changed,
        audit_status_changed,
        voiceover_diffs,
        subtitle_diffs,
        asset_variant_diffs,
        locale_coverage_diffs,
        added_tags,
        removed_tags,
        changed_metadata_keys,
        diff_blake3_hex: String::new(),
    };
    diff.diff_blake3_hex = compute_diff_blake3_hex(&diff);
    Ok(diff)
}

/// 将快照序列化为规范 LF 换行的 RON 字符串。
pub fn to_canonical_narrative_media_delta_patch_snapshot_ron(
    snapshot: &NarrativeMediaDeltaPatchSnapshot,
) -> Result<String, NarrativeMediaDeltaPatchStoreError> {
    let mut out = String::new();
    to_canonical_narrative_media_delta_patch_snapshot_ron_into(snapshot, &mut out)?;
    Ok(out)
}

/// 将快照写入已有缓冲区（清空并复用）以生成规范 LF 换行 RON 文本。
pub fn to_canonical_narrative_media_delta_patch_snapshot_ron_into(
    snapshot: &NarrativeMediaDeltaPatchSnapshot,
    out: &mut String,
) -> Result<(), NarrativeMediaDeltaPatchStoreError> {
    snapshot.validate()?;
    out.clear();
    let rendered =
        ron::ser::to_string_pretty(snapshot, canonical_pretty_config()).map_err(|err| {
            NarrativeMediaDeltaPatchStoreError::RonCodec {
                message: err.to_string(),
            }
        })?;
    out.push_str(&rendered.replace("\r\n", "\n"));
    if !out.ends_with('\n') {
        out.push('\n');
    }
    if out.len() > NARRATIVE_MEDIA_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(NarrativeMediaDeltaPatchStoreError::LimitExceeded {
            field: "ron_payload_bytes",
            actual: out.len(),
            max: NARRATIVE_MEDIA_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        });
    }
    Ok(())
}

/// 严格解析规范或 CRLF RON 字符串为快照并执行完整性校验。
pub fn parse_narrative_media_delta_patch_snapshot_ron_str(
    input: &str,
) -> Result<NarrativeMediaDeltaPatchSnapshot, NarrativeMediaDeltaPatchStoreError> {
    if input.len() > NARRATIVE_MEDIA_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(NarrativeMediaDeltaPatchStoreError::LimitExceeded {
            field: "ron_payload_bytes",
            actual: input.len(),
            max: NARRATIVE_MEDIA_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        });
    }
    validate_ron_text_safety(
        input,
        "narrative_media_delta_patch_snapshot",
        DEFAULT_MAX_NESTING_DEPTH,
    )?;
    let normalized = input.replace("\r\n", "\n");
    let snapshot: NarrativeMediaDeltaPatchSnapshot =
        ron::from_str(&normalized).map_err(|err| NarrativeMediaDeltaPatchStoreError::RonCodec {
            message: err.to_string(),
        })?;
    snapshot.validate()?;
    Ok(snapshot)
}

/// 严格解析 UTF-8 RON 字节流为快照并执行完整性校验。
pub fn parse_narrative_media_delta_patch_snapshot_ron_bytes(
    bytes: &[u8],
    source_name: &str,
) -> Result<NarrativeMediaDeltaPatchSnapshot, NarrativeMediaDeltaPatchStoreError> {
    if bytes.len() > NARRATIVE_MEDIA_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(NarrativeMediaDeltaPatchStoreError::LimitExceeded {
            field: "ron_payload_bytes",
            actual: bytes.len(),
            max: NARRATIVE_MEDIA_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        });
    }
    let text =
        std::str::from_utf8(bytes).map_err(|err| NarrativeMediaDeltaPatchStoreError::RonCodec {
            message: format!("invalid UTF-8 in {source_name}: {err}"),
        })?;
    parse_narrative_media_delta_patch_snapshot_ron_str(text)
}

/// 将快照序列化为规范 LF 换行的确定性 JSON 字符串（零 `serde_json` 依赖）。
pub fn to_canonical_narrative_media_delta_patch_snapshot_json(
    snapshot: &NarrativeMediaDeltaPatchSnapshot,
) -> Result<String, NarrativeMediaDeltaPatchStoreError> {
    let mut out = String::new();
    to_canonical_narrative_media_delta_patch_snapshot_json_into(snapshot, &mut out)?;
    Ok(out)
}

/// 将快照写入已有缓冲区以生成规范 LF 换行确定性 JSON 文本。
pub fn to_canonical_narrative_media_delta_patch_snapshot_json_into(
    snapshot: &NarrativeMediaDeltaPatchSnapshot,
    out: &mut String,
) -> Result<(), NarrativeMediaDeltaPatchStoreError> {
    snapshot.validate()?;
    out.clear();
    let mut w = JsonWriter::new(out);
    w.write_snapshot(snapshot);
    out.push('\n');
    if out.len() > NARRATIVE_MEDIA_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(NarrativeMediaDeltaPatchStoreError::LimitExceeded {
            field: "json_payload_bytes",
            actual: out.len(),
            max: NARRATIVE_MEDIA_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        });
    }
    Ok(())
}

/// 严格解析确定性 JSON 字符串（拒绝未知字段、重复键、浮点数与超深嵌套）。
pub fn parse_narrative_media_delta_patch_snapshot_json_str(
    input: &str,
) -> Result<NarrativeMediaDeltaPatchSnapshot, NarrativeMediaDeltaPatchStoreError> {
    if input.len() > NARRATIVE_MEDIA_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(NarrativeMediaDeltaPatchStoreError::LimitExceeded {
            field: "json_payload_bytes",
            actual: input.len(),
            max: NARRATIVE_MEDIA_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        });
    }
    let mut parser = JsonParser::new(input);
    let value = parser.parse_value(0)?;
    parser.skip_ws();
    if !parser.is_eof() {
        return Err(NarrativeMediaDeltaPatchStoreError::JsonCodec {
            message: format!("unexpected trailing token at byte {}", parser.pos),
        });
    }
    let snapshot = decode_snapshot_from_json(&value)?;
    snapshot.validate()?;
    Ok(snapshot)
}

/// 严格解析 UTF-8 JSON 字节流为快照并执行完整性校验。
pub fn parse_narrative_media_delta_patch_snapshot_json_bytes(
    bytes: &[u8],
    source_name: &str,
) -> Result<NarrativeMediaDeltaPatchSnapshot, NarrativeMediaDeltaPatchStoreError> {
    if bytes.len() > NARRATIVE_MEDIA_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(NarrativeMediaDeltaPatchStoreError::LimitExceeded {
            field: "json_payload_bytes",
            actual: bytes.len(),
            max: NARRATIVE_MEDIA_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        });
    }
    let text = std::str::from_utf8(bytes).map_err(|err| {
        NarrativeMediaDeltaPatchStoreError::JsonCodec {
            message: format!("invalid UTF-8 in {source_name}: {err}"),
        }
    })?;
    parse_narrative_media_delta_patch_snapshot_json_str(text)
}

// ============================================================================
// 内部校验、摘要与原子文件 I/O 辅助函数
// ============================================================================

fn validate_identifier(
    field: &'static str,
    value: &str,
) -> Result<(), NarrativeMediaDeltaPatchStoreError> {
    if value.trim().is_empty()
        || value.len() > IDENTIFIER_MAX_LEN
        || value.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(NarrativeMediaDeltaPatchStoreError::InvalidDeltaEntry {
            reason: format!("{field} must be non-empty, <= 128 chars, and contain no whitespace"),
        });
    }
    Ok(())
}

fn validate_locale_field(
    field: &'static str,
    locale: &str,
) -> Result<(), NarrativeMediaDeltaPatchStoreError> {
    validate_bcp47_locale(locale, field)
        .map(|_| ())
        .map_err(|err| NarrativeMediaDeltaPatchStoreError::InvalidLocale {
            field,
            locale: locale.to_owned(),
            reason: err.to_string(),
        })
}

fn validate_digest_hex(
    field: &'static str,
    hex: &str,
) -> Result<(), NarrativeMediaDeltaPatchStoreError> {
    if hex.len() != DIGEST_HEX_LEN
        || !hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(NarrativeMediaDeltaPatchStoreError::InvalidDeltaEntry {
            reason: format!("{field} must be a 64-char lowercase hex BLAKE3 digest"),
        });
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn validate_op_pair(
    kind_label: &'static str,
    op: NarrativeMediaDeltaOpKind,
    prev_path: Option<&str>,
    next_path: Option<&str>,
    prev_hash: Option<&str>,
    next_hash: Option<&str>,
    prev_bytes: u64,
    next_bytes: u64,
) -> Result<(), NarrativeMediaDeltaPatchStoreError> {
    match op {
        NarrativeMediaDeltaOpKind::Add => {
            if prev_path.is_some() || prev_hash.is_some() || prev_bytes != 0 {
                return Err(NarrativeMediaDeltaPatchStoreError::InvalidDeltaEntry {
                    reason: format!("{kind_label} Add must have empty previous path/hash/bytes"),
                });
            }
            let np =
                next_path.ok_or_else(|| NarrativeMediaDeltaPatchStoreError::InvalidDeltaEntry {
                    reason: format!("{kind_label} Add requires next path"),
                })?;
            validate_narrative_media_delta_virtual_path(np)?;
            let nh =
                next_hash.ok_or_else(|| NarrativeMediaDeltaPatchStoreError::InvalidDeltaEntry {
                    reason: format!("{kind_label} Add requires next digest"),
                })?;
            validate_digest_hex(kind_label, nh)?;
        }
        NarrativeMediaDeltaOpKind::Modify => {
            let pp =
                prev_path.ok_or_else(|| NarrativeMediaDeltaPatchStoreError::InvalidDeltaEntry {
                    reason: format!("{kind_label} Modify requires previous path"),
                })?;
            validate_narrative_media_delta_virtual_path(pp)?;
            let np =
                next_path.ok_or_else(|| NarrativeMediaDeltaPatchStoreError::InvalidDeltaEntry {
                    reason: format!("{kind_label} Modify requires next path"),
                })?;
            validate_narrative_media_delta_virtual_path(np)?;
            let ph =
                prev_hash.ok_or_else(|| NarrativeMediaDeltaPatchStoreError::InvalidDeltaEntry {
                    reason: format!("{kind_label} Modify requires previous digest"),
                })?;
            validate_digest_hex(kind_label, ph)?;
            let nh =
                next_hash.ok_or_else(|| NarrativeMediaDeltaPatchStoreError::InvalidDeltaEntry {
                    reason: format!("{kind_label} Modify requires next digest"),
                })?;
            validate_digest_hex(kind_label, nh)?;
        }
        NarrativeMediaDeltaOpKind::Remove => {
            if next_path.is_some() || next_hash.is_some() || next_bytes != 0 {
                return Err(NarrativeMediaDeltaPatchStoreError::InvalidDeltaEntry {
                    reason: format!("{kind_label} Remove must have empty next path/hash/bytes"),
                });
            }
            let pp =
                prev_path.ok_or_else(|| NarrativeMediaDeltaPatchStoreError::InvalidDeltaEntry {
                    reason: format!("{kind_label} Remove requires previous path"),
                })?;
            validate_narrative_media_delta_virtual_path(pp)?;
            let ph =
                prev_hash.ok_or_else(|| NarrativeMediaDeltaPatchStoreError::InvalidDeltaEntry {
                    reason: format!("{kind_label} Remove requires previous digest"),
                })?;
            validate_digest_hex(kind_label, ph)?;
        }
    }
    Ok(())
}

fn hash_u32(hasher: &mut blake3::Hasher, value: u32) {
    hasher.update(&value.to_le_bytes());
}

fn hash_i32(hasher: &mut blake3::Hasher, value: i32) {
    hasher.update(&value.to_le_bytes());
}

fn hash_u64(hasher: &mut blake3::Hasher, value: u64) {
    hasher.update(&value.to_le_bytes());
}

fn hash_bool(hasher: &mut blake3::Hasher, value: bool) {
    hasher.update(&[u8::from(value)]);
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

fn compute_diff_blake3_hex(diff: &NarrativeMediaDeltaPatchDiff) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(NARRATIVE_MEDIA_DELTA_PATCH_DIFF_DIGEST_DOMAIN);
    hasher.update(&[0x00]);
    hash_u64(&mut hasher, diff.from_seq);
    hash_u64(&mut hasher, diff.to_seq);
    hash_u64(&mut hasher, diff.from_logical_patch_version);
    hash_u64(&mut hasher, diff.to_logical_patch_version);
    hash_str(&mut hasher, &diff.from_patch_id);
    hash_str(&mut hasher, &diff.to_patch_id);
    hash_bool(&mut hasher, diff.base_manifest_changed);
    hash_bool(&mut hasher, diff.target_manifest_changed);
    hash_bool(&mut hasher, diff.default_locale_changed);
    hash_bool(&mut hasher, diff.audit_status_changed);

    hash_u64(&mut hasher, diff.voiceover_diffs.len() as u64);
    for d in &diff.voiceover_diffs {
        hash_str(&mut hasher, &d.line_id);
        hash_str(&mut hasher, &d.locale);
        hash_u32(&mut hasher, d.kind as u32);
        hash_opt_str(
            &mut hasher,
            d.previous_op.map(NarrativeMediaDeltaOpKind::as_str),
        );
        hash_opt_str(
            &mut hasher,
            d.next_op.map(NarrativeMediaDeltaOpKind::as_str),
        );
    }

    hash_u64(&mut hasher, diff.subtitle_diffs.len() as u64);
    for d in &diff.subtitle_diffs {
        hash_str(&mut hasher, &d.line_id);
        hash_str(&mut hasher, &d.locale);
        hash_u32(&mut hasher, d.kind as u32);
        hash_opt_str(
            &mut hasher,
            d.previous_op.map(NarrativeMediaDeltaOpKind::as_str),
        );
        hash_opt_str(
            &mut hasher,
            d.next_op.map(NarrativeMediaDeltaOpKind::as_str),
        );
    }

    hash_u64(&mut hasher, diff.asset_variant_diffs.len() as u64);
    for d in &diff.asset_variant_diffs {
        hash_str(&mut hasher, &d.variant_id);
        hash_str(&mut hasher, &d.locale);
        hash_u32(&mut hasher, d.kind as u32);
        hash_opt_str(
            &mut hasher,
            d.previous_op.map(NarrativeMediaDeltaOpKind::as_str),
        );
        hash_opt_str(
            &mut hasher,
            d.next_op.map(NarrativeMediaDeltaOpKind::as_str),
        );
    }

    hash_u64(&mut hasher, diff.locale_coverage_diffs.len() as u64);
    for d in &diff.locale_coverage_diffs {
        hash_str(&mut hasher, &d.locale);
        hash_u32(&mut hasher, d.kind as u32);
        hash_i32(&mut hasher, d.voiceover_coverage_bps_delta);
        hash_i32(&mut hasher, d.subtitle_coverage_bps_delta);
        hash_i32(&mut hasher, d.variant_covered_entries_delta);
    }

    hash_u64(&mut hasher, diff.added_tags.len() as u64);
    for t in &diff.added_tags {
        hash_str(&mut hasher, t);
    }
    hash_u64(&mut hasher, diff.removed_tags.len() as u64);
    for t in &diff.removed_tags {
        hash_str(&mut hasher, t);
    }
    hash_u64(&mut hasher, diff.changed_metadata_keys.len() as u64);
    for k in &diff.changed_metadata_keys {
        hash_str(&mut hasher, k);
    }

    encode_hex(hasher.finalize().as_bytes())
}

fn backup_path_for(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(NARRATIVE_MEDIA_DELTA_PATCH_BACKUP_SUFFIX);
    PathBuf::from(os)
}

fn parse_history_sequence_filename(name: &str) -> Option<u64> {
    let rest = name.strip_prefix("patch_")?;
    let suffix = format!(".{NARRATIVE_MEDIA_DELTA_PATCH_FILE_EXTENSION}");
    let digits = rest.strip_suffix(&suffix)?;
    if digits.len() != 20 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse::<u64>().ok()
}

fn has_temp_files_in(dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten() {
        if let Some(name) = entry.file_name().to_str()
            && name.ends_with(NARRATIVE_MEDIA_DELTA_PATCH_TEMP_SUFFIX)
        {
            return true;
        }
    }
    false
}

fn cleanup_temp_files_in(
    dir: &Path,
    removed: &mut Vec<PathBuf>,
) -> Result<(), NarrativeMediaDeltaPatchStoreError> {
    if !dir.exists() {
        return Ok(());
    }
    for entry in fs::read_dir(dir).map_err(|source| NarrativeMediaDeltaPatchStoreError::Io {
        operation: "read_dir",
        path: dir.to_path_buf(),
        source,
    })? {
        let entry = entry.map_err(|source| NarrativeMediaDeltaPatchStoreError::Io {
            operation: "read_dir_entry",
            path: dir.to_path_buf(),
            source,
        })?;
        let path = entry.path();
        if path.is_file()
            && let Some(name) = path.file_name().and_then(|n| n.to_str())
            && name.ends_with(NARRATIVE_MEDIA_DELTA_PATCH_TEMP_SUFFIX)
        {
            fs::remove_file(&path).map_err(|source| NarrativeMediaDeltaPatchStoreError::Io {
                operation: "remove_orphan_tmp",
                path: path.clone(),
                source,
            })?;
            removed.push(path);
        }
    }
    Ok(())
}

fn read_and_validate_snapshot(
    path: &Path,
) -> Result<NarrativeMediaDeltaPatchSnapshot, NarrativeMediaDeltaPatchStoreError> {
    let bytes = fs::read(path).map_err(|source| NarrativeMediaDeltaPatchStoreError::Io {
        operation: "read",
        path: path.to_path_buf(),
        source,
    })?;
    parse_narrative_media_delta_patch_snapshot_ron_bytes(&bytes, &path.display().to_string())
}

fn atomic_write_bytes(
    target: &Path,
    bytes: &[u8],
) -> Result<(), NarrativeMediaDeltaPatchStoreError> {
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    let mut temp = Builder::new()
        .prefix(".nmdp_")
        .suffix(NARRATIVE_MEDIA_DELTA_PATCH_TEMP_SUFFIX)
        .tempfile_in(parent)
        .map_err(|source| NarrativeMediaDeltaPatchStoreError::Io {
            operation: "create_tempfile",
            path: parent.to_path_buf(),
            source,
        })?;
    temp.write_all(bytes)
        .map_err(|source| NarrativeMediaDeltaPatchStoreError::Io {
            operation: "write_tempfile",
            path: temp.path().to_path_buf(),
            source,
        })?;
    temp.as_file()
        .sync_all()
        .map_err(|source| NarrativeMediaDeltaPatchStoreError::Io {
            operation: "sync_tempfile",
            path: temp.path().to_path_buf(),
            source,
        })?;

    let mut current_temp = temp;
    for attempt in 0..8_u32 {
        match current_temp.persist(target) {
            Ok(file) => {
                file.sync_all()
                    .map_err(|source| NarrativeMediaDeltaPatchStoreError::Io {
                        operation: "sync_target",
                        path: target.to_path_buf(),
                        source,
                    })?;
                return Ok(());
            }
            Err(persist_err) => {
                let kind = persist_err.error.kind();
                if attempt < 7
                    && matches!(
                        kind,
                        std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::AlreadyExists
                    )
                {
                    current_temp = persist_err.file;
                    continue;
                }
                return Err(NarrativeMediaDeltaPatchStoreError::Io {
                    operation: "persist_tempfile",
                    path: target.to_path_buf(),
                    source: persist_err.error,
                });
            }
        }
    }
    unreachable!("loop always returns within 8 attempts")
}

fn atomic_write_verified(
    target: &Path,
    bytes: &[u8],
    expected: &NarrativeMediaDeltaPatchSnapshot,
) -> Result<(), NarrativeMediaDeltaPatchStoreError> {
    atomic_write_bytes(target, bytes)?;
    let readback = read_and_validate_snapshot(target)?;
    if &readback != expected {
        return Err(NarrativeMediaDeltaPatchStoreError::IntegrityMismatch {
            layer: "readback",
            expected: expected.content_blake3_hex.clone(),
            actual: readback.content_blake3_hex,
        });
    }
    Ok(())
}

fn atomic_replace_with_backup(
    target: &Path,
    bytes: &[u8],
    expected: &NarrativeMediaDeltaPatchSnapshot,
    fault: NarrativeMediaDeltaPatchFaultInjection,
) -> Result<(), NarrativeMediaDeltaPatchStoreError> {
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    let backup = backup_path_for(target);
    let had_existing = target.exists();
    if had_existing {
        let existing_bytes =
            fs::read(target).map_err(|source| NarrativeMediaDeltaPatchStoreError::Io {
                operation: "read_existing_for_backup",
                path: target.to_path_buf(),
                source,
            })?;
        atomic_write_bytes(&backup, &existing_bytes)?;
    }

    match fault {
        NarrativeMediaDeltaPatchFaultInjection::FailBeforeReplace => {
            if backup.exists() {
                let _ = fs::remove_file(&backup);
            }
            return Err(NarrativeMediaDeltaPatchStoreError::RolledBack {
                stage: "before_replace",
                reason: String::from("fault injection triggered before atomic replace"),
            });
        }
        NarrativeMediaDeltaPatchFaultInjection::FailDuringReplaceRollback => {
            if had_existing && backup.exists() {
                let bak_bytes =
                    fs::read(&backup).map_err(|source| NarrativeMediaDeltaPatchStoreError::Io {
                        operation: "read_backup_for_rollback",
                        path: backup.clone(),
                        source,
                    })?;
                atomic_write_bytes(target, &bak_bytes)?;
                let _ = fs::remove_file(&backup);
            }
            return Err(NarrativeMediaDeltaPatchStoreError::RolledBack {
                stage: "during_replace",
                reason: String::from("fault injection triggered during replace; restored .bak"),
            });
        }
        NarrativeMediaDeltaPatchFaultInjection::SimulateHalfWriteCrash => {
            let orphan_tmp = parent.join(format!(
                ".nmdp_crash_orphan{NARRATIVE_MEDIA_DELTA_PATCH_TEMP_SUFFIX}"
            ));
            let _ = fs::write(&orphan_tmp, b"(schema_version: 1, truncated");
            let mut file =
                File::create(target).map_err(|source| NarrativeMediaDeltaPatchStoreError::Io {
                    operation: "simulate_crash_write",
                    path: target.to_path_buf(),
                    source,
                })?;
            let _ = file.write_all(b"(schema_version: 1, snapshot_seq: 999, half_written");
            let _ = file.sync_all();
            return Err(NarrativeMediaDeltaPatchStoreError::CrashSimulated {
                stage: "half_write_replace",
            });
        }
        NarrativeMediaDeltaPatchFaultInjection::None => {}
    }

    if let Err(err) = atomic_write_verified(target, bytes, expected) {
        if had_existing && backup.exists() {
            if let Ok(bak_bytes) = fs::read(&backup) {
                let _ = atomic_write_bytes(target, &bak_bytes);
            }
            let _ = fs::remove_file(&backup);
        }
        return Err(NarrativeMediaDeltaPatchStoreError::RolledBack {
            stage: "readback_verify",
            reason: err.to_string(),
        });
    }

    if backup.exists() {
        let _ = fs::remove_file(&backup);
    }
    Ok(())
}

// ============================================================================
// 手写确定性 JSON 序列化器与严格解析器（零 serde_json 依赖）
// ============================================================================

struct JsonWriter<'a> {
    out: &'a mut String,
    indent: usize,
}

impl<'a> JsonWriter<'a> {
    fn new(out: &'a mut String) -> Self {
        Self { out, indent: 0 }
    }

    fn write_indent(&mut self) {
        for _ in 0..self.indent {
            self.out.push_str("  ");
        }
    }

    fn write_str_lit(&mut self, s: &str) {
        self.out.push('"');
        for ch in s.chars() {
            match ch {
                '"' => self.out.push_str("\\\""),
                '\\' => self.out.push_str("\\\\"),
                '\n' => self.out.push_str("\\n"),
                '\r' => self.out.push_str("\\r"),
                '\t' => self.out.push_str("\\t"),
                '\u{08}' => self.out.push_str("\\b"),
                '\u{0C}' => self.out.push_str("\\f"),
                c if (c as u32) < 0x20 => {
                    let _ = fmt::Write::write_fmt(self.out, format_args!("\\u{:04x}", c as u32));
                }
                c => self.out.push(c),
            }
        }
        self.out.push('"');
    }

    fn write_opt_str(&mut self, value: Option<&str>) {
        match value {
            Some(s) => self.write_str_lit(s),
            None => self.out.push_str("null"),
        }
    }

    fn write_key(&mut self, key: &str) {
        self.write_indent();
        self.write_str_lit(key);
        self.out.push_str(": ");
    }

    fn write_snapshot(&mut self, snap: &NarrativeMediaDeltaPatchSnapshot) {
        self.out.push_str("{\n");
        self.indent += 1;

        self.write_key("schema_version");
        let _ = fmt::Write::write_fmt(self.out, format_args!("{},\n", snap.schema_version));
        self.write_key("snapshot_seq");
        let _ = fmt::Write::write_fmt(self.out, format_args!("{},\n", snap.snapshot_seq));
        self.write_key("logical_patch_version");
        let _ = fmt::Write::write_fmt(self.out, format_args!("{},\n", snap.logical_patch_version));
        self.write_key("patch_id");
        self.write_str_lit(&snap.patch_id);
        self.out.push_str(",\n");
        self.write_key("base_default_locale");
        self.write_str_lit(&snap.base_default_locale);
        self.out.push_str(",\n");
        self.write_key("target_default_locale");
        self.write_str_lit(&snap.target_default_locale);
        self.out.push_str(",\n");
        self.write_key("base_manifest_blake3_hex");
        self.write_str_lit(&snap.base_manifest_blake3_hex);
        self.out.push_str(",\n");
        self.write_key("target_manifest_blake3_hex");
        self.write_str_lit(&snap.target_manifest_blake3_hex);
        self.out.push_str(",\n");

        self.write_key("voiceover_deltas");
        self.write_voiceover_deltas(&snap.voiceover_deltas);
        self.out.push_str(",\n");

        self.write_key("subtitle_deltas");
        self.write_subtitle_deltas(&snap.subtitle_deltas);
        self.out.push_str(",\n");

        self.write_key("asset_variant_deltas");
        self.write_asset_variant_deltas(&snap.asset_variant_deltas);
        self.out.push_str(",\n");

        self.write_key("locale_coverage");
        self.write_locale_coverage(&snap.locale_coverage);
        self.out.push_str(",\n");

        self.write_key("preflight_audit");
        self.write_preflight_audit(&snap.preflight_audit);
        self.out.push_str(",\n");

        self.write_key("tags");
        self.write_string_slice_iter(snap.tags.iter().map(String::as_str));
        self.out.push_str(",\n");

        self.write_key("metadata");
        self.write_string_map(&snap.metadata);
        self.out.push_str(",\n");

        self.write_key("payload_blake3_hex");
        self.write_str_lit(&snap.payload_blake3_hex);
        self.out.push_str(",\n");

        self.write_key("content_blake3_hex");
        self.write_str_lit(&snap.content_blake3_hex);
        self.out.push('\n');

        self.indent -= 1;
        self.write_indent();
        self.out.push('}');
    }

    fn write_voiceover_deltas(&mut self, items: &[NarrativeMediaVoiceoverTrackDelta]) {
        if items.is_empty() {
            self.out.push_str("[]");
            return;
        }
        self.out.push_str("[\n");
        self.indent += 1;
        for (idx, item) in items.iter().enumerate() {
            self.write_indent();
            self.out.push_str("{\n");
            self.indent += 1;
            self.write_key("line_id");
            self.write_str_lit(&item.line_id);
            self.out.push_str(",\n");
            self.write_key("locale");
            self.write_str_lit(&item.locale);
            self.out.push_str(",\n");
            self.write_key("op_kind");
            self.write_str_lit(item.op_kind.as_str());
            self.out.push_str(",\n");
            self.write_key("layer_tier");
            self.write_str_lit(item.layer_tier.as_str());
            self.out.push_str(",\n");
            self.write_key("previous_audio_path");
            self.write_opt_str(item.previous_audio_path.as_deref());
            self.out.push_str(",\n");
            self.write_key("next_audio_path");
            self.write_opt_str(item.next_audio_path.as_deref());
            self.out.push_str(",\n");
            self.write_key("previous_audio_blake3_hex");
            self.write_opt_str(item.previous_audio_blake3_hex.as_deref());
            self.out.push_str(",\n");
            self.write_key("next_audio_blake3_hex");
            self.write_opt_str(item.next_audio_blake3_hex.as_deref());
            self.out.push_str(",\n");
            self.write_key("previous_byte_len");
            let _ = fmt::Write::write_fmt(self.out, format_args!("{},\n", item.previous_byte_len));
            self.write_key("next_byte_len");
            let _ = fmt::Write::write_fmt(self.out, format_args!("{},\n", item.next_byte_len));
            self.write_key("previous_duration_ms");
            let _ =
                fmt::Write::write_fmt(self.out, format_args!("{},\n", item.previous_duration_ms));
            self.write_key("next_duration_ms");
            let _ = fmt::Write::write_fmt(self.out, format_args!("{},\n", item.next_duration_ms));
            self.write_key("previous_lip_sync_cues");
            let _ =
                fmt::Write::write_fmt(self.out, format_args!("{},\n", item.previous_lip_sync_cues));
            self.write_key("next_lip_sync_cues");
            let _ = fmt::Write::write_fmt(self.out, format_args!("{}\n", item.next_lip_sync_cues));
            self.indent -= 1;
            self.write_indent();
            self.out.push('}');
            if idx + 1 < items.len() {
                self.out.push(',');
            }
            self.out.push('\n');
        }
        self.indent -= 1;
        self.write_indent();
        self.out.push(']');
    }

    fn write_subtitle_deltas(&mut self, items: &[NarrativeMediaSubtitleTrackDelta]) {
        if items.is_empty() {
            self.out.push_str("[]");
            return;
        }
        self.out.push_str("[\n");
        self.indent += 1;
        for (idx, item) in items.iter().enumerate() {
            self.write_indent();
            self.out.push_str("{\n");
            self.indent += 1;
            self.write_key("line_id");
            self.write_str_lit(&item.line_id);
            self.out.push_str(",\n");
            self.write_key("locale");
            self.write_str_lit(&item.locale);
            self.out.push_str(",\n");
            self.write_key("op_kind");
            self.write_str_lit(item.op_kind.as_str());
            self.out.push_str(",\n");
            self.write_key("previous_subtitle_key");
            self.write_opt_str(item.previous_subtitle_key.as_deref());
            self.out.push_str(",\n");
            self.write_key("next_subtitle_key");
            self.write_opt_str(item.next_subtitle_key.as_deref());
            self.out.push_str(",\n");
            self.write_key("previous_text_blake3_hex");
            self.write_opt_str(item.previous_text_blake3_hex.as_deref());
            self.out.push_str(",\n");
            self.write_key("next_text_blake3_hex");
            self.write_opt_str(item.next_text_blake3_hex.as_deref());
            self.out.push_str(",\n");
            self.write_key("previous_cue_count");
            let _ = fmt::Write::write_fmt(self.out, format_args!("{},\n", item.previous_cue_count));
            self.write_key("next_cue_count");
            let _ = fmt::Write::write_fmt(self.out, format_args!("{},\n", item.next_cue_count));
            self.write_key("previous_duration_ms");
            let _ =
                fmt::Write::write_fmt(self.out, format_args!("{},\n", item.previous_duration_ms));
            self.write_key("next_duration_ms");
            let _ = fmt::Write::write_fmt(self.out, format_args!("{}\n", item.next_duration_ms));
            self.indent -= 1;
            self.write_indent();
            self.out.push('}');
            if idx + 1 < items.len() {
                self.out.push(',');
            }
            self.out.push('\n');
        }
        self.indent -= 1;
        self.write_indent();
        self.out.push(']');
    }

    fn write_asset_variant_deltas(&mut self, items: &[NarrativeMediaAssetVariantDelta]) {
        if items.is_empty() {
            self.out.push_str("[]");
            return;
        }
        self.out.push_str("[\n");
        self.indent += 1;
        for (idx, item) in items.iter().enumerate() {
            self.write_indent();
            self.out.push_str("{\n");
            self.indent += 1;
            self.write_key("variant_id");
            self.write_str_lit(&item.variant_id);
            self.out.push_str(",\n");
            self.write_key("locale");
            self.write_str_lit(&item.locale);
            self.out.push_str(",\n");
            self.write_key("variant_kind");
            self.write_str_lit(item.variant_kind.as_str());
            self.out.push_str(",\n");
            self.write_key("op_kind");
            self.write_str_lit(item.op_kind.as_str());
            self.out.push_str(",\n");
            self.write_key("layer_tier");
            self.write_str_lit(item.layer_tier.as_str());
            self.out.push_str(",\n");
            self.write_key("previous_asset_path");
            self.write_opt_str(item.previous_asset_path.as_deref());
            self.out.push_str(",\n");
            self.write_key("next_asset_path");
            self.write_opt_str(item.next_asset_path.as_deref());
            self.out.push_str(",\n");
            self.write_key("previous_asset_blake3_hex");
            self.write_opt_str(item.previous_asset_blake3_hex.as_deref());
            self.out.push_str(",\n");
            self.write_key("next_asset_blake3_hex");
            self.write_opt_str(item.next_asset_blake3_hex.as_deref());
            self.out.push_str(",\n");
            self.write_key("previous_byte_len");
            let _ = fmt::Write::write_fmt(self.out, format_args!("{},\n", item.previous_byte_len));
            self.write_key("next_byte_len");
            let _ = fmt::Write::write_fmt(self.out, format_args!("{}\n", item.next_byte_len));
            self.indent -= 1;
            self.write_indent();
            self.out.push('}');
            if idx + 1 < items.len() {
                self.out.push(',');
            }
            self.out.push('\n');
        }
        self.indent -= 1;
        self.write_indent();
        self.out.push(']');
    }

    fn write_locale_coverage(&mut self, map: &BTreeMap<String, NarrativeMediaLocaleCoverageDelta>) {
        if map.is_empty() {
            self.out.push_str("{}");
            return;
        }
        self.out.push_str("{\n");
        self.indent += 1;
        let len = map.len();
        for (idx, (key, cov)) in map.iter().enumerate() {
            self.write_key(key);
            self.out.push_str("{\n");
            self.indent += 1;
            self.write_key("locale");
            self.write_str_lit(&cov.locale);
            self.out.push_str(",\n");
            self.write_key("total_lines");
            let _ = fmt::Write::write_fmt(self.out, format_args!("{},\n", cov.total_lines));
            self.write_key("voiceover_covered_lines");
            let _ =
                fmt::Write::write_fmt(self.out, format_args!("{},\n", cov.voiceover_covered_lines));
            self.write_key("subtitle_covered_lines");
            let _ =
                fmt::Write::write_fmt(self.out, format_args!("{},\n", cov.subtitle_covered_lines));
            self.write_key("variant_covered_entries");
            let _ =
                fmt::Write::write_fmt(self.out, format_args!("{},\n", cov.variant_covered_entries));
            self.write_key("voiceover_coverage_bps");
            let _ =
                fmt::Write::write_fmt(self.out, format_args!("{},\n", cov.voiceover_coverage_bps));
            self.write_key("subtitle_coverage_bps");
            let _ =
                fmt::Write::write_fmt(self.out, format_args!("{},\n", cov.subtitle_coverage_bps));
            self.write_key("net_added_bytes");
            let _ = fmt::Write::write_fmt(self.out, format_args!("{},\n", cov.net_added_bytes));
            self.write_key("net_removed_bytes");
            let _ = fmt::Write::write_fmt(self.out, format_args!("{},\n", cov.net_removed_bytes));
            self.write_key("content_blake3_hex");
            self.write_str_lit(&cov.content_blake3_hex);
            self.out.push('\n');
            self.indent -= 1;
            self.write_indent();
            self.out.push('}');
            if idx + 1 < len {
                self.out.push(',');
            }
            self.out.push('\n');
        }
        self.indent -= 1;
        self.write_indent();
        self.out.push('}');
    }

    fn write_preflight_audit(&mut self, audit: &NarrativeMediaDeltaPreflightAudit) {
        self.out.push_str("{\n");
        self.indent += 1;
        self.write_key("auditor");
        self.write_str_lit(&audit.auditor);
        self.out.push_str(",\n");
        self.write_key("audit_logical_tick");
        let _ = fmt::Write::write_fmt(self.out, format_args!("{},\n", audit.audit_logical_tick));
        self.write_key("audit_status");
        self.write_str_lit(audit.audit_status.as_str());
        self.out.push_str(",\n");
        self.write_key("voiceover_delta_count");
        let _ = fmt::Write::write_fmt(self.out, format_args!("{},\n", audit.voiceover_delta_count));
        self.write_key("subtitle_delta_count");
        let _ = fmt::Write::write_fmt(self.out, format_args!("{},\n", audit.subtitle_delta_count));
        self.write_key("asset_variant_delta_count");
        let _ = fmt::Write::write_fmt(
            self.out,
            format_args!("{},\n", audit.asset_variant_delta_count),
        );
        self.write_key("affected_locale_count");
        let _ = fmt::Write::write_fmt(self.out, format_args!("{},\n", audit.affected_locale_count));
        self.write_key("blocking_issue_count");
        let _ = fmt::Write::write_fmt(self.out, format_args!("{},\n", audit.blocking_issue_count));
        self.write_key("warning_count");
        let _ = fmt::Write::write_fmt(self.out, format_args!("{},\n", audit.warning_count));

        self.write_key("blocking_issues");
        if audit.blocking_issues.is_empty() {
            self.out.push_str("[]");
        } else {
            self.out.push_str("[\n");
            self.indent += 1;
            for (idx, item) in audit.blocking_issues.iter().enumerate() {
                self.write_indent();
                self.out.push_str("{\n");
                self.indent += 1;
                self.write_key("code");
                self.write_str_lit(&item.code);
                self.out.push_str(",\n");
                self.write_key("locale");
                self.write_opt_str(item.locale.as_deref());
                self.out.push_str(",\n");
                self.write_key("target_id");
                self.write_str_lit(&item.target_id);
                self.out.push_str(",\n");
                self.write_key("detail");
                self.write_str_lit(&item.detail);
                self.out.push('\n');
                self.indent -= 1;
                self.write_indent();
                self.out.push('}');
                if idx + 1 < audit.blocking_issues.len() {
                    self.out.push(',');
                }
                self.out.push('\n');
            }
            self.indent -= 1;
            self.write_indent();
            self.out.push(']');
        }
        self.out.push_str(",\n");

        self.write_key("warnings");
        self.write_string_slice_iter(audit.warnings.iter().map(String::as_str));
        self.out.push('\n');

        self.indent -= 1;
        self.write_indent();
        self.out.push('}');
    }

    fn write_string_slice_iter<'b>(&mut self, iter: impl Iterator<Item = &'b str>) {
        let items: Vec<&str> = iter.collect();
        if items.is_empty() {
            self.out.push_str("[]");
            return;
        }
        self.out.push_str("[\n");
        self.indent += 1;
        for (idx, s) in items.iter().enumerate() {
            self.write_indent();
            self.write_str_lit(s);
            if idx + 1 < items.len() {
                self.out.push(',');
            }
            self.out.push('\n');
        }
        self.indent -= 1;
        self.write_indent();
        self.out.push(']');
    }

    fn write_string_map(&mut self, map: &BTreeMap<String, String>) {
        if map.is_empty() {
            self.out.push_str("{}");
            return;
        }
        self.out.push_str("{\n");
        self.indent += 1;
        let len = map.len();
        for (idx, (k, v)) in map.iter().enumerate() {
            self.write_key(k);
            self.write_str_lit(v);
            if idx + 1 < len {
                self.out.push(',');
            }
            self.out.push('\n');
        }
        self.indent -= 1;
        self.write_indent();
        self.out.push('}');
    }
}

#[derive(Debug)]
enum JsonVal {
    Null,
    Bool,
    Int(i128),
    Str(String),
    Array(Vec<JsonVal>),
    Object(BTreeMap<String, JsonVal>),
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonVal, NarrativeMediaDeltaPatchStoreError> {
        if depth > DEFAULT_MAX_NESTING_DEPTH {
            return Err(NarrativeMediaDeltaPatchStoreError::JsonCodec {
                message: format!("JSON nesting depth exceeds {DEFAULT_MAX_NESTING_DEPTH}"),
            });
        }
        self.skip_ws();
        let b = self
            .peek()
            .ok_or_else(|| NarrativeMediaDeltaPatchStoreError::JsonCodec {
                message: String::from("unexpected EOF while parsing JSON value"),
            })?;
        match b {
            b'{' => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b'"' => self.parse_string().map(JsonVal::Str),
            b't' => self.parse_literal(b"true", JsonVal::Bool),
            b'f' => self.parse_literal(b"false", JsonVal::Bool),
            b'n' => self.parse_literal(b"null", JsonVal::Null),
            b'-' | b'0'..=b'9' => self.parse_integer(),
            other => Err(NarrativeMediaDeltaPatchStoreError::JsonCodec {
                message: format!("unexpected byte 0x{other:02x} at offset {}", self.pos),
            }),
        }
    }

    fn parse_literal(
        &mut self,
        lit: &[u8],
        val: JsonVal,
    ) -> Result<JsonVal, NarrativeMediaDeltaPatchStoreError> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(NarrativeMediaDeltaPatchStoreError::JsonCodec {
                message: format!("invalid JSON literal at offset {}", self.pos),
            })
        }
    }

    fn parse_integer(&mut self) -> Result<JsonVal, NarrativeMediaDeltaPatchStoreError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let digits_start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == digits_start {
            return Err(NarrativeMediaDeltaPatchStoreError::JsonCodec {
                message: format!("expected digits at offset {start}"),
            });
        }
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err(NarrativeMediaDeltaPatchStoreError::JsonCodec {
                message: format!("floating-point JSON numbers are forbidden at offset {start}"),
            });
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|err| {
            NarrativeMediaDeltaPatchStoreError::JsonCodec {
                message: err.to_string(),
            }
        })?;
        let num =
            s.parse::<i128>()
                .map_err(|err| NarrativeMediaDeltaPatchStoreError::JsonCodec {
                    message: format!("invalid integer '{s}': {err}"),
                })?;
        Ok(JsonVal::Int(num))
    }

    fn parse_string(&mut self) -> Result<String, NarrativeMediaDeltaPatchStoreError> {
        if self.peek() != Some(b'"') {
            return Err(NarrativeMediaDeltaPatchStoreError::JsonCodec {
                message: format!("expected '\"' at offset {}", self.pos),
            });
        }
        self.pos += 1;
        let mut out = String::new();
        while !self.is_eof() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            if b == b'"' {
                return Ok(out);
            }
            if b == b'\\' {
                if self.is_eof() {
                    return Err(NarrativeMediaDeltaPatchStoreError::JsonCodec {
                        message: String::from("unterminated escape sequence"),
                    });
                }
                let esc = self.bytes[self.pos];
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{08}'),
                    b'f' => out.push('\u{0C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        if self.pos + 4 > self.bytes.len() {
                            return Err(NarrativeMediaDeltaPatchStoreError::JsonCodec {
                                message: String::from("truncated \\uXXXX escape"),
                            });
                        }
                        let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
                            .map_err(|err| NarrativeMediaDeltaPatchStoreError::JsonCodec {
                                message: err.to_string(),
                            })?;
                        self.pos += 4;
                        let code = u32::from_str_radix(hex, 16).map_err(|err| {
                            NarrativeMediaDeltaPatchStoreError::JsonCodec {
                                message: format!("invalid unicode escape \\u{hex}: {err}"),
                            }
                        })?;
                        let ch = char::from_u32(code).ok_or_else(|| {
                            NarrativeMediaDeltaPatchStoreError::JsonCodec {
                                message: format!("invalid unicode scalar 0x{code:04x}"),
                            }
                        })?;
                        out.push(ch);
                    }
                    other => {
                        return Err(NarrativeMediaDeltaPatchStoreError::JsonCodec {
                            message: format!("unsupported escape \\{}", other as char),
                        });
                    }
                }
            } else if b < 0x20 {
                return Err(NarrativeMediaDeltaPatchStoreError::JsonCodec {
                    message: format!("unescaped control byte 0x{b:02x} in string"),
                });
            } else {
                let start = self.pos - 1;
                while self.pos < self.bytes.len() {
                    let next = self.bytes[self.pos];
                    if next == b'"' || next == b'\\' || next < 0x20 {
                        break;
                    }
                    self.pos += 1;
                }
                let slice = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|err| {
                    NarrativeMediaDeltaPatchStoreError::JsonCodec {
                        message: err.to_string(),
                    }
                })?;
                out.push_str(slice);
            }
        }
        Err(NarrativeMediaDeltaPatchStoreError::JsonCodec {
            message: String::from("unterminated JSON string"),
        })
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonVal, NarrativeMediaDeltaPatchStoreError> {
        self.pos += 1; // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonVal::Array(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonVal::Array(items));
                }
                _ => {
                    return Err(NarrativeMediaDeltaPatchStoreError::JsonCodec {
                        message: format!("expected ',' or ']' at offset {}", self.pos),
                    });
                }
            }
        }
    }

    fn parse_object(
        &mut self,
        depth: usize,
    ) -> Result<JsonVal, NarrativeMediaDeltaPatchStoreError> {
        self.pos += 1; // '{'
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonVal::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(NarrativeMediaDeltaPatchStoreError::JsonCodec {
                    message: format!("expected ':' after key '{key}' at offset {}", self.pos),
                });
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            if map.insert(key.clone(), val).is_some() {
                return Err(NarrativeMediaDeltaPatchStoreError::JsonCodec {
                    message: format!("duplicate JSON object key '{key}'"),
                });
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonVal::Object(map));
                }
                _ => {
                    return Err(NarrativeMediaDeltaPatchStoreError::JsonCodec {
                        message: format!("expected ',' or '}}' at offset {}", self.pos),
                    });
                }
            }
        }
    }
}

fn json_err(msg: impl Into<String>) -> NarrativeMediaDeltaPatchStoreError {
    NarrativeMediaDeltaPatchStoreError::JsonCodec {
        message: msg.into(),
    }
}

fn as_obj<'a>(
    v: &'a JsonVal,
    ctx: &str,
) -> Result<&'a BTreeMap<String, JsonVal>, NarrativeMediaDeltaPatchStoreError> {
    match v {
        JsonVal::Object(m) => Ok(m),
        _ => Err(json_err(format!("{ctx}: expected JSON object"))),
    }
}

fn ensure_only_keys(
    map: &BTreeMap<String, JsonVal>,
    allowed: &[&str],
    ctx: &str,
) -> Result<(), NarrativeMediaDeltaPatchStoreError> {
    for k in map.keys() {
        if !allowed.contains(&k.as_str()) {
            return Err(json_err(format!("{ctx}: unknown field '{k}'")));
        }
    }
    Ok(())
}

fn req_field<'a>(
    map: &'a BTreeMap<String, JsonVal>,
    key: &str,
    ctx: &str,
) -> Result<&'a JsonVal, NarrativeMediaDeltaPatchStoreError> {
    map.get(key)
        .ok_or_else(|| json_err(format!("{ctx}: missing required field '{key}'")))
}

fn req_str(
    map: &BTreeMap<String, JsonVal>,
    key: &str,
    ctx: &str,
) -> Result<String, NarrativeMediaDeltaPatchStoreError> {
    match req_field(map, key, ctx)? {
        JsonVal::Str(s) => Ok(s.clone()),
        _ => Err(json_err(format!("{ctx}.{key}: expected string"))),
    }
}

fn req_opt_str(
    map: &BTreeMap<String, JsonVal>,
    key: &str,
    ctx: &str,
) -> Result<Option<String>, NarrativeMediaDeltaPatchStoreError> {
    match req_field(map, key, ctx)? {
        JsonVal::Null => Ok(None),
        JsonVal::Str(s) => Ok(Some(s.clone())),
        _ => Err(json_err(format!("{ctx}.{key}: expected string or null"))),
    }
}

fn req_u32(
    map: &BTreeMap<String, JsonVal>,
    key: &str,
    ctx: &str,
) -> Result<u32, NarrativeMediaDeltaPatchStoreError> {
    match req_field(map, key, ctx)? {
        JsonVal::Int(n) => u32::try_from(*n)
            .map_err(|_| json_err(format!("{ctx}.{key}: integer out of u32 range"))),
        _ => Err(json_err(format!("{ctx}.{key}: expected integer"))),
    }
}

fn req_u64(
    map: &BTreeMap<String, JsonVal>,
    key: &str,
    ctx: &str,
) -> Result<u64, NarrativeMediaDeltaPatchStoreError> {
    match req_field(map, key, ctx)? {
        JsonVal::Int(n) => u64::try_from(*n)
            .map_err(|_| json_err(format!("{ctx}.{key}: integer out of u64 range"))),
        _ => Err(json_err(format!("{ctx}.{key}: expected integer"))),
    }
}

fn req_array<'a>(
    map: &'a BTreeMap<String, JsonVal>,
    key: &str,
    ctx: &str,
) -> Result<&'a [JsonVal], NarrativeMediaDeltaPatchStoreError> {
    match req_field(map, key, ctx)? {
        JsonVal::Array(a) => Ok(a),
        _ => Err(json_err(format!("{ctx}.{key}: expected array"))),
    }
}

fn decode_snapshot_from_json(
    root: &JsonVal,
) -> Result<NarrativeMediaDeltaPatchSnapshot, NarrativeMediaDeltaPatchStoreError> {
    let map = as_obj(root, "snapshot")?;
    ensure_only_keys(
        map,
        &[
            "schema_version",
            "snapshot_seq",
            "logical_patch_version",
            "patch_id",
            "base_default_locale",
            "target_default_locale",
            "base_manifest_blake3_hex",
            "target_manifest_blake3_hex",
            "voiceover_deltas",
            "subtitle_deltas",
            "asset_variant_deltas",
            "locale_coverage",
            "preflight_audit",
            "tags",
            "metadata",
            "payload_blake3_hex",
            "content_blake3_hex",
        ],
        "snapshot",
    )?;

    let mut voiceover_deltas = Vec::new();
    for item in req_array(map, "voiceover_deltas", "snapshot")? {
        let m = as_obj(item, "voiceover_delta")?;
        ensure_only_keys(
            m,
            &[
                "line_id",
                "locale",
                "op_kind",
                "layer_tier",
                "previous_audio_path",
                "next_audio_path",
                "previous_audio_blake3_hex",
                "next_audio_blake3_hex",
                "previous_byte_len",
                "next_byte_len",
                "previous_duration_ms",
                "next_duration_ms",
                "previous_lip_sync_cues",
                "next_lip_sync_cues",
            ],
            "voiceover_delta",
        )?;
        voiceover_deltas.push(NarrativeMediaVoiceoverTrackDelta {
            line_id: req_str(m, "line_id", "voiceover_delta")?,
            locale: req_str(m, "locale", "voiceover_delta")?,
            op_kind: NarrativeMediaDeltaOpKind::from_str_strict(&req_str(
                m,
                "op_kind",
                "voiceover_delta",
            )?)
            .map_err(json_err)?,
            layer_tier: NarrativeMediaDeltaLayerTier::from_str_strict(&req_str(
                m,
                "layer_tier",
                "voiceover_delta",
            )?)
            .map_err(json_err)?,
            previous_audio_path: req_opt_str(m, "previous_audio_path", "voiceover_delta")?,
            next_audio_path: req_opt_str(m, "next_audio_path", "voiceover_delta")?,
            previous_audio_blake3_hex: req_opt_str(
                m,
                "previous_audio_blake3_hex",
                "voiceover_delta",
            )?,
            next_audio_blake3_hex: req_opt_str(m, "next_audio_blake3_hex", "voiceover_delta")?,
            previous_byte_len: req_u64(m, "previous_byte_len", "voiceover_delta")?,
            next_byte_len: req_u64(m, "next_byte_len", "voiceover_delta")?,
            previous_duration_ms: req_u64(m, "previous_duration_ms", "voiceover_delta")?,
            next_duration_ms: req_u64(m, "next_duration_ms", "voiceover_delta")?,
            previous_lip_sync_cues: req_u32(m, "previous_lip_sync_cues", "voiceover_delta")?,
            next_lip_sync_cues: req_u32(m, "next_lip_sync_cues", "voiceover_delta")?,
        });
    }

    let mut subtitle_deltas = Vec::new();
    for item in req_array(map, "subtitle_deltas", "snapshot")? {
        let m = as_obj(item, "subtitle_delta")?;
        ensure_only_keys(
            m,
            &[
                "line_id",
                "locale",
                "op_kind",
                "previous_subtitle_key",
                "next_subtitle_key",
                "previous_text_blake3_hex",
                "next_text_blake3_hex",
                "previous_cue_count",
                "next_cue_count",
                "previous_duration_ms",
                "next_duration_ms",
            ],
            "subtitle_delta",
        )?;
        subtitle_deltas.push(NarrativeMediaSubtitleTrackDelta {
            line_id: req_str(m, "line_id", "subtitle_delta")?,
            locale: req_str(m, "locale", "subtitle_delta")?,
            op_kind: NarrativeMediaDeltaOpKind::from_str_strict(&req_str(
                m,
                "op_kind",
                "subtitle_delta",
            )?)
            .map_err(json_err)?,
            previous_subtitle_key: req_opt_str(m, "previous_subtitle_key", "subtitle_delta")?,
            next_subtitle_key: req_opt_str(m, "next_subtitle_key", "subtitle_delta")?,
            previous_text_blake3_hex: req_opt_str(m, "previous_text_blake3_hex", "subtitle_delta")?,
            next_text_blake3_hex: req_opt_str(m, "next_text_blake3_hex", "subtitle_delta")?,
            previous_cue_count: req_u32(m, "previous_cue_count", "subtitle_delta")?,
            next_cue_count: req_u32(m, "next_cue_count", "subtitle_delta")?,
            previous_duration_ms: req_u64(m, "previous_duration_ms", "subtitle_delta")?,
            next_duration_ms: req_u64(m, "next_duration_ms", "subtitle_delta")?,
        });
    }

    let mut asset_variant_deltas = Vec::new();
    for item in req_array(map, "asset_variant_deltas", "snapshot")? {
        let m = as_obj(item, "asset_variant_delta")?;
        ensure_only_keys(
            m,
            &[
                "variant_id",
                "locale",
                "variant_kind",
                "op_kind",
                "layer_tier",
                "previous_asset_path",
                "next_asset_path",
                "previous_asset_blake3_hex",
                "next_asset_blake3_hex",
                "previous_byte_len",
                "next_byte_len",
            ],
            "asset_variant_delta",
        )?;
        asset_variant_deltas.push(NarrativeMediaAssetVariantDelta {
            variant_id: req_str(m, "variant_id", "asset_variant_delta")?,
            locale: req_str(m, "locale", "asset_variant_delta")?,
            variant_kind: NarrativeMediaDeltaAssetVariantKind::from_str_strict(&req_str(
                m,
                "variant_kind",
                "asset_variant_delta",
            )?)
            .map_err(json_err)?,
            op_kind: NarrativeMediaDeltaOpKind::from_str_strict(&req_str(
                m,
                "op_kind",
                "asset_variant_delta",
            )?)
            .map_err(json_err)?,
            layer_tier: NarrativeMediaDeltaLayerTier::from_str_strict(&req_str(
                m,
                "layer_tier",
                "asset_variant_delta",
            )?)
            .map_err(json_err)?,
            previous_asset_path: req_opt_str(m, "previous_asset_path", "asset_variant_delta")?,
            next_asset_path: req_opt_str(m, "next_asset_path", "asset_variant_delta")?,
            previous_asset_blake3_hex: req_opt_str(
                m,
                "previous_asset_blake3_hex",
                "asset_variant_delta",
            )?,
            next_asset_blake3_hex: req_opt_str(m, "next_asset_blake3_hex", "asset_variant_delta")?,
            previous_byte_len: req_u64(m, "previous_byte_len", "asset_variant_delta")?,
            next_byte_len: req_u64(m, "next_byte_len", "asset_variant_delta")?,
        });
    }

    let cov_obj = as_obj(
        req_field(map, "locale_coverage", "snapshot")?,
        "locale_coverage",
    )?;
    let mut locale_coverage = BTreeMap::new();
    for (k, v) in cov_obj {
        let m = as_obj(v, "locale_coverage_entry")?;
        ensure_only_keys(
            m,
            &[
                "locale",
                "total_lines",
                "voiceover_covered_lines",
                "subtitle_covered_lines",
                "variant_covered_entries",
                "voiceover_coverage_bps",
                "subtitle_coverage_bps",
                "net_added_bytes",
                "net_removed_bytes",
                "content_blake3_hex",
            ],
            "locale_coverage_entry",
        )?;
        locale_coverage.insert(
            k.clone(),
            NarrativeMediaLocaleCoverageDelta {
                locale: req_str(m, "locale", "locale_coverage_entry")?,
                total_lines: req_u32(m, "total_lines", "locale_coverage_entry")?,
                voiceover_covered_lines: req_u32(
                    m,
                    "voiceover_covered_lines",
                    "locale_coverage_entry",
                )?,
                subtitle_covered_lines: req_u32(
                    m,
                    "subtitle_covered_lines",
                    "locale_coverage_entry",
                )?,
                variant_covered_entries: req_u32(
                    m,
                    "variant_covered_entries",
                    "locale_coverage_entry",
                )?,
                voiceover_coverage_bps: req_u32(
                    m,
                    "voiceover_coverage_bps",
                    "locale_coverage_entry",
                )?,
                subtitle_coverage_bps: req_u32(
                    m,
                    "subtitle_coverage_bps",
                    "locale_coverage_entry",
                )?,
                net_added_bytes: req_u64(m, "net_added_bytes", "locale_coverage_entry")?,
                net_removed_bytes: req_u64(m, "net_removed_bytes", "locale_coverage_entry")?,
                content_blake3_hex: req_str(m, "content_blake3_hex", "locale_coverage_entry")?,
            },
        );
    }

    let audit_obj = as_obj(
        req_field(map, "preflight_audit", "snapshot")?,
        "preflight_audit",
    )?;
    ensure_only_keys(
        audit_obj,
        &[
            "auditor",
            "audit_logical_tick",
            "audit_status",
            "voiceover_delta_count",
            "subtitle_delta_count",
            "asset_variant_delta_count",
            "affected_locale_count",
            "blocking_issue_count",
            "warning_count",
            "blocking_issues",
            "warnings",
        ],
        "preflight_audit",
    )?;
    let mut blocking_issues = Vec::new();
    for item in req_array(audit_obj, "blocking_issues", "preflight_audit")? {
        let m = as_obj(item, "blocking_issue")?;
        ensure_only_keys(
            m,
            &["code", "locale", "target_id", "detail"],
            "blocking_issue",
        )?;
        blocking_issues.push(NarrativeMediaDeltaAuditFinding {
            code: req_str(m, "code", "blocking_issue")?,
            locale: req_opt_str(m, "locale", "blocking_issue")?,
            target_id: req_str(m, "target_id", "blocking_issue")?,
            detail: req_str(m, "detail", "blocking_issue")?,
        });
    }
    let mut warnings = Vec::new();
    for item in req_array(audit_obj, "warnings", "preflight_audit")? {
        match item {
            JsonVal::Str(s) => warnings.push(s.clone()),
            _ => return Err(json_err("preflight_audit.warnings: expected string")),
        }
    }
    let preflight_audit = NarrativeMediaDeltaPreflightAudit {
        auditor: req_str(audit_obj, "auditor", "preflight_audit")?,
        audit_logical_tick: req_u64(audit_obj, "audit_logical_tick", "preflight_audit")?,
        audit_status: NarrativeMediaDeltaAuditStatus::from_str_strict(&req_str(
            audit_obj,
            "audit_status",
            "preflight_audit",
        )?)
        .map_err(json_err)?,
        voiceover_delta_count: req_u32(audit_obj, "voiceover_delta_count", "preflight_audit")?,
        subtitle_delta_count: req_u32(audit_obj, "subtitle_delta_count", "preflight_audit")?,
        asset_variant_delta_count: req_u32(
            audit_obj,
            "asset_variant_delta_count",
            "preflight_audit",
        )?,
        affected_locale_count: req_u32(audit_obj, "affected_locale_count", "preflight_audit")?,
        blocking_issue_count: req_u32(audit_obj, "blocking_issue_count", "preflight_audit")?,
        warning_count: req_u32(audit_obj, "warning_count", "preflight_audit")?,
        blocking_issues,
        warnings,
    };

    let mut tags = BTreeSet::new();
    for item in req_array(map, "tags", "snapshot")? {
        match item {
            JsonVal::Str(s) => {
                tags.insert(s.clone());
            }
            _ => return Err(json_err("snapshot.tags: expected string")),
        }
    }

    let meta_obj = as_obj(req_field(map, "metadata", "snapshot")?, "metadata")?;
    let mut metadata = BTreeMap::new();
    for (k, v) in meta_obj {
        match v {
            JsonVal::Str(s) => {
                metadata.insert(k.clone(), s.clone());
            }
            _ => return Err(json_err(format!("snapshot.metadata.{k}: expected string"))),
        }
    }

    Ok(NarrativeMediaDeltaPatchSnapshot {
        schema_version: req_u32(map, "schema_version", "snapshot")?,
        snapshot_seq: req_u64(map, "snapshot_seq", "snapshot")?,
        logical_patch_version: req_u64(map, "logical_patch_version", "snapshot")?,
        patch_id: req_str(map, "patch_id", "snapshot")?,
        base_default_locale: req_str(map, "base_default_locale", "snapshot")?,
        target_default_locale: req_str(map, "target_default_locale", "snapshot")?,
        base_manifest_blake3_hex: req_str(map, "base_manifest_blake3_hex", "snapshot")?,
        target_manifest_blake3_hex: req_str(map, "target_manifest_blake3_hex", "snapshot")?,
        voiceover_deltas,
        subtitle_deltas,
        asset_variant_deltas,
        locale_coverage,
        preflight_audit,
        tags,
        metadata,
        payload_blake3_hex: req_str(map, "payload_blake3_hex", "snapshot")?,
        content_blake3_hex: req_str(map, "content_blake3_hex", "snapshot")?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_for(seed: &[u8]) -> String {
        encode_hex(blake3::hash(seed).as_bytes())
    }

    fn make_sample_snapshot(seq: u64) -> NarrativeMediaDeltaPatchSnapshot {
        let vo = vec![NarrativeMediaVoiceoverTrackDelta {
            line_id: String::from("ch01.intro.001"),
            locale: String::from("zh-CN"),
            op_kind: NarrativeMediaDeltaOpKind::Modify,
            layer_tier: NarrativeMediaDeltaLayerTier::Patch,
            previous_audio_path: Some(String::from("audio/vo/zh-CN/ch01_001_v1.ogg")),
            next_audio_path: Some(String::from("audio/vo/zh-CN/ch01_001_v2.ogg")),
            previous_audio_blake3_hex: Some(hex_for(b"vo-prev")),
            next_audio_blake3_hex: Some(hex_for(format!("vo-next-{seq}").as_bytes())),
            previous_byte_len: 12_000,
            next_byte_len: 14_500 + seq,
            previous_duration_ms: 2_800,
            next_duration_ms: 3_100,
            previous_lip_sync_cues: 14,
            next_lip_sync_cues: 18,
        }];
        let sub = vec![NarrativeMediaSubtitleTrackDelta {
            line_id: String::from("ch01.intro.001"),
            locale: String::from("zh-CN"),
            op_kind: NarrativeMediaDeltaOpKind::Modify,
            previous_subtitle_key: Some(String::from("sub.ch01.001.v1")),
            next_subtitle_key: Some(String::from("sub.ch01.001.v2")),
            previous_text_blake3_hex: Some(hex_for(b"sub-prev")),
            next_text_blake3_hex: Some(hex_for(format!("sub-next-{seq}").as_bytes())),
            previous_cue_count: 2,
            next_cue_count: 3,
            previous_duration_ms: 2_800,
            next_duration_ms: 3_100,
        }];
        let var = vec![NarrativeMediaAssetVariantDelta {
            variant_id: String::from("portrait.hero.determined"),
            locale: String::from("zh-CN"),
            variant_kind: NarrativeMediaDeltaAssetVariantKind::Portrait,
            op_kind: NarrativeMediaDeltaOpKind::Add,
            layer_tier: NarrativeMediaDeltaLayerTier::Patch,
            previous_asset_path: None,
            next_asset_path: Some(String::from("media/portraits/zh-CN/hero_determined.png")),
            previous_asset_blake3_hex: None,
            next_asset_blake3_hex: Some(hex_for(format!("portrait-{seq}").as_bytes())),
            previous_byte_len: 0,
            next_byte_len: 88_000 + seq,
        }];

        let mut cov = BTreeMap::new();
        let zh_cov = NarrativeMediaLocaleCoverageDelta::new(
            "zh-CN",
            100,
            95,
            100,
            12,
            90_500 + seq,
            12_000,
            hex_for(format!("cov-{seq}").as_bytes()),
        )
        .expect("valid locale coverage");
        cov.insert(zh_cov.locale.clone(), zh_cov);

        let audit = NarrativeMediaDeltaPreflightAudit::from_deltas(
            "narrative-media-auditor",
            seq * 100,
            &vo,
            &sub,
            &var,
            &cov,
            Vec::new(),
            Vec::new(),
            NarrativeMediaDeltaAuditStatus::Passed,
        )
        .expect("valid preflight audit");

        let mut tags = BTreeSet::new();
        tags.insert(String::from("chapter-1"));
        let mut metadata = BTreeMap::new();
        metadata.insert(String::from("release"), format!("1.0.{seq}"));

        NarrativeMediaDeltaPatchSnapshot::with_metadata(
            seq,
            seq + 10,
            format!("nmdp-ch01-r{seq}"),
            "zh-CN",
            "zh-CN",
            hex_for(b"base-manifest"),
            hex_for(format!("target-manifest-{seq}").as_bytes()),
            vo,
            sub,
            var,
            cov,
            audit,
            tags,
            metadata,
        )
        .expect("valid snapshot")
    }

    #[test]
    fn unit_validators_and_coverage_bps() {
        assert_eq!(compute_narrative_media_coverage_bps(0, 0), 10_000);
        assert_eq!(compute_narrative_media_coverage_bps(50, 100), 5_000);
        assert_eq!(compute_narrative_media_coverage_bps(120, 100), 10_000);

        assert!(validate_narrative_media_delta_patch_id("nmdp-ch01_v1.2").is_ok());
        assert!(validate_narrative_media_delta_patch_id("A").is_err());
        assert!(validate_narrative_media_delta_patch_id("BadUpper").is_err());

        assert!(validate_narrative_media_delta_virtual_path("audio/vo/zh-CN/line01.ogg").is_ok());
        assert!(validate_narrative_media_delta_virtual_path("../escape.ogg").is_err());
        assert!(validate_narrative_media_delta_virtual_path("engine/internal/vo.ogg").is_err());
        assert!(validate_narrative_media_delta_virtual_path("audio\\win\\vo.ogg").is_err());
    }

    #[test]
    fn unit_dual_layer_digest_and_json_ron_roundtrip() {
        let snap = make_sample_snapshot(1);
        assert!(snap.validate().is_ok());

        let ron = snap.to_canonical_ron().expect("ron encode");
        assert!(ron.ends_with('\n'));
        assert!(!ron.contains('\r'));
        assert_eq!(
            parse_narrative_media_delta_patch_snapshot_ron_str(&ron).expect("ron decode"),
            snap
        );

        let json = snap.to_canonical_json().expect("json encode");
        assert!(json.ends_with('\n'));
        assert!(!json.contains('\r'));
        assert_eq!(
            parse_narrative_media_delta_patch_snapshot_json_str(&json).expect("json decode"),
            snap
        );

        let mut tampered = snap.clone();
        tampered.tags.insert(String::from("tampered"));
        assert!(matches!(
            tampered.validate(),
            Err(NarrativeMediaDeltaPatchStoreError::IntegrityMismatch {
                layer: "envelope",
                ..
            })
        ));
    }

    #[test]
    fn unit_json_rejects_floats_and_duplicate_keys() {
        let snap = make_sample_snapshot(2);
        let json = snap.to_canonical_json().expect("json");
        let with_float = json.replacen("\"schema_version\": 1,", "\"schema_version\": 1.0,", 1);
        assert!(matches!(
            parse_narrative_media_delta_patch_snapshot_json_str(&with_float),
            Err(NarrativeMediaDeltaPatchStoreError::JsonCodec { .. })
        ));
        let with_dup = json.replacen(
            "\"schema_version\": 1,",
            "\"schema_version\": 1, \"schema_version\": 1,",
            1,
        );
        assert!(matches!(
            parse_narrative_media_delta_patch_snapshot_json_str(&with_dup),
            Err(NarrativeMediaDeltaPatchStoreError::JsonCodec { .. })
        ));
    }
}

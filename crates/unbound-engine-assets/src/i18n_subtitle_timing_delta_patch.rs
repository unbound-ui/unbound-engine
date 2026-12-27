//! 本地化字幕与口型时序增量补丁与安全合并校验引擎。
//!
//! 本模块提供零新增外部依赖、全量确定性（`BTreeMap`/`BTreeSet`、毫秒整数时间戳、
//! 千分比/基点整数、零浮点、零墙钟/随机、生产路径零 `unwrap`/`expect`）的本地化字幕与口型时序补丁引擎：
//! - 复用 `narrative_media_bundle` 中的 `SubtitleCue`、`LipSyncCue`、`LipSyncViseme`、
//!   `MAX_LIP_SYNC_WEIGHT_PERMILLE` 等核心语义约定，并支持从 `NarrativeMediaBundleManifest` 桥接构建快照
//! - 双层域分离 BLAKE3 摘要（内层 `payload_digest_blake3` + 外层 `patch_digest_blake3`）及
//!   快照/验证/诊断/回滚计划/并发冲突报告摘要
//! - 增量规划、单步可逆回滚计划与并发补丁冲突检测
//! - 离线预检、安全门禁与原子合并/回滚（拦截基线漂移、双层摘要篡改、修订号冲突、
//!   字幕时间倒置/重叠/越界/最小间隔违规/阅读速率超限、口型权重超限、受保护场景与锁定语言轨越权修改或删除、
//!   幂等重放检测，且拒绝路径零副作用）
//! - 规范 LF RON 与严格确定性 JSON 双向编解码（含 `*_into(&mut String)` 缓冲复用，
//!   严格拒绝未知字段、重复键、浮点数与摘要篡改）

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use ron::ser::PrettyConfig;
use serde::{Deserialize, Serialize};

use crate::AssetError;
use crate::mod_i18n_overlay::{DEFAULT_FALLBACK_LOCALE, normalize_locale_tag, validate_i18n_key};
use crate::narrative_media_bundle::{
    LipSyncCue, LipSyncViseme, MAX_LIP_SYNC_WEIGHT_PERMILLE, NarrativeMediaBundleManifest,
    SubtitleCue, validate_narrative_line_key, validate_narrative_scene_id,
};

pub const I18N_SUBTITLE_TIMING_DELTA_SCHEMA_VERSION: u32 = 1;
pub const MAX_I18N_SUBTITLE_TIMING_DELTA_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_SUBTITLE_TIMING_WORKSPACE_ID_LEN: usize = 128;
pub const MAX_SUBTITLE_TIMING_PATCH_ID_LEN: usize = 128;
pub const MAX_SUBTITLE_TIMING_LOCALE_LEN: usize = 32;
pub const MAX_SUBTITLE_TIMING_SPEAKER_ID_LEN: usize = 128;
pub const MAX_SUBTITLE_TIMING_LINES: usize = 4096;
pub const MAX_SUBTITLE_TRACKS_PER_LINE: usize = 64;
pub const MAX_SUBTITLE_CUES_PER_TRACK: usize = 512;
pub const MAX_LIP_SYNC_CUES_PER_TRACK: usize = 4096;
pub const MAX_PROTECTED_SCENE_IDS: usize = 256;
pub const MAX_LOCKED_LOCALES: usize = 64;
pub const MAX_SUBTITLE_APPROVAL_TOKEN_LEN: usize = 128;
pub const DEFAULT_SUBTITLE_MAX_LINES: u8 = 2;
pub const MAX_SUBTITLE_LINE_COUNT: u8 = 8;
/// 默认最大阅读速率（基点：`100 bps = 1.00 字符/秒`，`2000` 表示 `20.00 字符/秒`）。
pub const DEFAULT_SUBTITLE_MAX_CPS_BPS: u32 = 2000;
/// 允许配置的最大阅读速率上限（`100.00 字符/秒`）。
pub const MAX_SUBTITLE_CPS_BPS_LIMIT: u32 = 10_000;
pub const DEFAULT_SUBTITLE_MIN_GAP_MS: u32 = 40;
pub const MAX_SUBTITLE_MIN_GAP_MS: u32 = 10_000;
pub const MAX_SUBTITLE_TRACK_DURATION_MS: u32 = 3_600_000;
const MAX_JSON_NESTING_DEPTH: usize = 32;

pub const I18N_SUBTITLE_TIMING_SNAPSHOT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets::i18n-subtitle-timing-snapshot::v1";
pub const I18N_SUBTITLE_TIMING_DELTA_PAYLOAD_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets::i18n-subtitle-timing-delta-payload::v1";
pub const I18N_SUBTITLE_TIMING_DELTA_PATCH_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets::i18n-subtitle-timing-delta-patch::v1";
pub const I18N_SUBTITLE_TIMING_DELTA_ROLLBACK_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets::i18n-subtitle-timing-delta-rollback::v1";
pub const I18N_SUBTITLE_TIMING_DELTA_VERIFICATION_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets::i18n-subtitle-timing-delta-verification::v1";
pub const I18N_SUBTITLE_TIMING_DELTA_DIAGNOSTIC_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets::i18n-subtitle-timing-delta-diagnostic::v1";
pub const I18N_SUBTITLE_TIMING_CONFLICT_REPORT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets::i18n-subtitle-timing-conflict-report::v1";

mod hex32_serde {
    use serde::{Deserialize, Deserializer, Serializer, de::Error as _};

    pub(crate) fn encode_hex32(bytes: &[u8; 32]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(64);
        for &byte in bytes {
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0f) as usize] as char);
        }
        out
    }

    pub(crate) fn decode_hex32(text: &str) -> Result<[u8; 32], String> {
        let bytes = text.as_bytes();
        if bytes.len() != 64 {
            return Err(format!(
                "expected 64 lowercase hex characters, got {}",
                bytes.len()
            ));
        }
        let mut out = [0_u8; 32];
        for (idx, slot) in out.iter_mut().enumerate() {
            let hi = decode_nibble(bytes[idx * 2])?;
            let lo = decode_nibble(bytes[idx * 2 + 1])?;
            *slot = (hi << 4) | lo;
        }
        Ok(out)
    }

    fn decode_nibble(byte: u8) -> Result<u8, String> {
        match byte {
            b'0'..=b'9' => Ok(byte - b'0'),
            b'a'..=b'f' => Ok(byte - b'a' + 10),
            _ => Err(format!(
                "invalid lowercase hex character '{}'",
                byte as char
            )),
        }
    }

    pub(crate) fn serialize<S>(bytes: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&encode_hex32(bytes))
    }

    pub(crate) fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 32], D::Error>
    where
        D: Deserializer<'de>,
    {
        let text = String::deserialize(deserializer)?;
        decode_hex32(&text).map_err(D::Error::custom)
    }
}

/// 字幕与口型时序增量补丁引擎错误类型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum I18nSubtitleTimingDeltaPatchError {
    UnsupportedSchemaVersion {
        kind: &'static str,
        expected: u32,
        found: u32,
    },
    InvalidIdentifier {
        field: &'static str,
        value: String,
        reason: String,
    },
    InvalidLocaleTag {
        locale: String,
        reason: String,
    },
    LimitExceeded {
        field: &'static str,
        limit: usize,
        found: usize,
    },
    InvalidTrackTiming {
        line_key: String,
        locale_tag: String,
        reason: String,
    },
    DigestMismatch {
        kind: &'static str,
        expected: [u8; 32],
        found: [u8; 32],
    },
    WorkspaceMismatch {
        expected: String,
        found: String,
    },
    RevisionConflict {
        expected_base: u64,
        actual_base: u64,
        target: u64,
    },
    BaselineDrift {
        expected_digest: [u8; 32],
        actual_digest: [u8; 32],
    },
    SafetyGateBlocked {
        code: I18nSubtitleTimingIssueCode,
        detail: String,
    },
    IdempotentReplayRejected {
        patch_id: String,
        revision: u64,
    },
    PatchConsistencyViolation {
        detail: String,
    },
    PayloadTooLarge {
        bytes: usize,
        limit: usize,
    },
    CodecError {
        format: &'static str,
        message: String,
    },
}

impl fmt::Display for I18nSubtitleTimingDeltaPatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedSchemaVersion {
                kind,
                expected,
                found,
            } => write!(
                f,
                "unsupported {kind} schema_version: expected {expected}, found {found}"
            ),
            Self::InvalidIdentifier {
                field,
                value,
                reason,
            } => write!(f, "invalid {field} '{value}': {reason}"),
            Self::InvalidLocaleTag { locale, reason } => {
                write!(f, "invalid locale tag '{locale}': {reason}")
            }
            Self::LimitExceeded {
                field,
                limit,
                found,
            } => write!(f, "{field} exceeds limit {limit}: found {found}"),
            Self::InvalidTrackTiming {
                line_key,
                locale_tag,
                reason,
            } => write!(
                f,
                "invalid subtitle/lip-sync timing for line '{line_key}' locale '{locale_tag}': {reason}"
            ),
            Self::DigestMismatch {
                kind,
                expected,
                found,
            } => write!(
                f,
                "{kind} digest mismatch: expected {}, found {}",
                hex32_serde::encode_hex32(expected),
                hex32_serde::encode_hex32(found)
            ),
            Self::WorkspaceMismatch { expected, found } => {
                write!(
                    f,
                    "workspace_id mismatch: expected '{expected}', found '{found}'"
                )
            }
            Self::RevisionConflict {
                expected_base,
                actual_base,
                target,
            } => write!(
                f,
                "revision conflict: patch expects base revision {expected_base} -> {target}, snapshot is at {actual_base}"
            ),
            Self::BaselineDrift {
                expected_digest,
                actual_digest,
            } => write!(
                f,
                "baseline snapshot digest drift: expected {}, actual {}",
                hex32_serde::encode_hex32(expected_digest),
                hex32_serde::encode_hex32(actual_digest)
            ),
            Self::SafetyGateBlocked { code, detail } => {
                write!(f, "safety gate blocked ({}): {detail}", code.as_str())
            }
            Self::IdempotentReplayRejected { patch_id, revision } => write!(
                f,
                "idempotent replay rejected for patch '{patch_id}' at revision {revision}"
            ),
            Self::PatchConsistencyViolation { detail } => {
                write!(f, "patch consistency violation: {detail}")
            }
            Self::PayloadTooLarge { bytes, limit } => {
                write!(
                    f,
                    "encoded payload too large: {bytes} bytes (limit {limit})"
                )
            }
            Self::CodecError { format, message } => {
                write!(f, "{format} codec error: {message}")
            }
        }
    }
}

impl std::error::Error for I18nSubtitleTimingDeltaPatchError {}

impl From<I18nSubtitleTimingDeltaPatchError> for AssetError {
    fn from(err: I18nSubtitleTimingDeltaPatchError) -> Self {
        Self::Serialize {
            message: err.to_string(),
        }
    }
}

/// 校验工作区/补丁标识符（仅允许 ASCII 字母数字与 `_`、`-`、`.`、`/`、`:`）。
pub fn validate_subtitle_timing_id(
    field: &'static str,
    value: &str,
    max_len: usize,
) -> Result<(), I18nSubtitleTimingDeltaPatchError> {
    if value.is_empty() || value.len() > max_len {
        return Err(I18nSubtitleTimingDeltaPatchError::InvalidIdentifier {
            field,
            value: value.to_string(),
            reason: format!("length must be in 1..={max_len}"),
        });
    }
    if value.starts_with('/') || value.ends_with('/') || value.contains("..") {
        return Err(I18nSubtitleTimingDeltaPatchError::InvalidIdentifier {
            field,
            value: value.to_string(),
            reason: String::from("must not contain leading/trailing '/' or '..'"),
        });
    }
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/' | b':'))
    {
        return Err(I18nSubtitleTimingDeltaPatchError::InvalidIdentifier {
            field,
            value: value.to_string(),
            reason: String::from("must contain only ASCII alphanumeric or '_', '-', '.', '/', ':'"),
        });
    }
    Ok(())
}

/// 校验并规范化 BCP-47 语言标签。
pub fn validate_subtitle_timing_locale(
    locale: &str,
) -> Result<String, I18nSubtitleTimingDeltaPatchError> {
    if locale.is_empty() || locale.len() > MAX_SUBTITLE_TIMING_LOCALE_LEN {
        return Err(I18nSubtitleTimingDeltaPatchError::InvalidLocaleTag {
            locale: locale.to_string(),
            reason: format!("length must be in 1..={MAX_SUBTITLE_TIMING_LOCALE_LEN}"),
        });
    }
    normalize_locale_tag(locale).map_err(|err| {
        I18nSubtitleTimingDeltaPatchError::InvalidLocaleTag {
            locale: locale.to_string(),
            reason: err.to_string(),
        }
    })
}

/// 校验审批令牌。
pub fn validate_subtitle_approval_token(
    token: &str,
) -> Result<(), I18nSubtitleTimingDeltaPatchError> {
    validate_subtitle_timing_id("approval_token", token, MAX_SUBTITLE_APPROVAL_TOKEN_LEN)
}

/// 单条本地化字幕 Cue 及其排版/阅读速率元数据。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubtitleCueEntry {
    pub cue: SubtitleCue,
    pub line_count: u8,
    pub char_count: u32,
}

impl SubtitleCueEntry {
    #[must_use]
    pub fn new(
        start_ms: u32,
        end_ms: u32,
        subtitle_key: impl Into<String>,
        line_count: u8,
        char_count: u32,
    ) -> Self {
        Self {
            cue: SubtitleCue {
                start_ms,
                end_ms,
                subtitle_key: subtitle_key.into(),
            },
            line_count,
            char_count,
        }
    }

    /// 返回该条字幕持续时长（毫秒）。
    #[must_use]
    pub const fn duration_ms(&self) -> u32 {
        self.cue.end_ms.saturating_sub(self.cue.start_ms)
    }

    /// 以整数基点（`100 bps = 1.00 字符/秒`，向下取整）计算阅读速率；若时长为 0 返回 `None`。
    #[must_use]
    pub const fn reading_speed_cps_bps(&self) -> Option<u32> {
        let dur = self.cue.end_ms.saturating_sub(self.cue.start_ms);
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

/// 单台词在单一语言轨上的字幕与口型时序规格。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubtitleTrackTimingSpec {
    pub locale_tag: String,
    pub track_duration_ms: u32,
    pub max_lines: u8,
    pub max_cps_bps: u32,
    pub min_gap_ms: u32,
    pub subtitle_cues: Vec<SubtitleCueEntry>,
    pub lip_sync_cues: Vec<LipSyncCue>,
}

impl SubtitleTrackTimingSpec {
    #[must_use]
    pub fn new(locale_tag: impl Into<String>, track_duration_ms: u32) -> Self {
        Self {
            locale_tag: locale_tag.into(),
            track_duration_ms,
            max_lines: DEFAULT_SUBTITLE_MAX_LINES,
            max_cps_bps: DEFAULT_SUBTITLE_MAX_CPS_BPS,
            min_gap_ms: DEFAULT_SUBTITLE_MIN_GAP_MS,
            subtitle_cues: Vec::new(),
            lip_sync_cues: Vec::new(),
        }
    }
}

/// 单条叙事台词的多语言字幕与口型时序条目。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubtitleTimingLineEntry {
    pub line_key: String,
    pub scene_id: String,
    pub speaker_id: Option<String>,
    pub tracks: BTreeMap<String, SubtitleTrackTimingSpec>,
}

/// 本地化字幕与口型时序快照。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nSubtitleTimingSnapshot {
    pub schema_version: u32,
    pub workspace_id: String,
    pub default_locale: String,
    pub revision: u64,
    pub protected_scene_ids: BTreeSet<String>,
    pub locked_locales: BTreeSet<String>,
    pub lines: BTreeMap<String, SubtitleTimingLineEntry>,
    #[serde(with = "hex32_serde")]
    pub snapshot_digest_blake3: [u8; 32],
}

impl I18nSubtitleTimingSnapshot {
    /// 校验快照结构与摘要完整性。
    pub fn validate(&self) -> Result<(), I18nSubtitleTimingDeltaPatchError> {
        validate_snapshot_body(self)?;
        let expected = compute_snapshot_digest(self);
        if self.snapshot_digest_blake3 != expected {
            return Err(I18nSubtitleTimingDeltaPatchError::DigestMismatch {
                kind: "snapshot",
                expected,
                found: self.snapshot_digest_blake3,
            });
        }
        Ok(())
    }

    /// 从 `NarrativeMediaBundleManifest` 桥接构建本地化字幕与口型时序快照。
    pub fn from_narrative_media_bundle(
        workspace_id: impl Into<String>,
        revision: u64,
        manifest: &NarrativeMediaBundleManifest,
        protected_scene_ids: BTreeSet<String>,
        locked_locales: BTreeSet<String>,
    ) -> Result<Self, I18nSubtitleTimingDeltaPatchError> {
        let mut builder =
            I18nSubtitleTimingSnapshotBuilder::new(workspace_id, &manifest.default_locale)
                .with_revision(revision);
        for scene_id in protected_scene_ids {
            builder = builder.protect_scene(scene_id);
        }
        for locale in locked_locales {
            builder = builder.lock_locale(locale);
        }
        for (line_key, line_spec) in &manifest.lines {
            let mut tracks = BTreeMap::new();
            if let Some(locale_slots) = manifest.bindings.get(line_key) {
                for (locale_tag, slot) in locale_slots {
                    let active = &slot.active;
                    let mut derived_duration = active.voiceover_duration_ms;
                    let mut subtitle_cues = Vec::with_capacity(active.subtitle_cues.len());
                    for cue in &active.subtitle_cues {
                        if cue.end_ms > derived_duration {
                            derived_duration = cue.end_ms;
                        }
                        subtitle_cues.push(SubtitleCueEntry {
                            cue: cue.clone(),
                            line_count: 1,
                            char_count: 0,
                        });
                    }
                    for lip in &active.lip_sync_cues {
                        let end = lip.at_ms.saturating_add(lip.duration_ms);
                        if end > derived_duration {
                            derived_duration = end;
                        }
                    }
                    let track = SubtitleTrackTimingSpec {
                        locale_tag: locale_tag.clone(),
                        track_duration_ms: derived_duration,
                        max_lines: DEFAULT_SUBTITLE_MAX_LINES,
                        max_cps_bps: DEFAULT_SUBTITLE_MAX_CPS_BPS,
                        min_gap_ms: 0,
                        subtitle_cues,
                        lip_sync_cues: active.lip_sync_cues.clone(),
                    };
                    tracks.insert(locale_tag.clone(), track);
                }
            }
            builder = builder.insert_line(SubtitleTimingLineEntry {
                line_key: line_key.clone(),
                scene_id: line_spec.scene_id.clone(),
                speaker_id: line_spec.speaker_id.clone(),
                tracks,
            });
        }
        builder.build()
    }

    pub fn to_ron_canonical(&self) -> Result<String, I18nSubtitleTimingDeltaPatchError> {
        let mut out = String::new();
        self.to_ron_canonical_into(&mut out)?;
        Ok(out)
    }

    pub fn to_ron_canonical_into(
        &self,
        out: &mut String,
    ) -> Result<(), I18nSubtitleTimingDeltaPatchError> {
        self.validate()?;
        encode_ron_canonical_into(self, out)
    }

    pub fn from_ron_str(input: &str) -> Result<Self, I18nSubtitleTimingDeltaPatchError> {
        let snapshot: Self = decode_ron_str(input)?;
        snapshot.validate()?;
        Ok(snapshot)
    }

    pub fn to_json_canonical(&self) -> Result<String, I18nSubtitleTimingDeltaPatchError> {
        let mut out = String::new();
        self.to_json_canonical_into(&mut out)?;
        Ok(out)
    }

    pub fn to_json_canonical_into(
        &self,
        out: &mut String,
    ) -> Result<(), I18nSubtitleTimingDeltaPatchError> {
        self.validate()?;
        out.clear();
        write_snapshot_json(self, out);
        if out.len() > MAX_I18N_SUBTITLE_TIMING_DELTA_BYTES {
            return Err(I18nSubtitleTimingDeltaPatchError::PayloadTooLarge {
                bytes: out.len(),
                limit: MAX_I18N_SUBTITLE_TIMING_DELTA_BYTES,
            });
        }
        Ok(())
    }

    pub fn from_json_str(input: &str) -> Result<Self, I18nSubtitleTimingDeltaPatchError> {
        ensure_payload_size(input.len())?;
        let mut parser = StrictJsonParser::new(input);
        let value = parser.parse_root()?;
        let snapshot = parse_snapshot_from_json(&value)?;
        snapshot.validate()?;
        Ok(snapshot)
    }
}

/// 确定性快照构建器。
#[derive(Debug, Clone)]
pub struct I18nSubtitleTimingSnapshotBuilder {
    workspace_id: String,
    default_locale: String,
    revision: u64,
    protected_scene_ids: BTreeSet<String>,
    locked_locales: BTreeSet<String>,
    lines: BTreeMap<String, SubtitleTimingLineEntry>,
}

impl I18nSubtitleTimingSnapshotBuilder {
    #[must_use]
    pub fn new(workspace_id: impl Into<String>, default_locale: impl Into<String>) -> Self {
        Self {
            workspace_id: workspace_id.into(),
            default_locale: default_locale.into(),
            revision: 1,
            protected_scene_ids: BTreeSet::new(),
            locked_locales: BTreeSet::new(),
            lines: BTreeMap::new(),
        }
    }

    #[must_use]
    pub fn with_default_fallback(workspace_id: impl Into<String>) -> Self {
        Self::new(workspace_id, DEFAULT_FALLBACK_LOCALE)
    }

    #[must_use]
    pub const fn with_revision(mut self, revision: u64) -> Self {
        self.revision = revision;
        self
    }

    #[must_use]
    pub fn protect_scene(mut self, scene_id: impl Into<String>) -> Self {
        self.protected_scene_ids.insert(scene_id.into());
        self
    }

    #[must_use]
    pub fn lock_locale(mut self, locale: impl Into<String>) -> Self {
        self.locked_locales.insert(locale.into());
        self
    }

    #[must_use]
    pub fn insert_line(mut self, entry: SubtitleTimingLineEntry) -> Self {
        self.lines.insert(entry.line_key.clone(), entry);
        self
    }

    pub fn build(self) -> Result<I18nSubtitleTimingSnapshot, I18nSubtitleTimingDeltaPatchError> {
        let default_locale = validate_subtitle_timing_locale(&self.default_locale)?;
        let mut locked_locales = BTreeSet::new();
        for locale in self.locked_locales {
            locked_locales.insert(validate_subtitle_timing_locale(&locale)?);
        }
        let mut normalized_lines = BTreeMap::new();
        for (line_key, mut entry) in self.lines {
            if entry.line_key != line_key {
                return Err(I18nSubtitleTimingDeltaPatchError::InvalidIdentifier {
                    field: "line_key",
                    value: entry.line_key,
                    reason: format!("must match map key '{line_key}'"),
                });
            }
            let mut normalized_tracks = BTreeMap::new();
            for (_key, mut track) in entry.tracks {
                let norm_locale = validate_subtitle_timing_locale(&track.locale_tag)?;
                track.locale_tag = norm_locale.clone();
                normalized_tracks.insert(norm_locale, track);
            }
            entry.tracks = normalized_tracks;
            normalized_lines.insert(line_key, entry);
        }

        let mut snapshot = I18nSubtitleTimingSnapshot {
            schema_version: I18N_SUBTITLE_TIMING_DELTA_SCHEMA_VERSION,
            workspace_id: self.workspace_id,
            default_locale,
            revision: self.revision,
            protected_scene_ids: self.protected_scene_ids,
            locked_locales,
            lines: normalized_lines,
            snapshot_digest_blake3: [0_u8; 32],
        };
        validate_snapshot_body(&snapshot)?;
        snapshot.snapshot_digest_blake3 = compute_snapshot_digest(&snapshot);
        Ok(snapshot)
    }
}

/// 说话人字段增量变更。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum SpeakerIdChange {
    Unchanged,
    Set(String),
    Clear,
}

/// 单条台词的字段与多语言轨增量。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubtitleTimingLineDelta {
    pub scene_id: Option<String>,
    pub speaker_id: SpeakerIdChange,
    pub upsert_tracks: BTreeMap<String, SubtitleTrackTimingSpec>,
    pub remove_tracks: BTreeSet<String>,
}

impl SubtitleTimingLineDelta {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.scene_id.is_none()
            && self.speaker_id == SpeakerIdChange::Unchanged
            && self.upsert_tracks.is_empty()
            && self.remove_tracks.is_empty()
    }
}

/// 增量补丁内层载荷。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nSubtitleTimingDeltaPayload {
    pub default_locale_change: Option<String>,
    pub add_protected_scene_ids: BTreeSet<String>,
    pub remove_protected_scene_ids: BTreeSet<String>,
    pub add_locked_locales: BTreeSet<String>,
    pub remove_locked_locales: BTreeSet<String>,
    pub add_lines: BTreeMap<String, SubtitleTimingLineEntry>,
    pub remove_lines: BTreeSet<String>,
    pub modify_lines: BTreeMap<String, SubtitleTimingLineDelta>,
}

impl I18nSubtitleTimingDeltaPayload {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.default_locale_change.is_none()
            && self.add_protected_scene_ids.is_empty()
            && self.remove_protected_scene_ids.is_empty()
            && self.add_locked_locales.is_empty()
            && self.remove_locked_locales.is_empty()
            && self.add_lines.is_empty()
            && self.remove_lines.is_empty()
            && self.modify_lines.is_empty()
    }
}

/// 增量补丁统计摘要。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nSubtitleTimingDeltaStats {
    pub added_lines: u32,
    pub removed_lines: u32,
    pub modified_lines: u32,
    pub upserted_tracks: u32,
    pub removed_tracks: u32,
    pub protected_scene_changes: u32,
    pub locked_locale_changes: u32,
    pub default_locale_changed: bool,
}

/// 本地化字幕与口型时序双层摘要增量补丁。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nSubtitleTimingDeltaPatch {
    pub schema_version: u32,
    pub patch_id: String,
    pub workspace_id: String,
    pub base_revision: u64,
    pub target_revision: u64,
    #[serde(with = "hex32_serde")]
    pub base_snapshot_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub target_snapshot_digest_blake3: [u8; 32],
    pub stats: I18nSubtitleTimingDeltaStats,
    pub payload: I18nSubtitleTimingDeltaPayload,
    #[serde(with = "hex32_serde")]
    pub payload_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub patch_digest_blake3: [u8; 32],
}

impl I18nSubtitleTimingDeltaPatch {
    /// 校验补丁结构、统计一致性与双层 BLAKE3 摘要。
    pub fn validate_integrity(&self) -> Result<(), I18nSubtitleTimingDeltaPatchError> {
        if self.schema_version != I18N_SUBTITLE_TIMING_DELTA_SCHEMA_VERSION {
            return Err(
                I18nSubtitleTimingDeltaPatchError::UnsupportedSchemaVersion {
                    kind: "delta_patch",
                    expected: I18N_SUBTITLE_TIMING_DELTA_SCHEMA_VERSION,
                    found: self.schema_version,
                },
            );
        }
        validate_subtitle_timing_id("patch_id", &self.patch_id, MAX_SUBTITLE_TIMING_PATCH_ID_LEN)?;
        validate_subtitle_timing_id(
            "workspace_id",
            &self.workspace_id,
            MAX_SUBTITLE_TIMING_WORKSPACE_ID_LEN,
        )?;
        validate_payload_syntax(&self.payload)?;

        let expected_stats = compute_delta_stats(&self.payload);
        if self.stats != expected_stats {
            return Err(
                I18nSubtitleTimingDeltaPatchError::PatchConsistencyViolation {
                    detail: String::from("patch stats do not match payload"),
                },
            );
        }

        let expected_payload_digest = compute_delta_payload_digest(&self.payload);
        if self.payload_digest_blake3 != expected_payload_digest {
            return Err(I18nSubtitleTimingDeltaPatchError::DigestMismatch {
                kind: "delta_payload",
                expected: expected_payload_digest,
                found: self.payload_digest_blake3,
            });
        }

        let expected_patch_digest = compute_delta_patch_digest(self);
        if self.patch_digest_blake3 != expected_patch_digest {
            return Err(I18nSubtitleTimingDeltaPatchError::DigestMismatch {
                kind: "delta_patch",
                expected: expected_patch_digest,
                found: self.patch_digest_blake3,
            });
        }
        Ok(())
    }

    pub fn to_ron_canonical(&self) -> Result<String, I18nSubtitleTimingDeltaPatchError> {
        let mut out = String::new();
        self.to_ron_canonical_into(&mut out)?;
        Ok(out)
    }

    pub fn to_ron_canonical_into(
        &self,
        out: &mut String,
    ) -> Result<(), I18nSubtitleTimingDeltaPatchError> {
        self.validate_integrity()?;
        encode_ron_canonical_into(self, out)
    }

    pub fn from_ron_str(input: &str) -> Result<Self, I18nSubtitleTimingDeltaPatchError> {
        let patch: Self = decode_ron_str(input)?;
        patch.validate_integrity()?;
        Ok(patch)
    }

    pub fn to_json_canonical(&self) -> Result<String, I18nSubtitleTimingDeltaPatchError> {
        let mut out = String::new();
        self.to_json_canonical_into(&mut out)?;
        Ok(out)
    }

    pub fn to_json_canonical_into(
        &self,
        out: &mut String,
    ) -> Result<(), I18nSubtitleTimingDeltaPatchError> {
        self.validate_integrity()?;
        out.clear();
        write_patch_json(self, out);
        if out.len() > MAX_I18N_SUBTITLE_TIMING_DELTA_BYTES {
            return Err(I18nSubtitleTimingDeltaPatchError::PayloadTooLarge {
                bytes: out.len(),
                limit: MAX_I18N_SUBTITLE_TIMING_DELTA_BYTES,
            });
        }
        Ok(())
    }

    pub fn from_json_str(input: &str) -> Result<Self, I18nSubtitleTimingDeltaPatchError> {
        ensure_payload_size(input.len())?;
        let mut parser = StrictJsonParser::new(input);
        let value = parser.parse_root()?;
        let patch = parse_patch_from_json(&value)?;
        patch.validate_integrity()?;
        Ok(patch)
    }
}

/// 单步可逆回滚计划。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nSubtitleTimingRollbackPlan {
    pub schema_version: u32,
    pub forward_patch_id: String,
    #[serde(with = "hex32_serde")]
    pub forward_patch_digest_blake3: [u8; 32],
    pub rollback_patch: I18nSubtitleTimingDeltaPatch,
    #[serde(with = "hex32_serde")]
    pub rollback_plan_digest_blake3: [u8; 32],
}

impl I18nSubtitleTimingRollbackPlan {
    pub fn validate_integrity(&self) -> Result<(), I18nSubtitleTimingDeltaPatchError> {
        if self.schema_version != I18N_SUBTITLE_TIMING_DELTA_SCHEMA_VERSION {
            return Err(
                I18nSubtitleTimingDeltaPatchError::UnsupportedSchemaVersion {
                    kind: "rollback_plan",
                    expected: I18N_SUBTITLE_TIMING_DELTA_SCHEMA_VERSION,
                    found: self.schema_version,
                },
            );
        }
        validate_subtitle_timing_id(
            "forward_patch_id",
            &self.forward_patch_id,
            MAX_SUBTITLE_TIMING_PATCH_ID_LEN,
        )?;
        self.rollback_patch.validate_integrity()?;
        let expected = compute_rollback_plan_digest(self);
        if self.rollback_plan_digest_blake3 != expected {
            return Err(I18nSubtitleTimingDeltaPatchError::DigestMismatch {
                kind: "rollback_plan",
                expected,
                found: self.rollback_plan_digest_blake3,
            });
        }
        Ok(())
    }

    pub fn to_ron_canonical(&self) -> Result<String, I18nSubtitleTimingDeltaPatchError> {
        let mut out = String::new();
        self.to_ron_canonical_into(&mut out)?;
        Ok(out)
    }

    pub fn to_ron_canonical_into(
        &self,
        out: &mut String,
    ) -> Result<(), I18nSubtitleTimingDeltaPatchError> {
        self.validate_integrity()?;
        encode_ron_canonical_into(self, out)
    }

    pub fn from_ron_str(input: &str) -> Result<Self, I18nSubtitleTimingDeltaPatchError> {
        let plan: Self = decode_ron_str(input)?;
        plan.validate_integrity()?;
        Ok(plan)
    }

    pub fn to_json_canonical(&self) -> Result<String, I18nSubtitleTimingDeltaPatchError> {
        let mut out = String::new();
        self.to_json_canonical_into(&mut out)?;
        Ok(out)
    }

    pub fn to_json_canonical_into(
        &self,
        out: &mut String,
    ) -> Result<(), I18nSubtitleTimingDeltaPatchError> {
        self.validate_integrity()?;
        out.clear();
        write_rollback_plan_json(self, out);
        if out.len() > MAX_I18N_SUBTITLE_TIMING_DELTA_BYTES {
            return Err(I18nSubtitleTimingDeltaPatchError::PayloadTooLarge {
                bytes: out.len(),
                limit: MAX_I18N_SUBTITLE_TIMING_DELTA_BYTES,
            });
        }
        Ok(())
    }

    pub fn from_json_str(input: &str) -> Result<Self, I18nSubtitleTimingDeltaPatchError> {
        ensure_payload_size(input.len())?;
        let mut parser = StrictJsonParser::new(input);
        let value = parser.parse_root()?;
        let plan = parse_rollback_plan_from_json(&value)?;
        plan.validate_integrity()?;
        Ok(plan)
    }
}

/// 合并与预检安全门禁选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nSubtitleTimingApplyOptions {
    pub approval_token: Option<String>,
    pub allow_protected_scene_mutation: bool,
    pub allow_locked_locale_mutation: bool,
    pub allow_idempotent_replay: bool,
}

impl Default for I18nSubtitleTimingApplyOptions {
    fn default() -> Self {
        Self {
            approval_token: None,
            allow_protected_scene_mutation: false,
            allow_locked_locale_mutation: false,
            allow_idempotent_replay: true,
        }
    }
}

impl I18nSubtitleTimingApplyOptions {
    #[must_use]
    pub fn with_approval(
        approval_token: impl Into<String>,
        allow_protected_scene_mutation: bool,
        allow_locked_locale_mutation: bool,
    ) -> Self {
        Self {
            approval_token: Some(approval_token.into()),
            allow_protected_scene_mutation,
            allow_locked_locale_mutation,
            allow_idempotent_replay: true,
        }
    }
}

/// 预检与诊断问题代码。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum I18nSubtitleTimingIssueCode {
    InvalidSnapshot,
    InvalidPatchIntegrity,
    WorkspaceMismatch,
    RevisionConflict,
    BaselineDrift,
    ProtectedSceneMutationBlocked,
    LockedLocaleMutationBlocked,
    InvalidApprovalToken,
    MissingTargetLine,
    DuplicateLineAddition,
    MissingTargetTrack,
    InvalidTrackTiming,
    TargetDigestMismatch,
    IdempotentReplayDisallowed,
}

impl I18nSubtitleTimingIssueCode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidSnapshot => "invalid_snapshot",
            Self::InvalidPatchIntegrity => "invalid_patch_integrity",
            Self::WorkspaceMismatch => "workspace_mismatch",
            Self::RevisionConflict => "revision_conflict",
            Self::BaselineDrift => "baseline_drift",
            Self::ProtectedSceneMutationBlocked => "protected_scene_mutation_blocked",
            Self::LockedLocaleMutationBlocked => "locked_locale_mutation_blocked",
            Self::InvalidApprovalToken => "invalid_approval_token",
            Self::MissingTargetLine => "missing_target_line",
            Self::DuplicateLineAddition => "duplicate_line_addition",
            Self::MissingTargetTrack => "missing_target_track",
            Self::InvalidTrackTiming => "invalid_track_timing",
            Self::TargetDigestMismatch => "target_digest_mismatch",
            Self::IdempotentReplayDisallowed => "idempotent_replay_disallowed",
        }
    }
}

/// 预检/诊断单条问题记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nSubtitleTimingIssue {
    pub code: I18nSubtitleTimingIssueCode,
    pub subject: String,
    pub message: String,
}

/// 预检状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum I18nSubtitleTimingPreflightStatus {
    Ready,
    IdempotentReplay,
    Blocked,
}

/// 离线预检报告。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nSubtitleTimingPreflightReport {
    pub schema_version: u32,
    pub patch_id: String,
    pub status: I18nSubtitleTimingPreflightStatus,
    pub touches_protected_scenes: BTreeSet<String>,
    pub touches_locked_locales: BTreeSet<String>,
    pub issues: Vec<I18nSubtitleTimingIssue>,
    #[serde(with = "hex32_serde")]
    pub report_digest_blake3: [u8; 32],
}

/// 详细诊断报告。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nSubtitleTimingDiagnosticReport {
    pub schema_version: u32,
    pub patch_id: String,
    pub applicable: bool,
    pub idempotent_replay: bool,
    pub issues: Vec<I18nSubtitleTimingIssue>,
    pub stats: I18nSubtitleTimingDeltaStats,
    #[serde(with = "hex32_serde")]
    pub diagnostic_digest_blake3: [u8; 32],
}

/// 离线验证报告（完整试算目标快照并核对目标摘要）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nSubtitleTimingVerificationReport {
    pub schema_version: u32,
    pub patch_id: String,
    pub verified: bool,
    pub idempotent_replay: bool,
    #[serde(with = "hex32_serde")]
    pub expected_target_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub computed_target_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub verification_digest_blake3: [u8; 32],
}

/// 合并执行状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum I18nSubtitleTimingApplyStatus {
    Applied,
    IdempotentReplay,
}

/// 合并执行结果摘要。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nSubtitleTimingApplyOutcome {
    pub patch_id: String,
    pub status: I18nSubtitleTimingApplyStatus,
    pub previous_revision: u64,
    pub applied_revision: u64,
    #[serde(with = "hex32_serde")]
    pub resulting_digest_blake3: [u8; 32],
    pub stats: I18nSubtitleTimingDeltaStats,
}

/// 并发补丁冲突类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum I18nSubtitleTimingConflictKind {
    BaseSnapshotDiverged,
    DefaultLocaleConflict,
    ProtectedSceneConflict,
    LockedLocaleConflict,
    LineLifecycleConflict,
    LineMetadataConflict,
    TrackTimingConflict,
}

impl I18nSubtitleTimingConflictKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BaseSnapshotDiverged => "base_snapshot_diverged",
            Self::DefaultLocaleConflict => "default_locale_conflict",
            Self::ProtectedSceneConflict => "protected_scene_conflict",
            Self::LockedLocaleConflict => "locked_locale_conflict",
            Self::LineLifecycleConflict => "line_lifecycle_conflict",
            Self::LineMetadataConflict => "line_metadata_conflict",
            Self::TrackTimingConflict => "track_timing_conflict",
        }
    }
}

/// 单条并发补丁冲突记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nSubtitleTimingConflict {
    pub kind: I18nSubtitleTimingConflictKind,
    pub subject: String,
    pub detail: String,
}

/// 并发补丁冲突检测报告。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nSubtitleTimingConflictReport {
    pub schema_version: u32,
    pub left_patch_id: String,
    pub right_patch_id: String,
    pub has_conflicts: bool,
    pub conflicts: Vec<I18nSubtitleTimingConflict>,
    #[serde(with = "hex32_serde")]
    pub conflict_report_digest_blake3: [u8; 32],
}

/// 规划从 `base` 到 `target` 的本地化字幕与口型时序增量补丁。
pub fn plan_i18n_subtitle_timing_delta(
    patch_id: impl Into<String>,
    base: &I18nSubtitleTimingSnapshot,
    target: &I18nSubtitleTimingSnapshot,
) -> Result<I18nSubtitleTimingDeltaPatch, I18nSubtitleTimingDeltaPatchError> {
    let patch_id = patch_id.into();
    validate_subtitle_timing_id("patch_id", &patch_id, MAX_SUBTITLE_TIMING_PATCH_ID_LEN)?;
    base.validate()?;
    target.validate()?;

    if base.workspace_id != target.workspace_id {
        return Err(I18nSubtitleTimingDeltaPatchError::WorkspaceMismatch {
            expected: base.workspace_id.clone(),
            found: target.workspace_id.clone(),
        });
    }

    let default_locale_change = if base.default_locale != target.default_locale {
        Some(target.default_locale.clone())
    } else {
        None
    };

    let add_protected_scene_ids: BTreeSet<String> = target
        .protected_scene_ids
        .difference(&base.protected_scene_ids)
        .cloned()
        .collect();
    let remove_protected_scene_ids: BTreeSet<String> = base
        .protected_scene_ids
        .difference(&target.protected_scene_ids)
        .cloned()
        .collect();

    let add_locked_locales: BTreeSet<String> = target
        .locked_locales
        .difference(&base.locked_locales)
        .cloned()
        .collect();
    let remove_locked_locales: BTreeSet<String> = base
        .locked_locales
        .difference(&target.locked_locales)
        .cloned()
        .collect();

    let mut add_lines = BTreeMap::new();
    let mut remove_lines = BTreeSet::new();
    let mut modify_lines = BTreeMap::new();

    for (line_key, target_entry) in &target.lines {
        match base.lines.get(line_key) {
            None => {
                add_lines.insert(line_key.clone(), target_entry.clone());
            }
            Some(base_entry) => {
                if base_entry != target_entry {
                    let scene_id = if base_entry.scene_id != target_entry.scene_id {
                        Some(target_entry.scene_id.clone())
                    } else {
                        None
                    };
                    let speaker_id = if base_entry.speaker_id == target_entry.speaker_id {
                        SpeakerIdChange::Unchanged
                    } else {
                        match &target_entry.speaker_id {
                            Some(speaker) => SpeakerIdChange::Set(speaker.clone()),
                            None => SpeakerIdChange::Clear,
                        }
                    };
                    let mut upsert_tracks = BTreeMap::new();
                    let mut remove_tracks = BTreeSet::new();
                    for (locale, target_track) in &target_entry.tracks {
                        if base_entry.tracks.get(locale) != Some(target_track) {
                            upsert_tracks.insert(locale.clone(), target_track.clone());
                        }
                    }
                    for locale in base_entry.tracks.keys() {
                        if !target_entry.tracks.contains_key(locale) {
                            remove_tracks.insert(locale.clone());
                        }
                    }
                    let delta = SubtitleTimingLineDelta {
                        scene_id,
                        speaker_id,
                        upsert_tracks,
                        remove_tracks,
                    };
                    if !delta.is_empty() {
                        modify_lines.insert(line_key.clone(), delta);
                    }
                }
            }
        }
    }

    for line_key in base.lines.keys() {
        if !target.lines.contains_key(line_key) {
            remove_lines.insert(line_key.clone());
        }
    }

    let payload = I18nSubtitleTimingDeltaPayload {
        default_locale_change,
        add_protected_scene_ids,
        remove_protected_scene_ids,
        add_locked_locales,
        remove_locked_locales,
        add_lines,
        remove_lines,
        modify_lines,
    };
    let stats = compute_delta_stats(&payload);
    let payload_digest_blake3 = compute_delta_payload_digest(&payload);

    let mut patch = I18nSubtitleTimingDeltaPatch {
        schema_version: I18N_SUBTITLE_TIMING_DELTA_SCHEMA_VERSION,
        patch_id,
        workspace_id: base.workspace_id.clone(),
        base_revision: base.revision,
        target_revision: target.revision,
        base_snapshot_digest_blake3: base.snapshot_digest_blake3,
        target_snapshot_digest_blake3: target.snapshot_digest_blake3,
        stats,
        payload,
        payload_digest_blake3,
        patch_digest_blake3: [0_u8; 32],
    };
    patch.patch_digest_blake3 = compute_delta_patch_digest(&patch);
    Ok(patch)
}

/// 为已生成的正向补丁构建单步可逆回滚计划。
pub fn build_i18n_subtitle_timing_rollback_plan(
    base: &I18nSubtitleTimingSnapshot,
    target: &I18nSubtitleTimingSnapshot,
    forward_patch: &I18nSubtitleTimingDeltaPatch,
) -> Result<I18nSubtitleTimingRollbackPlan, I18nSubtitleTimingDeltaPatchError> {
    base.validate()?;
    target.validate()?;
    forward_patch.validate_integrity()?;

    if forward_patch.base_snapshot_digest_blake3 != base.snapshot_digest_blake3
        || forward_patch.target_snapshot_digest_blake3 != target.snapshot_digest_blake3
    {
        return Err(
            I18nSubtitleTimingDeltaPatchError::PatchConsistencyViolation {
                detail: String::from(
                    "forward patch base/target digests do not match supplied base/target snapshots",
                ),
            },
        );
    }

    let mut rollback_patch_id = format!("{}-rollback", forward_patch.patch_id);
    if rollback_patch_id.len() > MAX_SUBTITLE_TIMING_PATCH_ID_LEN {
        rollback_patch_id.truncate(MAX_SUBTITLE_TIMING_PATCH_ID_LEN);
    }
    let rollback_patch = plan_i18n_subtitle_timing_delta(rollback_patch_id, target, base)?;

    let mut plan = I18nSubtitleTimingRollbackPlan {
        schema_version: I18N_SUBTITLE_TIMING_DELTA_SCHEMA_VERSION,
        forward_patch_id: forward_patch.patch_id.clone(),
        forward_patch_digest_blake3: forward_patch.patch_digest_blake3,
        rollback_patch,
        rollback_plan_digest_blake3: [0_u8; 32],
    };
    plan.rollback_plan_digest_blake3 = compute_rollback_plan_digest(&plan);
    Ok(plan)
}

/// 一次性规划正向增量补丁与对应的可逆回滚计划。
pub fn plan_i18n_subtitle_timing_delta_with_rollback(
    patch_id: impl Into<String>,
    base: &I18nSubtitleTimingSnapshot,
    target: &I18nSubtitleTimingSnapshot,
) -> Result<
    (I18nSubtitleTimingDeltaPatch, I18nSubtitleTimingRollbackPlan),
    I18nSubtitleTimingDeltaPatchError,
> {
    let patch = plan_i18n_subtitle_timing_delta(patch_id, base, target)?;
    let rollback = build_i18n_subtitle_timing_rollback_plan(base, target, &patch)?;
    Ok((patch, rollback))
}

/// 检测两份并发增量补丁之间的冲突（场景/锁定语言/台词生命周期/元数据/具体语言轨）。
pub fn detect_i18n_subtitle_timing_patch_conflicts(
    left: &I18nSubtitleTimingDeltaPatch,
    right: &I18nSubtitleTimingDeltaPatch,
) -> Result<I18nSubtitleTimingConflictReport, I18nSubtitleTimingDeltaPatchError> {
    left.validate_integrity()?;
    right.validate_integrity()?;

    let mut conflicts = Vec::new();

    if left.workspace_id != right.workspace_id
        || left.base_revision != right.base_revision
        || left.base_snapshot_digest_blake3 != right.base_snapshot_digest_blake3
    {
        conflicts.push(I18nSubtitleTimingConflict {
            kind: I18nSubtitleTimingConflictKind::BaseSnapshotDiverged,
            subject: left.workspace_id.clone(),
            detail: format!(
                "left base ({}@{}) differs from right base ({}@{})",
                left.workspace_id, left.base_revision, right.workspace_id, right.base_revision
            ),
        });
    }

    if let (Some(l_def), Some(r_def)) = (
        &left.payload.default_locale_change,
        &right.payload.default_locale_change,
    ) && l_def != r_def
    {
        conflicts.push(I18nSubtitleTimingConflict {
            kind: I18nSubtitleTimingConflictKind::DefaultLocaleConflict,
            subject: String::from("default_locale"),
            detail: format!("left sets '{l_def}', right sets '{r_def}'"),
        });
    }

    for scene_id in left
        .payload
        .add_protected_scene_ids
        .intersection(&right.payload.remove_protected_scene_ids)
        .chain(
            right
                .payload
                .add_protected_scene_ids
                .intersection(&left.payload.remove_protected_scene_ids),
        )
    {
        conflicts.push(I18nSubtitleTimingConflict {
            kind: I18nSubtitleTimingConflictKind::ProtectedSceneConflict,
            subject: scene_id.clone(),
            detail: format!("conflicting protect/unprotect operations on scene '{scene_id}'"),
        });
    }

    for locale in left
        .payload
        .add_locked_locales
        .intersection(&right.payload.remove_locked_locales)
        .chain(
            right
                .payload
                .add_locked_locales
                .intersection(&left.payload.remove_locked_locales),
        )
    {
        conflicts.push(I18nSubtitleTimingConflict {
            kind: I18nSubtitleTimingConflictKind::LockedLocaleConflict,
            subject: locale.clone(),
            detail: format!("conflicting lock/unlock operations on locale '{locale}'"),
        });
    }

    let mut all_line_keys = BTreeSet::new();
    all_line_keys.extend(left.payload.add_lines.keys().cloned());
    all_line_keys.extend(left.payload.remove_lines.iter().cloned());
    all_line_keys.extend(left.payload.modify_lines.keys().cloned());
    all_line_keys.extend(right.payload.add_lines.keys().cloned());
    all_line_keys.extend(right.payload.remove_lines.iter().cloned());
    all_line_keys.extend(right.payload.modify_lines.keys().cloned());

    for line_key in all_line_keys {
        if let (Some(l_add), Some(r_add)) = (
            left.payload.add_lines.get(&line_key),
            right.payload.add_lines.get(&line_key),
        ) && l_add != r_add
        {
            conflicts.push(I18nSubtitleTimingConflict {
                kind: I18nSubtitleTimingConflictKind::LineLifecycleConflict,
                subject: line_key.clone(),
                detail: format!("both patches add line '{line_key}' with differing payloads"),
            });
        }

        let left_removes = left.payload.remove_lines.contains(&line_key);
        let right_removes = right.payload.remove_lines.contains(&line_key);
        let left_mod = left.payload.modify_lines.get(&line_key);
        let right_mod = right.payload.modify_lines.get(&line_key);

        if (left_removes && right_mod.is_some()) || (right_removes && left_mod.is_some()) {
            conflicts.push(I18nSubtitleTimingConflict {
                kind: I18nSubtitleTimingConflictKind::LineLifecycleConflict,
                subject: line_key.clone(),
                detail: format!("one patch removes line '{line_key}' while the other modifies it"),
            });
        }

        if let (Some(l_delta), Some(r_delta)) = (left_mod, right_mod) {
            if let (Some(ls), Some(rs)) = (&l_delta.scene_id, &r_delta.scene_id)
                && ls != rs
            {
                conflicts.push(I18nSubtitleTimingConflict {
                    kind: I18nSubtitleTimingConflictKind::LineMetadataConflict,
                    subject: line_key.clone(),
                    detail: format!("conflicting scene_id changes: '{ls}' vs '{rs}'"),
                });
            }
            if l_delta.speaker_id != SpeakerIdChange::Unchanged
                && r_delta.speaker_id != SpeakerIdChange::Unchanged
                && l_delta.speaker_id != r_delta.speaker_id
            {
                conflicts.push(I18nSubtitleTimingConflict {
                    kind: I18nSubtitleTimingConflictKind::LineMetadataConflict,
                    subject: line_key.clone(),
                    detail: String::from("conflicting speaker_id changes on same line"),
                });
            }

            let mut all_locales = BTreeSet::new();
            all_locales.extend(l_delta.upsert_tracks.keys().cloned());
            all_locales.extend(l_delta.remove_tracks.iter().cloned());
            all_locales.extend(r_delta.upsert_tracks.keys().cloned());
            all_locales.extend(r_delta.remove_tracks.iter().cloned());

            for locale in all_locales {
                let l_up = l_delta.upsert_tracks.get(&locale);
                let r_up = r_delta.upsert_tracks.get(&locale);
                let l_rm = l_delta.remove_tracks.contains(&locale);
                let r_rm = r_delta.remove_tracks.contains(&locale);

                let track_conflict = match (l_up, r_up, l_rm, r_rm) {
                    (Some(a), Some(b), _, _) => a != b,
                    (Some(_), None, _, true) | (None, Some(_), true, _) => true,
                    _ => false,
                };
                if track_conflict {
                    conflicts.push(I18nSubtitleTimingConflict {
                        kind: I18nSubtitleTimingConflictKind::TrackTimingConflict,
                        subject: format!("{line_key}@{locale}"),
                        detail: format!(
                            "conflicting subtitle/lip-sync track mutation for line '{line_key}' locale '{locale}'"
                        ),
                    });
                }
            }
        }
    }

    let mut report = I18nSubtitleTimingConflictReport {
        schema_version: I18N_SUBTITLE_TIMING_DELTA_SCHEMA_VERSION,
        left_patch_id: left.patch_id.clone(),
        right_patch_id: right.patch_id.clone(),
        has_conflicts: !conflicts.is_empty(),
        conflicts,
        conflict_report_digest_blake3: [0_u8; 32],
    };
    report.conflict_report_digest_blake3 = compute_conflict_report_digest(&report);
    Ok(report)
}

/// 离线预检（默认安全选项）。
#[must_use]
pub fn preflight_i18n_subtitle_timing_delta(
    snapshot: &I18nSubtitleTimingSnapshot,
    patch: &I18nSubtitleTimingDeltaPatch,
) -> I18nSubtitleTimingPreflightReport {
    preflight_i18n_subtitle_timing_delta_with_options(
        snapshot,
        patch,
        &I18nSubtitleTimingApplyOptions::default(),
    )
}

/// 离线预检（带审批与安全门禁选项）。
#[must_use]
pub fn preflight_i18n_subtitle_timing_delta_with_options(
    snapshot: &I18nSubtitleTimingSnapshot,
    patch: &I18nSubtitleTimingDeltaPatch,
    options: &I18nSubtitleTimingApplyOptions,
) -> I18nSubtitleTimingPreflightReport {
    let evaluation = evaluate_delta_against_snapshot(snapshot, patch, options);
    let status = if !evaluation.issues.is_empty() {
        I18nSubtitleTimingPreflightStatus::Blocked
    } else if evaluation.idempotent_replay {
        I18nSubtitleTimingPreflightStatus::IdempotentReplay
    } else {
        I18nSubtitleTimingPreflightStatus::Ready
    };

    let mut report = I18nSubtitleTimingPreflightReport {
        schema_version: I18N_SUBTITLE_TIMING_DELTA_SCHEMA_VERSION,
        patch_id: patch.patch_id.clone(),
        status,
        touches_protected_scenes: evaluation.touches_protected_scenes,
        touches_locked_locales: evaluation.touches_locked_locales,
        issues: evaluation.issues,
        report_digest_blake3: [0_u8; 32],
    };
    report.report_digest_blake3 = compute_preflight_report_digest(&report);
    report
}

/// 详细诊断（默认安全选项）。
#[must_use]
pub fn diagnose_i18n_subtitle_timing_delta(
    snapshot: &I18nSubtitleTimingSnapshot,
    patch: &I18nSubtitleTimingDeltaPatch,
) -> I18nSubtitleTimingDiagnosticReport {
    diagnose_i18n_subtitle_timing_delta_with_options(
        snapshot,
        patch,
        &I18nSubtitleTimingApplyOptions::default(),
    )
}

/// 详细诊断（带安全选项）。
#[must_use]
pub fn diagnose_i18n_subtitle_timing_delta_with_options(
    snapshot: &I18nSubtitleTimingSnapshot,
    patch: &I18nSubtitleTimingDeltaPatch,
    options: &I18nSubtitleTimingApplyOptions,
) -> I18nSubtitleTimingDiagnosticReport {
    let evaluation = evaluate_delta_against_snapshot(snapshot, patch, options);
    let applicable = evaluation.issues.is_empty();
    let mut report = I18nSubtitleTimingDiagnosticReport {
        schema_version: I18N_SUBTITLE_TIMING_DELTA_SCHEMA_VERSION,
        patch_id: patch.patch_id.clone(),
        applicable,
        idempotent_replay: evaluation.idempotent_replay,
        issues: evaluation.issues,
        stats: patch.stats,
        diagnostic_digest_blake3: [0_u8; 32],
    };
    report.diagnostic_digest_blake3 = compute_diagnostic_report_digest(&report);
    report
}

/// 离线全量验证（默认安全选项），试算目标快照并核验目标摘要。
pub fn verify_i18n_subtitle_timing_delta(
    snapshot: &I18nSubtitleTimingSnapshot,
    patch: &I18nSubtitleTimingDeltaPatch,
) -> Result<I18nSubtitleTimingVerificationReport, I18nSubtitleTimingDeltaPatchError> {
    verify_i18n_subtitle_timing_delta_with_options(
        snapshot,
        patch,
        &I18nSubtitleTimingApplyOptions::default(),
    )
}

/// 离线全量验证（带安全选项）。
pub fn verify_i18n_subtitle_timing_delta_with_options(
    snapshot: &I18nSubtitleTimingSnapshot,
    patch: &I18nSubtitleTimingDeltaPatch,
    options: &I18nSubtitleTimingApplyOptions,
) -> Result<I18nSubtitleTimingVerificationReport, I18nSubtitleTimingDeltaPatchError> {
    let (candidate, status) = apply_delta_compute(snapshot, patch, options)?;
    let mut report = I18nSubtitleTimingVerificationReport {
        schema_version: I18N_SUBTITLE_TIMING_DELTA_SCHEMA_VERSION,
        patch_id: patch.patch_id.clone(),
        verified: true,
        idempotent_replay: status == I18nSubtitleTimingApplyStatus::IdempotentReplay,
        expected_target_digest_blake3: patch.target_snapshot_digest_blake3,
        computed_target_digest_blake3: candidate.snapshot_digest_blake3,
        verification_digest_blake3: [0_u8; 32],
    };
    report.verification_digest_blake3 = compute_verification_report_digest(&report);
    Ok(report)
}

/// 原子安全应用补丁（默认安全选项，拒绝路径零副作用）。
pub fn apply_i18n_subtitle_timing_delta(
    snapshot: &mut I18nSubtitleTimingSnapshot,
    patch: &I18nSubtitleTimingDeltaPatch,
) -> Result<I18nSubtitleTimingApplyOutcome, I18nSubtitleTimingDeltaPatchError> {
    apply_i18n_subtitle_timing_delta_with_options(
        snapshot,
        patch,
        &I18nSubtitleTimingApplyOptions::default(),
    )
}

/// 原子安全应用补丁（带安全选项，拒绝路径零副作用）。
pub fn apply_i18n_subtitle_timing_delta_with_options(
    snapshot: &mut I18nSubtitleTimingSnapshot,
    patch: &I18nSubtitleTimingDeltaPatch,
    options: &I18nSubtitleTimingApplyOptions,
) -> Result<I18nSubtitleTimingApplyOutcome, I18nSubtitleTimingDeltaPatchError> {
    let previous_revision = snapshot.revision;
    let (candidate, status) = apply_delta_compute(snapshot, patch, options)?;
    let resulting_digest_blake3 = candidate.snapshot_digest_blake3;
    let applied_revision = candidate.revision;
    if status == I18nSubtitleTimingApplyStatus::Applied {
        *snapshot = candidate;
    }
    Ok(I18nSubtitleTimingApplyOutcome {
        patch_id: patch.patch_id.clone(),
        status,
        previous_revision,
        applied_revision,
        resulting_digest_blake3,
        stats: patch.stats,
    })
}

/// 非原地原子应用补丁并返回新快照与结果。
pub fn apply_i18n_subtitle_timing_delta_cloned(
    snapshot: &I18nSubtitleTimingSnapshot,
    patch: &I18nSubtitleTimingDeltaPatch,
) -> Result<
    (I18nSubtitleTimingSnapshot, I18nSubtitleTimingApplyOutcome),
    I18nSubtitleTimingDeltaPatchError,
> {
    apply_i18n_subtitle_timing_delta_cloned_with_options(
        snapshot,
        patch,
        &I18nSubtitleTimingApplyOptions::default(),
    )
}

/// 非原地原子应用补丁（带安全选项）。
pub fn apply_i18n_subtitle_timing_delta_cloned_with_options(
    snapshot: &I18nSubtitleTimingSnapshot,
    patch: &I18nSubtitleTimingDeltaPatch,
    options: &I18nSubtitleTimingApplyOptions,
) -> Result<
    (I18nSubtitleTimingSnapshot, I18nSubtitleTimingApplyOutcome),
    I18nSubtitleTimingDeltaPatchError,
> {
    let mut cloned = snapshot.clone();
    let outcome = apply_i18n_subtitle_timing_delta_with_options(&mut cloned, patch, options)?;
    Ok((cloned, outcome))
}

/// 原子执行单步可逆回滚计划（默认安全选项，拒绝路径零副作用）。
pub fn apply_i18n_subtitle_timing_delta_rollback(
    snapshot: &mut I18nSubtitleTimingSnapshot,
    rollback_plan: &I18nSubtitleTimingRollbackPlan,
) -> Result<I18nSubtitleTimingApplyOutcome, I18nSubtitleTimingDeltaPatchError> {
    apply_i18n_subtitle_timing_delta_rollback_with_options(
        snapshot,
        rollback_plan,
        &I18nSubtitleTimingApplyOptions::default(),
    )
}

/// 原子执行单步可逆回滚计划（带安全选项）。
pub fn apply_i18n_subtitle_timing_delta_rollback_with_options(
    snapshot: &mut I18nSubtitleTimingSnapshot,
    rollback_plan: &I18nSubtitleTimingRollbackPlan,
    options: &I18nSubtitleTimingApplyOptions,
) -> Result<I18nSubtitleTimingApplyOutcome, I18nSubtitleTimingDeltaPatchError> {
    rollback_plan.validate_integrity()?;
    apply_i18n_subtitle_timing_delta_with_options(snapshot, &rollback_plan.rollback_patch, options)
}

/// 非原地执行单步可逆回滚计划。
pub fn apply_i18n_subtitle_timing_delta_rollback_cloned(
    snapshot: &I18nSubtitleTimingSnapshot,
    rollback_plan: &I18nSubtitleTimingRollbackPlan,
    options: &I18nSubtitleTimingApplyOptions,
) -> Result<
    (I18nSubtitleTimingSnapshot, I18nSubtitleTimingApplyOutcome),
    I18nSubtitleTimingDeltaPatchError,
> {
    let mut cloned = snapshot.clone();
    let outcome = apply_i18n_subtitle_timing_delta_rollback_with_options(
        &mut cloned,
        rollback_plan,
        options,
    )?;
    Ok((cloned, outcome))
}

struct DeltaEvaluation {
    idempotent_replay: bool,
    touches_protected_scenes: BTreeSet<String>,
    touches_locked_locales: BTreeSet<String>,
    issues: Vec<I18nSubtitleTimingIssue>,
}

fn evaluate_delta_against_snapshot(
    snapshot: &I18nSubtitleTimingSnapshot,
    patch: &I18nSubtitleTimingDeltaPatch,
    options: &I18nSubtitleTimingApplyOptions,
) -> DeltaEvaluation {
    let mut issues = Vec::new();
    let mut touches_protected_scenes = BTreeSet::new();
    let mut touches_locked_locales = BTreeSet::new();

    if let Err(err) = snapshot.validate() {
        issues.push(I18nSubtitleTimingIssue {
            code: I18nSubtitleTimingIssueCode::InvalidSnapshot,
            subject: snapshot.workspace_id.clone(),
            message: err.to_string(),
        });
    }
    if let Err(err) = patch.validate_integrity() {
        issues.push(I18nSubtitleTimingIssue {
            code: I18nSubtitleTimingIssueCode::InvalidPatchIntegrity,
            subject: patch.patch_id.clone(),
            message: err.to_string(),
        });
    }

    if let Some(token) = &options.approval_token
        && let Err(err) = validate_subtitle_approval_token(token)
    {
        issues.push(I18nSubtitleTimingIssue {
            code: I18nSubtitleTimingIssueCode::InvalidApprovalToken,
            subject: String::from("approval_token"),
            message: err.to_string(),
        });
    }

    if snapshot.workspace_id != patch.workspace_id {
        issues.push(I18nSubtitleTimingIssue {
            code: I18nSubtitleTimingIssueCode::WorkspaceMismatch,
            subject: patch.workspace_id.clone(),
            message: format!(
                "workspace_id mismatch: snapshot '{}', patch '{}'",
                snapshot.workspace_id, patch.workspace_id
            ),
        });
    }

    let is_idempotent_replay = snapshot.workspace_id == patch.workspace_id
        && snapshot.revision == patch.target_revision
        && snapshot.snapshot_digest_blake3 == patch.target_snapshot_digest_blake3;

    if is_idempotent_replay {
        if !options.allow_idempotent_replay {
            issues.push(I18nSubtitleTimingIssue {
                code: I18nSubtitleTimingIssueCode::IdempotentReplayDisallowed,
                subject: patch.patch_id.clone(),
                message: format!(
                    "snapshot already at target revision {} and idempotent replay is disabled",
                    patch.target_revision
                ),
            });
        }
        return DeltaEvaluation {
            idempotent_replay: true,
            touches_protected_scenes,
            touches_locked_locales,
            issues,
        };
    }

    if snapshot.revision != patch.base_revision {
        issues.push(I18nSubtitleTimingIssue {
            code: I18nSubtitleTimingIssueCode::RevisionConflict,
            subject: patch.patch_id.clone(),
            message: format!(
                "expected base revision {}, found {}",
                patch.base_revision, snapshot.revision
            ),
        });
    }
    if snapshot.snapshot_digest_blake3 != patch.base_snapshot_digest_blake3 {
        issues.push(I18nSubtitleTimingIssue {
            code: I18nSubtitleTimingIssueCode::BaselineDrift,
            subject: patch.patch_id.clone(),
            message: format!(
                "expected base digest {}, found {}",
                hex32_serde::encode_hex32(&patch.base_snapshot_digest_blake3),
                hex32_serde::encode_hex32(&snapshot.snapshot_digest_blake3)
            ),
        });
    }

    collect_protected_and_locked_touches(
        snapshot,
        &patch.payload,
        &mut touches_protected_scenes,
        &mut touches_locked_locales,
    );

    let has_valid_approval = options
        .approval_token
        .as_deref()
        .is_some_and(|t| validate_subtitle_approval_token(t).is_ok());

    if !touches_protected_scenes.is_empty()
        && !(options.allow_protected_scene_mutation && has_valid_approval)
    {
        for scene_id in &touches_protected_scenes {
            issues.push(I18nSubtitleTimingIssue {
                code: I18nSubtitleTimingIssueCode::ProtectedSceneMutationBlocked,
                subject: scene_id.clone(),
                message: format!(
                    "protected scene '{scene_id}' mutation requires allow_protected_scene_mutation + valid approval_token"
                ),
            });
        }
    }

    if !touches_locked_locales.is_empty()
        && !(options.allow_locked_locale_mutation && has_valid_approval)
    {
        for locale in &touches_locked_locales {
            issues.push(I18nSubtitleTimingIssue {
                code: I18nSubtitleTimingIssueCode::LockedLocaleMutationBlocked,
                subject: locale.clone(),
                message: format!(
                    "locked locale '{locale}' mutation requires allow_locked_locale_mutation + valid approval_token"
                ),
            });
        }
    }

    if issues.is_empty() {
        match apply_payload_to_clone(snapshot, patch) {
            Ok(candidate) => {
                if candidate.snapshot_digest_blake3 != patch.target_snapshot_digest_blake3 {
                    issues.push(I18nSubtitleTimingIssue {
                        code: I18nSubtitleTimingIssueCode::TargetDigestMismatch,
                        subject: patch.patch_id.clone(),
                        message: format!(
                            "computed target digest {} != patch target digest {}",
                            hex32_serde::encode_hex32(&candidate.snapshot_digest_blake3),
                            hex32_serde::encode_hex32(&patch.target_snapshot_digest_blake3)
                        ),
                    });
                }
            }
            Err(err) => {
                let code = match &err {
                    I18nSubtitleTimingDeltaPatchError::InvalidTrackTiming { .. } => {
                        I18nSubtitleTimingIssueCode::InvalidTrackTiming
                    }
                    I18nSubtitleTimingDeltaPatchError::PatchConsistencyViolation { detail }
                        if detail.contains("already exists") =>
                    {
                        I18nSubtitleTimingIssueCode::DuplicateLineAddition
                    }
                    I18nSubtitleTimingDeltaPatchError::PatchConsistencyViolation { detail }
                        if detail.contains("missing track") =>
                    {
                        I18nSubtitleTimingIssueCode::MissingTargetTrack
                    }
                    _ => I18nSubtitleTimingIssueCode::MissingTargetLine,
                };
                issues.push(I18nSubtitleTimingIssue {
                    code,
                    subject: patch.patch_id.clone(),
                    message: err.to_string(),
                });
            }
        }
    }

    DeltaEvaluation {
        idempotent_replay: false,
        touches_protected_scenes,
        touches_locked_locales,
        issues,
    }
}

fn collect_protected_and_locked_touches(
    snapshot: &I18nSubtitleTimingSnapshot,
    payload: &I18nSubtitleTimingDeltaPayload,
    touches_protected_scenes: &mut BTreeSet<String>,
    touches_locked_locales: &mut BTreeSet<String>,
) {
    for scene_id in &payload.remove_protected_scene_ids {
        if snapshot.protected_scene_ids.contains(scene_id) {
            touches_protected_scenes.insert(scene_id.clone());
        }
    }
    for locale in &payload.remove_locked_locales {
        if snapshot.locked_locales.contains(locale) {
            touches_locked_locales.insert(locale.clone());
        }
    }

    for entry in payload.add_lines.values() {
        if snapshot.protected_scene_ids.contains(&entry.scene_id) {
            touches_protected_scenes.insert(entry.scene_id.clone());
        }
        for locale in entry.tracks.keys() {
            if snapshot.locked_locales.contains(locale) {
                touches_locked_locales.insert(locale.clone());
            }
        }
    }

    for line_key in &payload.remove_lines {
        if let Some(existing) = snapshot.lines.get(line_key) {
            if snapshot.protected_scene_ids.contains(&existing.scene_id) {
                touches_protected_scenes.insert(existing.scene_id.clone());
            }
            for locale in existing.tracks.keys() {
                if snapshot.locked_locales.contains(locale) {
                    touches_locked_locales.insert(locale.clone());
                }
            }
        }
    }

    for (line_key, delta) in &payload.modify_lines {
        if let Some(existing) = snapshot.lines.get(line_key)
            && snapshot.protected_scene_ids.contains(&existing.scene_id)
        {
            touches_protected_scenes.insert(existing.scene_id.clone());
        }
        if let Some(new_scene_id) = &delta.scene_id
            && snapshot.protected_scene_ids.contains(new_scene_id)
        {
            touches_protected_scenes.insert(new_scene_id.clone());
        }
        for locale in delta.upsert_tracks.keys().chain(delta.remove_tracks.iter()) {
            if snapshot.locked_locales.contains(locale) {
                touches_locked_locales.insert(locale.clone());
            }
        }
    }
}

fn apply_delta_compute(
    snapshot: &I18nSubtitleTimingSnapshot,
    patch: &I18nSubtitleTimingDeltaPatch,
    options: &I18nSubtitleTimingApplyOptions,
) -> Result<
    (I18nSubtitleTimingSnapshot, I18nSubtitleTimingApplyStatus),
    I18nSubtitleTimingDeltaPatchError,
> {
    snapshot.validate()?;
    patch.validate_integrity()?;

    if let Some(token) = &options.approval_token {
        validate_subtitle_approval_token(token)?;
    }

    if snapshot.workspace_id != patch.workspace_id {
        return Err(I18nSubtitleTimingDeltaPatchError::WorkspaceMismatch {
            expected: snapshot.workspace_id.clone(),
            found: patch.workspace_id.clone(),
        });
    }

    if snapshot.revision == patch.target_revision
        && snapshot.snapshot_digest_blake3 == patch.target_snapshot_digest_blake3
    {
        if options.allow_idempotent_replay {
            return Ok((
                snapshot.clone(),
                I18nSubtitleTimingApplyStatus::IdempotentReplay,
            ));
        }
        return Err(
            I18nSubtitleTimingDeltaPatchError::IdempotentReplayRejected {
                patch_id: patch.patch_id.clone(),
                revision: snapshot.revision,
            },
        );
    }

    if snapshot.revision != patch.base_revision {
        return Err(I18nSubtitleTimingDeltaPatchError::RevisionConflict {
            expected_base: patch.base_revision,
            actual_base: snapshot.revision,
            target: patch.target_revision,
        });
    }

    if snapshot.snapshot_digest_blake3 != patch.base_snapshot_digest_blake3 {
        return Err(I18nSubtitleTimingDeltaPatchError::BaselineDrift {
            expected_digest: patch.base_snapshot_digest_blake3,
            actual_digest: snapshot.snapshot_digest_blake3,
        });
    }

    let mut touches_protected_scenes = BTreeSet::new();
    let mut touches_locked_locales = BTreeSet::new();
    collect_protected_and_locked_touches(
        snapshot,
        &patch.payload,
        &mut touches_protected_scenes,
        &mut touches_locked_locales,
    );

    let has_approval = options.approval_token.is_some();
    if let Some(scene_id) = touches_protected_scenes.iter().next()
        && !(options.allow_protected_scene_mutation && has_approval)
    {
        return Err(I18nSubtitleTimingDeltaPatchError::SafetyGateBlocked {
            code: I18nSubtitleTimingIssueCode::ProtectedSceneMutationBlocked,
            detail: format!(
                "protected scene '{scene_id}' cannot be mutated without allow_protected_scene_mutation and approval_token"
            ),
        });
    }
    if let Some(locale) = touches_locked_locales.iter().next()
        && !(options.allow_locked_locale_mutation && has_approval)
    {
        return Err(I18nSubtitleTimingDeltaPatchError::SafetyGateBlocked {
            code: I18nSubtitleTimingIssueCode::LockedLocaleMutationBlocked,
            detail: format!(
                "locked locale '{locale}' cannot be mutated without allow_locked_locale_mutation and approval_token"
            ),
        });
    }

    let candidate = apply_payload_to_clone(snapshot, patch)?;
    if candidate.snapshot_digest_blake3 != patch.target_snapshot_digest_blake3 {
        return Err(I18nSubtitleTimingDeltaPatchError::DigestMismatch {
            kind: "target_snapshot",
            expected: patch.target_snapshot_digest_blake3,
            found: candidate.snapshot_digest_blake3,
        });
    }

    Ok((candidate, I18nSubtitleTimingApplyStatus::Applied))
}

fn apply_payload_to_clone(
    snapshot: &I18nSubtitleTimingSnapshot,
    patch: &I18nSubtitleTimingDeltaPatch,
) -> Result<I18nSubtitleTimingSnapshot, I18nSubtitleTimingDeltaPatchError> {
    let mut candidate = snapshot.clone();
    candidate.revision = patch.target_revision;

    if let Some(default_locale) = &patch.payload.default_locale_change {
        candidate.default_locale = validate_subtitle_timing_locale(default_locale)?;
    }

    for scene_id in &patch.payload.remove_protected_scene_ids {
        candidate.protected_scene_ids.remove(scene_id);
    }
    for scene_id in &patch.payload.add_protected_scene_ids {
        candidate.protected_scene_ids.insert(scene_id.clone());
    }

    for locale in &patch.payload.remove_locked_locales {
        candidate.locked_locales.remove(locale);
    }
    for locale in &patch.payload.add_locked_locales {
        candidate.locked_locales.insert(locale.clone());
    }

    for line_key in &patch.payload.remove_lines {
        if candidate.lines.remove(line_key).is_none() {
            return Err(
                I18nSubtitleTimingDeltaPatchError::PatchConsistencyViolation {
                    detail: format!("cannot remove missing line '{line_key}'"),
                },
            );
        }
    }

    for (line_key, entry) in &patch.payload.add_lines {
        if candidate.lines.contains_key(line_key) {
            return Err(
                I18nSubtitleTimingDeltaPatchError::PatchConsistencyViolation {
                    detail: format!("cannot add line '{line_key}': already exists"),
                },
            );
        }
        candidate.lines.insert(line_key.clone(), entry.clone());
    }

    for (line_key, delta) in &patch.payload.modify_lines {
        let entry = candidate.lines.get_mut(line_key).ok_or_else(|| {
            I18nSubtitleTimingDeltaPatchError::PatchConsistencyViolation {
                detail: format!("cannot modify missing line '{line_key}'"),
            }
        })?;
        if let Some(scene_id) = &delta.scene_id {
            entry.scene_id = scene_id.clone();
        }
        match &delta.speaker_id {
            SpeakerIdChange::Unchanged => {}
            SpeakerIdChange::Set(speaker) => entry.speaker_id = Some(speaker.clone()),
            SpeakerIdChange::Clear => entry.speaker_id = None,
        }
        for locale in &delta.remove_tracks {
            if entry.tracks.remove(locale).is_none() {
                return Err(
                    I18nSubtitleTimingDeltaPatchError::PatchConsistencyViolation {
                        detail: format!(
                            "cannot remove missing track '{locale}' from line '{line_key}'"
                        ),
                    },
                );
            }
        }
        for (locale, track) in &delta.upsert_tracks {
            entry.tracks.insert(locale.clone(), track.clone());
        }
    }

    validate_snapshot_body(&candidate)?;
    candidate.snapshot_digest_blake3 = compute_snapshot_digest(&candidate);
    Ok(candidate)
}

fn validate_snapshot_body(
    snapshot: &I18nSubtitleTimingSnapshot,
) -> Result<(), I18nSubtitleTimingDeltaPatchError> {
    if snapshot.schema_version != I18N_SUBTITLE_TIMING_DELTA_SCHEMA_VERSION {
        return Err(
            I18nSubtitleTimingDeltaPatchError::UnsupportedSchemaVersion {
                kind: "snapshot",
                expected: I18N_SUBTITLE_TIMING_DELTA_SCHEMA_VERSION,
                found: snapshot.schema_version,
            },
        );
    }
    validate_subtitle_timing_id(
        "workspace_id",
        &snapshot.workspace_id,
        MAX_SUBTITLE_TIMING_WORKSPACE_ID_LEN,
    )?;
    let normalized_default = validate_subtitle_timing_locale(&snapshot.default_locale)?;
    if normalized_default != snapshot.default_locale {
        return Err(I18nSubtitleTimingDeltaPatchError::InvalidLocaleTag {
            locale: snapshot.default_locale.clone(),
            reason: format!("expected canonical BCP-47 tag '{normalized_default}'"),
        });
    }

    if snapshot.protected_scene_ids.len() > MAX_PROTECTED_SCENE_IDS {
        return Err(I18nSubtitleTimingDeltaPatchError::LimitExceeded {
            field: "protected_scene_ids",
            limit: MAX_PROTECTED_SCENE_IDS,
            found: snapshot.protected_scene_ids.len(),
        });
    }
    for scene_id in &snapshot.protected_scene_ids {
        validate_narrative_scene_id(scene_id).map_err(|err| {
            I18nSubtitleTimingDeltaPatchError::InvalidIdentifier {
                field: "protected_scene_id",
                value: scene_id.clone(),
                reason: err.to_string(),
            }
        })?;
    }

    if snapshot.locked_locales.len() > MAX_LOCKED_LOCALES {
        return Err(I18nSubtitleTimingDeltaPatchError::LimitExceeded {
            field: "locked_locales",
            limit: MAX_LOCKED_LOCALES,
            found: snapshot.locked_locales.len(),
        });
    }
    for locale in &snapshot.locked_locales {
        let norm = validate_subtitle_timing_locale(locale)?;
        if &norm != locale {
            return Err(I18nSubtitleTimingDeltaPatchError::InvalidLocaleTag {
                locale: locale.clone(),
                reason: format!("expected canonical BCP-47 tag '{norm}'"),
            });
        }
    }

    if snapshot.lines.len() > MAX_SUBTITLE_TIMING_LINES {
        return Err(I18nSubtitleTimingDeltaPatchError::LimitExceeded {
            field: "lines",
            limit: MAX_SUBTITLE_TIMING_LINES,
            found: snapshot.lines.len(),
        });
    }

    for (line_key, entry) in &snapshot.lines {
        if &entry.line_key != line_key {
            return Err(I18nSubtitleTimingDeltaPatchError::InvalidIdentifier {
                field: "line_key",
                value: entry.line_key.clone(),
                reason: format!("must match map key '{line_key}'"),
            });
        }
        validate_line_entry(entry)?;
    }
    Ok(())
}

fn validate_line_entry(
    entry: &SubtitleTimingLineEntry,
) -> Result<(), I18nSubtitleTimingDeltaPatchError> {
    validate_narrative_line_key(&entry.line_key).map_err(|err| {
        I18nSubtitleTimingDeltaPatchError::InvalidIdentifier {
            field: "line_key",
            value: entry.line_key.clone(),
            reason: err.to_string(),
        }
    })?;
    validate_narrative_scene_id(&entry.scene_id).map_err(|err| {
        I18nSubtitleTimingDeltaPatchError::InvalidIdentifier {
            field: "scene_id",
            value: entry.scene_id.clone(),
            reason: err.to_string(),
        }
    })?;
    if let Some(speaker_id) = &entry.speaker_id {
        validate_subtitle_timing_id("speaker_id", speaker_id, MAX_SUBTITLE_TIMING_SPEAKER_ID_LEN)?;
    }
    if entry.tracks.len() > MAX_SUBTITLE_TRACKS_PER_LINE {
        return Err(I18nSubtitleTimingDeltaPatchError::LimitExceeded {
            field: "tracks",
            limit: MAX_SUBTITLE_TRACKS_PER_LINE,
            found: entry.tracks.len(),
        });
    }
    for (locale_key, track) in &entry.tracks {
        if &track.locale_tag != locale_key {
            return Err(I18nSubtitleTimingDeltaPatchError::InvalidLocaleTag {
                locale: track.locale_tag.clone(),
                reason: format!("must match track map key '{locale_key}'"),
            });
        }
        validate_track_timing(&entry.line_key, track)?;
    }
    Ok(())
}

fn validate_track_timing(
    line_key: &str,
    track: &SubtitleTrackTimingSpec,
) -> Result<(), I18nSubtitleTimingDeltaPatchError> {
    let norm = validate_subtitle_timing_locale(&track.locale_tag)?;
    if norm != track.locale_tag {
        return Err(I18nSubtitleTimingDeltaPatchError::InvalidLocaleTag {
            locale: track.locale_tag.clone(),
            reason: format!("expected canonical BCP-47 tag '{norm}'"),
        });
    }
    if track.track_duration_ms > MAX_SUBTITLE_TRACK_DURATION_MS {
        return Err(I18nSubtitleTimingDeltaPatchError::InvalidTrackTiming {
            line_key: line_key.to_string(),
            locale_tag: track.locale_tag.clone(),
            reason: format!(
                "track_duration_ms {} exceeds limit {MAX_SUBTITLE_TRACK_DURATION_MS}",
                track.track_duration_ms
            ),
        });
    }
    if track.max_lines == 0 || track.max_lines > MAX_SUBTITLE_LINE_COUNT {
        return Err(I18nSubtitleTimingDeltaPatchError::InvalidTrackTiming {
            line_key: line_key.to_string(),
            locale_tag: track.locale_tag.clone(),
            reason: format!("max_lines must be in 1..={MAX_SUBTITLE_LINE_COUNT}"),
        });
    }
    if track.max_cps_bps == 0 || track.max_cps_bps > MAX_SUBTITLE_CPS_BPS_LIMIT {
        return Err(I18nSubtitleTimingDeltaPatchError::InvalidTrackTiming {
            line_key: line_key.to_string(),
            locale_tag: track.locale_tag.clone(),
            reason: format!("max_cps_bps must be in 1..={MAX_SUBTITLE_CPS_BPS_LIMIT}"),
        });
    }
    if track.min_gap_ms > MAX_SUBTITLE_MIN_GAP_MS {
        return Err(I18nSubtitleTimingDeltaPatchError::InvalidTrackTiming {
            line_key: line_key.to_string(),
            locale_tag: track.locale_tag.clone(),
            reason: format!("min_gap_ms must be <= {MAX_SUBTITLE_MIN_GAP_MS}"),
        });
    }
    if track.subtitle_cues.len() > MAX_SUBTITLE_CUES_PER_TRACK {
        return Err(I18nSubtitleTimingDeltaPatchError::LimitExceeded {
            field: "subtitle_cues",
            limit: MAX_SUBTITLE_CUES_PER_TRACK,
            found: track.subtitle_cues.len(),
        });
    }
    if track.lip_sync_cues.len() > MAX_LIP_SYNC_CUES_PER_TRACK {
        return Err(I18nSubtitleTimingDeltaPatchError::LimitExceeded {
            field: "lip_sync_cues",
            limit: MAX_LIP_SYNC_CUES_PER_TRACK,
            found: track.lip_sync_cues.len(),
        });
    }

    if track.track_duration_ms == 0
        && (!track.subtitle_cues.is_empty() || !track.lip_sync_cues.is_empty())
    {
        return Err(I18nSubtitleTimingDeltaPatchError::InvalidTrackTiming {
            line_key: line_key.to_string(),
            locale_tag: track.locale_tag.clone(),
            reason: String::from("track_duration_ms must be > 0 when cues are present"),
        });
    }

    let mut prev_end_ms: Option<u32> = None;
    for (idx, cue_entry) in track.subtitle_cues.iter().enumerate() {
        validate_i18n_key(&cue_entry.cue.subtitle_key).map_err(|err| {
            I18nSubtitleTimingDeltaPatchError::InvalidTrackTiming {
                line_key: line_key.to_string(),
                locale_tag: track.locale_tag.clone(),
                reason: format!("subtitle cue #{idx} invalid key: {err}"),
            }
        })?;
        if cue_entry.cue.start_ms >= cue_entry.cue.end_ms {
            return Err(I18nSubtitleTimingDeltaPatchError::InvalidTrackTiming {
                line_key: line_key.to_string(),
                locale_tag: track.locale_tag.clone(),
                reason: format!(
                    "subtitle cue #{idx} has inverted or zero range {}..{}",
                    cue_entry.cue.start_ms, cue_entry.cue.end_ms
                ),
            });
        }
        if cue_entry.cue.end_ms > track.track_duration_ms {
            return Err(I18nSubtitleTimingDeltaPatchError::InvalidTrackTiming {
                line_key: line_key.to_string(),
                locale_tag: track.locale_tag.clone(),
                reason: format!(
                    "subtitle cue #{idx} end_ms {} exceeds track_duration_ms {}",
                    cue_entry.cue.end_ms, track.track_duration_ms
                ),
            });
        }
        if cue_entry.line_count == 0 || cue_entry.line_count > track.max_lines {
            return Err(I18nSubtitleTimingDeltaPatchError::InvalidTrackTiming {
                line_key: line_key.to_string(),
                locale_tag: track.locale_tag.clone(),
                reason: format!(
                    "subtitle cue #{idx} line_count {} outside 1..={}",
                    cue_entry.line_count, track.max_lines
                ),
            });
        }
        let duration_ms = u128::from(cue_entry.cue.end_ms - cue_entry.cue.start_ms);
        let lhs = u128::from(cue_entry.char_count).saturating_mul(100_000);
        let rhs = u128::from(track.max_cps_bps).saturating_mul(duration_ms);
        if lhs > rhs {
            return Err(I18nSubtitleTimingDeltaPatchError::InvalidTrackTiming {
                line_key: line_key.to_string(),
                locale_tag: track.locale_tag.clone(),
                reason: format!(
                    "subtitle cue #{idx} exceeds max_cps_bps {} (char_count={}, duration_ms={duration_ms})",
                    track.max_cps_bps, cue_entry.char_count
                ),
            });
        }
        if let Some(prev_end) = prev_end_ms {
            if cue_entry.cue.start_ms < prev_end {
                return Err(I18nSubtitleTimingDeltaPatchError::InvalidTrackTiming {
                    line_key: line_key.to_string(),
                    locale_tag: track.locale_tag.clone(),
                    reason: format!(
                        "subtitle cue #{idx} start_ms {} overlaps previous end_ms {prev_end}",
                        cue_entry.cue.start_ms
                    ),
                });
            }
            let gap = cue_entry.cue.start_ms - prev_end;
            if gap < track.min_gap_ms {
                return Err(I18nSubtitleTimingDeltaPatchError::InvalidTrackTiming {
                    line_key: line_key.to_string(),
                    locale_tag: track.locale_tag.clone(),
                    reason: format!(
                        "subtitle cue #{idx} gap {gap}ms is smaller than min_gap_ms {}ms",
                        track.min_gap_ms
                    ),
                });
            }
        }
        prev_end_ms = Some(cue_entry.cue.end_ms);
    }

    let mut prev_lip_at_ms: Option<u32> = None;
    for (idx, lip) in track.lip_sync_cues.iter().enumerate() {
        if lip.duration_ms == 0 {
            return Err(I18nSubtitleTimingDeltaPatchError::InvalidTrackTiming {
                line_key: line_key.to_string(),
                locale_tag: track.locale_tag.clone(),
                reason: format!("lip_sync cue #{idx} duration_ms must be > 0"),
            });
        }
        if lip.weight_permille > MAX_LIP_SYNC_WEIGHT_PERMILLE {
            return Err(I18nSubtitleTimingDeltaPatchError::InvalidTrackTiming {
                line_key: line_key.to_string(),
                locale_tag: track.locale_tag.clone(),
                reason: format!(
                    "lip_sync cue #{idx} weight_permille {} exceeds {MAX_LIP_SYNC_WEIGHT_PERMILLE}",
                    lip.weight_permille
                ),
            });
        }
        let end_ms = lip.at_ms.checked_add(lip.duration_ms).ok_or_else(|| {
            I18nSubtitleTimingDeltaPatchError::InvalidTrackTiming {
                line_key: line_key.to_string(),
                locale_tag: track.locale_tag.clone(),
                reason: format!("lip_sync cue #{idx} timestamp overflow"),
            }
        })?;
        if end_ms > track.track_duration_ms {
            return Err(I18nSubtitleTimingDeltaPatchError::InvalidTrackTiming {
                line_key: line_key.to_string(),
                locale_tag: track.locale_tag.clone(),
                reason: format!(
                    "lip_sync cue #{idx} end_ms {end_ms} exceeds track_duration_ms {}",
                    track.track_duration_ms
                ),
            });
        }
        if let Some(prev_at) = prev_lip_at_ms
            && lip.at_ms < prev_at
        {
            return Err(I18nSubtitleTimingDeltaPatchError::InvalidTrackTiming {
                line_key: line_key.to_string(),
                locale_tag: track.locale_tag.clone(),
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

fn validate_payload_syntax(
    payload: &I18nSubtitleTimingDeltaPayload,
) -> Result<(), I18nSubtitleTimingDeltaPatchError> {
    if let Some(locale) = &payload.default_locale_change {
        let norm = validate_subtitle_timing_locale(locale)?;
        if &norm != locale {
            return Err(I18nSubtitleTimingDeltaPatchError::InvalidLocaleTag {
                locale: locale.clone(),
                reason: format!("expected canonical BCP-47 tag '{norm}'"),
            });
        }
    }
    for scene_id in payload
        .add_protected_scene_ids
        .iter()
        .chain(payload.remove_protected_scene_ids.iter())
    {
        validate_narrative_scene_id(scene_id).map_err(|err| {
            I18nSubtitleTimingDeltaPatchError::InvalidIdentifier {
                field: "protected_scene_id",
                value: scene_id.clone(),
                reason: err.to_string(),
            }
        })?;
    }
    if !payload
        .add_protected_scene_ids
        .is_disjoint(&payload.remove_protected_scene_ids)
    {
        return Err(
            I18nSubtitleTimingDeltaPatchError::PatchConsistencyViolation {
                detail: String::from(
                    "add_protected_scene_ids and remove_protected_scene_ids must be disjoint",
                ),
            },
        );
    }
    for locale in payload
        .add_locked_locales
        .iter()
        .chain(payload.remove_locked_locales.iter())
    {
        let norm = validate_subtitle_timing_locale(locale)?;
        if &norm != locale {
            return Err(I18nSubtitleTimingDeltaPatchError::InvalidLocaleTag {
                locale: locale.clone(),
                reason: format!("expected canonical BCP-47 tag '{norm}'"),
            });
        }
    }
    if !payload
        .add_locked_locales
        .is_disjoint(&payload.remove_locked_locales)
    {
        return Err(
            I18nSubtitleTimingDeltaPatchError::PatchConsistencyViolation {
                detail: String::from(
                    "add_locked_locales and remove_locked_locales must be disjoint",
                ),
            },
        );
    }
    for (line_key, entry) in &payload.add_lines {
        if &entry.line_key != line_key {
            return Err(I18nSubtitleTimingDeltaPatchError::InvalidIdentifier {
                field: "line_key",
                value: entry.line_key.clone(),
                reason: format!("must match map key '{line_key}'"),
            });
        }
        if payload.remove_lines.contains(line_key) || payload.modify_lines.contains_key(line_key) {
            return Err(
                I18nSubtitleTimingDeltaPatchError::PatchConsistencyViolation {
                    detail: format!("line '{line_key}' appears in multiple delta sections"),
                },
            );
        }
        validate_line_entry(entry)?;
    }
    for line_key in &payload.remove_lines {
        validate_narrative_line_key(line_key).map_err(|err| {
            I18nSubtitleTimingDeltaPatchError::InvalidIdentifier {
                field: "line_key",
                value: line_key.clone(),
                reason: err.to_string(),
            }
        })?;
        if payload.modify_lines.contains_key(line_key) {
            return Err(
                I18nSubtitleTimingDeltaPatchError::PatchConsistencyViolation {
                    detail: format!("line '{line_key}' cannot be both removed and modified"),
                },
            );
        }
    }
    for (line_key, delta) in &payload.modify_lines {
        validate_narrative_line_key(line_key).map_err(|err| {
            I18nSubtitleTimingDeltaPatchError::InvalidIdentifier {
                field: "line_key",
                value: line_key.clone(),
                reason: err.to_string(),
            }
        })?;
        if let Some(scene_id) = &delta.scene_id {
            validate_narrative_scene_id(scene_id).map_err(|err| {
                I18nSubtitleTimingDeltaPatchError::InvalidIdentifier {
                    field: "scene_id",
                    value: scene_id.clone(),
                    reason: err.to_string(),
                }
            })?;
        }
        if let SpeakerIdChange::Set(speaker_id) = &delta.speaker_id {
            validate_subtitle_timing_id(
                "speaker_id",
                speaker_id,
                MAX_SUBTITLE_TIMING_SPEAKER_ID_LEN,
            )?;
        }
        for (locale_key, track) in &delta.upsert_tracks {
            if &track.locale_tag != locale_key {
                return Err(I18nSubtitleTimingDeltaPatchError::InvalidLocaleTag {
                    locale: track.locale_tag.clone(),
                    reason: format!("must match upsert_tracks map key '{locale_key}'"),
                });
            }
            if delta.remove_tracks.contains(locale_key) {
                return Err(
                    I18nSubtitleTimingDeltaPatchError::PatchConsistencyViolation {
                        detail: format!(
                            "track '{locale_key}' on line '{line_key}' cannot be both upserted and removed"
                        ),
                    },
                );
            }
            validate_track_timing(line_key, track)?;
        }
        for locale in &delta.remove_tracks {
            let norm = validate_subtitle_timing_locale(locale)?;
            if &norm != locale {
                return Err(I18nSubtitleTimingDeltaPatchError::InvalidLocaleTag {
                    locale: locale.clone(),
                    reason: format!("expected canonical BCP-47 tag '{norm}'"),
                });
            }
        }
    }
    Ok(())
}

fn compute_delta_stats(payload: &I18nSubtitleTimingDeltaPayload) -> I18nSubtitleTimingDeltaStats {
    let mut upserted_tracks: u32 = 0;
    let mut removed_tracks: u32 = 0;
    for entry in payload.add_lines.values() {
        upserted_tracks = upserted_tracks.saturating_add(entry.tracks.len() as u32);
    }
    for delta in payload.modify_lines.values() {
        upserted_tracks = upserted_tracks.saturating_add(delta.upsert_tracks.len() as u32);
        removed_tracks = removed_tracks.saturating_add(delta.remove_tracks.len() as u32);
    }
    I18nSubtitleTimingDeltaStats {
        added_lines: payload.add_lines.len() as u32,
        removed_lines: payload.remove_lines.len() as u32,
        modified_lines: payload.modify_lines.len() as u32,
        upserted_tracks,
        removed_tracks,
        protected_scene_changes: (payload.add_protected_scene_ids.len()
            + payload.remove_protected_scene_ids.len()) as u32,
        locked_locale_changes: (payload.add_locked_locales.len()
            + payload.remove_locked_locales.len()) as u32,
        default_locale_changed: payload.default_locale_change.is_some(),
    }
}

fn hash_str(hasher: &mut blake3::Hasher, value: &str) {
    hasher.update(&(value.len() as u64).to_le_bytes());
    hasher.update(value.as_bytes());
}

fn hash_opt_str(hasher: &mut blake3::Hasher, value: Option<&str>) {
    match value {
        Some(text) => {
            hasher.update(&[1]);
            hash_str(hasher, text);
        }
        None => {
            hasher.update(&[0]);
        }
    }
}

fn hash_track(hasher: &mut blake3::Hasher, track: &SubtitleTrackTimingSpec) {
    hash_str(hasher, &track.locale_tag);
    hasher.update(&track.track_duration_ms.to_le_bytes());
    hasher.update(&[track.max_lines]);
    hasher.update(&track.max_cps_bps.to_le_bytes());
    hasher.update(&track.min_gap_ms.to_le_bytes());

    hasher.update(&(track.subtitle_cues.len() as u64).to_le_bytes());
    for cue in &track.subtitle_cues {
        hasher.update(&cue.cue.start_ms.to_le_bytes());
        hasher.update(&cue.cue.end_ms.to_le_bytes());
        hash_str(hasher, &cue.cue.subtitle_key);
        hasher.update(&[cue.line_count]);
        hasher.update(&cue.char_count.to_le_bytes());
    }

    hasher.update(&(track.lip_sync_cues.len() as u64).to_le_bytes());
    for lip in &track.lip_sync_cues {
        hasher.update(&lip.at_ms.to_le_bytes());
        hasher.update(&lip.duration_ms.to_le_bytes());
        hash_str(hasher, lip.viseme.as_str());
        hasher.update(&lip.weight_permille.to_le_bytes());
    }
}

fn hash_line_entry(hasher: &mut blake3::Hasher, entry: &SubtitleTimingLineEntry) {
    hash_str(hasher, &entry.line_key);
    hash_str(hasher, &entry.scene_id);
    hash_opt_str(hasher, entry.speaker_id.as_deref());
    hasher.update(&(entry.tracks.len() as u64).to_le_bytes());
    for (locale, track) in &entry.tracks {
        hash_str(hasher, locale);
        hash_track(hasher, track);
    }
}

fn compute_snapshot_digest(snapshot: &I18nSubtitleTimingSnapshot) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(I18N_SUBTITLE_TIMING_SNAPSHOT_DIGEST_DOMAIN);
    hasher.update(&snapshot.schema_version.to_le_bytes());
    hash_str(&mut hasher, &snapshot.workspace_id);
    hash_str(&mut hasher, &snapshot.default_locale);
    hasher.update(&snapshot.revision.to_le_bytes());

    hasher.update(&(snapshot.protected_scene_ids.len() as u64).to_le_bytes());
    for scene_id in &snapshot.protected_scene_ids {
        hash_str(&mut hasher, scene_id);
    }

    hasher.update(&(snapshot.locked_locales.len() as u64).to_le_bytes());
    for locale in &snapshot.locked_locales {
        hash_str(&mut hasher, locale);
    }

    hasher.update(&(snapshot.lines.len() as u64).to_le_bytes());
    for (line_key, entry) in &snapshot.lines {
        hash_str(&mut hasher, line_key);
        hash_line_entry(&mut hasher, entry);
    }

    *hasher.finalize().as_bytes()
}

fn compute_delta_payload_digest(payload: &I18nSubtitleTimingDeltaPayload) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(I18N_SUBTITLE_TIMING_DELTA_PAYLOAD_DIGEST_DOMAIN);
    hash_opt_str(&mut hasher, payload.default_locale_change.as_deref());

    hasher.update(&(payload.add_protected_scene_ids.len() as u64).to_le_bytes());
    for s in &payload.add_protected_scene_ids {
        hash_str(&mut hasher, s);
    }
    hasher.update(&(payload.remove_protected_scene_ids.len() as u64).to_le_bytes());
    for s in &payload.remove_protected_scene_ids {
        hash_str(&mut hasher, s);
    }

    hasher.update(&(payload.add_locked_locales.len() as u64).to_le_bytes());
    for l in &payload.add_locked_locales {
        hash_str(&mut hasher, l);
    }
    hasher.update(&(payload.remove_locked_locales.len() as u64).to_le_bytes());
    for l in &payload.remove_locked_locales {
        hash_str(&mut hasher, l);
    }

    hasher.update(&(payload.add_lines.len() as u64).to_le_bytes());
    for (k, entry) in &payload.add_lines {
        hash_str(&mut hasher, k);
        hash_line_entry(&mut hasher, entry);
    }

    hasher.update(&(payload.remove_lines.len() as u64).to_le_bytes());
    for k in &payload.remove_lines {
        hash_str(&mut hasher, k);
    }

    hasher.update(&(payload.modify_lines.len() as u64).to_le_bytes());
    for (k, delta) in &payload.modify_lines {
        hash_str(&mut hasher, k);
        hash_opt_str(&mut hasher, delta.scene_id.as_deref());
        match &delta.speaker_id {
            SpeakerIdChange::Unchanged => {
                hasher.update(&[0]);
            }
            SpeakerIdChange::Set(speaker) => {
                hasher.update(&[1]);
                hash_str(&mut hasher, speaker);
            }
            SpeakerIdChange::Clear => {
                hasher.update(&[2]);
            }
        }
        hasher.update(&(delta.upsert_tracks.len() as u64).to_le_bytes());
        for (locale, track) in &delta.upsert_tracks {
            hash_str(&mut hasher, locale);
            hash_track(&mut hasher, track);
        }
        hasher.update(&(delta.remove_tracks.len() as u64).to_le_bytes());
        for locale in &delta.remove_tracks {
            hash_str(&mut hasher, locale);
        }
    }

    *hasher.finalize().as_bytes()
}

fn hash_stats(hasher: &mut blake3::Hasher, stats: &I18nSubtitleTimingDeltaStats) {
    hasher.update(&stats.added_lines.to_le_bytes());
    hasher.update(&stats.removed_lines.to_le_bytes());
    hasher.update(&stats.modified_lines.to_le_bytes());
    hasher.update(&stats.upserted_tracks.to_le_bytes());
    hasher.update(&stats.removed_tracks.to_le_bytes());
    hasher.update(&stats.protected_scene_changes.to_le_bytes());
    hasher.update(&stats.locked_locale_changes.to_le_bytes());
    hasher.update(&[u8::from(stats.default_locale_changed)]);
}

fn compute_delta_patch_digest(patch: &I18nSubtitleTimingDeltaPatch) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(I18N_SUBTITLE_TIMING_DELTA_PATCH_DIGEST_DOMAIN);
    hasher.update(&patch.schema_version.to_le_bytes());
    hash_str(&mut hasher, &patch.patch_id);
    hash_str(&mut hasher, &patch.workspace_id);
    hasher.update(&patch.base_revision.to_le_bytes());
    hasher.update(&patch.target_revision.to_le_bytes());
    hasher.update(&patch.base_snapshot_digest_blake3);
    hasher.update(&patch.target_snapshot_digest_blake3);
    hash_stats(&mut hasher, &patch.stats);
    hasher.update(&patch.payload_digest_blake3);
    *hasher.finalize().as_bytes()
}

fn compute_rollback_plan_digest(plan: &I18nSubtitleTimingRollbackPlan) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(I18N_SUBTITLE_TIMING_DELTA_ROLLBACK_DIGEST_DOMAIN);
    hasher.update(&plan.schema_version.to_le_bytes());
    hash_str(&mut hasher, &plan.forward_patch_id);
    hasher.update(&plan.forward_patch_digest_blake3);
    hasher.update(&plan.rollback_patch.patch_digest_blake3);
    *hasher.finalize().as_bytes()
}

fn compute_preflight_report_digest(report: &I18nSubtitleTimingPreflightReport) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(I18N_SUBTITLE_TIMING_DELTA_DIAGNOSTIC_DIGEST_DOMAIN);
    hash_str(&mut hasher, "preflight");
    hasher.update(&report.schema_version.to_le_bytes());
    hash_str(&mut hasher, &report.patch_id);
    let status_tag = match report.status {
        I18nSubtitleTimingPreflightStatus::Ready => 0_u8,
        I18nSubtitleTimingPreflightStatus::IdempotentReplay => 1_u8,
        I18nSubtitleTimingPreflightStatus::Blocked => 2_u8,
    };
    hasher.update(&[status_tag]);
    hasher.update(&(report.touches_protected_scenes.len() as u64).to_le_bytes());
    for s in &report.touches_protected_scenes {
        hash_str(&mut hasher, s);
    }
    hasher.update(&(report.touches_locked_locales.len() as u64).to_le_bytes());
    for l in &report.touches_locked_locales {
        hash_str(&mut hasher, l);
    }
    hasher.update(&(report.issues.len() as u64).to_le_bytes());
    for issue in &report.issues {
        hash_str(&mut hasher, issue.code.as_str());
        hash_str(&mut hasher, &issue.subject);
        hash_str(&mut hasher, &issue.message);
    }
    *hasher.finalize().as_bytes()
}

fn compute_diagnostic_report_digest(report: &I18nSubtitleTimingDiagnosticReport) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(I18N_SUBTITLE_TIMING_DELTA_DIAGNOSTIC_DIGEST_DOMAIN);
    hash_str(&mut hasher, "diagnostic");
    hasher.update(&report.schema_version.to_le_bytes());
    hash_str(&mut hasher, &report.patch_id);
    hasher.update(&[
        u8::from(report.applicable),
        u8::from(report.idempotent_replay),
    ]);
    hash_stats(&mut hasher, &report.stats);
    hasher.update(&(report.issues.len() as u64).to_le_bytes());
    for issue in &report.issues {
        hash_str(&mut hasher, issue.code.as_str());
        hash_str(&mut hasher, &issue.subject);
        hash_str(&mut hasher, &issue.message);
    }
    *hasher.finalize().as_bytes()
}

fn compute_verification_report_digest(report: &I18nSubtitleTimingVerificationReport) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(I18N_SUBTITLE_TIMING_DELTA_VERIFICATION_DIGEST_DOMAIN);
    hasher.update(&report.schema_version.to_le_bytes());
    hash_str(&mut hasher, &report.patch_id);
    hasher.update(&[
        u8::from(report.verified),
        u8::from(report.idempotent_replay),
    ]);
    hasher.update(&report.expected_target_digest_blake3);
    hasher.update(&report.computed_target_digest_blake3);
    *hasher.finalize().as_bytes()
}

fn compute_conflict_report_digest(report: &I18nSubtitleTimingConflictReport) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(I18N_SUBTITLE_TIMING_CONFLICT_REPORT_DIGEST_DOMAIN);
    hasher.update(&report.schema_version.to_le_bytes());
    hash_str(&mut hasher, &report.left_patch_id);
    hash_str(&mut hasher, &report.right_patch_id);
    hasher.update(&[u8::from(report.has_conflicts)]);
    hasher.update(&(report.conflicts.len() as u64).to_le_bytes());
    for conflict in &report.conflicts {
        hash_str(&mut hasher, conflict.kind.as_str());
        hash_str(&mut hasher, &conflict.subject);
        hash_str(&mut hasher, &conflict.detail);
    }
    *hasher.finalize().as_bytes()
}

// ============================================================================
// 规范 LF RON 编解码
// ============================================================================

fn ensure_payload_size(len: usize) -> Result<(), I18nSubtitleTimingDeltaPatchError> {
    if len > MAX_I18N_SUBTITLE_TIMING_DELTA_BYTES {
        return Err(I18nSubtitleTimingDeltaPatchError::PayloadTooLarge {
            bytes: len,
            limit: MAX_I18N_SUBTITLE_TIMING_DELTA_BYTES,
        });
    }
    Ok(())
}

fn encode_ron_canonical_into<T: Serialize>(
    value: &T,
    out: &mut String,
) -> Result<(), I18nSubtitleTimingDeltaPatchError> {
    let config = PrettyConfig::new()
        .depth_limit(16)
        .struct_names(true)
        .separate_tuple_members(true)
        .enumerate_arrays(false)
        .new_line(String::from("\n"));
    let encoded = ron::ser::to_string_pretty(value, config).map_err(|err| {
        I18nSubtitleTimingDeltaPatchError::CodecError {
            format: "ron",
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
    ensure_payload_size(out.len())
}

fn decode_ron_str<T: for<'de> Deserialize<'de>>(
    input: &str,
) -> Result<T, I18nSubtitleTimingDeltaPatchError> {
    ensure_payload_size(input.len())?;
    ron::from_str(input).map_err(|err| I18nSubtitleTimingDeltaPatchError::CodecError {
        format: "ron",
        message: err.to_string(),
    })
}

// ============================================================================
// 严格确定性 JSON 编码器与解析器（零浮点、零外部依赖、拒绝未知字段与重复键）
// ============================================================================

fn write_json_str(value: &str, out: &mut String) {
    out.push('"');
    for ch in value.chars() {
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

fn write_json_opt_str(value: Option<&str>, out: &mut String) {
    match value {
        Some(text) => write_json_str(text, out),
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

fn write_subtitle_cue_entry_json(entry: &SubtitleCueEntry, out: &mut String) {
    out.push_str("{\"char_count\":");
    let _ = write!(out, "{}", entry.char_count);
    out.push_str(",\"cue\":{\"end_ms\":");
    let _ = write!(out, "{}", entry.cue.end_ms);
    out.push_str(",\"start_ms\":");
    let _ = write!(out, "{}", entry.cue.start_ms);
    out.push_str(",\"subtitle_key\":");
    write_json_str(&entry.cue.subtitle_key, out);
    out.push_str("},\"line_count\":");
    let _ = write!(out, "{}", entry.line_count);
    out.push('}');
}

fn write_lip_sync_cue_json(cue: &LipSyncCue, out: &mut String) {
    out.push_str("{\"at_ms\":");
    let _ = write!(out, "{}", cue.at_ms);
    out.push_str(",\"duration_ms\":");
    let _ = write!(out, "{}", cue.duration_ms);
    out.push_str(",\"viseme\":");
    write_json_str(cue.viseme.as_str(), out);
    out.push_str(",\"weight_permille\":");
    let _ = write!(out, "{}", cue.weight_permille);
    out.push('}');
}

fn write_track_json(track: &SubtitleTrackTimingSpec, out: &mut String) {
    out.push_str("{\"lip_sync_cues\":[");
    for (idx, lip) in track.lip_sync_cues.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_lip_sync_cue_json(lip, out);
    }
    out.push_str("],\"locale_tag\":");
    write_json_str(&track.locale_tag, out);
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
        write_subtitle_cue_entry_json(cue, out);
    }
    out.push_str("],\"track_duration_ms\":");
    let _ = write!(out, "{}", track.track_duration_ms);
    out.push('}');
}

fn write_line_entry_json(entry: &SubtitleTimingLineEntry, out: &mut String) {
    out.push_str("{\"line_key\":");
    write_json_str(&entry.line_key, out);
    out.push_str(",\"scene_id\":");
    write_json_str(&entry.scene_id, out);
    out.push_str(",\"speaker_id\":");
    write_json_opt_str(entry.speaker_id.as_deref(), out);
    out.push_str(",\"tracks\":{");
    for (idx, (locale, track)) in entry.tracks.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(locale, out);
        out.push(':');
        write_track_json(track, out);
    }
    out.push_str("}}");
}

fn write_snapshot_json(snapshot: &I18nSubtitleTimingSnapshot, out: &mut String) {
    out.push_str("{\"default_locale\":");
    write_json_str(&snapshot.default_locale, out);
    out.push_str(",\"lines\":{");
    for (idx, (line_key, entry)) in snapshot.lines.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(line_key, out);
        out.push(':');
        write_line_entry_json(entry, out);
    }
    out.push_str("},\"locked_locales\":");
    write_json_str_set(&snapshot.locked_locales, out);
    out.push_str(",\"protected_scene_ids\":");
    write_json_str_set(&snapshot.protected_scene_ids, out);
    out.push_str(",\"revision\":");
    let _ = write!(out, "{}", snapshot.revision);
    out.push_str(",\"schema_version\":");
    let _ = write!(out, "{}", snapshot.schema_version);
    out.push_str(",\"snapshot_digest_blake3\":");
    write_json_str(
        &hex32_serde::encode_hex32(&snapshot.snapshot_digest_blake3),
        out,
    );
    out.push_str(",\"workspace_id\":");
    write_json_str(&snapshot.workspace_id, out);
    out.push('}');
}

fn write_stats_json(stats: &I18nSubtitleTimingDeltaStats, out: &mut String) {
    out.push_str("{\"added_lines\":");
    let _ = write!(out, "{}", stats.added_lines);
    out.push_str(",\"default_locale_changed\":");
    out.push_str(if stats.default_locale_changed {
        "true"
    } else {
        "false"
    });
    out.push_str(",\"locked_locale_changes\":");
    let _ = write!(out, "{}", stats.locked_locale_changes);
    out.push_str(",\"modified_lines\":");
    let _ = write!(out, "{}", stats.modified_lines);
    out.push_str(",\"protected_scene_changes\":");
    let _ = write!(out, "{}", stats.protected_scene_changes);
    out.push_str(",\"removed_lines\":");
    let _ = write!(out, "{}", stats.removed_lines);
    out.push_str(",\"removed_tracks\":");
    let _ = write!(out, "{}", stats.removed_tracks);
    out.push_str(",\"upserted_tracks\":");
    let _ = write!(out, "{}", stats.upserted_tracks);
    out.push('}');
}

fn write_line_delta_json(delta: &SubtitleTimingLineDelta, out: &mut String) {
    out.push_str("{\"remove_tracks\":");
    write_json_str_set(&delta.remove_tracks, out);
    out.push_str(",\"scene_id\":");
    write_json_opt_str(delta.scene_id.as_deref(), out);
    out.push_str(",\"speaker_id\":");
    match &delta.speaker_id {
        SpeakerIdChange::Unchanged => out.push_str("{\"kind\":\"unchanged\"}"),
        SpeakerIdChange::Clear => out.push_str("{\"kind\":\"clear\"}"),
        SpeakerIdChange::Set(speaker) => {
            out.push_str("{\"kind\":\"set\",\"value\":");
            write_json_str(speaker, out);
            out.push('}');
        }
    }
    out.push_str(",\"upsert_tracks\":{");
    for (idx, (locale, track)) in delta.upsert_tracks.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(locale, out);
        out.push(':');
        write_track_json(track, out);
    }
    out.push_str("}}");
}

fn write_payload_json(payload: &I18nSubtitleTimingDeltaPayload, out: &mut String) {
    out.push_str("{\"add_lines\":{");
    for (idx, (k, entry)) in payload.add_lines.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(k, out);
        out.push(':');
        write_line_entry_json(entry, out);
    }
    out.push_str("},\"add_locked_locales\":");
    write_json_str_set(&payload.add_locked_locales, out);
    out.push_str(",\"add_protected_scene_ids\":");
    write_json_str_set(&payload.add_protected_scene_ids, out);
    out.push_str(",\"default_locale_change\":");
    write_json_opt_str(payload.default_locale_change.as_deref(), out);
    out.push_str(",\"modify_lines\":{");
    for (idx, (k, delta)) in payload.modify_lines.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(k, out);
        out.push(':');
        write_line_delta_json(delta, out);
    }
    out.push_str("},\"remove_lines\":");
    write_json_str_set(&payload.remove_lines, out);
    out.push_str(",\"remove_locked_locales\":");
    write_json_str_set(&payload.remove_locked_locales, out);
    out.push_str(",\"remove_protected_scene_ids\":");
    write_json_str_set(&payload.remove_protected_scene_ids, out);
    out.push('}');
}

fn write_patch_json(patch: &I18nSubtitleTimingDeltaPatch, out: &mut String) {
    out.push_str("{\"base_revision\":");
    let _ = write!(out, "{}", patch.base_revision);
    out.push_str(",\"base_snapshot_digest_blake3\":");
    write_json_str(
        &hex32_serde::encode_hex32(&patch.base_snapshot_digest_blake3),
        out,
    );
    out.push_str(",\"patch_digest_blake3\":");
    write_json_str(&hex32_serde::encode_hex32(&patch.patch_digest_blake3), out);
    out.push_str(",\"patch_id\":");
    write_json_str(&patch.patch_id, out);
    out.push_str(",\"payload\":");
    write_payload_json(&patch.payload, out);
    out.push_str(",\"payload_digest_blake3\":");
    write_json_str(
        &hex32_serde::encode_hex32(&patch.payload_digest_blake3),
        out,
    );
    out.push_str(",\"schema_version\":");
    let _ = write!(out, "{}", patch.schema_version);
    out.push_str(",\"stats\":");
    write_stats_json(&patch.stats, out);
    out.push_str(",\"target_revision\":");
    let _ = write!(out, "{}", patch.target_revision);
    out.push_str(",\"target_snapshot_digest_blake3\":");
    write_json_str(
        &hex32_serde::encode_hex32(&patch.target_snapshot_digest_blake3),
        out,
    );
    out.push_str(",\"workspace_id\":");
    write_json_str(&patch.workspace_id, out);
    out.push('}');
}

fn write_rollback_plan_json(plan: &I18nSubtitleTimingRollbackPlan, out: &mut String) {
    out.push_str("{\"forward_patch_digest_blake3\":");
    write_json_str(
        &hex32_serde::encode_hex32(&plan.forward_patch_digest_blake3),
        out,
    );
    out.push_str(",\"forward_patch_id\":");
    write_json_str(&plan.forward_patch_id, out);
    out.push_str(",\"rollback_patch\":");
    write_patch_json(&plan.rollback_patch, out);
    out.push_str(",\"rollback_plan_digest_blake3\":");
    write_json_str(
        &hex32_serde::encode_hex32(&plan.rollback_plan_digest_blake3),
        out,
    );
    out.push_str(",\"schema_version\":");
    let _ = write!(out, "{}", plan.schema_version);
    out.push('}');
}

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
}

impl<'a> StrictJsonParser<'a> {
    const fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
            depth: 0,
        }
    }

    fn err(&self, message: impl Into<String>) -> I18nSubtitleTimingDeltaPatchError {
        I18nSubtitleTimingDeltaPatchError::CodecError {
            format: "json",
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

    fn parse_root(&mut self) -> Result<JsonValue, I18nSubtitleTimingDeltaPatchError> {
        self.skip_ws();
        let value = self.parse_value()?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(self.err("unexpected trailing bytes after root JSON value"));
        }
        Ok(value)
    }

    fn parse_value(&mut self) -> Result<JsonValue, I18nSubtitleTimingDeltaPatchError> {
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
            b'-' => Err(self.err("negative numbers are not allowed in unsigned timing schema")),
            _ => Err(self.err(format!("unexpected byte '{}'", byte as char))),
        }
    }

    fn parse_literal(
        &mut self,
        expected: &[u8],
        value: JsonValue,
    ) -> Result<JsonValue, I18nSubtitleTimingDeltaPatchError> {
        if self.bytes.get(self.pos..self.pos + expected.len()) == Some(expected) {
            self.pos += expected.len();
            Ok(value)
        } else {
            Err(self.err("invalid JSON literal"))
        }
    }

    fn parse_uint(&mut self) -> Result<u64, I18nSubtitleTimingDeltaPatchError> {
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

    fn parse_string(&mut self) -> Result<String, I18nSubtitleTimingDeltaPatchError> {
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
                    b'f' => out.push('\u{000c}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex4()?;
                        let ch = char::from_u32(u32::from(code))
                            .ok_or_else(|| self.err("invalid unicode scalar escape"))?;
                        out.push(ch);
                    }
                    _ => return Err(self.err("unsupported JSON escape sequence")),
                }
            } else if b < 0x20 {
                return Err(self.err("unescaped control character in JSON string"));
            } else {
                let rest = std::str::from_utf8(&self.bytes[self.pos..])
                    .map_err(|_| self.err("invalid UTF-8 in JSON string"))?;
                let ch = rest
                    .chars()
                    .next()
                    .ok_or_else(|| self.err("unexpected EOF in JSON string"))?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err(self.err("unterminated JSON string"))
    }

    fn parse_hex4(&mut self) -> Result<u16, I18nSubtitleTimingDeltaPatchError> {
        let slice = self
            .bytes
            .get(self.pos..self.pos + 4)
            .ok_or_else(|| self.err("truncated \\uXXXX escape"))?;
        self.pos += 4;
        let text = std::str::from_utf8(slice).map_err(|_| self.err("invalid hex escape"))?;
        u16::from_str_radix(text, 16).map_err(|_| self.err("invalid hex digits in \\uXXXX"))
    }

    fn parse_array(&mut self) -> Result<JsonValue, I18nSubtitleTimingDeltaPatchError> {
        self.depth += 1;
        if self.depth > MAX_JSON_NESTING_DEPTH {
            return Err(self.err("JSON nesting depth exceeded"));
        }
        self.pos += 1;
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

    fn parse_object(&mut self) -> Result<JsonValue, I18nSubtitleTimingDeltaPatchError> {
        self.depth += 1;
        if self.depth > MAX_JSON_NESTING_DEPTH {
            return Err(self.err("JSON nesting depth exceeded"));
        }
        self.pos += 1;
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
                return Err(self.err("expected ':' after object key"));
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

fn json_err(message: impl Into<String>) -> I18nSubtitleTimingDeltaPatchError {
    I18nSubtitleTimingDeltaPatchError::CodecError {
        format: "json",
        message: message.into(),
    }
}

fn expect_object<'a>(
    value: &'a JsonValue,
    expected_fields: &[&str],
) -> Result<&'a BTreeMap<String, JsonValue>, I18nSubtitleTimingDeltaPatchError> {
    let JsonValue::Object(map) = value else {
        return Err(json_err("expected JSON object"));
    };
    for key in map.keys() {
        if !expected_fields.contains(&key.as_str()) {
            return Err(json_err(format!("unknown field '{key}'")));
        }
    }
    Ok(map)
}

fn req_field<'a>(
    map: &'a BTreeMap<String, JsonValue>,
    key: &str,
) -> Result<&'a JsonValue, I18nSubtitleTimingDeltaPatchError> {
    map.get(key)
        .ok_or_else(|| json_err(format!("missing required field '{key}'")))
}

fn as_str(value: &JsonValue, field: &str) -> Result<String, I18nSubtitleTimingDeltaPatchError> {
    match value {
        JsonValue::String(s) => Ok(s.clone()),
        _ => Err(json_err(format!("field '{field}' must be a string"))),
    }
}

fn as_opt_str(
    value: &JsonValue,
    field: &str,
) -> Result<Option<String>, I18nSubtitleTimingDeltaPatchError> {
    match value {
        JsonValue::Null => Ok(None),
        JsonValue::String(s) => Ok(Some(s.clone())),
        _ => Err(json_err(format!("field '{field}' must be string or null"))),
    }
}

fn as_bool(value: &JsonValue, field: &str) -> Result<bool, I18nSubtitleTimingDeltaPatchError> {
    match value {
        JsonValue::Bool(b) => Ok(*b),
        _ => Err(json_err(format!("field '{field}' must be boolean"))),
    }
}

fn as_u64(value: &JsonValue, field: &str) -> Result<u64, I18nSubtitleTimingDeltaPatchError> {
    match value {
        JsonValue::UInt(v) => Ok(*v),
        _ => Err(json_err(format!(
            "field '{field}' must be unsigned integer"
        ))),
    }
}

fn as_u32(value: &JsonValue, field: &str) -> Result<u32, I18nSubtitleTimingDeltaPatchError> {
    let raw = as_u64(value, field)?;
    u32::try_from(raw).map_err(|_| json_err(format!("field '{field}' overflows u32")))
}

fn as_u16(value: &JsonValue, field: &str) -> Result<u16, I18nSubtitleTimingDeltaPatchError> {
    let raw = as_u64(value, field)?;
    u16::try_from(raw).map_err(|_| json_err(format!("field '{field}' overflows u16")))
}

fn as_u8(value: &JsonValue, field: &str) -> Result<u8, I18nSubtitleTimingDeltaPatchError> {
    let raw = as_u64(value, field)?;
    u8::try_from(raw).map_err(|_| json_err(format!("field '{field}' overflows u8")))
}

fn as_hex32(value: &JsonValue, field: &str) -> Result<[u8; 32], I18nSubtitleTimingDeltaPatchError> {
    let text = as_str(value, field)?;
    hex32_serde::decode_hex32(&text)
        .map_err(|reason| json_err(format!("field '{field}' invalid hex32: {reason}")))
}

fn as_str_set(
    value: &JsonValue,
    field: &str,
) -> Result<BTreeSet<String>, I18nSubtitleTimingDeltaPatchError> {
    let JsonValue::Array(items) = value else {
        return Err(json_err(format!("field '{field}' must be an array")));
    };
    let mut set = BTreeSet::new();
    for item in items {
        let s = as_str(item, field)?;
        if !set.insert(s.clone()) {
            return Err(json_err(format!(
                "duplicate element '{s}' in set field '{field}'"
            )));
        }
    }
    Ok(set)
}

fn parse_viseme(text: &str) -> Result<LipSyncViseme, I18nSubtitleTimingDeltaPatchError> {
    const ALL: [LipSyncViseme; 12] = [
        LipSyncViseme::Silence,
        LipSyncViseme::AA,
        LipSyncViseme::EE,
        LipSyncViseme::IH,
        LipSyncViseme::OH,
        LipSyncViseme::OU,
        LipSyncViseme::FV,
        LipSyncViseme::TH,
        LipSyncViseme::MBP,
        LipSyncViseme::LNTD,
        LipSyncViseme::CHSH,
        LipSyncViseme::KG,
    ];
    for viseme in ALL {
        if viseme.as_str() == text {
            return Ok(viseme);
        }
    }
    Err(json_err(format!("unknown lip_sync viseme '{text}'")))
}

fn parse_subtitle_cue_entry_json(
    value: &JsonValue,
) -> Result<SubtitleCueEntry, I18nSubtitleTimingDeltaPatchError> {
    let map = expect_object(value, &["cue", "line_count", "char_count"])?;
    let cue_map = expect_object(
        req_field(map, "cue")?,
        &["start_ms", "end_ms", "subtitle_key"],
    )?;
    let cue = SubtitleCue {
        start_ms: as_u32(req_field(cue_map, "start_ms")?, "start_ms")?,
        end_ms: as_u32(req_field(cue_map, "end_ms")?, "end_ms")?,
        subtitle_key: as_str(req_field(cue_map, "subtitle_key")?, "subtitle_key")?,
    };
    Ok(SubtitleCueEntry {
        cue,
        line_count: as_u8(req_field(map, "line_count")?, "line_count")?,
        char_count: as_u32(req_field(map, "char_count")?, "char_count")?,
    })
}

fn parse_lip_sync_cue_json(
    value: &JsonValue,
) -> Result<LipSyncCue, I18nSubtitleTimingDeltaPatchError> {
    let map = expect_object(
        value,
        &["at_ms", "duration_ms", "viseme", "weight_permille"],
    )?;
    let viseme_str = as_str(req_field(map, "viseme")?, "viseme")?;
    Ok(LipSyncCue {
        at_ms: as_u32(req_field(map, "at_ms")?, "at_ms")?,
        duration_ms: as_u32(req_field(map, "duration_ms")?, "duration_ms")?,
        viseme: parse_viseme(&viseme_str)?,
        weight_permille: as_u16(req_field(map, "weight_permille")?, "weight_permille")?,
    })
}

fn parse_track_json(
    value: &JsonValue,
) -> Result<SubtitleTrackTimingSpec, I18nSubtitleTimingDeltaPatchError> {
    let map = expect_object(
        value,
        &[
            "locale_tag",
            "track_duration_ms",
            "max_lines",
            "max_cps_bps",
            "min_gap_ms",
            "subtitle_cues",
            "lip_sync_cues",
        ],
    )?;
    let JsonValue::Array(sub_items) = req_field(map, "subtitle_cues")? else {
        return Err(json_err("field 'subtitle_cues' must be an array"));
    };
    let mut subtitle_cues = Vec::with_capacity(sub_items.len());
    for item in sub_items {
        subtitle_cues.push(parse_subtitle_cue_entry_json(item)?);
    }
    let JsonValue::Array(lip_items) = req_field(map, "lip_sync_cues")? else {
        return Err(json_err("field 'lip_sync_cues' must be an array"));
    };
    let mut lip_sync_cues = Vec::with_capacity(lip_items.len());
    for item in lip_items {
        lip_sync_cues.push(parse_lip_sync_cue_json(item)?);
    }
    Ok(SubtitleTrackTimingSpec {
        locale_tag: as_str(req_field(map, "locale_tag")?, "locale_tag")?,
        track_duration_ms: as_u32(req_field(map, "track_duration_ms")?, "track_duration_ms")?,
        max_lines: as_u8(req_field(map, "max_lines")?, "max_lines")?,
        max_cps_bps: as_u32(req_field(map, "max_cps_bps")?, "max_cps_bps")?,
        min_gap_ms: as_u32(req_field(map, "min_gap_ms")?, "min_gap_ms")?,
        subtitle_cues,
        lip_sync_cues,
    })
}

fn parse_line_entry_json(
    value: &JsonValue,
) -> Result<SubtitleTimingLineEntry, I18nSubtitleTimingDeltaPatchError> {
    let map = expect_object(value, &["line_key", "scene_id", "speaker_id", "tracks"])?;
    let JsonValue::Object(tracks_map) = req_field(map, "tracks")? else {
        return Err(json_err("field 'tracks' must be an object"));
    };
    let mut tracks = BTreeMap::new();
    for (locale, track_val) in tracks_map {
        tracks.insert(locale.clone(), parse_track_json(track_val)?);
    }
    Ok(SubtitleTimingLineEntry {
        line_key: as_str(req_field(map, "line_key")?, "line_key")?,
        scene_id: as_str(req_field(map, "scene_id")?, "scene_id")?,
        speaker_id: as_opt_str(req_field(map, "speaker_id")?, "speaker_id")?,
        tracks,
    })
}

fn parse_snapshot_from_json(
    value: &JsonValue,
) -> Result<I18nSubtitleTimingSnapshot, I18nSubtitleTimingDeltaPatchError> {
    let map = expect_object(
        value,
        &[
            "schema_version",
            "workspace_id",
            "default_locale",
            "revision",
            "protected_scene_ids",
            "locked_locales",
            "lines",
            "snapshot_digest_blake3",
        ],
    )?;
    let JsonValue::Object(lines_map) = req_field(map, "lines")? else {
        return Err(json_err("field 'lines' must be an object"));
    };
    let mut lines = BTreeMap::new();
    for (line_key, entry_val) in lines_map {
        lines.insert(line_key.clone(), parse_line_entry_json(entry_val)?);
    }
    Ok(I18nSubtitleTimingSnapshot {
        schema_version: as_u32(req_field(map, "schema_version")?, "schema_version")?,
        workspace_id: as_str(req_field(map, "workspace_id")?, "workspace_id")?,
        default_locale: as_str(req_field(map, "default_locale")?, "default_locale")?,
        revision: as_u64(req_field(map, "revision")?, "revision")?,
        protected_scene_ids: as_str_set(
            req_field(map, "protected_scene_ids")?,
            "protected_scene_ids",
        )?,
        locked_locales: as_str_set(req_field(map, "locked_locales")?, "locked_locales")?,
        lines,
        snapshot_digest_blake3: as_hex32(
            req_field(map, "snapshot_digest_blake3")?,
            "snapshot_digest_blake3",
        )?,
    })
}

fn parse_stats_json(
    value: &JsonValue,
) -> Result<I18nSubtitleTimingDeltaStats, I18nSubtitleTimingDeltaPatchError> {
    let map = expect_object(
        value,
        &[
            "added_lines",
            "removed_lines",
            "modified_lines",
            "upserted_tracks",
            "removed_tracks",
            "protected_scene_changes",
            "locked_locale_changes",
            "default_locale_changed",
        ],
    )?;
    Ok(I18nSubtitleTimingDeltaStats {
        added_lines: as_u32(req_field(map, "added_lines")?, "added_lines")?,
        removed_lines: as_u32(req_field(map, "removed_lines")?, "removed_lines")?,
        modified_lines: as_u32(req_field(map, "modified_lines")?, "modified_lines")?,
        upserted_tracks: as_u32(req_field(map, "upserted_tracks")?, "upserted_tracks")?,
        removed_tracks: as_u32(req_field(map, "removed_tracks")?, "removed_tracks")?,
        protected_scene_changes: as_u32(
            req_field(map, "protected_scene_changes")?,
            "protected_scene_changes",
        )?,
        locked_locale_changes: as_u32(
            req_field(map, "locked_locale_changes")?,
            "locked_locale_changes",
        )?,
        default_locale_changed: as_bool(
            req_field(map, "default_locale_changed")?,
            "default_locale_changed",
        )?,
    })
}

fn parse_line_delta_json(
    value: &JsonValue,
) -> Result<SubtitleTimingLineDelta, I18nSubtitleTimingDeltaPatchError> {
    let map = expect_object(
        value,
        &["scene_id", "speaker_id", "upsert_tracks", "remove_tracks"],
    )?;
    let speaker_val = req_field(map, "speaker_id")?;
    let speaker_map = expect_object(speaker_val, &["kind", "value"])?;
    let speaker_id = match as_str(req_field(speaker_map, "kind")?, "kind")?.as_str() {
        "unchanged" => {
            if speaker_map.contains_key("value") {
                return Err(json_err(
                    "speaker_id kind 'unchanged' must not have 'value'",
                ));
            }
            SpeakerIdChange::Unchanged
        }
        "clear" => {
            if speaker_map.contains_key("value") {
                return Err(json_err("speaker_id kind 'clear' must not have 'value'"));
            }
            SpeakerIdChange::Clear
        }
        "set" => SpeakerIdChange::Set(as_str(req_field(speaker_map, "value")?, "value")?),
        other => return Err(json_err(format!("unknown speaker_id kind '{other}'"))),
    };

    let JsonValue::Object(upsert_map) = req_field(map, "upsert_tracks")? else {
        return Err(json_err("field 'upsert_tracks' must be an object"));
    };
    let mut upsert_tracks = BTreeMap::new();
    for (locale, track_val) in upsert_map {
        upsert_tracks.insert(locale.clone(), parse_track_json(track_val)?);
    }

    Ok(SubtitleTimingLineDelta {
        scene_id: as_opt_str(req_field(map, "scene_id")?, "scene_id")?,
        speaker_id,
        upsert_tracks,
        remove_tracks: as_str_set(req_field(map, "remove_tracks")?, "remove_tracks")?,
    })
}

fn parse_payload_json(
    value: &JsonValue,
) -> Result<I18nSubtitleTimingDeltaPayload, I18nSubtitleTimingDeltaPatchError> {
    let map = expect_object(
        value,
        &[
            "default_locale_change",
            "add_protected_scene_ids",
            "remove_protected_scene_ids",
            "add_locked_locales",
            "remove_locked_locales",
            "add_lines",
            "remove_lines",
            "modify_lines",
        ],
    )?;
    let JsonValue::Object(add_map) = req_field(map, "add_lines")? else {
        return Err(json_err("field 'add_lines' must be an object"));
    };
    let mut add_lines = BTreeMap::new();
    for (k, v) in add_map {
        add_lines.insert(k.clone(), parse_line_entry_json(v)?);
    }
    let JsonValue::Object(mod_map) = req_field(map, "modify_lines")? else {
        return Err(json_err("field 'modify_lines' must be an object"));
    };
    let mut modify_lines = BTreeMap::new();
    for (k, v) in mod_map {
        modify_lines.insert(k.clone(), parse_line_delta_json(v)?);
    }

    Ok(I18nSubtitleTimingDeltaPayload {
        default_locale_change: as_opt_str(
            req_field(map, "default_locale_change")?,
            "default_locale_change",
        )?,
        add_protected_scene_ids: as_str_set(
            req_field(map, "add_protected_scene_ids")?,
            "add_protected_scene_ids",
        )?,
        remove_protected_scene_ids: as_str_set(
            req_field(map, "remove_protected_scene_ids")?,
            "remove_protected_scene_ids",
        )?,
        add_locked_locales: as_str_set(
            req_field(map, "add_locked_locales")?,
            "add_locked_locales",
        )?,
        remove_locked_locales: as_str_set(
            req_field(map, "remove_locked_locales")?,
            "remove_locked_locales",
        )?,
        add_lines,
        remove_lines: as_str_set(req_field(map, "remove_lines")?, "remove_lines")?,
        modify_lines,
    })
}

fn parse_patch_from_json(
    value: &JsonValue,
) -> Result<I18nSubtitleTimingDeltaPatch, I18nSubtitleTimingDeltaPatchError> {
    let map = expect_object(
        value,
        &[
            "schema_version",
            "patch_id",
            "workspace_id",
            "base_revision",
            "target_revision",
            "base_snapshot_digest_blake3",
            "target_snapshot_digest_blake3",
            "stats",
            "payload",
            "payload_digest_blake3",
            "patch_digest_blake3",
        ],
    )?;
    Ok(I18nSubtitleTimingDeltaPatch {
        schema_version: as_u32(req_field(map, "schema_version")?, "schema_version")?,
        patch_id: as_str(req_field(map, "patch_id")?, "patch_id")?,
        workspace_id: as_str(req_field(map, "workspace_id")?, "workspace_id")?,
        base_revision: as_u64(req_field(map, "base_revision")?, "base_revision")?,
        target_revision: as_u64(req_field(map, "target_revision")?, "target_revision")?,
        base_snapshot_digest_blake3: as_hex32(
            req_field(map, "base_snapshot_digest_blake3")?,
            "base_snapshot_digest_blake3",
        )?,
        target_snapshot_digest_blake3: as_hex32(
            req_field(map, "target_snapshot_digest_blake3")?,
            "target_snapshot_digest_blake3",
        )?,
        stats: parse_stats_json(req_field(map, "stats")?)?,
        payload: parse_payload_json(req_field(map, "payload")?)?,
        payload_digest_blake3: as_hex32(
            req_field(map, "payload_digest_blake3")?,
            "payload_digest_blake3",
        )?,
        patch_digest_blake3: as_hex32(
            req_field(map, "patch_digest_blake3")?,
            "patch_digest_blake3",
        )?,
    })
}

fn parse_rollback_plan_from_json(
    value: &JsonValue,
) -> Result<I18nSubtitleTimingRollbackPlan, I18nSubtitleTimingDeltaPatchError> {
    let map = expect_object(
        value,
        &[
            "schema_version",
            "forward_patch_id",
            "forward_patch_digest_blake3",
            "rollback_patch",
            "rollback_plan_digest_blake3",
        ],
    )?;
    Ok(I18nSubtitleTimingRollbackPlan {
        schema_version: as_u32(req_field(map, "schema_version")?, "schema_version")?,
        forward_patch_id: as_str(req_field(map, "forward_patch_id")?, "forward_patch_id")?,
        forward_patch_digest_blake3: as_hex32(
            req_field(map, "forward_patch_digest_blake3")?,
            "forward_patch_digest_blake3",
        )?,
        rollback_patch: parse_patch_from_json(req_field(map, "rollback_patch")?)?,
        rollback_plan_digest_blake3: as_hex32(
            req_field(map, "rollback_plan_digest_blake3")?,
            "rollback_plan_digest_blake3",
        )?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_track(
        locale: &str,
        duration_ms: u32,
        key: &str,
        char_count: u32,
    ) -> SubtitleTrackTimingSpec {
        SubtitleTrackTimingSpec {
            locale_tag: locale.to_string(),
            track_duration_ms: duration_ms,
            max_lines: 2,
            max_cps_bps: 2000,
            min_gap_ms: 40,
            subtitle_cues: vec![
                SubtitleCueEntry::new(0, 1200, key, 1, char_count),
                SubtitleCueEntry::new(1260, 2400, format!("{key}.part2"), 2, char_count),
            ],
            lip_sync_cues: vec![
                LipSyncCue {
                    at_ms: 0,
                    duration_ms: 300,
                    viseme: LipSyncViseme::AA,
                    weight_permille: 850,
                },
                LipSyncCue {
                    at_ms: 300,
                    duration_ms: 400,
                    viseme: LipSyncViseme::OH,
                    weight_permille: MAX_LIP_SYNC_WEIGHT_PERMILLE,
                },
            ],
        }
    }

    fn base_snapshot() -> I18nSubtitleTimingSnapshot {
        let mut tracks = BTreeMap::new();
        tracks.insert(
            String::from("en-US"),
            sample_track("en-US", 3000, "dialogue.intro.001", 18),
        );
        I18nSubtitleTimingSnapshotBuilder::new("narrative_main", "en-US")
            .with_revision(1)
            .protect_scene("scene_ending")
            .lock_locale("ja-JP")
            .insert_line(SubtitleTimingLineEntry {
                line_key: String::from("line.intro.001"),
                scene_id: String::from("scene_intro"),
                speaker_id: Some(String::from("npc_guide")),
                tracks,
            })
            .build()
            .expect("valid base snapshot")
    }

    #[test]
    fn plan_verify_apply_and_rollback_roundtrip() {
        let base = base_snapshot();
        let mut target_tracks = base.lines["line.intro.001"].tracks.clone();
        target_tracks.insert(
            String::from("zh-CN"),
            sample_track("zh-CN", 3200, "dialogue.intro.001", 16),
        );
        let target = I18nSubtitleTimingSnapshotBuilder::new("narrative_main", "en-US")
            .with_revision(2)
            .protect_scene("scene_ending")
            .lock_locale("ja-JP")
            .insert_line(SubtitleTimingLineEntry {
                line_key: String::from("line.intro.001"),
                scene_id: String::from("scene_intro"),
                speaker_id: Some(String::from("npc_guide")),
                tracks: target_tracks,
            })
            .build()
            .expect("valid target snapshot");

        let (patch, rollback) =
            plan_i18n_subtitle_timing_delta_with_rollback("patch_zh_timing", &base, &target)
                .expect("plan with rollback");
        assert_eq!(patch.stats.modified_lines, 1);
        assert_eq!(patch.stats.upserted_tracks, 1);

        let preflight = preflight_i18n_subtitle_timing_delta(&base, &patch);
        assert_eq!(preflight.status, I18nSubtitleTimingPreflightStatus::Ready);
        assert!(preflight.issues.is_empty());

        let verify = verify_i18n_subtitle_timing_delta(&base, &patch).expect("verify");
        assert!(verify.verified);
        assert_eq!(
            verify.computed_target_digest_blake3,
            target.snapshot_digest_blake3
        );

        let mut live = base.clone();
        let outcome = apply_i18n_subtitle_timing_delta(&mut live, &patch).expect("apply");
        assert_eq!(outcome.status, I18nSubtitleTimingApplyStatus::Applied);
        assert_eq!(live, target);

        let replay = apply_i18n_subtitle_timing_delta(&mut live, &patch).expect("replay");
        assert_eq!(
            replay.status,
            I18nSubtitleTimingApplyStatus::IdempotentReplay
        );

        let rb_outcome =
            apply_i18n_subtitle_timing_delta_rollback(&mut live, &rollback).expect("rollback");
        assert_eq!(rb_outcome.status, I18nSubtitleTimingApplyStatus::Applied);
        assert_eq!(live, base);
    }

    #[test]
    fn rejects_invalid_subtitle_and_lip_sync_timings() {
        let mut bad_overlap = sample_track("en-US", 3000, "dialogue.bad", 10);
        bad_overlap.subtitle_cues[1].cue.start_ms = 1100;
        let err = validate_track_timing("line.bad", &bad_overlap).expect_err("overlap must fail");
        assert!(matches!(
            err,
            I18nSubtitleTimingDeltaPatchError::InvalidTrackTiming { .. }
        ));

        let mut bad_cps = sample_track("en-US", 3000, "dialogue.fast", 10);
        bad_cps.subtitle_cues[0].char_count = 100;
        let err = validate_track_timing("line.fast", &bad_cps).expect_err("cps overflow must fail");
        assert!(matches!(
            err,
            I18nSubtitleTimingDeltaPatchError::InvalidTrackTiming { .. }
        ));

        let mut bad_weight = sample_track("en-US", 3000, "dialogue.lip", 10);
        bad_weight.lip_sync_cues[0].weight_permille = MAX_LIP_SYNC_WEIGHT_PERMILLE + 1;
        let err =
            validate_track_timing("line.lip", &bad_weight).expect_err("weight > 1000 must fail");
        assert!(matches!(
            err,
            I18nSubtitleTimingDeltaPatchError::InvalidTrackTiming { .. }
        ));
    }

    #[test]
    fn strict_json_rejects_floats_duplicate_keys_and_unknown_fields() {
        let snap = base_snapshot();
        let json = snap.to_json_canonical().expect("json encode");
        assert_eq!(
            I18nSubtitleTimingSnapshot::from_json_str(&json).expect("decode"),
            snap
        );

        let float_json = json.replace("\"revision\":1", "\"revision\":1.5");
        assert!(I18nSubtitleTimingSnapshot::from_json_str(&float_json).is_err());

        let dup_json = json.replace("\"revision\":1", "\"revision\":1,\"revision\":1");
        assert!(I18nSubtitleTimingSnapshot::from_json_str(&dup_json).is_err());

        let unknown_json = json.replace("\"revision\":1", "\"revision\":1,\"extra_field\":0");
        assert!(I18nSubtitleTimingSnapshot::from_json_str(&unknown_json).is_err());
    }
}

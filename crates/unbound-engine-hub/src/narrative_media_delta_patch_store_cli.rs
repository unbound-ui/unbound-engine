use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use unbound_engine_assets::normalize_locale_tag;
use unbound_engine_core::{Blake3Hasher, hash_to_hex};

use crate::doctor::normalize_display_path;
use crate::json::{JsonValue, ParsedJson};
use crate::{
    EXIT_NARRATIVE_MEDIA_DELTA_PATCH_STORE_CORRUPTED,
    EXIT_NARRATIVE_MEDIA_DELTA_PATCH_STORE_FAILED,
    EXIT_NARRATIVE_MEDIA_DELTA_PATCH_STORE_NOT_FOUND, EXIT_OK, HubError,
};

pub const NARRATIVE_MEDIA_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION: u64 = 1;
pub const NARRATIVE_MEDIA_DELTA_PATCH_SCHEMA_VERSION: u32 = 1;
pub const NARRATIVE_MEDIA_DELTA_PATCH_BPS_SCALE: u32 = 10_000;
pub const NARRATIVE_MEDIA_DELTA_PATCH_STORE_DIR_NAME: &str = "narrative_media_delta_patches";
pub const NARRATIVE_MEDIA_DELTA_PATCH_ACTIVE_FILE_NAME: &str = "active_patch.nmdp.ron";
pub const NARRATIVE_MEDIA_DELTA_PATCH_FILE_EXTENSION: &str = "nmdp.ron";
pub const NARRATIVE_MEDIA_DELTA_PATCH_HISTORY_DIR_NAME: &str = "history";
pub const NARRATIVE_MEDIA_DELTA_PATCH_QUARANTINE_DIR_NAME: &str = "quarantine";
pub const NARRATIVE_MEDIA_DELTA_PATCH_BACKUP_SUFFIX: &str = ".bak";
pub const NARRATIVE_MEDIA_DELTA_PATCH_TEMP_SUFFIX: &str = ".tmp";
pub const NARRATIVE_MEDIA_DELTA_PATCH_QUARANTINE_SUFFIX: &str = ".corrupt";

pub const NARRATIVE_MEDIA_DELTA_PATCH_PAYLOAD_DIGEST_DOMAIN: &[u8] =
    b"unbound.persist.narrative_media_delta_patch.payload.v1";
pub const NARRATIVE_MEDIA_DELTA_PATCH_ENVELOPE_DIGEST_DOMAIN: &[u8] =
    b"unbound.persist.narrative_media_delta_patch.envelope.v1";
pub const NARRATIVE_MEDIA_DELTA_PATCH_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound.persist.narrative_media_delta_patch.diff.v1";
pub const NARRATIVE_MEDIA_DELTA_PATCH_CLI_REPORT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-hub:narrative-media-delta-patch-store-cli:v1\0";

pub const NARRATIVE_MEDIA_DELTA_PATCH_DEFAULT_MAX_HISTORY: usize = 16;
pub const NARRATIVE_MEDIA_DELTA_PATCH_MAX_HISTORY_LIMIT: usize = 256;
pub const NARRATIVE_MEDIA_DELTA_PATCH_DEFAULT_MAX_QUARANTINE: usize = 16;
pub const NARRATIVE_MEDIA_DELTA_PATCH_MAX_QUARANTINE_LIMIT: usize = 256;
pub const NARRATIVE_MEDIA_DELTA_PATCH_MAX_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;
pub const NARRATIVE_MEDIA_DELTA_PATCH_MAX_VOICEOVER_DELTAS: usize = 4_096;
pub const NARRATIVE_MEDIA_DELTA_PATCH_MAX_SUBTITLE_DELTAS: usize = 4_096;
pub const NARRATIVE_MEDIA_DELTA_PATCH_MAX_VARIANT_DELTAS: usize = 4_096;
pub const NARRATIVE_MEDIA_DELTA_PATCH_MAX_LOCALES: usize = 128;
pub const MAX_NARRATIVE_MEDIA_DELTA_PATCH_RON_DEPTH: usize = 64;

const PATCH_ID_MIN_LEN: usize = 2;
const PATCH_ID_MAX_LEN: usize = 64;
const IDENTIFIER_MAX_LEN: usize = 128;
const VIRTUAL_PATH_MAX_LEN: usize = 256;
const METADATA_VALUE_MAX_LEN: usize = 1024;
const DIGEST_HEX_LEN: usize = 64;
const RESERVED_PATH_PREFIXES: &[&str] = &[
    "engine/",
    "system/",
    "internal/",
    ".git/",
    "__unbound_internal__/",
];

static ATOMIC_TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NarrativeMediaDeltaPatchStoreOutputFormat {
    Text,
    Json,
    Ron,
}

impl NarrativeMediaDeltaPatchStoreOutputFormat {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Json => "json",
            Self::Ron => "ron",
        }
    }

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum NarrativeMediaDeltaPatchStoreIntegrityStatus {
    Healthy,
    Empty,
    Corrupted,
}

impl NarrativeMediaDeltaPatchStoreIntegrityStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Empty => "empty",
            Self::Corrupted => "corrupted",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NarrativeMediaDeltaOpKind {
    Add,
    Modify,
    Remove,
}

impl NarrativeMediaDeltaOpKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "Add",
            Self::Modify => "Modify",
            Self::Remove => "Remove",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "Add" => Ok(Self::Add),
            "Modify" => Ok(Self::Modify),
            "Remove" => Ok(Self::Remove),
            other => Err(format!("unknown NarrativeMediaDeltaOpKind `{other}`")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NarrativeMediaDeltaLayerTier {
    Base,
    Patch,
    Mod,
}

impl NarrativeMediaDeltaLayerTier {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Base => "Base",
            Self::Patch => "Patch",
            Self::Mod => "Mod",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "Base" => Ok(Self::Base),
            "Patch" => Ok(Self::Patch),
            "Mod" => Ok(Self::Mod),
            other => Err(format!("unknown NarrativeMediaDeltaLayerTier `{other}`")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NarrativeMediaDeltaAssetVariantKind {
    Portrait,
    Cutscene,
    CgIllustration,
    AudioStinger,
}

impl NarrativeMediaDeltaAssetVariantKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Portrait => "Portrait",
            Self::Cutscene => "Cutscene",
            Self::CgIllustration => "CgIllustration",
            Self::AudioStinger => "AudioStinger",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "Portrait" => Ok(Self::Portrait),
            "Cutscene" => Ok(Self::Cutscene),
            "CgIllustration" => Ok(Self::CgIllustration),
            "AudioStinger" => Ok(Self::AudioStinger),
            other => Err(format!(
                "unknown NarrativeMediaDeltaAssetVariantKind `{other}`"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NarrativeMediaDeltaAuditStatus {
    Passed,
    Warning,
    Failed,
    Pending,
}

impl NarrativeMediaDeltaAuditStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Passed => "Passed",
            Self::Warning => "Warning",
            Self::Failed => "Failed",
            Self::Pending => "Pending",
        }
    }

    #[must_use]
    pub const fn severity_rank(self) -> u8 {
        match self {
            Self::Passed => 0,
            Self::Warning => 1,
            Self::Pending => 2,
            Self::Failed => 3,
        }
    }

    #[must_use]
    pub const fn is_applicable(self) -> bool {
        matches!(self, Self::Passed | Self::Warning)
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "Passed" => Ok(Self::Passed),
            "Warning" => Ok(Self::Warning),
            "Failed" => Ok(Self::Failed),
            "Pending" => Ok(Self::Pending),
            other => Err(format!("unknown NarrativeMediaDeltaAuditStatus `{other}`")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NarrativeMediaDeltaPatchDiffKind {
    Added,
    Removed,
    Modified,
}

impl NarrativeMediaDeltaPatchDiffKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Added => "Added",
            Self::Removed => "Removed",
            Self::Modified => "Modified",
        }
    }

    #[must_use]
    pub const fn wire_discriminant(self) -> u32 {
        match self {
            Self::Added => 0,
            Self::Removed => 1,
            Self::Modified => 2,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct NarrativeMediaDeltaAuditFinding {
    pub code: String,
    pub locale: Option<String>,
    pub target_id: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaDeltaPreflightAudit {
    pub auditor: String,
    pub audit_logical_tick: u64,
    pub audit_status: NarrativeMediaDeltaAuditStatus,
    pub voiceover_delta_count: u32,
    pub subtitle_delta_count: u32,
    pub asset_variant_delta_count: u32,
    pub affected_locale_count: u32,
    pub blocking_issue_count: u32,
    pub warning_count: u32,
    pub blocking_issues: Vec<NarrativeMediaDeltaAuditFinding>,
    pub warnings: Vec<String>,
}

impl NarrativeMediaDeltaPreflightAudit {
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
    ) -> Result<Self, String> {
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
    ) -> Result<(), String> {
        if self.auditor.trim().is_empty() || self.auditor.len() > IDENTIFIER_MAX_LEN {
            return Err(String::from(
                "preflight_audit.auditor must be non-empty and <= 128 chars",
            ));
        }
        if self.voiceover_delta_count as usize != expected_vo {
            return Err(format!(
                "preflight_audit.voiceover_delta_count ({}) does not match actual count ({expected_vo})",
                self.voiceover_delta_count
            ));
        }
        if self.subtitle_delta_count as usize != expected_sub {
            return Err(format!(
                "preflight_audit.subtitle_delta_count ({}) does not match actual count ({expected_sub})",
                self.subtitle_delta_count
            ));
        }
        if self.asset_variant_delta_count as usize != expected_var {
            return Err(format!(
                "preflight_audit.asset_variant_delta_count ({}) does not match actual count ({expected_var})",
                self.asset_variant_delta_count
            ));
        }
        if self.affected_locale_count as usize != expected_locales {
            return Err(format!(
                "preflight_audit.affected_locale_count ({}) does not match actual count ({expected_locales})",
                self.affected_locale_count
            ));
        }
        if self.blocking_issue_count as usize != self.blocking_issues.len() {
            return Err(String::from(
                "preflight_audit.blocking_issue_count does not match blocking_issues length",
            ));
        }
        if self.warning_count as usize != self.warnings.len() {
            return Err(String::from(
                "preflight_audit.warning_count does not match warnings length",
            ));
        }
        for finding in &self.blocking_issues {
            if finding.code.trim().is_empty()
                || finding.target_id.trim().is_empty()
                || finding.detail.trim().is_empty()
            {
                return Err(String::from(
                    "blocking_issue code, target_id, and detail must be non-empty",
                ));
            }
            if let Some(locale) = &finding.locale {
                validate_locale_field("blocking_issue.locale", locale)?;
            }
        }
        for warn in &self.warnings {
            if warn.trim().is_empty() {
                return Err(String::from("warning message must be non-empty"));
            }
        }
        if !self.blocking_issues.is_empty()
            && self.audit_status != NarrativeMediaDeltaAuditStatus::Failed
        {
            return Err(String::from(
                "blocking issues present requires audit_status == Failed",
            ));
        }
        if self.audit_status == NarrativeMediaDeltaAuditStatus::Passed
            && (!self.blocking_issues.is_empty() || !self.warnings.is_empty())
        {
            return Err(String::from(
                "audit_status == Passed cannot contain blocking issues or warnings",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaVoiceoverTrackDelta {
    pub line_id: String,
    pub locale: String,
    pub op_kind: NarrativeMediaDeltaOpKind,
    pub layer_tier: NarrativeMediaDeltaLayerTier,
    pub previous_audio_path: Option<String>,
    pub next_audio_path: Option<String>,
    pub previous_audio_blake3_hex: Option<String>,
    pub next_audio_blake3_hex: Option<String>,
    pub previous_byte_len: u64,
    pub next_byte_len: u64,
    pub previous_duration_ms: u64,
    pub next_duration_ms: u64,
    pub previous_lip_sync_cues: u32,
    pub next_lip_sync_cues: u32,
}

impl NarrativeMediaVoiceoverTrackDelta {
    fn validate(&self) -> Result<(), String> {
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
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaSubtitleTrackDelta {
    pub line_id: String,
    pub locale: String,
    pub op_kind: NarrativeMediaDeltaOpKind,
    pub previous_subtitle_key: Option<String>,
    pub next_subtitle_key: Option<String>,
    pub previous_text_blake3_hex: Option<String>,
    pub next_text_blake3_hex: Option<String>,
    pub previous_cue_count: u32,
    pub next_cue_count: u32,
    pub previous_duration_ms: u64,
    pub next_duration_ms: u64,
}

impl NarrativeMediaSubtitleTrackDelta {
    fn validate(&self) -> Result<(), String> {
        validate_identifier("subtitle.line_id", &self.line_id)?;
        validate_locale_field("subtitle.locale", &self.locale)?;
        match self.op_kind {
            NarrativeMediaDeltaOpKind::Add => {
                if self.previous_subtitle_key.is_some() || self.previous_text_blake3_hex.is_some() {
                    return Err(String::from(
                        "subtitle Add must not set previous_subtitle_key/hash",
                    ));
                }
                let next_key = self
                    .next_subtitle_key
                    .as_deref()
                    .ok_or_else(|| String::from("subtitle Add requires next_subtitle_key"))?;
                validate_identifier("subtitle.next_subtitle_key", next_key)?;
                let next_hash = self
                    .next_text_blake3_hex
                    .as_deref()
                    .ok_or_else(|| String::from("subtitle Add requires next_text_blake3_hex"))?;
                validate_digest_hex("subtitle.next_text_blake3_hex", next_hash)?;
            }
            NarrativeMediaDeltaOpKind::Modify => {
                let prev_key = self.previous_subtitle_key.as_deref().ok_or_else(|| {
                    String::from("subtitle Modify requires previous_subtitle_key")
                })?;
                validate_identifier("subtitle.previous_subtitle_key", prev_key)?;
                let next_key = self
                    .next_subtitle_key
                    .as_deref()
                    .ok_or_else(|| String::from("subtitle Modify requires next_subtitle_key"))?;
                validate_identifier("subtitle.next_subtitle_key", next_key)?;
                let prev_hash = self.previous_text_blake3_hex.as_deref().ok_or_else(|| {
                    String::from("subtitle Modify requires previous_text_blake3_hex")
                })?;
                validate_digest_hex("subtitle.previous_text_blake3_hex", prev_hash)?;
                let next_hash = self
                    .next_text_blake3_hex
                    .as_deref()
                    .ok_or_else(|| String::from("subtitle Modify requires next_text_blake3_hex"))?;
                validate_digest_hex("subtitle.next_text_blake3_hex", next_hash)?;
            }
            NarrativeMediaDeltaOpKind::Remove => {
                if self.next_subtitle_key.is_some() || self.next_text_blake3_hex.is_some() {
                    return Err(String::from(
                        "subtitle Remove must not set next_subtitle_key/hash",
                    ));
                }
                let prev_key = self.previous_subtitle_key.as_deref().ok_or_else(|| {
                    String::from("subtitle Remove requires previous_subtitle_key")
                })?;
                validate_identifier("subtitle.previous_subtitle_key", prev_key)?;
                let prev_hash = self.previous_text_blake3_hex.as_deref().ok_or_else(|| {
                    String::from("subtitle Remove requires previous_text_blake3_hex")
                })?;
                validate_digest_hex("subtitle.previous_text_blake3_hex", prev_hash)?;
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaAssetVariantDelta {
    pub variant_id: String,
    pub locale: String,
    pub variant_kind: NarrativeMediaDeltaAssetVariantKind,
    pub op_kind: NarrativeMediaDeltaOpKind,
    pub layer_tier: NarrativeMediaDeltaLayerTier,
    pub previous_asset_path: Option<String>,
    pub next_asset_path: Option<String>,
    pub previous_asset_blake3_hex: Option<String>,
    pub next_asset_blake3_hex: Option<String>,
    pub previous_byte_len: u64,
    pub next_byte_len: u64,
}

impl NarrativeMediaAssetVariantDelta {
    fn validate(&self) -> Result<(), String> {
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
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaLocaleCoverageDelta {
    pub locale: String,
    pub total_lines: u32,
    pub voiceover_covered_lines: u32,
    pub subtitle_covered_lines: u32,
    pub variant_covered_entries: u32,
    pub voiceover_coverage_bps: u32,
    pub subtitle_coverage_bps: u32,
    pub net_added_bytes: u64,
    pub net_removed_bytes: u64,
    pub content_blake3_hex: String,
}

impl NarrativeMediaLocaleCoverageDelta {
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
    ) -> Result<Self, String> {
        let entry = Self {
            locale: locale.into(),
            total_lines,
            voiceover_covered_lines,
            subtitle_covered_lines,
            variant_covered_entries,
            voiceover_coverage_bps: compute_narrative_media_delta_coverage_bps(
                voiceover_covered_lines,
                total_lines,
            ),
            subtitle_coverage_bps: compute_narrative_media_delta_coverage_bps(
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

    fn validate(&self) -> Result<(), String> {
        validate_locale_field("locale_coverage.locale", &self.locale)?;
        if self.voiceover_covered_lines > self.total_lines {
            return Err(format!(
                "locale_coverage `{}`: voiceover_covered_lines exceeds total_lines",
                self.locale
            ));
        }
        if self.subtitle_covered_lines > self.total_lines {
            return Err(format!(
                "locale_coverage `{}`: subtitle_covered_lines exceeds total_lines",
                self.locale
            ));
        }
        let expected_vo = compute_narrative_media_delta_coverage_bps(
            self.voiceover_covered_lines,
            self.total_lines,
        );
        if self.voiceover_coverage_bps != expected_vo
            || self.voiceover_coverage_bps > NARRATIVE_MEDIA_DELTA_PATCH_BPS_SCALE
        {
            return Err(format!(
                "locale_coverage `{}`: voiceover_coverage_bps ({}) does not match expected ({expected_vo})",
                self.locale, self.voiceover_coverage_bps
            ));
        }
        let expected_sub = compute_narrative_media_delta_coverage_bps(
            self.subtitle_covered_lines,
            self.total_lines,
        );
        if self.subtitle_coverage_bps != expected_sub
            || self.subtitle_coverage_bps > NARRATIVE_MEDIA_DELTA_PATCH_BPS_SCALE
        {
            return Err(format!(
                "locale_coverage `{}`: subtitle_coverage_bps ({}) does not match expected ({expected_sub})",
                self.locale, self.subtitle_coverage_bps
            ));
        }
        validate_digest_hex(
            "locale_coverage.content_blake3_hex",
            &self.content_blake3_hex,
        )?;
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaDeltaPatchSnapshot {
    pub schema_version: u32,
    pub snapshot_seq: u64,
    pub logical_patch_version: u64,
    pub patch_id: String,
    pub base_default_locale: String,
    pub target_default_locale: String,
    pub base_manifest_blake3_hex: String,
    pub target_manifest_blake3_hex: String,
    pub voiceover_deltas: Vec<NarrativeMediaVoiceoverTrackDelta>,
    pub subtitle_deltas: Vec<NarrativeMediaSubtitleTrackDelta>,
    pub asset_variant_deltas: Vec<NarrativeMediaAssetVariantDelta>,
    pub locale_coverage: BTreeMap<String, NarrativeMediaLocaleCoverageDelta>,
    pub preflight_audit: NarrativeMediaDeltaPreflightAudit,
    pub tags: BTreeSet<String>,
    pub metadata: BTreeMap<String, String>,
    pub payload_blake3_hex: String,
    pub content_blake3_hex: String,
}

impl NarrativeMediaDeltaPatchSnapshot {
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
    ) -> Result<Self, String> {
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

    #[must_use]
    pub fn compute_payload_blake3_hex(&self) -> String {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(NARRATIVE_MEDIA_DELTA_PATCH_PAYLOAD_DIGEST_DOMAIN);
        hasher.write_bytes(&[0x00]);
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

        hash_to_hex(&hasher.finalize())
    }

    #[must_use]
    pub fn compute_content_blake3_hex(&self) -> String {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(NARRATIVE_MEDIA_DELTA_PATCH_ENVELOPE_DIGEST_DOMAIN);
        hasher.write_bytes(&[0x00]);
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
        hash_to_hex(&hasher.finalize())
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != NARRATIVE_MEDIA_DELTA_PATCH_SCHEMA_VERSION {
            return Err(format!(
                "unsupported schema_version {} (expected {NARRATIVE_MEDIA_DELTA_PATCH_SCHEMA_VERSION})",
                self.schema_version
            ));
        }
        if self.snapshot_seq == 0 {
            return Err(String::from("snapshot_seq must be >= 1"));
        }
        if self.logical_patch_version == 0 {
            return Err(String::from("logical_patch_version must be >= 1"));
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
            return Err(format!(
                "voiceover_deltas exceeds limit ({} > {NARRATIVE_MEDIA_DELTA_PATCH_MAX_VOICEOVER_DELTAS})",
                self.voiceover_deltas.len()
            ));
        }
        if self.subtitle_deltas.len() > NARRATIVE_MEDIA_DELTA_PATCH_MAX_SUBTITLE_DELTAS {
            return Err(format!(
                "subtitle_deltas exceeds limit ({} > {NARRATIVE_MEDIA_DELTA_PATCH_MAX_SUBTITLE_DELTAS})",
                self.subtitle_deltas.len()
            ));
        }
        if self.asset_variant_deltas.len() > NARRATIVE_MEDIA_DELTA_PATCH_MAX_VARIANT_DELTAS {
            return Err(format!(
                "asset_variant_deltas exceeds limit ({} > {NARRATIVE_MEDIA_DELTA_PATCH_MAX_VARIANT_DELTAS})",
                self.asset_variant_deltas.len()
            ));
        }
        if self.locale_coverage.len() > NARRATIVE_MEDIA_DELTA_PATCH_MAX_LOCALES {
            return Err(format!(
                "locale_coverage exceeds limit ({} > {NARRATIVE_MEDIA_DELTA_PATCH_MAX_LOCALES})",
                self.locale_coverage.len()
            ));
        }

        let mut seen_vo = BTreeSet::new();
        for item in &self.voiceover_deltas {
            item.validate()?;
            if !seen_vo.insert((item.line_id.as_str(), item.locale.as_str())) {
                return Err(format!(
                    "duplicate voiceover delta for ({}, {})",
                    item.line_id, item.locale
                ));
            }
        }

        let mut seen_sub = BTreeSet::new();
        for item in &self.subtitle_deltas {
            item.validate()?;
            if !seen_sub.insert((item.line_id.as_str(), item.locale.as_str())) {
                return Err(format!(
                    "duplicate subtitle delta for ({}, {})",
                    item.line_id, item.locale
                ));
            }
        }

        let mut seen_var = BTreeSet::new();
        for item in &self.asset_variant_deltas {
            item.validate()?;
            if !seen_var.insert((item.variant_id.as_str(), item.locale.as_str())) {
                return Err(format!(
                    "duplicate asset_variant delta for ({}, {})",
                    item.variant_id, item.locale
                ));
            }
        }

        for (key, cov) in &self.locale_coverage {
            if key != &cov.locale {
                return Err(format!(
                    "locale_coverage map key `{key}` does not match entry locale `{}`",
                    cov.locale
                ));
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
                return Err(String::from("tag must be non-empty and <= 128 chars"));
            }
        }
        for (k, v) in &self.metadata {
            if k.trim().is_empty()
                || k.len() > IDENTIFIER_MAX_LEN
                || v.len() > METADATA_VALUE_MAX_LEN
            {
                return Err(String::from("metadata key/value out of allowed bounds"));
            }
        }

        let expected_payload = self.compute_payload_blake3_hex();
        if self.payload_blake3_hex != expected_payload {
            return Err(format!(
                "payload BLAKE3 integrity mismatch: expected `{expected_payload}`, found `{}`",
                self.payload_blake3_hex
            ));
        }
        let expected_content = self.compute_content_blake3_hex();
        if self.content_blake3_hex != expected_content {
            return Err(format!(
                "envelope BLAKE3 integrity mismatch: expected `{expected_content}`, found `{}`",
                self.content_blake3_hex
            ));
        }

        Ok(())
    }

    #[must_use]
    pub fn summary(&self) -> NarrativeMediaDeltaPatchSummary {
        let min_voiceover_coverage_bps = self
            .locale_coverage
            .values()
            .map(|c| c.voiceover_coverage_bps)
            .min()
            .unwrap_or(NARRATIVE_MEDIA_DELTA_PATCH_BPS_SCALE);
        let min_subtitle_coverage_bps = self
            .locale_coverage
            .values()
            .map(|c| c.subtitle_coverage_bps)
            .min()
            .unwrap_or(NARRATIVE_MEDIA_DELTA_PATCH_BPS_SCALE);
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
            blocking_issue_count: self.preflight_audit.blocking_issue_count,
            warning_count: self.preflight_audit.warning_count,
            min_voiceover_coverage_bps,
            min_subtitle_coverage_bps,
            payload_blake3_hex: self.payload_blake3_hex.clone(),
            content_blake3_hex: self.content_blake3_hex.clone(),
        }
    }

    #[must_use]
    pub fn to_canonical_ron(&self) -> String {
        let mut out = String::with_capacity(1024);
        out.push_str("(\n");
        let _ = writeln!(out, "    schema_version: {},", self.schema_version);
        let _ = writeln!(out, "    snapshot_seq: {},", self.snapshot_seq);
        let _ = writeln!(
            out,
            "    logical_patch_version: {},",
            self.logical_patch_version
        );
        let _ = writeln!(out, "    patch_id: {},", ron_string(&self.patch_id));
        let _ = writeln!(
            out,
            "    base_default_locale: {},",
            ron_string(&self.base_default_locale)
        );
        let _ = writeln!(
            out,
            "    target_default_locale: {},",
            ron_string(&self.target_default_locale)
        );
        let _ = writeln!(
            out,
            "    base_manifest_blake3_hex: {},",
            ron_string(&self.base_manifest_blake3_hex)
        );
        let _ = writeln!(
            out,
            "    target_manifest_blake3_hex: {},",
            ron_string(&self.target_manifest_blake3_hex)
        );

        if self.voiceover_deltas.is_empty() {
            out.push_str("    voiceover_deltas: [],\n");
        } else {
            out.push_str("    voiceover_deltas: [\n");
            for item in &self.voiceover_deltas {
                out.push_str("        (\n");
                let _ = writeln!(out, "            line_id: {},", ron_string(&item.line_id));
                let _ = writeln!(out, "            locale: {},", ron_string(&item.locale));
                let _ = writeln!(out, "            op_kind: {},", item.op_kind.as_str());
                let _ = writeln!(out, "            layer_tier: {},", item.layer_tier.as_str());
                let _ = writeln!(
                    out,
                    "            previous_audio_path: {},",
                    ron_opt_string(item.previous_audio_path.as_deref())
                );
                let _ = writeln!(
                    out,
                    "            next_audio_path: {},",
                    ron_opt_string(item.next_audio_path.as_deref())
                );
                let _ = writeln!(
                    out,
                    "            previous_audio_blake3_hex: {},",
                    ron_opt_string(item.previous_audio_blake3_hex.as_deref())
                );
                let _ = writeln!(
                    out,
                    "            next_audio_blake3_hex: {},",
                    ron_opt_string(item.next_audio_blake3_hex.as_deref())
                );
                let _ = writeln!(
                    out,
                    "            previous_byte_len: {},",
                    item.previous_byte_len
                );
                let _ = writeln!(out, "            next_byte_len: {},", item.next_byte_len);
                let _ = writeln!(
                    out,
                    "            previous_duration_ms: {},",
                    item.previous_duration_ms
                );
                let _ = writeln!(
                    out,
                    "            next_duration_ms: {},",
                    item.next_duration_ms
                );
                let _ = writeln!(
                    out,
                    "            previous_lip_sync_cues: {},",
                    item.previous_lip_sync_cues
                );
                let _ = writeln!(
                    out,
                    "            next_lip_sync_cues: {},",
                    item.next_lip_sync_cues
                );
                out.push_str("        ),\n");
            }
            out.push_str("    ],\n");
        }

        if self.subtitle_deltas.is_empty() {
            out.push_str("    subtitle_deltas: [],\n");
        } else {
            out.push_str("    subtitle_deltas: [\n");
            for item in &self.subtitle_deltas {
                out.push_str("        (\n");
                let _ = writeln!(out, "            line_id: {},", ron_string(&item.line_id));
                let _ = writeln!(out, "            locale: {},", ron_string(&item.locale));
                let _ = writeln!(out, "            op_kind: {},", item.op_kind.as_str());
                let _ = writeln!(
                    out,
                    "            previous_subtitle_key: {},",
                    ron_opt_string(item.previous_subtitle_key.as_deref())
                );
                let _ = writeln!(
                    out,
                    "            next_subtitle_key: {},",
                    ron_opt_string(item.next_subtitle_key.as_deref())
                );
                let _ = writeln!(
                    out,
                    "            previous_text_blake3_hex: {},",
                    ron_opt_string(item.previous_text_blake3_hex.as_deref())
                );
                let _ = writeln!(
                    out,
                    "            next_text_blake3_hex: {},",
                    ron_opt_string(item.next_text_blake3_hex.as_deref())
                );
                let _ = writeln!(
                    out,
                    "            previous_cue_count: {},",
                    item.previous_cue_count
                );
                let _ = writeln!(out, "            next_cue_count: {},", item.next_cue_count);
                let _ = writeln!(
                    out,
                    "            previous_duration_ms: {},",
                    item.previous_duration_ms
                );
                let _ = writeln!(
                    out,
                    "            next_duration_ms: {},",
                    item.next_duration_ms
                );
                out.push_str("        ),\n");
            }
            out.push_str("    ],\n");
        }

        if self.asset_variant_deltas.is_empty() {
            out.push_str("    asset_variant_deltas: [],\n");
        } else {
            out.push_str("    asset_variant_deltas: [\n");
            for item in &self.asset_variant_deltas {
                out.push_str("        (\n");
                let _ = writeln!(
                    out,
                    "            variant_id: {},",
                    ron_string(&item.variant_id)
                );
                let _ = writeln!(out, "            locale: {},", ron_string(&item.locale));
                let _ = writeln!(
                    out,
                    "            variant_kind: {},",
                    item.variant_kind.as_str()
                );
                let _ = writeln!(out, "            op_kind: {},", item.op_kind.as_str());
                let _ = writeln!(out, "            layer_tier: {},", item.layer_tier.as_str());
                let _ = writeln!(
                    out,
                    "            previous_asset_path: {},",
                    ron_opt_string(item.previous_asset_path.as_deref())
                );
                let _ = writeln!(
                    out,
                    "            next_asset_path: {},",
                    ron_opt_string(item.next_asset_path.as_deref())
                );
                let _ = writeln!(
                    out,
                    "            previous_asset_blake3_hex: {},",
                    ron_opt_string(item.previous_asset_blake3_hex.as_deref())
                );
                let _ = writeln!(
                    out,
                    "            next_asset_blake3_hex: {},",
                    ron_opt_string(item.next_asset_blake3_hex.as_deref())
                );
                let _ = writeln!(
                    out,
                    "            previous_byte_len: {},",
                    item.previous_byte_len
                );
                let _ = writeln!(out, "            next_byte_len: {},", item.next_byte_len);
                out.push_str("        ),\n");
            }
            out.push_str("    ],\n");
        }

        if self.locale_coverage.is_empty() {
            out.push_str("    locale_coverage: {},\n");
        } else {
            out.push_str("    locale_coverage: {\n");
            for (k, cov) in &self.locale_coverage {
                let _ = writeln!(out, "        {}: (", ron_string(k));
                let _ = writeln!(out, "            locale: {},", ron_string(&cov.locale));
                let _ = writeln!(out, "            total_lines: {},", cov.total_lines);
                let _ = writeln!(
                    out,
                    "            voiceover_covered_lines: {},",
                    cov.voiceover_covered_lines
                );
                let _ = writeln!(
                    out,
                    "            subtitle_covered_lines: {},",
                    cov.subtitle_covered_lines
                );
                let _ = writeln!(
                    out,
                    "            variant_covered_entries: {},",
                    cov.variant_covered_entries
                );
                let _ = writeln!(
                    out,
                    "            voiceover_coverage_bps: {},",
                    cov.voiceover_coverage_bps
                );
                let _ = writeln!(
                    out,
                    "            subtitle_coverage_bps: {},",
                    cov.subtitle_coverage_bps
                );
                let _ = writeln!(out, "            net_added_bytes: {},", cov.net_added_bytes);
                let _ = writeln!(
                    out,
                    "            net_removed_bytes: {},",
                    cov.net_removed_bytes
                );
                let _ = writeln!(
                    out,
                    "            content_blake3_hex: {},",
                    ron_string(&cov.content_blake3_hex)
                );
                out.push_str("        ),\n");
            }
            out.push_str("    },\n");
        }

        out.push_str("    preflight_audit: (\n");
        let _ = writeln!(
            out,
            "        auditor: {},",
            ron_string(&self.preflight_audit.auditor)
        );
        let _ = writeln!(
            out,
            "        audit_logical_tick: {},",
            self.preflight_audit.audit_logical_tick
        );
        let _ = writeln!(
            out,
            "        audit_status: {},",
            self.preflight_audit.audit_status.as_str()
        );
        let _ = writeln!(
            out,
            "        voiceover_delta_count: {},",
            self.preflight_audit.voiceover_delta_count
        );
        let _ = writeln!(
            out,
            "        subtitle_delta_count: {},",
            self.preflight_audit.subtitle_delta_count
        );
        let _ = writeln!(
            out,
            "        asset_variant_delta_count: {},",
            self.preflight_audit.asset_variant_delta_count
        );
        let _ = writeln!(
            out,
            "        affected_locale_count: {},",
            self.preflight_audit.affected_locale_count
        );
        let _ = writeln!(
            out,
            "        blocking_issue_count: {},",
            self.preflight_audit.blocking_issue_count
        );
        let _ = writeln!(
            out,
            "        warning_count: {},",
            self.preflight_audit.warning_count
        );
        if self.preflight_audit.blocking_issues.is_empty() {
            out.push_str("        blocking_issues: [],\n");
        } else {
            out.push_str("        blocking_issues: [\n");
            for finding in &self.preflight_audit.blocking_issues {
                out.push_str("            (\n");
                let _ = writeln!(out, "                code: {},", ron_string(&finding.code));
                let _ = writeln!(
                    out,
                    "                locale: {},",
                    ron_opt_string(finding.locale.as_deref())
                );
                let _ = writeln!(
                    out,
                    "                target_id: {},",
                    ron_string(&finding.target_id)
                );
                let _ = writeln!(
                    out,
                    "                detail: {},",
                    ron_string(&finding.detail)
                );
                out.push_str("            ),\n");
            }
            out.push_str("        ],\n");
        }
        write_ron_str_list(
            &mut out,
            "        ",
            "warnings",
            &self.preflight_audit.warnings,
        );
        out.push_str("    ),\n");

        write_ron_str_set(&mut out, "    ", "tags", &self.tags);
        if self.metadata.is_empty() {
            out.push_str("    metadata: {},\n");
        } else {
            out.push_str("    metadata: {\n");
            for (k, v) in &self.metadata {
                let _ = writeln!(out, "        {}: {},", ron_string(k), ron_string(v));
            }
            out.push_str("    },\n");
        }
        let _ = writeln!(
            out,
            "    payload_blake3_hex: {},",
            ron_string(&self.payload_blake3_hex)
        );
        let _ = writeln!(
            out,
            "    content_blake3_hex: {},",
            ron_string(&self.content_blake3_hex)
        );
        out.push_str(")\n");
        out
    }

    #[must_use]
    pub fn to_canonical_json(&self) -> String {
        snapshot_to_json(self).to_pretty_string()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaDeltaPatchSummary {
    pub snapshot_seq: u64,
    pub logical_patch_version: u64,
    pub patch_id: String,
    pub base_default_locale: String,
    pub target_default_locale: String,
    pub voiceover_delta_count: usize,
    pub subtitle_delta_count: usize,
    pub asset_variant_delta_count: usize,
    pub affected_locale_count: usize,
    pub audit_status: NarrativeMediaDeltaAuditStatus,
    pub blocking_issue_count: u32,
    pub warning_count: u32,
    pub min_voiceover_coverage_bps: u32,
    pub min_subtitle_coverage_bps: u32,
    pub payload_blake3_hex: String,
    pub content_blake3_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaTrackDeltaDiff {
    pub line_id: String,
    pub locale: String,
    pub kind: NarrativeMediaDeltaPatchDiffKind,
    pub previous_op: Option<NarrativeMediaDeltaOpKind>,
    pub next_op: Option<NarrativeMediaDeltaOpKind>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaVariantDeltaDiff {
    pub variant_id: String,
    pub locale: String,
    pub kind: NarrativeMediaDeltaPatchDiffKind,
    pub previous_op: Option<NarrativeMediaDeltaOpKind>,
    pub next_op: Option<NarrativeMediaDeltaOpKind>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaLocaleCoverageDeltaDiff {
    pub locale: String,
    pub kind: NarrativeMediaDeltaPatchDiffKind,
    pub voiceover_coverage_bps_delta: i32,
    pub subtitle_coverage_bps_delta: i32,
    pub variant_covered_entries_delta: i32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaDeltaPatchDiff {
    pub from_seq: u64,
    pub to_seq: u64,
    pub from_logical_patch_version: u64,
    pub to_logical_patch_version: u64,
    pub from_patch_id: String,
    pub to_patch_id: String,
    pub from_audit_status: NarrativeMediaDeltaAuditStatus,
    pub to_audit_status: NarrativeMediaDeltaAuditStatus,
    pub base_manifest_changed: bool,
    pub target_manifest_changed: bool,
    pub default_locale_changed: bool,
    pub audit_status_changed: bool,
    pub voiceover_diffs: Vec<NarrativeMediaTrackDeltaDiff>,
    pub subtitle_diffs: Vec<NarrativeMediaTrackDeltaDiff>,
    pub asset_variant_diffs: Vec<NarrativeMediaVariantDeltaDiff>,
    pub locale_coverage_diffs: Vec<NarrativeMediaLocaleCoverageDeltaDiff>,
    pub added_tags: BTreeSet<String>,
    pub removed_tags: BTreeSet<String>,
    pub changed_metadata_keys: BTreeSet<String>,
    pub diff_blake3_hex: String,
}

impl NarrativeMediaDeltaPatchDiff {
    #[must_use]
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

    #[must_use]
    pub fn has_audit_regression(&self) -> bool {
        self.to_audit_status.severity_rank() > self.from_audit_status.severity_rank()
    }

    #[must_use]
    pub fn has_coverage_regression(&self) -> bool {
        self.locale_coverage_diffs.iter().any(|d| {
            d.kind == NarrativeMediaDeltaPatchDiffKind::Removed
                || d.voiceover_coverage_bps_delta < 0
                || d.subtitle_coverage_bps_delta < 0
                || d.variant_covered_entries_delta < 0
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaDeltaPatchStoreHistoryItem {
    pub file_name: String,
    pub file_seq: u64,
    pub valid: bool,
    pub summary: Option<NarrativeMediaDeltaPatchSummary>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaDeltaPatchStoreInspectOptions {
    pub store_dir: PathBuf,
    pub format: NarrativeMediaDeltaPatchStoreOutputFormat,
    pub out_path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaDeltaPatchStoreInspectReport {
    pub store_dir: String,
    pub integrity_status: NarrativeMediaDeltaPatchStoreIntegrityStatus,
    pub active_present: bool,
    pub active_valid: bool,
    pub active_summary: Option<NarrativeMediaDeltaPatchSummary>,
    pub active_error: Option<String>,
    pub backup_present: bool,
    pub backup_valid: bool,
    pub backup_error: Option<String>,
    pub history_items: Vec<NarrativeMediaDeltaPatchStoreHistoryItem>,
    pub valid_history_count: usize,
    pub corrupted_history_count: usize,
    pub quarantine_files: Vec<String>,
    pub residual_tmp_files: Vec<String>,
    pub issues: Vec<String>,
    pub report_blake3_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaDeltaPatchStoreVerifyOptions {
    pub store_dir: PathBuf,
    pub strict: bool,
    pub target_seq: Option<u64>,
    pub format: NarrativeMediaDeltaPatchStoreOutputFormat,
    pub out_path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaDeltaPatchStoreVerifyReport {
    pub store_dir: String,
    pub strict: bool,
    pub target_seq: Option<u64>,
    pub verified: bool,
    pub checked_file_count: usize,
    pub valid_file_count: usize,
    pub failed_file_count: usize,
    pub quarantine_file_count: usize,
    pub residual_tmp_count: usize,
    pub issues: Vec<String>,
    pub report_blake3_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaDeltaPatchStoreDiffOptions {
    pub store_dir: PathBuf,
    pub from_seq: u64,
    pub to_seq: u64,
    pub fail_on_change: bool,
    pub fail_on_audit_regression: bool,
    pub fail_on_coverage_regression: bool,
    pub format: NarrativeMediaDeltaPatchStoreOutputFormat,
    pub out_path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaDeltaPatchStoreDiffReport {
    pub store_dir: String,
    pub fail_on_change: bool,
    pub fail_on_audit_regression: bool,
    pub fail_on_coverage_regression: bool,
    pub changed: bool,
    pub audit_regressed: bool,
    pub coverage_regressed: bool,
    pub diff: NarrativeMediaDeltaPatchDiff,
    pub report_blake3_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaDeltaPatchStoreAuditTransition {
    pub from_seq: u64,
    pub to_seq: u64,
    pub from_patch_id: String,
    pub to_patch_id: String,
    pub from_audit_status: NarrativeMediaDeltaAuditStatus,
    pub to_audit_status: NarrativeMediaDeltaAuditStatus,
    pub voiceover_diff_count: usize,
    pub subtitle_diff_count: usize,
    pub asset_variant_diff_count: usize,
    pub locale_coverage_diff_count: usize,
    pub audit_regressed: bool,
    pub coverage_regressed: bool,
    pub diff_blake3_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaDeltaPatchStoreAuditOptions {
    pub store_dir: PathBuf,
    pub require_passed: bool,
    pub fail_on_failed: bool,
    pub fail_on_pending: bool,
    pub fail_on_warnings: bool,
    pub max_blocking: Option<usize>,
    pub max_warnings: Option<usize>,
    pub min_voiceover_coverage_bps: Option<u32>,
    pub min_subtitle_coverage_bps: Option<u32>,
    pub format: NarrativeMediaDeltaPatchStoreOutputFormat,
    pub out_path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaDeltaPatchStoreAuditReport {
    pub store_dir: String,
    pub integrity_status: NarrativeMediaDeltaPatchStoreIntegrityStatus,
    pub require_passed: bool,
    pub fail_on_failed: bool,
    pub fail_on_pending: bool,
    pub fail_on_warnings: bool,
    pub max_blocking: Option<usize>,
    pub max_warnings: Option<usize>,
    pub min_voiceover_coverage_bps: Option<u32>,
    pub min_subtitle_coverage_bps: Option<u32>,
    pub policy_gate_passed: bool,
    pub active_summary: Option<NarrativeMediaDeltaPatchSummary>,
    pub total_history_count: usize,
    pub valid_history_count: usize,
    pub corrupted_history_count: usize,
    pub quarantine_file_count: usize,
    pub transitions: Vec<NarrativeMediaDeltaPatchStoreAuditTransition>,
    pub gate_violations: Vec<String>,
    pub issues: Vec<String>,
    pub report_blake3_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaDeltaPatchStorePruneOptions {
    pub store_dir: PathBuf,
    pub max_history: usize,
    pub max_quarantine: usize,
    pub clean_tmp: bool,
    pub dry_run: bool,
    pub format: NarrativeMediaDeltaPatchStoreOutputFormat,
    pub out_path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaDeltaPatchStorePruneReport {
    pub store_dir: String,
    pub dry_run: bool,
    pub max_history: usize,
    pub max_quarantine: usize,
    pub clean_tmp: bool,
    pub protected_active_seq: Option<u64>,
    pub pruned_history_files: Vec<String>,
    pub retained_history_count: usize,
    pub pruned_quarantine_files: Vec<String>,
    pub retained_quarantine_count: usize,
    pub cleaned_tmp_files: Vec<String>,
    pub report_blake3_hex: String,
}

#[must_use]
pub fn narrative_media_delta_patch_store_usage_text() -> String {
    [
        "unbound-engine-hub narrative-media-delta-patch-store - offline verification, diff, audit, and retention pruning for atomic narrative media delta patch stores",
        "",
        "USAGE:",
        "  unbound-engine-hub narrative-media-delta-patch-store inspect (<store_dir> | --store <store_dir>) [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub narrative-media-delta-patch-store verify (<store_dir> | --store <store_dir>) [--strict] [--seq <u64>] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub narrative-media-delta-patch-store diff (<store_dir> | --store <store_dir>) --from <seq> --to <seq> [--fail-on-change] [--fail-on-audit-regression] [--fail-on-coverage-regression] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub narrative-media-delta-patch-store audit (<store_dir> | --store <store_dir>) [--require-passed] [--fail-on-failed] [--fail-on-pending] [--fail-on-warnings] [--max-blocking <usize>] [--max-warnings <usize>] [--min-voiceover-coverage-bps <u32>] [--min-subtitle-coverage-bps <u32>] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub narrative-media-delta-patch-store prune (<store_dir> | --store <store_dir>) [--max-history <usize>] [--max-quarantine <usize>] [--clean-tmp] [--dry-run] [--format text|json|ron] [--json] [--ron] [--out <path>]",
    ]
    .join("\n")
}

#[must_use]
pub fn compute_narrative_media_delta_coverage_bps(covered: u32, total: u32) -> u32 {
    if total == 0 {
        return NARRATIVE_MEDIA_DELTA_PATCH_BPS_SCALE;
    }
    let clamped = covered.min(total);
    let numerator = u64::from(clamped) * u64::from(NARRATIVE_MEDIA_DELTA_PATCH_BPS_SCALE);
    (numerator / u64::from(total)) as u32
}

#[must_use]
pub fn narrative_media_delta_patch_history_file_name(sequence: u64) -> String {
    format!("patch_{sequence:020}.{NARRATIVE_MEDIA_DELTA_PATCH_FILE_EXTENSION}")
}

#[must_use]
pub fn parse_narrative_media_delta_patch_history_sequence(file_name: &str) -> Option<u64> {
    let rest = file_name.strip_prefix("patch_")?;
    let suffix = format!(".{NARRATIVE_MEDIA_DELTA_PATCH_FILE_EXTENSION}");
    let digits = rest.strip_suffix(&suffix)?;
    if digits.len() != 20 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let seq = digits.parse::<u64>().ok()?;
    (seq > 0).then_some(seq)
}

pub fn validate_narrative_media_delta_patch_id(patch_id: &str) -> Result<(), String> {
    if patch_id.len() < PATCH_ID_MIN_LEN || patch_id.len() > PATCH_ID_MAX_LEN {
        return Err(format!(
            "invalid patch_id `{patch_id}`: length must be in {PATCH_ID_MIN_LEN}..={PATCH_ID_MAX_LEN}"
        ));
    }
    let mut chars = patch_id.chars();
    let Some(first) = chars.next() else {
        return Err(String::from("patch_id cannot be empty"));
    };
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return Err(format!(
            "invalid patch_id `{patch_id}`: must start with lowercase ASCII letter or digit"
        ));
    }
    if !chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'))
    {
        return Err(format!(
            "invalid patch_id `{patch_id}`: may only contain [a-z0-9._-]"
        ));
    }
    Ok(())
}

pub fn validate_narrative_media_delta_virtual_path(path: &str) -> Result<(), String> {
    if path.is_empty() || path.len() > VIRTUAL_PATH_MAX_LEN {
        return Err(format!(
            "invalid virtual path `{path}`: length must be in 1..={VIRTUAL_PATH_MAX_LEN}"
        ));
    }
    if path.contains('\\')
        || path.starts_with('/')
        || path.ends_with('/')
        || path.contains(':')
        || path.contains("//")
        || path.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(format!(
            "invalid virtual path `{path}`: contains forbidden separators, whitespace, or drive colon"
        ));
    }
    for prefix in RESERVED_PATH_PREFIXES {
        if path.starts_with(prefix) {
            return Err(format!(
                "invalid virtual path `{path}`: uses reserved engine prefix `{prefix}`"
            ));
        }
    }
    for segment in path.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(format!(
                "invalid virtual path `{path}`: contains empty or traversal segment"
            ));
        }
    }
    Ok(())
}

pub fn compute_narrative_media_delta_patch_diff(
    from: &NarrativeMediaDeltaPatchSnapshot,
    to: &NarrativeMediaDeltaPatchSnapshot,
) -> Result<NarrativeMediaDeltaPatchDiff, String> {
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
                });
            }
            (Some(prev), None) => {
                locale_coverage_diffs.push(NarrativeMediaLocaleCoverageDeltaDiff {
                    locale: locale.to_owned(),
                    kind: NarrativeMediaDeltaPatchDiffKind::Removed,
                    voiceover_coverage_bps_delta: -(prev.voiceover_coverage_bps as i32),
                    subtitle_coverage_bps_delta: -(prev.subtitle_coverage_bps as i32),
                    variant_covered_entries_delta: -(prev.variant_covered_entries as i32),
                });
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
        from_audit_status: from.preflight_audit.audit_status,
        to_audit_status: to.preflight_audit.audit_status,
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

pub fn parse_narrative_media_delta_patch_snapshot_str(
    input: &str,
) -> Result<NarrativeMediaDeltaPatchSnapshot, String> {
    if input.len() > NARRATIVE_MEDIA_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(format!(
            "snapshot payload exceeds maximum allowed bytes ({} > {NARRATIVE_MEDIA_DELTA_PATCH_MAX_PAYLOAD_BYTES})",
            input.len()
        ));
    }
    let normalized = input.replace("\r\n", "\n");
    let trimmed = normalized.trim();
    if trimmed.is_empty() {
        return Err(String::from("snapshot input is empty"));
    }
    let snapshot = if trimmed.starts_with('{') {
        let parsed =
            ParsedJson::parse(trimmed).map_err(|err| format!("JSON parse error: {err}"))?;
        decode_snapshot_from_json(&parsed)?
    } else {
        let mut parser = RonParser::new(trimmed);
        let value = parser.parse_value(0)?;
        parser.skip_ws_and_comments()?;
        if !parser.is_eof() {
            return Err(format!(
                "unexpected trailing RON token at byte {}",
                parser.pos
            ));
        }
        decode_snapshot_from_ron(&value)?
    };
    snapshot.validate()?;
    Ok(snapshot)
}

pub fn save_narrative_media_delta_patch_snapshot(
    root_or_store_dir: &Path,
    snapshot: &NarrativeMediaDeltaPatchSnapshot,
    max_history: usize,
) -> Result<PathBuf, String> {
    if max_history == 0 || max_history > NARRATIVE_MEDIA_DELTA_PATCH_MAX_HISTORY_LIMIT {
        return Err(format!(
            "max_history must be in 1..={NARRATIVE_MEDIA_DELTA_PATCH_MAX_HISTORY_LIMIT}, got {max_history}"
        ));
    }
    snapshot.validate()?;
    let store_dir = resolve_store_dir(root_or_store_dir);
    let history_dir = store_dir.join(NARRATIVE_MEDIA_DELTA_PATCH_HISTORY_DIR_NAME);
    let quarantine_dir = store_dir.join(NARRATIVE_MEDIA_DELTA_PATCH_QUARANTINE_DIR_NAME);
    fs::create_dir_all(&history_dir).map_err(|e| {
        format!(
            "failed to create `{}`: {e}",
            normalize_display_path(&history_dir)
        )
    })?;
    fs::create_dir_all(&quarantine_dir).map_err(|e| {
        format!(
            "failed to create `{}`: {e}",
            normalize_display_path(&quarantine_dir)
        )
    })?;

    let encoded = snapshot.to_canonical_ron();
    let active_path = store_dir.join(NARRATIVE_MEDIA_DELTA_PATCH_ACTIVE_FILE_NAME);
    let backup_path = store_dir.join(format!(
        "{NARRATIVE_MEDIA_DELTA_PATCH_ACTIVE_FILE_NAME}{NARRATIVE_MEDIA_DELTA_PATCH_BACKUP_SUFFIX}"
    ));
    if active_path.exists() {
        let prev = fs::read_to_string(&active_path).map_err(|e| {
            format!(
                "failed to read previous active snapshot `{}`: {e}",
                normalize_display_path(&active_path)
            )
        })?;
        write_file_atomic(&backup_path, prev.as_bytes())?;
    }

    let history_path = history_dir.join(narrative_media_delta_patch_history_file_name(
        snapshot.snapshot_seq,
    ));
    write_file_atomic(&history_path, encoded.as_bytes())?;
    write_file_atomic(&active_path, encoded.as_bytes())?;

    let mut history_files = list_history_entries(&history_dir)?;
    if history_files.len() > max_history {
        history_files.sort_by_key(|(seq, _)| *seq);
        let drop_count = history_files.len() - max_history;
        for (seq, path) in history_files.into_iter().take(drop_count) {
            if seq != snapshot.snapshot_seq {
                let _ = fs::remove_file(path);
            }
        }
    }
    Ok(store_dir)
}

pub fn run_narrative_media_delta_patch_store_subcommand(
    args: &[String],
) -> Result<String, HubError> {
    let Some(first) = args.first().map(String::as_str) else {
        return Err(store_failed_error(
            "NARRATIVE_MEDIA_DELTA_PATCH_STORE_MISSING_SUBCOMMAND",
            NarrativeMediaDeltaPatchStoreOutputFormat::Text,
            &format!(
                "missing subcommand for `narrative-media-delta-patch-store` (expected `inspect`, `verify`, `diff`, `audit`, or `prune`)\n\n{}",
                narrative_media_delta_patch_store_usage_text()
            ),
        ));
    };

    match first {
        "help" | "--help" | "-h" => Ok(narrative_media_delta_patch_store_usage_text()),
        "inspect" => run_inspect_cli(&args[1..]),
        "verify" => run_verify_cli(&args[1..]),
        "diff" => run_diff_cli(&args[1..]),
        "audit" => run_audit_cli(&args[1..]),
        "prune" => run_prune_cli(&args[1..]),
        other => Err(store_failed_error(
            "NARRATIVE_MEDIA_DELTA_PATCH_STORE_UNKNOWN_SUBCOMMAND",
            detect_requested_format(&args[1..]),
            &format!(
                "unknown `narrative-media-delta-patch-store` subcommand `{other}` (expected `inspect`, `verify`, `diff`, `audit`, or `prune`)"
            ),
        )),
    }
}

pub fn inspect_narrative_media_delta_patch_store_cli(
    options: &NarrativeMediaDeltaPatchStoreInspectOptions,
) -> Result<(NarrativeMediaDeltaPatchStoreInspectReport, String), HubError> {
    let store_dir = resolve_store_dir(&options.store_dir);
    if !store_dir.exists() {
        return Err(store_not_found_error(
            "NARRATIVE_MEDIA_DELTA_PATCH_STORE_DIR_NOT_FOUND",
            options.format,
            &format!(
                "store directory `{}` does not exist",
                normalize_display_path(&store_dir)
            ),
        ));
    }
    let report = build_inspect_report(&store_dir).map_err(|msg| {
        store_failed_error(
            "NARRATIVE_MEDIA_DELTA_PATCH_STORE_IO_ERROR",
            options.format,
            &msg,
        )
    })?;
    let rendered = render_inspect_report(&report, options.format);
    if let Some(out_path) = &options.out_path {
        write_report_file_atomic(out_path, &rendered).map_err(|msg| {
            store_failed_error(
                "NARRATIVE_MEDIA_DELTA_PATCH_STORE_OUT_WRITE_FAILED",
                options.format,
                &msg,
            )
        })?;
    }
    if report.integrity_status == NarrativeMediaDeltaPatchStoreIntegrityStatus::Corrupted {
        return Err(HubError::NarrativeMediaDeltaPatchStoreCorrupted {
            code: "NARRATIVE_MEDIA_DELTA_PATCH_STORE_CORRUPTED",
            report: rendered,
        });
    }
    Ok((report, rendered))
}

pub fn verify_narrative_media_delta_patch_store_cli(
    options: &NarrativeMediaDeltaPatchStoreVerifyOptions,
) -> Result<(NarrativeMediaDeltaPatchStoreVerifyReport, String), HubError> {
    if options.target_seq == Some(0) {
        return Err(store_failed_error(
            "NARRATIVE_MEDIA_DELTA_PATCH_STORE_INVALID_SEQUENCE",
            options.format,
            "`--seq` must be >= 1",
        ));
    }
    let store_dir = resolve_store_dir(&options.store_dir);
    if !store_dir.exists() {
        return Err(store_not_found_error(
            "NARRATIVE_MEDIA_DELTA_PATCH_STORE_DIR_NOT_FOUND",
            options.format,
            &format!(
                "store directory `{}` does not exist",
                normalize_display_path(&store_dir)
            ),
        ));
    }
    let (report, missing_target) =
        build_verify_report(&store_dir, options.strict, options.target_seq).map_err(|msg| {
            store_failed_error(
                "NARRATIVE_MEDIA_DELTA_PATCH_STORE_IO_ERROR",
                options.format,
                &msg,
            )
        })?;
    let rendered = render_verify_report(&report, options.format);
    if let Some(out_path) = &options.out_path {
        write_report_file_atomic(out_path, &rendered).map_err(|msg| {
            store_failed_error(
                "NARRATIVE_MEDIA_DELTA_PATCH_STORE_OUT_WRITE_FAILED",
                options.format,
                &msg,
            )
        })?;
    }
    if missing_target {
        return Err(HubError::NarrativeMediaDeltaPatchStoreNotFound {
            code: "NARRATIVE_MEDIA_DELTA_PATCH_STORE_SEQ_NOT_FOUND",
            report: rendered,
        });
    }
    if !report.verified {
        return Err(HubError::NarrativeMediaDeltaPatchStoreCorrupted {
            code: "NARRATIVE_MEDIA_DELTA_PATCH_STORE_VERIFY_FAILED",
            report: rendered,
        });
    }
    Ok((report, rendered))
}

pub fn diff_narrative_media_delta_patch_store_cli(
    options: &NarrativeMediaDeltaPatchStoreDiffOptions,
) -> Result<(NarrativeMediaDeltaPatchStoreDiffReport, String), HubError> {
    if options.from_seq == 0 || options.to_seq == 0 {
        return Err(store_failed_error(
            "NARRATIVE_MEDIA_DELTA_PATCH_STORE_INVALID_SEQUENCE",
            options.format,
            "diff requires --from and --to sequence numbers >= 1",
        ));
    }
    let store_dir = resolve_store_dir(&options.store_dir);
    if !store_dir.exists() {
        return Err(store_not_found_error(
            "NARRATIVE_MEDIA_DELTA_PATCH_STORE_DIR_NOT_FOUND",
            options.format,
            &format!(
                "store directory `{}` does not exist",
                normalize_display_path(&store_dir)
            ),
        ));
    }
    let from_snap = load_snapshot_by_seq(&store_dir, options.from_seq, options.format)?;
    let to_snap = load_snapshot_by_seq(&store_dir, options.to_seq, options.format)?;
    let diff = compute_narrative_media_delta_patch_diff(&from_snap, &to_snap).map_err(|msg| {
        store_corrupted_error(
            "NARRATIVE_MEDIA_DELTA_PATCH_STORE_DIFF_FAILED",
            options.format,
            &msg,
        )
    })?;
    let changed = !diff.is_empty();
    let audit_regressed = diff.has_audit_regression();
    let coverage_regressed = diff.has_coverage_regression();
    let mut report = NarrativeMediaDeltaPatchStoreDiffReport {
        store_dir: normalize_display_path(&store_dir),
        fail_on_change: options.fail_on_change,
        fail_on_audit_regression: options.fail_on_audit_regression,
        fail_on_coverage_regression: options.fail_on_coverage_regression,
        changed,
        audit_regressed,
        coverage_regressed,
        diff,
        report_blake3_hex: String::new(),
    };
    report.report_blake3_hex = compute_diff_report_digest(&report);
    let rendered = render_diff_report(&report, options.format);
    if let Some(out_path) = &options.out_path {
        write_report_file_atomic(out_path, &rendered).map_err(|msg| {
            store_failed_error(
                "NARRATIVE_MEDIA_DELTA_PATCH_STORE_OUT_WRITE_FAILED",
                options.format,
                &msg,
            )
        })?;
    }
    if (options.fail_on_change && changed)
        || (options.fail_on_audit_regression && audit_regressed)
        || (options.fail_on_coverage_regression && coverage_regressed)
    {
        return Err(HubError::NarrativeMediaDeltaPatchStoreFailed {
            code: "NARRATIVE_MEDIA_DELTA_PATCH_STORE_DIFF_GATE_FAILED",
            report: rendered,
        });
    }
    Ok((report, rendered))
}

pub fn audit_narrative_media_delta_patch_store_cli(
    options: &NarrativeMediaDeltaPatchStoreAuditOptions,
) -> Result<(NarrativeMediaDeltaPatchStoreAuditReport, String), HubError> {
    if let Some(bps) = options.min_voiceover_coverage_bps
        && bps > NARRATIVE_MEDIA_DELTA_PATCH_BPS_SCALE
    {
        return Err(store_failed_error(
            "NARRATIVE_MEDIA_DELTA_PATCH_STORE_INVALID_THRESHOLD",
            options.format,
            &format!(
                "`--min-voiceover-coverage-bps` must be in 0..={NARRATIVE_MEDIA_DELTA_PATCH_BPS_SCALE}, got {bps}"
            ),
        ));
    }
    if let Some(bps) = options.min_subtitle_coverage_bps
        && bps > NARRATIVE_MEDIA_DELTA_PATCH_BPS_SCALE
    {
        return Err(store_failed_error(
            "NARRATIVE_MEDIA_DELTA_PATCH_STORE_INVALID_THRESHOLD",
            options.format,
            &format!(
                "`--min-subtitle-coverage-bps` must be in 0..={NARRATIVE_MEDIA_DELTA_PATCH_BPS_SCALE}, got {bps}"
            ),
        ));
    }
    let store_dir = resolve_store_dir(&options.store_dir);
    if !store_dir.exists() {
        return Err(store_not_found_error(
            "NARRATIVE_MEDIA_DELTA_PATCH_STORE_DIR_NOT_FOUND",
            options.format,
            &format!(
                "store directory `{}` does not exist",
                normalize_display_path(&store_dir)
            ),
        ));
    }
    let report = build_audit_report(&store_dir, options).map_err(|msg| {
        store_failed_error(
            "NARRATIVE_MEDIA_DELTA_PATCH_STORE_IO_ERROR",
            options.format,
            &msg,
        )
    })?;
    let rendered = render_audit_report(&report, options.format);
    if let Some(out_path) = &options.out_path {
        write_report_file_atomic(out_path, &rendered).map_err(|msg| {
            store_failed_error(
                "NARRATIVE_MEDIA_DELTA_PATCH_STORE_OUT_WRITE_FAILED",
                options.format,
                &msg,
            )
        })?;
    }
    if report.integrity_status == NarrativeMediaDeltaPatchStoreIntegrityStatus::Corrupted {
        return Err(HubError::NarrativeMediaDeltaPatchStoreCorrupted {
            code: "NARRATIVE_MEDIA_DELTA_PATCH_STORE_CORRUPTED",
            report: rendered,
        });
    }
    if !report.policy_gate_passed {
        return Err(HubError::NarrativeMediaDeltaPatchStoreFailed {
            code: "NARRATIVE_MEDIA_DELTA_PATCH_STORE_AUDIT_GATE_FAILED",
            report: rendered,
        });
    }
    Ok((report, rendered))
}

pub fn prune_narrative_media_delta_patch_store_cli(
    options: &NarrativeMediaDeltaPatchStorePruneOptions,
) -> Result<(NarrativeMediaDeltaPatchStorePruneReport, String), HubError> {
    if options.max_history == 0
        || options.max_history > NARRATIVE_MEDIA_DELTA_PATCH_MAX_HISTORY_LIMIT
    {
        return Err(store_failed_error(
            "NARRATIVE_MEDIA_DELTA_PATCH_STORE_INVALID_LIMIT",
            options.format,
            &format!(
                "`--max-history` must be in 1..={NARRATIVE_MEDIA_DELTA_PATCH_MAX_HISTORY_LIMIT}, got {}",
                options.max_history
            ),
        ));
    }
    if options.max_quarantine > NARRATIVE_MEDIA_DELTA_PATCH_MAX_QUARANTINE_LIMIT {
        return Err(store_failed_error(
            "NARRATIVE_MEDIA_DELTA_PATCH_STORE_INVALID_LIMIT",
            options.format,
            &format!(
                "`--max-quarantine` must be in 0..={NARRATIVE_MEDIA_DELTA_PATCH_MAX_QUARANTINE_LIMIT}, got {}",
                options.max_quarantine
            ),
        ));
    }
    let store_dir = resolve_store_dir(&options.store_dir);
    if !store_dir.exists() {
        return Err(store_not_found_error(
            "NARRATIVE_MEDIA_DELTA_PATCH_STORE_DIR_NOT_FOUND",
            options.format,
            &format!(
                "store directory `{}` does not exist",
                normalize_display_path(&store_dir)
            ),
        ));
    }
    let report = build_and_execute_prune(&store_dir, options).map_err(|msg| {
        store_failed_error(
            "NARRATIVE_MEDIA_DELTA_PATCH_STORE_PRUNE_ERROR",
            options.format,
            &msg,
        )
    })?;
    let rendered = render_prune_report(&report, options.format);
    if let Some(out_path) = &options.out_path {
        write_report_file_atomic(out_path, &rendered).map_err(|msg| {
            store_failed_error(
                "NARRATIVE_MEDIA_DELTA_PATCH_STORE_OUT_WRITE_FAILED",
                options.format,
                &msg,
            )
        })?;
    }
    Ok((report, rendered))
}

// ============================================================================
// CLI Argument Parsers
// ============================================================================

fn detect_requested_format(args: &[String]) -> NarrativeMediaDeltaPatchStoreOutputFormat {
    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "--json" => return NarrativeMediaDeltaPatchStoreOutputFormat::Json,
            "--ron" => return NarrativeMediaDeltaPatchStoreOutputFormat::Ron,
            "--format" => {
                if let Some(val) = args.get(idx + 1)
                    && let Ok(fmt) = NarrativeMediaDeltaPatchStoreOutputFormat::parse(val)
                {
                    return fmt;
                }
                idx += 2;
                continue;
            }
            other => {
                if let Some(val) = other.strip_prefix("--format=")
                    && let Ok(fmt) = NarrativeMediaDeltaPatchStoreOutputFormat::parse(val)
                {
                    return fmt;
                }
            }
        }
        idx += 1;
    }
    NarrativeMediaDeltaPatchStoreOutputFormat::Text
}

fn parse_common_flag(
    args: &[String],
    idx: &mut usize,
    store_dir: &mut Option<PathBuf>,
    format: &mut NarrativeMediaDeltaPatchStoreOutputFormat,
    out_path: &mut Option<PathBuf>,
) -> Result<bool, String> {
    let arg = args[*idx].as_str();
    match arg {
        "--store" => {
            let val = args
                .get(*idx + 1)
                .ok_or_else(|| String::from("missing value for `--store`"))?;
            *store_dir = Some(PathBuf::from(val));
            *idx += 2;
            Ok(true)
        }
        "--format" => {
            let val = args
                .get(*idx + 1)
                .ok_or_else(|| String::from("missing value for `--format`"))?;
            *format = NarrativeMediaDeltaPatchStoreOutputFormat::parse(val)?;
            *idx += 2;
            Ok(true)
        }
        "--json" => {
            *format = NarrativeMediaDeltaPatchStoreOutputFormat::Json;
            *idx += 1;
            Ok(true)
        }
        "--ron" => {
            *format = NarrativeMediaDeltaPatchStoreOutputFormat::Ron;
            *idx += 1;
            Ok(true)
        }
        "--out" => {
            let val = args
                .get(*idx + 1)
                .ok_or_else(|| String::from("missing value for `--out`"))?;
            *out_path = Some(PathBuf::from(val));
            *idx += 2;
            Ok(true)
        }
        other => {
            if let Some(val) = other.strip_prefix("--store=") {
                *store_dir = Some(PathBuf::from(val));
                *idx += 1;
                return Ok(true);
            }
            if let Some(val) = other.strip_prefix("--format=") {
                *format = NarrativeMediaDeltaPatchStoreOutputFormat::parse(val)?;
                *idx += 1;
                return Ok(true);
            }
            if let Some(val) = other.strip_prefix("--out=") {
                *out_path = Some(PathBuf::from(val));
                *idx += 1;
                return Ok(true);
            }
            Ok(false)
        }
    }
}

fn run_inspect_cli(args: &[String]) -> Result<String, HubError> {
    let fmt_hint = detect_requested_format(args);
    let mut store_dir: Option<PathBuf> = None;
    let mut format = NarrativeMediaDeltaPatchStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;
    let mut idx = 0;

    while idx < args.len() {
        if parse_common_flag(args, &mut idx, &mut store_dir, &mut format, &mut out_path).map_err(
            |msg| {
                store_failed_error(
                    "NARRATIVE_MEDIA_DELTA_PATCH_STORE_INVALID_ARGS",
                    fmt_hint,
                    &msg,
                )
            },
        )? {
            continue;
        }
        let arg = args[idx].as_str();
        if arg == "--help" || arg == "-h" {
            return Ok(narrative_media_delta_patch_store_usage_text());
        } else if arg.starts_with('-') {
            return Err(store_failed_error(
                "NARRATIVE_MEDIA_DELTA_PATCH_STORE_UNKNOWN_FLAG",
                format,
                &format!("unknown flag `{arg}` for `narrative-media-delta-patch-store inspect`"),
            ));
        } else if store_dir.is_none() {
            store_dir = Some(PathBuf::from(arg));
            idx += 1;
        } else {
            return Err(store_failed_error(
                "NARRATIVE_MEDIA_DELTA_PATCH_STORE_UNEXPECTED_ARG",
                format,
                &format!("unexpected positional argument `{arg}` for `inspect`"),
            ));
        }
    }

    let Some(store_dir) = store_dir else {
        return Err(store_failed_error(
            "NARRATIVE_MEDIA_DELTA_PATCH_STORE_MISSING_STORE",
            format,
            "missing store directory (pass `<store_dir>` or `--store <store_dir>`)",
        ));
    };

    let (_, rendered) = inspect_narrative_media_delta_patch_store_cli(
        &NarrativeMediaDeltaPatchStoreInspectOptions {
            store_dir,
            format,
            out_path,
        },
    )?;
    Ok(rendered)
}

fn run_verify_cli(args: &[String]) -> Result<String, HubError> {
    let fmt_hint = detect_requested_format(args);
    let mut store_dir: Option<PathBuf> = None;
    let mut strict = false;
    let mut target_seq: Option<u64> = None;
    let mut format = NarrativeMediaDeltaPatchStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;
    let mut idx = 0;

    while idx < args.len() {
        if parse_common_flag(args, &mut idx, &mut store_dir, &mut format, &mut out_path).map_err(
            |msg| {
                store_failed_error(
                    "NARRATIVE_MEDIA_DELTA_PATCH_STORE_INVALID_ARGS",
                    fmt_hint,
                    &msg,
                )
            },
        )? {
            continue;
        }
        let arg = args[idx].as_str();
        if arg == "--help" || arg == "-h" {
            return Ok(narrative_media_delta_patch_store_usage_text());
        } else if arg == "--strict" {
            strict = true;
            idx += 1;
        } else if arg == "--seq" {
            let val = args.get(idx + 1).ok_or_else(|| {
                store_failed_error(
                    "NARRATIVE_MEDIA_DELTA_PATCH_STORE_INVALID_ARGS",
                    format,
                    "missing value for `--seq`",
                )
            })?;
            target_seq = Some(parse_u64_flag("--seq", val, format)?);
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--seq=") {
            target_seq = Some(parse_u64_flag("--seq", val, format)?);
            idx += 1;
        } else if arg.starts_with('-') {
            return Err(store_failed_error(
                "NARRATIVE_MEDIA_DELTA_PATCH_STORE_UNKNOWN_FLAG",
                format,
                &format!("unknown flag `{arg}` for `narrative-media-delta-patch-store verify`"),
            ));
        } else if store_dir.is_none() {
            store_dir = Some(PathBuf::from(arg));
            idx += 1;
        } else {
            return Err(store_failed_error(
                "NARRATIVE_MEDIA_DELTA_PATCH_STORE_UNEXPECTED_ARG",
                format,
                &format!("unexpected positional argument `{arg}` for `verify`"),
            ));
        }
    }

    let Some(store_dir) = store_dir else {
        return Err(store_failed_error(
            "NARRATIVE_MEDIA_DELTA_PATCH_STORE_MISSING_STORE",
            format,
            "missing store directory (pass `<store_dir>` or `--store <store_dir>`)",
        ));
    };

    let (_, rendered) = verify_narrative_media_delta_patch_store_cli(
        &NarrativeMediaDeltaPatchStoreVerifyOptions {
            store_dir,
            strict,
            target_seq,
            format,
            out_path,
        },
    )?;
    Ok(rendered)
}

fn run_diff_cli(args: &[String]) -> Result<String, HubError> {
    let fmt_hint = detect_requested_format(args);
    let mut store_dir: Option<PathBuf> = None;
    let mut from_seq: Option<u64> = None;
    let mut to_seq: Option<u64> = None;
    let mut fail_on_change = false;
    let mut fail_on_audit_regression = false;
    let mut fail_on_coverage_regression = false;
    let mut format = NarrativeMediaDeltaPatchStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;
    let mut idx = 0;

    while idx < args.len() {
        if parse_common_flag(args, &mut idx, &mut store_dir, &mut format, &mut out_path).map_err(
            |msg| {
                store_failed_error(
                    "NARRATIVE_MEDIA_DELTA_PATCH_STORE_INVALID_ARGS",
                    fmt_hint,
                    &msg,
                )
            },
        )? {
            continue;
        }
        let arg = args[idx].as_str();
        if arg == "--help" || arg == "-h" {
            return Ok(narrative_media_delta_patch_store_usage_text());
        } else if arg == "--from" {
            let val = args.get(idx + 1).ok_or_else(|| {
                store_failed_error(
                    "NARRATIVE_MEDIA_DELTA_PATCH_STORE_INVALID_ARGS",
                    format,
                    "missing value for `--from`",
                )
            })?;
            from_seq = Some(parse_u64_flag("--from", val, format)?);
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--from=") {
            from_seq = Some(parse_u64_flag("--from", val, format)?);
            idx += 1;
        } else if arg == "--to" {
            let val = args.get(idx + 1).ok_or_else(|| {
                store_failed_error(
                    "NARRATIVE_MEDIA_DELTA_PATCH_STORE_INVALID_ARGS",
                    format,
                    "missing value for `--to`",
                )
            })?;
            to_seq = Some(parse_u64_flag("--to", val, format)?);
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--to=") {
            to_seq = Some(parse_u64_flag("--to", val, format)?);
            idx += 1;
        } else if arg == "--fail-on-change" {
            fail_on_change = true;
            idx += 1;
        } else if arg == "--fail-on-audit-regression" {
            fail_on_audit_regression = true;
            idx += 1;
        } else if arg == "--fail-on-coverage-regression" {
            fail_on_coverage_regression = true;
            idx += 1;
        } else if arg.starts_with('-') {
            return Err(store_failed_error(
                "NARRATIVE_MEDIA_DELTA_PATCH_STORE_UNKNOWN_FLAG",
                format,
                &format!("unknown flag `{arg}` for `narrative-media-delta-patch-store diff`"),
            ));
        } else if store_dir.is_none() {
            store_dir = Some(PathBuf::from(arg));
            idx += 1;
        } else {
            return Err(store_failed_error(
                "NARRATIVE_MEDIA_DELTA_PATCH_STORE_UNEXPECTED_ARG",
                format,
                &format!("unexpected positional argument `{arg}` for `diff`"),
            ));
        }
    }

    let Some(store_dir) = store_dir else {
        return Err(store_failed_error(
            "NARRATIVE_MEDIA_DELTA_PATCH_STORE_MISSING_STORE",
            format,
            "missing store directory (pass `<store_dir>` or `--store <store_dir>`)",
        ));
    };
    let (Some(from_seq), Some(to_seq)) = (from_seq, to_seq) else {
        return Err(store_failed_error(
            "NARRATIVE_MEDIA_DELTA_PATCH_STORE_MISSING_RANGE",
            format,
            "diff requires both `--from <seq>` and `--to <seq>`",
        ));
    };

    let (_, rendered) =
        diff_narrative_media_delta_patch_store_cli(&NarrativeMediaDeltaPatchStoreDiffOptions {
            store_dir,
            from_seq,
            to_seq,
            fail_on_change,
            fail_on_audit_regression,
            fail_on_coverage_regression,
            format,
            out_path,
        })?;
    Ok(rendered)
}

fn run_audit_cli(args: &[String]) -> Result<String, HubError> {
    let fmt_hint = detect_requested_format(args);
    let mut store_dir: Option<PathBuf> = None;
    let mut require_passed = false;
    let mut fail_on_failed = false;
    let mut fail_on_pending = false;
    let mut fail_on_warnings = false;
    let mut max_blocking: Option<usize> = None;
    let mut max_warnings: Option<usize> = None;
    let mut min_voiceover_coverage_bps: Option<u32> = None;
    let mut min_subtitle_coverage_bps: Option<u32> = None;
    let mut format = NarrativeMediaDeltaPatchStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;
    let mut idx = 0;

    while idx < args.len() {
        if parse_common_flag(args, &mut idx, &mut store_dir, &mut format, &mut out_path).map_err(
            |msg| {
                store_failed_error(
                    "NARRATIVE_MEDIA_DELTA_PATCH_STORE_INVALID_ARGS",
                    fmt_hint,
                    &msg,
                )
            },
        )? {
            continue;
        }
        let arg = args[idx].as_str();
        if arg == "--help" || arg == "-h" {
            return Ok(narrative_media_delta_patch_store_usage_text());
        } else if arg == "--require-passed" {
            require_passed = true;
            idx += 1;
        } else if arg == "--fail-on-failed" {
            fail_on_failed = true;
            idx += 1;
        } else if arg == "--fail-on-pending" {
            fail_on_pending = true;
            idx += 1;
        } else if arg == "--fail-on-warnings" {
            fail_on_warnings = true;
            idx += 1;
        } else if arg == "--max-blocking" {
            let val = args.get(idx + 1).ok_or_else(|| {
                store_failed_error(
                    "NARRATIVE_MEDIA_DELTA_PATCH_STORE_INVALID_ARGS",
                    format,
                    "missing value for `--max-blocking`",
                )
            })?;
            max_blocking = Some(parse_usize_flag("--max-blocking", val, format)?);
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--max-blocking=") {
            max_blocking = Some(parse_usize_flag("--max-blocking", val, format)?);
            idx += 1;
        } else if arg == "--max-warnings" {
            let val = args.get(idx + 1).ok_or_else(|| {
                store_failed_error(
                    "NARRATIVE_MEDIA_DELTA_PATCH_STORE_INVALID_ARGS",
                    format,
                    "missing value for `--max-warnings`",
                )
            })?;
            max_warnings = Some(parse_usize_flag("--max-warnings", val, format)?);
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--max-warnings=") {
            max_warnings = Some(parse_usize_flag("--max-warnings", val, format)?);
            idx += 1;
        } else if arg == "--min-voiceover-coverage-bps" {
            let val = args.get(idx + 1).ok_or_else(|| {
                store_failed_error(
                    "NARRATIVE_MEDIA_DELTA_PATCH_STORE_INVALID_ARGS",
                    format,
                    "missing value for `--min-voiceover-coverage-bps`",
                )
            })?;
            min_voiceover_coverage_bps =
                Some(parse_u32_flag("--min-voiceover-coverage-bps", val, format)?);
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--min-voiceover-coverage-bps=") {
            min_voiceover_coverage_bps =
                Some(parse_u32_flag("--min-voiceover-coverage-bps", val, format)?);
            idx += 1;
        } else if arg == "--min-subtitle-coverage-bps" {
            let val = args.get(idx + 1).ok_or_else(|| {
                store_failed_error(
                    "NARRATIVE_MEDIA_DELTA_PATCH_STORE_INVALID_ARGS",
                    format,
                    "missing value for `--min-subtitle-coverage-bps`",
                )
            })?;
            min_subtitle_coverage_bps =
                Some(parse_u32_flag("--min-subtitle-coverage-bps", val, format)?);
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--min-subtitle-coverage-bps=") {
            min_subtitle_coverage_bps =
                Some(parse_u32_flag("--min-subtitle-coverage-bps", val, format)?);
            idx += 1;
        } else if arg.starts_with('-') {
            return Err(store_failed_error(
                "NARRATIVE_MEDIA_DELTA_PATCH_STORE_UNKNOWN_FLAG",
                format,
                &format!("unknown flag `{arg}` for `narrative-media-delta-patch-store audit`"),
            ));
        } else if store_dir.is_none() {
            store_dir = Some(PathBuf::from(arg));
            idx += 1;
        } else {
            return Err(store_failed_error(
                "NARRATIVE_MEDIA_DELTA_PATCH_STORE_UNEXPECTED_ARG",
                format,
                &format!("unexpected positional argument `{arg}` for `audit`"),
            ));
        }
    }

    let Some(store_dir) = store_dir else {
        return Err(store_failed_error(
            "NARRATIVE_MEDIA_DELTA_PATCH_STORE_MISSING_STORE",
            format,
            "missing store directory (pass `<store_dir>` or `--store <store_dir>`)",
        ));
    };

    let (_, rendered) =
        audit_narrative_media_delta_patch_store_cli(&NarrativeMediaDeltaPatchStoreAuditOptions {
            store_dir,
            require_passed,
            fail_on_failed,
            fail_on_pending,
            fail_on_warnings,
            max_blocking,
            max_warnings,
            min_voiceover_coverage_bps,
            min_subtitle_coverage_bps,
            format,
            out_path,
        })?;
    Ok(rendered)
}

fn run_prune_cli(args: &[String]) -> Result<String, HubError> {
    let fmt_hint = detect_requested_format(args);
    let mut store_dir: Option<PathBuf> = None;
    let mut max_history = NARRATIVE_MEDIA_DELTA_PATCH_DEFAULT_MAX_HISTORY;
    let mut max_quarantine = NARRATIVE_MEDIA_DELTA_PATCH_DEFAULT_MAX_QUARANTINE;
    let mut clean_tmp = false;
    let mut dry_run = false;
    let mut format = NarrativeMediaDeltaPatchStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;
    let mut idx = 0;

    while idx < args.len() {
        if parse_common_flag(args, &mut idx, &mut store_dir, &mut format, &mut out_path).map_err(
            |msg| {
                store_failed_error(
                    "NARRATIVE_MEDIA_DELTA_PATCH_STORE_INVALID_ARGS",
                    fmt_hint,
                    &msg,
                )
            },
        )? {
            continue;
        }
        let arg = args[idx].as_str();
        if arg == "--help" || arg == "-h" {
            return Ok(narrative_media_delta_patch_store_usage_text());
        } else if arg == "--max-history" {
            let val = args.get(idx + 1).ok_or_else(|| {
                store_failed_error(
                    "NARRATIVE_MEDIA_DELTA_PATCH_STORE_INVALID_ARGS",
                    format,
                    "missing value for `--max-history`",
                )
            })?;
            max_history = parse_usize_flag("--max-history", val, format)?;
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--max-history=") {
            max_history = parse_usize_flag("--max-history", val, format)?;
            idx += 1;
        } else if arg == "--max-quarantine" {
            let val = args.get(idx + 1).ok_or_else(|| {
                store_failed_error(
                    "NARRATIVE_MEDIA_DELTA_PATCH_STORE_INVALID_ARGS",
                    format,
                    "missing value for `--max-quarantine`",
                )
            })?;
            max_quarantine = parse_usize_flag("--max-quarantine", val, format)?;
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--max-quarantine=") {
            max_quarantine = parse_usize_flag("--max-quarantine", val, format)?;
            idx += 1;
        } else if arg == "--clean-tmp" {
            clean_tmp = true;
            idx += 1;
        } else if arg == "--dry-run" {
            dry_run = true;
            idx += 1;
        } else if arg.starts_with('-') {
            return Err(store_failed_error(
                "NARRATIVE_MEDIA_DELTA_PATCH_STORE_UNKNOWN_FLAG",
                format,
                &format!("unknown flag `{arg}` for `narrative-media-delta-patch-store prune`"),
            ));
        } else if store_dir.is_none() {
            store_dir = Some(PathBuf::from(arg));
            idx += 1;
        } else {
            return Err(store_failed_error(
                "NARRATIVE_MEDIA_DELTA_PATCH_STORE_UNEXPECTED_ARG",
                format,
                &format!("unexpected positional argument `{arg}` for `prune`"),
            ));
        }
    }

    let Some(store_dir) = store_dir else {
        return Err(store_failed_error(
            "NARRATIVE_MEDIA_DELTA_PATCH_STORE_MISSING_STORE",
            format,
            "missing store directory (pass `<store_dir>` or `--store <store_dir>`)",
        ));
    };

    let (_, rendered) =
        prune_narrative_media_delta_patch_store_cli(&NarrativeMediaDeltaPatchStorePruneOptions {
            store_dir,
            max_history,
            max_quarantine,
            clean_tmp,
            dry_run,
            format,
            out_path,
        })?;
    Ok(rendered)
}

fn parse_u64_flag(
    flag: &str,
    raw: &str,
    format: NarrativeMediaDeltaPatchStoreOutputFormat,
) -> Result<u64, HubError> {
    raw.parse::<u64>().map_err(|_| {
        store_failed_error(
            "NARRATIVE_MEDIA_DELTA_PATCH_STORE_INVALID_NUMBER",
            format,
            &format!("invalid integer `{raw}` for `{flag}`"),
        )
    })
}

fn parse_u32_flag(
    flag: &str,
    raw: &str,
    format: NarrativeMediaDeltaPatchStoreOutputFormat,
) -> Result<u32, HubError> {
    raw.parse::<u32>().map_err(|_| {
        store_failed_error(
            "NARRATIVE_MEDIA_DELTA_PATCH_STORE_INVALID_NUMBER",
            format,
            &format!("invalid integer `{raw}` for `{flag}`"),
        )
    })
}

fn parse_usize_flag(
    flag: &str,
    raw: &str,
    format: NarrativeMediaDeltaPatchStoreOutputFormat,
) -> Result<usize, HubError> {
    raw.parse::<usize>().map_err(|_| {
        store_failed_error(
            "NARRATIVE_MEDIA_DELTA_PATCH_STORE_INVALID_NUMBER",
            format,
            &format!("invalid integer `{raw}` for `{flag}`"),
        )
    })
}

// ============================================================================
// Core Store Scanning & Execution
// ============================================================================

fn resolve_store_dir(path: &Path) -> PathBuf {
    let nested = path.join(NARRATIVE_MEDIA_DELTA_PATCH_STORE_DIR_NAME);
    if nested.is_dir() {
        nested
    } else {
        path.to_path_buf()
    }
}

fn read_snapshot_file(path: &Path) -> Result<NarrativeMediaDeltaPatchSnapshot, String> {
    let bytes = fs::read(path)
        .map_err(|err| format!("failed to read `{}`: {err}", normalize_display_path(path)))?;
    if bytes.len() > NARRATIVE_MEDIA_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(format!(
            "file `{}` exceeds max payload size ({} > {NARRATIVE_MEDIA_DELTA_PATCH_MAX_PAYLOAD_BYTES})",
            normalize_display_path(path),
            bytes.len()
        ));
    }
    let text = std::str::from_utf8(&bytes)
        .map_err(|err| format!("invalid UTF-8 in `{}`: {err}", normalize_display_path(path)))?;
    parse_narrative_media_delta_patch_snapshot_str(text)
}

fn list_history_entries(history_dir: &Path) -> Result<Vec<(u64, PathBuf)>, String> {
    if !history_dir.exists() {
        return Ok(Vec::new());
    }
    let mut entries = Vec::new();
    for entry in fs::read_dir(history_dir).map_err(|err| {
        format!(
            "failed to read history dir `{}`: {err}",
            normalize_display_path(history_dir)
        )
    })? {
        let entry = entry.map_err(|err| format!("failed to read history entry: {err}"))?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        if let Some(name) = path.file_name().and_then(|n| n.to_str())
            && let Some(seq) = parse_narrative_media_delta_patch_history_sequence(name)
        {
            entries.push((seq, path));
        }
    }
    entries.sort_by_key(|(seq, _)| *seq);
    Ok(entries)
}

fn list_quarantine_files(quarantine_dir: &Path) -> Result<Vec<PathBuf>, String> {
    if !quarantine_dir.exists() {
        return Ok(Vec::new());
    }
    let mut files = Vec::new();
    for entry in fs::read_dir(quarantine_dir).map_err(|err| {
        format!(
            "failed to read quarantine dir `{}`: {err}",
            normalize_display_path(quarantine_dir)
        )
    })? {
        let entry = entry.map_err(|err| format!("failed to read quarantine entry: {err}"))?;
        let path = entry.path();
        if path.is_file() {
            files.push(path);
        }
    }
    files.sort();
    Ok(files)
}

fn list_residual_tmp_files(store_dir: &Path) -> Result<Vec<PathBuf>, String> {
    let mut files = Vec::new();
    for dir in [
        store_dir.to_path_buf(),
        store_dir.join(NARRATIVE_MEDIA_DELTA_PATCH_HISTORY_DIR_NAME),
    ] {
        if !dir.exists() {
            continue;
        }
        for entry in fs::read_dir(&dir).map_err(|err| {
            format!(
                "failed to read dir `{}`: {err}",
                normalize_display_path(&dir)
            )
        })? {
            let entry = entry.map_err(|err| format!("failed to read dir entry: {err}"))?;
            let path = entry.path();
            if path.is_file()
                && let Some(name) = path.file_name().and_then(|n| n.to_str())
                && name.ends_with(NARRATIVE_MEDIA_DELTA_PATCH_TEMP_SUFFIX)
            {
                files.push(path);
            }
        }
    }
    files.sort();
    Ok(files)
}

fn load_snapshot_by_seq(
    store_dir: &Path,
    seq: u64,
    format: NarrativeMediaDeltaPatchStoreOutputFormat,
) -> Result<NarrativeMediaDeltaPatchSnapshot, HubError> {
    let history_path = store_dir
        .join(NARRATIVE_MEDIA_DELTA_PATCH_HISTORY_DIR_NAME)
        .join(narrative_media_delta_patch_history_file_name(seq));
    if history_path.exists() {
        let snap = read_snapshot_file(&history_path).map_err(|msg| {
            store_corrupted_error(
                "NARRATIVE_MEDIA_DELTA_PATCH_STORE_SNAPSHOT_CORRUPTED",
                format,
                &format!("history snapshot seq {seq} is corrupted: {msg}"),
            )
        })?;
        if snap.snapshot_seq != seq {
            return Err(store_corrupted_error(
                "NARRATIVE_MEDIA_DELTA_PATCH_STORE_SEQ_MISMATCH",
                format,
                &format!(
                    "history snapshot file seq {seq} contains mismatched snapshot_seq {}",
                    snap.snapshot_seq
                ),
            ));
        }
        return Ok(snap);
    }

    let active_path = store_dir.join(NARRATIVE_MEDIA_DELTA_PATCH_ACTIVE_FILE_NAME);
    if active_path.exists()
        && let Ok(snap) = read_snapshot_file(&active_path)
        && snap.snapshot_seq == seq
    {
        return Ok(snap);
    }

    Err(store_not_found_error(
        "NARRATIVE_MEDIA_DELTA_PATCH_STORE_SEQ_NOT_FOUND",
        format,
        &format!("snapshot sequence {seq} not found in store"),
    ))
}

fn build_inspect_report(
    store_dir: &Path,
) -> Result<NarrativeMediaDeltaPatchStoreInspectReport, String> {
    let active_path = store_dir.join(NARRATIVE_MEDIA_DELTA_PATCH_ACTIVE_FILE_NAME);
    let backup_path = store_dir.join(format!(
        "{NARRATIVE_MEDIA_DELTA_PATCH_ACTIVE_FILE_NAME}{NARRATIVE_MEDIA_DELTA_PATCH_BACKUP_SUFFIX}"
    ));
    let history_dir = store_dir.join(NARRATIVE_MEDIA_DELTA_PATCH_HISTORY_DIR_NAME);
    let quarantine_dir = store_dir.join(NARRATIVE_MEDIA_DELTA_PATCH_QUARANTINE_DIR_NAME);

    let mut issues = Vec::new();

    let active_present = active_path.exists();
    let (active_valid, active_summary, active_error) = if active_present {
        match read_snapshot_file(&active_path) {
            Ok(snap) => (true, Some(snap.summary()), None),
            Err(err) => {
                issues.push(format!("active snapshot corrupted: {err}"));
                (false, None, Some(err))
            }
        }
    } else {
        (false, None, None)
    };

    let backup_present = backup_path.exists();
    let (backup_valid, backup_error) = if backup_present {
        match read_snapshot_file(&backup_path) {
            Ok(_) => (true, None),
            Err(err) => {
                issues.push(format!("backup snapshot corrupted: {err}"));
                (false, Some(err))
            }
        }
    } else {
        (false, None)
    };

    let history_entries = list_history_entries(&history_dir)?;
    let mut history_items = Vec::with_capacity(history_entries.len());
    let mut valid_history_count = 0usize;
    let mut corrupted_history_count = 0usize;

    for (file_seq, path) in history_entries {
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_owned();
        match read_snapshot_file(&path) {
            Ok(snap) if snap.snapshot_seq == file_seq => {
                valid_history_count += 1;
                history_items.push(NarrativeMediaDeltaPatchStoreHistoryItem {
                    file_name,
                    file_seq,
                    valid: true,
                    summary: Some(snap.summary()),
                    error: None,
                });
            }
            Ok(snap) => {
                corrupted_history_count += 1;
                let msg = format!(
                    "filename sequence {file_seq} does not match snapshot_seq {}",
                    snap.snapshot_seq
                );
                issues.push(format!("history `{file_name}` corrupted: {msg}"));
                history_items.push(NarrativeMediaDeltaPatchStoreHistoryItem {
                    file_name,
                    file_seq,
                    valid: false,
                    summary: None,
                    error: Some(msg),
                });
            }
            Err(err) => {
                corrupted_history_count += 1;
                issues.push(format!("history `{file_name}` corrupted: {err}"));
                history_items.push(NarrativeMediaDeltaPatchStoreHistoryItem {
                    file_name,
                    file_seq,
                    valid: false,
                    summary: None,
                    error: Some(err),
                });
            }
        }
    }

    let quarantine_files: Vec<String> = list_quarantine_files(&quarantine_dir)?
        .into_iter()
        .filter_map(|p| p.file_name().and_then(|n| n.to_str()).map(str::to_owned))
        .collect();
    let residual_tmp_files: Vec<String> = list_residual_tmp_files(store_dir)?
        .into_iter()
        .map(|p| {
            p.strip_prefix(store_dir)
                .map(normalize_display_path)
                .unwrap_or_else(|_| normalize_display_path(&p))
        })
        .collect();

    let integrity_status = if !issues.is_empty() {
        NarrativeMediaDeltaPatchStoreIntegrityStatus::Corrupted
    } else if !active_present && history_items.is_empty() {
        NarrativeMediaDeltaPatchStoreIntegrityStatus::Empty
    } else {
        NarrativeMediaDeltaPatchStoreIntegrityStatus::Healthy
    };

    let mut report = NarrativeMediaDeltaPatchStoreInspectReport {
        store_dir: normalize_display_path(store_dir),
        integrity_status,
        active_present,
        active_valid,
        active_summary,
        active_error,
        backup_present,
        backup_valid,
        backup_error,
        history_items,
        valid_history_count,
        corrupted_history_count,
        quarantine_files,
        residual_tmp_files,
        issues,
        report_blake3_hex: String::new(),
    };
    report.report_blake3_hex = compute_inspect_report_digest(&report);
    Ok(report)
}

fn build_verify_report(
    store_dir: &Path,
    strict: bool,
    target_seq: Option<u64>,
) -> Result<(NarrativeMediaDeltaPatchStoreVerifyReport, bool), String> {
    let active_path = store_dir.join(NARRATIVE_MEDIA_DELTA_PATCH_ACTIVE_FILE_NAME);
    let backup_path = store_dir.join(format!(
        "{NARRATIVE_MEDIA_DELTA_PATCH_ACTIVE_FILE_NAME}{NARRATIVE_MEDIA_DELTA_PATCH_BACKUP_SUFFIX}"
    ));
    let history_dir = store_dir.join(NARRATIVE_MEDIA_DELTA_PATCH_HISTORY_DIR_NAME);
    let quarantine_dir = store_dir.join(NARRATIVE_MEDIA_DELTA_PATCH_QUARANTINE_DIR_NAME);

    let quarantine_files = list_quarantine_files(&quarantine_dir)?;
    let residual_tmp_files = list_residual_tmp_files(store_dir)?;

    let mut checked_file_count = 0usize;
    let mut valid_file_count = 0usize;
    let mut failed_file_count = 0usize;
    let mut issues = Vec::new();
    let mut missing_target = false;

    if let Some(seq) = target_seq {
        let history_path = history_dir.join(narrative_media_delta_patch_history_file_name(seq));
        if history_path.exists() {
            checked_file_count += 1;
            match read_snapshot_file(&history_path) {
                Ok(snap) if snap.snapshot_seq == seq => valid_file_count += 1,
                Ok(snap) => {
                    failed_file_count += 1;
                    issues.push(format!(
                        "history seq {seq} has mismatched snapshot_seq {}",
                        snap.snapshot_seq
                    ));
                }
                Err(err) => {
                    failed_file_count += 1;
                    issues.push(format!("history seq {seq} failed verification: {err}"));
                }
            }
        } else if active_path.exists() {
            checked_file_count += 1;
            match read_snapshot_file(&active_path) {
                Ok(snap) if snap.snapshot_seq == seq => valid_file_count += 1,
                Ok(_) => {
                    missing_target = true;
                    issues.push(format!("snapshot sequence {seq} not found in store"));
                }
                Err(err) => {
                    failed_file_count += 1;
                    issues.push(format!("active snapshot failed verification: {err}"));
                }
            }
        } else {
            missing_target = true;
            issues.push(format!("snapshot sequence {seq} not found in store"));
        }
    } else {
        if active_path.exists() {
            checked_file_count += 1;
            match read_snapshot_file(&active_path) {
                Ok(_) => valid_file_count += 1,
                Err(err) => {
                    failed_file_count += 1;
                    issues.push(format!("active snapshot failed verification: {err}"));
                }
            }
        } else if strict {
            issues.push(String::from(
                "strict verify requires an active snapshot file",
            ));
        }

        if backup_path.exists() {
            checked_file_count += 1;
            match read_snapshot_file(&backup_path) {
                Ok(_) => valid_file_count += 1,
                Err(err) => {
                    failed_file_count += 1;
                    issues.push(format!("backup snapshot failed verification: {err}"));
                }
            }
        }

        for (file_seq, path) in list_history_entries(&history_dir)? {
            checked_file_count += 1;
            match read_snapshot_file(&path) {
                Ok(snap) if snap.snapshot_seq == file_seq => valid_file_count += 1,
                Ok(snap) => {
                    failed_file_count += 1;
                    issues.push(format!(
                        "history seq {file_seq} has mismatched snapshot_seq {}",
                        snap.snapshot_seq
                    ));
                }
                Err(err) => {
                    failed_file_count += 1;
                    issues.push(format!("history seq {file_seq} failed verification: {err}"));
                }
            }
        }
    }

    if strict {
        if !quarantine_files.is_empty() {
            issues.push(format!(
                "strict verify failed: {} quarantine file(s) present",
                quarantine_files.len()
            ));
        }
        if !residual_tmp_files.is_empty() {
            issues.push(format!(
                "strict verify failed: {} residual .tmp file(s) present",
                residual_tmp_files.len()
            ));
        }
    }

    let verified = !missing_target && failed_file_count == 0 && issues.is_empty();
    let mut report = NarrativeMediaDeltaPatchStoreVerifyReport {
        store_dir: normalize_display_path(store_dir),
        strict,
        target_seq,
        verified,
        checked_file_count,
        valid_file_count,
        failed_file_count,
        quarantine_file_count: quarantine_files.len(),
        residual_tmp_count: residual_tmp_files.len(),
        issues,
        report_blake3_hex: String::new(),
    };
    report.report_blake3_hex = compute_verify_report_digest(&report);
    Ok((report, missing_target))
}

fn build_audit_report(
    store_dir: &Path,
    options: &NarrativeMediaDeltaPatchStoreAuditOptions,
) -> Result<NarrativeMediaDeltaPatchStoreAuditReport, String> {
    let inspect = build_inspect_report(store_dir)?;
    let history_dir = store_dir.join(NARRATIVE_MEDIA_DELTA_PATCH_HISTORY_DIR_NAME);
    let active_path = store_dir.join(NARRATIVE_MEDIA_DELTA_PATCH_ACTIVE_FILE_NAME);

    let mut valid_history_snaps: Vec<NarrativeMediaDeltaPatchSnapshot> = Vec::new();
    for (file_seq, path) in list_history_entries(&history_dir)? {
        if let Ok(snap) = read_snapshot_file(&path)
            && snap.snapshot_seq == file_seq
        {
            valid_history_snaps.push(snap);
        }
    }

    let mut transitions = Vec::new();
    for pair in valid_history_snaps.windows(2) {
        if let Ok(diff) = compute_narrative_media_delta_patch_diff(&pair[0], &pair[1]) {
            transitions.push(NarrativeMediaDeltaPatchStoreAuditTransition {
                from_seq: diff.from_seq,
                to_seq: diff.to_seq,
                from_patch_id: diff.from_patch_id.clone(),
                to_patch_id: diff.to_patch_id.clone(),
                from_audit_status: diff.from_audit_status,
                to_audit_status: diff.to_audit_status,
                voiceover_diff_count: diff.voiceover_diffs.len(),
                subtitle_diff_count: diff.subtitle_diffs.len(),
                asset_variant_diff_count: diff.asset_variant_diffs.len(),
                locale_coverage_diff_count: diff.locale_coverage_diffs.len(),
                audit_regressed: diff.has_audit_regression(),
                coverage_regressed: diff.has_coverage_regression(),
                diff_blake3_hex: diff.diff_blake3_hex,
            });
        }
    }

    let active_snap = if active_path.exists() {
        read_snapshot_file(&active_path).ok()
    } else {
        valid_history_snaps.last().cloned()
    };

    let any_gate_configured = options.require_passed
        || options.fail_on_failed
        || options.fail_on_pending
        || options.fail_on_warnings
        || options.max_blocking.is_some()
        || options.max_warnings.is_some()
        || options.min_voiceover_coverage_bps.is_some()
        || options.min_subtitle_coverage_bps.is_some();

    let mut gate_violations = Vec::new();
    if let Some(snap) = &active_snap {
        let audit = &snap.preflight_audit;
        if options.require_passed && audit.audit_status != NarrativeMediaDeltaAuditStatus::Passed {
            gate_violations.push(format!(
                "require_passed violated: active audit_status is `{}`",
                audit.audit_status.as_str()
            ));
        }
        if options.fail_on_failed
            && (audit.audit_status == NarrativeMediaDeltaAuditStatus::Failed
                || audit.blocking_issue_count > 0)
        {
            gate_violations.push(format!(
                "fail_on_failed violated: audit_status=`{}`, blocking_issue_count={}",
                audit.audit_status.as_str(),
                audit.blocking_issue_count
            ));
        }
        if options.fail_on_pending && audit.audit_status == NarrativeMediaDeltaAuditStatus::Pending
        {
            gate_violations.push(String::from(
                "fail_on_pending violated: active audit_status is `Pending`",
            ));
        }
        if options.fail_on_warnings
            && (audit.audit_status == NarrativeMediaDeltaAuditStatus::Warning
                || audit.warning_count > 0)
        {
            gate_violations.push(format!(
                "fail_on_warnings violated: audit_status=`{}`, warning_count={}",
                audit.audit_status.as_str(),
                audit.warning_count
            ));
        }
        if let Some(limit) = options.max_blocking
            && (audit.blocking_issue_count as usize) > limit
        {
            gate_violations.push(format!(
                "max_blocking violated: blocking_issue_count={} > limit={limit}",
                audit.blocking_issue_count
            ));
        }
        if let Some(limit) = options.max_warnings
            && (audit.warning_count as usize) > limit
        {
            gate_violations.push(format!(
                "max_warnings violated: warning_count={} > limit={limit}",
                audit.warning_count
            ));
        }
        if let Some(min_vo) = options.min_voiceover_coverage_bps {
            for (locale, cov) in &snap.locale_coverage {
                if cov.voiceover_coverage_bps < min_vo {
                    gate_violations.push(format!(
                        "min_voiceover_coverage_bps violated for locale `{locale}`: {} < {min_vo}",
                        cov.voiceover_coverage_bps
                    ));
                }
            }
        }
        if let Some(min_sub) = options.min_subtitle_coverage_bps {
            for (locale, cov) in &snap.locale_coverage {
                if cov.subtitle_coverage_bps < min_sub {
                    gate_violations.push(format!(
                        "min_subtitle_coverage_bps violated for locale `{locale}`: {} < {min_sub}",
                        cov.subtitle_coverage_bps
                    ));
                }
            }
        }
    } else if any_gate_configured {
        gate_violations.push(String::from(
            "no valid active or history snapshot available to satisfy audit policy gates",
        ));
    }

    let policy_gate_passed = inspect.integrity_status
        != NarrativeMediaDeltaPatchStoreIntegrityStatus::Corrupted
        && gate_violations.is_empty();

    let mut report = NarrativeMediaDeltaPatchStoreAuditReport {
        store_dir: inspect.store_dir,
        integrity_status: inspect.integrity_status,
        require_passed: options.require_passed,
        fail_on_failed: options.fail_on_failed,
        fail_on_pending: options.fail_on_pending,
        fail_on_warnings: options.fail_on_warnings,
        max_blocking: options.max_blocking,
        max_warnings: options.max_warnings,
        min_voiceover_coverage_bps: options.min_voiceover_coverage_bps,
        min_subtitle_coverage_bps: options.min_subtitle_coverage_bps,
        policy_gate_passed,
        active_summary: inspect.active_summary,
        total_history_count: inspect.history_items.len(),
        valid_history_count: inspect.valid_history_count,
        corrupted_history_count: inspect.corrupted_history_count,
        quarantine_file_count: inspect.quarantine_files.len(),
        transitions,
        gate_violations,
        issues: inspect.issues,
        report_blake3_hex: String::new(),
    };
    report.report_blake3_hex = compute_audit_report_digest(&report);
    Ok(report)
}

fn build_and_execute_prune(
    store_dir: &Path,
    options: &NarrativeMediaDeltaPatchStorePruneOptions,
) -> Result<NarrativeMediaDeltaPatchStorePruneReport, String> {
    let active_path = store_dir.join(NARRATIVE_MEDIA_DELTA_PATCH_ACTIVE_FILE_NAME);
    let protected_active_seq = if active_path.exists() {
        read_snapshot_file(&active_path)
            .ok()
            .map(|s| s.snapshot_seq)
    } else {
        None
    };

    let history_dir = store_dir.join(NARRATIVE_MEDIA_DELTA_PATCH_HISTORY_DIR_NAME);
    let history_entries = list_history_entries(&history_dir)?;
    let mut pruned_history_files = Vec::new();
    let mut retained_history_count = history_entries.len();

    if history_entries.len() > options.max_history {
        let mut to_remove = history_entries.len() - options.max_history;
        for (seq, path) in &history_entries {
            if to_remove == 0 {
                break;
            }
            if protected_active_seq == Some(*seq) {
                continue;
            }
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default()
                .to_owned();
            if !options.dry_run {
                fs::remove_file(path).map_err(|err| {
                    format!(
                        "failed to remove history file `{}`: {err}",
                        normalize_display_path(path)
                    )
                })?;
            }
            pruned_history_files.push(name);
            retained_history_count = retained_history_count.saturating_sub(1);
            to_remove -= 1;
        }
    }

    let quarantine_dir = store_dir.join(NARRATIVE_MEDIA_DELTA_PATCH_QUARANTINE_DIR_NAME);
    let quarantine_entries = list_quarantine_files(&quarantine_dir)?;
    let mut pruned_quarantine_files = Vec::new();
    let mut retained_quarantine_count = quarantine_entries.len();

    if quarantine_entries.len() > options.max_quarantine {
        let drop_count = quarantine_entries.len() - options.max_quarantine;
        for path in quarantine_entries.iter().take(drop_count) {
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default()
                .to_owned();
            if !options.dry_run {
                fs::remove_file(path).map_err(|err| {
                    format!(
                        "failed to remove quarantine file `{}`: {err}",
                        normalize_display_path(path)
                    )
                })?;
            }
            pruned_quarantine_files.push(name);
            retained_quarantine_count = retained_quarantine_count.saturating_sub(1);
        }
    }

    let mut cleaned_tmp_files = Vec::new();
    if options.clean_tmp {
        for path in list_residual_tmp_files(store_dir)? {
            let rel = path
                .strip_prefix(store_dir)
                .map(normalize_display_path)
                .unwrap_or_else(|_| normalize_display_path(&path));
            if !options.dry_run {
                fs::remove_file(&path).map_err(|err| {
                    format!(
                        "failed to remove temp file `{}`: {err}",
                        normalize_display_path(&path)
                    )
                })?;
            }
            cleaned_tmp_files.push(rel);
        }
    }

    let mut report = NarrativeMediaDeltaPatchStorePruneReport {
        store_dir: normalize_display_path(store_dir),
        dry_run: options.dry_run,
        max_history: options.max_history,
        max_quarantine: options.max_quarantine,
        clean_tmp: options.clean_tmp,
        protected_active_seq,
        pruned_history_files,
        retained_history_count,
        pruned_quarantine_files,
        retained_quarantine_count,
        cleaned_tmp_files,
        report_blake3_hex: String::new(),
    };
    report.report_blake3_hex = compute_prune_report_digest(&report);
    Ok(report)
}

// ============================================================================
// Validation & Digest Helpers
// ============================================================================

fn validate_identifier(field: &'static str, value: &str) -> Result<(), String> {
    if value.trim().is_empty()
        || value.len() > IDENTIFIER_MAX_LEN
        || value.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(format!(
            "{field} must be non-empty, <= 128 chars, and contain no whitespace"
        ));
    }
    Ok(())
}

fn validate_locale_field(field: &'static str, locale: &str) -> Result<(), String> {
    normalize_locale_tag(locale)
        .map(|_| ())
        .map_err(|err| format!("invalid BCP-47 locale `{locale}` in `{field}`: {err}"))
}

fn validate_digest_hex(field: &'static str, hex: &str) -> Result<(), String> {
    if hex.len() != DIGEST_HEX_LEN
        || !hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(format!(
            "{field} must be a 64-char lowercase hex BLAKE3 digest"
        ));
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
) -> Result<(), String> {
    match op {
        NarrativeMediaDeltaOpKind::Add => {
            if prev_path.is_some() || prev_hash.is_some() || prev_bytes != 0 {
                return Err(format!(
                    "{kind_label} Add must have empty previous path/hash/bytes"
                ));
            }
            let np = next_path.ok_or_else(|| format!("{kind_label} Add requires next path"))?;
            validate_narrative_media_delta_virtual_path(np)?;
            let nh = next_hash.ok_or_else(|| format!("{kind_label} Add requires next digest"))?;
            validate_digest_hex(kind_label, nh)?;
        }
        NarrativeMediaDeltaOpKind::Modify => {
            let pp =
                prev_path.ok_or_else(|| format!("{kind_label} Modify requires previous path"))?;
            validate_narrative_media_delta_virtual_path(pp)?;
            let np = next_path.ok_or_else(|| format!("{kind_label} Modify requires next path"))?;
            validate_narrative_media_delta_virtual_path(np)?;
            let ph =
                prev_hash.ok_or_else(|| format!("{kind_label} Modify requires previous digest"))?;
            validate_digest_hex(kind_label, ph)?;
            let nh =
                next_hash.ok_or_else(|| format!("{kind_label} Modify requires next digest"))?;
            validate_digest_hex(kind_label, nh)?;
        }
        NarrativeMediaDeltaOpKind::Remove => {
            if next_path.is_some() || next_hash.is_some() || next_bytes != 0 {
                return Err(format!(
                    "{kind_label} Remove must have empty next path/hash/bytes"
                ));
            }
            let pp =
                prev_path.ok_or_else(|| format!("{kind_label} Remove requires previous path"))?;
            validate_narrative_media_delta_virtual_path(pp)?;
            let ph =
                prev_hash.ok_or_else(|| format!("{kind_label} Remove requires previous digest"))?;
            validate_digest_hex(kind_label, ph)?;
        }
    }
    Ok(())
}

fn hash_u32(hasher: &mut Blake3Hasher, value: u32) {
    hasher.write_bytes(&value.to_le_bytes());
}

fn hash_i32(hasher: &mut Blake3Hasher, value: i32) {
    hasher.write_bytes(&value.to_le_bytes());
}

fn hash_u64(hasher: &mut Blake3Hasher, value: u64) {
    hasher.write_bytes(&value.to_le_bytes());
}

fn hash_bool(hasher: &mut Blake3Hasher, value: bool) {
    hasher.write_bytes(&[u8::from(value)]);
}

fn hash_str(hasher: &mut Blake3Hasher, value: &str) {
    hash_u64(hasher, value.len() as u64);
    hasher.write_bytes(value.as_bytes());
}

fn hash_opt_str(hasher: &mut Blake3Hasher, value: Option<&str>) {
    match value {
        Some(s) => {
            hasher.write_bytes(&[1]);
            hash_str(hasher, s);
        }
        None => {
            hasher.write_bytes(&[0]);
        }
    }
}

fn compute_diff_blake3_hex(diff: &NarrativeMediaDeltaPatchDiff) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(NARRATIVE_MEDIA_DELTA_PATCH_DIFF_DIGEST_DOMAIN);
    hasher.write_bytes(&[0x00]);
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
        hash_u32(&mut hasher, d.kind.wire_discriminant());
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
        hash_u32(&mut hasher, d.kind.wire_discriminant());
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
        hash_u32(&mut hasher, d.kind.wire_discriminant());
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
        hash_u32(&mut hasher, d.kind.wire_discriminant());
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

    hash_to_hex(&hasher.finalize())
}

fn compute_inspect_report_digest(report: &NarrativeMediaDeltaPatchStoreInspectReport) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(NARRATIVE_MEDIA_DELTA_PATCH_CLI_REPORT_DIGEST_DOMAIN);
    hash_str(&mut hasher, "inspect");
    hash_str(&mut hasher, &report.store_dir);
    hash_str(&mut hasher, report.integrity_status.as_str());
    hash_bool(&mut hasher, report.active_present);
    hash_bool(&mut hasher, report.active_valid);
    hash_opt_str(
        &mut hasher,
        report
            .active_summary
            .as_ref()
            .map(|s| s.content_blake3_hex.as_str()),
    );
    hash_bool(&mut hasher, report.backup_present);
    hash_bool(&mut hasher, report.backup_valid);
    hash_u64(&mut hasher, report.history_items.len() as u64);
    for item in &report.history_items {
        hash_str(&mut hasher, &item.file_name);
        hash_u64(&mut hasher, item.file_seq);
        hash_bool(&mut hasher, item.valid);
        hash_opt_str(
            &mut hasher,
            item.summary.as_ref().map(|s| s.content_blake3_hex.as_str()),
        );
    }
    hash_u64(&mut hasher, report.quarantine_files.len() as u64);
    for f in &report.quarantine_files {
        hash_str(&mut hasher, f);
    }
    hash_u64(&mut hasher, report.residual_tmp_files.len() as u64);
    for f in &report.residual_tmp_files {
        hash_str(&mut hasher, f);
    }
    hash_u64(&mut hasher, report.issues.len() as u64);
    for issue in &report.issues {
        hash_str(&mut hasher, issue);
    }
    hash_to_hex(&hasher.finalize())
}

fn compute_verify_report_digest(report: &NarrativeMediaDeltaPatchStoreVerifyReport) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(NARRATIVE_MEDIA_DELTA_PATCH_CLI_REPORT_DIGEST_DOMAIN);
    hash_str(&mut hasher, "verify");
    hash_str(&mut hasher, &report.store_dir);
    hash_bool(&mut hasher, report.strict);
    hash_u64(&mut hasher, report.target_seq.unwrap_or(0));
    hash_bool(&mut hasher, report.verified);
    hash_u64(&mut hasher, report.checked_file_count as u64);
    hash_u64(&mut hasher, report.valid_file_count as u64);
    hash_u64(&mut hasher, report.failed_file_count as u64);
    hash_u64(&mut hasher, report.quarantine_file_count as u64);
    hash_u64(&mut hasher, report.residual_tmp_count as u64);
    hash_u64(&mut hasher, report.issues.len() as u64);
    for issue in &report.issues {
        hash_str(&mut hasher, issue);
    }
    hash_to_hex(&hasher.finalize())
}

fn compute_diff_report_digest(report: &NarrativeMediaDeltaPatchStoreDiffReport) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(NARRATIVE_MEDIA_DELTA_PATCH_CLI_REPORT_DIGEST_DOMAIN);
    hash_str(&mut hasher, "diff");
    hash_str(&mut hasher, &report.store_dir);
    hash_bool(&mut hasher, report.fail_on_change);
    hash_bool(&mut hasher, report.fail_on_audit_regression);
    hash_bool(&mut hasher, report.fail_on_coverage_regression);
    hash_bool(&mut hasher, report.changed);
    hash_bool(&mut hasher, report.audit_regressed);
    hash_bool(&mut hasher, report.coverage_regressed);
    hash_str(&mut hasher, &report.diff.diff_blake3_hex);
    hash_to_hex(&hasher.finalize())
}

fn compute_audit_report_digest(report: &NarrativeMediaDeltaPatchStoreAuditReport) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(NARRATIVE_MEDIA_DELTA_PATCH_CLI_REPORT_DIGEST_DOMAIN);
    hash_str(&mut hasher, "audit");
    hash_str(&mut hasher, &report.store_dir);
    hash_str(&mut hasher, report.integrity_status.as_str());
    hash_bool(&mut hasher, report.policy_gate_passed);
    hash_opt_str(
        &mut hasher,
        report
            .active_summary
            .as_ref()
            .map(|s| s.content_blake3_hex.as_str()),
    );
    hash_u64(&mut hasher, report.transitions.len() as u64);
    for t in &report.transitions {
        hash_u64(&mut hasher, t.from_seq);
        hash_u64(&mut hasher, t.to_seq);
        hash_str(&mut hasher, &t.diff_blake3_hex);
    }
    hash_u64(&mut hasher, report.gate_violations.len() as u64);
    for v in &report.gate_violations {
        hash_str(&mut hasher, v);
    }
    hash_u64(&mut hasher, report.issues.len() as u64);
    for issue in &report.issues {
        hash_str(&mut hasher, issue);
    }
    hash_to_hex(&hasher.finalize())
}

fn compute_prune_report_digest(report: &NarrativeMediaDeltaPatchStorePruneReport) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(NARRATIVE_MEDIA_DELTA_PATCH_CLI_REPORT_DIGEST_DOMAIN);
    hash_str(&mut hasher, "prune");
    hash_str(&mut hasher, &report.store_dir);
    hash_bool(&mut hasher, report.dry_run);
    hash_u64(&mut hasher, report.max_history as u64);
    hash_u64(&mut hasher, report.max_quarantine as u64);
    hash_bool(&mut hasher, report.clean_tmp);
    hash_u64(&mut hasher, report.protected_active_seq.unwrap_or(0));
    hash_u64(&mut hasher, report.pruned_history_files.len() as u64);
    for f in &report.pruned_history_files {
        hash_str(&mut hasher, f);
    }
    hash_u64(&mut hasher, report.pruned_quarantine_files.len() as u64);
    for f in &report.pruned_quarantine_files {
        hash_str(&mut hasher, f);
    }
    hash_u64(&mut hasher, report.cleaned_tmp_files.len() as u64);
    for f in &report.cleaned_tmp_files {
        hash_str(&mut hasher, f);
    }
    hash_to_hex(&hasher.finalize())
}

// ============================================================================
// Atomic File Output & Error Builders
// ============================================================================

fn write_file_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|err| {
            format!(
                "failed to create parent directory `{}`: {err}",
                normalize_display_path(parent)
            )
        })?;
    }
    let counter = ATOMIC_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("output");
    let temp_path = path.with_file_name(format!(".{file_name}.{pid}.{counter}.atomic.tmp"));
    {
        let mut file = fs::File::create(&temp_path).map_err(|err| {
            format!(
                "failed to create temp file `{}`: {err}",
                normalize_display_path(&temp_path)
            )
        })?;
        file.write_all(bytes).map_err(|err| {
            format!(
                "failed to write temp file `{}`: {err}",
                normalize_display_path(&temp_path)
            )
        })?;
        file.sync_all().map_err(|err| {
            format!(
                "failed to sync temp file `{}`: {err}",
                normalize_display_path(&temp_path)
            )
        })?;
    }
    if let Err(err) = fs::rename(&temp_path, path) {
        let _ = fs::remove_file(&temp_path);
        return Err(format!(
            "failed to atomically rename `{}` to `{}`: {err}",
            normalize_display_path(&temp_path),
            normalize_display_path(path)
        ));
    }
    Ok(())
}

fn write_report_file_atomic(path: &Path, content: &str) -> Result<(), String> {
    let mut normalized = content.replace("\r\n", "\n");
    if !normalized.ends_with('\n') {
        normalized.push('\n');
    }
    write_file_atomic(path, normalized.as_bytes())
}

fn format_error_payload(
    code: &'static str,
    exit_code: u8,
    format: NarrativeMediaDeltaPatchStoreOutputFormat,
    message: &str,
) -> String {
    match format {
        NarrativeMediaDeltaPatchStoreOutputFormat::Text => format!("[{code}] {message}"),
        NarrativeMediaDeltaPatchStoreOutputFormat::Json => JsonValue::object([
            (
                "command",
                JsonValue::string("narrative-media-delta-patch-store"),
            ),
            ("error_code", JsonValue::string(code)),
            ("exit_code", JsonValue::U64(u64::from(exit_code))),
            ("message", JsonValue::string(message)),
            (
                "schema_version",
                JsonValue::U64(NARRATIVE_MEDIA_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION),
            ),
            ("status", JsonValue::string("failed")),
        ])
        .to_pretty_string(),
        NarrativeMediaDeltaPatchStoreOutputFormat::Ron => format!(
            "(\n    schema_version: {NARRATIVE_MEDIA_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},\n    command: \"narrative-media-delta-patch-store\",\n    status: \"failed\",\n    error_code: {},\n    exit_code: {exit_code},\n    message: {},\n)\n",
            ron_string(code),
            ron_string(message)
        ),
    }
}

fn store_corrupted_error(
    code: &'static str,
    format: NarrativeMediaDeltaPatchStoreOutputFormat,
    message: &str,
) -> HubError {
    HubError::NarrativeMediaDeltaPatchStoreCorrupted {
        code,
        report: format_error_payload(
            code,
            EXIT_NARRATIVE_MEDIA_DELTA_PATCH_STORE_CORRUPTED,
            format,
            message,
        ),
    }
}

fn store_not_found_error(
    code: &'static str,
    format: NarrativeMediaDeltaPatchStoreOutputFormat,
    message: &str,
) -> HubError {
    HubError::NarrativeMediaDeltaPatchStoreNotFound {
        code,
        report: format_error_payload(
            code,
            EXIT_NARRATIVE_MEDIA_DELTA_PATCH_STORE_NOT_FOUND,
            format,
            message,
        ),
    }
}

fn store_failed_error(
    code: &'static str,
    format: NarrativeMediaDeltaPatchStoreOutputFormat,
    message: &str,
) -> HubError {
    HubError::NarrativeMediaDeltaPatchStoreFailed {
        code,
        report: format_error_payload(
            code,
            EXIT_NARRATIVE_MEDIA_DELTA_PATCH_STORE_FAILED,
            format,
            message,
        ),
    }
}

// ============================================================================
// Report Rendering (Text / JSON / RON)
// ============================================================================

fn summary_to_json(summary: &NarrativeMediaDeltaPatchSummary) -> JsonValue {
    JsonValue::object([
        (
            "affected_locale_count",
            JsonValue::usize(summary.affected_locale_count),
        ),
        (
            "asset_variant_delta_count",
            JsonValue::usize(summary.asset_variant_delta_count),
        ),
        (
            "audit_status",
            JsonValue::string(summary.audit_status.as_str()),
        ),
        (
            "base_default_locale",
            JsonValue::string(&summary.base_default_locale),
        ),
        (
            "blocking_issue_count",
            JsonValue::U64(u64::from(summary.blocking_issue_count)),
        ),
        (
            "content_blake3_hex",
            JsonValue::string(&summary.content_blake3_hex),
        ),
        (
            "logical_patch_version",
            JsonValue::U64(summary.logical_patch_version),
        ),
        (
            "min_subtitle_coverage_bps",
            JsonValue::U64(u64::from(summary.min_subtitle_coverage_bps)),
        ),
        (
            "min_voiceover_coverage_bps",
            JsonValue::U64(u64::from(summary.min_voiceover_coverage_bps)),
        ),
        ("patch_id", JsonValue::string(&summary.patch_id)),
        (
            "payload_blake3_hex",
            JsonValue::string(&summary.payload_blake3_hex),
        ),
        ("snapshot_seq", JsonValue::U64(summary.snapshot_seq)),
        (
            "subtitle_delta_count",
            JsonValue::usize(summary.subtitle_delta_count),
        ),
        (
            "target_default_locale",
            JsonValue::string(&summary.target_default_locale),
        ),
        (
            "voiceover_delta_count",
            JsonValue::usize(summary.voiceover_delta_count),
        ),
        (
            "warning_count",
            JsonValue::U64(u64::from(summary.warning_count)),
        ),
    ])
}

fn render_inspect_report(
    report: &NarrativeMediaDeltaPatchStoreInspectReport,
    format: NarrativeMediaDeltaPatchStoreOutputFormat,
) -> String {
    let status =
        if report.integrity_status == NarrativeMediaDeltaPatchStoreIntegrityStatus::Corrupted {
            "corrupted"
        } else {
            "ok"
        };
    let exit_code =
        if report.integrity_status == NarrativeMediaDeltaPatchStoreIntegrityStatus::Corrupted {
            EXIT_NARRATIVE_MEDIA_DELTA_PATCH_STORE_CORRUPTED
        } else {
            EXIT_OK
        };
    match format {
        NarrativeMediaDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(out, "narrative-media-delta-patch-store inspect");
            let _ = writeln!(out, "store_dir: {}", report.store_dir);
            let _ = writeln!(
                out,
                "integrity_status: {}",
                report.integrity_status.as_str()
            );
            let _ = writeln!(
                out,
                "active: present={} valid={}",
                report.active_present, report.active_valid
            );
            if let Some(summary) = &report.active_summary {
                let _ = writeln!(
                    out,
                    "active_snapshot: seq={} logical_version={} patch_id={} audit_status={} vo={} sub={} var={} locales={}",
                    summary.snapshot_seq,
                    summary.logical_patch_version,
                    summary.patch_id,
                    summary.audit_status.as_str(),
                    summary.voiceover_delta_count,
                    summary.subtitle_delta_count,
                    summary.asset_variant_delta_count,
                    summary.affected_locale_count,
                );
            }
            let _ = writeln!(
                out,
                "backup: present={} valid={}",
                report.backup_present, report.backup_valid
            );
            let _ = writeln!(
                out,
                "history: total={} valid={} corrupted={}",
                report.history_items.len(),
                report.valid_history_count,
                report.corrupted_history_count
            );
            let _ = writeln!(out, "quarantine_files: {}", report.quarantine_files.len());
            let _ = writeln!(
                out,
                "residual_tmp_files: {}",
                report.residual_tmp_files.len()
            );
            if !report.issues.is_empty() {
                let _ = writeln!(out, "issues:");
                for issue in &report.issues {
                    let _ = writeln!(out, "  - {issue}");
                }
            }
            let _ = write!(out, "report_blake3_hex: {}", report.report_blake3_hex);
            out
        }
        NarrativeMediaDeltaPatchStoreOutputFormat::Json => {
            let history_json = report
                .history_items
                .iter()
                .map(|item| {
                    JsonValue::object([
                        (
                            "error",
                            item.error
                                .as_deref()
                                .map(JsonValue::string)
                                .unwrap_or(JsonValue::Null),
                        ),
                        ("file_name", JsonValue::string(&item.file_name)),
                        ("file_seq", JsonValue::U64(item.file_seq)),
                        (
                            "summary",
                            item.summary
                                .as_ref()
                                .map(summary_to_json)
                                .unwrap_or(JsonValue::Null),
                        ),
                        ("valid", JsonValue::Bool(item.valid)),
                    ])
                })
                .collect();
            JsonValue::object([
                (
                    "active_error",
                    report
                        .active_error
                        .as_deref()
                        .map(JsonValue::string)
                        .unwrap_or(JsonValue::Null),
                ),
                ("active_present", JsonValue::Bool(report.active_present)),
                (
                    "active_summary",
                    report
                        .active_summary
                        .as_ref()
                        .map(summary_to_json)
                        .unwrap_or(JsonValue::Null),
                ),
                ("active_valid", JsonValue::Bool(report.active_valid)),
                (
                    "backup_error",
                    report
                        .backup_error
                        .as_deref()
                        .map(JsonValue::string)
                        .unwrap_or(JsonValue::Null),
                ),
                ("backup_present", JsonValue::Bool(report.backup_present)),
                ("backup_valid", JsonValue::Bool(report.backup_valid)),
                (
                    "command",
                    JsonValue::string("narrative-media-delta-patch-store inspect"),
                ),
                (
                    "corrupted_history_count",
                    JsonValue::usize(report.corrupted_history_count),
                ),
                ("exit_code", JsonValue::U64(u64::from(exit_code))),
                ("history_items", JsonValue::Array(history_json)),
                (
                    "integrity_status",
                    JsonValue::string(report.integrity_status.as_str()),
                ),
                (
                    "issues",
                    JsonValue::Array(report.issues.iter().map(JsonValue::string).collect()),
                ),
                (
                    "quarantine_files",
                    JsonValue::Array(
                        report
                            .quarantine_files
                            .iter()
                            .map(JsonValue::string)
                            .collect(),
                    ),
                ),
                (
                    "report_blake3_hex",
                    JsonValue::string(&report.report_blake3_hex),
                ),
                (
                    "residual_tmp_files",
                    JsonValue::Array(
                        report
                            .residual_tmp_files
                            .iter()
                            .map(JsonValue::string)
                            .collect(),
                    ),
                ),
                (
                    "schema_version",
                    JsonValue::U64(NARRATIVE_MEDIA_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION),
                ),
                ("status", JsonValue::string(status)),
                ("store_dir", JsonValue::string(&report.store_dir)),
                (
                    "valid_history_count",
                    JsonValue::usize(report.valid_history_count),
                ),
            ])
            .to_pretty_string()
        }
        NarrativeMediaDeltaPatchStoreOutputFormat::Ron => {
            let mut out = String::new();
            out.push_str("(\n");
            let _ = writeln!(
                out,
                "    schema_version: {NARRATIVE_MEDIA_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            let _ = writeln!(
                out,
                "    command: \"narrative-media-delta-patch-store inspect\","
            );
            let _ = writeln!(out, "    status: {},", ron_string(status));
            let _ = writeln!(out, "    exit_code: {exit_code},");
            let _ = writeln!(out, "    store_dir: {},", ron_string(&report.store_dir));
            let _ = writeln!(
                out,
                "    integrity_status: {},",
                ron_string(report.integrity_status.as_str())
            );
            let _ = writeln!(out, "    active_present: {},", report.active_present);
            let _ = writeln!(out, "    active_valid: {},", report.active_valid);
            let _ = writeln!(out, "    backup_present: {},", report.backup_present);
            let _ = writeln!(out, "    backup_valid: {},", report.backup_valid);
            let _ = writeln!(
                out,
                "    valid_history_count: {},",
                report.valid_history_count
            );
            let _ = writeln!(
                out,
                "    corrupted_history_count: {},",
                report.corrupted_history_count
            );
            write_ron_str_list(
                &mut out,
                "    ",
                "quarantine_files",
                &report.quarantine_files,
            );
            write_ron_str_list(
                &mut out,
                "    ",
                "residual_tmp_files",
                &report.residual_tmp_files,
            );
            write_ron_str_list(&mut out, "    ", "issues", &report.issues);
            let _ = writeln!(
                out,
                "    report_blake3_hex: {},",
                ron_string(&report.report_blake3_hex)
            );
            out.push_str(")\n");
            out
        }
    }
}

fn render_verify_report(
    report: &NarrativeMediaDeltaPatchStoreVerifyReport,
    format: NarrativeMediaDeltaPatchStoreOutputFormat,
) -> String {
    let status = if report.verified { "ok" } else { "failed" };
    let exit_code = if report.verified {
        EXIT_OK
    } else {
        EXIT_NARRATIVE_MEDIA_DELTA_PATCH_STORE_CORRUPTED
    };
    match format {
        NarrativeMediaDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(out, "narrative-media-delta-patch-store verify");
            let _ = writeln!(out, "store_dir: {}", report.store_dir);
            let _ = writeln!(
                out,
                "verified: {} (strict={})",
                report.verified, report.strict
            );
            if let Some(seq) = report.target_seq {
                let _ = writeln!(out, "target_seq: {seq}");
            }
            let _ = writeln!(
                out,
                "files: checked={} valid={} failed={}",
                report.checked_file_count, report.valid_file_count, report.failed_file_count
            );
            let _ = writeln!(
                out,
                "quarantine_file_count: {} residual_tmp_count: {}",
                report.quarantine_file_count, report.residual_tmp_count
            );
            if !report.issues.is_empty() {
                let _ = writeln!(out, "issues:");
                for issue in &report.issues {
                    let _ = writeln!(out, "  - {issue}");
                }
            }
            let _ = write!(out, "report_blake3_hex: {}", report.report_blake3_hex);
            out
        }
        NarrativeMediaDeltaPatchStoreOutputFormat::Json => JsonValue::object([
            (
                "checked_file_count",
                JsonValue::usize(report.checked_file_count),
            ),
            (
                "command",
                JsonValue::string("narrative-media-delta-patch-store verify"),
            ),
            ("exit_code", JsonValue::U64(u64::from(exit_code))),
            (
                "failed_file_count",
                JsonValue::usize(report.failed_file_count),
            ),
            (
                "issues",
                JsonValue::Array(report.issues.iter().map(JsonValue::string).collect()),
            ),
            (
                "quarantine_file_count",
                JsonValue::usize(report.quarantine_file_count),
            ),
            (
                "report_blake3_hex",
                JsonValue::string(&report.report_blake3_hex),
            ),
            (
                "residual_tmp_count",
                JsonValue::usize(report.residual_tmp_count),
            ),
            (
                "schema_version",
                JsonValue::U64(NARRATIVE_MEDIA_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION),
            ),
            ("status", JsonValue::string(status)),
            ("store_dir", JsonValue::string(&report.store_dir)),
            ("strict", JsonValue::Bool(report.strict)),
            (
                "target_seq",
                report
                    .target_seq
                    .map(JsonValue::U64)
                    .unwrap_or(JsonValue::Null),
            ),
            (
                "valid_file_count",
                JsonValue::usize(report.valid_file_count),
            ),
            ("verified", JsonValue::Bool(report.verified)),
        ])
        .to_pretty_string(),
        NarrativeMediaDeltaPatchStoreOutputFormat::Ron => {
            let mut out = String::new();
            out.push_str("(\n");
            let _ = writeln!(
                out,
                "    schema_version: {NARRATIVE_MEDIA_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            let _ = writeln!(
                out,
                "    command: \"narrative-media-delta-patch-store verify\","
            );
            let _ = writeln!(out, "    status: {},", ron_string(status));
            let _ = writeln!(out, "    exit_code: {exit_code},");
            let _ = writeln!(out, "    store_dir: {},", ron_string(&report.store_dir));
            let _ = writeln!(out, "    strict: {},", report.strict);
            let _ = writeln!(
                out,
                "    target_seq: {},",
                report
                    .target_seq
                    .map_or_else(|| String::from("None"), |s| format!("Some({s})"))
            );
            let _ = writeln!(out, "    verified: {},", report.verified);
            let _ = writeln!(
                out,
                "    checked_file_count: {},",
                report.checked_file_count
            );
            let _ = writeln!(out, "    valid_file_count: {},", report.valid_file_count);
            let _ = writeln!(out, "    failed_file_count: {},", report.failed_file_count);
            let _ = writeln!(
                out,
                "    quarantine_file_count: {},",
                report.quarantine_file_count
            );
            let _ = writeln!(
                out,
                "    residual_tmp_count: {},",
                report.residual_tmp_count
            );
            write_ron_str_list(&mut out, "    ", "issues", &report.issues);
            let _ = writeln!(
                out,
                "    report_blake3_hex: {},",
                ron_string(&report.report_blake3_hex)
            );
            out.push_str(")\n");
            out
        }
    }
}

fn render_diff_report(
    report: &NarrativeMediaDeltaPatchStoreDiffReport,
    format: NarrativeMediaDeltaPatchStoreOutputFormat,
) -> String {
    let gate_failed = (report.fail_on_change && report.changed)
        || (report.fail_on_audit_regression && report.audit_regressed)
        || (report.fail_on_coverage_regression && report.coverage_regressed);
    let status = if gate_failed { "failed" } else { "ok" };
    let exit_code = if gate_failed {
        EXIT_NARRATIVE_MEDIA_DELTA_PATCH_STORE_FAILED
    } else {
        EXIT_OK
    };
    let diff = &report.diff;
    match format {
        NarrativeMediaDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(out, "narrative-media-delta-patch-store diff");
            let _ = writeln!(out, "store_dir: {}", report.store_dir);
            let _ = writeln!(
                out,
                "range: seq {} ({}) -> seq {} ({})",
                diff.from_seq, diff.from_patch_id, diff.to_seq, diff.to_patch_id
            );
            let _ = writeln!(
                out,
                "changed: {} audit_regressed: {} coverage_regressed: {}",
                report.changed, report.audit_regressed, report.coverage_regressed
            );
            let _ = writeln!(
                out,
                "audit_status: {} -> {}",
                diff.from_audit_status.as_str(),
                diff.to_audit_status.as_str()
            );
            let _ = writeln!(
                out,
                "diffs: voiceover={} subtitle={} asset_variant={} locale_coverage={}",
                diff.voiceover_diffs.len(),
                diff.subtitle_diffs.len(),
                diff.asset_variant_diffs.len(),
                diff.locale_coverage_diffs.len()
            );
            let _ = writeln!(out, "diff_blake3_hex: {}", diff.diff_blake3_hex);
            let _ = write!(out, "report_blake3_hex: {}", report.report_blake3_hex);
            out
        }
        NarrativeMediaDeltaPatchStoreOutputFormat::Json => {
            let vo_json = diff
                .voiceover_diffs
                .iter()
                .map(track_diff_to_json)
                .collect();
            let sub_json = diff.subtitle_diffs.iter().map(track_diff_to_json).collect();
            let var_json = diff
                .asset_variant_diffs
                .iter()
                .map(|d| {
                    JsonValue::object([
                        ("kind", JsonValue::string(d.kind.as_str())),
                        ("locale", JsonValue::string(&d.locale)),
                        (
                            "next_op",
                            d.next_op
                                .map(|o| JsonValue::string(o.as_str()))
                                .unwrap_or(JsonValue::Null),
                        ),
                        (
                            "previous_op",
                            d.previous_op
                                .map(|o| JsonValue::string(o.as_str()))
                                .unwrap_or(JsonValue::Null),
                        ),
                        ("variant_id", JsonValue::string(&d.variant_id)),
                    ])
                })
                .collect();
            let cov_json = diff
                .locale_coverage_diffs
                .iter()
                .map(|d| {
                    JsonValue::object([
                        ("kind", JsonValue::string(d.kind.as_str())),
                        ("locale", JsonValue::string(&d.locale)),
                        (
                            "subtitle_coverage_bps_delta",
                            JsonValue::I64(i64::from(d.subtitle_coverage_bps_delta)),
                        ),
                        (
                            "variant_covered_entries_delta",
                            JsonValue::I64(i64::from(d.variant_covered_entries_delta)),
                        ),
                        (
                            "voiceover_coverage_bps_delta",
                            JsonValue::I64(i64::from(d.voiceover_coverage_bps_delta)),
                        ),
                    ])
                })
                .collect();
            let diff_obj = JsonValue::object([
                (
                    "added_tags",
                    JsonValue::Array(diff.added_tags.iter().map(JsonValue::string).collect()),
                ),
                ("asset_variant_diffs", JsonValue::Array(var_json)),
                (
                    "audit_status_changed",
                    JsonValue::Bool(diff.audit_status_changed),
                ),
                (
                    "base_manifest_changed",
                    JsonValue::Bool(diff.base_manifest_changed),
                ),
                (
                    "changed_metadata_keys",
                    JsonValue::Array(
                        diff.changed_metadata_keys
                            .iter()
                            .map(JsonValue::string)
                            .collect(),
                    ),
                ),
                (
                    "default_locale_changed",
                    JsonValue::Bool(diff.default_locale_changed),
                ),
                ("diff_blake3_hex", JsonValue::string(&diff.diff_blake3_hex)),
                (
                    "from_audit_status",
                    JsonValue::string(diff.from_audit_status.as_str()),
                ),
                (
                    "from_logical_patch_version",
                    JsonValue::U64(diff.from_logical_patch_version),
                ),
                ("from_patch_id", JsonValue::string(&diff.from_patch_id)),
                ("from_seq", JsonValue::U64(diff.from_seq)),
                ("locale_coverage_diffs", JsonValue::Array(cov_json)),
                (
                    "removed_tags",
                    JsonValue::Array(diff.removed_tags.iter().map(JsonValue::string).collect()),
                ),
                ("subtitle_diffs", JsonValue::Array(sub_json)),
                (
                    "target_manifest_changed",
                    JsonValue::Bool(diff.target_manifest_changed),
                ),
                (
                    "to_audit_status",
                    JsonValue::string(diff.to_audit_status.as_str()),
                ),
                (
                    "to_logical_patch_version",
                    JsonValue::U64(diff.to_logical_patch_version),
                ),
                ("to_patch_id", JsonValue::string(&diff.to_patch_id)),
                ("to_seq", JsonValue::U64(diff.to_seq)),
                ("voiceover_diffs", JsonValue::Array(vo_json)),
            ]);
            JsonValue::object([
                ("audit_regressed", JsonValue::Bool(report.audit_regressed)),
                ("changed", JsonValue::Bool(report.changed)),
                (
                    "command",
                    JsonValue::string("narrative-media-delta-patch-store diff"),
                ),
                (
                    "coverage_regressed",
                    JsonValue::Bool(report.coverage_regressed),
                ),
                ("diff", diff_obj),
                ("exit_code", JsonValue::U64(u64::from(exit_code))),
                (
                    "fail_on_audit_regression",
                    JsonValue::Bool(report.fail_on_audit_regression),
                ),
                ("fail_on_change", JsonValue::Bool(report.fail_on_change)),
                (
                    "fail_on_coverage_regression",
                    JsonValue::Bool(report.fail_on_coverage_regression),
                ),
                (
                    "report_blake3_hex",
                    JsonValue::string(&report.report_blake3_hex),
                ),
                (
                    "schema_version",
                    JsonValue::U64(NARRATIVE_MEDIA_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION),
                ),
                ("status", JsonValue::string(status)),
                ("store_dir", JsonValue::string(&report.store_dir)),
            ])
            .to_pretty_string()
        }
        NarrativeMediaDeltaPatchStoreOutputFormat::Ron => {
            let mut out = String::new();
            out.push_str("(\n");
            let _ = writeln!(
                out,
                "    schema_version: {NARRATIVE_MEDIA_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            let _ = writeln!(
                out,
                "    command: \"narrative-media-delta-patch-store diff\","
            );
            let _ = writeln!(out, "    status: {},", ron_string(status));
            let _ = writeln!(out, "    exit_code: {exit_code},");
            let _ = writeln!(out, "    store_dir: {},", ron_string(&report.store_dir));
            let _ = writeln!(out, "    from_seq: {},", diff.from_seq);
            let _ = writeln!(out, "    to_seq: {},", diff.to_seq);
            let _ = writeln!(out, "    changed: {},", report.changed);
            let _ = writeln!(out, "    audit_regressed: {},", report.audit_regressed);
            let _ = writeln!(
                out,
                "    coverage_regressed: {},",
                report.coverage_regressed
            );
            let _ = writeln!(
                out,
                "    voiceover_diff_count: {},",
                diff.voiceover_diffs.len()
            );
            let _ = writeln!(
                out,
                "    subtitle_diff_count: {},",
                diff.subtitle_diffs.len()
            );
            let _ = writeln!(
                out,
                "    asset_variant_diff_count: {},",
                diff.asset_variant_diffs.len()
            );
            let _ = writeln!(
                out,
                "    locale_coverage_diff_count: {},",
                diff.locale_coverage_diffs.len()
            );
            let _ = writeln!(
                out,
                "    diff_blake3_hex: {},",
                ron_string(&diff.diff_blake3_hex)
            );
            let _ = writeln!(
                out,
                "    report_blake3_hex: {},",
                ron_string(&report.report_blake3_hex)
            );
            out.push_str(")\n");
            out
        }
    }
}

fn render_audit_report(
    report: &NarrativeMediaDeltaPatchStoreAuditReport,
    format: NarrativeMediaDeltaPatchStoreOutputFormat,
) -> String {
    let status =
        if report.integrity_status == NarrativeMediaDeltaPatchStoreIntegrityStatus::Corrupted {
            "corrupted"
        } else if !report.policy_gate_passed {
            "failed"
        } else {
            "ok"
        };
    let exit_code =
        if report.integrity_status == NarrativeMediaDeltaPatchStoreIntegrityStatus::Corrupted {
            EXIT_NARRATIVE_MEDIA_DELTA_PATCH_STORE_CORRUPTED
        } else if !report.policy_gate_passed {
            EXIT_NARRATIVE_MEDIA_DELTA_PATCH_STORE_FAILED
        } else {
            EXIT_OK
        };
    match format {
        NarrativeMediaDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(out, "narrative-media-delta-patch-store audit");
            let _ = writeln!(out, "store_dir: {}", report.store_dir);
            let _ = writeln!(
                out,
                "integrity_status: {}",
                report.integrity_status.as_str()
            );
            let _ = writeln!(out, "policy_gate_passed: {}", report.policy_gate_passed);
            let _ = writeln!(
                out,
                "history: total={} valid={} corrupted={} transitions={}",
                report.total_history_count,
                report.valid_history_count,
                report.corrupted_history_count,
                report.transitions.len()
            );
            if !report.gate_violations.is_empty() {
                let _ = writeln!(out, "gate_violations:");
                for v in &report.gate_violations {
                    let _ = writeln!(out, "  - {v}");
                }
            }
            if !report.issues.is_empty() {
                let _ = writeln!(out, "issues:");
                for issue in &report.issues {
                    let _ = writeln!(out, "  - {issue}");
                }
            }
            let _ = write!(out, "report_blake3_hex: {}", report.report_blake3_hex);
            out
        }
        NarrativeMediaDeltaPatchStoreOutputFormat::Json => {
            let transitions_json = report
                .transitions
                .iter()
                .map(|t| {
                    JsonValue::object([
                        (
                            "asset_variant_diff_count",
                            JsonValue::usize(t.asset_variant_diff_count),
                        ),
                        ("audit_regressed", JsonValue::Bool(t.audit_regressed)),
                        ("coverage_regressed", JsonValue::Bool(t.coverage_regressed)),
                        ("diff_blake3_hex", JsonValue::string(&t.diff_blake3_hex)),
                        (
                            "from_audit_status",
                            JsonValue::string(t.from_audit_status.as_str()),
                        ),
                        ("from_patch_id", JsonValue::string(&t.from_patch_id)),
                        ("from_seq", JsonValue::U64(t.from_seq)),
                        (
                            "locale_coverage_diff_count",
                            JsonValue::usize(t.locale_coverage_diff_count),
                        ),
                        (
                            "subtitle_diff_count",
                            JsonValue::usize(t.subtitle_diff_count),
                        ),
                        (
                            "to_audit_status",
                            JsonValue::string(t.to_audit_status.as_str()),
                        ),
                        ("to_patch_id", JsonValue::string(&t.to_patch_id)),
                        ("to_seq", JsonValue::U64(t.to_seq)),
                        (
                            "voiceover_diff_count",
                            JsonValue::usize(t.voiceover_diff_count),
                        ),
                    ])
                })
                .collect();
            JsonValue::object([
                (
                    "active_summary",
                    report
                        .active_summary
                        .as_ref()
                        .map(summary_to_json)
                        .unwrap_or(JsonValue::Null),
                ),
                (
                    "command",
                    JsonValue::string("narrative-media-delta-patch-store audit"),
                ),
                (
                    "corrupted_history_count",
                    JsonValue::usize(report.corrupted_history_count),
                ),
                ("exit_code", JsonValue::U64(u64::from(exit_code))),
                ("fail_on_failed", JsonValue::Bool(report.fail_on_failed)),
                ("fail_on_pending", JsonValue::Bool(report.fail_on_pending)),
                ("fail_on_warnings", JsonValue::Bool(report.fail_on_warnings)),
                (
                    "gate_violations",
                    JsonValue::Array(
                        report
                            .gate_violations
                            .iter()
                            .map(JsonValue::string)
                            .collect(),
                    ),
                ),
                (
                    "integrity_status",
                    JsonValue::string(report.integrity_status.as_str()),
                ),
                (
                    "issues",
                    JsonValue::Array(report.issues.iter().map(JsonValue::string).collect()),
                ),
                (
                    "max_blocking",
                    report
                        .max_blocking
                        .map(JsonValue::usize)
                        .unwrap_or(JsonValue::Null),
                ),
                (
                    "max_warnings",
                    report
                        .max_warnings
                        .map(JsonValue::usize)
                        .unwrap_or(JsonValue::Null),
                ),
                (
                    "min_subtitle_coverage_bps",
                    report
                        .min_subtitle_coverage_bps
                        .map(|v| JsonValue::U64(u64::from(v)))
                        .unwrap_or(JsonValue::Null),
                ),
                (
                    "min_voiceover_coverage_bps",
                    report
                        .min_voiceover_coverage_bps
                        .map(|v| JsonValue::U64(u64::from(v)))
                        .unwrap_or(JsonValue::Null),
                ),
                (
                    "policy_gate_passed",
                    JsonValue::Bool(report.policy_gate_passed),
                ),
                (
                    "quarantine_file_count",
                    JsonValue::usize(report.quarantine_file_count),
                ),
                (
                    "report_blake3_hex",
                    JsonValue::string(&report.report_blake3_hex),
                ),
                ("require_passed", JsonValue::Bool(report.require_passed)),
                (
                    "schema_version",
                    JsonValue::U64(NARRATIVE_MEDIA_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION),
                ),
                ("status", JsonValue::string(status)),
                ("store_dir", JsonValue::string(&report.store_dir)),
                (
                    "total_history_count",
                    JsonValue::usize(report.total_history_count),
                ),
                ("transitions", JsonValue::Array(transitions_json)),
                (
                    "valid_history_count",
                    JsonValue::usize(report.valid_history_count),
                ),
            ])
            .to_pretty_string()
        }
        NarrativeMediaDeltaPatchStoreOutputFormat::Ron => {
            let mut out = String::new();
            out.push_str("(\n");
            let _ = writeln!(
                out,
                "    schema_version: {NARRATIVE_MEDIA_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            let _ = writeln!(
                out,
                "    command: \"narrative-media-delta-patch-store audit\","
            );
            let _ = writeln!(out, "    status: {},", ron_string(status));
            let _ = writeln!(out, "    exit_code: {exit_code},");
            let _ = writeln!(out, "    store_dir: {},", ron_string(&report.store_dir));
            let _ = writeln!(
                out,
                "    integrity_status: {},",
                ron_string(report.integrity_status.as_str())
            );
            let _ = writeln!(
                out,
                "    policy_gate_passed: {},",
                report.policy_gate_passed
            );
            let _ = writeln!(
                out,
                "    total_history_count: {},",
                report.total_history_count
            );
            let _ = writeln!(
                out,
                "    valid_history_count: {},",
                report.valid_history_count
            );
            let _ = writeln!(
                out,
                "    corrupted_history_count: {},",
                report.corrupted_history_count
            );
            let _ = writeln!(out, "    transition_count: {},", report.transitions.len());
            write_ron_str_list(&mut out, "    ", "gate_violations", &report.gate_violations);
            write_ron_str_list(&mut out, "    ", "issues", &report.issues);
            let _ = writeln!(
                out,
                "    report_blake3_hex: {},",
                ron_string(&report.report_blake3_hex)
            );
            out.push_str(")\n");
            out
        }
    }
}

fn render_prune_report(
    report: &NarrativeMediaDeltaPatchStorePruneReport,
    format: NarrativeMediaDeltaPatchStoreOutputFormat,
) -> String {
    match format {
        NarrativeMediaDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(out, "narrative-media-delta-patch-store prune");
            let _ = writeln!(out, "store_dir: {}", report.store_dir);
            let _ = writeln!(
                out,
                "dry_run: {} max_history: {} max_quarantine: {} clean_tmp: {}",
                report.dry_run, report.max_history, report.max_quarantine, report.clean_tmp
            );
            if let Some(seq) = report.protected_active_seq {
                let _ = writeln!(out, "protected_active_seq: {seq}");
            }
            let _ = writeln!(
                out,
                "history: pruned={} retained={}",
                report.pruned_history_files.len(),
                report.retained_history_count
            );
            let _ = writeln!(
                out,
                "quarantine: pruned={} retained={}",
                report.pruned_quarantine_files.len(),
                report.retained_quarantine_count
            );
            let _ = writeln!(out, "cleaned_tmp_files: {}", report.cleaned_tmp_files.len());
            let _ = write!(out, "report_blake3_hex: {}", report.report_blake3_hex);
            out
        }
        NarrativeMediaDeltaPatchStoreOutputFormat::Json => JsonValue::object([
            ("clean_tmp", JsonValue::Bool(report.clean_tmp)),
            (
                "cleaned_tmp_files",
                JsonValue::Array(
                    report
                        .cleaned_tmp_files
                        .iter()
                        .map(JsonValue::string)
                        .collect(),
                ),
            ),
            (
                "command",
                JsonValue::string("narrative-media-delta-patch-store prune"),
            ),
            ("dry_run", JsonValue::Bool(report.dry_run)),
            ("exit_code", JsonValue::U64(u64::from(EXIT_OK))),
            ("max_history", JsonValue::usize(report.max_history)),
            ("max_quarantine", JsonValue::usize(report.max_quarantine)),
            (
                "protected_active_seq",
                report
                    .protected_active_seq
                    .map(JsonValue::U64)
                    .unwrap_or(JsonValue::Null),
            ),
            (
                "pruned_history_files",
                JsonValue::Array(
                    report
                        .pruned_history_files
                        .iter()
                        .map(JsonValue::string)
                        .collect(),
                ),
            ),
            (
                "pruned_quarantine_files",
                JsonValue::Array(
                    report
                        .pruned_quarantine_files
                        .iter()
                        .map(JsonValue::string)
                        .collect(),
                ),
            ),
            (
                "report_blake3_hex",
                JsonValue::string(&report.report_blake3_hex),
            ),
            (
                "retained_history_count",
                JsonValue::usize(report.retained_history_count),
            ),
            (
                "retained_quarantine_count",
                JsonValue::usize(report.retained_quarantine_count),
            ),
            (
                "schema_version",
                JsonValue::U64(NARRATIVE_MEDIA_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION),
            ),
            ("status", JsonValue::string("ok")),
            ("store_dir", JsonValue::string(&report.store_dir)),
        ])
        .to_pretty_string(),
        NarrativeMediaDeltaPatchStoreOutputFormat::Ron => {
            let mut out = String::new();
            out.push_str("(\n");
            let _ = writeln!(
                out,
                "    schema_version: {NARRATIVE_MEDIA_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            let _ = writeln!(
                out,
                "    command: \"narrative-media-delta-patch-store prune\","
            );
            let _ = writeln!(out, "    status: \"ok\",");
            let _ = writeln!(out, "    exit_code: {EXIT_OK},");
            let _ = writeln!(out, "    store_dir: {},", ron_string(&report.store_dir));
            let _ = writeln!(out, "    dry_run: {},", report.dry_run);
            let _ = writeln!(out, "    max_history: {},", report.max_history);
            let _ = writeln!(out, "    max_quarantine: {},", report.max_quarantine);
            let _ = writeln!(out, "    clean_tmp: {},", report.clean_tmp);
            let _ = writeln!(
                out,
                "    protected_active_seq: {},",
                report
                    .protected_active_seq
                    .map_or_else(|| String::from("None"), |s| format!("Some({s})"))
            );
            write_ron_str_list(
                &mut out,
                "    ",
                "pruned_history_files",
                &report.pruned_history_files,
            );
            let _ = writeln!(
                out,
                "    retained_history_count: {},",
                report.retained_history_count
            );
            write_ron_str_list(
                &mut out,
                "    ",
                "pruned_quarantine_files",
                &report.pruned_quarantine_files,
            );
            let _ = writeln!(
                out,
                "    retained_quarantine_count: {},",
                report.retained_quarantine_count
            );
            write_ron_str_list(
                &mut out,
                "    ",
                "cleaned_tmp_files",
                &report.cleaned_tmp_files,
            );
            let _ = writeln!(
                out,
                "    report_blake3_hex: {},",
                ron_string(&report.report_blake3_hex)
            );
            out.push_str(")\n");
            out
        }
    }
}

fn track_diff_to_json(d: &NarrativeMediaTrackDeltaDiff) -> JsonValue {
    JsonValue::object([
        ("kind", JsonValue::string(d.kind.as_str())),
        ("line_id", JsonValue::string(&d.line_id)),
        ("locale", JsonValue::string(&d.locale)),
        (
            "next_op",
            d.next_op
                .map(|o| JsonValue::string(o.as_str()))
                .unwrap_or(JsonValue::Null),
        ),
        (
            "previous_op",
            d.previous_op
                .map(|o| JsonValue::string(o.as_str()))
                .unwrap_or(JsonValue::Null),
        ),
    ])
}

// ============================================================================
// Snapshot JSON Serialization & Deserialization
// ============================================================================

fn snapshot_to_json(snapshot: &NarrativeMediaDeltaPatchSnapshot) -> JsonValue {
    let vo_arr = snapshot
        .voiceover_deltas
        .iter()
        .map(|d| {
            JsonValue::object([
                ("layer_tier", JsonValue::string(d.layer_tier.as_str())),
                ("line_id", JsonValue::string(&d.line_id)),
                ("locale", JsonValue::string(&d.locale)),
                (
                    "next_audio_blake3_hex",
                    d.next_audio_blake3_hex
                        .as_deref()
                        .map(JsonValue::string)
                        .unwrap_or(JsonValue::Null),
                ),
                (
                    "next_audio_path",
                    d.next_audio_path
                        .as_deref()
                        .map(JsonValue::string)
                        .unwrap_or(JsonValue::Null),
                ),
                ("next_byte_len", JsonValue::U64(d.next_byte_len)),
                ("next_duration_ms", JsonValue::U64(d.next_duration_ms)),
                (
                    "next_lip_sync_cues",
                    JsonValue::U64(u64::from(d.next_lip_sync_cues)),
                ),
                ("op_kind", JsonValue::string(d.op_kind.as_str())),
                (
                    "previous_audio_blake3_hex",
                    d.previous_audio_blake3_hex
                        .as_deref()
                        .map(JsonValue::string)
                        .unwrap_or(JsonValue::Null),
                ),
                (
                    "previous_audio_path",
                    d.previous_audio_path
                        .as_deref()
                        .map(JsonValue::string)
                        .unwrap_or(JsonValue::Null),
                ),
                ("previous_byte_len", JsonValue::U64(d.previous_byte_len)),
                (
                    "previous_duration_ms",
                    JsonValue::U64(d.previous_duration_ms),
                ),
                (
                    "previous_lip_sync_cues",
                    JsonValue::U64(u64::from(d.previous_lip_sync_cues)),
                ),
            ])
        })
        .collect();

    let sub_arr = snapshot
        .subtitle_deltas
        .iter()
        .map(|d| {
            JsonValue::object([
                ("line_id", JsonValue::string(&d.line_id)),
                ("locale", JsonValue::string(&d.locale)),
                (
                    "next_cue_count",
                    JsonValue::U64(u64::from(d.next_cue_count)),
                ),
                ("next_duration_ms", JsonValue::U64(d.next_duration_ms)),
                (
                    "next_subtitle_key",
                    d.next_subtitle_key
                        .as_deref()
                        .map(JsonValue::string)
                        .unwrap_or(JsonValue::Null),
                ),
                (
                    "next_text_blake3_hex",
                    d.next_text_blake3_hex
                        .as_deref()
                        .map(JsonValue::string)
                        .unwrap_or(JsonValue::Null),
                ),
                ("op_kind", JsonValue::string(d.op_kind.as_str())),
                (
                    "previous_cue_count",
                    JsonValue::U64(u64::from(d.previous_cue_count)),
                ),
                (
                    "previous_duration_ms",
                    JsonValue::U64(d.previous_duration_ms),
                ),
                (
                    "previous_subtitle_key",
                    d.previous_subtitle_key
                        .as_deref()
                        .map(JsonValue::string)
                        .unwrap_or(JsonValue::Null),
                ),
                (
                    "previous_text_blake3_hex",
                    d.previous_text_blake3_hex
                        .as_deref()
                        .map(JsonValue::string)
                        .unwrap_or(JsonValue::Null),
                ),
            ])
        })
        .collect();

    let var_arr = snapshot
        .asset_variant_deltas
        .iter()
        .map(|d| {
            JsonValue::object([
                ("layer_tier", JsonValue::string(d.layer_tier.as_str())),
                ("locale", JsonValue::string(&d.locale)),
                (
                    "next_asset_blake3_hex",
                    d.next_asset_blake3_hex
                        .as_deref()
                        .map(JsonValue::string)
                        .unwrap_or(JsonValue::Null),
                ),
                (
                    "next_asset_path",
                    d.next_asset_path
                        .as_deref()
                        .map(JsonValue::string)
                        .unwrap_or(JsonValue::Null),
                ),
                ("next_byte_len", JsonValue::U64(d.next_byte_len)),
                ("op_kind", JsonValue::string(d.op_kind.as_str())),
                (
                    "previous_asset_blake3_hex",
                    d.previous_asset_blake3_hex
                        .as_deref()
                        .map(JsonValue::string)
                        .unwrap_or(JsonValue::Null),
                ),
                (
                    "previous_asset_path",
                    d.previous_asset_path
                        .as_deref()
                        .map(JsonValue::string)
                        .unwrap_or(JsonValue::Null),
                ),
                ("previous_byte_len", JsonValue::U64(d.previous_byte_len)),
                ("variant_id", JsonValue::string(&d.variant_id)),
                ("variant_kind", JsonValue::string(d.variant_kind.as_str())),
            ])
        })
        .collect();

    let mut cov_map = BTreeMap::new();
    for (k, cov) in &snapshot.locale_coverage {
        cov_map.insert(
            k.clone(),
            JsonValue::object([
                (
                    "content_blake3_hex",
                    JsonValue::string(&cov.content_blake3_hex),
                ),
                ("locale", JsonValue::string(&cov.locale)),
                ("net_added_bytes", JsonValue::U64(cov.net_added_bytes)),
                ("net_removed_bytes", JsonValue::U64(cov.net_removed_bytes)),
                (
                    "subtitle_coverage_bps",
                    JsonValue::U64(u64::from(cov.subtitle_coverage_bps)),
                ),
                (
                    "subtitle_covered_lines",
                    JsonValue::U64(u64::from(cov.subtitle_covered_lines)),
                ),
                ("total_lines", JsonValue::U64(u64::from(cov.total_lines))),
                (
                    "variant_covered_entries",
                    JsonValue::U64(u64::from(cov.variant_covered_entries)),
                ),
                (
                    "voiceover_coverage_bps",
                    JsonValue::U64(u64::from(cov.voiceover_coverage_bps)),
                ),
                (
                    "voiceover_covered_lines",
                    JsonValue::U64(u64::from(cov.voiceover_covered_lines)),
                ),
            ]),
        );
    }

    let audit = &snapshot.preflight_audit;
    let blocking_arr = audit
        .blocking_issues
        .iter()
        .map(|f| {
            JsonValue::object([
                ("code", JsonValue::string(&f.code)),
                ("detail", JsonValue::string(&f.detail)),
                (
                    "locale",
                    f.locale
                        .as_deref()
                        .map(JsonValue::string)
                        .unwrap_or(JsonValue::Null),
                ),
                ("target_id", JsonValue::string(&f.target_id)),
            ])
        })
        .collect();

    let audit_obj = JsonValue::object([
        (
            "affected_locale_count",
            JsonValue::U64(u64::from(audit.affected_locale_count)),
        ),
        (
            "asset_variant_delta_count",
            JsonValue::U64(u64::from(audit.asset_variant_delta_count)),
        ),
        (
            "audit_logical_tick",
            JsonValue::U64(audit.audit_logical_tick),
        ),
        (
            "audit_status",
            JsonValue::string(audit.audit_status.as_str()),
        ),
        ("auditor", JsonValue::string(&audit.auditor)),
        (
            "blocking_issue_count",
            JsonValue::U64(u64::from(audit.blocking_issue_count)),
        ),
        ("blocking_issues", JsonValue::Array(blocking_arr)),
        (
            "subtitle_delta_count",
            JsonValue::U64(u64::from(audit.subtitle_delta_count)),
        ),
        (
            "voiceover_delta_count",
            JsonValue::U64(u64::from(audit.voiceover_delta_count)),
        ),
        (
            "warning_count",
            JsonValue::U64(u64::from(audit.warning_count)),
        ),
        (
            "warnings",
            JsonValue::Array(audit.warnings.iter().map(JsonValue::string).collect()),
        ),
    ]);

    let mut meta_map = BTreeMap::new();
    for (k, v) in &snapshot.metadata {
        meta_map.insert(k.clone(), JsonValue::string(v));
    }

    JsonValue::object([
        ("asset_variant_deltas", JsonValue::Array(var_arr)),
        (
            "base_default_locale",
            JsonValue::string(&snapshot.base_default_locale),
        ),
        (
            "base_manifest_blake3_hex",
            JsonValue::string(&snapshot.base_manifest_blake3_hex),
        ),
        (
            "content_blake3_hex",
            JsonValue::string(&snapshot.content_blake3_hex),
        ),
        ("locale_coverage", JsonValue::Object(cov_map)),
        (
            "logical_patch_version",
            JsonValue::U64(snapshot.logical_patch_version),
        ),
        ("metadata", JsonValue::Object(meta_map)),
        ("patch_id", JsonValue::string(&snapshot.patch_id)),
        (
            "payload_blake3_hex",
            JsonValue::string(&snapshot.payload_blake3_hex),
        ),
        ("preflight_audit", audit_obj),
        (
            "schema_version",
            JsonValue::U64(u64::from(snapshot.schema_version)),
        ),
        ("snapshot_seq", JsonValue::U64(snapshot.snapshot_seq)),
        ("subtitle_deltas", JsonValue::Array(sub_arr)),
        (
            "tags",
            JsonValue::Array(snapshot.tags.iter().map(JsonValue::string).collect()),
        ),
        (
            "target_default_locale",
            JsonValue::string(&snapshot.target_default_locale),
        ),
        (
            "target_manifest_blake3_hex",
            JsonValue::string(&snapshot.target_manifest_blake3_hex),
        ),
        ("voiceover_deltas", JsonValue::Array(vo_arr)),
    ])
}

fn json_expect_obj<'a>(
    v: &'a ParsedJson,
    ctx: &str,
) -> Result<&'a BTreeMap<String, ParsedJson>, String> {
    match v {
        ParsedJson::Object(map) => Ok(map),
        _ => Err(format!("expected JSON object for `{ctx}`")),
    }
}

fn json_check_keys(
    map: &BTreeMap<String, ParsedJson>,
    allowed: &[&str],
    ctx: &str,
) -> Result<(), String> {
    for key in map.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("unknown JSON field `{key}` in `{ctx}`"));
        }
    }
    Ok(())
}

fn json_req<'a>(
    map: &'a BTreeMap<String, ParsedJson>,
    key: &str,
    ctx: &str,
) -> Result<&'a ParsedJson, String> {
    map.get(key)
        .ok_or_else(|| format!("missing JSON field `{key}` in `{ctx}`"))
}

fn json_str(map: &BTreeMap<String, ParsedJson>, key: &str, ctx: &str) -> Result<String, String> {
    match json_req(map, key, ctx)? {
        ParsedJson::String(s) => Ok(s.clone()),
        _ => Err(format!("expected string for `{ctx}.{key}`")),
    }
}

fn json_opt_str(
    map: &BTreeMap<String, ParsedJson>,
    key: &str,
    ctx: &str,
) -> Result<Option<String>, String> {
    match map.get(key) {
        None | Some(ParsedJson::Null) => Ok(None),
        Some(ParsedJson::String(s)) => Ok(Some(s.clone())),
        _ => Err(format!("expected string or null for `{ctx}.{key}`")),
    }
}

fn json_u64(map: &BTreeMap<String, ParsedJson>, key: &str, ctx: &str) -> Result<u64, String> {
    match json_req(map, key, ctx)? {
        ParsedJson::Number(raw) => raw
            .parse::<u64>()
            .map_err(|_| format!("expected non-negative integer for `{ctx}.{key}`")),
        _ => Err(format!("expected non-negative integer for `{ctx}.{key}`")),
    }
}

fn json_u32(map: &BTreeMap<String, ParsedJson>, key: &str, ctx: &str) -> Result<u32, String> {
    let val = json_u64(map, key, ctx)?;
    u32::try_from(val).map_err(|_| format!("integer out of u32 range for `{ctx}.{key}`"))
}

fn decode_snapshot_from_json(
    value: &ParsedJson,
) -> Result<NarrativeMediaDeltaPatchSnapshot, String> {
    let map = json_expect_obj(value, "snapshot")?;
    json_check_keys(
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

    let vo_arr = match json_req(map, "voiceover_deltas", "snapshot")? {
        ParsedJson::Array(arr) => arr,
        _ => return Err(String::from("expected array for `voiceover_deltas`")),
    };
    let mut voiceover_deltas = Vec::with_capacity(vo_arr.len());
    for item in vo_arr {
        let m = json_expect_obj(item, "voiceover_delta")?;
        json_check_keys(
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
            line_id: json_str(m, "line_id", "voiceover_delta")?,
            locale: json_str(m, "locale", "voiceover_delta")?,
            op_kind: NarrativeMediaDeltaOpKind::parse(&json_str(m, "op_kind", "voiceover_delta")?)?,
            layer_tier: NarrativeMediaDeltaLayerTier::parse(&json_str(
                m,
                "layer_tier",
                "voiceover_delta",
            )?)?,
            previous_audio_path: json_opt_str(m, "previous_audio_path", "voiceover_delta")?,
            next_audio_path: json_opt_str(m, "next_audio_path", "voiceover_delta")?,
            previous_audio_blake3_hex: json_opt_str(
                m,
                "previous_audio_blake3_hex",
                "voiceover_delta",
            )?,
            next_audio_blake3_hex: json_opt_str(m, "next_audio_blake3_hex", "voiceover_delta")?,
            previous_byte_len: json_u64(m, "previous_byte_len", "voiceover_delta")?,
            next_byte_len: json_u64(m, "next_byte_len", "voiceover_delta")?,
            previous_duration_ms: json_u64(m, "previous_duration_ms", "voiceover_delta")?,
            next_duration_ms: json_u64(m, "next_duration_ms", "voiceover_delta")?,
            previous_lip_sync_cues: json_u32(m, "previous_lip_sync_cues", "voiceover_delta")?,
            next_lip_sync_cues: json_u32(m, "next_lip_sync_cues", "voiceover_delta")?,
        });
    }

    let sub_arr = match json_req(map, "subtitle_deltas", "snapshot")? {
        ParsedJson::Array(arr) => arr,
        _ => return Err(String::from("expected array for `subtitle_deltas`")),
    };
    let mut subtitle_deltas = Vec::with_capacity(sub_arr.len());
    for item in sub_arr {
        let m = json_expect_obj(item, "subtitle_delta")?;
        json_check_keys(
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
            line_id: json_str(m, "line_id", "subtitle_delta")?,
            locale: json_str(m, "locale", "subtitle_delta")?,
            op_kind: NarrativeMediaDeltaOpKind::parse(&json_str(m, "op_kind", "subtitle_delta")?)?,
            previous_subtitle_key: json_opt_str(m, "previous_subtitle_key", "subtitle_delta")?,
            next_subtitle_key: json_opt_str(m, "next_subtitle_key", "subtitle_delta")?,
            previous_text_blake3_hex: json_opt_str(
                m,
                "previous_text_blake3_hex",
                "subtitle_delta",
            )?,
            next_text_blake3_hex: json_opt_str(m, "next_text_blake3_hex", "subtitle_delta")?,
            previous_cue_count: json_u32(m, "previous_cue_count", "subtitle_delta")?,
            next_cue_count: json_u32(m, "next_cue_count", "subtitle_delta")?,
            previous_duration_ms: json_u64(m, "previous_duration_ms", "subtitle_delta")?,
            next_duration_ms: json_u64(m, "next_duration_ms", "subtitle_delta")?,
        });
    }

    let var_arr = match json_req(map, "asset_variant_deltas", "snapshot")? {
        ParsedJson::Array(arr) => arr,
        _ => return Err(String::from("expected array for `asset_variant_deltas`")),
    };
    let mut asset_variant_deltas = Vec::with_capacity(var_arr.len());
    for item in var_arr {
        let m = json_expect_obj(item, "asset_variant_delta")?;
        json_check_keys(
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
            variant_id: json_str(m, "variant_id", "asset_variant_delta")?,
            locale: json_str(m, "locale", "asset_variant_delta")?,
            variant_kind: NarrativeMediaDeltaAssetVariantKind::parse(&json_str(
                m,
                "variant_kind",
                "asset_variant_delta",
            )?)?,
            op_kind: NarrativeMediaDeltaOpKind::parse(&json_str(
                m,
                "op_kind",
                "asset_variant_delta",
            )?)?,
            layer_tier: NarrativeMediaDeltaLayerTier::parse(&json_str(
                m,
                "layer_tier",
                "asset_variant_delta",
            )?)?,
            previous_asset_path: json_opt_str(m, "previous_asset_path", "asset_variant_delta")?,
            next_asset_path: json_opt_str(m, "next_asset_path", "asset_variant_delta")?,
            previous_asset_blake3_hex: json_opt_str(
                m,
                "previous_asset_blake3_hex",
                "asset_variant_delta",
            )?,
            next_asset_blake3_hex: json_opt_str(m, "next_asset_blake3_hex", "asset_variant_delta")?,
            previous_byte_len: json_u64(m, "previous_byte_len", "asset_variant_delta")?,
            next_byte_len: json_u64(m, "next_byte_len", "asset_variant_delta")?,
        });
    }

    let cov_obj = json_expect_obj(
        json_req(map, "locale_coverage", "snapshot")?,
        "locale_coverage",
    )?;
    let mut locale_coverage = BTreeMap::new();
    for (k, v) in cov_obj {
        let m = json_expect_obj(v, "locale_coverage_entry")?;
        json_check_keys(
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
                locale: json_str(m, "locale", "locale_coverage_entry")?,
                total_lines: json_u32(m, "total_lines", "locale_coverage_entry")?,
                voiceover_covered_lines: json_u32(
                    m,
                    "voiceover_covered_lines",
                    "locale_coverage_entry",
                )?,
                subtitle_covered_lines: json_u32(
                    m,
                    "subtitle_covered_lines",
                    "locale_coverage_entry",
                )?,
                variant_covered_entries: json_u32(
                    m,
                    "variant_covered_entries",
                    "locale_coverage_entry",
                )?,
                voiceover_coverage_bps: json_u32(
                    m,
                    "voiceover_coverage_bps",
                    "locale_coverage_entry",
                )?,
                subtitle_coverage_bps: json_u32(
                    m,
                    "subtitle_coverage_bps",
                    "locale_coverage_entry",
                )?,
                net_added_bytes: json_u64(m, "net_added_bytes", "locale_coverage_entry")?,
                net_removed_bytes: json_u64(m, "net_removed_bytes", "locale_coverage_entry")?,
                content_blake3_hex: json_str(m, "content_blake3_hex", "locale_coverage_entry")?,
            },
        );
    }

    let audit_obj = json_expect_obj(
        json_req(map, "preflight_audit", "snapshot")?,
        "preflight_audit",
    )?;
    json_check_keys(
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
    let blocking_arr = match json_req(audit_obj, "blocking_issues", "preflight_audit")? {
        ParsedJson::Array(arr) => arr,
        _ => return Err(String::from("expected array for `blocking_issues`")),
    };
    let mut blocking_issues = Vec::with_capacity(blocking_arr.len());
    for item in blocking_arr {
        let m = json_expect_obj(item, "blocking_issue")?;
        json_check_keys(
            m,
            &["code", "locale", "target_id", "detail"],
            "blocking_issue",
        )?;
        blocking_issues.push(NarrativeMediaDeltaAuditFinding {
            code: json_str(m, "code", "blocking_issue")?,
            locale: json_opt_str(m, "locale", "blocking_issue")?,
            target_id: json_str(m, "target_id", "blocking_issue")?,
            detail: json_str(m, "detail", "blocking_issue")?,
        });
    }
    let warnings_arr = match json_req(audit_obj, "warnings", "preflight_audit")? {
        ParsedJson::Array(arr) => arr,
        _ => return Err(String::from("expected array for `warnings`")),
    };
    let mut warnings = Vec::with_capacity(warnings_arr.len());
    for w in warnings_arr {
        match w {
            ParsedJson::String(s) => warnings.push(s.clone()),
            _ => return Err(String::from("expected string in `warnings`")),
        }
    }
    let preflight_audit = NarrativeMediaDeltaPreflightAudit {
        auditor: json_str(audit_obj, "auditor", "preflight_audit")?,
        audit_logical_tick: json_u64(audit_obj, "audit_logical_tick", "preflight_audit")?,
        audit_status: NarrativeMediaDeltaAuditStatus::parse(&json_str(
            audit_obj,
            "audit_status",
            "preflight_audit",
        )?)?,
        voiceover_delta_count: json_u32(audit_obj, "voiceover_delta_count", "preflight_audit")?,
        subtitle_delta_count: json_u32(audit_obj, "subtitle_delta_count", "preflight_audit")?,
        asset_variant_delta_count: json_u32(
            audit_obj,
            "asset_variant_delta_count",
            "preflight_audit",
        )?,
        affected_locale_count: json_u32(audit_obj, "affected_locale_count", "preflight_audit")?,
        blocking_issue_count: json_u32(audit_obj, "blocking_issue_count", "preflight_audit")?,
        warning_count: json_u32(audit_obj, "warning_count", "preflight_audit")?,
        blocking_issues,
        warnings,
    };

    let tags_arr = match json_req(map, "tags", "snapshot")? {
        ParsedJson::Array(arr) => arr,
        _ => return Err(String::from("expected array for `tags`")),
    };
    let mut tags = BTreeSet::new();
    for t in tags_arr {
        match t {
            ParsedJson::String(s) => {
                tags.insert(s.clone());
            }
            _ => return Err(String::from("expected string in `tags`")),
        }
    }

    let meta_obj = json_expect_obj(json_req(map, "metadata", "snapshot")?, "metadata")?;
    let mut metadata = BTreeMap::new();
    for (k, v) in meta_obj {
        match v {
            ParsedJson::String(s) => {
                metadata.insert(k.clone(), s.clone());
            }
            _ => return Err(format!("expected string for `metadata.{k}`")),
        }
    }

    Ok(NarrativeMediaDeltaPatchSnapshot {
        schema_version: json_u32(map, "schema_version", "snapshot")?,
        snapshot_seq: json_u64(map, "snapshot_seq", "snapshot")?,
        logical_patch_version: json_u64(map, "logical_patch_version", "snapshot")?,
        patch_id: json_str(map, "patch_id", "snapshot")?,
        base_default_locale: json_str(map, "base_default_locale", "snapshot")?,
        target_default_locale: json_str(map, "target_default_locale", "snapshot")?,
        base_manifest_blake3_hex: json_str(map, "base_manifest_blake3_hex", "snapshot")?,
        target_manifest_blake3_hex: json_str(map, "target_manifest_blake3_hex", "snapshot")?,
        voiceover_deltas,
        subtitle_deltas,
        asset_variant_deltas,
        locale_coverage,
        preflight_audit,
        tags,
        metadata,
        payload_blake3_hex: json_str(map, "payload_blake3_hex", "snapshot")?,
        content_blake3_hex: json_str(map, "content_blake3_hex", "snapshot")?,
    })
}

// ============================================================================
// Hand-Written Deterministic RON Parser & Formatter (Zero External Dependencies)
// ============================================================================

fn ron_string(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('"');
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\0' => out.push_str("\\0"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{{{:x}}}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn ron_opt_string(opt: Option<&str>) -> String {
    match opt {
        Some(s) => format!("Some({})", ron_string(s)),
        None => String::from("None"),
    }
}

fn write_ron_str_list(out: &mut String, indent: &str, name: &str, items: &[String]) {
    if items.is_empty() {
        let _ = writeln!(out, "{indent}{name}: [],");
    } else {
        let _ = writeln!(out, "{indent}{name}: [");
        for item in items {
            let _ = writeln!(out, "{indent}    {},", ron_string(item));
        }
        let _ = writeln!(out, "{indent}],");
    }
}

fn write_ron_str_set(out: &mut String, indent: &str, name: &str, items: &BTreeSet<String>) {
    if items.is_empty() {
        let _ = writeln!(out, "{indent}{name}: [],");
    } else {
        let _ = writeln!(out, "{indent}{name}: [");
        for item in items {
            let _ = writeln!(out, "{indent}    {},", ron_string(item));
        }
        let _ = writeln!(out, "{indent}],");
    }
}

#[derive(Debug, Clone)]
enum RonValue {
    String(String),
    Uint(u64),
    Ident(String),
    Some(Box<RonValue>),
    None,
    List(Vec<RonValue>),
    Struct(BTreeMap<String, RonValue>),
    Map(BTreeMap<String, RonValue>),
}

struct RonParser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> RonParser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
        }
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws_and_comments(&mut self) -> Result<(), String> {
        loop {
            while let Some(b) = self.peek() {
                if b.is_ascii_whitespace() {
                    self.pos += 1;
                } else {
                    break;
                }
            }
            if self.src[self.pos..].starts_with("//") {
                while let Some(b) = self.peek() {
                    self.pos += 1;
                    if b == b'\n' {
                        break;
                    }
                }
                continue;
            }
            if self.src[self.pos..].starts_with("/*") {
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
                continue;
            }
            break;
        }
        Ok(())
    }

    fn parse_value(&mut self, depth: usize) -> Result<RonValue, String> {
        if depth > MAX_NARRATIVE_MEDIA_DELTA_PATCH_RON_DEPTH {
            return Err(format!(
                "RON nesting depth exceeds maximum {MAX_NARRATIVE_MEDIA_DELTA_PATCH_RON_DEPTH}"
            ));
        }
        self.skip_ws_and_comments()?;
        let Some(b) = self.peek() else {
            return Err(String::from("unexpected EOF in RON value"));
        };
        match b {
            b'"' => self.parse_string().map(RonValue::String),
            b'[' => self.parse_list(depth + 1),
            b'{' => self.parse_map(depth + 1),
            b'(' => self.parse_struct(depth + 1),
            b'0'..=b'9' => self.parse_uint().map(RonValue::Uint),
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => {
                let ident = self.parse_ident()?;
                self.skip_ws_and_comments()?;
                if ident == "None" {
                    return Ok(RonValue::None);
                }
                if ident == "Some" && self.peek() == Some(b'(') {
                    self.pos += 1;
                    let inner = self.parse_value(depth + 1)?;
                    self.skip_ws_and_comments()?;
                    if self.peek() == Some(b',') {
                        self.pos += 1;
                        self.skip_ws_and_comments()?;
                    }
                    if self.peek() != Some(b')') {
                        return Err(format!("expected `)` after Some(...) at byte {}", self.pos));
                    }
                    self.pos += 1;
                    return Ok(RonValue::Some(Box::new(inner)));
                }
                if self.peek() == Some(b'(') {
                    return self.parse_struct(depth + 1);
                }
                Ok(RonValue::Ident(ident))
            }
            other => Err(format!(
                "unexpected byte `{}` in RON at position {}",
                other as char, self.pos
            )),
        }
    }

    fn parse_ident(&mut self) -> Result<String, String> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_alphanumeric() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(format!("expected RON identifier at byte {}", self.pos));
        }
        Ok(self.src[start..self.pos].to_owned())
    }

    fn parse_uint(&mut self) -> Result<u64, String> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        let clean: String = self.src[start..self.pos]
            .chars()
            .filter(|&c| c != '_')
            .collect();
        clean.parse::<u64>().map_err(|_| {
            format!(
                "invalid RON integer `{}` at byte {start}",
                &self.src[start..self.pos]
            )
        })
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err(format!("expected `\"` at byte {}", self.pos));
        }
        self.pos += 1;
        let mut out = String::new();
        while !self.is_eof() {
            let ch = self.src[self.pos..].chars().next().unwrap();
            self.pos += ch.len_utf8();
            match ch {
                '"' => return Ok(out),
                '\\' => {
                    let Some(esc) = self.src[self.pos..].chars().next() else {
                        return Err(String::from("unterminated RON string escape"));
                    };
                    self.pos += esc.len_utf8();
                    match esc {
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        '0' => out.push('\0'),
                        'u' => {
                            if self.peek() != Some(b'{') {
                                return Err(format!(
                                    "expected `{{` after \\u at byte {}",
                                    self.pos
                                ));
                            }
                            self.pos += 1;
                            let hex_start = self.pos;
                            while let Some(b) = self.peek() {
                                if b == b'}' {
                                    break;
                                }
                                self.pos += 1;
                            }
                            if self.peek() != Some(b'}') {
                                return Err(String::from("unterminated \\u{...} escape"));
                            }
                            let hex = &self.src[hex_start..self.pos];
                            self.pos += 1;
                            let code = u32::from_str_radix(hex, 16)
                                .map_err(|_| format!("invalid unicode escape `{hex}`"))?;
                            let decoded = char::from_u32(code)
                                .ok_or_else(|| format!("invalid unicode scalar 0x{hex}"))?;
                            out.push(decoded);
                        }
                        other => return Err(format!("unsupported RON string escape `\\{other}`")),
                    }
                }
                c => out.push(c),
            }
        }
        Err(String::from("unterminated RON string literal"))
    }

    fn parse_list(&mut self, depth: usize) -> Result<RonValue, String> {
        self.pos += 1; // '['
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b']') {
                self.pos += 1;
                return Ok(RonValue::List(items));
            }
            items.push(self.parse_value(depth)?);
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(RonValue::List(items));
                }
                _ => {
                    return Err(format!(
                        "expected `,` or `]` in RON list at byte {}",
                        self.pos
                    ));
                }
            }
        }
    }

    fn parse_map(&mut self, depth: usize) -> Result<RonValue, String> {
        self.pos += 1; // '{'
        let mut map = BTreeMap::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b'}') {
                self.pos += 1;
                return Ok(RonValue::Map(map));
            }
            let key = self.parse_string()?;
            self.skip_ws_and_comments()?;
            if self.peek() != Some(b':') {
                return Err(format!("expected `:` in RON map at byte {}", self.pos));
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            if map.insert(key.clone(), val).is_some() {
                return Err(format!("duplicate RON map key `{key}`"));
            }
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(RonValue::Map(map));
                }
                _ => {
                    return Err(format!(
                        "expected `,` or `}}` in RON map at byte {}",
                        self.pos
                    ));
                }
            }
        }
    }

    fn parse_struct(&mut self, depth: usize) -> Result<RonValue, String> {
        self.pos += 1; // '('
        let mut fields = BTreeMap::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b')') {
                self.pos += 1;
                return Ok(RonValue::Struct(fields));
            }
            let key = self.parse_ident()?;
            self.skip_ws_and_comments()?;
            if self.peek() != Some(b':') {
                return Err(format!(
                    "expected `:` after RON field `{key}` at byte {}",
                    self.pos
                ));
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            if fields.insert(key.clone(), val).is_some() {
                return Err(format!("duplicate RON struct field `{key}`"));
            }
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b')') => {
                    self.pos += 1;
                    return Ok(RonValue::Struct(fields));
                }
                _ => {
                    return Err(format!(
                        "expected `,` or `)` in RON struct at byte {}",
                        self.pos
                    ));
                }
            }
        }
    }
}

fn ron_expect_struct<'a>(
    v: &'a RonValue,
    ctx: &str,
) -> Result<&'a BTreeMap<String, RonValue>, String> {
    match v {
        RonValue::Struct(map) => Ok(map),
        _ => Err(format!("expected RON struct for `{ctx}`")),
    }
}

fn ron_check_fields(
    map: &BTreeMap<String, RonValue>,
    allowed: &[&str],
    ctx: &str,
) -> Result<(), String> {
    for key in map.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("unknown RON field `{key}` in `{ctx}`"));
        }
    }
    Ok(())
}

fn ron_req<'a>(
    map: &'a BTreeMap<String, RonValue>,
    key: &str,
    ctx: &str,
) -> Result<&'a RonValue, String> {
    map.get(key)
        .ok_or_else(|| format!("missing RON field `{key}` in `{ctx}`"))
}

fn ron_str(map: &BTreeMap<String, RonValue>, key: &str, ctx: &str) -> Result<String, String> {
    match ron_req(map, key, ctx)? {
        RonValue::String(s) => Ok(s.clone()),
        _ => Err(format!("expected RON string for `{ctx}.{key}`")),
    }
}

fn ron_ident(map: &BTreeMap<String, RonValue>, key: &str, ctx: &str) -> Result<String, String> {
    match ron_req(map, key, ctx)? {
        RonValue::Ident(s) => Ok(s.clone()),
        _ => Err(format!("expected RON enum identifier for `{ctx}.{key}`")),
    }
}

fn ron_opt_str(
    map: &BTreeMap<String, RonValue>,
    key: &str,
    ctx: &str,
) -> Result<Option<String>, String> {
    match ron_req(map, key, ctx)? {
        RonValue::None => Ok(None),
        RonValue::Some(inner) => match inner.as_ref() {
            RonValue::String(s) => Ok(Some(s.clone())),
            _ => Err(format!("expected Some(string) for `{ctx}.{key}`")),
        },
        _ => Err(format!("expected Option<String> for `{ctx}.{key}`")),
    }
}

fn ron_u64(map: &BTreeMap<String, RonValue>, key: &str, ctx: &str) -> Result<u64, String> {
    match ron_req(map, key, ctx)? {
        RonValue::Uint(n) => Ok(*n),
        _ => Err(format!("expected RON u64 for `{ctx}.{key}`")),
    }
}

fn ron_u32(map: &BTreeMap<String, RonValue>, key: &str, ctx: &str) -> Result<u32, String> {
    let val = ron_u64(map, key, ctx)?;
    u32::try_from(val).map_err(|_| format!("RON integer out of u32 range for `{ctx}.{key}`"))
}

fn decode_snapshot_from_ron(value: &RonValue) -> Result<NarrativeMediaDeltaPatchSnapshot, String> {
    let map = ron_expect_struct(value, "snapshot")?;
    ron_check_fields(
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

    let vo_list = match ron_req(map, "voiceover_deltas", "snapshot")? {
        RonValue::List(items) => items,
        _ => return Err(String::from("expected RON list for `voiceover_deltas`")),
    };
    let mut voiceover_deltas = Vec::with_capacity(vo_list.len());
    for item in vo_list {
        let m = ron_expect_struct(item, "voiceover_delta")?;
        ron_check_fields(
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
            line_id: ron_str(m, "line_id", "voiceover_delta")?,
            locale: ron_str(m, "locale", "voiceover_delta")?,
            op_kind: NarrativeMediaDeltaOpKind::parse(&ron_ident(
                m,
                "op_kind",
                "voiceover_delta",
            )?)?,
            layer_tier: NarrativeMediaDeltaLayerTier::parse(&ron_ident(
                m,
                "layer_tier",
                "voiceover_delta",
            )?)?,
            previous_audio_path: ron_opt_str(m, "previous_audio_path", "voiceover_delta")?,
            next_audio_path: ron_opt_str(m, "next_audio_path", "voiceover_delta")?,
            previous_audio_blake3_hex: ron_opt_str(
                m,
                "previous_audio_blake3_hex",
                "voiceover_delta",
            )?,
            next_audio_blake3_hex: ron_opt_str(m, "next_audio_blake3_hex", "voiceover_delta")?,
            previous_byte_len: ron_u64(m, "previous_byte_len", "voiceover_delta")?,
            next_byte_len: ron_u64(m, "next_byte_len", "voiceover_delta")?,
            previous_duration_ms: ron_u64(m, "previous_duration_ms", "voiceover_delta")?,
            next_duration_ms: ron_u64(m, "next_duration_ms", "voiceover_delta")?,
            previous_lip_sync_cues: ron_u32(m, "previous_lip_sync_cues", "voiceover_delta")?,
            next_lip_sync_cues: ron_u32(m, "next_lip_sync_cues", "voiceover_delta")?,
        });
    }

    let sub_list = match ron_req(map, "subtitle_deltas", "snapshot")? {
        RonValue::List(items) => items,
        _ => return Err(String::from("expected RON list for `subtitle_deltas`")),
    };
    let mut subtitle_deltas = Vec::with_capacity(sub_list.len());
    for item in sub_list {
        let m = ron_expect_struct(item, "subtitle_delta")?;
        ron_check_fields(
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
            line_id: ron_str(m, "line_id", "subtitle_delta")?,
            locale: ron_str(m, "locale", "subtitle_delta")?,
            op_kind: NarrativeMediaDeltaOpKind::parse(&ron_ident(m, "op_kind", "subtitle_delta")?)?,
            previous_subtitle_key: ron_opt_str(m, "previous_subtitle_key", "subtitle_delta")?,
            next_subtitle_key: ron_opt_str(m, "next_subtitle_key", "subtitle_delta")?,
            previous_text_blake3_hex: ron_opt_str(m, "previous_text_blake3_hex", "subtitle_delta")?,
            next_text_blake3_hex: ron_opt_str(m, "next_text_blake3_hex", "subtitle_delta")?,
            previous_cue_count: ron_u32(m, "previous_cue_count", "subtitle_delta")?,
            next_cue_count: ron_u32(m, "next_cue_count", "subtitle_delta")?,
            previous_duration_ms: ron_u64(m, "previous_duration_ms", "subtitle_delta")?,
            next_duration_ms: ron_u64(m, "next_duration_ms", "subtitle_delta")?,
        });
    }

    let var_list = match ron_req(map, "asset_variant_deltas", "snapshot")? {
        RonValue::List(items) => items,
        _ => return Err(String::from("expected RON list for `asset_variant_deltas`")),
    };
    let mut asset_variant_deltas = Vec::with_capacity(var_list.len());
    for item in var_list {
        let m = ron_expect_struct(item, "asset_variant_delta")?;
        ron_check_fields(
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
            variant_id: ron_str(m, "variant_id", "asset_variant_delta")?,
            locale: ron_str(m, "locale", "asset_variant_delta")?,
            variant_kind: NarrativeMediaDeltaAssetVariantKind::parse(&ron_ident(
                m,
                "variant_kind",
                "asset_variant_delta",
            )?)?,
            op_kind: NarrativeMediaDeltaOpKind::parse(&ron_ident(
                m,
                "op_kind",
                "asset_variant_delta",
            )?)?,
            layer_tier: NarrativeMediaDeltaLayerTier::parse(&ron_ident(
                m,
                "layer_tier",
                "asset_variant_delta",
            )?)?,
            previous_asset_path: ron_opt_str(m, "previous_asset_path", "asset_variant_delta")?,
            next_asset_path: ron_opt_str(m, "next_asset_path", "asset_variant_delta")?,
            previous_asset_blake3_hex: ron_opt_str(
                m,
                "previous_asset_blake3_hex",
                "asset_variant_delta",
            )?,
            next_asset_blake3_hex: ron_opt_str(m, "next_asset_blake3_hex", "asset_variant_delta")?,
            previous_byte_len: ron_u64(m, "previous_byte_len", "asset_variant_delta")?,
            next_byte_len: ron_u64(m, "next_byte_len", "asset_variant_delta")?,
        });
    }

    let cov_map = match ron_req(map, "locale_coverage", "snapshot")? {
        RonValue::Map(m) => m,
        _ => return Err(String::from("expected RON map for `locale_coverage`")),
    };
    let mut locale_coverage = BTreeMap::new();
    for (k, v) in cov_map {
        let m = ron_expect_struct(v, "locale_coverage_entry")?;
        ron_check_fields(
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
                locale: ron_str(m, "locale", "locale_coverage_entry")?,
                total_lines: ron_u32(m, "total_lines", "locale_coverage_entry")?,
                voiceover_covered_lines: ron_u32(
                    m,
                    "voiceover_covered_lines",
                    "locale_coverage_entry",
                )?,
                subtitle_covered_lines: ron_u32(
                    m,
                    "subtitle_covered_lines",
                    "locale_coverage_entry",
                )?,
                variant_covered_entries: ron_u32(
                    m,
                    "variant_covered_entries",
                    "locale_coverage_entry",
                )?,
                voiceover_coverage_bps: ron_u32(
                    m,
                    "voiceover_coverage_bps",
                    "locale_coverage_entry",
                )?,
                subtitle_coverage_bps: ron_u32(
                    m,
                    "subtitle_coverage_bps",
                    "locale_coverage_entry",
                )?,
                net_added_bytes: ron_u64(m, "net_added_bytes", "locale_coverage_entry")?,
                net_removed_bytes: ron_u64(m, "net_removed_bytes", "locale_coverage_entry")?,
                content_blake3_hex: ron_str(m, "content_blake3_hex", "locale_coverage_entry")?,
            },
        );
    }

    let audit_map = ron_expect_struct(
        ron_req(map, "preflight_audit", "snapshot")?,
        "preflight_audit",
    )?;
    ron_check_fields(
        audit_map,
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
    let blocking_list = match ron_req(audit_map, "blocking_issues", "preflight_audit")? {
        RonValue::List(items) => items,
        _ => return Err(String::from("expected RON list for `blocking_issues`")),
    };
    let mut blocking_issues = Vec::with_capacity(blocking_list.len());
    for item in blocking_list {
        let m = ron_expect_struct(item, "blocking_issue")?;
        ron_check_fields(
            m,
            &["code", "locale", "target_id", "detail"],
            "blocking_issue",
        )?;
        blocking_issues.push(NarrativeMediaDeltaAuditFinding {
            code: ron_str(m, "code", "blocking_issue")?,
            locale: ron_opt_str(m, "locale", "blocking_issue")?,
            target_id: ron_str(m, "target_id", "blocking_issue")?,
            detail: ron_str(m, "detail", "blocking_issue")?,
        });
    }
    let warnings_list = match ron_req(audit_map, "warnings", "preflight_audit")? {
        RonValue::List(items) => items,
        _ => return Err(String::from("expected RON list for `warnings`")),
    };
    let mut warnings = Vec::with_capacity(warnings_list.len());
    for w in warnings_list {
        match w {
            RonValue::String(s) => warnings.push(s.clone()),
            _ => return Err(String::from("expected RON string in `warnings`")),
        }
    }
    let preflight_audit = NarrativeMediaDeltaPreflightAudit {
        auditor: ron_str(audit_map, "auditor", "preflight_audit")?,
        audit_logical_tick: ron_u64(audit_map, "audit_logical_tick", "preflight_audit")?,
        audit_status: NarrativeMediaDeltaAuditStatus::parse(&ron_ident(
            audit_map,
            "audit_status",
            "preflight_audit",
        )?)?,
        voiceover_delta_count: ron_u32(audit_map, "voiceover_delta_count", "preflight_audit")?,
        subtitle_delta_count: ron_u32(audit_map, "subtitle_delta_count", "preflight_audit")?,
        asset_variant_delta_count: ron_u32(
            audit_map,
            "asset_variant_delta_count",
            "preflight_audit",
        )?,
        affected_locale_count: ron_u32(audit_map, "affected_locale_count", "preflight_audit")?,
        blocking_issue_count: ron_u32(audit_map, "blocking_issue_count", "preflight_audit")?,
        warning_count: ron_u32(audit_map, "warning_count", "preflight_audit")?,
        blocking_issues,
        warnings,
    };

    let tags_list = match ron_req(map, "tags", "snapshot")? {
        RonValue::List(items) => items,
        _ => return Err(String::from("expected RON list for `tags`")),
    };
    let mut tags = BTreeSet::new();
    for t in tags_list {
        match t {
            RonValue::String(s) => {
                tags.insert(s.clone());
            }
            _ => return Err(String::from("expected RON string in `tags`")),
        }
    }

    let meta_map = match ron_req(map, "metadata", "snapshot")? {
        RonValue::Map(m) => m,
        _ => return Err(String::from("expected RON map for `metadata`")),
    };
    let mut metadata = BTreeMap::new();
    for (k, v) in meta_map {
        match v {
            RonValue::String(s) => {
                metadata.insert(k.clone(), s.clone());
            }
            _ => return Err(format!("expected RON string for `metadata.{k}`")),
        }
    }

    Ok(NarrativeMediaDeltaPatchSnapshot {
        schema_version: ron_u32(map, "schema_version", "snapshot")?,
        snapshot_seq: ron_u64(map, "snapshot_seq", "snapshot")?,
        logical_patch_version: ron_u64(map, "logical_patch_version", "snapshot")?,
        patch_id: ron_str(map, "patch_id", "snapshot")?,
        base_default_locale: ron_str(map, "base_default_locale", "snapshot")?,
        target_default_locale: ron_str(map, "target_default_locale", "snapshot")?,
        base_manifest_blake3_hex: ron_str(map, "base_manifest_blake3_hex", "snapshot")?,
        target_manifest_blake3_hex: ron_str(map, "target_manifest_blake3_hex", "snapshot")?,
        voiceover_deltas,
        subtitle_deltas,
        asset_variant_deltas,
        locale_coverage,
        preflight_audit,
        tags,
        metadata,
        payload_blake3_hex: ron_str(map, "payload_blake3_hex", "snapshot")?,
        content_blake3_hex: ron_str(map, "content_blake3_hex", "snapshot")?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_of(label: &str) -> String {
        let mut h = Blake3Hasher::new();
        h.write_bytes(label.as_bytes());
        hash_to_hex(&h.finalize())
    }

    fn build_sample_snapshot(
        seq: u64,
        audit_status: NarrativeMediaDeltaAuditStatus,
        vo_covered: u32,
    ) -> NarrativeMediaDeltaPatchSnapshot {
        let voiceover_deltas = vec![NarrativeMediaVoiceoverTrackDelta {
            line_id: String::from("ch1.intro.001"),
            locale: String::from("zh-Hans"),
            op_kind: NarrativeMediaDeltaOpKind::Add,
            layer_tier: NarrativeMediaDeltaLayerTier::Patch,
            previous_audio_path: None,
            next_audio_path: Some(String::from("narrative/vo/zh-Hans/ch1_001.ogg")),
            previous_audio_blake3_hex: None,
            next_audio_blake3_hex: Some(hex_of("vo_1")),
            previous_byte_len: 0,
            next_byte_len: 48_000,
            previous_duration_ms: 0,
            next_duration_ms: 3_200,
            previous_lip_sync_cues: 0,
            next_lip_sync_cues: 14,
        }];
        let subtitle_deltas = vec![NarrativeMediaSubtitleTrackDelta {
            line_id: String::from("ch1.intro.001"),
            locale: String::from("zh-Hans"),
            op_kind: NarrativeMediaDeltaOpKind::Add,
            previous_subtitle_key: None,
            next_subtitle_key: Some(String::from("sub.ch1.intro.001")),
            previous_text_blake3_hex: None,
            next_text_blake3_hex: Some(hex_of("sub_1")),
            previous_cue_count: 0,
            next_cue_count: 2,
            previous_duration_ms: 0,
            next_duration_ms: 3_200,
        }];
        let asset_variant_deltas = vec![NarrativeMediaAssetVariantDelta {
            variant_id: String::from("portrait.hero.calm"),
            locale: String::from("zh-Hans"),
            variant_kind: NarrativeMediaDeltaAssetVariantKind::Portrait,
            op_kind: NarrativeMediaDeltaOpKind::Add,
            layer_tier: NarrativeMediaDeltaLayerTier::Patch,
            previous_asset_path: None,
            next_asset_path: Some(String::from("narrative/portraits/zh-Hans/hero_calm.png")),
            previous_asset_blake3_hex: None,
            next_asset_blake3_hex: Some(hex_of("var_1")),
            previous_byte_len: 0,
            next_byte_len: 128_000,
        }];
        let mut locale_coverage = BTreeMap::new();
        locale_coverage.insert(
            String::from("zh-Hans"),
            NarrativeMediaLocaleCoverageDelta::new(
                "zh-Hans",
                10,
                vo_covered,
                10,
                1,
                176_000,
                0,
                hex_of("cov_zh"),
            )
            .expect("valid coverage"),
        );
        let (blocking_issues, warnings) = match audit_status {
            NarrativeMediaDeltaAuditStatus::Passed => (Vec::new(), Vec::new()),
            NarrativeMediaDeltaAuditStatus::Warning => {
                (Vec::new(), vec![String::from("minor volume drift")])
            }
            NarrativeMediaDeltaAuditStatus::Pending => (Vec::new(), Vec::new()),
            NarrativeMediaDeltaAuditStatus::Failed => (
                vec![NarrativeMediaDeltaAuditFinding {
                    code: String::from("E_MISSING_VO"),
                    locale: Some(String::from("zh-Hans")),
                    target_id: String::from("ch1.intro.001"),
                    detail: String::from("voiceover track missing lip sync"),
                }],
                Vec::new(),
            ),
        };
        let audit = NarrativeMediaDeltaPreflightAudit::from_deltas(
            "narrative_qa",
            seq * 100,
            &voiceover_deltas,
            &subtitle_deltas,
            &asset_variant_deltas,
            &locale_coverage,
            blocking_issues,
            warnings,
            audit_status,
        )
        .expect("valid audit");

        NarrativeMediaDeltaPatchSnapshot::with_metadata(
            seq,
            seq,
            format!("patch-v{seq}"),
            "en-US",
            "en-US",
            hex_of("base_manifest"),
            hex_of(&format!("target_manifest_{seq}")),
            voiceover_deltas,
            subtitle_deltas,
            asset_variant_deltas,
            locale_coverage,
            audit,
            BTreeSet::from([String::from("release")]),
            BTreeMap::from([(String::from("build"), format!("b{seq}"))]),
        )
        .expect("valid snapshot")
    }

    #[test]
    fn ron_and_json_roundtrip_preserve_dual_blake3_digests() {
        let snap = build_sample_snapshot(1, NarrativeMediaDeltaAuditStatus::Passed, 10);
        let ron_text = snap.to_canonical_ron();
        let parsed_ron =
            parse_narrative_media_delta_patch_snapshot_str(&ron_text).expect("parse ron");
        assert_eq!(parsed_ron, snap);

        let json_text = snap.to_canonical_json();
        let parsed_json =
            parse_narrative_media_delta_patch_snapshot_str(&json_text).expect("parse json");
        assert_eq!(parsed_json, snap);
    }

    #[test]
    fn tamper_detection_rejects_modified_payload_and_envelope() {
        let snap = build_sample_snapshot(1, NarrativeMediaDeltaAuditStatus::Passed, 10);
        let tampered_ron = snap.to_canonical_ron().replace("patch-v1", "patch-v9");
        let err = parse_narrative_media_delta_patch_snapshot_str(&tampered_ron)
            .expect_err("tampered envelope must fail");
        assert!(err.contains("envelope BLAKE3 integrity mismatch"));

        let tampered_payload = snap.to_canonical_ron().replace("48000", "48001");
        let err2 = parse_narrative_media_delta_patch_snapshot_str(&tampered_payload)
            .expect_err("tampered payload must fail");
        assert!(err2.contains("payload BLAKE3 integrity mismatch"));
    }

    #[test]
    fn history_filename_parse_and_diff_regression_detection() {
        let name = narrative_media_delta_patch_history_file_name(42);
        assert_eq!(name, "patch_00000000000000000042.nmdp.ron");
        assert_eq!(
            parse_narrative_media_delta_patch_history_sequence(&name),
            Some(42)
        );
        assert_eq!(
            parse_narrative_media_delta_patch_history_sequence(
                "patch_00000000000000000000.nmdp.ron"
            ),
            None
        );

        let s1 = build_sample_snapshot(1, NarrativeMediaDeltaAuditStatus::Passed, 10);
        let s2 = build_sample_snapshot(2, NarrativeMediaDeltaAuditStatus::Warning, 8);
        let diff = compute_narrative_media_delta_patch_diff(&s1, &s2).expect("diff");
        assert!(!diff.is_empty());
        assert!(diff.has_audit_regression());
        assert!(diff.has_coverage_regression());
        assert_eq!(diff.diff_blake3_hex.len(), 64);
    }
}

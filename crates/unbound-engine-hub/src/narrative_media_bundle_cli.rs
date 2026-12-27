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
    EXIT_NARRATIVE_MEDIA_BUNDLE_CORRUPTED, EXIT_NARRATIVE_MEDIA_BUNDLE_FAILED,
    EXIT_NARRATIVE_MEDIA_BUNDLE_NOT_FOUND, EXIT_OK, HubError,
};

pub const NARRATIVE_MEDIA_BUNDLE_CLI_JSON_SCHEMA_VERSION: u64 = 1;
pub const NARRATIVE_MEDIA_BUNDLE_SNAPSHOT_SCHEMA_VERSION: u32 = 1;
pub const NARRATIVE_MEDIA_BUNDLE_STORE_DIR_NAME: &str = "narrative_media_bundle_snapshots";
pub const NARRATIVE_MEDIA_BUNDLE_ACTIVE_FILE_NAME: &str = "active_narrative_media_bundle.ron";
pub const NARRATIVE_MEDIA_BUNDLE_HISTORY_DIR_NAME: &str = "history";
pub const NARRATIVE_MEDIA_BUNDLE_QUARANTINE_DIR_NAME: &str = "quarantine";
pub const NARRATIVE_MEDIA_BUNDLE_FILE_EXTENSION: &str = ".narrative_media.ron";
pub const NARRATIVE_MEDIA_BUNDLE_BACKUP_SUFFIX: &str = ".bak";
pub const NARRATIVE_MEDIA_BUNDLE_TEMP_SUFFIX: &str = ".tmp";
pub const NARRATIVE_MEDIA_BUNDLE_QUARANTINE_SUFFIX: &str = ".quarantine";

pub const NARRATIVE_MEDIA_BUNDLE_CATALOG_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:narrative-media-bundle-catalog:v1\0";
pub const NARRATIVE_MEDIA_BUNDLE_SNAPSHOT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:narrative-media-bundle-snapshot:v1\0";
pub const NARRATIVE_MEDIA_BUNDLE_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:narrative-media-bundle-diff:v1\0";
pub const NARRATIVE_MEDIA_BUNDLE_CLI_REPORT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-hub:narrative-media-bundle-cli:v1\0";

pub const NARRATIVE_MEDIA_BUNDLE_MAX_ENTRIES: usize = 8192;
pub const NARRATIVE_MEDIA_BUNDLE_MAX_LOCALES: usize = 128;
pub const NARRATIVE_MEDIA_BUNDLE_DEFAULT_MAX_HISTORY: usize = 16;
pub const NARRATIVE_MEDIA_BUNDLE_MAX_HISTORY_LIMIT: usize = 256;
pub const NARRATIVE_MEDIA_BUNDLE_DEFAULT_MAX_QUARANTINE: usize = 32;
pub const NARRATIVE_MEDIA_BUNDLE_MAX_QUARANTINE_LIMIT: usize = 256;
pub const NARRATIVE_MEDIA_BUNDLE_MAX_PAYLOAD_BYTES: usize = 8 * 1024 * 1024;
pub const NARRATIVE_MEDIA_BUNDLE_MAX_ID_LEN: usize = 256;
pub const NARRATIVE_MEDIA_BUNDLE_MAX_MOUNT_ID_LEN: usize = 128;
pub const NARRATIVE_MEDIA_BUNDLE_BPS_SCALE: u32 = 10_000;
pub const MAX_NARRATIVE_MEDIA_BUNDLE_RON_DEPTH: usize = 64;

const DIGEST_HEX_LEN: usize = 64;
const MAX_VIRTUAL_PATH_LEN: usize = 512;
const MAX_BUNDLE_VERSION_LEN: usize = 64;
const MAX_TAG_COUNT: usize = 64;
const MAX_TAG_LEN: usize = 64;
const MAX_METADATA_COUNT: usize = 64;
const MAX_METADATA_KEY_LEN: usize = 64;
const MAX_METADATA_VALUE_LEN: usize = 512;

const RESERVED_VIRTUAL_PATH_PREFIXES: [&str; 5] = [
    "engine/",
    "system/",
    "internal/",
    ".git/",
    "__unbound_internal__/",
];

static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NarrativeMediaBundleOutputFormat {
    #[default]
    Text,
    Json,
    Ron,
}

impl NarrativeMediaBundleOutputFormat {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Json => "json",
            Self::Ron => "ron",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "text" => Ok(Self::Text),
            "json" => Ok(Self::Json),
            "ron" => Ok(Self::Ron),
            other => Err(format!(
                "invalid output format `{other}` (expected `text`, `json`, or `ron`)"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum NarrativeMediaBundleAuditStatus {
    #[default]
    Passed,
    Warning,
    Failed,
    Pending,
}

impl NarrativeMediaBundleAuditStatus {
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
    pub const fn digest_tag(self) -> u8 {
        match self {
            Self::Passed => 1,
            Self::Warning => 2,
            Self::Failed => 3,
            Self::Pending => 4,
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "Passed" => Ok(Self::Passed),
            "Warning" => Ok(Self::Warning),
            "Failed" => Ok(Self::Failed),
            "Pending" => Ok(Self::Pending),
            other => Err(format!("unknown NarrativeMediaAuditStatus `{other}`")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NarrativeMediaBundleLayerTier {
    Base,
    Patch,
    Mod,
}

impl NarrativeMediaBundleLayerTier {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Base => "Base",
            Self::Patch => "Patch",
            Self::Mod => "Mod",
        }
    }

    #[must_use]
    pub const fn digest_tag(self) -> u8 {
        match self {
            Self::Base => 1,
            Self::Patch => 2,
            Self::Mod => 3,
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "Base" => Ok(Self::Base),
            "Patch" => Ok(Self::Patch),
            "Mod" => Ok(Self::Mod),
            other => Err(format!("unknown NarrativeMediaLayerTier `{other}`")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct NarrativeMediaBundleOrigin {
    pub tier: NarrativeMediaBundleLayerTier,
    pub mount_id: String,
    pub priority: i32,
}

impl NarrativeMediaBundleOrigin {
    pub fn new(
        tier: NarrativeMediaBundleLayerTier,
        mount_id: impl Into<String>,
        priority: i32,
    ) -> Result<Self, String> {
        let origin = Self {
            tier,
            mount_id: mount_id.into(),
            priority,
        };
        origin.validate()?;
        Ok(origin)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.mount_id.is_empty() || self.mount_id.len() > NARRATIVE_MEDIA_BUNDLE_MAX_MOUNT_ID_LEN
        {
            return Err(format!(
                "mount_id length must be in 1..={NARRATIVE_MEDIA_BUNDLE_MAX_MOUNT_ID_LEN}"
            ));
        }
        if !self
            .mount_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':' | b'@'))
        {
            return Err(String::from(
                "mount_id must contain only ASCII alphanumeric or `_`, `-`, `.`, `:`, `@`",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaBundleEntry {
    pub line_key: String,
    pub scene_id: String,
    pub locale_tag: String,
    pub origin: NarrativeMediaBundleOrigin,
    pub voiceover_audio_path: Option<String>,
    pub voiceover_blake3_hex: Option<String>,
    pub voiceover_byte_size: u64,
    pub voiceover_duration_ms: u32,
    pub subtitle_key: Option<String>,
    pub subtitle_cue_count: u32,
    pub lip_sync_cue_count: u32,
    pub audit_status: NarrativeMediaBundleAuditStatus,
    pub has_same_priority_conflict: bool,
}

impl NarrativeMediaBundleEntry {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        line_key: impl Into<String>,
        scene_id: impl Into<String>,
        locale_tag: impl Into<String>,
        origin: NarrativeMediaBundleOrigin,
        voiceover_audio_path: Option<String>,
        voiceover_blake3_hex: Option<String>,
        voiceover_byte_size: u64,
        voiceover_duration_ms: u32,
        subtitle_key: Option<String>,
        subtitle_cue_count: u32,
        lip_sync_cue_count: u32,
        audit_status: NarrativeMediaBundleAuditStatus,
        has_same_priority_conflict: bool,
    ) -> Result<Self, String> {
        let line_key = validate_identifier("line_key", &line_key.into())?;
        let scene_id = validate_identifier("scene_id", &scene_id.into())?;
        let locale_tag = normalize_locale_field("locale_tag", &locale_tag.into())?;
        origin.validate()?;
        let normalized_audio_path = match voiceover_audio_path {
            Some(raw) => Some(validate_virtual_path(&raw)?),
            None => None,
        };
        let normalized_subtitle_key = match subtitle_key {
            Some(raw) => Some(validate_identifier("subtitle_key", &raw)?),
            None => None,
        };
        let entry = Self {
            line_key,
            scene_id,
            locale_tag,
            origin,
            voiceover_audio_path: normalized_audio_path,
            voiceover_blake3_hex,
            voiceover_byte_size,
            voiceover_duration_ms,
            subtitle_key: normalized_subtitle_key,
            subtitle_cue_count,
            lip_sync_cue_count,
            audit_status,
            has_same_priority_conflict,
        };
        entry.validate()?;
        Ok(entry)
    }

    pub fn validate(&self) -> Result<(), String> {
        let normalized_line_key = validate_identifier("line_key", &self.line_key)?;
        if normalized_line_key != self.line_key {
            return Err(format!(
                "line_key `{}` must be trimmed and normalized",
                self.line_key
            ));
        }
        let normalized_scene_id = validate_identifier("scene_id", &self.scene_id)?;
        if normalized_scene_id != self.scene_id {
            return Err(format!(
                "scene_id `{}` must be trimmed and normalized",
                self.scene_id
            ));
        }
        let normalized_locale = normalize_locale_field("locale_tag", &self.locale_tag)?;
        if normalized_locale != self.locale_tag {
            return Err(format!(
                "locale_tag `{}` must be normalized as `{normalized_locale}`",
                self.locale_tag
            ));
        }
        self.origin.validate()?;

        match (&self.voiceover_audio_path, &self.voiceover_blake3_hex) {
            (Some(path), Some(digest)) => {
                let normalized_path = validate_virtual_path(path)?;
                if normalized_path != *path {
                    return Err(format!(
                        "voiceover_audio_path `{path}` must already be canonical"
                    ));
                }
                validate_digest_hex("voiceover_blake3_hex", digest)?;
            }
            (Some(_), None) => {
                return Err(format!(
                    "voiceover_blake3_hex is required when voiceover_audio_path is set for `{}` ({})",
                    self.line_key, self.locale_tag
                ));
            }
            (None, Some(_)) => {
                return Err(format!(
                    "voiceover_blake3_hex must be None when voiceover_audio_path is None for `{}` ({})",
                    self.line_key, self.locale_tag
                ));
            }
            (None, None) => {
                if self.voiceover_byte_size != 0 || self.voiceover_duration_ms != 0 {
                    return Err(format!(
                        "voiceover_byte_size and voiceover_duration_ms must be 0 when voiceover_audio_path is None for `{}` ({})",
                        self.line_key, self.locale_tag
                    ));
                }
            }
        }

        if let Some(sub_key) = &self.subtitle_key {
            let normalized_sub = validate_identifier("subtitle_key", sub_key)?;
            if normalized_sub != *sub_key {
                return Err(format!(
                    "subtitle_key `{sub_key}` must be trimmed and normalized"
                ));
            }
        }
        Ok(())
    }

    #[must_use]
    pub const fn has_voiceover(&self) -> bool {
        self.voiceover_audio_path.is_some()
    }

    #[must_use]
    pub const fn has_subtitle(&self) -> bool {
        self.subtitle_key.is_some() || self.subtitle_cue_count > 0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NarrativeMediaBundleAuditSummary {
    pub status: NarrativeMediaBundleAuditStatus,
    pub info_count: u32,
    pub warning_count: u32,
    pub error_count: u32,
    pub orphan_audio_asset_count: u32,
    pub same_priority_conflict_count: u32,
    pub timecode_error_count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaBundleSnapshot {
    pub schema_version: u32,
    pub snapshot_seq: u64,
    pub bundle_version: String,
    pub default_locale: String,
    pub supported_locales: BTreeSet<String>,
    pub entries: Vec<NarrativeMediaBundleEntry>,
    pub audit_summary: NarrativeMediaBundleAuditSummary,
    pub tags: BTreeSet<String>,
    pub metadata: BTreeMap<String, String>,
    pub catalog_blake3_hex: String,
    pub content_blake3_hex: String,
}

impl NarrativeMediaBundleSnapshot {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        snapshot_seq: u64,
        bundle_version: impl Into<String>,
        default_locale: impl Into<String>,
        supported_locales: impl IntoIterator<Item = String>,
        entries: Vec<NarrativeMediaBundleEntry>,
        audit_summary: NarrativeMediaBundleAuditSummary,
        tags: BTreeSet<String>,
        metadata: BTreeMap<String, String>,
    ) -> Result<Self, String> {
        if snapshot_seq == 0 {
            return Err(String::from("snapshot_seq must be >= 1"));
        }
        let bundle_version = validate_bundle_version(&bundle_version.into())?;
        let default_locale = normalize_locale_field("default_locale", &default_locale.into())?;

        let mut normalized_locales = BTreeSet::new();
        normalized_locales.insert(default_locale.clone());
        for raw_locale in supported_locales {
            let loc = normalize_locale_field("supported_locales", &raw_locale)?;
            normalized_locales.insert(loc);
        }

        if entries.len() > NARRATIVE_MEDIA_BUNDLE_MAX_ENTRIES {
            return Err(format!(
                "entries count {} exceeds limit {NARRATIVE_MEDIA_BUNDLE_MAX_ENTRIES}",
                entries.len()
            ));
        }

        let mut normalized_entries = Vec::with_capacity(entries.len());
        for entry in entries {
            let clean = NarrativeMediaBundleEntry::new(
                entry.line_key,
                entry.scene_id,
                entry.locale_tag,
                entry.origin,
                entry.voiceover_audio_path,
                entry.voiceover_blake3_hex,
                entry.voiceover_byte_size,
                entry.voiceover_duration_ms,
                entry.subtitle_key,
                entry.subtitle_cue_count,
                entry.lip_sync_cue_count,
                entry.audit_status,
                entry.has_same_priority_conflict,
            )?;
            normalized_locales.insert(clean.locale_tag.clone());
            normalized_entries.push(clean);
        }

        if normalized_locales.len() > NARRATIVE_MEDIA_BUNDLE_MAX_LOCALES {
            return Err(format!(
                "supported_locales count {} exceeds limit {NARRATIVE_MEDIA_BUNDLE_MAX_LOCALES}",
                normalized_locales.len()
            ));
        }

        normalized_entries.sort_by(|a, b| {
            a.line_key
                .cmp(&b.line_key)
                .then_with(|| a.locale_tag.cmp(&b.locale_tag))
        });

        for pair in normalized_entries.windows(2) {
            if pair[0].line_key == pair[1].line_key && pair[0].locale_tag == pair[1].locale_tag {
                return Err(format!(
                    "duplicate entry for line_key `{}` and locale `{}`",
                    pair[0].line_key, pair[0].locale_tag
                ));
            }
        }

        validate_tags(&tags)?;
        validate_metadata(&metadata)?;

        let mut snapshot = Self {
            schema_version: NARRATIVE_MEDIA_BUNDLE_SNAPSHOT_SCHEMA_VERSION,
            snapshot_seq,
            bundle_version,
            default_locale,
            supported_locales: normalized_locales,
            entries: normalized_entries,
            audit_summary,
            tags,
            metadata,
            catalog_blake3_hex: String::new(),
            content_blake3_hex: String::new(),
        };
        snapshot.catalog_blake3_hex = snapshot.compute_catalog_blake3_hex();
        snapshot.content_blake3_hex = snapshot.compute_content_blake3_hex();
        snapshot.verify_integrity()?;
        Ok(snapshot)
    }

    pub fn verify_integrity(&self) -> Result<(), String> {
        if self.schema_version != NARRATIVE_MEDIA_BUNDLE_SNAPSHOT_SCHEMA_VERSION {
            return Err(format!(
                "unsupported schema_version {} (expected {NARRATIVE_MEDIA_BUNDLE_SNAPSHOT_SCHEMA_VERSION})",
                self.schema_version
            ));
        }
        if self.snapshot_seq == 0 {
            return Err(String::from("snapshot_seq must be >= 1"));
        }
        let normalized_version = validate_bundle_version(&self.bundle_version)?;
        if normalized_version != self.bundle_version {
            return Err(format!(
                "bundle_version `{}` must be trimmed",
                self.bundle_version
            ));
        }
        let normalized_default = normalize_locale_field("default_locale", &self.default_locale)?;
        if normalized_default != self.default_locale {
            return Err(format!(
                "default_locale `{}` must be normalized as `{normalized_default}`",
                self.default_locale
            ));
        }
        if self.supported_locales.len() > NARRATIVE_MEDIA_BUNDLE_MAX_LOCALES {
            return Err(format!(
                "supported_locales count {} exceeds limit {NARRATIVE_MEDIA_BUNDLE_MAX_LOCALES}",
                self.supported_locales.len()
            ));
        }
        for loc in &self.supported_locales {
            let norm = normalize_locale_field("supported_locales", loc)?;
            if norm != *loc {
                return Err(format!(
                    "supported_locales entry `{loc}` must be normalized as `{norm}`"
                ));
            }
        }
        if !self.supported_locales.contains(&self.default_locale) {
            return Err(format!(
                "default_locale `{}` is not declared in supported_locales",
                self.default_locale
            ));
        }
        if self.entries.len() > NARRATIVE_MEDIA_BUNDLE_MAX_ENTRIES {
            return Err(format!(
                "entries count {} exceeds limit {NARRATIVE_MEDIA_BUNDLE_MAX_ENTRIES}",
                self.entries.len()
            ));
        }
        for (idx, entry) in self.entries.iter().enumerate() {
            entry.validate()?;
            if !self.supported_locales.contains(&entry.locale_tag) {
                return Err(format!(
                    "entry locale `{}` is not declared in supported_locales",
                    entry.locale_tag
                ));
            }
            if idx > 0 {
                let prev = &self.entries[idx - 1];
                match (prev.line_key.as_str(), prev.locale_tag.as_str())
                    .cmp(&(entry.line_key.as_str(), entry.locale_tag.as_str()))
                {
                    std::cmp::Ordering::Less => {}
                    std::cmp::Ordering::Equal => {
                        return Err(format!(
                            "duplicate entry for line_key `{}` and locale `{}`",
                            entry.line_key, entry.locale_tag
                        ));
                    }
                    std::cmp::Ordering::Greater => {
                        return Err(format!(
                            "entries are not sorted canonically: (`{}`, `{}`) appears before (`{}`, `{}`)",
                            prev.line_key, prev.locale_tag, entry.line_key, entry.locale_tag
                        ));
                    }
                }
            }
        }

        validate_tags(&self.tags)?;
        validate_metadata(&self.metadata)?;

        validate_digest_hex("catalog_blake3_hex", &self.catalog_blake3_hex)?;
        let expected_catalog = self.compute_catalog_blake3_hex();
        if self.catalog_blake3_hex != expected_catalog {
            return Err(format!(
                "snapshot seq {} catalog_blake3_hex mismatch: expected `{expected_catalog}`, actual `{}`",
                self.snapshot_seq, self.catalog_blake3_hex
            ));
        }

        validate_digest_hex("content_blake3_hex", &self.content_blake3_hex)?;
        let expected_content = self.compute_content_blake3_hex();
        if self.content_blake3_hex != expected_content {
            return Err(format!(
                "snapshot seq {} content_blake3_hex mismatch: expected `{expected_content}`, actual `{}`",
                self.snapshot_seq, self.content_blake3_hex
            ));
        }

        Ok(())
    }

    #[must_use]
    pub fn compute_catalog_blake3_hex(&self) -> String {
        let mut scratch = Vec::with_capacity(1024);
        scratch.extend_from_slice(NARRATIVE_MEDIA_BUNDLE_CATALOG_DIGEST_DOMAIN);
        encode_str(&mut scratch, &self.bundle_version);
        encode_str(&mut scratch, &self.default_locale);
        encode_len(&mut scratch, self.supported_locales.len());
        for loc in &self.supported_locales {
            encode_str(&mut scratch, loc);
        }
        encode_len(&mut scratch, self.entries.len());
        for entry in &self.entries {
            encode_entry(&mut scratch, entry);
        }
        encode_audit_summary(&mut scratch, &self.audit_summary);
        blake3_hex(&scratch)
    }

    #[must_use]
    pub fn compute_content_blake3_hex(&self) -> String {
        let catalog_hex = self.compute_catalog_blake3_hex();
        let mut scratch = Vec::with_capacity(512);
        scratch.extend_from_slice(NARRATIVE_MEDIA_BUNDLE_SNAPSHOT_DIGEST_DOMAIN);
        encode_u32(&mut scratch, self.schema_version);
        encode_u64(&mut scratch, self.snapshot_seq);
        encode_str(&mut scratch, &catalog_hex);
        encode_len(&mut scratch, self.tags.len());
        for tag in &self.tags {
            encode_str(&mut scratch, tag);
        }
        encode_len(&mut scratch, self.metadata.len());
        for (key, value) in &self.metadata {
            encode_str(&mut scratch, key);
            encode_str(&mut scratch, value);
        }
        blake3_hex(&scratch)
    }

    #[must_use]
    pub fn all_line_keys(&self) -> BTreeSet<String> {
        self.entries.iter().map(|e| e.line_key.clone()).collect()
    }

    #[must_use]
    pub fn locale_metrics(&self) -> BTreeMap<String, NarrativeMediaBundleLocaleMetrics> {
        compute_locale_metrics_map(self, &self.supported_locales)
    }

    #[must_use]
    pub fn locale_coverage_gaps(&self) -> BTreeMap<String, NarrativeMediaBundleLocaleGap> {
        compute_locale_coverage_gaps(self)
    }

    #[must_use]
    pub fn summary(&self) -> NarrativeMediaBundleSnapshotSummary {
        let locale_metrics = self.locale_metrics();
        let locale_coverage_gaps = self.locale_coverage_gaps();
        let total_missing_voiceover_lines = locale_coverage_gaps
            .values()
            .map(|gap| gap.missing_voiceover_count)
            .sum();
        let total_missing_subtitle_lines = locale_coverage_gaps
            .values()
            .map(|gap| gap.missing_subtitle_count)
            .sum();
        NarrativeMediaBundleSnapshotSummary {
            snapshot_seq: self.snapshot_seq,
            bundle_version: self.bundle_version.clone(),
            default_locale: self.default_locale.clone(),
            supported_locales: self.supported_locales.iter().cloned().collect(),
            line_count: self.all_line_keys().len(),
            entry_count: self.entries.len(),
            audit_summary: self.audit_summary,
            locale_metrics,
            locale_coverage_gaps,
            total_missing_voiceover_lines,
            total_missing_subtitle_lines,
            tags: self.tags.iter().cloned().collect(),
            catalog_blake3_hex: self.catalog_blake3_hex.clone(),
            content_blake3_hex: self.content_blake3_hex.clone(),
        }
    }

    #[must_use]
    pub fn to_canonical_ron(&self) -> String {
        let mut out = String::with_capacity(1024 + self.entries.len() * 256);
        out.push_str("(\n");
        let _ = writeln!(out, "    schema_version: {},", self.schema_version);
        let _ = writeln!(out, "    snapshot_seq: {},", self.snapshot_seq);
        let _ = writeln!(
            out,
            "    bundle_version: {},",
            ron_quote(&self.bundle_version)
        );
        let _ = writeln!(
            out,
            "    default_locale: {},",
            ron_quote(&self.default_locale)
        );
        if self.supported_locales.is_empty() {
            out.push_str("    supported_locales: [],\n");
        } else {
            out.push_str("    supported_locales: [\n");
            for loc in &self.supported_locales {
                let _ = writeln!(out, "        {},", ron_quote(loc));
            }
            out.push_str("    ],\n");
        }
        if self.entries.is_empty() {
            out.push_str("    entries: [],\n");
        } else {
            out.push_str("    entries: [\n");
            for entry in &self.entries {
                out.push_str("        (\n");
                let _ = writeln!(out, "            line_key: {},", ron_quote(&entry.line_key));
                let _ = writeln!(out, "            scene_id: {},", ron_quote(&entry.scene_id));
                let _ = writeln!(
                    out,
                    "            locale_tag: {},",
                    ron_quote(&entry.locale_tag)
                );
                out.push_str("            origin: (\n");
                let _ = writeln!(out, "                tier: {},", entry.origin.tier.as_str());
                let _ = writeln!(
                    out,
                    "                mount_id: {},",
                    ron_quote(&entry.origin.mount_id)
                );
                let _ = writeln!(out, "                priority: {},", entry.origin.priority);
                out.push_str("            ),\n");
                match &entry.voiceover_audio_path {
                    Some(path) => {
                        let _ = writeln!(
                            out,
                            "            voiceover_audio_path: Some({}),",
                            ron_quote(path)
                        );
                    }
                    None => out.push_str("            voiceover_audio_path: None,\n"),
                }
                match &entry.voiceover_blake3_hex {
                    Some(hex) => {
                        let _ = writeln!(
                            out,
                            "            voiceover_blake3_hex: Some({}),",
                            ron_quote(hex)
                        );
                    }
                    None => out.push_str("            voiceover_blake3_hex: None,\n"),
                }
                let _ = writeln!(
                    out,
                    "            voiceover_byte_size: {},",
                    entry.voiceover_byte_size
                );
                let _ = writeln!(
                    out,
                    "            voiceover_duration_ms: {},",
                    entry.voiceover_duration_ms
                );
                match &entry.subtitle_key {
                    Some(key) => {
                        let _ =
                            writeln!(out, "            subtitle_key: Some({}),", ron_quote(key));
                    }
                    None => out.push_str("            subtitle_key: None,\n"),
                }
                let _ = writeln!(
                    out,
                    "            subtitle_cue_count: {},",
                    entry.subtitle_cue_count
                );
                let _ = writeln!(
                    out,
                    "            lip_sync_cue_count: {},",
                    entry.lip_sync_cue_count
                );
                let _ = writeln!(
                    out,
                    "            audit_status: {},",
                    entry.audit_status.as_str()
                );
                let _ = writeln!(
                    out,
                    "            has_same_priority_conflict: {},",
                    entry.has_same_priority_conflict
                );
                out.push_str("        ),\n");
            }
            out.push_str("    ],\n");
        }
        out.push_str("    audit_summary: (\n");
        let _ = writeln!(
            out,
            "        status: {},",
            self.audit_summary.status.as_str()
        );
        let _ = writeln!(
            out,
            "        info_count: {},",
            self.audit_summary.info_count
        );
        let _ = writeln!(
            out,
            "        warning_count: {},",
            self.audit_summary.warning_count
        );
        let _ = writeln!(
            out,
            "        error_count: {},",
            self.audit_summary.error_count
        );
        let _ = writeln!(
            out,
            "        orphan_audio_asset_count: {},",
            self.audit_summary.orphan_audio_asset_count
        );
        let _ = writeln!(
            out,
            "        same_priority_conflict_count: {},",
            self.audit_summary.same_priority_conflict_count
        );
        let _ = writeln!(
            out,
            "        timecode_error_count: {},",
            self.audit_summary.timecode_error_count
        );
        out.push_str("    ),\n");
        if self.tags.is_empty() {
            out.push_str("    tags: [],\n");
        } else {
            out.push_str("    tags: [\n");
            for tag in &self.tags {
                let _ = writeln!(out, "        {},", ron_quote(tag));
            }
            out.push_str("    ],\n");
        }
        if self.metadata.is_empty() {
            out.push_str("    metadata: {},\n");
        } else {
            out.push_str("    metadata: {\n");
            for (k, v) in &self.metadata {
                let _ = writeln!(out, "        {}: {},", ron_quote(k), ron_quote(v));
            }
            out.push_str("    },\n");
        }
        let _ = writeln!(
            out,
            "    catalog_blake3_hex: {},",
            ron_quote(&self.catalog_blake3_hex)
        );
        let _ = writeln!(
            out,
            "    content_blake3_hex: {},",
            ron_quote(&self.content_blake3_hex)
        );
        out.push_str(")\n");
        out
    }

    #[must_use]
    pub fn to_canonical_json(&self) -> String {
        let mut s = snapshot_to_json_value(self).to_pretty_string();
        if !s.ends_with('\n') {
            s.push('\n');
        }
        s
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaBundleLocaleMetrics {
    pub locale_tag: String,
    pub total_lines: usize,
    pub voiceover_covered_lines: usize,
    pub subtitle_covered_lines: usize,
    pub voiceover_coverage_bps: u32,
    pub subtitle_coverage_bps: u32,
    pub total_voiceover_bytes: u64,
    pub total_voiceover_duration_ms: u64,
    pub total_subtitle_cues: u64,
    pub total_lip_sync_cues: u64,
    pub audit_failed_entries: usize,
    pub audit_warning_entries: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaBundleLocaleGap {
    pub locale_tag: String,
    pub total_lines: usize,
    pub missing_voiceover_count: usize,
    pub missing_subtitle_count: usize,
    pub missing_voiceover_lines: Vec<String>,
    pub missing_subtitle_lines: Vec<String>,
    pub audit_failed_entries: usize,
    pub audit_warning_entries: usize,
}

impl NarrativeMediaBundleLocaleGap {
    #[must_use]
    pub const fn has_gaps(&self) -> bool {
        self.missing_voiceover_count > 0 || self.missing_subtitle_count > 0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaBundleSnapshotSummary {
    pub snapshot_seq: u64,
    pub bundle_version: String,
    pub default_locale: String,
    pub supported_locales: Vec<String>,
    pub line_count: usize,
    pub entry_count: usize,
    pub audit_summary: NarrativeMediaBundleAuditSummary,
    pub locale_metrics: BTreeMap<String, NarrativeMediaBundleLocaleMetrics>,
    pub locale_coverage_gaps: BTreeMap<String, NarrativeMediaBundleLocaleGap>,
    pub total_missing_voiceover_lines: usize,
    pub total_missing_subtitle_lines: usize,
    pub tags: Vec<String>,
    pub catalog_blake3_hex: String,
    pub content_blake3_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaBundleHistoryItem {
    pub sequence: u64,
    pub file_name: String,
    pub valid: bool,
    pub error: Option<String>,
    pub summary: Option<NarrativeMediaBundleSnapshotSummary>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NarrativeMediaBundleIntegrityStatus {
    Healthy,
    Empty,
    Corrupted,
}

impl NarrativeMediaBundleIntegrityStatus {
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
pub enum NarrativeMediaBundleDiffKind {
    Added,
    Removed,
    Modified,
}

impl NarrativeMediaBundleDiffKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Removed => "removed",
            Self::Modified => "modified",
        }
    }

    #[must_use]
    pub const fn digest_tag(self) -> u8 {
        match self {
            Self::Added => 1,
            Self::Removed => 2,
            Self::Modified => 3,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaBundleEntryDiff {
    pub line_key: String,
    pub locale_tag: String,
    pub kind: NarrativeMediaBundleDiffKind,
    pub before: Option<NarrativeMediaBundleEntry>,
    pub after: Option<NarrativeMediaBundleEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaBundleLocaleCoverageDiff {
    pub locale_tag: String,
    pub before_voiceover_coverage_bps: u32,
    pub after_voiceover_coverage_bps: u32,
    pub voiceover_coverage_bps_delta: i32,
    pub before_subtitle_coverage_bps: u32,
    pub after_subtitle_coverage_bps: u32,
    pub subtitle_coverage_bps_delta: i32,
    pub voiceover_bytes_delta: i64,
    pub voiceover_duration_ms_delta: i64,
    pub subtitle_cues_delta: i64,
    pub lip_sync_cues_delta: i64,
    pub audit_failed_delta: i64,
    pub audit_warning_delta: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaBundleAuditDiff {
    pub before_status: NarrativeMediaBundleAuditStatus,
    pub after_status: NarrativeMediaBundleAuditStatus,
    pub status_changed: bool,
    pub info_delta: i64,
    pub warning_delta: i64,
    pub error_delta: i64,
    pub orphan_audio_asset_delta: i64,
    pub same_priority_conflict_delta: i64,
    pub timecode_error_delta: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaBundleDiff {
    pub from_seq: u64,
    pub to_seq: u64,
    pub from_bundle_version: String,
    pub to_bundle_version: String,
    pub bundle_version_changed: bool,
    pub from_catalog_blake3_hex: String,
    pub to_catalog_blake3_hex: String,
    pub added_locales: BTreeSet<String>,
    pub removed_locales: BTreeSet<String>,
    pub added_count: usize,
    pub removed_count: usize,
    pub modified_count: usize,
    pub unchanged_count: usize,
    pub entry_diffs: Vec<NarrativeMediaBundleEntryDiff>,
    pub locale_coverage_diffs: BTreeMap<String, NarrativeMediaBundleLocaleCoverageDiff>,
    pub audit_diff: NarrativeMediaBundleAuditDiff,
    pub diff_blake3_hex: String,
}

impl NarrativeMediaBundleDiff {
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        !self.bundle_version_changed
            && self.added_locales.is_empty()
            && self.removed_locales.is_empty()
            && self.added_count == 0
            && self.removed_count == 0
            && self.modified_count == 0
            && !self.audit_diff.status_changed
            && self.audit_diff.info_delta == 0
            && self.audit_diff.warning_delta == 0
            && self.audit_diff.error_delta == 0
            && self.audit_diff.orphan_audio_asset_delta == 0
            && self.audit_diff.same_priority_conflict_delta == 0
            && self.audit_diff.timecode_error_delta == 0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NarrativeMediaBundleRecoverySource {
    PrimaryIntact,
    BackupFile,
    LatestValidHistory,
    EmptyStore,
    DegradedToEmpty,
}

impl NarrativeMediaBundleRecoverySource {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PrimaryIntact => "primary_intact",
            Self::BackupFile => "backup_file",
            Self::LatestValidHistory => "latest_valid_history",
            Self::EmptyStore => "empty_store",
            Self::DegradedToEmpty => "degraded_to_empty",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaBundleQuarantineRecord {
    pub original_file: String,
    pub quarantine_file: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaBundleInspectOptions {
    pub store_dir: PathBuf,
    pub format: NarrativeMediaBundleOutputFormat,
    pub out_path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaBundleDiffOptions {
    pub store_dir: PathBuf,
    pub from_seq: u64,
    pub to_seq: u64,
    pub format: NarrativeMediaBundleOutputFormat,
    pub out_path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaBundleRecoverOptions {
    pub store_dir: PathBuf,
    pub dry_run: bool,
    pub max_quarantine: usize,
    pub format: NarrativeMediaBundleOutputFormat,
    pub out_path: Option<PathBuf>,
}

impl Default for NarrativeMediaBundleRecoverOptions {
    fn default() -> Self {
        Self {
            store_dir: PathBuf::new(),
            dry_run: false,
            max_quarantine: NARRATIVE_MEDIA_BUNDLE_DEFAULT_MAX_QUARANTINE,
            format: NarrativeMediaBundleOutputFormat::Text,
            out_path: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaBundleRollbackOptions {
    pub store_dir: PathBuf,
    pub target_seq: u64,
    pub dry_run: bool,
    pub format: NarrativeMediaBundleOutputFormat,
    pub out_path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaBundleInspectReport {
    pub schema_version: u64,
    pub store_dir: String,
    pub integrity_status: NarrativeMediaBundleIntegrityStatus,
    pub active_error: Option<String>,
    pub active_snapshot: Option<NarrativeMediaBundleSnapshotSummary>,
    pub history: Vec<NarrativeMediaBundleHistoryItem>,
    pub quarantine_files: Vec<String>,
    pub temp_files: Vec<String>,
    pub report_digest_blake3_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaBundleDiffReport {
    pub schema_version: u64,
    pub store_dir: String,
    pub diff: NarrativeMediaBundleDiff,
    pub report_digest_blake3_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaBundleRecoverReport {
    pub schema_version: u64,
    pub store_dir: String,
    pub dry_run: bool,
    pub integrity_status: NarrativeMediaBundleIntegrityStatus,
    pub recovery_source: NarrativeMediaBundleRecoverySource,
    pub active_snapshot: Option<NarrativeMediaBundleSnapshotSummary>,
    pub removed_temp_files: Vec<String>,
    pub quarantined_records: Vec<NarrativeMediaBundleQuarantineRecord>,
    pub pruned_quarantine_files: Vec<String>,
    pub remaining_history_sequences: Vec<u64>,
    pub report_digest_blake3_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaBundleRollbackReport {
    pub schema_version: u64,
    pub store_dir: String,
    pub dry_run: bool,
    pub applied: bool,
    pub previous_active_seq: Option<u64>,
    pub target_seq: u64,
    pub active_snapshot: NarrativeMediaBundleSnapshotSummary,
    pub diff: Option<NarrativeMediaBundleDiff>,
    pub report_digest_blake3_hex: String,
}

#[must_use]
pub fn narrative_media_bundle_usage_text() -> String {
    [
        "unbound-engine-hub narrative-media-bundle - inspect, diff, recover, and roll back multilingual narrative voiceover and subtitle media bundle snapshot stores",
        "",
        "USAGE:",
        "  unbound-engine-hub narrative-media-bundle inspect (<store_dir> | --store <store_dir>) [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub narrative-media-bundle diff (<store_dir> | --store <store_dir>) --from <seq> --to <seq> [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub narrative-media-bundle recover (<store_dir> | --store <store_dir>) [--dry-run] [--max-quarantine <usize>] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub narrative-media-bundle rollback (<store_dir> | --store <store_dir>) --to <seq> [--dry-run] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "",
        "EXIT CODES:",
        "  0   operation succeeded cleanly",
        "  84  store corruption or tampering detected (quarantine triggered or integrity verification failed)",
        "  85  requested snapshot sequence not found or cannot be diffed/rolled back",
        "  86  I/O, parse, or argument error",
    ]
    .join("\n")
}

#[must_use]
pub fn narrative_media_bundle_history_file_name(sequence: u64) -> String {
    format!("seq_{sequence:020}{NARRATIVE_MEDIA_BUNDLE_FILE_EXTENSION}")
}

#[must_use]
pub fn parse_narrative_media_bundle_history_sequence(file_name: &str) -> Option<u64> {
    let stem = file_name
        .strip_prefix("seq_")?
        .strip_suffix(NARRATIVE_MEDIA_BUNDLE_FILE_EXTENSION)?;
    if stem.len() != 20 || !stem.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    stem.parse::<u64>().ok().filter(|&seq| seq > 0)
}

pub fn save_narrative_media_bundle_snapshot(
    root_or_store_dir: &Path,
    snapshot: &NarrativeMediaBundleSnapshot,
    max_history: usize,
) -> Result<PathBuf, String> {
    snapshot.verify_integrity()?;
    let bounded_max_history = max_history.clamp(1, NARRATIVE_MEDIA_BUNDLE_MAX_HISTORY_LIMIT);
    let store_dir = resolve_store_dir(root_or_store_dir);
    let history_dir = store_dir.join(NARRATIVE_MEDIA_BUNDLE_HISTORY_DIR_NAME);
    let quarantine_dir = store_dir.join(NARRATIVE_MEDIA_BUNDLE_QUARANTINE_DIR_NAME);
    fs::create_dir_all(&history_dir).map_err(|err| {
        format!(
            "failed to create history dir `{}`: {err}",
            history_dir.display()
        )
    })?;
    fs::create_dir_all(&quarantine_dir).map_err(|err| {
        format!(
            "failed to create quarantine dir `{}`: {err}",
            quarantine_dir.display()
        )
    })?;

    let payload = snapshot.to_canonical_ron();
    if payload.len() > NARRATIVE_MEDIA_BUNDLE_MAX_PAYLOAD_BYTES {
        return Err(format!(
            "serialized snapshot size {} exceeds limit {NARRATIVE_MEDIA_BUNDLE_MAX_PAYLOAD_BYTES}",
            payload.len()
        ));
    }

    let history_path = history_dir.join(narrative_media_bundle_history_file_name(
        snapshot.snapshot_seq,
    ));
    atomic_write_and_verify(
        &history_path,
        payload.as_bytes(),
        Some(snapshot.snapshot_seq),
    )?;

    let active_path = store_dir.join(NARRATIVE_MEDIA_BUNDLE_ACTIVE_FILE_NAME);
    atomic_write_with_backup_and_verify(
        &active_path,
        payload.as_bytes(),
        snapshot.snapshot_seq,
        &snapshot.content_blake3_hex,
    )?;

    prune_history_files(&history_dir, bounded_max_history)?;
    Ok(store_dir)
}

pub fn run_narrative_media_bundle_subcommand(args: &[String]) -> Result<String, HubError> {
    let Some(first) = args.first().map(String::as_str) else {
        return Err(bundle_failed_error(
            "NARRATIVE_MEDIA_BUNDLE_MISSING_SUBCOMMAND",
            NarrativeMediaBundleOutputFormat::Text,
            &format!(
                "missing subcommand for `narrative-media-bundle` (expected `inspect`, `diff`, `recover`, or `rollback`)\n\n{}",
                narrative_media_bundle_usage_text()
            ),
        ));
    };

    match first {
        "help" | "--help" | "-h" => Ok(narrative_media_bundle_usage_text()),
        "inspect" => run_inspect_cli(&args[1..]),
        "diff" => run_diff_cli(&args[1..]),
        "recover" => run_recover_cli(&args[1..]),
        "rollback" => run_rollback_cli(&args[1..]),
        other => Err(bundle_failed_error(
            "NARRATIVE_MEDIA_BUNDLE_UNKNOWN_SUBCOMMAND",
            detect_requested_format(&args[1..]),
            &format!(
                "unknown `narrative-media-bundle` subcommand `{other}` (expected `inspect`, `diff`, `recover`, or `rollback`)"
            ),
        )),
    }
}

pub fn inspect_narrative_media_bundle_cli(
    options: &NarrativeMediaBundleInspectOptions,
) -> Result<NarrativeMediaBundleInspectReport, HubError> {
    let store_dir = resolve_existing_store_dir(&options.store_dir, options.format)?;
    let display_dir = normalize_display_path(&store_dir);

    let active_path = store_dir.join(NARRATIVE_MEDIA_BUNDLE_ACTIVE_FILE_NAME);
    let mut active_snapshot = None;
    let mut active_error = None;
    let mut has_corruption = false;

    if active_path.exists() {
        match read_and_verify_snapshot_file(&active_path, None) {
            Ok(snap) => {
                active_snapshot = Some(snap.summary());
            }
            Err(err) => {
                has_corruption = true;
                active_error = Some(err);
            }
        }
    }

    let history_dir = store_dir.join(NARRATIVE_MEDIA_BUNDLE_HISTORY_DIR_NAME);
    let mut history_items = Vec::new();
    let mut temp_files = collect_temp_file_names(&store_dir, "");
    if history_dir.is_dir() {
        temp_files.extend(collect_temp_file_names(
            &history_dir,
            NARRATIVE_MEDIA_BUNDLE_HISTORY_DIR_NAME,
        ));
        let mut entries: Vec<(u64, String, PathBuf)> = Vec::new();
        let dir_iter = fs::read_dir(&history_dir).map_err(|err| {
            bundle_failed_error(
                "NARRATIVE_MEDIA_BUNDLE_IO",
                options.format,
                &format!(
                    "failed to read history dir `{}`: {err}",
                    history_dir.display()
                ),
            )
        })?;
        for entry in dir_iter {
            let entry = entry.map_err(|err| {
                bundle_failed_error(
                    "NARRATIVE_MEDIA_BUNDLE_IO",
                    options.format,
                    &format!("failed to read history entry: {err}"),
                )
            })?;
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if let Some(seq) = parse_narrative_media_bundle_history_sequence(name) {
                entries.push((seq, name.to_owned(), path));
            }
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

        for (seq, file_name, path) in entries {
            match read_and_verify_snapshot_file(&path, Some(seq)) {
                Ok(snap) => {
                    history_items.push(NarrativeMediaBundleHistoryItem {
                        sequence: seq,
                        file_name,
                        valid: true,
                        error: None,
                        summary: Some(snap.summary()),
                    });
                }
                Err(err) => {
                    has_corruption = true;
                    history_items.push(NarrativeMediaBundleHistoryItem {
                        sequence: seq,
                        file_name,
                        valid: false,
                        error: Some(err),
                        summary: None,
                    });
                }
            }
        }
    }

    temp_files.sort();
    let quarantine_files = list_quarantine_file_names(&store_dir);

    let integrity_status = if has_corruption {
        NarrativeMediaBundleIntegrityStatus::Corrupted
    } else if active_snapshot.is_none() && history_items.is_empty() {
        NarrativeMediaBundleIntegrityStatus::Empty
    } else {
        NarrativeMediaBundleIntegrityStatus::Healthy
    };

    let mut report = NarrativeMediaBundleInspectReport {
        schema_version: NARRATIVE_MEDIA_BUNDLE_CLI_JSON_SCHEMA_VERSION,
        store_dir: display_dir,
        integrity_status,
        active_error,
        active_snapshot,
        history: history_items,
        quarantine_files,
        temp_files,
        report_digest_blake3_hex: String::new(),
    };
    report.report_digest_blake3_hex = compute_inspect_report_digest(&report);
    Ok(report)
}

pub fn diff_narrative_media_bundle_cli(
    options: &NarrativeMediaBundleDiffOptions,
) -> Result<NarrativeMediaBundleDiffReport, HubError> {
    if options.from_seq == 0 || options.to_seq == 0 {
        return Err(bundle_failed_error(
            "NARRATIVE_MEDIA_BUNDLE_INVALID_SEQ",
            options.format,
            "snapshot sequence numbers `--from` and `--to` must be >= 1",
        ));
    }
    let store_dir = resolve_existing_store_dir(&options.store_dir, options.format)?;
    let display_dir = normalize_display_path(&store_dir);

    let from_snap = load_sequence_for_cli(&store_dir, options.from_seq, options.format)?;
    let to_snap = load_sequence_for_cli(&store_dir, options.to_seq, options.format)?;

    let diff = compute_narrative_media_bundle_diff(&from_snap, &to_snap).map_err(|err| {
        bundle_corrupted_error("NARRATIVE_MEDIA_BUNDLE_DIFF_FAILED", options.format, &err)
    })?;

    let mut report = NarrativeMediaBundleDiffReport {
        schema_version: NARRATIVE_MEDIA_BUNDLE_CLI_JSON_SCHEMA_VERSION,
        store_dir: display_dir,
        diff,
        report_digest_blake3_hex: String::new(),
    };
    report.report_digest_blake3_hex = compute_diff_report_digest(&report);
    Ok(report)
}

pub fn recover_narrative_media_bundle_cli(
    options: &NarrativeMediaBundleRecoverOptions,
) -> Result<NarrativeMediaBundleRecoverReport, HubError> {
    if options.max_quarantine == 0
        || options.max_quarantine > NARRATIVE_MEDIA_BUNDLE_MAX_QUARANTINE_LIMIT
    {
        return Err(bundle_failed_error(
            "NARRATIVE_MEDIA_BUNDLE_INVALID_MAX_QUARANTINE",
            options.format,
            &format!(
                "`--max-quarantine` must be between 1 and {NARRATIVE_MEDIA_BUNDLE_MAX_QUARANTINE_LIMIT}"
            ),
        ));
    }

    let store_dir = resolve_existing_store_dir(&options.store_dir, options.format)?;
    let display_dir = normalize_display_path(&store_dir);
    let history_dir = store_dir.join(NARRATIVE_MEDIA_BUNDLE_HISTORY_DIR_NAME);
    let quarantine_dir = store_dir.join(NARRATIVE_MEDIA_BUNDLE_QUARANTINE_DIR_NAME);
    let active_path = store_dir.join(NARRATIVE_MEDIA_BUNDLE_ACTIVE_FILE_NAME);
    let backup_path = backup_path_for(&active_path);

    let mut removed_temp_files = collect_temp_file_names(&store_dir, "");
    if history_dir.is_dir() {
        removed_temp_files.extend(collect_temp_file_names(
            &history_dir,
            NARRATIVE_MEDIA_BUNDLE_HISTORY_DIR_NAME,
        ));
    }
    removed_temp_files.sort();

    if !options.dry_run {
        for rel_name in &removed_temp_files {
            let full = store_dir.join(rel_name);
            let _ = fs::remove_file(&full);
        }
    }

    let mut quarantined_records = Vec::new();
    let mut quarantine_counter: usize = 0;

    let mut valid_history: Vec<(u64, NarrativeMediaBundleSnapshot)> = Vec::new();
    if history_dir.is_dir() {
        let mut raw_entries: Vec<(u64, String, PathBuf)> = Vec::new();
        let dir_iter = fs::read_dir(&history_dir).map_err(|err| {
            bundle_failed_error(
                "NARRATIVE_MEDIA_BUNDLE_IO",
                options.format,
                &format!(
                    "failed to read history dir `{}`: {err}",
                    history_dir.display()
                ),
            )
        })?;
        for entry in dir_iter {
            let entry = entry.map_err(|err| {
                bundle_failed_error(
                    "NARRATIVE_MEDIA_BUNDLE_IO",
                    options.format,
                    &format!("failed to read history entry: {err}"),
                )
            })?;
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if let Some(seq) = parse_narrative_media_bundle_history_sequence(name) {
                raw_entries.push((seq, name.to_owned(), path));
            }
        }
        raw_entries.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

        for (seq, file_name, path) in raw_entries {
            match read_and_verify_snapshot_file(&path, Some(seq)) {
                Ok(snap) => valid_history.push((seq, snap)),
                Err(reason) => {
                    quarantine_counter += 1;
                    let q_name = format!(
                        "{file_name}.{quarantine_counter:04}{NARRATIVE_MEDIA_BUNDLE_QUARANTINE_SUFFIX}"
                    );
                    if !options.dry_run {
                        quarantine_file_into(&path, &quarantine_dir, &q_name).map_err(|err| {
                            bundle_failed_error("NARRATIVE_MEDIA_BUNDLE_IO", options.format, &err)
                        })?;
                    }
                    quarantined_records.push(NarrativeMediaBundleQuarantineRecord {
                        original_file: format!(
                            "{NARRATIVE_MEDIA_BUNDLE_HISTORY_DIR_NAME}/{file_name}"
                        ),
                        quarantine_file: q_name,
                        reason,
                    });
                }
            }
        }
    }

    let mut active_snapshot_opt: Option<NarrativeMediaBundleSnapshot> = None;
    let recovery_source;

    if active_path.exists() {
        match read_and_verify_snapshot_file(&active_path, None) {
            Ok(snap) => {
                active_snapshot_opt = Some(snap);
                recovery_source = NarrativeMediaBundleRecoverySource::PrimaryIntact;
            }
            Err(reason) => {
                quarantine_counter += 1;
                let q_name = format!(
                    "{NARRATIVE_MEDIA_BUNDLE_ACTIVE_FILE_NAME}.{quarantine_counter:04}{NARRATIVE_MEDIA_BUNDLE_QUARANTINE_SUFFIX}"
                );
                if !options.dry_run {
                    quarantine_file_into(&active_path, &quarantine_dir, &q_name).map_err(
                        |err| {
                            bundle_failed_error("NARRATIVE_MEDIA_BUNDLE_IO", options.format, &err)
                        },
                    )?;
                }
                quarantined_records.push(NarrativeMediaBundleQuarantineRecord {
                    original_file: String::from(NARRATIVE_MEDIA_BUNDLE_ACTIVE_FILE_NAME),
                    quarantine_file: q_name,
                    reason,
                });

                let recovered_from_backup = if backup_path.exists() {
                    match read_and_verify_snapshot_file(&backup_path, None) {
                        Ok(snap) => Some(snap),
                        Err(bak_reason) => {
                            quarantine_counter += 1;
                            let bak_q = format!(
                                "{NARRATIVE_MEDIA_BUNDLE_ACTIVE_FILE_NAME}{NARRATIVE_MEDIA_BUNDLE_BACKUP_SUFFIX}.{quarantine_counter:04}{NARRATIVE_MEDIA_BUNDLE_QUARANTINE_SUFFIX}"
                            );
                            if !options.dry_run {
                                quarantine_file_into(&backup_path, &quarantine_dir, &bak_q)
                                    .map_err(|err| {
                                        bundle_failed_error(
                                            "NARRATIVE_MEDIA_BUNDLE_IO",
                                            options.format,
                                            &err,
                                        )
                                    })?;
                            }
                            quarantined_records.push(NarrativeMediaBundleQuarantineRecord {
                                original_file: format!(
                                    "{NARRATIVE_MEDIA_BUNDLE_ACTIVE_FILE_NAME}{NARRATIVE_MEDIA_BUNDLE_BACKUP_SUFFIX}"
                                ),
                                quarantine_file: bak_q,
                                reason: bak_reason,
                            });
                            None
                        }
                    }
                } else {
                    None
                };

                if let Some(bak_snap) = recovered_from_backup {
                    if !options.dry_run {
                        let ron = bak_snap.to_canonical_ron();
                        atomic_write_and_verify(
                            &active_path,
                            ron.as_bytes(),
                            Some(bak_snap.snapshot_seq),
                        )
                        .map_err(|err| {
                            bundle_failed_error("NARRATIVE_MEDIA_BUNDLE_IO", options.format, &err)
                        })?;
                        let _ = fs::remove_file(&backup_path);
                    }
                    active_snapshot_opt = Some(bak_snap);
                    recovery_source = NarrativeMediaBundleRecoverySource::BackupFile;
                } else if let Some((_, latest_snap)) = valid_history.last().cloned() {
                    if !options.dry_run {
                        let ron = latest_snap.to_canonical_ron();
                        atomic_write_and_verify(
                            &active_path,
                            ron.as_bytes(),
                            Some(latest_snap.snapshot_seq),
                        )
                        .map_err(|err| {
                            bundle_failed_error("NARRATIVE_MEDIA_BUNDLE_IO", options.format, &err)
                        })?;
                    }
                    active_snapshot_opt = Some(latest_snap);
                    recovery_source = NarrativeMediaBundleRecoverySource::LatestValidHistory;
                } else {
                    recovery_source = NarrativeMediaBundleRecoverySource::DegradedToEmpty;
                }
            }
        }
    } else if backup_path.exists() {
        match read_and_verify_snapshot_file(&backup_path, None) {
            Ok(bak_snap) => {
                if !options.dry_run {
                    let ron = bak_snap.to_canonical_ron();
                    atomic_write_and_verify(
                        &active_path,
                        ron.as_bytes(),
                        Some(bak_snap.snapshot_seq),
                    )
                    .map_err(|err| {
                        bundle_failed_error("NARRATIVE_MEDIA_BUNDLE_IO", options.format, &err)
                    })?;
                    let _ = fs::remove_file(&backup_path);
                }
                active_snapshot_opt = Some(bak_snap);
                recovery_source = NarrativeMediaBundleRecoverySource::BackupFile;
            }
            Err(bak_reason) => {
                quarantine_counter += 1;
                let bak_q = format!(
                    "{NARRATIVE_MEDIA_BUNDLE_ACTIVE_FILE_NAME}{NARRATIVE_MEDIA_BUNDLE_BACKUP_SUFFIX}.{quarantine_counter:04}{NARRATIVE_MEDIA_BUNDLE_QUARANTINE_SUFFIX}"
                );
                if !options.dry_run {
                    quarantine_file_into(&backup_path, &quarantine_dir, &bak_q).map_err(|err| {
                        bundle_failed_error("NARRATIVE_MEDIA_BUNDLE_IO", options.format, &err)
                    })?;
                }
                quarantined_records.push(NarrativeMediaBundleQuarantineRecord {
                    original_file: format!(
                        "{NARRATIVE_MEDIA_BUNDLE_ACTIVE_FILE_NAME}{NARRATIVE_MEDIA_BUNDLE_BACKUP_SUFFIX}"
                    ),
                    quarantine_file: bak_q,
                    reason: bak_reason,
                });
                if let Some((_, latest_snap)) = valid_history.last().cloned() {
                    if !options.dry_run {
                        let ron = latest_snap.to_canonical_ron();
                        atomic_write_and_verify(
                            &active_path,
                            ron.as_bytes(),
                            Some(latest_snap.snapshot_seq),
                        )
                        .map_err(|err| {
                            bundle_failed_error("NARRATIVE_MEDIA_BUNDLE_IO", options.format, &err)
                        })?;
                    }
                    active_snapshot_opt = Some(latest_snap);
                    recovery_source = NarrativeMediaBundleRecoverySource::LatestValidHistory;
                } else {
                    recovery_source = NarrativeMediaBundleRecoverySource::DegradedToEmpty;
                }
            }
        }
    } else if let Some((_, latest_snap)) = valid_history.last().cloned() {
        if !options.dry_run {
            let ron = latest_snap.to_canonical_ron();
            atomic_write_and_verify(&active_path, ron.as_bytes(), Some(latest_snap.snapshot_seq))
                .map_err(|err| {
                bundle_failed_error("NARRATIVE_MEDIA_BUNDLE_IO", options.format, &err)
            })?;
        }
        active_snapshot_opt = Some(latest_snap);
        recovery_source = NarrativeMediaBundleRecoverySource::LatestValidHistory;
    } else if !quarantined_records.is_empty() {
        recovery_source = NarrativeMediaBundleRecoverySource::DegradedToEmpty;
    } else {
        recovery_source = NarrativeMediaBundleRecoverySource::EmptyStore;
    }

    let pruned_quarantine_files = if options.dry_run {
        let mut simulated = list_quarantine_file_names(&store_dir);
        for rec in &quarantined_records {
            simulated.push(rec.quarantine_file.clone());
        }
        simulated.sort();
        if simulated.len() > options.max_quarantine {
            let excess = simulated.len() - options.max_quarantine;
            simulated.into_iter().take(excess).collect()
        } else {
            Vec::new()
        }
    } else {
        prune_quarantine_files(&quarantine_dir, options.max_quarantine)
            .map_err(|err| bundle_failed_error("NARRATIVE_MEDIA_BUNDLE_IO", options.format, &err))?
    };

    let remaining_history_sequences: Vec<u64> = valid_history.iter().map(|(seq, _)| *seq).collect();
    let integrity_status = if !quarantined_records.is_empty() {
        NarrativeMediaBundleIntegrityStatus::Corrupted
    } else if active_snapshot_opt.is_none() && remaining_history_sequences.is_empty() {
        NarrativeMediaBundleIntegrityStatus::Empty
    } else {
        NarrativeMediaBundleIntegrityStatus::Healthy
    };

    let mut report = NarrativeMediaBundleRecoverReport {
        schema_version: NARRATIVE_MEDIA_BUNDLE_CLI_JSON_SCHEMA_VERSION,
        store_dir: display_dir,
        dry_run: options.dry_run,
        integrity_status,
        recovery_source,
        active_snapshot: active_snapshot_opt
            .as_ref()
            .map(NarrativeMediaBundleSnapshot::summary),
        removed_temp_files,
        quarantined_records,
        pruned_quarantine_files,
        remaining_history_sequences,
        report_digest_blake3_hex: String::new(),
    };
    report.report_digest_blake3_hex = compute_recover_report_digest(&report);
    Ok(report)
}

pub fn rollback_narrative_media_bundle_cli(
    options: &NarrativeMediaBundleRollbackOptions,
) -> Result<NarrativeMediaBundleRollbackReport, HubError> {
    if options.target_seq == 0 {
        return Err(bundle_failed_error(
            "NARRATIVE_MEDIA_BUNDLE_INVALID_SEQ",
            options.format,
            "target sequence `--to` must be >= 1",
        ));
    }

    let store_dir = resolve_existing_store_dir(&options.store_dir, options.format)?;
    let display_dir = normalize_display_path(&store_dir);

    let history_path = store_dir
        .join(NARRATIVE_MEDIA_BUNDLE_HISTORY_DIR_NAME)
        .join(narrative_media_bundle_history_file_name(options.target_seq));
    if !history_path.exists() {
        return Err(bundle_not_found_error(
            "NARRATIVE_MEDIA_BUNDLE_NOT_FOUND",
            options.format,
            &format!(
                "history snapshot seq {} not found in `{display_dir}`",
                options.target_seq
            ),
        ));
    }

    let target_snap = read_and_verify_snapshot_file(&history_path, Some(options.target_seq))
        .map_err(|err| {
            bundle_corrupted_error(
                "NARRATIVE_MEDIA_BUNDLE_TARGET_CORRUPTED",
                options.format,
                &format!(
                    "history snapshot seq {} failed integrity check: {err}",
                    options.target_seq
                ),
            )
        })?;

    let active_path = store_dir.join(NARRATIVE_MEDIA_BUNDLE_ACTIVE_FILE_NAME);
    let previous_active = if active_path.exists() {
        read_and_verify_snapshot_file(&active_path, None).ok()
    } else {
        None
    };
    let previous_active_seq = previous_active.as_ref().map(|snap| snap.snapshot_seq);

    let diff = match &previous_active {
        Some(prev) => compute_narrative_media_bundle_diff(prev, &target_snap).ok(),
        None => None,
    };

    if !options.dry_run {
        let payload = target_snap.to_canonical_ron();
        atomic_write_with_backup_and_verify(
            &active_path,
            payload.as_bytes(),
            target_snap.snapshot_seq,
            &target_snap.content_blake3_hex,
        )
        .map_err(|err| bundle_failed_error("NARRATIVE_MEDIA_BUNDLE_IO", options.format, &err))?;
    }

    let mut report = NarrativeMediaBundleRollbackReport {
        schema_version: NARRATIVE_MEDIA_BUNDLE_CLI_JSON_SCHEMA_VERSION,
        store_dir: display_dir,
        dry_run: options.dry_run,
        applied: !options.dry_run,
        previous_active_seq,
        target_seq: options.target_seq,
        active_snapshot: target_snap.summary(),
        diff,
        report_digest_blake3_hex: String::new(),
    };
    report.report_digest_blake3_hex = compute_rollback_report_digest(&report);
    Ok(report)
}

pub fn compute_narrative_media_bundle_diff(
    from: &NarrativeMediaBundleSnapshot,
    to: &NarrativeMediaBundleSnapshot,
) -> Result<NarrativeMediaBundleDiff, String> {
    from.verify_integrity()?;
    to.verify_integrity()?;

    let mut all_locales = BTreeSet::new();
    for loc in &from.supported_locales {
        all_locales.insert(loc.clone());
    }
    for loc in &to.supported_locales {
        all_locales.insert(loc.clone());
    }

    let added_locales: BTreeSet<String> = to
        .supported_locales
        .difference(&from.supported_locales)
        .cloned()
        .collect();
    let removed_locales: BTreeSet<String> = from
        .supported_locales
        .difference(&to.supported_locales)
        .cloned()
        .collect();

    let mut from_map: BTreeMap<(&str, &str), &NarrativeMediaBundleEntry> = BTreeMap::new();
    for entry in &from.entries {
        from_map.insert((entry.line_key.as_str(), entry.locale_tag.as_str()), entry);
    }
    let mut to_map: BTreeMap<(&str, &str), &NarrativeMediaBundleEntry> = BTreeMap::new();
    for entry in &to.entries {
        to_map.insert((entry.line_key.as_str(), entry.locale_tag.as_str()), entry);
    }

    let mut all_keys: BTreeSet<(&str, &str)> = BTreeSet::new();
    all_keys.extend(from_map.keys().copied());
    all_keys.extend(to_map.keys().copied());

    let mut added_count = 0usize;
    let mut removed_count = 0usize;
    let mut modified_count = 0usize;
    let mut unchanged_count = 0usize;
    let mut entry_diffs = Vec::new();

    for (line_key, locale_tag) in all_keys {
        match (
            from_map.get(&(line_key, locale_tag)).copied(),
            to_map.get(&(line_key, locale_tag)).copied(),
        ) {
            (None, Some(after)) => {
                added_count += 1;
                entry_diffs.push(NarrativeMediaBundleEntryDiff {
                    line_key: line_key.to_owned(),
                    locale_tag: locale_tag.to_owned(),
                    kind: NarrativeMediaBundleDiffKind::Added,
                    before: None,
                    after: Some(after.clone()),
                });
            }
            (Some(before), None) => {
                removed_count += 1;
                entry_diffs.push(NarrativeMediaBundleEntryDiff {
                    line_key: line_key.to_owned(),
                    locale_tag: locale_tag.to_owned(),
                    kind: NarrativeMediaBundleDiffKind::Removed,
                    before: Some(before.clone()),
                    after: None,
                });
            }
            (Some(before), Some(after)) => {
                if before == after {
                    unchanged_count += 1;
                } else {
                    modified_count += 1;
                    entry_diffs.push(NarrativeMediaBundleEntryDiff {
                        line_key: line_key.to_owned(),
                        locale_tag: locale_tag.to_owned(),
                        kind: NarrativeMediaBundleDiffKind::Modified,
                        before: Some(before.clone()),
                        after: Some(after.clone()),
                    });
                }
            }
            (None, None) => {}
        }
    }

    let before_metrics = compute_locale_metrics_map(from, &all_locales);
    let after_metrics = compute_locale_metrics_map(to, &all_locales);
    let mut locale_coverage_diffs = BTreeMap::new();
    for loc in &all_locales {
        let before = before_metrics.get(loc);
        let after = after_metrics.get(loc);
        let before_vo_bps = before.map_or(0, |m| m.voiceover_coverage_bps);
        let after_vo_bps = after.map_or(0, |m| m.voiceover_coverage_bps);
        let before_sub_bps = before.map_or(0, |m| m.subtitle_coverage_bps);
        let after_sub_bps = after.map_or(0, |m| m.subtitle_coverage_bps);
        let before_bytes = before.map_or(0, |m| m.total_voiceover_bytes);
        let after_bytes = after.map_or(0, |m| m.total_voiceover_bytes);
        let before_dur = before.map_or(0, |m| m.total_voiceover_duration_ms);
        let after_dur = after.map_or(0, |m| m.total_voiceover_duration_ms);
        let before_sub_cues = before.map_or(0, |m| m.total_subtitle_cues);
        let after_sub_cues = after.map_or(0, |m| m.total_subtitle_cues);
        let before_lip_cues = before.map_or(0, |m| m.total_lip_sync_cues);
        let after_lip_cues = after.map_or(0, |m| m.total_lip_sync_cues);
        let before_failed = before.map_or(0, |m| m.audit_failed_entries);
        let after_failed = after.map_or(0, |m| m.audit_failed_entries);
        let before_warning = before.map_or(0, |m| m.audit_warning_entries);
        let after_warning = after.map_or(0, |m| m.audit_warning_entries);

        locale_coverage_diffs.insert(
            loc.clone(),
            NarrativeMediaBundleLocaleCoverageDiff {
                locale_tag: loc.clone(),
                before_voiceover_coverage_bps: before_vo_bps,
                after_voiceover_coverage_bps: after_vo_bps,
                voiceover_coverage_bps_delta: i32::try_from(
                    i64::from(after_vo_bps) - i64::from(before_vo_bps),
                )
                .unwrap_or(0),
                before_subtitle_coverage_bps: before_sub_bps,
                after_subtitle_coverage_bps: after_sub_bps,
                subtitle_coverage_bps_delta: i32::try_from(
                    i64::from(after_sub_bps) - i64::from(before_sub_bps),
                )
                .unwrap_or(0),
                voiceover_bytes_delta: saturating_u64_diff(after_bytes, before_bytes),
                voiceover_duration_ms_delta: saturating_u64_diff(after_dur, before_dur),
                subtitle_cues_delta: saturating_u64_diff(after_sub_cues, before_sub_cues),
                lip_sync_cues_delta: saturating_u64_diff(after_lip_cues, before_lip_cues),
                audit_failed_delta: saturating_usize_diff(after_failed, before_failed),
                audit_warning_delta: saturating_usize_diff(after_warning, before_warning),
            },
        );
    }

    let audit_diff = NarrativeMediaBundleAuditDiff {
        before_status: from.audit_summary.status,
        after_status: to.audit_summary.status,
        status_changed: from.audit_summary.status != to.audit_summary.status,
        info_delta: i64::from(to.audit_summary.info_count)
            - i64::from(from.audit_summary.info_count),
        warning_delta: i64::from(to.audit_summary.warning_count)
            - i64::from(from.audit_summary.warning_count),
        error_delta: i64::from(to.audit_summary.error_count)
            - i64::from(from.audit_summary.error_count),
        orphan_audio_asset_delta: i64::from(to.audit_summary.orphan_audio_asset_count)
            - i64::from(from.audit_summary.orphan_audio_asset_count),
        same_priority_conflict_delta: i64::from(to.audit_summary.same_priority_conflict_count)
            - i64::from(from.audit_summary.same_priority_conflict_count),
        timecode_error_delta: i64::from(to.audit_summary.timecode_error_count)
            - i64::from(from.audit_summary.timecode_error_count),
    };

    let mut diff = NarrativeMediaBundleDiff {
        from_seq: from.snapshot_seq,
        to_seq: to.snapshot_seq,
        from_bundle_version: from.bundle_version.clone(),
        to_bundle_version: to.bundle_version.clone(),
        bundle_version_changed: from.bundle_version != to.bundle_version,
        from_catalog_blake3_hex: from.catalog_blake3_hex.clone(),
        to_catalog_blake3_hex: to.catalog_blake3_hex.clone(),
        added_locales,
        removed_locales,
        added_count,
        removed_count,
        modified_count,
        unchanged_count,
        entry_diffs,
        locale_coverage_diffs,
        audit_diff,
        diff_blake3_hex: String::new(),
    };
    diff.diff_blake3_hex = compute_diff_blake3_hex(&diff);
    Ok(diff)
}

pub fn parse_narrative_media_bundle_snapshot_str(
    input: &str,
) -> Result<NarrativeMediaBundleSnapshot, String> {
    if input.len() > NARRATIVE_MEDIA_BUNDLE_MAX_PAYLOAD_BYTES {
        return Err(format!(
            "snapshot payload size {} exceeds limit {NARRATIVE_MEDIA_BUNDLE_MAX_PAYLOAD_BYTES}",
            input.len()
        ));
    }
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(String::from("snapshot payload is empty"));
    }
    let snapshot = if trimmed.starts_with('{') {
        parse_snapshot_json(trimmed)?
    } else {
        parse_snapshot_ron(trimmed)?
    };
    snapshot.verify_integrity()?;
    Ok(snapshot)
}

fn run_inspect_cli(args: &[String]) -> Result<String, HubError> {
    let format_hint = detect_requested_format(args);
    let mut store_dir: Option<PathBuf> = None;
    let mut format = NarrativeMediaBundleOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;
    let mut idx = 0;

    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--help" || arg == "-h" {
            return Ok(narrative_media_bundle_usage_text());
        } else if arg == "--store" {
            let value = take_flag_value(args, idx, "--store", format_hint)?;
            store_dir = Some(PathBuf::from(value));
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--store=") {
            store_dir = Some(PathBuf::from(value));
            idx += 1;
        } else if arg == "--format" {
            let value = take_flag_value(args, idx, "--format", format_hint)?;
            format = NarrativeMediaBundleOutputFormat::parse(value).map_err(|msg| {
                bundle_failed_error("NARRATIVE_MEDIA_BUNDLE_INVALID_FORMAT", format_hint, &msg)
            })?;
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--format=") {
            format = NarrativeMediaBundleOutputFormat::parse(value).map_err(|msg| {
                bundle_failed_error("NARRATIVE_MEDIA_BUNDLE_INVALID_FORMAT", format_hint, &msg)
            })?;
            idx += 1;
        } else if arg == "--json" {
            format = NarrativeMediaBundleOutputFormat::Json;
            idx += 1;
        } else if arg == "--ron" {
            format = NarrativeMediaBundleOutputFormat::Ron;
            idx += 1;
        } else if arg == "--out" {
            let value = take_flag_value(args, idx, "--out", format_hint)?;
            out_path = Some(PathBuf::from(value));
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--out=") {
            out_path = Some(PathBuf::from(value));
            idx += 1;
        } else if arg.starts_with('-') {
            return Err(bundle_failed_error(
                "NARRATIVE_MEDIA_BUNDLE_UNKNOWN_FLAG",
                format,
                &format!("unknown flag `{arg}` for `narrative-media-bundle inspect`"),
            ));
        } else if store_dir.is_none() {
            store_dir = Some(PathBuf::from(arg));
            idx += 1;
        } else {
            return Err(bundle_failed_error(
                "NARRATIVE_MEDIA_BUNDLE_UNEXPECTED_ARG",
                format,
                &format!(
                    "unexpected positional argument `{arg}` for `narrative-media-bundle inspect`"
                ),
            ));
        }
    }

    let Some(store_dir) = store_dir else {
        return Err(bundle_failed_error(
            "NARRATIVE_MEDIA_BUNDLE_MISSING_STORE",
            format,
            "missing `<store_dir>` or `--store <store_dir>` for `narrative-media-bundle inspect`",
        ));
    };

    let options = NarrativeMediaBundleInspectOptions {
        store_dir,
        format,
        out_path: out_path.clone(),
    };
    let report = inspect_narrative_media_bundle_cli(&options)?;
    let rendered = render_inspect_report(&report, format);
    write_optional_out_file(out_path.as_deref(), &rendered, format)?;

    if report.integrity_status == NarrativeMediaBundleIntegrityStatus::Corrupted {
        return Err(HubError::NarrativeMediaBundleCorrupted {
            code: "NARRATIVE_MEDIA_BUNDLE_CORRUPTED",
            report: rendered,
        });
    }
    Ok(rendered)
}

fn run_diff_cli(args: &[String]) -> Result<String, HubError> {
    let format_hint = detect_requested_format(args);
    let mut store_dir: Option<PathBuf> = None;
    let mut from_seq: Option<u64> = None;
    let mut to_seq: Option<u64> = None;
    let mut format = NarrativeMediaBundleOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;
    let mut idx = 0;

    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--help" || arg == "-h" {
            return Ok(narrative_media_bundle_usage_text());
        } else if arg == "--store" {
            let value = take_flag_value(args, idx, "--store", format_hint)?;
            store_dir = Some(PathBuf::from(value));
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--store=") {
            store_dir = Some(PathBuf::from(value));
            idx += 1;
        } else if arg == "--from" {
            let value = take_flag_value(args, idx, "--from", format_hint)?;
            from_seq = Some(parse_u64_flag("--from", value, format_hint)?);
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--from=") {
            from_seq = Some(parse_u64_flag("--from", value, format_hint)?);
            idx += 1;
        } else if arg == "--to" {
            let value = take_flag_value(args, idx, "--to", format_hint)?;
            to_seq = Some(parse_u64_flag("--to", value, format_hint)?);
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--to=") {
            to_seq = Some(parse_u64_flag("--to", value, format_hint)?);
            idx += 1;
        } else if arg == "--format" {
            let value = take_flag_value(args, idx, "--format", format_hint)?;
            format = NarrativeMediaBundleOutputFormat::parse(value).map_err(|msg| {
                bundle_failed_error("NARRATIVE_MEDIA_BUNDLE_INVALID_FORMAT", format_hint, &msg)
            })?;
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--format=") {
            format = NarrativeMediaBundleOutputFormat::parse(value).map_err(|msg| {
                bundle_failed_error("NARRATIVE_MEDIA_BUNDLE_INVALID_FORMAT", format_hint, &msg)
            })?;
            idx += 1;
        } else if arg == "--json" {
            format = NarrativeMediaBundleOutputFormat::Json;
            idx += 1;
        } else if arg == "--ron" {
            format = NarrativeMediaBundleOutputFormat::Ron;
            idx += 1;
        } else if arg == "--out" {
            let value = take_flag_value(args, idx, "--out", format_hint)?;
            out_path = Some(PathBuf::from(value));
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--out=") {
            out_path = Some(PathBuf::from(value));
            idx += 1;
        } else if arg.starts_with('-') {
            return Err(bundle_failed_error(
                "NARRATIVE_MEDIA_BUNDLE_UNKNOWN_FLAG",
                format,
                &format!("unknown flag `{arg}` for `narrative-media-bundle diff`"),
            ));
        } else if store_dir.is_none() {
            store_dir = Some(PathBuf::from(arg));
            idx += 1;
        } else {
            return Err(bundle_failed_error(
                "NARRATIVE_MEDIA_BUNDLE_UNEXPECTED_ARG",
                format,
                &format!(
                    "unexpected positional argument `{arg}` for `narrative-media-bundle diff`"
                ),
            ));
        }
    }

    let Some(store_dir) = store_dir else {
        return Err(bundle_failed_error(
            "NARRATIVE_MEDIA_BUNDLE_MISSING_STORE",
            format,
            "missing `<store_dir>` or `--store <store_dir>` for `narrative-media-bundle diff`",
        ));
    };
    let Some(from_seq) = from_seq else {
        return Err(bundle_failed_error(
            "NARRATIVE_MEDIA_BUNDLE_MISSING_FROM",
            format,
            "missing `--from <seq>` for `narrative-media-bundle diff`",
        ));
    };
    let Some(to_seq) = to_seq else {
        return Err(bundle_failed_error(
            "NARRATIVE_MEDIA_BUNDLE_MISSING_TO",
            format,
            "missing `--to <seq>` for `narrative-media-bundle diff`",
        ));
    };

    let options = NarrativeMediaBundleDiffOptions {
        store_dir,
        from_seq,
        to_seq,
        format,
        out_path: out_path.clone(),
    };
    let report = diff_narrative_media_bundle_cli(&options)?;
    let rendered = render_diff_report(&report, format);
    write_optional_out_file(out_path.as_deref(), &rendered, format)?;
    Ok(rendered)
}

fn run_recover_cli(args: &[String]) -> Result<String, HubError> {
    let format_hint = detect_requested_format(args);
    let mut store_dir: Option<PathBuf> = None;
    let mut dry_run = false;
    let mut max_quarantine = NARRATIVE_MEDIA_BUNDLE_DEFAULT_MAX_QUARANTINE;
    let mut format = NarrativeMediaBundleOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;
    let mut idx = 0;

    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--help" || arg == "-h" {
            return Ok(narrative_media_bundle_usage_text());
        } else if arg == "--store" {
            let value = take_flag_value(args, idx, "--store", format_hint)?;
            store_dir = Some(PathBuf::from(value));
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--store=") {
            store_dir = Some(PathBuf::from(value));
            idx += 1;
        } else if arg == "--dry-run" {
            dry_run = true;
            idx += 1;
        } else if arg == "--max-quarantine" {
            let value = take_flag_value(args, idx, "--max-quarantine", format_hint)?;
            max_quarantine = parse_usize_flag("--max-quarantine", value, format_hint)?;
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--max-quarantine=") {
            max_quarantine = parse_usize_flag("--max-quarantine", value, format_hint)?;
            idx += 1;
        } else if arg == "--format" {
            let value = take_flag_value(args, idx, "--format", format_hint)?;
            format = NarrativeMediaBundleOutputFormat::parse(value).map_err(|msg| {
                bundle_failed_error("NARRATIVE_MEDIA_BUNDLE_INVALID_FORMAT", format_hint, &msg)
            })?;
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--format=") {
            format = NarrativeMediaBundleOutputFormat::parse(value).map_err(|msg| {
                bundle_failed_error("NARRATIVE_MEDIA_BUNDLE_INVALID_FORMAT", format_hint, &msg)
            })?;
            idx += 1;
        } else if arg == "--json" {
            format = NarrativeMediaBundleOutputFormat::Json;
            idx += 1;
        } else if arg == "--ron" {
            format = NarrativeMediaBundleOutputFormat::Ron;
            idx += 1;
        } else if arg == "--out" {
            let value = take_flag_value(args, idx, "--out", format_hint)?;
            out_path = Some(PathBuf::from(value));
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--out=") {
            out_path = Some(PathBuf::from(value));
            idx += 1;
        } else if arg.starts_with('-') {
            return Err(bundle_failed_error(
                "NARRATIVE_MEDIA_BUNDLE_UNKNOWN_FLAG",
                format,
                &format!("unknown flag `{arg}` for `narrative-media-bundle recover`"),
            ));
        } else if store_dir.is_none() {
            store_dir = Some(PathBuf::from(arg));
            idx += 1;
        } else {
            return Err(bundle_failed_error(
                "NARRATIVE_MEDIA_BUNDLE_UNEXPECTED_ARG",
                format,
                &format!(
                    "unexpected positional argument `{arg}` for `narrative-media-bundle recover`"
                ),
            ));
        }
    }

    let Some(store_dir) = store_dir else {
        return Err(bundle_failed_error(
            "NARRATIVE_MEDIA_BUNDLE_MISSING_STORE",
            format,
            "missing `<store_dir>` or `--store <store_dir>` for `narrative-media-bundle recover`",
        ));
    };

    let options = NarrativeMediaBundleRecoverOptions {
        store_dir,
        dry_run,
        max_quarantine,
        format,
        out_path: out_path.clone(),
    };
    let report = recover_narrative_media_bundle_cli(&options)?;
    let rendered = render_recover_report(&report, format);
    write_optional_out_file(out_path.as_deref(), &rendered, format)?;

    if report.integrity_status == NarrativeMediaBundleIntegrityStatus::Corrupted {
        return Err(HubError::NarrativeMediaBundleCorrupted {
            code: "NARRATIVE_MEDIA_BUNDLE_CORRUPTED",
            report: rendered,
        });
    }
    Ok(rendered)
}

fn run_rollback_cli(args: &[String]) -> Result<String, HubError> {
    let format_hint = detect_requested_format(args);
    let mut store_dir: Option<PathBuf> = None;
    let mut target_seq: Option<u64> = None;
    let mut dry_run = false;
    let mut format = NarrativeMediaBundleOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;
    let mut idx = 0;

    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--help" || arg == "-h" {
            return Ok(narrative_media_bundle_usage_text());
        } else if arg == "--store" {
            let value = take_flag_value(args, idx, "--store", format_hint)?;
            store_dir = Some(PathBuf::from(value));
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--store=") {
            store_dir = Some(PathBuf::from(value));
            idx += 1;
        } else if arg == "--to" {
            let value = take_flag_value(args, idx, "--to", format_hint)?;
            target_seq = Some(parse_u64_flag("--to", value, format_hint)?);
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--to=") {
            target_seq = Some(parse_u64_flag("--to", value, format_hint)?);
            idx += 1;
        } else if arg == "--dry-run" {
            dry_run = true;
            idx += 1;
        } else if arg == "--format" {
            let value = take_flag_value(args, idx, "--format", format_hint)?;
            format = NarrativeMediaBundleOutputFormat::parse(value).map_err(|msg| {
                bundle_failed_error("NARRATIVE_MEDIA_BUNDLE_INVALID_FORMAT", format_hint, &msg)
            })?;
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--format=") {
            format = NarrativeMediaBundleOutputFormat::parse(value).map_err(|msg| {
                bundle_failed_error("NARRATIVE_MEDIA_BUNDLE_INVALID_FORMAT", format_hint, &msg)
            })?;
            idx += 1;
        } else if arg == "--json" {
            format = NarrativeMediaBundleOutputFormat::Json;
            idx += 1;
        } else if arg == "--ron" {
            format = NarrativeMediaBundleOutputFormat::Ron;
            idx += 1;
        } else if arg == "--out" {
            let value = take_flag_value(args, idx, "--out", format_hint)?;
            out_path = Some(PathBuf::from(value));
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--out=") {
            out_path = Some(PathBuf::from(value));
            idx += 1;
        } else if arg.starts_with('-') {
            return Err(bundle_failed_error(
                "NARRATIVE_MEDIA_BUNDLE_UNKNOWN_FLAG",
                format,
                &format!("unknown flag `{arg}` for `narrative-media-bundle rollback`"),
            ));
        } else if store_dir.is_none() {
            store_dir = Some(PathBuf::from(arg));
            idx += 1;
        } else {
            return Err(bundle_failed_error(
                "NARRATIVE_MEDIA_BUNDLE_UNEXPECTED_ARG",
                format,
                &format!(
                    "unexpected positional argument `{arg}` for `narrative-media-bundle rollback`"
                ),
            ));
        }
    }

    let Some(store_dir) = store_dir else {
        return Err(bundle_failed_error(
            "NARRATIVE_MEDIA_BUNDLE_MISSING_STORE",
            format,
            "missing `<store_dir>` or `--store <store_dir>` for `narrative-media-bundle rollback`",
        ));
    };
    let Some(target_seq) = target_seq else {
        return Err(bundle_failed_error(
            "NARRATIVE_MEDIA_BUNDLE_MISSING_TO",
            format,
            "missing `--to <seq>` for `narrative-media-bundle rollback`",
        ));
    };

    let options = NarrativeMediaBundleRollbackOptions {
        store_dir,
        target_seq,
        dry_run,
        format,
        out_path: out_path.clone(),
    };
    let report = rollback_narrative_media_bundle_cli(&options)?;
    let rendered = render_rollback_report(&report, format);
    write_optional_out_file(out_path.as_deref(), &rendered, format)?;
    Ok(rendered)
}

fn load_sequence_for_cli(
    store_dir: &Path,
    sequence: u64,
    format: NarrativeMediaBundleOutputFormat,
) -> Result<NarrativeMediaBundleSnapshot, HubError> {
    let history_path = store_dir
        .join(NARRATIVE_MEDIA_BUNDLE_HISTORY_DIR_NAME)
        .join(narrative_media_bundle_history_file_name(sequence));
    if history_path.exists() {
        return read_and_verify_snapshot_file(&history_path, Some(sequence)).map_err(|err| {
            bundle_corrupted_error(
                "NARRATIVE_MEDIA_BUNDLE_SNAPSHOT_CORRUPTED",
                format,
                &format!("history snapshot seq {sequence} corrupted: {err}"),
            )
        });
    }

    let active_path = store_dir.join(NARRATIVE_MEDIA_BUNDLE_ACTIVE_FILE_NAME);
    if active_path.exists() {
        match read_and_verify_snapshot_file(&active_path, None) {
            Ok(active) if active.snapshot_seq == sequence => return Ok(active),
            Ok(_) => {}
            Err(err) => {
                return Err(bundle_corrupted_error(
                    "NARRATIVE_MEDIA_BUNDLE_ACTIVE_CORRUPTED",
                    format,
                    &format!("active snapshot corrupted while resolving seq {sequence}: {err}"),
                ));
            }
        }
    }

    Err(bundle_not_found_error(
        "NARRATIVE_MEDIA_BUNDLE_NOT_FOUND",
        format,
        &format!(
            "snapshot sequence {sequence} not found in `{}`",
            normalize_display_path(store_dir)
        ),
    ))
}

fn resolve_store_dir(root_or_store_dir: &Path) -> PathBuf {
    let direct_active = root_or_store_dir.join(NARRATIVE_MEDIA_BUNDLE_ACTIVE_FILE_NAME);
    let direct_history = root_or_store_dir.join(NARRATIVE_MEDIA_BUNDLE_HISTORY_DIR_NAME);
    if direct_active.exists() || direct_history.is_dir() {
        return root_or_store_dir.to_path_buf();
    }
    let nested = root_or_store_dir.join(NARRATIVE_MEDIA_BUNDLE_STORE_DIR_NAME);
    if nested.is_dir() {
        return nested;
    }
    root_or_store_dir.to_path_buf()
}

fn resolve_existing_store_dir(
    root_or_store_dir: &Path,
    format: NarrativeMediaBundleOutputFormat,
) -> Result<PathBuf, HubError> {
    let raw_str = root_or_store_dir.to_string_lossy();
    if raw_str.trim().is_empty() || raw_str.contains('\0') {
        return Err(bundle_failed_error(
            "NARRATIVE_MEDIA_BUNDLE_INVALID_STORE_PATH",
            format,
            "store directory path must not be empty or contain NUL bytes",
        ));
    }
    let candidate = resolve_store_dir(root_or_store_dir);
    if !candidate.exists() {
        return Err(bundle_not_found_error(
            "NARRATIVE_MEDIA_BUNDLE_STORE_NOT_FOUND",
            format,
            &format!(
                "narrative media bundle store directory `{}` does not exist",
                normalize_display_path(&candidate)
            ),
        ));
    }
    if !candidate.is_dir() {
        return Err(bundle_failed_error(
            "NARRATIVE_MEDIA_BUNDLE_STORE_NOT_DIR",
            format,
            &format!(
                "path `{}` is not a directory",
                normalize_display_path(&candidate)
            ),
        ));
    }
    Ok(candidate)
}

fn read_and_verify_snapshot_file(
    path: &Path,
    expected_seq: Option<u64>,
) -> Result<NarrativeMediaBundleSnapshot, String> {
    let meta =
        fs::metadata(path).map_err(|err| format!("failed to stat `{}`: {err}", path.display()))?;
    if meta.len() > u64::try_from(NARRATIVE_MEDIA_BUNDLE_MAX_PAYLOAD_BYTES).unwrap_or(u64::MAX) {
        return Err(format!(
            "file `{}` size {} exceeds limit {NARRATIVE_MEDIA_BUNDLE_MAX_PAYLOAD_BYTES}",
            path.display(),
            meta.len()
        ));
    }
    let bytes =
        fs::read(path).map_err(|err| format!("failed to read `{}`: {err}", path.display()))?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|err| format!("invalid UTF-8 in `{}`: {err}", path.display()))?;
    let snapshot = parse_narrative_media_bundle_snapshot_str(text)?;
    if let Some(seq) = expected_seq
        && snapshot.snapshot_seq != seq
    {
        return Err(format!(
            "snapshot sequence mismatch in `{}`: expected {seq}, found {}",
            path.display(),
            snapshot.snapshot_seq
        ));
    }
    Ok(snapshot)
}

fn backup_path_for(target: &Path) -> PathBuf {
    let mut os = target.as_os_str().to_os_string();
    os.push(NARRATIVE_MEDIA_BUNDLE_BACKUP_SUFFIX);
    PathBuf::from(os)
}

fn unique_temp_path(target: &Path) -> PathBuf {
    let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let mut os = target.as_os_str().to_os_string();
    os.push(format!(".{pid}.{seq}{NARRATIVE_MEDIA_BUNDLE_TEMP_SUFFIX}"));
    PathBuf::from(os)
}

fn atomic_write_and_verify(
    target: &Path,
    bytes: &[u8],
    expected_seq: Option<u64>,
) -> Result<(), String> {
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)
            .map_err(|err| format!("failed to create directory `{}`: {err}", parent.display()))?;
    }
    let tmp = unique_temp_path(target);
    let write_res = (|| -> Result<(), String> {
        let mut file = fs::File::create(&tmp)
            .map_err(|err| format!("failed to create temp file `{}`: {err}", tmp.display()))?;
        file.write_all(bytes)
            .map_err(|err| format!("failed to write temp file `{}`: {err}", tmp.display()))?;
        file.sync_all()
            .map_err(|err| format!("failed to sync temp file `{}`: {err}", tmp.display()))?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }

    if let Err(err) = fs::rename(&tmp, target) {
        let _ = fs::remove_file(&tmp);
        return Err(format!(
            "failed to rename `{}` -> `{}`: {err}",
            tmp.display(),
            target.display()
        ));
    }

    read_and_verify_snapshot_file(target, expected_seq)?;
    Ok(())
}

fn atomic_write_with_backup_and_verify(
    target: &Path,
    bytes: &[u8],
    expected_seq: u64,
    expected_digest_hex: &str,
) -> Result<(), String> {
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)
            .map_err(|err| format!("failed to create directory `{}`: {err}", parent.display()))?;
    }
    let backup = backup_path_for(target);
    let had_existing = target.exists();
    if had_existing {
        fs::copy(target, &backup).map_err(|err| {
            format!(
                "failed to create backup `{}` from `{}`: {err}",
                backup.display(),
                target.display()
            )
        })?;
    }

    let tmp = unique_temp_path(target);
    let write_res = (|| -> Result<(), String> {
        let mut file = fs::File::create(&tmp)
            .map_err(|err| format!("failed to create temp file `{}`: {err}", tmp.display()))?;
        file.write_all(bytes)
            .map_err(|err| format!("failed to write temp file `{}`: {err}", tmp.display()))?;
        file.sync_all()
            .map_err(|err| format!("failed to sync temp file `{}`: {err}", tmp.display()))?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        if had_existing {
            let _ = fs::remove_file(&backup);
        }
        return Err(err);
    }

    if let Err(err) = fs::rename(&tmp, target) {
        let _ = fs::remove_file(&tmp);
        if had_existing && backup.exists() {
            let _ = fs::copy(&backup, target);
            let _ = fs::remove_file(&backup);
        }
        return Err(format!(
            "failed to replace `{}` atomically: {err}",
            target.display()
        ));
    }

    match read_and_verify_snapshot_file(target, Some(expected_seq)) {
        Ok(verified) if verified.content_blake3_hex == expected_digest_hex => {
            if backup.exists() {
                let _ = fs::remove_file(&backup);
            }
            Ok(())
        }
        Ok(verified) => {
            if had_existing && backup.exists() {
                let _ = fs::copy(&backup, target);
                let _ = fs::remove_file(&backup);
            }
            Err(format!(
                "post-write verification digest mismatch on `{}`: expected `{expected_digest_hex}`, got `{}`",
                target.display(),
                verified.content_blake3_hex
            ))
        }
        Err(err) => {
            if had_existing && backup.exists() {
                let _ = fs::copy(&backup, target);
                let _ = fs::remove_file(&backup);
            }
            Err(format!(
                "post-write verification failed on `{}`: {err}",
                target.display()
            ))
        }
    }
}

fn prune_history_files(history_dir: &Path, max_history: usize) -> Result<Vec<u64>, String> {
    if !history_dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut seqs: Vec<(u64, PathBuf)> = Vec::new();
    let dir_iter = fs::read_dir(history_dir).map_err(|err| {
        format!(
            "failed to read history dir `{}`: {err}",
            history_dir.display()
        )
    })?;
    for entry in dir_iter {
        let entry = entry.map_err(|err| format!("failed to iterate history dir: {err}"))?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if let Some(seq) = parse_narrative_media_bundle_history_sequence(name) {
            seqs.push((seq, path));
        }
    }
    seqs.sort_by_key(|(seq, _)| *seq);

    let mut pruned = Vec::new();
    if seqs.len() > max_history {
        let drop_count = seqs.len() - max_history;
        for (seq, path) in seqs.into_iter().take(drop_count) {
            fs::remove_file(&path)
                .map_err(|err| format!("failed to prune `{}`: {err}", path.display()))?;
            pruned.push(seq);
        }
    }
    Ok(pruned)
}

fn quarantine_file_into(
    source: &Path,
    quarantine_dir: &Path,
    quarantine_file_name: &str,
) -> Result<(), String> {
    fs::create_dir_all(quarantine_dir).map_err(|err| {
        format!(
            "failed to create quarantine dir `{}`: {err}",
            quarantine_dir.display()
        )
    })?;
    let dest = quarantine_dir.join(quarantine_file_name);
    if fs::rename(source, &dest).is_err() {
        fs::copy(source, &dest).map_err(|err| {
            format!(
                "failed to copy `{}` to quarantine `{}`: {err}",
                source.display(),
                dest.display()
            )
        })?;
        fs::remove_file(source).map_err(|err| {
            format!(
                "failed to remove `{}` after quarantine: {err}",
                source.display()
            )
        })?;
    }
    Ok(())
}

fn prune_quarantine_files(
    quarantine_dir: &Path,
    max_quarantine: usize,
) -> Result<Vec<String>, String> {
    if !quarantine_dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut files: Vec<(String, PathBuf)> = Vec::new();
    let dir_iter = fs::read_dir(quarantine_dir).map_err(|err| {
        format!(
            "failed to read quarantine dir `{}`: {err}",
            quarantine_dir.display()
        )
    })?;
    for entry in dir_iter {
        let entry = entry.map_err(|err| format!("failed to iterate quarantine dir: {err}"))?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
            files.push((name.to_owned(), path));
        }
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut pruned = Vec::new();
    if files.len() > max_quarantine {
        let drop_count = files.len() - max_quarantine;
        for (name, path) in files.into_iter().take(drop_count) {
            fs::remove_file(&path)
                .map_err(|err| format!("failed to prune quarantine `{}`: {err}", path.display()))?;
            pruned.push(name);
        }
    }
    Ok(pruned)
}

fn list_quarantine_file_names(store_dir: &Path) -> Vec<String> {
    let quarantine_dir = store_dir.join(NARRATIVE_MEDIA_BUNDLE_QUARANTINE_DIR_NAME);
    let Ok(dir_iter) = fs::read_dir(&quarantine_dir) else {
        return Vec::new();
    };
    let mut names = Vec::new();
    for entry in dir_iter.flatten() {
        let path = entry.path();
        if path.is_file()
            && let Some(name) = path.file_name().and_then(|n| n.to_str())
        {
            names.push(name.to_owned());
        }
    }
    names.sort();
    names
}

fn collect_temp_file_names(dir: &Path, prefix: &str) -> Vec<String> {
    let Ok(dir_iter) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in dir_iter.flatten() {
        let path = entry.path();
        if path.is_file()
            && let Some(name) = path.file_name().and_then(|n| n.to_str())
            && name.ends_with(NARRATIVE_MEDIA_BUNDLE_TEMP_SUFFIX)
        {
            if prefix.is_empty() {
                out.push(name.to_owned());
            } else {
                out.push(format!("{prefix}/{name}"));
            }
        }
    }
    out.sort();
    out
}

fn compute_locale_metrics_map(
    snapshot: &NarrativeMediaBundleSnapshot,
    locales: &BTreeSet<String>,
) -> BTreeMap<String, NarrativeMediaBundleLocaleMetrics> {
    let all_lines = snapshot.all_line_keys();
    let total_lines = all_lines.len();

    let mut vo_lines: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    let mut sub_lines: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    let mut total_vo_bytes: BTreeMap<&str, u64> = BTreeMap::new();
    let mut total_vo_duration: BTreeMap<&str, u64> = BTreeMap::new();
    let mut total_sub_cues: BTreeMap<&str, u64> = BTreeMap::new();
    let mut total_lip_cues: BTreeMap<&str, u64> = BTreeMap::new();
    let mut failed_counts: BTreeMap<&str, usize> = BTreeMap::new();
    let mut warning_counts: BTreeMap<&str, usize> = BTreeMap::new();

    for entry in &snapshot.entries {
        let loc = entry.locale_tag.as_str();
        if entry.has_voiceover() {
            vo_lines
                .entry(loc)
                .or_default()
                .insert(entry.line_key.as_str());
            let bytes = total_vo_bytes.entry(loc).or_insert(0);
            *bytes = bytes.saturating_add(entry.voiceover_byte_size);
            let dur = total_vo_duration.entry(loc).or_insert(0);
            *dur = dur.saturating_add(u64::from(entry.voiceover_duration_ms));
        }
        if entry.has_subtitle() {
            sub_lines
                .entry(loc)
                .or_default()
                .insert(entry.line_key.as_str());
        }
        let sub_cues = total_sub_cues.entry(loc).or_insert(0);
        *sub_cues = sub_cues.saturating_add(u64::from(entry.subtitle_cue_count));
        let lip_cues = total_lip_cues.entry(loc).or_insert(0);
        *lip_cues = lip_cues.saturating_add(u64::from(entry.lip_sync_cue_count));

        match entry.audit_status {
            NarrativeMediaBundleAuditStatus::Failed => {
                *failed_counts.entry(loc).or_insert(0) += 1;
            }
            NarrativeMediaBundleAuditStatus::Warning => {
                *warning_counts.entry(loc).or_insert(0) += 1;
            }
            NarrativeMediaBundleAuditStatus::Passed | NarrativeMediaBundleAuditStatus::Pending => {}
        }
    }

    let mut out = BTreeMap::new();
    for locale in locales {
        let loc = locale.as_str();
        let voiceover_covered_lines = vo_lines.get(loc).map_or(0, BTreeSet::len);
        let subtitle_covered_lines = sub_lines.get(loc).map_or(0, BTreeSet::len);
        let voiceover_coverage_bps = compute_bps(voiceover_covered_lines, total_lines);
        let subtitle_coverage_bps = compute_bps(subtitle_covered_lines, total_lines);
        out.insert(
            locale.clone(),
            NarrativeMediaBundleLocaleMetrics {
                locale_tag: locale.clone(),
                total_lines,
                voiceover_covered_lines,
                subtitle_covered_lines,
                voiceover_coverage_bps,
                subtitle_coverage_bps,
                total_voiceover_bytes: total_vo_bytes.get(loc).copied().unwrap_or(0),
                total_voiceover_duration_ms: total_vo_duration.get(loc).copied().unwrap_or(0),
                total_subtitle_cues: total_sub_cues.get(loc).copied().unwrap_or(0),
                total_lip_sync_cues: total_lip_cues.get(loc).copied().unwrap_or(0),
                audit_failed_entries: failed_counts.get(loc).copied().unwrap_or(0),
                audit_warning_entries: warning_counts.get(loc).copied().unwrap_or(0),
            },
        );
    }
    out
}

fn compute_locale_coverage_gaps(
    snapshot: &NarrativeMediaBundleSnapshot,
) -> BTreeMap<String, NarrativeMediaBundleLocaleGap> {
    let all_lines = snapshot.all_line_keys();
    let total_lines = all_lines.len();

    let mut vo_lines: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    let mut sub_lines: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    let mut failed_counts: BTreeMap<&str, usize> = BTreeMap::new();
    let mut warning_counts: BTreeMap<&str, usize> = BTreeMap::new();

    for entry in &snapshot.entries {
        let loc = entry.locale_tag.as_str();
        if entry.has_voiceover() {
            vo_lines
                .entry(loc)
                .or_default()
                .insert(entry.line_key.as_str());
        }
        if entry.has_subtitle() {
            sub_lines
                .entry(loc)
                .or_default()
                .insert(entry.line_key.as_str());
        }
        match entry.audit_status {
            NarrativeMediaBundleAuditStatus::Failed => {
                *failed_counts.entry(loc).or_insert(0) += 1;
            }
            NarrativeMediaBundleAuditStatus::Warning => {
                *warning_counts.entry(loc).or_insert(0) += 1;
            }
            NarrativeMediaBundleAuditStatus::Passed | NarrativeMediaBundleAuditStatus::Pending => {}
        }
    }

    let mut gaps = BTreeMap::new();
    for locale in &snapshot.supported_locales {
        let loc = locale.as_str();
        let covered_vo = vo_lines.get(loc);
        let covered_sub = sub_lines.get(loc);
        let missing_voiceover_lines: Vec<String> = all_lines
            .iter()
            .filter(|line| !covered_vo.is_some_and(|set| set.contains(line.as_str())))
            .cloned()
            .collect();
        let missing_subtitle_lines: Vec<String> = all_lines
            .iter()
            .filter(|line| !covered_sub.is_some_and(|set| set.contains(line.as_str())))
            .cloned()
            .collect();
        gaps.insert(
            locale.clone(),
            NarrativeMediaBundleLocaleGap {
                locale_tag: locale.clone(),
                total_lines,
                missing_voiceover_count: missing_voiceover_lines.len(),
                missing_subtitle_count: missing_subtitle_lines.len(),
                missing_voiceover_lines,
                missing_subtitle_lines,
                audit_failed_entries: failed_counts.get(loc).copied().unwrap_or(0),
                audit_warning_entries: warning_counts.get(loc).copied().unwrap_or(0),
            },
        );
    }
    gaps
}

fn compute_bps(covered: usize, total: usize) -> u32 {
    if total == 0 {
        return NARRATIVE_MEDIA_BUNDLE_BPS_SCALE;
    }
    let scaled = (covered as u128).saturating_mul(u128::from(NARRATIVE_MEDIA_BUNDLE_BPS_SCALE))
        / (total as u128);
    u32::try_from(scaled).unwrap_or(NARRATIVE_MEDIA_BUNDLE_BPS_SCALE)
}

fn saturating_usize_diff(after: usize, before: usize) -> i64 {
    let diff = (after as i128) - (before as i128);
    i64::try_from(diff).unwrap_or(if diff.is_negative() {
        i64::MIN
    } else {
        i64::MAX
    })
}

fn saturating_u64_diff(after: u64, before: u64) -> i64 {
    let diff = i128::from(after) - i128::from(before);
    i64::try_from(diff).unwrap_or(if diff.is_negative() {
        i64::MIN
    } else {
        i64::MAX
    })
}

fn validate_virtual_path(raw_path: &str) -> Result<String, String> {
    if raw_path.is_empty() {
        return Err(String::from("virtual path must not be empty"));
    }
    if raw_path.len() > MAX_VIRTUAL_PATH_LEN {
        return Err(format!(
            "virtual path exceeds max length {MAX_VIRTUAL_PATH_LEN}"
        ));
    }
    if raw_path.contains('\\') {
        return Err(String::from("backslashes are forbidden in virtual paths"));
    }
    if raw_path.starts_with('/') || raw_path.ends_with('/') {
        return Err(String::from("leading or trailing `/` is forbidden"));
    }
    if raw_path.chars().any(|ch| ch.is_control() || ch == '\0') {
        return Err(String::from("control characters are forbidden"));
    }
    if raw_path.contains(':') {
        return Err(String::from("drive letters or `:` are forbidden"));
    }

    let mut segments = Vec::new();
    for segment in raw_path.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(format!("forbidden path segment `{segment}`"));
        }
        segments.push(segment);
    }

    let normalized = segments.join("/");
    for prefix in RESERVED_VIRTUAL_PATH_PREFIXES {
        if normalized.starts_with(prefix) {
            return Err(format!("reserved virtual path prefix `{prefix}`"));
        }
    }
    Ok(normalized)
}

fn validate_bundle_version(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_BUNDLE_VERSION_LEN {
        return Err(format!(
            "bundle_version length must be in 1..={MAX_BUNDLE_VERSION_LEN}"
        ));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+' | b'_'))
    {
        return Err(String::from(
            "bundle_version must contain only ASCII alphanumeric or `.`, `-`, `+`, `_`",
        ));
    }
    Ok(trimmed.to_owned())
}

fn validate_identifier(field: &str, raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > NARRATIVE_MEDIA_BUNDLE_MAX_ID_LEN {
        return Err(format!(
            "{field} length must be in 1..={NARRATIVE_MEDIA_BUNDLE_MAX_ID_LEN}"
        ));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':' | b'/'))
    {
        return Err(format!(
            "{field} must contain only ASCII alphanumeric or `_`, `-`, `.`, `:`, `/`"
        ));
    }
    Ok(trimmed.to_owned())
}

fn normalize_locale_field(field: &str, raw: &str) -> Result<String, String> {
    normalize_locale_tag(raw).map_err(|err| format!("invalid locale `{raw}` in `{field}`: {err}"))
}

fn validate_digest_hex(field: &str, value: &str) -> Result<(), String> {
    if value.len() != DIGEST_HEX_LEN
        || !value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(format!(
            "invalid 64-char lowercase hex digest in `{field}`: `{value}`"
        ));
    }
    Ok(())
}

fn validate_tags(tags: &BTreeSet<String>) -> Result<(), String> {
    if tags.len() > MAX_TAG_COUNT {
        return Err(format!(
            "tags count {} exceeds limit {MAX_TAG_COUNT}",
            tags.len()
        ));
    }
    for tag in tags {
        if tag.is_empty() || tag.len() > MAX_TAG_LEN {
            return Err(format!("tag length must be in 1..={MAX_TAG_LEN}"));
        }
        if tag.chars().any(char::is_control) {
            return Err(String::from("tag must not contain control characters"));
        }
    }
    Ok(())
}

fn validate_metadata(metadata: &BTreeMap<String, String>) -> Result<(), String> {
    if metadata.len() > MAX_METADATA_COUNT {
        return Err(format!(
            "metadata count {} exceeds limit {MAX_METADATA_COUNT}",
            metadata.len()
        ));
    }
    for (key, value) in metadata {
        if key.is_empty() || key.len() > MAX_METADATA_KEY_LEN {
            return Err(format!(
                "metadata key length must be in 1..={MAX_METADATA_KEY_LEN}"
            ));
        }
        if value.len() > MAX_METADATA_VALUE_LEN {
            return Err(format!(
                "metadata value length must be <= {MAX_METADATA_VALUE_LEN}"
            ));
        }
        if key.chars().any(char::is_control) || value.chars().any(char::is_control) {
            return Err(String::from(
                "metadata key/value must not contain control characters",
            ));
        }
    }
    Ok(())
}

fn blake3_hex(bytes: &[u8]) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(bytes);
    hash_to_hex(&hasher.finalize())
}

fn encode_len(out: &mut Vec<u8>, len: usize) {
    encode_u64(out, u64::try_from(len).unwrap_or(u64::MAX));
}

fn encode_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn encode_i32(out: &mut Vec<u8>, value: i32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn encode_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn encode_i64(out: &mut Vec<u8>, value: i64) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn encode_str(out: &mut Vec<u8>, value: &str) {
    encode_len(out, value.len());
    out.extend_from_slice(value.as_bytes());
}

fn encode_opt_str(out: &mut Vec<u8>, value: Option<&str>) {
    match value {
        Some(s) => {
            out.push(1);
            encode_str(out, s);
        }
        None => out.push(0),
    }
}

fn encode_entry(out: &mut Vec<u8>, entry: &NarrativeMediaBundleEntry) {
    encode_str(out, &entry.line_key);
    encode_str(out, &entry.scene_id);
    encode_str(out, &entry.locale_tag);
    out.push(entry.origin.tier.digest_tag());
    encode_str(out, &entry.origin.mount_id);
    encode_i32(out, entry.origin.priority);
    encode_opt_str(out, entry.voiceover_audio_path.as_deref());
    encode_opt_str(out, entry.voiceover_blake3_hex.as_deref());
    encode_u64(out, entry.voiceover_byte_size);
    encode_u32(out, entry.voiceover_duration_ms);
    encode_opt_str(out, entry.subtitle_key.as_deref());
    encode_u32(out, entry.subtitle_cue_count);
    encode_u32(out, entry.lip_sync_cue_count);
    out.push(entry.audit_status.digest_tag());
    out.push(u8::from(entry.has_same_priority_conflict));
}

fn encode_audit_summary(out: &mut Vec<u8>, summary: &NarrativeMediaBundleAuditSummary) {
    out.push(summary.status.digest_tag());
    encode_u32(out, summary.info_count);
    encode_u32(out, summary.warning_count);
    encode_u32(out, summary.error_count);
    encode_u32(out, summary.orphan_audio_asset_count);
    encode_u32(out, summary.same_priority_conflict_count);
    encode_u32(out, summary.timecode_error_count);
}

fn compute_diff_blake3_hex(diff: &NarrativeMediaBundleDiff) -> String {
    let mut scratch = Vec::with_capacity(512);
    scratch.extend_from_slice(NARRATIVE_MEDIA_BUNDLE_DIFF_DIGEST_DOMAIN);
    encode_u64(&mut scratch, diff.from_seq);
    encode_u64(&mut scratch, diff.to_seq);
    encode_str(&mut scratch, &diff.from_bundle_version);
    encode_str(&mut scratch, &diff.to_bundle_version);
    scratch.push(u8::from(diff.bundle_version_changed));
    encode_str(&mut scratch, &diff.from_catalog_blake3_hex);
    encode_str(&mut scratch, &diff.to_catalog_blake3_hex);

    encode_len(&mut scratch, diff.added_locales.len());
    for loc in &diff.added_locales {
        encode_str(&mut scratch, loc);
    }
    encode_len(&mut scratch, diff.removed_locales.len());
    for loc in &diff.removed_locales {
        encode_str(&mut scratch, loc);
    }

    encode_len(&mut scratch, diff.added_count);
    encode_len(&mut scratch, diff.removed_count);
    encode_len(&mut scratch, diff.modified_count);
    encode_len(&mut scratch, diff.unchanged_count);

    encode_len(&mut scratch, diff.entry_diffs.len());
    for item in &diff.entry_diffs {
        encode_str(&mut scratch, &item.line_key);
        encode_str(&mut scratch, &item.locale_tag);
        scratch.push(item.kind.digest_tag());
        match &item.before {
            Some(entry) => {
                scratch.push(1);
                encode_entry(&mut scratch, entry);
            }
            None => scratch.push(0),
        }
        match &item.after {
            Some(entry) => {
                scratch.push(1);
                encode_entry(&mut scratch, entry);
            }
            None => scratch.push(0),
        }
    }

    encode_len(&mut scratch, diff.locale_coverage_diffs.len());
    for (loc, cov) in &diff.locale_coverage_diffs {
        encode_str(&mut scratch, loc);
        encode_u32(&mut scratch, cov.before_voiceover_coverage_bps);
        encode_u32(&mut scratch, cov.after_voiceover_coverage_bps);
        encode_i32(&mut scratch, cov.voiceover_coverage_bps_delta);
        encode_u32(&mut scratch, cov.before_subtitle_coverage_bps);
        encode_u32(&mut scratch, cov.after_subtitle_coverage_bps);
        encode_i32(&mut scratch, cov.subtitle_coverage_bps_delta);
        encode_i64(&mut scratch, cov.voiceover_bytes_delta);
        encode_i64(&mut scratch, cov.voiceover_duration_ms_delta);
        encode_i64(&mut scratch, cov.subtitle_cues_delta);
        encode_i64(&mut scratch, cov.lip_sync_cues_delta);
        encode_i64(&mut scratch, cov.audit_failed_delta);
        encode_i64(&mut scratch, cov.audit_warning_delta);
    }

    scratch.push(diff.audit_diff.before_status.digest_tag());
    scratch.push(diff.audit_diff.after_status.digest_tag());
    scratch.push(u8::from(diff.audit_diff.status_changed));
    encode_i64(&mut scratch, diff.audit_diff.info_delta);
    encode_i64(&mut scratch, diff.audit_diff.warning_delta);
    encode_i64(&mut scratch, diff.audit_diff.error_delta);
    encode_i64(&mut scratch, diff.audit_diff.orphan_audio_asset_delta);
    encode_i64(&mut scratch, diff.audit_diff.same_priority_conflict_delta);
    encode_i64(&mut scratch, diff.audit_diff.timecode_error_delta);

    blake3_hex(&scratch)
}

fn compute_inspect_report_digest(report: &NarrativeMediaBundleInspectReport) -> String {
    let mut scratch = Vec::with_capacity(256);
    scratch.extend_from_slice(NARRATIVE_MEDIA_BUNDLE_CLI_REPORT_DIGEST_DOMAIN);
    encode_str(&mut scratch, "inspect");
    encode_u64(&mut scratch, report.schema_version);
    encode_str(&mut scratch, report.integrity_status.as_str());
    encode_opt_str(&mut scratch, report.active_error.as_deref());
    if let Some(active) = &report.active_snapshot {
        scratch.push(1);
        encode_u64(&mut scratch, active.snapshot_seq);
        encode_str(&mut scratch, &active.content_blake3_hex);
        encode_len(&mut scratch, active.total_missing_voiceover_lines);
        encode_len(&mut scratch, active.total_missing_subtitle_lines);
    } else {
        scratch.push(0);
    }
    encode_len(&mut scratch, report.history.len());
    for item in &report.history {
        encode_u64(&mut scratch, item.sequence);
        encode_str(&mut scratch, &item.file_name);
        scratch.push(u8::from(item.valid));
        encode_opt_str(&mut scratch, item.error.as_deref());
        encode_opt_str(
            &mut scratch,
            item.summary.as_ref().map(|s| s.content_blake3_hex.as_str()),
        );
    }
    encode_len(&mut scratch, report.quarantine_files.len());
    for q in &report.quarantine_files {
        encode_str(&mut scratch, q);
    }
    encode_len(&mut scratch, report.temp_files.len());
    for t in &report.temp_files {
        encode_str(&mut scratch, t);
    }
    blake3_hex(&scratch)
}

fn compute_diff_report_digest(report: &NarrativeMediaBundleDiffReport) -> String {
    let mut scratch = Vec::with_capacity(192);
    scratch.extend_from_slice(NARRATIVE_MEDIA_BUNDLE_CLI_REPORT_DIGEST_DOMAIN);
    encode_str(&mut scratch, "diff");
    encode_u64(&mut scratch, report.schema_version);
    encode_str(&mut scratch, &report.diff.diff_blake3_hex);
    blake3_hex(&scratch)
}

fn compute_recover_report_digest(report: &NarrativeMediaBundleRecoverReport) -> String {
    let mut scratch = Vec::with_capacity(256);
    scratch.extend_from_slice(NARRATIVE_MEDIA_BUNDLE_CLI_REPORT_DIGEST_DOMAIN);
    encode_str(&mut scratch, "recover");
    encode_u64(&mut scratch, report.schema_version);
    scratch.push(u8::from(report.dry_run));
    encode_str(&mut scratch, report.integrity_status.as_str());
    encode_str(&mut scratch, report.recovery_source.as_str());
    encode_opt_str(
        &mut scratch,
        report
            .active_snapshot
            .as_ref()
            .map(|s| s.content_blake3_hex.as_str()),
    );
    encode_len(&mut scratch, report.removed_temp_files.len());
    for t in &report.removed_temp_files {
        encode_str(&mut scratch, t);
    }
    encode_len(&mut scratch, report.quarantined_records.len());
    for rec in &report.quarantined_records {
        encode_str(&mut scratch, &rec.original_file);
        encode_str(&mut scratch, &rec.quarantine_file);
    }
    encode_len(&mut scratch, report.pruned_quarantine_files.len());
    for p in &report.pruned_quarantine_files {
        encode_str(&mut scratch, p);
    }
    encode_len(&mut scratch, report.remaining_history_sequences.len());
    for seq in &report.remaining_history_sequences {
        encode_u64(&mut scratch, *seq);
    }
    blake3_hex(&scratch)
}

fn compute_rollback_report_digest(report: &NarrativeMediaBundleRollbackReport) -> String {
    let mut scratch = Vec::with_capacity(256);
    scratch.extend_from_slice(NARRATIVE_MEDIA_BUNDLE_CLI_REPORT_DIGEST_DOMAIN);
    encode_str(&mut scratch, "rollback");
    encode_u64(&mut scratch, report.schema_version);
    scratch.push(u8::from(report.dry_run));
    scratch.push(u8::from(report.applied));
    match report.previous_active_seq {
        Some(seq) => {
            scratch.push(1);
            encode_u64(&mut scratch, seq);
        }
        None => scratch.push(0),
    }
    encode_u64(&mut scratch, report.target_seq);
    encode_str(&mut scratch, &report.active_snapshot.content_blake3_hex);
    encode_opt_str(
        &mut scratch,
        report.diff.as_ref().map(|d| d.diff_blake3_hex.as_str()),
    );
    blake3_hex(&scratch)
}

fn ron_quote(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('"');
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

fn entry_to_json_value(entry: &NarrativeMediaBundleEntry) -> JsonValue {
    JsonValue::object([
        (
            "audit_status",
            JsonValue::string(entry.audit_status.as_str()),
        ),
        (
            "has_same_priority_conflict",
            JsonValue::Bool(entry.has_same_priority_conflict),
        ),
        ("line_key", JsonValue::string(&entry.line_key)),
        (
            "lip_sync_cue_count",
            JsonValue::U64(u64::from(entry.lip_sync_cue_count)),
        ),
        ("locale_tag", JsonValue::string(&entry.locale_tag)),
        (
            "origin",
            JsonValue::object([
                ("mount_id", JsonValue::string(&entry.origin.mount_id)),
                ("priority", JsonValue::I64(i64::from(entry.origin.priority))),
                ("tier", JsonValue::string(entry.origin.tier.as_str())),
            ]),
        ),
        ("scene_id", JsonValue::string(&entry.scene_id)),
        (
            "subtitle_cue_count",
            JsonValue::U64(u64::from(entry.subtitle_cue_count)),
        ),
        (
            "subtitle_key",
            match &entry.subtitle_key {
                Some(k) => JsonValue::string(k),
                None => JsonValue::Null,
            },
        ),
        (
            "voiceover_audio_path",
            match &entry.voiceover_audio_path {
                Some(p) => JsonValue::string(p),
                None => JsonValue::Null,
            },
        ),
        (
            "voiceover_blake3_hex",
            match &entry.voiceover_blake3_hex {
                Some(h) => JsonValue::string(h),
                None => JsonValue::Null,
            },
        ),
        (
            "voiceover_byte_size",
            JsonValue::U64(entry.voiceover_byte_size),
        ),
        (
            "voiceover_duration_ms",
            JsonValue::U64(u64::from(entry.voiceover_duration_ms)),
        ),
    ])
}

fn audit_summary_to_json_value(summary: &NarrativeMediaBundleAuditSummary) -> JsonValue {
    JsonValue::object([
        (
            "error_count",
            JsonValue::U64(u64::from(summary.error_count)),
        ),
        ("info_count", JsonValue::U64(u64::from(summary.info_count))),
        (
            "orphan_audio_asset_count",
            JsonValue::U64(u64::from(summary.orphan_audio_asset_count)),
        ),
        (
            "same_priority_conflict_count",
            JsonValue::U64(u64::from(summary.same_priority_conflict_count)),
        ),
        ("status", JsonValue::string(summary.status.as_str())),
        (
            "timecode_error_count",
            JsonValue::U64(u64::from(summary.timecode_error_count)),
        ),
        (
            "warning_count",
            JsonValue::U64(u64::from(summary.warning_count)),
        ),
    ])
}

fn snapshot_to_json_value(snapshot: &NarrativeMediaBundleSnapshot) -> JsonValue {
    let locales = snapshot
        .supported_locales
        .iter()
        .map(JsonValue::string)
        .collect();
    let entries = snapshot.entries.iter().map(entry_to_json_value).collect();
    let tags = snapshot.tags.iter().map(JsonValue::string).collect();
    let metadata_pairs: Vec<(String, JsonValue)> = snapshot
        .metadata
        .iter()
        .map(|(k, v)| (k.clone(), JsonValue::string(v)))
        .collect();
    JsonValue::object([
        (
            "audit_summary",
            audit_summary_to_json_value(&snapshot.audit_summary),
        ),
        (
            "bundle_version",
            JsonValue::string(&snapshot.bundle_version),
        ),
        (
            "catalog_blake3_hex",
            JsonValue::string(&snapshot.catalog_blake3_hex),
        ),
        (
            "content_blake3_hex",
            JsonValue::string(&snapshot.content_blake3_hex),
        ),
        (
            "default_locale",
            JsonValue::string(&snapshot.default_locale),
        ),
        ("entries", JsonValue::Array(entries)),
        ("metadata", JsonValue::object(metadata_pairs)),
        (
            "schema_version",
            JsonValue::U64(u64::from(snapshot.schema_version)),
        ),
        ("snapshot_seq", JsonValue::U64(snapshot.snapshot_seq)),
        ("supported_locales", JsonValue::Array(locales)),
        ("tags", JsonValue::Array(tags)),
    ])
}

fn locale_metrics_to_json_value(metrics: &NarrativeMediaBundleLocaleMetrics) -> JsonValue {
    JsonValue::object([
        (
            "audit_failed_entries",
            JsonValue::usize(metrics.audit_failed_entries),
        ),
        (
            "audit_warning_entries",
            JsonValue::usize(metrics.audit_warning_entries),
        ),
        ("locale_tag", JsonValue::string(&metrics.locale_tag)),
        (
            "subtitle_coverage_bps",
            JsonValue::U64(u64::from(metrics.subtitle_coverage_bps)),
        ),
        (
            "subtitle_covered_lines",
            JsonValue::usize(metrics.subtitle_covered_lines),
        ),
        ("total_lines", JsonValue::usize(metrics.total_lines)),
        (
            "total_lip_sync_cues",
            JsonValue::U64(metrics.total_lip_sync_cues),
        ),
        (
            "total_subtitle_cues",
            JsonValue::U64(metrics.total_subtitle_cues),
        ),
        (
            "total_voiceover_bytes",
            JsonValue::U64(metrics.total_voiceover_bytes),
        ),
        (
            "total_voiceover_duration_ms",
            JsonValue::U64(metrics.total_voiceover_duration_ms),
        ),
        (
            "voiceover_coverage_bps",
            JsonValue::U64(u64::from(metrics.voiceover_coverage_bps)),
        ),
        (
            "voiceover_covered_lines",
            JsonValue::usize(metrics.voiceover_covered_lines),
        ),
    ])
}

fn locale_gap_to_json_value(gap: &NarrativeMediaBundleLocaleGap) -> JsonValue {
    JsonValue::object([
        (
            "audit_failed_entries",
            JsonValue::usize(gap.audit_failed_entries),
        ),
        (
            "audit_warning_entries",
            JsonValue::usize(gap.audit_warning_entries),
        ),
        ("has_gaps", JsonValue::Bool(gap.has_gaps())),
        ("locale_tag", JsonValue::string(&gap.locale_tag)),
        (
            "missing_subtitle_count",
            JsonValue::usize(gap.missing_subtitle_count),
        ),
        (
            "missing_subtitle_lines",
            JsonValue::Array(
                gap.missing_subtitle_lines
                    .iter()
                    .map(JsonValue::string)
                    .collect(),
            ),
        ),
        (
            "missing_voiceover_count",
            JsonValue::usize(gap.missing_voiceover_count),
        ),
        (
            "missing_voiceover_lines",
            JsonValue::Array(
                gap.missing_voiceover_lines
                    .iter()
                    .map(JsonValue::string)
                    .collect(),
            ),
        ),
        ("total_lines", JsonValue::usize(gap.total_lines)),
    ])
}

fn summary_to_json_value(summary: &NarrativeMediaBundleSnapshotSummary) -> JsonValue {
    let metrics_pairs: Vec<(String, JsonValue)> = summary
        .locale_metrics
        .iter()
        .map(|(loc, m)| (loc.clone(), locale_metrics_to_json_value(m)))
        .collect();
    let gap_pairs: Vec<(String, JsonValue)> = summary
        .locale_coverage_gaps
        .iter()
        .map(|(loc, g)| (loc.clone(), locale_gap_to_json_value(g)))
        .collect();
    JsonValue::object([
        (
            "audit_summary",
            audit_summary_to_json_value(&summary.audit_summary),
        ),
        ("bundle_version", JsonValue::string(&summary.bundle_version)),
        (
            "catalog_blake3_hex",
            JsonValue::string(&summary.catalog_blake3_hex),
        ),
        (
            "content_blake3_hex",
            JsonValue::string(&summary.content_blake3_hex),
        ),
        ("default_locale", JsonValue::string(&summary.default_locale)),
        ("entry_count", JsonValue::usize(summary.entry_count)),
        (
            "has_coverage_gaps",
            JsonValue::Bool(
                summary.total_missing_voiceover_lines > 0
                    || summary.total_missing_subtitle_lines > 0,
            ),
        ),
        ("line_count", JsonValue::usize(summary.line_count)),
        ("locale_coverage_gaps", JsonValue::object(gap_pairs)),
        ("locale_metrics", JsonValue::object(metrics_pairs)),
        ("snapshot_seq", JsonValue::U64(summary.snapshot_seq)),
        (
            "supported_locales",
            JsonValue::Array(
                summary
                    .supported_locales
                    .iter()
                    .map(JsonValue::string)
                    .collect(),
            ),
        ),
        (
            "tags",
            JsonValue::Array(summary.tags.iter().map(JsonValue::string).collect()),
        ),
        (
            "total_missing_subtitle_lines",
            JsonValue::usize(summary.total_missing_subtitle_lines),
        ),
        (
            "total_missing_voiceover_lines",
            JsonValue::usize(summary.total_missing_voiceover_lines),
        ),
    ])
}

fn diff_to_json_value(diff: &NarrativeMediaBundleDiff) -> JsonValue {
    let entry_diffs: Vec<JsonValue> = diff
        .entry_diffs
        .iter()
        .map(|item| {
            JsonValue::object([
                (
                    "after",
                    match &item.after {
                        Some(e) => entry_to_json_value(e),
                        None => JsonValue::Null,
                    },
                ),
                (
                    "before",
                    match &item.before {
                        Some(e) => entry_to_json_value(e),
                        None => JsonValue::Null,
                    },
                ),
                ("kind", JsonValue::string(item.kind.as_str())),
                ("line_key", JsonValue::string(&item.line_key)),
                ("locale_tag", JsonValue::string(&item.locale_tag)),
            ])
        })
        .collect();

    let cov_pairs: Vec<(String, JsonValue)> = diff
        .locale_coverage_diffs
        .iter()
        .map(|(loc, cov)| {
            (
                loc.clone(),
                JsonValue::object([
                    (
                        "after_subtitle_coverage_bps",
                        JsonValue::U64(u64::from(cov.after_subtitle_coverage_bps)),
                    ),
                    (
                        "after_voiceover_coverage_bps",
                        JsonValue::U64(u64::from(cov.after_voiceover_coverage_bps)),
                    ),
                    ("audit_failed_delta", JsonValue::I64(cov.audit_failed_delta)),
                    (
                        "audit_warning_delta",
                        JsonValue::I64(cov.audit_warning_delta),
                    ),
                    (
                        "before_subtitle_coverage_bps",
                        JsonValue::U64(u64::from(cov.before_subtitle_coverage_bps)),
                    ),
                    (
                        "before_voiceover_coverage_bps",
                        JsonValue::U64(u64::from(cov.before_voiceover_coverage_bps)),
                    ),
                    (
                        "lip_sync_cues_delta",
                        JsonValue::I64(cov.lip_sync_cues_delta),
                    ),
                    ("locale_tag", JsonValue::string(&cov.locale_tag)),
                    (
                        "subtitle_coverage_bps_delta",
                        JsonValue::I64(i64::from(cov.subtitle_coverage_bps_delta)),
                    ),
                    (
                        "subtitle_cues_delta",
                        JsonValue::I64(cov.subtitle_cues_delta),
                    ),
                    (
                        "voiceover_bytes_delta",
                        JsonValue::I64(cov.voiceover_bytes_delta),
                    ),
                    (
                        "voiceover_coverage_bps_delta",
                        JsonValue::I64(i64::from(cov.voiceover_coverage_bps_delta)),
                    ),
                    (
                        "voiceover_duration_ms_delta",
                        JsonValue::I64(cov.voiceover_duration_ms_delta),
                    ),
                ]),
            )
        })
        .collect();

    let audit_diff_json = JsonValue::object([
        (
            "after_status",
            JsonValue::string(diff.audit_diff.after_status.as_str()),
        ),
        (
            "before_status",
            JsonValue::string(diff.audit_diff.before_status.as_str()),
        ),
        ("error_delta", JsonValue::I64(diff.audit_diff.error_delta)),
        ("info_delta", JsonValue::I64(diff.audit_diff.info_delta)),
        (
            "orphan_audio_asset_delta",
            JsonValue::I64(diff.audit_diff.orphan_audio_asset_delta),
        ),
        (
            "same_priority_conflict_delta",
            JsonValue::I64(diff.audit_diff.same_priority_conflict_delta),
        ),
        (
            "status_changed",
            JsonValue::Bool(diff.audit_diff.status_changed),
        ),
        (
            "timecode_error_delta",
            JsonValue::I64(diff.audit_diff.timecode_error_delta),
        ),
        (
            "warning_delta",
            JsonValue::I64(diff.audit_diff.warning_delta),
        ),
    ]);

    JsonValue::object([
        ("added_count", JsonValue::usize(diff.added_count)),
        (
            "added_locales",
            JsonValue::Array(diff.added_locales.iter().map(JsonValue::string).collect()),
        ),
        ("audit_diff", audit_diff_json),
        (
            "bundle_version_changed",
            JsonValue::Bool(diff.bundle_version_changed),
        ),
        ("diff_blake3_hex", JsonValue::string(&diff.diff_blake3_hex)),
        ("entry_diffs", JsonValue::Array(entry_diffs)),
        (
            "from_bundle_version",
            JsonValue::string(&diff.from_bundle_version),
        ),
        (
            "from_catalog_blake3_hex",
            JsonValue::string(&diff.from_catalog_blake3_hex),
        ),
        ("from_seq", JsonValue::U64(diff.from_seq)),
        ("is_empty", JsonValue::Bool(diff.is_empty())),
        ("locale_coverage_diffs", JsonValue::object(cov_pairs)),
        ("modified_count", JsonValue::usize(diff.modified_count)),
        ("removed_count", JsonValue::usize(diff.removed_count)),
        (
            "removed_locales",
            JsonValue::Array(diff.removed_locales.iter().map(JsonValue::string).collect()),
        ),
        (
            "to_bundle_version",
            JsonValue::string(&diff.to_bundle_version),
        ),
        (
            "to_catalog_blake3_hex",
            JsonValue::string(&diff.to_catalog_blake3_hex),
        ),
        ("to_seq", JsonValue::U64(diff.to_seq)),
        ("unchanged_count", JsonValue::usize(diff.unchanged_count)),
    ])
}

fn render_inspect_report(
    report: &NarrativeMediaBundleInspectReport,
    format: NarrativeMediaBundleOutputFormat,
) -> String {
    match format {
        NarrativeMediaBundleOutputFormat::Json => {
            let exit_code =
                if report.integrity_status == NarrativeMediaBundleIntegrityStatus::Corrupted {
                    EXIT_NARRATIVE_MEDIA_BUNDLE_CORRUPTED
                } else {
                    EXIT_OK
                };
            let history_json: Vec<JsonValue> = report
                .history
                .iter()
                .map(|item| {
                    JsonValue::object([
                        (
                            "error",
                            match &item.error {
                                Some(err) => JsonValue::string(err),
                                None => JsonValue::Null,
                            },
                        ),
                        ("file_name", JsonValue::string(&item.file_name)),
                        ("sequence", JsonValue::U64(item.sequence)),
                        (
                            "summary",
                            match &item.summary {
                                Some(s) => summary_to_json_value(s),
                                None => JsonValue::Null,
                            },
                        ),
                        ("valid", JsonValue::Bool(item.valid)),
                    ])
                })
                .collect();

            JsonValue::object([
                (
                    "active_error",
                    match &report.active_error {
                        Some(err) => JsonValue::string(err),
                        None => JsonValue::Null,
                    },
                ),
                (
                    "active_snapshot",
                    match &report.active_snapshot {
                        Some(s) => summary_to_json_value(s),
                        None => JsonValue::Null,
                    },
                ),
                (
                    "command",
                    JsonValue::string("narrative-media-bundle inspect"),
                ),
                ("exit_code", JsonValue::U64(u64::from(exit_code))),
                ("history", JsonValue::Array(history_json)),
                ("history_count", JsonValue::usize(report.history.len())),
                (
                    "integrity_status",
                    JsonValue::string(report.integrity_status.as_str()),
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
                    "report_digest_blake3_hex",
                    JsonValue::string(&report.report_digest_blake3_hex),
                ),
                ("schema_version", JsonValue::U64(report.schema_version)),
                (
                    "status",
                    JsonValue::string(if exit_code == EXIT_OK {
                        "ok"
                    } else {
                        "corrupted"
                    }),
                ),
                ("store_dir", JsonValue::string(&report.store_dir)),
                (
                    "temp_files",
                    JsonValue::Array(report.temp_files.iter().map(JsonValue::string).collect()),
                ),
            ])
            .to_pretty_string()
        }
        NarrativeMediaBundleOutputFormat::Ron => {
            let mut out = String::with_capacity(512);
            out.push_str("(\n");
            let _ = writeln!(out, "    schema_version: {},", report.schema_version);
            let _ = writeln!(out, "    store_dir: {},", ron_quote(&report.store_dir));
            let _ = writeln!(
                out,
                "    integrity_status: {},",
                ron_quote(report.integrity_status.as_str())
            );
            let _ = writeln!(out, "    history_count: {},", report.history.len());
            let _ = writeln!(
                out,
                "    quarantine_count: {},",
                report.quarantine_files.len()
            );
            let _ = writeln!(out, "    temp_file_count: {},", report.temp_files.len());
            let _ = writeln!(
                out,
                "    report_digest_blake3_hex: {},",
                ron_quote(&report.report_digest_blake3_hex)
            );
            out.push(')');
            out
        }
        NarrativeMediaBundleOutputFormat::Text => {
            let mut lines = vec![
                format!(
                    "narrative-media-bundle inspect: status={} store={}",
                    report.integrity_status.as_str(),
                    report.store_dir
                ),
                format!("report_digest_blake3: {}", report.report_digest_blake3_hex),
                format!(
                    "history_count: {} quarantine_files: {} temp_files: {}",
                    report.history.len(),
                    report.quarantine_files.len(),
                    report.temp_files.len()
                ),
            ];
            if let Some(err) = &report.active_error {
                lines.push(format!("active_error: {err}"));
            }
            if let Some(active) = &report.active_snapshot {
                lines.push(format!(
                    "active: seq={} version={} default_locale={} lines={} entries={} audit={} missing_vo={} missing_sub={}",
                    active.snapshot_seq,
                    active.bundle_version,
                    active.default_locale,
                    active.line_count,
                    active.entry_count,
                    active.audit_summary.status.as_str(),
                    active.total_missing_voiceover_lines,
                    active.total_missing_subtitle_lines
                ));
                lines.push(format!(
                    "active_content_blake3: {}",
                    active.content_blake3_hex
                ));
                for (loc, metrics) in &active.locale_metrics {
                    let gap = active.locale_coverage_gaps.get(loc);
                    let missing_vo = gap.map_or(0, |g| g.missing_voiceover_count);
                    let missing_sub = gap.map_or(0, |g| g.missing_subtitle_count);
                    lines.push(format!(
                        "  locale {loc}: vo={}/{} ({}bps, missing={}) sub={}/{} ({}bps, missing={}) bytes={} dur_ms={}",
                        metrics.voiceover_covered_lines,
                        metrics.total_lines,
                        metrics.voiceover_coverage_bps,
                        missing_vo,
                        metrics.subtitle_covered_lines,
                        metrics.total_lines,
                        metrics.subtitle_coverage_bps,
                        missing_sub,
                        metrics.total_voiceover_bytes,
                        metrics.total_voiceover_duration_ms
                    ));
                }
            }
            for item in &report.history {
                if item.valid {
                    if let Some(s) = &item.summary {
                        lines.push(format!(
                            "  history seq={}: valid version={} entries={} digest={}",
                            item.sequence, s.bundle_version, s.entry_count, s.content_blake3_hex
                        ));
                    }
                } else {
                    lines.push(format!(
                        "  history seq={}: CORRUPTED file={} error={}",
                        item.sequence,
                        item.file_name,
                        item.error.as_deref().unwrap_or("unknown")
                    ));
                }
            }
            lines.join("\n")
        }
    }
}

fn render_diff_report(
    report: &NarrativeMediaBundleDiffReport,
    format: NarrativeMediaBundleOutputFormat,
) -> String {
    match format {
        NarrativeMediaBundleOutputFormat::Json => JsonValue::object([
            ("command", JsonValue::string("narrative-media-bundle diff")),
            ("diff", diff_to_json_value(&report.diff)),
            ("exit_code", JsonValue::U64(u64::from(EXIT_OK))),
            (
                "report_digest_blake3_hex",
                JsonValue::string(&report.report_digest_blake3_hex),
            ),
            ("schema_version", JsonValue::U64(report.schema_version)),
            ("status", JsonValue::string("ok")),
            ("store_dir", JsonValue::string(&report.store_dir)),
        ])
        .to_pretty_string(),
        NarrativeMediaBundleOutputFormat::Ron => {
            let mut out = String::with_capacity(384);
            out.push_str("(\n");
            let _ = writeln!(out, "    schema_version: {},", report.schema_version);
            let _ = writeln!(out, "    store_dir: {},", ron_quote(&report.store_dir));
            let _ = writeln!(out, "    from_seq: {},", report.diff.from_seq);
            let _ = writeln!(out, "    to_seq: {},", report.diff.to_seq);
            let _ = writeln!(out, "    added_count: {},", report.diff.added_count);
            let _ = writeln!(out, "    removed_count: {},", report.diff.removed_count);
            let _ = writeln!(out, "    modified_count: {},", report.diff.modified_count);
            let _ = writeln!(out, "    unchanged_count: {},", report.diff.unchanged_count);
            let _ = writeln!(
                out,
                "    diff_blake3_hex: {},",
                ron_quote(&report.diff.diff_blake3_hex)
            );
            let _ = writeln!(
                out,
                "    report_digest_blake3_hex: {},",
                ron_quote(&report.report_digest_blake3_hex)
            );
            out.push(')');
            out
        }
        NarrativeMediaBundleOutputFormat::Text => {
            let d = &report.diff;
            let mut lines = vec![
                format!(
                    "narrative-media-bundle diff: store={} from={} ({}) to={} ({}) empty={}",
                    report.store_dir,
                    d.from_seq,
                    d.from_bundle_version,
                    d.to_seq,
                    d.to_bundle_version,
                    d.is_empty()
                ),
                format!(
                    "entries: added={} removed={} modified={} unchanged={}",
                    d.added_count, d.removed_count, d.modified_count, d.unchanged_count
                ),
                format!("diff_blake3: {}", d.diff_blake3_hex),
                format!("report_digest_blake3: {}", report.report_digest_blake3_hex),
            ];
            for (loc, cov) in &d.locale_coverage_diffs {
                lines.push(format!(
                    "  locale {loc}: vo_bps={}->{} ({:+}) sub_bps={}->{} ({:+}) bytes_delta={:+}",
                    cov.before_voiceover_coverage_bps,
                    cov.after_voiceover_coverage_bps,
                    cov.voiceover_coverage_bps_delta,
                    cov.before_subtitle_coverage_bps,
                    cov.after_subtitle_coverage_bps,
                    cov.subtitle_coverage_bps_delta,
                    cov.voiceover_bytes_delta
                ));
            }
            lines.join("\n")
        }
    }
}

fn render_recover_report(
    report: &NarrativeMediaBundleRecoverReport,
    format: NarrativeMediaBundleOutputFormat,
) -> String {
    match format {
        NarrativeMediaBundleOutputFormat::Json => {
            let exit_code =
                if report.integrity_status == NarrativeMediaBundleIntegrityStatus::Corrupted {
                    EXIT_NARRATIVE_MEDIA_BUNDLE_CORRUPTED
                } else {
                    EXIT_OK
                };
            let q_records: Vec<JsonValue> = report
                .quarantined_records
                .iter()
                .map(|r| {
                    JsonValue::object([
                        ("original_file", JsonValue::string(&r.original_file)),
                        ("quarantine_file", JsonValue::string(&r.quarantine_file)),
                        ("reason", JsonValue::string(&r.reason)),
                    ])
                })
                .collect();
            JsonValue::object([
                (
                    "active_snapshot",
                    match &report.active_snapshot {
                        Some(s) => summary_to_json_value(s),
                        None => JsonValue::Null,
                    },
                ),
                (
                    "command",
                    JsonValue::string("narrative-media-bundle recover"),
                ),
                ("dry_run", JsonValue::Bool(report.dry_run)),
                ("exit_code", JsonValue::U64(u64::from(exit_code))),
                (
                    "integrity_status",
                    JsonValue::string(report.integrity_status.as_str()),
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
                ("quarantined_records", JsonValue::Array(q_records)),
                (
                    "recovery_source",
                    JsonValue::string(report.recovery_source.as_str()),
                ),
                (
                    "remaining_history_sequences",
                    JsonValue::Array(
                        report
                            .remaining_history_sequences
                            .iter()
                            .copied()
                            .map(JsonValue::U64)
                            .collect(),
                    ),
                ),
                (
                    "removed_temp_files",
                    JsonValue::Array(
                        report
                            .removed_temp_files
                            .iter()
                            .map(JsonValue::string)
                            .collect(),
                    ),
                ),
                (
                    "report_digest_blake3_hex",
                    JsonValue::string(&report.report_digest_blake3_hex),
                ),
                ("schema_version", JsonValue::U64(report.schema_version)),
                (
                    "status",
                    JsonValue::string(if exit_code == EXIT_OK {
                        "ok"
                    } else {
                        "corrupted"
                    }),
                ),
                ("store_dir", JsonValue::string(&report.store_dir)),
            ])
            .to_pretty_string()
        }
        NarrativeMediaBundleOutputFormat::Ron => {
            let mut out = String::with_capacity(384);
            out.push_str("(\n");
            let _ = writeln!(out, "    schema_version: {},", report.schema_version);
            let _ = writeln!(out, "    store_dir: {},", ron_quote(&report.store_dir));
            let _ = writeln!(out, "    dry_run: {},", report.dry_run);
            let _ = writeln!(
                out,
                "    integrity_status: {},",
                ron_quote(report.integrity_status.as_str())
            );
            let _ = writeln!(
                out,
                "    recovery_source: {},",
                ron_quote(report.recovery_source.as_str())
            );
            let _ = writeln!(
                out,
                "    quarantined_count: {},",
                report.quarantined_records.len()
            );
            let _ = writeln!(
                out,
                "    removed_temp_count: {},",
                report.removed_temp_files.len()
            );
            let _ = writeln!(
                out,
                "    report_digest_blake3_hex: {},",
                ron_quote(&report.report_digest_blake3_hex)
            );
            out.push(')');
            out
        }
        NarrativeMediaBundleOutputFormat::Text => {
            let mut lines = vec![
                format!(
                    "narrative-media-bundle recover: status={} source={} dry_run={} store={}",
                    report.integrity_status.as_str(),
                    report.recovery_source.as_str(),
                    report.dry_run,
                    report.store_dir
                ),
                format!(
                    "quarantined={} removed_temps={} pruned_quarantine={} remaining_history={}",
                    report.quarantined_records.len(),
                    report.removed_temp_files.len(),
                    report.pruned_quarantine_files.len(),
                    report.remaining_history_sequences.len()
                ),
                format!("report_digest_blake3: {}", report.report_digest_blake3_hex),
            ];
            if let Some(active) = &report.active_snapshot {
                lines.push(format!(
                    "active: seq={} version={} digest={}",
                    active.snapshot_seq, active.bundle_version, active.content_blake3_hex
                ));
            }
            lines.join("\n")
        }
    }
}

fn render_rollback_report(
    report: &NarrativeMediaBundleRollbackReport,
    format: NarrativeMediaBundleOutputFormat,
) -> String {
    match format {
        NarrativeMediaBundleOutputFormat::Json => JsonValue::object([
            (
                "active_snapshot",
                summary_to_json_value(&report.active_snapshot),
            ),
            ("applied", JsonValue::Bool(report.applied)),
            (
                "command",
                JsonValue::string("narrative-media-bundle rollback"),
            ),
            (
                "diff",
                match &report.diff {
                    Some(d) => diff_to_json_value(d),
                    None => JsonValue::Null,
                },
            ),
            ("dry_run", JsonValue::Bool(report.dry_run)),
            ("exit_code", JsonValue::U64(u64::from(EXIT_OK))),
            (
                "previous_active_seq",
                match report.previous_active_seq {
                    Some(seq) => JsonValue::U64(seq),
                    None => JsonValue::Null,
                },
            ),
            (
                "report_digest_blake3_hex",
                JsonValue::string(&report.report_digest_blake3_hex),
            ),
            ("schema_version", JsonValue::U64(report.schema_version)),
            ("status", JsonValue::string("ok")),
            ("store_dir", JsonValue::string(&report.store_dir)),
            ("target_seq", JsonValue::U64(report.target_seq)),
        ])
        .to_pretty_string(),
        NarrativeMediaBundleOutputFormat::Ron => {
            let mut out = String::with_capacity(384);
            out.push_str("(\n");
            let _ = writeln!(out, "    schema_version: {},", report.schema_version);
            let _ = writeln!(out, "    store_dir: {},", ron_quote(&report.store_dir));
            let _ = writeln!(out, "    dry_run: {},", report.dry_run);
            let _ = writeln!(out, "    applied: {},", report.applied);
            match report.previous_active_seq {
                Some(seq) => {
                    let _ = writeln!(out, "    previous_active_seq: Some({seq}),");
                }
                None => out.push_str("    previous_active_seq: None,\n"),
            }
            let _ = writeln!(out, "    target_seq: {},", report.target_seq);
            let _ = writeln!(
                out,
                "    active_content_blake3_hex: {},",
                ron_quote(&report.active_snapshot.content_blake3_hex)
            );
            let _ = writeln!(
                out,
                "    report_digest_blake3_hex: {},",
                ron_quote(&report.report_digest_blake3_hex)
            );
            out.push(')');
            out
        }
        NarrativeMediaBundleOutputFormat::Text => {
            let prev = report
                .previous_active_seq
                .map_or_else(|| String::from("none"), |s| s.to_string());
            let mut lines = vec![
                format!(
                    "narrative-media-bundle rollback: status=ok dry_run={} applied={} previous_seq={} target_seq={} store={}",
                    report.dry_run, report.applied, prev, report.target_seq, report.store_dir
                ),
                format!(
                    "target: version={} entries={} missing_vo={} missing_sub={} digest={}",
                    report.active_snapshot.bundle_version,
                    report.active_snapshot.entry_count,
                    report.active_snapshot.total_missing_voiceover_lines,
                    report.active_snapshot.total_missing_subtitle_lines,
                    report.active_snapshot.content_blake3_hex
                ),
                format!("report_digest_blake3: {}", report.report_digest_blake3_hex),
            ];
            if let Some(d) = &report.diff {
                lines.push(format!(
                    "diff: added={} removed={} modified={} unchanged={} diff_blake3={}",
                    d.added_count,
                    d.removed_count,
                    d.modified_count,
                    d.unchanged_count,
                    d.diff_blake3_hex
                ));
            }
            lines.join("\n")
        }
    }
}

fn write_optional_out_file(
    out_path: Option<&Path>,
    rendered: &str,
    format: NarrativeMediaBundleOutputFormat,
) -> Result<(), HubError> {
    let Some(path) = out_path else {
        return Ok(());
    };
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|err| {
            bundle_failed_error(
                "NARRATIVE_MEDIA_BUNDLE_OUT_IO",
                format,
                &format!("failed to create output dir `{}`: {err}", parent.display()),
            )
        })?;
    }
    fs::write(path, rendered).map_err(|err| {
        bundle_failed_error(
            "NARRATIVE_MEDIA_BUNDLE_OUT_IO",
            format,
            &format!("failed to write output file `{}`: {err}", path.display()),
        )
    })
}

fn detect_requested_format(args: &[String]) -> NarrativeMediaBundleOutputFormat {
    let mut idx = 0;
    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--json" {
            return NarrativeMediaBundleOutputFormat::Json;
        }
        if arg == "--ron" {
            return NarrativeMediaBundleOutputFormat::Ron;
        }
        if arg == "--format"
            && let Some(val) = args.get(idx + 1)
            && let Ok(fmt) = NarrativeMediaBundleOutputFormat::parse(val)
        {
            return fmt;
        }
        if let Some(val) = arg.strip_prefix("--format=")
            && let Ok(fmt) = NarrativeMediaBundleOutputFormat::parse(val)
        {
            return fmt;
        }
        idx += 1;
    }
    NarrativeMediaBundleOutputFormat::Text
}

fn take_flag_value<'a>(
    args: &'a [String],
    idx: usize,
    flag: &str,
    format: NarrativeMediaBundleOutputFormat,
) -> Result<&'a str, HubError> {
    args.get(idx + 1).map(String::as_str).ok_or_else(|| {
        bundle_failed_error(
            "NARRATIVE_MEDIA_BUNDLE_MISSING_FLAG_VALUE",
            format,
            &format!("missing value for `{flag}`"),
        )
    })
}

fn parse_u64_flag(
    flag: &str,
    raw: &str,
    format: NarrativeMediaBundleOutputFormat,
) -> Result<u64, HubError> {
    raw.parse::<u64>().map_err(|_| {
        bundle_failed_error(
            "NARRATIVE_MEDIA_BUNDLE_INVALID_NUMBER",
            format,
            &format!("invalid integer `{raw}` for `{flag}`"),
        )
    })
}

fn parse_usize_flag(
    flag: &str,
    raw: &str,
    format: NarrativeMediaBundleOutputFormat,
) -> Result<usize, HubError> {
    raw.parse::<usize>().map_err(|_| {
        bundle_failed_error(
            "NARRATIVE_MEDIA_BUNDLE_INVALID_NUMBER",
            format,
            &format!("invalid integer `{raw}` for `{flag}`"),
        )
    })
}

fn format_error_report(
    code: &'static str,
    exit_code: u8,
    format: NarrativeMediaBundleOutputFormat,
    message: &str,
) -> String {
    match format {
        NarrativeMediaBundleOutputFormat::Json => JsonValue::object([
            ("command", JsonValue::string("narrative-media-bundle")),
            ("error_code", JsonValue::string(code)),
            ("exit_code", JsonValue::U64(u64::from(exit_code))),
            ("message", JsonValue::string(message)),
            (
                "schema_version",
                JsonValue::U64(NARRATIVE_MEDIA_BUNDLE_CLI_JSON_SCHEMA_VERSION),
            ),
            ("status", JsonValue::string("failed")),
        ])
        .to_pretty_string(),
        NarrativeMediaBundleOutputFormat::Ron => {
            format!(
                "(\n    status: \"failed\",\n    error_code: {},\n    exit_code: {exit_code},\n    message: {},\n)",
                ron_quote(code),
                ron_quote(message)
            )
        }
        NarrativeMediaBundleOutputFormat::Text => {
            format!(
                "narrative-media-bundle: status=failed code={code} exit_code={exit_code} message={message}"
            )
        }
    }
}

fn bundle_corrupted_error(
    code: &'static str,
    format: NarrativeMediaBundleOutputFormat,
    message: &str,
) -> HubError {
    HubError::NarrativeMediaBundleCorrupted {
        code,
        report: format_error_report(code, EXIT_NARRATIVE_MEDIA_BUNDLE_CORRUPTED, format, message),
    }
}

fn bundle_not_found_error(
    code: &'static str,
    format: NarrativeMediaBundleOutputFormat,
    message: &str,
) -> HubError {
    HubError::NarrativeMediaBundleNotFound {
        code,
        report: format_error_report(code, EXIT_NARRATIVE_MEDIA_BUNDLE_NOT_FOUND, format, message),
    }
}

fn bundle_failed_error(
    code: &'static str,
    format: NarrativeMediaBundleOutputFormat,
    message: &str,
) -> HubError {
    HubError::NarrativeMediaBundleFailed {
        code,
        report: format_error_report(code, EXIT_NARRATIVE_MEDIA_BUNDLE_FAILED, format, message),
    }
}

fn parse_snapshot_json(input: &str) -> Result<NarrativeMediaBundleSnapshot, String> {
    let parsed = ParsedJson::parse(input).map_err(|err| format!("invalid JSON: {err}"))?;
    let map = parsed.as_object()?;

    let allowed = [
        "schema_version",
        "snapshot_seq",
        "bundle_version",
        "default_locale",
        "supported_locales",
        "entries",
        "audit_summary",
        "tags",
        "metadata",
        "catalog_blake3_hex",
        "content_blake3_hex",
    ];
    for key in map.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("unknown field `{key}` in snapshot JSON"));
        }
    }

    let schema_version = json_req_u32(map, "schema_version")?;
    let snapshot_seq = json_req_u64(map, "snapshot_seq")?;
    let bundle_version = json_req_str(map, "bundle_version")?;
    let default_locale = json_req_str(map, "default_locale")?;

    let locales_arr = map
        .get("supported_locales")
        .ok_or_else(|| String::from("missing array field `supported_locales`"))?
        .as_array()?;
    let mut supported_locales = BTreeSet::new();
    for item in locales_arr {
        let s = item.as_str()?;
        supported_locales.insert(s.to_owned());
    }

    let entries_arr = map
        .get("entries")
        .ok_or_else(|| String::from("missing array field `entries`"))?
        .as_array()?;
    let mut entries = Vec::with_capacity(entries_arr.len());
    for item in entries_arr {
        entries.push(parse_entry_json(item)?);
    }

    let audit_val = map
        .get("audit_summary")
        .ok_or_else(|| String::from("missing field `audit_summary`"))?;
    let audit_summary = parse_audit_summary_json(audit_val)?;

    let tags_arr = map
        .get("tags")
        .ok_or_else(|| String::from("missing array field `tags`"))?
        .as_array()?;
    let mut tags = BTreeSet::new();
    for item in tags_arr {
        let s = item.as_str()?;
        tags.insert(s.to_owned());
    }

    let meta_obj = map
        .get("metadata")
        .ok_or_else(|| String::from("missing object field `metadata`"))?
        .as_object()?;
    let mut metadata = BTreeMap::new();
    for (k, v) in meta_obj {
        let s = v.as_str()?;
        metadata.insert(k.clone(), s.to_owned());
    }

    let catalog_blake3_hex = json_req_str(map, "catalog_blake3_hex")?;
    let content_blake3_hex = json_req_str(map, "content_blake3_hex")?;

    Ok(NarrativeMediaBundleSnapshot {
        schema_version,
        snapshot_seq,
        bundle_version,
        default_locale,
        supported_locales,
        entries,
        audit_summary,
        tags,
        metadata,
        catalog_blake3_hex,
        content_blake3_hex,
    })
}

fn parse_entry_json(val: &ParsedJson) -> Result<NarrativeMediaBundleEntry, String> {
    let map = val.as_object()?;
    let allowed = [
        "line_key",
        "scene_id",
        "locale_tag",
        "origin",
        "voiceover_audio_path",
        "voiceover_blake3_hex",
        "voiceover_byte_size",
        "voiceover_duration_ms",
        "subtitle_key",
        "subtitle_cue_count",
        "lip_sync_cue_count",
        "audit_status",
        "has_same_priority_conflict",
    ];
    for key in map.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("unknown field `{key}` in entry JSON"));
        }
    }
    let origin_map = map
        .get("origin")
        .ok_or_else(|| String::from("missing object field `origin`"))?
        .as_object()?;
    let origin_allowed = ["tier", "mount_id", "priority"];
    for key in origin_map.keys() {
        if !origin_allowed.contains(&key.as_str()) {
            return Err(format!("unknown field `{key}` in origin JSON"));
        }
    }
    let tier = NarrativeMediaBundleLayerTier::parse(&json_req_str(origin_map, "tier")?)?;
    let mount_id = json_req_str(origin_map, "mount_id")?;
    let priority = json_req_i32(origin_map, "priority")?;

    Ok(NarrativeMediaBundleEntry {
        line_key: json_req_str(map, "line_key")?,
        scene_id: json_req_str(map, "scene_id")?,
        locale_tag: json_req_str(map, "locale_tag")?,
        origin: NarrativeMediaBundleOrigin {
            tier,
            mount_id,
            priority,
        },
        voiceover_audio_path: json_opt_str(map, "voiceover_audio_path")?,
        voiceover_blake3_hex: json_opt_str(map, "voiceover_blake3_hex")?,
        voiceover_byte_size: json_req_u64(map, "voiceover_byte_size")?,
        voiceover_duration_ms: json_req_u32(map, "voiceover_duration_ms")?,
        subtitle_key: json_opt_str(map, "subtitle_key")?,
        subtitle_cue_count: json_req_u32(map, "subtitle_cue_count")?,
        lip_sync_cue_count: json_req_u32(map, "lip_sync_cue_count")?,
        audit_status: NarrativeMediaBundleAuditStatus::parse(&json_req_str(map, "audit_status")?)?,
        has_same_priority_conflict: json_req_bool(map, "has_same_priority_conflict")?,
    })
}

fn parse_audit_summary_json(val: &ParsedJson) -> Result<NarrativeMediaBundleAuditSummary, String> {
    let map = val.as_object()?;
    let allowed = [
        "status",
        "info_count",
        "warning_count",
        "error_count",
        "orphan_audio_asset_count",
        "same_priority_conflict_count",
        "timecode_error_count",
    ];
    for key in map.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("unknown field `{key}` in audit_summary JSON"));
        }
    }
    Ok(NarrativeMediaBundleAuditSummary {
        status: NarrativeMediaBundleAuditStatus::parse(&json_req_str(map, "status")?)?,
        info_count: json_req_u32(map, "info_count")?,
        warning_count: json_req_u32(map, "warning_count")?,
        error_count: json_req_u32(map, "error_count")?,
        orphan_audio_asset_count: json_req_u32(map, "orphan_audio_asset_count")?,
        same_priority_conflict_count: json_req_u32(map, "same_priority_conflict_count")?,
        timecode_error_count: json_req_u32(map, "timecode_error_count")?,
    })
}

fn json_req_str(map: &BTreeMap<String, ParsedJson>, key: &str) -> Result<String, String> {
    let val = map
        .get(key)
        .ok_or_else(|| format!("missing string field `{key}`"))?;
    val.as_str().map(str::to_owned)
}

fn json_opt_str(map: &BTreeMap<String, ParsedJson>, key: &str) -> Result<Option<String>, String> {
    match map.get(key) {
        Some(ParsedJson::Null) | None => Ok(None),
        Some(v) => v.as_str().map(|s| Some(s.to_owned())),
    }
}

fn json_req_u64(map: &BTreeMap<String, ParsedJson>, key: &str) -> Result<u64, String> {
    let val = map
        .get(key)
        .ok_or_else(|| format!("missing u64 field `{key}`"))?;
    val.as_u64()
}

fn json_req_u32(map: &BTreeMap<String, ParsedJson>, key: &str) -> Result<u32, String> {
    let v = json_req_u64(map, key)?;
    u32::try_from(v).map_err(|_| format!("u32 overflow in field `{key}`"))
}

fn json_req_i32(map: &BTreeMap<String, ParsedJson>, key: &str) -> Result<i32, String> {
    let val = map
        .get(key)
        .ok_or_else(|| format!("missing i32 field `{key}`"))?;
    let v = val.as_i64()?;
    i32::try_from(v).map_err(|_| format!("i32 overflow in field `{key}`"))
}

fn json_req_bool(map: &BTreeMap<String, ParsedJson>, key: &str) -> Result<bool, String> {
    let val = map
        .get(key)
        .ok_or_else(|| format!("missing bool field `{key}`"))?;
    val.as_bool()
}

#[derive(Debug, Clone)]
enum RonValue {
    Bool(bool),
    Int(i128),
    Str(String),
    Ident(String),
    OptionSome(Box<RonValue>),
    OptionNone,
    List(Vec<RonValue>),
    Map(Vec<(RonValue, RonValue)>),
    Struct(BTreeMap<String, RonValue>),
}

struct RonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> RonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
            depth: 0,
        }
    }

    fn skip_ws_and_comments(&mut self) -> Result<(), String> {
        loop {
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
                self.pos += 1;
            }
            if self.pos + 1 < self.bytes.len()
                && self.bytes[self.pos] == b'/'
                && self.bytes[self.pos + 1] == b'/'
            {
                self.pos += 2;
                while self.pos < self.bytes.len() && self.bytes[self.pos] != b'\n' {
                    self.pos += 1;
                }
                continue;
            }
            if self.pos + 1 < self.bytes.len()
                && self.bytes[self.pos] == b'/'
                && self.bytes[self.pos + 1] == b'*'
            {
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
                    return Err(String::from("unterminated block comment in RON"));
                }
                continue;
            }
            break;
        }
        Ok(())
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self) -> Result<RonValue, String> {
        self.skip_ws_and_comments()?;
        if self.depth >= MAX_NARRATIVE_MEDIA_BUNDLE_RON_DEPTH {
            return Err(format!(
                "RON nesting depth exceeds limit {MAX_NARRATIVE_MEDIA_BUNDLE_RON_DEPTH}"
            ));
        }
        let Some(ch) = self.peek() else {
            return Err(String::from("unexpected end of RON input"));
        };
        match ch {
            b'"' => self.parse_string().map(RonValue::Str),
            b'(' => self.parse_struct(),
            b'[' => self.parse_list(),
            b'{' => self.parse_map(),
            b'-' | b'0'..=b'9' => self.parse_int(),
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => self.parse_ident_or_variant(),
            other => Err(format!(
                "unexpected character `{}` at byte {}",
                other as char, self.pos
            )),
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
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
                    return Err(String::from("unterminated escape sequence in RON string"));
                };
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'0' => out.push('\0'),
                    other => {
                        return Err(format!(
                            "unsupported escape `\\{}` in RON string",
                            other as char
                        ));
                    }
                }
            } else {
                let slice = std::str::from_utf8(&self.bytes[self.pos..])
                    .map_err(|err| format!("invalid UTF-8 in RON string: {err}"))?;
                let ch = slice
                    .chars()
                    .next()
                    .ok_or_else(|| String::from("unexpected EOF in RON string"))?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err(String::from("unterminated string literal in RON"))
    }

    fn parse_int(&mut self) -> Result<RonValue, String> {
        let start = self.pos;
        if self.bytes[self.pos] == b'-' {
            self.pos += 1;
        }
        let digit_start = self.pos;
        while self.pos < self.bytes.len()
            && (self.bytes[self.pos].is_ascii_digit() || self.bytes[self.pos] == b'_')
        {
            self.pos += 1;
        }
        if self.pos == digit_start {
            return Err(format!("invalid integer at byte {start}"));
        }
        let raw = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|err| format!("invalid UTF-8 integer: {err}"))?;
        let cleaned = raw.replace('_', "");
        let parsed = cleaned
            .parse::<i128>()
            .map_err(|err| format!("invalid integer `{raw}`: {err}"))?;
        Ok(RonValue::Int(parsed))
    }

    fn parse_ident_raw(&mut self) -> Result<String, String> {
        let start = self.pos;
        while self.pos < self.bytes.len()
            && (self.bytes[self.pos].is_ascii_alphanumeric() || self.bytes[self.pos] == b'_')
        {
            self.pos += 1;
        }
        if self.pos == start {
            return Err(format!("expected identifier at byte {start}"));
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|err| format!("invalid UTF-8 identifier: {err}"))?;
        Ok(s.to_owned())
    }

    fn parse_ident_or_variant(&mut self) -> Result<RonValue, String> {
        let ident = self.parse_ident_raw()?;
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
                self.depth += 1;
                let inner = self.parse_value()?;
                self.depth -= 1;
                self.skip_ws_and_comments()?;
                if self.peek() == Some(b',') {
                    self.pos += 1;
                    self.skip_ws_and_comments()?;
                }
                if self.peek() != Some(b')') {
                    return Err(String::from("expected `)` closing `Some(...)`"));
                }
                self.pos += 1;
                Ok(RonValue::OptionSome(Box::new(inner)))
            }
            _ => {
                self.skip_ws_and_comments()?;
                if self.peek() == Some(b'(') {
                    self.parse_struct()
                } else {
                    Ok(RonValue::Ident(ident))
                }
            }
        }
    }

    fn parse_struct(&mut self) -> Result<RonValue, String> {
        self.pos += 1;
        self.depth += 1;
        let mut fields = BTreeMap::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b')') {
                self.pos += 1;
                self.depth -= 1;
                return Ok(RonValue::Struct(fields));
            }
            let key = self.parse_ident_raw()?;
            self.skip_ws_and_comments()?;
            if self.peek() != Some(b':') {
                return Err(format!("expected `:` after struct field `{key}`"));
            }
            self.pos += 1;
            let value = self.parse_value()?;
            if fields.insert(key.clone(), value).is_some() {
                return Err(format!("duplicate field `{key}` in RON struct"));
            }
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b',') {
                self.pos += 1;
            } else if self.peek() != Some(b')') {
                return Err(format!("expected `,` or `)` after field `{key}`"));
            }
        }
    }

    fn parse_list(&mut self) -> Result<RonValue, String> {
        self.pos += 1;
        self.depth += 1;
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b']') {
                self.pos += 1;
                self.depth -= 1;
                return Ok(RonValue::List(items));
            }
            let item = self.parse_value()?;
            items.push(item);
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b',') {
                self.pos += 1;
            } else if self.peek() != Some(b']') {
                return Err(String::from("expected `,` or `]` in RON list"));
            }
        }
    }

    fn parse_map(&mut self) -> Result<RonValue, String> {
        self.pos += 1;
        self.depth += 1;
        let mut pairs = Vec::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b'}') {
                self.pos += 1;
                self.depth -= 1;
                return Ok(RonValue::Map(pairs));
            }
            let key = self.parse_value()?;
            self.skip_ws_and_comments()?;
            if self.peek() != Some(b':') {
                return Err(String::from("expected `:` in RON map entry"));
            }
            self.pos += 1;
            let val = self.parse_value()?;
            pairs.push((key, val));
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b',') {
                self.pos += 1;
            } else if self.peek() != Some(b'}') {
                return Err(String::from("expected `,` or `}` in RON map"));
            }
        }
    }
}

fn parse_snapshot_ron(input: &str) -> Result<NarrativeMediaBundleSnapshot, String> {
    let mut parser = RonParser::new(input);
    let root = parser.parse_value()?;
    parser.skip_ws_and_comments()?;
    if parser.pos != parser.bytes.len() {
        return Err(format!("trailing characters in RON at byte {}", parser.pos));
    }
    let RonValue::Struct(map) = root else {
        return Err(String::from("snapshot RON root must be a struct"));
    };

    let allowed = [
        "schema_version",
        "snapshot_seq",
        "bundle_version",
        "default_locale",
        "supported_locales",
        "entries",
        "audit_summary",
        "tags",
        "metadata",
        "catalog_blake3_hex",
        "content_blake3_hex",
    ];
    for key in map.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("unknown field `{key}` in snapshot RON"));
        }
    }

    let schema_version = ron_req_u32(&map, "schema_version")?;
    let snapshot_seq = ron_req_u64(&map, "snapshot_seq")?;
    let bundle_version = ron_req_str(&map, "bundle_version")?;
    let default_locale = ron_req_str(&map, "default_locale")?;

    let mut supported_locales = BTreeSet::new();
    match map.get("supported_locales") {
        Some(RonValue::List(items)) => {
            for item in items {
                match item {
                    RonValue::Str(s) => {
                        supported_locales.insert(s.clone());
                    }
                    _ => return Err(String::from("`supported_locales` elements must be strings")),
                }
            }
        }
        _ => return Err(String::from("missing list field `supported_locales`")),
    }

    let mut entries = Vec::new();
    match map.get("entries") {
        Some(RonValue::List(items)) => {
            for item in items {
                entries.push(parse_entry_ron(item)?);
            }
        }
        _ => return Err(String::from("missing list field `entries`")),
    }

    let audit_val = map
        .get("audit_summary")
        .ok_or_else(|| String::from("missing field `audit_summary`"))?;
    let audit_summary = parse_audit_summary_ron(audit_val)?;

    let mut tags = BTreeSet::new();
    match map.get("tags") {
        Some(RonValue::List(items)) => {
            for item in items {
                match item {
                    RonValue::Str(s) => {
                        tags.insert(s.clone());
                    }
                    _ => return Err(String::from("`tags` elements must be strings")),
                }
            }
        }
        _ => return Err(String::from("missing list field `tags`")),
    }

    let mut metadata = BTreeMap::new();
    match map.get("metadata") {
        Some(RonValue::Map(pairs)) => {
            for (k, v) in pairs {
                let (RonValue::Str(ks), RonValue::Str(vs)) = (k, v) else {
                    return Err(String::from("`metadata` entries must be string -> string"));
                };
                if metadata.insert(ks.clone(), vs.clone()).is_some() {
                    return Err(format!("duplicate metadata key `{ks}`"));
                }
            }
        }
        _ => return Err(String::from("missing map field `metadata`")),
    }

    let catalog_blake3_hex = ron_req_str(&map, "catalog_blake3_hex")?;
    let content_blake3_hex = ron_req_str(&map, "content_blake3_hex")?;

    Ok(NarrativeMediaBundleSnapshot {
        schema_version,
        snapshot_seq,
        bundle_version,
        default_locale,
        supported_locales,
        entries,
        audit_summary,
        tags,
        metadata,
        catalog_blake3_hex,
        content_blake3_hex,
    })
}

fn parse_entry_ron(val: &RonValue) -> Result<NarrativeMediaBundleEntry, String> {
    let RonValue::Struct(map) = val else {
        return Err(String::from("entry in RON must be a struct"));
    };
    let allowed = [
        "line_key",
        "scene_id",
        "locale_tag",
        "origin",
        "voiceover_audio_path",
        "voiceover_blake3_hex",
        "voiceover_byte_size",
        "voiceover_duration_ms",
        "subtitle_key",
        "subtitle_cue_count",
        "lip_sync_cue_count",
        "audit_status",
        "has_same_priority_conflict",
    ];
    for key in map.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("unknown field `{key}` in entry RON"));
        }
    }
    let Some(RonValue::Struct(origin_map)) = map.get("origin") else {
        return Err(String::from("missing struct field `origin`"));
    };
    let origin_allowed = ["tier", "mount_id", "priority"];
    for key in origin_map.keys() {
        if !origin_allowed.contains(&key.as_str()) {
            return Err(format!("unknown field `{key}` in origin RON"));
        }
    }
    let tier = NarrativeMediaBundleLayerTier::parse(&ron_req_ident_or_str(origin_map, "tier")?)?;
    let mount_id = ron_req_str(origin_map, "mount_id")?;
    let priority = ron_req_i32(origin_map, "priority")?;

    Ok(NarrativeMediaBundleEntry {
        line_key: ron_req_str(map, "line_key")?,
        scene_id: ron_req_str(map, "scene_id")?,
        locale_tag: ron_req_str(map, "locale_tag")?,
        origin: NarrativeMediaBundleOrigin {
            tier,
            mount_id,
            priority,
        },
        voiceover_audio_path: ron_opt_str(map, "voiceover_audio_path")?,
        voiceover_blake3_hex: ron_opt_str(map, "voiceover_blake3_hex")?,
        voiceover_byte_size: ron_req_u64(map, "voiceover_byte_size")?,
        voiceover_duration_ms: ron_req_u32(map, "voiceover_duration_ms")?,
        subtitle_key: ron_opt_str(map, "subtitle_key")?,
        subtitle_cue_count: ron_req_u32(map, "subtitle_cue_count")?,
        lip_sync_cue_count: ron_req_u32(map, "lip_sync_cue_count")?,
        audit_status: NarrativeMediaBundleAuditStatus::parse(&ron_req_ident_or_str(
            map,
            "audit_status",
        )?)?,
        has_same_priority_conflict: ron_req_bool(map, "has_same_priority_conflict")?,
    })
}

fn parse_audit_summary_ron(val: &RonValue) -> Result<NarrativeMediaBundleAuditSummary, String> {
    let RonValue::Struct(map) = val else {
        return Err(String::from("audit_summary in RON must be a struct"));
    };
    let allowed = [
        "status",
        "info_count",
        "warning_count",
        "error_count",
        "orphan_audio_asset_count",
        "same_priority_conflict_count",
        "timecode_error_count",
    ];
    for key in map.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("unknown field `{key}` in audit_summary RON"));
        }
    }
    Ok(NarrativeMediaBundleAuditSummary {
        status: NarrativeMediaBundleAuditStatus::parse(&ron_req_ident_or_str(map, "status")?)?,
        info_count: ron_req_u32(map, "info_count")?,
        warning_count: ron_req_u32(map, "warning_count")?,
        error_count: ron_req_u32(map, "error_count")?,
        orphan_audio_asset_count: ron_req_u32(map, "orphan_audio_asset_count")?,
        same_priority_conflict_count: ron_req_u32(map, "same_priority_conflict_count")?,
        timecode_error_count: ron_req_u32(map, "timecode_error_count")?,
    })
}

fn ron_req_str(map: &BTreeMap<String, RonValue>, key: &str) -> Result<String, String> {
    match map.get(key) {
        Some(RonValue::Str(s)) => Ok(s.clone()),
        _ => Err(format!("missing or non-string field `{key}`")),
    }
}

fn ron_req_ident_or_str(map: &BTreeMap<String, RonValue>, key: &str) -> Result<String, String> {
    match map.get(key) {
        Some(RonValue::Ident(s) | RonValue::Str(s)) => Ok(s.clone()),
        _ => Err(format!("missing or invalid enum field `{key}`")),
    }
}

fn ron_opt_str(map: &BTreeMap<String, RonValue>, key: &str) -> Result<Option<String>, String> {
    match map.get(key) {
        Some(RonValue::OptionNone) => Ok(None),
        Some(RonValue::OptionSome(inner)) => match inner.as_ref() {
            RonValue::Str(s) => Ok(Some(s.clone())),
            _ => Err(format!("field `{key}` Some(...) must hold a string")),
        },
        _ => Err(format!("missing or invalid Option<String> field `{key}`")),
    }
}

fn ron_req_u64(map: &BTreeMap<String, RonValue>, key: &str) -> Result<u64, String> {
    match map.get(key) {
        Some(RonValue::Int(v)) => {
            u64::try_from(*v).map_err(|_| format!("u64 range error in `{key}`"))
        }
        _ => Err(format!("missing or invalid u64 field `{key}`")),
    }
}

fn ron_req_u32(map: &BTreeMap<String, RonValue>, key: &str) -> Result<u32, String> {
    match map.get(key) {
        Some(RonValue::Int(v)) => {
            u32::try_from(*v).map_err(|_| format!("u32 range error in `{key}`"))
        }
        _ => Err(format!("missing or invalid u32 field `{key}`")),
    }
}

fn ron_req_i32(map: &BTreeMap<String, RonValue>, key: &str) -> Result<i32, String> {
    match map.get(key) {
        Some(RonValue::Int(v)) => {
            i32::try_from(*v).map_err(|_| format!("i32 range error in `{key}`"))
        }
        _ => Err(format!("missing or invalid i32 field `{key}`")),
    }
}

fn ron_req_bool(map: &BTreeMap<String, RonValue>, key: &str) -> Result<bool, String> {
    match map.get(key) {
        Some(RonValue::Bool(v)) => Ok(*v),
        _ => Err(format!("missing or invalid bool field `{key}`")),
    }
}

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use unbound_engine_assets::normalize_locale_tag;
use unbound_engine_core::{Blake3Hasher, hash_to_hex};

use crate::doctor::normalize_display_path;
use crate::json::{JsonValue, ParsedJson};
use crate::{
    EXIT_I18N_VARIANT_STORE_CORRUPTED, EXIT_I18N_VARIANT_STORE_FAILED,
    EXIT_I18N_VARIANT_STORE_NOT_FOUND, EXIT_OK, HubError,
};

pub const I18N_VARIANT_STORE_CLI_JSON_SCHEMA_VERSION: u64 = 1;
pub const I18N_VARIANT_SNAPSHOT_SCHEMA_VERSION: u32 = 1;
pub const I18N_VARIANT_STORE_DIR_NAME: &str = "i18n_variant_snapshots";
pub const I18N_VARIANT_ACTIVE_FILE_NAME: &str = "active_variant_snapshot.ron";
pub const I18N_VARIANT_HISTORY_DIR_NAME: &str = "history";
pub const I18N_VARIANT_QUARANTINE_DIR_NAME: &str = "quarantine";
pub const I18N_VARIANT_FILE_EXTENSION: &str = ".variant.ron";
pub const I18N_VARIANT_BACKUP_SUFFIX: &str = ".bak";
pub const I18N_VARIANT_TEMP_SUFFIX: &str = ".tmp";
pub const I18N_VARIANT_QUARANTINE_SUFFIX: &str = ".quarantine";

pub const I18N_VARIANT_STORE_MAX_ENTRIES: usize = 4096;
pub const I18N_VARIANT_STORE_DEFAULT_MAX_HISTORY: usize = 16;
pub const I18N_VARIANT_STORE_MAX_HISTORY_LIMIT: usize = 256;
pub const I18N_VARIANT_STORE_DEFAULT_MAX_QUARANTINE: usize = 32;
pub const I18N_VARIANT_STORE_MAX_QUARANTINE_LIMIT: usize = 256;
pub const I18N_VARIANT_STORE_MAX_PAYLOAD_BYTES: usize = 8 * 1024 * 1024;
pub const I18N_VARIANT_STORE_MAX_MOUNT_ID_LEN: usize = 128;
pub const I18N_VARIANT_STORE_COVERAGE_BPS_SCALE: u32 = 10_000;
pub const MAX_I18N_VARIANT_STORE_RON_DEPTH: usize = 64;

pub const I18N_VARIANT_CATALOG_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:i18n-variant-catalog:v1\0";
pub const I18N_VARIANT_SNAPSHOT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:i18n-variant-snapshot:v1\0";
pub const I18N_VARIANT_DIFF_DIGEST_DOMAIN: &[u8] = b"unbound-engine-persist:i18n-variant-diff:v1\0";
pub const I18N_VARIANT_STORE_CLI_REPORT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-hub:i18n-variant-store-cli:v1\0";

const RESERVED_VIRTUAL_PATH_PREFIXES: [&str; 3] = ["engine/internal/", "crash-bundle/", "meta/"];

static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum I18nVariantStoreOutputFormat {
    #[default]
    Text,
    Json,
    Ron,
}

impl I18nVariantStoreOutputFormat {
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nVariantStoreAssetKind {
    Texture,
    Audio,
    Layout,
    Narrative,
    Subtitle,
}

impl I18nVariantStoreAssetKind {
    #[must_use]
    pub const fn digest_tag(self) -> u8 {
        match self {
            Self::Texture => 1,
            Self::Audio => 2,
            Self::Layout => 3,
            Self::Narrative => 4,
            Self::Subtitle => 5,
        }
    }

    #[must_use]
    pub const fn as_ron_str(self) -> &'static str {
        match self {
            Self::Texture => "Texture",
            Self::Audio => "Audio",
            Self::Layout => "Layout",
            Self::Narrative => "Narrative",
            Self::Subtitle => "Subtitle",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "Texture" | "texture" => Ok(Self::Texture),
            "Audio" | "audio" => Ok(Self::Audio),
            "Layout" | "layout" => Ok(Self::Layout),
            "Narrative" | "narrative" => Ok(Self::Narrative),
            "Subtitle" | "subtitle" => Ok(Self::Subtitle),
            other => Err(format!("unknown asset kind `{other}`")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nVariantStoreLayerTier {
    Base,
    Dlc(i32),
    Mod(i32),
    Patch(i32),
}

impl I18nVariantStoreLayerTier {
    #[must_use]
    pub const fn kind_name(self) -> &'static str {
        match self {
            Self::Base => "Base",
            Self::Dlc(_) => "Dlc",
            Self::Mod(_) => "Mod",
            Self::Patch(_) => "Patch",
        }
    }

    #[must_use]
    pub const fn priority_value(self) -> Option<i32> {
        match self {
            Self::Base => None,
            Self::Dlc(p) | Self::Mod(p) | Self::Patch(p) => Some(p),
        }
    }

    fn write_ron_into(self, out: &mut String) {
        match self {
            Self::Base => out.push_str("Base"),
            Self::Dlc(p) => {
                let _ = write!(out, "Dlc({p})");
            }
            Self::Mod(p) => {
                let _ = write!(out, "Mod({p})");
            }
            Self::Patch(p) => {
                let _ = write!(out, "Patch({p})");
            }
        }
    }

    fn to_json(self) -> JsonValue {
        JsonValue::object([
            ("kind", JsonValue::string(self.kind_name())),
            (
                "priority",
                match self.priority_value() {
                    Some(p) => JsonValue::I64(i64::from(p)),
                    None => JsonValue::Null,
                },
            ),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct I18nVariantStoreOrigin {
    pub mount_id: String,
    pub tier: I18nVariantStoreLayerTier,
    pub priority: i32,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct I18nVariantStoreEntry {
    pub logical_path: String,
    pub kind: I18nVariantStoreAssetKind,
    pub locale_tag: String,
    pub variant_path: String,
    pub origin: I18nVariantStoreOrigin,
    pub blake3_hex: String,
    pub byte_size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nVariantStoreSnapshot {
    pub schema_version: u32,
    pub snapshot_seq: u64,
    pub default_locale: String,
    pub registered_assets: BTreeMap<String, I18nVariantStoreAssetKind>,
    pub entries: Vec<I18nVariantStoreEntry>,
    pub tags: Vec<String>,
    pub metadata: BTreeMap<String, String>,
    pub catalog_blake3_hex: String,
    pub content_blake3_hex: String,
}

impl I18nVariantStoreSnapshot {
    pub fn new(
        snapshot_seq: u64,
        default_locale: &str,
        registered_assets: BTreeMap<String, I18nVariantStoreAssetKind>,
        mut entries: Vec<I18nVariantStoreEntry>,
        tags: Vec<String>,
        metadata: BTreeMap<String, String>,
    ) -> Result<Self, String> {
        if snapshot_seq == 0 {
            return Err(String::from("snapshot_seq must be >= 1"));
        }
        let canonical_default = normalize_locale_tag_checked(default_locale)?;
        let mut canonical_assets = BTreeMap::new();
        for (path, kind) in registered_assets {
            validate_virtual_asset_path(&path)?;
            canonical_assets.insert(path, kind);
        }
        if entries.len() > I18N_VARIANT_STORE_MAX_ENTRIES {
            return Err(format!(
                "variant entry count {} exceeds maximum {}",
                entries.len(),
                I18N_VARIANT_STORE_MAX_ENTRIES
            ));
        }
        for entry in &mut entries {
            validate_virtual_asset_path(&entry.logical_path)?;
            validate_virtual_asset_path(&entry.variant_path)?;
            entry.locale_tag = normalize_locale_tag_checked(&entry.locale_tag)?;
            validate_mount_id(&entry.origin.mount_id)?;
            validate_blake3_hex(&entry.blake3_hex)?;
        }
        entries.sort_by(|a, b| {
            a.logical_path
                .cmp(&b.logical_path)
                .then_with(|| a.locale_tag.cmp(&b.locale_tag))
                .then_with(|| a.variant_path.cmp(&b.variant_path))
        });
        for window in entries.windows(2) {
            if window[0].logical_path == window[1].logical_path
                && window[0].locale_tag == window[1].locale_tag
            {
                return Err(format!(
                    "duplicate variant entry for logical_path `{}` and locale `{}`",
                    window[0].logical_path, window[0].locale_tag
                ));
            }
        }
        let canonical_tags: Vec<String> = tags
            .into_iter()
            .map(|t| t.trim().to_owned())
            .filter(|t| !t.is_empty())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();

        let catalog_blake3_hex =
            compute_catalog_digest(&canonical_default, &canonical_assets, &entries);
        let content_blake3_hex = compute_content_digest(
            I18N_VARIANT_SNAPSHOT_SCHEMA_VERSION,
            snapshot_seq,
            &canonical_default,
            &catalog_blake3_hex,
            &canonical_tags,
            &metadata,
        );

        let snapshot = Self {
            schema_version: I18N_VARIANT_SNAPSHOT_SCHEMA_VERSION,
            snapshot_seq,
            default_locale: canonical_default,
            registered_assets: canonical_assets,
            entries,
            tags: canonical_tags,
            metadata,
            catalog_blake3_hex,
            content_blake3_hex,
        };
        snapshot.verify_integrity()?;
        Ok(snapshot)
    }

    pub fn verify_integrity(&self) -> Result<(), String> {
        if self.schema_version != I18N_VARIANT_SNAPSHOT_SCHEMA_VERSION {
            return Err(format!(
                "unsupported snapshot schema_version {} (expected {})",
                self.schema_version, I18N_VARIANT_SNAPSHOT_SCHEMA_VERSION
            ));
        }
        if self.snapshot_seq == 0 {
            return Err(String::from("snapshot_seq must be >= 1"));
        }
        let canonical_default = normalize_locale_tag_checked(&self.default_locale)?;
        if canonical_default != self.default_locale {
            return Err(format!(
                "non-canonical default_locale `{}` (expected `{canonical_default}`)",
                self.default_locale
            ));
        }
        for path in self.registered_assets.keys() {
            validate_virtual_asset_path(path)?;
        }
        if self.entries.len() > I18N_VARIANT_STORE_MAX_ENTRIES {
            return Err(format!(
                "variant entry count {} exceeds maximum {}",
                self.entries.len(),
                I18N_VARIANT_STORE_MAX_ENTRIES
            ));
        }
        let mut seen_keys = BTreeSet::new();
        for (idx, entry) in self.entries.iter().enumerate() {
            validate_virtual_asset_path(&entry.logical_path)?;
            validate_virtual_asset_path(&entry.variant_path)?;
            let canonical_locale = normalize_locale_tag_checked(&entry.locale_tag)?;
            if canonical_locale != entry.locale_tag {
                return Err(format!(
                    "non-canonical locale_tag `{}` on entry `{}`",
                    entry.locale_tag, entry.logical_path
                ));
            }
            validate_mount_id(&entry.origin.mount_id)?;
            validate_blake3_hex(&entry.blake3_hex)?;
            if !seen_keys.insert((entry.logical_path.as_str(), entry.locale_tag.as_str())) {
                return Err(format!(
                    "duplicate variant entry for `{}` @ `{}`",
                    entry.logical_path, entry.locale_tag
                ));
            }
            if idx > 0 {
                let prev = &self.entries[idx - 1];
                let ord = prev
                    .logical_path
                    .cmp(&entry.logical_path)
                    .then_with(|| prev.locale_tag.cmp(&entry.locale_tag));
                if ord.is_gt() {
                    return Err(String::from(
                        "entries are not sorted in canonical (logical_path, locale_tag) order",
                    ));
                }
            }
        }
        validate_blake3_hex(&self.catalog_blake3_hex)?;
        validate_blake3_hex(&self.content_blake3_hex)?;

        let expected_catalog =
            compute_catalog_digest(&self.default_locale, &self.registered_assets, &self.entries);
        if expected_catalog != self.catalog_blake3_hex {
            return Err(format!(
                "catalog_blake3_hex mismatch: expected `{expected_catalog}`, found `{}`",
                self.catalog_blake3_hex
            ));
        }
        let expected_content = compute_content_digest(
            self.schema_version,
            self.snapshot_seq,
            &self.default_locale,
            &self.catalog_blake3_hex,
            &self.tags,
            &self.metadata,
        );
        if expected_content != self.content_blake3_hex {
            return Err(format!(
                "content_blake3_hex mismatch: expected `{expected_content}`, found `{}`",
                self.content_blake3_hex
            ));
        }
        Ok(())
    }

    #[must_use]
    pub fn locale_coverages(&self) -> BTreeMap<String, I18nVariantStoreLocaleCoverage> {
        compute_locale_coverages(self)
    }

    #[must_use]
    pub fn summary(&self) -> I18nVariantStoreSnapshotSummary {
        let coverages = self.locale_coverages();
        I18nVariantStoreSnapshotSummary {
            schema_version: self.schema_version,
            snapshot_seq: self.snapshot_seq,
            default_locale: self.default_locale.clone(),
            registered_asset_count: self.registered_assets.len(),
            entry_count: self.entries.len(),
            locale_count: coverages.len(),
            tags: self.tags.clone(),
            catalog_blake3_hex: self.catalog_blake3_hex.clone(),
            content_blake3_hex: self.content_blake3_hex.clone(),
            locale_coverages: coverages,
        }
    }

    #[must_use]
    pub fn to_canonical_ron(&self) -> String {
        let mut out = String::with_capacity(512 + self.entries.len() * 192);
        self.to_canonical_ron_into(&mut out);
        out
    }

    pub fn to_canonical_ron_into(&self, out: &mut String) {
        out.clear();
        out.push_str("(\n");
        let _ = writeln!(out, "    schema_version: {},", self.schema_version);
        let _ = writeln!(out, "    snapshot_seq: {},", self.snapshot_seq);
        out.push_str("    default_locale: ");
        write_ron_escaped_string(&self.default_locale, out);
        out.push_str(",\n");

        out.push_str("    registered_assets: ");
        if self.registered_assets.is_empty() {
            out.push_str("{},\n");
        } else {
            out.push_str("{\n");
            for (path, kind) in &self.registered_assets {
                out.push_str("        ");
                write_ron_escaped_string(path, out);
                let _ = writeln!(out, ": {},", kind.as_ron_str());
            }
            out.push_str("    },\n");
        }

        out.push_str("    entries: ");
        if self.entries.is_empty() {
            out.push_str("[],\n");
        } else {
            out.push_str("[\n");
            for entry in &self.entries {
                out.push_str("        (\n");
                out.push_str("            logical_path: ");
                write_ron_escaped_string(&entry.logical_path, out);
                out.push_str(",\n");
                let _ = writeln!(out, "            kind: {},", entry.kind.as_ron_str());
                out.push_str("            locale_tag: ");
                write_ron_escaped_string(&entry.locale_tag, out);
                out.push_str(",\n");
                out.push_str("            variant_path: ");
                write_ron_escaped_string(&entry.variant_path, out);
                out.push_str(",\n");
                out.push_str("            origin: (\n");
                out.push_str("                mount_id: ");
                write_ron_escaped_string(&entry.origin.mount_id, out);
                out.push_str(",\n");
                out.push_str("                tier: ");
                entry.origin.tier.write_ron_into(out);
                out.push_str(",\n");
                let _ = writeln!(out, "                priority: {},", entry.origin.priority);
                out.push_str("            ),\n");
                out.push_str("            blake3_hex: ");
                write_ron_escaped_string(&entry.blake3_hex, out);
                out.push_str(",\n");
                let _ = writeln!(out, "            byte_size: {},", entry.byte_size);
                out.push_str("        ),\n");
            }
            out.push_str("    ],\n");
        }

        out.push_str("    tags: ");
        if self.tags.is_empty() {
            out.push_str("[],\n");
        } else {
            out.push_str("[\n");
            for tag in &self.tags {
                out.push_str("        ");
                write_ron_escaped_string(tag, out);
                out.push_str(",\n");
            }
            out.push_str("    ],\n");
        }

        out.push_str("    metadata: ");
        if self.metadata.is_empty() {
            out.push_str("{},\n");
        } else {
            out.push_str("{\n");
            for (k, v) in &self.metadata {
                out.push_str("        ");
                write_ron_escaped_string(k, out);
                out.push_str(": ");
                write_ron_escaped_string(v, out);
                out.push_str(",\n");
            }
            out.push_str("    },\n");
        }

        out.push_str("    catalog_blake3_hex: ");
        write_ron_escaped_string(&self.catalog_blake3_hex, out);
        out.push_str(",\n");
        out.push_str("    content_blake3_hex: ");
        write_ron_escaped_string(&self.content_blake3_hex, out);
        out.push_str(",\n");
        out.push_str(")\n");
    }

    #[must_use]
    pub fn to_deterministic_json(&self) -> String {
        let mut out = String::with_capacity(512 + self.entries.len() * 220);
        self.to_deterministic_json_into(&mut out);
        out
    }

    pub fn to_deterministic_json_into(&self, out: &mut String) {
        self.to_json_value().write_pretty_into(out);
        out.push('\n');
    }

    fn to_json_value(&self) -> JsonValue {
        let assets_map = JsonValue::object(
            self.registered_assets
                .iter()
                .map(|(k, v)| (k.as_str(), JsonValue::string(v.as_ron_str()))),
        );
        let entries_arr = JsonValue::Array(
            self.entries
                .iter()
                .map(entry_to_json_value)
                .collect::<Vec<_>>(),
        );
        let tags_arr = JsonValue::Array(self.tags.iter().map(JsonValue::string).collect());
        let meta_map = JsonValue::object(
            self.metadata
                .iter()
                .map(|(k, v)| (k.as_str(), JsonValue::string(v))),
        );
        JsonValue::object([
            (
                "catalog_blake3_hex",
                JsonValue::string(&self.catalog_blake3_hex),
            ),
            (
                "content_blake3_hex",
                JsonValue::string(&self.content_blake3_hex),
            ),
            ("default_locale", JsonValue::string(&self.default_locale)),
            ("entries", entries_arr),
            ("metadata", meta_map),
            ("registered_assets", assets_map),
            (
                "schema_version",
                JsonValue::U64(u64::from(self.schema_version)),
            ),
            ("snapshot_seq", JsonValue::U64(self.snapshot_seq)),
            ("tags", tags_arr),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nVariantStoreLocaleCoverage {
    pub locale_tag: String,
    pub total_assets: usize,
    pub covered_assets: usize,
    pub missing_assets: usize,
    pub coverage_bps: u32,
    pub total_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nVariantStoreSnapshotSummary {
    pub schema_version: u32,
    pub snapshot_seq: u64,
    pub default_locale: String,
    pub registered_asset_count: usize,
    pub entry_count: usize,
    pub locale_count: usize,
    pub tags: Vec<String>,
    pub catalog_blake3_hex: String,
    pub content_blake3_hex: String,
    pub locale_coverages: BTreeMap<String, I18nVariantStoreLocaleCoverage>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nVariantStoreHistoryItem {
    pub sequence: u64,
    pub file_name: String,
    pub healthy: bool,
    pub entry_count: usize,
    pub registered_asset_count: usize,
    pub catalog_blake3_hex: String,
    pub content_blake3_hex: String,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum I18nVariantStoreIntegrityStatus {
    Healthy,
    Empty,
    Corrupted,
}

impl I18nVariantStoreIntegrityStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Empty => "empty",
            Self::Corrupted => "corrupted",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum I18nVariantStoreDiffKind {
    Added,
    Removed,
    Modified,
}

impl I18nVariantStoreDiffKind {
    #[must_use]
    pub const fn digest_tag(self) -> u8 {
        match self {
            Self::Added => 1,
            Self::Removed => 2,
            Self::Modified => 3,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Removed => "removed",
            Self::Modified => "modified",
        }
    }

    #[must_use]
    pub const fn as_ron_str(self) -> &'static str {
        match self {
            Self::Added => "Added",
            Self::Removed => "Removed",
            Self::Modified => "Modified",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nVariantStoreEntryDiff {
    pub logical_path: String,
    pub locale_tag: String,
    pub kind: I18nVariantStoreDiffKind,
    pub before: Option<I18nVariantStoreEntry>,
    pub after: Option<I18nVariantStoreEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nVariantStoreLocaleCoverageDiff {
    pub locale_tag: String,
    pub before: I18nVariantStoreLocaleCoverage,
    pub after: I18nVariantStoreLocaleCoverage,
    pub covered_assets_delta: i64,
    pub missing_assets_delta: i64,
    pub coverage_bps_delta: i32,
    pub total_bytes_delta: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nVariantStoreManifestDiff {
    pub from_seq: u64,
    pub to_seq: u64,
    pub from_catalog_blake3_hex: String,
    pub to_catalog_blake3_hex: String,
    pub added_count: usize,
    pub removed_count: usize,
    pub modified_count: usize,
    pub unchanged_count: usize,
    pub entry_diffs: Vec<I18nVariantStoreEntryDiff>,
    pub locale_coverage_diffs: BTreeMap<String, I18nVariantStoreLocaleCoverageDiff>,
    pub diff_blake3_hex: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum I18nVariantStoreRecoverySource {
    ActiveHealthy,
    RestoredFromHistory(u64),
    ClearedEmpty,
}

impl I18nVariantStoreRecoverySource {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ActiveHealthy => "active_healthy",
            Self::RestoredFromHistory(_) => "restored_from_history",
            Self::ClearedEmpty => "cleared_empty",
        }
    }

    fn write_ron_into(self, out: &mut String) {
        match self {
            Self::ActiveHealthy => out.push_str("ActiveHealthy"),
            Self::RestoredFromHistory(seq) => {
                let _ = write!(out, "RestoredFromHistory({seq})");
            }
            Self::ClearedEmpty => out.push_str("ClearedEmpty"),
        }
    }

    fn to_json(self) -> JsonValue {
        match self {
            Self::ActiveHealthy => JsonValue::object([
                ("kind", JsonValue::string("active_healthy")),
                ("sequence", JsonValue::Null),
            ]),
            Self::RestoredFromHistory(seq) => JsonValue::object([
                ("kind", JsonValue::string("restored_from_history")),
                ("sequence", JsonValue::U64(seq)),
            ]),
            Self::ClearedEmpty => JsonValue::object([
                ("kind", JsonValue::string("cleared_empty")),
                ("sequence", JsonValue::Null),
            ]),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nVariantStoreQuarantineRecord {
    pub source_rel_path: String,
    pub quarantine_file_name: String,
    pub corrupt_blake3_hex: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nVariantStoreInspectOptions {
    pub store_dir: PathBuf,
    pub format: I18nVariantStoreOutputFormat,
    pub out_path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nVariantStoreDiffOptions {
    pub store_dir: PathBuf,
    pub from_seq: u64,
    pub to_seq: u64,
    pub format: I18nVariantStoreOutputFormat,
    pub out_path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nVariantStoreRecoverOptions {
    pub store_dir: PathBuf,
    pub dry_run: bool,
    pub max_quarantine: usize,
    pub format: I18nVariantStoreOutputFormat,
    pub out_path: Option<PathBuf>,
}

impl Default for I18nVariantStoreRecoverOptions {
    fn default() -> Self {
        Self {
            store_dir: PathBuf::new(),
            dry_run: false,
            max_quarantine: I18N_VARIANT_STORE_DEFAULT_MAX_QUARANTINE,
            format: I18nVariantStoreOutputFormat::Text,
            out_path: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nVariantStoreRollbackOptions {
    pub store_dir: PathBuf,
    pub target_seq: u64,
    pub format: I18nVariantStoreOutputFormat,
    pub out_path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nVariantStoreInspectReport {
    pub schema_version: u64,
    pub store_dir: String,
    pub integrity_status: I18nVariantStoreIntegrityStatus,
    pub active_error: Option<String>,
    pub active_snapshot: Option<I18nVariantStoreSnapshotSummary>,
    pub history: Vec<I18nVariantStoreHistoryItem>,
    pub quarantine_files: Vec<String>,
    pub report_digest_blake3_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nVariantStoreDiffReport {
    pub schema_version: u64,
    pub store_dir: String,
    pub diff: I18nVariantStoreManifestDiff,
    pub report_digest_blake3_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nVariantStoreRecoverReport {
    pub schema_version: u64,
    pub store_dir: String,
    pub dry_run: bool,
    pub integrity_status: I18nVariantStoreIntegrityStatus,
    pub recovery_source: I18nVariantStoreRecoverySource,
    pub active_snapshot: Option<I18nVariantStoreSnapshotSummary>,
    pub quarantined_records: Vec<I18nVariantStoreQuarantineRecord>,
    pub pruned_quarantine_files: Vec<String>,
    pub remaining_history_sequences: Vec<u64>,
    pub report_digest_blake3_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nVariantStoreRollbackReport {
    pub schema_version: u64,
    pub store_dir: String,
    pub previous_active_seq: Option<u64>,
    pub target_seq: u64,
    pub active_snapshot: I18nVariantStoreSnapshotSummary,
    pub report_digest_blake3_hex: String,
}

#[must_use]
pub fn i18n_variant_store_usage_text() -> String {
    [
        "unbound-engine-hub i18n-variant-store - inspect, diff, recover, and roll back multilingual asset variant manifest snapshot stores",
        "",
        "USAGE:",
        "  unbound-engine-hub i18n-variant-store inspect (<store_dir> | --store <store_dir>) [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub i18n-variant-store diff (<store_dir> | --store <store_dir>) --from <seq> --to <seq> [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub i18n-variant-store recover (<store_dir> | --store <store_dir>) [--dry-run] [--max-quarantine <usize>] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub i18n-variant-store rollback (<store_dir> | --store <store_dir>) --to <seq> [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "",
        "EXIT CODES:",
        "  0   operation succeeded cleanly",
        "  78  store corruption or tampering detected (quarantine triggered or integrity verification failed)",
        "  79  requested snapshot sequence not found or cannot be diffed/rolled back",
        "  80  I/O, parse, or argument error",
    ]
    .join("\n")
}

#[must_use]
pub fn history_file_name_for_seq(sequence: u64) -> String {
    format!("seq_{sequence:020}{I18N_VARIANT_FILE_EXTENSION}")
}

#[must_use]
pub fn parse_history_file_sequence(file_name: &str) -> Option<u64> {
    let stem = file_name
        .strip_prefix("seq_")?
        .strip_suffix(I18N_VARIANT_FILE_EXTENSION)?;
    if stem.len() != 20 || !stem.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    stem.parse::<u64>().ok().filter(|&seq| seq > 0)
}

pub fn save_i18n_variant_store_snapshot(
    root_or_store_dir: &Path,
    snapshot: &I18nVariantStoreSnapshot,
    max_history: usize,
) -> Result<PathBuf, String> {
    snapshot.verify_integrity()?;
    let bounded_max_history = max_history.clamp(1, I18N_VARIANT_STORE_MAX_HISTORY_LIMIT);
    let store_dir = resolve_store_dir(root_or_store_dir);
    let history_dir = store_dir.join(I18N_VARIANT_HISTORY_DIR_NAME);
    let quarantine_dir = store_dir.join(I18N_VARIANT_QUARANTINE_DIR_NAME);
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
    if payload.len() > I18N_VARIANT_STORE_MAX_PAYLOAD_BYTES {
        return Err(format!(
            "serialized snapshot size {} exceeds limit {}",
            payload.len(),
            I18N_VARIANT_STORE_MAX_PAYLOAD_BYTES
        ));
    }

    let history_path = history_dir.join(history_file_name_for_seq(snapshot.snapshot_seq));
    atomic_write_and_verify(&history_path, payload.as_bytes())?;

    let active_path = store_dir.join(I18N_VARIANT_ACTIVE_FILE_NAME);
    atomic_write_with_backup_and_verify(&active_path, payload.as_bytes())?;

    prune_history_files(&history_dir, bounded_max_history)?;
    Ok(store_dir)
}

pub fn run_i18n_variant_store_subcommand(args: &[String]) -> Result<String, HubError> {
    let Some(first) = args.first().map(String::as_str) else {
        return Err(store_failed_error(
            "I18N_VARIANT_STORE_MISSING_SUBCOMMAND",
            I18nVariantStoreOutputFormat::Text,
            &format!(
                "missing subcommand for `i18n-variant-store` (expected `inspect`, `diff`, `recover`, or `rollback`)\n\n{}",
                i18n_variant_store_usage_text()
            ),
        ));
    };

    match first {
        "help" | "--help" | "-h" => Ok(i18n_variant_store_usage_text()),
        "inspect" => run_inspect_cli(&args[1..]),
        "diff" => run_diff_cli(&args[1..]),
        "recover" => run_recover_cli(&args[1..]),
        "rollback" => run_rollback_cli(&args[1..]),
        other => Err(store_failed_error(
            "I18N_VARIANT_STORE_UNKNOWN_SUBCOMMAND",
            detect_requested_format(&args[1..]),
            &format!(
                "unknown `i18n-variant-store` subcommand `{other}` (expected `inspect`, `diff`, `recover`, or `rollback`)"
            ),
        )),
    }
}

pub fn inspect_i18n_variant_store_cli(
    options: &I18nVariantStoreInspectOptions,
) -> Result<I18nVariantStoreInspectReport, HubError> {
    let store_dir = resolve_existing_store_dir(&options.store_dir, options.format)?;
    let display_dir = normalize_display_path(&store_dir);

    let active_path = store_dir.join(I18N_VARIANT_ACTIVE_FILE_NAME);
    let mut active_snapshot = None;
    let mut active_error = None;
    let mut has_corruption = false;

    if active_path.exists() {
        match load_and_verify_snapshot_file(&active_path) {
            Ok(snap) => active_snapshot = Some(snap.summary()),
            Err(err) => {
                has_corruption = true;
                active_error = Some(err);
            }
        }
    }

    let history_dir = store_dir.join(I18N_VARIANT_HISTORY_DIR_NAME);
    let mut history_items = Vec::new();
    if history_dir.is_dir() {
        let mut entries = collect_sorted_file_names(&history_dir, options.format)?;
        entries.retain(|name| name.ends_with(I18N_VARIANT_FILE_EXTENSION));
        for file_name in entries {
            let file_path = history_dir.join(&file_name);
            let parsed_seq = parse_history_file_sequence(&file_name);
            match load_and_verify_snapshot_file(&file_path) {
                Ok(snap) => {
                    if let Some(expected_seq) = parsed_seq
                        && snap.snapshot_seq != expected_seq
                    {
                        has_corruption = true;
                        history_items.push(I18nVariantStoreHistoryItem {
                            sequence: expected_seq,
                            file_name,
                            healthy: false,
                            entry_count: snap.entries.len(),
                            registered_asset_count: snap.registered_assets.len(),
                            catalog_blake3_hex: snap.catalog_blake3_hex,
                            content_blake3_hex: snap.content_blake3_hex,
                            error: Some(format!(
                                "filename sequence {expected_seq} does not match snapshot_seq {}",
                                snap.snapshot_seq
                            )),
                        });
                    } else {
                        history_items.push(I18nVariantStoreHistoryItem {
                            sequence: snap.snapshot_seq,
                            file_name,
                            healthy: true,
                            entry_count: snap.entries.len(),
                            registered_asset_count: snap.registered_assets.len(),
                            catalog_blake3_hex: snap.catalog_blake3_hex,
                            content_blake3_hex: snap.content_blake3_hex,
                            error: None,
                        });
                    }
                }
                Err(err) => {
                    has_corruption = true;
                    history_items.push(I18nVariantStoreHistoryItem {
                        sequence: parsed_seq.unwrap_or(0),
                        file_name,
                        healthy: false,
                        entry_count: 0,
                        registered_asset_count: 0,
                        catalog_blake3_hex: String::new(),
                        content_blake3_hex: String::new(),
                        error: Some(err),
                    });
                }
            }
        }
    }
    history_items.sort_by(|a, b| {
        a.sequence
            .cmp(&b.sequence)
            .then_with(|| a.file_name.cmp(&b.file_name))
    });

    let quarantine_dir = store_dir.join(I18N_VARIANT_QUARANTINE_DIR_NAME);
    let quarantine_files = if quarantine_dir.is_dir() {
        collect_sorted_file_names(&quarantine_dir, options.format)?
            .into_iter()
            .filter(|name| name.ends_with(I18N_VARIANT_QUARANTINE_SUFFIX))
            .collect()
    } else {
        Vec::new()
    };

    let integrity_status = if has_corruption {
        I18nVariantStoreIntegrityStatus::Corrupted
    } else if active_snapshot.is_none() && history_items.is_empty() {
        I18nVariantStoreIntegrityStatus::Empty
    } else {
        I18nVariantStoreIntegrityStatus::Healthy
    };

    let mut report = I18nVariantStoreInspectReport {
        schema_version: I18N_VARIANT_STORE_CLI_JSON_SCHEMA_VERSION,
        store_dir: display_dir,
        integrity_status,
        active_error,
        active_snapshot,
        history: history_items,
        quarantine_files,
        report_digest_blake3_hex: String::new(),
    };
    report.report_digest_blake3_hex = compute_inspect_report_digest(&report);
    Ok(report)
}

pub fn diff_i18n_variant_store_cli(
    options: &I18nVariantStoreDiffOptions,
) -> Result<I18nVariantStoreDiffReport, HubError> {
    if options.from_seq == 0 || options.to_seq == 0 {
        return Err(store_failed_error(
            "I18N_VARIANT_STORE_INVALID_SEQUENCE",
            options.format,
            "sequence numbers `--from` and `--to` must be >= 1",
        ));
    }
    let store_dir = resolve_existing_store_dir(&options.store_dir, options.format)?;
    let display_dir = normalize_display_path(&store_dir);

    let from_snap = load_snapshot_by_seq(&store_dir, options.from_seq, options.format)?;
    let to_snap = load_snapshot_by_seq(&store_dir, options.to_seq, options.format)?;
    let diff = compute_manifest_diff(&from_snap, &to_snap);

    let mut report = I18nVariantStoreDiffReport {
        schema_version: I18N_VARIANT_STORE_CLI_JSON_SCHEMA_VERSION,
        store_dir: display_dir,
        diff,
        report_digest_blake3_hex: String::new(),
    };
    report.report_digest_blake3_hex = compute_diff_report_digest(&report);
    Ok(report)
}

pub fn recover_i18n_variant_store_cli(
    options: &I18nVariantStoreRecoverOptions,
) -> Result<I18nVariantStoreRecoverReport, HubError> {
    if options.max_quarantine == 0
        || options.max_quarantine > I18N_VARIANT_STORE_MAX_QUARANTINE_LIMIT
    {
        return Err(store_failed_error(
            "I18N_VARIANT_STORE_INVALID_MAX_QUARANTINE",
            options.format,
            &format!(
                "`--max-quarantine` must be between 1 and {I18N_VARIANT_STORE_MAX_QUARANTINE_LIMIT}"
            ),
        ));
    }

    let store_dir = resolve_existing_store_dir(&options.store_dir, options.format)?;
    let display_dir = normalize_display_path(&store_dir);
    let active_path = store_dir.join(I18N_VARIANT_ACTIVE_FILE_NAME);
    let history_dir = store_dir.join(I18N_VARIANT_HISTORY_DIR_NAME);
    let quarantine_dir = store_dir.join(I18N_VARIANT_QUARANTINE_DIR_NAME);

    let mut quarantined_records = Vec::new();
    let mut valid_history: BTreeMap<u64, I18nVariantStoreSnapshot> = BTreeMap::new();

    // 1. Inspect history snapshots first so fallback restoration candidates are known.
    if history_dir.is_dir() {
        let mut names = collect_sorted_file_names(&history_dir, options.format)?;
        names.retain(|name| name.ends_with(I18N_VARIANT_FILE_EXTENSION));
        for file_name in names {
            let file_path = history_dir.join(&file_name);
            let parsed_seq = parse_history_file_sequence(&file_name);
            let validation = match load_and_verify_snapshot_file(&file_path) {
                Ok(snap) => {
                    if let Some(expected_seq) = parsed_seq
                        && snap.snapshot_seq != expected_seq
                    {
                        Err(format!(
                            "filename sequence {expected_seq} does not match snapshot_seq {}",
                            snap.snapshot_seq
                        ))
                    } else {
                        Ok(snap)
                    }
                }
                Err(err) => Err(err),
            };
            match validation {
                Ok(snap) => {
                    valid_history.insert(snap.snapshot_seq, snap);
                }
                Err(reason) => {
                    let record = quarantine_corrupt_file(
                        &store_dir,
                        &file_path,
                        &quarantine_dir,
                        &format!("{I18N_VARIANT_HISTORY_DIR_NAME}/{file_name}"),
                        &file_name,
                        reason,
                        options.dry_run,
                        options.format,
                    )?;
                    quarantined_records.push(record);
                }
            }
        }
    }

    // 2. Inspect active snapshot; quarantine and fall back to newest valid history if corrupt.
    let mut active_healthy_snap: Option<I18nVariantStoreSnapshot> = None;
    let mut active_was_corrupt = false;
    if active_path.exists() {
        match load_and_verify_snapshot_file(&active_path) {
            Ok(snap) => {
                active_healthy_snap = Some(snap);
            }
            Err(reason) => {
                active_was_corrupt = true;
                let record = quarantine_corrupt_file(
                    &store_dir,
                    &active_path,
                    &quarantine_dir,
                    I18N_VARIANT_ACTIVE_FILE_NAME,
                    I18N_VARIANT_ACTIVE_FILE_NAME,
                    reason,
                    options.dry_run,
                    options.format,
                )?;
                quarantined_records.push(record);
            }
        }
    }

    quarantined_records.sort_by(|a, b| {
        a.source_rel_path
            .cmp(&b.source_rel_path)
            .then_with(|| a.quarantine_file_name.cmp(&b.quarantine_file_name))
    });

    let (recovery_source, final_active) = if let Some(snap) = active_healthy_snap {
        (I18nVariantStoreRecoverySource::ActiveHealthy, Some(snap))
    } else if let Some((&latest_seq, latest_snap)) = valid_history.iter().next_back() {
        if !options.dry_run && (active_was_corrupt || !active_path.exists()) {
            let payload = latest_snap.to_canonical_ron();
            atomic_write_with_backup_and_verify(&active_path, payload.as_bytes()).map_err(
                |err| {
                    store_failed_error(
                        "I18N_VARIANT_STORE_RECOVER_WRITE_FAILED",
                        options.format,
                        &err,
                    )
                },
            )?;
        }
        (
            I18nVariantStoreRecoverySource::RestoredFromHistory(latest_seq),
            Some(latest_snap.clone()),
        )
    } else {
        (I18nVariantStoreRecoverySource::ClearedEmpty, None)
    };

    let pruned_quarantine_files = if !options.dry_run && quarantine_dir.is_dir() {
        prune_quarantine_files(&quarantine_dir, options.max_quarantine, options.format)?
    } else {
        Vec::new()
    };

    let remaining_history_sequences: Vec<u64> = valid_history.keys().copied().collect();
    let integrity_status = if !quarantined_records.is_empty() {
        I18nVariantStoreIntegrityStatus::Corrupted
    } else if final_active.is_none() && remaining_history_sequences.is_empty() {
        I18nVariantStoreIntegrityStatus::Empty
    } else {
        I18nVariantStoreIntegrityStatus::Healthy
    };

    let mut report = I18nVariantStoreRecoverReport {
        schema_version: I18N_VARIANT_STORE_CLI_JSON_SCHEMA_VERSION,
        store_dir: display_dir,
        dry_run: options.dry_run,
        integrity_status,
        recovery_source,
        active_snapshot: final_active.as_ref().map(I18nVariantStoreSnapshot::summary),
        quarantined_records,
        pruned_quarantine_files,
        remaining_history_sequences,
        report_digest_blake3_hex: String::new(),
    };
    report.report_digest_blake3_hex = compute_recover_report_digest(&report);
    Ok(report)
}

pub fn rollback_i18n_variant_store_cli(
    options: &I18nVariantStoreRollbackOptions,
) -> Result<I18nVariantStoreRollbackReport, HubError> {
    if options.target_seq == 0 {
        return Err(store_failed_error(
            "I18N_VARIANT_STORE_INVALID_SEQUENCE",
            options.format,
            "target sequence `--to` must be >= 1",
        ));
    }
    let store_dir = resolve_existing_store_dir(&options.store_dir, options.format)?;
    let display_dir = normalize_display_path(&store_dir);

    let active_path = store_dir.join(I18N_VARIANT_ACTIVE_FILE_NAME);
    let previous_active_seq = if active_path.exists() {
        load_and_verify_snapshot_file(&active_path)
            .ok()
            .map(|snap| snap.snapshot_seq)
    } else {
        None
    };

    let target_snap = load_snapshot_by_seq(&store_dir, options.target_seq, options.format)?;
    let payload = target_snap.to_canonical_ron();
    atomic_write_with_backup_and_verify(&active_path, payload.as_bytes()).map_err(|err| {
        store_failed_error(
            "I18N_VARIANT_STORE_ROLLBACK_WRITE_FAILED",
            options.format,
            &err,
        )
    })?;

    let mut report = I18nVariantStoreRollbackReport {
        schema_version: I18N_VARIANT_STORE_CLI_JSON_SCHEMA_VERSION,
        store_dir: display_dir,
        previous_active_seq,
        target_seq: options.target_seq,
        active_snapshot: target_snap.summary(),
        report_digest_blake3_hex: String::new(),
    };
    report.report_digest_blake3_hex = compute_rollback_report_digest(&report);
    Ok(report)
}

fn run_inspect_cli(args: &[String]) -> Result<String, HubError> {
    if args
        .first()
        .is_some_and(|a| matches!(a.as_str(), "--help" | "-h" | "help"))
    {
        return Ok(i18n_variant_store_usage_text());
    }
    let hint_format = detect_requested_format(args);
    let mut store_dir: Option<PathBuf> = None;
    let mut format = I18nVariantStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;
    let mut idx = 0;

    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--store" {
            let val = next_flag_value(args, &mut idx, "--store", hint_format)?;
            store_dir = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--store=") {
            store_dir = Some(PathBuf::from(val));
            idx += 1;
        } else if arg == "--format" {
            let val = next_flag_value(args, &mut idx, "--format", hint_format)?;
            format = I18nVariantStoreOutputFormat::parse(val).map_err(|err| {
                store_failed_error("I18N_VARIANT_STORE_INVALID_FORMAT", hint_format, &err)
            })?;
        } else if let Some(val) = arg.strip_prefix("--format=") {
            format = I18nVariantStoreOutputFormat::parse(val).map_err(|err| {
                store_failed_error("I18N_VARIANT_STORE_INVALID_FORMAT", hint_format, &err)
            })?;
            idx += 1;
        } else if arg == "--json" {
            format = I18nVariantStoreOutputFormat::Json;
            idx += 1;
        } else if arg == "--ron" {
            format = I18nVariantStoreOutputFormat::Ron;
            idx += 1;
        } else if arg == "--out" {
            let val = next_flag_value(args, &mut idx, "--out", hint_format)?;
            out_path = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--out=") {
            out_path = Some(PathBuf::from(val));
            idx += 1;
        } else if arg.starts_with('-') {
            return Err(store_failed_error(
                "I18N_VARIANT_STORE_UNKNOWN_FLAG",
                hint_format,
                &format!("unknown flag `{arg}` for `i18n-variant-store inspect`"),
            ));
        } else if store_dir.is_none() {
            store_dir = Some(PathBuf::from(arg));
            idx += 1;
        } else {
            return Err(store_failed_error(
                "I18N_VARIANT_STORE_UNEXPECTED_ARG",
                hint_format,
                &format!("unexpected positional argument `{arg}` for `i18n-variant-store inspect`"),
            ));
        }
    }

    let Some(store_dir) = store_dir else {
        return Err(store_failed_error(
            "I18N_VARIANT_STORE_MISSING_STORE",
            format,
            "missing `<store_dir>` (or `--store <store_dir>`) for `i18n-variant-store inspect`",
        ));
    };

    let options = I18nVariantStoreInspectOptions {
        store_dir,
        format,
        out_path: out_path.clone(),
    };
    let report = inspect_i18n_variant_store_cli(&options)?;
    let rendered = report.render(format);
    if let Some(ref out_file) = out_path {
        atomic_write_and_verify(out_file, rendered.as_bytes()).map_err(|err| {
            store_failed_error("I18N_VARIANT_STORE_OUT_WRITE_FAILED", format, &err)
        })?;
    }

    if report.integrity_status == I18nVariantStoreIntegrityStatus::Corrupted {
        return Err(HubError::I18nVariantStoreCorrupted {
            code: "I18N_VARIANT_STORE_CORRUPTED",
            report: rendered,
        });
    }
    Ok(rendered)
}

fn run_diff_cli(args: &[String]) -> Result<String, HubError> {
    if args
        .first()
        .is_some_and(|a| matches!(a.as_str(), "--help" | "-h" | "help"))
    {
        return Ok(i18n_variant_store_usage_text());
    }
    let hint_format = detect_requested_format(args);
    let mut store_dir: Option<PathBuf> = None;
    let mut from_seq: Option<u64> = None;
    let mut to_seq: Option<u64> = None;
    let mut format = I18nVariantStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;
    let mut idx = 0;

    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--store" {
            let val = next_flag_value(args, &mut idx, "--store", hint_format)?;
            store_dir = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--store=") {
            store_dir = Some(PathBuf::from(val));
            idx += 1;
        } else if arg == "--from" {
            let val = next_flag_value(args, &mut idx, "--from", hint_format)?;
            from_seq = Some(parse_u64_flag("--from", val, hint_format)?);
        } else if let Some(val) = arg.strip_prefix("--from=") {
            from_seq = Some(parse_u64_flag("--from", val, hint_format)?);
            idx += 1;
        } else if arg == "--to" {
            let val = next_flag_value(args, &mut idx, "--to", hint_format)?;
            to_seq = Some(parse_u64_flag("--to", val, hint_format)?);
        } else if let Some(val) = arg.strip_prefix("--to=") {
            to_seq = Some(parse_u64_flag("--to", val, hint_format)?);
            idx += 1;
        } else if arg == "--format" {
            let val = next_flag_value(args, &mut idx, "--format", hint_format)?;
            format = I18nVariantStoreOutputFormat::parse(val).map_err(|err| {
                store_failed_error("I18N_VARIANT_STORE_INVALID_FORMAT", hint_format, &err)
            })?;
        } else if let Some(val) = arg.strip_prefix("--format=") {
            format = I18nVariantStoreOutputFormat::parse(val).map_err(|err| {
                store_failed_error("I18N_VARIANT_STORE_INVALID_FORMAT", hint_format, &err)
            })?;
            idx += 1;
        } else if arg == "--json" {
            format = I18nVariantStoreOutputFormat::Json;
            idx += 1;
        } else if arg == "--ron" {
            format = I18nVariantStoreOutputFormat::Ron;
            idx += 1;
        } else if arg == "--out" {
            let val = next_flag_value(args, &mut idx, "--out", hint_format)?;
            out_path = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--out=") {
            out_path = Some(PathBuf::from(val));
            idx += 1;
        } else if arg.starts_with('-') {
            return Err(store_failed_error(
                "I18N_VARIANT_STORE_UNKNOWN_FLAG",
                hint_format,
                &format!("unknown flag `{arg}` for `i18n-variant-store diff`"),
            ));
        } else if store_dir.is_none() {
            store_dir = Some(PathBuf::from(arg));
            idx += 1;
        } else {
            return Err(store_failed_error(
                "I18N_VARIANT_STORE_UNEXPECTED_ARG",
                hint_format,
                &format!("unexpected positional argument `{arg}` for `i18n-variant-store diff`"),
            ));
        }
    }

    let Some(store_dir) = store_dir else {
        return Err(store_failed_error(
            "I18N_VARIANT_STORE_MISSING_STORE",
            format,
            "missing `<store_dir>` (or `--store <store_dir>`) for `i18n-variant-store diff`",
        ));
    };
    let Some(from_seq) = from_seq else {
        return Err(store_failed_error(
            "I18N_VARIANT_STORE_MISSING_FROM",
            format,
            "missing required `--from <seq>` for `i18n-variant-store diff`",
        ));
    };
    let Some(to_seq) = to_seq else {
        return Err(store_failed_error(
            "I18N_VARIANT_STORE_MISSING_TO",
            format,
            "missing required `--to <seq>` for `i18n-variant-store diff`",
        ));
    };

    let options = I18nVariantStoreDiffOptions {
        store_dir,
        from_seq,
        to_seq,
        format,
        out_path: out_path.clone(),
    };
    let report = diff_i18n_variant_store_cli(&options)?;
    let rendered = report.render(format);
    if let Some(ref out_file) = out_path {
        atomic_write_and_verify(out_file, rendered.as_bytes()).map_err(|err| {
            store_failed_error("I18N_VARIANT_STORE_OUT_WRITE_FAILED", format, &err)
        })?;
    }
    Ok(rendered)
}

fn run_recover_cli(args: &[String]) -> Result<String, HubError> {
    if args
        .first()
        .is_some_and(|a| matches!(a.as_str(), "--help" | "-h" | "help"))
    {
        return Ok(i18n_variant_store_usage_text());
    }
    let hint_format = detect_requested_format(args);
    let mut store_dir: Option<PathBuf> = None;
    let mut dry_run = false;
    let mut max_quarantine = I18N_VARIANT_STORE_DEFAULT_MAX_QUARANTINE;
    let mut format = I18nVariantStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;
    let mut idx = 0;

    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--store" {
            let val = next_flag_value(args, &mut idx, "--store", hint_format)?;
            store_dir = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--store=") {
            store_dir = Some(PathBuf::from(val));
            idx += 1;
        } else if arg == "--dry-run" {
            dry_run = true;
            idx += 1;
        } else if arg == "--max-quarantine" {
            let val = next_flag_value(args, &mut idx, "--max-quarantine", hint_format)?;
            max_quarantine = parse_usize_flag("--max-quarantine", val, hint_format)?;
        } else if let Some(val) = arg.strip_prefix("--max-quarantine=") {
            max_quarantine = parse_usize_flag("--max-quarantine", val, hint_format)?;
            idx += 1;
        } else if arg == "--format" {
            let val = next_flag_value(args, &mut idx, "--format", hint_format)?;
            format = I18nVariantStoreOutputFormat::parse(val).map_err(|err| {
                store_failed_error("I18N_VARIANT_STORE_INVALID_FORMAT", hint_format, &err)
            })?;
        } else if let Some(val) = arg.strip_prefix("--format=") {
            format = I18nVariantStoreOutputFormat::parse(val).map_err(|err| {
                store_failed_error("I18N_VARIANT_STORE_INVALID_FORMAT", hint_format, &err)
            })?;
            idx += 1;
        } else if arg == "--json" {
            format = I18nVariantStoreOutputFormat::Json;
            idx += 1;
        } else if arg == "--ron" {
            format = I18nVariantStoreOutputFormat::Ron;
            idx += 1;
        } else if arg == "--out" {
            let val = next_flag_value(args, &mut idx, "--out", hint_format)?;
            out_path = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--out=") {
            out_path = Some(PathBuf::from(val));
            idx += 1;
        } else if arg.starts_with('-') {
            return Err(store_failed_error(
                "I18N_VARIANT_STORE_UNKNOWN_FLAG",
                hint_format,
                &format!("unknown flag `{arg}` for `i18n-variant-store recover`"),
            ));
        } else if store_dir.is_none() {
            store_dir = Some(PathBuf::from(arg));
            idx += 1;
        } else {
            return Err(store_failed_error(
                "I18N_VARIANT_STORE_UNEXPECTED_ARG",
                hint_format,
                &format!("unexpected positional argument `{arg}` for `i18n-variant-store recover`"),
            ));
        }
    }

    let Some(store_dir) = store_dir else {
        return Err(store_failed_error(
            "I18N_VARIANT_STORE_MISSING_STORE",
            format,
            "missing `<store_dir>` (or `--store <store_dir>`) for `i18n-variant-store recover`",
        ));
    };

    let options = I18nVariantStoreRecoverOptions {
        store_dir,
        dry_run,
        max_quarantine,
        format,
        out_path: out_path.clone(),
    };
    let report = recover_i18n_variant_store_cli(&options)?;
    let rendered = report.render(format);
    if let Some(ref out_file) = out_path {
        atomic_write_and_verify(out_file, rendered.as_bytes()).map_err(|err| {
            store_failed_error("I18N_VARIANT_STORE_OUT_WRITE_FAILED", format, &err)
        })?;
    }

    if !report.quarantined_records.is_empty() {
        return Err(HubError::I18nVariantStoreCorrupted {
            code: "I18N_VARIANT_STORE_QUARANTINED",
            report: rendered,
        });
    }
    Ok(rendered)
}

fn run_rollback_cli(args: &[String]) -> Result<String, HubError> {
    if args
        .first()
        .is_some_and(|a| matches!(a.as_str(), "--help" | "-h" | "help"))
    {
        return Ok(i18n_variant_store_usage_text());
    }
    let hint_format = detect_requested_format(args);
    let mut store_dir: Option<PathBuf> = None;
    let mut target_seq: Option<u64> = None;
    let mut format = I18nVariantStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;
    let mut idx = 0;

    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--store" {
            let val = next_flag_value(args, &mut idx, "--store", hint_format)?;
            store_dir = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--store=") {
            store_dir = Some(PathBuf::from(val));
            idx += 1;
        } else if arg == "--to" {
            let val = next_flag_value(args, &mut idx, "--to", hint_format)?;
            target_seq = Some(parse_u64_flag("--to", val, hint_format)?);
        } else if let Some(val) = arg.strip_prefix("--to=") {
            target_seq = Some(parse_u64_flag("--to", val, hint_format)?);
            idx += 1;
        } else if arg == "--format" {
            let val = next_flag_value(args, &mut idx, "--format", hint_format)?;
            format = I18nVariantStoreOutputFormat::parse(val).map_err(|err| {
                store_failed_error("I18N_VARIANT_STORE_INVALID_FORMAT", hint_format, &err)
            })?;
        } else if let Some(val) = arg.strip_prefix("--format=") {
            format = I18nVariantStoreOutputFormat::parse(val).map_err(|err| {
                store_failed_error("I18N_VARIANT_STORE_INVALID_FORMAT", hint_format, &err)
            })?;
            idx += 1;
        } else if arg == "--json" {
            format = I18nVariantStoreOutputFormat::Json;
            idx += 1;
        } else if arg == "--ron" {
            format = I18nVariantStoreOutputFormat::Ron;
            idx += 1;
        } else if arg == "--out" {
            let val = next_flag_value(args, &mut idx, "--out", hint_format)?;
            out_path = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--out=") {
            out_path = Some(PathBuf::from(val));
            idx += 1;
        } else if arg.starts_with('-') {
            return Err(store_failed_error(
                "I18N_VARIANT_STORE_UNKNOWN_FLAG",
                hint_format,
                &format!("unknown flag `{arg}` for `i18n-variant-store rollback`"),
            ));
        } else if store_dir.is_none() {
            store_dir = Some(PathBuf::from(arg));
            idx += 1;
        } else {
            return Err(store_failed_error(
                "I18N_VARIANT_STORE_UNEXPECTED_ARG",
                hint_format,
                &format!(
                    "unexpected positional argument `{arg}` for `i18n-variant-store rollback`"
                ),
            ));
        }
    }

    let Some(store_dir) = store_dir else {
        return Err(store_failed_error(
            "I18N_VARIANT_STORE_MISSING_STORE",
            format,
            "missing `<store_dir>` (or `--store <store_dir>`) for `i18n-variant-store rollback`",
        ));
    };
    let Some(target_seq) = target_seq else {
        return Err(store_failed_error(
            "I18N_VARIANT_STORE_MISSING_TO",
            format,
            "missing required `--to <seq>` for `i18n-variant-store rollback`",
        ));
    };

    let options = I18nVariantStoreRollbackOptions {
        store_dir,
        target_seq,
        format,
        out_path: out_path.clone(),
    };
    let report = rollback_i18n_variant_store_cli(&options)?;
    let rendered = report.render(format);
    if let Some(ref out_file) = out_path {
        atomic_write_and_verify(out_file, rendered.as_bytes()).map_err(|err| {
            store_failed_error("I18N_VARIANT_STORE_OUT_WRITE_FAILED", format, &err)
        })?;
    }
    Ok(rendered)
}

// ============================================================================
// Report Rendering (LF-terminated, zero-reallocation `*_into(&mut String)`)
// ============================================================================

impl I18nVariantStoreInspectReport {
    #[must_use]
    pub fn render(&self, format: I18nVariantStoreOutputFormat) -> String {
        let mut out = String::with_capacity(512);
        self.render_into(format, &mut out);
        out
    }

    pub fn render_into(&self, format: I18nVariantStoreOutputFormat, out: &mut String) {
        match format {
            I18nVariantStoreOutputFormat::Text => self.to_plain_text_into(out),
            I18nVariantStoreOutputFormat::Json => self.to_deterministic_json_into(out),
            I18nVariantStoreOutputFormat::Ron => self.to_canonical_ron_into(out),
        }
    }

    #[must_use]
    pub fn to_plain_text(&self) -> String {
        let mut out = String::with_capacity(512);
        self.to_plain_text_into(&mut out);
        out
    }

    pub fn to_plain_text_into(&self, out: &mut String) {
        out.clear();
        let _ = writeln!(
            out,
            "i18n-variant-store inspect: status={} store_dir={} history_count={} quarantine_count={} report_digest={}",
            self.integrity_status.as_str(),
            self.store_dir,
            self.history.len(),
            self.quarantine_files.len(),
            self.report_digest_blake3_hex
        );
        if let Some(ref active) = self.active_snapshot {
            let _ = writeln!(
                out,
                "active: seq={} default_locale={} assets={} entries={} locales={} catalog_blake3={} content_blake3={}",
                active.snapshot_seq,
                active.default_locale,
                active.registered_asset_count,
                active.entry_count,
                active.locale_count,
                active.catalog_blake3_hex,
                active.content_blake3_hex
            );
            for cov in active.locale_coverages.values() {
                let _ = writeln!(
                    out,
                    "  coverage[{}]: covered={}/{} missing={} bps={} bytes={}",
                    cov.locale_tag,
                    cov.covered_assets,
                    cov.total_assets,
                    cov.missing_assets,
                    cov.coverage_bps,
                    cov.total_bytes
                );
            }
        } else if let Some(ref err) = self.active_error {
            let _ = writeln!(out, "active: status=corrupted error={err}");
        } else {
            out.push_str("active: none\n");
        }
        for item in &self.history {
            if item.healthy {
                let _ = writeln!(
                    out,
                    "history[{}]: file={} status=ok assets={} entries={} catalog_blake3={}",
                    item.sequence,
                    item.file_name,
                    item.registered_asset_count,
                    item.entry_count,
                    item.catalog_blake3_hex
                );
            } else {
                let _ = writeln!(
                    out,
                    "history[{}]: file={} status=corrupted error={}",
                    item.sequence,
                    item.file_name,
                    item.error.as_deref().unwrap_or("unknown")
                );
            }
        }
        for q in &self.quarantine_files {
            let _ = writeln!(out, "quarantine: {q}");
        }
    }

    #[must_use]
    pub fn to_deterministic_json(&self) -> String {
        let mut out = String::with_capacity(512);
        self.to_deterministic_json_into(&mut out);
        out
    }

    pub fn to_deterministic_json_into(&self, out: &mut String) {
        let exit_code = if self.integrity_status == I18nVariantStoreIntegrityStatus::Corrupted {
            EXIT_I18N_VARIANT_STORE_CORRUPTED
        } else {
            EXIT_OK
        };
        let value = JsonValue::object([
            (
                "active_error",
                match &self.active_error {
                    Some(err) => JsonValue::string(err),
                    None => JsonValue::Null,
                },
            ),
            (
                "active_snapshot",
                match &self.active_snapshot {
                    Some(summary) => snapshot_summary_to_json(summary),
                    None => JsonValue::Null,
                },
            ),
            ("command", JsonValue::string("i18n-variant-store inspect")),
            ("exit_code", JsonValue::U64(u64::from(exit_code))),
            (
                "history",
                JsonValue::Array(self.history.iter().map(history_item_to_json).collect()),
            ),
            (
                "integrity_status",
                JsonValue::string(self.integrity_status.as_str()),
            ),
            (
                "quarantine_files",
                JsonValue::Array(
                    self.quarantine_files
                        .iter()
                        .map(JsonValue::string)
                        .collect(),
                ),
            ),
            (
                "report_digest_blake3_hex",
                JsonValue::string(&self.report_digest_blake3_hex),
            ),
            ("schema_version", JsonValue::U64(self.schema_version)),
            ("store_dir", JsonValue::string(&self.store_dir)),
        ]);
        value.write_pretty_into(out);
        out.push('\n');
    }

    #[must_use]
    pub fn to_canonical_ron(&self) -> String {
        let mut out = String::with_capacity(512);
        self.to_canonical_ron_into(&mut out);
        out
    }

    pub fn to_canonical_ron_into(&self, out: &mut String) {
        out.clear();
        out.push_str("(\n");
        let _ = writeln!(out, "    schema_version: {},", self.schema_version);
        out.push_str("    store_dir: ");
        write_ron_escaped_string(&self.store_dir, out);
        out.push_str(",\n");
        out.push_str("    integrity_status: ");
        write_ron_escaped_string(self.integrity_status.as_str(), out);
        out.push_str(",\n");
        out.push_str("    active_error: ");
        write_ron_option_string(self.active_error.as_deref(), out);
        out.push_str(",\n");
        out.push_str("    active_snapshot: ");
        match &self.active_snapshot {
            Some(summary) => {
                out.push_str("Some(");
                write_snapshot_summary_ron(summary, 4, out);
                out.push_str("),\n");
            }
            None => out.push_str("None,\n"),
        }
        out.push_str("    history: ");
        if self.history.is_empty() {
            out.push_str("[],\n");
        } else {
            out.push_str("[\n");
            for item in &self.history {
                out.push_str("        (\n");
                let _ = writeln!(out, "            sequence: {},", item.sequence);
                out.push_str("            file_name: ");
                write_ron_escaped_string(&item.file_name, out);
                out.push_str(",\n");
                let _ = writeln!(out, "            healthy: {},", item.healthy);
                let _ = writeln!(out, "            entry_count: {},", item.entry_count);
                let _ = writeln!(
                    out,
                    "            registered_asset_count: {},",
                    item.registered_asset_count
                );
                out.push_str("            catalog_blake3_hex: ");
                write_ron_escaped_string(&item.catalog_blake3_hex, out);
                out.push_str(",\n");
                out.push_str("            content_blake3_hex: ");
                write_ron_escaped_string(&item.content_blake3_hex, out);
                out.push_str(",\n");
                out.push_str("            error: ");
                write_ron_option_string(item.error.as_deref(), out);
                out.push_str(",\n");
                out.push_str("        ),\n");
            }
            out.push_str("    ],\n");
        }
        out.push_str("    quarantine_files: ");
        write_ron_string_list(&self.quarantine_files, 4, out);
        out.push_str(",\n");
        out.push_str("    report_digest_blake3_hex: ");
        write_ron_escaped_string(&self.report_digest_blake3_hex, out);
        out.push_str(",\n");
        out.push_str(")\n");
    }
}

impl I18nVariantStoreDiffReport {
    #[must_use]
    pub fn render(&self, format: I18nVariantStoreOutputFormat) -> String {
        let mut out = String::with_capacity(512);
        self.render_into(format, &mut out);
        out
    }

    pub fn render_into(&self, format: I18nVariantStoreOutputFormat, out: &mut String) {
        match format {
            I18nVariantStoreOutputFormat::Text => self.to_plain_text_into(out),
            I18nVariantStoreOutputFormat::Json => self.to_deterministic_json_into(out),
            I18nVariantStoreOutputFormat::Ron => self.to_canonical_ron_into(out),
        }
    }

    #[must_use]
    pub fn to_plain_text(&self) -> String {
        let mut out = String::with_capacity(512);
        self.to_plain_text_into(&mut out);
        out
    }

    pub fn to_plain_text_into(&self, out: &mut String) {
        out.clear();
        let d = &self.diff;
        let _ = writeln!(
            out,
            "i18n-variant-store diff: from={} to={} added={} removed={} modified={} unchanged={} diff_blake3={} report_digest={}",
            d.from_seq,
            d.to_seq,
            d.added_count,
            d.removed_count,
            d.modified_count,
            d.unchanged_count,
            d.diff_blake3_hex,
            self.report_digest_blake3_hex
        );
        for item in &d.entry_diffs {
            let _ = writeln!(
                out,
                "  entry[{}]: path={} locale={}",
                item.kind.as_str(),
                item.logical_path,
                item.locale_tag
            );
        }
        for cov in d.locale_coverage_diffs.values() {
            let _ = writeln!(
                out,
                "  coverage_delta[{}]: bps={}->{} ({:+}) covered={}->{} ({:+}) bytes={}->{} ({:+})",
                cov.locale_tag,
                cov.before.coverage_bps,
                cov.after.coverage_bps,
                cov.coverage_bps_delta,
                cov.before.covered_assets,
                cov.after.covered_assets,
                cov.covered_assets_delta,
                cov.before.total_bytes,
                cov.after.total_bytes,
                cov.total_bytes_delta
            );
        }
    }

    #[must_use]
    pub fn to_deterministic_json(&self) -> String {
        let mut out = String::with_capacity(512);
        self.to_deterministic_json_into(&mut out);
        out
    }

    pub fn to_deterministic_json_into(&self, out: &mut String) {
        let d = &self.diff;
        let entry_diffs = JsonValue::Array(
            d.entry_diffs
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
                        ("locale_tag", JsonValue::string(&item.locale_tag)),
                        ("logical_path", JsonValue::string(&item.logical_path)),
                    ])
                })
                .collect(),
        );
        let cov_diffs = JsonValue::object(d.locale_coverage_diffs.iter().map(|(k, v)| {
            (
                k.as_str(),
                JsonValue::object([
                    ("after", locale_coverage_to_json(&v.after)),
                    ("before", locale_coverage_to_json(&v.before)),
                    (
                        "coverage_bps_delta",
                        JsonValue::I64(i64::from(v.coverage_bps_delta)),
                    ),
                    (
                        "covered_assets_delta",
                        JsonValue::I64(v.covered_assets_delta),
                    ),
                    ("locale_tag", JsonValue::string(&v.locale_tag)),
                    (
                        "missing_assets_delta",
                        JsonValue::I64(v.missing_assets_delta),
                    ),
                    ("total_bytes_delta", JsonValue::I64(v.total_bytes_delta)),
                ]),
            )
        }));

        let value = JsonValue::object([
            ("added_count", JsonValue::usize(d.added_count)),
            ("command", JsonValue::string("i18n-variant-store diff")),
            ("diff_blake3_hex", JsonValue::string(&d.diff_blake3_hex)),
            ("entry_diffs", entry_diffs),
            ("exit_code", JsonValue::U64(u64::from(EXIT_OK))),
            (
                "from_catalog_blake3_hex",
                JsonValue::string(&d.from_catalog_blake3_hex),
            ),
            ("from_seq", JsonValue::U64(d.from_seq)),
            ("locale_coverage_diffs", cov_diffs),
            ("modified_count", JsonValue::usize(d.modified_count)),
            ("removed_count", JsonValue::usize(d.removed_count)),
            (
                "report_digest_blake3_hex",
                JsonValue::string(&self.report_digest_blake3_hex),
            ),
            ("schema_version", JsonValue::U64(self.schema_version)),
            ("store_dir", JsonValue::string(&self.store_dir)),
            (
                "to_catalog_blake3_hex",
                JsonValue::string(&d.to_catalog_blake3_hex),
            ),
            ("to_seq", JsonValue::U64(d.to_seq)),
            ("unchanged_count", JsonValue::usize(d.unchanged_count)),
        ]);
        value.write_pretty_into(out);
        out.push('\n');
    }

    #[must_use]
    pub fn to_canonical_ron(&self) -> String {
        let mut out = String::with_capacity(512);
        self.to_canonical_ron_into(&mut out);
        out
    }

    pub fn to_canonical_ron_into(&self, out: &mut String) {
        out.clear();
        let d = &self.diff;
        out.push_str("(\n");
        let _ = writeln!(out, "    schema_version: {},", self.schema_version);
        out.push_str("    store_dir: ");
        write_ron_escaped_string(&self.store_dir, out);
        out.push_str(",\n");
        let _ = writeln!(out, "    from_seq: {},", d.from_seq);
        let _ = writeln!(out, "    to_seq: {},", d.to_seq);
        out.push_str("    from_catalog_blake3_hex: ");
        write_ron_escaped_string(&d.from_catalog_blake3_hex, out);
        out.push_str(",\n");
        out.push_str("    to_catalog_blake3_hex: ");
        write_ron_escaped_string(&d.to_catalog_blake3_hex, out);
        out.push_str(",\n");
        let _ = writeln!(out, "    added_count: {},", d.added_count);
        let _ = writeln!(out, "    removed_count: {},", d.removed_count);
        let _ = writeln!(out, "    modified_count: {},", d.modified_count);
        let _ = writeln!(out, "    unchanged_count: {},", d.unchanged_count);
        out.push_str("    entry_diffs: ");
        if d.entry_diffs.is_empty() {
            out.push_str("[],\n");
        } else {
            out.push_str("[\n");
            for item in &d.entry_diffs {
                out.push_str("        (\n");
                out.push_str("            logical_path: ");
                write_ron_escaped_string(&item.logical_path, out);
                out.push_str(",\n");
                out.push_str("            locale_tag: ");
                write_ron_escaped_string(&item.locale_tag, out);
                out.push_str(",\n");
                let _ = writeln!(out, "            kind: {},", item.kind.as_ron_str());
                out.push_str("            before: ");
                write_ron_option_entry(item.before.as_ref(), out);
                out.push_str(",\n");
                out.push_str("            after: ");
                write_ron_option_entry(item.after.as_ref(), out);
                out.push_str(",\n");
                out.push_str("        ),\n");
            }
            out.push_str("    ],\n");
        }
        out.push_str("    locale_coverage_diffs: ");
        if d.locale_coverage_diffs.is_empty() {
            out.push_str("{},\n");
        } else {
            out.push_str("{\n");
            for (k, v) in &d.locale_coverage_diffs {
                out.push_str("        ");
                write_ron_escaped_string(k, out);
                out.push_str(": (\n");
                out.push_str("            locale_tag: ");
                write_ron_escaped_string(&v.locale_tag, out);
                out.push_str(",\n");
                let _ = writeln!(out, "            before_bps: {},", v.before.coverage_bps);
                let _ = writeln!(out, "            after_bps: {},", v.after.coverage_bps);
                let _ = writeln!(
                    out,
                    "            covered_assets_delta: {},",
                    v.covered_assets_delta
                );
                let _ = writeln!(
                    out,
                    "            missing_assets_delta: {},",
                    v.missing_assets_delta
                );
                let _ = writeln!(
                    out,
                    "            coverage_bps_delta: {},",
                    v.coverage_bps_delta
                );
                let _ = writeln!(
                    out,
                    "            total_bytes_delta: {},",
                    v.total_bytes_delta
                );
                out.push_str("        ),\n");
            }
            out.push_str("    },\n");
        }
        out.push_str("    diff_blake3_hex: ");
        write_ron_escaped_string(&d.diff_blake3_hex, out);
        out.push_str(",\n");
        out.push_str("    report_digest_blake3_hex: ");
        write_ron_escaped_string(&self.report_digest_blake3_hex, out);
        out.push_str(",\n");
        out.push_str(")\n");
    }
}

impl I18nVariantStoreRecoverReport {
    #[must_use]
    pub fn render(&self, format: I18nVariantStoreOutputFormat) -> String {
        let mut out = String::with_capacity(512);
        self.render_into(format, &mut out);
        out
    }

    pub fn render_into(&self, format: I18nVariantStoreOutputFormat, out: &mut String) {
        match format {
            I18nVariantStoreOutputFormat::Text => self.to_plain_text_into(out),
            I18nVariantStoreOutputFormat::Json => self.to_deterministic_json_into(out),
            I18nVariantStoreOutputFormat::Ron => self.to_canonical_ron_into(out),
        }
    }

    #[must_use]
    pub fn to_plain_text(&self) -> String {
        let mut out = String::with_capacity(512);
        self.to_plain_text_into(&mut out);
        out
    }

    pub fn to_plain_text_into(&self, out: &mut String) {
        out.clear();
        let _ = writeln!(
            out,
            "i18n-variant-store recover: status={} dry_run={} source={} quarantined={} pruned={} remaining_history={} report_digest={}",
            self.integrity_status.as_str(),
            self.dry_run,
            self.recovery_source.as_str(),
            self.quarantined_records.len(),
            self.pruned_quarantine_files.len(),
            self.remaining_history_sequences.len(),
            self.report_digest_blake3_hex
        );
        if let Some(ref active) = self.active_snapshot {
            let _ = writeln!(
                out,
                "active: seq={} default_locale={} entries={} catalog_blake3={}",
                active.snapshot_seq,
                active.default_locale,
                active.entry_count,
                active.catalog_blake3_hex
            );
        } else {
            out.push_str("active: none\n");
        }
        for rec in &self.quarantined_records {
            let _ = writeln!(
                out,
                "  quarantined: source={} target={} blake3={} reason={}",
                rec.source_rel_path, rec.quarantine_file_name, rec.corrupt_blake3_hex, rec.reason
            );
        }
    }

    #[must_use]
    pub fn to_deterministic_json(&self) -> String {
        let mut out = String::with_capacity(512);
        self.to_deterministic_json_into(&mut out);
        out
    }

    pub fn to_deterministic_json_into(&self, out: &mut String) {
        let exit_code = if self.quarantined_records.is_empty() {
            EXIT_OK
        } else {
            EXIT_I18N_VARIANT_STORE_CORRUPTED
        };
        let value = JsonValue::object([
            (
                "active_snapshot",
                match &self.active_snapshot {
                    Some(summary) => snapshot_summary_to_json(summary),
                    None => JsonValue::Null,
                },
            ),
            ("command", JsonValue::string("i18n-variant-store recover")),
            ("dry_run", JsonValue::Bool(self.dry_run)),
            ("exit_code", JsonValue::U64(u64::from(exit_code))),
            (
                "integrity_status",
                JsonValue::string(self.integrity_status.as_str()),
            ),
            (
                "pruned_quarantine_files",
                JsonValue::Array(
                    self.pruned_quarantine_files
                        .iter()
                        .map(JsonValue::string)
                        .collect(),
                ),
            ),
            (
                "quarantined_records",
                JsonValue::Array(
                    self.quarantined_records
                        .iter()
                        .map(|rec| {
                            JsonValue::object([
                                (
                                    "corrupt_blake3_hex",
                                    JsonValue::string(&rec.corrupt_blake3_hex),
                                ),
                                (
                                    "quarantine_file_name",
                                    JsonValue::string(&rec.quarantine_file_name),
                                ),
                                ("reason", JsonValue::string(&rec.reason)),
                                ("source_rel_path", JsonValue::string(&rec.source_rel_path)),
                            ])
                        })
                        .collect(),
                ),
            ),
            ("recovery_source", self.recovery_source.to_json()),
            (
                "remaining_history_sequences",
                JsonValue::Array(
                    self.remaining_history_sequences
                        .iter()
                        .map(|&s| JsonValue::U64(s))
                        .collect(),
                ),
            ),
            (
                "report_digest_blake3_hex",
                JsonValue::string(&self.report_digest_blake3_hex),
            ),
            ("schema_version", JsonValue::U64(self.schema_version)),
            ("store_dir", JsonValue::string(&self.store_dir)),
        ]);
        value.write_pretty_into(out);
        out.push('\n');
    }

    #[must_use]
    pub fn to_canonical_ron(&self) -> String {
        let mut out = String::with_capacity(512);
        self.to_canonical_ron_into(&mut out);
        out
    }

    pub fn to_canonical_ron_into(&self, out: &mut String) {
        out.clear();
        out.push_str("(\n");
        let _ = writeln!(out, "    schema_version: {},", self.schema_version);
        out.push_str("    store_dir: ");
        write_ron_escaped_string(&self.store_dir, out);
        out.push_str(",\n");
        let _ = writeln!(out, "    dry_run: {},", self.dry_run);
        out.push_str("    integrity_status: ");
        write_ron_escaped_string(self.integrity_status.as_str(), out);
        out.push_str(",\n");
        out.push_str("    recovery_source: ");
        self.recovery_source.write_ron_into(out);
        out.push_str(",\n");
        out.push_str("    active_snapshot: ");
        match &self.active_snapshot {
            Some(summary) => {
                out.push_str("Some(");
                write_snapshot_summary_ron(summary, 4, out);
                out.push_str("),\n");
            }
            None => out.push_str("None,\n"),
        }
        out.push_str("    quarantined_records: ");
        if self.quarantined_records.is_empty() {
            out.push_str("[],\n");
        } else {
            out.push_str("[\n");
            for rec in &self.quarantined_records {
                out.push_str("        (\n");
                out.push_str("            source_rel_path: ");
                write_ron_escaped_string(&rec.source_rel_path, out);
                out.push_str(",\n");
                out.push_str("            quarantine_file_name: ");
                write_ron_escaped_string(&rec.quarantine_file_name, out);
                out.push_str(",\n");
                out.push_str("            corrupt_blake3_hex: ");
                write_ron_escaped_string(&rec.corrupt_blake3_hex, out);
                out.push_str(",\n");
                out.push_str("            reason: ");
                write_ron_escaped_string(&rec.reason, out);
                out.push_str(",\n");
                out.push_str("        ),\n");
            }
            out.push_str("    ],\n");
        }
        out.push_str("    pruned_quarantine_files: ");
        write_ron_string_list(&self.pruned_quarantine_files, 4, out);
        out.push_str(",\n");
        out.push_str("    remaining_history_sequences: [");
        for (idx, seq) in self.remaining_history_sequences.iter().enumerate() {
            if idx > 0 {
                out.push_str(", ");
            }
            let _ = write!(out, "{seq}");
        }
        out.push_str("],\n");
        out.push_str("    report_digest_blake3_hex: ");
        write_ron_escaped_string(&self.report_digest_blake3_hex, out);
        out.push_str(",\n");
        out.push_str(")\n");
    }
}

impl I18nVariantStoreRollbackReport {
    #[must_use]
    pub fn render(&self, format: I18nVariantStoreOutputFormat) -> String {
        let mut out = String::with_capacity(512);
        self.render_into(format, &mut out);
        out
    }

    pub fn render_into(&self, format: I18nVariantStoreOutputFormat, out: &mut String) {
        match format {
            I18nVariantStoreOutputFormat::Text => self.to_plain_text_into(out),
            I18nVariantStoreOutputFormat::Json => self.to_deterministic_json_into(out),
            I18nVariantStoreOutputFormat::Ron => self.to_canonical_ron_into(out),
        }
    }

    #[must_use]
    pub fn to_plain_text(&self) -> String {
        let mut out = String::with_capacity(512);
        self.to_plain_text_into(&mut out);
        out
    }

    pub fn to_plain_text_into(&self, out: &mut String) {
        out.clear();
        let prev = self
            .previous_active_seq
            .map_or_else(|| String::from("none"), |s| s.to_string());
        let _ = writeln!(
            out,
            "i18n-variant-store rollback: status=ok previous_seq={prev} target_seq={} default_locale={} assets={} entries={} catalog_blake3={} content_blake3={} report_digest={}",
            self.target_seq,
            self.active_snapshot.default_locale,
            self.active_snapshot.registered_asset_count,
            self.active_snapshot.entry_count,
            self.active_snapshot.catalog_blake3_hex,
            self.active_snapshot.content_blake3_hex,
            self.report_digest_blake3_hex
        );
    }

    #[must_use]
    pub fn to_deterministic_json(&self) -> String {
        let mut out = String::with_capacity(512);
        self.to_deterministic_json_into(&mut out);
        out
    }

    pub fn to_deterministic_json_into(&self, out: &mut String) {
        let value = JsonValue::object([
            (
                "active_snapshot",
                snapshot_summary_to_json(&self.active_snapshot),
            ),
            ("command", JsonValue::string("i18n-variant-store rollback")),
            ("exit_code", JsonValue::U64(u64::from(EXIT_OK))),
            (
                "previous_active_seq",
                match self.previous_active_seq {
                    Some(seq) => JsonValue::U64(seq),
                    None => JsonValue::Null,
                },
            ),
            (
                "report_digest_blake3_hex",
                JsonValue::string(&self.report_digest_blake3_hex),
            ),
            ("schema_version", JsonValue::U64(self.schema_version)),
            ("status", JsonValue::string("ok")),
            ("store_dir", JsonValue::string(&self.store_dir)),
            ("target_seq", JsonValue::U64(self.target_seq)),
        ]);
        value.write_pretty_into(out);
        out.push('\n');
    }

    #[must_use]
    pub fn to_canonical_ron(&self) -> String {
        let mut out = String::with_capacity(512);
        self.to_canonical_ron_into(&mut out);
        out
    }

    pub fn to_canonical_ron_into(&self, out: &mut String) {
        out.clear();
        out.push_str("(\n");
        let _ = writeln!(out, "    schema_version: {},", self.schema_version);
        out.push_str("    store_dir: ");
        write_ron_escaped_string(&self.store_dir, out);
        out.push_str(",\n");
        match self.previous_active_seq {
            Some(seq) => {
                let _ = writeln!(out, "    previous_active_seq: Some({seq}),");
            }
            None => out.push_str("    previous_active_seq: None,\n"),
        }
        let _ = writeln!(out, "    target_seq: {},", self.target_seq);
        out.push_str("    active_snapshot: ");
        write_snapshot_summary_ron(&self.active_snapshot, 4, out);
        out.push_str(",\n");
        out.push_str("    report_digest_blake3_hex: ");
        write_ron_escaped_string(&self.report_digest_blake3_hex, out);
        out.push_str(",\n");
        out.push_str(")\n");
    }
}

// ============================================================================
// Snapshot Parsing (RON & JSON, CRLF/LF normalized, depth-bounded)
// ============================================================================

pub fn parse_i18n_variant_store_snapshot_str(
    input: &str,
) -> Result<I18nVariantStoreSnapshot, String> {
    if input.len() > I18N_VARIANT_STORE_MAX_PAYLOAD_BYTES {
        return Err(format!(
            "snapshot payload size {} exceeds limit {}",
            input.len(),
            I18N_VARIANT_STORE_MAX_PAYLOAD_BYTES
        ));
    }
    let stripped = input.strip_prefix('\u{feff}').unwrap_or(input);
    let trimmed = stripped.trim();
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

fn parse_snapshot_json(input: &str) -> Result<I18nVariantStoreSnapshot, String> {
    let parsed = ParsedJson::parse(input)?;
    let obj = parsed.as_object()?;

    let schema_version = require_json_u32(obj, "schema_version")?;
    let snapshot_seq = require_json_u64(obj, "snapshot_seq")?;
    let default_locale = require_json_string(obj, "default_locale")?;

    let mut registered_assets = BTreeMap::new();
    let assets_obj = obj
        .get("registered_assets")
        .ok_or_else(|| String::from("missing `registered_assets`"))?
        .as_object()?;
    for (path, val) in assets_obj {
        let kind = I18nVariantStoreAssetKind::parse(val.as_str()?)?;
        registered_assets.insert(path.clone(), kind);
    }

    let entries_arr = obj
        .get("entries")
        .ok_or_else(|| String::from("missing `entries`"))?
        .as_array()?;
    let mut entries = Vec::with_capacity(entries_arr.len());
    for item in entries_arr {
        let e = item.as_object()?;
        let logical_path = require_json_string(e, "logical_path")?;
        let kind = I18nVariantStoreAssetKind::parse(&require_json_string(e, "kind")?)?;
        let locale_tag = require_json_string(e, "locale_tag")?;
        let variant_path = require_json_string(e, "variant_path")?;
        let origin_obj = e
            .get("origin")
            .ok_or_else(|| String::from("missing `origin`"))?
            .as_object()?;
        let mount_id = require_json_string(origin_obj, "mount_id")?;
        let priority = require_json_i32(origin_obj, "priority")?;
        let tier = parse_tier_json(
            origin_obj
                .get("tier")
                .ok_or_else(|| String::from("missing `origin.tier`"))?,
        )?;
        let blake3_hex = require_json_string(e, "blake3_hex")?;
        let byte_size = require_json_u64(e, "byte_size")?;
        entries.push(I18nVariantStoreEntry {
            logical_path,
            kind,
            locale_tag,
            variant_path,
            origin: I18nVariantStoreOrigin {
                mount_id,
                tier,
                priority,
            },
            blake3_hex,
            byte_size,
        });
    }

    let tags_arr = obj
        .get("tags")
        .ok_or_else(|| String::from("missing `tags`"))?
        .as_array()?;
    let mut tags = Vec::with_capacity(tags_arr.len());
    for item in tags_arr {
        tags.push(item.as_str()?.to_owned());
    }

    let meta_obj = obj
        .get("metadata")
        .ok_or_else(|| String::from("missing `metadata`"))?
        .as_object()?;
    let mut metadata = BTreeMap::new();
    for (k, v) in meta_obj {
        metadata.insert(k.clone(), v.as_str()?.to_owned());
    }

    let catalog_blake3_hex = require_json_string(obj, "catalog_blake3_hex")?;
    let content_blake3_hex = require_json_string(obj, "content_blake3_hex")?;

    Ok(I18nVariantStoreSnapshot {
        schema_version,
        snapshot_seq,
        default_locale,
        registered_assets,
        entries,
        tags,
        metadata,
        catalog_blake3_hex,
        content_blake3_hex,
    })
}

fn parse_tier_json(val: &ParsedJson) -> Result<I18nVariantStoreLayerTier, String> {
    if let Ok(text) = val.as_str() {
        return match text {
            "Base" | "base" => Ok(I18nVariantStoreLayerTier::Base),
            other => Err(format!("invalid layer tier `{other}`")),
        };
    }
    let obj = val.as_object()?;
    let kind = require_json_string(obj, "kind")?;
    match kind.as_str() {
        "Base" | "base" => Ok(I18nVariantStoreLayerTier::Base),
        "Dlc" | "dlc" => Ok(I18nVariantStoreLayerTier::Dlc(require_json_i32(
            obj, "priority",
        )?)),
        "Mod" | "mod" => Ok(I18nVariantStoreLayerTier::Mod(require_json_i32(
            obj, "priority",
        )?)),
        "Patch" | "patch" => Ok(I18nVariantStoreLayerTier::Patch(require_json_i32(
            obj, "priority",
        )?)),
        other => Err(format!("unknown layer tier kind `{other}`")),
    }
}

fn require_json_string(obj: &BTreeMap<String, ParsedJson>, key: &str) -> Result<String, String> {
    obj.get(key)
        .ok_or_else(|| format!("missing JSON field `{key}`"))?
        .as_str()
        .map(str::to_owned)
}

fn require_json_u64(obj: &BTreeMap<String, ParsedJson>, key: &str) -> Result<u64, String> {
    obj.get(key)
        .ok_or_else(|| format!("missing JSON field `{key}`"))?
        .as_u64()
}

fn require_json_u32(obj: &BTreeMap<String, ParsedJson>, key: &str) -> Result<u32, String> {
    let v = require_json_u64(obj, key)?;
    u32::try_from(v).map_err(|_| format!("JSON field `{key}` value {v} out of u32 range"))
}

fn require_json_i32(obj: &BTreeMap<String, ParsedJson>, key: &str) -> Result<i32, String> {
    let v = obj
        .get(key)
        .ok_or_else(|| format!("missing JSON field `{key}`"))?
        .as_i64()?;
    i32::try_from(v).map_err(|_| format!("JSON field `{key}` value {v} out of i32 range"))
}

// ============================================================================
// Depth-Bounded RON Parser for Snapshot Wire Compatibility
// ============================================================================

#[derive(Debug, Clone)]
enum RonValue {
    Bool(bool),
    Int(i128),
    Str(String),
    Ident(String),
    Variant(String, Vec<RonValue>),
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

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws_and_comments(&mut self) -> Result<(), String> {
        loop {
            while let Some(b) = self.peek() {
                if matches!(b, b' ' | b'\n' | b'\r' | b'\t') {
                    self.pos += 1;
                } else {
                    break;
                }
            }
            if self.bytes[self.pos..].starts_with(b"//") {
                self.pos += 2;
                while let Some(b) = self.peek() {
                    self.pos += 1;
                    if b == b'\n' {
                        break;
                    }
                }
                continue;
            }
            if self.bytes[self.pos..].starts_with(b"/*") {
                self.pos += 2;
                let mut nesting = 1usize;
                while self.pos < self.bytes.len() && nesting > 0 {
                    if self.bytes[self.pos..].starts_with(b"/*") {
                        nesting += 1;
                        self.pos += 2;
                    } else if self.bytes[self.pos..].starts_with(b"*/") {
                        nesting -= 1;
                        self.pos += 2;
                    } else {
                        self.pos += 1;
                    }
                }
                if nesting > 0 {
                    return Err(String::from("unterminated RON block comment"));
                }
                continue;
            }
            break;
        }
        Ok(())
    }

    fn parse_value(&mut self) -> Result<RonValue, String> {
        self.skip_ws_and_comments()?;
        let Some(b) = self.peek() else {
            return Err(String::from("unexpected EOF in RON"));
        };
        match b {
            b'(' => self.parse_struct(),
            b'[' => self.parse_list(),
            b'{' => self.parse_map(),
            b'"' => self.parse_string().map(RonValue::Str),
            b'-' | b'+' | b'0'..=b'9' => self.parse_int(),
            b'A'..=b'Z' | b'a'..=b'z' | b'_' => self.parse_ident_or_struct(),
            other => Err(format!(
                "unexpected byte 0x{other:02x} at RON offset {}",
                self.pos
            )),
        }
    }

    fn parse_ident_raw(&mut self) -> Result<String, String> {
        self.skip_ws_and_comments()?;
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_alphanumeric() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(format!("expected identifier at RON offset {}", self.pos));
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| String::from("invalid UTF-8 in RON identifier"))?;
        Ok(s.to_owned())
    }

    fn parse_ident_or_struct(&mut self) -> Result<RonValue, String> {
        let ident = self.parse_ident_raw()?;
        if ident == "true" {
            return Ok(RonValue::Bool(true));
        }
        if ident == "false" {
            return Ok(RonValue::Bool(false));
        }
        self.skip_ws_and_comments()?;
        if self.peek() == Some(b'(') {
            // Check whether this is a named struct `Name(field: val)` or tuple variant `Mod(10)`.
            let saved_pos = self.pos;
            if self.looks_like_named_struct()? {
                return self.parse_struct();
            }
            self.pos = saved_pos;
            return self.parse_tuple_variant(ident);
        }
        Ok(RonValue::Ident(ident))
    }

    fn looks_like_named_struct(&mut self) -> Result<bool, String> {
        let saved = self.pos;
        if self.peek() != Some(b'(') {
            return Ok(false);
        }
        self.pos += 1;
        self.skip_ws_and_comments()?;
        if self.peek() == Some(b')') {
            self.pos = saved;
            return Ok(true);
        }
        let is_ident_start = self
            .peek()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_');
        if !is_ident_start {
            self.pos = saved;
            return Ok(false);
        }
        while let Some(b) = self.peek() {
            if b.is_ascii_alphanumeric() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        self.skip_ws_and_comments()?;
        let result = self.peek() == Some(b':');
        self.pos = saved;
        Ok(result)
    }

    fn parse_tuple_variant(&mut self, name: String) -> Result<RonValue, String> {
        if self.depth >= MAX_I18N_VARIANT_STORE_RON_DEPTH {
            return Err(format!(
                "RON nesting depth exceeded maximum {MAX_I18N_VARIANT_STORE_RON_DEPTH}"
            ));
        }
        self.depth += 1;
        self.pos += 1; // '('
        let mut args = Vec::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b')') {
                self.pos += 1;
                self.depth -= 1;
                return Ok(RonValue::Variant(name, args));
            }
            args.push(self.parse_value()?);
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b')') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(RonValue::Variant(name, args));
                }
                _ => {
                    return Err(format!(
                        "expected ',' or ')' in RON variant `{name}` at offset {}",
                        self.pos
                    ));
                }
            }
        }
    }

    fn parse_struct(&mut self) -> Result<RonValue, String> {
        if self.depth >= MAX_I18N_VARIANT_STORE_RON_DEPTH {
            return Err(format!(
                "RON nesting depth exceeded maximum {MAX_I18N_VARIANT_STORE_RON_DEPTH}"
            ));
        }
        self.depth += 1;
        self.pos += 1; // '('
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
                return Err(format!(
                    "expected ':' after RON field `{key}` at offset {}",
                    self.pos
                ));
            }
            self.pos += 1;
            let val = self.parse_value()?;
            if fields.contains_key(&key) {
                return Err(format!("duplicate RON field `{key}`"));
            }
            fields.insert(key, val);
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b')') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(RonValue::Struct(fields));
                }
                _ => {
                    return Err(format!(
                        "expected ',' or ')' in RON struct at offset {}",
                        self.pos
                    ));
                }
            }
        }
    }

    fn parse_list(&mut self) -> Result<RonValue, String> {
        if self.depth >= MAX_I18N_VARIANT_STORE_RON_DEPTH {
            return Err(format!(
                "RON nesting depth exceeded maximum {MAX_I18N_VARIANT_STORE_RON_DEPTH}"
            ));
        }
        self.depth += 1;
        self.pos += 1; // '['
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
                Some(b']') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(RonValue::List(items));
                }
                _ => {
                    return Err(format!(
                        "expected ',' or ']' in RON list at offset {}",
                        self.pos
                    ));
                }
            }
        }
    }

    fn parse_map(&mut self) -> Result<RonValue, String> {
        if self.depth >= MAX_I18N_VARIANT_STORE_RON_DEPTH {
            return Err(format!(
                "RON nesting depth exceeded maximum {MAX_I18N_VARIANT_STORE_RON_DEPTH}"
            ));
        }
        self.depth += 1;
        self.pos += 1; // '{'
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
                return Err(format!("expected ':' in RON map at offset {}", self.pos));
            }
            self.pos += 1;
            let val = self.parse_value()?;
            pairs.push((key, val));
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(RonValue::Map(pairs));
                }
                _ => {
                    return Err(format!(
                        "expected ',' or '}}' in RON map at offset {}",
                        self.pos
                    ));
                }
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err(format!("expected '\"' at RON offset {}", self.pos));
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
                let Some(esc) = self.peek() else {
                    return Err(String::from("unterminated RON string escape"));
                };
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'0' => out.push('\0'),
                    b'u' => {
                        if self.peek() == Some(b'{') {
                            self.pos += 1;
                            let start = self.pos;
                            while let Some(c) = self.peek() {
                                if c == b'}' {
                                    break;
                                }
                                self.pos += 1;
                            }
                            if self.peek() != Some(b'}') {
                                return Err(String::from("unterminated RON unicode escape"));
                            }
                            let hex = std::str::from_utf8(&self.bytes[start..self.pos])
                                .map_err(|_| String::from("invalid UTF-8 in unicode escape"))?;
                            let code = u32::from_str_radix(hex, 16)
                                .map_err(|_| format!("invalid RON unicode escape `{hex}`"))?;
                            let ch = char::from_u32(code)
                                .ok_or_else(|| format!("invalid unicode scalar 0x{code:x}"))?;
                            out.push(ch);
                            self.pos += 1;
                        } else {
                            return Err(String::from("expected '{' after \\u in RON string"));
                        }
                    }
                    other => return Err(format!("invalid RON escape 0x{other:02x}")),
                }
            } else {
                let start = self.pos;
                while self.pos < self.bytes.len()
                    && self.bytes[self.pos] != b'"'
                    && self.bytes[self.pos] != b'\\'
                {
                    self.pos += 1;
                }
                let chunk = std::str::from_utf8(&self.bytes[start..self.pos])
                    .map_err(|_| String::from("invalid UTF-8 in RON string"))?;
                out.push_str(chunk);
            }
        }
        Err(String::from("unterminated RON string"))
    }

    fn parse_int(&mut self) -> Result<RonValue, String> {
        let start = self.pos;
        if matches!(self.peek(), Some(b'-' | b'+')) {
            self.pos += 1;
        }
        let mut clean = String::new();
        if self.bytes[start] == b'-' {
            clean.push('-');
        }
        let mut digits = 0usize;
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                clean.push(b as char);
                digits += 1;
                self.pos += 1;
            } else if b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        if digits == 0 {
            return Err(format!("invalid RON integer at offset {start}"));
        }
        let val = clean
            .parse::<i128>()
            .map_err(|_| format!("RON integer `{clean}` out of range"))?;
        Ok(RonValue::Int(val))
    }
}

fn parse_snapshot_ron(input: &str) -> Result<I18nVariantStoreSnapshot, String> {
    let mut parser = RonParser::new(input);
    let root = parser.parse_value()?;
    parser.skip_ws_and_comments()?;
    if parser.pos != parser.bytes.len() {
        return Err(format!("trailing bytes in RON at offset {}", parser.pos));
    }
    let RonValue::Struct(fields) = root else {
        return Err(String::from("expected top-level RON struct for snapshot"));
    };

    let schema_version = require_ron_u32(&fields, "schema_version")?;
    let snapshot_seq = require_ron_u64(&fields, "snapshot_seq")?;
    let default_locale = require_ron_string(&fields, "default_locale")?;

    let mut registered_assets = BTreeMap::new();
    match fields.get("registered_assets") {
        Some(RonValue::Map(pairs)) => {
            for (k, v) in pairs {
                let path = ron_as_string(k, "registered_assets key")?;
                let kind_str = ron_as_ident_or_string(v, "registered_assets kind")?;
                let kind = I18nVariantStoreAssetKind::parse(&kind_str)?;
                if registered_assets.insert(path.clone(), kind).is_some() {
                    return Err(format!("duplicate registered_assets key `{path}`"));
                }
            }
        }
        _ => return Err(String::from("missing or invalid `registered_assets` map")),
    }

    let mut entries = Vec::new();
    match fields.get("entries") {
        Some(RonValue::List(items)) => {
            for item in items {
                let RonValue::Struct(e) = item else {
                    return Err(String::from("expected RON struct for snapshot entry"));
                };
                let logical_path = require_ron_string(e, "logical_path")?;
                let kind_str = require_ron_ident_or_string(e, "kind")?;
                let kind = I18nVariantStoreAssetKind::parse(&kind_str)?;
                let locale_tag = require_ron_string(e, "locale_tag")?;
                let variant_path = require_ron_string(e, "variant_path")?;
                let Some(RonValue::Struct(origin_fields)) = e.get("origin") else {
                    return Err(String::from("missing or invalid `origin` struct"));
                };
                let mount_id = require_ron_string(origin_fields, "mount_id")?;
                let tier = parse_tier_ron(
                    origin_fields
                        .get("tier")
                        .ok_or_else(|| String::from("missing `origin.tier`"))?,
                )?;
                let priority = require_ron_i32(origin_fields, "priority")?;
                let blake3_hex = require_ron_string(e, "blake3_hex")?;
                let byte_size = require_ron_u64(e, "byte_size")?;
                entries.push(I18nVariantStoreEntry {
                    logical_path,
                    kind,
                    locale_tag,
                    variant_path,
                    origin: I18nVariantStoreOrigin {
                        mount_id,
                        tier,
                        priority,
                    },
                    blake3_hex,
                    byte_size,
                });
            }
        }
        _ => return Err(String::from("missing or invalid `entries` list")),
    }

    let mut tags = Vec::new();
    match fields.get("tags") {
        Some(RonValue::List(items)) => {
            for item in items {
                tags.push(ron_as_string(item, "tags element")?);
            }
        }
        _ => return Err(String::from("missing or invalid `tags` list")),
    }

    let mut metadata = BTreeMap::new();
    match fields.get("metadata") {
        Some(RonValue::Map(pairs)) => {
            for (k, v) in pairs {
                let key = ron_as_string(k, "metadata key")?;
                let val = ron_as_string(v, "metadata value")?;
                if metadata.insert(key.clone(), val).is_some() {
                    return Err(format!("duplicate metadata key `{key}`"));
                }
            }
        }
        _ => return Err(String::from("missing or invalid `metadata` map")),
    }

    let catalog_blake3_hex = require_ron_string(&fields, "catalog_blake3_hex")?;
    let content_blake3_hex = require_ron_string(&fields, "content_blake3_hex")?;

    Ok(I18nVariantStoreSnapshot {
        schema_version,
        snapshot_seq,
        default_locale,
        registered_assets,
        entries,
        tags,
        metadata,
        catalog_blake3_hex,
        content_blake3_hex,
    })
}

fn parse_tier_ron(val: &RonValue) -> Result<I18nVariantStoreLayerTier, String> {
    match val {
        RonValue::Ident(name) if name == "Base" => Ok(I18nVariantStoreLayerTier::Base),
        RonValue::Variant(name, args) if args.len() == 1 => {
            let RonValue::Int(raw) = args[0] else {
                return Err(format!("expected integer priority inside `{name}(...)`"));
            };
            let priority =
                i32::try_from(raw).map_err(|_| format!("tier priority {raw} out of i32 range"))?;
            match name.as_str() {
                "Dlc" => Ok(I18nVariantStoreLayerTier::Dlc(priority)),
                "Mod" => Ok(I18nVariantStoreLayerTier::Mod(priority)),
                "Patch" => Ok(I18nVariantStoreLayerTier::Patch(priority)),
                other => Err(format!("unknown layer tier variant `{other}`")),
            }
        }
        _ => Err(String::from(
            "invalid RON layer tier (expected `Base`, `Dlc(i32)`, `Mod(i32)`, or `Patch(i32)`)",
        )),
    }
}

fn ron_as_string(val: &RonValue, label: &str) -> Result<String, String> {
    match val {
        RonValue::Str(s) => Ok(s.clone()),
        _ => Err(format!("expected RON string for `{label}`")),
    }
}

fn ron_as_ident_or_string(val: &RonValue, label: &str) -> Result<String, String> {
    match val {
        RonValue::Ident(s) | RonValue::Str(s) => Ok(s.clone()),
        _ => Err(format!("expected RON identifier or string for `{label}`")),
    }
}

fn require_ron_string(fields: &BTreeMap<String, RonValue>, key: &str) -> Result<String, String> {
    fields
        .get(key)
        .ok_or_else(|| format!("missing RON field `{key}`"))
        .and_then(|v| ron_as_string(v, key))
}

fn require_ron_ident_or_string(
    fields: &BTreeMap<String, RonValue>,
    key: &str,
) -> Result<String, String> {
    fields
        .get(key)
        .ok_or_else(|| format!("missing RON field `{key}`"))
        .and_then(|v| ron_as_ident_or_string(v, key))
}

fn require_ron_u64(fields: &BTreeMap<String, RonValue>, key: &str) -> Result<u64, String> {
    match fields.get(key) {
        Some(RonValue::Int(v)) => {
            u64::try_from(*v).map_err(|_| format!("RON field `{key}` out of u64 range"))
        }
        _ => Err(format!("missing or invalid u64 RON field `{key}`")),
    }
}

fn require_ron_u32(fields: &BTreeMap<String, RonValue>, key: &str) -> Result<u32, String> {
    match fields.get(key) {
        Some(RonValue::Int(v)) => {
            u32::try_from(*v).map_err(|_| format!("RON field `{key}` out of u32 range"))
        }
        _ => Err(format!("missing or invalid u32 RON field `{key}`")),
    }
}

fn require_ron_i32(fields: &BTreeMap<String, RonValue>, key: &str) -> Result<i32, String> {
    match fields.get(key) {
        Some(RonValue::Int(v)) => {
            i32::try_from(*v).map_err(|_| format!("RON field `{key}` out of i32 range"))
        }
        _ => Err(format!("missing or invalid i32 RON field `{key}`")),
    }
}

// ============================================================================
// Wire-Compatible BLAKE3 Digests, Coverage & Diff Computation
// ============================================================================

fn encode_len(hasher: &mut Blake3Hasher, len: usize) {
    hasher.write_u64(len as u64);
}

fn encode_str(hasher: &mut Blake3Hasher, text: &str) {
    encode_len(hasher, text.len());
    hasher.write_bytes(text.as_bytes());
}

fn encode_origin(hasher: &mut Blake3Hasher, origin: &I18nVariantStoreOrigin) {
    encode_str(hasher, &origin.mount_id);
    match origin.tier {
        I18nVariantStoreLayerTier::Base => hasher.write_bytes(&[0]),
        I18nVariantStoreLayerTier::Dlc(p) => {
            hasher.write_bytes(&[1]);
            hasher.write_bytes(&p.to_le_bytes());
        }
        I18nVariantStoreLayerTier::Mod(p) => {
            hasher.write_bytes(&[2]);
            hasher.write_bytes(&p.to_le_bytes());
        }
        I18nVariantStoreLayerTier::Patch(p) => {
            hasher.write_bytes(&[3]);
            hasher.write_bytes(&p.to_le_bytes());
        }
    }
    hasher.write_bytes(&origin.priority.to_le_bytes());
}

fn encode_entry(hasher: &mut Blake3Hasher, entry: &I18nVariantStoreEntry) {
    encode_str(hasher, &entry.logical_path);
    hasher.write_bytes(&[entry.kind.digest_tag()]);
    encode_str(hasher, &entry.locale_tag);
    encode_str(hasher, &entry.variant_path);
    encode_origin(hasher, &entry.origin);
    encode_str(hasher, &entry.blake3_hex);
    hasher.write_u64(entry.byte_size);
}

fn compute_catalog_digest(
    default_locale: &str,
    registered_assets: &BTreeMap<String, I18nVariantStoreAssetKind>,
    entries: &[I18nVariantStoreEntry],
) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(I18N_VARIANT_CATALOG_DIGEST_DOMAIN);
    encode_str(&mut hasher, default_locale);
    encode_len(&mut hasher, registered_assets.len());
    for (path, kind) in registered_assets {
        encode_str(&mut hasher, path);
        hasher.write_bytes(&[kind.digest_tag()]);
    }
    encode_len(&mut hasher, entries.len());
    for entry in entries {
        encode_entry(&mut hasher, entry);
    }
    hash_to_hex(&hasher.finalize())
}

fn compute_content_digest(
    schema_version: u32,
    snapshot_seq: u64,
    default_locale: &str,
    catalog_blake3_hex: &str,
    tags: &[String],
    metadata: &BTreeMap<String, String>,
) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(I18N_VARIANT_SNAPSHOT_DIGEST_DOMAIN);
    hasher.write_u32(schema_version);
    hasher.write_u64(snapshot_seq);
    encode_str(&mut hasher, default_locale);
    encode_str(&mut hasher, catalog_blake3_hex);
    encode_len(&mut hasher, tags.len());
    for tag in tags {
        encode_str(&mut hasher, tag);
    }
    encode_len(&mut hasher, metadata.len());
    for (k, v) in metadata {
        encode_str(&mut hasher, k);
        encode_str(&mut hasher, v);
    }
    hash_to_hex(&hasher.finalize())
}

fn compute_coverage_bps(covered_assets: usize, total_assets: usize) -> u32 {
    if total_assets == 0 {
        I18N_VARIANT_STORE_COVERAGE_BPS_SCALE
    } else {
        ((covered_assets as u128) * u128::from(I18N_VARIANT_STORE_COVERAGE_BPS_SCALE)
            / (total_assets as u128)) as u32
    }
}

fn compute_locale_coverages(
    snapshot: &I18nVariantStoreSnapshot,
) -> BTreeMap<String, I18nVariantStoreLocaleCoverage> {
    let total_assets = snapshot.registered_assets.len();
    let mut locales = BTreeSet::new();
    locales.insert(snapshot.default_locale.clone());
    for entry in &snapshot.entries {
        locales.insert(entry.locale_tag.clone());
    }

    let mut out = BTreeMap::new();
    for locale in locales {
        let mut covered_paths = BTreeSet::new();
        let mut total_bytes: u64 = 0;
        for entry in &snapshot.entries {
            if entry.locale_tag == locale {
                if snapshot.registered_assets.contains_key(&entry.logical_path) {
                    covered_paths.insert(entry.logical_path.as_str());
                }
                total_bytes = total_bytes.saturating_add(entry.byte_size);
            }
        }
        let covered_assets = covered_paths.len();
        let missing_assets = total_assets.saturating_sub(covered_assets);
        let coverage_bps = compute_coverage_bps(covered_assets, total_assets);
        out.insert(
            locale.clone(),
            I18nVariantStoreLocaleCoverage {
                locale_tag: locale,
                total_assets,
                covered_assets,
                missing_assets,
                coverage_bps,
                total_bytes,
            },
        );
    }
    out
}

pub fn compute_manifest_diff(
    from: &I18nVariantStoreSnapshot,
    to: &I18nVariantStoreSnapshot,
) -> I18nVariantStoreManifestDiff {
    let from_map: BTreeMap<(&str, &str), &I18nVariantStoreEntry> = from
        .entries
        .iter()
        .map(|e| ((e.logical_path.as_str(), e.locale_tag.as_str()), e))
        .collect();
    let to_map: BTreeMap<(&str, &str), &I18nVariantStoreEntry> = to
        .entries
        .iter()
        .map(|e| ((e.logical_path.as_str(), e.locale_tag.as_str()), e))
        .collect();

    let mut all_keys = BTreeSet::new();
    for &k in from_map.keys() {
        all_keys.insert(k);
    }
    for &k in to_map.keys() {
        all_keys.insert(k);
    }

    let mut added_count = 0usize;
    let mut removed_count = 0usize;
    let mut modified_count = 0usize;
    let mut unchanged_count = 0usize;
    let mut entry_diffs = Vec::new();

    for (logical_path, locale_tag) in all_keys {
        match (
            from_map.get(&(logical_path, locale_tag)),
            to_map.get(&(logical_path, locale_tag)),
        ) {
            (None, Some(after)) => {
                added_count += 1;
                entry_diffs.push(I18nVariantStoreEntryDiff {
                    logical_path: logical_path.to_owned(),
                    locale_tag: locale_tag.to_owned(),
                    kind: I18nVariantStoreDiffKind::Added,
                    before: None,
                    after: Some((*after).clone()),
                });
            }
            (Some(before), None) => {
                removed_count += 1;
                entry_diffs.push(I18nVariantStoreEntryDiff {
                    logical_path: logical_path.to_owned(),
                    locale_tag: locale_tag.to_owned(),
                    kind: I18nVariantStoreDiffKind::Removed,
                    before: Some((*before).clone()),
                    after: None,
                });
            }
            (Some(before), Some(after)) => {
                if before == after {
                    unchanged_count += 1;
                } else {
                    modified_count += 1;
                    entry_diffs.push(I18nVariantStoreEntryDiff {
                        logical_path: logical_path.to_owned(),
                        locale_tag: locale_tag.to_owned(),
                        kind: I18nVariantStoreDiffKind::Modified,
                        before: Some((*before).clone()),
                        after: Some((*after).clone()),
                    });
                }
            }
            (None, None) => {}
        }
    }

    let before_covs = from.locale_coverages();
    let after_covs = to.locale_coverages();
    let mut all_locales = BTreeSet::new();
    for k in before_covs.keys() {
        all_locales.insert(k.clone());
    }
    for k in after_covs.keys() {
        all_locales.insert(k.clone());
    }

    let mut locale_coverage_diffs = BTreeMap::new();
    for locale in all_locales {
        let before = before_covs.get(&locale).cloned().unwrap_or_else(|| {
            let total = from.registered_assets.len();
            I18nVariantStoreLocaleCoverage {
                locale_tag: locale.clone(),
                total_assets: total,
                covered_assets: 0,
                missing_assets: total,
                coverage_bps: compute_coverage_bps(0, total),
                total_bytes: 0,
            }
        });
        let after = after_covs.get(&locale).cloned().unwrap_or_else(|| {
            let total = to.registered_assets.len();
            I18nVariantStoreLocaleCoverage {
                locale_tag: locale.clone(),
                total_assets: total,
                covered_assets: 0,
                missing_assets: total,
                coverage_bps: compute_coverage_bps(0, total),
                total_bytes: 0,
            }
        });
        let covered_assets_delta = (after.covered_assets as i64) - (before.covered_assets as i64);
        let missing_assets_delta = (after.missing_assets as i64) - (before.missing_assets as i64);
        let coverage_bps_delta = (after.coverage_bps as i32) - (before.coverage_bps as i32);
        let total_bytes_delta = (after.total_bytes as i64) - (before.total_bytes as i64);
        locale_coverage_diffs.insert(
            locale.clone(),
            I18nVariantStoreLocaleCoverageDiff {
                locale_tag: locale,
                before,
                after,
                covered_assets_delta,
                missing_assets_delta,
                coverage_bps_delta,
                total_bytes_delta,
            },
        );
    }

    let diff_blake3_hex = compute_diff_digest(
        from.snapshot_seq,
        to.snapshot_seq,
        &from.catalog_blake3_hex,
        &to.catalog_blake3_hex,
        added_count,
        removed_count,
        modified_count,
        unchanged_count,
        &entry_diffs,
        &locale_coverage_diffs,
    );

    I18nVariantStoreManifestDiff {
        from_seq: from.snapshot_seq,
        to_seq: to.snapshot_seq,
        from_catalog_blake3_hex: from.catalog_blake3_hex.clone(),
        to_catalog_blake3_hex: to.catalog_blake3_hex.clone(),
        added_count,
        removed_count,
        modified_count,
        unchanged_count,
        entry_diffs,
        locale_coverage_diffs,
        diff_blake3_hex,
    }
}

#[allow(clippy::too_many_arguments)]
fn compute_diff_digest(
    from_seq: u64,
    to_seq: u64,
    from_catalog_blake3_hex: &str,
    to_catalog_blake3_hex: &str,
    added_count: usize,
    removed_count: usize,
    modified_count: usize,
    unchanged_count: usize,
    entry_diffs: &[I18nVariantStoreEntryDiff],
    locale_coverage_diffs: &BTreeMap<String, I18nVariantStoreLocaleCoverageDiff>,
) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(I18N_VARIANT_DIFF_DIGEST_DOMAIN);
    hasher.write_u64(from_seq);
    hasher.write_u64(to_seq);
    encode_str(&mut hasher, from_catalog_blake3_hex);
    encode_str(&mut hasher, to_catalog_blake3_hex);
    encode_len(&mut hasher, added_count);
    encode_len(&mut hasher, removed_count);
    encode_len(&mut hasher, modified_count);
    encode_len(&mut hasher, unchanged_count);
    encode_len(&mut hasher, entry_diffs.len());
    for item in entry_diffs {
        encode_str(&mut hasher, &item.logical_path);
        encode_str(&mut hasher, &item.locale_tag);
        hasher.write_bytes(&[item.kind.digest_tag()]);
        match &item.before {
            Some(e) => {
                hasher.write_bytes(&[1]);
                encode_entry(&mut hasher, e);
            }
            None => hasher.write_bytes(&[0]),
        }
        match &item.after {
            Some(e) => {
                hasher.write_bytes(&[1]);
                encode_entry(&mut hasher, e);
            }
            None => hasher.write_bytes(&[0]),
        }
    }
    encode_len(&mut hasher, locale_coverage_diffs.len());
    for (locale, cov) in locale_coverage_diffs {
        encode_str(&mut hasher, locale);
        encode_coverage(&mut hasher, &cov.before);
        encode_coverage(&mut hasher, &cov.after);
        hasher.write_bytes(&cov.covered_assets_delta.to_le_bytes());
        hasher.write_bytes(&cov.missing_assets_delta.to_le_bytes());
        hasher.write_bytes(&cov.coverage_bps_delta.to_le_bytes());
        hasher.write_bytes(&cov.total_bytes_delta.to_le_bytes());
    }
    hash_to_hex(&hasher.finalize())
}

fn encode_coverage(hasher: &mut Blake3Hasher, cov: &I18nVariantStoreLocaleCoverage) {
    encode_str(hasher, &cov.locale_tag);
    encode_len(hasher, cov.total_assets);
    encode_len(hasher, cov.covered_assets);
    encode_len(hasher, cov.missing_assets);
    hasher.write_u32(cov.coverage_bps);
    hasher.write_u64(cov.total_bytes);
}

fn compute_inspect_report_digest(report: &I18nVariantStoreInspectReport) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(I18N_VARIANT_STORE_CLI_REPORT_DIGEST_DOMAIN);
    encode_str(&mut hasher, "inspect");
    hasher.write_u64(report.schema_version);
    encode_str(&mut hasher, report.integrity_status.as_str());
    if let Some(ref active) = report.active_snapshot {
        hasher.write_bytes(&[1]);
        hasher.write_u64(active.snapshot_seq);
        encode_str(&mut hasher, &active.content_blake3_hex);
    } else {
        hasher.write_bytes(&[0]);
    }
    encode_len(&mut hasher, report.history.len());
    for item in &report.history {
        hasher.write_u64(item.sequence);
        encode_str(&mut hasher, &item.file_name);
        hasher.write_bytes(&[u8::from(item.healthy)]);
        encode_str(&mut hasher, &item.content_blake3_hex);
    }
    encode_len(&mut hasher, report.quarantine_files.len());
    for q in &report.quarantine_files {
        encode_str(&mut hasher, q);
    }
    hash_to_hex(&hasher.finalize())
}

fn compute_diff_report_digest(report: &I18nVariantStoreDiffReport) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(I18N_VARIANT_STORE_CLI_REPORT_DIGEST_DOMAIN);
    encode_str(&mut hasher, "diff");
    hasher.write_u64(report.schema_version);
    encode_str(&mut hasher, &report.diff.diff_blake3_hex);
    hash_to_hex(&hasher.finalize())
}

fn compute_recover_report_digest(report: &I18nVariantStoreRecoverReport) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(I18N_VARIANT_STORE_CLI_REPORT_DIGEST_DOMAIN);
    encode_str(&mut hasher, "recover");
    hasher.write_u64(report.schema_version);
    hasher.write_bytes(&[u8::from(report.dry_run)]);
    encode_str(&mut hasher, report.integrity_status.as_str());
    encode_str(&mut hasher, report.recovery_source.as_str());
    encode_len(&mut hasher, report.quarantined_records.len());
    for rec in &report.quarantined_records {
        encode_str(&mut hasher, &rec.source_rel_path);
        encode_str(&mut hasher, &rec.quarantine_file_name);
        encode_str(&mut hasher, &rec.corrupt_blake3_hex);
    }
    encode_len(&mut hasher, report.remaining_history_sequences.len());
    for &seq in &report.remaining_history_sequences {
        hasher.write_u64(seq);
    }
    hash_to_hex(&hasher.finalize())
}

fn compute_rollback_report_digest(report: &I18nVariantStoreRollbackReport) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(I18N_VARIANT_STORE_CLI_REPORT_DIGEST_DOMAIN);
    encode_str(&mut hasher, "rollback");
    hasher.write_u64(report.schema_version);
    match report.previous_active_seq {
        Some(seq) => {
            hasher.write_bytes(&[1]);
            hasher.write_u64(seq);
        }
        None => hasher.write_bytes(&[0]),
    }
    hasher.write_u64(report.target_seq);
    encode_str(&mut hasher, &report.active_snapshot.content_blake3_hex);
    hash_to_hex(&hasher.finalize())
}

// ============================================================================
// Filesystem, Quarantine & Atomic I/O Helpers
// ============================================================================

fn resolve_store_dir(path: &Path) -> PathBuf {
    if path.join(I18N_VARIANT_ACTIVE_FILE_NAME).exists()
        || path.join(I18N_VARIANT_HISTORY_DIR_NAME).is_dir()
        || path.join(I18N_VARIANT_QUARANTINE_DIR_NAME).is_dir()
        || path
            .file_name()
            .is_some_and(|n| n == I18N_VARIANT_STORE_DIR_NAME)
    {
        return path.to_path_buf();
    }
    let nested = path.join(I18N_VARIANT_STORE_DIR_NAME);
    if nested.is_dir() {
        return nested;
    }
    path.to_path_buf()
}

fn resolve_existing_store_dir(
    path: &Path,
    format: I18nVariantStoreOutputFormat,
) -> Result<PathBuf, HubError> {
    if !path.exists() {
        return Err(store_failed_error(
            "I18N_VARIANT_STORE_DIR_MISSING",
            format,
            &format!(
                "store directory `{}` does not exist",
                normalize_display_path(path)
            ),
        ));
    }
    if !path.is_dir() {
        return Err(store_failed_error(
            "I18N_VARIANT_STORE_NOT_A_DIR",
            format,
            &format!(
                "store path `{}` is not a directory",
                normalize_display_path(path)
            ),
        ));
    }
    Ok(resolve_store_dir(path))
}

fn load_and_verify_snapshot_file(path: &Path) -> Result<I18nVariantStoreSnapshot, String> {
    let metadata = fs::metadata(path)
        .map_err(|err| format!("failed to stat `{}`: {err}", normalize_display_path(path)))?;
    if metadata.len() as usize > I18N_VARIANT_STORE_MAX_PAYLOAD_BYTES {
        return Err(format!(
            "snapshot file `{}` size {} exceeds limit {}",
            normalize_display_path(path),
            metadata.len(),
            I18N_VARIANT_STORE_MAX_PAYLOAD_BYTES
        ));
    }
    let raw = fs::read_to_string(path)
        .map_err(|err| format!("failed to read `{}`: {err}", normalize_display_path(path)))?;
    parse_i18n_variant_store_snapshot_str(&raw)
}

fn load_snapshot_by_seq(
    store_dir: &Path,
    seq: u64,
    format: I18nVariantStoreOutputFormat,
) -> Result<I18nVariantStoreSnapshot, HubError> {
    let history_path = store_dir
        .join(I18N_VARIANT_HISTORY_DIR_NAME)
        .join(history_file_name_for_seq(seq));
    if history_path.exists() {
        return match load_and_verify_snapshot_file(&history_path) {
            Ok(snap) if snap.snapshot_seq == seq => Ok(snap),
            Ok(snap) => Err(store_corrupted_error(
                "I18N_VARIANT_STORE_SEQUENCE_MISMATCH",
                format,
                &format!(
                    "history snapshot `{}` declares snapshot_seq {} instead of {seq}",
                    normalize_display_path(&history_path),
                    snap.snapshot_seq
                ),
            )),
            Err(err) => Err(store_corrupted_error(
                "I18N_VARIANT_STORE_CORRUPTED",
                format,
                &format!("history snapshot sequence {seq} is corrupted or tampered: {err}"),
            )),
        };
    }

    let active_path = store_dir.join(I18N_VARIANT_ACTIVE_FILE_NAME);
    if active_path.exists() {
        match load_and_verify_snapshot_file(&active_path) {
            Ok(snap) if snap.snapshot_seq == seq => return Ok(snap),
            Ok(_) => {}
            Err(err) => {
                return Err(store_corrupted_error(
                    "I18N_VARIANT_STORE_CORRUPTED",
                    format,
                    &format!("active snapshot is corrupted while resolving sequence {seq}: {err}"),
                ));
            }
        }
    }

    Err(store_not_found_error(
        "I18N_VARIANT_STORE_SEQUENCE_NOT_FOUND",
        format,
        &format!(
            "snapshot sequence {seq} not found in store `{}`",
            normalize_display_path(store_dir)
        ),
    ))
}

#[allow(clippy::too_many_arguments)]
fn quarantine_corrupt_file(
    _store_dir: &Path,
    file_path: &Path,
    quarantine_dir: &Path,
    source_rel_path: &str,
    base_name: &str,
    reason: String,
    dry_run: bool,
    format: I18nVariantStoreOutputFormat,
) -> Result<I18nVariantStoreQuarantineRecord, HubError> {
    let raw_bytes = fs::read(file_path).map_err(|err| {
        store_failed_error(
            "I18N_VARIANT_STORE_READ_FAILED",
            format,
            &format!(
                "failed to read corrupt file `{}`: {err}",
                normalize_display_path(file_path)
            ),
        )
    })?;
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(&raw_bytes);
    let corrupt_blake3_hex = hash_to_hex(&hasher.finalize());
    let short_hash = &corrupt_blake3_hex[..16];
    let quarantine_file_name =
        format!("{base_name}.corrupt.{short_hash}{I18N_VARIANT_QUARANTINE_SUFFIX}");

    if !dry_run {
        fs::create_dir_all(quarantine_dir).map_err(|err| {
            store_failed_error(
                "I18N_VARIANT_STORE_QUARANTINE_DIR_FAILED",
                format,
                &format!(
                    "failed to create quarantine dir `{}`: {err}",
                    normalize_display_path(quarantine_dir)
                ),
            )
        })?;
        let target_path = quarantine_dir.join(&quarantine_file_name);
        atomic_write_and_verify(&target_path, &raw_bytes).map_err(|err| {
            store_failed_error("I18N_VARIANT_STORE_QUARANTINE_WRITE_FAILED", format, &err)
        })?;
        fs::remove_file(file_path).map_err(|err| {
            store_failed_error(
                "I18N_VARIANT_STORE_QUARANTINE_REMOVE_FAILED",
                format,
                &format!(
                    "failed to remove quarantined source `{}`: {err}",
                    normalize_display_path(file_path)
                ),
            )
        })?;
    }

    Ok(I18nVariantStoreQuarantineRecord {
        source_rel_path: source_rel_path.to_owned(),
        quarantine_file_name,
        corrupt_blake3_hex,
        reason,
    })
}

fn collect_sorted_file_names(
    dir: &Path,
    format: I18nVariantStoreOutputFormat,
) -> Result<Vec<String>, HubError> {
    let entries = fs::read_dir(dir).map_err(|err| {
        store_failed_error(
            "I18N_VARIANT_STORE_READ_DIR_FAILED",
            format,
            &format!(
                "failed to read directory `{}`: {err}",
                normalize_display_path(dir)
            ),
        )
    })?;
    let mut names = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|err| {
            store_failed_error(
                "I18N_VARIANT_STORE_READ_DIR_FAILED",
                format,
                &format!(
                    "failed to iterate directory `{}`: {err}",
                    normalize_display_path(dir)
                ),
            )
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

fn prune_history_files(history_dir: &Path, max_history: usize) -> Result<(), String> {
    let entries = fs::read_dir(history_dir)
        .map_err(|err| format!("failed to read `{}`: {err}", history_dir.display()))?;
    let mut seq_files: Vec<(u64, PathBuf)> = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|err| format!("failed to iterate history dir: {err}"))?;
        let path = entry.path();
        if path.is_file()
            && let Some(name) = entry.file_name().to_str()
            && let Some(seq) = parse_history_file_sequence(name)
        {
            seq_files.push((seq, path));
        }
    }
    seq_files.sort_by_key(|(seq, _)| *seq);
    if seq_files.len() > max_history {
        let remove_count = seq_files.len() - max_history;
        for (_, path) in seq_files.into_iter().take(remove_count) {
            fs::remove_file(&path)
                .map_err(|err| format!("failed to prune `{}`: {err}", path.display()))?;
        }
    }
    Ok(())
}

fn prune_quarantine_files(
    quarantine_dir: &Path,
    max_quarantine: usize,
    format: I18nVariantStoreOutputFormat,
) -> Result<Vec<String>, HubError> {
    let mut names = collect_sorted_file_names(quarantine_dir, format)?;
    names.retain(|name| name.ends_with(I18N_VARIANT_QUARANTINE_SUFFIX));
    let mut pruned = Vec::new();
    if names.len() > max_quarantine {
        let remove_count = names.len() - max_quarantine;
        for name in names.into_iter().take(remove_count) {
            let path = quarantine_dir.join(&name);
            fs::remove_file(&path).map_err(|err| {
                store_failed_error(
                    "I18N_VARIANT_STORE_QUARANTINE_PRUNE_FAILED",
                    format,
                    &format!(
                        "failed to prune quarantine file `{}`: {err}",
                        normalize_display_path(&path)
                    ),
                )
            })?;
            pruned.push(name);
        }
    }
    Ok(pruned)
}

fn atomic_write_with_backup_and_verify(target: &Path, bytes: &[u8]) -> Result<(), String> {
    if target.exists() {
        let mut bak_os = target.as_os_str().to_os_string();
        bak_os.push(I18N_VARIANT_BACKUP_SUFFIX);
        let bak_path = PathBuf::from(bak_os);
        let existing = fs::read(target)
            .map_err(|err| format!("failed to read `{}` for backup: {err}", target.display()))?;
        atomic_write_and_verify(&bak_path, &existing)?;
    }
    atomic_write_and_verify(target, bytes)
}

fn atomic_write_and_verify(target: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = target.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|err| format!("failed to create dir `{}`: {err}", parent.display()))?;
    }
    let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("output");
    let tmp_name = format!(".{file_name}.{pid}.{seq}{I18N_VARIANT_TEMP_SUFFIX}");
    let tmp_path = target.with_file_name(tmp_name);

    let mut expected_hasher = Blake3Hasher::new();
    expected_hasher.write_bytes(bytes);
    let expected_hash = expected_hasher.finalize();

    {
        let mut file = fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .read(true)
            .open(&tmp_path)
            .map_err(|err| format!("failed to open temp `{}`: {err}", tmp_path.display()))?;
        file.write_all(bytes)
            .map_err(|err| format!("failed to write temp `{}`: {err}", tmp_path.display()))?;
        file.sync_all()
            .map_err(|err| format!("failed to sync temp `{}`: {err}", tmp_path.display()))?;
        file.seek(SeekFrom::Start(0))
            .map_err(|err| format!("failed to seek temp `{}`: {err}", tmp_path.display()))?;
        let mut verify_buf = Vec::with_capacity(bytes.len());
        file.read_to_end(&mut verify_buf)
            .map_err(|err| format!("failed to readback temp `{}`: {err}", tmp_path.display()))?;
        let mut actual_hasher = Blake3Hasher::new();
        actual_hasher.write_bytes(&verify_buf);
        if actual_hasher.finalize() != expected_hash {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!(
                "atomic temp readback BLAKE3 mismatch for `{}`",
                target.display()
            ));
        }
    }

    #[cfg(windows)]
    if target.exists() {
        let _ = fs::remove_file(target);
    }
    fs::rename(&tmp_path, target).map_err(|err| {
        let _ = fs::remove_file(&tmp_path);
        format!(
            "failed to rename `{}` -> `{}`: {err}",
            tmp_path.display(),
            target.display()
        )
    })?;

    let final_bytes = fs::read(target)
        .map_err(|err| format!("failed to readback `{}`: {err}", target.display()))?;
    let mut final_hasher = Blake3Hasher::new();
    final_hasher.write_bytes(&final_bytes);
    if final_hasher.finalize() != expected_hash {
        return Err(format!(
            "final readback BLAKE3 verification failed for `{}`",
            target.display()
        ));
    }
    Ok(())
}

// ============================================================================
// Validation, Formatting & Error Helpers
// ============================================================================

fn normalize_locale_tag_checked(raw: &str) -> Result<String, String> {
    normalize_locale_tag(raw).ok_or_else(|| format!("invalid BCP-47 locale tag `{raw}`"))
}

fn validate_virtual_asset_path(path: &str) -> Result<(), String> {
    if path.is_empty() {
        return Err(String::from("virtual asset path must not be empty"));
    }
    if path.starts_with('/') || path.ends_with('/') || path.contains('\\') || path.contains("//") {
        return Err(format!("invalid virtual asset path `{path}`"));
    }
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(format!("invalid path segment in `{path}`"));
        }
    }
    for prefix in RESERVED_VIRTUAL_PATH_PREFIXES {
        if path.starts_with(prefix) {
            return Err(format!(
                "virtual asset path `{path}` uses reserved prefix `{prefix}`"
            ));
        }
    }
    Ok(())
}

fn validate_mount_id(mount_id: &str) -> Result<(), String> {
    if mount_id.is_empty() || mount_id.len() > I18N_VARIANT_STORE_MAX_MOUNT_ID_LEN {
        return Err(format!(
            "mount_id `{mount_id}` length must be in 1..={I18N_VARIANT_STORE_MAX_MOUNT_ID_LEN}"
        ));
    }
    Ok(())
}

fn validate_blake3_hex(hex: &str) -> Result<(), String> {
    if hex.len() != 64 || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(format!(
            "invalid BLAKE3 hex digest `{hex}` (expected 64 lowercase hex characters)"
        ));
    }
    Ok(())
}

fn detect_requested_format(args: &[String]) -> I18nVariantStoreOutputFormat {
    let mut format = I18nVariantStoreOutputFormat::Text;
    let mut idx = 0;
    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--json" {
            format = I18nVariantStoreOutputFormat::Json;
        } else if arg == "--ron" {
            format = I18nVariantStoreOutputFormat::Ron;
        } else if arg == "--format" {
            if let Some(val) = args.get(idx + 1).map(String::as_str)
                && let Ok(parsed) = I18nVariantStoreOutputFormat::parse(val)
            {
                format = parsed;
            }
            idx += 1;
        } else if let Some(val) = arg.strip_prefix("--format=")
            && let Ok(parsed) = I18nVariantStoreOutputFormat::parse(val)
        {
            format = parsed;
        }
        idx += 1;
    }
    format
}

fn next_flag_value<'a>(
    args: &'a [String],
    idx: &mut usize,
    flag: &str,
    format: I18nVariantStoreOutputFormat,
) -> Result<&'a str, HubError> {
    let Some(val) = args.get(*idx + 1).map(String::as_str) else {
        return Err(store_failed_error(
            "I18N_VARIANT_STORE_MISSING_FLAG_VALUE",
            format,
            &format!("missing value for `{flag}`"),
        ));
    };
    *idx += 2;
    Ok(val)
}

fn parse_u64_flag(
    flag: &str,
    raw: &str,
    format: I18nVariantStoreOutputFormat,
) -> Result<u64, HubError> {
    raw.parse::<u64>().map_err(|_| {
        store_failed_error(
            "I18N_VARIANT_STORE_INVALID_INTEGER",
            format,
            &format!("invalid unsigned integer `{raw}` for `{flag}`"),
        )
    })
}

fn parse_usize_flag(
    flag: &str,
    raw: &str,
    format: I18nVariantStoreOutputFormat,
) -> Result<usize, HubError> {
    raw.parse::<usize>().map_err(|_| {
        store_failed_error(
            "I18N_VARIANT_STORE_INVALID_INTEGER",
            format,
            &format!("invalid unsigned integer `{raw}` for `{flag}`"),
        )
    })
}

fn format_error_payload(
    code: &'static str,
    exit_code: u8,
    format: I18nVariantStoreOutputFormat,
    message: &str,
) -> String {
    match format {
        I18nVariantStoreOutputFormat::Json => {
            let mut out = JsonValue::object([
                ("command", JsonValue::string("i18n-variant-store")),
                ("error_code", JsonValue::string(code)),
                ("exit_code", JsonValue::U64(u64::from(exit_code))),
                ("message", JsonValue::string(message)),
                (
                    "schema_version",
                    JsonValue::U64(I18N_VARIANT_STORE_CLI_JSON_SCHEMA_VERSION),
                ),
                ("status", JsonValue::string("failed")),
            ])
            .to_pretty_string();
            out.push('\n');
            out
        }
        I18nVariantStoreOutputFormat::Ron => {
            let mut out = String::with_capacity(128 + message.len());
            out.push_str("(\n");
            let _ = writeln!(
                out,
                "    schema_version: {I18N_VARIANT_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            out.push_str("    status: \"failed\",\n");
            out.push_str("    error_code: ");
            write_ron_escaped_string(code, &mut out);
            out.push_str(",\n");
            let _ = writeln!(out, "    exit_code: {exit_code},");
            out.push_str("    message: ");
            write_ron_escaped_string(message, &mut out);
            out.push_str(",\n");
            out.push_str(")\n");
            out
        }
        I18nVariantStoreOutputFormat::Text => {
            format!(
                "i18n-variant-store: status=failed code={code} exit_code={exit_code} message={message}\n"
            )
        }
    }
}

fn store_corrupted_error(
    code: &'static str,
    format: I18nVariantStoreOutputFormat,
    message: &str,
) -> HubError {
    HubError::I18nVariantStoreCorrupted {
        code,
        report: format_error_payload(code, EXIT_I18N_VARIANT_STORE_CORRUPTED, format, message),
    }
}

fn store_not_found_error(
    code: &'static str,
    format: I18nVariantStoreOutputFormat,
    message: &str,
) -> HubError {
    HubError::I18nVariantStoreNotFound {
        code,
        report: format_error_payload(code, EXIT_I18N_VARIANT_STORE_NOT_FOUND, format, message),
    }
}

fn store_failed_error(
    code: &'static str,
    format: I18nVariantStoreOutputFormat,
    message: &str,
) -> HubError {
    HubError::I18nVariantStoreFailed {
        code,
        report: format_error_payload(code, EXIT_I18N_VARIANT_STORE_FAILED, format, message),
    }
}

fn entry_to_json_value(entry: &I18nVariantStoreEntry) -> JsonValue {
    JsonValue::object([
        ("blake3_hex", JsonValue::string(&entry.blake3_hex)),
        ("byte_size", JsonValue::U64(entry.byte_size)),
        ("kind", JsonValue::string(entry.kind.as_ron_str())),
        ("locale_tag", JsonValue::string(&entry.locale_tag)),
        ("logical_path", JsonValue::string(&entry.logical_path)),
        (
            "origin",
            JsonValue::object([
                ("mount_id", JsonValue::string(&entry.origin.mount_id)),
                ("priority", JsonValue::I64(i64::from(entry.origin.priority))),
                ("tier", entry.origin.tier.to_json()),
            ]),
        ),
        ("variant_path", JsonValue::string(&entry.variant_path)),
    ])
}

fn locale_coverage_to_json(cov: &I18nVariantStoreLocaleCoverage) -> JsonValue {
    JsonValue::object([
        ("coverage_bps", JsonValue::U64(u64::from(cov.coverage_bps))),
        ("covered_assets", JsonValue::usize(cov.covered_assets)),
        ("locale_tag", JsonValue::string(&cov.locale_tag)),
        ("missing_assets", JsonValue::usize(cov.missing_assets)),
        ("total_assets", JsonValue::usize(cov.total_assets)),
        ("total_bytes", JsonValue::U64(cov.total_bytes)),
    ])
}

fn snapshot_summary_to_json(summary: &I18nVariantStoreSnapshotSummary) -> JsonValue {
    let coverages = JsonValue::object(
        summary
            .locale_coverages
            .iter()
            .map(|(k, v)| (k.as_str(), locale_coverage_to_json(v))),
    );
    JsonValue::object([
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
        ("locale_count", JsonValue::usize(summary.locale_count)),
        ("locale_coverages", coverages),
        (
            "registered_asset_count",
            JsonValue::usize(summary.registered_asset_count),
        ),
        (
            "schema_version",
            JsonValue::U64(u64::from(summary.schema_version)),
        ),
        ("snapshot_seq", JsonValue::U64(summary.snapshot_seq)),
        (
            "tags",
            JsonValue::Array(summary.tags.iter().map(JsonValue::string).collect()),
        ),
    ])
}

fn history_item_to_json(item: &I18nVariantStoreHistoryItem) -> JsonValue {
    JsonValue::object([
        (
            "catalog_blake3_hex",
            JsonValue::string(&item.catalog_blake3_hex),
        ),
        (
            "content_blake3_hex",
            JsonValue::string(&item.content_blake3_hex),
        ),
        ("entry_count", JsonValue::usize(item.entry_count)),
        (
            "error",
            match &item.error {
                Some(err) => JsonValue::string(err),
                None => JsonValue::Null,
            },
        ),
        ("file_name", JsonValue::string(&item.file_name)),
        ("healthy", JsonValue::Bool(item.healthy)),
        (
            "registered_asset_count",
            JsonValue::usize(item.registered_asset_count),
        ),
        ("sequence", JsonValue::U64(item.sequence)),
    ])
}

fn write_ron_escaped_string(text: &str, out: &mut String) {
    out.push('"');
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\0' => out.push_str("\\0"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{{{:x}}}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_ron_option_string(val: Option<&str>, out: &mut String) {
    match val {
        Some(text) => {
            out.push_str("Some(");
            write_ron_escaped_string(text, out);
            out.push(')');
        }
        None => out.push_str("None"),
    }
}

fn write_ron_string_list(items: &[String], indent: usize, out: &mut String) {
    if items.is_empty() {
        out.push_str("[]");
        return;
    }
    out.push_str("[\n");
    for item in items {
        for _ in 0..(indent + 4) {
            out.push(' ');
        }
        write_ron_escaped_string(item, out);
        out.push_str(",\n");
    }
    for _ in 0..indent {
        out.push(' ');
    }
    out.push(']');
}

fn write_ron_option_entry(entry: Option<&I18nVariantStoreEntry>, out: &mut String) {
    let Some(e) = entry else {
        out.push_str("None");
        return;
    };
    out.push_str("Some((logical_path: ");
    write_ron_escaped_string(&e.logical_path, out);
    let _ = write!(out, ", kind: {}, locale_tag: ", e.kind.as_ron_str());
    write_ron_escaped_string(&e.locale_tag, out);
    out.push_str(", variant_path: ");
    write_ron_escaped_string(&e.variant_path, out);
    out.push_str(", blake3_hex: ");
    write_ron_escaped_string(&e.blake3_hex, out);
    let _ = write!(out, ", byte_size: {}))", e.byte_size);
}

fn write_snapshot_summary_ron(
    summary: &I18nVariantStoreSnapshotSummary,
    indent: usize,
    out: &mut String,
) {
    let pad = " ".repeat(indent + 4);
    let outer = " ".repeat(indent);
    out.push_str("(\n");
    let _ = writeln!(out, "{pad}schema_version: {},", summary.schema_version);
    let _ = writeln!(out, "{pad}snapshot_seq: {},", summary.snapshot_seq);
    out.push_str(&pad);
    out.push_str("default_locale: ");
    write_ron_escaped_string(&summary.default_locale, out);
    out.push_str(",\n");
    let _ = writeln!(
        out,
        "{pad}registered_asset_count: {},",
        summary.registered_asset_count
    );
    let _ = writeln!(out, "{pad}entry_count: {},", summary.entry_count);
    let _ = writeln!(out, "{pad}locale_count: {},", summary.locale_count);
    out.push_str(&pad);
    out.push_str("catalog_blake3_hex: ");
    write_ron_escaped_string(&summary.catalog_blake3_hex, out);
    out.push_str(",\n");
    out.push_str(&pad);
    out.push_str("content_blake3_hex: ");
    write_ron_escaped_string(&summary.content_blake3_hex, out);
    out.push_str(",\n");
    out.push_str(&pad);
    out.push_str("locale_coverages: ");
    if summary.locale_coverages.is_empty() {
        out.push_str("{},\n");
    } else {
        out.push_str("{\n");
        let cov_pad = " ".repeat(indent + 8);
        for (locale, cov) in &summary.locale_coverages {
            out.push_str(&cov_pad);
            write_ron_escaped_string(locale, out);
            let _ = writeln!(
                out,
                ": (total_assets: {}, covered_assets: {}, missing_assets: {}, coverage_bps: {}, total_bytes: {}),",
                cov.total_assets,
                cov.covered_assets,
                cov.missing_assets,
                cov.coverage_bps,
                cov.total_bytes
            );
        }
        out.push_str(&pad);
        out.push_str("},\n");
    }
    out.push_str(&outer);
    out.push(')');
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_hex(seed: u8) -> String {
        let mut h = Blake3Hasher::new();
        h.write_bytes(&[seed]);
        hash_to_hex(&h.finalize())
    }

    fn sample_snapshot(seq: u64, reverse_order: bool) -> I18nVariantStoreSnapshot {
        let mut assets = BTreeMap::new();
        assets.insert(
            String::from("ui/title.png"),
            I18nVariantStoreAssetKind::Texture,
        );
        assets.insert(
            String::from("audio/intro.ogg"),
            I18nVariantStoreAssetKind::Audio,
        );

        let mut entries = vec![
            I18nVariantStoreEntry {
                logical_path: String::from("ui/title.png"),
                kind: I18nVariantStoreAssetKind::Texture,
                locale_tag: String::from("en-us"),
                variant_path: String::from("variants/en-US/ui/title.png"),
                origin: I18nVariantStoreOrigin {
                    mount_id: String::from("base"),
                    tier: I18nVariantStoreLayerTier::Base,
                    priority: 0,
                },
                blake3_hex: sample_hex(1),
                byte_size: 1024,
            },
            I18nVariantStoreEntry {
                logical_path: String::from("audio/intro.ogg"),
                kind: I18nVariantStoreAssetKind::Audio,
                locale_tag: String::from("zh_hans"),
                variant_path: String::from("variants/zh-Hans/audio/intro.ogg"),
                origin: I18nVariantStoreOrigin {
                    mount_id: String::from("mod.cn"),
                    tier: I18nVariantStoreLayerTier::Mod(10),
                    priority: 10,
                },
                blake3_hex: sample_hex(2),
                byte_size: 2048,
            },
        ];
        if reverse_order {
            entries.reverse();
        }
        let tags = if reverse_order {
            vec![String::from("release"), String::from("alpha")]
        } else {
            vec![String::from("alpha"), String::from("release")]
        };
        let mut meta = BTreeMap::new();
        meta.insert(String::from("build"), String::from("42"));
        I18nVariantStoreSnapshot::new(seq, "en_US", assets, entries, tags, meta)
            .expect("valid sample snapshot")
    }

    #[test]
    fn snapshot_ron_json_roundtrip_and_crlf_input_order_determinism() {
        let snap_a = sample_snapshot(1, false);
        let snap_b = sample_snapshot(1, true);
        assert_eq!(snap_a, snap_b);

        let ron_a = snap_a.to_canonical_ron();
        let ron_b = snap_b.to_canonical_ron();
        assert_eq!(ron_a, ron_b);
        assert!(ron_a.ends_with('\n'));
        assert!(!ron_a.contains("\r\n"));

        let crlf_ron = ron_a.replace('\n', "\r\n");
        let parsed_ron = parse_i18n_variant_store_snapshot_str(&crlf_ron).expect("parse CRLF RON");
        assert_eq!(parsed_ron, snap_a);

        let json_a = snap_a.to_deterministic_json();
        let crlf_json = json_a.replace('\n', "\r\n");
        let parsed_json =
            parse_i18n_variant_store_snapshot_str(&crlf_json).expect("parse CRLF JSON");
        assert_eq!(parsed_json, snap_a);
    }

    #[test]
    fn into_buffer_reuse_avoids_reallocation() {
        let snap = sample_snapshot(1, false);
        let mut buf = String::with_capacity(8192);
        let ptr_before = buf.as_ptr();
        let cap_before = buf.capacity();

        snap.to_canonical_ron_into(&mut buf);
        assert_eq!(buf.as_ptr(), ptr_before);
        assert_eq!(buf.capacity(), cap_before);
        assert_eq!(buf, snap.to_canonical_ron());

        snap.to_deterministic_json_into(&mut buf);
        assert_eq!(buf.as_ptr(), ptr_before);
        assert_eq!(buf.capacity(), cap_before);
        assert_eq!(buf, snap.to_deterministic_json());
    }
}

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
    EXIT_NARRATIVE_CHECKPOINT_CORRUPTED, EXIT_NARRATIVE_CHECKPOINT_FAILED,
    EXIT_NARRATIVE_CHECKPOINT_NOT_FOUND, EXIT_OK, HubError,
};

pub const NARRATIVE_CHECKPOINT_CLI_JSON_SCHEMA_VERSION: u64 = 1;
pub const NARRATIVE_CHECKPOINT_SCHEMA_VERSION: u32 = 1;
pub const NARRATIVE_CHECKPOINT_INDEX_SCHEMA_VERSION: u32 = 1;
pub const NARRATIVE_CHECKPOINT_DIR_NAME: &str = "checkpoints";
pub const NARRATIVE_CHECKPOINT_INDEX_FILE_NAME: &str = "checkpoint_index.ron";
pub const NARRATIVE_CHECKPOINT_FILE_EXTENSION: &str = ".checkpoint.ron";
pub const NARRATIVE_CHECKPOINT_BACKUP_SUFFIX: &str = ".bak";
pub const NARRATIVE_CHECKPOINT_TEMP_SUFFIX: &str = ".tmp";

pub const NARRATIVE_ID_MAX_LEN: usize = 128;
pub const NARRATIVE_CHECKPOINT_MAX_ANCHORS: usize = 512;
pub const NARRATIVE_CHECKPOINT_MAX_ORPHAN_AUDITS: usize = 512;
pub const NARRATIVE_CHECKPOINT_DEFAULT_MAX_CHECKPOINTS: usize = 16;
pub const NARRATIVE_CHECKPOINT_MAX_LIMIT: usize = 256;
pub const NARRATIVE_CHECKPOINT_MAX_PAYLOAD_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_NARRATIVE_CHECKPOINT_RON_DEPTH: usize = 64;

pub const NARRATIVE_CHECKPOINT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:narrative-checkpoint-record:v1\0";
pub const NARRATIVE_CHECKPOINT_INDEX_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:narrative-checkpoint-index:v1\0";
pub const NARRATIVE_CHECKPOINT_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-hub:narrative-checkpoint-diff:v1\0";
pub const NARRATIVE_CHECKPOINT_CLI_REPORT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-hub:narrative-checkpoint-cli:v1\0";

const MAX_REASON_LEN: usize = 256;
const MAX_TAG_COUNT: usize = 32;
const MAX_TAG_LEN: usize = 64;
const MAX_METADATA_COUNT: usize = 32;
const MAX_METADATA_KEY_LEN: usize = 64;
const MAX_METADATA_VALUE_LEN: usize = 256;
const DIGEST_HEX_LEN: usize = 64;

static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NarrativeCheckpointOutputFormat {
    #[default]
    Text,
    Json,
    Ron,
}

impl NarrativeCheckpointOutputFormat {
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
pub enum NarrativeOrphanAnchorPolicy {
    FallbackToEntry,
    FallbackToLastSafe,
    FailHard,
    DeferUntilReload,
}

impl NarrativeOrphanAnchorPolicy {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FallbackToEntry => "fallback_to_entry",
            Self::FallbackToLastSafe => "fallback_to_last_safe",
            Self::FailHard => "fail_hard",
            Self::DeferUntilReload => "defer_until_reload",
        }
    }

    #[must_use]
    pub const fn as_ron_str(self) -> &'static str {
        match self {
            Self::FallbackToEntry => "FallbackToEntry",
            Self::FallbackToLastSafe => "FallbackToLastSafe",
            Self::FailHard => "FailHard",
            Self::DeferUntilReload => "DeferUntilReload",
        }
    }

    #[must_use]
    pub const fn digest_tag(self) -> u8 {
        match self {
            Self::FallbackToEntry => 1,
            Self::FallbackToLastSafe => 2,
            Self::FailHard => 3,
            Self::DeferUntilReload => 4,
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "FallbackToEntry" | "fallback_to_entry" => Ok(Self::FallbackToEntry),
            "FallbackToLastSafe" | "fallback_to_last_safe" => Ok(Self::FallbackToLastSafe),
            "FailHard" | "fail_hard" => Ok(Self::FailHard),
            "DeferUntilReload" | "defer_until_reload" => Ok(Self::DeferUntilReload),
            other => Err(format!("unknown orphan_reanchor_policy `{other}`")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct NarrativeCheckpointAnchorState {
    pub graph_id: String,
    pub node_id: String,
    pub visit_count: u64,
}

impl NarrativeCheckpointAnchorState {
    pub fn new(
        graph_id: impl Into<String>,
        node_id: impl Into<String>,
        visit_count: u64,
    ) -> Result<Self, String> {
        let state = Self {
            graph_id: graph_id.into(),
            node_id: node_id.into(),
            visit_count,
        };
        state.validate()?;
        Ok(state)
    }

    pub fn validate(&self) -> Result<(), String> {
        validate_narrative_id("anchor.graph_id", &self.graph_id)?;
        validate_narrative_id("anchor.node_id", &self.node_id)?;
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct NarrativeOrphanAuditEntry {
    pub anchor_key: String,
    pub previous_graph_id: String,
    pub previous_node_id: String,
    pub resolved_node_id: Option<String>,
    pub policy_applied: NarrativeOrphanAnchorPolicy,
    pub reason: String,
}

impl NarrativeOrphanAuditEntry {
    pub fn new(
        anchor_key: impl Into<String>,
        previous_graph_id: impl Into<String>,
        previous_node_id: impl Into<String>,
        resolved_node_id: Option<String>,
        policy_applied: NarrativeOrphanAnchorPolicy,
        reason: impl Into<String>,
    ) -> Result<Self, String> {
        let entry = Self {
            anchor_key: anchor_key.into(),
            previous_graph_id: previous_graph_id.into(),
            previous_node_id: previous_node_id.into(),
            resolved_node_id,
            policy_applied,
            reason: reason.into(),
        };
        entry.validate()?;
        Ok(entry)
    }

    pub fn validate(&self) -> Result<(), String> {
        validate_narrative_id("orphan_audit.anchor_key", &self.anchor_key)?;
        validate_narrative_id("orphan_audit.previous_graph_id", &self.previous_graph_id)?;
        validate_narrative_id("orphan_audit.previous_node_id", &self.previous_node_id)?;
        if let Some(ref resolved) = self.resolved_node_id {
            validate_narrative_id("orphan_audit.resolved_node_id", resolved)?;
        }
        validate_reason_text("orphan_audit.reason", &self.reason)?;
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeCheckpointRecord {
    pub schema_version: u32,
    pub generation: u64,
    pub sim_tick: u64,
    pub active_anchors: BTreeMap<String, NarrativeCheckpointAnchorState>,
    pub active_locale: String,
    pub locale_bundle_blake3_hex: String,
    pub orphan_reanchor_policy: NarrativeOrphanAnchorPolicy,
    pub orphan_audit_entries: Vec<NarrativeOrphanAuditEntry>,
    pub tags: BTreeSet<String>,
    pub metadata: BTreeMap<String, String>,
    pub content_blake3_hex: String,
}

impl NarrativeCheckpointRecord {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        generation: u64,
        sim_tick: u64,
        active_anchors: BTreeMap<String, NarrativeCheckpointAnchorState>,
        active_locale: &str,
        locale_bundle_blake3_hex: impl Into<String>,
        orphan_reanchor_policy: NarrativeOrphanAnchorPolicy,
        mut orphan_audit_entries: Vec<NarrativeOrphanAuditEntry>,
        tags: BTreeSet<String>,
        metadata: BTreeMap<String, String>,
    ) -> Result<Self, String> {
        let canonical_locale = normalize_locale_tag_checked(active_locale)?;
        orphan_audit_entries.sort();
        let mut record = Self {
            schema_version: NARRATIVE_CHECKPOINT_SCHEMA_VERSION,
            generation,
            sim_tick,
            active_anchors,
            active_locale: canonical_locale,
            locale_bundle_blake3_hex: locale_bundle_blake3_hex.into(),
            orphan_reanchor_policy,
            orphan_audit_entries,
            tags,
            metadata,
            content_blake3_hex: String::new(),
        };
        record.validate_fields()?;
        record.content_blake3_hex = record.compute_content_blake3_hex();
        record.verify_integrity()?;
        Ok(record)
    }

    pub fn verify_integrity(&self) -> Result<(), String> {
        self.validate_fields()?;
        validate_blake3_hex("content_blake3_hex", &self.content_blake3_hex)?;
        let expected = self.compute_content_blake3_hex();
        if self.content_blake3_hex != expected {
            return Err(format!(
                "content_blake3_hex mismatch for gen={}: expected `{expected}`, found `{}`",
                self.generation, self.content_blake3_hex
            ));
        }
        Ok(())
    }

    fn validate_fields(&self) -> Result<(), String> {
        if self.schema_version != NARRATIVE_CHECKPOINT_SCHEMA_VERSION {
            return Err(format!(
                "unsupported narrative_checkpoint schema_version {} (expected {})",
                self.schema_version, NARRATIVE_CHECKPOINT_SCHEMA_VERSION
            ));
        }
        if self.generation == 0 {
            return Err(String::from("checkpoint generation must be >= 1"));
        }
        if self.active_anchors.len() > NARRATIVE_CHECKPOINT_MAX_ANCHORS {
            return Err(format!(
                "active_anchors count {} exceeds maximum {}",
                self.active_anchors.len(),
                NARRATIVE_CHECKPOINT_MAX_ANCHORS
            ));
        }
        for (key, state) in &self.active_anchors {
            validate_narrative_id("active_anchors.key", key)?;
            state.validate()?;
        }
        let canonical_locale = normalize_locale_tag_checked(&self.active_locale)?;
        if canonical_locale != self.active_locale {
            return Err(format!(
                "non-canonical active_locale `{}` (expected `{canonical_locale}`)",
                self.active_locale
            ));
        }
        validate_blake3_hex("locale_bundle_blake3_hex", &self.locale_bundle_blake3_hex)?;
        if self.orphan_audit_entries.len() > NARRATIVE_CHECKPOINT_MAX_ORPHAN_AUDITS {
            return Err(format!(
                "orphan_audit_entries count {} exceeds maximum {}",
                self.orphan_audit_entries.len(),
                NARRATIVE_CHECKPOINT_MAX_ORPHAN_AUDITS
            ));
        }
        for entry in &self.orphan_audit_entries {
            entry.validate()?;
        }
        if !self.orphan_audit_entries.windows(2).all(|w| w[0] <= w[1]) {
            return Err(String::from(
                "orphan_audit_entries must be sorted in canonical order",
            ));
        }
        validate_tags(&self.tags)?;
        validate_metadata(&self.metadata)?;
        Ok(())
    }

    #[must_use]
    pub fn compute_content_blake3_hex(&self) -> String {
        let mut payload = String::with_capacity(
            512 + self.active_anchors.len() * 128 + self.orphan_audit_entries.len() * 192,
        );
        self.write_content_payload_ron_into(&mut payload);
        compute_domain_digest_hex(NARRATIVE_CHECKPOINT_DIGEST_DOMAIN, payload.as_bytes())
    }

    fn write_content_payload_ron_into(&self, out: &mut String) {
        out.clear();
        out.push_str("(\n");
        let _ = writeln!(out, "    schema_version: {},", self.schema_version);
        let _ = writeln!(out, "    generation: {},", self.generation);
        let _ = writeln!(out, "    sim_tick: {},", self.sim_tick);
        write_anchors_ron_field(out, &self.active_anchors);
        out.push_str("    active_locale: ");
        write_ron_escaped_string(&self.active_locale, out);
        out.push_str(",\n");
        out.push_str("    locale_bundle_blake3_hex: ");
        write_ron_escaped_string(&self.locale_bundle_blake3_hex, out);
        out.push_str(",\n");
        let _ = writeln!(
            out,
            "    orphan_reanchor_policy: {},",
            self.orphan_reanchor_policy.as_ron_str()
        );
        write_orphan_audits_ron_field(out, &self.orphan_audit_entries);
        write_tags_ron_field(out, &self.tags);
        write_metadata_ron_field(out, &self.metadata);
        out.push(')');
    }

    #[must_use]
    pub fn summary(&self) -> NarrativeCheckpointSummary {
        NarrativeCheckpointSummary {
            generation: self.generation,
            sim_tick: self.sim_tick,
            active_locale: self.active_locale.clone(),
            locale_bundle_blake3_hex: self.locale_bundle_blake3_hex.clone(),
            anchor_count: self.active_anchors.len(),
            orphan_audit_count: self.orphan_audit_entries.len(),
            content_blake3_hex: self.content_blake3_hex.clone(),
        }
    }

    #[must_use]
    pub fn to_canonical_ron(&self) -> String {
        let mut out = String::with_capacity(
            512 + self.active_anchors.len() * 128 + self.orphan_audit_entries.len() * 192,
        );
        self.to_canonical_ron_into(&mut out);
        out
    }

    pub fn to_canonical_ron_into(&self, out: &mut String) {
        out.clear();
        out.push_str("(\n");
        let _ = writeln!(out, "    schema_version: {},", self.schema_version);
        let _ = writeln!(out, "    generation: {},", self.generation);
        let _ = writeln!(out, "    sim_tick: {},", self.sim_tick);
        write_anchors_ron_field(out, &self.active_anchors);
        out.push_str("    active_locale: ");
        write_ron_escaped_string(&self.active_locale, out);
        out.push_str(",\n");
        out.push_str("    locale_bundle_blake3_hex: ");
        write_ron_escaped_string(&self.locale_bundle_blake3_hex, out);
        out.push_str(",\n");
        let _ = writeln!(
            out,
            "    orphan_reanchor_policy: {},",
            self.orphan_reanchor_policy.as_ron_str()
        );
        write_orphan_audits_ron_field(out, &self.orphan_audit_entries);
        write_tags_ron_field(out, &self.tags);
        write_metadata_ron_field(out, &self.metadata);
        out.push_str("    content_blake3_hex: ");
        write_ron_escaped_string(&self.content_blake3_hex, out);
        out.push_str(",\n)\n");
    }

    #[must_use]
    pub fn to_deterministic_json(&self) -> String {
        let mut out = String::with_capacity(
            512 + self.active_anchors.len() * 144 + self.orphan_audit_entries.len() * 208,
        );
        self.to_deterministic_json_into(&mut out);
        out
    }

    pub fn to_deterministic_json_into(&self, out: &mut String) {
        self.to_json_value().write_pretty_into(out);
        out.push('\n');
    }

    fn to_json_value(&self) -> JsonValue {
        let anchors = JsonValue::object(
            self.active_anchors
                .iter()
                .map(|(k, v)| (k.as_str(), anchor_state_to_json(v))),
        );
        let audits = JsonValue::Array(
            self.orphan_audit_entries
                .iter()
                .map(orphan_audit_to_json)
                .collect(),
        );
        let tags = JsonValue::Array(self.tags.iter().map(JsonValue::string).collect());
        let metadata = JsonValue::object(
            self.metadata
                .iter()
                .map(|(k, v)| (k.as_str(), JsonValue::string(v))),
        );
        JsonValue::object([
            ("active_anchors", anchors),
            ("active_locale", JsonValue::string(&self.active_locale)),
            (
                "content_blake3_hex",
                JsonValue::string(&self.content_blake3_hex),
            ),
            ("generation", JsonValue::U64(self.generation)),
            (
                "locale_bundle_blake3_hex",
                JsonValue::string(&self.locale_bundle_blake3_hex),
            ),
            ("metadata", metadata),
            ("orphan_audit_entries", audits),
            (
                "orphan_reanchor_policy",
                JsonValue::string(self.orphan_reanchor_policy.as_str()),
            ),
            (
                "schema_version",
                JsonValue::U64(u64::from(self.schema_version)),
            ),
            ("sim_tick", JsonValue::U64(self.sim_tick)),
            ("tags", tags),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeCheckpointSummary {
    pub generation: u64,
    pub sim_tick: u64,
    pub active_locale: String,
    pub locale_bundle_blake3_hex: String,
    pub anchor_count: usize,
    pub orphan_audit_count: usize,
    pub content_blake3_hex: String,
}

impl NarrativeCheckpointSummary {
    fn validate(&self, expected_generation: u64) -> Result<(), String> {
        if self.generation == 0 || self.generation != expected_generation {
            return Err(format!(
                "checkpoint_index summary generation {} does not match key {expected_generation}",
                self.generation
            ));
        }
        let canonical = normalize_locale_tag_checked(&self.active_locale)?;
        if canonical != self.active_locale {
            return Err(format!(
                "non-canonical summary active_locale `{}` (expected `{canonical}`)",
                self.active_locale
            ));
        }
        validate_blake3_hex(
            "summary.locale_bundle_blake3_hex",
            &self.locale_bundle_blake3_hex,
        )?;
        validate_blake3_hex("summary.content_blake3_hex", &self.content_blake3_hex)?;
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeCheckpointIndex {
    pub schema_version: u32,
    pub latest_generation: u64,
    pub retained: BTreeMap<u64, NarrativeCheckpointSummary>,
    pub index_blake3_hex: String,
}

impl NarrativeCheckpointIndex {
    pub fn new(
        latest_generation: u64,
        retained: BTreeMap<u64, NarrativeCheckpointSummary>,
    ) -> Result<Self, String> {
        let mut index = Self {
            schema_version: NARRATIVE_CHECKPOINT_INDEX_SCHEMA_VERSION,
            latest_generation,
            retained,
            index_blake3_hex: String::new(),
        };
        index.validate_fields()?;
        index.index_blake3_hex = index.compute_index_blake3_hex();
        index.verify_integrity()?;
        Ok(index)
    }

    pub fn verify_integrity(&self) -> Result<(), String> {
        self.validate_fields()?;
        validate_blake3_hex("index_blake3_hex", &self.index_blake3_hex)?;
        let expected = self.compute_index_blake3_hex();
        if self.index_blake3_hex != expected {
            return Err(format!(
                "index_blake3_hex mismatch: expected `{expected}`, found `{}`",
                self.index_blake3_hex
            ));
        }
        Ok(())
    }

    fn validate_fields(&self) -> Result<(), String> {
        if self.schema_version != NARRATIVE_CHECKPOINT_INDEX_SCHEMA_VERSION {
            return Err(format!(
                "unsupported narrative_checkpoint_index schema_version {} (expected {})",
                self.schema_version, NARRATIVE_CHECKPOINT_INDEX_SCHEMA_VERSION
            ));
        }
        if self.latest_generation == 0 {
            return Err(String::from("index latest_generation must be >= 1"));
        }
        if !self.retained.contains_key(&self.latest_generation) {
            return Err(format!(
                "index latest_generation {} missing from retained map",
                self.latest_generation
            ));
        }
        for (&generation, summary) in &self.retained {
            if generation > self.latest_generation {
                return Err(format!(
                    "retained generation {generation} exceeds latest_generation {}",
                    self.latest_generation
                ));
            }
            summary.validate(generation)?;
        }
        Ok(())
    }

    #[must_use]
    pub fn compute_index_blake3_hex(&self) -> String {
        let mut payload = String::with_capacity(256 + self.retained.len() * 192);
        self.write_index_payload_ron_into(&mut payload);
        compute_domain_digest_hex(NARRATIVE_CHECKPOINT_INDEX_DIGEST_DOMAIN, payload.as_bytes())
    }

    fn write_index_payload_ron_into(&self, out: &mut String) {
        out.clear();
        out.push_str("(\n");
        let _ = writeln!(out, "    schema_version: {},", self.schema_version);
        let _ = writeln!(out, "    latest_generation: {},", self.latest_generation);
        write_retained_ron_field(out, &self.retained);
        out.push(')');
    }

    #[must_use]
    pub fn to_canonical_ron(&self) -> String {
        let mut out = String::with_capacity(256 + self.retained.len() * 192);
        self.to_canonical_ron_into(&mut out);
        out
    }

    pub fn to_canonical_ron_into(&self, out: &mut String) {
        out.clear();
        out.push_str("(\n");
        let _ = writeln!(out, "    schema_version: {},", self.schema_version);
        let _ = writeln!(out, "    latest_generation: {},", self.latest_generation);
        write_retained_ron_field(out, &self.retained);
        out.push_str("    index_blake3_hex: ");
        write_ron_escaped_string(&self.index_blake3_hex, out);
        out.push_str(",\n)\n");
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeCheckpointSaveResult {
    pub previous_generation: Option<u64>,
    pub saved_generation: u64,
    pub pruned_generations: Vec<u64>,
    pub retained_count: usize,
    pub content_blake3_hex: String,
    pub index_blake3_hex: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NarrativeCheckpointIntegrityStatus {
    Healthy,
    Empty,
    Corrupted,
}

impl NarrativeCheckpointIntegrityStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Empty => "empty",
            Self::Corrupted => "corrupted",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeCheckpointHistoryItem {
    pub generation: u64,
    pub file_name: String,
    pub indexed: bool,
    pub healthy: bool,
    pub sim_tick: u64,
    pub active_locale: String,
    pub anchor_count: usize,
    pub orphan_audit_count: usize,
    pub content_blake3_hex: String,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum NarrativeCheckpointDiffKind {
    Added,
    Removed,
    Modified,
}

impl NarrativeCheckpointDiffKind {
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
pub struct NarrativeCheckpointAnchorDiff {
    pub anchor_key: String,
    pub kind: NarrativeCheckpointDiffKind,
    pub before: Option<NarrativeCheckpointAnchorState>,
    pub after: Option<NarrativeCheckpointAnchorState>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeCheckpointDiff {
    pub from_generation: u64,
    pub to_generation: u64,
    pub from_sim_tick: u64,
    pub to_sim_tick: u64,
    pub sim_tick_delta: i64,
    pub from_active_locale: String,
    pub to_active_locale: String,
    pub locale_changed: bool,
    pub from_locale_bundle_blake3_hex: String,
    pub to_locale_bundle_blake3_hex: String,
    pub locale_bundle_changed: bool,
    pub from_orphan_policy: NarrativeOrphanAnchorPolicy,
    pub to_orphan_policy: NarrativeOrphanAnchorPolicy,
    pub orphan_policy_changed: bool,
    pub from_content_blake3_hex: String,
    pub to_content_blake3_hex: String,
    pub added_anchor_count: usize,
    pub removed_anchor_count: usize,
    pub modified_anchor_count: usize,
    pub unchanged_anchor_count: usize,
    pub anchor_diffs: Vec<NarrativeCheckpointAnchorDiff>,
    pub added_orphan_audit_count: usize,
    pub removed_orphan_audit_count: usize,
    pub added_tags: Vec<String>,
    pub removed_tags: Vec<String>,
    pub added_metadata_keys: Vec<String>,
    pub removed_metadata_keys: Vec<String>,
    pub modified_metadata_keys: Vec<String>,
    pub diff_blake3_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeCheckpointInspectOptions {
    pub store_dir: PathBuf,
    pub format: NarrativeCheckpointOutputFormat,
    pub out_path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeCheckpointDiffOptions {
    pub store_dir: PathBuf,
    pub from_generation: u64,
    pub to_generation: u64,
    pub format: NarrativeCheckpointOutputFormat,
    pub out_path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeCheckpointRecoverOptions {
    pub store_dir: PathBuf,
    pub dry_run: bool,
    pub format: NarrativeCheckpointOutputFormat,
    pub out_path: Option<PathBuf>,
}

impl Default for NarrativeCheckpointRecoverOptions {
    fn default() -> Self {
        Self {
            store_dir: PathBuf::new(),
            dry_run: false,
            format: NarrativeCheckpointOutputFormat::Text,
            out_path: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeCheckpointRollbackOptions {
    pub store_dir: PathBuf,
    pub target_generation: u64,
    pub max_checkpoints: usize,
    pub format: NarrativeCheckpointOutputFormat,
    pub out_path: Option<PathBuf>,
}

impl Default for NarrativeCheckpointRollbackOptions {
    fn default() -> Self {
        Self {
            store_dir: PathBuf::new(),
            target_generation: 0,
            max_checkpoints: NARRATIVE_CHECKPOINT_DEFAULT_MAX_CHECKPOINTS,
            format: NarrativeCheckpointOutputFormat::Text,
            out_path: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeCheckpointInspectReport {
    pub schema_version: u64,
    pub store_dir: String,
    pub integrity_status: NarrativeCheckpointIntegrityStatus,
    pub index_error: Option<String>,
    pub index_blake3_hex: Option<String>,
    pub latest_generation: Option<u64>,
    pub latest_summary: Option<NarrativeCheckpointSummary>,
    pub checkpoints: Vec<NarrativeCheckpointHistoryItem>,
    pub stale_temp_files: Vec<String>,
    pub stale_backup_files: Vec<String>,
    pub report_digest_blake3_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeCheckpointDiffReport {
    pub schema_version: u64,
    pub store_dir: String,
    pub diff: NarrativeCheckpointDiff,
    pub report_digest_blake3_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeCheckpointRecoverReport {
    pub schema_version: u64,
    pub store_dir: String,
    pub dry_run: bool,
    pub integrity_status: NarrativeCheckpointIntegrityStatus,
    pub is_clean: bool,
    pub removed_temp_files: Vec<String>,
    pub restored_checkpoints: Vec<u64>,
    pub index_restored: bool,
    pub cleaned_backups: Vec<String>,
    pub removed_corrupted_or_orphaned_files: Vec<String>,
    pub latest_generation: Option<u64>,
    pub retained_generations: Vec<u64>,
    pub report_digest_blake3_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeCheckpointRollbackReport {
    pub schema_version: u64,
    pub store_dir: String,
    pub previous_generation: u64,
    pub restored_from_generation: u64,
    pub new_generation: u64,
    pub pruned_generations: Vec<u64>,
    pub active_summary: NarrativeCheckpointSummary,
    pub index_blake3_hex: String,
    pub report_digest_blake3_hex: String,
}

#[must_use]
pub fn narrative_checkpoint_usage_text() -> String {
    [
        "unbound-engine-hub narrative-checkpoint - inspect, diff, recover, and roll back narrative & localization hot-reload transaction checkpoint stores",
        "",
        "USAGE:",
        "  unbound-engine-hub narrative-checkpoint inspect (<store_dir> | --store <store_dir>) [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub narrative-checkpoint diff (<store_dir> | --store <store_dir>) --from <gen> --to <gen> [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub narrative-checkpoint recover (<store_dir> | --store <store_dir>) [--dry-run] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub narrative-checkpoint rollback (<store_dir> | --store <store_dir>) --to <gen> [--max-checkpoints <usize>] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "",
        "EXIT CODES:",
        "  0   operation succeeded cleanly",
        "  81  checkpoint store corruption, tampering, or crash-artifact recovery triggered",
        "  82  requested checkpoint generation not found or store is empty",
        "  83  I/O, parse, or argument error",
    ]
    .join("\n")
}

#[must_use]
pub fn checkpoint_file_name_for_gen(generation: u64) -> String {
    format!("gen_{generation:020}{NARRATIVE_CHECKPOINT_FILE_EXTENSION}")
}

#[must_use]
pub fn parse_checkpoint_file_generation(file_name: &str) -> Option<u64> {
    let stem = file_name
        .strip_prefix("gen_")?
        .strip_suffix(NARRATIVE_CHECKPOINT_FILE_EXTENSION)?;
    if stem.len() != 20 || !stem.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    stem.parse::<u64>().ok().filter(|&gen_num| gen_num > 0)
}

fn parse_checkpoint_backup_generation(file_name: &str) -> Option<u64> {
    let primary = file_name.strip_suffix(NARRATIVE_CHECKPOINT_BACKUP_SUFFIX)?;
    parse_checkpoint_file_generation(primary)
}

pub fn save_narrative_checkpoint_record(
    store_dir: &Path,
    record: &NarrativeCheckpointRecord,
    max_checkpoints: usize,
) -> Result<NarrativeCheckpointSaveResult, String> {
    record.verify_integrity()?;
    if max_checkpoints == 0 || max_checkpoints > NARRATIVE_CHECKPOINT_MAX_LIMIT {
        return Err(format!(
            "max_checkpoints {max_checkpoints} must be between 1 and {NARRATIVE_CHECKPOINT_MAX_LIMIT}"
        ));
    }

    let checkpoints_dir = store_dir.join(NARRATIVE_CHECKPOINT_DIR_NAME);
    fs::create_dir_all(&checkpoints_dir).map_err(|err| {
        format!(
            "failed to create checkpoints dir `{}`: {err}",
            checkpoints_dir.display()
        )
    })?;

    let index_path = store_dir.join(NARRATIVE_CHECKPOINT_INDEX_FILE_NAME);
    let existing_index = if index_path.exists() {
        Some(load_and_verify_index_file(&index_path)?)
    } else {
        None
    };

    let previous_generation = existing_index.as_ref().map(|idx| idx.latest_generation);
    if let Some(current) = previous_generation
        && record.generation <= current
    {
        return Err(format!(
            "non-monotonic checkpoint generation: current={current}, proposed={}",
            record.generation
        ));
    }

    let encoded_record = record.to_canonical_ron();
    if encoded_record.len() > NARRATIVE_CHECKPOINT_MAX_PAYLOAD_BYTES {
        return Err(format!(
            "serialized checkpoint size {} exceeds limit {}",
            encoded_record.len(),
            NARRATIVE_CHECKPOINT_MAX_PAYLOAD_BYTES
        ));
    }

    let checkpoint_path = checkpoints_dir.join(checkpoint_file_name_for_gen(record.generation));
    atomic_write_and_verify(&checkpoint_path, encoded_record.as_bytes())?;

    let mut retained = existing_index.map(|idx| idx.retained).unwrap_or_default();
    retained.insert(record.generation, record.summary());

    let mut pruned_generations = Vec::new();
    while retained.len() > max_checkpoints {
        let Some(&oldest_gen) = retained.keys().next() else {
            break;
        };
        retained.remove(&oldest_gen);
        pruned_generations.push(oldest_gen);
    }

    let new_index = NarrativeCheckpointIndex::new(record.generation, retained)?;
    let encoded_index = new_index.to_canonical_ron();
    atomic_write_with_backup_and_verify(&index_path, encoded_index.as_bytes())?;

    for &old_gen in &pruned_generations {
        let old_path = checkpoints_dir.join(checkpoint_file_name_for_gen(old_gen));
        if old_path.exists() {
            fs::remove_file(&old_path).map_err(|err| {
                format!(
                    "failed to prune old checkpoint `{}`: {err}",
                    old_path.display()
                )
            })?;
        }
    }

    Ok(NarrativeCheckpointSaveResult {
        previous_generation,
        saved_generation: record.generation,
        pruned_generations,
        retained_count: new_index.retained.len(),
        content_blake3_hex: record.content_blake3_hex.clone(),
        index_blake3_hex: new_index.index_blake3_hex,
    })
}

pub fn run_narrative_checkpoint_subcommand(args: &[String]) -> Result<String, HubError> {
    let Some(first) = args.first().map(String::as_str) else {
        return Err(checkpoint_failed_error(
            "NARRATIVE_CHECKPOINT_MISSING_SUBCOMMAND",
            NarrativeCheckpointOutputFormat::Text,
            &format!(
                "missing subcommand for `narrative-checkpoint` (expected `inspect`, `diff`, `recover`, or `rollback`)\n\n{}",
                narrative_checkpoint_usage_text()
            ),
        ));
    };

    match first {
        "help" | "--help" | "-h" => Ok(narrative_checkpoint_usage_text()),
        "inspect" => run_inspect_cli(&args[1..]),
        "diff" => run_diff_cli(&args[1..]),
        "recover" => run_recover_cli(&args[1..]),
        "rollback" => run_rollback_cli(&args[1..]),
        other => Err(checkpoint_failed_error(
            "NARRATIVE_CHECKPOINT_UNKNOWN_SUBCOMMAND",
            detect_requested_format(&args[1..]),
            &format!(
                "unknown `narrative-checkpoint` subcommand `{other}` (expected `inspect`, `diff`, `recover`, or `rollback`)"
            ),
        )),
    }
}

pub fn inspect_narrative_checkpoint_cli(
    options: &NarrativeCheckpointInspectOptions,
) -> Result<NarrativeCheckpointInspectReport, HubError> {
    let store_dir = resolve_existing_store_dir(&options.store_dir, options.format)?;
    let display_dir = normalize_display_path(&store_dir);

    let index_path = store_dir.join(NARRATIVE_CHECKPOINT_INDEX_FILE_NAME);
    let checkpoints_dir = store_dir.join(NARRATIVE_CHECKPOINT_DIR_NAME);

    let mut stale_temp_files = Vec::new();
    let mut stale_backup_files = Vec::new();
    collect_temp_and_backup_rel_paths(
        &store_dir,
        "",
        &mut stale_temp_files,
        &mut stale_backup_files,
        options.format,
    )?;
    if checkpoints_dir.is_dir() {
        collect_temp_and_backup_rel_paths(
            &checkpoints_dir,
            NARRATIVE_CHECKPOINT_DIR_NAME,
            &mut stale_temp_files,
            &mut stale_backup_files,
            options.format,
        )?;
    }
    stale_temp_files.sort();
    stale_backup_files.sort();

    let mut has_corruption = !stale_temp_files.is_empty() || !stale_backup_files.is_empty();
    let mut index_error = None;
    let mut loaded_index: Option<NarrativeCheckpointIndex> = None;

    if index_path.exists() {
        match load_and_verify_index_file(&index_path) {
            Ok(index) => loaded_index = Some(index),
            Err(err) => {
                has_corruption = true;
                index_error = Some(err);
            }
        }
    }

    let mut file_map: BTreeMap<u64, String> = BTreeMap::new();
    let mut unrecognized_files: Vec<String> = Vec::new();
    if checkpoints_dir.is_dir() {
        let names = collect_sorted_file_names(&checkpoints_dir, options.format)?;
        for name in names {
            if !name.ends_with(NARRATIVE_CHECKPOINT_FILE_EXTENSION) {
                continue;
            }
            if let Some(gen_num) = parse_checkpoint_file_generation(&name) {
                file_map.insert(gen_num, name);
            } else {
                unrecognized_files.push(name);
            }
        }
    }

    let mut all_gens: BTreeSet<u64> = file_map.keys().copied().collect();
    if let Some(ref idx) = loaded_index {
        all_gens.extend(idx.retained.keys().copied());
    }

    let mut items = Vec::new();
    for gen_num in all_gens {
        let indexed_summary = loaded_index
            .as_ref()
            .and_then(|idx| idx.retained.get(&gen_num));
        let indexed = indexed_summary.is_some();
        let file_name = file_map
            .get(&gen_num)
            .cloned()
            .unwrap_or_else(|| checkpoint_file_name_for_gen(gen_num));
        let file_path = checkpoints_dir.join(&file_name);

        if !file_path.exists() {
            has_corruption = true;
            items.push(NarrativeCheckpointHistoryItem {
                generation: gen_num,
                file_name,
                indexed,
                healthy: false,
                sim_tick: indexed_summary.map_or(0, |s| s.sim_tick),
                active_locale: indexed_summary
                    .map_or_else(String::new, |s| s.active_locale.clone()),
                anchor_count: indexed_summary.map_or(0, |s| s.anchor_count),
                orphan_audit_count: indexed_summary.map_or(0, |s| s.orphan_audit_count),
                content_blake3_hex: indexed_summary
                    .map_or_else(String::new, |s| s.content_blake3_hex.clone()),
                error: Some(format!(
                    "indexed checkpoint file `{}` is missing on disk",
                    checkpoint_file_name_for_gen(gen_num)
                )),
            });
            continue;
        }

        match load_and_verify_checkpoint_file(&file_path) {
            Ok(record) => {
                let mut err_msg = None;
                if record.generation != gen_num {
                    err_msg = Some(format!(
                        "filename generation {gen_num} does not match record generation {}",
                        record.generation
                    ));
                } else if let Some(summary) = indexed_summary {
                    if record.content_blake3_hex != summary.content_blake3_hex {
                        err_msg = Some(format!(
                            "checkpoint digest `{}` does not match index summary `{}`",
                            record.content_blake3_hex, summary.content_blake3_hex
                        ));
                    }
                } else {
                    err_msg = Some(String::from(
                        "orphaned checkpoint file is not registered in checkpoint_index.ron",
                    ));
                }

                let healthy = err_msg.is_none();
                if !healthy {
                    has_corruption = true;
                }
                items.push(NarrativeCheckpointHistoryItem {
                    generation: gen_num,
                    file_name,
                    indexed,
                    healthy,
                    sim_tick: record.sim_tick,
                    active_locale: record.active_locale,
                    anchor_count: record.active_anchors.len(),
                    orphan_audit_count: record.orphan_audit_entries.len(),
                    content_blake3_hex: record.content_blake3_hex,
                    error: err_msg,
                });
            }
            Err(err) => {
                has_corruption = true;
                items.push(NarrativeCheckpointHistoryItem {
                    generation: gen_num,
                    file_name,
                    indexed,
                    healthy: false,
                    sim_tick: 0,
                    active_locale: String::new(),
                    anchor_count: 0,
                    orphan_audit_count: 0,
                    content_blake3_hex: String::new(),
                    error: Some(err),
                });
            }
        }
    }

    for bad_name in unrecognized_files {
        has_corruption = true;
        items.push(NarrativeCheckpointHistoryItem {
            generation: 0,
            file_name: bad_name,
            indexed: false,
            healthy: false,
            sim_tick: 0,
            active_locale: String::new(),
            anchor_count: 0,
            orphan_audit_count: 0,
            content_blake3_hex: String::new(),
            error: Some(String::from("malformed checkpoint filename")),
        });
    }

    items.sort_by(|a, b| {
        a.generation
            .cmp(&b.generation)
            .then_with(|| a.file_name.cmp(&b.file_name))
    });

    let latest_generation = loaded_index.as_ref().map(|idx| idx.latest_generation);
    let latest_summary = loaded_index
        .as_ref()
        .and_then(|idx| idx.retained.get(&idx.latest_generation).cloned());
    let index_blake3_hex = loaded_index
        .as_ref()
        .map(|idx| idx.index_blake3_hex.clone());

    let integrity_status = if has_corruption {
        NarrativeCheckpointIntegrityStatus::Corrupted
    } else if loaded_index.is_none() && items.is_empty() {
        NarrativeCheckpointIntegrityStatus::Empty
    } else {
        NarrativeCheckpointIntegrityStatus::Healthy
    };

    let mut report = NarrativeCheckpointInspectReport {
        schema_version: NARRATIVE_CHECKPOINT_CLI_JSON_SCHEMA_VERSION,
        store_dir: display_dir,
        integrity_status,
        index_error,
        index_blake3_hex,
        latest_generation,
        latest_summary,
        checkpoints: items,
        stale_temp_files,
        stale_backup_files,
        report_digest_blake3_hex: String::new(),
    };
    report.report_digest_blake3_hex = compute_inspect_report_digest(&report);
    Ok(report)
}

pub fn diff_narrative_checkpoint_cli(
    options: &NarrativeCheckpointDiffOptions,
) -> Result<NarrativeCheckpointDiffReport, HubError> {
    if options.from_generation == 0 || options.to_generation == 0 {
        return Err(checkpoint_failed_error(
            "NARRATIVE_CHECKPOINT_INVALID_GENERATION",
            options.format,
            "generation numbers `--from` and `--to` must be >= 1",
        ));
    }
    let store_dir = resolve_existing_store_dir(&options.store_dir, options.format)?;
    let display_dir = normalize_display_path(&store_dir);

    let from_record = load_checkpoint_by_gen(&store_dir, options.from_generation, options.format)?;
    let to_record = load_checkpoint_by_gen(&store_dir, options.to_generation, options.format)?;
    let diff = compute_narrative_checkpoint_diff(&from_record, &to_record);

    let mut report = NarrativeCheckpointDiffReport {
        schema_version: NARRATIVE_CHECKPOINT_CLI_JSON_SCHEMA_VERSION,
        store_dir: display_dir,
        diff,
        report_digest_blake3_hex: String::new(),
    };
    report.report_digest_blake3_hex = compute_diff_report_digest(&report);
    Ok(report)
}

pub fn recover_narrative_checkpoint_cli(
    options: &NarrativeCheckpointRecoverOptions,
) -> Result<NarrativeCheckpointRecoverReport, HubError> {
    let store_dir = resolve_existing_store_dir(&options.store_dir, options.format)?;
    let display_dir = normalize_display_path(&store_dir);
    let checkpoints_dir = store_dir.join(NARRATIVE_CHECKPOINT_DIR_NAME);

    let mut removed_temp_files = Vec::new();
    let mut restored_checkpoints = Vec::new();
    let mut index_restored = false;
    let mut cleaned_backups = Vec::new();
    let mut removed_corrupted_or_orphaned_files = Vec::new();

    cleanup_temp_files_in_dir(
        &store_dir,
        "",
        options.dry_run,
        &mut removed_temp_files,
        options.format,
    )?;
    if checkpoints_dir.is_dir() {
        cleanup_temp_files_in_dir(
            &checkpoints_dir,
            NARRATIVE_CHECKPOINT_DIR_NAME,
            options.dry_run,
            &mut removed_temp_files,
            options.format,
        )?;
    }
    removed_temp_files.sort();

    if checkpoints_dir.is_dir() {
        let names = collect_sorted_file_names(&checkpoints_dir, options.format)?;
        let mut candidate_gens = BTreeSet::new();
        for name in &names {
            if let Some(gen_num) = parse_checkpoint_backup_generation(name) {
                candidate_gens.insert(gen_num);
            } else if let Some(gen_num) = parse_checkpoint_file_generation(name) {
                candidate_gens.insert(gen_num);
            }
        }

        for gen_num in candidate_gens {
            let primary_name = checkpoint_file_name_for_gen(gen_num);
            let primary_path = checkpoints_dir.join(&primary_name);
            let bak_name = format!("{primary_name}{NARRATIVE_CHECKPOINT_BACKUP_SUFFIX}");
            let bak_path = checkpoints_dir.join(&bak_name);
            let primary_rel = format!("{NARRATIVE_CHECKPOINT_DIR_NAME}/{primary_name}");
            let bak_rel = format!("{NARRATIVE_CHECKPOINT_DIR_NAME}/{bak_name}");

            let primary_exists = primary_path.exists();
            let bak_exists = bak_path.exists();
            let primary_valid = primary_exists
                && load_and_verify_checkpoint_file(&primary_path)
                    .is_ok_and(|rec| rec.generation == gen_num);

            if primary_valid {
                if bak_exists {
                    if !options.dry_run {
                        fs::remove_file(&bak_path).map_err(|err| {
                            checkpoint_failed_error(
                                "NARRATIVE_CHECKPOINT_RECOVER_IO",
                                options.format,
                                &format!("failed to remove stale backup `{bak_rel}`: {err}"),
                            )
                        })?;
                    }
                    cleaned_backups.push(bak_rel);
                }
            } else if bak_exists {
                let bak_record = load_and_verify_checkpoint_file(&bak_path).map_err(|err| {
                    checkpoint_corrupted_error(
                        "NARRATIVE_CHECKPOINT_RECOVERY_FAILED",
                        options.format,
                        &format!("checkpoint backup `{bak_rel}` is also corrupted: {err}"),
                    )
                })?;
                if bak_record.generation != gen_num {
                    return Err(checkpoint_corrupted_error(
                        "NARRATIVE_CHECKPOINT_RECOVERY_FAILED",
                        options.format,
                        &format!(
                            "backup `{bak_rel}` generation {} does not match expected {gen_num}",
                            bak_record.generation
                        ),
                    ));
                }
                if !options.dry_run {
                    let bak_bytes = fs::read(&bak_path).map_err(|err| {
                        checkpoint_failed_error(
                            "NARRATIVE_CHECKPOINT_RECOVER_IO",
                            options.format,
                            &format!("failed to read backup `{bak_rel}`: {err}"),
                        )
                    })?;
                    atomic_write_and_verify(&primary_path, &bak_bytes).map_err(|err| {
                        checkpoint_failed_error(
                            "NARRATIVE_CHECKPOINT_RECOVER_WRITE_FAILED",
                            options.format,
                            &err,
                        )
                    })?;
                    fs::remove_file(&bak_path).map_err(|err| {
                        checkpoint_failed_error(
                            "NARRATIVE_CHECKPOINT_RECOVER_IO",
                            options.format,
                            &format!("failed to remove restored backup `{bak_rel}`: {err}"),
                        )
                    })?;
                }
                restored_checkpoints.push(gen_num);
            } else if primary_exists {
                if !options.dry_run {
                    fs::remove_file(&primary_path).map_err(|err| {
                        checkpoint_failed_error(
                            "NARRATIVE_CHECKPOINT_RECOVER_IO",
                            options.format,
                            &format!(
                                "failed to remove corrupted checkpoint `{primary_rel}`: {err}"
                            ),
                        )
                    })?;
                }
                removed_corrupted_or_orphaned_files.push(primary_rel);
            }
        }
    }

    let index_path = store_dir.join(NARRATIVE_CHECKPOINT_INDEX_FILE_NAME);
    let index_bak_name =
        format!("{NARRATIVE_CHECKPOINT_INDEX_FILE_NAME}{NARRATIVE_CHECKPOINT_BACKUP_SUFFIX}");
    let index_bak_path = store_dir.join(&index_bak_name);

    let index_exists = index_path.exists();
    let index_bak_exists = index_bak_path.exists();
    let valid_primary_index = if index_exists {
        load_and_verify_index_file(&index_path).ok()
    } else {
        None
    };

    let effective_index: Option<NarrativeCheckpointIndex> = if let Some(idx) = valid_primary_index {
        if index_bak_exists {
            if !options.dry_run {
                fs::remove_file(&index_bak_path).map_err(|err| {
                    checkpoint_failed_error(
                        "NARRATIVE_CHECKPOINT_RECOVER_IO",
                        options.format,
                        &format!("failed to remove stale index backup `{index_bak_name}`: {err}"),
                    )
                })?;
            }
            cleaned_backups.push(index_bak_name);
        }
        Some(idx)
    } else if index_bak_exists {
        let bak_idx = load_and_verify_index_file(&index_bak_path).map_err(|err| {
            checkpoint_corrupted_error(
                "NARRATIVE_CHECKPOINT_RECOVERY_FAILED",
                options.format,
                &format!("checkpoint index backup `{index_bak_name}` is also corrupted: {err}"),
            )
        })?;
        if !options.dry_run {
            let bak_bytes = fs::read(&index_bak_path).map_err(|err| {
                checkpoint_failed_error(
                    "NARRATIVE_CHECKPOINT_RECOVER_IO",
                    options.format,
                    &format!("failed to read index backup `{index_bak_name}`: {err}"),
                )
            })?;
            atomic_write_and_verify(&index_path, &bak_bytes).map_err(|err| {
                checkpoint_failed_error(
                    "NARRATIVE_CHECKPOINT_RECOVER_WRITE_FAILED",
                    options.format,
                    &err,
                )
            })?;
            fs::remove_file(&index_bak_path).map_err(|err| {
                checkpoint_failed_error(
                    "NARRATIVE_CHECKPOINT_RECOVER_IO",
                    options.format,
                    &format!("failed to remove restored index backup `{index_bak_name}`: {err}"),
                )
            })?;
        }
        index_restored = true;
        Some(bak_idx)
    } else if index_exists {
        if !options.dry_run {
            fs::remove_file(&index_path).map_err(|err| {
                checkpoint_failed_error(
                    "NARRATIVE_CHECKPOINT_RECOVER_IO",
                    options.format,
                    &format!(
                        "failed to remove corrupted index `{NARRATIVE_CHECKPOINT_INDEX_FILE_NAME}`: {err}"
                    ),
                )
            })?;
        }
        removed_corrupted_or_orphaned_files
            .push(String::from(NARRATIVE_CHECKPOINT_INDEX_FILE_NAME));
        None
    } else {
        None
    };

    if checkpoints_dir.is_dir() {
        let committed_gens: BTreeSet<u64> = effective_index
            .as_ref()
            .map(|idx| idx.retained.keys().copied().collect())
            .unwrap_or_default();
        let names = collect_sorted_file_names(&checkpoints_dir, options.format)?;
        for name in names {
            if let Some(gen_num) = parse_checkpoint_file_generation(&name)
                && !committed_gens.contains(&gen_num)
            {
                let rel = format!("{NARRATIVE_CHECKPOINT_DIR_NAME}/{name}");
                if removed_corrupted_or_orphaned_files.contains(&rel) {
                    continue;
                }
                if !options.dry_run {
                    let path = checkpoints_dir.join(&name);
                    if path.exists() {
                        fs::remove_file(&path).map_err(|err| {
                            checkpoint_failed_error(
                                "NARRATIVE_CHECKPOINT_RECOVER_IO",
                                options.format,
                                &format!("failed to remove orphaned checkpoint `{rel}`: {err}"),
                            )
                        })?;
                    }
                }
                removed_corrupted_or_orphaned_files.push(rel);
            }
        }
    }

    restored_checkpoints.sort();
    cleaned_backups.sort();
    removed_corrupted_or_orphaned_files.sort();

    let is_clean = removed_temp_files.is_empty()
        && restored_checkpoints.is_empty()
        && !index_restored
        && cleaned_backups.is_empty()
        && removed_corrupted_or_orphaned_files.is_empty();

    let latest_generation = effective_index.as_ref().map(|idx| idx.latest_generation);
    let retained_generations: Vec<u64> = effective_index
        .as_ref()
        .map(|idx| idx.retained.keys().copied().collect())
        .unwrap_or_default();

    let integrity_status = if !is_clean {
        NarrativeCheckpointIntegrityStatus::Corrupted
    } else if effective_index.is_none() {
        NarrativeCheckpointIntegrityStatus::Empty
    } else {
        NarrativeCheckpointIntegrityStatus::Healthy
    };

    let mut report = NarrativeCheckpointRecoverReport {
        schema_version: NARRATIVE_CHECKPOINT_CLI_JSON_SCHEMA_VERSION,
        store_dir: display_dir,
        dry_run: options.dry_run,
        integrity_status,
        is_clean,
        removed_temp_files,
        restored_checkpoints,
        index_restored,
        cleaned_backups,
        removed_corrupted_or_orphaned_files,
        latest_generation,
        retained_generations,
        report_digest_blake3_hex: String::new(),
    };
    report.report_digest_blake3_hex = compute_recover_report_digest(&report);
    Ok(report)
}

pub fn rollback_narrative_checkpoint_cli(
    options: &NarrativeCheckpointRollbackOptions,
) -> Result<NarrativeCheckpointRollbackReport, HubError> {
    if options.target_generation == 0 {
        return Err(checkpoint_failed_error(
            "NARRATIVE_CHECKPOINT_INVALID_GENERATION",
            options.format,
            "target generation `--to` must be >= 1",
        ));
    }
    if options.max_checkpoints == 0 || options.max_checkpoints > NARRATIVE_CHECKPOINT_MAX_LIMIT {
        return Err(checkpoint_failed_error(
            "NARRATIVE_CHECKPOINT_INVALID_MAX_CHECKPOINTS",
            options.format,
            &format!("`--max-checkpoints` must be between 1 and {NARRATIVE_CHECKPOINT_MAX_LIMIT}"),
        ));
    }

    let store_dir = resolve_existing_store_dir(&options.store_dir, options.format)?;
    let display_dir = normalize_display_path(&store_dir);

    let index_path = store_dir.join(NARRATIVE_CHECKPOINT_INDEX_FILE_NAME);
    if !index_path.exists() {
        return Err(checkpoint_not_found_error(
            "NARRATIVE_CHECKPOINT_STORE_EMPTY",
            options.format,
            &format!(
                "checkpoint store `{display_dir}` has no committed index; generation {} not found",
                options.target_generation
            ),
        ));
    }
    let existing_index = load_and_verify_index_file(&index_path).map_err(|err| {
        checkpoint_corrupted_error("NARRATIVE_CHECKPOINT_INDEX_CORRUPTED", options.format, &err)
    })?;

    let target = load_checkpoint_by_gen(&store_dir, options.target_generation, options.format)?;
    let next_generation = existing_index
        .latest_generation
        .checked_add(1)
        .ok_or_else(|| {
            checkpoint_failed_error(
                "NARRATIVE_CHECKPOINT_GENERATION_OVERFLOW",
                options.format,
                "checkpoint generation overflow",
            )
        })?;

    let restored_record = NarrativeCheckpointRecord::new(
        next_generation,
        target.sim_tick,
        target.active_anchors,
        &target.active_locale,
        target.locale_bundle_blake3_hex,
        target.orphan_reanchor_policy,
        target.orphan_audit_entries,
        target.tags,
        target.metadata,
    )
    .map_err(|err| {
        checkpoint_failed_error("NARRATIVE_CHECKPOINT_BUILD_FAILED", options.format, &err)
    })?;

    let save_res =
        save_narrative_checkpoint_record(&store_dir, &restored_record, options.max_checkpoints)
            .map_err(|err| {
                checkpoint_failed_error(
                    "NARRATIVE_CHECKPOINT_ROLLBACK_WRITE_FAILED",
                    options.format,
                    &err,
                )
            })?;

    let mut report = NarrativeCheckpointRollbackReport {
        schema_version: NARRATIVE_CHECKPOINT_CLI_JSON_SCHEMA_VERSION,
        store_dir: display_dir,
        previous_generation: existing_index.latest_generation,
        restored_from_generation: options.target_generation,
        new_generation: save_res.saved_generation,
        pruned_generations: save_res.pruned_generations,
        active_summary: restored_record.summary(),
        index_blake3_hex: save_res.index_blake3_hex,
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
        return Ok(narrative_checkpoint_usage_text());
    }
    let hint_format = detect_requested_format(args);
    let mut store_dir: Option<PathBuf> = None;
    let mut format = NarrativeCheckpointOutputFormat::Text;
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
            format = NarrativeCheckpointOutputFormat::parse(val).map_err(|err| {
                checkpoint_failed_error("NARRATIVE_CHECKPOINT_INVALID_FORMAT", hint_format, &err)
            })?;
        } else if let Some(val) = arg.strip_prefix("--format=") {
            format = NarrativeCheckpointOutputFormat::parse(val).map_err(|err| {
                checkpoint_failed_error("NARRATIVE_CHECKPOINT_INVALID_FORMAT", hint_format, &err)
            })?;
            idx += 1;
        } else if arg == "--json" {
            format = NarrativeCheckpointOutputFormat::Json;
            idx += 1;
        } else if arg == "--ron" {
            format = NarrativeCheckpointOutputFormat::Ron;
            idx += 1;
        } else if arg == "--out" {
            let val = next_flag_value(args, &mut idx, "--out", hint_format)?;
            out_path = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--out=") {
            out_path = Some(PathBuf::from(val));
            idx += 1;
        } else if arg.starts_with('-') {
            return Err(checkpoint_failed_error(
                "NARRATIVE_CHECKPOINT_UNKNOWN_FLAG",
                hint_format,
                &format!("unknown flag `{arg}` for `narrative-checkpoint inspect`"),
            ));
        } else if store_dir.is_none() {
            store_dir = Some(PathBuf::from(arg));
            idx += 1;
        } else {
            return Err(checkpoint_failed_error(
                "NARRATIVE_CHECKPOINT_UNEXPECTED_ARG",
                hint_format,
                &format!(
                    "unexpected positional argument `{arg}` for `narrative-checkpoint inspect`"
                ),
            ));
        }
    }

    let Some(store_dir) = store_dir else {
        return Err(checkpoint_failed_error(
            "NARRATIVE_CHECKPOINT_MISSING_STORE",
            format,
            "missing `<store_dir>` (or `--store <store_dir>`) for `narrative-checkpoint inspect`",
        ));
    };

    let options = NarrativeCheckpointInspectOptions {
        store_dir,
        format,
        out_path: out_path.clone(),
    };
    let report = inspect_narrative_checkpoint_cli(&options)?;
    let rendered = report.render(format);
    if let Some(ref out_file) = out_path {
        atomic_write_and_verify(out_file, rendered.as_bytes()).map_err(|err| {
            checkpoint_failed_error("NARRATIVE_CHECKPOINT_OUT_WRITE_FAILED", format, &err)
        })?;
    }

    if report.integrity_status == NarrativeCheckpointIntegrityStatus::Corrupted {
        return Err(HubError::NarrativeCheckpointCorrupted {
            code: "NARRATIVE_CHECKPOINT_CORRUPTED",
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
        return Ok(narrative_checkpoint_usage_text());
    }
    let hint_format = detect_requested_format(args);
    let mut store_dir: Option<PathBuf> = None;
    let mut from_gen: Option<u64> = None;
    let mut to_gen: Option<u64> = None;
    let mut format = NarrativeCheckpointOutputFormat::Text;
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
            from_gen = Some(parse_u64_flag("--from", val, hint_format)?);
        } else if let Some(val) = arg.strip_prefix("--from=") {
            from_gen = Some(parse_u64_flag("--from", val, hint_format)?);
            idx += 1;
        } else if arg == "--to" {
            let val = next_flag_value(args, &mut idx, "--to", hint_format)?;
            to_gen = Some(parse_u64_flag("--to", val, hint_format)?);
        } else if let Some(val) = arg.strip_prefix("--to=") {
            to_gen = Some(parse_u64_flag("--to", val, hint_format)?);
            idx += 1;
        } else if arg == "--format" {
            let val = next_flag_value(args, &mut idx, "--format", hint_format)?;
            format = NarrativeCheckpointOutputFormat::parse(val).map_err(|err| {
                checkpoint_failed_error("NARRATIVE_CHECKPOINT_INVALID_FORMAT", hint_format, &err)
            })?;
        } else if let Some(val) = arg.strip_prefix("--format=") {
            format = NarrativeCheckpointOutputFormat::parse(val).map_err(|err| {
                checkpoint_failed_error("NARRATIVE_CHECKPOINT_INVALID_FORMAT", hint_format, &err)
            })?;
            idx += 1;
        } else if arg == "--json" {
            format = NarrativeCheckpointOutputFormat::Json;
            idx += 1;
        } else if arg == "--ron" {
            format = NarrativeCheckpointOutputFormat::Ron;
            idx += 1;
        } else if arg == "--out" {
            let val = next_flag_value(args, &mut idx, "--out", hint_format)?;
            out_path = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--out=") {
            out_path = Some(PathBuf::from(val));
            idx += 1;
        } else if arg.starts_with('-') {
            return Err(checkpoint_failed_error(
                "NARRATIVE_CHECKPOINT_UNKNOWN_FLAG",
                hint_format,
                &format!("unknown flag `{arg}` for `narrative-checkpoint diff`"),
            ));
        } else if store_dir.is_none() {
            store_dir = Some(PathBuf::from(arg));
            idx += 1;
        } else {
            return Err(checkpoint_failed_error(
                "NARRATIVE_CHECKPOINT_UNEXPECTED_ARG",
                hint_format,
                &format!("unexpected positional argument `{arg}` for `narrative-checkpoint diff`"),
            ));
        }
    }

    let Some(store_dir) = store_dir else {
        return Err(checkpoint_failed_error(
            "NARRATIVE_CHECKPOINT_MISSING_STORE",
            format,
            "missing `<store_dir>` (or `--store <store_dir>`) for `narrative-checkpoint diff`",
        ));
    };
    let Some(from_generation) = from_gen else {
        return Err(checkpoint_failed_error(
            "NARRATIVE_CHECKPOINT_MISSING_FROM",
            format,
            "missing required `--from <gen>` for `narrative-checkpoint diff`",
        ));
    };
    let Some(to_generation) = to_gen else {
        return Err(checkpoint_failed_error(
            "NARRATIVE_CHECKPOINT_MISSING_TO",
            format,
            "missing required `--to <gen>` for `narrative-checkpoint diff`",
        ));
    };

    let options = NarrativeCheckpointDiffOptions {
        store_dir,
        from_generation,
        to_generation,
        format,
        out_path: out_path.clone(),
    };
    let report = diff_narrative_checkpoint_cli(&options)?;
    let rendered = report.render(format);
    if let Some(ref out_file) = out_path {
        atomic_write_and_verify(out_file, rendered.as_bytes()).map_err(|err| {
            checkpoint_failed_error("NARRATIVE_CHECKPOINT_OUT_WRITE_FAILED", format, &err)
        })?;
    }
    Ok(rendered)
}

fn run_recover_cli(args: &[String]) -> Result<String, HubError> {
    if args
        .first()
        .is_some_and(|a| matches!(a.as_str(), "--help" | "-h" | "help"))
    {
        return Ok(narrative_checkpoint_usage_text());
    }
    let hint_format = detect_requested_format(args);
    let mut store_dir: Option<PathBuf> = None;
    let mut dry_run = false;
    let mut format = NarrativeCheckpointOutputFormat::Text;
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
        } else if arg == "--format" {
            let val = next_flag_value(args, &mut idx, "--format", hint_format)?;
            format = NarrativeCheckpointOutputFormat::parse(val).map_err(|err| {
                checkpoint_failed_error("NARRATIVE_CHECKPOINT_INVALID_FORMAT", hint_format, &err)
            })?;
        } else if let Some(val) = arg.strip_prefix("--format=") {
            format = NarrativeCheckpointOutputFormat::parse(val).map_err(|err| {
                checkpoint_failed_error("NARRATIVE_CHECKPOINT_INVALID_FORMAT", hint_format, &err)
            })?;
            idx += 1;
        } else if arg == "--json" {
            format = NarrativeCheckpointOutputFormat::Json;
            idx += 1;
        } else if arg == "--ron" {
            format = NarrativeCheckpointOutputFormat::Ron;
            idx += 1;
        } else if arg == "--out" {
            let val = next_flag_value(args, &mut idx, "--out", hint_format)?;
            out_path = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--out=") {
            out_path = Some(PathBuf::from(val));
            idx += 1;
        } else if arg.starts_with('-') {
            return Err(checkpoint_failed_error(
                "NARRATIVE_CHECKPOINT_UNKNOWN_FLAG",
                hint_format,
                &format!("unknown flag `{arg}` for `narrative-checkpoint recover`"),
            ));
        } else if store_dir.is_none() {
            store_dir = Some(PathBuf::from(arg));
            idx += 1;
        } else {
            return Err(checkpoint_failed_error(
                "NARRATIVE_CHECKPOINT_UNEXPECTED_ARG",
                hint_format,
                &format!(
                    "unexpected positional argument `{arg}` for `narrative-checkpoint recover`"
                ),
            ));
        }
    }

    let Some(store_dir) = store_dir else {
        return Err(checkpoint_failed_error(
            "NARRATIVE_CHECKPOINT_MISSING_STORE",
            format,
            "missing `<store_dir>` (or `--store <store_dir>`) for `narrative-checkpoint recover`",
        ));
    };

    let options = NarrativeCheckpointRecoverOptions {
        store_dir,
        dry_run,
        format,
        out_path: out_path.clone(),
    };
    let report = recover_narrative_checkpoint_cli(&options)?;
    let rendered = report.render(format);
    if let Some(ref out_file) = out_path {
        atomic_write_and_verify(out_file, rendered.as_bytes()).map_err(|err| {
            checkpoint_failed_error("NARRATIVE_CHECKPOINT_OUT_WRITE_FAILED", format, &err)
        })?;
    }

    if !report.is_clean {
        return Err(HubError::NarrativeCheckpointCorrupted {
            code: "NARRATIVE_CHECKPOINT_RECOVERED_ARTIFACTS",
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
        return Ok(narrative_checkpoint_usage_text());
    }
    let hint_format = detect_requested_format(args);
    let mut store_dir: Option<PathBuf> = None;
    let mut target_gen: Option<u64> = None;
    let mut max_checkpoints = NARRATIVE_CHECKPOINT_DEFAULT_MAX_CHECKPOINTS;
    let mut format = NarrativeCheckpointOutputFormat::Text;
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
            target_gen = Some(parse_u64_flag("--to", val, hint_format)?);
        } else if let Some(val) = arg.strip_prefix("--to=") {
            target_gen = Some(parse_u64_flag("--to", val, hint_format)?);
            idx += 1;
        } else if arg == "--max-checkpoints" {
            let val = next_flag_value(args, &mut idx, "--max-checkpoints", hint_format)?;
            max_checkpoints = parse_usize_flag("--max-checkpoints", val, hint_format)?;
        } else if let Some(val) = arg.strip_prefix("--max-checkpoints=") {
            max_checkpoints = parse_usize_flag("--max-checkpoints", val, hint_format)?;
            idx += 1;
        } else if arg == "--format" {
            let val = next_flag_value(args, &mut idx, "--format", hint_format)?;
            format = NarrativeCheckpointOutputFormat::parse(val).map_err(|err| {
                checkpoint_failed_error("NARRATIVE_CHECKPOINT_INVALID_FORMAT", hint_format, &err)
            })?;
        } else if let Some(val) = arg.strip_prefix("--format=") {
            format = NarrativeCheckpointOutputFormat::parse(val).map_err(|err| {
                checkpoint_failed_error("NARRATIVE_CHECKPOINT_INVALID_FORMAT", hint_format, &err)
            })?;
            idx += 1;
        } else if arg == "--json" {
            format = NarrativeCheckpointOutputFormat::Json;
            idx += 1;
        } else if arg == "--ron" {
            format = NarrativeCheckpointOutputFormat::Ron;
            idx += 1;
        } else if arg == "--out" {
            let val = next_flag_value(args, &mut idx, "--out", hint_format)?;
            out_path = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--out=") {
            out_path = Some(PathBuf::from(val));
            idx += 1;
        } else if arg.starts_with('-') {
            return Err(checkpoint_failed_error(
                "NARRATIVE_CHECKPOINT_UNKNOWN_FLAG",
                hint_format,
                &format!("unknown flag `{arg}` for `narrative-checkpoint rollback`"),
            ));
        } else if store_dir.is_none() {
            store_dir = Some(PathBuf::from(arg));
            idx += 1;
        } else {
            return Err(checkpoint_failed_error(
                "NARRATIVE_CHECKPOINT_UNEXPECTED_ARG",
                hint_format,
                &format!(
                    "unexpected positional argument `{arg}` for `narrative-checkpoint rollback`"
                ),
            ));
        }
    }

    let Some(store_dir) = store_dir else {
        return Err(checkpoint_failed_error(
            "NARRATIVE_CHECKPOINT_MISSING_STORE",
            format,
            "missing `<store_dir>` (or `--store <store_dir>`) for `narrative-checkpoint rollback`",
        ));
    };
    let Some(target_generation) = target_gen else {
        return Err(checkpoint_failed_error(
            "NARRATIVE_CHECKPOINT_MISSING_TO",
            format,
            "missing required `--to <gen>` for `narrative-checkpoint rollback`",
        ));
    };

    let options = NarrativeCheckpointRollbackOptions {
        store_dir,
        target_generation,
        max_checkpoints,
        format,
        out_path: out_path.clone(),
    };
    let report = rollback_narrative_checkpoint_cli(&options)?;
    let rendered = report.render(format);
    if let Some(ref out_file) = out_path {
        atomic_write_and_verify(out_file, rendered.as_bytes()).map_err(|err| {
            checkpoint_failed_error("NARRATIVE_CHECKPOINT_OUT_WRITE_FAILED", format, &err)
        })?;
    }
    Ok(rendered)
}

impl NarrativeCheckpointInspectReport {
    #[must_use]
    pub fn render(&self, format: NarrativeCheckpointOutputFormat) -> String {
        let mut out = String::with_capacity(512);
        self.render_into(format, &mut out);
        out
    }

    pub fn render_into(&self, format: NarrativeCheckpointOutputFormat, out: &mut String) {
        match format {
            NarrativeCheckpointOutputFormat::Text => self.to_plain_text_into(out),
            NarrativeCheckpointOutputFormat::Json => self.to_deterministic_json_into(out),
            NarrativeCheckpointOutputFormat::Ron => self.to_canonical_ron_into(out),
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
            "narrative-checkpoint inspect: status={} store_dir={} checkpoints={} stale_tmp={} stale_bak={} report_digest={}",
            self.integrity_status.as_str(),
            self.store_dir,
            self.checkpoints.len(),
            self.stale_temp_files.len(),
            self.stale_backup_files.len(),
            self.report_digest_blake3_hex
        );
        if let Some(ref latest) = self.latest_summary {
            let _ = writeln!(
                out,
                "latest: gen={} sim_tick={} locale={} anchors={} orphan_audits={} content_blake3={}",
                latest.generation,
                latest.sim_tick,
                latest.active_locale,
                latest.anchor_count,
                latest.orphan_audit_count,
                latest.content_blake3_hex
            );
        } else if let Some(ref err) = self.index_error {
            let _ = writeln!(out, "index: status=corrupted error={err}");
        } else {
            out.push_str("latest: none\n");
        }
        for item in &self.checkpoints {
            if item.healthy {
                let _ = writeln!(
                    out,
                    "checkpoint[{}]: file={} indexed={} status=ok sim_tick={} locale={} anchors={} orphan_audits={} content_blake3={}",
                    item.generation,
                    item.file_name,
                    item.indexed,
                    item.sim_tick,
                    item.active_locale,
                    item.anchor_count,
                    item.orphan_audit_count,
                    item.content_blake3_hex
                );
            } else {
                let _ = writeln!(
                    out,
                    "checkpoint[{}]: file={} indexed={} status=corrupted error={}",
                    item.generation,
                    item.file_name,
                    item.indexed,
                    item.error.as_deref().unwrap_or("unknown")
                );
            }
        }
        for tmp in &self.stale_temp_files {
            let _ = writeln!(out, "stale_temp: {tmp}");
        }
        for bak in &self.stale_backup_files {
            let _ = writeln!(out, "stale_backup: {bak}");
        }
    }

    #[must_use]
    pub fn to_deterministic_json(&self) -> String {
        let mut out = String::with_capacity(512);
        self.to_deterministic_json_into(&mut out);
        out
    }

    pub fn to_deterministic_json_into(&self, out: &mut String) {
        let exit_code = if self.integrity_status == NarrativeCheckpointIntegrityStatus::Corrupted {
            EXIT_NARRATIVE_CHECKPOINT_CORRUPTED
        } else {
            EXIT_OK
        };
        let value = JsonValue::object([
            (
                "checkpoints",
                JsonValue::Array(self.checkpoints.iter().map(history_item_to_json).collect()),
            ),
            ("command", JsonValue::string("narrative-checkpoint inspect")),
            ("exit_code", JsonValue::U64(u64::from(exit_code))),
            (
                "index_blake3_hex",
                match &self.index_blake3_hex {
                    Some(h) => JsonValue::string(h),
                    None => JsonValue::Null,
                },
            ),
            (
                "index_error",
                match &self.index_error {
                    Some(err) => JsonValue::string(err),
                    None => JsonValue::Null,
                },
            ),
            (
                "integrity_status",
                JsonValue::string(self.integrity_status.as_str()),
            ),
            (
                "latest_generation",
                match self.latest_generation {
                    Some(gen_num) => JsonValue::U64(gen_num),
                    None => JsonValue::Null,
                },
            ),
            (
                "latest_summary",
                match &self.latest_summary {
                    Some(summary) => checkpoint_summary_to_json(summary),
                    None => JsonValue::Null,
                },
            ),
            (
                "report_digest_blake3_hex",
                JsonValue::string(&self.report_digest_blake3_hex),
            ),
            ("schema_version", JsonValue::U64(self.schema_version)),
            (
                "stale_backup_files",
                JsonValue::Array(
                    self.stale_backup_files
                        .iter()
                        .map(JsonValue::string)
                        .collect(),
                ),
            ),
            (
                "stale_temp_files",
                JsonValue::Array(
                    self.stale_temp_files
                        .iter()
                        .map(JsonValue::string)
                        .collect(),
                ),
            ),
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
        out.push_str("    index_error: ");
        write_ron_option_string(self.index_error.as_deref(), out);
        out.push_str(",\n");
        out.push_str("    index_blake3_hex: ");
        write_ron_option_string(self.index_blake3_hex.as_deref(), out);
        out.push_str(",\n");
        match self.latest_generation {
            Some(g) => {
                let _ = writeln!(out, "    latest_generation: Some({g}),");
            }
            None => out.push_str("    latest_generation: None,\n"),
        }
        out.push_str("    latest_summary: ");
        match &self.latest_summary {
            Some(summary) => {
                out.push_str("Some(");
                write_checkpoint_summary_ron(summary, 4, out);
                out.push_str("),\n");
            }
            None => out.push_str("None,\n"),
        }
        out.push_str("    checkpoints: ");
        if self.checkpoints.is_empty() {
            out.push_str("[],\n");
        } else {
            out.push_str("[\n");
            for item in &self.checkpoints {
                out.push_str("        (\n");
                let _ = writeln!(out, "            generation: {},", item.generation);
                out.push_str("            file_name: ");
                write_ron_escaped_string(&item.file_name, out);
                out.push_str(",\n");
                let _ = writeln!(out, "            indexed: {},", item.indexed);
                let _ = writeln!(out, "            healthy: {},", item.healthy);
                let _ = writeln!(out, "            sim_tick: {},", item.sim_tick);
                out.push_str("            active_locale: ");
                write_ron_escaped_string(&item.active_locale, out);
                out.push_str(",\n");
                let _ = writeln!(out, "            anchor_count: {},", item.anchor_count);
                let _ = writeln!(
                    out,
                    "            orphan_audit_count: {},",
                    item.orphan_audit_count
                );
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
        out.push_str("    stale_temp_files: ");
        write_ron_string_list(&self.stale_temp_files, 4, out);
        out.push_str(",\n");
        out.push_str("    stale_backup_files: ");
        write_ron_string_list(&self.stale_backup_files, 4, out);
        out.push_str(",\n");
        out.push_str("    report_digest_blake3_hex: ");
        write_ron_escaped_string(&self.report_digest_blake3_hex, out);
        out.push_str(",\n)\n");
    }
}

impl NarrativeCheckpointDiffReport {
    #[must_use]
    pub fn render(&self, format: NarrativeCheckpointOutputFormat) -> String {
        let mut out = String::with_capacity(512);
        self.render_into(format, &mut out);
        out
    }

    pub fn render_into(&self, format: NarrativeCheckpointOutputFormat, out: &mut String) {
        match format {
            NarrativeCheckpointOutputFormat::Text => self.to_plain_text_into(out),
            NarrativeCheckpointOutputFormat::Json => self.to_deterministic_json_into(out),
            NarrativeCheckpointOutputFormat::Ron => self.to_canonical_ron_into(out),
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
            "narrative-checkpoint diff: from={} to={} sim_tick={}->{} ({:+}) locale={}->{} anchors_added={} anchors_removed={} anchors_modified={} anchors_unchanged={} diff_blake3={} report_digest={}",
            d.from_generation,
            d.to_generation,
            d.from_sim_tick,
            d.to_sim_tick,
            d.sim_tick_delta,
            d.from_active_locale,
            d.to_active_locale,
            d.added_anchor_count,
            d.removed_anchor_count,
            d.modified_anchor_count,
            d.unchanged_anchor_count,
            d.diff_blake3_hex,
            self.report_digest_blake3_hex
        );
        for item in &d.anchor_diffs {
            let _ = writeln!(
                out,
                "  anchor[{}]: key={}",
                item.kind.as_str(),
                item.anchor_key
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
        let anchor_diffs = JsonValue::Array(
            d.anchor_diffs
                .iter()
                .map(|item| {
                    JsonValue::object([
                        (
                            "after",
                            match &item.after {
                                Some(a) => anchor_state_to_json(a),
                                None => JsonValue::Null,
                            },
                        ),
                        ("anchor_key", JsonValue::string(&item.anchor_key)),
                        (
                            "before",
                            match &item.before {
                                Some(a) => anchor_state_to_json(a),
                                None => JsonValue::Null,
                            },
                        ),
                        ("kind", JsonValue::string(item.kind.as_str())),
                    ])
                })
                .collect(),
        );
        let value = JsonValue::object([
            ("added_anchor_count", JsonValue::usize(d.added_anchor_count)),
            (
                "added_metadata_keys",
                JsonValue::Array(
                    d.added_metadata_keys
                        .iter()
                        .map(JsonValue::string)
                        .collect(),
                ),
            ),
            (
                "added_orphan_audit_count",
                JsonValue::usize(d.added_orphan_audit_count),
            ),
            (
                "added_tags",
                JsonValue::Array(d.added_tags.iter().map(JsonValue::string).collect()),
            ),
            ("anchor_diffs", anchor_diffs),
            ("command", JsonValue::string("narrative-checkpoint diff")),
            ("diff_blake3_hex", JsonValue::string(&d.diff_blake3_hex)),
            ("exit_code", JsonValue::U64(u64::from(EXIT_OK))),
            (
                "from_active_locale",
                JsonValue::string(&d.from_active_locale),
            ),
            (
                "from_content_blake3_hex",
                JsonValue::string(&d.from_content_blake3_hex),
            ),
            ("from_generation", JsonValue::U64(d.from_generation)),
            (
                "from_locale_bundle_blake3_hex",
                JsonValue::string(&d.from_locale_bundle_blake3_hex),
            ),
            (
                "from_orphan_policy",
                JsonValue::string(d.from_orphan_policy.as_str()),
            ),
            ("from_sim_tick", JsonValue::U64(d.from_sim_tick)),
            (
                "locale_bundle_changed",
                JsonValue::Bool(d.locale_bundle_changed),
            ),
            ("locale_changed", JsonValue::Bool(d.locale_changed)),
            (
                "modified_anchor_count",
                JsonValue::usize(d.modified_anchor_count),
            ),
            (
                "modified_metadata_keys",
                JsonValue::Array(
                    d.modified_metadata_keys
                        .iter()
                        .map(JsonValue::string)
                        .collect(),
                ),
            ),
            (
                "orphan_policy_changed",
                JsonValue::Bool(d.orphan_policy_changed),
            ),
            (
                "removed_anchor_count",
                JsonValue::usize(d.removed_anchor_count),
            ),
            (
                "removed_metadata_keys",
                JsonValue::Array(
                    d.removed_metadata_keys
                        .iter()
                        .map(JsonValue::string)
                        .collect(),
                ),
            ),
            (
                "removed_orphan_audit_count",
                JsonValue::usize(d.removed_orphan_audit_count),
            ),
            (
                "removed_tags",
                JsonValue::Array(d.removed_tags.iter().map(JsonValue::string).collect()),
            ),
            (
                "report_digest_blake3_hex",
                JsonValue::string(&self.report_digest_blake3_hex),
            ),
            ("schema_version", JsonValue::U64(self.schema_version)),
            ("sim_tick_delta", JsonValue::I64(d.sim_tick_delta)),
            ("store_dir", JsonValue::string(&self.store_dir)),
            ("to_active_locale", JsonValue::string(&d.to_active_locale)),
            (
                "to_content_blake3_hex",
                JsonValue::string(&d.to_content_blake3_hex),
            ),
            ("to_generation", JsonValue::U64(d.to_generation)),
            (
                "to_locale_bundle_blake3_hex",
                JsonValue::string(&d.to_locale_bundle_blake3_hex),
            ),
            (
                "to_orphan_policy",
                JsonValue::string(d.to_orphan_policy.as_str()),
            ),
            ("to_sim_tick", JsonValue::U64(d.to_sim_tick)),
            (
                "unchanged_anchor_count",
                JsonValue::usize(d.unchanged_anchor_count),
            ),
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
        let _ = writeln!(out, "    from_generation: {},", d.from_generation);
        let _ = writeln!(out, "    to_generation: {},", d.to_generation);
        let _ = writeln!(out, "    from_sim_tick: {},", d.from_sim_tick);
        let _ = writeln!(out, "    to_sim_tick: {},", d.to_sim_tick);
        let _ = writeln!(out, "    sim_tick_delta: {},", d.sim_tick_delta);
        out.push_str("    from_active_locale: ");
        write_ron_escaped_string(&d.from_active_locale, out);
        out.push_str(",\n");
        out.push_str("    to_active_locale: ");
        write_ron_escaped_string(&d.to_active_locale, out);
        out.push_str(",\n");
        let _ = writeln!(out, "    locale_changed: {},", d.locale_changed);
        out.push_str("    from_locale_bundle_blake3_hex: ");
        write_ron_escaped_string(&d.from_locale_bundle_blake3_hex, out);
        out.push_str(",\n");
        out.push_str("    to_locale_bundle_blake3_hex: ");
        write_ron_escaped_string(&d.to_locale_bundle_blake3_hex, out);
        out.push_str(",\n");
        let _ = writeln!(
            out,
            "    locale_bundle_changed: {},",
            d.locale_bundle_changed
        );
        let _ = writeln!(
            out,
            "    from_orphan_policy: {},",
            d.from_orphan_policy.as_ron_str()
        );
        let _ = writeln!(
            out,
            "    to_orphan_policy: {},",
            d.to_orphan_policy.as_ron_str()
        );
        let _ = writeln!(
            out,
            "    orphan_policy_changed: {},",
            d.orphan_policy_changed
        );
        out.push_str("    from_content_blake3_hex: ");
        write_ron_escaped_string(&d.from_content_blake3_hex, out);
        out.push_str(",\n");
        out.push_str("    to_content_blake3_hex: ");
        write_ron_escaped_string(&d.to_content_blake3_hex, out);
        out.push_str(",\n");
        let _ = writeln!(out, "    added_anchor_count: {},", d.added_anchor_count);
        let _ = writeln!(out, "    removed_anchor_count: {},", d.removed_anchor_count);
        let _ = writeln!(
            out,
            "    modified_anchor_count: {},",
            d.modified_anchor_count
        );
        let _ = writeln!(
            out,
            "    unchanged_anchor_count: {},",
            d.unchanged_anchor_count
        );
        out.push_str("    anchor_diffs: ");
        if d.anchor_diffs.is_empty() {
            out.push_str("[],\n");
        } else {
            out.push_str("[\n");
            for item in &d.anchor_diffs {
                out.push_str("        (\n");
                out.push_str("            anchor_key: ");
                write_ron_escaped_string(&item.anchor_key, out);
                out.push_str(",\n");
                let _ = writeln!(out, "            kind: {},", item.kind.as_ron_str());
                out.push_str("            before: ");
                write_ron_option_anchor(item.before.as_ref(), out);
                out.push_str(",\n");
                out.push_str("            after: ");
                write_ron_option_anchor(item.after.as_ref(), out);
                out.push_str(",\n");
                out.push_str("        ),\n");
            }
            out.push_str("    ],\n");
        }
        let _ = writeln!(
            out,
            "    added_orphan_audit_count: {},",
            d.added_orphan_audit_count
        );
        let _ = writeln!(
            out,
            "    removed_orphan_audit_count: {},",
            d.removed_orphan_audit_count
        );
        out.push_str("    added_tags: ");
        write_ron_string_list(&d.added_tags, 4, out);
        out.push_str(",\n");
        out.push_str("    removed_tags: ");
        write_ron_string_list(&d.removed_tags, 4, out);
        out.push_str(",\n");
        out.push_str("    added_metadata_keys: ");
        write_ron_string_list(&d.added_metadata_keys, 4, out);
        out.push_str(",\n");
        out.push_str("    removed_metadata_keys: ");
        write_ron_string_list(&d.removed_metadata_keys, 4, out);
        out.push_str(",\n");
        out.push_str("    modified_metadata_keys: ");
        write_ron_string_list(&d.modified_metadata_keys, 4, out);
        out.push_str(",\n");
        out.push_str("    diff_blake3_hex: ");
        write_ron_escaped_string(&d.diff_blake3_hex, out);
        out.push_str(",\n");
        out.push_str("    report_digest_blake3_hex: ");
        write_ron_escaped_string(&self.report_digest_blake3_hex, out);
        out.push_str(",\n)\n");
    }
}

impl NarrativeCheckpointRecoverReport {
    #[must_use]
    pub fn render(&self, format: NarrativeCheckpointOutputFormat) -> String {
        let mut out = String::with_capacity(512);
        self.render_into(format, &mut out);
        out
    }

    pub fn render_into(&self, format: NarrativeCheckpointOutputFormat, out: &mut String) {
        match format {
            NarrativeCheckpointOutputFormat::Text => self.to_plain_text_into(out),
            NarrativeCheckpointOutputFormat::Json => self.to_deterministic_json_into(out),
            NarrativeCheckpointOutputFormat::Ron => self.to_canonical_ron_into(out),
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
        let latest = self
            .latest_generation
            .map_or_else(|| String::from("none"), |g| g.to_string());
        let _ = writeln!(
            out,
            "narrative-checkpoint recover: status={} dry_run={} is_clean={} index_restored={} restored_checkpoints={} removed_tmp={} cleaned_backups={} removed_corrupt_or_orphaned={} latest_gen={} report_digest={}",
            self.integrity_status.as_str(),
            self.dry_run,
            self.is_clean,
            self.index_restored,
            self.restored_checkpoints.len(),
            self.removed_temp_files.len(),
            self.cleaned_backups.len(),
            self.removed_corrupted_or_orphaned_files.len(),
            latest,
            self.report_digest_blake3_hex
        );
        for gen_num in &self.restored_checkpoints {
            let _ = writeln!(out, "  restored_checkpoint: gen={gen_num}");
        }
        for path in &self.removed_temp_files {
            let _ = writeln!(out, "  removed_temp: {path}");
        }
        for path in &self.cleaned_backups {
            let _ = writeln!(out, "  cleaned_backup: {path}");
        }
        for path in &self.removed_corrupted_or_orphaned_files {
            let _ = writeln!(out, "  removed_corrupted_or_orphaned: {path}");
        }
    }

    #[must_use]
    pub fn to_deterministic_json(&self) -> String {
        let mut out = String::with_capacity(512);
        self.to_deterministic_json_into(&mut out);
        out
    }

    pub fn to_deterministic_json_into(&self, out: &mut String) {
        let exit_code = if self.is_clean {
            EXIT_OK
        } else {
            EXIT_NARRATIVE_CHECKPOINT_CORRUPTED
        };
        let value = JsonValue::object([
            (
                "cleaned_backups",
                JsonValue::Array(self.cleaned_backups.iter().map(JsonValue::string).collect()),
            ),
            ("command", JsonValue::string("narrative-checkpoint recover")),
            ("dry_run", JsonValue::Bool(self.dry_run)),
            ("exit_code", JsonValue::U64(u64::from(exit_code))),
            ("index_restored", JsonValue::Bool(self.index_restored)),
            (
                "integrity_status",
                JsonValue::string(self.integrity_status.as_str()),
            ),
            ("is_clean", JsonValue::Bool(self.is_clean)),
            (
                "latest_generation",
                match self.latest_generation {
                    Some(g) => JsonValue::U64(g),
                    None => JsonValue::Null,
                },
            ),
            (
                "removed_corrupted_or_orphaned_files",
                JsonValue::Array(
                    self.removed_corrupted_or_orphaned_files
                        .iter()
                        .map(JsonValue::string)
                        .collect(),
                ),
            ),
            (
                "removed_temp_files",
                JsonValue::Array(
                    self.removed_temp_files
                        .iter()
                        .map(JsonValue::string)
                        .collect(),
                ),
            ),
            (
                "report_digest_blake3_hex",
                JsonValue::string(&self.report_digest_blake3_hex),
            ),
            (
                "restored_checkpoints",
                JsonValue::Array(
                    self.restored_checkpoints
                        .iter()
                        .map(|&g| JsonValue::U64(g))
                        .collect(),
                ),
            ),
            (
                "retained_generations",
                JsonValue::Array(
                    self.retained_generations
                        .iter()
                        .map(|&g| JsonValue::U64(g))
                        .collect(),
                ),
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
        let _ = writeln!(out, "    is_clean: {},", self.is_clean);
        out.push_str("    removed_temp_files: ");
        write_ron_string_list(&self.removed_temp_files, 4, out);
        out.push_str(",\n");
        out.push_str("    restored_checkpoints: ");
        write_ron_u64_list(&self.restored_checkpoints, out);
        out.push_str(",\n");
        let _ = writeln!(out, "    index_restored: {},", self.index_restored);
        out.push_str("    cleaned_backups: ");
        write_ron_string_list(&self.cleaned_backups, 4, out);
        out.push_str(",\n");
        out.push_str("    removed_corrupted_or_orphaned_files: ");
        write_ron_string_list(&self.removed_corrupted_or_orphaned_files, 4, out);
        out.push_str(",\n");
        match self.latest_generation {
            Some(g) => {
                let _ = writeln!(out, "    latest_generation: Some({g}),");
            }
            None => out.push_str("    latest_generation: None,\n"),
        }
        out.push_str("    retained_generations: ");
        write_ron_u64_list(&self.retained_generations, out);
        out.push_str(",\n");
        out.push_str("    report_digest_blake3_hex: ");
        write_ron_escaped_string(&self.report_digest_blake3_hex, out);
        out.push_str(",\n)\n");
    }
}

impl NarrativeCheckpointRollbackReport {
    #[must_use]
    pub fn render(&self, format: NarrativeCheckpointOutputFormat) -> String {
        let mut out = String::with_capacity(512);
        self.render_into(format, &mut out);
        out
    }

    pub fn render_into(&self, format: NarrativeCheckpointOutputFormat, out: &mut String) {
        match format {
            NarrativeCheckpointOutputFormat::Text => self.to_plain_text_into(out),
            NarrativeCheckpointOutputFormat::Json => self.to_deterministic_json_into(out),
            NarrativeCheckpointOutputFormat::Ron => self.to_canonical_ron_into(out),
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
            "narrative-checkpoint rollback: status=ok previous_gen={} restored_from_gen={} new_gen={} pruned={} sim_tick={} locale={} anchors={} content_blake3={} index_blake3={} report_digest={}",
            self.previous_generation,
            self.restored_from_generation,
            self.new_generation,
            self.pruned_generations.len(),
            self.active_summary.sim_tick,
            self.active_summary.active_locale,
            self.active_summary.anchor_count,
            self.active_summary.content_blake3_hex,
            self.index_blake3_hex,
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
                "active_summary",
                checkpoint_summary_to_json(&self.active_summary),
            ),
            (
                "command",
                JsonValue::string("narrative-checkpoint rollback"),
            ),
            ("exit_code", JsonValue::U64(u64::from(EXIT_OK))),
            (
                "index_blake3_hex",
                JsonValue::string(&self.index_blake3_hex),
            ),
            ("new_generation", JsonValue::U64(self.new_generation)),
            (
                "previous_generation",
                JsonValue::U64(self.previous_generation),
            ),
            (
                "pruned_generations",
                JsonValue::Array(
                    self.pruned_generations
                        .iter()
                        .map(|&g| JsonValue::U64(g))
                        .collect(),
                ),
            ),
            (
                "report_digest_blake3_hex",
                JsonValue::string(&self.report_digest_blake3_hex),
            ),
            (
                "restored_from_generation",
                JsonValue::U64(self.restored_from_generation),
            ),
            ("schema_version", JsonValue::U64(self.schema_version)),
            ("status", JsonValue::string("ok")),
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
        let _ = writeln!(
            out,
            "    previous_generation: {},",
            self.previous_generation
        );
        let _ = writeln!(
            out,
            "    restored_from_generation: {},",
            self.restored_from_generation
        );
        let _ = writeln!(out, "    new_generation: {},", self.new_generation);
        out.push_str("    pruned_generations: ");
        write_ron_u64_list(&self.pruned_generations, out);
        out.push_str(",\n");
        out.push_str("    active_summary: ");
        write_checkpoint_summary_ron(&self.active_summary, 4, out);
        out.push_str(",\n");
        out.push_str("    index_blake3_hex: ");
        write_ron_escaped_string(&self.index_blake3_hex, out);
        out.push_str(",\n");
        out.push_str("    report_digest_blake3_hex: ");
        write_ron_escaped_string(&self.report_digest_blake3_hex, out);
        out.push_str(",\n)\n");
    }
}

pub fn parse_narrative_checkpoint_record_str(
    input: &str,
) -> Result<NarrativeCheckpointRecord, String> {
    if input.len() > NARRATIVE_CHECKPOINT_MAX_PAYLOAD_BYTES {
        return Err(format!(
            "checkpoint payload size {} exceeds limit {}",
            input.len(),
            NARRATIVE_CHECKPOINT_MAX_PAYLOAD_BYTES
        ));
    }
    let stripped = input.strip_prefix('\u{feff}').unwrap_or(input);
    let trimmed = stripped.trim();
    if trimmed.is_empty() {
        return Err(String::from("checkpoint payload is empty"));
    }
    let record = if trimmed.starts_with('{') {
        parse_record_json(trimmed)?
    } else {
        parse_record_ron(trimmed)?
    };
    record.verify_integrity()?;
    Ok(record)
}

pub fn parse_narrative_checkpoint_index_str(
    input: &str,
) -> Result<NarrativeCheckpointIndex, String> {
    if input.len() > NARRATIVE_CHECKPOINT_MAX_PAYLOAD_BYTES {
        return Err(format!(
            "checkpoint index payload size {} exceeds limit {}",
            input.len(),
            NARRATIVE_CHECKPOINT_MAX_PAYLOAD_BYTES
        ));
    }
    let stripped = input.strip_prefix('\u{feff}').unwrap_or(input);
    let trimmed = stripped.trim();
    if trimmed.is_empty() {
        return Err(String::from("checkpoint index payload is empty"));
    }
    let index = parse_index_ron(trimmed)?;
    index.verify_integrity()?;
    Ok(index)
}

#[must_use]
pub fn compute_narrative_checkpoint_diff(
    from: &NarrativeCheckpointRecord,
    to: &NarrativeCheckpointRecord,
) -> NarrativeCheckpointDiff {
    let mut all_anchor_keys: BTreeSet<&str> = BTreeSet::new();
    for k in from.active_anchors.keys() {
        all_anchor_keys.insert(k.as_str());
    }
    for k in to.active_anchors.keys() {
        all_anchor_keys.insert(k.as_str());
    }

    let mut added_anchor_count = 0usize;
    let mut removed_anchor_count = 0usize;
    let mut modified_anchor_count = 0usize;
    let mut unchanged_anchor_count = 0usize;
    let mut anchor_diffs = Vec::new();

    for key in all_anchor_keys {
        match (from.active_anchors.get(key), to.active_anchors.get(key)) {
            (None, Some(after)) => {
                added_anchor_count += 1;
                anchor_diffs.push(NarrativeCheckpointAnchorDiff {
                    anchor_key: key.to_owned(),
                    kind: NarrativeCheckpointDiffKind::Added,
                    before: None,
                    after: Some(after.clone()),
                });
            }
            (Some(before), None) => {
                removed_anchor_count += 1;
                anchor_diffs.push(NarrativeCheckpointAnchorDiff {
                    anchor_key: key.to_owned(),
                    kind: NarrativeCheckpointDiffKind::Removed,
                    before: Some(before.clone()),
                    after: None,
                });
            }
            (Some(before), Some(after)) => {
                if before == after {
                    unchanged_anchor_count += 1;
                } else {
                    modified_anchor_count += 1;
                    anchor_diffs.push(NarrativeCheckpointAnchorDiff {
                        anchor_key: key.to_owned(),
                        kind: NarrativeCheckpointDiffKind::Modified,
                        before: Some(before.clone()),
                        after: Some(after.clone()),
                    });
                }
            }
            (None, None) => {}
        }
    }

    let from_audits: BTreeSet<&NarrativeOrphanAuditEntry> =
        from.orphan_audit_entries.iter().collect();
    let to_audits: BTreeSet<&NarrativeOrphanAuditEntry> = to.orphan_audit_entries.iter().collect();
    let added_orphan_audit_count = to_audits.difference(&from_audits).count();
    let removed_orphan_audit_count = from_audits.difference(&to_audits).count();

    let added_tags: Vec<String> = to.tags.difference(&from.tags).cloned().collect();
    let removed_tags: Vec<String> = from.tags.difference(&to.tags).cloned().collect();

    let mut added_metadata_keys = Vec::new();
    let mut removed_metadata_keys = Vec::new();
    let mut modified_metadata_keys = Vec::new();
    let mut all_meta_keys: BTreeSet<&str> = BTreeSet::new();
    for k in from.metadata.keys() {
        all_meta_keys.insert(k.as_str());
    }
    for k in to.metadata.keys() {
        all_meta_keys.insert(k.as_str());
    }
    for key in all_meta_keys {
        match (from.metadata.get(key), to.metadata.get(key)) {
            (None, Some(_)) => added_metadata_keys.push(key.to_owned()),
            (Some(_), None) => removed_metadata_keys.push(key.to_owned()),
            (Some(a), Some(b)) if a != b => modified_metadata_keys.push(key.to_owned()),
            _ => {}
        }
    }

    let sim_tick_delta = if to.sim_tick >= from.sim_tick {
        i64::try_from(to.sim_tick - from.sim_tick).unwrap_or(i64::MAX)
    } else {
        let diff = from.sim_tick - to.sim_tick;
        i64::try_from(diff).map_or(i64::MIN, |v| -v)
    };

    let mut diff = NarrativeCheckpointDiff {
        from_generation: from.generation,
        to_generation: to.generation,
        from_sim_tick: from.sim_tick,
        to_sim_tick: to.sim_tick,
        sim_tick_delta,
        from_active_locale: from.active_locale.clone(),
        to_active_locale: to.active_locale.clone(),
        locale_changed: from.active_locale != to.active_locale,
        from_locale_bundle_blake3_hex: from.locale_bundle_blake3_hex.clone(),
        to_locale_bundle_blake3_hex: to.locale_bundle_blake3_hex.clone(),
        locale_bundle_changed: from.locale_bundle_blake3_hex != to.locale_bundle_blake3_hex,
        from_orphan_policy: from.orphan_reanchor_policy,
        to_orphan_policy: to.orphan_reanchor_policy,
        orphan_policy_changed: from.orphan_reanchor_policy != to.orphan_reanchor_policy,
        from_content_blake3_hex: from.content_blake3_hex.clone(),
        to_content_blake3_hex: to.content_blake3_hex.clone(),
        added_anchor_count,
        removed_anchor_count,
        modified_anchor_count,
        unchanged_anchor_count,
        anchor_diffs,
        added_orphan_audit_count,
        removed_orphan_audit_count,
        added_tags,
        removed_tags,
        added_metadata_keys,
        removed_metadata_keys,
        modified_metadata_keys,
        diff_blake3_hex: String::new(),
    };
    diff.diff_blake3_hex = compute_diff_digest(&diff);
    diff
}

fn parse_record_json(input: &str) -> Result<NarrativeCheckpointRecord, String> {
    let parsed = ParsedJson::parse(input)?;
    let obj = parsed.as_object()?;
    reject_unknown_json_keys(
        obj,
        &[
            "schema_version",
            "generation",
            "sim_tick",
            "active_anchors",
            "active_locale",
            "locale_bundle_blake3_hex",
            "orphan_reanchor_policy",
            "orphan_audit_entries",
            "tags",
            "metadata",
            "content_blake3_hex",
        ],
        "NarrativeCheckpointRecord",
    )?;

    let schema_version = require_json_u32(obj, "schema_version")?;
    let generation = require_json_u64(obj, "generation")?;
    let sim_tick = require_json_u64(obj, "sim_tick")?;

    let anchors_obj = obj
        .get("active_anchors")
        .ok_or_else(|| String::from("missing `active_anchors`"))?
        .as_object()?;
    let mut active_anchors = BTreeMap::new();
    for (anchor_key, anchor_val) in anchors_obj {
        let a = anchor_val.as_object()?;
        reject_unknown_json_keys(
            a,
            &["graph_id", "node_id", "visit_count"],
            "NarrativeCheckpointAnchorState",
        )?;
        active_anchors.insert(
            anchor_key.clone(),
            NarrativeCheckpointAnchorState {
                graph_id: require_json_string(a, "graph_id")?,
                node_id: require_json_string(a, "node_id")?,
                visit_count: require_json_u64(a, "visit_count")?,
            },
        );
    }

    let active_locale = require_json_string(obj, "active_locale")?;
    let locale_bundle_blake3_hex = require_json_string(obj, "locale_bundle_blake3_hex")?;
    let policy_str = require_json_string(obj, "orphan_reanchor_policy")?;
    let orphan_reanchor_policy = NarrativeOrphanAnchorPolicy::parse(&policy_str)?;

    let audits_arr = obj
        .get("orphan_audit_entries")
        .ok_or_else(|| String::from("missing `orphan_audit_entries`"))?
        .as_array()?;
    let mut orphan_audit_entries = Vec::with_capacity(audits_arr.len());
    for item in audits_arr {
        let e = item.as_object()?;
        reject_unknown_json_keys(
            e,
            &[
                "anchor_key",
                "previous_graph_id",
                "previous_node_id",
                "resolved_node_id",
                "policy_applied",
                "reason",
            ],
            "NarrativeOrphanAuditEntry",
        )?;
        let resolved_node_id = match e
            .get("resolved_node_id")
            .ok_or_else(|| String::from("missing `resolved_node_id`"))?
        {
            ParsedJson::Null => None,
            other => Some(other.as_str()?.to_owned()),
        };
        let policy_applied =
            NarrativeOrphanAnchorPolicy::parse(&require_json_string(e, "policy_applied")?)?;
        orphan_audit_entries.push(NarrativeOrphanAuditEntry {
            anchor_key: require_json_string(e, "anchor_key")?,
            previous_graph_id: require_json_string(e, "previous_graph_id")?,
            previous_node_id: require_json_string(e, "previous_node_id")?,
            resolved_node_id,
            policy_applied,
            reason: require_json_string(e, "reason")?,
        });
    }

    let tags_arr = obj
        .get("tags")
        .ok_or_else(|| String::from("missing `tags`"))?
        .as_array()?;
    let mut tags = BTreeSet::new();
    for item in tags_arr {
        tags.insert(item.as_str()?.to_owned());
    }

    let meta_obj = obj
        .get("metadata")
        .ok_or_else(|| String::from("missing `metadata`"))?
        .as_object()?;
    let mut metadata = BTreeMap::new();
    for (k, v) in meta_obj {
        metadata.insert(k.clone(), v.as_str()?.to_owned());
    }

    let content_blake3_hex = require_json_string(obj, "content_blake3_hex")?;

    Ok(NarrativeCheckpointRecord {
        schema_version,
        generation,
        sim_tick,
        active_anchors,
        active_locale,
        locale_bundle_blake3_hex,
        orphan_reanchor_policy,
        orphan_audit_entries,
        tags,
        metadata,
        content_blake3_hex,
    })
}

fn reject_unknown_json_keys(
    obj: &BTreeMap<String, ParsedJson>,
    allowed: &[&str],
    struct_name: &str,
) -> Result<(), String> {
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("unknown JSON field `{key}` in `{struct_name}`"));
        }
    }
    Ok(())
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

#[derive(Debug, Clone)]
enum RonValue {
    #[allow(dead_code)]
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
        if self.depth >= MAX_NARRATIVE_CHECKPOINT_RON_DEPTH {
            return Err(format!(
                "RON nesting depth exceeded maximum {MAX_NARRATIVE_CHECKPOINT_RON_DEPTH}"
            ));
        }
        self.depth += 1;
        self.pos += 1;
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
        if self.depth >= MAX_NARRATIVE_CHECKPOINT_RON_DEPTH {
            return Err(format!(
                "RON nesting depth exceeded maximum {MAX_NARRATIVE_CHECKPOINT_RON_DEPTH}"
            ));
        }
        self.depth += 1;
        self.pos += 1;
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
        if self.depth >= MAX_NARRATIVE_CHECKPOINT_RON_DEPTH {
            return Err(format!(
                "RON nesting depth exceeded maximum {MAX_NARRATIVE_CHECKPOINT_RON_DEPTH}"
            ));
        }
        self.depth += 1;
        self.pos += 1;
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
        if self.depth >= MAX_NARRATIVE_CHECKPOINT_RON_DEPTH {
            return Err(format!(
                "RON nesting depth exceeded maximum {MAX_NARRATIVE_CHECKPOINT_RON_DEPTH}"
            ));
        }
        self.depth += 1;
        self.pos += 1;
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

fn parse_record_ron(input: &str) -> Result<NarrativeCheckpointRecord, String> {
    let mut parser = RonParser::new(input);
    let root = parser.parse_value()?;
    parser.skip_ws_and_comments()?;
    if parser.pos != parser.bytes.len() {
        return Err(format!("trailing bytes in RON at offset {}", parser.pos));
    }
    let RonValue::Struct(fields) = root else {
        return Err(String::from("expected top-level RON struct for checkpoint"));
    };
    reject_unknown_ron_keys(
        &fields,
        &[
            "schema_version",
            "generation",
            "sim_tick",
            "active_anchors",
            "active_locale",
            "locale_bundle_blake3_hex",
            "orphan_reanchor_policy",
            "orphan_audit_entries",
            "tags",
            "metadata",
            "content_blake3_hex",
        ],
        "NarrativeCheckpointRecord",
    )?;

    let schema_version = require_ron_u32(&fields, "schema_version")?;
    let generation = require_ron_u64(&fields, "generation")?;
    let sim_tick = require_ron_u64(&fields, "sim_tick")?;

    let mut active_anchors = BTreeMap::new();
    match fields.get("active_anchors") {
        Some(RonValue::Map(pairs)) => {
            for (k, v) in pairs {
                let anchor_key = ron_as_string(k, "active_anchors key")?;
                let RonValue::Struct(a) = v else {
                    return Err(String::from("expected RON struct for anchor state"));
                };
                reject_unknown_ron_keys(
                    a,
                    &["graph_id", "node_id", "visit_count"],
                    "NarrativeCheckpointAnchorState",
                )?;
                let state = NarrativeCheckpointAnchorState {
                    graph_id: require_ron_string(a, "graph_id")?,
                    node_id: require_ron_string(a, "node_id")?,
                    visit_count: require_ron_u64(a, "visit_count")?,
                };
                if active_anchors.insert(anchor_key.clone(), state).is_some() {
                    return Err(format!("duplicate active_anchors key `{anchor_key}`"));
                }
            }
        }
        _ => return Err(String::from("missing or invalid `active_anchors` map")),
    }

    let active_locale = require_ron_string(&fields, "active_locale")?;
    let locale_bundle_blake3_hex = require_ron_string(&fields, "locale_bundle_blake3_hex")?;
    let policy_str = require_ron_ident_or_string(&fields, "orphan_reanchor_policy")?;
    let orphan_reanchor_policy = NarrativeOrphanAnchorPolicy::parse(&policy_str)?;

    let mut orphan_audit_entries = Vec::new();
    match fields.get("orphan_audit_entries") {
        Some(RonValue::List(items)) => {
            for item in items {
                let RonValue::Struct(e) = item else {
                    return Err(String::from("expected RON struct for orphan audit entry"));
                };
                reject_unknown_ron_keys(
                    e,
                    &[
                        "anchor_key",
                        "previous_graph_id",
                        "previous_node_id",
                        "resolved_node_id",
                        "policy_applied",
                        "reason",
                    ],
                    "NarrativeOrphanAuditEntry",
                )?;
                let resolved_node_id = parse_ron_option_string(
                    e.get("resolved_node_id")
                        .ok_or_else(|| String::from("missing `resolved_node_id`"))?,
                    "resolved_node_id",
                )?;
                let policy_applied = NarrativeOrphanAnchorPolicy::parse(
                    &require_ron_ident_or_string(e, "policy_applied")?,
                )?;
                orphan_audit_entries.push(NarrativeOrphanAuditEntry {
                    anchor_key: require_ron_string(e, "anchor_key")?,
                    previous_graph_id: require_ron_string(e, "previous_graph_id")?,
                    previous_node_id: require_ron_string(e, "previous_node_id")?,
                    resolved_node_id,
                    policy_applied,
                    reason: require_ron_string(e, "reason")?,
                });
            }
        }
        _ => {
            return Err(String::from(
                "missing or invalid `orphan_audit_entries` list",
            ));
        }
    }

    let mut tags = BTreeSet::new();
    match fields.get("tags") {
        Some(RonValue::List(items)) => {
            for item in items {
                tags.insert(ron_as_string(item, "tags element")?);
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

    let content_blake3_hex = require_ron_string(&fields, "content_blake3_hex")?;

    Ok(NarrativeCheckpointRecord {
        schema_version,
        generation,
        sim_tick,
        active_anchors,
        active_locale,
        locale_bundle_blake3_hex,
        orphan_reanchor_policy,
        orphan_audit_entries,
        tags,
        metadata,
        content_blake3_hex,
    })
}

fn parse_index_ron(input: &str) -> Result<NarrativeCheckpointIndex, String> {
    let mut parser = RonParser::new(input);
    let root = parser.parse_value()?;
    parser.skip_ws_and_comments()?;
    if parser.pos != parser.bytes.len() {
        return Err(format!("trailing bytes in RON at offset {}", parser.pos));
    }
    let RonValue::Struct(fields) = root else {
        return Err(String::from(
            "expected top-level RON struct for checkpoint index",
        ));
    };
    reject_unknown_ron_keys(
        &fields,
        &[
            "schema_version",
            "latest_generation",
            "retained",
            "index_blake3_hex",
        ],
        "NarrativeCheckpointIndex",
    )?;

    let schema_version = require_ron_u32(&fields, "schema_version")?;
    let latest_generation = require_ron_u64(&fields, "latest_generation")?;

    let mut retained = BTreeMap::new();
    match fields.get("retained") {
        Some(RonValue::Map(pairs)) => {
            for (k, v) in pairs {
                let gen_num = ron_as_u64(k, "retained key")?;
                let RonValue::Struct(s) = v else {
                    return Err(String::from("expected RON struct for retained summary"));
                };
                reject_unknown_ron_keys(
                    s,
                    &[
                        "generation",
                        "sim_tick",
                        "active_locale",
                        "locale_bundle_blake3_hex",
                        "anchor_count",
                        "orphan_audit_count",
                        "content_blake3_hex",
                    ],
                    "NarrativeCheckpointSummary",
                )?;
                let summary = NarrativeCheckpointSummary {
                    generation: require_ron_u64(s, "generation")?,
                    sim_tick: require_ron_u64(s, "sim_tick")?,
                    active_locale: require_ron_string(s, "active_locale")?,
                    locale_bundle_blake3_hex: require_ron_string(s, "locale_bundle_blake3_hex")?,
                    anchor_count: require_ron_usize(s, "anchor_count")?,
                    orphan_audit_count: require_ron_usize(s, "orphan_audit_count")?,
                    content_blake3_hex: require_ron_string(s, "content_blake3_hex")?,
                };
                if retained.insert(gen_num, summary).is_some() {
                    return Err(format!("duplicate retained generation `{gen_num}`"));
                }
            }
        }
        _ => return Err(String::from("missing or invalid `retained` map")),
    }

    let index_blake3_hex = require_ron_string(&fields, "index_blake3_hex")?;
    Ok(NarrativeCheckpointIndex {
        schema_version,
        latest_generation,
        retained,
        index_blake3_hex,
    })
}

fn reject_unknown_ron_keys(
    fields: &BTreeMap<String, RonValue>,
    allowed: &[&str],
    struct_name: &str,
) -> Result<(), String> {
    for key in fields.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("unknown RON field `{key}` in `{struct_name}`"));
        }
    }
    Ok(())
}

fn parse_ron_option_string(val: &RonValue, label: &str) -> Result<Option<String>, String> {
    match val {
        RonValue::Ident(name) if name == "None" => Ok(None),
        RonValue::Variant(name, args) if name == "Some" && args.len() == 1 => {
            Ok(Some(ron_as_string(&args[0], label)?))
        }
        _ => Err(format!("expected Option<String> for `{label}`")),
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

fn ron_as_u64(val: &RonValue, label: &str) -> Result<u64, String> {
    match val {
        RonValue::Int(v) => {
            u64::try_from(*v).map_err(|_| format!("RON `{label}` out of u64 range"))
        }
        _ => Err(format!("expected u64 RON integer for `{label}`")),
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
    fields
        .get(key)
        .ok_or_else(|| format!("missing RON field `{key}`"))
        .and_then(|v| ron_as_u64(v, key))
}

fn require_ron_u32(fields: &BTreeMap<String, RonValue>, key: &str) -> Result<u32, String> {
    let v = require_ron_u64(fields, key)?;
    u32::try_from(v).map_err(|_| format!("RON field `{key}` value {v} out of u32 range"))
}

fn require_ron_usize(fields: &BTreeMap<String, RonValue>, key: &str) -> Result<usize, String> {
    let v = require_ron_u64(fields, key)?;
    usize::try_from(v).map_err(|_| format!("RON field `{key}` value {v} out of usize range"))
}

fn compute_domain_digest_hex(domain: &[u8], canonical_bytes: &[u8]) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(domain);
    hasher.write_u64(u64::try_from(canonical_bytes.len()).unwrap_or(u64::MAX));
    hasher.write_bytes(canonical_bytes);
    hash_to_hex(&hasher.finalize())
}

fn encode_str(hasher: &mut Blake3Hasher, text: &str) {
    hasher.write_u64(u64::try_from(text.len()).unwrap_or(u64::MAX));
    hasher.write_bytes(text.as_bytes());
}

fn encode_anchor_state(hasher: &mut Blake3Hasher, state: &NarrativeCheckpointAnchorState) {
    encode_str(hasher, &state.graph_id);
    encode_str(hasher, &state.node_id);
    hasher.write_u64(state.visit_count);
}

fn compute_diff_digest(diff: &NarrativeCheckpointDiff) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(NARRATIVE_CHECKPOINT_DIFF_DIGEST_DOMAIN);
    hasher.write_u64(diff.from_generation);
    hasher.write_u64(diff.to_generation);
    hasher.write_u64(diff.from_sim_tick);
    hasher.write_u64(diff.to_sim_tick);
    hasher.write_i64(diff.sim_tick_delta);
    encode_str(&mut hasher, &diff.from_active_locale);
    encode_str(&mut hasher, &diff.to_active_locale);
    encode_str(&mut hasher, &diff.from_locale_bundle_blake3_hex);
    encode_str(&mut hasher, &diff.to_locale_bundle_blake3_hex);
    hasher.write_bytes(&[diff.from_orphan_policy.digest_tag()]);
    hasher.write_bytes(&[diff.to_orphan_policy.digest_tag()]);
    encode_str(&mut hasher, &diff.from_content_blake3_hex);
    encode_str(&mut hasher, &diff.to_content_blake3_hex);
    hasher.write_u64(diff.added_anchor_count as u64);
    hasher.write_u64(diff.removed_anchor_count as u64);
    hasher.write_u64(diff.modified_anchor_count as u64);
    hasher.write_u64(diff.unchanged_anchor_count as u64);
    hasher.write_u64(diff.anchor_diffs.len() as u64);
    for item in &diff.anchor_diffs {
        encode_str(&mut hasher, &item.anchor_key);
        hasher.write_bytes(&[item.kind.digest_tag()]);
        match &item.before {
            Some(a) => {
                hasher.write_bytes(&[1]);
                encode_anchor_state(&mut hasher, a);
            }
            None => hasher.write_bytes(&[0]),
        }
        match &item.after {
            Some(a) => {
                hasher.write_bytes(&[1]);
                encode_anchor_state(&mut hasher, a);
            }
            None => hasher.write_bytes(&[0]),
        }
    }
    hasher.write_u64(diff.added_orphan_audit_count as u64);
    hasher.write_u64(diff.removed_orphan_audit_count as u64);
    hasher.write_u64(diff.added_tags.len() as u64);
    for t in &diff.added_tags {
        encode_str(&mut hasher, t);
    }
    hasher.write_u64(diff.removed_tags.len() as u64);
    for t in &diff.removed_tags {
        encode_str(&mut hasher, t);
    }
    hasher.write_u64(diff.added_metadata_keys.len() as u64);
    for k in &diff.added_metadata_keys {
        encode_str(&mut hasher, k);
    }
    hasher.write_u64(diff.removed_metadata_keys.len() as u64);
    for k in &diff.removed_metadata_keys {
        encode_str(&mut hasher, k);
    }
    hasher.write_u64(diff.modified_metadata_keys.len() as u64);
    for k in &diff.modified_metadata_keys {
        encode_str(&mut hasher, k);
    }
    hash_to_hex(&hasher.finalize())
}

fn compute_inspect_report_digest(report: &NarrativeCheckpointInspectReport) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(NARRATIVE_CHECKPOINT_CLI_REPORT_DIGEST_DOMAIN);
    encode_str(&mut hasher, "inspect");
    hasher.write_u64(report.schema_version);
    encode_str(&mut hasher, report.integrity_status.as_str());
    encode_str(
        &mut hasher,
        report.index_error.as_deref().unwrap_or_default(),
    );
    encode_str(
        &mut hasher,
        report.index_blake3_hex.as_deref().unwrap_or_default(),
    );
    hasher.write_u64(report.latest_generation.unwrap_or(0));
    hasher.write_u64(report.checkpoints.len() as u64);
    for item in &report.checkpoints {
        hasher.write_u64(item.generation);
        encode_str(&mut hasher, &item.file_name);
        hasher.write_bytes(&[u8::from(item.indexed), u8::from(item.healthy)]);
        hasher.write_u64(item.sim_tick);
        encode_str(&mut hasher, &item.active_locale);
        hasher.write_u64(item.anchor_count as u64);
        hasher.write_u64(item.orphan_audit_count as u64);
        encode_str(&mut hasher, &item.content_blake3_hex);
        encode_str(&mut hasher, item.error.as_deref().unwrap_or_default());
    }
    hasher.write_u64(report.stale_temp_files.len() as u64);
    for tmp in &report.stale_temp_files {
        encode_str(&mut hasher, tmp);
    }
    hasher.write_u64(report.stale_backup_files.len() as u64);
    for bak in &report.stale_backup_files {
        encode_str(&mut hasher, bak);
    }
    hash_to_hex(&hasher.finalize())
}

fn compute_diff_report_digest(report: &NarrativeCheckpointDiffReport) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(NARRATIVE_CHECKPOINT_CLI_REPORT_DIGEST_DOMAIN);
    encode_str(&mut hasher, "diff");
    hasher.write_u64(report.schema_version);
    encode_str(&mut hasher, &report.diff.diff_blake3_hex);
    hash_to_hex(&hasher.finalize())
}

fn compute_recover_report_digest(report: &NarrativeCheckpointRecoverReport) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(NARRATIVE_CHECKPOINT_CLI_REPORT_DIGEST_DOMAIN);
    encode_str(&mut hasher, "recover");
    hasher.write_u64(report.schema_version);
    hasher.write_bytes(&[
        u8::from(report.dry_run),
        u8::from(report.is_clean),
        u8::from(report.index_restored),
    ]);
    encode_str(&mut hasher, report.integrity_status.as_str());
    hasher.write_u64(report.latest_generation.unwrap_or(0));
    hasher.write_u64(report.removed_temp_files.len() as u64);
    for p in &report.removed_temp_files {
        encode_str(&mut hasher, p);
    }
    hasher.write_u64(report.restored_checkpoints.len() as u64);
    for &g in &report.restored_checkpoints {
        hasher.write_u64(g);
    }
    hasher.write_u64(report.cleaned_backups.len() as u64);
    for p in &report.cleaned_backups {
        encode_str(&mut hasher, p);
    }
    hasher.write_u64(report.removed_corrupted_or_orphaned_files.len() as u64);
    for p in &report.removed_corrupted_or_orphaned_files {
        encode_str(&mut hasher, p);
    }
    hasher.write_u64(report.retained_generations.len() as u64);
    for &g in &report.retained_generations {
        hasher.write_u64(g);
    }
    hash_to_hex(&hasher.finalize())
}

fn compute_rollback_report_digest(report: &NarrativeCheckpointRollbackReport) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(NARRATIVE_CHECKPOINT_CLI_REPORT_DIGEST_DOMAIN);
    encode_str(&mut hasher, "rollback");
    hasher.write_u64(report.schema_version);
    hasher.write_u64(report.previous_generation);
    hasher.write_u64(report.restored_from_generation);
    hasher.write_u64(report.new_generation);
    hasher.write_u64(report.pruned_generations.len() as u64);
    for &g in &report.pruned_generations {
        hasher.write_u64(g);
    }
    encode_str(&mut hasher, &report.active_summary.content_blake3_hex);
    encode_str(&mut hasher, &report.index_blake3_hex);
    hash_to_hex(&hasher.finalize())
}

fn resolve_existing_store_dir(
    path: &Path,
    format: NarrativeCheckpointOutputFormat,
) -> Result<PathBuf, HubError> {
    if path.as_os_str().is_empty() {
        return Err(checkpoint_failed_error(
            "NARRATIVE_CHECKPOINT_INVALID_STORE_DIR",
            format,
            "store directory path must not be empty",
        ));
    }
    let meta = fs::metadata(path).map_err(|err| {
        checkpoint_failed_error(
            "NARRATIVE_CHECKPOINT_STORE_IO",
            format,
            &format!("cannot access store dir `{}`: {err}", path.display()),
        )
    })?;
    if !meta.is_dir() {
        return Err(checkpoint_failed_error(
            "NARRATIVE_CHECKPOINT_STORE_NOT_DIR",
            format,
            &format!("store path `{}` is not a directory", path.display()),
        ));
    }
    Ok(path.to_path_buf())
}

fn load_and_verify_checkpoint_file(path: &Path) -> Result<NarrativeCheckpointRecord, String> {
    let meta =
        fs::metadata(path).map_err(|err| format!("failed to stat `{}`: {err}", path.display()))?;
    if meta.len() > NARRATIVE_CHECKPOINT_MAX_PAYLOAD_BYTES as u64 {
        return Err(format!(
            "checkpoint file `{}` size {} exceeds limit {}",
            path.display(),
            meta.len(),
            NARRATIVE_CHECKPOINT_MAX_PAYLOAD_BYTES
        ));
    }
    let content = fs::read_to_string(path)
        .map_err(|err| format!("failed to read `{}`: {err}", path.display()))?;
    parse_narrative_checkpoint_record_str(&content)
}

fn load_and_verify_index_file(path: &Path) -> Result<NarrativeCheckpointIndex, String> {
    let meta =
        fs::metadata(path).map_err(|err| format!("failed to stat `{}`: {err}", path.display()))?;
    if meta.len() > NARRATIVE_CHECKPOINT_MAX_PAYLOAD_BYTES as u64 {
        return Err(format!(
            "checkpoint index `{}` size {} exceeds limit {}",
            path.display(),
            meta.len(),
            NARRATIVE_CHECKPOINT_MAX_PAYLOAD_BYTES
        ));
    }
    let content = fs::read_to_string(path)
        .map_err(|err| format!("failed to read `{}`: {err}", path.display()))?;
    parse_narrative_checkpoint_index_str(&content)
}

fn load_checkpoint_by_gen(
    store_dir: &Path,
    generation: u64,
    format: NarrativeCheckpointOutputFormat,
) -> Result<NarrativeCheckpointRecord, HubError> {
    let index_path = store_dir.join(NARRATIVE_CHECKPOINT_INDEX_FILE_NAME);
    let indexed_summary = if index_path.exists() {
        let index = load_and_verify_index_file(&index_path).map_err(|err| {
            checkpoint_corrupted_error("NARRATIVE_CHECKPOINT_INDEX_CORRUPTED", format, &err)
        })?;
        match index.retained.get(&generation) {
            Some(summary) => Some(summary.clone()),
            None => {
                return Err(checkpoint_not_found_error(
                    "NARRATIVE_CHECKPOINT_NOT_FOUND",
                    format,
                    &format!("checkpoint generation {generation} not found in index"),
                ));
            }
        }
    } else {
        return Err(checkpoint_not_found_error(
            "NARRATIVE_CHECKPOINT_NOT_FOUND",
            format,
            &format!("checkpoint generation {generation} not found (store has no index)"),
        ));
    };

    let file_path = store_dir
        .join(NARRATIVE_CHECKPOINT_DIR_NAME)
        .join(checkpoint_file_name_for_gen(generation));
    if !file_path.exists() {
        return Err(checkpoint_not_found_error(
            "NARRATIVE_CHECKPOINT_FILE_MISSING",
            format,
            &format!(
                "checkpoint generation {generation} file `{}` is missing",
                checkpoint_file_name_for_gen(generation)
            ),
        ));
    }
    let record = load_and_verify_checkpoint_file(&file_path).map_err(|err| {
        checkpoint_corrupted_error("NARRATIVE_CHECKPOINT_CORRUPTED", format, &err)
    })?;
    if record.generation != generation {
        return Err(checkpoint_corrupted_error(
            "NARRATIVE_CHECKPOINT_GEN_MISMATCH",
            format,
            &format!(
                "checkpoint file generation {} does not match expected {generation}",
                record.generation
            ),
        ));
    }
    if let Some(summary) = indexed_summary
        && record.content_blake3_hex != summary.content_blake3_hex
    {
        return Err(checkpoint_corrupted_error(
            "NARRATIVE_CHECKPOINT_DIGEST_MISMATCH",
            format,
            &format!(
                "checkpoint generation {generation} digest `{}` does not match index `{}`",
                record.content_blake3_hex, summary.content_blake3_hex
            ),
        ));
    }
    Ok(record)
}

fn collect_sorted_file_names(
    dir: &Path,
    format: NarrativeCheckpointOutputFormat,
) -> Result<Vec<String>, HubError> {
    let entries = fs::read_dir(dir).map_err(|err| {
        checkpoint_failed_error(
            "NARRATIVE_CHECKPOINT_READ_DIR_FAILED",
            format,
            &format!("failed to read directory `{}`: {err}", dir.display()),
        )
    })?;
    let mut names = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|err| {
            checkpoint_failed_error(
                "NARRATIVE_CHECKPOINT_READ_DIR_FAILED",
                format,
                &format!("failed to iterate directory `{}`: {err}", dir.display()),
            )
        })?;
        if let Some(name) = entry.file_name().to_str() {
            names.push(name.to_owned());
        }
    }
    names.sort();
    Ok(names)
}

fn collect_temp_and_backup_rel_paths(
    dir: &Path,
    prefix: &str,
    temps: &mut Vec<String>,
    backups: &mut Vec<String>,
    format: NarrativeCheckpointOutputFormat,
) -> Result<(), HubError> {
    let names = collect_sorted_file_names(dir, format)?;
    for name in names {
        let rel = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };
        if name.ends_with(NARRATIVE_CHECKPOINT_TEMP_SUFFIX) {
            temps.push(rel);
        } else if name.ends_with(NARRATIVE_CHECKPOINT_BACKUP_SUFFIX) {
            backups.push(rel);
        }
    }
    Ok(())
}

fn cleanup_temp_files_in_dir(
    dir: &Path,
    prefix: &str,
    dry_run: bool,
    removed: &mut Vec<String>,
    format: NarrativeCheckpointOutputFormat,
) -> Result<(), HubError> {
    let names = collect_sorted_file_names(dir, format)?;
    for name in names {
        if !name.ends_with(NARRATIVE_CHECKPOINT_TEMP_SUFFIX) {
            continue;
        }
        let path = dir.join(&name);
        if !path.is_file() {
            continue;
        }
        let rel = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };
        if !dry_run {
            fs::remove_file(&path).map_err(|err| {
                checkpoint_failed_error(
                    "NARRATIVE_CHECKPOINT_RECOVER_IO",
                    format,
                    &format!("failed to remove stale temp `{rel}`: {err}"),
                )
            })?;
        }
        removed.push(rel);
    }
    Ok(())
}

fn atomic_write_with_backup_and_verify(target: &Path, bytes: &[u8]) -> Result<(), String> {
    let bak_name = format!(
        "{}{NARRATIVE_CHECKPOINT_BACKUP_SUFFIX}",
        target
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("checkpoint")
    );
    let bak_path = target.with_file_name(bak_name);
    if target.exists() {
        let prev = fs::read(target)
            .map_err(|err| format!("failed to read existing `{}`: {err}", target.display()))?;
        atomic_write_and_verify(&bak_path, &prev)?;
    }
    let write_res = atomic_write_and_verify(target, bytes);
    if write_res.is_ok() && bak_path.exists() {
        let _ = fs::remove_file(&bak_path);
    }
    write_res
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
    let tmp_name = format!(".{file_name}.{pid}.{seq}{NARRATIVE_CHECKPOINT_TEMP_SUFFIX}");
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

fn normalize_locale_tag_checked(raw: &str) -> Result<String, String> {
    normalize_locale_tag(raw).map_err(|_| format!("invalid BCP-47 locale tag `{raw}`"))
}

fn validate_narrative_id(field: &'static str, id: &str) -> Result<(), String> {
    if id.is_empty() {
        return Err(format!("{field}: identifier must not be empty"));
    }
    if id.len() > NARRATIVE_ID_MAX_LEN {
        return Err(format!(
            "{field}: identifier exceeds maximum length of {NARRATIVE_ID_MAX_LEN} bytes"
        ));
    }
    if id.trim() != id {
        return Err(format!(
            "{field}: identifier must not have leading or trailing whitespace"
        ));
    }
    if id.contains("..") || id.contains('/') || id.contains('\\') || id.contains('\0') {
        return Err(format!(
            "{field}: identifier `{id}` must not contain path traversal or separator characters"
        ));
    }
    if id.chars().any(char::is_control) {
        return Err(format!(
            "{field}: identifier must not contain control characters"
        ));
    }
    let bytes = id.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() {
        return Err(format!(
            "{field}: identifier `{id}` must start with an ASCII alphanumeric character"
        ));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
    {
        return Err(format!(
            "{field}: identifier `{id}` contains disallowed characters"
        ));
    }
    Ok(())
}

fn validate_blake3_hex(field: &'static str, value: &str) -> Result<(), String> {
    let valid = value.len() == DIGEST_HEX_LEN
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if valid {
        Ok(())
    } else {
        Err(format!(
            "invalid 64-char lowercase BLAKE3 hex in {field}: `{value}`"
        ))
    }
}

fn validate_reason_text(field: &'static str, value: &str) -> Result<(), String> {
    if value.is_empty()
        || value.len() > MAX_REASON_LEN
        || value.trim() != value
        || value.chars().any(char::is_control)
    {
        return Err(format!("{field}: invalid diagnostic reason `{value}`"));
    }
    Ok(())
}

fn validate_tags(tags: &BTreeSet<String>) -> Result<(), String> {
    if tags.len() > MAX_TAG_COUNT {
        return Err(format!(
            "tags count {} exceeds maximum {MAX_TAG_COUNT}",
            tags.len()
        ));
    }
    for tag in tags {
        if tag.is_empty() || tag.len() > MAX_TAG_LEN || tag.trim() != tag {
            return Err(format!("invalid tag `{tag}`"));
        }
        if !tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/' | b':'))
        {
            return Err(format!("tag `{tag}` contains disallowed characters"));
        }
    }
    Ok(())
}

fn validate_metadata(metadata: &BTreeMap<String, String>) -> Result<(), String> {
    if metadata.len() > MAX_METADATA_COUNT {
        return Err(format!(
            "metadata count {} exceeds maximum {MAX_METADATA_COUNT}",
            metadata.len()
        ));
    }
    for (k, v) in metadata {
        if k.is_empty()
            || k.len() > MAX_METADATA_KEY_LEN
            || k.trim() != k
            || k.chars().any(char::is_control)
        {
            return Err(format!("invalid metadata key `{k}`"));
        }
        if v.len() > MAX_METADATA_VALUE_LEN || v.chars().any(char::is_control) {
            return Err(format!("invalid metadata value for key `{k}`"));
        }
    }
    Ok(())
}

fn detect_requested_format(args: &[String]) -> NarrativeCheckpointOutputFormat {
    let mut idx = 0;
    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--json" {
            return NarrativeCheckpointOutputFormat::Json;
        }
        if arg == "--ron" {
            return NarrativeCheckpointOutputFormat::Ron;
        }
        if arg == "--format"
            && let Some(val) = args.get(idx + 1).map(String::as_str)
            && let Ok(fmt) = NarrativeCheckpointOutputFormat::parse(val)
        {
            return fmt;
        }
        if let Some(val) = arg.strip_prefix("--format=")
            && let Ok(fmt) = NarrativeCheckpointOutputFormat::parse(val)
        {
            return fmt;
        }
        idx += 1;
    }
    NarrativeCheckpointOutputFormat::Text
}

fn next_flag_value<'a>(
    args: &'a [String],
    idx: &mut usize,
    flag: &str,
    format: NarrativeCheckpointOutputFormat,
) -> Result<&'a str, HubError> {
    let Some(val) = args.get(*idx + 1).map(String::as_str) else {
        return Err(checkpoint_failed_error(
            "NARRATIVE_CHECKPOINT_MISSING_FLAG_VALUE",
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
    format: NarrativeCheckpointOutputFormat,
) -> Result<u64, HubError> {
    raw.parse::<u64>().map_err(|_| {
        checkpoint_failed_error(
            "NARRATIVE_CHECKPOINT_INVALID_NUMBER",
            format,
            &format!("invalid u64 value `{raw}` for `{flag}`"),
        )
    })
}

fn parse_usize_flag(
    flag: &str,
    raw: &str,
    format: NarrativeCheckpointOutputFormat,
) -> Result<usize, HubError> {
    raw.parse::<usize>().map_err(|_| {
        checkpoint_failed_error(
            "NARRATIVE_CHECKPOINT_INVALID_NUMBER",
            format,
            &format!("invalid usize value `{raw}` for `{flag}`"),
        )
    })
}

fn format_error_payload(
    code: &'static str,
    exit_code: u8,
    format: NarrativeCheckpointOutputFormat,
    message: &str,
) -> String {
    match format {
        NarrativeCheckpointOutputFormat::Json => {
            let mut out = String::with_capacity(256);
            let value = JsonValue::object([
                ("command", JsonValue::string("narrative-checkpoint")),
                ("error_code", JsonValue::string(code)),
                ("exit_code", JsonValue::U64(u64::from(exit_code))),
                ("message", JsonValue::string(message)),
                (
                    "schema_version",
                    JsonValue::U64(NARRATIVE_CHECKPOINT_CLI_JSON_SCHEMA_VERSION),
                ),
                ("status", JsonValue::string("failed")),
            ]);
            value.write_pretty_into(&mut out);
            out.push('\n');
            out
        }
        NarrativeCheckpointOutputFormat::Ron => {
            let mut out = String::with_capacity(256);
            out.push_str("(\n");
            let _ = writeln!(
                out,
                "    schema_version: {NARRATIVE_CHECKPOINT_CLI_JSON_SCHEMA_VERSION},"
            );
            out.push_str("    status: \"failed\",\n");
            out.push_str("    error_code: ");
            write_ron_escaped_string(code, &mut out);
            out.push_str(",\n");
            let _ = writeln!(out, "    exit_code: {exit_code},");
            out.push_str("    message: ");
            write_ron_escaped_string(message, &mut out);
            out.push_str(",\n)\n");
            out
        }
        NarrativeCheckpointOutputFormat::Text => {
            format!(
                "narrative-checkpoint: status=failed code={code} exit_code={exit_code} message={message}\n"
            )
        }
    }
}

fn checkpoint_corrupted_error(
    code: &'static str,
    format: NarrativeCheckpointOutputFormat,
    message: &str,
) -> HubError {
    HubError::NarrativeCheckpointCorrupted {
        code,
        report: format_error_payload(code, EXIT_NARRATIVE_CHECKPOINT_CORRUPTED, format, message),
    }
}

fn checkpoint_not_found_error(
    code: &'static str,
    format: NarrativeCheckpointOutputFormat,
    message: &str,
) -> HubError {
    HubError::NarrativeCheckpointNotFound {
        code,
        report: format_error_payload(code, EXIT_NARRATIVE_CHECKPOINT_NOT_FOUND, format, message),
    }
}

fn checkpoint_failed_error(
    code: &'static str,
    format: NarrativeCheckpointOutputFormat,
    message: &str,
) -> HubError {
    HubError::NarrativeCheckpointFailed {
        code,
        report: format_error_payload(code, EXIT_NARRATIVE_CHECKPOINT_FAILED, format, message),
    }
}

fn anchor_state_to_json(state: &NarrativeCheckpointAnchorState) -> JsonValue {
    JsonValue::object([
        ("graph_id", JsonValue::string(&state.graph_id)),
        ("node_id", JsonValue::string(&state.node_id)),
        ("visit_count", JsonValue::U64(state.visit_count)),
    ])
}

fn orphan_audit_to_json(entry: &NarrativeOrphanAuditEntry) -> JsonValue {
    JsonValue::object([
        ("anchor_key", JsonValue::string(&entry.anchor_key)),
        (
            "policy_applied",
            JsonValue::string(entry.policy_applied.as_str()),
        ),
        (
            "previous_graph_id",
            JsonValue::string(&entry.previous_graph_id),
        ),
        (
            "previous_node_id",
            JsonValue::string(&entry.previous_node_id),
        ),
        ("reason", JsonValue::string(&entry.reason)),
        (
            "resolved_node_id",
            match &entry.resolved_node_id {
                Some(n) => JsonValue::string(n),
                None => JsonValue::Null,
            },
        ),
    ])
}

fn checkpoint_summary_to_json(summary: &NarrativeCheckpointSummary) -> JsonValue {
    JsonValue::object([
        ("active_locale", JsonValue::string(&summary.active_locale)),
        ("anchor_count", JsonValue::usize(summary.anchor_count)),
        (
            "content_blake3_hex",
            JsonValue::string(&summary.content_blake3_hex),
        ),
        ("generation", JsonValue::U64(summary.generation)),
        (
            "locale_bundle_blake3_hex",
            JsonValue::string(&summary.locale_bundle_blake3_hex),
        ),
        (
            "orphan_audit_count",
            JsonValue::usize(summary.orphan_audit_count),
        ),
        ("sim_tick", JsonValue::U64(summary.sim_tick)),
    ])
}

fn history_item_to_json(item: &NarrativeCheckpointHistoryItem) -> JsonValue {
    JsonValue::object([
        ("active_locale", JsonValue::string(&item.active_locale)),
        ("anchor_count", JsonValue::usize(item.anchor_count)),
        (
            "content_blake3_hex",
            JsonValue::string(&item.content_blake3_hex),
        ),
        (
            "error",
            match &item.error {
                Some(err) => JsonValue::string(err),
                None => JsonValue::Null,
            },
        ),
        ("file_name", JsonValue::string(&item.file_name)),
        ("generation", JsonValue::U64(item.generation)),
        ("healthy", JsonValue::Bool(item.healthy)),
        ("indexed", JsonValue::Bool(item.indexed)),
        (
            "orphan_audit_count",
            JsonValue::usize(item.orphan_audit_count),
        ),
        ("sim_tick", JsonValue::U64(item.sim_tick)),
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
            c if c.is_control() => {
                let _ = write!(out, "\\u{{{:x}}}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_ron_option_string(val: Option<&str>, out: &mut String) {
    match val {
        Some(s) => {
            out.push_str("Some(");
            write_ron_escaped_string(s, out);
            out.push(')');
        }
        None => out.push_str("None"),
    }
}

fn write_ron_option_anchor(val: Option<&NarrativeCheckpointAnchorState>, out: &mut String) {
    match val {
        Some(state) => {
            out.push_str("Some((graph_id: ");
            write_ron_escaped_string(&state.graph_id, out);
            out.push_str(", node_id: ");
            write_ron_escaped_string(&state.node_id, out);
            let _ = write!(out, ", visit_count: {}))", state.visit_count);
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

fn write_ron_u64_list(items: &[u64], out: &mut String) {
    out.push('[');
    for (idx, val) in items.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        let _ = write!(out, "{val}");
    }
    out.push(']');
}

fn write_anchors_ron_field(
    out: &mut String,
    anchors: &BTreeMap<String, NarrativeCheckpointAnchorState>,
) {
    out.push_str("    active_anchors: ");
    if anchors.is_empty() {
        out.push_str("{},\n");
        return;
    }
    out.push_str("{\n");
    for (key, state) in anchors {
        out.push_str("        ");
        write_ron_escaped_string(key, out);
        out.push_str(": (\n");
        out.push_str("            graph_id: ");
        write_ron_escaped_string(&state.graph_id, out);
        out.push_str(",\n");
        out.push_str("            node_id: ");
        write_ron_escaped_string(&state.node_id, out);
        out.push_str(",\n");
        let _ = writeln!(out, "            visit_count: {},", state.visit_count);
        out.push_str("        ),\n");
    }
    out.push_str("    },\n");
}

fn write_orphan_audits_ron_field(out: &mut String, entries: &[NarrativeOrphanAuditEntry]) {
    out.push_str("    orphan_audit_entries: ");
    if entries.is_empty() {
        out.push_str("[],\n");
        return;
    }
    out.push_str("[\n");
    for entry in entries {
        out.push_str("        (\n");
        out.push_str("            anchor_key: ");
        write_ron_escaped_string(&entry.anchor_key, out);
        out.push_str(",\n");
        out.push_str("            previous_graph_id: ");
        write_ron_escaped_string(&entry.previous_graph_id, out);
        out.push_str(",\n");
        out.push_str("            previous_node_id: ");
        write_ron_escaped_string(&entry.previous_node_id, out);
        out.push_str(",\n");
        out.push_str("            resolved_node_id: ");
        write_ron_option_string(entry.resolved_node_id.as_deref(), out);
        out.push_str(",\n");
        let _ = writeln!(
            out,
            "            policy_applied: {},",
            entry.policy_applied.as_ron_str()
        );
        out.push_str("            reason: ");
        write_ron_escaped_string(&entry.reason, out);
        out.push_str(",\n");
        out.push_str("        ),\n");
    }
    out.push_str("    ],\n");
}

fn write_tags_ron_field(out: &mut String, tags: &BTreeSet<String>) {
    out.push_str("    tags: ");
    if tags.is_empty() {
        out.push_str("[],\n");
        return;
    }
    out.push_str("[\n");
    for tag in tags {
        out.push_str("        ");
        write_ron_escaped_string(tag, out);
        out.push_str(",\n");
    }
    out.push_str("    ],\n");
}

fn write_metadata_ron_field(out: &mut String, metadata: &BTreeMap<String, String>) {
    out.push_str("    metadata: ");
    if metadata.is_empty() {
        out.push_str("{},\n");
        return;
    }
    out.push_str("{\n");
    for (k, v) in metadata {
        out.push_str("        ");
        write_ron_escaped_string(k, out);
        out.push_str(": ");
        write_ron_escaped_string(v, out);
        out.push_str(",\n");
    }
    out.push_str("    },\n");
}

fn write_retained_ron_field(
    out: &mut String,
    retained: &BTreeMap<u64, NarrativeCheckpointSummary>,
) {
    out.push_str("    retained: ");
    if retained.is_empty() {
        out.push_str("{},\n");
        return;
    }
    out.push_str("{\n");
    for (&gen_num, summary) in retained {
        let _ = writeln!(out, "        {gen_num}: (");
        let _ = writeln!(out, "            generation: {},", summary.generation);
        let _ = writeln!(out, "            sim_tick: {},", summary.sim_tick);
        out.push_str("            active_locale: ");
        write_ron_escaped_string(&summary.active_locale, out);
        out.push_str(",\n");
        out.push_str("            locale_bundle_blake3_hex: ");
        write_ron_escaped_string(&summary.locale_bundle_blake3_hex, out);
        out.push_str(",\n");
        let _ = writeln!(out, "            anchor_count: {},", summary.anchor_count);
        let _ = writeln!(
            out,
            "            orphan_audit_count: {},",
            summary.orphan_audit_count
        );
        out.push_str("            content_blake3_hex: ");
        write_ron_escaped_string(&summary.content_blake3_hex, out);
        out.push_str(",\n");
        out.push_str("        ),\n");
    }
    out.push_str("    },\n");
}

fn write_checkpoint_summary_ron(
    summary: &NarrativeCheckpointSummary,
    indent: usize,
    out: &mut String,
) {
    out.push_str("(\n");
    let push_pad = |buf: &mut String, n: usize| {
        for _ in 0..n {
            buf.push(' ');
        }
    };
    push_pad(out, indent + 4);
    let _ = writeln!(out, "generation: {},", summary.generation);
    push_pad(out, indent + 4);
    let _ = writeln!(out, "sim_tick: {},", summary.sim_tick);
    push_pad(out, indent + 4);
    out.push_str("active_locale: ");
    write_ron_escaped_string(&summary.active_locale, out);
    out.push_str(",\n");
    push_pad(out, indent + 4);
    out.push_str("locale_bundle_blake3_hex: ");
    write_ron_escaped_string(&summary.locale_bundle_blake3_hex, out);
    out.push_str(",\n");
    push_pad(out, indent + 4);
    let _ = writeln!(out, "anchor_count: {},", summary.anchor_count);
    push_pad(out, indent + 4);
    let _ = writeln!(out, "orphan_audit_count: {},", summary.orphan_audit_count);
    push_pad(out, indent + 4);
    out.push_str("content_blake3_hex: ");
    write_ron_escaped_string(&summary.content_blake3_hex, out);
    out.push_str(",\n");
    push_pad(out, indent);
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

    fn sample_record(generation: u64, reverse_order: bool) -> NarrativeCheckpointRecord {
        let mut anchors = BTreeMap::new();
        anchors.insert(
            String::from("quest:main_01"),
            NarrativeCheckpointAnchorState::new("graph.act1", "node.bridge_guard", generation)
                .expect("anchor"),
        );
        anchors.insert(
            String::from("dlg.intro"),
            NarrativeCheckpointAnchorState::new("graph.intro", "node.greeting", 1).expect("anchor"),
        );
        let mut audits = vec![
            NarrativeOrphanAuditEntry::new(
                "quest:side_01",
                "graph.side",
                "node.old_a",
                Some(String::from("node.entry")),
                NarrativeOrphanAnchorPolicy::FallbackToEntry,
                "node removed during hot reload",
            )
            .expect("audit1"),
            NarrativeOrphanAuditEntry::new(
                "quest:side_02",
                "graph.side",
                "node.old_b",
                None,
                NarrativeOrphanAnchorPolicy::DeferUntilReload,
                "deferred until compatible reload",
            )
            .expect("audit2"),
        ];
        if reverse_order {
            audits.reverse();
        }
        let mut tags = BTreeSet::new();
        tags.insert(String::from("hot-reload"));
        tags.insert(String::from("act1"));
        let mut meta = BTreeMap::new();
        meta.insert(String::from("build"), String::from("42"));
        meta.insert(String::from("region"), String::from("global"));

        NarrativeCheckpointRecord::new(
            generation,
            100 * generation,
            anchors,
            "zh_hans_cn",
            sample_hex(7),
            NarrativeOrphanAnchorPolicy::FallbackToEntry,
            audits,
            tags,
            meta,
        )
        .expect("valid sample record")
    }

    #[test]
    fn record_ron_json_roundtrip_and_crlf_input_order_determinism() {
        let rec_a = sample_record(1, false);
        let rec_b = sample_record(1, true);
        assert_eq!(rec_a, rec_b);
        assert_eq!(rec_a.active_locale, "zh-Hans-CN");

        let ron_a = rec_a.to_canonical_ron();
        let ron_b = rec_b.to_canonical_ron();
        assert_eq!(ron_a, ron_b);
        assert!(ron_a.ends_with('\n'));
        assert!(!ron_a.contains("\r\n"));

        let crlf_ron = ron_a.replace('\n', "\r\n");
        let parsed_ron =
            parse_narrative_checkpoint_record_str(&crlf_ron).expect("parse CRLF RON record");
        assert_eq!(parsed_ron, rec_a);

        let json_a = rec_a.to_deterministic_json();
        let crlf_json = json_a.replace('\n', "\r\n");
        let parsed_json =
            parse_narrative_checkpoint_record_str(&crlf_json).expect("parse CRLF JSON record");
        assert_eq!(parsed_json, rec_a);
    }

    #[test]
    fn into_buffer_reuse_avoids_reallocation() {
        let rec = sample_record(2, false);
        let mut buf = String::with_capacity(8192);
        let ptr_before = buf.as_ptr();
        let cap_before = buf.capacity();

        rec.to_canonical_ron_into(&mut buf);
        assert_eq!(buf.as_ptr(), ptr_before);
        assert_eq!(buf.capacity(), cap_before);
        assert_eq!(buf, rec.to_canonical_ron());

        rec.to_deterministic_json_into(&mut buf);
        assert_eq!(buf.as_ptr(), ptr_before);
        assert_eq!(buf.capacity(), cap_before);
        assert_eq!(buf, rec.to_deterministic_json());
    }
}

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
    EXIT_NARRATIVE_DIALOGUE_STATE_CORRUPTED, EXIT_NARRATIVE_DIALOGUE_STATE_FAILED,
    EXIT_NARRATIVE_DIALOGUE_STATE_NOT_FOUND, EXIT_OK, HubError,
};

pub const NARRATIVE_DIALOGUE_STATE_CLI_JSON_SCHEMA_VERSION: u64 = 1;
pub const NARRATIVE_DIALOGUE_STATE_SNAPSHOT_SCHEMA_VERSION: u32 = 1;
pub const NARRATIVE_DIALOGUE_STATE_STORE_DIR_NAME: &str = "narrative_dialogue_state_snapshots";
pub const NARRATIVE_DIALOGUE_STATE_ACTIVE_FILE_NAME: &str = "active_narrative_dialogue_state.ron";
pub const NARRATIVE_DIALOGUE_STATE_HISTORY_DIR_NAME: &str = "history";
pub const NARRATIVE_DIALOGUE_STATE_QUARANTINE_DIR_NAME: &str = "quarantine";
pub const NARRATIVE_DIALOGUE_STATE_FILE_EXTENSION: &str = ".narrative_dialogue.ron";
pub const NARRATIVE_DIALOGUE_STATE_BACKUP_SUFFIX: &str = ".bak";
pub const NARRATIVE_DIALOGUE_STATE_TEMP_SUFFIX: &str = ".tmp";
pub const NARRATIVE_DIALOGUE_STATE_QUARANTINE_SUFFIX: &str = ".quarantine";

pub const NARRATIVE_DIALOGUE_STATE_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:narrative-dialogue-state:v1\0";
pub const NARRATIVE_DIALOGUE_STATE_SNAPSHOT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:narrative-dialogue-state-snapshot:v1\0";
pub const NARRATIVE_DIALOGUE_STATE_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:narrative-dialogue-state-diff:v1\0";
pub const NARRATIVE_DIALOGUE_STATE_CLI_REPORT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-hub:narrative-dialogue-state-cli:v1\0";

pub const NARRATIVE_DIALOGUE_STATE_MAX_VISITED_NODES: usize = 4096;
pub const NARRATIVE_DIALOGUE_STATE_MAX_VARIABLES: usize = 4096;
pub const NARRATIVE_DIALOGUE_STATE_MAX_FALLBACK_LOCALES: usize = 16;
pub const NARRATIVE_DIALOGUE_STATE_DEFAULT_MAX_HISTORY: usize = 16;
pub const NARRATIVE_DIALOGUE_STATE_MAX_HISTORY_LIMIT: usize = 256;
pub const NARRATIVE_DIALOGUE_STATE_DEFAULT_MAX_QUARANTINE: usize = 32;
pub const NARRATIVE_DIALOGUE_STATE_MAX_QUARANTINE_LIMIT: usize = 256;
pub const NARRATIVE_DIALOGUE_STATE_MAX_PAYLOAD_BYTES: usize = 8 * 1024 * 1024;
pub const NARRATIVE_DIALOGUE_STATE_MAX_ID_LEN: usize = 128;
pub const NARRATIVE_DIALOGUE_STATE_MAX_STRING_VALUE_LEN: usize = 1024;
pub const NARRATIVE_DIALOGUE_STATE_PERMILLE_SCALE: i64 = 1000;
pub const MAX_NARRATIVE_DIALOGUE_STATE_RON_DEPTH: usize = 64;

const MAX_TAG_COUNT: usize = 64;
const MAX_TAG_LEN: usize = 64;
const MAX_METADATA_COUNT: usize = 64;
const MAX_METADATA_KEY_LEN: usize = 64;
const MAX_METADATA_VALUE_LEN: usize = 512;
const DIGEST_HEX_LEN: usize = 64;

static ATOMIC_TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NarrativeDialogueStateOutputFormat {
    Text,
    Json,
    Ron,
}

impl NarrativeDialogueStateOutputFormat {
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NarrativeDialogueVarValue {
    Int(i64),
    Bool(bool),
    Str(String),
    FixedPermille(i64),
    Tag(String),
}

impl NarrativeDialogueVarValue {
    #[must_use]
    pub const fn type_name(&self) -> &'static str {
        match self {
            Self::Int(_) => "Int",
            Self::Bool(_) => "Bool",
            Self::Str(_) => "Str",
            Self::FixedPermille(_) => "FixedPermille",
            Self::Tag(_) => "Tag",
        }
    }

    const fn digest_tag(&self) -> u8 {
        match self {
            Self::Int(_) => 1,
            Self::Bool(_) => 2,
            Self::Str(_) => 3,
            Self::FixedPermille(_) => 4,
            Self::Tag(_) => 5,
        }
    }

    pub fn validate(&self, key: &str) -> Result<(), String> {
        match self {
            Self::Int(_) | Self::Bool(_) | Self::FixedPermille(_) => Ok(()),
            Self::Str(s) => {
                if s.len() > NARRATIVE_DIALOGUE_STATE_MAX_STRING_VALUE_LEN {
                    return Err(format!(
                        "variable `{key}` string value length {} exceeds limit {NARRATIVE_DIALOGUE_STATE_MAX_STRING_VALUE_LEN}",
                        s.len()
                    ));
                }
                if s.chars().any(char::is_control) {
                    return Err(format!(
                        "variable `{key}` string value must not contain control characters"
                    ));
                }
                Ok(())
            }
            Self::Tag(tag) => {
                let normalized = validate_narrative_dialogue_identifier("variable.tag", tag)?;
                if normalized != *tag {
                    return Err(format!(
                        "variable `{key}` tag value must be trimmed and normalized"
                    ));
                }
                Ok(())
            }
        }
    }

    fn to_ron_inline(&self) -> String {
        match self {
            Self::Int(v) => format!("Int({v})"),
            Self::Bool(b) => format!("Bool({b})"),
            Self::Str(s) => format!("Str(\"{}\")", escape_ron_string(s)),
            Self::FixedPermille(v) => format!("FixedPermille({v})"),
            Self::Tag(s) => format!("Tag(\"{}\")", escape_ron_string(s)),
        }
    }

    fn to_json_value(&self) -> JsonValue {
        let mut obj = BTreeMap::new();
        obj.insert(String::from("type"), JsonValue::string(self.type_name()));
        let val = match self {
            Self::Int(v) | Self::FixedPermille(v) => JsonValue::I64(*v),
            Self::Bool(b) => JsonValue::Bool(*b),
            Self::Str(s) | Self::Tag(s) => JsonValue::string(s.as_str()),
        };
        obj.insert(String::from("value"), val);
        JsonValue::Object(obj)
    }

    fn to_text_inline(&self) -> String {
        match self {
            Self::Int(v) => format!("Int({v})"),
            Self::Bool(b) => format!("Bool({b})"),
            Self::Str(s) => format!("Str({s:?})"),
            Self::FixedPermille(v) => format!("FixedPermille({v})"),
            Self::Tag(s) => format!("Tag({s})"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeDialogueStateSnapshot {
    pub schema_version: u32,
    pub snapshot_seq: u64,
    pub sim_tick: u64,
    pub graph_id: String,
    pub chapter_id: String,
    pub current_node_id: String,
    pub visited_nodes: BTreeSet<String>,
    pub variables: BTreeMap<String, NarrativeDialogueVarValue>,
    pub active_locale: String,
    pub locale_fallback_chain: Vec<String>,
    pub tags: BTreeSet<String>,
    pub metadata: BTreeMap<String, String>,
    pub state_blake3_hex: String,
    pub content_blake3_hex: String,
}

impl NarrativeDialogueStateSnapshot {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        snapshot_seq: u64,
        sim_tick: u64,
        graph_id: impl Into<String>,
        chapter_id: impl Into<String>,
        current_node_id: impl Into<String>,
        visited_nodes: BTreeSet<String>,
        variables: BTreeMap<String, NarrativeDialogueVarValue>,
        active_locale: impl Into<String>,
        locale_fallback_chain: Vec<String>,
        tags: BTreeSet<String>,
        metadata: BTreeMap<String, String>,
    ) -> Result<Self, String> {
        let mut snapshot = Self {
            schema_version: NARRATIVE_DIALOGUE_STATE_SNAPSHOT_SCHEMA_VERSION,
            snapshot_seq,
            sim_tick,
            graph_id: graph_id.into(),
            chapter_id: chapter_id.into(),
            current_node_id: current_node_id.into(),
            visited_nodes,
            variables,
            active_locale: active_locale.into(),
            locale_fallback_chain,
            tags,
            metadata,
            state_blake3_hex: String::new(),
            content_blake3_hex: String::new(),
        };
        snapshot.state_blake3_hex = snapshot.compute_state_blake3_hex();
        snapshot.content_blake3_hex = snapshot.compute_content_blake3_hex();
        snapshot.validate()?;
        Ok(snapshot)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != NARRATIVE_DIALOGUE_STATE_SNAPSHOT_SCHEMA_VERSION {
            return Err(format!(
                "unsupported schema_version {} (expected {NARRATIVE_DIALOGUE_STATE_SNAPSHOT_SCHEMA_VERSION})",
                self.schema_version
            ));
        }
        if self.snapshot_seq == 0 {
            return Err(String::from("snapshot_seq must be >= 1"));
        }
        ensure_canonical_identifier("graph_id", &self.graph_id)?;
        ensure_canonical_identifier("chapter_id", &self.chapter_id)?;
        ensure_canonical_identifier("current_node_id", &self.current_node_id)?;

        if self.visited_nodes.len() > NARRATIVE_DIALOGUE_STATE_MAX_VISITED_NODES {
            return Err(format!(
                "visited_nodes count {} exceeds limit {NARRATIVE_DIALOGUE_STATE_MAX_VISITED_NODES}",
                self.visited_nodes.len()
            ));
        }
        for node_id in &self.visited_nodes {
            ensure_canonical_identifier("visited_nodes", node_id)?;
        }
        if !self.visited_nodes.contains(&self.current_node_id) {
            return Err(format!(
                "current_node_id `{}` must be present in visited_nodes",
                self.current_node_id
            ));
        }

        if self.variables.len() > NARRATIVE_DIALOGUE_STATE_MAX_VARIABLES {
            return Err(format!(
                "variables count {} exceeds limit {NARRATIVE_DIALOGUE_STATE_MAX_VARIABLES}",
                self.variables.len()
            ));
        }
        for (key, value) in &self.variables {
            ensure_canonical_identifier("variables.key", key)?;
            value.validate(key)?;
        }

        let canonical_active = validate_locale("active_locale", &self.active_locale)?;
        if canonical_active != self.active_locale {
            return Err(format!(
                "active_locale `{}` must be normalized as `{canonical_active}`",
                self.active_locale
            ));
        }

        if self.locale_fallback_chain.len() > NARRATIVE_DIALOGUE_STATE_MAX_FALLBACK_LOCALES {
            return Err(format!(
                "locale_fallback_chain length {} exceeds limit {NARRATIVE_DIALOGUE_STATE_MAX_FALLBACK_LOCALES}",
                self.locale_fallback_chain.len()
            ));
        }
        let mut seen_fallback = BTreeSet::new();
        for loc in &self.locale_fallback_chain {
            let norm = validate_locale("locale_fallback_chain", loc)?;
            if norm != *loc {
                return Err(format!(
                    "locale_fallback_chain entry `{loc}` must be normalized as `{norm}`"
                ));
            }
            if !seen_fallback.insert(loc.as_str()) {
                return Err(format!("duplicate fallback locale `{loc}`"));
            }
        }

        validate_tags(&self.tags)?;
        validate_metadata(&self.metadata)?;

        validate_digest_hex("state_blake3_hex", &self.state_blake3_hex)?;
        let expected_state = self.compute_state_blake3_hex();
        if self.state_blake3_hex != expected_state {
            return Err(format!(
                "snapshot seq {} state_blake3_hex integrity mismatch: expected `{expected_state}`, got `{}`",
                self.snapshot_seq, self.state_blake3_hex
            ));
        }

        validate_digest_hex("content_blake3_hex", &self.content_blake3_hex)?;
        let expected_content = self.compute_content_blake3_hex();
        if self.content_blake3_hex != expected_content {
            return Err(format!(
                "snapshot seq {} content_blake3_hex integrity mismatch: expected `{expected_content}`, got `{}`",
                self.snapshot_seq, self.content_blake3_hex
            ));
        }

        Ok(())
    }

    #[must_use]
    pub fn compute_state_blake3_hex(&self) -> String {
        let mut scratch = Vec::with_capacity(512);
        scratch.extend_from_slice(NARRATIVE_DIALOGUE_STATE_DIGEST_DOMAIN);
        encode_str(&mut scratch, &self.graph_id);
        encode_str(&mut scratch, &self.chapter_id);
        encode_str(&mut scratch, &self.current_node_id);
        encode_len(&mut scratch, self.visited_nodes.len());
        for node in &self.visited_nodes {
            encode_str(&mut scratch, node);
        }
        encode_len(&mut scratch, self.variables.len());
        for (key, value) in &self.variables {
            encode_str(&mut scratch, key);
            encode_var_value(&mut scratch, value);
        }
        encode_str(&mut scratch, &self.active_locale);
        encode_len(&mut scratch, self.locale_fallback_chain.len());
        for loc in &self.locale_fallback_chain {
            encode_str(&mut scratch, loc);
        }
        blake3_hex(&scratch)
    }

    #[must_use]
    pub fn compute_content_blake3_hex(&self) -> String {
        let state_hex = self.compute_state_blake3_hex();
        let mut scratch = Vec::with_capacity(512);
        scratch.extend_from_slice(NARRATIVE_DIALOGUE_STATE_SNAPSHOT_DIGEST_DOMAIN);
        encode_u32(&mut scratch, self.schema_version);
        encode_u64(&mut scratch, self.snapshot_seq);
        encode_u64(&mut scratch, self.sim_tick);
        encode_str(&mut scratch, &state_hex);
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
    pub fn to_canonical_ron(&self) -> String {
        let mut out = String::with_capacity(1024);
        out.push_str("(\n");
        let _ = writeln!(out, "  schema_version: {},", self.schema_version);
        let _ = writeln!(out, "  snapshot_seq: {},", self.snapshot_seq);
        let _ = writeln!(out, "  sim_tick: {},", self.sim_tick);
        let _ = writeln!(
            out,
            "  graph_id: \"{}\",",
            escape_ron_string(&self.graph_id)
        );
        let _ = writeln!(
            out,
            "  chapter_id: \"{}\",",
            escape_ron_string(&self.chapter_id)
        );
        let _ = writeln!(
            out,
            "  current_node_id: \"{}\",",
            escape_ron_string(&self.current_node_id)
        );
        write_ron_string_set(&mut out, "visited_nodes", &self.visited_nodes, 2);
        write_ron_variables(&mut out, "variables", &self.variables, 2);
        let _ = writeln!(
            out,
            "  active_locale: \"{}\",",
            escape_ron_string(&self.active_locale)
        );
        write_ron_string_slice(
            &mut out,
            "locale_fallback_chain",
            &self.locale_fallback_chain,
            2,
        );
        write_ron_string_set(&mut out, "tags", &self.tags, 2);
        write_ron_string_map(&mut out, "metadata", &self.metadata, 2);
        let _ = writeln!(
            out,
            "  state_blake3_hex: \"{}\",",
            escape_ron_string(&self.state_blake3_hex)
        );
        let _ = writeln!(
            out,
            "  content_blake3_hex: \"{}\",",
            escape_ron_string(&self.content_blake3_hex)
        );
        out.push_str(")\n");
        out
    }

    #[must_use]
    pub fn to_canonical_json(&self) -> String {
        let mut root = BTreeMap::new();
        root.insert(
            String::from("schema_version"),
            JsonValue::U64(u64::from(self.schema_version)),
        );
        root.insert(
            String::from("snapshot_seq"),
            JsonValue::U64(self.snapshot_seq),
        );
        root.insert(String::from("sim_tick"), JsonValue::U64(self.sim_tick));
        root.insert(
            String::from("graph_id"),
            JsonValue::string(self.graph_id.as_str()),
        );
        root.insert(
            String::from("chapter_id"),
            JsonValue::string(self.chapter_id.as_str()),
        );
        root.insert(
            String::from("current_node_id"),
            JsonValue::string(self.current_node_id.as_str()),
        );
        root.insert(
            String::from("visited_nodes"),
            JsonValue::Array(
                self.visited_nodes
                    .iter()
                    .map(|s| JsonValue::string(s.as_str()))
                    .collect(),
            ),
        );
        let mut vars_obj = BTreeMap::new();
        for (k, v) in &self.variables {
            vars_obj.insert(k.clone(), v.to_json_value());
        }
        root.insert(String::from("variables"), JsonValue::Object(vars_obj));
        root.insert(
            String::from("active_locale"),
            JsonValue::string(self.active_locale.as_str()),
        );
        root.insert(
            String::from("locale_fallback_chain"),
            JsonValue::Array(
                self.locale_fallback_chain
                    .iter()
                    .map(|s| JsonValue::string(s.as_str()))
                    .collect(),
            ),
        );
        root.insert(
            String::from("tags"),
            JsonValue::Array(
                self.tags
                    .iter()
                    .map(|s| JsonValue::string(s.as_str()))
                    .collect(),
            ),
        );
        let mut meta_obj = BTreeMap::new();
        for (k, v) in &self.metadata {
            meta_obj.insert(k.clone(), JsonValue::string(v.as_str()));
        }
        root.insert(String::from("metadata"), JsonValue::Object(meta_obj));
        root.insert(
            String::from("state_blake3_hex"),
            JsonValue::string(self.state_blake3_hex.as_str()),
        );
        root.insert(
            String::from("content_blake3_hex"),
            JsonValue::string(self.content_blake3_hex.as_str()),
        );
        let mut out = JsonValue::Object(root).to_pretty_string();
        if !out.ends_with('\n') {
            out.push('\n');
        }
        out
    }

    #[must_use]
    pub fn summary(&self) -> NarrativeDialogueStateSnapshotSummary {
        NarrativeDialogueStateSnapshotSummary {
            snapshot_seq: self.snapshot_seq,
            sim_tick: self.sim_tick,
            graph_id: self.graph_id.clone(),
            chapter_id: self.chapter_id.clone(),
            current_node_id: self.current_node_id.clone(),
            visited_node_count: self.visited_nodes.len(),
            variable_count: self.variables.len(),
            active_locale: self.active_locale.clone(),
            fallback_locale_count: self.locale_fallback_chain.len(),
            tag_count: self.tags.len(),
            metadata_count: self.metadata.len(),
            state_blake3_hex: self.state_blake3_hex.clone(),
            content_blake3_hex: self.content_blake3_hex.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeDialogueStateSnapshotSummary {
    pub snapshot_seq: u64,
    pub sim_tick: u64,
    pub graph_id: String,
    pub chapter_id: String,
    pub current_node_id: String,
    pub visited_node_count: usize,
    pub variable_count: usize,
    pub active_locale: String,
    pub fallback_locale_count: usize,
    pub tag_count: usize,
    pub metadata_count: usize,
    pub state_blake3_hex: String,
    pub content_blake3_hex: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NarrativeDialogueStateIntegrityStatus {
    Healthy,
    Empty,
    Corrupted,
}

impl NarrativeDialogueStateIntegrityStatus {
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
pub enum NarrativeDialogueDiffKind {
    Added,
    Removed,
    Modified,
}

impl NarrativeDialogueDiffKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Removed => "removed",
            Self::Modified => "modified",
        }
    }

    const fn digest_tag(self) -> u8 {
        match self {
            Self::Added => 1,
            Self::Removed => 2,
            Self::Modified => 3,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeDialogueVariableDiff {
    pub key: String,
    pub kind: NarrativeDialogueDiffKind,
    pub before: Option<NarrativeDialogueVarValue>,
    pub after: Option<NarrativeDialogueVarValue>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeDialogueStateDiff {
    pub from_seq: u64,
    pub to_seq: u64,
    pub from_sim_tick: u64,
    pub to_sim_tick: u64,
    pub from_graph_id: String,
    pub to_graph_id: String,
    pub graph_changed: bool,
    pub from_chapter_id: String,
    pub to_chapter_id: String,
    pub chapter_changed: bool,
    pub from_node_id: String,
    pub to_node_id: String,
    pub node_migrated: bool,
    pub newly_visited_nodes: BTreeSet<String>,
    pub unvisited_nodes: BTreeSet<String>,
    pub from_locale: String,
    pub to_locale: String,
    pub locale_changed: bool,
    pub locale_fallback_chain_changed: bool,
    pub added_variable_count: usize,
    pub removed_variable_count: usize,
    pub modified_variable_count: usize,
    pub unchanged_variable_count: usize,
    pub variable_diffs: Vec<NarrativeDialogueVariableDiff>,
    pub from_state_blake3_hex: String,
    pub to_state_blake3_hex: String,
    pub diff_blake3_hex: String,
}

impl NarrativeDialogueStateDiff {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        !self.graph_changed
            && !self.chapter_changed
            && !self.node_migrated
            && self.newly_visited_nodes.is_empty()
            && self.unvisited_nodes.is_empty()
            && !self.locale_changed
            && !self.locale_fallback_chain_changed
            && self.added_variable_count == 0
            && self.removed_variable_count == 0
            && self.modified_variable_count == 0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeDialogueStateHistoryItem {
    pub sequence: u64,
    pub file_name: String,
    pub valid: bool,
    pub summary: Option<NarrativeDialogueStateSnapshotSummary>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeDialogueStateInspectOptions {
    pub store_dir: PathBuf,
    pub format: NarrativeDialogueStateOutputFormat,
    pub out_path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeDialogueStateVerifyOptions {
    pub store_dir: PathBuf,
    pub strict: bool,
    pub target_seq: Option<u64>,
    pub format: NarrativeDialogueStateOutputFormat,
    pub out_path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeDialogueStateDiffOptions {
    pub store_dir: PathBuf,
    pub from_seq: u64,
    pub to_seq: u64,
    pub fail_on_change: bool,
    pub format: NarrativeDialogueStateOutputFormat,
    pub out_path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeDialogueStateAuditOptions {
    pub store_dir: PathBuf,
    pub format: NarrativeDialogueStateOutputFormat,
    pub out_path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeDialogueStatePruneOptions {
    pub store_dir: PathBuf,
    pub max_history: usize,
    pub max_quarantine: usize,
    pub clean_tmp: bool,
    pub dry_run: bool,
    pub format: NarrativeDialogueStateOutputFormat,
    pub out_path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeDialogueStateInspectReport {
    pub store_dir: String,
    pub integrity_status: NarrativeDialogueStateIntegrityStatus,
    pub active_exists: bool,
    pub active_valid: bool,
    pub active_summary: Option<NarrativeDialogueStateSnapshotSummary>,
    pub active_error: Option<String>,
    pub backup_exists: bool,
    pub backup_valid: bool,
    pub backup_error: Option<String>,
    pub history_items: Vec<NarrativeDialogueStateHistoryItem>,
    pub quarantine_files: Vec<String>,
    pub stale_tmp_files: Vec<String>,
    pub issues: Vec<String>,
    pub report_blake3_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeDialogueStateVerifyReport {
    pub store_dir: String,
    pub strict: bool,
    pub target_seq: Option<u64>,
    pub verified: bool,
    pub integrity_status: NarrativeDialogueStateIntegrityStatus,
    pub checked_file_count: usize,
    pub valid_file_count: usize,
    pub failed_file_count: usize,
    pub active_summary: Option<NarrativeDialogueStateSnapshotSummary>,
    pub issues: Vec<String>,
    pub warnings: Vec<String>,
    pub report_blake3_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeDialogueStateDiffReport {
    pub store_dir: String,
    pub fail_on_change: bool,
    pub changed: bool,
    pub diff: NarrativeDialogueStateDiff,
    pub report_blake3_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeDialogueStateAuditTransition {
    pub from_seq: u64,
    pub to_seq: u64,
    pub from_sim_tick: u64,
    pub to_sim_tick: u64,
    pub tick_regressed: bool,
    pub graph_changed: bool,
    pub chapter_changed: bool,
    pub node_migrated: bool,
    pub locale_changed: bool,
    pub variable_change_count: usize,
    pub diff_blake3_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeDialogueStateAuditReport {
    pub store_dir: String,
    pub integrity_status: NarrativeDialogueStateIntegrityStatus,
    pub active_summary: Option<NarrativeDialogueStateSnapshotSummary>,
    pub history_count: usize,
    pub valid_history_count: usize,
    pub corrupted_history_count: usize,
    pub quarantine_files: Vec<String>,
    pub stale_tmp_files: Vec<String>,
    pub transitions: Vec<NarrativeDialogueStateAuditTransition>,
    pub issues: Vec<String>,
    pub audit_blake3_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeDialogueStatePruneReport {
    pub store_dir: String,
    pub dry_run: bool,
    pub max_history: usize,
    pub max_quarantine: usize,
    pub clean_tmp: bool,
    pub protected_active_seq: Option<u64>,
    pub pruned_history_files: Vec<String>,
    pub pruned_quarantine_files: Vec<String>,
    pub cleaned_tmp_files: Vec<String>,
    pub retained_history_count: usize,
    pub retained_quarantine_count: usize,
    pub report_blake3_hex: String,
}

#[must_use]
pub fn narrative_dialogue_state_usage_text() -> String {
    [
        "unbound-engine-hub narrative-dialogue-state - inspect, verify, diff, audit, and prune atomic narrative dialogue state snapshot stores",
        "",
        "USAGE:",
        "  unbound-engine-hub narrative-dialogue-state inspect (<store_dir> | --store <store_dir>) [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub narrative-dialogue-state verify (<store_dir> | --store <store_dir>) [--strict] [--seq <u64>] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub narrative-dialogue-state diff (<store_dir> | --store <store_dir>) --from <seq> --to <seq> [--fail-on-change] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub narrative-dialogue-state audit (<store_dir> | --store <store_dir>) [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub narrative-dialogue-state prune (<store_dir> | --store <store_dir>) [--max-history <usize>] [--max-quarantine <usize>] [--clean-tmp] [--dry-run] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "",
        "EXIT CODES:",
        "  0   operation succeeded cleanly",
        "  90  store corruption, tampering, integrity mismatch, or diff regression detected",
        "  91  requested snapshot sequence or target not found",
        "  92  I/O, parse, or argument error",
    ]
    .join("\n")
}

#[must_use]
pub fn narrative_dialogue_state_history_file_name(sequence: u64) -> String {
    format!("seq_{sequence:020}{NARRATIVE_DIALOGUE_STATE_FILE_EXTENSION}")
}

#[must_use]
pub fn parse_narrative_dialogue_state_history_sequence(file_name: &str) -> Option<u64> {
    let stem = file_name
        .strip_prefix("seq_")?
        .strip_suffix(NARRATIVE_DIALOGUE_STATE_FILE_EXTENSION)?;
    if stem.len() != 20 || !stem.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    stem.parse::<u64>().ok().filter(|&seq| seq > 0)
}

pub fn save_narrative_dialogue_state_snapshot(
    root_or_store_dir: &Path,
    snapshot: &NarrativeDialogueStateSnapshot,
    max_history: usize,
) -> Result<PathBuf, String> {
    snapshot.validate()?;
    let bounded_max_history = max_history.clamp(1, NARRATIVE_DIALOGUE_STATE_MAX_HISTORY_LIMIT);
    let store_dir = resolve_store_dir(root_or_store_dir);
    let history_dir = store_dir.join(NARRATIVE_DIALOGUE_STATE_HISTORY_DIR_NAME);
    let quarantine_dir = store_dir.join(NARRATIVE_DIALOGUE_STATE_QUARANTINE_DIR_NAME);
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
    if payload.len() > NARRATIVE_DIALOGUE_STATE_MAX_PAYLOAD_BYTES {
        return Err(format!(
            "serialized snapshot size {} exceeds limit {NARRATIVE_DIALOGUE_STATE_MAX_PAYLOAD_BYTES}",
            payload.len()
        ));
    }

    let history_path = history_dir.join(narrative_dialogue_state_history_file_name(
        snapshot.snapshot_seq,
    ));
    write_bytes_atomic(&history_path, payload.as_bytes())?;

    let active_path = store_dir.join(NARRATIVE_DIALOGUE_STATE_ACTIVE_FILE_NAME);
    if active_path.exists() {
        let existing = fs::read(&active_path).map_err(|err| {
            format!(
                "failed to read existing active snapshot `{}`: {err}",
                active_path.display()
            )
        })?;
        let backup_path = backup_path_for(&active_path);
        write_bytes_atomic(&backup_path, &existing)?;
    }
    write_bytes_atomic(&active_path, payload.as_bytes())?;

    prune_history_files_internal(
        &history_dir,
        bounded_max_history,
        Some(snapshot.snapshot_seq),
    )?;
    Ok(store_dir)
}

pub fn run_narrative_dialogue_state_subcommand(args: &[String]) -> Result<String, HubError> {
    let Some(first) = args.first().map(String::as_str) else {
        return Err(state_failed_error(
            "NARRATIVE_DIALOGUE_STATE_MISSING_SUBCOMMAND",
            NarrativeDialogueStateOutputFormat::Text,
            &format!(
                "missing subcommand for `narrative-dialogue-state` (expected `inspect`, `verify`, `diff`, `audit`, or `prune`)\n\n{}",
                narrative_dialogue_state_usage_text()
            ),
        ));
    };

    match first {
        "help" | "--help" | "-h" => Ok(narrative_dialogue_state_usage_text()),
        "inspect" => run_inspect_cli(&args[1..]),
        "verify" => run_verify_cli(&args[1..]),
        "diff" => run_diff_cli(&args[1..]),
        "audit" => run_audit_cli(&args[1..]),
        "prune" => run_prune_cli(&args[1..]),
        other => Err(state_failed_error(
            "NARRATIVE_DIALOGUE_STATE_UNKNOWN_SUBCOMMAND",
            detect_requested_format(&args[1..]),
            &format!(
                "unknown `narrative-dialogue-state` subcommand `{other}` (expected `inspect`, `verify`, `diff`, `audit`, or `prune`)"
            ),
        )),
    }
}

pub fn inspect_narrative_dialogue_state_cli(
    options: &NarrativeDialogueStateInspectOptions,
) -> Result<(NarrativeDialogueStateInspectReport, String), HubError> {
    let store_dir = resolve_store_dir(&options.store_dir);
    let report = build_inspect_report(&store_dir).map_err(|msg| {
        state_failed_error("NARRATIVE_DIALOGUE_STATE_IO_ERROR", options.format, &msg)
    })?;
    let rendered = render_inspect_report(&report, options.format);
    if let Some(out_path) = &options.out_path {
        write_report_file_atomic(out_path, &rendered).map_err(|msg| {
            state_failed_error(
                "NARRATIVE_DIALOGUE_STATE_OUT_WRITE_FAILED",
                options.format,
                &msg,
            )
        })?;
    }
    if report.integrity_status == NarrativeDialogueStateIntegrityStatus::Corrupted {
        return Err(HubError::NarrativeDialogueStateCorrupted {
            code: "NARRATIVE_DIALOGUE_STATE_CORRUPTED",
            report: rendered,
        });
    }
    Ok((report, rendered))
}

pub fn verify_narrative_dialogue_state_cli(
    options: &NarrativeDialogueStateVerifyOptions,
) -> Result<(NarrativeDialogueStateVerifyReport, String), HubError> {
    let store_dir = resolve_store_dir(&options.store_dir);
    let (report, missing_target) =
        build_verify_report(&store_dir, options.strict, options.target_seq).map_err(|msg| {
            state_failed_error("NARRATIVE_DIALOGUE_STATE_IO_ERROR", options.format, &msg)
        })?;
    let rendered = render_verify_report(&report, options.format);
    if let Some(out_path) = &options.out_path {
        write_report_file_atomic(out_path, &rendered).map_err(|msg| {
            state_failed_error(
                "NARRATIVE_DIALOGUE_STATE_OUT_WRITE_FAILED",
                options.format,
                &msg,
            )
        })?;
    }
    if missing_target {
        return Err(HubError::NarrativeDialogueStateNotFound {
            code: "NARRATIVE_DIALOGUE_STATE_SEQ_NOT_FOUND",
            report: rendered,
        });
    }
    if !report.verified {
        return Err(HubError::NarrativeDialogueStateCorrupted {
            code: "NARRATIVE_DIALOGUE_STATE_VERIFY_FAILED",
            report: rendered,
        });
    }
    Ok((report, rendered))
}

pub fn diff_narrative_dialogue_state_cli(
    options: &NarrativeDialogueStateDiffOptions,
) -> Result<(NarrativeDialogueStateDiffReport, String), HubError> {
    if options.from_seq == 0 || options.to_seq == 0 {
        return Err(state_failed_error(
            "NARRATIVE_DIALOGUE_STATE_INVALID_SEQUENCE",
            options.format,
            "diff requires --from and --to sequence numbers >= 1",
        ));
    }
    let store_dir = resolve_store_dir(&options.store_dir);
    let before = load_snapshot_for_seq(&store_dir, options.from_seq, options.format)?;
    let after = load_snapshot_for_seq(&store_dir, options.to_seq, options.format)?;
    let diff = compute_narrative_dialogue_state_diff(&before, &after).map_err(|msg| {
        state_corrupted_error(
            "NARRATIVE_DIALOGUE_STATE_DIFF_INVALID",
            options.format,
            &msg,
        )
    })?;
    let changed = !diff.is_empty();
    let store_dir_display = normalize_display_path(&store_dir);
    let mut report = NarrativeDialogueStateDiffReport {
        store_dir: store_dir_display,
        fail_on_change: options.fail_on_change,
        changed,
        diff,
        report_blake3_hex: String::new(),
    };
    report.report_blake3_hex = compute_diff_report_digest(&report);
    let rendered = render_diff_report(&report, options.format);
    if let Some(out_path) = &options.out_path {
        write_report_file_atomic(out_path, &rendered).map_err(|msg| {
            state_failed_error(
                "NARRATIVE_DIALOGUE_STATE_OUT_WRITE_FAILED",
                options.format,
                &msg,
            )
        })?;
    }
    if options.fail_on_change && report.changed {
        return Err(HubError::NarrativeDialogueStateCorrupted {
            code: "NARRATIVE_DIALOGUE_STATE_DIFF_REGRESSION",
            report: rendered,
        });
    }
    Ok((report, rendered))
}

pub fn audit_narrative_dialogue_state_cli(
    options: &NarrativeDialogueStateAuditOptions,
) -> Result<(NarrativeDialogueStateAuditReport, String), HubError> {
    let store_dir = resolve_store_dir(&options.store_dir);
    let report = build_audit_report(&store_dir).map_err(|msg| {
        state_failed_error("NARRATIVE_DIALOGUE_STATE_IO_ERROR", options.format, &msg)
    })?;
    let rendered = render_audit_report(&report, options.format);
    if let Some(out_path) = &options.out_path {
        write_report_file_atomic(out_path, &rendered).map_err(|msg| {
            state_failed_error(
                "NARRATIVE_DIALOGUE_STATE_OUT_WRITE_FAILED",
                options.format,
                &msg,
            )
        })?;
    }
    if report.integrity_status == NarrativeDialogueStateIntegrityStatus::Corrupted {
        return Err(HubError::NarrativeDialogueStateCorrupted {
            code: "NARRATIVE_DIALOGUE_STATE_AUDIT_CORRUPTED",
            report: rendered,
        });
    }
    Ok((report, rendered))
}

pub fn prune_narrative_dialogue_state_cli(
    options: &NarrativeDialogueStatePruneOptions,
) -> Result<(NarrativeDialogueStatePruneReport, String), HubError> {
    if options.max_history == 0 || options.max_history > NARRATIVE_DIALOGUE_STATE_MAX_HISTORY_LIMIT
    {
        return Err(state_failed_error(
            "NARRATIVE_DIALOGUE_STATE_INVALID_CONFIG",
            options.format,
            &format!(
                "--max-history must be in 1..={NARRATIVE_DIALOGUE_STATE_MAX_HISTORY_LIMIT}, got {}",
                options.max_history
            ),
        ));
    }
    if options.max_quarantine == 0
        || options.max_quarantine > NARRATIVE_DIALOGUE_STATE_MAX_QUARANTINE_LIMIT
    {
        return Err(state_failed_error(
            "NARRATIVE_DIALOGUE_STATE_INVALID_CONFIG",
            options.format,
            &format!(
                "--max-quarantine must be in 1..={NARRATIVE_DIALOGUE_STATE_MAX_QUARANTINE_LIMIT}, got {}",
                options.max_quarantine
            ),
        ));
    }

    let store_dir = resolve_store_dir(&options.store_dir);
    if !store_dir.exists() {
        return Err(state_not_found_error(
            "NARRATIVE_DIALOGUE_STATE_STORE_NOT_FOUND",
            options.format,
            &format!(
                "store directory `{}` does not exist",
                normalize_display_path(&store_dir)
            ),
        ));
    }

    let report = execute_prune(&store_dir, options).map_err(|msg| {
        state_failed_error(
            "NARRATIVE_DIALOGUE_STATE_PRUNE_FAILED",
            options.format,
            &msg,
        )
    })?;
    let rendered = render_prune_report(&report, options.format);
    if let Some(out_path) = &options.out_path {
        write_report_file_atomic(out_path, &rendered).map_err(|msg| {
            state_failed_error(
                "NARRATIVE_DIALOGUE_STATE_OUT_WRITE_FAILED",
                options.format,
                &msg,
            )
        })?;
    }
    Ok((report, rendered))
}

pub fn compute_narrative_dialogue_state_diff(
    before: &NarrativeDialogueStateSnapshot,
    after: &NarrativeDialogueStateSnapshot,
) -> Result<NarrativeDialogueStateDiff, String> {
    before.validate()?;
    after.validate()?;

    let mut all_keys: BTreeSet<&str> = BTreeSet::new();
    all_keys.extend(before.variables.keys().map(String::as_str));
    all_keys.extend(after.variables.keys().map(String::as_str));

    let mut added_variable_count = 0_usize;
    let mut removed_variable_count = 0_usize;
    let mut modified_variable_count = 0_usize;
    let mut unchanged_variable_count = 0_usize;
    let mut variable_diffs = Vec::new();

    for key in all_keys {
        match (before.variables.get(key), after.variables.get(key)) {
            (None, Some(after_val)) => {
                added_variable_count += 1;
                variable_diffs.push(NarrativeDialogueVariableDiff {
                    key: key.to_owned(),
                    kind: NarrativeDialogueDiffKind::Added,
                    before: None,
                    after: Some(after_val.clone()),
                });
            }
            (Some(before_val), None) => {
                removed_variable_count += 1;
                variable_diffs.push(NarrativeDialogueVariableDiff {
                    key: key.to_owned(),
                    kind: NarrativeDialogueDiffKind::Removed,
                    before: Some(before_val.clone()),
                    after: None,
                });
            }
            (Some(before_val), Some(after_val)) => {
                if before_val == after_val {
                    unchanged_variable_count += 1;
                } else {
                    modified_variable_count += 1;
                    variable_diffs.push(NarrativeDialogueVariableDiff {
                        key: key.to_owned(),
                        kind: NarrativeDialogueDiffKind::Modified,
                        before: Some(before_val.clone()),
                        after: Some(after_val.clone()),
                    });
                }
            }
            (None, None) => {}
        }
    }

    let newly_visited_nodes: BTreeSet<String> = after
        .visited_nodes
        .difference(&before.visited_nodes)
        .cloned()
        .collect();
    let unvisited_nodes: BTreeSet<String> = before
        .visited_nodes
        .difference(&after.visited_nodes)
        .cloned()
        .collect();

    let mut diff = NarrativeDialogueStateDiff {
        from_seq: before.snapshot_seq,
        to_seq: after.snapshot_seq,
        from_sim_tick: before.sim_tick,
        to_sim_tick: after.sim_tick,
        from_graph_id: before.graph_id.clone(),
        to_graph_id: after.graph_id.clone(),
        graph_changed: before.graph_id != after.graph_id,
        from_chapter_id: before.chapter_id.clone(),
        to_chapter_id: after.chapter_id.clone(),
        chapter_changed: before.chapter_id != after.chapter_id,
        from_node_id: before.current_node_id.clone(),
        to_node_id: after.current_node_id.clone(),
        node_migrated: before.current_node_id != after.current_node_id,
        newly_visited_nodes,
        unvisited_nodes,
        from_locale: before.active_locale.clone(),
        to_locale: after.active_locale.clone(),
        locale_changed: before.active_locale != after.active_locale,
        locale_fallback_chain_changed: before.locale_fallback_chain != after.locale_fallback_chain,
        added_variable_count,
        removed_variable_count,
        modified_variable_count,
        unchanged_variable_count,
        variable_diffs,
        from_state_blake3_hex: before.state_blake3_hex.clone(),
        to_state_blake3_hex: after.state_blake3_hex.clone(),
        diff_blake3_hex: String::new(),
    };
    diff.diff_blake3_hex = compute_diff_blake3_hex(&diff);
    Ok(diff)
}

pub fn parse_narrative_dialogue_state_snapshot_str(
    input: &str,
) -> Result<NarrativeDialogueStateSnapshot, String> {
    if input.len() > NARRATIVE_DIALOGUE_STATE_MAX_PAYLOAD_BYTES {
        return Err(format!(
            "snapshot payload size {} exceeds limit {NARRATIVE_DIALOGUE_STATE_MAX_PAYLOAD_BYTES}",
            input.len()
        ));
    }
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(String::from("snapshot payload is empty"));
    }
    let snapshot = if trimmed.starts_with('{') {
        parse_snapshot_json_str(trimmed)?
    } else {
        parse_snapshot_ron_str(trimmed)?
    };
    snapshot.validate()?;
    Ok(snapshot)
}

pub fn validate_narrative_dialogue_identifier(
    field: &'static str,
    raw: &str,
) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > NARRATIVE_DIALOGUE_STATE_MAX_ID_LEN {
        return Err(format!(
            "{field} length must be in 1..={NARRATIVE_DIALOGUE_STATE_MAX_ID_LEN}"
        ));
    }
    if trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
    {
        return Err(format!(
            "{field} must not contain path traversal or separator characters"
        ));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(format!("{field} must not contain control characters"));
    }
    let bytes = trimmed.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() {
        return Err(format!(
            "{field} must start with an ASCII alphanumeric character"
        ));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
    {
        return Err(format!(
            "{field} contains unsupported characters (allowed: ASCII alphanumeric, `.`, `_`, `-`, `:`)"
        ));
    }
    Ok(trimmed.to_owned())
}

fn ensure_canonical_identifier(field: &'static str, value: &str) -> Result<(), String> {
    let normalized = validate_narrative_dialogue_identifier(field, value)?;
    if normalized != value {
        return Err(format!("{field} `{value}` must be trimmed and normalized"));
    }
    Ok(())
}

fn validate_locale(field: &'static str, raw: &str) -> Result<String, String> {
    normalize_locale_tag(raw)
        .map_err(|err| format!("invalid BCP-47 locale `{raw}` for {field}: {err}"))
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

fn validate_digest_hex(field: &'static str, value: &str) -> Result<(), String> {
    if value.len() != DIGEST_HEX_LEN
        || !value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(format!(
            "invalid 64-char lowercase hex digest for {field}: `{value}`"
        ));
    }
    Ok(())
}

fn run_inspect_cli(args: &[String]) -> Result<String, HubError> {
    let format_hint = detect_requested_format(args);
    let mut store_dir: Option<PathBuf> = None;
    let mut format = NarrativeDialogueStateOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;

    let mut idx = 0_usize;
    while idx < args.len() {
        match args[idx].as_str() {
            "--help" | "-h" => return Ok(narrative_dialogue_state_usage_text()),
            "--store" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    state_failed_error(
                        "NARRATIVE_DIALOGUE_STATE_MISSING_ARG",
                        format_hint,
                        "missing value after `--store`",
                    )
                })?;
                store_dir = Some(PathBuf::from(value));
            }
            "--format" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    state_failed_error(
                        "NARRATIVE_DIALOGUE_STATE_MISSING_ARG",
                        format_hint,
                        "missing value after `--format`",
                    )
                })?;
                format = NarrativeDialogueStateOutputFormat::parse(value).map_err(|msg| {
                    state_failed_error("NARRATIVE_DIALOGUE_STATE_INVALID_ARG", format_hint, &msg)
                })?;
            }
            "--json" => format = NarrativeDialogueStateOutputFormat::Json,
            "--ron" => format = NarrativeDialogueStateOutputFormat::Ron,
            "--out" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    state_failed_error(
                        "NARRATIVE_DIALOGUE_STATE_MISSING_ARG",
                        format_hint,
                        "missing value after `--out`",
                    )
                })?;
                out_path = Some(PathBuf::from(value));
            }
            other if !other.starts_with('-') && store_dir.is_none() => {
                store_dir = Some(PathBuf::from(other));
            }
            other => {
                return Err(state_failed_error(
                    "NARRATIVE_DIALOGUE_STATE_UNKNOWN_ARG",
                    format_hint,
                    &format!(
                        "unexpected argument `{other}` for `narrative-dialogue-state inspect`"
                    ),
                ));
            }
        }
        idx += 1;
    }

    let Some(store_dir) = store_dir else {
        return Err(state_failed_error(
            "NARRATIVE_DIALOGUE_STATE_MISSING_STORE",
            format,
            "missing store directory (pass `<store_dir>` or `--store <store_dir>`)",
        ));
    };

    let options = NarrativeDialogueStateInspectOptions {
        store_dir,
        format,
        out_path,
    };
    let (_, rendered) = inspect_narrative_dialogue_state_cli(&options)?;
    Ok(rendered)
}

fn run_verify_cli(args: &[String]) -> Result<String, HubError> {
    let format_hint = detect_requested_format(args);
    let mut store_dir: Option<PathBuf> = None;
    let mut strict = false;
    let mut target_seq: Option<u64> = None;
    let mut format = NarrativeDialogueStateOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;

    let mut idx = 0_usize;
    while idx < args.len() {
        match args[idx].as_str() {
            "--help" | "-h" => return Ok(narrative_dialogue_state_usage_text()),
            "--store" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    state_failed_error(
                        "NARRATIVE_DIALOGUE_STATE_MISSING_ARG",
                        format_hint,
                        "missing value after `--store`",
                    )
                })?;
                store_dir = Some(PathBuf::from(value));
            }
            "--strict" => strict = true,
            "--seq" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    state_failed_error(
                        "NARRATIVE_DIALOGUE_STATE_MISSING_ARG",
                        format_hint,
                        "missing value after `--seq`",
                    )
                })?;
                let parsed = value.parse::<u64>().map_err(|_| {
                    state_failed_error(
                        "NARRATIVE_DIALOGUE_STATE_INVALID_ARG",
                        format_hint,
                        &format!("invalid `--seq` value `{value}` (expected positive integer)"),
                    )
                })?;
                if parsed == 0 {
                    return Err(state_failed_error(
                        "NARRATIVE_DIALOGUE_STATE_INVALID_ARG",
                        format_hint,
                        "`--seq` must be >= 1",
                    ));
                }
                target_seq = Some(parsed);
            }
            "--format" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    state_failed_error(
                        "NARRATIVE_DIALOGUE_STATE_MISSING_ARG",
                        format_hint,
                        "missing value after `--format`",
                    )
                })?;
                format = NarrativeDialogueStateOutputFormat::parse(value).map_err(|msg| {
                    state_failed_error("NARRATIVE_DIALOGUE_STATE_INVALID_ARG", format_hint, &msg)
                })?;
            }
            "--json" => format = NarrativeDialogueStateOutputFormat::Json,
            "--ron" => format = NarrativeDialogueStateOutputFormat::Ron,
            "--out" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    state_failed_error(
                        "NARRATIVE_DIALOGUE_STATE_MISSING_ARG",
                        format_hint,
                        "missing value after `--out`",
                    )
                })?;
                out_path = Some(PathBuf::from(value));
            }
            other if !other.starts_with('-') && store_dir.is_none() => {
                store_dir = Some(PathBuf::from(other));
            }
            other => {
                return Err(state_failed_error(
                    "NARRATIVE_DIALOGUE_STATE_UNKNOWN_ARG",
                    format_hint,
                    &format!("unexpected argument `{other}` for `narrative-dialogue-state verify`"),
                ));
            }
        }
        idx += 1;
    }

    let Some(store_dir) = store_dir else {
        return Err(state_failed_error(
            "NARRATIVE_DIALOGUE_STATE_MISSING_STORE",
            format,
            "missing store directory (pass `<store_dir>` or `--store <store_dir>`)",
        ));
    };

    let options = NarrativeDialogueStateVerifyOptions {
        store_dir,
        strict,
        target_seq,
        format,
        out_path,
    };
    let (_, rendered) = verify_narrative_dialogue_state_cli(&options)?;
    Ok(rendered)
}

fn run_diff_cli(args: &[String]) -> Result<String, HubError> {
    let format_hint = detect_requested_format(args);
    let mut store_dir: Option<PathBuf> = None;
    let mut from_seq: Option<u64> = None;
    let mut to_seq: Option<u64> = None;
    let mut fail_on_change = false;
    let mut format = NarrativeDialogueStateOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;

    let mut idx = 0_usize;
    while idx < args.len() {
        match args[idx].as_str() {
            "--help" | "-h" => return Ok(narrative_dialogue_state_usage_text()),
            "--store" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    state_failed_error(
                        "NARRATIVE_DIALOGUE_STATE_MISSING_ARG",
                        format_hint,
                        "missing value after `--store`",
                    )
                })?;
                store_dir = Some(PathBuf::from(value));
            }
            "--from" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    state_failed_error(
                        "NARRATIVE_DIALOGUE_STATE_MISSING_ARG",
                        format_hint,
                        "missing value after `--from`",
                    )
                })?;
                from_seq = Some(value.parse::<u64>().map_err(|_| {
                    state_failed_error(
                        "NARRATIVE_DIALOGUE_STATE_INVALID_ARG",
                        format_hint,
                        &format!("invalid `--from` sequence `{value}`"),
                    )
                })?);
            }
            "--to" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    state_failed_error(
                        "NARRATIVE_DIALOGUE_STATE_MISSING_ARG",
                        format_hint,
                        "missing value after `--to`",
                    )
                })?;
                to_seq = Some(value.parse::<u64>().map_err(|_| {
                    state_failed_error(
                        "NARRATIVE_DIALOGUE_STATE_INVALID_ARG",
                        format_hint,
                        &format!("invalid `--to` sequence `{value}`"),
                    )
                })?);
            }
            "--fail-on-change" => fail_on_change = true,
            "--format" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    state_failed_error(
                        "NARRATIVE_DIALOGUE_STATE_MISSING_ARG",
                        format_hint,
                        "missing value after `--format`",
                    )
                })?;
                format = NarrativeDialogueStateOutputFormat::parse(value).map_err(|msg| {
                    state_failed_error("NARRATIVE_DIALOGUE_STATE_INVALID_ARG", format_hint, &msg)
                })?;
            }
            "--json" => format = NarrativeDialogueStateOutputFormat::Json,
            "--ron" => format = NarrativeDialogueStateOutputFormat::Ron,
            "--out" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    state_failed_error(
                        "NARRATIVE_DIALOGUE_STATE_MISSING_ARG",
                        format_hint,
                        "missing value after `--out`",
                    )
                })?;
                out_path = Some(PathBuf::from(value));
            }
            other if !other.starts_with('-') && store_dir.is_none() => {
                store_dir = Some(PathBuf::from(other));
            }
            other => {
                return Err(state_failed_error(
                    "NARRATIVE_DIALOGUE_STATE_UNKNOWN_ARG",
                    format_hint,
                    &format!("unexpected argument `{other}` for `narrative-dialogue-state diff`"),
                ));
            }
        }
        idx += 1;
    }

    let Some(store_dir) = store_dir else {
        return Err(state_failed_error(
            "NARRATIVE_DIALOGUE_STATE_MISSING_STORE",
            format,
            "missing store directory (pass `<store_dir>` or `--store <store_dir>`)",
        ));
    };
    let Some(from_seq) = from_seq else {
        return Err(state_failed_error(
            "NARRATIVE_DIALOGUE_STATE_MISSING_ARG",
            format,
            "missing required `--from <seq>` argument for `narrative-dialogue-state diff`",
        ));
    };
    let Some(to_seq) = to_seq else {
        return Err(state_failed_error(
            "NARRATIVE_DIALOGUE_STATE_MISSING_ARG",
            format,
            "missing required `--to <seq>` argument for `narrative-dialogue-state diff`",
        ));
    };

    let options = NarrativeDialogueStateDiffOptions {
        store_dir,
        from_seq,
        to_seq,
        fail_on_change,
        format,
        out_path,
    };
    let (_, rendered) = diff_narrative_dialogue_state_cli(&options)?;
    Ok(rendered)
}

fn run_audit_cli(args: &[String]) -> Result<String, HubError> {
    let format_hint = detect_requested_format(args);
    let mut store_dir: Option<PathBuf> = None;
    let mut format = NarrativeDialogueStateOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;

    let mut idx = 0_usize;
    while idx < args.len() {
        match args[idx].as_str() {
            "--help" | "-h" => return Ok(narrative_dialogue_state_usage_text()),
            "--store" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    state_failed_error(
                        "NARRATIVE_DIALOGUE_STATE_MISSING_ARG",
                        format_hint,
                        "missing value after `--store`",
                    )
                })?;
                store_dir = Some(PathBuf::from(value));
            }
            "--format" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    state_failed_error(
                        "NARRATIVE_DIALOGUE_STATE_MISSING_ARG",
                        format_hint,
                        "missing value after `--format`",
                    )
                })?;
                format = NarrativeDialogueStateOutputFormat::parse(value).map_err(|msg| {
                    state_failed_error("NARRATIVE_DIALOGUE_STATE_INVALID_ARG", format_hint, &msg)
                })?;
            }
            "--json" => format = NarrativeDialogueStateOutputFormat::Json,
            "--ron" => format = NarrativeDialogueStateOutputFormat::Ron,
            "--out" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    state_failed_error(
                        "NARRATIVE_DIALOGUE_STATE_MISSING_ARG",
                        format_hint,
                        "missing value after `--out`",
                    )
                })?;
                out_path = Some(PathBuf::from(value));
            }
            other if !other.starts_with('-') && store_dir.is_none() => {
                store_dir = Some(PathBuf::from(other));
            }
            other => {
                return Err(state_failed_error(
                    "NARRATIVE_DIALOGUE_STATE_UNKNOWN_ARG",
                    format_hint,
                    &format!("unexpected argument `{other}` for `narrative-dialogue-state audit`"),
                ));
            }
        }
        idx += 1;
    }

    let Some(store_dir) = store_dir else {
        return Err(state_failed_error(
            "NARRATIVE_DIALOGUE_STATE_MISSING_STORE",
            format,
            "missing store directory (pass `<store_dir>` or `--store <store_dir>`)",
        ));
    };

    let options = NarrativeDialogueStateAuditOptions {
        store_dir,
        format,
        out_path,
    };
    let (_, rendered) = audit_narrative_dialogue_state_cli(&options)?;
    Ok(rendered)
}

fn run_prune_cli(args: &[String]) -> Result<String, HubError> {
    let format_hint = detect_requested_format(args);
    let mut store_dir: Option<PathBuf> = None;
    let mut max_history = NARRATIVE_DIALOGUE_STATE_DEFAULT_MAX_HISTORY;
    let mut max_quarantine = NARRATIVE_DIALOGUE_STATE_DEFAULT_MAX_QUARANTINE;
    let mut clean_tmp = false;
    let mut dry_run = false;
    let mut format = NarrativeDialogueStateOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;

    let mut idx = 0_usize;
    while idx < args.len() {
        match args[idx].as_str() {
            "--help" | "-h" => return Ok(narrative_dialogue_state_usage_text()),
            "--store" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    state_failed_error(
                        "NARRATIVE_DIALOGUE_STATE_MISSING_ARG",
                        format_hint,
                        "missing value after `--store`",
                    )
                })?;
                store_dir = Some(PathBuf::from(value));
            }
            "--max-history" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    state_failed_error(
                        "NARRATIVE_DIALOGUE_STATE_MISSING_ARG",
                        format_hint,
                        "missing value after `--max-history`",
                    )
                })?;
                max_history = value.parse::<usize>().map_err(|_| {
                    state_failed_error(
                        "NARRATIVE_DIALOGUE_STATE_INVALID_ARG",
                        format_hint,
                        &format!("invalid `--max-history` value `{value}`"),
                    )
                })?;
            }
            "--max-quarantine" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    state_failed_error(
                        "NARRATIVE_DIALOGUE_STATE_MISSING_ARG",
                        format_hint,
                        "missing value after `--max-quarantine`",
                    )
                })?;
                max_quarantine = value.parse::<usize>().map_err(|_| {
                    state_failed_error(
                        "NARRATIVE_DIALOGUE_STATE_INVALID_ARG",
                        format_hint,
                        &format!("invalid `--max-quarantine` value `{value}`"),
                    )
                })?;
            }
            "--clean-tmp" => clean_tmp = true,
            "--dry-run" => dry_run = true,
            "--format" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    state_failed_error(
                        "NARRATIVE_DIALOGUE_STATE_MISSING_ARG",
                        format_hint,
                        "missing value after `--format`",
                    )
                })?;
                format = NarrativeDialogueStateOutputFormat::parse(value).map_err(|msg| {
                    state_failed_error("NARRATIVE_DIALOGUE_STATE_INVALID_ARG", format_hint, &msg)
                })?;
            }
            "--json" => format = NarrativeDialogueStateOutputFormat::Json,
            "--ron" => format = NarrativeDialogueStateOutputFormat::Ron,
            "--out" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    state_failed_error(
                        "NARRATIVE_DIALOGUE_STATE_MISSING_ARG",
                        format_hint,
                        "missing value after `--out`",
                    )
                })?;
                out_path = Some(PathBuf::from(value));
            }
            other if !other.starts_with('-') && store_dir.is_none() => {
                store_dir = Some(PathBuf::from(other));
            }
            other => {
                return Err(state_failed_error(
                    "NARRATIVE_DIALOGUE_STATE_UNKNOWN_ARG",
                    format_hint,
                    &format!("unexpected argument `{other}` for `narrative-dialogue-state prune`"),
                ));
            }
        }
        idx += 1;
    }

    let Some(store_dir) = store_dir else {
        return Err(state_failed_error(
            "NARRATIVE_DIALOGUE_STATE_MISSING_STORE",
            format,
            "missing store directory (pass `<store_dir>` or `--store <store_dir>`)",
        ));
    };

    let options = NarrativeDialogueStatePruneOptions {
        store_dir,
        max_history,
        max_quarantine,
        clean_tmp,
        dry_run,
        format,
        out_path,
    };
    let (_, rendered) = prune_narrative_dialogue_state_cli(&options)?;
    Ok(rendered)
}

fn detect_requested_format(args: &[String]) -> NarrativeDialogueStateOutputFormat {
    let mut format = NarrativeDialogueStateOutputFormat::Text;
    let mut idx = 0_usize;
    while idx < args.len() {
        match args[idx].as_str() {
            "--json" => format = NarrativeDialogueStateOutputFormat::Json,
            "--ron" => format = NarrativeDialogueStateOutputFormat::Ron,
            "--format" => {
                if let Some(val) = args.get(idx + 1)
                    && let Ok(parsed) = NarrativeDialogueStateOutputFormat::parse(val)
                {
                    format = parsed;
                }
                idx += 1;
            }
            _ => {}
        }
        idx += 1;
    }
    format
}

fn resolve_store_dir(path: &Path) -> PathBuf {
    let direct_active = path.join(NARRATIVE_DIALOGUE_STATE_ACTIVE_FILE_NAME);
    let direct_history = path.join(NARRATIVE_DIALOGUE_STATE_HISTORY_DIR_NAME);
    let direct_quarantine = path.join(NARRATIVE_DIALOGUE_STATE_QUARANTINE_DIR_NAME);
    if direct_active.exists() || direct_history.exists() || direct_quarantine.exists() {
        return path.to_path_buf();
    }
    let nested = path.join(NARRATIVE_DIALOGUE_STATE_STORE_DIR_NAME);
    if nested.exists() {
        return nested;
    }
    if path
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n == NARRATIVE_DIALOGUE_STATE_STORE_DIR_NAME)
    {
        return path.to_path_buf();
    }
    nested
}

fn backup_path_for(target: &Path) -> PathBuf {
    let mut os = target.as_os_str().to_os_string();
    os.push(NARRATIVE_DIALOGUE_STATE_BACKUP_SUFFIX);
    PathBuf::from(os)
}

fn read_and_validate_snapshot_file(
    path: &Path,
    expected_seq: Option<u64>,
) -> Result<NarrativeDialogueStateSnapshot, String> {
    let metadata = fs::metadata(path)
        .map_err(|err| format!("failed to stat `{}`: {err}", normalize_display_path(path)))?;
    if metadata.len() > NARRATIVE_DIALOGUE_STATE_MAX_PAYLOAD_BYTES as u64 {
        return Err(format!(
            "snapshot file `{}` size {} exceeds limit {NARRATIVE_DIALOGUE_STATE_MAX_PAYLOAD_BYTES}",
            normalize_display_path(path),
            metadata.len()
        ));
    }
    let text = fs::read_to_string(path)
        .map_err(|err| format!("failed to read `{}`: {err}", normalize_display_path(path)))?;
    let snapshot = parse_narrative_dialogue_state_snapshot_str(&text)?;
    if let Some(seq) = expected_seq
        && snapshot.snapshot_seq != seq
    {
        return Err(format!(
            "sequence mismatch in `{}`: filename expects seq {seq}, payload has seq {}",
            normalize_display_path(path),
            snapshot.snapshot_seq
        ));
    }
    Ok(snapshot)
}

fn list_sorted_file_names(dir: &Path) -> Result<Vec<String>, String> {
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut names = Vec::new();
    let entries = fs::read_dir(dir).map_err(|err| {
        format!(
            "failed to read dir `{}`: {err}",
            normalize_display_path(dir)
        )
    })?;
    for entry in entries {
        let entry = entry.map_err(|err| {
            format!(
                "failed to read dir entry in `{}`: {err}",
                normalize_display_path(dir)
            )
        })?;
        let file_type = entry.file_type().map_err(|err| {
            format!(
                "failed to inspect entry in `{}`: {err}",
                normalize_display_path(dir)
            )
        })?;
        if file_type.is_file() {
            names.push(entry.file_name().to_string_lossy().into_owned());
        }
    }
    names.sort();
    Ok(names)
}

fn collect_stale_tmp_files(store_dir: &Path) -> Result<Vec<String>, String> {
    let mut found = Vec::new();
    for name in list_sorted_file_names(store_dir)? {
        if name.ends_with(NARRATIVE_DIALOGUE_STATE_TEMP_SUFFIX) {
            found.push(name);
        }
    }
    let history_dir = store_dir.join(NARRATIVE_DIALOGUE_STATE_HISTORY_DIR_NAME);
    for name in list_sorted_file_names(&history_dir)? {
        if name.ends_with(NARRATIVE_DIALOGUE_STATE_TEMP_SUFFIX) {
            found.push(format!(
                "{NARRATIVE_DIALOGUE_STATE_HISTORY_DIR_NAME}/{name}"
            ));
        }
    }
    found.sort();
    Ok(found)
}

fn build_inspect_report(store_dir: &Path) -> Result<NarrativeDialogueStateInspectReport, String> {
    let active_path = store_dir.join(NARRATIVE_DIALOGUE_STATE_ACTIVE_FILE_NAME);
    let backup_path = backup_path_for(&active_path);
    let history_dir = store_dir.join(NARRATIVE_DIALOGUE_STATE_HISTORY_DIR_NAME);
    let quarantine_dir = store_dir.join(NARRATIVE_DIALOGUE_STATE_QUARANTINE_DIR_NAME);

    let mut issues = Vec::new();

    let active_exists = active_path.exists();
    let (active_valid, active_summary, active_error) = if active_exists {
        match read_and_validate_snapshot_file(&active_path, None) {
            Ok(snap) => (true, Some(snap.summary()), None),
            Err(err) => {
                issues.push(format!("active snapshot invalid: {err}"));
                (false, None, Some(err))
            }
        }
    } else {
        (false, None, None)
    };

    let backup_exists = backup_path.exists();
    let (backup_valid, backup_error) = if backup_exists {
        match read_and_validate_snapshot_file(&backup_path, None) {
            Ok(_) => (true, None),
            Err(err) => {
                issues.push(format!("backup snapshot invalid: {err}"));
                (false, Some(err))
            }
        }
    } else {
        (false, None)
    };

    let mut history_items = Vec::new();
    for name in list_sorted_file_names(&history_dir)? {
        if name.ends_with(NARRATIVE_DIALOGUE_STATE_TEMP_SUFFIX) {
            continue;
        }
        let path = history_dir.join(&name);
        if let Some(seq) = parse_narrative_dialogue_state_history_sequence(&name) {
            match read_and_validate_snapshot_file(&path, Some(seq)) {
                Ok(snap) => history_items.push(NarrativeDialogueStateHistoryItem {
                    sequence: seq,
                    file_name: name,
                    valid: true,
                    summary: Some(snap.summary()),
                    error: None,
                }),
                Err(err) => {
                    issues.push(format!("history seq {seq} (`{name}`) invalid: {err}"));
                    history_items.push(NarrativeDialogueStateHistoryItem {
                        sequence: seq,
                        file_name: name,
                        valid: false,
                        summary: None,
                        error: Some(err),
                    });
                }
            }
        } else {
            issues.push(format!("unexpected file in history dir: `{name}`"));
        }
    }
    history_items.sort_by_key(|item| item.sequence);

    let quarantine_files = list_sorted_file_names(&quarantine_dir)?;
    let stale_tmp_files = collect_stale_tmp_files(store_dir)?;

    let integrity_status = if !issues.is_empty() {
        NarrativeDialogueStateIntegrityStatus::Corrupted
    } else if !active_exists && history_items.is_empty() {
        NarrativeDialogueStateIntegrityStatus::Empty
    } else {
        NarrativeDialogueStateIntegrityStatus::Healthy
    };

    let mut report = NarrativeDialogueStateInspectReport {
        store_dir: normalize_display_path(store_dir),
        integrity_status,
        active_exists,
        active_valid,
        active_summary,
        active_error,
        backup_exists,
        backup_valid,
        backup_error,
        history_items,
        quarantine_files,
        stale_tmp_files,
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
) -> Result<(NarrativeDialogueStateVerifyReport, bool), String> {
    let active_path = store_dir.join(NARRATIVE_DIALOGUE_STATE_ACTIVE_FILE_NAME);
    let backup_path = backup_path_for(&active_path);
    let history_dir = store_dir.join(NARRATIVE_DIALOGUE_STATE_HISTORY_DIR_NAME);
    let quarantine_dir = store_dir.join(NARRATIVE_DIALOGUE_STATE_QUARANTINE_DIR_NAME);

    let mut checked_file_count = 0_usize;
    let mut valid_file_count = 0_usize;
    let mut failed_file_count = 0_usize;
    let mut issues = Vec::new();
    let mut warnings = Vec::new();
    let mut active_summary: Option<NarrativeDialogueStateSnapshotSummary> = None;
    let mut missing_target = false;

    if let Some(seq) = target_seq {
        let hist_path = history_dir.join(narrative_dialogue_state_history_file_name(seq));
        if hist_path.exists() {
            checked_file_count += 1;
            match read_and_validate_snapshot_file(&hist_path, Some(seq)) {
                Ok(snap) => {
                    valid_file_count += 1;
                    active_summary = Some(snap.summary());
                }
                Err(err) => {
                    failed_file_count += 1;
                    issues.push(format!("target seq {seq} verification failed: {err}"));
                }
            }
        } else if active_path.exists() {
            match read_and_validate_snapshot_file(&active_path, None) {
                Ok(snap) if snap.snapshot_seq == seq => {
                    checked_file_count += 1;
                    valid_file_count += 1;
                    active_summary = Some(snap.summary());
                }
                Ok(_) => {
                    missing_target = true;
                    issues.push(format!("requested snapshot seq {seq} not found"));
                }
                Err(err) => {
                    checked_file_count += 1;
                    failed_file_count += 1;
                    issues.push(format!(
                        "active snapshot invalid while searching seq {seq}: {err}"
                    ));
                }
            }
        } else {
            missing_target = true;
            issues.push(format!("requested snapshot seq {seq} not found"));
        }
    } else {
        if active_path.exists() {
            checked_file_count += 1;
            match read_and_validate_snapshot_file(&active_path, None) {
                Ok(snap) => {
                    valid_file_count += 1;
                    active_summary = Some(snap.summary());
                }
                Err(err) => {
                    failed_file_count += 1;
                    issues.push(format!("active snapshot invalid: {err}"));
                }
            }
        } else if strict {
            issues.push(String::from(
                "strict verify failed: active snapshot missing",
            ));
        }

        if backup_path.exists() {
            checked_file_count += 1;
            match read_and_validate_snapshot_file(&backup_path, None) {
                Ok(_) => valid_file_count += 1,
                Err(err) => {
                    failed_file_count += 1;
                    issues.push(format!("backup snapshot invalid: {err}"));
                }
            }
        }

        for name in list_sorted_file_names(&history_dir)? {
            if name.ends_with(NARRATIVE_DIALOGUE_STATE_TEMP_SUFFIX) {
                continue;
            }
            let path = history_dir.join(&name);
            if let Some(seq) = parse_narrative_dialogue_state_history_sequence(&name) {
                checked_file_count += 1;
                match read_and_validate_snapshot_file(&path, Some(seq)) {
                    Ok(_) => valid_file_count += 1,
                    Err(err) => {
                        failed_file_count += 1;
                        issues.push(format!("history seq {seq} (`{name}`) invalid: {err}"));
                    }
                }
            } else {
                failed_file_count += 1;
                issues.push(format!("unexpected file in history dir: `{name}`"));
            }
        }
    }

    let stale_tmp_files = collect_stale_tmp_files(store_dir)?;
    for tmp in &stale_tmp_files {
        let msg = format!("stale temp file present: `{tmp}`");
        if strict {
            issues.push(msg);
        } else {
            warnings.push(msg);
        }
    }

    let quarantine_files = list_sorted_file_names(&quarantine_dir)?;
    if !quarantine_files.is_empty() {
        let msg = format!(
            "quarantine directory contains {} file(s)",
            quarantine_files.len()
        );
        if strict {
            issues.push(msg);
        } else {
            warnings.push(msg);
        }
    }

    let verified = !missing_target && issues.is_empty();
    let integrity_status = if !issues.is_empty() {
        NarrativeDialogueStateIntegrityStatus::Corrupted
    } else if checked_file_count == 0 {
        NarrativeDialogueStateIntegrityStatus::Empty
    } else {
        NarrativeDialogueStateIntegrityStatus::Healthy
    };

    let mut report = NarrativeDialogueStateVerifyReport {
        store_dir: normalize_display_path(store_dir),
        strict,
        target_seq,
        verified,
        integrity_status,
        checked_file_count,
        valid_file_count,
        failed_file_count,
        active_summary,
        issues,
        warnings,
        report_blake3_hex: String::new(),
    };
    report.report_blake3_hex = compute_verify_report_digest(&report);
    Ok((report, missing_target))
}

fn load_snapshot_for_seq(
    store_dir: &Path,
    seq: u64,
    format: NarrativeDialogueStateOutputFormat,
) -> Result<NarrativeDialogueStateSnapshot, HubError> {
    let history_path = store_dir
        .join(NARRATIVE_DIALOGUE_STATE_HISTORY_DIR_NAME)
        .join(narrative_dialogue_state_history_file_name(seq));
    if history_path.exists() {
        return read_and_validate_snapshot_file(&history_path, Some(seq)).map_err(|msg| {
            state_corrupted_error("NARRATIVE_DIALOGUE_STATE_SNAPSHOT_CORRUPTED", format, &msg)
        });
    }
    let active_path = store_dir.join(NARRATIVE_DIALOGUE_STATE_ACTIVE_FILE_NAME);
    if active_path.exists() {
        match read_and_validate_snapshot_file(&active_path, None) {
            Ok(snap) if snap.snapshot_seq == seq => return Ok(snap),
            Ok(_) => {}
            Err(msg) => {
                return Err(state_corrupted_error(
                    "NARRATIVE_DIALOGUE_STATE_ACTIVE_CORRUPTED",
                    format,
                    &msg,
                ));
            }
        }
    }
    Err(state_not_found_error(
        "NARRATIVE_DIALOGUE_STATE_SEQ_NOT_FOUND",
        format,
        &format!(
            "snapshot sequence {seq} not found in store `{}`",
            normalize_display_path(store_dir)
        ),
    ))
}

fn build_audit_report(store_dir: &Path) -> Result<NarrativeDialogueStateAuditReport, String> {
    let active_path = store_dir.join(NARRATIVE_DIALOGUE_STATE_ACTIVE_FILE_NAME);
    let history_dir = store_dir.join(NARRATIVE_DIALOGUE_STATE_HISTORY_DIR_NAME);
    let quarantine_dir = store_dir.join(NARRATIVE_DIALOGUE_STATE_QUARANTINE_DIR_NAME);

    let mut issues = Vec::new();
    let active_summary = if active_path.exists() {
        match read_and_validate_snapshot_file(&active_path, None) {
            Ok(snap) => Some(snap.summary()),
            Err(err) => {
                issues.push(format!("active snapshot invalid: {err}"));
                None
            }
        }
    } else {
        None
    };

    let mut valid_snapshots: Vec<NarrativeDialogueStateSnapshot> = Vec::new();
    let mut history_count = 0_usize;
    let mut corrupted_history_count = 0_usize;

    for name in list_sorted_file_names(&history_dir)? {
        if name.ends_with(NARRATIVE_DIALOGUE_STATE_TEMP_SUFFIX) {
            continue;
        }
        let path = history_dir.join(&name);
        if let Some(seq) = parse_narrative_dialogue_state_history_sequence(&name) {
            history_count += 1;
            match read_and_validate_snapshot_file(&path, Some(seq)) {
                Ok(snap) => valid_snapshots.push(snap),
                Err(err) => {
                    corrupted_history_count += 1;
                    issues.push(format!("history seq {seq} (`{name}`) invalid: {err}"));
                }
            }
        } else {
            corrupted_history_count += 1;
            issues.push(format!("unexpected file in history dir: `{name}`"));
        }
    }
    valid_snapshots.sort_by_key(|s| s.snapshot_seq);

    let mut transitions = Vec::new();
    for pair in valid_snapshots.windows(2) {
        let before = &pair[0];
        let after = &pair[1];
        let diff = compute_narrative_dialogue_state_diff(before, after)?;
        let tick_regressed = after.sim_tick < before.sim_tick;
        if tick_regressed {
            issues.push(format!(
                "sim_tick regression between seq {} (tick {}) and seq {} (tick {})",
                before.snapshot_seq, before.sim_tick, after.snapshot_seq, after.sim_tick
            ));
        }
        let variable_change_count =
            diff.added_variable_count + diff.removed_variable_count + diff.modified_variable_count;
        transitions.push(NarrativeDialogueStateAuditTransition {
            from_seq: diff.from_seq,
            to_seq: diff.to_seq,
            from_sim_tick: diff.from_sim_tick,
            to_sim_tick: diff.to_sim_tick,
            tick_regressed,
            graph_changed: diff.graph_changed,
            chapter_changed: diff.chapter_changed,
            node_migrated: diff.node_migrated,
            locale_changed: diff.locale_changed,
            variable_change_count,
            diff_blake3_hex: diff.diff_blake3_hex,
        });
    }

    let quarantine_files = list_sorted_file_names(&quarantine_dir)?;
    let stale_tmp_files = collect_stale_tmp_files(store_dir)?;

    let integrity_status = if !issues.is_empty() {
        NarrativeDialogueStateIntegrityStatus::Corrupted
    } else if active_summary.is_none() && history_count == 0 {
        NarrativeDialogueStateIntegrityStatus::Empty
    } else {
        NarrativeDialogueStateIntegrityStatus::Healthy
    };

    let mut report = NarrativeDialogueStateAuditReport {
        store_dir: normalize_display_path(store_dir),
        integrity_status,
        active_summary,
        history_count,
        valid_history_count: valid_snapshots.len(),
        corrupted_history_count,
        quarantine_files,
        stale_tmp_files,
        transitions,
        issues,
        audit_blake3_hex: String::new(),
    };
    report.audit_blake3_hex = compute_audit_report_digest(&report);
    Ok(report)
}

fn execute_prune(
    store_dir: &Path,
    options: &NarrativeDialogueStatePruneOptions,
) -> Result<NarrativeDialogueStatePruneReport, String> {
    let active_path = store_dir.join(NARRATIVE_DIALOGUE_STATE_ACTIVE_FILE_NAME);
    let history_dir = store_dir.join(NARRATIVE_DIALOGUE_STATE_HISTORY_DIR_NAME);
    let quarantine_dir = store_dir.join(NARRATIVE_DIALOGUE_STATE_QUARANTINE_DIR_NAME);

    let protected_active_seq = if active_path.exists() {
        read_and_validate_snapshot_file(&active_path, None)
            .ok()
            .map(|snap| snap.snapshot_seq)
    } else {
        None
    };

    let mut history_entries: Vec<(u64, String)> = Vec::new();
    for name in list_sorted_file_names(&history_dir)? {
        if let Some(seq) = parse_narrative_dialogue_state_history_sequence(&name) {
            history_entries.push((seq, name));
        }
    }
    history_entries.sort_by_key(|(seq, _)| *seq);

    let mut pruned_history_files = Vec::new();
    let mut retained_history_count = history_entries.len();
    if history_entries.len() > options.max_history {
        let excess = history_entries.len() - options.max_history;
        for (seq, name) in history_entries.iter().take(excess) {
            if Some(*seq) == protected_active_seq {
                continue;
            }
            pruned_history_files.push(name.clone());
            if !options.dry_run {
                let target = history_dir.join(name);
                if target.exists() {
                    fs::remove_file(&target).map_err(|err| {
                        format!(
                            "failed to remove history file `{}`: {err}",
                            normalize_display_path(&target)
                        )
                    })?;
                }
            }
        }
        retained_history_count = history_entries.len() - pruned_history_files.len();
    }

    let quarantine_entries = list_sorted_file_names(&quarantine_dir)?;
    let mut pruned_quarantine_files = Vec::new();
    let mut retained_quarantine_count = quarantine_entries.len();
    if quarantine_entries.len() > options.max_quarantine {
        let excess = quarantine_entries.len() - options.max_quarantine;
        for name in quarantine_entries.iter().take(excess) {
            pruned_quarantine_files.push(name.clone());
            if !options.dry_run {
                let target = quarantine_dir.join(name);
                if target.exists() {
                    fs::remove_file(&target).map_err(|err| {
                        format!(
                            "failed to remove quarantine file `{}`: {err}",
                            normalize_display_path(&target)
                        )
                    })?;
                }
            }
        }
        retained_quarantine_count = quarantine_entries.len() - pruned_quarantine_files.len();
    }

    let mut cleaned_tmp_files = Vec::new();
    if options.clean_tmp {
        let tmp_files = collect_stale_tmp_files(store_dir)?;
        for rel in tmp_files {
            cleaned_tmp_files.push(rel.clone());
            if !options.dry_run {
                let target = store_dir.join(&rel);
                if target.exists() {
                    fs::remove_file(&target).map_err(|err| {
                        format!(
                            "failed to remove stale temp file `{}`: {err}",
                            normalize_display_path(&target)
                        )
                    })?;
                }
            }
        }
    }

    let mut report = NarrativeDialogueStatePruneReport {
        store_dir: normalize_display_path(store_dir),
        dry_run: options.dry_run,
        max_history: options.max_history,
        max_quarantine: options.max_quarantine,
        clean_tmp: options.clean_tmp,
        protected_active_seq,
        pruned_history_files,
        pruned_quarantine_files,
        cleaned_tmp_files,
        retained_history_count,
        retained_quarantine_count,
        report_blake3_hex: String::new(),
    };
    report.report_blake3_hex = compute_prune_report_digest(&report);
    Ok(report)
}

fn prune_history_files_internal(
    history_dir: &Path,
    max_history: usize,
    protected_seq: Option<u64>,
) -> Result<(), String> {
    let mut entries: Vec<(u64, String)> = Vec::new();
    for name in list_sorted_file_names(history_dir)? {
        if let Some(seq) = parse_narrative_dialogue_state_history_sequence(&name) {
            entries.push((seq, name));
        }
    }
    entries.sort_by_key(|(seq, _)| *seq);
    if entries.len() <= max_history {
        return Ok(());
    }
    let excess = entries.len() - max_history;
    for (seq, name) in entries.into_iter().take(excess) {
        if Some(seq) == protected_seq {
            continue;
        }
        let path = history_dir.join(&name);
        if path.exists() {
            fs::remove_file(&path).map_err(|err| {
                format!(
                    "failed to prune history file `{}`: {err}",
                    normalize_display_path(&path)
                )
            })?;
        }
    }
    Ok(())
}

fn write_report_file_atomic(out_path: &Path, rendered: &str) -> Result<(), String> {
    let mut normalized = String::with_capacity(rendered.len() + 1);
    for chunk in rendered.split('\r') {
        normalized.push_str(chunk);
    }
    if !normalized.ends_with('\n') {
        normalized.push('\n');
    }
    write_bytes_atomic(out_path, normalized.as_bytes())
}

fn write_bytes_atomic(target: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = target.parent()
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
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("output");
    let temp_name = format!(".{file_name}.{pid}.{counter}{NARRATIVE_DIALOGUE_STATE_TEMP_SUFFIX}");
    let temp_path = target.with_file_name(temp_name);

    let write_res = (|| -> Result<(), String> {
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
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&temp_path);
        return Err(err);
    }

    if let Err(err) = fs::rename(&temp_path, target) {
        let _ = fs::remove_file(&temp_path);
        return Err(format!(
            "failed to rename temp file `{}` to `{}`: {err}",
            normalize_display_path(&temp_path),
            normalize_display_path(target)
        ));
    }
    Ok(())
}

fn compute_diff_blake3_hex(diff: &NarrativeDialogueStateDiff) -> String {
    let mut scratch = Vec::with_capacity(512);
    scratch.extend_from_slice(NARRATIVE_DIALOGUE_STATE_DIFF_DIGEST_DOMAIN);
    encode_u64(&mut scratch, diff.from_seq);
    encode_u64(&mut scratch, diff.to_seq);
    encode_u64(&mut scratch, diff.from_sim_tick);
    encode_u64(&mut scratch, diff.to_sim_tick);
    encode_str(&mut scratch, &diff.from_graph_id);
    encode_str(&mut scratch, &diff.to_graph_id);
    scratch.push(u8::from(diff.graph_changed));
    encode_str(&mut scratch, &diff.from_chapter_id);
    encode_str(&mut scratch, &diff.to_chapter_id);
    scratch.push(u8::from(diff.chapter_changed));
    encode_str(&mut scratch, &diff.from_node_id);
    encode_str(&mut scratch, &diff.to_node_id);
    scratch.push(u8::from(diff.node_migrated));

    encode_len(&mut scratch, diff.newly_visited_nodes.len());
    for node in &diff.newly_visited_nodes {
        encode_str(&mut scratch, node);
    }
    encode_len(&mut scratch, diff.unvisited_nodes.len());
    for node in &diff.unvisited_nodes {
        encode_str(&mut scratch, node);
    }

    encode_str(&mut scratch, &diff.from_locale);
    encode_str(&mut scratch, &diff.to_locale);
    scratch.push(u8::from(diff.locale_changed));
    scratch.push(u8::from(diff.locale_fallback_chain_changed));

    encode_len(&mut scratch, diff.added_variable_count);
    encode_len(&mut scratch, diff.removed_variable_count);
    encode_len(&mut scratch, diff.modified_variable_count);
    encode_len(&mut scratch, diff.unchanged_variable_count);

    encode_len(&mut scratch, diff.variable_diffs.len());
    for item in &diff.variable_diffs {
        encode_str(&mut scratch, &item.key);
        scratch.push(item.kind.digest_tag());
        match &item.before {
            Some(v) => {
                scratch.push(1);
                encode_var_value(&mut scratch, v);
            }
            None => scratch.push(0),
        }
        match &item.after {
            Some(v) => {
                scratch.push(1);
                encode_var_value(&mut scratch, v);
            }
            None => scratch.push(0),
        }
    }

    encode_str(&mut scratch, &diff.from_state_blake3_hex);
    encode_str(&mut scratch, &diff.to_state_blake3_hex);

    blake3_hex(&scratch)
}

fn compute_inspect_report_digest(report: &NarrativeDialogueStateInspectReport) -> String {
    let mut scratch = Vec::with_capacity(512);
    scratch.extend_from_slice(NARRATIVE_DIALOGUE_STATE_CLI_REPORT_DIGEST_DOMAIN);
    encode_str(&mut scratch, "inspect");
    encode_str(&mut scratch, report.integrity_status.as_str());
    scratch.push(u8::from(report.active_exists));
    scratch.push(u8::from(report.active_valid));
    if let Some(summary) = &report.active_summary {
        scratch.push(1);
        encode_summary(&mut scratch, summary);
    } else {
        scratch.push(0);
    }
    scratch.push(u8::from(report.backup_exists));
    scratch.push(u8::from(report.backup_valid));
    encode_len(&mut scratch, report.history_items.len());
    for item in &report.history_items {
        encode_u64(&mut scratch, item.sequence);
        encode_str(&mut scratch, &item.file_name);
        scratch.push(u8::from(item.valid));
        if let Some(summary) = &item.summary {
            scratch.push(1);
            encode_summary(&mut scratch, summary);
        } else {
            scratch.push(0);
        }
    }
    encode_len(&mut scratch, report.quarantine_files.len());
    for name in &report.quarantine_files {
        encode_str(&mut scratch, name);
    }
    encode_len(&mut scratch, report.stale_tmp_files.len());
    for name in &report.stale_tmp_files {
        encode_str(&mut scratch, name);
    }
    encode_len(&mut scratch, report.issues.len());
    for issue in &report.issues {
        encode_str(&mut scratch, issue);
    }
    blake3_hex(&scratch)
}

fn compute_verify_report_digest(report: &NarrativeDialogueStateVerifyReport) -> String {
    let mut scratch = Vec::with_capacity(512);
    scratch.extend_from_slice(NARRATIVE_DIALOGUE_STATE_CLI_REPORT_DIGEST_DOMAIN);
    encode_str(&mut scratch, "verify");
    scratch.push(u8::from(report.strict));
    match report.target_seq {
        Some(seq) => {
            scratch.push(1);
            encode_u64(&mut scratch, seq);
        }
        None => scratch.push(0),
    }
    scratch.push(u8::from(report.verified));
    encode_str(&mut scratch, report.integrity_status.as_str());
    encode_len(&mut scratch, report.checked_file_count);
    encode_len(&mut scratch, report.valid_file_count);
    encode_len(&mut scratch, report.failed_file_count);
    if let Some(summary) = &report.active_summary {
        scratch.push(1);
        encode_summary(&mut scratch, summary);
    } else {
        scratch.push(0);
    }
    encode_len(&mut scratch, report.issues.len());
    for issue in &report.issues {
        encode_str(&mut scratch, issue);
    }
    encode_len(&mut scratch, report.warnings.len());
    for warn in &report.warnings {
        encode_str(&mut scratch, warn);
    }
    blake3_hex(&scratch)
}

fn compute_diff_report_digest(report: &NarrativeDialogueStateDiffReport) -> String {
    let mut scratch = Vec::with_capacity(256);
    scratch.extend_from_slice(NARRATIVE_DIALOGUE_STATE_CLI_REPORT_DIGEST_DOMAIN);
    encode_str(&mut scratch, "diff");
    scratch.push(u8::from(report.fail_on_change));
    scratch.push(u8::from(report.changed));
    encode_str(&mut scratch, &report.diff.diff_blake3_hex);
    blake3_hex(&scratch)
}

fn compute_audit_report_digest(report: &NarrativeDialogueStateAuditReport) -> String {
    let mut scratch = Vec::with_capacity(512);
    scratch.extend_from_slice(NARRATIVE_DIALOGUE_STATE_CLI_REPORT_DIGEST_DOMAIN);
    encode_str(&mut scratch, "audit");
    encode_str(&mut scratch, report.integrity_status.as_str());
    if let Some(summary) = &report.active_summary {
        scratch.push(1);
        encode_summary(&mut scratch, summary);
    } else {
        scratch.push(0);
    }
    encode_len(&mut scratch, report.history_count);
    encode_len(&mut scratch, report.valid_history_count);
    encode_len(&mut scratch, report.corrupted_history_count);
    encode_len(&mut scratch, report.transitions.len());
    for t in &report.transitions {
        encode_u64(&mut scratch, t.from_seq);
        encode_u64(&mut scratch, t.to_seq);
        encode_u64(&mut scratch, t.from_sim_tick);
        encode_u64(&mut scratch, t.to_sim_tick);
        scratch.push(u8::from(t.tick_regressed));
        encode_str(&mut scratch, &t.diff_blake3_hex);
    }
    encode_len(&mut scratch, report.quarantine_files.len());
    for name in &report.quarantine_files {
        encode_str(&mut scratch, name);
    }
    encode_len(&mut scratch, report.stale_tmp_files.len());
    for name in &report.stale_tmp_files {
        encode_str(&mut scratch, name);
    }
    encode_len(&mut scratch, report.issues.len());
    for issue in &report.issues {
        encode_str(&mut scratch, issue);
    }
    blake3_hex(&scratch)
}

fn compute_prune_report_digest(report: &NarrativeDialogueStatePruneReport) -> String {
    let mut scratch = Vec::with_capacity(256);
    scratch.extend_from_slice(NARRATIVE_DIALOGUE_STATE_CLI_REPORT_DIGEST_DOMAIN);
    encode_str(&mut scratch, "prune");
    scratch.push(u8::from(report.dry_run));
    encode_len(&mut scratch, report.max_history);
    encode_len(&mut scratch, report.max_quarantine);
    scratch.push(u8::from(report.clean_tmp));
    match report.protected_active_seq {
        Some(seq) => {
            scratch.push(1);
            encode_u64(&mut scratch, seq);
        }
        None => scratch.push(0),
    }
    encode_len(&mut scratch, report.pruned_history_files.len());
    for name in &report.pruned_history_files {
        encode_str(&mut scratch, name);
    }
    encode_len(&mut scratch, report.pruned_quarantine_files.len());
    for name in &report.pruned_quarantine_files {
        encode_str(&mut scratch, name);
    }
    encode_len(&mut scratch, report.cleaned_tmp_files.len());
    for name in &report.cleaned_tmp_files {
        encode_str(&mut scratch, name);
    }
    encode_len(&mut scratch, report.retained_history_count);
    encode_len(&mut scratch, report.retained_quarantine_count);
    blake3_hex(&scratch)
}

fn encode_summary(out: &mut Vec<u8>, summary: &NarrativeDialogueStateSnapshotSummary) {
    encode_u64(out, summary.snapshot_seq);
    encode_u64(out, summary.sim_tick);
    encode_str(out, &summary.graph_id);
    encode_str(out, &summary.chapter_id);
    encode_str(out, &summary.current_node_id);
    encode_str(out, &summary.active_locale);
    encode_str(out, &summary.state_blake3_hex);
    encode_str(out, &summary.content_blake3_hex);
}

fn encode_var_value(out: &mut Vec<u8>, value: &NarrativeDialogueVarValue) {
    out.push(value.digest_tag());
    match value {
        NarrativeDialogueVarValue::Int(v) | NarrativeDialogueVarValue::FixedPermille(v) => {
            encode_i64(out, *v);
        }
        NarrativeDialogueVarValue::Bool(b) => out.push(u8::from(*b)),
        NarrativeDialogueVarValue::Str(s) | NarrativeDialogueVarValue::Tag(s) => {
            encode_str(out, s);
        }
    }
}

fn encode_len(out: &mut Vec<u8>, len: usize) {
    encode_u64(out, u64::try_from(len).unwrap_or(u64::MAX));
}

fn encode_u32(out: &mut Vec<u8>, value: u32) {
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

fn blake3_hex(bytes: &[u8]) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(bytes);
    hash_to_hex(&hasher.finalize())
}

fn summary_to_json(summary: &NarrativeDialogueStateSnapshotSummary) -> JsonValue {
    let mut obj = BTreeMap::new();
    obj.insert(
        String::from("snapshot_seq"),
        JsonValue::U64(summary.snapshot_seq),
    );
    obj.insert(String::from("sim_tick"), JsonValue::U64(summary.sim_tick));
    obj.insert(
        String::from("graph_id"),
        JsonValue::string(summary.graph_id.as_str()),
    );
    obj.insert(
        String::from("chapter_id"),
        JsonValue::string(summary.chapter_id.as_str()),
    );
    obj.insert(
        String::from("current_node_id"),
        JsonValue::string(summary.current_node_id.as_str()),
    );
    obj.insert(
        String::from("visited_node_count"),
        JsonValue::U64(summary.visited_node_count as u64),
    );
    obj.insert(
        String::from("variable_count"),
        JsonValue::U64(summary.variable_count as u64),
    );
    obj.insert(
        String::from("active_locale"),
        JsonValue::string(summary.active_locale.as_str()),
    );
    obj.insert(
        String::from("fallback_locale_count"),
        JsonValue::U64(summary.fallback_locale_count as u64),
    );
    obj.insert(
        String::from("tag_count"),
        JsonValue::U64(summary.tag_count as u64),
    );
    obj.insert(
        String::from("metadata_count"),
        JsonValue::U64(summary.metadata_count as u64),
    );
    obj.insert(
        String::from("state_blake3_hex"),
        JsonValue::string(summary.state_blake3_hex.as_str()),
    );
    obj.insert(
        String::from("content_blake3_hex"),
        JsonValue::string(summary.content_blake3_hex.as_str()),
    );
    JsonValue::Object(obj)
}

fn render_inspect_report(
    report: &NarrativeDialogueStateInspectReport,
    format: NarrativeDialogueStateOutputFormat,
) -> String {
    match format {
        NarrativeDialogueStateOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(out, "narrative-dialogue-state inspect");
            let _ = writeln!(out, "store_dir: {}", report.store_dir);
            let _ = writeln!(
                out,
                "integrity_status: {}",
                report.integrity_status.as_str()
            );
            let _ = writeln!(
                out,
                "active: exists={} valid={}",
                report.active_exists, report.active_valid
            );
            if let Some(summary) = &report.active_summary {
                let _ = writeln!(
                    out,
                    "active_snapshot: seq={} tick={} graph={} chapter={} node={} locale={} visited={} vars={} state_blake3={}",
                    summary.snapshot_seq,
                    summary.sim_tick,
                    summary.graph_id,
                    summary.chapter_id,
                    summary.current_node_id,
                    summary.active_locale,
                    summary.visited_node_count,
                    summary.variable_count,
                    summary.state_blake3_hex
                );
            }
            if let Some(err) = &report.active_error {
                let _ = writeln!(out, "active_error: {err}");
            }
            let _ = writeln!(
                out,
                "backup: exists={} valid={}",
                report.backup_exists, report.backup_valid
            );
            let _ = writeln!(out, "history_count: {}", report.history_items.len());
            for item in &report.history_items {
                if let Some(summary) = &item.summary {
                    let _ = writeln!(
                        out,
                        "  history seq={} file={} valid=true tick={} node={} state_blake3={}",
                        item.sequence,
                        item.file_name,
                        summary.sim_tick,
                        summary.current_node_id,
                        summary.state_blake3_hex
                    );
                } else {
                    let _ = writeln!(
                        out,
                        "  history seq={} file={} valid=false error={}",
                        item.sequence,
                        item.file_name,
                        item.error.as_deref().unwrap_or("unknown")
                    );
                }
            }
            let _ = writeln!(out, "quarantine_count: {}", report.quarantine_files.len());
            let _ = writeln!(out, "stale_tmp_count: {}", report.stale_tmp_files.len());
            let _ = writeln!(out, "issue_count: {}", report.issues.len());
            for issue in &report.issues {
                let _ = writeln!(out, "  issue: {issue}");
            }
            let _ = write!(out, "report_blake3_hex: {}", report.report_blake3_hex);
            out
        }
        NarrativeDialogueStateOutputFormat::Json => {
            let exit_code =
                if report.integrity_status == NarrativeDialogueStateIntegrityStatus::Corrupted {
                    EXIT_NARRATIVE_DIALOGUE_STATE_CORRUPTED
                } else {
                    EXIT_OK
                };
            let mut obj = BTreeMap::new();
            obj.insert(
                String::from("schema_version"),
                JsonValue::U64(NARRATIVE_DIALOGUE_STATE_CLI_JSON_SCHEMA_VERSION),
            );
            obj.insert(
                String::from("command"),
                JsonValue::string("narrative-dialogue-state inspect"),
            );
            obj.insert(
                String::from("status"),
                JsonValue::string(
                    if report.integrity_status == NarrativeDialogueStateIntegrityStatus::Corrupted {
                        "corrupted"
                    } else {
                        "ok"
                    },
                ),
            );
            obj.insert(
                String::from("exit_code"),
                JsonValue::U64(u64::from(exit_code)),
            );
            obj.insert(
                String::from("store_dir"),
                JsonValue::string(report.store_dir.as_str()),
            );
            obj.insert(
                String::from("integrity_status"),
                JsonValue::string(report.integrity_status.as_str()),
            );
            obj.insert(
                String::from("active_exists"),
                JsonValue::Bool(report.active_exists),
            );
            obj.insert(
                String::from("active_valid"),
                JsonValue::Bool(report.active_valid),
            );
            obj.insert(
                String::from("active_summary"),
                report
                    .active_summary
                    .as_ref()
                    .map_or(JsonValue::Null, summary_to_json),
            );
            obj.insert(
                String::from("active_error"),
                report
                    .active_error
                    .as_deref()
                    .map_or(JsonValue::Null, JsonValue::string),
            );
            obj.insert(
                String::from("backup_exists"),
                JsonValue::Bool(report.backup_exists),
            );
            obj.insert(
                String::from("backup_valid"),
                JsonValue::Bool(report.backup_valid),
            );
            obj.insert(
                String::from("backup_error"),
                report
                    .backup_error
                    .as_deref()
                    .map_or(JsonValue::Null, JsonValue::string),
            );
            obj.insert(
                String::from("history_items"),
                JsonValue::Array(
                    report
                        .history_items
                        .iter()
                        .map(|item| {
                            let mut m = BTreeMap::new();
                            m.insert(String::from("sequence"), JsonValue::U64(item.sequence));
                            m.insert(
                                String::from("file_name"),
                                JsonValue::string(item.file_name.as_str()),
                            );
                            m.insert(String::from("valid"), JsonValue::Bool(item.valid));
                            m.insert(
                                String::from("summary"),
                                item.summary
                                    .as_ref()
                                    .map_or(JsonValue::Null, summary_to_json),
                            );
                            m.insert(
                                String::from("error"),
                                item.error
                                    .as_deref()
                                    .map_or(JsonValue::Null, JsonValue::string),
                            );
                            JsonValue::Object(m)
                        })
                        .collect(),
                ),
            );
            obj.insert(
                String::from("quarantine_files"),
                JsonValue::Array(
                    report
                        .quarantine_files
                        .iter()
                        .map(|s| JsonValue::string(s.as_str()))
                        .collect(),
                ),
            );
            obj.insert(
                String::from("stale_tmp_files"),
                JsonValue::Array(
                    report
                        .stale_tmp_files
                        .iter()
                        .map(|s| JsonValue::string(s.as_str()))
                        .collect(),
                ),
            );
            obj.insert(
                String::from("issues"),
                JsonValue::Array(
                    report
                        .issues
                        .iter()
                        .map(|s| JsonValue::string(s.as_str()))
                        .collect(),
                ),
            );
            obj.insert(
                String::from("report_blake3_hex"),
                JsonValue::string(report.report_blake3_hex.as_str()),
            );
            JsonValue::Object(obj).to_pretty_string()
        }
        NarrativeDialogueStateOutputFormat::Ron => {
            let mut out = String::new();
            out.push_str("(\n");
            let _ = writeln!(
                out,
                "  schema_version: {NARRATIVE_DIALOGUE_STATE_CLI_JSON_SCHEMA_VERSION},"
            );
            let _ = writeln!(out, "  command: \"narrative-dialogue-state inspect\",");
            let _ = writeln!(
                out,
                "  store_dir: \"{}\",",
                escape_ron_string(&report.store_dir)
            );
            let _ = writeln!(
                out,
                "  integrity_status: \"{}\",",
                report.integrity_status.as_str()
            );
            let _ = writeln!(out, "  active_exists: {},", report.active_exists);
            let _ = writeln!(out, "  active_valid: {},", report.active_valid);
            let _ = writeln!(out, "  backup_exists: {},", report.backup_exists);
            let _ = writeln!(out, "  backup_valid: {},", report.backup_valid);
            let _ = writeln!(out, "  history_count: {},", report.history_items.len());
            write_ron_string_slice(&mut out, "quarantine_files", &report.quarantine_files, 2);
            write_ron_string_slice(&mut out, "stale_tmp_files", &report.stale_tmp_files, 2);
            write_ron_string_slice(&mut out, "issues", &report.issues, 2);
            let _ = writeln!(
                out,
                "  report_blake3_hex: \"{}\",",
                escape_ron_string(&report.report_blake3_hex)
            );
            out.push(')');
            out
        }
    }
}

fn render_verify_report(
    report: &NarrativeDialogueStateVerifyReport,
    format: NarrativeDialogueStateOutputFormat,
) -> String {
    match format {
        NarrativeDialogueStateOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(out, "narrative-dialogue-state verify");
            let _ = writeln!(out, "store_dir: {}", report.store_dir);
            let _ = writeln!(out, "strict: {}", report.strict);
            if let Some(seq) = report.target_seq {
                let _ = writeln!(out, "target_seq: {seq}");
            }
            let _ = writeln!(out, "verified: {}", report.verified);
            let _ = writeln!(
                out,
                "integrity_status: {}",
                report.integrity_status.as_str()
            );
            let _ = writeln!(
                out,
                "files: checked={} valid={} failed={}",
                report.checked_file_count, report.valid_file_count, report.failed_file_count
            );
            for warn in &report.warnings {
                let _ = writeln!(out, "  warning: {warn}");
            }
            for issue in &report.issues {
                let _ = writeln!(out, "  issue: {issue}");
            }
            let _ = write!(out, "report_blake3_hex: {}", report.report_blake3_hex);
            out
        }
        NarrativeDialogueStateOutputFormat::Json => {
            let exit_code = if report.verified {
                EXIT_OK
            } else if report.target_seq.is_some()
                && report.checked_file_count == 0
                && !report.issues.is_empty()
            {
                EXIT_NARRATIVE_DIALOGUE_STATE_NOT_FOUND
            } else {
                EXIT_NARRATIVE_DIALOGUE_STATE_CORRUPTED
            };
            let mut obj = BTreeMap::new();
            obj.insert(
                String::from("schema_version"),
                JsonValue::U64(NARRATIVE_DIALOGUE_STATE_CLI_JSON_SCHEMA_VERSION),
            );
            obj.insert(
                String::from("command"),
                JsonValue::string("narrative-dialogue-state verify"),
            );
            obj.insert(
                String::from("status"),
                JsonValue::string(if report.verified { "ok" } else { "failed" }),
            );
            obj.insert(
                String::from("exit_code"),
                JsonValue::U64(u64::from(exit_code)),
            );
            obj.insert(
                String::from("store_dir"),
                JsonValue::string(report.store_dir.as_str()),
            );
            obj.insert(String::from("strict"), JsonValue::Bool(report.strict));
            obj.insert(
                String::from("target_seq"),
                report.target_seq.map_or(JsonValue::Null, JsonValue::U64),
            );
            obj.insert(String::from("verified"), JsonValue::Bool(report.verified));
            obj.insert(
                String::from("integrity_status"),
                JsonValue::string(report.integrity_status.as_str()),
            );
            obj.insert(
                String::from("checked_file_count"),
                JsonValue::U64(report.checked_file_count as u64),
            );
            obj.insert(
                String::from("valid_file_count"),
                JsonValue::U64(report.valid_file_count as u64),
            );
            obj.insert(
                String::from("failed_file_count"),
                JsonValue::U64(report.failed_file_count as u64),
            );
            obj.insert(
                String::from("active_summary"),
                report
                    .active_summary
                    .as_ref()
                    .map_or(JsonValue::Null, summary_to_json),
            );
            obj.insert(
                String::from("issues"),
                JsonValue::Array(
                    report
                        .issues
                        .iter()
                        .map(|s| JsonValue::string(s.as_str()))
                        .collect(),
                ),
            );
            obj.insert(
                String::from("warnings"),
                JsonValue::Array(
                    report
                        .warnings
                        .iter()
                        .map(|s| JsonValue::string(s.as_str()))
                        .collect(),
                ),
            );
            obj.insert(
                String::from("report_blake3_hex"),
                JsonValue::string(report.report_blake3_hex.as_str()),
            );
            JsonValue::Object(obj).to_pretty_string()
        }
        NarrativeDialogueStateOutputFormat::Ron => {
            let mut out = String::new();
            out.push_str("(\n");
            let _ = writeln!(
                out,
                "  schema_version: {NARRATIVE_DIALOGUE_STATE_CLI_JSON_SCHEMA_VERSION},"
            );
            let _ = writeln!(out, "  command: \"narrative-dialogue-state verify\",");
            let _ = writeln!(
                out,
                "  store_dir: \"{}\",",
                escape_ron_string(&report.store_dir)
            );
            let _ = writeln!(out, "  strict: {},", report.strict);
            match report.target_seq {
                Some(seq) => {
                    let _ = writeln!(out, "  target_seq: Some({seq}),");
                }
                None => {
                    let _ = writeln!(out, "  target_seq: None,");
                }
            }
            let _ = writeln!(out, "  verified: {},", report.verified);
            let _ = writeln!(
                out,
                "  integrity_status: \"{}\",",
                report.integrity_status.as_str()
            );
            let _ = writeln!(out, "  checked_file_count: {},", report.checked_file_count);
            let _ = writeln!(out, "  valid_file_count: {},", report.valid_file_count);
            let _ = writeln!(out, "  failed_file_count: {},", report.failed_file_count);
            write_ron_string_slice(&mut out, "issues", &report.issues, 2);
            write_ron_string_slice(&mut out, "warnings", &report.warnings, 2);
            let _ = writeln!(
                out,
                "  report_blake3_hex: \"{}\",",
                escape_ron_string(&report.report_blake3_hex)
            );
            out.push(')');
            out
        }
    }
}

fn render_diff_report(
    report: &NarrativeDialogueStateDiffReport,
    format: NarrativeDialogueStateOutputFormat,
) -> String {
    let d = &report.diff;
    match format {
        NarrativeDialogueStateOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(out, "narrative-dialogue-state diff");
            let _ = writeln!(out, "store_dir: {}", report.store_dir);
            let _ = writeln!(
                out,
                "range: seq {} (tick {}) -> seq {} (tick {})",
                d.from_seq, d.from_sim_tick, d.to_seq, d.to_sim_tick
            );
            let _ = writeln!(out, "changed: {}", report.changed);
            let _ = writeln!(
                out,
                "graph: {} -> {} (changed={})",
                d.from_graph_id, d.to_graph_id, d.graph_changed
            );
            let _ = writeln!(
                out,
                "chapter: {} -> {} (changed={})",
                d.from_chapter_id, d.to_chapter_id, d.chapter_changed
            );
            let _ = writeln!(
                out,
                "node: {} -> {} (migrated={})",
                d.from_node_id, d.to_node_id, d.node_migrated
            );
            let _ = writeln!(
                out,
                "locale: {} -> {} (changed={}, fallback_changed={})",
                d.from_locale, d.to_locale, d.locale_changed, d.locale_fallback_chain_changed
            );
            let _ = writeln!(
                out,
                "visited_nodes: newly_visited={} unvisited={}",
                d.newly_visited_nodes.len(),
                d.unvisited_nodes.len()
            );
            let _ = writeln!(
                out,
                "variables: added={} removed={} modified={} unchanged={}",
                d.added_variable_count,
                d.removed_variable_count,
                d.modified_variable_count,
                d.unchanged_variable_count
            );
            for item in &d.variable_diffs {
                let before_s = item.before.as_ref().map_or_else(
                    || String::from("<none>"),
                    NarrativeDialogueVarValue::to_text_inline,
                );
                let after_s = item.after.as_ref().map_or_else(
                    || String::from("<none>"),
                    NarrativeDialogueVarValue::to_text_inline,
                );
                let _ = writeln!(
                    out,
                    "  var [{}] {}: {} -> {}",
                    item.kind.as_str(),
                    item.key,
                    before_s,
                    after_s
                );
            }
            let _ = writeln!(out, "diff_blake3_hex: {}", d.diff_blake3_hex);
            let _ = write!(out, "report_blake3_hex: {}", report.report_blake3_hex);
            out
        }
        NarrativeDialogueStateOutputFormat::Json => {
            let exit_code = if report.fail_on_change && report.changed {
                EXIT_NARRATIVE_DIALOGUE_STATE_CORRUPTED
            } else {
                EXIT_OK
            };
            let mut obj = BTreeMap::new();
            obj.insert(
                String::from("schema_version"),
                JsonValue::U64(NARRATIVE_DIALOGUE_STATE_CLI_JSON_SCHEMA_VERSION),
            );
            obj.insert(
                String::from("command"),
                JsonValue::string("narrative-dialogue-state diff"),
            );
            obj.insert(
                String::from("status"),
                JsonValue::string(if report.fail_on_change && report.changed {
                    "changed"
                } else {
                    "ok"
                }),
            );
            obj.insert(
                String::from("exit_code"),
                JsonValue::U64(u64::from(exit_code)),
            );
            obj.insert(
                String::from("store_dir"),
                JsonValue::string(report.store_dir.as_str()),
            );
            obj.insert(
                String::from("fail_on_change"),
                JsonValue::Bool(report.fail_on_change),
            );
            obj.insert(String::from("changed"), JsonValue::Bool(report.changed));

            let mut diff_obj = BTreeMap::new();
            diff_obj.insert(String::from("from_seq"), JsonValue::U64(d.from_seq));
            diff_obj.insert(String::from("to_seq"), JsonValue::U64(d.to_seq));
            diff_obj.insert(
                String::from("from_sim_tick"),
                JsonValue::U64(d.from_sim_tick),
            );
            diff_obj.insert(String::from("to_sim_tick"), JsonValue::U64(d.to_sim_tick));
            diff_obj.insert(
                String::from("from_graph_id"),
                JsonValue::string(d.from_graph_id.as_str()),
            );
            diff_obj.insert(
                String::from("to_graph_id"),
                JsonValue::string(d.to_graph_id.as_str()),
            );
            diff_obj.insert(
                String::from("graph_changed"),
                JsonValue::Bool(d.graph_changed),
            );
            diff_obj.insert(
                String::from("from_chapter_id"),
                JsonValue::string(d.from_chapter_id.as_str()),
            );
            diff_obj.insert(
                String::from("to_chapter_id"),
                JsonValue::string(d.to_chapter_id.as_str()),
            );
            diff_obj.insert(
                String::from("chapter_changed"),
                JsonValue::Bool(d.chapter_changed),
            );
            diff_obj.insert(
                String::from("from_node_id"),
                JsonValue::string(d.from_node_id.as_str()),
            );
            diff_obj.insert(
                String::from("to_node_id"),
                JsonValue::string(d.to_node_id.as_str()),
            );
            diff_obj.insert(
                String::from("node_migrated"),
                JsonValue::Bool(d.node_migrated),
            );
            diff_obj.insert(
                String::from("newly_visited_nodes"),
                JsonValue::Array(
                    d.newly_visited_nodes
                        .iter()
                        .map(|s| JsonValue::string(s.as_str()))
                        .collect(),
                ),
            );
            diff_obj.insert(
                String::from("unvisited_nodes"),
                JsonValue::Array(
                    d.unvisited_nodes
                        .iter()
                        .map(|s| JsonValue::string(s.as_str()))
                        .collect(),
                ),
            );
            diff_obj.insert(
                String::from("from_locale"),
                JsonValue::string(d.from_locale.as_str()),
            );
            diff_obj.insert(
                String::from("to_locale"),
                JsonValue::string(d.to_locale.as_str()),
            );
            diff_obj.insert(
                String::from("locale_changed"),
                JsonValue::Bool(d.locale_changed),
            );
            diff_obj.insert(
                String::from("locale_fallback_chain_changed"),
                JsonValue::Bool(d.locale_fallback_chain_changed),
            );
            diff_obj.insert(
                String::from("added_variable_count"),
                JsonValue::U64(d.added_variable_count as u64),
            );
            diff_obj.insert(
                String::from("removed_variable_count"),
                JsonValue::U64(d.removed_variable_count as u64),
            );
            diff_obj.insert(
                String::from("modified_variable_count"),
                JsonValue::U64(d.modified_variable_count as u64),
            );
            diff_obj.insert(
                String::from("unchanged_variable_count"),
                JsonValue::U64(d.unchanged_variable_count as u64),
            );
            diff_obj.insert(
                String::from("variable_diffs"),
                JsonValue::Array(
                    d.variable_diffs
                        .iter()
                        .map(|v| {
                            let mut vm = BTreeMap::new();
                            vm.insert(String::from("key"), JsonValue::string(v.key.as_str()));
                            vm.insert(String::from("kind"), JsonValue::string(v.kind.as_str()));
                            vm.insert(
                                String::from("before"),
                                v.before.as_ref().map_or(
                                    JsonValue::Null,
                                    NarrativeDialogueVarValue::to_json_value,
                                ),
                            );
                            vm.insert(
                                String::from("after"),
                                v.after.as_ref().map_or(
                                    JsonValue::Null,
                                    NarrativeDialogueVarValue::to_json_value,
                                ),
                            );
                            JsonValue::Object(vm)
                        })
                        .collect(),
                ),
            );
            diff_obj.insert(
                String::from("from_state_blake3_hex"),
                JsonValue::string(d.from_state_blake3_hex.as_str()),
            );
            diff_obj.insert(
                String::from("to_state_blake3_hex"),
                JsonValue::string(d.to_state_blake3_hex.as_str()),
            );
            diff_obj.insert(
                String::from("diff_blake3_hex"),
                JsonValue::string(d.diff_blake3_hex.as_str()),
            );
            obj.insert(String::from("diff"), JsonValue::Object(diff_obj));
            obj.insert(
                String::from("report_blake3_hex"),
                JsonValue::string(report.report_blake3_hex.as_str()),
            );
            JsonValue::Object(obj).to_pretty_string()
        }
        NarrativeDialogueStateOutputFormat::Ron => {
            let mut out = String::new();
            out.push_str("(\n");
            let _ = writeln!(
                out,
                "  schema_version: {NARRATIVE_DIALOGUE_STATE_CLI_JSON_SCHEMA_VERSION},"
            );
            let _ = writeln!(out, "  command: \"narrative-dialogue-state diff\",");
            let _ = writeln!(
                out,
                "  store_dir: \"{}\",",
                escape_ron_string(&report.store_dir)
            );
            let _ = writeln!(out, "  fail_on_change: {},", report.fail_on_change);
            let _ = writeln!(out, "  changed: {},", report.changed);
            let _ = writeln!(out, "  from_seq: {},", d.from_seq);
            let _ = writeln!(out, "  to_seq: {},", d.to_seq);
            let _ = writeln!(out, "  graph_changed: {},", d.graph_changed);
            let _ = writeln!(out, "  chapter_changed: {},", d.chapter_changed);
            let _ = writeln!(out, "  node_migrated: {},", d.node_migrated);
            let _ = writeln!(out, "  locale_changed: {},", d.locale_changed);
            let _ = writeln!(out, "  added_variable_count: {},", d.added_variable_count);
            let _ = writeln!(
                out,
                "  removed_variable_count: {},",
                d.removed_variable_count
            );
            let _ = writeln!(
                out,
                "  modified_variable_count: {},",
                d.modified_variable_count
            );
            let _ = writeln!(
                out,
                "  unchanged_variable_count: {},",
                d.unchanged_variable_count
            );
            let _ = writeln!(
                out,
                "  diff_blake3_hex: \"{}\",",
                escape_ron_string(&d.diff_blake3_hex)
            );
            let _ = writeln!(
                out,
                "  report_blake3_hex: \"{}\",",
                escape_ron_string(&report.report_blake3_hex)
            );
            out.push(')');
            out
        }
    }
}

fn render_audit_report(
    report: &NarrativeDialogueStateAuditReport,
    format: NarrativeDialogueStateOutputFormat,
) -> String {
    match format {
        NarrativeDialogueStateOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(out, "narrative-dialogue-state audit");
            let _ = writeln!(out, "store_dir: {}", report.store_dir);
            let _ = writeln!(
                out,
                "integrity_status: {}",
                report.integrity_status.as_str()
            );
            let _ = writeln!(
                out,
                "history: total={} valid={} corrupted={}",
                report.history_count, report.valid_history_count, report.corrupted_history_count
            );
            let _ = writeln!(out, "transitions: {}", report.transitions.len());
            for t in &report.transitions {
                let _ = writeln!(
                    out,
                    "  seq {} -> {} (tick {} -> {}, regressed={}, node_migrated={}, var_changes={}, diff={})",
                    t.from_seq,
                    t.to_seq,
                    t.from_sim_tick,
                    t.to_sim_tick,
                    t.tick_regressed,
                    t.node_migrated,
                    t.variable_change_count,
                    t.diff_blake3_hex
                );
            }
            let _ = writeln!(out, "quarantine_count: {}", report.quarantine_files.len());
            let _ = writeln!(out, "stale_tmp_count: {}", report.stale_tmp_files.len());
            for issue in &report.issues {
                let _ = writeln!(out, "  issue: {issue}");
            }
            let _ = write!(out, "audit_blake3_hex: {}", report.audit_blake3_hex);
            out
        }
        NarrativeDialogueStateOutputFormat::Json => {
            let exit_code =
                if report.integrity_status == NarrativeDialogueStateIntegrityStatus::Corrupted {
                    EXIT_NARRATIVE_DIALOGUE_STATE_CORRUPTED
                } else {
                    EXIT_OK
                };
            let mut obj = BTreeMap::new();
            obj.insert(
                String::from("schema_version"),
                JsonValue::U64(NARRATIVE_DIALOGUE_STATE_CLI_JSON_SCHEMA_VERSION),
            );
            obj.insert(
                String::from("command"),
                JsonValue::string("narrative-dialogue-state audit"),
            );
            obj.insert(
                String::from("status"),
                JsonValue::string(
                    if report.integrity_status == NarrativeDialogueStateIntegrityStatus::Corrupted {
                        "corrupted"
                    } else {
                        "ok"
                    },
                ),
            );
            obj.insert(
                String::from("exit_code"),
                JsonValue::U64(u64::from(exit_code)),
            );
            obj.insert(
                String::from("store_dir"),
                JsonValue::string(report.store_dir.as_str()),
            );
            obj.insert(
                String::from("integrity_status"),
                JsonValue::string(report.integrity_status.as_str()),
            );
            obj.insert(
                String::from("active_summary"),
                report
                    .active_summary
                    .as_ref()
                    .map_or(JsonValue::Null, summary_to_json),
            );
            obj.insert(
                String::from("history_count"),
                JsonValue::U64(report.history_count as u64),
            );
            obj.insert(
                String::from("valid_history_count"),
                JsonValue::U64(report.valid_history_count as u64),
            );
            obj.insert(
                String::from("corrupted_history_count"),
                JsonValue::U64(report.corrupted_history_count as u64),
            );
            obj.insert(
                String::from("transitions"),
                JsonValue::Array(
                    report
                        .transitions
                        .iter()
                        .map(|t| {
                            let mut tm = BTreeMap::new();
                            tm.insert(String::from("from_seq"), JsonValue::U64(t.from_seq));
                            tm.insert(String::from("to_seq"), JsonValue::U64(t.to_seq));
                            tm.insert(
                                String::from("from_sim_tick"),
                                JsonValue::U64(t.from_sim_tick),
                            );
                            tm.insert(String::from("to_sim_tick"), JsonValue::U64(t.to_sim_tick));
                            tm.insert(
                                String::from("tick_regressed"),
                                JsonValue::Bool(t.tick_regressed),
                            );
                            tm.insert(
                                String::from("graph_changed"),
                                JsonValue::Bool(t.graph_changed),
                            );
                            tm.insert(
                                String::from("chapter_changed"),
                                JsonValue::Bool(t.chapter_changed),
                            );
                            tm.insert(
                                String::from("node_migrated"),
                                JsonValue::Bool(t.node_migrated),
                            );
                            tm.insert(
                                String::from("locale_changed"),
                                JsonValue::Bool(t.locale_changed),
                            );
                            tm.insert(
                                String::from("variable_change_count"),
                                JsonValue::U64(t.variable_change_count as u64),
                            );
                            tm.insert(
                                String::from("diff_blake3_hex"),
                                JsonValue::string(t.diff_blake3_hex.as_str()),
                            );
                            JsonValue::Object(tm)
                        })
                        .collect(),
                ),
            );
            obj.insert(
                String::from("quarantine_files"),
                JsonValue::Array(
                    report
                        .quarantine_files
                        .iter()
                        .map(|s| JsonValue::string(s.as_str()))
                        .collect(),
                ),
            );
            obj.insert(
                String::from("stale_tmp_files"),
                JsonValue::Array(
                    report
                        .stale_tmp_files
                        .iter()
                        .map(|s| JsonValue::string(s.as_str()))
                        .collect(),
                ),
            );
            obj.insert(
                String::from("issues"),
                JsonValue::Array(
                    report
                        .issues
                        .iter()
                        .map(|s| JsonValue::string(s.as_str()))
                        .collect(),
                ),
            );
            obj.insert(
                String::from("audit_blake3_hex"),
                JsonValue::string(report.audit_blake3_hex.as_str()),
            );
            JsonValue::Object(obj).to_pretty_string()
        }
        NarrativeDialogueStateOutputFormat::Ron => {
            let mut out = String::new();
            out.push_str("(\n");
            let _ = writeln!(
                out,
                "  schema_version: {NARRATIVE_DIALOGUE_STATE_CLI_JSON_SCHEMA_VERSION},"
            );
            let _ = writeln!(out, "  command: \"narrative-dialogue-state audit\",");
            let _ = writeln!(
                out,
                "  store_dir: \"{}\",",
                escape_ron_string(&report.store_dir)
            );
            let _ = writeln!(
                out,
                "  integrity_status: \"{}\",",
                report.integrity_status.as_str()
            );
            let _ = writeln!(out, "  history_count: {},", report.history_count);
            let _ = writeln!(
                out,
                "  valid_history_count: {},",
                report.valid_history_count
            );
            let _ = writeln!(
                out,
                "  corrupted_history_count: {},",
                report.corrupted_history_count
            );
            let _ = writeln!(out, "  transition_count: {},", report.transitions.len());
            write_ron_string_slice(&mut out, "quarantine_files", &report.quarantine_files, 2);
            write_ron_string_slice(&mut out, "stale_tmp_files", &report.stale_tmp_files, 2);
            write_ron_string_slice(&mut out, "issues", &report.issues, 2);
            let _ = writeln!(
                out,
                "  audit_blake3_hex: \"{}\",",
                escape_ron_string(&report.audit_blake3_hex)
            );
            out.push(')');
            out
        }
    }
}

fn render_prune_report(
    report: &NarrativeDialogueStatePruneReport,
    format: NarrativeDialogueStateOutputFormat,
) -> String {
    match format {
        NarrativeDialogueStateOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(out, "narrative-dialogue-state prune");
            let _ = writeln!(out, "store_dir: {}", report.store_dir);
            let _ = writeln!(out, "dry_run: {}", report.dry_run);
            let _ = writeln!(
                out,
                "limits: max_history={} max_quarantine={} clean_tmp={}",
                report.max_history, report.max_quarantine, report.clean_tmp
            );
            if let Some(seq) = report.protected_active_seq {
                let _ = writeln!(out, "protected_active_seq: {seq}");
            }
            let _ = writeln!(
                out,
                "pruned: history={} quarantine={} tmp={}",
                report.pruned_history_files.len(),
                report.pruned_quarantine_files.len(),
                report.cleaned_tmp_files.len()
            );
            let _ = writeln!(
                out,
                "retained: history={} quarantine={}",
                report.retained_history_count, report.retained_quarantine_count
            );
            let _ = write!(out, "report_blake3_hex: {}", report.report_blake3_hex);
            out
        }
        NarrativeDialogueStateOutputFormat::Json => {
            let mut obj = BTreeMap::new();
            obj.insert(
                String::from("schema_version"),
                JsonValue::U64(NARRATIVE_DIALOGUE_STATE_CLI_JSON_SCHEMA_VERSION),
            );
            obj.insert(
                String::from("command"),
                JsonValue::string("narrative-dialogue-state prune"),
            );
            obj.insert(String::from("status"), JsonValue::string("ok"));
            obj.insert(
                String::from("exit_code"),
                JsonValue::U64(u64::from(EXIT_OK)),
            );
            obj.insert(
                String::from("store_dir"),
                JsonValue::string(report.store_dir.as_str()),
            );
            obj.insert(String::from("dry_run"), JsonValue::Bool(report.dry_run));
            obj.insert(
                String::from("max_history"),
                JsonValue::U64(report.max_history as u64),
            );
            obj.insert(
                String::from("max_quarantine"),
                JsonValue::U64(report.max_quarantine as u64),
            );
            obj.insert(String::from("clean_tmp"), JsonValue::Bool(report.clean_tmp));
            obj.insert(
                String::from("protected_active_seq"),
                report
                    .protected_active_seq
                    .map_or(JsonValue::Null, JsonValue::U64),
            );
            obj.insert(
                String::from("pruned_history_files"),
                JsonValue::Array(
                    report
                        .pruned_history_files
                        .iter()
                        .map(|s| JsonValue::string(s.as_str()))
                        .collect(),
                ),
            );
            obj.insert(
                String::from("pruned_quarantine_files"),
                JsonValue::Array(
                    report
                        .pruned_quarantine_files
                        .iter()
                        .map(|s| JsonValue::string(s.as_str()))
                        .collect(),
                ),
            );
            obj.insert(
                String::from("cleaned_tmp_files"),
                JsonValue::Array(
                    report
                        .cleaned_tmp_files
                        .iter()
                        .map(|s| JsonValue::string(s.as_str()))
                        .collect(),
                ),
            );
            obj.insert(
                String::from("retained_history_count"),
                JsonValue::U64(report.retained_history_count as u64),
            );
            obj.insert(
                String::from("retained_quarantine_count"),
                JsonValue::U64(report.retained_quarantine_count as u64),
            );
            obj.insert(
                String::from("report_blake3_hex"),
                JsonValue::string(report.report_blake3_hex.as_str()),
            );
            JsonValue::Object(obj).to_pretty_string()
        }
        NarrativeDialogueStateOutputFormat::Ron => {
            let mut out = String::new();
            out.push_str("(\n");
            let _ = writeln!(
                out,
                "  schema_version: {NARRATIVE_DIALOGUE_STATE_CLI_JSON_SCHEMA_VERSION},"
            );
            let _ = writeln!(out, "  command: \"narrative-dialogue-state prune\",");
            let _ = writeln!(
                out,
                "  store_dir: \"{}\",",
                escape_ron_string(&report.store_dir)
            );
            let _ = writeln!(out, "  dry_run: {},", report.dry_run);
            let _ = writeln!(out, "  max_history: {},", report.max_history);
            let _ = writeln!(out, "  max_quarantine: {},", report.max_quarantine);
            let _ = writeln!(out, "  clean_tmp: {},", report.clean_tmp);
            write_ron_string_slice(
                &mut out,
                "pruned_history_files",
                &report.pruned_history_files,
                2,
            );
            write_ron_string_slice(
                &mut out,
                "pruned_quarantine_files",
                &report.pruned_quarantine_files,
                2,
            );
            write_ron_string_slice(&mut out, "cleaned_tmp_files", &report.cleaned_tmp_files, 2);
            let _ = writeln!(
                out,
                "  retained_history_count: {},",
                report.retained_history_count
            );
            let _ = writeln!(
                out,
                "  retained_quarantine_count: {},",
                report.retained_quarantine_count
            );
            let _ = writeln!(
                out,
                "  report_blake3_hex: \"{}\",",
                escape_ron_string(&report.report_blake3_hex)
            );
            out.push(')');
            out
        }
    }
}

fn state_corrupted_error(
    code: &'static str,
    format: NarrativeDialogueStateOutputFormat,
    message: &str,
) -> HubError {
    HubError::NarrativeDialogueStateCorrupted {
        code,
        report: format_error_payload(
            code,
            EXIT_NARRATIVE_DIALOGUE_STATE_CORRUPTED,
            format,
            message,
        ),
    }
}

fn state_not_found_error(
    code: &'static str,
    format: NarrativeDialogueStateOutputFormat,
    message: &str,
) -> HubError {
    HubError::NarrativeDialogueStateNotFound {
        code,
        report: format_error_payload(
            code,
            EXIT_NARRATIVE_DIALOGUE_STATE_NOT_FOUND,
            format,
            message,
        ),
    }
}

fn state_failed_error(
    code: &'static str,
    format: NarrativeDialogueStateOutputFormat,
    message: &str,
) -> HubError {
    HubError::NarrativeDialogueStateFailed {
        code,
        report: format_error_payload(code, EXIT_NARRATIVE_DIALOGUE_STATE_FAILED, format, message),
    }
}

fn format_error_payload(
    code: &'static str,
    exit_code: u8,
    format: NarrativeDialogueStateOutputFormat,
    message: &str,
) -> String {
    match format {
        NarrativeDialogueStateOutputFormat::Json => {
            let mut obj = BTreeMap::new();
            obj.insert(
                String::from("schema_version"),
                JsonValue::U64(NARRATIVE_DIALOGUE_STATE_CLI_JSON_SCHEMA_VERSION),
            );
            obj.insert(
                String::from("command"),
                JsonValue::string("narrative-dialogue-state"),
            );
            obj.insert(String::from("status"), JsonValue::string("failed"));
            obj.insert(String::from("error_code"), JsonValue::string(code));
            obj.insert(
                String::from("exit_code"),
                JsonValue::U64(u64::from(exit_code)),
            );
            obj.insert(String::from("message"), JsonValue::string(message));
            JsonValue::Object(obj).to_pretty_string()
        }
        NarrativeDialogueStateOutputFormat::Ron => format!(
            "(\n  schema_version: {NARRATIVE_DIALOGUE_STATE_CLI_JSON_SCHEMA_VERSION},\n  command: \"narrative-dialogue-state\",\n  status: \"failed\",\n  error_code: \"{code}\",\n  exit_code: {exit_code},\n  message: \"{}\",\n)",
            escape_ron_string(message)
        ),
        NarrativeDialogueStateOutputFormat::Text => format!("[{code}] {message}"),
    }
}

fn escape_ron_string(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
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
    out
}

fn write_ron_string_set(out: &mut String, field: &str, set: &BTreeSet<String>, indent: usize) {
    let pad = " ".repeat(indent);
    if set.is_empty() {
        let _ = writeln!(out, "{pad}{field}: [],");
        return;
    }
    let _ = writeln!(out, "{pad}{field}: [");
    let inner = " ".repeat(indent + 2);
    for item in set {
        let _ = writeln!(out, "{inner}\"{}\",", escape_ron_string(item));
    }
    let _ = writeln!(out, "{pad}],");
}

fn write_ron_string_slice(out: &mut String, field: &str, slice: &[String], indent: usize) {
    let pad = " ".repeat(indent);
    if slice.is_empty() {
        let _ = writeln!(out, "{pad}{field}: [],");
        return;
    }
    let _ = writeln!(out, "{pad}{field}: [");
    let inner = " ".repeat(indent + 2);
    for item in slice {
        let _ = writeln!(out, "{inner}\"{}\",", escape_ron_string(item));
    }
    let _ = writeln!(out, "{pad}],");
}

fn write_ron_string_map(
    out: &mut String,
    field: &str,
    map: &BTreeMap<String, String>,
    indent: usize,
) {
    let pad = " ".repeat(indent);
    if map.is_empty() {
        let _ = writeln!(out, "{pad}{field}: {{}},");
        return;
    }
    let _ = writeln!(out, "{pad}{field}: {{");
    let inner = " ".repeat(indent + 2);
    for (k, v) in map {
        let _ = writeln!(
            out,
            "{inner}\"{}\": \"{}\",",
            escape_ron_string(k),
            escape_ron_string(v)
        );
    }
    let _ = writeln!(out, "{pad}}},");
}

fn write_ron_variables(
    out: &mut String,
    field: &str,
    map: &BTreeMap<String, NarrativeDialogueVarValue>,
    indent: usize,
) {
    let pad = " ".repeat(indent);
    if map.is_empty() {
        let _ = writeln!(out, "{pad}{field}: {{}},");
        return;
    }
    let _ = writeln!(out, "{pad}{field}: {{");
    let inner = " ".repeat(indent + 2);
    for (k, v) in map {
        let _ = writeln!(
            out,
            "{inner}\"{}\": {},",
            escape_ron_string(k),
            v.to_ron_inline()
        );
    }
    let _ = writeln!(out, "{pad}}},");
}

fn parse_snapshot_json_str(input: &str) -> Result<NarrativeDialogueStateSnapshot, String> {
    let parsed = ParsedJson::parse(input).map_err(|err| format!("invalid JSON snapshot: {err}"))?;
    let obj = parsed
        .as_object()
        .map_err(|_| String::from("JSON snapshot root must be an object"))?;
    let allowed = [
        "schema_version",
        "snapshot_seq",
        "sim_tick",
        "graph_id",
        "chapter_id",
        "current_node_id",
        "visited_nodes",
        "variables",
        "active_locale",
        "locale_fallback_chain",
        "tags",
        "metadata",
        "state_blake3_hex",
        "content_blake3_hex",
    ];
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("unknown field `{key}` in JSON snapshot"));
        }
    }
    let schema_version_u64 = json_req_u64(obj, "schema_version")?;
    let schema_version = u32::try_from(schema_version_u64)
        .map_err(|_| format!("schema_version {schema_version_u64} out of u32 range"))?;
    let snapshot_seq = json_req_u64(obj, "snapshot_seq")?;
    let sim_tick = json_req_u64(obj, "sim_tick")?;
    let graph_id = json_req_str(obj, "graph_id")?;
    let chapter_id = json_req_str(obj, "chapter_id")?;
    let current_node_id = json_req_str(obj, "current_node_id")?;
    let visited_nodes = json_req_str_set(obj, "visited_nodes")?;
    let variables = json_req_variables(obj, "variables")?;
    let active_locale = json_req_str(obj, "active_locale")?;
    let locale_fallback_chain = json_req_str_vec(obj, "locale_fallback_chain")?;
    let tags = json_req_str_set(obj, "tags")?;
    let metadata = json_req_str_map(obj, "metadata")?;
    let state_blake3_hex = json_req_str(obj, "state_blake3_hex")?;
    let content_blake3_hex = json_req_str(obj, "content_blake3_hex")?;

    Ok(NarrativeDialogueStateSnapshot {
        schema_version,
        snapshot_seq,
        sim_tick,
        graph_id,
        chapter_id,
        current_node_id,
        visited_nodes,
        variables,
        active_locale,
        locale_fallback_chain,
        tags,
        metadata,
        state_blake3_hex,
        content_blake3_hex,
    })
}

fn json_req_u64(map: &BTreeMap<String, ParsedJson>, key: &str) -> Result<u64, String> {
    map.get(key)
        .ok_or_else(|| format!("missing u64 field `{key}` in JSON snapshot"))?
        .as_u64()
        .map_err(|_| format!("invalid u64 field `{key}` in JSON snapshot"))
}

fn json_req_str(map: &BTreeMap<String, ParsedJson>, key: &str) -> Result<String, String> {
    map.get(key)
        .ok_or_else(|| format!("missing string field `{key}` in JSON snapshot"))?
        .as_str()
        .map(str::to_owned)
        .map_err(|_| format!("invalid string field `{key}` in JSON snapshot"))
}

fn json_req_str_vec(map: &BTreeMap<String, ParsedJson>, key: &str) -> Result<Vec<String>, String> {
    let arr = map
        .get(key)
        .ok_or_else(|| format!("missing array field `{key}` in JSON snapshot"))?
        .as_array()
        .map_err(|_| format!("invalid array field `{key}` in JSON snapshot"))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item
            .as_str()
            .map_err(|_| format!("non-string element in `{key}` array"))?;
        out.push(s.to_owned());
    }
    Ok(out)
}

fn json_req_str_set(
    map: &BTreeMap<String, ParsedJson>,
    key: &str,
) -> Result<BTreeSet<String>, String> {
    let vec = json_req_str_vec(map, key)?;
    Ok(vec.into_iter().collect())
}

fn json_req_str_map(
    map: &BTreeMap<String, ParsedJson>,
    key: &str,
) -> Result<BTreeMap<String, String>, String> {
    let obj = map
        .get(key)
        .ok_or_else(|| format!("missing object field `{key}` in JSON snapshot"))?
        .as_object()
        .map_err(|_| format!("invalid object field `{key}` in JSON snapshot"))?;
    let mut out = BTreeMap::new();
    for (k, v) in obj {
        let s = v
            .as_str()
            .map_err(|_| format!("non-string value for `{key}.{k}`"))?;
        out.insert(k.clone(), s.to_owned());
    }
    Ok(out)
}

fn json_req_variables(
    map: &BTreeMap<String, ParsedJson>,
    key: &str,
) -> Result<BTreeMap<String, NarrativeDialogueVarValue>, String> {
    let obj = map
        .get(key)
        .ok_or_else(|| format!("missing object field `{key}` in JSON snapshot"))?
        .as_object()
        .map_err(|_| format!("invalid object field `{key}` in JSON snapshot"))?;
    let mut out = BTreeMap::new();
    for (k, v) in obj {
        let parsed = parse_var_value_json(v, k)?;
        out.insert(k.clone(), parsed);
    }
    Ok(out)
}

fn parse_var_value_json(val: &ParsedJson, key: &str) -> Result<NarrativeDialogueVarValue, String> {
    let obj = val
        .as_object()
        .map_err(|_| format!("variable `{key}` must be a JSON object"))?;
    if let (Some(Ok(kind)), Some(inner)) =
        (obj.get("type").map(ParsedJson::as_str), obj.get("value"))
    {
        return parse_var_variant_json(kind, inner, key);
    }
    if obj.len() == 1
        && let Some((variant, inner)) = obj.iter().next()
    {
        return parse_var_variant_json(variant, inner, key);
    }
    Err(format!("invalid variable value encoding for `{key}`"))
}

fn parse_var_variant_json(
    variant: &str,
    inner: &ParsedJson,
    key: &str,
) -> Result<NarrativeDialogueVarValue, String> {
    match variant {
        "Int" => {
            let v = inner
                .as_i64()
                .map_err(|_| format!("variable `{key}` Int value must be i64"))?;
            Ok(NarrativeDialogueVarValue::Int(v))
        }
        "FixedPermille" => {
            let v = inner
                .as_i64()
                .map_err(|_| format!("variable `{key}` FixedPermille value must be i64"))?;
            Ok(NarrativeDialogueVarValue::FixedPermille(v))
        }
        "Bool" => {
            let b = inner
                .as_bool()
                .map_err(|_| format!("variable `{key}` Bool value must be bool"))?;
            Ok(NarrativeDialogueVarValue::Bool(b))
        }
        "Str" => {
            let s = inner
                .as_str()
                .map_err(|_| format!("variable `{key}` Str value must be string"))?;
            Ok(NarrativeDialogueVarValue::Str(s.to_owned()))
        }
        "Tag" => {
            let s = inner
                .as_str()
                .map_err(|_| format!("variable `{key}` Tag value must be string"))?;
            Ok(NarrativeDialogueVarValue::Tag(s.to_owned()))
        }
        other => Err(format!("unknown variable variant `{other}` for `{key}`")),
    }
}

#[derive(Debug, Clone)]
enum RonValue {
    Bool(bool),
    Int(i128),
    Str(String),
    List(Vec<RonValue>),
    Map(Vec<(RonValue, RonValue)>),
    Struct(BTreeMap<String, RonValue>),
    Variant(String, Vec<RonValue>),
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
        loop {
            while self.pos < self.src.len() && self.src[self.pos].is_ascii_whitespace() {
                self.pos += 1;
            }
            if self.pos + 1 < self.src.len()
                && self.src[self.pos] == b'/'
                && self.src[self.pos + 1] == b'/'
            {
                self.pos += 2;
                while self.pos < self.src.len() && self.src[self.pos] != b'\n' {
                    self.pos += 1;
                }
                continue;
            }
            if self.pos + 1 < self.src.len()
                && self.src[self.pos] == b'/'
                && self.src[self.pos + 1] == b'*'
            {
                self.pos += 2;
                let mut closed = false;
                while self.pos + 1 < self.src.len() {
                    if self.src[self.pos] == b'*' && self.src[self.pos + 1] == b'/' {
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
        self.src.get(self.pos).copied()
    }

    fn parse_value(&mut self) -> Result<RonValue, String> {
        self.skip_ws_and_comments()?;
        self.depth += 1;
        if self.depth > MAX_NARRATIVE_DIALOGUE_STATE_RON_DEPTH {
            return Err(format!(
                "RON nesting depth exceeds limit {MAX_NARRATIVE_DIALOGUE_STATE_RON_DEPTH}"
            ));
        }
        let res = match self.peek() {
            Some(b'(') => self.parse_struct(),
            Some(b'[') => self.parse_list(),
            Some(b'{') => self.parse_map(),
            Some(b'"') => self.parse_string().map(RonValue::Str),
            Some(b'-' | b'0'..=b'9') => self.parse_int().map(RonValue::Int),
            Some(b) if b.is_ascii_alphabetic() || b == b'_' => self.parse_ident_or_variant(),
            Some(b) => Err(format!(
                "unexpected byte `{}` at offset {}",
                b as char, self.pos
            )),
            None => Err(String::from("unexpected end of RON input")),
        };
        self.depth -= 1;
        res
    }

    fn parse_struct(&mut self) -> Result<RonValue, String> {
        self.pos += 1;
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
                    "expected `:` after struct field `{key}` at offset {}",
                    self.pos
                ));
            }
            self.pos += 1;
            let val = self.parse_value()?;
            if fields.insert(key.clone(), val).is_some() {
                return Err(format!("duplicate field `{key}` in RON struct"));
            }
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b',') {
                self.pos += 1;
            } else if self.peek() != Some(b')') {
                return Err(format!("expected `,` or `)` at offset {}", self.pos));
            }
        }
    }

    fn parse_list(&mut self) -> Result<RonValue, String> {
        self.pos += 1;
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b']') {
                self.pos += 1;
                return Ok(RonValue::List(items));
            }
            let item = self.parse_value()?;
            items.push(item);
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b',') {
                self.pos += 1;
            } else if self.peek() != Some(b']') {
                return Err(format!("expected `,` or `]` at offset {}", self.pos));
            }
        }
    }

    fn parse_map(&mut self) -> Result<RonValue, String> {
        self.pos += 1;
        let mut entries = Vec::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b'}') {
                self.pos += 1;
                return Ok(RonValue::Map(entries));
            }
            let k = self.parse_value()?;
            self.skip_ws_and_comments()?;
            if self.peek() != Some(b':') {
                return Err(format!("expected `:` in RON map at offset {}", self.pos));
            }
            self.pos += 1;
            let v = self.parse_value()?;
            entries.push((k, v));
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b',') {
                self.pos += 1;
            } else if self.peek() != Some(b'}') {
                return Err(format!("expected `,` or `}}` at offset {}", self.pos));
            }
        }
    }

    fn parse_ident(&mut self) -> Result<String, String> {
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
            return Err(format!("expected identifier at offset {}", self.pos));
        }
        std::str::from_utf8(&self.src[start..self.pos])
            .map(str::to_owned)
            .map_err(|_| String::from("non-UTF-8 identifier in RON"))
    }

    fn parse_ident_or_variant(&mut self) -> Result<RonValue, String> {
        let ident = self.parse_ident()?;
        self.skip_ws_and_comments()?;
        if ident == "true" {
            return Ok(RonValue::Bool(true));
        }
        if ident == "false" {
            return Ok(RonValue::Bool(false));
        }
        if self.peek() == Some(b'(') {
            self.pos += 1;
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b')') {
                self.pos += 1;
                return Ok(RonValue::Variant(ident, Vec::new()));
            }
            let saved = self.pos;
            if let Ok(_first_key) = self.parse_ident() {
                self.skip_ws_and_comments()?;
                if self.peek() == Some(b':') {
                    self.pos = saved - 1;
                    return self.parse_struct();
                }
            }
            self.pos = saved;
            let mut args = Vec::new();
            loop {
                self.skip_ws_and_comments()?;
                if self.peek() == Some(b')') {
                    self.pos += 1;
                    return Ok(RonValue::Variant(ident, args));
                }
                let val = self.parse_value()?;
                args.push(val);
                self.skip_ws_and_comments()?;
                if self.peek() == Some(b',') {
                    self.pos += 1;
                } else if self.peek() != Some(b')') {
                    return Err(format!(
                        "expected `,` or `)` in variant `{ident}` at offset {}",
                        self.pos
                    ));
                }
            }
        }
        Ok(RonValue::Variant(ident, Vec::new()))
    }

    fn parse_int(&mut self) -> Result<i128, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        while self.pos < self.src.len()
            && (self.src[self.pos].is_ascii_digit() || self.src[self.pos] == b'_')
        {
            self.pos += 1;
        }
        let raw = std::str::from_utf8(&self.src[start..self.pos])
            .map_err(|_| String::from("invalid integer UTF-8"))?;
        let cleaned: String = raw.chars().filter(|&c| c != '_').collect();
        cleaned
            .parse::<i128>()
            .map_err(|_| format!("invalid integer `{raw}` in RON"))
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.pos += 1;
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
                            return Err(String::from("invalid unicode escape in RON string"));
                        }
                        self.pos += 1;
                        let hex_start = self.pos;
                        while self.pos < self.src.len() && self.src[self.pos] != b'}' {
                            self.pos += 1;
                        }
                        if self.pos >= self.src.len() {
                            return Err(String::from("unterminated unicode escape in RON string"));
                        }
                        let hex_str = std::str::from_utf8(&self.src[hex_start..self.pos])
                            .map_err(|_| String::from("invalid UTF-8 in unicode escape"))?;
                        self.pos += 1;
                        let code = u32::from_str_radix(hex_str, 16)
                            .map_err(|_| format!("invalid unicode escape `\\u{{{hex_str}}}`"))?;
                        let ch = char::from_u32(code).ok_or_else(|| {
                            format!("invalid unicode scalar value `\\u{{{hex_str}}}`")
                        })?;
                        out.push(ch);
                    }
                    other => {
                        return Err(format!(
                            "unsupported escape `\\{}` in RON string",
                            other as char
                        ));
                    }
                }
            } else {
                let s = std::str::from_utf8(&self.src[self.pos..])
                    .map_err(|_| String::from("invalid UTF-8 in RON string"))?;
                let ch = s
                    .chars()
                    .next()
                    .ok_or_else(|| String::from("unexpected EOF in RON string"))?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err(String::from("unterminated string literal in RON"))
    }
}

fn parse_snapshot_ron_str(input: &str) -> Result<NarrativeDialogueStateSnapshot, String> {
    let mut parser = RonParser::new(input);
    let root = parser.parse_value()?;
    parser.skip_ws_and_comments()?;
    if parser.pos != parser.src.len() {
        return Err(format!(
            "unexpected trailing content in RON at offset {}",
            parser.pos
        ));
    }
    let RonValue::Struct(map) = root else {
        return Err(String::from("RON snapshot root must be a struct"));
    };
    let allowed = [
        "schema_version",
        "snapshot_seq",
        "sim_tick",
        "graph_id",
        "chapter_id",
        "current_node_id",
        "visited_nodes",
        "variables",
        "active_locale",
        "locale_fallback_chain",
        "tags",
        "metadata",
        "state_blake3_hex",
        "content_blake3_hex",
    ];
    for key in map.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("unknown field `{key}` in RON snapshot"));
        }
    }

    let schema_version = ron_req_u32(&map, "schema_version")?;
    let snapshot_seq = ron_req_u64(&map, "snapshot_seq")?;
    let sim_tick = ron_req_u64(&map, "sim_tick")?;
    let graph_id = ron_req_str(&map, "graph_id")?;
    let chapter_id = ron_req_str(&map, "chapter_id")?;
    let current_node_id = ron_req_str(&map, "current_node_id")?;
    let visited_nodes = ron_req_str_set(&map, "visited_nodes")?;
    let variables = ron_req_variables(&map, "variables")?;
    let active_locale = ron_req_str(&map, "active_locale")?;
    let locale_fallback_chain = ron_req_str_vec(&map, "locale_fallback_chain")?;
    let tags = ron_req_str_set(&map, "tags")?;
    let metadata = ron_req_str_map(&map, "metadata")?;
    let state_blake3_hex = ron_req_str(&map, "state_blake3_hex")?;
    let content_blake3_hex = ron_req_str(&map, "content_blake3_hex")?;

    Ok(NarrativeDialogueStateSnapshot {
        schema_version,
        snapshot_seq,
        sim_tick,
        graph_id,
        chapter_id,
        current_node_id,
        visited_nodes,
        variables,
        active_locale,
        locale_fallback_chain,
        tags,
        metadata,
        state_blake3_hex,
        content_blake3_hex,
    })
}

fn ron_req_u32(map: &BTreeMap<String, RonValue>, key: &str) -> Result<u32, String> {
    match map.get(key) {
        Some(RonValue::Int(v)) => {
            u32::try_from(*v).map_err(|_| format!("field `{key}` value {v} out of u32 range"))
        }
        _ => Err(format!("missing or invalid u32 field `{key}` in RON")),
    }
}

fn ron_req_u64(map: &BTreeMap<String, RonValue>, key: &str) -> Result<u64, String> {
    match map.get(key) {
        Some(RonValue::Int(v)) => {
            u64::try_from(*v).map_err(|_| format!("field `{key}` value {v} out of u64 range"))
        }
        _ => Err(format!("missing or invalid u64 field `{key}` in RON")),
    }
}

fn ron_req_str(map: &BTreeMap<String, RonValue>, key: &str) -> Result<String, String> {
    match map.get(key) {
        Some(RonValue::Str(s)) => Ok(s.clone()),
        _ => Err(format!("missing or invalid string field `{key}` in RON")),
    }
}

fn ron_req_str_vec(map: &BTreeMap<String, RonValue>, key: &str) -> Result<Vec<String>, String> {
    let Some(RonValue::List(items)) = map.get(key) else {
        return Err(format!("missing or invalid list field `{key}` in RON"));
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        match item {
            RonValue::Str(s) => out.push(s.clone()),
            _ => return Err(format!("non-string element in RON list `{key}`")),
        }
    }
    Ok(out)
}

fn ron_req_str_set(
    map: &BTreeMap<String, RonValue>,
    key: &str,
) -> Result<BTreeSet<String>, String> {
    Ok(ron_req_str_vec(map, key)?.into_iter().collect())
}

fn ron_req_str_map(
    map: &BTreeMap<String, RonValue>,
    key: &str,
) -> Result<BTreeMap<String, String>, String> {
    let Some(RonValue::Map(entries)) = map.get(key) else {
        return Err(format!("missing or invalid map field `{key}` in RON"));
    };
    let mut out = BTreeMap::new();
    for (k, v) in entries {
        let (RonValue::Str(ks), RonValue::Str(vs)) = (k, v) else {
            return Err(format!("non-string entry in RON map `{key}`"));
        };
        if out.insert(ks.clone(), vs.clone()).is_some() {
            return Err(format!("duplicate key `{ks}` in RON map `{key}`"));
        }
    }
    Ok(out)
}

fn ron_req_variables(
    map: &BTreeMap<String, RonValue>,
    key: &str,
) -> Result<BTreeMap<String, NarrativeDialogueVarValue>, String> {
    let Some(RonValue::Map(entries)) = map.get(key) else {
        return Err(format!("missing or invalid map field `{key}` in RON"));
    };
    let mut out = BTreeMap::new();
    for (k, v) in entries {
        let RonValue::Str(ks) = k else {
            return Err(format!("non-string variable key in RON map `{key}`"));
        };
        let parsed = parse_var_value_ron(v, ks)?;
        if out.insert(ks.clone(), parsed).is_some() {
            return Err(format!("duplicate variable key `{ks}` in RON"));
        }
    }
    Ok(out)
}

fn parse_var_value_ron(val: &RonValue, key: &str) -> Result<NarrativeDialogueVarValue, String> {
    let RonValue::Variant(name, args) = val else {
        return Err(format!("variable `{key}` in RON must be an enum variant"));
    };
    if args.len() != 1 {
        return Err(format!(
            "variable `{key}` variant `{name}` expects 1 argument, got {}",
            args.len()
        ));
    }
    match (name.as_str(), &args[0]) {
        ("Int", RonValue::Int(v)) => i64::try_from(*v)
            .map(NarrativeDialogueVarValue::Int)
            .map_err(|_| format!("variable `{key}` Int out of i64 range")),
        ("FixedPermille", RonValue::Int(v)) => i64::try_from(*v)
            .map(NarrativeDialogueVarValue::FixedPermille)
            .map_err(|_| format!("variable `{key}` FixedPermille out of i64 range")),
        ("Bool", RonValue::Bool(b)) => Ok(NarrativeDialogueVarValue::Bool(*b)),
        ("Str", RonValue::Str(s)) => Ok(NarrativeDialogueVarValue::Str(s.clone())),
        ("Tag", RonValue::Str(s)) => Ok(NarrativeDialogueVarValue::Tag(s.clone())),
        _ => Err(format!(
            "invalid variant `{name}` payload for variable `{key}`"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_store_dir(tag: &str) -> PathBuf {
        let id = ATOMIC_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "unbound_hub_nds_unit_{tag}_{}_{}",
            std::process::id(),
            id
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn make_snapshot(
        seq: u64,
        tick: u64,
        node: &str,
        affinity: i64,
    ) -> NarrativeDialogueStateSnapshot {
        let mut visited = BTreeSet::new();
        visited.insert(String::from("node_intro"));
        visited.insert(node.to_owned());

        let mut vars = BTreeMap::new();
        vars.insert(
            String::from("affinity"),
            NarrativeDialogueVarValue::FixedPermille(affinity),
        );
        vars.insert(
            String::from("met_guide"),
            NarrativeDialogueVarValue::Bool(true),
        );
        vars.insert(
            String::from("faction"),
            NarrativeDialogueVarValue::Tag(String::from("guild_alpha")),
        );

        let mut tags = BTreeSet::new();
        tags.insert(String::from("autosave"));

        let mut metadata = BTreeMap::new();
        metadata.insert(String::from("build"), String::from("test-v1"));

        NarrativeDialogueStateSnapshot::new(
            seq,
            tick,
            "dlg_main_quest",
            "chapter_01",
            node,
            visited,
            vars,
            "zh-CN",
            vec![String::from("en-US")],
            tags,
            metadata,
        )
        .expect("valid snapshot")
    }

    #[test]
    fn snapshot_ron_and_json_roundtrip_preserves_digests() {
        let snap = make_snapshot(1, 100, "node_market", 750);
        let ron = snap.to_canonical_ron();
        assert!(!ron.contains('\r'));
        let from_ron = parse_narrative_dialogue_state_snapshot_str(&ron).expect("parse ron");
        assert_eq!(from_ron, snap);

        let json = snap.to_canonical_json();
        assert!(!json.contains('\r'));
        let from_json = parse_narrative_dialogue_state_snapshot_str(&json).expect("parse json");
        assert_eq!(from_json, snap);
    }

    #[test]
    fn tampered_snapshot_rejected_by_parser() {
        let snap = make_snapshot(1, 100, "node_market", 750);
        let tampered = snap
            .to_canonical_ron()
            .replace("FixedPermille(750)", "FixedPermille(999)");
        let err = parse_narrative_dialogue_state_snapshot_str(&tampered).expect_err("must reject");
        assert!(err.contains("state_blake3_hex"));
    }

    #[test]
    fn diff_detects_node_and_variable_changes_deterministically() {
        let s1 = make_snapshot(1, 100, "node_intro", 500);
        let s2 = make_snapshot(2, 240, "node_tavern", 850);
        let d1 = compute_narrative_dialogue_state_diff(&s1, &s2).expect("diff 1");
        let d2 = compute_narrative_dialogue_state_diff(&s1, &s2).expect("diff 2");
        assert_eq!(d1, d2);
        assert!(!d1.is_empty());
        assert!(d1.node_migrated);
        assert_eq!(d1.modified_variable_count, 1);
        assert!(d1.newly_visited_nodes.contains("node_tavern"));
    }

    #[test]
    fn inspect_verify_audit_and_prune_work_end_to_end() {
        let dir = temp_store_dir("e2e");
        let s1 = make_snapshot(1, 10, "node_intro", 100);
        let s2 = make_snapshot(2, 20, "node_square", 200);
        let s3 = make_snapshot(3, 30, "node_tower", 300);
        save_narrative_dialogue_state_snapshot(&dir, &s1, 16).expect("save 1");
        save_narrative_dialogue_state_snapshot(&dir, &s2, 16).expect("save 2");
        save_narrative_dialogue_state_snapshot(&dir, &s3, 16).expect("save 3");

        let (inspect, rendered) =
            inspect_narrative_dialogue_state_cli(&NarrativeDialogueStateInspectOptions {
                store_dir: dir.clone(),
                format: NarrativeDialogueStateOutputFormat::Json,
                out_path: None,
            })
            .expect("inspect");
        assert_eq!(
            inspect.integrity_status,
            NarrativeDialogueStateIntegrityStatus::Healthy
        );
        assert_eq!(inspect.history_items.len(), 3);
        assert!(!rendered.contains('\r'));

        let (verify, _) =
            verify_narrative_dialogue_state_cli(&NarrativeDialogueStateVerifyOptions {
                store_dir: dir.clone(),
                strict: true,
                target_seq: None,
                format: NarrativeDialogueStateOutputFormat::Text,
                out_path: None,
            })
            .expect("verify strict");
        assert!(verify.verified);
        assert_eq!(verify.failed_file_count, 0);

        let (audit, _) = audit_narrative_dialogue_state_cli(&NarrativeDialogueStateAuditOptions {
            store_dir: dir.clone(),
            format: NarrativeDialogueStateOutputFormat::Ron,
            out_path: None,
        })
        .expect("audit");
        assert_eq!(audit.transitions.len(), 2);
        assert_eq!(audit.corrupted_history_count, 0);

        let (dry_prune, _) =
            prune_narrative_dialogue_state_cli(&NarrativeDialogueStatePruneOptions {
                store_dir: dir.clone(),
                max_history: 2,
                max_quarantine: 4,
                clean_tmp: true,
                dry_run: true,
                format: NarrativeDialogueStateOutputFormat::Json,
                out_path: None,
            })
            .expect("dry prune");
        assert_eq!(dry_prune.pruned_history_files.len(), 1);
        assert_eq!(dry_prune.retained_history_count, 2);

        let (apply_prune, _) =
            prune_narrative_dialogue_state_cli(&NarrativeDialogueStatePruneOptions {
                store_dir: dir.clone(),
                max_history: 2,
                max_quarantine: 4,
                clean_tmp: true,
                dry_run: false,
                format: NarrativeDialogueStateOutputFormat::Json,
                out_path: None,
            })
            .expect("apply prune");
        assert_eq!(apply_prune.pruned_history_files.len(), 1);
        assert_eq!(apply_prune.retained_history_count, 2);

        let _ = fs::remove_dir_all(&dir);
    }
}

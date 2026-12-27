use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tempfile::{Builder, NamedTempFile};

use crate::canonical_ron::{canonical_pretty_config, validate_ron_text_safety};
use crate::envelope::DEFAULT_MAX_NESTING_DEPTH;
use crate::error::PersistError;
use crate::i18n_ron_bundle::validate_bcp47_locale;
use crate::mod_fingerprint::DIGEST_HEX_LEN;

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

const MAX_TAG_COUNT: usize = 64;
const MAX_TAG_LEN: usize = 64;
const MAX_METADATA_COUNT: usize = 64;
const MAX_METADATA_KEY_LEN: usize = 64;
const MAX_METADATA_VALUE_LEN: usize = 512;
const ATOMIC_PERSIST_MAX_ATTEMPTS: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NarrativeDialogueStateStoreError {
    InvalidConfig {
        field: &'static str,
        reason: String,
    },
    UnsupportedSchemaVersion {
        expected: u32,
        actual: u32,
    },
    InvalidSequence {
        sequence: u64,
    },
    NonMonotonicSequence {
        current: u64,
        proposed: u64,
    },
    InvalidIdentifier {
        field: &'static str,
        value: String,
        reason: String,
    },
    InvalidLocale {
        field: &'static str,
        locale: String,
        reason: String,
    },
    DuplicateFallbackLocale {
        locale: String,
    },
    CurrentNodeNotVisited {
        node_id: String,
    },
    InvalidVariableValue {
        key: String,
        reason: String,
    },
    InvalidMetadataField {
        field: &'static str,
        reason: String,
    },
    InvalidDigestHex {
        field: &'static str,
        value: String,
    },
    LimitExceeded {
        field: &'static str,
        actual: usize,
        max_allowed: usize,
    },
    IntegrityMismatch {
        context: String,
        expected: String,
        actual: String,
    },
    SnapshotNotFound {
        sequence: u64,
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
    Io {
        operation: &'static str,
        path: String,
        message: String,
    },
}

impl NarrativeDialogueStateStoreError {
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
            Self::InvalidConfig { .. } => "NDS_INVALID_CONFIG",
            Self::UnsupportedSchemaVersion { .. } => "NDS_UNSUPPORTED_SCHEMA_VERSION",
            Self::InvalidSequence { .. } => "NDS_INVALID_SEQUENCE",
            Self::NonMonotonicSequence { .. } => "NDS_NON_MONOTONIC_SEQUENCE",
            Self::InvalidIdentifier { .. } => "NDS_INVALID_IDENTIFIER",
            Self::InvalidLocale { .. } => "NDS_INVALID_LOCALE",
            Self::DuplicateFallbackLocale { .. } => "NDS_DUPLICATE_FALLBACK_LOCALE",
            Self::CurrentNodeNotVisited { .. } => "NDS_CURRENT_NODE_NOT_VISITED",
            Self::InvalidVariableValue { .. } => "NDS_INVALID_VARIABLE_VALUE",
            Self::InvalidMetadataField { .. } => "NDS_INVALID_METADATA",
            Self::InvalidDigestHex { .. } => "NDS_INVALID_DIGEST_HEX",
            Self::LimitExceeded { .. } => "NDS_LIMIT_EXCEEDED",
            Self::IntegrityMismatch { .. } => "NDS_INTEGRITY_MISMATCH",
            Self::SnapshotNotFound { .. } => "NDS_SNAPSHOT_NOT_FOUND",
            Self::InvalidUtf8 { .. } => "NDS_INVALID_UTF8",
            Self::NestingDepthExceeded { .. } => "NDS_NESTING_DEPTH_EXCEEDED",
            Self::RonCodec { .. } => "NDS_RON_CODEC",
            Self::JsonCodec { .. } => "NDS_JSON_CODEC",
            Self::RolledBack { .. } => "NDS_ROLLED_BACK",
            Self::CrashSimulated { .. } => "NDS_CRASH_SIMULATED",
            Self::Io { .. } => "NDS_IO",
        }
    }
}

impl fmt::Display for NarrativeDialogueStateStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig { field, reason } => {
                write!(
                    f,
                    "invalid narrative dialogue state store config `{field}`: {reason}"
                )
            }
            Self::UnsupportedSchemaVersion { expected, actual } => {
                write!(
                    f,
                    "unsupported narrative dialogue state snapshot schema version {actual} (expected {expected})"
                )
            }
            Self::InvalidSequence { sequence } => {
                write!(
                    f,
                    "invalid narrative dialogue state snapshot sequence {sequence} (must be >= 1)"
                )
            }
            Self::NonMonotonicSequence { current, proposed } => {
                write!(
                    f,
                    "narrative dialogue state snapshot sequence {proposed} must be strictly greater than active sequence {current}"
                )
            }
            Self::InvalidIdentifier {
                field,
                value,
                reason,
            } => {
                write!(f, "invalid identifier `{value}` in `{field}`: {reason}")
            }
            Self::InvalidLocale {
                field,
                locale,
                reason,
            } => {
                write!(f, "invalid locale `{locale}` in `{field}`: {reason}")
            }
            Self::DuplicateFallbackLocale { locale } => {
                write!(f, "duplicate locale `{locale}` in locale_fallback_chain")
            }
            Self::CurrentNodeNotVisited { node_id } => {
                write!(
                    f,
                    "current_node_id `{node_id}` is missing from visited_nodes"
                )
            }
            Self::InvalidVariableValue { key, reason } => {
                write!(f, "invalid variable value for `{key}`: {reason}")
            }
            Self::InvalidMetadataField { field, reason } => {
                write!(f, "invalid metadata field `{field}`: {reason}")
            }
            Self::InvalidDigestHex { field, value } => {
                write!(
                    f,
                    "invalid 64-char lowercase blake3 hex digest `{value}` in `{field}`"
                )
            }
            Self::LimitExceeded {
                field,
                actual,
                max_allowed,
            } => {
                write!(
                    f,
                    "narrative dialogue state field `{field}` size {actual} exceeds limit {max_allowed}"
                )
            }
            Self::IntegrityMismatch {
                context,
                expected,
                actual,
            } => {
                write!(
                    f,
                    "narrative dialogue state integrity mismatch in `{context}`: expected {expected}, actual {actual}"
                )
            }
            Self::SnapshotNotFound { sequence } => {
                write!(
                    f,
                    "narrative dialogue state history snapshot seq {sequence} not found"
                )
            }
            Self::InvalidUtf8 {
                context,
                valid_up_to,
                message,
            } => {
                write!(
                    f,
                    "invalid UTF-8 in `{context}` at byte {valid_up_to}: {message}"
                )
            }
            Self::NestingDepthExceeded { depth, max_depth } => {
                write!(
                    f,
                    "narrative dialogue state nesting depth {depth} exceeds limit {max_depth}"
                )
            }
            Self::RonCodec { context, message } => {
                write!(
                    f,
                    "narrative dialogue state RON codec error in `{context}`: {message}"
                )
            }
            Self::JsonCodec { context, message } => {
                write!(
                    f,
                    "narrative dialogue state JSON codec error in `{context}`: {message}"
                )
            }
            Self::RolledBack {
                operation,
                path,
                reason,
            } => {
                write!(f, "{operation} on `{path}` rolled back: {reason}")
            }
            Self::CrashSimulated {
                operation,
                path,
                reason,
            } => {
                write!(f, "{operation} on `{path}` simulated crash: {reason}")
            }
            Self::Io {
                operation,
                path,
                message,
            } => {
                write!(f, "{operation} failed on `{path}`: {message}")
            }
        }
    }
}

impl std::error::Error for NarrativeDialogueStateStoreError {}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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

    pub fn validate(&self, key: &str) -> Result<(), NarrativeDialogueStateStoreError> {
        match self {
            Self::Int(_) | Self::Bool(_) | Self::FixedPermille(_) => Ok(()),
            Self::Str(s) => {
                if s.len() > NARRATIVE_DIALOGUE_STATE_MAX_STRING_VALUE_LEN {
                    return Err(NarrativeDialogueStateStoreError::InvalidVariableValue {
                        key: key.to_owned(),
                        reason: format!(
                            "string value length {} exceeds limit {NARRATIVE_DIALOGUE_STATE_MAX_STRING_VALUE_LEN}",
                            s.len()
                        ),
                    });
                }
                if s.chars().any(char::is_control) {
                    return Err(NarrativeDialogueStateStoreError::InvalidVariableValue {
                        key: key.to_owned(),
                        reason: String::from("string value must not contain control characters"),
                    });
                }
                Ok(())
            }
            Self::Tag(tag) => {
                let normalized =
                    validate_dialogue_identifier("variable.tag", tag).map_err(|err| {
                        NarrativeDialogueStateStoreError::InvalidVariableValue {
                            key: key.to_owned(),
                            reason: err.to_string(),
                        }
                    })?;
                if normalized != *tag {
                    return Err(NarrativeDialogueStateStoreError::InvalidVariableValue {
                        key: key.to_owned(),
                        reason: String::from("tag value must be trimmed and normalized"),
                    });
                }
                Ok(())
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
        visited_nodes: impl IntoIterator<Item = String>,
        variables: BTreeMap<String, NarrativeDialogueVarValue>,
        active_locale: impl Into<String>,
        locale_fallback_chain: impl IntoIterator<Item = String>,
        tags: BTreeSet<String>,
        metadata: BTreeMap<String, String>,
    ) -> Result<Self, NarrativeDialogueStateStoreError> {
        if snapshot_seq == 0 {
            return Err(NarrativeDialogueStateStoreError::InvalidSequence {
                sequence: snapshot_seq,
            });
        }
        let graph_id = validate_dialogue_identifier("graph_id", &graph_id.into())?;
        let chapter_id = validate_dialogue_identifier("chapter_id", &chapter_id.into())?;
        let current_node_id =
            validate_dialogue_identifier("current_node_id", &current_node_id.into())?;

        let mut normalized_visited = BTreeSet::new();
        normalized_visited.insert(current_node_id.clone());
        for raw_node in visited_nodes {
            let node = validate_dialogue_identifier("visited_nodes", &raw_node)?;
            normalized_visited.insert(node);
        }
        if normalized_visited.len() > NARRATIVE_DIALOGUE_STATE_MAX_VISITED_NODES {
            return Err(NarrativeDialogueStateStoreError::LimitExceeded {
                field: "visited_nodes",
                actual: normalized_visited.len(),
                max_allowed: NARRATIVE_DIALOGUE_STATE_MAX_VISITED_NODES,
            });
        }

        if variables.len() > NARRATIVE_DIALOGUE_STATE_MAX_VARIABLES {
            return Err(NarrativeDialogueStateStoreError::LimitExceeded {
                field: "variables",
                actual: variables.len(),
                max_allowed: NARRATIVE_DIALOGUE_STATE_MAX_VARIABLES,
            });
        }
        let mut normalized_vars = BTreeMap::new();
        for (raw_key, raw_val) in variables {
            let key = validate_dialogue_identifier("variables.key", &raw_key)?;
            let value = match raw_val {
                NarrativeDialogueVarValue::Tag(raw_tag) => {
                    let clean_tag = validate_dialogue_identifier("variable.tag", &raw_tag)
                        .map_err(
                            |err| NarrativeDialogueStateStoreError::InvalidVariableValue {
                                key: key.clone(),
                                reason: err.to_string(),
                            },
                        )?;
                    NarrativeDialogueVarValue::Tag(clean_tag)
                }
                other => other,
            };
            value.validate(&key)?;
            normalized_vars.insert(key, value);
        }

        let active_locale = validate_locale("active_locale", &active_locale.into())?;

        let mut normalized_chain = Vec::new();
        let mut seen_chain = BTreeSet::new();
        for raw_loc in locale_fallback_chain {
            let loc = validate_locale("locale_fallback_chain", &raw_loc)?;
            if !seen_chain.insert(loc.clone()) {
                return Err(NarrativeDialogueStateStoreError::DuplicateFallbackLocale {
                    locale: loc,
                });
            }
            normalized_chain.push(loc);
        }
        if normalized_chain.len() > NARRATIVE_DIALOGUE_STATE_MAX_FALLBACK_LOCALES {
            return Err(NarrativeDialogueStateStoreError::LimitExceeded {
                field: "locale_fallback_chain",
                actual: normalized_chain.len(),
                max_allowed: NARRATIVE_DIALOGUE_STATE_MAX_FALLBACK_LOCALES,
            });
        }

        validate_tags(&tags)?;
        validate_metadata(&metadata)?;

        let mut snapshot = Self {
            schema_version: NARRATIVE_DIALOGUE_STATE_SNAPSHOT_SCHEMA_VERSION,
            snapshot_seq,
            sim_tick,
            graph_id,
            chapter_id,
            current_node_id,
            visited_nodes: normalized_visited,
            variables: normalized_vars,
            active_locale,
            locale_fallback_chain: normalized_chain,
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

    pub fn validate(&self) -> Result<(), NarrativeDialogueStateStoreError> {
        if self.schema_version != NARRATIVE_DIALOGUE_STATE_SNAPSHOT_SCHEMA_VERSION {
            return Err(NarrativeDialogueStateStoreError::UnsupportedSchemaVersion {
                expected: NARRATIVE_DIALOGUE_STATE_SNAPSHOT_SCHEMA_VERSION,
                actual: self.schema_version,
            });
        }
        if self.snapshot_seq == 0 {
            return Err(NarrativeDialogueStateStoreError::InvalidSequence {
                sequence: self.snapshot_seq,
            });
        }
        ensure_canonical_identifier("graph_id", &self.graph_id)?;
        ensure_canonical_identifier("chapter_id", &self.chapter_id)?;
        ensure_canonical_identifier("current_node_id", &self.current_node_id)?;

        if self.visited_nodes.len() > NARRATIVE_DIALOGUE_STATE_MAX_VISITED_NODES {
            return Err(NarrativeDialogueStateStoreError::LimitExceeded {
                field: "visited_nodes",
                actual: self.visited_nodes.len(),
                max_allowed: NARRATIVE_DIALOGUE_STATE_MAX_VISITED_NODES,
            });
        }
        for node_id in &self.visited_nodes {
            ensure_canonical_identifier("visited_nodes", node_id)?;
        }
        if !self.visited_nodes.contains(&self.current_node_id) {
            return Err(NarrativeDialogueStateStoreError::CurrentNodeNotVisited {
                node_id: self.current_node_id.clone(),
            });
        }

        if self.variables.len() > NARRATIVE_DIALOGUE_STATE_MAX_VARIABLES {
            return Err(NarrativeDialogueStateStoreError::LimitExceeded {
                field: "variables",
                actual: self.variables.len(),
                max_allowed: NARRATIVE_DIALOGUE_STATE_MAX_VARIABLES,
            });
        }
        for (key, value) in &self.variables {
            ensure_canonical_identifier("variables.key", key)?;
            value.validate(key)?;
        }

        let canonical_active = validate_locale("active_locale", &self.active_locale)?;
        if canonical_active != self.active_locale {
            return Err(NarrativeDialogueStateStoreError::InvalidLocale {
                field: "active_locale",
                locale: self.active_locale.clone(),
                reason: format!("locale must be normalized as `{canonical_active}`"),
            });
        }

        if self.locale_fallback_chain.len() > NARRATIVE_DIALOGUE_STATE_MAX_FALLBACK_LOCALES {
            return Err(NarrativeDialogueStateStoreError::LimitExceeded {
                field: "locale_fallback_chain",
                actual: self.locale_fallback_chain.len(),
                max_allowed: NARRATIVE_DIALOGUE_STATE_MAX_FALLBACK_LOCALES,
            });
        }
        let mut seen_fallback = BTreeSet::new();
        for loc in &self.locale_fallback_chain {
            let norm = validate_locale("locale_fallback_chain", loc)?;
            if norm != *loc {
                return Err(NarrativeDialogueStateStoreError::InvalidLocale {
                    field: "locale_fallback_chain",
                    locale: loc.clone(),
                    reason: format!("locale must be normalized as `{norm}`"),
                });
            }
            if !seen_fallback.insert(loc.as_str()) {
                return Err(NarrativeDialogueStateStoreError::DuplicateFallbackLocale {
                    locale: loc.clone(),
                });
            }
        }

        validate_tags(&self.tags)?;
        validate_metadata(&self.metadata)?;

        validate_digest_hex("state_blake3_hex", &self.state_blake3_hex)?;
        let expected_state = self.compute_state_blake3_hex();
        if self.state_blake3_hex != expected_state {
            return Err(NarrativeDialogueStateStoreError::IntegrityMismatch {
                context: format!("snapshot seq {} state_blake3_hex", self.snapshot_seq),
                expected: expected_state,
                actual: self.state_blake3_hex.clone(),
            });
        }

        validate_digest_hex("content_blake3_hex", &self.content_blake3_hex)?;
        let expected_content = self.compute_content_blake3_hex();
        if self.content_blake3_hex != expected_content {
            return Err(NarrativeDialogueStateStoreError::IntegrityMismatch {
                context: format!("snapshot seq {} content_blake3_hex", self.snapshot_seq),
                expected: expected_content,
                actual: self.content_blake3_hex.clone(),
            });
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
        encode_hex(blake3::hash(&scratch).as_bytes())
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
        encode_hex(blake3::hash(&scratch).as_bytes())
    }

    pub fn to_canonical_ron(&self) -> Result<String, NarrativeDialogueStateStoreError> {
        to_canonical_narrative_dialogue_state_snapshot_ron(self)
    }

    pub fn to_canonical_json(&self) -> Result<String, NarrativeDialogueStateStoreError> {
        to_canonical_narrative_dialogue_state_snapshot_json(self)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum NarrativeDialogueDiffKind {
    Added,
    Removed,
    Modified,
}

impl NarrativeDialogueDiffKind {
    const fn digest_tag(self) -> u8 {
        match self {
            Self::Added => 1,
            Self::Removed => 2,
            Self::Modified => 3,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeDialogueVariableDiff {
    pub key: String,
    pub kind: NarrativeDialogueDiffKind,
    pub before: Option<NarrativeDialogueVarValue>,
    pub after: Option<NarrativeDialogueVarValue>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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

pub fn diff_narrative_dialogue_state_snapshots(
    before: &NarrativeDialogueStateSnapshot,
    after: &NarrativeDialogueStateSnapshot,
) -> Result<NarrativeDialogueStateDiff, NarrativeDialogueStateStoreError> {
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeDialogueStateStoreConfig {
    pub max_history: usize,
    pub max_quarantine_files: usize,
}

impl Default for NarrativeDialogueStateStoreConfig {
    fn default() -> Self {
        Self {
            max_history: NARRATIVE_DIALOGUE_STATE_DEFAULT_MAX_HISTORY,
            max_quarantine_files: NARRATIVE_DIALOGUE_STATE_DEFAULT_MAX_QUARANTINE,
        }
    }
}

impl NarrativeDialogueStateStoreConfig {
    pub fn validate(self) -> Result<(), NarrativeDialogueStateStoreError> {
        if self.max_history == 0 || self.max_history > NARRATIVE_DIALOGUE_STATE_MAX_HISTORY_LIMIT {
            return Err(NarrativeDialogueStateStoreError::InvalidConfig {
                field: "max_history",
                reason: format!(
                    "must be in 1..={NARRATIVE_DIALOGUE_STATE_MAX_HISTORY_LIMIT}, got {}",
                    self.max_history
                ),
            });
        }
        if self.max_quarantine_files == 0
            || self.max_quarantine_files > NARRATIVE_DIALOGUE_STATE_MAX_QUARANTINE_LIMIT
        {
            return Err(NarrativeDialogueStateStoreError::InvalidConfig {
                field: "max_quarantine_files",
                reason: format!(
                    "must be in 1..={NARRATIVE_DIALOGUE_STATE_MAX_QUARANTINE_LIMIT}, got {}",
                    self.max_quarantine_files
                ),
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NarrativeDialogueStateFaultInjection {
    #[default]
    None,
    FailBeforeReplace,
    FailDuringReplaceRollback,
    SimulateHalfWriteCrash,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
    pub state_blake3_hex: String,
    pub content_blake3_hex: String,
}

impl NarrativeDialogueStateSnapshotSummary {
    #[must_use]
    pub fn from_snapshot(snapshot: &NarrativeDialogueStateSnapshot) -> Self {
        Self {
            snapshot_seq: snapshot.snapshot_seq,
            sim_tick: snapshot.sim_tick,
            graph_id: snapshot.graph_id.clone(),
            chapter_id: snapshot.chapter_id.clone(),
            current_node_id: snapshot.current_node_id.clone(),
            visited_node_count: snapshot.visited_nodes.len(),
            variable_count: snapshot.variables.len(),
            active_locale: snapshot.active_locale.clone(),
            fallback_locale_count: snapshot.locale_fallback_chain.len(),
            state_blake3_hex: snapshot.state_blake3_hex.clone(),
            content_blake3_hex: snapshot.content_blake3_hex.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeDialogueStateSaveReport {
    pub saved_seq: u64,
    pub previous_active_seq: Option<u64>,
    pub graph_id: String,
    pub chapter_id: String,
    pub current_node_id: String,
    pub state_blake3_hex: String,
    pub content_blake3_hex: String,
    pub pruned_sequences: Vec<u64>,
    pub retained_history_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeDialogueStateRollbackReport {
    pub previous_active_seq: Option<u64>,
    pub restored_seq: u64,
    pub graph_id: String,
    pub chapter_id: String,
    pub current_node_id: String,
    pub state_blake3_hex: String,
    pub content_blake3_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeDialogueStateQuarantineRecord {
    pub original_path: String,
    pub quarantined_path: String,
    pub raw_blake3_hex: String,
    pub error_code: &'static str,
    pub reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NarrativeDialogueStateRecoverySource {
    Empty,
    PrimaryIntact,
    BackupFile,
    LatestValidHistory,
    DegradedToEmpty,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeDialogueStateRecoveryReport {
    pub active_recovery_source: NarrativeDialogueStateRecoverySource,
    pub active_seq: Option<u64>,
    pub removed_temp_files: Vec<String>,
    pub cleaned_backups: Vec<String>,
    pub restored_history_sequences: Vec<u64>,
    pub quarantined_files: Vec<NarrativeDialogueStateQuarantineRecord>,
    pub pruned_quarantine_files: Vec<String>,
}

impl NarrativeDialogueStateRecoveryReport {
    #[must_use]
    pub fn had_repairs(&self) -> bool {
        !self.removed_temp_files.is_empty()
            || !self.cleaned_backups.is_empty()
            || !self.restored_history_sequences.is_empty()
            || !self.quarantined_files.is_empty()
            || !self.pruned_quarantine_files.is_empty()
            || matches!(
                self.active_recovery_source,
                NarrativeDialogueStateRecoverySource::BackupFile
                    | NarrativeDialogueStateRecoverySource::LatestValidHistory
                    | NarrativeDialogueStateRecoverySource::DegradedToEmpty
            )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeDialogueStateSafeLoadOutcome {
    pub snapshot: Option<NarrativeDialogueStateSnapshot>,
    pub recovery_report: Option<NarrativeDialogueStateRecoveryReport>,
}

#[derive(Debug, Clone)]
pub struct NarrativeDialogueStateStore {
    root: PathBuf,
    config: NarrativeDialogueStateStoreConfig,
}

impl NarrativeDialogueStateStore {
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            config: NarrativeDialogueStateStoreConfig::default(),
        }
    }

    pub fn with_config(
        root: impl Into<PathBuf>,
        config: NarrativeDialogueStateStoreConfig,
    ) -> Result<Self, NarrativeDialogueStateStoreError> {
        config.validate()?;
        Ok(Self {
            root: root.into(),
            config,
        })
    }

    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    #[must_use]
    pub const fn config(&self) -> NarrativeDialogueStateStoreConfig {
        self.config
    }

    #[must_use]
    pub fn active_snapshot_path(&self) -> PathBuf {
        self.root.join(NARRATIVE_DIALOGUE_STATE_ACTIVE_FILE_NAME)
    }

    #[must_use]
    pub fn active_backup_path(&self) -> PathBuf {
        backup_path_for(&self.active_snapshot_path())
    }

    #[must_use]
    pub fn history_dir(&self) -> PathBuf {
        self.root.join(NARRATIVE_DIALOGUE_STATE_HISTORY_DIR_NAME)
    }

    #[must_use]
    pub fn quarantine_dir(&self) -> PathBuf {
        self.root.join(NARRATIVE_DIALOGUE_STATE_QUARANTINE_DIR_NAME)
    }

    #[must_use]
    pub fn history_snapshot_path(&self, sequence: u64) -> PathBuf {
        self.history_dir().join(format!(
            "seq_{sequence:020}{NARRATIVE_DIALOGUE_STATE_FILE_EXTENSION}"
        ))
    }

    pub fn save_snapshot(
        &self,
        snapshot: &NarrativeDialogueStateSnapshot,
    ) -> Result<NarrativeDialogueStateSaveReport, NarrativeDialogueStateStoreError> {
        self.save_snapshot_with_fault(snapshot, NarrativeDialogueStateFaultInjection::None)
    }

    pub fn save_snapshot_with_fault(
        &self,
        snapshot: &NarrativeDialogueStateSnapshot,
        fault: NarrativeDialogueStateFaultInjection,
    ) -> Result<NarrativeDialogueStateSaveReport, NarrativeDialogueStateStoreError> {
        snapshot.validate()?;
        self.ensure_layout()?;

        let previous_active_seq = match self.load_active()? {
            Some(current) => {
                if snapshot.snapshot_seq <= current.snapshot_seq {
                    return Err(NarrativeDialogueStateStoreError::NonMonotonicSequence {
                        current: current.snapshot_seq,
                        proposed: snapshot.snapshot_seq,
                    });
                }
                Some(current.snapshot_seq)
            }
            None => None,
        };

        let canonical_ron = snapshot.to_canonical_ron()?;
        let new_bytes = canonical_ron.as_bytes();

        let history_path = self.history_snapshot_path(snapshot.snapshot_seq);
        atomic_write_new_file(&history_path, new_bytes)?;
        read_and_validate_snapshot(&history_path, Some(snapshot.snapshot_seq))?;

        let active_path = self.active_snapshot_path();
        let expected_seq = snapshot.snapshot_seq;
        let expected_digest = snapshot.content_blake3_hex.clone();
        if let Err(err) = atomic_replace_with_backup(
            &active_path,
            new_bytes,
            "save_active_narrative_dialogue_state_snapshot",
            fault,
            |bytes, path| {
                let parsed = parse_narrative_dialogue_state_snapshot_ron_bytes(
                    bytes,
                    &path.display().to_string(),
                )?;
                if parsed.snapshot_seq != expected_seq
                    || parsed.content_blake3_hex != expected_digest
                {
                    return Err(NarrativeDialogueStateStoreError::IntegrityMismatch {
                        context: path.display().to_string(),
                        expected: format!("seq={expected_seq}, digest={expected_digest}"),
                        actual: format!(
                            "seq={}, digest={}",
                            parsed.snapshot_seq, parsed.content_blake3_hex
                        ),
                    });
                }
                Ok(())
            },
        ) {
            if matches!(err, NarrativeDialogueStateStoreError::RolledBack { .. })
                && history_path.exists()
            {
                let _ = fs::remove_file(&history_path);
            }
            return Err(err);
        }

        let pruned_sequences = self.prune_history(Some(snapshot.snapshot_seq))?;
        let retained_history_count = list_history_sequences_in_dir(&self.history_dir())?.len();

        Ok(NarrativeDialogueStateSaveReport {
            saved_seq: snapshot.snapshot_seq,
            previous_active_seq,
            graph_id: snapshot.graph_id.clone(),
            chapter_id: snapshot.chapter_id.clone(),
            current_node_id: snapshot.current_node_id.clone(),
            state_blake3_hex: snapshot.state_blake3_hex.clone(),
            content_blake3_hex: snapshot.content_blake3_hex.clone(),
            pruned_sequences,
            retained_history_count,
        })
    }

    pub fn load_active(
        &self,
    ) -> Result<Option<NarrativeDialogueStateSnapshot>, NarrativeDialogueStateStoreError> {
        let active_path = self.active_snapshot_path();
        if !active_path.exists() {
            return Ok(None);
        }
        let snapshot = read_and_validate_snapshot(&active_path, None)?;
        Ok(Some(snapshot))
    }

    pub fn load_active_safe(
        &self,
    ) -> Result<NarrativeDialogueStateSafeLoadOutcome, NarrativeDialogueStateStoreError> {
        match self.load_active() {
            Ok(Some(snapshot)) => Ok(NarrativeDialogueStateSafeLoadOutcome {
                snapshot: Some(snapshot),
                recovery_report: None,
            }),
            Ok(None) => {
                if self.active_backup_path().exists() {
                    let report = self.recover()?;
                    let snapshot = self.load_active()?;
                    Ok(NarrativeDialogueStateSafeLoadOutcome {
                        snapshot,
                        recovery_report: Some(report),
                    })
                } else {
                    Ok(NarrativeDialogueStateSafeLoadOutcome {
                        snapshot: None,
                        recovery_report: None,
                    })
                }
            }
            Err(_) => {
                let report = self.recover()?;
                let snapshot = self.load_active()?;
                Ok(NarrativeDialogueStateSafeLoadOutcome {
                    snapshot,
                    recovery_report: Some(report),
                })
            }
        }
    }

    pub fn load_history_sequence(
        &self,
        sequence: u64,
    ) -> Result<NarrativeDialogueStateSnapshot, NarrativeDialogueStateStoreError> {
        if sequence == 0 {
            return Err(NarrativeDialogueStateStoreError::InvalidSequence { sequence });
        }
        let path = self.history_snapshot_path(sequence);
        if !path.exists() {
            return Err(NarrativeDialogueStateStoreError::SnapshotNotFound { sequence });
        }
        read_and_validate_snapshot(&path, Some(sequence))
    }

    pub fn list_history(
        &self,
    ) -> Result<Vec<NarrativeDialogueStateSnapshotSummary>, NarrativeDialogueStateStoreError> {
        let history_dir = self.history_dir();
        if !history_dir.exists() {
            return Ok(Vec::new());
        }
        let seqs = list_history_sequences_in_dir(&history_dir)?;
        let mut summaries = Vec::with_capacity(seqs.len());
        for seq in seqs {
            let snapshot = self.load_history_sequence(seq)?;
            summaries.push(NarrativeDialogueStateSnapshotSummary::from_snapshot(
                &snapshot,
            ));
        }
        Ok(summaries)
    }

    pub fn rollback_to_sequence(
        &self,
        target_seq: u64,
    ) -> Result<NarrativeDialogueStateRollbackReport, NarrativeDialogueStateStoreError> {
        self.rollback_to_sequence_with_fault(target_seq, NarrativeDialogueStateFaultInjection::None)
    }

    pub fn rollback_to_sequence_with_fault(
        &self,
        target_seq: u64,
        fault: NarrativeDialogueStateFaultInjection,
    ) -> Result<NarrativeDialogueStateRollbackReport, NarrativeDialogueStateStoreError> {
        if target_seq == 0 {
            return Err(NarrativeDialogueStateStoreError::InvalidSequence {
                sequence: target_seq,
            });
        }
        let target_snapshot = self.load_history_sequence(target_seq)?;
        let previous_active_seq = self
            .load_active()
            .ok()
            .flatten()
            .map(|snap| snap.snapshot_seq);

        let canonical_ron = target_snapshot.to_canonical_ron()?;
        let active_path = self.active_snapshot_path();
        let expected_digest = target_snapshot.content_blake3_hex.clone();

        atomic_replace_with_backup(
            &active_path,
            canonical_ron.as_bytes(),
            "rollback_narrative_dialogue_state_snapshot",
            fault,
            |bytes, path| {
                let parsed = parse_narrative_dialogue_state_snapshot_ron_bytes(
                    bytes,
                    &path.display().to_string(),
                )?;
                if parsed.snapshot_seq != target_seq || parsed.content_blake3_hex != expected_digest
                {
                    return Err(NarrativeDialogueStateStoreError::IntegrityMismatch {
                        context: path.display().to_string(),
                        expected: format!("seq={target_seq}, digest={expected_digest}"),
                        actual: format!(
                            "seq={}, digest={}",
                            parsed.snapshot_seq, parsed.content_blake3_hex
                        ),
                    });
                }
                Ok(())
            },
        )?;

        Ok(NarrativeDialogueStateRollbackReport {
            previous_active_seq,
            restored_seq: target_snapshot.snapshot_seq,
            graph_id: target_snapshot.graph_id,
            chapter_id: target_snapshot.chapter_id,
            current_node_id: target_snapshot.current_node_id,
            state_blake3_hex: target_snapshot.state_blake3_hex,
            content_blake3_hex: target_snapshot.content_blake3_hex,
        })
    }

    pub fn diff_sequences(
        &self,
        from_seq: u64,
        to_seq: u64,
    ) -> Result<NarrativeDialogueStateDiff, NarrativeDialogueStateStoreError> {
        let before = self.load_history_sequence(from_seq)?;
        let after = self.load_history_sequence(to_seq)?;
        diff_narrative_dialogue_state_snapshots(&before, &after)
    }

    pub fn list_quarantined_files(&self) -> Result<Vec<String>, NarrativeDialogueStateStoreError> {
        let q_dir = self.quarantine_dir();
        if !q_dir.exists() {
            return Ok(Vec::new());
        }
        let mut names = Vec::new();
        let entries = fs::read_dir(&q_dir).map_err(|err| {
            NarrativeDialogueStateStoreError::io("read_quarantine_dir", &q_dir, &err)
        })?;
        for entry in entries {
            let entry = entry.map_err(|err| {
                NarrativeDialogueStateStoreError::io("read_quarantine_entry", &q_dir, &err)
            })?;
            if let Some(name) = entry.file_name().to_str() {
                names.push(name.to_owned());
            }
        }
        names.sort();
        Ok(names)
    }

    pub fn recover(
        &self,
    ) -> Result<NarrativeDialogueStateRecoveryReport, NarrativeDialogueStateStoreError> {
        let mut report = NarrativeDialogueStateRecoveryReport {
            active_recovery_source: NarrativeDialogueStateRecoverySource::Empty,
            active_seq: None,
            removed_temp_files: Vec::new(),
            cleaned_backups: Vec::new(),
            restored_history_sequences: Vec::new(),
            quarantined_files: Vec::new(),
            pruned_quarantine_files: Vec::new(),
        };

        if !self.root.exists() {
            return Ok(report);
        }

        cleanup_temp_files_in_dir(&self.root, &mut report.removed_temp_files)?;
        let history_dir = self.history_dir();
        if history_dir.exists() {
            cleanup_temp_files_in_dir(&history_dir, &mut report.removed_temp_files)?;
        }
        report.removed_temp_files.sort();

        if history_dir.exists() {
            let candidate_seqs = collect_candidate_history_sequences(&history_dir)?;
            for seq in candidate_seqs {
                let primary_path = self.history_snapshot_path(seq);
                let bak_path = backup_path_for(&primary_path);
                let primary_exists = primary_path.exists();
                let bak_exists = bak_path.exists();

                let primary_check = if primary_exists {
                    Some(read_and_validate_snapshot(&primary_path, Some(seq)))
                } else {
                    None
                };

                match primary_check {
                    Some(Ok(_)) => {
                        if bak_exists {
                            fs::remove_file(&bak_path).map_err(|err| {
                                NarrativeDialogueStateStoreError::io(
                                    "remove_stale_history_backup",
                                    &bak_path,
                                    &err,
                                )
                            })?;
                            report.cleaned_backups.push(bak_path.display().to_string());
                        }
                    }
                    Some(Err(primary_err)) => {
                        let rec = self.quarantine_corrupted_file(&primary_path, &primary_err)?;
                        report.quarantined_files.push(rec);

                        if bak_exists {
                            match read_and_validate_snapshot(&bak_path, Some(seq)) {
                                Ok(_) => {
                                    let bak_bytes = fs::read(&bak_path).map_err(|err| {
                                        NarrativeDialogueStateStoreError::io(
                                            "read_history_backup",
                                            &bak_path,
                                            &err,
                                        )
                                    })?;
                                    atomic_write_new_file(&primary_path, &bak_bytes)?;
                                    fs::remove_file(&bak_path).map_err(|err| {
                                        NarrativeDialogueStateStoreError::io(
                                            "remove_restored_history_backup",
                                            &bak_path,
                                            &err,
                                        )
                                    })?;
                                    report.restored_history_sequences.push(seq);
                                }
                                Err(bak_err) => {
                                    let bak_rec =
                                        self.quarantine_corrupted_file(&bak_path, &bak_err)?;
                                    report.quarantined_files.push(bak_rec);
                                }
                            }
                        }
                    }
                    None => {
                        if bak_exists {
                            match read_and_validate_snapshot(&bak_path, Some(seq)) {
                                Ok(_) => {
                                    let bak_bytes = fs::read(&bak_path).map_err(|err| {
                                        NarrativeDialogueStateStoreError::io(
                                            "read_orphan_history_backup",
                                            &bak_path,
                                            &err,
                                        )
                                    })?;
                                    atomic_write_new_file(&primary_path, &bak_bytes)?;
                                    fs::remove_file(&bak_path).map_err(|err| {
                                        NarrativeDialogueStateStoreError::io(
                                            "remove_restored_orphan_history_backup",
                                            &bak_path,
                                            &err,
                                        )
                                    })?;
                                    report.restored_history_sequences.push(seq);
                                }
                                Err(bak_err) => {
                                    let bak_rec =
                                        self.quarantine_corrupted_file(&bak_path, &bak_err)?;
                                    report.quarantined_files.push(bak_rec);
                                }
                            }
                        }
                    }
                }
            }
        }

        let active_path = self.active_snapshot_path();
        let active_bak = self.active_backup_path();
        let active_exists = active_path.exists();
        let active_bak_exists = active_bak.exists();

        let active_check = if active_exists {
            Some(read_and_validate_snapshot(&active_path, None))
        } else {
            None
        };

        match active_check {
            Some(Ok(valid_active)) => {
                if active_bak_exists {
                    fs::remove_file(&active_bak).map_err(|err| {
                        NarrativeDialogueStateStoreError::io(
                            "remove_stale_active_backup",
                            &active_bak,
                            &err,
                        )
                    })?;
                    report
                        .cleaned_backups
                        .push(active_bak.display().to_string());
                }
                report.active_recovery_source = NarrativeDialogueStateRecoverySource::PrimaryIntact;
                report.active_seq = Some(valid_active.snapshot_seq);
            }
            Some(Err(active_err)) => {
                let rec = self.quarantine_corrupted_file(&active_path, &active_err)?;
                report.quarantined_files.push(rec);
                self.restore_active_fallback(&active_path, &active_bak, &mut report)?;
            }
            None => {
                if active_bak_exists {
                    self.restore_active_fallback(&active_path, &active_bak, &mut report)?;
                } else {
                    report.active_recovery_source = NarrativeDialogueStateRecoverySource::Empty;
                    report.active_seq = None;
                }
            }
        }

        report.cleaned_backups.sort();
        report.restored_history_sequences.sort();
        report.pruned_quarantine_files = self.prune_quarantine()?;
        Ok(report)
    }

    fn restore_active_fallback(
        &self,
        active_path: &Path,
        active_bak: &Path,
        report: &mut NarrativeDialogueStateRecoveryReport,
    ) -> Result<(), NarrativeDialogueStateStoreError> {
        if active_bak.exists() {
            match read_and_validate_snapshot(active_bak, None) {
                Ok(valid_bak) => {
                    let bak_bytes = fs::read(active_bak).map_err(|err| {
                        NarrativeDialogueStateStoreError::io("read_active_backup", active_bak, &err)
                    })?;
                    atomic_write_new_file(active_path, &bak_bytes)?;
                    fs::remove_file(active_bak).map_err(|err| {
                        NarrativeDialogueStateStoreError::io(
                            "remove_restored_active_backup",
                            active_bak,
                            &err,
                        )
                    })?;
                    report.active_recovery_source =
                        NarrativeDialogueStateRecoverySource::BackupFile;
                    report.active_seq = Some(valid_bak.snapshot_seq);
                    return Ok(());
                }
                Err(bak_err) => {
                    let rec = self.quarantine_corrupted_file(active_bak, &bak_err)?;
                    report.quarantined_files.push(rec);
                }
            }
        }

        let history_dir = self.history_dir();
        if history_dir.exists() {
            let seqs = list_history_sequences_in_dir(&history_dir)?;
            for &seq in seqs.iter().rev() {
                let hist_path = self.history_snapshot_path(seq);
                if let Ok(valid_hist) = read_and_validate_snapshot(&hist_path, Some(seq)) {
                    let hist_bytes = fs::read(&hist_path).map_err(|err| {
                        NarrativeDialogueStateStoreError::io(
                            "read_fallback_history",
                            &hist_path,
                            &err,
                        )
                    })?;
                    atomic_write_new_file(active_path, &hist_bytes)?;
                    report.active_recovery_source =
                        NarrativeDialogueStateRecoverySource::LatestValidHistory;
                    report.active_seq = Some(valid_hist.snapshot_seq);
                    return Ok(());
                }
            }
        }

        report.active_recovery_source = NarrativeDialogueStateRecoverySource::DegradedToEmpty;
        report.active_seq = None;
        Ok(())
    }

    fn quarantine_corrupted_file(
        &self,
        bad_path: &Path,
        err: &NarrativeDialogueStateStoreError,
    ) -> Result<NarrativeDialogueStateQuarantineRecord, NarrativeDialogueStateStoreError> {
        let q_dir = self.quarantine_dir();
        fs::create_dir_all(&q_dir).map_err(|io_err| {
            NarrativeDialogueStateStoreError::io("create_quarantine_dir", &q_dir, &io_err)
        })?;

        let raw_bytes = fs::read(bad_path).map_err(|io_err| {
            NarrativeDialogueStateStoreError::io("read_corrupted_file", bad_path, &io_err)
        })?;
        let raw_digest = blake3::hash(&raw_bytes);
        let raw_blake3_hex = encode_hex(raw_digest.as_bytes());
        let short_hash = &raw_blake3_hex[..16];

        let base_name = bad_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("unknown");
        let target_name =
            format!("{base_name}.corrupt.{short_hash}{NARRATIVE_DIALOGUE_STATE_QUARANTINE_SUFFIX}");
        let quarantined_path = q_dir.join(target_name);

        atomic_write_new_file(&quarantined_path, &raw_bytes)?;
        fs::remove_file(bad_path).map_err(|io_err| {
            NarrativeDialogueStateStoreError::io("remove_quarantined_source", bad_path, &io_err)
        })?;

        Ok(NarrativeDialogueStateQuarantineRecord {
            original_path: bad_path.display().to_string(),
            quarantined_path: quarantined_path.display().to_string(),
            raw_blake3_hex,
            error_code: err.error_code(),
            reason: err.to_string(),
        })
    }

    fn ensure_layout(&self) -> Result<(), NarrativeDialogueStateStoreError> {
        fs::create_dir_all(&self.root).map_err(|err| {
            NarrativeDialogueStateStoreError::io("create_store_root", &self.root, &err)
        })?;
        let history_dir = self.history_dir();
        fs::create_dir_all(&history_dir).map_err(|err| {
            NarrativeDialogueStateStoreError::io("create_history_dir", &history_dir, &err)
        })?;
        Ok(())
    }

    fn prune_history(
        &self,
        protected_seq: Option<u64>,
    ) -> Result<Vec<u64>, NarrativeDialogueStateStoreError> {
        let history_dir = self.history_dir();
        if !history_dir.exists() {
            return Ok(Vec::new());
        }
        let seqs = list_history_sequences_in_dir(&history_dir)?;
        if seqs.len() <= self.config.max_history {
            return Ok(Vec::new());
        }
        let excess = seqs.len() - self.config.max_history;
        let mut pruned = Vec::with_capacity(excess);
        for seq in seqs {
            if pruned.len() >= excess {
                break;
            }
            if protected_seq == Some(seq) {
                continue;
            }
            let path = self.history_snapshot_path(seq);
            if path.exists() {
                fs::remove_file(&path).map_err(|err| {
                    NarrativeDialogueStateStoreError::io("prune_old_history_snapshot", &path, &err)
                })?;
            }
            let bak = backup_path_for(&path);
            if bak.exists() {
                let _ = fs::remove_file(&bak);
            }
            pruned.push(seq);
        }
        Ok(pruned)
    }

    fn prune_quarantine(&self) -> Result<Vec<String>, NarrativeDialogueStateStoreError> {
        let names = self.list_quarantined_files()?;
        if names.len() <= self.config.max_quarantine_files {
            return Ok(Vec::new());
        }
        let excess = names.len() - self.config.max_quarantine_files;
        let q_dir = self.quarantine_dir();
        let mut pruned = Vec::with_capacity(excess);
        for name in names.into_iter().take(excess) {
            let path = q_dir.join(&name);
            if path.exists() {
                fs::remove_file(&path).map_err(|err| {
                    NarrativeDialogueStateStoreError::io("prune_old_quarantine_file", &path, &err)
                })?;
            }
            pruned.push(name);
        }
        Ok(pruned)
    }
}

pub fn to_canonical_narrative_dialogue_state_snapshot_ron(
    snapshot: &NarrativeDialogueStateSnapshot,
) -> Result<String, NarrativeDialogueStateStoreError> {
    let mut out = String::with_capacity(1024);
    to_canonical_narrative_dialogue_state_snapshot_ron_into(snapshot, &mut out)?;
    Ok(out)
}

pub fn to_canonical_narrative_dialogue_state_snapshot_ron_into(
    snapshot: &NarrativeDialogueStateSnapshot,
    out: &mut String,
) -> Result<(), NarrativeDialogueStateStoreError> {
    snapshot.validate()?;
    out.clear();
    let raw = ron::ser::to_string_pretty(snapshot, canonical_pretty_config()).map_err(|err| {
        NarrativeDialogueStateStoreError::RonCodec {
            context: format!("serialize snapshot seq {}", snapshot.snapshot_seq),
            message: err.to_string(),
        }
    })?;
    for chunk in raw.split('\r') {
        out.push_str(chunk);
    }
    if !out.ends_with('\n') {
        out.push('\n');
    }
    Ok(())
}

pub fn parse_narrative_dialogue_state_snapshot_ron_str(
    input: &str,
) -> Result<NarrativeDialogueStateSnapshot, NarrativeDialogueStateStoreError> {
    if input.len() > NARRATIVE_DIALOGUE_STATE_MAX_PAYLOAD_BYTES {
        return Err(NarrativeDialogueStateStoreError::LimitExceeded {
            field: "ron_payload_bytes",
            actual: input.len(),
            max_allowed: NARRATIVE_DIALOGUE_STATE_MAX_PAYLOAD_BYTES,
        });
    }
    validate_ron_safety(input, "narrative_dialogue_state_snapshot")?;
    let snapshot: NarrativeDialogueStateSnapshot =
        ron::from_str(input).map_err(|err| NarrativeDialogueStateStoreError::RonCodec {
            context: String::from("narrative_dialogue_state_snapshot"),
            message: err.to_string(),
        })?;
    snapshot.validate()?;
    Ok(snapshot)
}

pub fn parse_narrative_dialogue_state_snapshot_ron_bytes(
    bytes: &[u8],
    context: &str,
) -> Result<NarrativeDialogueStateSnapshot, NarrativeDialogueStateStoreError> {
    if bytes.len() > NARRATIVE_DIALOGUE_STATE_MAX_PAYLOAD_BYTES {
        return Err(NarrativeDialogueStateStoreError::LimitExceeded {
            field: "ron_payload_bytes",
            actual: bytes.len(),
            max_allowed: NARRATIVE_DIALOGUE_STATE_MAX_PAYLOAD_BYTES,
        });
    }
    let text = std::str::from_utf8(bytes).map_err(|err| {
        NarrativeDialogueStateStoreError::InvalidUtf8 {
            context: context.to_owned(),
            valid_up_to: err.valid_up_to(),
            message: err.to_string(),
        }
    })?;
    parse_narrative_dialogue_state_snapshot_ron_str(text)
}

pub fn to_canonical_narrative_dialogue_state_snapshot_json(
    snapshot: &NarrativeDialogueStateSnapshot,
) -> Result<String, NarrativeDialogueStateStoreError> {
    let mut out = String::with_capacity(1024);
    to_canonical_narrative_dialogue_state_snapshot_json_into(snapshot, &mut out)?;
    Ok(out)
}

pub fn to_canonical_narrative_dialogue_state_snapshot_json_into(
    snapshot: &NarrativeDialogueStateSnapshot,
    out: &mut String,
) -> Result<(), NarrativeDialogueStateStoreError> {
    snapshot.validate()?;
    out.clear();
    out.push_str("{\n");
    write_indent(out, 2);
    let _ = writeln!(out, "\"schema_version\": {},", snapshot.schema_version);
    write_indent(out, 2);
    let _ = writeln!(out, "\"snapshot_seq\": {},", snapshot.snapshot_seq);
    write_indent(out, 2);
    let _ = writeln!(out, "\"sim_tick\": {},", snapshot.sim_tick);
    write_indent(out, 2);
    out.push_str("\"graph_id\": ");
    write_json_string(out, &snapshot.graph_id);
    out.push_str(",\n");
    write_indent(out, 2);
    out.push_str("\"chapter_id\": ");
    write_json_string(out, &snapshot.chapter_id);
    out.push_str(",\n");
    write_indent(out, 2);
    out.push_str("\"current_node_id\": ");
    write_json_string(out, &snapshot.current_node_id);
    out.push_str(",\n");

    write_indent(out, 2);
    out.push_str("\"visited_nodes\": ");
    write_string_set_json(out, &snapshot.visited_nodes, 2);
    out.push_str(",\n");

    write_indent(out, 2);
    out.push_str("\"variables\": ");
    write_variables_json(out, &snapshot.variables, 2);
    out.push_str(",\n");

    write_indent(out, 2);
    out.push_str("\"active_locale\": ");
    write_json_string(out, &snapshot.active_locale);
    out.push_str(",\n");

    write_indent(out, 2);
    out.push_str("\"locale_fallback_chain\": ");
    write_string_slice_json(out, &snapshot.locale_fallback_chain, 2);
    out.push_str(",\n");

    write_indent(out, 2);
    out.push_str("\"tags\": ");
    write_string_set_json(out, &snapshot.tags, 2);
    out.push_str(",\n");

    write_indent(out, 2);
    out.push_str("\"metadata\": ");
    write_string_map_json(out, &snapshot.metadata, 2);
    out.push_str(",\n");

    write_indent(out, 2);
    out.push_str("\"state_blake3_hex\": ");
    write_json_string(out, &snapshot.state_blake3_hex);
    out.push_str(",\n");

    write_indent(out, 2);
    out.push_str("\"content_blake3_hex\": ");
    write_json_string(out, &snapshot.content_blake3_hex);
    out.push('\n');
    out.push_str("}\n");
    Ok(())
}

pub fn parse_narrative_dialogue_state_snapshot_json_str(
    input: &str,
) -> Result<NarrativeDialogueStateSnapshot, NarrativeDialogueStateStoreError> {
    if input.len() > NARRATIVE_DIALOGUE_STATE_MAX_PAYLOAD_BYTES {
        return Err(NarrativeDialogueStateStoreError::LimitExceeded {
            field: "json_payload_bytes",
            actual: input.len(),
            max_allowed: NARRATIVE_DIALOGUE_STATE_MAX_PAYLOAD_BYTES,
        });
    }
    let context = "narrative_dialogue_state_snapshot";
    let mut parser = JsonParser::new(input, context, DEFAULT_MAX_NESTING_DEPTH);
    let root = parser.parse_root()?;
    let snapshot = decode_snapshot_json(&root, context)?;
    snapshot.validate()?;
    Ok(snapshot)
}

pub fn parse_narrative_dialogue_state_snapshot_json_bytes(
    bytes: &[u8],
    context: &str,
) -> Result<NarrativeDialogueStateSnapshot, NarrativeDialogueStateStoreError> {
    if bytes.len() > NARRATIVE_DIALOGUE_STATE_MAX_PAYLOAD_BYTES {
        return Err(NarrativeDialogueStateStoreError::LimitExceeded {
            field: "json_payload_bytes",
            actual: bytes.len(),
            max_allowed: NARRATIVE_DIALOGUE_STATE_MAX_PAYLOAD_BYTES,
        });
    }
    let text = std::str::from_utf8(bytes).map_err(|err| {
        NarrativeDialogueStateStoreError::InvalidUtf8 {
            context: context.to_owned(),
            valid_up_to: err.valid_up_to(),
            message: err.to_string(),
        }
    })?;
    parse_narrative_dialogue_state_snapshot_json_str(text)
}

pub fn validate_dialogue_identifier(
    field: &'static str,
    raw: &str,
) -> Result<String, NarrativeDialogueStateStoreError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > NARRATIVE_DIALOGUE_STATE_MAX_ID_LEN {
        return Err(NarrativeDialogueStateStoreError::InvalidIdentifier {
            field,
            value: raw.to_owned(),
            reason: format!("{field} length must be in 1..={NARRATIVE_DIALOGUE_STATE_MAX_ID_LEN}"),
        });
    }
    if trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
    {
        return Err(NarrativeDialogueStateStoreError::InvalidIdentifier {
            field,
            value: raw.to_owned(),
            reason: String::from(
                "identifier must not contain path traversal or separator characters",
            ),
        });
    }
    if trimmed.chars().any(char::is_control) {
        return Err(NarrativeDialogueStateStoreError::InvalidIdentifier {
            field,
            value: raw.to_owned(),
            reason: String::from("identifier must not contain control characters"),
        });
    }
    let bytes = trimmed.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() {
        return Err(NarrativeDialogueStateStoreError::InvalidIdentifier {
            field,
            value: raw.to_owned(),
            reason: String::from("identifier must start with an ASCII alphanumeric character"),
        });
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
    {
        return Err(NarrativeDialogueStateStoreError::InvalidIdentifier {
            field,
            value: raw.to_owned(),
            reason: String::from(
                "allowed characters are ASCII alphanumeric and '.', '_', '-', ':'",
            ),
        });
    }
    Ok(trimmed.to_owned())
}

fn ensure_canonical_identifier(
    field: &'static str,
    value: &str,
) -> Result<(), NarrativeDialogueStateStoreError> {
    let normalized = validate_dialogue_identifier(field, value)?;
    if normalized != value {
        return Err(NarrativeDialogueStateStoreError::InvalidIdentifier {
            field,
            value: value.to_owned(),
            reason: format!("{field} must be trimmed and normalized"),
        });
    }
    Ok(())
}

fn validate_locale(
    field: &'static str,
    raw: &str,
) -> Result<String, NarrativeDialogueStateStoreError> {
    validate_bcp47_locale(raw, field).map_err(|err| {
        NarrativeDialogueStateStoreError::InvalidLocale {
            field,
            locale: raw.to_owned(),
            reason: err.to_string(),
        }
    })
}

fn validate_digest_hex(
    field: &'static str,
    value: &str,
) -> Result<(), NarrativeDialogueStateStoreError> {
    if value.len() != DIGEST_HEX_LEN
        || !value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(NarrativeDialogueStateStoreError::InvalidDigestHex {
            field,
            value: value.to_owned(),
        });
    }
    Ok(())
}

fn validate_tags(tags: &BTreeSet<String>) -> Result<(), NarrativeDialogueStateStoreError> {
    if tags.len() > MAX_TAG_COUNT {
        return Err(NarrativeDialogueStateStoreError::LimitExceeded {
            field: "tags",
            actual: tags.len(),
            max_allowed: MAX_TAG_COUNT,
        });
    }
    for tag in tags {
        if tag.is_empty() || tag.len() > MAX_TAG_LEN {
            return Err(NarrativeDialogueStateStoreError::InvalidMetadataField {
                field: "tags",
                reason: format!("tag length must be in 1..={MAX_TAG_LEN}"),
            });
        }
        if tag.chars().any(char::is_control) {
            return Err(NarrativeDialogueStateStoreError::InvalidMetadataField {
                field: "tags",
                reason: String::from("tag must not contain control characters"),
            });
        }
    }
    Ok(())
}

fn validate_metadata(
    metadata: &BTreeMap<String, String>,
) -> Result<(), NarrativeDialogueStateStoreError> {
    if metadata.len() > MAX_METADATA_COUNT {
        return Err(NarrativeDialogueStateStoreError::LimitExceeded {
            field: "metadata",
            actual: metadata.len(),
            max_allowed: MAX_METADATA_COUNT,
        });
    }
    for (key, value) in metadata {
        if key.is_empty() || key.len() > MAX_METADATA_KEY_LEN {
            return Err(NarrativeDialogueStateStoreError::InvalidMetadataField {
                field: "metadata.key",
                reason: format!("key length must be in 1..={MAX_METADATA_KEY_LEN}"),
            });
        }
        if value.len() > MAX_METADATA_VALUE_LEN {
            return Err(NarrativeDialogueStateStoreError::InvalidMetadataField {
                field: "metadata.value",
                reason: format!("value length must be <= {MAX_METADATA_VALUE_LEN}"),
            });
        }
        if key.chars().any(char::is_control) || value.chars().any(char::is_control) {
            return Err(NarrativeDialogueStateStoreError::InvalidMetadataField {
                field: "metadata",
                reason: String::from("metadata key/value must not contain control characters"),
            });
        }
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

    encode_hex(blake3::hash(&scratch).as_bytes())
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

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[usize::from(byte >> 4)] as char);
        out.push(HEX[usize::from(byte & 0x0f)] as char);
    }
    out
}

fn backup_path_for(target: &Path) -> PathBuf {
    let mut os = target.as_os_str().to_os_string();
    os.push(NARRATIVE_DIALOGUE_STATE_BACKUP_SUFFIX);
    PathBuf::from(os)
}

fn read_and_validate_snapshot(
    path: &Path,
    expected_seq: Option<u64>,
) -> Result<NarrativeDialogueStateSnapshot, NarrativeDialogueStateStoreError> {
    let bytes = fs::read(path)
        .map_err(|err| NarrativeDialogueStateStoreError::io("read_snapshot_file", path, &err))?;
    let snapshot =
        parse_narrative_dialogue_state_snapshot_ron_bytes(&bytes, &path.display().to_string())?;
    if let Some(seq) = expected_seq
        && snapshot.snapshot_seq != seq
    {
        return Err(NarrativeDialogueStateStoreError::IntegrityMismatch {
            context: path.display().to_string(),
            expected: format!("snapshot_seq={seq}"),
            actual: format!("snapshot_seq={}", snapshot.snapshot_seq),
        });
    }
    Ok(snapshot)
}

fn cleanup_temp_files_in_dir(
    dir: &Path,
    removed: &mut Vec<String>,
) -> Result<(), NarrativeDialogueStateStoreError> {
    let entries = fs::read_dir(dir)
        .map_err(|err| NarrativeDialogueStateStoreError::io("scan_temp_files", dir, &err))?;
    for entry in entries {
        let entry = entry
            .map_err(|err| NarrativeDialogueStateStoreError::io("read_dir_entry", dir, &err))?;
        let path = entry.path();
        if let Some(name) = entry.file_name().to_str()
            && name.ends_with(NARRATIVE_DIALOGUE_STATE_TEMP_SUFFIX)
            && path.is_file()
        {
            fs::remove_file(&path).map_err(|err| {
                NarrativeDialogueStateStoreError::io("remove_stale_temp_file", &path, &err)
            })?;
            removed.push(path.display().to_string());
        }
    }
    Ok(())
}

fn list_history_sequences_in_dir(dir: &Path) -> Result<Vec<u64>, NarrativeDialogueStateStoreError> {
    let mut seqs = Vec::new();
    let entries = fs::read_dir(dir)
        .map_err(|err| NarrativeDialogueStateStoreError::io("read_history_dir", dir, &err))?;
    for entry in entries {
        let entry = entry
            .map_err(|err| NarrativeDialogueStateStoreError::io("read_history_entry", dir, &err))?;
        if let Some(name) = entry.file_name().to_str()
            && let Some(stem) = name
                .strip_prefix("seq_")
                .and_then(|s| s.strip_suffix(NARRATIVE_DIALOGUE_STATE_FILE_EXTENSION))
            && let Ok(seq) = stem.parse::<u64>()
            && seq >= 1
        {
            seqs.push(seq);
        }
    }
    seqs.sort_unstable();
    seqs.dedup();
    Ok(seqs)
}

fn collect_candidate_history_sequences(
    dir: &Path,
) -> Result<BTreeSet<u64>, NarrativeDialogueStateStoreError> {
    let mut seqs = BTreeSet::new();
    let bak_ext = format!(
        "{NARRATIVE_DIALOGUE_STATE_FILE_EXTENSION}{NARRATIVE_DIALOGUE_STATE_BACKUP_SUFFIX}"
    );
    let entries = fs::read_dir(dir)
        .map_err(|err| NarrativeDialogueStateStoreError::io("scan_history_dir", dir, &err))?;
    for entry in entries {
        let entry = entry
            .map_err(|err| NarrativeDialogueStateStoreError::io("scan_history_entry", dir, &err))?;
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if let Some(stem) = name
            .strip_prefix("seq_")
            .and_then(|s| s.strip_suffix(&bak_ext))
            && let Ok(seq) = stem.parse::<u64>()
            && seq >= 1
        {
            seqs.insert(seq);
        } else if let Some(stem) = name
            .strip_prefix("seq_")
            .and_then(|s| s.strip_suffix(NARRATIVE_DIALOGUE_STATE_FILE_EXTENSION))
            && let Ok(seq) = stem.parse::<u64>()
            && seq >= 1
        {
            seqs.insert(seq);
        }
    }
    Ok(seqs)
}

fn create_temp_file_with_bytes(
    parent: &Path,
    bytes: &[u8],
) -> Result<NamedTempFile, NarrativeDialogueStateStoreError> {
    let mut temp = Builder::new()
        .prefix(".narrative-dialogue-")
        .suffix(NARRATIVE_DIALOGUE_STATE_TEMP_SUFFIX)
        .tempfile_in(parent)
        .map_err(|err| NarrativeDialogueStateStoreError::io("create_temp_file", parent, &err))?;
    temp.write_all(bytes).map_err(|err| {
        NarrativeDialogueStateStoreError::io("write_temp_file", temp.path(), &err)
    })?;
    temp.as_file()
        .sync_all()
        .map_err(|err| NarrativeDialogueStateStoreError::io("sync_temp_file", temp.path(), &err))?;
    Ok(temp)
}

fn persist_temp_file_atomic(
    mut temp: NamedTempFile,
    target: &Path,
) -> Result<(), NarrativeDialogueStateStoreError> {
    for attempt in 0..ATOMIC_PERSIST_MAX_ATTEMPTS {
        match temp.persist(target) {
            Ok(file) => {
                file.sync_all().map_err(|err| {
                    NarrativeDialogueStateStoreError::io("sync_target_file", target, &err)
                })?;
                return Ok(());
            }
            Err(err) => {
                if attempt + 1 < ATOMIC_PERSIST_MAX_ATTEMPTS
                    && matches!(
                        err.error.kind(),
                        std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::AlreadyExists
                    )
                {
                    temp = err.file;
                    continue;
                }
                return Err(NarrativeDialogueStateStoreError::io(
                    "persist_temp_file",
                    target,
                    &err.error,
                ));
            }
        }
    }
    Err(NarrativeDialogueStateStoreError::Io {
        operation: "persist_temp_file",
        path: target.display().to_string(),
        message: String::from("atomic persist retry attempts exhausted"),
    })
}

fn atomic_write_new_file(
    target: &Path,
    bytes: &[u8],
) -> Result<(), NarrativeDialogueStateStoreError> {
    let parent = target
        .parent()
        .ok_or_else(|| NarrativeDialogueStateStoreError::Io {
            operation: "resolve_parent_dir",
            path: target.display().to_string(),
            message: String::from("target path has no parent directory"),
        })?;
    fs::create_dir_all(parent)
        .map_err(|err| NarrativeDialogueStateStoreError::io("create_parent_dir", parent, &err))?;
    let temp = create_temp_file_with_bytes(parent, bytes)?;
    persist_temp_file_atomic(temp, target)
}

fn atomic_replace_with_backup<F>(
    target: &Path,
    new_bytes: &[u8],
    operation: &'static str,
    fault: NarrativeDialogueStateFaultInjection,
    verify_readback: F,
) -> Result<(), NarrativeDialogueStateStoreError>
where
    F: Fn(&[u8], &Path) -> Result<(), NarrativeDialogueStateStoreError>,
{
    let parent = target
        .parent()
        .ok_or_else(|| NarrativeDialogueStateStoreError::Io {
            operation: "resolve_parent_dir",
            path: target.display().to_string(),
            message: String::from("target path has no parent directory"),
        })?;
    fs::create_dir_all(parent)
        .map_err(|err| NarrativeDialogueStateStoreError::io("create_parent_dir", parent, &err))?;

    let temp = create_temp_file_with_bytes(parent, new_bytes)?;

    if fault == NarrativeDialogueStateFaultInjection::FailBeforeReplace {
        drop(temp);
        return Err(NarrativeDialogueStateStoreError::RolledBack {
            operation,
            path: target.display().to_string(),
            reason: String::from("injected failure before atomic replace"),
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
            return Err(NarrativeDialogueStateStoreError::io(
                "read_previous_target",
                target,
                &err,
            ));
        }
    };

    if fault == NarrativeDialogueStateFaultInjection::SimulateHalfWriteCrash {
        let (_file, _kept_tmp_path) = temp.keep().map_err(|err| {
            NarrativeDialogueStateStoreError::io("keep_simulated_tmp", parent, &err.error)
        })?;
        let half_len = (new_bytes.len() / 2).max(1).min(new_bytes.len());
        fs::write(target, &new_bytes[..half_len]).map_err(|err| {
            NarrativeDialogueStateStoreError::io("write_simulated_half_write", target, &err)
        })?;
        return Err(NarrativeDialogueStateStoreError::CrashSimulated {
            operation,
            path: target.display().to_string(),
            reason: String::from("simulated half-write crash with retained .bak and .tmp"),
        });
    }

    if fault == NarrativeDialogueStateFaultInjection::FailDuringReplaceRollback {
        drop(temp);
        rollback_from_backup(target, &bak_path, previous_bytes.as_deref())?;
        return Err(NarrativeDialogueStateStoreError::RolledBack {
            operation,
            path: target.display().to_string(),
            reason: String::from("injected failure during replace; restored from .bak"),
        });
    }

    if let Err(persist_err) = persist_temp_file_atomic(temp, target) {
        rollback_from_backup(target, &bak_path, previous_bytes.as_deref())?;
        return Err(NarrativeDialogueStateStoreError::RolledBack {
            operation,
            path: target.display().to_string(),
            reason: format!("atomic replace failed and rolled back: {persist_err}"),
        });
    }

    let readback_result = fs::read(target)
        .map_err(|err| NarrativeDialogueStateStoreError::io("readback_target", target, &err))
        .and_then(|bytes| verify_readback(&bytes, target));
    if let Err(verify_err) = readback_result {
        rollback_from_backup(target, &bak_path, previous_bytes.as_deref())?;
        return Err(NarrativeDialogueStateStoreError::RolledBack {
            operation,
            path: target.display().to_string(),
            reason: format!("readback verification failed and rolled back: {verify_err}"),
        });
    }

    if bak_path.exists() {
        fs::remove_file(&bak_path).map_err(|err| {
            NarrativeDialogueStateStoreError::io("remove_committed_backup", &bak_path, &err)
        })?;
    }
    Ok(())
}

fn rollback_from_backup(
    target: &Path,
    bak_path: &Path,
    previous_bytes: Option<&[u8]>,
) -> Result<(), NarrativeDialogueStateStoreError> {
    if let Some(prev) = previous_bytes {
        atomic_write_new_file(target, prev)?;
    } else if target.exists() {
        fs::remove_file(target).map_err(|err| {
            NarrativeDialogueStateStoreError::io("remove_partial_new_target", target, &err)
        })?;
    }
    if bak_path.exists() {
        fs::remove_file(bak_path).map_err(|err| {
            NarrativeDialogueStateStoreError::io("remove_rolled_back_backup", bak_path, &err)
        })?;
    }
    Ok(())
}

fn validate_ron_safety(input: &str, context: &str) -> Result<(), NarrativeDialogueStateStoreError> {
    validate_ron_text_safety(input, context, DEFAULT_MAX_NESTING_DEPTH).map_err(|err| match err {
        PersistError::NestingDepthExceeded { depth, max_depth } => {
            NarrativeDialogueStateStoreError::NestingDepthExceeded { depth, max_depth }
        }
        other => NarrativeDialogueStateStoreError::RonCodec {
            context: context.to_owned(),
            message: other.to_string(),
        },
    })
}

fn write_indent(out: &mut String, spaces: usize) {
    for _ in 0..spaces {
        out.push(' ');
    }
}

fn write_json_string(out: &mut String, value: &str) {
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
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

fn write_string_set_json(out: &mut String, set: &BTreeSet<String>, indent: usize) {
    if set.is_empty() {
        out.push_str("[]");
        return;
    }
    out.push_str("[\n");
    let len = set.len();
    for (idx, item) in set.iter().enumerate() {
        write_indent(out, indent + 2);
        write_json_string(out, item);
        if idx + 1 < len {
            out.push(',');
        }
        out.push('\n');
    }
    write_indent(out, indent);
    out.push(']');
}

fn write_string_slice_json(out: &mut String, items: &[String], indent: usize) {
    if items.is_empty() {
        out.push_str("[]");
        return;
    }
    out.push_str("[\n");
    let len = items.len();
    for (idx, item) in items.iter().enumerate() {
        write_indent(out, indent + 2);
        write_json_string(out, item);
        if idx + 1 < len {
            out.push(',');
        }
        out.push('\n');
    }
    write_indent(out, indent);
    out.push(']');
}

fn write_string_map_json(out: &mut String, map: &BTreeMap<String, String>, indent: usize) {
    if map.is_empty() {
        out.push_str("{}");
        return;
    }
    out.push_str("{\n");
    let len = map.len();
    for (idx, (k, v)) in map.iter().enumerate() {
        write_indent(out, indent + 2);
        write_json_string(out, k);
        out.push_str(": ");
        write_json_string(out, v);
        if idx + 1 < len {
            out.push(',');
        }
        out.push('\n');
    }
    write_indent(out, indent);
    out.push('}');
}

fn write_variables_json(
    out: &mut String,
    vars: &BTreeMap<String, NarrativeDialogueVarValue>,
    indent: usize,
) {
    if vars.is_empty() {
        out.push_str("{}");
        return;
    }
    out.push_str("{\n");
    let len = vars.len();
    for (idx, (key, val)) in vars.iter().enumerate() {
        write_indent(out, indent + 2);
        write_json_string(out, key);
        out.push_str(": {\n");
        write_indent(out, indent + 4);
        out.push_str("\"type\": ");
        write_json_string(out, val.type_name());
        out.push_str(",\n");
        write_indent(out, indent + 4);
        out.push_str("\"value\": ");
        match val {
            NarrativeDialogueVarValue::Int(v) | NarrativeDialogueVarValue::FixedPermille(v) => {
                let _ = write!(out, "{v}");
            }
            NarrativeDialogueVarValue::Bool(b) => {
                out.push_str(if *b { "true" } else { "false" });
            }
            NarrativeDialogueVarValue::Str(s) | NarrativeDialogueVarValue::Tag(s) => {
                write_json_string(out, s);
            }
        }
        out.push('\n');
        write_indent(out, indent + 2);
        out.push('}');
        if idx + 1 < len {
            out.push(',');
        }
        out.push('\n');
    }
    write_indent(out, indent);
    out.push('}');
}

#[derive(Debug)]
enum JsonValue {
    Null,
    Bool(bool),
    Int(i64),
    Uint(u64),
    String(String),
    Array(Vec<Self>),
    Object(BTreeMap<String, Self>),
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    context: &'a str,
    max_depth: usize,
}

impl<'a> JsonParser<'a> {
    const fn new(input: &'a str, context: &'a str, max_depth: usize) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
            context,
            max_depth,
        }
    }

    fn parse_root(&mut self) -> Result<JsonValue, NarrativeDialogueStateStoreError> {
        self.skip_ws();
        let val = self.parse_value(0)?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(self.err("unexpected trailing characters after JSON root"));
        }
        Ok(val)
    }

    fn err(&self, message: impl Into<String>) -> NarrativeDialogueStateStoreError {
        NarrativeDialogueStateStoreError::JsonCodec {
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

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, NarrativeDialogueStateStoreError> {
        if depth > self.max_depth {
            return Err(NarrativeDialogueStateStoreError::NestingDepthExceeded {
                depth,
                max_depth: self.max_depth,
            });
        }
        self.skip_ws();
        let Some(b) = self.peek() else {
            return Err(self.err("unexpected end of JSON input"));
        };
        match b {
            b'{' => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b'"' => self.parse_string().map(JsonValue::String),
            b't' => self.parse_literal(b"true", JsonValue::Bool(true)),
            b'f' => self.parse_literal(b"false", JsonValue::Bool(false)),
            b'n' => self.parse_literal(b"null", JsonValue::Null),
            b'-' | b'0'..=b'9' => self.parse_integer(),
            other => Err(self.err(format!("unexpected token byte 0x{other:02x}"))),
        }
    }

    fn parse_literal(
        &mut self,
        expected: &[u8],
        val: JsonValue,
    ) -> Result<JsonValue, NarrativeDialogueStateStoreError> {
        if self.bytes.get(self.pos..self.pos + expected.len()) == Some(expected) {
            self.pos += expected.len();
            Ok(val)
        } else {
            Err(self.err("invalid JSON literal"))
        }
    }

    fn parse_object(
        &mut self,
        depth: usize,
    ) -> Result<JsonValue, NarrativeDialogueStateStoreError> {
        self.pos += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(self.err("expected string key in JSON object"));
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(self.err("expected `:` after JSON object key"));
            }
            self.pos += 1;
            let value = self.parse_value(depth)?;
            if map.insert(key.clone(), value).is_some() {
                return Err(self.err(format!("duplicate JSON object key `{key}`")));
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err(self.err("expected `,` or `}` in JSON object")),
            }
        }
        Ok(JsonValue::Object(map))
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, NarrativeDialogueStateStoreError> {
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            let value = self.parse_value(depth)?;
            items.push(value);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err(self.err("expected `,` or `]` in JSON array")),
            }
        }
        Ok(JsonValue::Array(items))
    }

    fn parse_string(&mut self) -> Result<String, NarrativeDialogueStateStoreError> {
        if self.peek() != Some(b'"') {
            return Err(self.err("expected `\"` to start JSON string"));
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
                let Some(&esc) = self.bytes.get(self.pos) else {
                    return Err(self.err("unterminated escape sequence in JSON string"));
                };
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
                        let code = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                return Err(self.err("missing low surrogate in JSON string"));
                            }
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err(self.err("invalid low surrogate in JSON string"));
                            }
                            let combined = 0x10000
                                + ((u32::from(code) - 0xD800) << 10)
                                + (u32::from(low) - 0xDC00);
                            let Some(ch) = char::from_u32(combined) else {
                                return Err(self.err("invalid Unicode scalar from surrogate pair"));
                            };
                            out.push(ch);
                        } else {
                            let Some(ch) = char::from_u32(u32::from(code)) else {
                                return Err(self.err("invalid Unicode scalar in JSON escape"));
                            };
                            out.push(ch);
                        }
                    }
                    _ => return Err(self.err("invalid escape sequence in JSON string")),
                }
            } else if b < 0x20 {
                return Err(self.err("unescaped control character in JSON string"));
            } else {
                let rest = &self.bytes[self.pos..];
                let text = std::str::from_utf8(rest)
                    .map_err(|_| self.err("invalid UTF-8 inside JSON string"))?;
                let Some(ch) = text.chars().next() else {
                    return Err(self.err("unexpected end of UTF-8 string"));
                };
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err(self.err("unterminated JSON string"))
    }

    fn parse_hex4(&mut self) -> Result<u16, NarrativeDialogueStateStoreError> {
        let Some(slice) = self.bytes.get(self.pos..self.pos + 4) else {
            return Err(self.err("truncated \\uXXXX escape in JSON string"));
        };
        self.pos += 4;
        let hex_str =
            std::str::from_utf8(slice).map_err(|_| self.err("invalid hex in \\uXXXX escape"))?;
        u16::from_str_radix(hex_str, 16)
            .map_err(|_| self.err("invalid hex digit in \\uXXXX escape"))
    }

    fn parse_integer(&mut self) -> Result<JsonValue, NarrativeDialogueStateStoreError> {
        let start = self.pos;
        let negative = if self.peek() == Some(b'-') {
            self.pos += 1;
            true
        } else {
            false
        };
        let digits_start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == digits_start {
            return Err(self.err("expected digits in JSON number"));
        }
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err(self.err("floating-point numbers are forbidden in deterministic JSON"));
        }
        let raw = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| self.err("invalid number bytes"))?;
        if negative {
            let val = raw
                .parse::<i64>()
                .map_err(|_| self.err(format!("invalid signed integer `{raw}`")))?;
            Ok(JsonValue::Int(val))
        } else {
            let val = raw
                .parse::<u64>()
                .map_err(|_| self.err(format!("invalid unsigned integer `{raw}`")))?;
            Ok(JsonValue::Uint(val))
        }
    }
}

fn json_err(context: &str, message: impl Into<String>) -> NarrativeDialogueStateStoreError {
    NarrativeDialogueStateStoreError::JsonCodec {
        context: context.to_owned(),
        message: message.into(),
    }
}

fn expect_object<'a>(
    value: &'a JsonValue,
    context: &str,
) -> Result<&'a BTreeMap<String, JsonValue>, NarrativeDialogueStateStoreError> {
    match value {
        JsonValue::Object(map) => Ok(map),
        _ => Err(json_err(context, "expected JSON object")),
    }
}

fn ensure_known_fields(
    map: &BTreeMap<String, JsonValue>,
    allowed: &[&str],
    context: &str,
) -> Result<(), NarrativeDialogueStateStoreError> {
    for key in map.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(json_err(context, format!("unknown field `{key}`")));
        }
    }
    Ok(())
}

fn require_field<'a>(
    map: &'a BTreeMap<String, JsonValue>,
    key: &str,
    context: &str,
) -> Result<&'a JsonValue, NarrativeDialogueStateStoreError> {
    map.get(key)
        .ok_or_else(|| json_err(context, format!("missing required field `{key}`")))
}

fn expect_str<'a>(
    value: &'a JsonValue,
    context: &str,
) -> Result<&'a str, NarrativeDialogueStateStoreError> {
    match value {
        JsonValue::String(s) => Ok(s.as_str()),
        _ => Err(json_err(context, "expected JSON string")),
    }
}

fn expect_bool(value: &JsonValue, context: &str) -> Result<bool, NarrativeDialogueStateStoreError> {
    match value {
        JsonValue::Bool(b) => Ok(*b),
        _ => Err(json_err(context, "expected JSON boolean")),
    }
}

fn expect_u64(value: &JsonValue, context: &str) -> Result<u64, NarrativeDialogueStateStoreError> {
    match value {
        JsonValue::Uint(v) => Ok(*v),
        JsonValue::Int(v) if *v >= 0 => {
            u64::try_from(*v).map_err(|_| json_err(context, "u64 range"))
        }
        _ => Err(json_err(context, "expected non-negative JSON integer")),
    }
}

fn expect_i64(value: &JsonValue, context: &str) -> Result<i64, NarrativeDialogueStateStoreError> {
    match value {
        JsonValue::Int(v) => Ok(*v),
        JsonValue::Uint(v) => i64::try_from(*v)
            .map_err(|_| json_err(context, format!("integer {v} out of i64 range"))),
        _ => Err(json_err(context, "expected JSON integer")),
    }
}

fn expect_u32(value: &JsonValue, context: &str) -> Result<u32, NarrativeDialogueStateStoreError> {
    let raw = expect_u64(value, context)?;
    u32::try_from(raw).map_err(|_| json_err(context, format!("integer {raw} out of u32 range")))
}

fn decode_string_set(
    value: &JsonValue,
    context: &str,
) -> Result<BTreeSet<String>, NarrativeDialogueStateStoreError> {
    let JsonValue::Array(items) = value else {
        return Err(json_err(context, "expected JSON array of strings"));
    };
    let mut set = BTreeSet::new();
    for item in items {
        let s = expect_str(item, context)?;
        if !set.insert(s.to_owned()) {
            return Err(json_err(context, format!("duplicate string element `{s}`")));
        }
    }
    Ok(set)
}

fn decode_string_vec(
    value: &JsonValue,
    context: &str,
) -> Result<Vec<String>, NarrativeDialogueStateStoreError> {
    let JsonValue::Array(items) = value else {
        return Err(json_err(context, "expected JSON array of strings"));
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        out.push(expect_str(item, context)?.to_owned());
    }
    Ok(out)
}

fn decode_string_map(
    value: &JsonValue,
    context: &str,
) -> Result<BTreeMap<String, String>, NarrativeDialogueStateStoreError> {
    let obj = expect_object(value, context)?;
    let mut out = BTreeMap::new();
    for (k, v) in obj {
        let s = expect_str(v, context)?;
        out.insert(k.clone(), s.to_owned());
    }
    Ok(out)
}

fn decode_variables_json(
    value: &JsonValue,
    context: &str,
) -> Result<BTreeMap<String, NarrativeDialogueVarValue>, NarrativeDialogueStateStoreError> {
    let obj = expect_object(value, context)?;
    let mut vars = BTreeMap::new();
    for (key, entry_val) in obj {
        let entry_obj = expect_object(entry_val, "variables.entry")?;
        ensure_known_fields(entry_obj, &["type", "value"], "variables.entry")?;
        let kind = expect_str(
            require_field(entry_obj, "type", "variables.entry")?,
            "variables.entry.type",
        )?;
        let raw_value = require_field(entry_obj, "value", "variables.entry")?;
        let parsed = match kind {
            "Int" => NarrativeDialogueVarValue::Int(expect_i64(raw_value, "variables.Int")?),
            "Bool" => NarrativeDialogueVarValue::Bool(expect_bool(raw_value, "variables.Bool")?),
            "Str" => {
                NarrativeDialogueVarValue::Str(expect_str(raw_value, "variables.Str")?.to_owned())
            }
            "FixedPermille" => NarrativeDialogueVarValue::FixedPermille(expect_i64(
                raw_value,
                "variables.FixedPermille",
            )?),
            "Tag" => {
                NarrativeDialogueVarValue::Tag(expect_str(raw_value, "variables.Tag")?.to_owned())
            }
            other => {
                return Err(json_err(
                    context,
                    format!("unknown NarrativeDialogueVarValue type `{other}`"),
                ));
            }
        };
        vars.insert(key.clone(), parsed);
    }
    Ok(vars)
}

fn decode_snapshot_json(
    value: &JsonValue,
    context: &str,
) -> Result<NarrativeDialogueStateSnapshot, NarrativeDialogueStateStoreError> {
    let obj = expect_object(value, context)?;
    ensure_known_fields(
        obj,
        &[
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
        ],
        context,
    )?;

    Ok(NarrativeDialogueStateSnapshot {
        schema_version: expect_u32(
            require_field(obj, "schema_version", context)?,
            "schema_version",
        )?,
        snapshot_seq: expect_u64(require_field(obj, "snapshot_seq", context)?, "snapshot_seq")?,
        sim_tick: expect_u64(require_field(obj, "sim_tick", context)?, "sim_tick")?,
        graph_id: expect_str(require_field(obj, "graph_id", context)?, "graph_id")?.to_owned(),
        chapter_id: expect_str(require_field(obj, "chapter_id", context)?, "chapter_id")?
            .to_owned(),
        current_node_id: expect_str(
            require_field(obj, "current_node_id", context)?,
            "current_node_id",
        )?
        .to_owned(),
        visited_nodes: decode_string_set(
            require_field(obj, "visited_nodes", context)?,
            "visited_nodes",
        )?,
        variables: decode_variables_json(require_field(obj, "variables", context)?, "variables")?,
        active_locale: expect_str(
            require_field(obj, "active_locale", context)?,
            "active_locale",
        )?
        .to_owned(),
        locale_fallback_chain: decode_string_vec(
            require_field(obj, "locale_fallback_chain", context)?,
            "locale_fallback_chain",
        )?,
        tags: decode_string_set(require_field(obj, "tags", context)?, "tags")?,
        metadata: decode_string_map(require_field(obj, "metadata", context)?, "metadata")?,
        state_blake3_hex: expect_str(
            require_field(obj, "state_blake3_hex", context)?,
            "state_blake3_hex",
        )?
        .to_owned(),
        content_blake3_hex: expect_str(
            require_field(obj, "content_blake3_hex", context)?,
            "content_blake3_hex",
        )?
        .to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn sample_snapshot(
        seq: u64,
        sim_tick: u64,
        node: &str,
        locale: &str,
    ) -> NarrativeDialogueStateSnapshot {
        let mut vars = BTreeMap::new();
        vars.insert(
            String::from("trust_level"),
            NarrativeDialogueVarValue::Int(10 + i64::try_from(seq).expect("seq fits i64")),
        );
        vars.insert(
            String::from("met_guard"),
            NarrativeDialogueVarValue::Bool(true),
        );
        vars.insert(
            String::from("player_title"),
            NarrativeDialogueVarValue::Str(String::from("Wayfarer")),
        );
        vars.insert(
            String::from("reputation_ratio"),
            NarrativeDialogueVarValue::FixedPermille(750),
        );
        vars.insert(
            String::from("faction_stance"),
            NarrativeDialogueVarValue::Tag(String::from("faction:guild.friendly")),
        );
        let mut tags = BTreeSet::new();
        tags.insert(String::from("act1"));
        let mut metadata = BTreeMap::new();
        metadata.insert(String::from("source"), String::from("unit"));
        NarrativeDialogueStateSnapshot::new(
            seq,
            sim_tick,
            "dlg.act1.gate",
            "chapter.01",
            node,
            [String::from("node.entry"), node.to_owned()],
            vars,
            locale,
            [String::from("zh-Hans"), String::from("en-US")],
            tags,
            metadata,
        )
        .expect("sample snapshot")
    }

    #[test]
    fn unit_validation_and_tamper_detection() {
        let mut snap = sample_snapshot(1, 100, "node.bridge", "zh-hans-cn");
        assert_eq!(snap.active_locale, "zh-Hans-CN");
        snap.validate().expect("valid");

        snap.sim_tick = 999;
        assert!(matches!(
            snap.validate(),
            Err(NarrativeDialogueStateStoreError::IntegrityMismatch { .. })
        ));

        assert!(matches!(
            validate_dialogue_identifier("graph_id", "../escape"),
            Err(NarrativeDialogueStateStoreError::InvalidIdentifier { .. })
        ));
    }

    #[test]
    fn unit_ron_json_roundtrip_and_zero_realloc_reused_buffer() {
        let snap = sample_snapshot(2, 240, "node.market", "en-US");
        let ron_text = to_canonical_narrative_dialogue_state_snapshot_ron(&snap).expect("ron");
        assert!(ron_text.ends_with('\n'));
        assert!(!ron_text.contains('\r'));
        let mut ron_buf = String::with_capacity(ron_text.len() + 64);
        ron_buf.push_str("DIRTY_RON_PREFIX");
        let ron_cap = ron_buf.capacity();
        to_canonical_narrative_dialogue_state_snapshot_ron_into(&snap, &mut ron_buf)
            .expect("ron_into");
        assert_eq!(ron_text, ron_buf);
        assert_eq!(ron_buf.capacity(), ron_cap);
        assert_eq!(
            parse_narrative_dialogue_state_snapshot_ron_str(&ron_text).expect("parse ron"),
            snap
        );

        let json_text = to_canonical_narrative_dialogue_state_snapshot_json(&snap).expect("json");
        assert!(json_text.ends_with('\n'));
        assert!(!json_text.contains('\r'));
        let mut json_buf = String::with_capacity(json_text.len() + 64);
        json_buf.push_str("DIRTY_JSON_PREFIX");
        let json_cap = json_buf.capacity();
        to_canonical_narrative_dialogue_state_snapshot_json_into(&snap, &mut json_buf)
            .expect("json_into");
        assert_eq!(json_text, json_buf);
        assert_eq!(json_buf.capacity(), json_cap);
        assert_eq!(
            parse_narrative_dialogue_state_snapshot_json_str(&json_text).expect("parse json"),
            snap
        );
    }

    #[test]
    fn unit_ring_prune_rollback_diff_and_quarantine_recover() {
        let dir = TempDir::new().expect("tempdir");
        let store = NarrativeDialogueStateStore::with_config(
            dir.path(),
            NarrativeDialogueStateStoreConfig {
                max_history: 2,
                max_quarantine_files: 4,
            },
        )
        .expect("store");

        store
            .save_snapshot(&sample_snapshot(1, 10, "node.entry", "en-US"))
            .expect("s1");
        store
            .save_snapshot(&sample_snapshot(2, 20, "node.gate", "zh-Hans"))
            .expect("s2");
        let rep3 = store
            .save_snapshot(&sample_snapshot(3, 30, "node.hall", "ja-JP"))
            .expect("s3");
        assert_eq!(rep3.pruned_sequences, vec![1]);
        assert!(matches!(
            store.load_history_sequence(1),
            Err(NarrativeDialogueStateStoreError::SnapshotNotFound { sequence: 1 })
        ));

        let diff = store.diff_sequences(2, 3).expect("diff 2->3");
        assert!(diff.node_migrated);
        assert_eq!(diff.from_node_id, "node.gate");
        assert_eq!(diff.to_node_id, "node.hall");
        assert!(diff.locale_changed);
        assert_eq!(diff.modified_variable_count, 1);

        let rb = store.rollback_to_sequence(2).expect("rollback to 2");
        assert_eq!(rb.restored_seq, 2);
        assert_eq!(
            store
                .load_active()
                .expect("active")
                .expect("some")
                .snapshot_seq,
            2
        );

        let crash = store
            .save_snapshot_with_fault(
                &sample_snapshot(4, 40, "node.end", "fr-FR"),
                NarrativeDialogueStateFaultInjection::SimulateHalfWriteCrash,
            )
            .expect_err("crash");
        assert!(matches!(
            crash,
            NarrativeDialogueStateStoreError::CrashSimulated { .. }
        ));

        let rec1 = store.recover().expect("recover 1");
        assert_eq!(
            rec1.active_recovery_source,
            NarrativeDialogueStateRecoverySource::BackupFile
        );
        assert_eq!(rec1.active_seq, Some(2));
        assert_eq!(rec1.quarantined_files.len(), 1);
        assert!(!rec1.removed_temp_files.is_empty());

        let rec2 = store.recover().expect("recover 2");
        assert!(!rec2.had_repairs());
        assert_eq!(
            rec2.active_recovery_source,
            NarrativeDialogueStateRecoverySource::PrimaryIntact
        );
    }
}

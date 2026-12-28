use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use unbound_engine_core::{Blake3Hasher, hash_to_hex};

use crate::doctor::normalize_display_path;
use crate::json::{JsonValue, ParsedJson};
use crate::{
    EXIT_OK, EXIT_SNAPSHOT_DIFF_DETECTED, EXIT_SNAPSHOT_DIFF_IO_ERROR,
    EXIT_SNAPSHOT_DIFF_MALFORMED, HubError,
};

pub const SNAPSHOT_DIFF_JSON_SCHEMA_VERSION: u64 = 1;
pub const SNAPSHOT_DIFF_SNAPSHOT_DIGEST_DOMAIN: &str = "unbound.hub.snapshot_diff.snapshot.v1";
pub const SNAPSHOT_DIFF_REPORT_DIGEST_DOMAIN: &str = "unbound.hub.snapshot_diff.report.v1";
pub const MAX_SNAPSHOT_FILE_BYTES: u64 = 32 * 1024 * 1024;
pub const MAX_SNAPSHOT_PARSE_DEPTH: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SnapshotDiffOutputFormat {
    #[default]
    Text,
    Markdown,
    Json,
}

impl SnapshotDiffOutputFormat {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Markdown => "markdown",
            Self::Json => "json",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "text" | "plain" => Ok(Self::Text),
            "markdown" | "md" => Ok(Self::Markdown),
            "json" => Ok(Self::Json),
            other => Err(format!(
                "invalid `--format` value `{other}` (expected `text`, `markdown`, or `json`)"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotInputFormat {
    Json,
    Ron,
}

impl SnapshotInputFormat {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Ron => "ron",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SnapshotDiffOptions {
    pub fail_on_diff: bool,
    pub output_format: SnapshotDiffOutputFormat,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnapshotValue {
    Null,
    Bool(bool),
    Number(String),
    String(String),
    Array(Vec<SnapshotValue>),
    Object(BTreeMap<String, SnapshotValue>),
}

impl SnapshotValue {
    fn from_parsed_json(value: ParsedJson) -> Self {
        match value {
            ParsedJson::Null => Self::Null,
            ParsedJson::Bool(b) => Self::Bool(b),
            ParsedJson::Number(n) => Self::Number(canonical_number_str(&n)),
            ParsedJson::String(s) => Self::String(s),
            ParsedJson::Array(items) => {
                Self::Array(items.into_iter().map(Self::from_parsed_json).collect())
            }
            ParsedJson::Object(map) => Self::Object(
                map.into_iter()
                    .map(|(k, v)| (k, Self::from_parsed_json(v)))
                    .collect(),
            ),
        }
    }

    fn type_name(&self) -> &'static str {
        match self {
            Self::Null => "null",
            Self::Bool(_) => "bool",
            Self::Number(_) => "number",
            Self::String(_) => "string",
            Self::Array(_) => "array",
            Self::Object(_) => "object",
        }
    }

    fn to_compact_canonical_string(&self) -> String {
        let mut out = String::new();
        self.write_compact_into(&mut out);
        out
    }

    fn write_compact_into(&self, out: &mut String) {
        match self {
            Self::Null => out.push_str("null"),
            Self::Bool(true) => out.push_str("true"),
            Self::Bool(false) => out.push_str("false"),
            Self::Number(n) => out.push_str(n),
            Self::String(s) => write_quoted_string(s, out),
            Self::Array(items) => {
                out.push('[');
                for (idx, item) in items.iter().enumerate() {
                    if idx > 0 {
                        out.push(',');
                    }
                    item.write_compact_into(out);
                }
                out.push(']');
            }
            Self::Object(map) => {
                out.push('{');
                for (idx, (k, v)) in map.iter().enumerate() {
                    if idx > 0 {
                        out.push(',');
                    }
                    write_quoted_string(k, out);
                    out.push(':');
                    v.write_compact_into(out);
                }
                out.push('}');
            }
        }
    }

    fn hash_into(&self, hasher: &mut Blake3Hasher) {
        match self {
            Self::Null => {
                hasher.write_u32(0);
            }
            Self::Bool(b) => {
                hasher.write_u32(1);
                hasher.write_u32(u32::from(*b));
            }
            Self::Number(n) => {
                hasher.write_u32(2);
                hasher.write_str(n);
            }
            Self::String(s) => {
                hasher.write_u32(3);
                hasher.write_str(s);
            }
            Self::Array(items) => {
                hasher.write_u32(4);
                hasher.write_u64(items.len() as u64);
                for item in items {
                    item.hash_into(hasher);
                }
            }
            Self::Object(map) => {
                hasher.write_u32(5);
                hasher.write_u64(map.len() as u64);
                for (k, v) in map {
                    hasher.write_str(k);
                    v.hash_into(hasher);
                }
            }
        }
    }

    fn canonical_blake3_hex(&self) -> String {
        let mut hasher = Blake3Hasher::new();
        hasher.write_str(SNAPSHOT_DIFF_SNAPSHOT_DIGEST_DOMAIN);
        self.hash_into(&mut hasher);
        hash_to_hex(&hasher.finalize())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct EntityIdKey {
    numeric: Option<u64>,
    raw: String,
}

impl EntityIdKey {
    fn new(raw: String) -> Self {
        let numeric = raw.parse::<u64>().ok();
        Self { numeric, raw }
    }
}

impl Ord for EntityIdKey {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self.numeric, other.numeric) {
            (Some(a), Some(b)) => a.cmp(&b).then_with(|| self.raw.cmp(&other.raw)),
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (None, None) => self.raw.cmp(&other.raw),
        }
    }
}

impl PartialOrd for EntityIdKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct NormalizedWorldSnapshot {
    declared_world_hash: Option<String>,
    metadata: BTreeMap<String, SnapshotValue>,
    entities: BTreeMap<EntityIdKey, BTreeMap<String, SnapshotValue>>,
    resources: BTreeMap<String, SnapshotValue>,
    subsystem_hashes: BTreeMap<String, String>,
    canonical_blake3_hex: String,
}

impl NormalizedWorldSnapshot {
    fn from_value(root: SnapshotValue) -> Result<Self, String> {
        let SnapshotValue::Object(mut obj) = root else {
            return Err(format!(
                "world snapshot root must be an object/struct, found {}",
                root.type_name()
            ));
        };

        if obj.is_empty() {
            return Err(String::from("world snapshot object is empty"));
        }

        let declared_world_hash = extract_declared_world_hash(&obj);

        let entities = match obj.remove("entities") {
            Some(val) => parse_entities_section(val)?,
            None => BTreeMap::new(),
        };

        let resources = match obj.remove("resources") {
            Some(SnapshotValue::Object(map)) => map,
            Some(other) => {
                return Err(format!(
                    "`resources` section must be an object/map, found {}",
                    other.type_name()
                ));
            }
            None => BTreeMap::new(),
        };

        let mut subsystem_hashes = BTreeMap::new();
        for key in ["subsystem_hashes", "subsystems", "layer_hashes"] {
            if let Some(val) = obj.remove(key) {
                parse_subsystem_hashes_section(key, val, &mut subsystem_hashes)?;
            }
        }

        let metadata = obj;

        let mut snapshot = Self {
            declared_world_hash,
            metadata,
            entities,
            resources,
            subsystem_hashes,
            canonical_blake3_hex: String::new(),
        };
        snapshot.canonical_blake3_hex = snapshot.compute_canonical_blake3_hex();
        Ok(snapshot)
    }

    fn compute_canonical_blake3_hex(&self) -> String {
        let mut hasher = Blake3Hasher::new();
        hasher.write_str(SNAPSHOT_DIFF_SNAPSHOT_DIGEST_DOMAIN);

        hasher.write_str("metadata");
        hasher.write_u64(self.metadata.len() as u64);
        for (k, v) in &self.metadata {
            hasher.write_str(k);
            v.hash_into(&mut hasher);
        }

        hasher.write_str("entities");
        hasher.write_u64(self.entities.len() as u64);
        for (entity_id, components) in &self.entities {
            hasher.write_str(&entity_id.raw);
            hasher.write_u64(components.len() as u64);
            for (comp_name, comp_val) in components {
                hasher.write_str(comp_name);
                comp_val.hash_into(&mut hasher);
            }
        }

        hasher.write_str("resources");
        hasher.write_u64(self.resources.len() as u64);
        for (res_key, res_val) in &self.resources {
            hasher.write_str(res_key);
            res_val.hash_into(&mut hasher);
        }

        hasher.write_str("subsystem_hashes");
        hasher.write_u64(self.subsystem_hashes.len() as u64);
        for (sub_name, sub_hash) in &self.subsystem_hashes {
            hasher.write_str(sub_name);
            hasher.write_str(sub_hash);
        }

        hash_to_hex(&hasher.finalize())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotDiffKind {
    Added,
    Removed,
    Modified,
    TypeChanged,
}

impl SnapshotDiffKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Removed => "removed",
            Self::Modified => "modified",
            Self::TypeChanged => "type_changed",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotFieldDiff {
    pub path: String,
    pub kind: SnapshotDiffKind,
    pub base_value: Option<String>,
    pub target_value: Option<String>,
}

impl SnapshotFieldDiff {
    fn to_json_value(&self) -> JsonValue {
        let base_value = match &self.base_value {
            Some(v) => JsonValue::string(v),
            None => JsonValue::Null,
        };
        let target_value = match &self.target_value {
            Some(v) => JsonValue::string(v),
            None => JsonValue::Null,
        };
        JsonValue::object([
            ("base_value", base_value),
            ("kind", JsonValue::string(self.kind.as_str())),
            ("path", JsonValue::string(&self.path)),
            ("target_value", target_value),
        ])
    }

    fn hash_into(&self, hasher: &mut Blake3Hasher) {
        hasher.write_str(&self.path);
        hasher.write_str(self.kind.as_str());
        hash_opt_str(hasher, self.base_value.as_deref());
        hash_opt_str(hasher, self.target_value.as_deref());
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotComponentDiff {
    pub component: String,
    pub kind: SnapshotDiffKind,
    pub base_blake3: Option<String>,
    pub target_blake3: Option<String>,
    pub field_diffs: Vec<SnapshotFieldDiff>,
}

impl SnapshotComponentDiff {
    fn to_json_value(&self) -> JsonValue {
        let base_blake3 = match &self.base_blake3 {
            Some(v) => JsonValue::string(v),
            None => JsonValue::Null,
        };
        let target_blake3 = match &self.target_blake3 {
            Some(v) => JsonValue::string(v),
            None => JsonValue::Null,
        };
        JsonValue::object([
            ("base_blake3", base_blake3),
            ("component", JsonValue::string(&self.component)),
            (
                "field_diffs",
                JsonValue::Array(
                    self.field_diffs
                        .iter()
                        .map(SnapshotFieldDiff::to_json_value)
                        .collect(),
                ),
            ),
            ("kind", JsonValue::string(self.kind.as_str())),
            ("target_blake3", target_blake3),
        ])
    }

    fn hash_into(&self, hasher: &mut Blake3Hasher) {
        hasher.write_str(&self.component);
        hasher.write_str(self.kind.as_str());
        hash_opt_str(hasher, self.base_blake3.as_deref());
        hash_opt_str(hasher, self.target_blake3.as_deref());
        hasher.write_u64(self.field_diffs.len() as u64);
        for fd in &self.field_diffs {
            fd.hash_into(hasher);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotEntityDiff {
    pub entity_id: String,
    pub kind: SnapshotDiffKind,
    pub component_names: Vec<String>,
    pub component_diffs: Vec<SnapshotComponentDiff>,
}

impl SnapshotEntityDiff {
    fn to_json_value(&self) -> JsonValue {
        JsonValue::object([
            (
                "component_diffs",
                JsonValue::Array(
                    self.component_diffs
                        .iter()
                        .map(SnapshotComponentDiff::to_json_value)
                        .collect(),
                ),
            ),
            (
                "component_names",
                JsonValue::Array(self.component_names.iter().map(JsonValue::string).collect()),
            ),
            ("entity_id", JsonValue::string(&self.entity_id)),
            ("kind", JsonValue::string(self.kind.as_str())),
        ])
    }

    fn hash_into(&self, hasher: &mut Blake3Hasher) {
        hasher.write_str(&self.entity_id);
        hasher.write_str(self.kind.as_str());
        hasher.write_u64(self.component_names.len() as u64);
        for name in &self.component_names {
            hasher.write_str(name);
        }
        hasher.write_u64(self.component_diffs.len() as u64);
        for cd in &self.component_diffs {
            cd.hash_into(hasher);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotResourceDiff {
    pub resource: String,
    pub kind: SnapshotDiffKind,
    pub base_blake3: Option<String>,
    pub target_blake3: Option<String>,
    pub field_diffs: Vec<SnapshotFieldDiff>,
}

impl SnapshotResourceDiff {
    fn to_json_value(&self) -> JsonValue {
        let base_blake3 = match &self.base_blake3 {
            Some(v) => JsonValue::string(v),
            None => JsonValue::Null,
        };
        let target_blake3 = match &self.target_blake3 {
            Some(v) => JsonValue::string(v),
            None => JsonValue::Null,
        };
        JsonValue::object([
            ("base_blake3", base_blake3),
            (
                "field_diffs",
                JsonValue::Array(
                    self.field_diffs
                        .iter()
                        .map(SnapshotFieldDiff::to_json_value)
                        .collect(),
                ),
            ),
            ("kind", JsonValue::string(self.kind.as_str())),
            ("resource", JsonValue::string(&self.resource)),
            ("target_blake3", target_blake3),
        ])
    }

    fn hash_into(&self, hasher: &mut Blake3Hasher) {
        hasher.write_str(&self.resource);
        hasher.write_str(self.kind.as_str());
        hash_opt_str(hasher, self.base_blake3.as_deref());
        hash_opt_str(hasher, self.target_blake3.as_deref());
        hasher.write_u64(self.field_diffs.len() as u64);
        for fd in &self.field_diffs {
            fd.hash_into(hasher);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotSubsystemHashDiff {
    pub subsystem: String,
    pub kind: SnapshotDiffKind,
    pub base_hash: Option<String>,
    pub target_hash: Option<String>,
}

impl SnapshotSubsystemHashDiff {
    fn to_json_value(&self) -> JsonValue {
        let base_hash = match &self.base_hash {
            Some(v) => JsonValue::string(v),
            None => JsonValue::Null,
        };
        let target_hash = match &self.target_hash {
            Some(v) => JsonValue::string(v),
            None => JsonValue::Null,
        };
        JsonValue::object([
            ("base_hash", base_hash),
            ("kind", JsonValue::string(self.kind.as_str())),
            ("subsystem", JsonValue::string(&self.subsystem)),
            ("target_hash", target_hash),
        ])
    }

    fn hash_into(&self, hasher: &mut Blake3Hasher) {
        hasher.write_str(&self.subsystem);
        hasher.write_str(self.kind.as_str());
        hash_opt_str(hasher, self.base_hash.as_deref());
        hash_opt_str(hasher, self.target_hash.as_deref());
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotDiffReport {
    pub schema_version: u64,
    pub status: String,
    pub exit_code: u8,
    pub has_diff: bool,
    pub base_file: String,
    pub target_file: String,
    pub base_format: SnapshotInputFormat,
    pub target_format: SnapshotInputFormat,
    pub base_file_bytes: u64,
    pub target_file_bytes: u64,
    pub base_file_blake3_hex: String,
    pub target_file_blake3_hex: String,
    pub base_canonical_blake3_hex: String,
    pub target_canonical_blake3_hex: String,
    pub base_declared_world_hash: Option<String>,
    pub target_declared_world_hash: Option<String>,
    pub report_blake3_hex: String,
    pub base_entity_count: u64,
    pub target_entity_count: u64,
    pub added_entity_count: u64,
    pub removed_entity_count: u64,
    pub modified_entity_count: u64,
    pub changed_component_count: u64,
    pub changed_field_count: u64,
    pub resource_diff_count: u64,
    pub subsystem_hash_diff_count: u64,
    pub metadata_diff_count: u64,
    pub total_diff_count: u64,
    pub entity_diffs: Vec<SnapshotEntityDiff>,
    pub resource_diffs: Vec<SnapshotResourceDiff>,
    pub subsystem_hash_diffs: Vec<SnapshotSubsystemHashDiff>,
    pub metadata_diffs: Vec<SnapshotFieldDiff>,
}

impl SnapshotDiffReport {
    #[must_use]
    pub fn render(&self, format: SnapshotDiffOutputFormat) -> String {
        match format {
            SnapshotDiffOutputFormat::Text => self.to_plain_text(),
            SnapshotDiffOutputFormat::Markdown => self.to_markdown(),
            SnapshotDiffOutputFormat::Json => self.to_json_string(),
        }
    }

    #[must_use]
    pub fn to_json_string(&self) -> String {
        let base_declared = match &self.base_declared_world_hash {
            Some(h) => JsonValue::string(h),
            None => JsonValue::Null,
        };
        let target_declared = match &self.target_declared_world_hash {
            Some(h) => JsonValue::string(h),
            None => JsonValue::Null,
        };

        JsonValue::object([
            (
                "added_entity_count",
                JsonValue::U64(self.added_entity_count),
            ),
            (
                "base_canonical_blake3",
                JsonValue::string(&self.base_canonical_blake3_hex),
            ),
            ("base_declared_world_hash", base_declared),
            ("base_entity_count", JsonValue::U64(self.base_entity_count)),
            ("base_file", JsonValue::string(&self.base_file)),
            (
                "base_file_blake3",
                JsonValue::string(&self.base_file_blake3_hex),
            ),
            ("base_file_bytes", JsonValue::U64(self.base_file_bytes)),
            ("base_format", JsonValue::string(self.base_format.as_str())),
            (
                "changed_component_count",
                JsonValue::U64(self.changed_component_count),
            ),
            (
                "changed_field_count",
                JsonValue::U64(self.changed_field_count),
            ),
            ("command", JsonValue::string("snapshot-diff")),
            (
                "entity_diffs",
                JsonValue::Array(
                    self.entity_diffs
                        .iter()
                        .map(SnapshotEntityDiff::to_json_value)
                        .collect(),
                ),
            ),
            ("exit_code", JsonValue::U64(u64::from(self.exit_code))),
            ("has_diff", JsonValue::Bool(self.has_diff)),
            (
                "metadata_diff_count",
                JsonValue::U64(self.metadata_diff_count),
            ),
            (
                "metadata_diffs",
                JsonValue::Array(
                    self.metadata_diffs
                        .iter()
                        .map(SnapshotFieldDiff::to_json_value)
                        .collect(),
                ),
            ),
            (
                "modified_entity_count",
                JsonValue::U64(self.modified_entity_count),
            ),
            (
                "removed_entity_count",
                JsonValue::U64(self.removed_entity_count),
            ),
            ("report_blake3", JsonValue::string(&self.report_blake3_hex)),
            (
                "resource_diff_count",
                JsonValue::U64(self.resource_diff_count),
            ),
            (
                "resource_diffs",
                JsonValue::Array(
                    self.resource_diffs
                        .iter()
                        .map(SnapshotResourceDiff::to_json_value)
                        .collect(),
                ),
            ),
            ("schema_version", JsonValue::U64(self.schema_version)),
            ("status", JsonValue::string(&self.status)),
            (
                "subsystem_hash_diff_count",
                JsonValue::U64(self.subsystem_hash_diff_count),
            ),
            (
                "subsystem_hash_diffs",
                JsonValue::Array(
                    self.subsystem_hash_diffs
                        .iter()
                        .map(SnapshotSubsystemHashDiff::to_json_value)
                        .collect(),
                ),
            ),
            (
                "target_canonical_blake3",
                JsonValue::string(&self.target_canonical_blake3_hex),
            ),
            ("target_declared_world_hash", target_declared),
            (
                "target_entity_count",
                JsonValue::U64(self.target_entity_count),
            ),
            ("target_file", JsonValue::string(&self.target_file)),
            (
                "target_file_blake3",
                JsonValue::string(&self.target_file_blake3_hex),
            ),
            ("target_file_bytes", JsonValue::U64(self.target_file_bytes)),
            (
                "target_format",
                JsonValue::string(self.target_format.as_str()),
            ),
            ("total_diff_count", JsonValue::U64(self.total_diff_count)),
        ])
        .to_pretty_string()
    }

    #[must_use]
    pub fn to_plain_text(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "snapshot-diff: status={} exit_code={} has_diff={}",
            self.status, self.exit_code, self.has_diff
        );
        let _ = writeln!(
            out,
            "base: file={} format={} bytes={} file_blake3={} canonical_blake3={}",
            self.base_file,
            self.base_format.as_str(),
            self.base_file_bytes,
            self.base_file_blake3_hex,
            self.base_canonical_blake3_hex
        );
        let _ = writeln!(
            out,
            "target: file={} format={} bytes={} file_blake3={} canonical_blake3={}",
            self.target_file,
            self.target_format.as_str(),
            self.target_file_bytes,
            self.target_file_blake3_hex,
            self.target_canonical_blake3_hex
        );
        let _ = writeln!(out, "report_blake3: {}", self.report_blake3_hex);
        if let Some(hash) = &self.base_declared_world_hash {
            let _ = writeln!(out, "base_declared_world_hash: {hash}");
        }
        if let Some(hash) = &self.target_declared_world_hash {
            let _ = writeln!(out, "target_declared_world_hash: {hash}");
        }
        let _ = writeln!(
            out,
            "entities: base={} target={} added={} removed={} modified={}",
            self.base_entity_count,
            self.target_entity_count,
            self.added_entity_count,
            self.removed_entity_count,
            self.modified_entity_count
        );
        let _ = writeln!(
            out,
            "diffs: total={} components={} fields={} resources={} subsystem_hashes={} metadata={}",
            self.total_diff_count,
            self.changed_component_count,
            self.changed_field_count,
            self.resource_diff_count,
            self.subsystem_hash_diff_count,
            self.metadata_diff_count
        );

        if !self.subsystem_hash_diffs.is_empty() {
            let _ = writeln!(out, "subsystem_hash_diffs:");
            for diff in &self.subsystem_hash_diffs {
                let _ = writeln!(
                    out,
                    "  - [{}] {} base={} target={}",
                    diff.kind.as_str(),
                    diff.subsystem,
                    diff.base_hash.as_deref().unwrap_or("none"),
                    diff.target_hash.as_deref().unwrap_or("none")
                );
            }
        }

        if !self.metadata_diffs.is_empty() {
            let _ = writeln!(out, "metadata_diffs:");
            for diff in &self.metadata_diffs {
                let _ = writeln!(
                    out,
                    "  - [{}] {} base={} target={}",
                    diff.kind.as_str(),
                    diff.path,
                    diff.base_value.as_deref().unwrap_or("none"),
                    diff.target_value.as_deref().unwrap_or("none")
                );
            }
        }

        if !self.resource_diffs.is_empty() {
            let _ = writeln!(out, "resource_diffs:");
            for diff in &self.resource_diffs {
                let _ = writeln!(out, "  - [{}] {}", diff.kind.as_str(), diff.resource);
                for fd in &diff.field_diffs {
                    let _ = writeln!(
                        out,
                        "      * [{}] {} base={} target={}",
                        fd.kind.as_str(),
                        fd.path,
                        fd.base_value.as_deref().unwrap_or("none"),
                        fd.target_value.as_deref().unwrap_or("none")
                    );
                }
            }
        }

        if !self.entity_diffs.is_empty() {
            let _ = writeln!(out, "entity_diffs:");
            for ed in &self.entity_diffs {
                let _ = writeln!(
                    out,
                    "  - [{}] entity={} components=[{}]",
                    ed.kind.as_str(),
                    ed.entity_id,
                    ed.component_names.join(", ")
                );
                for cd in &ed.component_diffs {
                    let _ = writeln!(
                        out,
                        "      * [{}] component={}",
                        cd.kind.as_str(),
                        cd.component
                    );
                    for fd in &cd.field_diffs {
                        let _ = writeln!(
                            out,
                            "          - [{}] {} base={} target={}",
                            fd.kind.as_str(),
                            fd.path,
                            fd.base_value.as_deref().unwrap_or("none"),
                            fd.target_value.as_deref().unwrap_or("none")
                        );
                    }
                }
            }
        }

        out.trim_end().to_owned()
    }

    #[must_use]
    pub fn to_markdown(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "# World Snapshot Diff Report");
        let _ = writeln!(out);
        let _ = writeln!(out, "## Summary");
        let _ = writeln!(out);
        let _ = writeln!(out, "| Metric | Value |");
        let _ = writeln!(out, "| --- | --- |");
        let _ = writeln!(out, "| status | `{}` |", self.status);
        let _ = writeln!(out, "| exit_code | `{}` |", self.exit_code);
        let _ = writeln!(out, "| has_diff | `{}` |", self.has_diff);
        let _ = writeln!(out, "| base_file | `{}` |", self.base_file);
        let _ = writeln!(out, "| base_format | `{}` |", self.base_format.as_str());
        let _ = writeln!(
            out,
            "| base_file_blake3 | `{}` |",
            self.base_file_blake3_hex
        );
        let _ = writeln!(
            out,
            "| base_canonical_blake3 | `{}` |",
            self.base_canonical_blake3_hex
        );
        let _ = writeln!(out, "| target_file | `{}` |", self.target_file);
        let _ = writeln!(out, "| target_format | `{}` |", self.target_format.as_str());
        let _ = writeln!(
            out,
            "| target_file_blake3 | `{}` |",
            self.target_file_blake3_hex
        );
        let _ = writeln!(
            out,
            "| target_canonical_blake3 | `{}` |",
            self.target_canonical_blake3_hex
        );
        let _ = writeln!(out, "| report_blake3 | `{}` |", self.report_blake3_hex);
        let _ = writeln!(out, "| base_entity_count | `{}` |", self.base_entity_count);
        let _ = writeln!(
            out,
            "| target_entity_count | `{}` |",
            self.target_entity_count
        );
        let _ = writeln!(
            out,
            "| added_entity_count | `{}` |",
            self.added_entity_count
        );
        let _ = writeln!(
            out,
            "| removed_entity_count | `{}` |",
            self.removed_entity_count
        );
        let _ = writeln!(
            out,
            "| modified_entity_count | `{}` |",
            self.modified_entity_count
        );
        let _ = writeln!(
            out,
            "| changed_component_count | `{}` |",
            self.changed_component_count
        );
        let _ = writeln!(
            out,
            "| changed_field_count | `{}` |",
            self.changed_field_count
        );
        let _ = writeln!(
            out,
            "| resource_diff_count | `{}` |",
            self.resource_diff_count
        );
        let _ = writeln!(
            out,
            "| subsystem_hash_diff_count | `{}` |",
            self.subsystem_hash_diff_count
        );
        let _ = writeln!(
            out,
            "| metadata_diff_count | `{}` |",
            self.metadata_diff_count
        );
        let _ = writeln!(out, "| total_diff_count | `{}` |", self.total_diff_count);

        let _ = writeln!(out);
        let _ = writeln!(out, "## Subsystem Hash Diffs");
        let _ = writeln!(out);
        if self.subsystem_hash_diffs.is_empty() {
            let _ = writeln!(out, "_None._");
        } else {
            let _ = writeln!(out, "| Subsystem | Kind | Base Hash | Target Hash |");
            let _ = writeln!(out, "| --- | --- | --- | --- |");
            for diff in &self.subsystem_hash_diffs {
                let _ = writeln!(
                    out,
                    "| `{}` | `{}` | `{}` | `{}` |",
                    diff.subsystem,
                    diff.kind.as_str(),
                    diff.base_hash.as_deref().unwrap_or("none"),
                    diff.target_hash.as_deref().unwrap_or("none")
                );
            }
        }

        let _ = writeln!(out);
        let _ = writeln!(out, "## Entity & Component Diffs");
        let _ = writeln!(out);
        if self.entity_diffs.is_empty() {
            let _ = writeln!(out, "_None._");
        } else {
            let _ = writeln!(
                out,
                "| Entity ID | Kind | Component | Field Path | Base | Target |"
            );
            let _ = writeln!(out, "| --- | --- | --- | --- | --- | --- |");
            for ed in &self.entity_diffs {
                if ed.component_diffs.is_empty() {
                    let _ = writeln!(
                        out,
                        "| `{}` | `{}` | `{}` | `-` | `-` | `-` |",
                        ed.entity_id,
                        ed.kind.as_str(),
                        ed.component_names.join(", ")
                    );
                } else {
                    for cd in &ed.component_diffs {
                        if cd.field_diffs.is_empty() {
                            let _ = writeln!(
                                out,
                                "| `{}` | `{}` | `{}` | `-` | `{}` | `{}` |",
                                ed.entity_id,
                                cd.kind.as_str(),
                                cd.component,
                                cd.base_blake3.as_deref().unwrap_or("-"),
                                cd.target_blake3.as_deref().unwrap_or("-")
                            );
                        } else {
                            for fd in &cd.field_diffs {
                                let _ = writeln!(
                                    out,
                                    "| `{}` | `{}` | `{}` | `{}` | `{}` | `{}` |",
                                    ed.entity_id,
                                    fd.kind.as_str(),
                                    cd.component,
                                    fd.path,
                                    escape_md_cell(fd.base_value.as_deref().unwrap_or("none")),
                                    escape_md_cell(fd.target_value.as_deref().unwrap_or("none"))
                                );
                            }
                        }
                    }
                }
            }
        }

        let _ = writeln!(out);
        let _ = writeln!(out, "## Resource Diffs");
        let _ = writeln!(out);
        if self.resource_diffs.is_empty() {
            let _ = writeln!(out, "_None._");
        } else {
            let _ = writeln!(out, "| Resource | Kind | Field Path | Base | Target |");
            let _ = writeln!(out, "| --- | --- | --- | --- | --- |");
            for rd in &self.resource_diffs {
                if rd.field_diffs.is_empty() {
                    let _ = writeln!(
                        out,
                        "| `{}` | `{}` | `-` | `{}` | `{}` |",
                        rd.resource,
                        rd.kind.as_str(),
                        rd.base_blake3.as_deref().unwrap_or("-"),
                        rd.target_blake3.as_deref().unwrap_or("-")
                    );
                } else {
                    for fd in &rd.field_diffs {
                        let _ = writeln!(
                            out,
                            "| `{}` | `{}` | `{}` | `{}` | `{}` |",
                            rd.resource,
                            fd.kind.as_str(),
                            fd.path,
                            escape_md_cell(fd.base_value.as_deref().unwrap_or("none")),
                            escape_md_cell(fd.target_value.as_deref().unwrap_or("none"))
                        );
                    }
                }
            }
        }

        if !self.metadata_diffs.is_empty() {
            let _ = writeln!(out);
            let _ = writeln!(out, "## Metadata Diffs");
            let _ = writeln!(out);
            let _ = writeln!(out, "| Field | Kind | Base | Target |");
            let _ = writeln!(out, "| --- | --- | --- | --- |");
            for fd in &self.metadata_diffs {
                let _ = writeln!(
                    out,
                    "| `{}` | `{}` | `{}` | `{}` |",
                    fd.path,
                    fd.kind.as_str(),
                    escape_md_cell(fd.base_value.as_deref().unwrap_or("none")),
                    escape_md_cell(fd.target_value.as_deref().unwrap_or("none"))
                );
            }
        }

        out.trim_end().to_owned()
    }
}

#[must_use]
pub fn snapshot_diff_usage_text() -> String {
    [
        "USAGE:",
        "  unbound-engine-hub snapshot-diff <base_snapshot> <target_snapshot> [--format text|markdown|json] [--markdown] [--json] [--fail-on-diff]",
        "",
        "OPTIONS:",
        "  --format <fmt>   Output format: text, markdown, or json (default: text)",
        "  --markdown       Shorthand for --format markdown",
        "  --json           Shorthand for --format json",
        "  --fail-on-diff   Return dedicated non-zero exit code when any snapshot difference exists",
    ]
    .join("\n")
}

pub fn diff_snapshot_paths(
    base_path: &Path,
    target_path: &Path,
    options: &SnapshotDiffOptions,
) -> Result<SnapshotDiffReport, HubError> {
    let base_display = normalize_display_path(base_path);
    let target_display = normalize_display_path(target_path);

    let base_bytes = read_snapshot_file_bytes(
        base_path,
        &base_display,
        &target_display,
        options.output_format,
    )?;
    let target_bytes = read_snapshot_file_bytes(
        target_path,
        &base_display,
        &target_display,
        options.output_format,
    )?;

    diff_snapshot_bytes(
        &base_display,
        &base_bytes,
        &target_display,
        &target_bytes,
        options,
    )
}

pub fn diff_snapshot_bytes(
    base_display: &str,
    base_bytes: &[u8],
    target_display: &str,
    target_bytes: &[u8],
    options: &SnapshotDiffOptions,
) -> Result<SnapshotDiffReport, HubError> {
    let (base_format, base_snapshot, base_file_blake3_hex) = parse_snapshot_bytes(
        base_display,
        base_bytes,
        base_display,
        target_display,
        options.output_format,
    )?;
    let (target_format, target_snapshot, target_file_blake3_hex) = parse_snapshot_bytes(
        target_display,
        target_bytes,
        base_display,
        target_display,
        options.output_format,
    )?;

    let report = compute_snapshot_diff(
        base_display,
        base_format,
        base_bytes.len() as u64,
        base_file_blake3_hex,
        &base_snapshot,
        target_display,
        target_format,
        target_bytes.len() as u64,
        target_file_blake3_hex,
        &target_snapshot,
        options,
    );

    Ok(report)
}

pub(crate) fn run_snapshot_diff(args: &[String]) -> Result<String, HubError> {
    let mut format = SnapshotDiffOutputFormat::Text;
    let mut fail_on_diff = false;
    let mut positional: Vec<String> = Vec::new();

    let mut idx = 0usize;
    while idx < args.len() {
        let arg = args[idx].as_str();
        match arg {
            "-h" | "--help" => return Ok(snapshot_diff_usage_text()),
            "--json" => format = SnapshotDiffOutputFormat::Json,
            "--markdown" | "--md" => format = SnapshotDiffOutputFormat::Markdown,
            "--fail-on-diff" => fail_on_diff = true,
            "--format" => {
                let Some(raw) = args.get(idx + 1) else {
                    return Err(io_error(
                        format,
                        "",
                        "",
                        "MISSING_FORMAT_VALUE",
                        "`--format` requires a value (`text`, `markdown`, or `json`)",
                    ));
                };
                match SnapshotDiffOutputFormat::parse(raw) {
                    Ok(parsed) => format = parsed,
                    Err(msg) => {
                        return Err(io_error(format, "", "", "INVALID_FORMAT", &msg));
                    }
                }
                idx += 1;
            }
            other if other.starts_with("--format=") => {
                let raw = &other["--format=".len()..];
                match SnapshotDiffOutputFormat::parse(raw) {
                    Ok(parsed) => format = parsed,
                    Err(msg) => {
                        return Err(io_error(format, "", "", "INVALID_FORMAT", &msg));
                    }
                }
            }
            other if other.starts_with('-') => {
                let msg = format!("unknown flag `{other}` for `snapshot-diff`");
                return Err(io_error(format, "", "", "UNKNOWN_FLAG", &msg));
            }
            other => positional.push(other.to_owned()),
        }
        idx += 1;
    }

    if positional.len() != 2 {
        let msg = format!(
            "expected exactly 2 snapshot file paths (<base_snapshot> <target_snapshot>), got {}",
            positional.len()
        );
        return Err(io_error(
            format,
            positional.first().map_or("", String::as_str),
            positional.get(1).map_or("", String::as_str),
            "INVALID_ARGUMENT_COUNT",
            &msg,
        ));
    }

    let options = SnapshotDiffOptions {
        fail_on_diff,
        output_format: format,
    };

    let report = diff_snapshot_paths(
        Path::new(&positional[0]),
        Path::new(&positional[1]),
        &options,
    )?;
    let rendered = report.render(format);

    if options.fail_on_diff && report.has_diff {
        return Err(HubError::SnapshotDiffDetected {
            code: "SNAPSHOT_DIFF_DETECTED",
            report: rendered,
        });
    }

    Ok(rendered)
}

fn read_snapshot_file_bytes(
    path: &Path,
    base_display: &str,
    target_display: &str,
    format: SnapshotDiffOutputFormat,
) -> Result<Vec<u8>, HubError> {
    let meta = match fs::metadata(path) {
        Ok(meta) => meta,
        Err(err) => {
            let msg = format!(
                "failed to stat snapshot `{}`: {err}",
                normalize_display_path(path)
            );
            return Err(io_error(
                format,
                base_display,
                target_display,
                "IO_ERROR",
                &msg,
            ));
        }
    };

    if meta.is_dir() {
        let msg = format!(
            "snapshot path `{}` is a directory, expected a JSON or RON file",
            normalize_display_path(path)
        );
        return Err(io_error(
            format,
            base_display,
            target_display,
            "TARGET_IS_DIRECTORY",
            &msg,
        ));
    }

    if meta.len() > MAX_SNAPSHOT_FILE_BYTES {
        let msg = format!(
            "snapshot `{}` size {} exceeds maximum allowed size of {MAX_SNAPSHOT_FILE_BYTES} bytes",
            normalize_display_path(path),
            meta.len()
        );
        return Err(malformed_error(
            format,
            base_display,
            target_display,
            "FILE_TOO_LARGE",
            &msg,
        ));
    }

    match fs::read(path) {
        Ok(bytes) => Ok(bytes),
        Err(err) => {
            let msg = format!(
                "failed to read snapshot `{}`: {err}",
                normalize_display_path(path)
            );
            Err(io_error(
                format,
                base_display,
                target_display,
                "IO_ERROR",
                &msg,
            ))
        }
    }
}

fn parse_snapshot_bytes(
    file_display: &str,
    bytes: &[u8],
    base_display: &str,
    target_display: &str,
    format: SnapshotDiffOutputFormat,
) -> Result<(SnapshotInputFormat, NormalizedWorldSnapshot, String), HubError> {
    if bytes.is_empty() {
        let msg = format!("snapshot `{file_display}` is empty (0 bytes)");
        return Err(malformed_error(
            format,
            base_display,
            target_display,
            "EMPTY_SNAPSHOT",
            &msg,
        ));
    }

    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(bytes);
    let file_blake3_hex = hash_to_hex(&hasher.finalize());

    let text = match std::str::from_utf8(bytes) {
        Ok(text) => text,
        Err(err) => {
            let msg = format!("snapshot `{file_display}` is not valid UTF-8: {err}");
            return Err(malformed_error(
                format,
                base_display,
                target_display,
                "INVALID_UTF8",
                &msg,
            ));
        }
    };

    let trimmed = text.trim();
    if trimmed.is_empty() {
        let msg = format!("snapshot `{file_display}` contains only whitespace");
        return Err(malformed_error(
            format,
            base_display,
            target_display,
            "EMPTY_SNAPSHOT",
            &msg,
        ));
    }

    let (detected_format, root_value) = match parse_snapshot_text(file_display, trimmed) {
        Ok(parsed) => parsed,
        Err(err) => {
            let msg = format!("failed to parse snapshot `{file_display}`: {err}");
            return Err(malformed_error(
                format,
                base_display,
                target_display,
                "MALFORMED_SNAPSHOT",
                &msg,
            ));
        }
    };

    let normalized = match NormalizedWorldSnapshot::from_value(root_value) {
        Ok(norm) => norm,
        Err(err) => {
            let msg = format!("invalid world snapshot schema in `{file_display}`: {err}");
            return Err(malformed_error(
                format,
                base_display,
                target_display,
                "INVALID_SNAPSHOT_SCHEMA",
                &msg,
            ));
        }
    };

    Ok((detected_format, normalized, file_blake3_hex))
}

fn parse_snapshot_text(
    file_display: &str,
    trimmed: &str,
) -> Result<(SnapshotInputFormat, SnapshotValue), String> {
    let lower = file_display.to_ascii_lowercase();
    if lower.ends_with(".json") {
        let parsed =
            ParsedJson::parse(trimmed).map_err(|err| format!("JSON parse error: {err}"))?;
        return Ok((
            SnapshotInputFormat::Json,
            SnapshotValue::from_parsed_json(parsed),
        ));
    }
    if lower.ends_with(".ron") {
        let parsed = parse_ron_value(trimmed).map_err(|err| format!("RON parse error: {err}"))?;
        return Ok((SnapshotInputFormat::Ron, parsed));
    }

    if trimmed.starts_with('{') {
        match ParsedJson::parse(trimmed) {
            Ok(parsed) => {
                return Ok((
                    SnapshotInputFormat::Json,
                    SnapshotValue::from_parsed_json(parsed),
                ));
            }
            Err(json_err) => {
                if let Ok(ron_val) = parse_ron_value(trimmed) {
                    return Ok((SnapshotInputFormat::Ron, ron_val));
                }
                return Err(format!("JSON parse error: {json_err}"));
            }
        }
    }

    match parse_ron_value(trimmed) {
        Ok(ron_val) => Ok((SnapshotInputFormat::Ron, ron_val)),
        Err(ron_err) => match ParsedJson::parse(trimmed) {
            Ok(parsed) => Ok((
                SnapshotInputFormat::Json,
                SnapshotValue::from_parsed_json(parsed),
            )),
            Err(json_err) => Err(format!("RON error ({ron_err}); JSON error ({json_err})")),
        },
    }
}

#[allow(clippy::too_many_arguments)]
fn compute_snapshot_diff(
    base_file: &str,
    base_format: SnapshotInputFormat,
    base_file_bytes: u64,
    base_file_blake3_hex: String,
    base: &NormalizedWorldSnapshot,
    target_file: &str,
    target_format: SnapshotInputFormat,
    target_file_bytes: u64,
    target_file_blake3_hex: String,
    target: &NormalizedWorldSnapshot,
    options: &SnapshotDiffOptions,
) -> SnapshotDiffReport {
    let mut metadata_diffs = Vec::new();
    diff_object_maps("", &base.metadata, &target.metadata, &mut metadata_diffs);
    metadata_diffs.sort_by(|a, b| a.path.cmp(&b.path));

    let mut subsystem_hash_diffs = Vec::new();
    let all_subsystems: BTreeSet<&String> = base
        .subsystem_hashes
        .keys()
        .chain(target.subsystem_hashes.keys())
        .collect();
    for subsystem in all_subsystems {
        match (
            base.subsystem_hashes.get(subsystem),
            target.subsystem_hashes.get(subsystem),
        ) {
            (None, Some(t)) => subsystem_hash_diffs.push(SnapshotSubsystemHashDiff {
                subsystem: subsystem.clone(),
                kind: SnapshotDiffKind::Added,
                base_hash: None,
                target_hash: Some(t.clone()),
            }),
            (Some(b), None) => subsystem_hash_diffs.push(SnapshotSubsystemHashDiff {
                subsystem: subsystem.clone(),
                kind: SnapshotDiffKind::Removed,
                base_hash: Some(b.clone()),
                target_hash: None,
            }),
            (Some(b), Some(t)) if b != t => subsystem_hash_diffs.push(SnapshotSubsystemHashDiff {
                subsystem: subsystem.clone(),
                kind: SnapshotDiffKind::Modified,
                base_hash: Some(b.clone()),
                target_hash: Some(t.clone()),
            }),
            _ => {}
        }
    }

    let mut resource_diffs = Vec::new();
    let all_resources: BTreeSet<&String> = base
        .resources
        .keys()
        .chain(target.resources.keys())
        .collect();
    for resource in all_resources {
        match (base.resources.get(resource), target.resources.get(resource)) {
            (None, Some(t)) => {
                let mut field_diffs = Vec::new();
                collect_added_fields("", t, &mut field_diffs);
                field_diffs.sort_by(|a, b| a.path.cmp(&b.path));
                resource_diffs.push(SnapshotResourceDiff {
                    resource: resource.clone(),
                    kind: SnapshotDiffKind::Added,
                    base_blake3: None,
                    target_blake3: Some(t.canonical_blake3_hex()),
                    field_diffs,
                });
            }
            (Some(b), None) => {
                let mut field_diffs = Vec::new();
                collect_removed_fields("", b, &mut field_diffs);
                field_diffs.sort_by(|a, b| a.path.cmp(&b.path));
                resource_diffs.push(SnapshotResourceDiff {
                    resource: resource.clone(),
                    kind: SnapshotDiffKind::Removed,
                    base_blake3: Some(b.canonical_blake3_hex()),
                    target_blake3: None,
                    field_diffs,
                });
            }
            (Some(b), Some(t)) if b != t => {
                let mut field_diffs = Vec::new();
                diff_values("", b, t, &mut field_diffs);
                field_diffs.sort_by(|a, b| a.path.cmp(&b.path));
                resource_diffs.push(SnapshotResourceDiff {
                    resource: resource.clone(),
                    kind: SnapshotDiffKind::Modified,
                    base_blake3: Some(b.canonical_blake3_hex()),
                    target_blake3: Some(t.canonical_blake3_hex()),
                    field_diffs,
                });
            }
            _ => {}
        }
    }

    let mut entity_diffs = Vec::new();
    let mut added_entity_count = 0u64;
    let mut removed_entity_count = 0u64;
    let mut modified_entity_count = 0u64;
    let mut changed_component_count = 0u64;
    let mut changed_field_count = 0u64;

    let all_entities: BTreeSet<&EntityIdKey> =
        base.entities.keys().chain(target.entities.keys()).collect();
    for entity_key in all_entities {
        match (
            base.entities.get(entity_key),
            target.entities.get(entity_key),
        ) {
            (None, Some(t_comps)) => {
                added_entity_count = added_entity_count.saturating_add(1);
                let component_names: Vec<String> = t_comps.keys().cloned().collect();
                let mut component_diffs = Vec::with_capacity(t_comps.len());
                for (comp_name, comp_val) in t_comps {
                    changed_component_count = changed_component_count.saturating_add(1);
                    let mut field_diffs = Vec::new();
                    collect_added_fields("", comp_val, &mut field_diffs);
                    field_diffs.sort_by(|a, b| a.path.cmp(&b.path));
                    changed_field_count =
                        changed_field_count.saturating_add(field_diffs.len() as u64);
                    component_diffs.push(SnapshotComponentDiff {
                        component: comp_name.clone(),
                        kind: SnapshotDiffKind::Added,
                        base_blake3: None,
                        target_blake3: Some(comp_val.canonical_blake3_hex()),
                        field_diffs,
                    });
                }
                entity_diffs.push(SnapshotEntityDiff {
                    entity_id: entity_key.raw.clone(),
                    kind: SnapshotDiffKind::Added,
                    component_names,
                    component_diffs,
                });
            }
            (Some(b_comps), None) => {
                removed_entity_count = removed_entity_count.saturating_add(1);
                let component_names: Vec<String> = b_comps.keys().cloned().collect();
                let mut component_diffs = Vec::with_capacity(b_comps.len());
                for (comp_name, comp_val) in b_comps {
                    changed_component_count = changed_component_count.saturating_add(1);
                    let mut field_diffs = Vec::new();
                    collect_removed_fields("", comp_val, &mut field_diffs);
                    field_diffs.sort_by(|a, b| a.path.cmp(&b.path));
                    changed_field_count =
                        changed_field_count.saturating_add(field_diffs.len() as u64);
                    component_diffs.push(SnapshotComponentDiff {
                        component: comp_name.clone(),
                        kind: SnapshotDiffKind::Removed,
                        base_blake3: Some(comp_val.canonical_blake3_hex()),
                        target_blake3: None,
                        field_diffs,
                    });
                }
                entity_diffs.push(SnapshotEntityDiff {
                    entity_id: entity_key.raw.clone(),
                    kind: SnapshotDiffKind::Removed,
                    component_names,
                    component_diffs,
                });
            }
            (Some(b_comps), Some(t_comps)) => {
                let all_comps: BTreeSet<&String> = b_comps.keys().chain(t_comps.keys()).collect();
                let mut component_diffs = Vec::new();
                for comp_name in all_comps {
                    match (b_comps.get(comp_name), t_comps.get(comp_name)) {
                        (None, Some(t_val)) => {
                            changed_component_count = changed_component_count.saturating_add(1);
                            let mut field_diffs = Vec::new();
                            collect_added_fields("", t_val, &mut field_diffs);
                            field_diffs.sort_by(|a, b| a.path.cmp(&b.path));
                            changed_field_count =
                                changed_field_count.saturating_add(field_diffs.len() as u64);
                            component_diffs.push(SnapshotComponentDiff {
                                component: comp_name.clone(),
                                kind: SnapshotDiffKind::Added,
                                base_blake3: None,
                                target_blake3: Some(t_val.canonical_blake3_hex()),
                                field_diffs,
                            });
                        }
                        (Some(b_val), None) => {
                            changed_component_count = changed_component_count.saturating_add(1);
                            let mut field_diffs = Vec::new();
                            collect_removed_fields("", b_val, &mut field_diffs);
                            field_diffs.sort_by(|a, b| a.path.cmp(&b.path));
                            changed_field_count =
                                changed_field_count.saturating_add(field_diffs.len() as u64);
                            component_diffs.push(SnapshotComponentDiff {
                                component: comp_name.clone(),
                                kind: SnapshotDiffKind::Removed,
                                base_blake3: Some(b_val.canonical_blake3_hex()),
                                target_blake3: None,
                                field_diffs,
                            });
                        }
                        (Some(b_val), Some(t_val)) if b_val != t_val => {
                            changed_component_count = changed_component_count.saturating_add(1);
                            let mut field_diffs = Vec::new();
                            diff_values("", b_val, t_val, &mut field_diffs);
                            field_diffs.sort_by(|a, b| a.path.cmp(&b.path));
                            changed_field_count =
                                changed_field_count.saturating_add(field_diffs.len() as u64);
                            component_diffs.push(SnapshotComponentDiff {
                                component: comp_name.clone(),
                                kind: SnapshotDiffKind::Modified,
                                base_blake3: Some(b_val.canonical_blake3_hex()),
                                target_blake3: Some(t_val.canonical_blake3_hex()),
                                field_diffs,
                            });
                        }
                        _ => {}
                    }
                }
                if !component_diffs.is_empty() {
                    modified_entity_count = modified_entity_count.saturating_add(1);
                    let component_names: Vec<String> = component_diffs
                        .iter()
                        .map(|cd| cd.component.clone())
                        .collect();
                    entity_diffs.push(SnapshotEntityDiff {
                        entity_id: entity_key.raw.clone(),
                        kind: SnapshotDiffKind::Modified,
                        component_names,
                        component_diffs,
                    });
                }
            }
            (None, None) => {}
        }
    }

    let resource_diff_count = resource_diffs.len() as u64;
    let subsystem_hash_diff_count = subsystem_hash_diffs.len() as u64;
    let metadata_diff_count = metadata_diffs.len() as u64;
    let total_diff_count = (entity_diffs.len() as u64)
        .saturating_add(resource_diff_count)
        .saturating_add(subsystem_hash_diff_count)
        .saturating_add(metadata_diff_count);
    let has_diff = total_diff_count > 0;

    let report_blake3_hex = compute_report_blake3_hex(
        &base.canonical_blake3_hex,
        &target.canonical_blake3_hex,
        &entity_diffs,
        &resource_diffs,
        &subsystem_hash_diffs,
        &metadata_diffs,
    );

    let failed_by_diff = options.fail_on_diff && has_diff;
    let status = if has_diff {
        String::from("diff")
    } else {
        String::from("identical")
    };
    let exit_code = if failed_by_diff {
        EXIT_SNAPSHOT_DIFF_DETECTED
    } else {
        EXIT_OK
    };

    SnapshotDiffReport {
        schema_version: SNAPSHOT_DIFF_JSON_SCHEMA_VERSION,
        status,
        exit_code,
        has_diff,
        base_file: base_file.to_owned(),
        target_file: target_file.to_owned(),
        base_format,
        target_format,
        base_file_bytes,
        target_file_bytes,
        base_file_blake3_hex,
        target_file_blake3_hex,
        base_canonical_blake3_hex: base.canonical_blake3_hex.clone(),
        target_canonical_blake3_hex: target.canonical_blake3_hex.clone(),
        base_declared_world_hash: base.declared_world_hash.clone(),
        target_declared_world_hash: target.declared_world_hash.clone(),
        report_blake3_hex,
        base_entity_count: base.entities.len() as u64,
        target_entity_count: target.entities.len() as u64,
        added_entity_count,
        removed_entity_count,
        modified_entity_count,
        changed_component_count,
        changed_field_count,
        resource_diff_count,
        subsystem_hash_diff_count,
        metadata_diff_count,
        total_diff_count,
        entity_diffs,
        resource_diffs,
        subsystem_hash_diffs,
        metadata_diffs,
    }
}

fn compute_report_blake3_hex(
    base_canonical: &str,
    target_canonical: &str,
    entity_diffs: &[SnapshotEntityDiff],
    resource_diffs: &[SnapshotResourceDiff],
    subsystem_hash_diffs: &[SnapshotSubsystemHashDiff],
    metadata_diffs: &[SnapshotFieldDiff],
) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_str(SNAPSHOT_DIFF_REPORT_DIGEST_DOMAIN);
    hasher.write_str(base_canonical);
    hasher.write_str(target_canonical);

    hasher.write_u64(entity_diffs.len() as u64);
    for ed in entity_diffs {
        ed.hash_into(&mut hasher);
    }
    hasher.write_u64(resource_diffs.len() as u64);
    for rd in resource_diffs {
        rd.hash_into(&mut hasher);
    }
    hasher.write_u64(subsystem_hash_diffs.len() as u64);
    for sd in subsystem_hash_diffs {
        sd.hash_into(&mut hasher);
    }
    hasher.write_u64(metadata_diffs.len() as u64);
    for md in metadata_diffs {
        md.hash_into(&mut hasher);
    }

    hash_to_hex(&hasher.finalize())
}

fn diff_values(
    prefix: &str,
    base: &SnapshotValue,
    target: &SnapshotValue,
    out: &mut Vec<SnapshotFieldDiff>,
) {
    if base == target {
        return;
    }
    match (base, target) {
        (SnapshotValue::Object(b_map), SnapshotValue::Object(t_map)) => {
            diff_object_maps(prefix, b_map, t_map, out);
        }
        (SnapshotValue::Array(b_arr), SnapshotValue::Array(t_arr)) => {
            let max_len = b_arr.len().max(t_arr.len());
            for idx in 0..max_len {
                let path = if prefix.is_empty() {
                    format!("[{idx}]")
                } else {
                    format!("{prefix}[{idx}]")
                };
                match (b_arr.get(idx), t_arr.get(idx)) {
                    (Some(b_item), Some(t_item)) => diff_values(&path, b_item, t_item, out),
                    (None, Some(t_item)) => out.push(SnapshotFieldDiff {
                        path,
                        kind: SnapshotDiffKind::Added,
                        base_value: None,
                        target_value: Some(t_item.to_compact_canonical_string()),
                    }),
                    (Some(b_item), None) => out.push(SnapshotFieldDiff {
                        path,
                        kind: SnapshotDiffKind::Removed,
                        base_value: Some(b_item.to_compact_canonical_string()),
                        target_value: None,
                    }),
                    (None, None) => {}
                }
            }
        }
        _ => {
            let path = if prefix.is_empty() {
                String::from("$")
            } else {
                prefix.to_owned()
            };
            let kind = if base.type_name() == target.type_name() {
                SnapshotDiffKind::Modified
            } else {
                SnapshotDiffKind::TypeChanged
            };
            out.push(SnapshotFieldDiff {
                path,
                kind,
                base_value: Some(base.to_compact_canonical_string()),
                target_value: Some(target.to_compact_canonical_string()),
            });
        }
    }
}

fn diff_object_maps(
    prefix: &str,
    base: &BTreeMap<String, SnapshotValue>,
    target: &BTreeMap<String, SnapshotValue>,
    out: &mut Vec<SnapshotFieldDiff>,
) {
    let all_keys: BTreeSet<&String> = base.keys().chain(target.keys()).collect();
    for key in all_keys {
        let path = if prefix.is_empty() {
            key.clone()
        } else {
            format!("{prefix}.{key}")
        };
        match (base.get(key), target.get(key)) {
            (None, Some(t_val)) => out.push(SnapshotFieldDiff {
                path,
                kind: SnapshotDiffKind::Added,
                base_value: None,
                target_value: Some(t_val.to_compact_canonical_string()),
            }),
            (Some(b_val), None) => out.push(SnapshotFieldDiff {
                path,
                kind: SnapshotDiffKind::Removed,
                base_value: Some(b_val.to_compact_canonical_string()),
                target_value: None,
            }),
            (Some(b_val), Some(t_val)) => diff_values(&path, b_val, t_val, out),
            (None, None) => {}
        }
    }
}

fn collect_added_fields(prefix: &str, value: &SnapshotValue, out: &mut Vec<SnapshotFieldDiff>) {
    match value {
        SnapshotValue::Object(map) if !map.is_empty() => {
            for (k, v) in map {
                let path = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                out.push(SnapshotFieldDiff {
                    path,
                    kind: SnapshotDiffKind::Added,
                    base_value: None,
                    target_value: Some(v.to_compact_canonical_string()),
                });
            }
        }
        _ => {
            let path = if prefix.is_empty() {
                String::from("$")
            } else {
                prefix.to_owned()
            };
            out.push(SnapshotFieldDiff {
                path,
                kind: SnapshotDiffKind::Added,
                base_value: None,
                target_value: Some(value.to_compact_canonical_string()),
            });
        }
    }
}

fn collect_removed_fields(prefix: &str, value: &SnapshotValue, out: &mut Vec<SnapshotFieldDiff>) {
    match value {
        SnapshotValue::Object(map) if !map.is_empty() => {
            for (k, v) in map {
                let path = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                out.push(SnapshotFieldDiff {
                    path,
                    kind: SnapshotDiffKind::Removed,
                    base_value: Some(v.to_compact_canonical_string()),
                    target_value: None,
                });
            }
        }
        _ => {
            let path = if prefix.is_empty() {
                String::from("$")
            } else {
                prefix.to_owned()
            };
            out.push(SnapshotFieldDiff {
                path,
                kind: SnapshotDiffKind::Removed,
                base_value: Some(value.to_compact_canonical_string()),
                target_value: None,
            });
        }
    }
}

fn extract_declared_world_hash(obj: &BTreeMap<String, SnapshotValue>) -> Option<String> {
    for key in ["world_hash", "world_blake3", "world_hash_hex"] {
        if let Some(SnapshotValue::String(s)) = obj.get(key) {
            return Some(s.clone());
        }
    }
    None
}

fn parse_entities_section(
    value: SnapshotValue,
) -> Result<BTreeMap<EntityIdKey, BTreeMap<String, SnapshotValue>>, String> {
    let mut entities = BTreeMap::new();
    match value {
        SnapshotValue::Object(map) => {
            for (raw_id, entry_val) in map {
                let key = EntityIdKey::new(raw_id.clone());
                let components = extract_entity_components(&raw_id, entry_val)?;
                if entities.insert(key, components).is_some() {
                    return Err(format!("duplicate entity id `{raw_id}` in `entities`"));
                }
            }
        }
        SnapshotValue::Array(items) => {
            for (idx, item) in items.into_iter().enumerate() {
                let SnapshotValue::Object(mut entry_map) = item else {
                    return Err(format!(
                        "`entities[{idx}]` must be an object/struct, found {}",
                        item.type_name()
                    ));
                };
                let id_val = entry_map
                    .remove("id")
                    .or_else(|| entry_map.remove("entity_id"))
                    .ok_or_else(|| {
                        format!("`entities[{idx}]` is missing required `id` or `entity_id` field")
                    })?;
                let raw_id = match id_val {
                    SnapshotValue::String(s) => s,
                    SnapshotValue::Number(n) => n,
                    other => {
                        return Err(format!(
                            "`entities[{idx}].id` must be string or integer, found {}",
                            other.type_name()
                        ));
                    }
                };
                let key = EntityIdKey::new(raw_id.clone());
                let components = if let Some(comps) = entry_map.remove("components") {
                    extract_entity_components(&raw_id, comps)?
                } else {
                    entry_map
                };
                if entities.insert(key, components).is_some() {
                    return Err(format!("duplicate entity id `{raw_id}` in `entities`"));
                }
            }
        }
        other => {
            return Err(format!(
                "`entities` section must be an array or object/map, found {}",
                other.type_name()
            ));
        }
    }
    Ok(entities)
}

fn extract_entity_components(
    entity_id: &str,
    value: SnapshotValue,
) -> Result<BTreeMap<String, SnapshotValue>, String> {
    let SnapshotValue::Object(mut map) = value else {
        return Err(format!(
            "entity `{entity_id}` payload must be an object/map of components, found {}",
            value.type_name()
        ));
    };
    if map.len() == 1
        && let Some(SnapshotValue::Object(inner)) = map.remove("components")
    {
        return Ok(inner);
    }
    Ok(map)
}

fn parse_subsystem_hashes_section(
    section_name: &str,
    value: SnapshotValue,
    out: &mut BTreeMap<String, String>,
) -> Result<(), String> {
    let SnapshotValue::Object(map) = value else {
        return Err(format!(
            "`{section_name}` section must be an object/map, found {}",
            value.type_name()
        ));
    };
    for (k, v) in map {
        let hash_str = match v {
            SnapshotValue::String(s) => s,
            other => other.to_compact_canonical_string(),
        };
        out.insert(k, hash_str);
    }
    Ok(())
}

fn io_error(
    format: SnapshotDiffOutputFormat,
    base_file: &str,
    target_file: &str,
    code: &'static str,
    message: &str,
) -> HubError {
    HubError::SnapshotDiffIoError {
        code,
        report: format_failure_report(
            format,
            base_file,
            target_file,
            code,
            EXIT_SNAPSHOT_DIFF_IO_ERROR,
            message,
        ),
    }
}

fn malformed_error(
    format: SnapshotDiffOutputFormat,
    base_file: &str,
    target_file: &str,
    code: &'static str,
    message: &str,
) -> HubError {
    HubError::SnapshotDiffMalformed {
        code,
        report: format_failure_report(
            format,
            base_file,
            target_file,
            code,
            EXIT_SNAPSHOT_DIFF_MALFORMED,
            message,
        ),
    }
}

fn format_failure_report(
    format: SnapshotDiffOutputFormat,
    base_file: &str,
    target_file: &str,
    code: &str,
    exit_code: u8,
    message: &str,
) -> String {
    match format {
        SnapshotDiffOutputFormat::Json => JsonValue::object([
            ("base_file", JsonValue::string(base_file)),
            ("command", JsonValue::string("snapshot-diff")),
            ("error_code", JsonValue::string(code)),
            ("exit_code", JsonValue::U64(u64::from(exit_code))),
            ("message", JsonValue::string(message)),
            (
                "schema_version",
                JsonValue::U64(SNAPSHOT_DIFF_JSON_SCHEMA_VERSION),
            ),
            ("status", JsonValue::string("error")),
            ("target_file", JsonValue::string(target_file)),
        ])
        .to_pretty_string(),
        SnapshotDiffOutputFormat::Markdown => {
            let mut out = String::new();
            let _ = writeln!(out, "# World Snapshot Diff Error");
            let _ = writeln!(out);
            let _ = writeln!(out, "| Field | Value |");
            let _ = writeln!(out, "| --- | --- |");
            let _ = writeln!(out, "| status | `error` |");
            let _ = writeln!(out, "| exit_code | `{exit_code}` |");
            let _ = writeln!(out, "| error_code | `{code}` |");
            let _ = writeln!(out, "| base_file | `{base_file}` |");
            let _ = writeln!(out, "| target_file | `{target_file}` |");
            let _ = writeln!(out, "| message | {} |", escape_md_cell(message));
            out.trim_end().to_owned()
        }
        SnapshotDiffOutputFormat::Text => format!(
            "snapshot-diff: status=error exit_code={exit_code} error_code={code} base={base_file} target={target_file} message={message}"
        ),
    }
}

fn hash_opt_str(hasher: &mut Blake3Hasher, value: Option<&str>) {
    match value {
        Some(s) => {
            hasher.write_u32(1);
            hasher.write_str(s);
        }
        None => {
            hasher.write_u32(0);
        }
    }
}

fn escape_md_cell(value: &str) -> String {
    value.replace('|', "\\|").replace('\n', " ")
}

fn canonical_number_str(raw: &str) -> String {
    let cleaned: String = raw.chars().filter(|&c| c != '_').collect();
    if cleaned == "-0" || cleaned == "-0.0" {
        return String::from("0");
    }
    cleaned
}

fn write_quoted_string(text: &str, out: &mut String) {
    out.push('"');
    for ch in text.chars() {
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

// ============================================================================
// Deterministic, bounded-depth, panic-free RON parser
// ============================================================================

struct RonParser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

fn parse_ron_value(input: &str) -> Result<SnapshotValue, String> {
    let mut parser = RonParser {
        src: input,
        bytes: input.as_bytes(),
        pos: 0,
        depth: 0,
    };
    parser.skip_ws_and_comments()?;
    let value = parser.parse_value()?;
    parser.skip_ws_and_comments()?;
    if parser.pos < parser.bytes.len() {
        return Err(format!(
            "unexpected trailing token at byte offset {}",
            parser.pos
        ));
    }
    Ok(value)
}

impl<'a> RonParser<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Some(b)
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
                let mut nest = 1usize;
                while nest > 0 {
                    if self.pos >= self.bytes.len() {
                        return Err(String::from("unterminated block comment"));
                    }
                    if self.bytes[self.pos..].starts_with(b"/*") {
                        self.pos += 2;
                        nest += 1;
                    } else if self.bytes[self.pos..].starts_with(b"*/") {
                        self.pos += 2;
                        nest -= 1;
                    } else {
                        self.pos += 1;
                    }
                }
                continue;
            }
            break;
        }
        Ok(())
    }

    fn enter_container(&mut self) -> Result<(), String> {
        if self.depth >= MAX_SNAPSHOT_PARSE_DEPTH {
            return Err(format!(
                "RON nesting depth exceeds maximum limit of {MAX_SNAPSHOT_PARSE_DEPTH}"
            ));
        }
        self.depth += 1;
        Ok(())
    }

    fn exit_container(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn parse_value(&mut self) -> Result<SnapshotValue, String> {
        self.skip_ws_and_comments()?;
        let Some(b) = self.peek() else {
            return Err(format!("unexpected end of input at byte {}", self.pos));
        };
        match b {
            b'{' => self.parse_map(),
            b'[' => self.parse_list(),
            b'(' => self.parse_paren_struct_or_tuple(),
            b'"' => self.parse_string().map(SnapshotValue::String),
            b'\'' => self.parse_char().map(SnapshotValue::String),
            b'-' | b'+' | b'0'..=b'9' => self.parse_number().map(SnapshotValue::Number),
            b'r' if self.is_raw_string_start() => {
                self.parse_raw_string().map(SnapshotValue::String)
            }
            b if is_ident_start(b) => self.parse_ident_or_named_value(),
            other => Err(format!(
                "unexpected byte `{}` at offset {}",
                other as char, self.pos
            )),
        }
    }

    fn is_raw_string_start(&self) -> bool {
        if self.peek() != Some(b'r') {
            return false;
        }
        let mut cursor = self.pos + 1;
        while let Some(&b) = self.bytes.get(cursor) {
            if b == b'#' {
                cursor += 1;
            } else {
                return b == b'"';
            }
        }
        false
    }

    fn parse_raw_string(&mut self) -> Result<String, String> {
        self.pos += 1; // 'r'
        let mut hashes = 0usize;
        while self.peek() == Some(b'#') {
            self.pos += 1;
            hashes += 1;
        }
        if self.bump() != Some(b'"') {
            return Err(format!("expected `\"` in raw string at byte {}", self.pos));
        }
        let start = self.pos;
        while self.pos < self.bytes.len() {
            if self.bytes[self.pos] == b'"' {
                let mut matched = 0usize;
                while matched < hashes && self.bytes.get(self.pos + 1 + matched) == Some(&b'#') {
                    matched += 1;
                }
                if matched == hashes {
                    let s = self.src[start..self.pos].to_owned();
                    self.pos += 1 + hashes;
                    return Ok(s);
                }
            }
            self.pos += 1;
        }
        Err(String::from("unterminated raw string literal"))
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.bump() != Some(b'"') {
            return Err(format!("expected `\"` at byte {}", self.pos));
        }
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let Some(esc) = self.bump() else {
                    return Err(String::from("unterminated escape sequence in string"));
                };
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'0' => out.push('\0'),
                    b'u' => {
                        let ch = self.parse_unicode_escape()?;
                        out.push(ch);
                    }
                    other => {
                        return Err(format!(
                            "unsupported string escape `\\{}` at byte {}",
                            other as char, self.pos
                        ));
                    }
                }
                continue;
            }
            let Some(ch) = self.src[self.pos..].chars().next() else {
                return Err(String::from("invalid UTF-8 boundary in string"));
            };
            out.push(ch);
            self.pos += ch.len_utf8();
        }
        Err(String::from("unterminated string literal"))
    }

    fn parse_unicode_escape(&mut self) -> Result<char, String> {
        if self.bump() != Some(b'{') {
            return Err(format!("expected `{{` after `\\u` at byte {}", self.pos));
        }
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b == b'}' {
                break;
            }
            self.pos += 1;
        }
        let hex = &self.src[start..self.pos];
        if self.bump() != Some(b'}') {
            return Err(String::from("unterminated `\\u{...}` escape"));
        }
        let code =
            u32::from_str_radix(hex, 16).map_err(|_| format!("invalid unicode escape `{hex}`"))?;
        char::from_u32(code).ok_or_else(|| format!("invalid unicode scalar `0x{code:x}`"))
    }

    fn parse_char(&mut self) -> Result<String, String> {
        self.pos += 1; // '\''
        let ch = if self.peek() == Some(b'\\') {
            self.pos += 1;
            let Some(esc) = self.bump() else {
                return Err(String::from("unterminated char escape"));
            };
            match esc {
                b'\'' => '\'',
                b'\\' => '\\',
                b'n' => '\n',
                b'r' => '\r',
                b't' => '\t',
                b'0' => '\0',
                _ => return Err(format!("unsupported char escape at byte {}", self.pos)),
            }
        } else {
            let Some(c) = self.src[self.pos..].chars().next() else {
                return Err(String::from("unterminated char literal"));
            };
            self.pos += c.len_utf8();
            c
        };
        if self.bump() != Some(b'\'') {
            return Err(format!("expected closing `'` at byte {}", self.pos));
        }
        Ok(ch.to_string())
    }

    fn parse_number(&mut self) -> Result<String, String> {
        let start = self.pos;
        if matches!(self.peek(), Some(b'-' | b'+')) {
            self.pos += 1;
        }
        let digit_start = self.pos;
        if self.bytes[self.pos..].starts_with(b"0x") || self.bytes[self.pos..].starts_with(b"0X") {
            self.pos += 2;
            let hex_start = self.pos;
            while let Some(b) = self.peek() {
                if b.is_ascii_hexdigit() || b == b'_' {
                    self.pos += 1;
                } else {
                    break;
                }
            }
            if self.pos == hex_start {
                return Err(format!("invalid hex literal at byte {start}"));
            }
            return Ok(canonical_number_str(&self.src[start..self.pos]));
        }

        while let Some(b) = self.peek() {
            if b.is_ascii_digit() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == digit_start {
            return Err(format!("invalid number literal at byte {start}"));
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            while let Some(b) = self.peek() {
                if b.is_ascii_digit() || b == b'_' {
                    self.pos += 1;
                } else {
                    break;
                }
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            let exp_start = self.pos;
            while let Some(b) = self.peek() {
                if b.is_ascii_digit() || b == b'_' {
                    self.pos += 1;
                } else {
                    break;
                }
            }
            if self.pos == exp_start {
                return Err(format!("invalid exponent in number at byte {start}"));
            }
        }
        Ok(canonical_number_str(&self.src[start..self.pos]))
    }

    fn parse_ident(&mut self) -> Result<String, String> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if is_ident_continue(b) {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(format!("expected identifier at byte {start}"));
        }
        Ok(self.src[start..self.pos].to_owned())
    }

    fn parse_ident_or_named_value(&mut self) -> Result<SnapshotValue, String> {
        let ident = self.parse_ident()?;
        self.skip_ws_and_comments()?;
        match ident.as_str() {
            "true" => return Ok(SnapshotValue::Bool(true)),
            "false" => return Ok(SnapshotValue::Bool(false)),
            "None" => return Ok(SnapshotValue::Null),
            "Some" if self.peek() == Some(b'(') => {
                self.enter_container()?;
                self.pos += 1; // '('
                let inner = self.parse_value()?;
                self.skip_ws_and_comments()?;
                if self.peek() == Some(b',') {
                    self.pos += 1;
                    self.skip_ws_and_comments()?;
                }
                if self.bump() != Some(b')') {
                    return Err(format!(
                        "expected `)` closing `Some(...)` at byte {}",
                        self.pos
                    ));
                }
                self.exit_container();
                return Ok(inner);
            }
            _ => {}
        }

        if self.peek() == Some(b'(') {
            return self.parse_paren_struct_or_tuple();
        }
        Ok(SnapshotValue::String(ident))
    }

    fn parse_list(&mut self) -> Result<SnapshotValue, String> {
        self.enter_container()?;
        self.pos += 1; // '['
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b']') {
                self.pos += 1;
                self.exit_container();
                return Ok(SnapshotValue::Array(items));
            }
            items.push(self.parse_value()?);
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {}
                _ => {
                    return Err(format!("expected `,` or `]` in list at byte {}", self.pos));
                }
            }
        }
    }

    fn parse_map(&mut self) -> Result<SnapshotValue, String> {
        self.enter_container()?;
        self.pos += 1; // '{'
        let mut map = BTreeMap::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b'}') {
                self.pos += 1;
                self.exit_container();
                return Ok(SnapshotValue::Object(map));
            }
            let key_val = self.parse_value()?;
            let key = match key_val {
                SnapshotValue::String(s) => s,
                SnapshotValue::Number(n) => n,
                SnapshotValue::Bool(b) => b.to_string(),
                other => other.to_compact_canonical_string(),
            };
            self.skip_ws_and_comments()?;
            if self.bump() != Some(b':') {
                return Err(format!("expected `:` after map key at byte {}", self.pos));
            }
            let value = self.parse_value()?;
            map.insert(key, value);
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {}
                _ => {
                    return Err(format!("expected `,` or `}}` in map at byte {}", self.pos));
                }
            }
        }
    }

    fn parse_paren_struct_or_tuple(&mut self) -> Result<SnapshotValue, String> {
        self.enter_container()?;
        self.pos += 1; // '('
        self.skip_ws_and_comments()?;
        if self.peek() == Some(b')') {
            self.pos += 1;
            self.exit_container();
            return Ok(SnapshotValue::Null);
        }

        if self.looks_like_named_field() {
            let mut map = BTreeMap::new();
            loop {
                self.skip_ws_and_comments()?;
                if self.peek() == Some(b')') {
                    self.pos += 1;
                    self.exit_container();
                    return Ok(SnapshotValue::Object(map));
                }
                let key = if self.peek() == Some(b'"') {
                    self.parse_string()?
                } else {
                    self.parse_ident()?
                };
                self.skip_ws_and_comments()?;
                if self.bump() != Some(b':') {
                    return Err(format!(
                        "expected `:` after field `{key}` at byte {}",
                        self.pos
                    ));
                }
                let val = self.parse_value()?;
                map.insert(key, val);
                self.skip_ws_and_comments()?;
                match self.peek() {
                    Some(b',') => {
                        self.pos += 1;
                    }
                    Some(b')') => {}
                    _ => {
                        return Err(format!(
                            "expected `,` or `)` in struct at byte {}",
                            self.pos
                        ));
                    }
                }
            }
        } else {
            let mut items = Vec::new();
            loop {
                self.skip_ws_and_comments()?;
                if self.peek() == Some(b')') {
                    self.pos += 1;
                    self.exit_container();
                    return Ok(SnapshotValue::Array(items));
                }
                items.push(self.parse_value()?);
                self.skip_ws_and_comments()?;
                match self.peek() {
                    Some(b',') => {
                        self.pos += 1;
                    }
                    Some(b')') => {}
                    _ => {
                        return Err(format!("expected `,` or `)` in tuple at byte {}", self.pos));
                    }
                }
            }
        }
    }

    fn looks_like_named_field(&self) -> bool {
        let mut cursor = self.pos;
        if let Some(&first) = self.bytes.get(cursor)
            && is_ident_start(first)
        {
            cursor += 1;
            while let Some(&b) = self.bytes.get(cursor) {
                if is_ident_continue(b) {
                    cursor += 1;
                } else {
                    break;
                }
            }
            while let Some(&b) = self.bytes.get(cursor) {
                if b.is_ascii_whitespace() {
                    cursor += 1;
                } else {
                    break;
                }
            }
            return self.bytes.get(cursor) == Some(&b':');
        }
        false
    }
}

const fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

const fn is_ident_continue(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ron_and_json_identical_snapshots_produce_zero_diff_and_same_canonical_blake3() {
        let json_snap = r#"{
            "tick": 120,
            "world_hash": "aabbccdd",
            "subsystem_hashes": {
                "physics": "1111",
                "ecs": "2222"
            },
            "resources": {
                "Clock": { "dt_ms": 16, "paused": false }
            },
            "entities": [
                {
                    "id": 10,
                    "components": {
                        "Health": { "current": 100, "max": 100 },
                        "Transform": { "x": 1.5, "y": 2.0 }
                    }
                },
                {
                    "id": 2,
                    "components": {
                        "Transform": { "x": 0.0, "y": 0.0 }
                    }
                }
            ]
        }"#;

        let ron_snap = r#"
        // RON world snapshot with different key ordering
        WorldSnapshot(
            world_hash: "aabbccdd",
            tick: 120,
            entities: {
                2: (Transform: (y: 0.0, x: 0.0)),
                10: (
                    Transform: (y: 2.0, x: 1.5),
                    Health: (max: 100, current: 100),
                ),
            },
            resources: {
                "Clock": (paused: false, dt_ms: 16),
            },
            subsystem_hashes: {
                "ecs": "2222",
                "physics": "1111",
            },
        )
        "#;

        let report = diff_snapshot_bytes(
            "base.json",
            json_snap.as_bytes(),
            "target.ron",
            ron_snap.as_bytes(),
            &SnapshotDiffOptions::default(),
        )
        .expect("identical JSON vs RON snapshots should parse cleanly");

        assert!(!report.has_diff);
        assert_eq!(report.status, "identical");
        assert_eq!(report.exit_code, EXIT_OK);
        assert_eq!(
            report.base_canonical_blake3_hex,
            report.target_canonical_blake3_hex
        );
        assert_eq!(report.base_format, SnapshotInputFormat::Json);
        assert_eq!(report.target_format, SnapshotInputFormat::Ron);
        assert_eq!(report.total_diff_count, 0);
    }

    #[test]
    fn ron_parser_rejects_excessive_nesting_without_panicking() {
        let mut deep = String::new();
        for _ in 0..64 {
            deep.push('[');
        }
        deep.push('1');
        for _ in 0..64 {
            deep.push(']');
        }
        let err = parse_ron_value(&deep).expect_err("deeply nested RON must be rejected");
        assert!(err.contains("nesting depth"), "err={err}");
    }

    #[test]
    fn entity_id_ordering_is_numeric_then_lexicographic() {
        let mut keys = [
            EntityIdKey::new(String::from("npc_b")),
            EntityIdKey::new(String::from("10")),
            EntityIdKey::new(String::from("2")),
            EntityIdKey::new(String::from("npc_a")),
        ];
        keys.sort();
        let ordered: Vec<&str> = keys.iter().map(|k| k.raw.as_str()).collect();
        assert_eq!(ordered, vec!["2", "10", "npc_a", "npc_b"]);
    }
}

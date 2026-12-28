use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Write as _;
use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use unbound_engine_core::{Blake3Hasher, hash_to_hex};

use crate::json::{JsonValue, ParsedJson};
use crate::{
    EXIT_ASSET_GC_AUDIT_INVALID_INPUT, EXIT_ASSET_GC_AUDIT_PASSED, EXIT_ASSET_GC_AUDIT_VIOLATION,
    HubError,
};

pub const ASSET_GC_AUDIT_SCHEMA_VERSION: &str = "unbound.hub.asset_gc_audit_cli.v1";
pub const ASSET_GC_AUDIT_REPORT_HASH_DOMAIN: &str = "unbound.hub.asset_gc_audit_cli.report.v1";
pub const MAX_ASSET_GC_AUDIT_FILE_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_ASSET_GC_AUDIT_ASSETS: usize = 65_536;
pub const MAX_ASSET_GC_AUDIT_ROOTS: usize = 65_536;
pub const MAX_ASSET_GC_AUDIT_CYCLES: usize = 4_096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AssetGcAuditExitCode {
    Passed,
    Violation,
    InvalidInput,
}

impl AssetGcAuditExitCode {
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Passed => EXIT_ASSET_GC_AUDIT_PASSED,
            Self::Violation => EXIT_ASSET_GC_AUDIT_VIOLATION,
            Self::InvalidInput => EXIT_ASSET_GC_AUDIT_INVALID_INPUT,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::Violation => "violation",
            Self::InvalidInput => "invalid_input",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AssetGcAuditOutputFormat {
    #[default]
    Json,
    Text,
    Markdown,
}

impl AssetGcAuditOutputFormat {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Text => "text",
            Self::Markdown => "markdown",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "json" => Ok(Self::Json),
            "text" | "plain" => Ok(Self::Text),
            "markdown" | "md" => Ok(Self::Markdown),
            other => Err(format!(
                "invalid `--format` value `{other}` (expected `json`, `text`, or `markdown`)"
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssetGcAuditNode {
    pub id: String,
    pub kind: String,
    pub size_bytes: u64,
    pub references: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssetGcAuditInput {
    pub schema_version: String,
    pub roots: BTreeSet<String>,
    pub assets: BTreeMap<String, AssetGcAuditNode>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct AssetGcOrphanEntry {
    pub id: String,
    pub kind: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct AssetGcDanglingRef {
    pub from_root: bool,
    pub source_id: String,
    pub target_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct AssetGcCycle {
    pub nodes: Vec<String>,
    pub reachable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssetGcAuditError {
    pub code: &'static str,
    pub message: String,
}

impl AssetGcAuditError {
    #[must_use]
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    #[must_use]
    pub const fn exit_code(&self) -> AssetGcAuditExitCode {
        AssetGcAuditExitCode::InvalidInput
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssetGcAuditReport {
    pub schema_version: String,
    pub exit_code: AssetGcAuditExitCode,
    pub status: String,
    pub total_asset_count: usize,
    pub root_count: usize,
    pub reachable_count: usize,
    pub reachable_assets: Vec<String>,
    pub orphan_count: usize,
    pub orphans: Vec<AssetGcOrphanEntry>,
    pub dangling_references: Vec<AssetGcDanglingRef>,
    pub cycles: Vec<AssetGcCycle>,
    pub unreachable_cycles_count: usize,
    pub total_bytes: u64,
    pub reachable_bytes: u64,
    pub reclaimable_bytes: u64,
    pub cycles_truncated: bool,
    pub report_hash: String,
}

impl AssetGcAuditReport {
    #[must_use]
    pub fn to_json_string(&self) -> String {
        let reachable_json = JsonValue::Array(
            self.reachable_assets
                .iter()
                .map(|id| JsonValue::string(id.as_str()))
                .collect(),
        );
        let orphans_json = JsonValue::Array(
            self.orphans
                .iter()
                .map(|entry| {
                    JsonValue::object([
                        ("id", JsonValue::string(entry.id.as_str())),
                        ("kind", JsonValue::string(entry.kind.as_str())),
                        ("size_bytes", JsonValue::U64(entry.size_bytes)),
                    ])
                })
                .collect(),
        );
        let dangling_json = JsonValue::Array(
            self.dangling_references
                .iter()
                .map(|entry| {
                    JsonValue::object([
                        ("from_root", JsonValue::Bool(entry.from_root)),
                        ("source_id", JsonValue::string(entry.source_id.as_str())),
                        ("target_id", JsonValue::string(entry.target_id.as_str())),
                    ])
                })
                .collect(),
        );
        let cycles_json = JsonValue::Array(
            self.cycles
                .iter()
                .map(|cycle| {
                    JsonValue::object([
                        (
                            "nodes",
                            JsonValue::Array(
                                cycle
                                    .nodes
                                    .iter()
                                    .map(|id| JsonValue::string(id.as_str()))
                                    .collect(),
                            ),
                        ),
                        ("reachable", JsonValue::Bool(cycle.reachable)),
                    ])
                })
                .collect(),
        );

        let root = JsonValue::object([
            ("command", JsonValue::string("asset-gc-audit")),
            ("cycles", cycles_json),
            ("cycles_truncated", JsonValue::Bool(self.cycles_truncated)),
            ("dangling_references", dangling_json),
            (
                "exit_code",
                JsonValue::U64(u64::from(self.exit_code.code())),
            ),
            ("orphan_count", JsonValue::usize(self.orphan_count)),
            ("orphans", orphans_json),
            ("reachable_assets", reachable_json),
            ("reachable_bytes", JsonValue::U64(self.reachable_bytes)),
            ("reachable_count", JsonValue::usize(self.reachable_count)),
            ("reclaimable_bytes", JsonValue::U64(self.reclaimable_bytes)),
            ("report_hash", JsonValue::string(self.report_hash.as_str())),
            ("root_count", JsonValue::usize(self.root_count)),
            (
                "schema_version",
                JsonValue::string(self.schema_version.as_str()),
            ),
            ("status", JsonValue::string(self.status.as_str())),
            (
                "total_asset_count",
                JsonValue::usize(self.total_asset_count),
            ),
            ("total_bytes", JsonValue::U64(self.total_bytes)),
            (
                "unreachable_cycles_count",
                JsonValue::usize(self.unreachable_cycles_count),
            ),
        ]);
        root.to_pretty_string()
    }

    #[must_use]
    pub fn to_text_string(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "asset-gc-audit: status={} exit_code={} total={} reachable={} orphans={} dangling={} cycles={} reclaimable_bytes={} report_hash={}",
            self.status,
            self.exit_code.code(),
            self.total_asset_count,
            self.reachable_count,
            self.orphan_count,
            self.dangling_references.len(),
            self.cycles.len(),
            self.reclaimable_bytes,
            self.report_hash
        );
        for orphan in &self.orphans {
            let _ = writeln!(
                out,
                "  orphan: id={} kind={} size_bytes={}",
                orphan.id, orphan.kind, orphan.size_bytes
            );
        }
        for dangling in &self.dangling_references {
            let _ = writeln!(
                out,
                "  dangling: from_root={} source={} target={}",
                dangling.from_root, dangling.source_id, dangling.target_id
            );
        }
        for cycle in &self.cycles {
            let _ = writeln!(
                out,
                "  cycle: reachable={} nodes={}",
                cycle.reachable,
                cycle.nodes.join(" -> ")
            );
        }
        out.trim_end_matches('\n').to_owned()
    }

    #[must_use]
    pub fn to_markdown_string(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "# Asset GC Audit Report");
        let _ = writeln!(out);
        let _ = writeln!(out, "- **Status**: `{}`", self.status);
        let _ = writeln!(out, "- **Exit Code**: `{}`", self.exit_code.code());
        let _ = writeln!(out, "- **Total Assets**: {}", self.total_asset_count);
        let _ = writeln!(out, "- **Reachable Assets**: {}", self.reachable_count);
        let _ = writeln!(out, "- **Orphan Assets**: {}", self.orphan_count);
        let _ = writeln!(
            out,
            "- **Dangling References**: {}",
            self.dangling_references.len()
        );
        let _ = writeln!(out, "- **Cycles**: {}", self.cycles.len());
        let _ = writeln!(out, "- **Reclaimable Bytes**: {}", self.reclaimable_bytes);
        let _ = writeln!(out, "- **Report Hash**: `{}`", self.report_hash);
        out.trim_end_matches('\n').to_owned()
    }

    #[must_use]
    pub fn render(&self, format: AssetGcAuditOutputFormat) -> String {
        match format {
            AssetGcAuditOutputFormat::Json => self.to_json_string(),
            AssetGcAuditOutputFormat::Text => self.to_text_string(),
            AssetGcAuditOutputFormat::Markdown => self.to_markdown_string(),
        }
    }
}

#[must_use]
pub fn asset_gc_audit_usage_text() -> String {
    [
        "usage: unbound-engine-hub asset-gc-audit <manifest_path> [--format json|text|markdown] [--json] [--markdown]",
        "",
        "Exit codes:",
        "  186  Audit passed (zero orphans, zero dangling references, zero cycles)",
        "  187  Audit violation (orphans, dangling references, or cycles detected)",
        "  188  Invalid input, malformed JSON, schema validation error, or IO error",
    ]
    .join("\n")
}

fn validate_identifier(raw: &str, field: &str) -> Result<String, AssetGcAuditError> {
    if raw.is_empty() {
        return Err(AssetGcAuditError::new(
            "SCHEMA_VALIDATION_FAILED",
            format!("field `{field}` must be a non-empty string"),
        ));
    }
    if raw.chars().any(|ch| ch.is_control()) {
        return Err(AssetGcAuditError::new(
            "SCHEMA_VALIDATION_FAILED",
            format!("field `{field}` must not contain control characters"),
        ));
    }
    Ok(raw.to_owned())
}

pub fn parse_asset_gc_audit_input_json(raw: &str) -> Result<AssetGcAuditInput, AssetGcAuditError> {
    if raw.trim().is_empty() {
        return Err(AssetGcAuditError::new(
            "EMPTY_INPUT",
            "manifest JSON input is empty",
        ));
    }

    let parsed = ParsedJson::parse(raw).map_err(|err| {
        AssetGcAuditError::new("MALFORMED_JSON", format!("failed to parse JSON: {err}"))
    })?;

    let root_obj = parsed.as_object().map_err(|_| {
        AssetGcAuditError::new(
            "SCHEMA_VALIDATION_FAILED",
            "manifest root must be a JSON object",
        )
    })?;

    let schema_version = root_obj
        .get("schema_version")
        .ok_or_else(|| {
            AssetGcAuditError::new(
                "SCHEMA_VALIDATION_FAILED",
                "missing required field `schema_version`",
            )
        })?
        .as_str()
        .map_err(|_| {
            AssetGcAuditError::new(
                "SCHEMA_VALIDATION_FAILED",
                "field `schema_version` must be a string",
            )
        })?;

    if schema_version != ASSET_GC_AUDIT_SCHEMA_VERSION {
        return Err(AssetGcAuditError::new(
            "SCHEMA_VERSION_MISMATCH",
            format!(
                "unsupported `schema_version` `{schema_version}` (expected `{ASSET_GC_AUDIT_SCHEMA_VERSION}`)"
            ),
        ));
    }

    let roots_arr = root_obj
        .get("roots")
        .ok_or_else(|| {
            AssetGcAuditError::new("SCHEMA_VALIDATION_FAILED", "missing required field `roots`")
        })?
        .as_array()
        .map_err(|_| {
            AssetGcAuditError::new(
                "SCHEMA_VALIDATION_FAILED",
                "field `roots` must be a JSON array",
            )
        })?;

    if roots_arr.len() > MAX_ASSET_GC_AUDIT_ROOTS {
        return Err(AssetGcAuditError::new(
            "SCHEMA_LIMIT_EXCEEDED",
            format!("`roots` exceeds maximum supported count of {MAX_ASSET_GC_AUDIT_ROOTS}"),
        ));
    }

    let mut roots = BTreeSet::new();
    for (idx, item) in roots_arr.iter().enumerate() {
        let root_id_raw = item.as_str().map_err(|_| {
            AssetGcAuditError::new(
                "SCHEMA_VALIDATION_FAILED",
                format!("`roots[{idx}]` must be a string"),
            )
        })?;
        let root_id = validate_identifier(root_id_raw, "roots[]")?;
        roots.insert(root_id);
    }

    let assets_arr = root_obj
        .get("assets")
        .ok_or_else(|| {
            AssetGcAuditError::new(
                "SCHEMA_VALIDATION_FAILED",
                "missing required field `assets`",
            )
        })?
        .as_array()
        .map_err(|_| {
            AssetGcAuditError::new(
                "SCHEMA_VALIDATION_FAILED",
                "field `assets` must be a JSON array",
            )
        })?;

    if assets_arr.len() > MAX_ASSET_GC_AUDIT_ASSETS {
        return Err(AssetGcAuditError::new(
            "SCHEMA_LIMIT_EXCEEDED",
            format!("`assets` exceeds maximum supported count of {MAX_ASSET_GC_AUDIT_ASSETS}"),
        ));
    }

    let mut assets = BTreeMap::new();
    for (idx, item) in assets_arr.iter().enumerate() {
        let obj = item.as_object().map_err(|_| {
            AssetGcAuditError::new(
                "SCHEMA_VALIDATION_FAILED",
                format!("`assets[{idx}]` must be a JSON object"),
            )
        })?;

        let id_raw = obj
            .get("id")
            .ok_or_else(|| {
                AssetGcAuditError::new(
                    "SCHEMA_VALIDATION_FAILED",
                    format!("`assets[{idx}]` missing required field `id`"),
                )
            })?
            .as_str()
            .map_err(|_| {
                AssetGcAuditError::new(
                    "SCHEMA_VALIDATION_FAILED",
                    format!("`assets[{idx}].id` must be a string"),
                )
            })?;
        let id = validate_identifier(id_raw, "assets[].id")?;

        if assets.contains_key(&id) {
            return Err(AssetGcAuditError::new(
                "DUPLICATE_ASSET_ID",
                format!("duplicate asset id `{id}`"),
            ));
        }

        let size_bytes = obj
            .get("size_bytes")
            .ok_or_else(|| {
                AssetGcAuditError::new(
                    "SCHEMA_VALIDATION_FAILED",
                    format!("`assets[{idx}]` missing required field `size_bytes`"),
                )
            })?
            .as_u64()
            .map_err(|_| {
                AssetGcAuditError::new(
                    "SCHEMA_VALIDATION_FAILED",
                    format!("`assets[{idx}].size_bytes` must be a valid unsigned 64-bit integer"),
                )
            })?;

        let kind = match obj.get("kind") {
            Some(kind_val) => {
                let kind_raw = kind_val.as_str().map_err(|_| {
                    AssetGcAuditError::new(
                        "SCHEMA_VALIDATION_FAILED",
                        format!("`assets[{idx}].kind` must be a string"),
                    )
                })?;
                validate_identifier(kind_raw, "assets[].kind")?
            }
            None => String::from("generic"),
        };

        let refs_arr = obj
            .get("references")
            .ok_or_else(|| {
                AssetGcAuditError::new(
                    "SCHEMA_VALIDATION_FAILED",
                    format!("`assets[{idx}]` missing required field `references`"),
                )
            })?
            .as_array()
            .map_err(|_| {
                AssetGcAuditError::new(
                    "SCHEMA_VALIDATION_FAILED",
                    format!("`assets[{idx}].references` must be a JSON array"),
                )
            })?;

        let mut references = BTreeSet::new();
        for (ref_idx, dep_val) in refs_arr.iter().enumerate() {
            let dep_raw = dep_val.as_str().map_err(|_| {
                AssetGcAuditError::new(
                    "SCHEMA_VALIDATION_FAILED",
                    format!("`assets[{idx}].references[{ref_idx}]` must be a string"),
                )
            })?;
            let dep_id = validate_identifier(dep_raw, "assets[].references[]")?;
            references.insert(dep_id);
        }

        assets.insert(
            id.clone(),
            AssetGcAuditNode {
                id,
                kind,
                size_bytes,
                references,
            },
        );
    }

    Ok(AssetGcAuditInput {
        schema_version: schema_version.to_owned(),
        roots,
        assets,
    })
}

pub fn load_asset_gc_audit_input_from_path(
    path: &Path,
) -> Result<AssetGcAuditInput, AssetGcAuditError> {
    let metadata =
        fs::metadata(path).map_err(|err| classify_io_error("stat manifest file", &err))?;
    if !metadata.is_file() {
        return Err(AssetGcAuditError::new(
            "IO_ERROR",
            "manifest path is not a regular file",
        ));
    }
    if metadata.len() > MAX_ASSET_GC_AUDIT_FILE_BYTES {
        return Err(AssetGcAuditError::new(
            "FILE_TOO_LARGE",
            format!("manifest file exceeds maximum size of {MAX_ASSET_GC_AUDIT_FILE_BYTES} bytes"),
        ));
    }
    let raw_bytes = fs::read(path).map_err(|err| classify_io_error("read manifest file", &err))?;
    let raw_str = String::from_utf8(raw_bytes)
        .map_err(|_| AssetGcAuditError::new("INVALID_UTF8", "manifest file is not valid UTF-8"))?;
    parse_asset_gc_audit_input_json(&raw_str)
}

fn classify_io_error(action: &str, err: &std::io::Error) -> AssetGcAuditError {
    let reason = match err.kind() {
        ErrorKind::NotFound => "file not found",
        ErrorKind::PermissionDenied => "permission denied",
        ErrorKind::InvalidInput => "invalid path",
        ErrorKind::Interrupted => "operation interrupted",
        _ => "io error",
    };
    AssetGcAuditError::new("IO_ERROR", format!("failed to {action}: {reason}"))
}

#[must_use]
pub fn evaluate_asset_gc_audit(input: &AssetGcAuditInput) -> AssetGcAuditReport {
    let mut dangling_set = BTreeSet::new();
    let mut reachable_set = BTreeSet::new();
    let mut queue = VecDeque::new();

    for root in &input.roots {
        if input.assets.contains_key(root) {
            if reachable_set.insert(root.clone()) {
                queue.push_back(root.clone());
            }
        } else {
            dangling_set.insert(AssetGcDanglingRef {
                from_root: true,
                source_id: String::from("<root>"),
                target_id: root.clone(),
            });
        }
    }

    while let Some(current_id) = queue.pop_front() {
        if let Some(node) = input.assets.get(&current_id) {
            for dep in &node.references {
                if input.assets.contains_key(dep) {
                    if reachable_set.insert(dep.clone()) {
                        queue.push_back(dep.clone());
                    }
                } else {
                    dangling_set.insert(AssetGcDanglingRef {
                        from_root: false,
                        source_id: current_id.clone(),
                        target_id: dep.clone(),
                    });
                }
            }
        }
    }

    for (asset_id, node) in &input.assets {
        if !reachable_set.contains(asset_id) {
            for dep in &node.references {
                if !input.assets.contains_key(dep) {
                    dangling_set.insert(AssetGcDanglingRef {
                        from_root: false,
                        source_id: asset_id.clone(),
                        target_id: dep.clone(),
                    });
                }
            }
        }
    }

    let mut total_bytes: u64 = 0;
    let mut reachable_bytes: u64 = 0;
    let mut reclaimable_bytes: u64 = 0;
    let mut orphans = Vec::new();

    for (id, node) in &input.assets {
        total_bytes = total_bytes.saturating_add(node.size_bytes);
        if reachable_set.contains(id) {
            reachable_bytes = reachable_bytes.saturating_add(node.size_bytes);
        } else {
            reclaimable_bytes = reclaimable_bytes.saturating_add(node.size_bytes);
            orphans.push(AssetGcOrphanEntry {
                id: node.id.clone(),
                kind: node.kind.clone(),
                size_bytes: node.size_bytes,
            });
        }
    }

    let (cycles, cycles_truncated) = detect_cycles_iterative(&input.assets, &reachable_set);
    let unreachable_cycles_count = cycles.iter().filter(|cycle| !cycle.reachable).count();
    let dangling_references: Vec<AssetGcDanglingRef> = dangling_set.into_iter().collect();
    let reachable_assets: Vec<String> = reachable_set.into_iter().collect();

    let exit_code = if orphans.is_empty() && dangling_references.is_empty() && cycles.is_empty() {
        AssetGcAuditExitCode::Passed
    } else {
        AssetGcAuditExitCode::Violation
    };
    let status = exit_code.as_str().to_owned();

    let mut report = AssetGcAuditReport {
        schema_version: input.schema_version.clone(),
        exit_code,
        status,
        total_asset_count: input.assets.len(),
        root_count: input.roots.len(),
        reachable_count: reachable_assets.len(),
        reachable_assets,
        orphan_count: orphans.len(),
        orphans,
        dangling_references,
        cycles,
        unreachable_cycles_count,
        total_bytes,
        reachable_bytes,
        reclaimable_bytes,
        cycles_truncated,
        report_hash: String::new(),
    };
    report.report_hash = compute_report_hash(&report);
    report
}

pub fn evaluate_asset_gc_audit_path(path: &Path) -> Result<AssetGcAuditReport, AssetGcAuditError> {
    let input = load_asset_gc_audit_input_from_path(path)?;
    Ok(evaluate_asset_gc_audit(&input))
}

fn detect_cycles_iterative(
    assets: &BTreeMap<String, AssetGcAuditNode>,
    reachable_set: &BTreeSet<String>,
) -> (Vec<AssetGcCycle>, bool) {
    let node_count = assets.len();
    if node_count == 0 {
        return (Vec::new(), false);
    }

    let ids: Vec<&str> = assets.keys().map(String::as_str).collect();
    let mut id_to_idx = BTreeMap::new();
    for (idx, id) in ids.iter().enumerate() {
        id_to_idx.insert(*id, idx);
    }

    let mut adj: Vec<Vec<usize>> = Vec::with_capacity(node_count);
    for node in assets.values() {
        let mut neighbors = Vec::new();
        for dep in &node.references {
            if let Some(&target_idx) = id_to_idx.get(dep.as_str()) {
                neighbors.push(target_idx);
            }
        }
        adj.push(neighbors);
    }

    let mut next_index: usize = 0;
    let mut indices: Vec<Option<usize>> = vec![None; node_count];
    let mut lowlinks: Vec<usize> = vec![0; node_count];
    let mut on_stack: Vec<bool> = vec![false; node_count];
    let mut tarjan_stack: Vec<usize> = Vec::new();
    let mut sccs: Vec<Vec<usize>> = Vec::new();
    let mut call_stack: Vec<(usize, usize)> = Vec::new();

    for start in 0..node_count {
        if indices[start].is_some() {
            continue;
        }
        indices[start] = Some(next_index);
        lowlinks[start] = next_index;
        next_index = next_index.saturating_add(1);
        tarjan_stack.push(start);
        on_stack[start] = true;
        call_stack.push((start, 0));

        while let Some((v, edge_pos)) = call_stack.last_mut() {
            let v_idx = *v;
            if *edge_pos < adj[v_idx].len() {
                let w = adj[v_idx][*edge_pos];
                *edge_pos += 1;
                if indices[w].is_none() {
                    indices[w] = Some(next_index);
                    lowlinks[w] = next_index;
                    next_index = next_index.saturating_add(1);
                    tarjan_stack.push(w);
                    on_stack[w] = true;
                    call_stack.push((w, 0));
                } else if on_stack[w]
                    && let Some(w_index) = indices[w]
                    && w_index < lowlinks[v_idx]
                {
                    lowlinks[v_idx] = w_index;
                }
            } else {
                let finished = v_idx;
                call_stack.pop();
                if let Some(&(parent, _)) = call_stack.last()
                    && lowlinks[finished] < lowlinks[parent]
                {
                    lowlinks[parent] = lowlinks[finished];
                }
                if indices[finished] == Some(lowlinks[finished]) {
                    let mut component = Vec::new();
                    while let Some(member) = tarjan_stack.pop() {
                        on_stack[member] = false;
                        component.push(member);
                        if member == finished {
                            break;
                        }
                    }
                    component.sort_unstable();
                    sccs.push(component);
                }
            }
        }
    }

    sccs.sort();

    let mut cycle_set = BTreeSet::new();
    let mut truncated = false;

    for component in sccs {
        if component.len() == 1 {
            let u = component[0];
            if adj[u].binary_search(&u).is_ok() {
                if cycle_set.len() >= MAX_ASSET_GC_AUDIT_CYCLES {
                    truncated = true;
                    break;
                }
                let reachable = reachable_set.contains(ids[u]);
                cycle_set.insert(AssetGcCycle {
                    nodes: vec![ids[u].to_owned()],
                    reachable,
                });
            }
            continue;
        }

        if cycle_set.len() >= MAX_ASSET_GC_AUDIT_CYCLES {
            truncated = true;
            break;
        }

        if let Some(cycle_indices) = extract_shortest_cycle_in_scc(&component, &adj) {
            let nodes: Vec<String> = cycle_indices
                .iter()
                .map(|&idx| ids[idx].to_owned())
                .collect();
            let reachable = nodes.iter().any(|id| reachable_set.contains(id));
            cycle_set.insert(AssetGcCycle { nodes, reachable });
        }
    }

    (cycle_set.into_iter().collect(), truncated)
}

fn extract_shortest_cycle_in_scc(component: &[usize], adj: &[Vec<usize>]) -> Option<Vec<usize>> {
    let start = *component.first()?;
    let in_scc: BTreeSet<usize> = component.iter().copied().collect();
    let mut parent: BTreeMap<usize, usize> = BTreeMap::new();
    let mut queue = VecDeque::new();

    for &nbr in &adj[start] {
        if !in_scc.contains(&nbr) {
            continue;
        }
        if nbr == start {
            return Some(vec![start]);
        }
        if let Entry::Vacant(entry) = parent.entry(nbr) {
            entry.insert(start);
            queue.push_back(nbr);
        }
    }

    while let Some(curr) = queue.pop_front() {
        for &nbr in &adj[curr] {
            if !in_scc.contains(&nbr) {
                continue;
            }
            if nbr == start {
                let mut path = vec![curr];
                let mut cursor = curr;
                while let Some(&prev) = parent.get(&cursor) {
                    path.push(prev);
                    if prev == start {
                        break;
                    }
                    cursor = prev;
                }
                path.reverse();
                return Some(path);
            }
            if let Entry::Vacant(entry) = parent.entry(nbr) {
                entry.insert(curr);
                queue.push_back(nbr);
            }
        }
    }

    None
}

fn compute_report_hash(report: &AssetGcAuditReport) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_str(ASSET_GC_AUDIT_REPORT_HASH_DOMAIN);
    hasher.write_str(&report.schema_version);
    hasher.write_u64(u64::from(report.exit_code.code()));
    hasher.write_str(&report.status);
    hasher.write_u64(report.total_asset_count as u64);
    hasher.write_u64(report.root_count as u64);
    hasher.write_u64(report.reachable_count as u64);
    for id in &report.reachable_assets {
        hasher.write_str(id);
    }
    hasher.write_u64(report.orphan_count as u64);
    for orphan in &report.orphans {
        hasher.write_str(&orphan.id);
        hasher.write_str(&orphan.kind);
        hasher.write_u64(orphan.size_bytes);
    }
    hasher.write_u64(report.dangling_references.len() as u64);
    for dangling in &report.dangling_references {
        hasher.write_bytes(&[u8::from(dangling.from_root)]);
        hasher.write_str(&dangling.source_id);
        hasher.write_str(&dangling.target_id);
    }
    hasher.write_u64(report.cycles.len() as u64);
    for cycle in &report.cycles {
        hasher.write_bytes(&[u8::from(cycle.reachable)]);
        hasher.write_u64(cycle.nodes.len() as u64);
        for node in &cycle.nodes {
            hasher.write_str(node);
        }
    }
    hasher.write_u64(report.unreachable_cycles_count as u64);
    hasher.write_u64(report.total_bytes);
    hasher.write_u64(report.reachable_bytes);
    hasher.write_u64(report.reclaimable_bytes);
    hasher.write_bytes(&[u8::from(report.cycles_truncated)]);
    hash_to_hex(&hasher.finalize())
}

fn format_error_output(err: &AssetGcAuditError, format: AssetGcAuditOutputFormat) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_str(ASSET_GC_AUDIT_REPORT_HASH_DOMAIN);
    hasher.write_str("error");
    hasher.write_str(err.code);
    hasher.write_u64(u64::from(EXIT_ASSET_GC_AUDIT_INVALID_INPUT));
    hasher.write_str(&err.message);
    let report_hash = hash_to_hex(&hasher.finalize());

    match format {
        AssetGcAuditOutputFormat::Json => JsonValue::object([
            ("command", JsonValue::string("asset-gc-audit")),
            ("error_code", JsonValue::string(err.code)),
            (
                "exit_code",
                JsonValue::U64(u64::from(EXIT_ASSET_GC_AUDIT_INVALID_INPUT)),
            ),
            ("message", JsonValue::string(err.message.as_str())),
            ("report_hash", JsonValue::string(report_hash.as_str())),
            (
                "schema_version",
                JsonValue::string(ASSET_GC_AUDIT_SCHEMA_VERSION),
            ),
            ("status", JsonValue::string("error")),
        ])
        .to_pretty_string(),
        AssetGcAuditOutputFormat::Text | AssetGcAuditOutputFormat::Markdown => format!(
            "asset-gc-audit: status=error exit_code={EXIT_ASSET_GC_AUDIT_INVALID_INPUT} error_code={} message={} report_hash={report_hash}",
            err.code, err.message
        ),
    }
}

pub(crate) fn run_asset_gc_audit(args: &[String]) -> Result<String, HubError> {
    let mut format = AssetGcAuditOutputFormat::Json;
    let mut manifest_path: Option<String> = None;

    let mut idx = 0usize;
    while idx < args.len() {
        let arg = args[idx].as_str();
        match arg {
            "-h" | "--help" => return Ok(asset_gc_audit_usage_text()),
            "--json" => {
                format = AssetGcAuditOutputFormat::Json;
                idx += 1;
            }
            "--markdown" => {
                format = AssetGcAuditOutputFormat::Markdown;
                idx += 1;
            }
            "--format" => {
                let Some(val) = args.get(idx + 1) else {
                    let err =
                        AssetGcAuditError::new("INVALID_ARGUMENTS", "missing value for `--format`");
                    return Err(HubError::AssetGcAuditInvalidInput {
                        code: err.code,
                        report: format_error_output(&err, format),
                    });
                };
                match AssetGcAuditOutputFormat::parse(val) {
                    Ok(parsed_fmt) => format = parsed_fmt,
                    Err(msg) => {
                        let err = AssetGcAuditError::new("INVALID_ARGUMENTS", msg);
                        return Err(HubError::AssetGcAuditInvalidInput {
                            code: err.code,
                            report: format_error_output(&err, format),
                        });
                    }
                }
                idx += 2;
            }
            other if other.starts_with("--format=") => {
                let val = &other["--format=".len()..];
                match AssetGcAuditOutputFormat::parse(val) {
                    Ok(parsed_fmt) => format = parsed_fmt,
                    Err(msg) => {
                        let err = AssetGcAuditError::new("INVALID_ARGUMENTS", msg);
                        return Err(HubError::AssetGcAuditInvalidInput {
                            code: err.code,
                            report: format_error_output(&err, format),
                        });
                    }
                }
                idx += 1;
            }
            other if other.starts_with('-') => {
                let err = AssetGcAuditError::new(
                    "INVALID_ARGUMENTS",
                    format!("unknown option `{other}`"),
                );
                return Err(HubError::AssetGcAuditInvalidInput {
                    code: err.code,
                    report: format_error_output(&err, format),
                });
            }
            positional => {
                if manifest_path.is_some() {
                    let err = AssetGcAuditError::new(
                        "INVALID_ARGUMENTS",
                        "unexpected extra positional argument",
                    );
                    return Err(HubError::AssetGcAuditInvalidInput {
                        code: err.code,
                        report: format_error_output(&err, format),
                    });
                }
                manifest_path = Some(positional.to_owned());
                idx += 1;
            }
        }
    }

    let Some(path_str) = manifest_path else {
        let err = AssetGcAuditError::new(
            "INVALID_ARGUMENTS",
            "missing required `<manifest_path>` argument",
        );
        return Err(HubError::AssetGcAuditInvalidInput {
            code: err.code,
            report: format_error_output(&err, format),
        });
    };

    let report = match evaluate_asset_gc_audit_path(Path::new(&path_str)) {
        Ok(report) => report,
        Err(err) => {
            return Err(HubError::AssetGcAuditInvalidInput {
                code: err.code,
                report: format_error_output(&err, format),
            });
        }
    };

    let rendered = report.render(format);
    match report.exit_code {
        AssetGcAuditExitCode::Passed => Err(HubError::AssetGcAuditPassed {
            code: "ASSET_GC_AUDIT_PASSED",
            report: rendered,
        }),
        AssetGcAuditExitCode::Violation => Err(HubError::AssetGcAuditViolation {
            code: "ASSET_GC_AUDIT_VIOLATION",
            report: rendered,
        }),
        AssetGcAuditExitCode::InvalidInput => Err(HubError::AssetGcAuditInvalidInput {
            code: "ASSET_GC_AUDIT_INVALID_INPUT",
            report: rendered,
        }),
    }
}

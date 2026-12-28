use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use unbound_engine_core::PieParticipant;

use crate::canonical_ron::{parse_ron_strict_with_depth, to_canonical_ron_string};
use crate::envelope::{DEFAULT_MAX_NESTING_DEPTH, compute_content_digest_hex};
use crate::error::PersistError;

pub const SAVE_SCHEMA_LF_NEWLINE: char = '\n';
pub const ATOMIC_UPGRADE_STAGE_SUFFIX: &str = ".upgrade.tmp";
pub const ATOMIC_UPGRADE_BACKUP_SUFFIX: &str = ".upgrade.bak";

pub type SchemaMigrationStepFn =
    Box<dyn Fn(&SchemaDocument) -> Result<SchemaDocument, SchemaMigrationError> + Send + Sync>;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum SaveFieldValue {
    Null,
    Bool(bool),
    Int(i64),
    Uint(u64),
    Text(String),
    Bytes(Vec<u8>),
    List(Vec<SaveFieldValue>),
    Map(BTreeMap<String, SaveFieldValue>),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SchemaDocument {
    pub schema_version: u32,
    pub fields: BTreeMap<String, SaveFieldValue>,
    pub unknown_fields: BTreeMap<String, SaveFieldValue>,
}

impl SchemaDocument {
    #[must_use]
    pub fn new(schema_version: u32) -> Self {
        Self {
            schema_version,
            fields: BTreeMap::new(),
            unknown_fields: BTreeMap::new(),
        }
    }

    pub fn with_field(mut self, key: impl Into<String>, value: SaveFieldValue) -> Self {
        self.fields.insert(key.into(), value);
        self
    }

    pub fn with_unknown_field(mut self, key: impl Into<String>, value: SaveFieldValue) -> Self {
        self.unknown_fields.insert(key.into(), value);
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SchemaFieldSpec {
    pub name: String,
    pub required: bool,
    pub default_value: Option<SaveFieldValue>,
}

impl SchemaFieldSpec {
    #[must_use]
    pub fn required(name: impl Into<String>, default_value: Option<SaveFieldValue>) -> Self {
        Self {
            name: name.into(),
            required: true,
            default_value,
        }
    }

    #[must_use]
    pub fn optional(name: impl Into<String>, default_value: Option<SaveFieldValue>) -> Self {
        Self {
            name: name.into(),
            required: false,
            default_value,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SchemaSpec {
    pub version: u32,
    pub known_fields: BTreeMap<String, SchemaFieldSpec>,
}

impl SchemaSpec {
    #[must_use]
    pub fn new(version: u32) -> Self {
        Self {
            version,
            known_fields: BTreeMap::new(),
        }
    }

    pub fn with_field(mut self, spec: SchemaFieldSpec) -> Self {
        self.known_fields.insert(spec.name.clone(), spec);
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UnknownFieldPolicy {
    Strict,
    PreserveUnknown,
    FallbackDefaults,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompatibilityReport {
    pub source_version: u32,
    pub target_version: u32,
    pub policy: UnknownFieldPolicy,
    pub downgraded: bool,
    pub preserved_unknown_keys: Vec<String>,
    pub dropped_unknown_keys: Vec<String>,
    pub applied_default_keys: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaMigrationPlan {
    pub from_version: u32,
    pub to_version: u32,
    pub version_path: Vec<u32>,
    pub step_names: Vec<String>,
}

impl SchemaMigrationPlan {
    #[must_use]
    pub fn is_noop(&self) -> bool {
        self.from_version == self.to_version && self.step_names.is_empty()
    }

    #[must_use]
    pub fn hop_count(&self) -> usize {
        self.step_names.len()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UpgradePhase {
    Preflight,
    Stage,
    DigestVerify,
    Commit,
    Rollback,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UpgradeFaultPoint {
    None,
    AfterPreflight,
    DuringStageWrite,
    StageDigestMismatch,
    CommitRenameFailure,
    AfterCommitVerificationMismatch,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AtomicUpgradeReport {
    pub committed: bool,
    pub rolled_back: bool,
    pub from_version: u32,
    pub to_version: u32,
    pub source_digest_hex: String,
    pub staged_digest_hex: String,
    pub verified_digest_hex: String,
    pub phase_trace: Vec<UpgradePhase>,
    pub migration_path: Vec<u32>,
    pub compatibility: CompatibilityReport,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DualRunMigrationProof {
    pub from_version: u32,
    pub to_version: u32,
    pub migration_path: Vec<u32>,
    pub first_digest_hex: String,
    pub second_digest_hex: String,
    pub canonical_lf_text: String,
    pub deterministic: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PieWriteGuardMode {
    Editing,
    PlayInEditor,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PieWritePolicy {
    BlockAll,
    AllowDryRunOnly,
    AllowWrite,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SaveMigrationOperationKind {
    DryRunPreflight,
    DiskUpgrade,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PieWriteCheckReport {
    pub mode: PieWriteGuardMode,
    pub policy: PieWritePolicy,
    pub operation: SaveMigrationOperationKind,
    pub allowed: bool,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SchemaMigrationError {
    DuplicateEdge {
        from: u32,
        to: u32,
    },
    SelfLoopEdge {
        version: u32,
    },
    CycleDetected {
        cycle_path: Vec<u32>,
    },
    MissingStep {
        from: u32,
        to: u32,
    },
    DowngradeDisallowed {
        from: u32,
        to: u32,
    },
    UnknownFieldRejected {
        field: String,
        target_version: u32,
    },
    MissingRequiredField {
        field: String,
        target_version: u32,
    },
    StepExecutionFailed {
        from: u32,
        to: u32,
        reason: String,
    },
    DualDigestMismatch {
        phase: UpgradePhase,
        expected_hex: String,
        actual_hex: String,
    },
    NonDeterministicMigration {
        first_digest_hex: String,
        second_digest_hex: String,
    },
    NonCanonicalLineEnding {
        context: String,
    },
    InjectedFault {
        phase: UpgradePhase,
        fault: UpgradeFaultPoint,
    },
    PieWriteBlocked {
        operation: SaveMigrationOperationKind,
        policy: PieWritePolicy,
        reason: String,
    },
    SerializationError {
        reason: String,
    },
    IoError {
        operation: &'static str,
        path: PathBuf,
        reason: String,
    },
}

impl fmt::Display for SchemaMigrationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DuplicateEdge { from, to } => {
                write!(f, "duplicate schema migration edge v{from} -> v{to}")
            }
            Self::SelfLoopEdge { version } => {
                write!(f, "self-loop schema migration edge at v{version}")
            }
            Self::CycleDetected { cycle_path } => {
                write!(f, "schema migration cycle detected: {cycle_path:?}")
            }
            Self::MissingStep { from, to } => {
                write!(f, "missing schema migration path from v{from} to v{to}")
            }
            Self::DowngradeDisallowed { from, to } => {
                write!(
                    f,
                    "schema downgrade from v{from} to v{to} is disallowed under current policy"
                )
            }
            Self::UnknownFieldRejected {
                field,
                target_version,
            } => {
                write!(
                    f,
                    "unknown field '{field}' rejected for schema v{target_version} under Strict policy"
                )
            }
            Self::MissingRequiredField {
                field,
                target_version,
            } => {
                write!(
                    f,
                    "missing required field '{field}' for schema v{target_version}"
                )
            }
            Self::StepExecutionFailed { from, to, reason } => {
                write!(f, "schema migration step v{from} -> v{to} failed: {reason}")
            }
            Self::DualDigestMismatch {
                phase,
                expected_hex,
                actual_hex,
            } => {
                write!(
                    f,
                    "BLAKE3 dual-digest mismatch at {phase:?}: expected={expected_hex}, actual={actual_hex}"
                )
            }
            Self::NonDeterministicMigration {
                first_digest_hex,
                second_digest_hex,
            } => {
                write!(
                    f,
                    "non-deterministic migration output: first={first_digest_hex}, second={second_digest_hex}"
                )
            }
            Self::NonCanonicalLineEnding { context } => {
                write!(f, "non-canonical line ending detected in {context}")
            }
            Self::InjectedFault { phase, fault } => {
                write!(f, "injected upgrade fault {fault:?} during {phase:?}")
            }
            Self::PieWriteBlocked {
                operation,
                policy,
                reason,
            } => {
                write!(
                    f,
                    "PIE write intercept blocked {operation:?} under {policy:?}: {reason}"
                )
            }
            Self::SerializationError { reason } => {
                write!(f, "schema serialization error: {reason}")
            }
            Self::IoError {
                operation,
                path,
                reason,
            } => {
                write!(f, "io {operation} failed at {}: {reason}", path.display())
            }
        }
    }
}

impl std::error::Error for SchemaMigrationError {}

impl From<PersistError> for SchemaMigrationError {
    fn from(value: PersistError) -> Self {
        Self::SerializationError {
            reason: value.to_string(),
        }
    }
}

struct RegisteredMigrationEdge {
    name: String,
    handler: SchemaMigrationStepFn,
}

#[derive(Default)]
pub struct SchemaMigrationGraph {
    edges: BTreeMap<u32, BTreeMap<u32, RegisteredMigrationEdge>>,
}

impl SchemaMigrationGraph {
    #[must_use]
    pub fn new() -> Self {
        Self {
            edges: BTreeMap::new(),
        }
    }

    pub fn register_linear<F>(
        &mut self,
        from_version: u32,
        name: impl Into<String>,
        handler: F,
    ) -> Result<&mut Self, SchemaMigrationError>
    where
        F: Fn(&SchemaDocument) -> Result<SchemaDocument, SchemaMigrationError>
            + Send
            + Sync
            + 'static,
    {
        let to_version =
            from_version
                .checked_add(1)
                .ok_or(SchemaMigrationError::StepExecutionFailed {
                    from: from_version,
                    to: u32::MAX,
                    reason: String::from("schema version overflow"),
                })?;
        self.register_edge(from_version, to_version, name, handler)
    }

    pub fn register_edge<F>(
        &mut self,
        from_version: u32,
        to_version: u32,
        name: impl Into<String>,
        handler: F,
    ) -> Result<&mut Self, SchemaMigrationError>
    where
        F: Fn(&SchemaDocument) -> Result<SchemaDocument, SchemaMigrationError>
            + Send
            + Sync
            + 'static,
    {
        if from_version == to_version {
            return Err(SchemaMigrationError::SelfLoopEdge {
                version: from_version,
            });
        }
        let targets = self.edges.entry(from_version).or_default();
        if targets.contains_key(&to_version) {
            return Err(SchemaMigrationError::DuplicateEdge {
                from: from_version,
                to: to_version,
            });
        }
        targets.insert(
            to_version,
            RegisteredMigrationEdge {
                name: name.into(),
                handler: Box::new(handler),
            },
        );
        Ok(self)
    }

    pub fn detect_cycles(&self) -> Result<(), SchemaMigrationError> {
        let mut nodes: BTreeSet<u32> = BTreeSet::new();
        for (&from, targets) in &self.edges {
            nodes.insert(from);
            for &to in targets.keys() {
                nodes.insert(to);
            }
        }
        let mut state: BTreeMap<u32, u8> = BTreeMap::new();
        let mut stack: Vec<u32> = Vec::new();
        for node in nodes {
            if state.get(&node).copied().unwrap_or(0) == 0 {
                self.dfs_cycle(node, &mut state, &mut stack)?;
            }
        }
        Ok(())
    }

    fn dfs_cycle(
        &self,
        node: u32,
        state: &mut BTreeMap<u32, u8>,
        stack: &mut Vec<u32>,
    ) -> Result<(), SchemaMigrationError> {
        state.insert(node, 1);
        stack.push(node);
        if let Some(targets) = self.edges.get(&node) {
            for &next in targets.keys() {
                match state.get(&next).copied().unwrap_or(0) {
                    0 => self.dfs_cycle(next, state, stack)?,
                    1 => {
                        let start = stack.iter().position(|&v| v == next).unwrap_or(0);
                        let mut cycle_path = stack[start..].to_vec();
                        cycle_path.push(next);
                        return Err(SchemaMigrationError::CycleDetected { cycle_path });
                    }
                    _ => {}
                }
            }
        }
        stack.pop();
        state.insert(node, 2);
        Ok(())
    }

    pub fn plan_shortest_path(
        &self,
        from_version: u32,
        to_version: u32,
    ) -> Result<SchemaMigrationPlan, SchemaMigrationError> {
        self.detect_cycles()?;
        if from_version == to_version {
            return Ok(SchemaMigrationPlan {
                from_version,
                to_version,
                version_path: vec![from_version],
                step_names: Vec::new(),
            });
        }
        let mut queue: VecDeque<u32> = VecDeque::new();
        let mut visited: BTreeSet<u32> = BTreeSet::new();
        let mut parent: BTreeMap<u32, u32> = BTreeMap::new();
        queue.push_back(from_version);
        visited.insert(from_version);
        let mut found = false;
        while let Some(current) = queue.pop_front() {
            if let Some(targets) = self.edges.get(&current) {
                for &next in targets.keys() {
                    if visited.insert(next) {
                        parent.insert(next, current);
                        if next == to_version {
                            found = true;
                            break;
                        }
                        queue.push_back(next);
                    }
                }
            }
            if found {
                break;
            }
        }
        if !found {
            return Err(SchemaMigrationError::MissingStep {
                from: from_version,
                to: to_version,
            });
        }
        let mut version_path = vec![to_version];
        let mut cursor = to_version;
        while let Some(&prev) = parent.get(&cursor) {
            version_path.push(prev);
            if prev == from_version {
                break;
            }
            cursor = prev;
        }
        version_path.reverse();
        let mut step_names = Vec::with_capacity(version_path.len().saturating_sub(1));
        for pair in version_path.windows(2) {
            let from = pair[0];
            let to = pair[1];
            let edge = self
                .edges
                .get(&from)
                .and_then(|targets| targets.get(&to))
                .ok_or(SchemaMigrationError::MissingStep { from, to })?;
            step_names.push(edge.name.clone());
        }
        Ok(SchemaMigrationPlan {
            from_version,
            to_version,
            version_path,
            step_names,
        })
    }

    pub fn validate_range(
        &self,
        min_version: u32,
        target_version: u32,
    ) -> Result<Vec<SchemaMigrationPlan>, SchemaMigrationError> {
        self.detect_cycles()?;
        if min_version > target_version {
            return Err(SchemaMigrationError::DowngradeDisallowed {
                from: min_version,
                to: target_version,
            });
        }
        let mut plans = Vec::new();
        for version in min_version..=target_version {
            plans.push(self.plan_shortest_path(version, target_version)?);
        }
        Ok(plans)
    }

    pub fn apply_plan(
        &self,
        input: &SchemaDocument,
        plan: &SchemaMigrationPlan,
    ) -> Result<SchemaDocument, SchemaMigrationError> {
        let mut current = input.clone();
        for pair in plan.version_path.windows(2) {
            let from = pair[0];
            let to = pair[1];
            let edge = self
                .edges
                .get(&from)
                .and_then(|targets| targets.get(&to))
                .ok_or(SchemaMigrationError::MissingStep { from, to })?;
            let mut next = (edge.handler)(&current)?;
            next.schema_version = to;
            current = next;
        }
        current.schema_version = plan.to_version;
        Ok(current)
    }
}

pub fn apply_compatibility_policy(
    doc: &SchemaDocument,
    target_spec: &SchemaSpec,
    policy: UnknownFieldPolicy,
) -> Result<(SchemaDocument, CompatibilityReport), SchemaMigrationError> {
    let downgraded = doc.schema_version > target_spec.version;
    if downgraded && matches!(policy, UnknownFieldPolicy::Strict) {
        return Err(SchemaMigrationError::DowngradeDisallowed {
            from: doc.schema_version,
            to: target_spec.version,
        });
    }
    let mut normalized = SchemaDocument::new(target_spec.version);
    let mut preserved_unknown_keys = Vec::new();
    let mut dropped_unknown_keys = Vec::new();
    let mut applied_default_keys = Vec::new();

    for (key, value) in &doc.fields {
        if target_spec.known_fields.contains_key(key) {
            normalized.fields.insert(key.clone(), value.clone());
        } else {
            match policy {
                UnknownFieldPolicy::Strict => {
                    return Err(SchemaMigrationError::UnknownFieldRejected {
                        field: key.clone(),
                        target_version: target_spec.version,
                    });
                }
                UnknownFieldPolicy::PreserveUnknown => {
                    preserved_unknown_keys.push(key.clone());
                    normalized.unknown_fields.insert(key.clone(), value.clone());
                }
                UnknownFieldPolicy::FallbackDefaults => {
                    dropped_unknown_keys.push(key.clone());
                }
            }
        }
    }

    for (key, value) in &doc.unknown_fields {
        if target_spec.known_fields.contains_key(key) && !normalized.fields.contains_key(key) {
            normalized.fields.insert(key.clone(), value.clone());
            continue;
        }
        match policy {
            UnknownFieldPolicy::Strict => {
                return Err(SchemaMigrationError::UnknownFieldRejected {
                    field: key.clone(),
                    target_version: target_spec.version,
                });
            }
            UnknownFieldPolicy::PreserveUnknown => {
                if !normalized.unknown_fields.contains_key(key) {
                    preserved_unknown_keys.push(key.clone());
                    normalized.unknown_fields.insert(key.clone(), value.clone());
                }
            }
            UnknownFieldPolicy::FallbackDefaults => {
                dropped_unknown_keys.push(key.clone());
            }
        }
    }

    for (key, field_spec) in &target_spec.known_fields {
        if normalized.fields.contains_key(key) {
            continue;
        }
        match (&field_spec.default_value, policy) {
            (Some(default_val), UnknownFieldPolicy::FallbackDefaults) => {
                normalized.fields.insert(key.clone(), default_val.clone());
                applied_default_keys.push(key.clone());
            }
            (Some(default_val), UnknownFieldPolicy::PreserveUnknown) if downgraded => {
                normalized.fields.insert(key.clone(), default_val.clone());
                applied_default_keys.push(key.clone());
            }
            _ if field_spec.required => {
                return Err(SchemaMigrationError::MissingRequiredField {
                    field: key.clone(),
                    target_version: target_spec.version,
                });
            }
            _ => {}
        }
    }

    preserved_unknown_keys.sort();
    preserved_unknown_keys.dedup();
    dropped_unknown_keys.sort();
    dropped_unknown_keys.dedup();
    applied_default_keys.sort();
    applied_default_keys.dedup();

    let report = CompatibilityReport {
        source_version: doc.schema_version,
        target_version: target_spec.version,
        policy,
        downgraded,
        preserved_unknown_keys,
        dropped_unknown_keys,
        applied_default_keys,
    };
    Ok((normalized, report))
}

pub fn serialize_canonical_lf(doc: &SchemaDocument) -> Result<String, SchemaMigrationError> {
    let raw = to_canonical_ron_string(doc)?;
    let normalized = raw.replace("\r\n", "\n").replace('\r', "\n");
    let output = if normalized.ends_with(SAVE_SCHEMA_LF_NEWLINE) {
        normalized
    } else {
        format!("{normalized}{SAVE_SCHEMA_LF_NEWLINE}")
    };
    if !verify_canonical_lf(&output) {
        return Err(SchemaMigrationError::NonCanonicalLineEnding {
            context: String::from("serialize_canonical_lf"),
        });
    }
    Ok(output)
}

#[must_use]
pub fn verify_canonical_lf(text: &str) -> bool {
    !text.contains('\r') && (text.is_empty() || text.ends_with(SAVE_SCHEMA_LF_NEWLINE))
}

pub fn deserialize_schema_document(text: &str) -> Result<SchemaDocument, SchemaMigrationError> {
    if text.contains('\r') {
        return Err(SchemaMigrationError::NonCanonicalLineEnding {
            context: String::from("deserialize_schema_document"),
        });
    }
    let doc: SchemaDocument =
        parse_ron_strict_with_depth(text, "schema_document", DEFAULT_MAX_NESTING_DEPTH)?;
    Ok(doc)
}

pub fn migrate_document_with_policy(
    doc: &SchemaDocument,
    target_spec: &SchemaSpec,
    graph: &SchemaMigrationGraph,
    policy: UnknownFieldPolicy,
) -> Result<(SchemaDocument, SchemaMigrationPlan, CompatibilityReport), SchemaMigrationError> {
    if doc.schema_version > target_spec.version {
        let (compat_doc, compat_report) = apply_compatibility_policy(doc, target_spec, policy)?;
        let noop_plan = SchemaMigrationPlan {
            from_version: doc.schema_version,
            to_version: target_spec.version,
            version_path: vec![doc.schema_version, target_spec.version],
            step_names: vec![String::from("forward_compatible_downgrade")],
        };
        return Ok((compat_doc, noop_plan, compat_report));
    }
    let plan = graph.plan_shortest_path(doc.schema_version, target_spec.version)?;
    let migrated = graph.apply_plan(doc, &plan)?;
    let (normalized, compat_report) = apply_compatibility_policy(&migrated, target_spec, policy)?;
    Ok((normalized, plan, compat_report))
}

pub fn verify_dual_run_migration_determinism(
    input: &SchemaDocument,
    target_spec: &SchemaSpec,
    graph: &SchemaMigrationGraph,
    policy: UnknownFieldPolicy,
) -> Result<DualRunMigrationProof, SchemaMigrationError> {
    let (first_doc, first_plan, _) =
        migrate_document_with_policy(input, target_spec, graph, policy)?;
    let first_text = serialize_canonical_lf(&first_doc)?;
    let first_digest_hex = compute_content_digest_hex(first_text.as_bytes());

    let (second_doc, second_plan, _) =
        migrate_document_with_policy(input, target_spec, graph, policy)?;
    let second_text = serialize_canonical_lf(&second_doc)?;
    let second_digest_hex = compute_content_digest_hex(second_text.as_bytes());

    if first_digest_hex != second_digest_hex
        || first_text != second_text
        || first_plan.version_path != second_plan.version_path
    {
        return Err(SchemaMigrationError::NonDeterministicMigration {
            first_digest_hex,
            second_digest_hex,
        });
    }

    Ok(DualRunMigrationProof {
        from_version: input.schema_version,
        to_version: target_spec.version,
        migration_path: first_plan.version_path,
        first_digest_hex,
        second_digest_hex,
        canonical_lf_text: first_text,
        deterministic: true,
    })
}

#[derive(Debug, Clone, Copy, Default)]
pub struct AtomicUpgradeVerifier;

impl AtomicUpgradeVerifier {
    #[must_use]
    pub fn new() -> Self {
        Self
    }

    pub fn upgrade_in_memory(
        &self,
        slot_bytes: &mut Vec<u8>,
        target_spec: &SchemaSpec,
        graph: &SchemaMigrationGraph,
        policy: UnknownFieldPolicy,
        fault_point: UpgradeFaultPoint,
    ) -> Result<AtomicUpgradeReport, SchemaMigrationError> {
        let mut phase_trace = Vec::new();
        let backup_bytes = slot_bytes.clone();
        let source_digest_hex = compute_content_digest_hex(&backup_bytes);

        phase_trace.push(UpgradePhase::Preflight);
        let source_text = std::str::from_utf8(&backup_bytes).map_err(|err| {
            SchemaMigrationError::SerializationError {
                reason: err.to_string(),
            }
        })?;
        let source_doc = deserialize_schema_document(source_text)?;
        let from_version = source_doc.schema_version;
        let (upgraded_doc, plan, compatibility) =
            migrate_document_with_policy(&source_doc, target_spec, graph, policy)?;
        if fault_point == UpgradeFaultPoint::AfterPreflight {
            phase_trace.push(UpgradePhase::Rollback);
            return Err(SchemaMigrationError::InjectedFault {
                phase: UpgradePhase::Preflight,
                fault: fault_point,
            });
        }

        phase_trace.push(UpgradePhase::Stage);
        if fault_point == UpgradeFaultPoint::DuringStageWrite {
            phase_trace.push(UpgradePhase::Rollback);
            *slot_bytes = backup_bytes;
            return Err(SchemaMigrationError::InjectedFault {
                phase: UpgradePhase::Stage,
                fault: fault_point,
            });
        }
        let staged_text = serialize_canonical_lf(&upgraded_doc)?;
        let staged_bytes = staged_text.into_bytes();

        phase_trace.push(UpgradePhase::DigestVerify);
        let staged_digest_hex = compute_content_digest_hex(&staged_bytes);
        let expected_staged_digest_hex = if fault_point == UpgradeFaultPoint::StageDigestMismatch {
            flip_hex_char(&staged_digest_hex)
        } else {
            compute_content_digest_hex(&staged_bytes)
        };
        if staged_digest_hex != expected_staged_digest_hex {
            phase_trace.push(UpgradePhase::Rollback);
            *slot_bytes = backup_bytes;
            return Err(SchemaMigrationError::DualDigestMismatch {
                phase: UpgradePhase::DigestVerify,
                expected_hex: expected_staged_digest_hex,
                actual_hex: staged_digest_hex,
            });
        }

        phase_trace.push(UpgradePhase::Commit);
        if fault_point == UpgradeFaultPoint::CommitRenameFailure {
            phase_trace.push(UpgradePhase::Rollback);
            *slot_bytes = backup_bytes;
            return Err(SchemaMigrationError::InjectedFault {
                phase: UpgradePhase::Commit,
                fault: fault_point,
            });
        }
        *slot_bytes = staged_bytes;

        let verified_digest_hex = compute_content_digest_hex(slot_bytes);
        if fault_point == UpgradeFaultPoint::AfterCommitVerificationMismatch
            || verified_digest_hex != staged_digest_hex
        {
            phase_trace.push(UpgradePhase::Rollback);
            *slot_bytes = backup_bytes;
            if fault_point == UpgradeFaultPoint::AfterCommitVerificationMismatch {
                return Err(SchemaMigrationError::InjectedFault {
                    phase: UpgradePhase::Commit,
                    fault: fault_point,
                });
            }
            return Err(SchemaMigrationError::DualDigestMismatch {
                phase: UpgradePhase::Commit,
                expected_hex: staged_digest_hex,
                actual_hex: verified_digest_hex,
            });
        }

        Ok(AtomicUpgradeReport {
            committed: true,
            rolled_back: false,
            from_version,
            to_version: target_spec.version,
            source_digest_hex,
            staged_digest_hex,
            verified_digest_hex,
            phase_trace,
            migration_path: plan.version_path,
            compatibility,
        })
    }

    pub fn upgrade_file(
        &self,
        target_path: &Path,
        target_spec: &SchemaSpec,
        graph: &SchemaMigrationGraph,
        policy: UnknownFieldPolicy,
        fault_point: UpgradeFaultPoint,
    ) -> Result<AtomicUpgradeReport, SchemaMigrationError> {
        let mut phase_trace = Vec::new();
        let stage_path = append_suffix_path(target_path, ATOMIC_UPGRADE_STAGE_SUFFIX);
        let backup_path = append_suffix_path(target_path, ATOMIC_UPGRADE_BACKUP_SUFFIX);

        phase_trace.push(UpgradePhase::Preflight);
        let original_bytes =
            fs::read(target_path).map_err(|err| SchemaMigrationError::IoError {
                operation: "read_source",
                path: target_path.to_path_buf(),
                reason: err.to_string(),
            })?;
        let source_digest_hex = compute_content_digest_hex(&original_bytes);
        let source_text = std::str::from_utf8(&original_bytes).map_err(|err| {
            SchemaMigrationError::SerializationError {
                reason: err.to_string(),
            }
        })?;
        let source_doc = deserialize_schema_document(source_text)?;
        let from_version = source_doc.schema_version;
        let (upgraded_doc, plan, compatibility) =
            migrate_document_with_policy(&source_doc, target_spec, graph, policy)?;
        if fault_point == UpgradeFaultPoint::AfterPreflight {
            return Err(SchemaMigrationError::InjectedFault {
                phase: UpgradePhase::Preflight,
                fault: fault_point,
            });
        }

        phase_trace.push(UpgradePhase::Stage);
        write_bytes_synced(&backup_path, &original_bytes)?;
        if fault_point == UpgradeFaultPoint::DuringStageWrite {
            let _ = fs::remove_file(&stage_path);
            let _ = fs::remove_file(&backup_path);
            return Err(SchemaMigrationError::InjectedFault {
                phase: UpgradePhase::Stage,
                fault: fault_point,
            });
        }
        let staged_text = serialize_canonical_lf(&upgraded_doc)?;
        let staged_bytes = staged_text.into_bytes();
        write_bytes_synced(&stage_path, &staged_bytes)?;

        phase_trace.push(UpgradePhase::DigestVerify);
        let staged_from_disk =
            fs::read(&stage_path).map_err(|err| SchemaMigrationError::IoError {
                operation: "read_stage",
                path: stage_path.clone(),
                reason: err.to_string(),
            })?;
        let staged_digest_hex = compute_content_digest_hex(&staged_bytes);
        let disk_stage_digest_hex = if fault_point == UpgradeFaultPoint::StageDigestMismatch {
            flip_hex_char(&staged_digest_hex)
        } else {
            compute_content_digest_hex(&staged_from_disk)
        };
        if staged_digest_hex != disk_stage_digest_hex {
            let _ = fs::remove_file(&stage_path);
            let _ = fs::remove_file(&backup_path);
            return Err(SchemaMigrationError::DualDigestMismatch {
                phase: UpgradePhase::DigestVerify,
                expected_hex: staged_digest_hex,
                actual_hex: disk_stage_digest_hex,
            });
        }

        phase_trace.push(UpgradePhase::Commit);
        if fault_point == UpgradeFaultPoint::CommitRenameFailure {
            let _ = fs::remove_file(&stage_path);
            let _ = fs::remove_file(&backup_path);
            return Err(SchemaMigrationError::InjectedFault {
                phase: UpgradePhase::Commit,
                fault: fault_point,
            });
        }
        if let Err(err) = fs::rename(&stage_path, target_path) {
            let _ = fs::remove_file(&stage_path);
            let _ = write_bytes_synced(target_path, &original_bytes);
            let _ = fs::remove_file(&backup_path);
            return Err(SchemaMigrationError::IoError {
                operation: "atomic_rename",
                path: target_path.to_path_buf(),
                reason: err.to_string(),
            });
        }

        let committed_bytes =
            fs::read(target_path).map_err(|err| SchemaMigrationError::IoError {
                operation: "verify_committed",
                path: target_path.to_path_buf(),
                reason: err.to_string(),
            })?;
        let verified_digest_hex = compute_content_digest_hex(&committed_bytes);
        if fault_point == UpgradeFaultPoint::AfterCommitVerificationMismatch
            || verified_digest_hex != staged_digest_hex
        {
            let _ = write_bytes_synced(target_path, &original_bytes);
            let _ = fs::remove_file(&backup_path);
            if fault_point == UpgradeFaultPoint::AfterCommitVerificationMismatch {
                return Err(SchemaMigrationError::InjectedFault {
                    phase: UpgradePhase::Commit,
                    fault: fault_point,
                });
            }
            return Err(SchemaMigrationError::DualDigestMismatch {
                phase: UpgradePhase::Commit,
                expected_hex: staged_digest_hex,
                actual_hex: verified_digest_hex,
            });
        }

        let _ = fs::remove_file(&backup_path);
        Ok(AtomicUpgradeReport {
            committed: true,
            rolled_back: false,
            from_version,
            to_version: target_spec.version,
            source_digest_hex,
            staged_digest_hex,
            verified_digest_hex,
            phase_trace,
            migration_path: plan.version_path,
            compatibility,
        })
    }
}

pub fn check_pie_write_compatibility(
    mode: PieWriteGuardMode,
    policy: PieWritePolicy,
    operation: SaveMigrationOperationKind,
) -> Result<PieWriteCheckReport, SchemaMigrationError> {
    if mode == PieWriteGuardMode::Editing {
        return Ok(PieWriteCheckReport {
            mode,
            policy,
            operation,
            allowed: true,
            reason: String::from("editing mode permits migration operations"),
        });
    }
    match (policy, operation) {
        (PieWritePolicy::AllowWrite, _)
        | (PieWritePolicy::AllowDryRunOnly, SaveMigrationOperationKind::DryRunPreflight) => {
            Ok(PieWriteCheckReport {
                mode,
                policy,
                operation,
                allowed: true,
                reason: String::from("operation permitted under active PIE policy"),
            })
        }
        (PieWritePolicy::BlockAll, _) => Err(SchemaMigrationError::PieWriteBlocked {
            operation,
            policy,
            reason: String::from("all save schema migration operations blocked during PIE"),
        }),
        (PieWritePolicy::AllowDryRunOnly, SaveMigrationOperationKind::DiskUpgrade) => {
            Err(SchemaMigrationError::PieWriteBlocked {
                operation,
                policy,
                reason: String::from("disk mutation blocked during PIE; dry-run preflight only"),
            })
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PieMigrationSessionSnapshot {
    mode: PieWriteGuardMode,
    policy: PieWritePolicy,
    blocked_attempt_count: u64,
    last_verified_digest_hex: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SaveSchemaMigrationPieGuard {
    mode: PieWriteGuardMode,
    policy: PieWritePolicy,
    blocked_attempt_count: u64,
    last_verified_digest_hex: Option<String>,
    snapshot: Option<PieMigrationSessionSnapshot>,
}

impl SaveSchemaMigrationPieGuard {
    #[must_use]
    pub fn new(mode: PieWriteGuardMode, policy: PieWritePolicy) -> Self {
        Self {
            mode,
            policy,
            blocked_attempt_count: 0,
            last_verified_digest_hex: None,
            snapshot: None,
        }
    }

    #[must_use]
    pub fn mode(&self) -> PieWriteGuardMode {
        self.mode
    }

    pub fn set_mode(&mut self, mode: PieWriteGuardMode) {
        self.mode = mode;
    }

    #[must_use]
    pub fn blocked_attempt_count(&self) -> u64 {
        self.blocked_attempt_count
    }

    pub fn guard_operation(
        &mut self,
        operation: SaveMigrationOperationKind,
    ) -> Result<PieWriteCheckReport, SchemaMigrationError> {
        match check_pie_write_compatibility(self.mode, self.policy, operation) {
            Ok(report) => Ok(report),
            Err(err) => {
                self.blocked_attempt_count = self.blocked_attempt_count.saturating_add(1);
                Err(err)
            }
        }
    }

    pub fn record_verified_digest(&mut self, digest_hex: impl Into<String>) {
        self.last_verified_digest_hex = Some(digest_hex.into());
    }
}

impl PieParticipant for SaveSchemaMigrationPieGuard {
    fn participant_name(&self) -> &'static str {
        "SaveSchemaMigrationPieGuard"
    }

    fn capture_pie_snapshot(&mut self) {
        self.snapshot = Some(PieMigrationSessionSnapshot {
            mode: self.mode,
            policy: self.policy,
            blocked_attempt_count: self.blocked_attempt_count,
            last_verified_digest_hex: self.last_verified_digest_hex.clone(),
        });
    }

    fn reset_pie_state(&mut self) {
        self.blocked_attempt_count = 0;
        self.last_verified_digest_hex = None;
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.snapshot.take() {
            self.mode = saved.mode;
            self.policy = saved.policy;
            self.blocked_attempt_count = saved.blocked_attempt_count;
            self.last_verified_digest_hex = saved.last_verified_digest_hex;
        } else {
            self.reset_pie_state();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        let payload = format!(
            "{:?}|{:?}|{}|{}",
            self.mode,
            self.policy,
            self.blocked_attempt_count,
            self.last_verified_digest_hex.as_deref().unwrap_or("")
        );
        *blake3::hash(payload.as_bytes()).as_bytes()
    }
}

fn append_suffix_path(path: &Path, suffix: &str) -> PathBuf {
    let mut os_name = path.as_os_str().to_os_string();
    os_name.push(suffix);
    PathBuf::from(os_name)
}

fn write_bytes_synced(path: &Path, bytes: &[u8]) -> Result<(), SchemaMigrationError> {
    let mut file = fs::File::create(path).map_err(|err| SchemaMigrationError::IoError {
        operation: "create_file",
        path: path.to_path_buf(),
        reason: err.to_string(),
    })?;
    file.write_all(bytes)
        .map_err(|err| SchemaMigrationError::IoError {
            operation: "write_file",
            path: path.to_path_buf(),
            reason: err.to_string(),
        })?;
    file.sync_all()
        .map_err(|err| SchemaMigrationError::IoError {
            operation: "sync_file",
            path: path.to_path_buf(),
            reason: err.to_string(),
        })
}

fn flip_hex_char(hex: &str) -> String {
    let mut chars: Vec<char> = hex.chars().collect();
    if let Some(first) = chars.first_mut() {
        *first = if *first == '0' { '1' } else { '0' };
    }
    chars.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::{
        AtomicUpgradeVerifier, PieWriteGuardMode, PieWritePolicy, SaveFieldValue,
        SaveMigrationOperationKind, SaveSchemaMigrationPieGuard, SchemaDocument, SchemaFieldSpec,
        SchemaMigrationError, SchemaMigrationGraph, SchemaSpec, UnknownFieldPolicy,
        UpgradeFaultPoint, UpgradePhase, apply_compatibility_policy, check_pie_write_compatibility,
        deserialize_schema_document, serialize_canonical_lf, verify_canonical_lf,
        verify_dual_run_migration_determinism,
    };
    use unbound_engine_core::PieParticipant;

    fn sample_graph() -> SchemaMigrationGraph {
        let mut graph = SchemaMigrationGraph::new();
        let _ = graph.register_linear(1, "v1_to_v2", |doc| {
            let mut next = doc.clone();
            next.fields.insert(
                String::from("schema_tag"),
                SaveFieldValue::Text(String::from("v2")),
            );
            Ok(next)
        });
        let _ = graph.register_linear(2, "v2_to_v3", |doc| {
            let mut next = doc.clone();
            next.fields
                .insert(String::from("difficulty"), SaveFieldValue::Uint(1));
            Ok(next)
        });
        graph
    }

    fn v3_spec() -> SchemaSpec {
        SchemaSpec::new(3)
            .with_field(SchemaFieldSpec::required("player_name", None))
            .with_field(SchemaFieldSpec::required(
                "schema_tag",
                Some(SaveFieldValue::Text(String::from("default"))),
            ))
            .with_field(SchemaFieldSpec::required(
                "difficulty",
                Some(SaveFieldValue::Uint(0)),
            ))
    }

    #[test]
    fn shortest_path_prefers_direct_edge_and_detects_cycles() {
        let mut graph = sample_graph();
        let _ = graph.register_edge(1, 3, "v1_jump_v3", |doc| {
            let mut next = doc.clone();
            next.fields.insert(
                String::from("schema_tag"),
                SaveFieldValue::Text(String::from("v2")),
            );
            next.fields
                .insert(String::from("difficulty"), SaveFieldValue::Uint(1));
            Ok(next)
        });
        let plan = graph.plan_shortest_path(1, 3);
        assert!(matches!(plan, Ok(ref p) if p.version_path == vec![1, 3] && p.hop_count() == 1));

        let mut cycle_graph = SchemaMigrationGraph::new();
        let _ = cycle_graph.register_edge(1, 2, "a", |doc| Ok(doc.clone()));
        let _ = cycle_graph.register_edge(2, 1, "b", |doc| Ok(doc.clone()));
        assert!(matches!(
            cycle_graph.plan_shortest_path(1, 3),
            Err(SchemaMigrationError::CycleDetected { .. })
        ));
    }

    #[test]
    fn unknown_field_policies_and_downgrade_behave_deterministically() {
        let doc = SchemaDocument::new(4)
            .with_field("player_name", SaveFieldValue::Text(String::from("hero")))
            .with_field("future_flag", SaveFieldValue::Bool(true));
        let target = v3_spec();

        assert!(matches!(
            apply_compatibility_policy(&doc, &target, UnknownFieldPolicy::Strict),
            Err(SchemaMigrationError::DowngradeDisallowed { from: 4, to: 3 })
        ));

        let preserved =
            apply_compatibility_policy(&doc, &target, UnknownFieldPolicy::PreserveUnknown);
        let Ok((preserved_doc, preserved_report)) = preserved else {
            panic!("preserve unknown should succeed");
        };
        assert!(preserved_report.downgraded);
        assert_eq!(
            preserved_report.preserved_unknown_keys,
            vec![String::from("future_flag")]
        );
        assert!(preserved_doc.unknown_fields.contains_key("future_flag"));

        let fallback =
            apply_compatibility_policy(&doc, &target, UnknownFieldPolicy::FallbackDefaults);
        let Ok((fallback_doc, fallback_report)) = fallback else {
            panic!("fallback defaults should succeed");
        };
        assert_eq!(
            fallback_report.dropped_unknown_keys,
            vec![String::from("future_flag")]
        );
        assert!(fallback_doc.unknown_fields.is_empty());
        assert_eq!(
            fallback_doc.fields.get("difficulty"),
            Some(&SaveFieldValue::Uint(0))
        );
    }

    #[test]
    fn canonical_lf_and_dual_run_hash_match() {
        let doc = SchemaDocument::new(1)
            .with_field("player_name", SaveFieldValue::Text(String::from("aria")));
        let graph = sample_graph();
        let proof = verify_dual_run_migration_determinism(
            &doc,
            &v3_spec(),
            &graph,
            UnknownFieldPolicy::Strict,
        );
        let Ok(proof) = proof else {
            panic!("dual run determinism should succeed");
        };
        assert!(proof.deterministic);
        assert_eq!(proof.first_digest_hex, proof.second_digest_hex);
        assert!(verify_canonical_lf(&proof.canonical_lf_text));
        assert!(deserialize_schema_document(&proof.canonical_lf_text).is_ok());
    }

    #[test]
    fn atomic_upgrade_rolls_back_on_every_fault_point() {
        let doc = SchemaDocument::new(1)
            .with_field("player_name", SaveFieldValue::Text(String::from("aria")));
        let Ok(initial_text) = serialize_canonical_lf(&doc) else {
            panic!("initial serialize failed");
        };
        let initial_bytes = initial_text.into_bytes();
        let verifier = AtomicUpgradeVerifier::new();
        let graph = sample_graph();
        let target = v3_spec();

        for fault in [
            UpgradeFaultPoint::AfterPreflight,
            UpgradeFaultPoint::DuringStageWrite,
            UpgradeFaultPoint::StageDigestMismatch,
            UpgradeFaultPoint::CommitRenameFailure,
            UpgradeFaultPoint::AfterCommitVerificationMismatch,
        ] {
            let mut slot = initial_bytes.clone();
            let result = verifier.upgrade_in_memory(
                &mut slot,
                &target,
                &graph,
                UnknownFieldPolicy::Strict,
                fault,
            );
            assert!(result.is_err());
            assert_eq!(slot, initial_bytes);
        }

        let mut ok_slot = initial_bytes;
        let ok_report = verifier.upgrade_in_memory(
            &mut ok_slot,
            &target,
            &graph,
            UnknownFieldPolicy::Strict,
            UpgradeFaultPoint::None,
        );
        let Ok(report) = ok_report else {
            panic!("atomic upgrade should succeed");
        };
        assert!(report.committed);
        assert_eq!(
            report.phase_trace,
            vec![
                UpgradePhase::Preflight,
                UpgradePhase::Stage,
                UpgradePhase::DigestVerify,
                UpgradePhase::Commit,
            ]
        );
        assert_eq!(report.staged_digest_hex, report.verified_digest_hex);
    }

    #[test]
    fn pie_write_guard_and_rollback_work() {
        assert!(
            check_pie_write_compatibility(
                PieWriteGuardMode::PlayInEditor,
                PieWritePolicy::AllowDryRunOnly,
                SaveMigrationOperationKind::DryRunPreflight,
            )
            .is_ok()
        );
        assert!(matches!(
            check_pie_write_compatibility(
                PieWriteGuardMode::PlayInEditor,
                PieWritePolicy::AllowDryRunOnly,
                SaveMigrationOperationKind::DiskUpgrade,
            ),
            Err(SchemaMigrationError::PieWriteBlocked { .. })
        ));

        let mut guard = SaveSchemaMigrationPieGuard::new(
            PieWriteGuardMode::PlayInEditor,
            PieWritePolicy::BlockAll,
        );
        guard.record_verified_digest("abc123");
        let before_hash = guard.state_hash();
        guard.capture_pie_snapshot();
        let _ = guard.guard_operation(SaveMigrationOperationKind::DiskUpgrade);
        assert_eq!(guard.blocked_attempt_count(), 1);
        assert_ne!(guard.state_hash(), before_hash);
        guard.restore_pie_snapshot();
        assert_eq!(guard.blocked_attempt_count(), 0);
        assert_eq!(guard.state_hash(), before_hash);
    }
}

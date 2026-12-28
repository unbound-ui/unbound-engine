use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::canonical_ron::{
    CanonicalRonDocument, parse_ron_strict_bytes, to_canonical_ron, verify_ron_roundtrip_stability,
};
use crate::diagnostics::{RonDiagnostic, RonDiagnosticReport};
use crate::error::PersistResult;
use crate::prefab_override::{
    OverrideOperation, OverrideTargetPath, PrefabOverrideEntry, PrefabOverridePatch,
};
use crate::scene::{
    MAX_PREFAB_INHERITANCE_DEPTH, PrefabInstance, PrefabTemplate, PropertyValue, SceneTransform,
};

pub const DEFAULT_MAX_PREFAB_MERGE_DEPTH: usize = MAX_PREFAB_INHERITANCE_DEPTH;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum PrefabConflictPolicy {
    KeepInstance,
    AcceptParent,
    FailOnConflict,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum PrefabConflictKind {
    DivergentOverride,
    ComponentRemovedVsFieldModified,
    ComponentReplacedVsFieldModified,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum PrefabConflictResolution {
    KeptInstance,
    AcceptedParent,
    Unresolved,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrefabFieldConflict {
    pub path: OverrideTargetPath,
    pub kind: PrefabConflictKind,
    pub base_operation: Option<OverrideOperation>,
    pub parent_operation: Option<OverrideOperation>,
    pub instance_operation: Option<OverrideOperation>,
    pub resolution: PrefabConflictResolution,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrefabMergeStats {
    pub parent_only_entries: usize,
    pub instance_only_entries: usize,
    pub convergent_entries: usize,
    pub conflict_count: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrefabVariant {
    pub id: String,
    pub parent_id: Option<String>,
    pub base_template: Option<PrefabTemplate>,
    pub overrides: Vec<PrefabOverrideEntry>,
}

impl PrefabVariant {
    #[must_use]
    pub fn root(id: impl Into<String>, base_template: PrefabTemplate) -> Self {
        Self {
            id: id.into(),
            parent_id: None,
            base_template: Some(base_template),
            overrides: Vec::new(),
        }
    }

    #[must_use]
    pub fn derived(
        id: impl Into<String>,
        parent_id: impl Into<String>,
        overrides: Vec<PrefabOverrideEntry>,
    ) -> Self {
        Self {
            id: id.into(),
            parent_id: Some(parent_id.into()),
            base_template: None,
            overrides,
        }
    }

    #[must_use]
    pub fn with_overrides(mut self, overrides: Vec<PrefabOverrideEntry>) -> Self {
        self.overrides = overrides;
        self
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrefabSceneInstanceInput {
    pub instance_id: String,
    pub parent_variant_id: String,
    pub overrides: Vec<PrefabOverrideEntry>,
}

impl PrefabSceneInstanceInput {
    #[must_use]
    pub fn new(
        instance_id: impl Into<String>,
        parent_variant_id: impl Into<String>,
        overrides: Vec<PrefabOverrideEntry>,
    ) -> Self {
        Self {
            instance_id: instance_id.into(),
            parent_variant_id: parent_variant_id.into(),
            overrides,
        }
    }

    #[must_use]
    pub fn from_prefab_instance(instance_id: impl Into<String>, instance: &PrefabInstance) -> Self {
        let patch = PrefabOverridePatch::from_instance(instance);
        Self {
            instance_id: instance_id.into(),
            parent_variant_id: instance.template_id.clone(),
            overrides: patch.entries,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlattenedPrefabVariant {
    pub root_base_id: String,
    pub target_variant_id: String,
    pub inheritance_chain: Vec<String>,
    pub effective_patch: PrefabOverridePatch,
    pub resolved_template: PrefabTemplate,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrefabMergeResult {
    pub base_id: String,
    pub parent_variant_id: String,
    pub instance_id: String,
    pub inheritance_chain: Vec<String>,
    pub policy: PrefabConflictPolicy,
    pub merged_patch: PrefabOverridePatch,
    pub resolved_template: PrefabTemplate,
    pub conflicts: Vec<PrefabFieldConflict>,
    pub stats: PrefabMergeStats,
}

impl PrefabMergeResult {
    #[must_use]
    pub fn has_conflicts(&self) -> bool {
        !self.conflicts.is_empty()
    }

    pub fn to_canonical_ron(&self) -> PersistResult<CanonicalRonDocument> {
        to_canonical_ron(self)
    }

    pub fn from_canonical_ron(input: &str, context: &str) -> PersistResult<Self> {
        parse_ron_strict_bytes(input.as_bytes(), context)
    }

    pub fn verify_ron_roundtrip(&self, context: &str) -> PersistResult<CanonicalRonDocument> {
        verify_ron_roundtrip_stability(self, context)
    }

    pub fn content_hash(&self) -> PersistResult<[u8; 32]> {
        Ok(self.to_canonical_ron()?.digest)
    }

    pub fn content_hash_hex(&self) -> PersistResult<String> {
        Ok(self.to_canonical_ron()?.digest_hex)
    }

    #[must_use]
    pub fn to_diagnostic_report(&self, context: &str) -> RonDiagnosticReport {
        let mut report = RonDiagnosticReport::new();
        for conflict in &self.conflicts {
            let path_text = format_override_path(&conflict.path);
            let message = format!(
                "prefab merge conflict on `{path_text}` ({:?}) resolved as {:?}",
                conflict.kind, conflict.resolution
            );
            let diagnostic = match conflict.resolution {
                PrefabConflictResolution::Unresolved => RonDiagnostic::error(
                    "PREFAB_MERGE_CONFLICT",
                    context,
                    message,
                    "Resolve the conflicting field explicitly or select KeepInstance / AcceptParent.",
                ),
                PrefabConflictResolution::KeptInstance
                | PrefabConflictResolution::AcceptedParent => RonDiagnostic::warning(
                    "PREFAB_MERGE_CONFLICT_RESOLVED",
                    context,
                    message,
                    "Review resolved override or switch to FailOnConflict to enforce manual resolution.",
                ),
            }
            .with_field_path(path_text);
            report.push(diagnostic);
        }
        report
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrefabInheritanceCycleDiagnostic {
    pub canonical_cycle: Vec<String>,
    pub trigger_variant_id: String,
    pub parent_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrefabDanglingParentDiagnostic {
    pub variant_id: String,
    pub missing_parent_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrefabDepthExceededDiagnostic {
    pub variant_id: String,
    pub chain: Vec<String>,
    pub depth: usize,
    pub max_depth: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrefabHierarchyValidation {
    pub max_depth_limit: usize,
    pub observed_max_depth: usize,
    pub cycles: Vec<PrefabInheritanceCycleDiagnostic>,
    pub dangling_parents: Vec<PrefabDanglingParentDiagnostic>,
    pub depth_violations: Vec<PrefabDepthExceededDiagnostic>,
    pub missing_root_templates: BTreeSet<String>,
    pub non_root_base_templates: BTreeSet<String>,
    pub empty_variant_ids: usize,
}

impl PrefabHierarchyValidation {
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.cycles.is_empty()
            && self.dangling_parents.is_empty()
            && self.depth_violations.is_empty()
            && self.missing_root_templates.is_empty()
            && self.non_root_base_templates.is_empty()
            && self.empty_variant_ids == 0
    }

    #[must_use]
    pub fn to_diagnostic_report(&self, context: &str) -> RonDiagnosticReport {
        let mut report = RonDiagnosticReport::new();

        if self.empty_variant_ids > 0 {
            report.push(
                RonDiagnostic::error(
                    "PREFAB_MERGE_EMPTY_VARIANT_ID",
                    context,
                    format!(
                        "detected {} prefab variant(s) with an empty identifier",
                        self.empty_variant_ids
                    ),
                    "Assign a non-empty stable identifier to every prefab variant.",
                )
                .with_field_path("variants.id"),
            );
        }

        for cycle in &self.cycles {
            report.push(
                RonDiagnostic::error(
                    "PREFAB_MERGE_INHERITANCE_CYCLE",
                    context,
                    format!(
                        "cyclic prefab inheritance detected: {}",
                        cycle.canonical_cycle.join(" -> ")
                    ),
                    "Break the parent_id cycle so prefab inheritance forms a DAG.",
                )
                .with_field_path(format!(
                    "variants[\"{}\"].parent_id",
                    cycle.trigger_variant_id
                )),
            );
        }

        for dangling in &self.dangling_parents {
            report.push(
                RonDiagnostic::error(
                    "PREFAB_MERGE_DANGLING_PARENT",
                    context,
                    format!(
                        "prefab variant `{}` references missing parent `{}`",
                        dangling.variant_id, dangling.missing_parent_id
                    ),
                    format!(
                        "Register `{}` in PrefabInheritanceRegistry or fix `parent_id`.",
                        dangling.missing_parent_id
                    ),
                )
                .with_field_path(format!("variants[\"{}\"].parent_id", dangling.variant_id)),
            );
        }

        for violation in &self.depth_violations {
            report.push(
                RonDiagnostic::error(
                    "PREFAB_MERGE_MAX_DEPTH_EXCEEDED",
                    context,
                    format!(
                        "prefab inheritance chain `{}` reached depth {} (limit {})",
                        violation.chain.join(" -> "),
                        violation.depth,
                        violation.max_depth
                    ),
                    "Flatten intermediate prefab variants or raise max_depth.",
                )
                .with_field_path(format!("variants[\"{}\"].parent_id", violation.variant_id)),
            );
        }

        for root_id in &self.missing_root_templates {
            report.push(
                RonDiagnostic::error(
                    "PREFAB_MERGE_MISSING_ROOT_TEMPLATE",
                    context,
                    format!("root prefab variant `{root_id}` is missing `base_template`"),
                    "Provide a valid PrefabTemplate for every root variant (parent_id: None).",
                )
                .with_field_path(format!("variants[\"{root_id}\"].base_template")),
            );
        }

        for variant_id in &self.non_root_base_templates {
            report.push(
                RonDiagnostic::error(
                    "PREFAB_MERGE_NON_ROOT_BASE_TEMPLATE",
                    context,
                    format!(
                        "derived prefab variant `{variant_id}` must not declare `base_template`"
                    ),
                    "Remove `base_template` from derived variants or clear `parent_id`.",
                )
                .with_field_path(format!("variants[\"{variant_id}\"].base_template")),
            );
        }

        report
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum PrefabMergeError {
    EmptyVariantId {
        context: String,
    },
    MissingVariant {
        variant_id: String,
    },
    DanglingParent {
        variant_id: String,
        missing_parent_id: String,
    },
    InheritanceCycle {
        canonical_cycle: Vec<String>,
        trigger_variant_id: String,
        parent_id: String,
    },
    MaxInheritanceDepthExceeded {
        variant_id: String,
        chain: Vec<String>,
        depth: usize,
        max_depth: usize,
    },
    MissingRootTemplate {
        root_variant_id: String,
    },
    NonRootHasBaseTemplate {
        variant_id: String,
        parent_id: String,
    },
    BaseNotAncestor {
        base_id: String,
        parent_variant_id: String,
        inheritance_chain: Vec<String>,
    },
    NonFiniteValue {
        source: String,
        path: String,
    },
    ConflictsDetected {
        base_id: String,
        parent_variant_id: String,
        instance_id: String,
        conflicts: Vec<PrefabFieldConflict>,
    },
}

impl PrefabMergeError {
    #[must_use]
    pub fn to_diagnostic_report(&self, context: &str) -> RonDiagnosticReport {
        let mut report = RonDiagnosticReport::new();
        match self {
            Self::EmptyVariantId { context: field } => {
                report.push(
                    RonDiagnostic::error(
                        "PREFAB_MERGE_EMPTY_VARIANT_ID",
                        context,
                        format!("prefab identifier `{field}` must not be empty"),
                        "Provide a non-empty prefab variant or instance identifier.",
                    )
                    .with_field_path(field),
                );
            }
            Self::MissingVariant { variant_id } => {
                report.push(
                    RonDiagnostic::error(
                        "PREFAB_MERGE_MISSING_VARIANT",
                        context,
                        format!("prefab variant `{variant_id}` was not found in registry"),
                        format!("Register `{variant_id}` before merging."),
                    )
                    .with_field_path("parent_variant_id"),
                );
            }
            Self::DanglingParent {
                variant_id,
                missing_parent_id,
            } => {
                report.push(
                    RonDiagnostic::error(
                        "PREFAB_MERGE_DANGLING_PARENT",
                        context,
                        format!(
                            "prefab variant `{variant_id}` references missing parent `{missing_parent_id}`"
                        ),
                        format!(
                            "Register `{missing_parent_id}` in PrefabInheritanceRegistry or fix `parent_id`."
                        ),
                    )
                    .with_field_path(format!("variants[\"{variant_id}\"].parent_id")),
                );
            }
            Self::InheritanceCycle {
                canonical_cycle,
                trigger_variant_id,
                ..
            } => {
                report.push(
                    RonDiagnostic::error(
                        "PREFAB_MERGE_INHERITANCE_CYCLE",
                        context,
                        format!(
                            "cyclic prefab inheritance detected: {}",
                            canonical_cycle.join(" -> ")
                        ),
                        "Break the parent_id cycle so prefab inheritance forms a DAG.",
                    )
                    .with_field_path(format!("variants[\"{trigger_variant_id}\"].parent_id")),
                );
            }
            Self::MaxInheritanceDepthExceeded {
                variant_id,
                chain,
                depth,
                max_depth,
            } => {
                report.push(
                    RonDiagnostic::error(
                        "PREFAB_MERGE_MAX_DEPTH_EXCEEDED",
                        context,
                        format!(
                            "prefab inheritance chain `{}` reached depth {depth} (limit {max_depth})",
                            chain.join(" -> ")
                        ),
                        "Flatten intermediate prefab variants or raise max_depth.",
                    )
                    .with_field_path(format!("variants[\"{variant_id}\"].parent_id")),
                );
            }
            Self::MissingRootTemplate { root_variant_id } => {
                report.push(
                    RonDiagnostic::error(
                        "PREFAB_MERGE_MISSING_ROOT_TEMPLATE",
                        context,
                        format!(
                            "root prefab variant `{root_variant_id}` is missing `base_template`"
                        ),
                        "Provide a PrefabTemplate for the root variant.",
                    )
                    .with_field_path(format!("variants[\"{root_variant_id}\"].base_template")),
                );
            }
            Self::NonRootHasBaseTemplate {
                variant_id,
                parent_id,
            } => {
                report.push(
                    RonDiagnostic::error(
                        "PREFAB_MERGE_NON_ROOT_BASE_TEMPLATE",
                        context,
                        format!(
                            "derived prefab variant `{variant_id}` (parent `{parent_id}`) must not declare `base_template`"
                        ),
                        "Remove `base_template` from derived variants.",
                    )
                    .with_field_path(format!("variants[\"{variant_id}\"].base_template")),
                );
            }
            Self::BaseNotAncestor {
                base_id,
                parent_variant_id,
                inheritance_chain,
            } => {
                report.push(
                    RonDiagnostic::error(
                        "PREFAB_MERGE_BASE_NOT_ANCESTOR",
                        context,
                        format!(
                            "base variant `{base_id}` is not an ancestor of `{parent_variant_id}` (chain: {})",
                            inheritance_chain.join(" -> ")
                        ),
                        "Pass a base_id that appears in parent_variant_id's inheritance chain.",
                    )
                    .with_field_path("base_id"),
                );
            }
            Self::NonFiniteValue { source, path } => {
                report.push(
                    RonDiagnostic::error(
                        "PREFAB_MERGE_NON_FINITE_VALUE",
                        context,
                        format!("non-finite float detected in `{source}` at `{path}`"),
                        "Replace NaN or Inf values with finite numbers.",
                    )
                    .with_field_path(path),
                );
            }
            Self::ConflictsDetected {
                parent_variant_id,
                instance_id,
                conflicts,
                ..
            } => {
                for conflict in conflicts {
                    let path_text = format_override_path(&conflict.path);
                    report.push(
                        RonDiagnostic::error(
                            "PREFAB_MERGE_CONFLICT",
                            context,
                            format!(
                                "unresolved {:?} conflict on `{path_text}` between parent `{parent_variant_id}` and instance `{instance_id}`",
                                conflict.kind
                            ),
                            "Reconcile the field override or retry with KeepInstance / AcceptParent.",
                        )
                        .with_field_path(path_text),
                    );
                }
            }
        }
        report
    }
}

impl fmt::Display for PrefabMergeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyVariantId { context } => {
                write!(f, "prefab merge identifier `{context}` must not be empty")
            }
            Self::MissingVariant { variant_id } => {
                write!(f, "missing prefab variant `{variant_id}`")
            }
            Self::DanglingParent {
                variant_id,
                missing_parent_id,
            } => {
                write!(
                    f,
                    "dangling parent reference: variant `{variant_id}` -> missing `{missing_parent_id}`"
                )
            }
            Self::InheritanceCycle {
                canonical_cycle, ..
            } => {
                write!(
                    f,
                    "prefab inheritance cycle detected: {}",
                    canonical_cycle.join(" -> ")
                )
            }
            Self::MaxInheritanceDepthExceeded {
                chain,
                depth,
                max_depth,
                ..
            } => {
                write!(
                    f,
                    "prefab inheritance depth {depth} exceeds limit {max_depth}: {}",
                    chain.join(" -> ")
                )
            }
            Self::MissingRootTemplate { root_variant_id } => {
                write!(
                    f,
                    "root prefab variant `{root_variant_id}` is missing base_template"
                )
            }
            Self::NonRootHasBaseTemplate {
                variant_id,
                parent_id,
            } => {
                write!(
                    f,
                    "derived prefab variant `{variant_id}` (parent `{parent_id}`) must not specify base_template"
                )
            }
            Self::BaseNotAncestor {
                base_id,
                parent_variant_id,
                ..
            } => {
                write!(
                    f,
                    "base variant `{base_id}` is not an ancestor of `{parent_variant_id}`"
                )
            }
            Self::NonFiniteValue { source, path } => {
                write!(f, "non-finite float in `{source}` at `{path}`")
            }
            Self::ConflictsDetected {
                parent_variant_id,
                instance_id,
                conflicts,
                ..
            } => {
                write!(
                    f,
                    "detected {} unresolved prefab merge conflict(s) between parent `{parent_variant_id}` and instance `{instance_id}`",
                    conflicts.len()
                )
            }
        }
    }
}

impl std::error::Error for PrefabMergeError {}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrefabInheritanceRegistry {
    max_depth: usize,
    variants: BTreeMap<String, PrefabVariant>,
}

impl Default for PrefabInheritanceRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl PrefabInheritanceRegistry {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            max_depth: DEFAULT_MAX_PREFAB_MERGE_DEPTH,
            variants: BTreeMap::new(),
        }
    }

    #[must_use]
    pub const fn with_max_depth(max_depth: usize) -> Self {
        Self {
            max_depth,
            variants: BTreeMap::new(),
        }
    }

    #[must_use]
    pub const fn max_depth(&self) -> usize {
        self.max_depth
    }

    pub fn insert(&mut self, variant: PrefabVariant) -> Option<PrefabVariant> {
        self.variants.insert(variant.id.clone(), variant)
    }

    #[must_use]
    pub fn get(&self, variant_id: &str) -> Option<&PrefabVariant> {
        self.variants.get(variant_id)
    }

    #[must_use]
    pub fn contains(&self, variant_id: &str) -> bool {
        self.variants.contains_key(variant_id)
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.variants.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.variants.is_empty()
    }

    #[must_use]
    pub fn validate(&self) -> PrefabHierarchyValidation {
        let mut seen_cycles: BTreeMap<Vec<String>, (String, String)> = BTreeMap::new();
        let mut seen_dangling: BTreeSet<PrefabDanglingParentDiagnostic> = BTreeSet::new();
        let mut seen_depth: BTreeMap<(String, Vec<String>), PrefabDepthExceededDiagnostic> =
            BTreeMap::new();
        let mut missing_root_templates = BTreeSet::new();
        let mut non_root_base_templates = BTreeSet::new();
        let mut empty_variant_ids = 0_usize;
        let mut observed_max_depth = 0_usize;

        for (key, variant) in &self.variants {
            if key.trim().is_empty() || variant.id.trim().is_empty() {
                empty_variant_ids = empty_variant_ids.saturating_add(1);
                continue;
            }
            match &variant.parent_id {
                None => {
                    if variant.base_template.is_none() {
                        missing_root_templates.insert(variant.id.clone());
                    }
                }
                Some(_) => {
                    if variant.base_template.is_some() {
                        non_root_base_templates.insert(variant.id.clone());
                    }
                }
            }

            let mut stack: Vec<String> = vec![variant.id.clone()];
            let mut cursor = variant;
            loop {
                let Some(parent_id) = cursor.parent_id.as_ref() else {
                    let depth = stack.len().saturating_sub(1);
                    observed_max_depth = observed_max_depth.max(depth);
                    break;
                };

                if parent_id.trim().is_empty() {
                    seen_dangling.insert(PrefabDanglingParentDiagnostic {
                        variant_id: cursor.id.clone(),
                        missing_parent_id: parent_id.clone(),
                    });
                    break;
                }

                if let Some(cycle_pos) = stack.iter().position(|item| item == parent_id) {
                    let canonical = canonicalize_cycle(&stack[cycle_pos..]);
                    seen_cycles
                        .entry(canonical)
                        .or_insert_with(|| (cursor.id.clone(), parent_id.clone()));
                    break;
                }

                let Some(parent_variant) = self.variants.get(parent_id) else {
                    seen_dangling.insert(PrefabDanglingParentDiagnostic {
                        variant_id: cursor.id.clone(),
                        missing_parent_id: parent_id.clone(),
                    });
                    break;
                };

                let next_depth = stack.len();
                if next_depth > self.max_depth {
                    let mut chain = stack.clone();
                    chain.push(parent_id.clone());
                    observed_max_depth = observed_max_depth.max(next_depth);
                    let dedup_key = (variant.id.clone(), chain.clone());
                    seen_depth
                        .entry(dedup_key)
                        .or_insert(PrefabDepthExceededDiagnostic {
                            variant_id: variant.id.clone(),
                            chain,
                            depth: next_depth,
                            max_depth: self.max_depth,
                        });
                    break;
                }

                stack.push(parent_id.clone());
                cursor = parent_variant;
            }
        }

        let cycles = seen_cycles
            .into_iter()
            .map(|(canonical_cycle, (trigger_variant_id, parent_id))| {
                PrefabInheritanceCycleDiagnostic {
                    canonical_cycle,
                    trigger_variant_id,
                    parent_id,
                }
            })
            .collect();

        PrefabHierarchyValidation {
            max_depth_limit: self.max_depth,
            observed_max_depth,
            cycles,
            dangling_parents: seen_dangling.into_iter().collect(),
            depth_violations: seen_depth.into_values().collect(),
            missing_root_templates,
            non_root_base_templates,
            empty_variant_ids,
        }
    }

    pub fn resolve_inheritance_chain(
        &self,
        variant_id: &str,
    ) -> Result<Vec<String>, PrefabMergeError> {
        if variant_id.trim().is_empty() {
            return Err(PrefabMergeError::EmptyVariantId {
                context: String::from("variant_id"),
            });
        }
        let Some(mut cursor) = self.variants.get(variant_id) else {
            return Err(PrefabMergeError::MissingVariant {
                variant_id: variant_id.to_owned(),
            });
        };

        let mut reversed_chain = vec![cursor.id.clone()];
        loop {
            match &cursor.parent_id {
                None => {
                    if cursor.base_template.is_none() {
                        return Err(PrefabMergeError::MissingRootTemplate {
                            root_variant_id: cursor.id.clone(),
                        });
                    }
                    break;
                }
                Some(parent_id) => {
                    if cursor.base_template.is_some() {
                        return Err(PrefabMergeError::NonRootHasBaseTemplate {
                            variant_id: cursor.id.clone(),
                            parent_id: parent_id.clone(),
                        });
                    }
                    if parent_id.trim().is_empty() {
                        return Err(PrefabMergeError::DanglingParent {
                            variant_id: cursor.id.clone(),
                            missing_parent_id: parent_id.clone(),
                        });
                    }
                    if let Some(cycle_pos) = reversed_chain.iter().position(|id| id == parent_id) {
                        let canonical_cycle = canonicalize_cycle(&reversed_chain[cycle_pos..]);
                        return Err(PrefabMergeError::InheritanceCycle {
                            canonical_cycle,
                            trigger_variant_id: cursor.id.clone(),
                            parent_id: parent_id.clone(),
                        });
                    }
                    let Some(parent_variant) = self.variants.get(parent_id) else {
                        return Err(PrefabMergeError::DanglingParent {
                            variant_id: cursor.id.clone(),
                            missing_parent_id: parent_id.clone(),
                        });
                    };
                    let next_depth = reversed_chain.len();
                    if next_depth > self.max_depth {
                        let mut chain = reversed_chain;
                        chain.push(parent_id.clone());
                        chain.reverse();
                        return Err(PrefabMergeError::MaxInheritanceDepthExceeded {
                            variant_id: variant_id.to_owned(),
                            chain,
                            depth: next_depth,
                            max_depth: self.max_depth,
                        });
                    }
                    reversed_chain.push(parent_id.clone());
                    cursor = parent_variant;
                }
            }
        }

        reversed_chain.reverse();
        Ok(reversed_chain)
    }

    pub fn flatten_variant(
        &self,
        variant_id: &str,
    ) -> Result<FlattenedPrefabVariant, PrefabMergeError> {
        let chain = self.resolve_inheritance_chain(variant_id)?;
        let Some(root_id) = chain.first() else {
            return Err(PrefabMergeError::MissingVariant {
                variant_id: variant_id.to_owned(),
            });
        };
        let Some(root_variant) = self.variants.get(root_id) else {
            return Err(PrefabMergeError::MissingVariant {
                variant_id: root_id.clone(),
            });
        };
        let Some(base_template) = root_variant.base_template.as_ref() else {
            return Err(PrefabMergeError::MissingRootTemplate {
                root_variant_id: root_id.clone(),
            });
        };

        let mut accumulated_entries = Vec::new();
        for layer_id in &chain {
            let Some(layer) = self.variants.get(layer_id) else {
                return Err(PrefabMergeError::MissingVariant {
                    variant_id: layer_id.clone(),
                });
            };
            validate_entries_finite(&layer.overrides, layer_id)?;
            let normalized_layer = normalize_override_entries(&layer.overrides);
            accumulated_entries.extend(
                normalized_layer
                    .into_iter()
                    .map(|(path, operation)| PrefabOverrideEntry { path, operation }),
            );
        }

        let effective_patch =
            PrefabOverridePatch::new(base_template.id.clone(), accumulated_entries);
        let pruned_entries: Vec<PrefabOverrideEntry> = effective_patch
            .entries
            .into_iter()
            .filter(|entry| !is_noop_against_template(base_template, entry))
            .collect();
        let effective_patch = PrefabOverridePatch::new(base_template.id.clone(), pruned_entries);
        let resolved_template = apply_patch_to_template(base_template, &effective_patch);

        Ok(FlattenedPrefabVariant {
            root_base_id: root_id.clone(),
            target_variant_id: variant_id.to_owned(),
            inheritance_chain: chain,
            effective_patch,
            resolved_template,
        })
    }

    pub fn merge_instance(
        &self,
        instance: &PrefabSceneInstanceInput,
        policy: PrefabConflictPolicy,
    ) -> Result<PrefabMergeResult, PrefabMergeError> {
        let chain = self.resolve_inheritance_chain(&instance.parent_variant_id)?;
        let Some(root_id) = chain.first() else {
            return Err(PrefabMergeError::MissingVariant {
                variant_id: instance.parent_variant_id.clone(),
            });
        };
        self.merge_three_way(root_id, &instance.parent_variant_id, instance, policy)
    }

    pub fn merge_three_way(
        &self,
        base_variant_id: &str,
        parent_variant_id: &str,
        instance: &PrefabSceneInstanceInput,
        policy: PrefabConflictPolicy,
    ) -> Result<PrefabMergeResult, PrefabMergeError> {
        if base_variant_id.trim().is_empty() {
            return Err(PrefabMergeError::EmptyVariantId {
                context: String::from("base_variant_id"),
            });
        }
        if instance.instance_id.trim().is_empty() {
            return Err(PrefabMergeError::EmptyVariantId {
                context: String::from("instance_id"),
            });
        }

        let chain = self.resolve_inheritance_chain(parent_variant_id)?;
        let Some(base_pos) = chain.iter().position(|id| id == base_variant_id) else {
            return Err(PrefabMergeError::BaseNotAncestor {
                base_id: base_variant_id.to_owned(),
                parent_variant_id: parent_variant_id.to_owned(),
                inheritance_chain: chain,
            });
        };

        let flattened_base = self.flatten_variant(base_variant_id)?;
        let base_template = &flattened_base.resolved_template;

        let mut parent_layer_entries = Vec::new();
        for layer_id in &chain[(base_pos + 1)..] {
            let Some(layer) = self.variants.get(layer_id) else {
                return Err(PrefabMergeError::MissingVariant {
                    variant_id: layer_id.clone(),
                });
            };
            validate_entries_finite(&layer.overrides, layer_id)?;
            let normalized = normalize_override_entries(&layer.overrides);
            parent_layer_entries.extend(
                normalized
                    .into_iter()
                    .map(|(path, operation)| PrefabOverrideEntry { path, operation }),
            );
        }

        validate_entries_finite(&instance.overrides, &instance.instance_id)?;

        let parent_patch = PrefabOverridePatch::new(base_template.id.clone(), parent_layer_entries);
        let parent_map = prune_noop_entries_map(base_template, &parent_patch.entries);

        let normalized_instance = normalize_override_entries(&instance.overrides);
        let instance_entries: Vec<PrefabOverrideEntry> = normalized_instance
            .into_iter()
            .map(|(path, operation)| PrefabOverrideEntry { path, operation })
            .collect();
        let instance_patch = PrefabOverridePatch::new(base_template.id.clone(), instance_entries);
        let instance_map = prune_noop_entries_map(base_template, &instance_patch.entries);

        let outcome =
            execute_three_way_field_merge(base_template, &parent_map, &instance_map, policy);

        if policy == PrefabConflictPolicy::FailOnConflict && !outcome.conflicts.is_empty() {
            return Err(PrefabMergeError::ConflictsDetected {
                base_id: base_variant_id.to_owned(),
                parent_variant_id: parent_variant_id.to_owned(),
                instance_id: instance.instance_id.clone(),
                conflicts: outcome.conflicts,
            });
        }

        let merged_patch =
            PrefabOverridePatch::new(base_template.id.clone(), outcome.merged_entries);
        let resolved_template = apply_patch_to_template(base_template, &merged_patch);

        Ok(PrefabMergeResult {
            base_id: base_variant_id.to_owned(),
            parent_variant_id: parent_variant_id.to_owned(),
            instance_id: instance.instance_id.clone(),
            inheritance_chain: chain,
            policy,
            merged_patch,
            resolved_template,
            conflicts: outcome.conflicts,
            stats: outcome.stats,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum ComponentScope {
    Root(String),
    Child(String, String),
}

struct FieldMergeOutcome {
    merged_entries: Vec<PrefabOverrideEntry>,
    conflicts: Vec<PrefabFieldConflict>,
    stats: PrefabMergeStats,
}

fn execute_three_way_field_merge(
    base_template: &PrefabTemplate,
    parent_map: &BTreeMap<OverrideTargetPath, OverrideOperation>,
    instance_map: &BTreeMap<OverrideTargetPath, OverrideOperation>,
    policy: PrefabConflictPolicy,
) -> FieldMergeOutcome {
    let mut merged_map: BTreeMap<OverrideTargetPath, OverrideOperation> = BTreeMap::new();
    let mut conflicts: Vec<PrefabFieldConflict> = Vec::new();
    let mut stats = PrefabMergeStats::default();

    let parent_whole_components = collect_whole_component_ops(parent_map);
    let instance_whole_components = collect_whole_component_ops(instance_map);

    let mut handled_paths: BTreeSet<OverrideTargetPath> = BTreeSet::new();

    let mut all_scopes: BTreeSet<ComponentScope> = BTreeSet::new();
    for scope in parent_whole_components.keys() {
        all_scopes.insert(scope.clone());
    }
    for scope in instance_whole_components.keys() {
        all_scopes.insert(scope.clone());
    }

    for scope in all_scopes {
        let parent_whole = parent_whole_components.get(&scope);
        let instance_whole = instance_whole_components.get(&scope);
        let parent_fields = collect_component_field_ops(parent_map, &scope);
        let instance_fields = collect_component_field_ops(instance_map, &scope);

        if let (Some(p_op), None) = (parent_whole, instance_whole)
            && !instance_fields.is_empty()
        {
            let comp_path = scope_to_component_path(&scope);
            handled_paths.insert(comp_path.clone());
            let kind = match p_op {
                OverrideOperation::RemoveComponent => {
                    PrefabConflictKind::ComponentRemovedVsFieldModified
                }
                _ => PrefabConflictKind::ComponentReplacedVsFieldModified,
            };
            let resolution = resolve_conflict_policy(policy);

            for (field_path, i_op) in &instance_fields {
                handled_paths.insert(field_path.clone());
                conflicts.push(PrefabFieldConflict {
                    path: field_path.clone(),
                    kind,
                    base_operation: extract_base_operation(base_template, field_path),
                    parent_operation: Some(p_op.clone()),
                    instance_operation: Some(i_op.clone()),
                    resolution,
                });
                stats.conflict_count = stats.conflict_count.saturating_add(1);
            }

            match policy {
                PrefabConflictPolicy::AcceptParent => {
                    merged_map.insert(comp_path, p_op.clone());
                }
                PrefabConflictPolicy::KeepInstance => {
                    if let OverrideOperation::SetComponent(_) = p_op {
                        merged_map.insert(comp_path, p_op.clone());
                    }
                    for (field_path, i_op) in instance_fields {
                        merged_map.insert(field_path, i_op);
                    }
                }
                PrefabConflictPolicy::FailOnConflict => {}
            }
            continue;
        }

        if let (None, Some(i_op)) = (parent_whole, instance_whole)
            && !parent_fields.is_empty()
        {
            let comp_path = scope_to_component_path(&scope);
            handled_paths.insert(comp_path.clone());
            let kind = match i_op {
                OverrideOperation::RemoveComponent => {
                    PrefabConflictKind::ComponentRemovedVsFieldModified
                }
                _ => PrefabConflictKind::ComponentReplacedVsFieldModified,
            };
            let resolution = resolve_conflict_policy(policy);

            for (field_path, p_op) in &parent_fields {
                handled_paths.insert(field_path.clone());
                conflicts.push(PrefabFieldConflict {
                    path: field_path.clone(),
                    kind,
                    base_operation: extract_base_operation(base_template, field_path),
                    parent_operation: Some(p_op.clone()),
                    instance_operation: Some(i_op.clone()),
                    resolution,
                });
                stats.conflict_count = stats.conflict_count.saturating_add(1);
            }

            match policy {
                PrefabConflictPolicy::KeepInstance => {
                    merged_map.insert(comp_path, i_op.clone());
                }
                PrefabConflictPolicy::AcceptParent => {
                    if let OverrideOperation::SetComponent(_) = i_op {
                        merged_map.insert(comp_path, i_op.clone());
                    }
                    for (field_path, p_op) in parent_fields {
                        merged_map.insert(field_path, p_op);
                    }
                }
                PrefabConflictPolicy::FailOnConflict => {}
            }
        }
    }

    let mut all_paths: BTreeSet<OverrideTargetPath> = BTreeSet::new();
    for path in parent_map.keys() {
        all_paths.insert(path.clone());
    }
    for path in instance_map.keys() {
        all_paths.insert(path.clone());
    }

    for path in all_paths {
        if handled_paths.contains(&path) {
            continue;
        }
        match (parent_map.get(&path), instance_map.get(&path)) {
            (Some(p_op), None) => {
                merged_map.insert(path, p_op.clone());
                stats.parent_only_entries = stats.parent_only_entries.saturating_add(1);
            }
            (None, Some(i_op)) => {
                merged_map.insert(path, i_op.clone());
                stats.instance_only_entries = stats.instance_only_entries.saturating_add(1);
            }
            (Some(p_op), Some(i_op)) => {
                if p_op == i_op {
                    merged_map.insert(path, p_op.clone());
                    stats.convergent_entries = stats.convergent_entries.saturating_add(1);
                } else {
                    let resolution = resolve_conflict_policy(policy);
                    conflicts.push(PrefabFieldConflict {
                        path: path.clone(),
                        kind: PrefabConflictKind::DivergentOverride,
                        base_operation: extract_base_operation(base_template, &path),
                        parent_operation: Some(p_op.clone()),
                        instance_operation: Some(i_op.clone()),
                        resolution,
                    });
                    stats.conflict_count = stats.conflict_count.saturating_add(1);
                    match policy {
                        PrefabConflictPolicy::KeepInstance => {
                            merged_map.insert(path, i_op.clone());
                        }
                        PrefabConflictPolicy::AcceptParent => {
                            merged_map.insert(path, p_op.clone());
                        }
                        PrefabConflictPolicy::FailOnConflict => {}
                    }
                }
            }
            (None, None) => {}
        }
    }

    conflicts.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.kind.cmp(&b.kind)));

    let merged_entries = merged_map
        .into_iter()
        .map(|(path, operation)| PrefabOverrideEntry { path, operation })
        .collect();

    FieldMergeOutcome {
        merged_entries,
        conflicts,
        stats,
    }
}

const fn resolve_conflict_policy(policy: PrefabConflictPolicy) -> PrefabConflictResolution {
    match policy {
        PrefabConflictPolicy::KeepInstance => PrefabConflictResolution::KeptInstance,
        PrefabConflictPolicy::AcceptParent => PrefabConflictResolution::AcceptedParent,
        PrefabConflictPolicy::FailOnConflict => PrefabConflictResolution::Unresolved,
    }
}

fn normalize_override_entries(
    entries: &[PrefabOverrideEntry],
) -> BTreeMap<OverrideTargetPath, OverrideOperation> {
    let mut sorted = entries.to_vec();
    sorted.sort_by(|a, b| a.path.cmp(&b.path));
    let mut map = BTreeMap::new();
    for entry in sorted {
        map.insert(entry.path, entry.operation);
    }
    map
}

fn prune_noop_entries_map(
    template: &PrefabTemplate,
    entries: &[PrefabOverrideEntry],
) -> BTreeMap<OverrideTargetPath, OverrideOperation> {
    let mut map = BTreeMap::new();
    for entry in entries {
        if !is_noop_against_template(template, entry) {
            map.insert(entry.path.clone(), entry.operation.clone());
        }
    }
    map
}

fn collect_whole_component_ops(
    map: &BTreeMap<OverrideTargetPath, OverrideOperation>,
) -> BTreeMap<ComponentScope, OverrideOperation> {
    let mut out = BTreeMap::new();
    for (path, op) in map {
        match path {
            OverrideTargetPath::RootComponent { component } => {
                out.insert(ComponentScope::Root(component.clone()), op.clone());
            }
            OverrideTargetPath::ChildComponent {
                child_id,
                component,
            } => {
                out.insert(
                    ComponentScope::Child(child_id.clone(), component.clone()),
                    op.clone(),
                );
            }
            _ => {}
        }
    }
    out
}

fn collect_component_field_ops(
    map: &BTreeMap<OverrideTargetPath, OverrideOperation>,
    scope: &ComponentScope,
) -> Vec<(OverrideTargetPath, OverrideOperation)> {
    let mut out = Vec::new();
    for (path, op) in map {
        let matches = match (scope, path) {
            (
                ComponentScope::Root(target_comp),
                OverrideTargetPath::RootComponentField { component, .. },
            ) => target_comp == component,
            (
                ComponentScope::Child(target_child, target_comp),
                OverrideTargetPath::ChildComponentField {
                    child_id,
                    component,
                    ..
                },
            ) => target_child == child_id && target_comp == component,
            _ => false,
        };
        if matches {
            out.push((path.clone(), op.clone()));
        }
    }
    out
}

fn scope_to_component_path(scope: &ComponentScope) -> OverrideTargetPath {
    match scope {
        ComponentScope::Root(component) => OverrideTargetPath::RootComponent {
            component: component.clone(),
        },
        ComponentScope::Child(child_id, component) => OverrideTargetPath::ChildComponent {
            child_id: child_id.clone(),
            component: component.clone(),
        },
    }
}

fn extract_base_operation(
    template: &PrefabTemplate,
    path: &OverrideTargetPath,
) -> Option<OverrideOperation> {
    match path {
        OverrideTargetPath::RootComponent { component } => template
            .nodes
            .get(&template.root_node_id)
            .and_then(|root| root.components.get(component))
            .cloned()
            .map(OverrideOperation::SetComponent),
        OverrideTargetPath::RootComponentField { component, field } => template
            .nodes
            .get(&template.root_node_id)
            .and_then(|root| root.components.get(component))
            .and_then(|comp| comp.fields.get(field))
            .cloned()
            .map(OverrideOperation::SetField),
        OverrideTargetPath::ChildName { child_id } => template
            .nodes
            .get(child_id)
            .map(|node| OverrideOperation::SetName(node.name.clone())),
        OverrideTargetPath::ChildEnabled { child_id } => template
            .nodes
            .get(child_id)
            .map(|node| OverrideOperation::SetEnabled(node.enabled)),
        OverrideTargetPath::ChildTransform { child_id } => template
            .nodes
            .get(child_id)
            .map(|node| OverrideOperation::SetTransform(node.transform)),
        OverrideTargetPath::ChildTag { child_id, tag } => {
            template.nodes.get(child_id).map(|node| {
                if node.tags.contains(tag) {
                    OverrideOperation::AddTag
                } else {
                    OverrideOperation::RemoveTag
                }
            })
        }
        OverrideTargetPath::ChildComponent {
            child_id,
            component,
        } => template
            .nodes
            .get(child_id)
            .and_then(|node| node.components.get(component))
            .cloned()
            .map(OverrideOperation::SetComponent),
        OverrideTargetPath::ChildComponentField {
            child_id,
            component,
            field,
        } => template
            .nodes
            .get(child_id)
            .and_then(|node| node.components.get(component))
            .and_then(|comp| comp.fields.get(field))
            .cloned()
            .map(OverrideOperation::SetField),
    }
}

fn apply_patch_to_template(base: &PrefabTemplate, patch: &PrefabOverridePatch) -> PrefabTemplate {
    let mut resolved = base.clone();
    let root_id = resolved.root_node_id.clone();

    for entry in &patch.entries {
        match (&entry.path, &entry.operation) {
            (
                OverrideTargetPath::RootComponent { component },
                OverrideOperation::SetComponent(data),
            ) => {
                if let Some(root) = resolved.nodes.get_mut(&root_id) {
                    root.components.insert(component.clone(), data.clone());
                }
            }
            (
                OverrideTargetPath::RootComponent { component },
                OverrideOperation::RemoveComponent,
            ) => {
                if let Some(root) = resolved.nodes.get_mut(&root_id) {
                    root.components.remove(component);
                }
            }
            (
                OverrideTargetPath::RootComponentField { component, field },
                OverrideOperation::SetField(value),
            ) => {
                if let Some(root) = resolved.nodes.get_mut(&root_id) {
                    root.components
                        .entry(component.clone())
                        .or_default()
                        .fields
                        .insert(field.clone(), value.clone());
                }
            }
            (
                OverrideTargetPath::RootComponentField { component, field },
                OverrideOperation::RemoveField,
            ) => {
                if let Some(root) = resolved.nodes.get_mut(&root_id)
                    && let Some(comp) = root.components.get_mut(component)
                {
                    comp.fields.remove(field);
                }
            }
            (OverrideTargetPath::ChildName { child_id }, OverrideOperation::SetName(name)) => {
                if let Some(child) = resolved.nodes.get_mut(child_id) {
                    child.name.clone_from(name);
                }
            }
            (
                OverrideTargetPath::ChildEnabled { child_id },
                OverrideOperation::SetEnabled(enabled),
            ) => {
                if let Some(child) = resolved.nodes.get_mut(child_id) {
                    child.enabled = *enabled;
                }
            }
            (
                OverrideTargetPath::ChildTransform { child_id },
                OverrideOperation::SetTransform(transform),
            ) => {
                if let Some(child) = resolved.nodes.get_mut(child_id) {
                    child.transform = *transform;
                }
            }
            (OverrideTargetPath::ChildTag { child_id, tag }, OverrideOperation::AddTag) => {
                if let Some(child) = resolved.nodes.get_mut(child_id) {
                    child.tags.insert(tag.clone());
                }
            }
            (OverrideTargetPath::ChildTag { child_id, tag }, OverrideOperation::RemoveTag) => {
                if let Some(child) = resolved.nodes.get_mut(child_id) {
                    child.tags.remove(tag);
                }
            }
            (
                OverrideTargetPath::ChildComponent {
                    child_id,
                    component,
                },
                OverrideOperation::SetComponent(data),
            ) => {
                if let Some(child) = resolved.nodes.get_mut(child_id) {
                    child.components.insert(component.clone(), data.clone());
                }
            }
            (
                OverrideTargetPath::ChildComponent {
                    child_id,
                    component,
                },
                OverrideOperation::RemoveComponent,
            ) => {
                if let Some(child) = resolved.nodes.get_mut(child_id) {
                    child.components.remove(component);
                }
            }
            (
                OverrideTargetPath::ChildComponentField {
                    child_id,
                    component,
                    field,
                },
                OverrideOperation::SetField(value),
            ) => {
                if let Some(child) = resolved.nodes.get_mut(child_id) {
                    child
                        .components
                        .entry(component.clone())
                        .or_default()
                        .fields
                        .insert(field.clone(), value.clone());
                }
            }
            (
                OverrideTargetPath::ChildComponentField {
                    child_id,
                    component,
                    field,
                },
                OverrideOperation::RemoveField,
            ) => {
                if let Some(child) = resolved.nodes.get_mut(child_id)
                    && let Some(comp) = child.components.get_mut(component)
                {
                    comp.fields.remove(field);
                }
            }
            _ => {}
        }
    }

    resolved
}

fn is_noop_against_template(template: &PrefabTemplate, entry: &PrefabOverrideEntry) -> bool {
    match (&entry.path, &entry.operation) {
        (
            OverrideTargetPath::RootComponent { component },
            OverrideOperation::SetComponent(data),
        ) => template
            .nodes
            .get(&template.root_node_id)
            .and_then(|root| root.components.get(component))
            .is_some_and(|base| base == data),
        (OverrideTargetPath::RootComponent { component }, OverrideOperation::RemoveComponent) => {
            template
                .nodes
                .get(&template.root_node_id)
                .is_some_and(|root| !root.components.contains_key(component))
        }
        (
            OverrideTargetPath::RootComponentField { component, field },
            OverrideOperation::SetField(value),
        ) => template
            .nodes
            .get(&template.root_node_id)
            .and_then(|root| root.components.get(component))
            .and_then(|comp| comp.fields.get(field))
            .is_some_and(|base| base == value),
        (
            OverrideTargetPath::RootComponentField { component, field },
            OverrideOperation::RemoveField,
        ) => template
            .nodes
            .get(&template.root_node_id)
            .and_then(|root| root.components.get(component))
            .is_none_or(|comp| !comp.fields.contains_key(field)),
        (OverrideTargetPath::ChildName { child_id }, OverrideOperation::SetName(name)) => template
            .nodes
            .get(child_id)
            .is_some_and(|node| node.name == *name),
        (OverrideTargetPath::ChildEnabled { child_id }, OverrideOperation::SetEnabled(enabled)) => {
            template
                .nodes
                .get(child_id)
                .is_some_and(|node| node.enabled == *enabled)
        }
        (
            OverrideTargetPath::ChildTransform { child_id },
            OverrideOperation::SetTransform(transform),
        ) => template
            .nodes
            .get(child_id)
            .is_some_and(|node| node.transform == *transform),
        (OverrideTargetPath::ChildTag { child_id, tag }, OverrideOperation::AddTag) => template
            .nodes
            .get(child_id)
            .is_some_and(|node| node.tags.contains(tag)),
        (OverrideTargetPath::ChildTag { child_id, tag }, OverrideOperation::RemoveTag) => template
            .nodes
            .get(child_id)
            .is_some_and(|node| !node.tags.contains(tag)),
        (
            OverrideTargetPath::ChildComponent {
                child_id,
                component,
            },
            OverrideOperation::SetComponent(data),
        ) => template
            .nodes
            .get(child_id)
            .and_then(|node| node.components.get(component))
            .is_some_and(|base| base == data),
        (
            OverrideTargetPath::ChildComponent {
                child_id,
                component,
            },
            OverrideOperation::RemoveComponent,
        ) => template
            .nodes
            .get(child_id)
            .is_some_and(|node| !node.components.contains_key(component)),
        (
            OverrideTargetPath::ChildComponentField {
                child_id,
                component,
                field,
            },
            OverrideOperation::SetField(value),
        ) => template
            .nodes
            .get(child_id)
            .and_then(|node| node.components.get(component))
            .and_then(|comp| comp.fields.get(field))
            .is_some_and(|base| base == value),
        (
            OverrideTargetPath::ChildComponentField {
                child_id,
                component,
                field,
            },
            OverrideOperation::RemoveField,
        ) => template
            .nodes
            .get(child_id)
            .and_then(|node| node.components.get(component))
            .is_none_or(|comp| !comp.fields.contains_key(field)),
        _ => false,
    }
}

fn validate_entries_finite(
    entries: &[PrefabOverrideEntry],
    source: &str,
) -> Result<(), PrefabMergeError> {
    for entry in entries {
        match &entry.operation {
            OverrideOperation::SetComponent(data) => {
                for (field, val) in &data.fields {
                    if !is_property_value_finite(val) {
                        return Err(PrefabMergeError::NonFiniteValue {
                            source: source.to_owned(),
                            path: format!("{}.{field}", format_override_path(&entry.path)),
                        });
                    }
                }
            }
            OverrideOperation::SetField(val) => {
                if !is_property_value_finite(val) {
                    return Err(PrefabMergeError::NonFiniteValue {
                        source: source.to_owned(),
                        path: format_override_path(&entry.path),
                    });
                }
            }
            OverrideOperation::SetTransform(transform) => {
                if !is_transform_finite(transform) {
                    return Err(PrefabMergeError::NonFiniteValue {
                        source: source.to_owned(),
                        path: format_override_path(&entry.path),
                    });
                }
            }
            OverrideOperation::RemoveComponent
            | OverrideOperation::RemoveField
            | OverrideOperation::SetName(_)
            | OverrideOperation::SetEnabled(_)
            | OverrideOperation::AddTag
            | OverrideOperation::RemoveTag => {}
        }
    }
    Ok(())
}

fn is_transform_finite(transform: &SceneTransform) -> bool {
    transform.translation.iter().all(|v| v.is_finite())
        && transform.rotation.iter().all(|v| v.is_finite())
        && transform.scale.iter().all(|v| v.is_finite())
}

fn is_property_value_finite(value: &PropertyValue) -> bool {
    match value {
        PropertyValue::Bool(_)
        | PropertyValue::Int(_)
        | PropertyValue::Uint(_)
        | PropertyValue::String(_) => true,
        PropertyValue::Float(v) => v.is_finite(),
        PropertyValue::Vec2(arr) => arr.iter().all(|v| v.is_finite()),
        PropertyValue::Vec3(arr) => arr.iter().all(|v| v.is_finite()),
        PropertyValue::Vec4(arr) => arr.iter().all(|v| v.is_finite()),
        PropertyValue::List(items) => items.iter().all(is_property_value_finite),
        PropertyValue::Map(map) => map.values().all(is_property_value_finite),
    }
}

fn canonicalize_cycle(slice: &[String]) -> Vec<String> {
    if slice.is_empty() {
        return Vec::new();
    }
    let mut min_index = 0_usize;
    for (idx, item) in slice.iter().enumerate().skip(1) {
        if item < &slice[min_index] {
            min_index = idx;
        }
    }
    let mut rotated = Vec::with_capacity(slice.len() + 1);
    rotated.extend_from_slice(&slice[min_index..]);
    rotated.extend_from_slice(&slice[..min_index]);
    if let Some(first) = rotated.first().cloned() {
        rotated.push(first);
    }
    rotated
}

fn format_override_path(path: &OverrideTargetPath) -> String {
    match path {
        OverrideTargetPath::RootComponent { component } => format!("root.components.{component}"),
        OverrideTargetPath::RootComponentField { component, field } => {
            format!("root.components.{component}.{field}")
        }
        OverrideTargetPath::ChildName { child_id } => format!("children.{child_id}.name"),
        OverrideTargetPath::ChildEnabled { child_id } => format!("children.{child_id}.enabled"),
        OverrideTargetPath::ChildTransform { child_id } => format!("children.{child_id}.transform"),
        OverrideTargetPath::ChildTag { child_id, tag } => format!("children.{child_id}.tags.{tag}"),
        OverrideTargetPath::ChildComponent {
            child_id,
            component,
        } => format!("children.{child_id}.components.{component}"),
        OverrideTargetPath::ChildComponentField {
            child_id,
            component,
            field,
        } => format!("children.{child_id}.components.{component}.{field}"),
    }
}

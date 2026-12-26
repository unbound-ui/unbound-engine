use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::diagnostics::{RonDiagnostic, RonDiagnosticReport};
use crate::scene::{MAX_PREFAB_INHERITANCE_DEPTH, PrefabLibrary, PrefabTemplate, SceneDocument};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrefabDepthPolicy {
    max_depth: usize,
}

impl PrefabDepthPolicy {
    #[must_use]
    pub const fn new(max_depth: usize) -> Self {
        Self { max_depth }
    }

    #[must_use]
    pub const fn engine_default() -> Self {
        Self {
            max_depth: MAX_PREFAB_INHERITANCE_DEPTH,
        }
    }

    #[must_use]
    pub const fn max_depth(self) -> usize {
        self.max_depth
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrefabReferenceEdge {
    pub from_template: String,
    pub from_node: String,
    pub to_template: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrefabCycleReport {
    pub canonical_cycle: Vec<String>,
    pub trigger_edge: PrefabReferenceEdge,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrefabDepthViolation {
    pub root_template: String,
    pub chain: Vec<String>,
    pub depth: usize,
    pub max_depth: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrefabGraphAnalysis {
    pub max_depth_limit: usize,
    pub observed_max_depth: usize,
    pub template_depths: BTreeMap<String, usize>,
    pub topological_order: Vec<String>,
    pub cycles: Vec<PrefabCycleReport>,
    pub depth_violations: Vec<PrefabDepthViolation>,
    pub missing_templates: BTreeSet<String>,
}

impl PrefabGraphAnalysis {
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.cycles.is_empty()
            && self.depth_violations.is_empty()
            && self.missing_templates.is_empty()
    }

    #[must_use]
    pub fn has_cycles(&self) -> bool {
        !self.cycles.is_empty()
    }

    #[must_use]
    pub fn has_depth_violations(&self) -> bool {
        !self.depth_violations.is_empty()
    }

    #[must_use]
    pub fn to_diagnostic_report(&self, context: &str) -> RonDiagnosticReport {
        let mut report = RonDiagnosticReport::new();

        for cycle in &self.cycles {
            report.push(
                RonDiagnostic::error(
                    "PREFAB_CYCLE_DETECTED",
                    context,
                    format!(
                        "cyclic prefab reference detected: {}",
                        cycle.canonical_cycle.join(" -> ")
                    ),
                    "Break the cycle so prefab composition forms a directed acyclic graph.",
                )
                .with_field_path(format!(
                    "templates[\"{}\"].nodes[\"{}\"].prefab.template_id",
                    cycle.trigger_edge.from_template, cycle.trigger_edge.from_node
                )),
            );
        }

        for violation in &self.depth_violations {
            report.push(
                RonDiagnostic::error(
                    "PREFAB_MAX_DEPTH_EXCEEDED",
                    context,
                    format!(
                        "nested prefab chain `{}` reached depth {} (limit {})",
                        violation.chain.join(" -> "),
                        violation.depth,
                        violation.max_depth
                    ),
                    "Flatten intermediate nested prefabs to stay within the depth limit.",
                )
                .with_field_path(format!("templates[\"{}\"].nodes", violation.root_template)),
            );
        }

        for missing in &self.missing_templates {
            report.push(
                RonDiagnostic::error(
                    "PREFAB_MISSING_TEMPLATE",
                    context,
                    format!("referenced prefab template `{missing}` is missing from PrefabLibrary"),
                    format!("Register `{missing}` in PrefabLibrary or fix the template_id."),
                )
                .with_field_path("prefab.template_id"),
            );
        }

        report
    }
}

#[must_use]
pub fn analyze_prefab_library(
    library: &PrefabLibrary,
    policy: PrefabDepthPolicy,
) -> PrefabGraphAnalysis {
    let mut seen_cycles: BTreeMap<Vec<String>, PrefabReferenceEdge> = BTreeMap::new();
    let mut seen_violations: BTreeMap<(String, Vec<String>), PrefabDepthViolation> =
        BTreeMap::new();
    let mut missing_templates: BTreeSet<String> = BTreeSet::new();

    for (template_id, template) in library.iter() {
        let mut stack = vec![template_id.clone()];
        scan_template_graph(
            library,
            template,
            policy.max_depth(),
            &mut stack,
            &mut seen_cycles,
            &mut seen_violations,
            &mut missing_templates,
        );
    }

    let cycles: Vec<PrefabCycleReport> = seen_cycles
        .into_iter()
        .map(|(canonical_cycle, trigger_edge)| PrefabCycleReport {
            canonical_cycle,
            trigger_edge,
        })
        .collect();

    let depth_violations: Vec<PrefabDepthViolation> = seen_violations.into_values().collect();

    let mut template_depths = BTreeMap::new();
    let mut topological_order = Vec::new();

    if cycles.is_empty() && depth_violations.is_empty() {
        let mut visited = BTreeSet::new();
        for (template_id, _) in library.iter() {
            let _ = compute_acyclic_depth_and_order(
                library,
                template_id,
                &mut visited,
                &mut template_depths,
                &mut topological_order,
            );
        }
    }

    let max_acyclic = template_depths.values().copied().max().unwrap_or(0);
    let max_violation = depth_violations
        .iter()
        .map(|violation| violation.depth)
        .max()
        .unwrap_or(0);

    PrefabGraphAnalysis {
        max_depth_limit: policy.max_depth(),
        observed_max_depth: max_acyclic.max(max_violation),
        template_depths,
        topological_order,
        cycles,
        depth_violations,
        missing_templates,
    }
}

pub fn guard_scene_prefab_instantiation(
    scene: &SceneDocument,
    library: &PrefabLibrary,
    policy: PrefabDepthPolicy,
    context: &str,
) -> Result<PrefabGraphAnalysis, RonDiagnosticReport> {
    let analysis = analyze_prefab_library(library, policy);
    let mut report = analysis.to_diagnostic_report(context);

    for (node_id, node) in &scene.nodes {
        let Some(instance) = &node.prefab else {
            continue;
        };
        if !library.contains(&instance.template_id) {
            if !analysis.missing_templates.contains(&instance.template_id) {
                report.push(
                    RonDiagnostic::error(
                        "PREFAB_MISSING_TEMPLATE",
                        context,
                        format!(
                            "scene node `{node_id}` references missing prefab `{}`",
                            instance.template_id
                        ),
                        format!(
                            "Register `{}` in PrefabLibrary before instantiating this scene.",
                            instance.template_id
                        ),
                    )
                    .with_field_path(format!("nodes[\"{node_id}\"].prefab.template_id")),
                );
            }
            continue;
        }
        if let Some(&template_depth) = analysis.template_depths.get(&instance.template_id) {
            let instantiation_depth = template_depth.saturating_add(1);
            if instantiation_depth > policy.max_depth() {
                report.push(
                    RonDiagnostic::error(
                        "PREFAB_MAX_DEPTH_EXCEEDED",
                        context,
                        format!(
                            "scene node `{node_id}` instantiating `{}` requires depth {} (limit {})",
                            instance.template_id,
                            instantiation_depth,
                            policy.max_depth()
                        ),
                        "Flatten nested prefab composition or increase PrefabDepthPolicy limit.",
                    )
                    .with_field_path(format!("nodes[\"{node_id}\"].prefab")),
                );
            }
        }
    }

    if report.has_errors() {
        Err(report)
    } else {
        Ok(analysis)
    }
}

fn scan_template_graph(
    library: &PrefabLibrary,
    template: &PrefabTemplate,
    max_depth: usize,
    stack: &mut Vec<String>,
    seen_cycles: &mut BTreeMap<Vec<String>, PrefabReferenceEdge>,
    seen_violations: &mut BTreeMap<(String, Vec<String>), PrefabDepthViolation>,
    missing_templates: &mut BTreeSet<String>,
) {
    for (node_id, node) in &template.nodes {
        let Some(instance) = &node.prefab else {
            continue;
        };

        if let Some(cycle_start) = stack.iter().position(|seen| seen == &instance.template_id) {
            let canonical = canonicalize_cycle(&stack[cycle_start..]);
            let edge = PrefabReferenceEdge {
                from_template: template.id.clone(),
                from_node: node_id.clone(),
                to_template: instance.template_id.clone(),
            };
            seen_cycles.entry(canonical).or_insert(edge);
            continue;
        }

        let Some(child_template) = library.get(&instance.template_id) else {
            if !instance.template_id.trim().is_empty() {
                missing_templates.insert(instance.template_id.clone());
            }
            continue;
        };

        let next_depth = stack.len();
        if next_depth > max_depth {
            let mut chain = stack.clone();
            chain.push(instance.template_id.clone());
            let root_template = stack
                .first()
                .cloned()
                .unwrap_or_else(|| template.id.clone());
            let key = (root_template.clone(), chain.clone());
            seen_violations.entry(key).or_insert(PrefabDepthViolation {
                root_template,
                chain,
                depth: next_depth,
                max_depth,
            });
            continue;
        }

        stack.push(instance.template_id.clone());
        scan_template_graph(
            library,
            child_template,
            max_depth,
            stack,
            seen_cycles,
            seen_violations,
            missing_templates,
        );
        let _ = stack.pop();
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

fn compute_acyclic_depth_and_order(
    library: &PrefabLibrary,
    template_id: &str,
    visited: &mut BTreeSet<String>,
    depths: &mut BTreeMap<String, usize>,
    order: &mut Vec<String>,
) -> usize {
    if let Some(&cached) = depths.get(template_id) {
        return cached;
    }

    let mut max_child_depth = 0_usize;
    if let Some(template) = library.get(template_id) {
        for node in template.nodes.values() {
            if let Some(instance) = &node.prefab
                && library.contains(&instance.template_id)
            {
                let child_depth = compute_acyclic_depth_and_order(
                    library,
                    &instance.template_id,
                    visited,
                    depths,
                    order,
                );
                max_child_depth = max_child_depth.max(child_depth.saturating_add(1));
            }
        }
    }

    depths.insert(template_id.to_owned(), max_child_depth);
    if visited.insert(template_id.to_owned()) {
        order.push(template_id.to_owned());
    }
    max_child_depth
}

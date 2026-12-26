use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::graph_schema::{
    ANIM_GRAPH_SCHEMA_VERSION, AnimGraphAsset, AnimParamKind, BlackboardParamConversion,
    BlendEventMode, MAX_COND_EXPR_DEPTH, MAX_SUB_STATE_MACHINE_DEPTH, PoseNodeDef, StateMachineDef,
    TransitionConditionExpr,
};
use crate::state_machine::CompareOp;

pub const E_AG_SCHEMA_VERSION: &str = "E_AG_SCHEMA_VERSION";
pub const E_AG_DANGLING_REF: &str = "E_AG_DANGLING_REF";
pub const E_AG_POSE_DAG_CYCLE: &str = "E_AG_POSE_DAG_CYCLE";
pub const E_AG_ZERO_TIME_TRANSITION_CYCLE: &str = "E_AG_ZERO_TIME_TRANSITION_CYCLE";
pub const E_AG_PARAM_TYPE_MISMATCH: &str = "E_AG_PARAM_TYPE_MISMATCH";
pub const E_AG_NON_FINITE_FLOAT: &str = "E_AG_NON_FINITE_FLOAT";
pub const E_AG_DEPTH_OR_BUDGET_EXCEEDED: &str = "E_AG_DEPTH_OR_BUDGET_EXCEEDED";
pub const W_AG_UNREACHABLE_STATE: &str = "W_AG_UNREACHABLE_STATE";
pub const W_AG_AMBIGUOUS_PRIORITY: &str = "W_AG_AMBIGUOUS_PRIORITY";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DiagnosticSeverity {
    Info,
    Warning,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraphDiagnostic {
    pub severity: DiagnosticSeverity,
    pub code: String,
    pub asset_id: String,
    pub location: String,
    pub message: String,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct GraphValidationReport {
    pub diagnostics: Vec<GraphDiagnostic>,
}

impl GraphValidationReport {
    #[must_use]
    pub fn has_errors(&self) -> bool {
        self.diagnostics
            .iter()
            .any(|d| d.severity == DiagnosticSeverity::Error)
    }

    #[must_use]
    pub fn error_count(&self) -> usize {
        self.diagnostics
            .iter()
            .filter(|d| d.severity == DiagnosticSeverity::Error)
            .count()
    }

    #[must_use]
    pub fn warning_count(&self) -> usize {
        self.diagnostics
            .iter()
            .filter(|d| d.severity == DiagnosticSeverity::Warning)
            .count()
    }

    #[must_use]
    pub fn has_code(&self, code: &str) -> bool {
        self.diagnostics.iter().any(|d| d.code == code)
    }

    pub fn errors(&self) -> impl Iterator<Item = &GraphDiagnostic> {
        self.diagnostics
            .iter()
            .filter(|d| d.severity == DiagnosticSeverity::Error)
    }

    pub fn warnings(&self) -> impl Iterator<Item = &GraphDiagnostic> {
        self.diagnostics
            .iter()
            .filter(|d| d.severity == DiagnosticSeverity::Warning)
    }
}

/// Runs the full deterministic static validator over an [`AnimGraphAsset`].
///
/// Diagnostics are deterministically ordered by `(severity DESC, code ASC, asset_id ASC, location ASC)`.
#[must_use]
pub fn validate_anim_graph(asset: &AnimGraphAsset) -> GraphValidationReport {
    let mut diagnostics = Vec::new();
    let asset_id = asset.graph_id.as_str();

    if asset.schema_version != ANIM_GRAPH_SCHEMA_VERSION {
        push_diag(
            &mut diagnostics,
            DiagnosticSeverity::Error,
            E_AG_SCHEMA_VERSION,
            asset_id,
            "schema_version",
            format!(
                "unsupported schema_version {} (expected {})",
                asset.schema_version, ANIM_GRAPH_SCHEMA_VERSION
            ),
        );
    }

    if !asset.nodes.contains_key(&asset.root_node) {
        push_diag(
            &mut diagnostics,
            DiagnosticSeverity::Error,
            E_AG_DANGLING_REF,
            asset_id,
            "root_node",
            format!("root_node '{}' does not exist in nodes", asset.root_node),
        );
    }

    validate_parameters(asset, &mut diagnostics);
    validate_blackboard_bindings(asset, &mut diagnostics);
    validate_bone_masks(asset, &mut diagnostics);
    validate_nodes(asset, &mut diagnostics);

    let dag_is_acyclic = validate_pose_dag_acyclic(asset, &mut diagnostics);
    if dag_is_acyclic {
        validate_sub_state_machine_depth(asset, &mut diagnostics);
    }

    diagnostics.sort_by(|a, b| {
        (
            Reverse(a.severity),
            a.code.as_str(),
            a.asset_id.as_str(),
            a.location.as_str(),
            a.message.as_str(),
        )
            .cmp(&(
                Reverse(b.severity),
                b.code.as_str(),
                b.asset_id.as_str(),
                b.location.as_str(),
                b.message.as_str(),
            ))
    });

    GraphValidationReport { diagnostics }
}

fn push_diag(
    diagnostics: &mut Vec<GraphDiagnostic>,
    severity: DiagnosticSeverity,
    code: &str,
    asset_id: &str,
    location: impl Into<String>,
    message: impl Into<String>,
) {
    diagnostics.push(GraphDiagnostic {
        severity,
        code: code.to_string(),
        asset_id: asset_id.to_string(),
        location: location.into(),
        message: message.into(),
    });
}

fn validate_parameters(asset: &AnimGraphAsset, diagnostics: &mut Vec<GraphDiagnostic>) {
    let asset_id = asset.graph_id.as_str();
    for (name, def) in &asset.parameters {
        if def.default.kind() != def.kind {
            push_diag(
                diagnostics,
                DiagnosticSeverity::Error,
                E_AG_PARAM_TYPE_MISMATCH,
                asset_id,
                format!("parameters.{name}"),
                format!(
                    "parameter '{name}' declared as {:?} but default value is {:?}",
                    def.kind,
                    def.default.kind()
                ),
            );
        }
        if !def.default.is_finite() {
            push_diag(
                diagnostics,
                DiagnosticSeverity::Error,
                E_AG_NON_FINITE_FLOAT,
                asset_id,
                format!("parameters.{name}"),
                format!("parameter '{name}' default contains non-finite float"),
            );
        }
    }
}

fn validate_blackboard_bindings(asset: &AnimGraphAsset, diagnostics: &mut Vec<GraphDiagnostic>) {
    let asset_id = asset.graph_id.as_str();
    for (idx, binding) in asset.blackboard_bindings.iter().enumerate() {
        let loc = format!("blackboard_bindings[{idx}]");
        if let Some(param_def) = asset.parameters.get(&binding.target_param) {
            let expected_kind = binding.conversion.target_kind();
            if param_def.kind != expected_kind {
                push_diag(
                    diagnostics,
                    DiagnosticSeverity::Error,
                    E_AG_PARAM_TYPE_MISMATCH,
                    asset_id,
                    loc.clone(),
                    format!(
                        "blackboard binding '{}' targets param '{}' of kind {:?}, expected {:?}",
                        binding.blackboard_key, binding.target_param, param_def.kind, expected_kind
                    ),
                );
            }
        } else {
            push_diag(
                diagnostics,
                DiagnosticSeverity::Error,
                E_AG_DANGLING_REF,
                asset_id,
                loc.clone(),
                format!(
                    "blackboard binding '{}' references unknown target_param '{}'",
                    binding.blackboard_key, binding.target_param
                ),
            );
        }

        if let BlackboardParamConversion::F64ToF32Clamp { min, max } = binding.conversion
            && (!min.is_finite() || !max.is_finite() || min > max)
        {
            push_diag(
                diagnostics,
                DiagnosticSeverity::Error,
                E_AG_NON_FINITE_FLOAT,
                asset_id,
                loc,
                format!("blackboard clamp range [{min}, {max}] must be finite with min <= max"),
            );
        }
    }
}

fn validate_bone_masks(asset: &AnimGraphAsset, diagnostics: &mut Vec<GraphDiagnostic>) {
    let asset_id = asset.graph_id.as_str();
    for (mask_key, mask) in &asset.bone_masks {
        if !mask.default_weight.is_finite()
            || mask.default_weight < 0.0
            || mask.default_weight > 1.0
        {
            push_diag(
                diagnostics,
                DiagnosticSeverity::Error,
                E_AG_NON_FINITE_FLOAT,
                asset_id,
                format!("bone_masks.{mask_key}.default_weight"),
                format!(
                    "bone mask '{mask_key}' default_weight {} must be finite in [0.0, 1.0]",
                    mask.default_weight
                ),
            );
        }
    }
}

fn validate_event_mode(
    asset_id: &str,
    location: &str,
    event_mode: BlendEventMode,
    diagnostics: &mut Vec<GraphDiagnostic>,
) {
    if let BlendEventMode::AllActiveAboveThreshold(threshold) = event_mode
        && (!threshold.is_finite() || !(0.0..=1.0).contains(&threshold))
    {
        push_diag(
            diagnostics,
            DiagnosticSeverity::Error,
            E_AG_NON_FINITE_FLOAT,
            asset_id,
            format!("{location}.event_mode"),
            format!("event threshold {threshold} must be finite in [0.0, 1.0]"),
        );
    }
}

fn validate_weight_param(
    asset: &AnimGraphAsset,
    location: &str,
    weight_param: Option<&str>,
    weight_literal: f32,
    diagnostics: &mut Vec<GraphDiagnostic>,
) {
    let asset_id = asset.graph_id.as_str();
    if !weight_literal.is_finite() || !(0.0..=1.0).contains(&weight_literal) {
        push_diag(
            diagnostics,
            DiagnosticSeverity::Error,
            E_AG_NON_FINITE_FLOAT,
            asset_id,
            format!("{location}.weight_literal"),
            format!("weight_literal {weight_literal} must be finite in [0.0, 1.0]"),
        );
    }
    if let Some(param_name) = weight_param {
        match asset.parameters.get(param_name) {
            None => push_diag(
                diagnostics,
                DiagnosticSeverity::Error,
                E_AG_DANGLING_REF,
                asset_id,
                format!("{location}.weight_param"),
                format!("weight_param '{param_name}' does not exist"),
            ),
            Some(def) if def.kind != AnimParamKind::Float => push_diag(
                diagnostics,
                DiagnosticSeverity::Error,
                E_AG_PARAM_TYPE_MISMATCH,
                asset_id,
                format!("{location}.weight_param"),
                format!(
                    "weight_param '{param_name}' must be Float, got {:?}",
                    def.kind
                ),
            ),
            Some(_) => {}
        }
    }
}

fn validate_nodes(asset: &AnimGraphAsset, diagnostics: &mut Vec<GraphDiagnostic>) {
    let asset_id = asset.graph_id.as_str();
    for (node_id, node) in &asset.nodes {
        let loc = format!("nodes.{node_id}");
        match node {
            PoseNodeDef::ClipPlayer {
                clip_key, speed, ..
            } => {
                if !asset.clips.contains_key(clip_key) {
                    push_diag(
                        diagnostics,
                        DiagnosticSeverity::Error,
                        E_AG_DANGLING_REF,
                        asset_id,
                        format!("{loc}.clip_key"),
                        format!("ClipPlayer references unknown clip_key '{clip_key}'"),
                    );
                }
                if !speed.is_finite() {
                    push_diag(
                        diagnostics,
                        DiagnosticSeverity::Error,
                        E_AG_NON_FINITE_FLOAT,
                        asset_id,
                        format!("{loc}.speed"),
                        format!("ClipPlayer speed {speed} must be finite"),
                    );
                }
            }
            PoseNodeDef::Blend1D {
                param,
                samples,
                event_mode,
                ..
            } => {
                match asset.parameters.get(param) {
                    None => push_diag(
                        diagnostics,
                        DiagnosticSeverity::Error,
                        E_AG_DANGLING_REF,
                        asset_id,
                        format!("{loc}.param"),
                        format!("Blend1D references unknown param '{param}'"),
                    ),
                    Some(def) if def.kind != AnimParamKind::Float => push_diag(
                        diagnostics,
                        DiagnosticSeverity::Error,
                        E_AG_PARAM_TYPE_MISMATCH,
                        asset_id,
                        format!("{loc}.param"),
                        format!("Blend1D param '{param}' must be Float, got {:?}", def.kind),
                    ),
                    Some(_) => {}
                }
                if samples.is_empty() {
                    push_diag(
                        diagnostics,
                        DiagnosticSeverity::Error,
                        E_AG_DANGLING_REF,
                        asset_id,
                        format!("{loc}.samples"),
                        "Blend1D must contain at least one sample",
                    );
                }
                for (idx, sample) in samples.iter().enumerate() {
                    if !asset.clips.contains_key(&sample.clip_key) {
                        push_diag(
                            diagnostics,
                            DiagnosticSeverity::Error,
                            E_AG_DANGLING_REF,
                            asset_id,
                            format!("{loc}.samples[{idx}].clip_key"),
                            format!(
                                "Blend1D sample references unknown clip_key '{}'",
                                sample.clip_key
                            ),
                        );
                    }
                    if !sample.threshold.is_finite() || !sample.speed.is_finite() {
                        push_diag(
                            diagnostics,
                            DiagnosticSeverity::Error,
                            E_AG_NON_FINITE_FLOAT,
                            asset_id,
                            format!("{loc}.samples[{idx}]"),
                            "Blend1D sample threshold and speed must be finite",
                        );
                    }
                }
                validate_event_mode(asset_id, &loc, *event_mode, diagnostics);
            }
            PoseNodeDef::Blend2D {
                param,
                samples,
                event_mode,
                ..
            } => {
                match asset.parameters.get(param) {
                    None => push_diag(
                        diagnostics,
                        DiagnosticSeverity::Error,
                        E_AG_DANGLING_REF,
                        asset_id,
                        format!("{loc}.param"),
                        format!("Blend2D references unknown param '{param}'"),
                    ),
                    Some(def) if def.kind != AnimParamKind::Vec2 => push_diag(
                        diagnostics,
                        DiagnosticSeverity::Error,
                        E_AG_PARAM_TYPE_MISMATCH,
                        asset_id,
                        format!("{loc}.param"),
                        format!("Blend2D param '{param}' must be Vec2, got {:?}", def.kind),
                    ),
                    Some(_) => {}
                }
                if samples.is_empty() {
                    push_diag(
                        diagnostics,
                        DiagnosticSeverity::Error,
                        E_AG_DANGLING_REF,
                        asset_id,
                        format!("{loc}.samples"),
                        "Blend2D must contain at least one sample",
                    );
                }
                for (idx, sample) in samples.iter().enumerate() {
                    if !asset.clips.contains_key(&sample.clip_key) {
                        push_diag(
                            diagnostics,
                            DiagnosticSeverity::Error,
                            E_AG_DANGLING_REF,
                            asset_id,
                            format!("{loc}.samples[{idx}].clip_key"),
                            format!(
                                "Blend2D sample references unknown clip_key '{}'",
                                sample.clip_key
                            ),
                        );
                    }
                    if !sample.position[0].is_finite()
                        || !sample.position[1].is_finite()
                        || !sample.speed.is_finite()
                    {
                        push_diag(
                            diagnostics,
                            DiagnosticSeverity::Error,
                            E_AG_NON_FINITE_FLOAT,
                            asset_id,
                            format!("{loc}.samples[{idx}]"),
                            "Blend2D sample position and speed must be finite",
                        );
                    }
                }
                validate_event_mode(asset_id, &loc, *event_mode, diagnostics);
            }
            PoseNodeDef::StateMachine(sm) => {
                validate_state_machine(asset, node_id, sm, diagnostics);
            }
            PoseNodeDef::SubStateMachine { machine_node } => match asset.nodes.get(machine_node) {
                None => push_diag(
                    diagnostics,
                    DiagnosticSeverity::Error,
                    E_AG_DANGLING_REF,
                    asset_id,
                    format!("{loc}.machine_node"),
                    format!("SubStateMachine references unknown node '{machine_node}'"),
                ),
                Some(PoseNodeDef::StateMachine(_) | PoseNodeDef::SubStateMachine { .. }) => {}
                Some(_) => push_diag(
                    diagnostics,
                    DiagnosticSeverity::Error,
                    E_AG_PARAM_TYPE_MISMATCH,
                    asset_id,
                    format!("{loc}.machine_node"),
                    format!(
                        "SubStateMachine target '{machine_node}' must be a StateMachine or SubStateMachine"
                    ),
                ),
            },
            PoseNodeDef::LayeredBlendPerBone {
                base,
                overlay,
                mask_key,
                weight_param,
                weight_literal,
                ..
            } => {
                if !asset.nodes.contains_key(base) {
                    push_diag(
                        diagnostics,
                        DiagnosticSeverity::Error,
                        E_AG_DANGLING_REF,
                        asset_id,
                        format!("{loc}.base"),
                        format!("LayeredBlendPerBone base node '{base}' does not exist"),
                    );
                }
                if !asset.nodes.contains_key(overlay) {
                    push_diag(
                        diagnostics,
                        DiagnosticSeverity::Error,
                        E_AG_DANGLING_REF,
                        asset_id,
                        format!("{loc}.overlay"),
                        format!("LayeredBlendPerBone overlay node '{overlay}' does not exist"),
                    );
                }
                if !asset.bone_masks.contains_key(mask_key) {
                    push_diag(
                        diagnostics,
                        DiagnosticSeverity::Error,
                        E_AG_DANGLING_REF,
                        asset_id,
                        format!("{loc}.mask_key"),
                        format!("LayeredBlendPerBone bone mask '{mask_key}' does not exist"),
                    );
                }
                validate_weight_param(
                    asset,
                    &loc,
                    weight_param.as_deref(),
                    *weight_literal,
                    diagnostics,
                );
            }
            PoseNodeDef::TwoBoneIk(ik) => {
                if !asset.nodes.contains_key(&ik.source) {
                    push_diag(
                        diagnostics,
                        DiagnosticSeverity::Error,
                        E_AG_DANGLING_REF,
                        asset_id,
                        format!("{loc}.source"),
                        format!("TwoBoneIk source node '{}' does not exist", ik.source),
                    );
                }
                if !ik.target_pos.iter().all(|v| v.is_finite())
                    || !ik.pole_target.iter().all(|v| v.is_finite())
                    || !ik.max_extension_margin.is_finite()
                    || ik.max_extension_margin < 0.0
                {
                    push_diag(
                        diagnostics,
                        DiagnosticSeverity::Error,
                        E_AG_NON_FINITE_FLOAT,
                        asset_id,
                        loc.clone(),
                        "TwoBoneIk coordinates and max_extension_margin must be finite (>= 0)",
                    );
                }
                validate_weight_param(
                    asset,
                    &loc,
                    ik.weight_param.as_deref(),
                    ik.weight_literal,
                    diagnostics,
                );
            }
            PoseNodeDef::PoseCache { source } | PoseNodeDef::OutputPose { source } => {
                if !asset.nodes.contains_key(source) {
                    push_diag(
                        diagnostics,
                        DiagnosticSeverity::Error,
                        E_AG_DANGLING_REF,
                        asset_id,
                        format!("{loc}.source"),
                        format!("node '{node_id}' references unknown source node '{source}'"),
                    );
                }
            }
        }
    }
}

fn validate_state_machine(
    asset: &AnimGraphAsset,
    node_id: &str,
    sm: &StateMachineDef,
    diagnostics: &mut Vec<GraphDiagnostic>,
) {
    let asset_id = asset.graph_id.as_str();
    let loc = format!("nodes.{node_id}");

    if !sm.min_transition_interval_sec.is_finite() || sm.min_transition_interval_sec < 0.0 {
        push_diag(
            diagnostics,
            DiagnosticSeverity::Error,
            E_AG_NON_FINITE_FLOAT,
            asset_id,
            format!("{loc}.min_transition_interval_sec"),
            format!(
                "min_transition_interval_sec {} must be finite and >= 0.0",
                sm.min_transition_interval_sec
            ),
        );
    }

    if !sm.states.contains_key(&sm.entry_state) {
        push_diag(
            diagnostics,
            DiagnosticSeverity::Error,
            E_AG_DANGLING_REF,
            asset_id,
            format!("{loc}.entry_state"),
            format!(
                "entry_state '{}' does not exist in state machine",
                sm.entry_state
            ),
        );
    }

    for (state_id, state) in &sm.states {
        if !asset.nodes.contains_key(&state.pose_node) {
            push_diag(
                diagnostics,
                DiagnosticSeverity::Error,
                E_AG_DANGLING_REF,
                asset_id,
                format!("{loc}.states.{state_id}.pose_node"),
                format!(
                    "state '{state_id}' references unknown pose_node '{}'",
                    state.pose_node
                ),
            );
        }
        if !state.speed.is_finite() {
            push_diag(
                diagnostics,
                DiagnosticSeverity::Error,
                E_AG_NON_FINITE_FLOAT,
                asset_id,
                format!("{loc}.states.{state_id}.speed"),
                format!("state '{state_id}' speed {} must be finite", state.speed),
            );
        }
    }

    let mut priority_buckets: BTreeMap<(Option<&str>, i32), Vec<&str>> = BTreeMap::new();

    for rule in &sm.transitions {
        let rule_loc = format!("{loc}.transitions.{}", rule.rule_id);
        if let Some(from) = &rule.from
            && !sm.states.contains_key(from)
        {
            push_diag(
                diagnostics,
                DiagnosticSeverity::Error,
                E_AG_DANGLING_REF,
                asset_id,
                format!("{rule_loc}.from"),
                format!(
                    "transition '{}' references unknown from state '{from}'",
                    rule.rule_id
                ),
            );
        }
        if !sm.states.contains_key(&rule.to) {
            push_diag(
                diagnostics,
                DiagnosticSeverity::Error,
                E_AG_DANGLING_REF,
                asset_id,
                format!("{rule_loc}.to"),
                format!(
                    "transition '{}' references unknown to state '{}'",
                    rule.rule_id, rule.to
                ),
            );
        }
        if !rule.crossfade_sec.is_finite() || rule.crossfade_sec < 0.0 {
            push_diag(
                diagnostics,
                DiagnosticSeverity::Error,
                E_AG_NON_FINITE_FLOAT,
                asset_id,
                format!("{rule_loc}.crossfade_sec"),
                format!(
                    "transition '{}' crossfade_sec {} must be finite and >= 0.0",
                    rule.rule_id, rule.crossfade_sec
                ),
            );
        }
        if let Some(exit_time) = rule.exit_time
            && (!exit_time.is_finite() || !(0.0..=1.0).contains(&exit_time))
        {
            push_diag(
                diagnostics,
                DiagnosticSeverity::Error,
                E_AG_NON_FINITE_FLOAT,
                asset_id,
                format!("{rule_loc}.exit_time"),
                format!(
                    "transition '{}' exit_time {exit_time} must be finite in [0.0, 1.0]",
                    rule.rule_id
                ),
            );
        }

        let depth = rule.condition.depth();
        if depth > MAX_COND_EXPR_DEPTH {
            push_diag(
                diagnostics,
                DiagnosticSeverity::Error,
                E_AG_DEPTH_OR_BUDGET_EXCEEDED,
                asset_id,
                format!("{rule_loc}.condition"),
                format!(
                    "transition '{}' condition depth {depth} exceeds MAX_COND_EXPR_DEPTH ({MAX_COND_EXPR_DEPTH})",
                    rule.rule_id
                ),
            );
        }
        validate_condition_expr(asset, &rule_loc, &rule.condition, diagnostics);

        priority_buckets
            .entry((rule.from.as_deref(), rule.priority))
            .or_default()
            .push(rule.rule_id.as_str());
    }

    // Ambiguous priority warning for transitions sharing the same source & priority.
    for ((from, priority), mut rule_ids) in priority_buckets {
        if rule_ids.len() >= 2 {
            rule_ids.sort_unstable();
            let from_label = from.unwrap_or("<any>");
            push_diag(
                diagnostics,
                DiagnosticSeverity::Warning,
                W_AG_AMBIGUOUS_PRIORITY,
                asset_id,
                format!("{loc}.transitions"),
                format!(
                    "source state '{from_label}' has {} transitions with identical priority {priority} ({}); tie-break falls back to rule_id lexicographical order",
                    rule_ids.len(),
                    rule_ids.join(", ")
                ),
            );
        }
    }

    // Unreachable states check (BFS from entry_state).
    if sm.states.contains_key(&sm.entry_state) {
        let mut reachable: BTreeSet<&str> = BTreeSet::new();
        let mut queue: VecDeque<&str> = VecDeque::new();
        reachable.insert(sm.entry_state.as_str());
        queue.push_back(sm.entry_state.as_str());

        while let Some(current) = queue.pop_front() {
            for rule in &sm.transitions {
                let applies = match &rule.from {
                    Some(from) => from == current,
                    None => true,
                };
                if applies && sm.states.contains_key(&rule.to) && reachable.insert(rule.to.as_str())
                {
                    queue.push_back(rule.to.as_str());
                }
            }
        }

        for state_id in sm.states.keys() {
            if !reachable.contains(state_id.as_str()) {
                push_diag(
                    diagnostics,
                    DiagnosticSeverity::Warning,
                    W_AG_UNREACHABLE_STATE,
                    asset_id,
                    format!("{loc}.states.{state_id}"),
                    format!(
                        "state '{state_id}' is unreachable from entry_state '{}'",
                        sm.entry_state
                    ),
                );
            }
        }
    }

    // Tarjan SCC zero-time transition cycle detection.
    detect_zero_time_transition_cycles(asset_id, &loc, sm, diagnostics);
}

fn validate_condition_expr(
    asset: &AnimGraphAsset,
    location: &str,
    expr: &TransitionConditionExpr,
    diagnostics: &mut Vec<GraphDiagnostic>,
) {
    let asset_id = asset.graph_id.as_str();
    match expr {
        TransitionConditionExpr::Always | TransitionConditionExpr::NotifyActive { .. } => {}
        TransitionConditionExpr::ParamCmp { param, op, rhs } => {
            if !rhs.is_finite() {
                push_diag(
                    diagnostics,
                    DiagnosticSeverity::Error,
                    E_AG_NON_FINITE_FLOAT,
                    asset_id,
                    format!("{location}.condition"),
                    format!("condition comparing param '{param}' has non-finite literal"),
                );
            }
            match asset.parameters.get(param) {
                None => push_diag(
                    diagnostics,
                    DiagnosticSeverity::Error,
                    E_AG_DANGLING_REF,
                    asset_id,
                    format!("{location}.condition"),
                    format!("condition references unknown param '{param}'"),
                ),
                Some(def) => {
                    if def.kind != rhs.kind() {
                        push_diag(
                            diagnostics,
                            DiagnosticSeverity::Error,
                            E_AG_PARAM_TYPE_MISMATCH,
                            asset_id,
                            format!("{location}.condition"),
                            format!(
                                "param '{param}' has kind {:?}, cannot compare with {:?}",
                                def.kind,
                                rhs.kind()
                            ),
                        );
                    } else if def.kind == AnimParamKind::Bool
                        && !matches!(op, CompareOp::Equal | CompareOp::NotEqual)
                    {
                        push_diag(
                            diagnostics,
                            DiagnosticSeverity::Error,
                            E_AG_PARAM_TYPE_MISMATCH,
                            asset_id,
                            format!("{location}.condition"),
                            format!(
                                "Bool param '{param}' does not support ordering operator {op:?}"
                            ),
                        );
                    } else if matches!(def.kind, AnimParamKind::Trigger | AnimParamKind::Vec2) {
                        push_diag(
                            diagnostics,
                            DiagnosticSeverity::Error,
                            E_AG_PARAM_TYPE_MISMATCH,
                            asset_id,
                            format!("{location}.condition"),
                            format!(
                                "param '{param}' of kind {:?} cannot be used in scalar ParamCmp",
                                def.kind
                            ),
                        );
                    }
                }
            }
        }
        TransitionConditionExpr::TriggerFired(param) => match asset.parameters.get(param) {
            None => push_diag(
                diagnostics,
                DiagnosticSeverity::Error,
                E_AG_DANGLING_REF,
                asset_id,
                format!("{location}.condition"),
                format!("TriggerFired references unknown param '{param}'"),
            ),
            Some(def) if def.kind != AnimParamKind::Trigger => push_diag(
                diagnostics,
                DiagnosticSeverity::Error,
                E_AG_PARAM_TYPE_MISMATCH,
                asset_id,
                format!("{location}.condition"),
                format!(
                    "TriggerFired param '{param}' must be Trigger, got {:?}",
                    def.kind
                ),
            ),
            Some(_) => {}
        },
        TransitionConditionExpr::NormalizedTimeReached(threshold) => {
            if !threshold.is_finite() || !(0.0..=1.0).contains(threshold) {
                push_diag(
                    diagnostics,
                    DiagnosticSeverity::Error,
                    E_AG_NON_FINITE_FLOAT,
                    asset_id,
                    format!("{location}.condition"),
                    format!(
                        "NormalizedTimeReached threshold {threshold} must be finite in [0.0, 1.0]"
                    ),
                );
            }
        }
        TransitionConditionExpr::Not(inner) => {
            validate_condition_expr(asset, location, inner, diagnostics);
        }
        TransitionConditionExpr::And(children) | TransitionConditionExpr::Or(children) => {
            for child in children {
                validate_condition_expr(asset, location, child, diagnostics);
            }
        }
    }
}

struct TarjanContext {
    next_index: usize,
    indices: Vec<Option<usize>>,
    lowlink: Vec<usize>,
    stack: Vec<usize>,
    on_stack: Vec<bool>,
    sccs: Vec<Vec<usize>>,
}

impl TarjanContext {
    fn new(node_count: usize) -> Self {
        Self {
            next_index: 0,
            indices: vec![None; node_count],
            lowlink: vec![0; node_count],
            stack: Vec::new(),
            on_stack: vec![false; node_count],
            sccs: Vec::new(),
        }
    }

    fn strong_connect(&mut self, v: usize, adj: &[Vec<usize>]) {
        self.indices[v] = Some(self.next_index);
        self.lowlink[v] = self.next_index;
        self.next_index += 1;
        self.stack.push(v);
        self.on_stack[v] = true;

        for &w in &adj[v] {
            if self.indices[w].is_none() {
                self.strong_connect(w, adj);
                self.lowlink[v] = self.lowlink[v].min(self.lowlink[w]);
            } else if self.on_stack[w]
                && let Some(w_index) = self.indices[w]
            {
                self.lowlink[v] = self.lowlink[v].min(w_index);
            }
        }

        if self.indices[v] == Some(self.lowlink[v]) {
            let mut scc = Vec::new();
            while let Some(w) = self.stack.pop() {
                self.on_stack[w] = false;
                scc.push(w);
                if w == v {
                    break;
                }
            }
            self.sccs.push(scc);
        }
    }
}

fn detect_zero_time_transition_cycles(
    asset_id: &str,
    loc: &str,
    sm: &StateMachineDef,
    diagnostics: &mut Vec<GraphDiagnostic>,
) {
    let state_names: Vec<&str> = sm.states.keys().map(String::as_str).collect();
    let state_to_idx: BTreeMap<&str, usize> = state_names
        .iter()
        .enumerate()
        .map(|(i, &name)| (name, i))
        .collect();
    let n = state_names.len();
    if n == 0 {
        return;
    }

    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); n];
    for rule in &sm.transitions {
        if !rule.crossfade_sec.is_finite()
            || rule.crossfade_sec > 0.0
            || rule.exit_time.is_some()
            || !rule.condition.is_trivially_always()
        {
            continue;
        }
        let Some(&to_idx) = state_to_idx.get(rule.to.as_str()) else {
            continue;
        };
        match &rule.from {
            Some(from) => {
                if let Some(&from_idx) = state_to_idx.get(from.as_str())
                    && (from_idx != to_idx || rule.allow_self_transition)
                {
                    adj[from_idx].push(to_idx);
                }
            }
            None => {
                for (from_idx, edges) in adj.iter_mut().enumerate() {
                    if from_idx != to_idx || rule.allow_self_transition {
                        edges.push(to_idx);
                    }
                }
            }
        }
    }

    for edges in &mut adj {
        edges.sort_unstable();
        edges.dedup();
    }

    let mut tarjan = TarjanContext::new(n);
    for v in 0..n {
        if tarjan.indices[v].is_none() {
            tarjan.strong_connect(v, &adj);
        }
    }

    for mut scc in tarjan.sccs {
        let is_cycle = if scc.len() > 1 {
            true
        } else if scc.len() == 1 {
            let v = scc[0];
            adj[v].contains(&v)
        } else {
            false
        };

        if is_cycle {
            scc.sort_unstable();
            let names: Vec<&str> = scc.iter().map(|&idx| state_names[idx]).collect();
            push_diag(
                diagnostics,
                DiagnosticSeverity::Error,
                E_AG_ZERO_TIME_TRANSITION_CYCLE,
                asset_id,
                format!("{loc}.transitions"),
                format!(
                    "zero-time unconditional transition cycle detected across states: [{}]",
                    names.join(", ")
                ),
            );
        }
    }
}

/// Runs Kahn's topological sort over `asset.nodes` to detect directed cycles in the Pose DAG.
/// Returns `true` when the Pose DAG is acyclic.
fn validate_pose_dag_acyclic(
    asset: &AnimGraphAsset,
    diagnostics: &mut Vec<GraphDiagnostic>,
) -> bool {
    let mut in_degree: BTreeMap<&str, usize> = BTreeMap::new();
    let mut dependents: BTreeMap<&str, Vec<&str>> = BTreeMap::new();

    for node_id in asset.nodes.keys() {
        in_degree.insert(node_id.as_str(), 0);
        dependents.insert(node_id.as_str(), Vec::new());
    }

    let mut deps_buf = Vec::new();
    for (node_id, node) in &asset.nodes {
        deps_buf.clear();
        node.direct_node_deps(&mut deps_buf);
        let mut unique_deps: BTreeSet<&str> = BTreeSet::new();
        for dep in &deps_buf {
            if let Some((dep_key, _)) = asset.nodes.get_key_value(dep.as_str()) {
                unique_deps.insert(dep_key.as_str());
            }
        }
        for dep_key in unique_deps {
            if let Some(deg) = in_degree.get_mut(node_id.as_str()) {
                *deg += 1;
            }
            if let Some(list) = dependents.get_mut(dep_key) {
                list.push(node_id.as_str());
            }
        }
    }

    let mut ready: BTreeSet<&str> = in_degree
        .iter()
        .filter_map(|(&node_id, &deg)| (deg == 0).then_some(node_id))
        .collect();

    let mut visited = 0_usize;
    while let Some(node_id) = ready.pop_first() {
        visited += 1;
        if let Some(parents) = dependents.get(node_id) {
            for &parent in parents {
                if let Some(deg) = in_degree.get_mut(parent) {
                    *deg = deg.saturating_sub(1);
                    if *deg == 0 {
                        ready.insert(parent);
                    }
                }
            }
        }
    }

    if visited < asset.nodes.len() {
        let cycle_nodes: Vec<&str> = in_degree
            .iter()
            .filter_map(|(&node_id, &deg)| (deg > 0).then_some(node_id))
            .collect();
        push_diag(
            diagnostics,
            DiagnosticSeverity::Error,
            E_AG_POSE_DAG_CYCLE,
            asset.graph_id.as_str(),
            "nodes",
            format!(
                "Pose DAG cycle detected involving nodes: [{}]",
                cycle_nodes.join(", ")
            ),
        );
        return false;
    }

    true
}

fn validate_sub_state_machine_depth(
    asset: &AnimGraphAsset,
    diagnostics: &mut Vec<GraphDiagnostic>,
) {
    let mut memo: BTreeMap<&str, usize> = BTreeMap::new();
    let mut max_depth = 0_usize;

    for node_id in asset.nodes.keys() {
        let depth = compute_sm_depth(asset, node_id.as_str(), &mut memo);
        if depth > max_depth {
            max_depth = depth;
        }
    }

    if max_depth > MAX_SUB_STATE_MACHINE_DEPTH {
        push_diag(
            diagnostics,
            DiagnosticSeverity::Error,
            E_AG_DEPTH_OR_BUDGET_EXCEEDED,
            asset.graph_id.as_str(),
            "nodes",
            format!(
                "nested StateMachine depth {max_depth} exceeds MAX_SUB_STATE_MACHINE_DEPTH ({MAX_SUB_STATE_MACHINE_DEPTH})"
            ),
        );
    }
}

fn compute_sm_depth<'a>(
    asset: &'a AnimGraphAsset,
    node_id: &'a str,
    memo: &mut BTreeMap<&'a str, usize>,
) -> usize {
    if let Some(&cached) = memo.get(node_id) {
        return cached;
    }
    let Some(node) = asset.nodes.get(node_id) else {
        return 0;
    };

    let mut deps = Vec::new();
    node.direct_node_deps(&mut deps);
    let mut child_max = 0_usize;
    for dep in &deps {
        if let Some((dep_key, _)) = asset.nodes.get_key_value(dep.as_str()) {
            let child_depth = compute_sm_depth(asset, dep_key.as_str(), memo);
            if child_depth > child_max {
                child_max = child_depth;
            }
        }
    }

    let self_contrib = usize::from(matches!(node, PoseNodeDef::StateMachine(_)));
    let total = self_contrib + child_max;
    memo.insert(node_id, total);
    total
}

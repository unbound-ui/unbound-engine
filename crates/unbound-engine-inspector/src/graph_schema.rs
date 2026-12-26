use std::collections::{BTreeMap, BTreeSet, VecDeque};

use ron::ser::PrettyConfig;
use serde::{Deserialize, Serialize};
use unbound_engine_core::{Blake3Hasher, canonical_f32_bits, hash_to_hex};

use crate::error::InspectorError;

/// Supported schema version for `.animgraph.ron` documents.
pub const ANIM_GRAPH_SCHEMA_VERSION: u32 = 1;

/// Supported schema version for `.eventbp.ron` documents.
pub const EVENT_BLUEPRINT_SCHEMA_VERSION: u32 = 1;

/// Domain separation prefix for `AnimGraphDocument::graph_structure_hash`.
pub const ANIM_GRAPH_STRUCTURE_HASH_DOMAIN: &str = "unbound.animgraph.structure.v1:";

/// Domain separation prefix for `EventBlueprintDocument::structure_hash`.
pub const EVENT_BLUEPRINT_STRUCTURE_HASH_DOMAIN: &str = "unbound.eventbp.structure.v1:";

/// Maximum allowed nesting depth of `StateMachine` / `SubStateMachine`.
pub const MAX_SUB_STATE_MACHINE_DEPTH: usize = 8;

/// Maximum allowed depth of condition ASTs.
pub const MAX_COND_EXPR_DEPTH: usize = 16;

/// Maximum allowed actions per `EventBlueprintRuleDoc`.
pub const BP_MAX_ACTIONS_PER_RULE: usize = 32;

pub const E_AG_SCHEMA_VERSION: &str = "E_AG_SCHEMA_VERSION";
pub const E_AG_DANGLING_REF: &str = "E_AG_DANGLING_REF";
pub const E_AG_POSE_DAG_CYCLE: &str = "E_AG_POSE_DAG_CYCLE";
pub const E_AG_ZERO_TIME_TRANSITION_CYCLE: &str = "E_AG_ZERO_TIME_TRANSITION_CYCLE";
pub const E_AG_PARAM_TYPE_MISMATCH: &str = "E_AG_PARAM_TYPE_MISMATCH";
pub const E_AG_NON_FINITE_FLOAT: &str = "E_AG_NON_FINITE_FLOAT";
pub const E_AG_DEPTH_OR_BUDGET_EXCEEDED: &str = "E_AG_DEPTH_OR_BUDGET_EXCEEDED";
pub const W_AG_UNREACHABLE_STATE: &str = "W_AG_UNREACHABLE_STATE";
pub const W_AG_AMBIGUOUS_PRIORITY: &str = "W_AG_AMBIGUOUS_PRIORITY";

pub const E_BP_SCHEMA_VERSION: &str = "E_BP_SCHEMA_VERSION";
pub const E_BP_DUPLICATE_RULE_ID: &str = "E_BP_DUPLICATE_RULE_ID";
pub const E_BP_INVALID_ACTION_TARGET: &str = "E_BP_INVALID_ACTION_TARGET";
pub const E_BP_DEPTH_OR_BUDGET_EXCEEDED: &str = "E_BP_DEPTH_OR_BUDGET_EXCEEDED";
pub const E_BP_NON_FINITE_FLOAT: &str = "E_BP_NON_FINITE_FLOAT";
pub const E_BP_STATIC_FEEDBACK_LOOP: &str = "E_BP_STATIC_FEEDBACK_LOOP";
pub const W_BP_CASCADE_BUDGET_EXCEEDED: &str = "W_BP_CASCADE_BUDGET_EXCEEDED";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GraphDiagnosticSeverity {
    Error,
    Warning,
    Info,
}

impl GraphDiagnosticSeverity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warning => "warning",
            Self::Info => "info",
        }
    }

    #[must_use]
    const fn sort_rank(self) -> u8 {
        match self {
            Self::Error => 0,
            Self::Warning => 1,
            Self::Info => 2,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphDiagnostic {
    pub severity: GraphDiagnosticSeverity,
    pub code: String,
    pub asset_id: String,
    pub location: String,
    pub message: String,
}

impl GraphDiagnostic {
    #[must_use]
    pub fn new(
        severity: GraphDiagnosticSeverity,
        code: impl Into<String>,
        asset_id: impl Into<String>,
        location: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            severity,
            code: code.into(),
            asset_id: asset_id.into(),
            location: location.into(),
            message: message.into(),
        }
    }
}

pub fn sort_diagnostics_deterministically(diagnostics: &mut [GraphDiagnostic]) {
    diagnostics.sort_by(|a, b| {
        (
            a.severity.sort_rank(),
            a.code.as_str(),
            a.asset_id.as_str(),
            a.location.as_str(),
            a.message.as_str(),
        )
            .cmp(&(
                b.severity.sort_rank(),
                b.code.as_str(),
                b.asset_id.as_str(),
                b.location.as_str(),
                b.message.as_str(),
            ))
    });
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GraphAssetKind {
    AnimGraph,
    EventBlueprint,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphValidationSummary {
    pub asset_kind: GraphAssetKind,
    pub asset_id: Option<String>,
    pub structure_hash: Option<String>,
    pub valid: bool,
    pub error_count: usize,
    pub warning_count: usize,
    pub diagnostics: Vec<GraphDiagnostic>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum AnimParamKindDoc {
    Bool,
    Int,
    Float,
    Vec2,
    Trigger,
}

impl AnimParamKindDoc {
    #[must_use]
    const fn hash_tag(self) -> u32 {
        match self {
            Self::Bool => 1,
            Self::Int => 2,
            Self::Float => 3,
            Self::Vec2 => 4,
            Self::Trigger => 5,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub enum AnimParamValueDoc {
    Bool(bool),
    Int(i64),
    Float(f32),
    Vec2(f32, f32),
    Trigger(bool),
}

impl AnimParamValueDoc {
    #[must_use]
    pub const fn kind(self) -> AnimParamKindDoc {
        match self {
            Self::Bool(_) => AnimParamKindDoc::Bool,
            Self::Int(_) => AnimParamKindDoc::Int,
            Self::Float(_) => AnimParamKindDoc::Float,
            Self::Vec2(_, _) => AnimParamKindDoc::Vec2,
            Self::Trigger(_) => AnimParamKindDoc::Trigger,
        }
    }

    #[must_use]
    pub fn is_finite(self) -> bool {
        match self {
            Self::Float(v) => v.is_finite(),
            Self::Vec2(x, y) => x.is_finite() && y.is_finite(),
            Self::Bool(_) | Self::Int(_) | Self::Trigger(_) => true,
        }
    }

    #[must_use]
    pub fn sanitized(self) -> Self {
        match self {
            Self::Float(v) => Self::Float(sanitize_signed_f32(v)),
            Self::Vec2(x, y) => Self::Vec2(sanitize_signed_f32(x), sanitize_signed_f32(y)),
            other => other,
        }
    }

    fn write_hash(self, hasher: &mut Blake3Hasher) {
        hasher.write_u32(self.kind().hash_tag());
        match self {
            Self::Bool(b) | Self::Trigger(b) => hasher.write_bool(b),
            Self::Int(v) => hasher.write_i64(v),
            Self::Float(v) => hasher.write_u32(canonical_f32_bits(v)),
            Self::Vec2(x, y) => {
                hasher.write_u32(canonical_f32_bits(x));
                hasher.write_u32(canonical_f32_bits(y));
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum CompareOpDoc {
    Equal,
    NotEqual,
    Greater,
    GreaterOrEqual,
    Less,
    LessOrEqual,
}

impl CompareOpDoc {
    #[must_use]
    const fn hash_tag(self) -> u32 {
        match self {
            Self::Equal => 1,
            Self::NotEqual => 2,
            Self::Greater => 3,
            Self::GreaterOrEqual => 4,
            Self::Less => 5,
            Self::LessOrEqual => 6,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BoneMaskDoc {
    pub include_bones: Vec<String>,
    pub exclude_bones: Vec<String>,
    pub default_weight: f32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnimParamDoc {
    pub kind: AnimParamKindDoc,
    pub default: AnimParamValueDoc,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum BlackboardConversionDoc {
    ExactBool,
    ExactI64,
    F64ToF32Clamp { min: f32, max: f32 },
    ExactVec2,
}

impl BlackboardConversionDoc {
    #[must_use]
    const fn target_kind(&self) -> AnimParamKindDoc {
        match self {
            Self::ExactBool => AnimParamKindDoc::Bool,
            Self::ExactI64 => AnimParamKindDoc::Int,
            Self::F64ToF32Clamp { .. } => AnimParamKindDoc::Float,
            Self::ExactVec2 => AnimParamKindDoc::Vec2,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlackboardParamBindingDoc {
    pub blackboard_key: String,
    pub target_param: String,
    pub conversion: BlackboardConversionDoc,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LayerBlendModeDoc {
    Override,
    Additive,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum StateEventPayloadDoc {
    None,
    Tag(String),
    Int(i64),
    Float(f32),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StateEventEmitDoc {
    pub event_id: String,
    pub payload: StateEventPayloadDoc,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Blend1DSampleDoc {
    pub clip_key: String,
    pub threshold: f32,
    pub speed: f32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Blend2DSampleDoc {
    pub clip_key: String,
    pub position: [f32; 2],
    pub speed: f32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum TransitionConditionDoc {
    Always,
    ParamCmp {
        param: String,
        op: CompareOpDoc,
        rhs: AnimParamValueDoc,
    },
    TriggerFired(String),
    NormalizedTimeReached(f32),
    NotifyActive {
        notify_name: String,
    },
    Not(Box<TransitionConditionDoc>),
    And(Vec<TransitionConditionDoc>),
    Or(Vec<TransitionConditionDoc>),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraphTransitionDoc {
    pub rule_id: String,
    pub from: Option<String>,
    pub to: String,
    pub priority: i32,
    pub crossfade_sec: f32,
    pub exit_time: Option<f32>,
    pub interruptible: bool,
    pub allow_self_transition: bool,
    pub condition: TransitionConditionDoc,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnimGraphStateDoc {
    pub pose_node: String,
    pub looping: bool,
    pub speed: f32,
    pub enter_events: Vec<StateEventEmitDoc>,
    pub exit_events: Vec<StateEventEmitDoc>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StateMachineDoc {
    pub entry_state: String,
    pub min_transition_interval_sec: f32,
    pub states: BTreeMap<String, AnimGraphStateDoc>,
    pub transitions: Vec<GraphTransitionDoc>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum PoseNodeDoc {
    ClipPlayer {
        clip_key: String,
        looping: bool,
        speed: f32,
    },
    Blend1D {
        param: String,
        samples: Vec<Blend1DSampleDoc>,
    },
    Blend2D {
        param: String,
        samples: Vec<Blend2DSampleDoc>,
    },
    StateMachine(StateMachineDoc),
    SubStateMachine {
        machine_node: String,
    },
    LayeredBlendPerBone {
        base: String,
        overlay: String,
        mask_key: String,
        blend_mode: LayerBlendModeDoc,
        weight_param: Option<String>,
        weight_literal: f32,
    },
    AdditiveBlend {
        base: String,
        additive: String,
        weight_param: Option<String>,
        weight_literal: f32,
    },
    TwoBoneIk {
        source: String,
        root_bone: String,
        mid_bone: String,
        end_bone: String,
        target_param: String,
        weight: f32,
    },
    PoseCache {
        source: String,
    },
    OutputPose {
        source: String,
    },
}

/// Pure-data `.animgraph.ron` document used by the non-3D editor and `live_ctl`.
///
/// `editor_layout` stores view-only node coordinates and is strictly excluded from
/// `graph_structure_hash()`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename = "AnimGraphAssetDef", deny_unknown_fields)]
pub struct AnimGraphDocument {
    pub schema_version: u32,
    pub graph_id: String,
    pub skeleton_ref: String,
    pub clips: BTreeMap<String, String>,
    pub bone_masks: BTreeMap<String, BoneMaskDoc>,
    pub parameters: BTreeMap<String, AnimParamDoc>,
    pub blackboard_bindings: Vec<BlackboardParamBindingDoc>,
    pub root_node: String,
    pub nodes: BTreeMap<String, PoseNodeDoc>,
    pub editor_layout: Option<BTreeMap<String, [f32; 2]>>,
}

impl AnimGraphDocument {
    #[must_use]
    pub fn new(
        graph_id: impl Into<String>,
        skeleton_ref: impl Into<String>,
        root_node: impl Into<String>,
    ) -> Self {
        Self {
            schema_version: ANIM_GRAPH_SCHEMA_VERSION,
            graph_id: graph_id.into(),
            skeleton_ref: skeleton_ref.into(),
            clips: BTreeMap::new(),
            bone_masks: BTreeMap::new(),
            parameters: BTreeMap::new(),
            blackboard_bindings: Vec::new(),
            root_node: root_node.into(),
            nodes: BTreeMap::new(),
            editor_layout: None,
        }
    }

    pub fn from_ron(input: &str) -> Result<Self, InspectorError> {
        ron::from_str(input).map_err(|err| InspectorError::Serialization {
            format: "ron",
            message: err.to_string(),
        })
    }

    pub fn to_canonical_ron(&self) -> Result<String, InspectorError> {
        let config = PrettyConfig::new()
            .new_line("\n")
            .struct_names(true)
            .separate_tuple_members(true)
            .enumerate_arrays(false);
        ron::ser::to_string_pretty(self, config).map_err(|err| InspectorError::Serialization {
            format: "ron",
            message: err.to_string(),
        })
    }

    /// Computes the deterministic BLAKE3 structure hash excluding `editor_layout`.
    #[must_use]
    pub fn graph_structure_hash(&self) -> [u8; 32] {
        let mut h = Blake3Hasher::new();
        h.write_bytes(ANIM_GRAPH_STRUCTURE_HASH_DOMAIN.as_bytes());
        h.write_u32(self.schema_version);
        h.write_str(&self.graph_id);
        h.write_str(&self.skeleton_ref);
        h.write_str(&self.root_node);

        h.write_u64(self.clips.len() as u64);
        for (k, v) in &self.clips {
            h.write_str(k);
            h.write_str(v);
        }

        h.write_u64(self.bone_masks.len() as u64);
        for (k, mask) in &self.bone_masks {
            h.write_str(k);
            h.write_u64(mask.include_bones.len() as u64);
            for b in &mask.include_bones {
                h.write_str(b);
            }
            h.write_u64(mask.exclude_bones.len() as u64);
            for b in &mask.exclude_bones {
                h.write_str(b);
            }
            h.write_u32(canonical_f32_bits(mask.default_weight));
        }

        h.write_u64(self.parameters.len() as u64);
        for (name, param) in &self.parameters {
            h.write_str(name);
            h.write_u32(param.kind.hash_tag());
            param.default.write_hash(&mut h);
        }

        h.write_u64(self.blackboard_bindings.len() as u64);
        for binding in &self.blackboard_bindings {
            h.write_str(&binding.blackboard_key);
            h.write_str(&binding.target_param);
            match binding.conversion {
                BlackboardConversionDoc::ExactBool => h.write_u32(1),
                BlackboardConversionDoc::ExactI64 => h.write_u32(2),
                BlackboardConversionDoc::F64ToF32Clamp { min, max } => {
                    h.write_u32(3);
                    h.write_u32(canonical_f32_bits(min));
                    h.write_u32(canonical_f32_bits(max));
                }
                BlackboardConversionDoc::ExactVec2 => h.write_u32(4),
            }
        }

        h.write_u64(self.nodes.len() as u64);
        for (node_id, node) in &self.nodes {
            h.write_str(node_id);
            hash_pose_node(node, &mut h);
        }

        h.finalize()
    }

    #[must_use]
    pub fn graph_structure_hash_hex(&self) -> String {
        hash_to_hex(&self.graph_structure_hash())
    }

    /// Runs full static validation and returns deterministically sorted diagnostics.
    #[must_use]
    pub fn validate(&self) -> Vec<GraphDiagnostic> {
        let mut diagnostics = Vec::new();
        let asset_id = self.graph_id.as_str();

        if self.schema_version != ANIM_GRAPH_SCHEMA_VERSION {
            diagnostics.push(GraphDiagnostic::new(
                GraphDiagnosticSeverity::Error,
                E_AG_SCHEMA_VERSION,
                asset_id,
                "schema_version",
                format!(
                    "unsupported schema_version {} (expected {ANIM_GRAPH_SCHEMA_VERSION})",
                    self.schema_version
                ),
            ));
        }

        if !self.nodes.contains_key(&self.root_node) {
            diagnostics.push(GraphDiagnostic::new(
                GraphDiagnosticSeverity::Error,
                E_AG_DANGLING_REF,
                asset_id,
                "root_node",
                format!("root_node `{}` does not exist in nodes", self.root_node),
            ));
        }

        for (mask_key, mask) in &self.bone_masks {
            if !mask.default_weight.is_finite()
                || mask.default_weight < 0.0
                || mask.default_weight > 1.0
            {
                diagnostics.push(GraphDiagnostic::new(
                    GraphDiagnosticSeverity::Error,
                    E_AG_NON_FINITE_FLOAT,
                    asset_id,
                    format!("bone_masks.{mask_key}.default_weight"),
                    format!(
                        "bone mask default_weight {} must be finite and within [0.0, 1.0]",
                        mask.default_weight
                    ),
                ));
            }
        }

        for (param_name, param_def) in &self.parameters {
            if param_def.default.kind() != param_def.kind {
                diagnostics.push(GraphDiagnostic::new(
                    GraphDiagnosticSeverity::Error,
                    E_AG_PARAM_TYPE_MISMATCH,
                    asset_id,
                    format!("parameters.{param_name}"),
                    format!(
                        "parameter `{param_name}` kind {:?} mismatches default {:?}",
                        param_def.kind,
                        param_def.default.kind()
                    ),
                ));
            }
            if !param_def.default.is_finite() {
                diagnostics.push(GraphDiagnostic::new(
                    GraphDiagnosticSeverity::Error,
                    E_AG_NON_FINITE_FLOAT,
                    asset_id,
                    format!("parameters.{param_name}"),
                    format!("parameter `{param_name}` default contains non-finite float"),
                ));
            }
        }

        for (idx, binding) in self.blackboard_bindings.iter().enumerate() {
            let loc = format!("blackboard_bindings[{idx}]");
            if let BlackboardConversionDoc::F64ToF32Clamp { min, max } = binding.conversion
                && (!min.is_finite() || !max.is_finite() || min > max)
            {
                diagnostics.push(GraphDiagnostic::new(
                    GraphDiagnosticSeverity::Error,
                    E_AG_NON_FINITE_FLOAT,
                    asset_id,
                    &loc,
                    format!("invalid clamp range [{min}, {max}]"),
                ));
            }
            match self.parameters.get(&binding.target_param) {
                None => diagnostics.push(GraphDiagnostic::new(
                    GraphDiagnosticSeverity::Error,
                    E_AG_DANGLING_REF,
                    asset_id,
                    &loc,
                    format!(
                        "blackboard binding targets unknown parameter `{}`",
                        binding.target_param
                    ),
                )),
                Some(param_def) => {
                    if param_def.kind != binding.conversion.target_kind() {
                        diagnostics.push(GraphDiagnostic::new(
                            GraphDiagnosticSeverity::Error,
                            E_AG_PARAM_TYPE_MISMATCH,
                            asset_id,
                            &loc,
                            format!(
                                "blackboard conversion yields {:?} but parameter `{}` is {:?}",
                                binding.conversion.target_kind(),
                                binding.target_param,
                                param_def.kind
                            ),
                        ));
                    }
                }
            }
        }

        for (node_id, node) in &self.nodes {
            validate_pose_node(self, node_id, node, &mut diagnostics);
        }

        check_pose_dag_cycles(self, &mut diagnostics);
        check_sub_state_machine_depth(self, &mut diagnostics);

        sort_diagnostics_deterministically(&mut diagnostics);
        diagnostics
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AnimEventPhaseFilterDoc {
    Any,
    InstantOnly,
    BeginOnly,
    TickOnly,
    EndOnly,
    InstantOrBegin,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GameplayTagChangeDoc {
    Added,
    Removed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GameplayTagOpDoc {
    Add,
    Remove,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum EventTriggerDoc {
    OnAnimEvent {
        event_id: String,
        phase_filter: AnimEventPhaseFilterDoc,
    },
    OnAnimStateEnter {
        machine_id: String,
        state_id: String,
    },
    OnAnimStateExit {
        machine_id: String,
        state_id: String,
    },
    OnBlackboardChanged {
        key: String,
    },
    OnBtSignal {
        signal_id: String,
    },
    OnGameplayTagChanged {
        tag: String,
        change: GameplayTagChangeDoc,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum BpBlackboardLiteralDoc {
    Bool(bool),
    I64(i64),
    U64(u64),
    F64(f64),
    Text(String),
    Tag(String),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum BpBlackboardWriteDoc {
    Literal(BpBlackboardLiteralDoc),
    CurrentSimTick,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum BpConditionDoc {
    Always,
    HasGameplayTag(String),
    BlackboardCmp {
        key: String,
        op: CompareOpDoc,
        rhs: BpBlackboardLiteralDoc,
    },
    AnimParamCmp {
        param: String,
        op: CompareOpDoc,
        rhs: AnimParamValueDoc,
    },
    PayloadTagEquals(String),
    PayloadIntCmp {
        op: CompareOpDoc,
        rhs: i64,
    },
    Not(Box<BpConditionDoc>),
    And(Vec<BpConditionDoc>),
    Or(Vec<BpConditionDoc>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AudioBusDoc {
    Master,
    Music,
    Sfx,
    Voice,
    Ambient,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum BpActionDoc {
    PlayAudio {
        cue_id: String,
        bus: AudioBusDoc,
        spatial_from_entity: bool,
        volume_scale: f32,
        pitch: f32,
    },
    TriggerHaptic {
        low_frequency: f32,
        high_frequency: f32,
        duration_ticks: u32,
    },
    ApplyImpulse {
        impulse: (f32, f32, f32),
        use_entity_forward: bool,
    },
    RecordTelemetry {
        metric_id: String,
    },
    SetAnimParam {
        param: String,
        value: AnimParamValueDoc,
    },
    FireAnimTrigger {
        param: String,
    },
    WriteBlackboard {
        key: String,
        value: BpBlackboardWriteDoc,
    },
    ModifyGameplayTag {
        op: GameplayTagOpDoc,
        tag: String,
    },
    EmitBtSignal {
        signal_id: String,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename = "EventBlueprintRuleDef", deny_unknown_fields)]
pub struct EventBlueprintRuleDoc {
    pub rule_id: String,
    pub priority: i32,
    pub trigger: EventTriggerDoc,
    pub guard: BpConditionDoc,
    pub cooldown_ticks: u32,
    pub actions: Vec<BpActionDoc>,
}

/// Pure-data `.eventbp.ron` document used by the non-3D editor and `live_ctl`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename = "EventBlueprintAssetDef", deny_unknown_fields)]
pub struct EventBlueprintDocument {
    pub schema_version: u32,
    pub blueprint_id: String,
    pub rules: Vec<EventBlueprintRuleDoc>,
    #[serde(default)]
    pub editor_layout: Option<BTreeMap<String, [f32; 2]>>,
}

impl EventBlueprintDocument {
    #[must_use]
    pub fn new(blueprint_id: impl Into<String>) -> Self {
        Self {
            schema_version: EVENT_BLUEPRINT_SCHEMA_VERSION,
            blueprint_id: blueprint_id.into(),
            rules: Vec::new(),
            editor_layout: None,
        }
    }

    pub fn from_ron(input: &str) -> Result<Self, InspectorError> {
        ron::from_str(input).map_err(|err| InspectorError::Serialization {
            format: "ron",
            message: err.to_string(),
        })
    }

    pub fn to_canonical_ron(&self) -> Result<String, InspectorError> {
        let config = PrettyConfig::new()
            .new_line("\n")
            .struct_names(true)
            .separate_tuple_members(true)
            .enumerate_arrays(false);
        ron::ser::to_string_pretty(self, config).map_err(|err| InspectorError::Serialization {
            format: "ron",
            message: err.to_string(),
        })
    }

    /// Computes deterministic BLAKE3 structure hash excluding `editor_layout`.
    #[must_use]
    pub fn structure_hash(&self) -> [u8; 32] {
        let mut h = Blake3Hasher::new();
        h.write_bytes(EVENT_BLUEPRINT_STRUCTURE_HASH_DOMAIN.as_bytes());
        h.write_u32(self.schema_version);
        h.write_str(&self.blueprint_id);
        let mut sorted_rules = self.rules.clone();
        sorted_rules.sort_by(|a, b| {
            b.priority
                .cmp(&a.priority)
                .then_with(|| a.rule_id.cmp(&b.rule_id))
        });
        h.write_u64(sorted_rules.len() as u64);
        for rule in &sorted_rules {
            h.write_str(&rule.rule_id);
            h.write_i32(rule.priority);
            h.write_u32(rule.cooldown_ticks);
            if let Ok(encoded) = serde_json::to_string(&(&rule.trigger, &rule.guard, &rule.actions))
            {
                h.write_str(&encoded);
            }
        }
        h.finalize()
    }

    #[must_use]
    pub fn structure_hash_hex(&self) -> String {
        hash_to_hex(&self.structure_hash())
    }

    #[must_use]
    pub fn validate(&self) -> Vec<GraphDiagnostic> {
        let mut diagnostics = Vec::new();
        let asset_id = self.blueprint_id.as_str();

        if self.schema_version != EVENT_BLUEPRINT_SCHEMA_VERSION {
            diagnostics.push(GraphDiagnostic::new(
                GraphDiagnosticSeverity::Error,
                E_BP_SCHEMA_VERSION,
                asset_id,
                "schema_version",
                format!(
                    "unsupported schema_version {} (expected {EVENT_BLUEPRINT_SCHEMA_VERSION})",
                    self.schema_version
                ),
            ));
        }

        let mut seen_rule_ids = BTreeSet::new();
        for (idx, rule) in self.rules.iter().enumerate() {
            let loc = format!("rules[{}]({})", idx, rule.rule_id);
            if rule.rule_id.trim().is_empty() {
                diagnostics.push(GraphDiagnostic::new(
                    GraphDiagnosticSeverity::Error,
                    E_BP_INVALID_ACTION_TARGET,
                    asset_id,
                    &loc,
                    "rule_id must not be empty",
                ));
            } else if !seen_rule_ids.insert(rule.rule_id.as_str()) {
                diagnostics.push(GraphDiagnostic::new(
                    GraphDiagnosticSeverity::Error,
                    E_BP_DUPLICATE_RULE_ID,
                    asset_id,
                    &loc,
                    format!("duplicate rule_id `{}`", rule.rule_id),
                ));
            }

            if rule.actions.len() > BP_MAX_ACTIONS_PER_RULE {
                diagnostics.push(GraphDiagnostic::new(
                    GraphDiagnosticSeverity::Error,
                    E_BP_DEPTH_OR_BUDGET_EXCEEDED,
                    asset_id,
                    &loc,
                    format!(
                        "rule `{}` has {} actions (max {BP_MAX_ACTIONS_PER_RULE})",
                        rule.rule_id,
                        rule.actions.len()
                    ),
                ));
            }

            validate_bp_trigger(asset_id, &loc, &rule.trigger, &mut diagnostics);
            validate_bp_condition(asset_id, &loc, &rule.guard, 1, &mut diagnostics);

            for (a_idx, action) in rule.actions.iter().enumerate() {
                let a_loc = format!("{loc}.actions[{a_idx}]");
                validate_bp_action(asset_id, &a_loc, action, &mut diagnostics);
            }

            // Static zero-cooldown self-feedback loop detection.
            if rule.cooldown_ticks == 0 && is_static_feedback_loop(rule) {
                diagnostics.push(GraphDiagnostic::new(
                    GraphDiagnosticSeverity::Error,
                    E_BP_STATIC_FEEDBACK_LOOP,
                    asset_id,
                    &loc,
                    format!(
                        "rule `{}` forms a zero-cooldown static feedback loop",
                        rule.rule_id
                    ),
                ));
            }
        }

        sort_diagnostics_deterministically(&mut diagnostics);
        diagnostics
    }
}

#[must_use]
pub fn validate_anim_graph_ron(ron_source: &str) -> GraphValidationSummary {
    match AnimGraphDocument::from_ron(ron_source) {
        Ok(doc) => {
            let diagnostics = doc.validate();
            let error_count = diagnostics
                .iter()
                .filter(|d| d.severity == GraphDiagnosticSeverity::Error)
                .count();
            let warning_count = diagnostics
                .iter()
                .filter(|d| d.severity == GraphDiagnosticSeverity::Warning)
                .count();
            GraphValidationSummary {
                asset_kind: GraphAssetKind::AnimGraph,
                asset_id: Some(doc.graph_id.clone()),
                structure_hash: Some(doc.graph_structure_hash_hex()),
                valid: error_count == 0,
                error_count,
                warning_count,
                diagnostics,
            }
        }
        Err(err) => {
            let diagnostics = vec![GraphDiagnostic::new(
                GraphDiagnosticSeverity::Error,
                E_AG_SCHEMA_VERSION,
                "<parse_error>",
                "document",
                err.to_string(),
            )];
            GraphValidationSummary {
                asset_kind: GraphAssetKind::AnimGraph,
                asset_id: None,
                structure_hash: None,
                valid: false,
                error_count: 1,
                warning_count: 0,
                diagnostics,
            }
        }
    }
}

#[must_use]
pub fn validate_event_blueprint_ron(ron_source: &str) -> GraphValidationSummary {
    match EventBlueprintDocument::from_ron(ron_source) {
        Ok(doc) => {
            let diagnostics = doc.validate();
            let error_count = diagnostics
                .iter()
                .filter(|d| d.severity == GraphDiagnosticSeverity::Error)
                .count();
            let warning_count = diagnostics
                .iter()
                .filter(|d| d.severity == GraphDiagnosticSeverity::Warning)
                .count();
            GraphValidationSummary {
                asset_kind: GraphAssetKind::EventBlueprint,
                asset_id: Some(doc.blueprint_id.clone()),
                structure_hash: Some(doc.structure_hash_hex()),
                valid: error_count == 0,
                error_count,
                warning_count,
                diagnostics,
            }
        }
        Err(err) => {
            let diagnostics = vec![GraphDiagnostic::new(
                GraphDiagnosticSeverity::Error,
                E_BP_SCHEMA_VERSION,
                "<parse_error>",
                "document",
                err.to_string(),
            )];
            GraphValidationSummary {
                asset_kind: GraphAssetKind::EventBlueprint,
                asset_id: None,
                structure_hash: None,
                valid: false,
                error_count: 1,
                warning_count: 0,
                diagnostics,
            }
        }
    }
}

#[inline]
#[must_use]
pub fn sanitize_signed_f32(value: f32) -> f32 {
    if !value.is_finite() || value == 0.0 {
        0.0
    } else {
        value
    }
}

fn validate_pose_node(
    doc: &AnimGraphDocument,
    node_id: &str,
    node: &PoseNodeDoc,
    diagnostics: &mut Vec<GraphDiagnostic>,
) {
    let asset_id = doc.graph_id.as_str();
    let loc = format!("nodes.{node_id}");
    match node {
        PoseNodeDoc::ClipPlayer {
            clip_key, speed, ..
        } => {
            if !doc.clips.contains_key(clip_key) {
                diagnostics.push(GraphDiagnostic::new(
                    GraphDiagnosticSeverity::Error,
                    E_AG_DANGLING_REF,
                    asset_id,
                    &loc,
                    format!("ClipPlayer references unknown clip_key `{clip_key}`"),
                ));
            }
            if !speed.is_finite() || *speed < 0.0 {
                diagnostics.push(GraphDiagnostic::new(
                    GraphDiagnosticSeverity::Error,
                    E_AG_NON_FINITE_FLOAT,
                    asset_id,
                    format!("{loc}.speed"),
                    format!("ClipPlayer speed {speed} must be finite and non-negative"),
                ));
            }
        }
        PoseNodeDoc::Blend1D { param, samples } => {
            validate_param_kind(doc, &loc, param, AnimParamKindDoc::Float, diagnostics);
            for (idx, sample) in samples.iter().enumerate() {
                if !doc.clips.contains_key(&sample.clip_key) {
                    diagnostics.push(GraphDiagnostic::new(
                        GraphDiagnosticSeverity::Error,
                        E_AG_DANGLING_REF,
                        asset_id,
                        format!("{loc}.samples[{idx}]"),
                        format!(
                            "Blend1D sample references unknown clip `{}`",
                            sample.clip_key
                        ),
                    ));
                }
                if !sample.threshold.is_finite() || !sample.speed.is_finite() || sample.speed < 0.0
                {
                    diagnostics.push(GraphDiagnostic::new(
                        GraphDiagnosticSeverity::Error,
                        E_AG_NON_FINITE_FLOAT,
                        asset_id,
                        format!("{loc}.samples[{idx}]"),
                        "Blend1D sample threshold/speed must be finite (speed >= 0)",
                    ));
                }
            }
        }
        PoseNodeDoc::Blend2D { param, samples } => {
            validate_param_kind(doc, &loc, param, AnimParamKindDoc::Vec2, diagnostics);
            for (idx, sample) in samples.iter().enumerate() {
                if !doc.clips.contains_key(&sample.clip_key) {
                    diagnostics.push(GraphDiagnostic::new(
                        GraphDiagnosticSeverity::Error,
                        E_AG_DANGLING_REF,
                        asset_id,
                        format!("{loc}.samples[{idx}]"),
                        format!(
                            "Blend2D sample references unknown clip `{}`",
                            sample.clip_key
                        ),
                    ));
                }
                if !sample.position[0].is_finite()
                    || !sample.position[1].is_finite()
                    || !sample.speed.is_finite()
                    || sample.speed < 0.0
                {
                    diagnostics.push(GraphDiagnostic::new(
                        GraphDiagnosticSeverity::Error,
                        E_AG_NON_FINITE_FLOAT,
                        asset_id,
                        format!("{loc}.samples[{idx}]"),
                        "Blend2D sample position/speed must be finite (speed >= 0)",
                    ));
                }
            }
        }
        PoseNodeDoc::StateMachine(sm) => {
            validate_state_machine(doc, node_id, sm, diagnostics);
        }
        PoseNodeDoc::SubStateMachine { machine_node } => {
            if !doc.nodes.contains_key(machine_node) {
                diagnostics.push(GraphDiagnostic::new(
                    GraphDiagnosticSeverity::Error,
                    E_AG_DANGLING_REF,
                    asset_id,
                    &loc,
                    format!("SubStateMachine references unknown node `{machine_node}`"),
                ));
            }
        }
        PoseNodeDoc::LayeredBlendPerBone {
            base,
            overlay,
            mask_key,
            weight_param,
            weight_literal,
            ..
        } => {
            for (field, target) in [("base", base), ("overlay", overlay)] {
                if !doc.nodes.contains_key(target) {
                    diagnostics.push(GraphDiagnostic::new(
                        GraphDiagnosticSeverity::Error,
                        E_AG_DANGLING_REF,
                        asset_id,
                        format!("{loc}.{field}"),
                        format!("LayeredBlendPerBone {field} references unknown node `{target}`"),
                    ));
                }
            }
            if !doc.bone_masks.contains_key(mask_key) {
                diagnostics.push(GraphDiagnostic::new(
                    GraphDiagnosticSeverity::Error,
                    E_AG_DANGLING_REF,
                    asset_id,
                    format!("{loc}.mask_key"),
                    format!("LayeredBlendPerBone references unknown bone_mask `{mask_key}`"),
                ));
            }
            if let Some(p) = weight_param {
                validate_param_kind(doc, &loc, p, AnimParamKindDoc::Float, diagnostics);
            }
            if !weight_literal.is_finite() || *weight_literal < 0.0 || *weight_literal > 1.0 {
                diagnostics.push(GraphDiagnostic::new(
                    GraphDiagnosticSeverity::Error,
                    E_AG_NON_FINITE_FLOAT,
                    asset_id,
                    format!("{loc}.weight_literal"),
                    format!("weight_literal {weight_literal} must be finite and in [0.0, 1.0]"),
                ));
            }
        }
        PoseNodeDoc::AdditiveBlend {
            base,
            additive,
            weight_param,
            weight_literal,
        } => {
            for (field, target) in [("base", base), ("additive", additive)] {
                if !doc.nodes.contains_key(target) {
                    diagnostics.push(GraphDiagnostic::new(
                        GraphDiagnosticSeverity::Error,
                        E_AG_DANGLING_REF,
                        asset_id,
                        format!("{loc}.{field}"),
                        format!("AdditiveBlend {field} references unknown node `{target}`"),
                    ));
                }
            }
            if let Some(p) = weight_param {
                validate_param_kind(doc, &loc, p, AnimParamKindDoc::Float, diagnostics);
            }
            if !weight_literal.is_finite() || *weight_literal < 0.0 || *weight_literal > 1.0 {
                diagnostics.push(GraphDiagnostic::new(
                    GraphDiagnosticSeverity::Error,
                    E_AG_NON_FINITE_FLOAT,
                    asset_id,
                    format!("{loc}.weight_literal"),
                    format!("weight_literal {weight_literal} must be finite and in [0.0, 1.0]"),
                ));
            }
        }
        PoseNodeDoc::TwoBoneIk {
            source,
            target_param,
            weight,
            ..
        } => {
            if !doc.nodes.contains_key(source) {
                diagnostics.push(GraphDiagnostic::new(
                    GraphDiagnosticSeverity::Error,
                    E_AG_DANGLING_REF,
                    asset_id,
                    format!("{loc}.source"),
                    format!("TwoBoneIk references unknown source node `{source}`"),
                ));
            }
            if !doc.parameters.contains_key(target_param) {
                diagnostics.push(GraphDiagnostic::new(
                    GraphDiagnosticSeverity::Error,
                    E_AG_DANGLING_REF,
                    asset_id,
                    format!("{loc}.target_param"),
                    format!("TwoBoneIk references unknown target_param `{target_param}`"),
                ));
            }
            if !weight.is_finite() || *weight < 0.0 || *weight > 1.0 {
                diagnostics.push(GraphDiagnostic::new(
                    GraphDiagnosticSeverity::Error,
                    E_AG_NON_FINITE_FLOAT,
                    asset_id,
                    format!("{loc}.weight"),
                    format!("TwoBoneIk weight {weight} must be finite and in [0.0, 1.0]"),
                ));
            }
        }
        PoseNodeDoc::PoseCache { source } | PoseNodeDoc::OutputPose { source } => {
            if !doc.nodes.contains_key(source) {
                diagnostics.push(GraphDiagnostic::new(
                    GraphDiagnosticSeverity::Error,
                    E_AG_DANGLING_REF,
                    asset_id,
                    format!("{loc}.source"),
                    format!("node `{node_id}` references unknown source node `{source}`"),
                ));
            }
        }
    }
}

fn validate_param_kind(
    doc: &AnimGraphDocument,
    loc: &str,
    param: &str,
    expected: AnimParamKindDoc,
    diagnostics: &mut Vec<GraphDiagnostic>,
) {
    match doc.parameters.get(param) {
        None => diagnostics.push(GraphDiagnostic::new(
            GraphDiagnosticSeverity::Error,
            E_AG_DANGLING_REF,
            doc.graph_id.as_str(),
            loc,
            format!("references unknown parameter `{param}`"),
        )),
        Some(def) if def.kind != expected => diagnostics.push(GraphDiagnostic::new(
            GraphDiagnosticSeverity::Error,
            E_AG_PARAM_TYPE_MISMATCH,
            doc.graph_id.as_str(),
            loc,
            format!(
                "parameter `{param}` has kind {:?}, expected {expected:?}",
                def.kind
            ),
        )),
        Some(_) => {}
    }
}

fn validate_state_machine(
    doc: &AnimGraphDocument,
    node_id: &str,
    sm: &StateMachineDoc,
    diagnostics: &mut Vec<GraphDiagnostic>,
) {
    let asset_id = doc.graph_id.as_str();
    let loc = format!("nodes.{node_id}");

    if !sm.min_transition_interval_sec.is_finite() || sm.min_transition_interval_sec < 0.0 {
        diagnostics.push(GraphDiagnostic::new(
            GraphDiagnosticSeverity::Error,
            E_AG_NON_FINITE_FLOAT,
            asset_id,
            format!("{loc}.min_transition_interval_sec"),
            "min_transition_interval_sec must be finite and non-negative",
        ));
    }

    if !sm.states.contains_key(&sm.entry_state) {
        diagnostics.push(GraphDiagnostic::new(
            GraphDiagnosticSeverity::Error,
            E_AG_DANGLING_REF,
            asset_id,
            format!("{loc}.entry_state"),
            format!("entry_state `{}` does not exist in states", sm.entry_state),
        ));
    }

    for (state_id, state) in &sm.states {
        let s_loc = format!("{loc}.states.{state_id}");
        if !doc.nodes.contains_key(&state.pose_node) {
            diagnostics.push(GraphDiagnostic::new(
                GraphDiagnosticSeverity::Error,
                E_AG_DANGLING_REF,
                asset_id,
                &s_loc,
                format!(
                    "state `{state_id}` references unknown pose_node `{}`",
                    state.pose_node
                ),
            ));
        }
        if !state.speed.is_finite() || state.speed < 0.0 {
            diagnostics.push(GraphDiagnostic::new(
                GraphDiagnosticSeverity::Error,
                E_AG_NON_FINITE_FLOAT,
                asset_id,
                format!("{s_loc}.speed"),
                format!("state `{state_id}` speed must be finite and non-negative"),
            ));
        }
    }

    // Check transitions, condition ASTs, ambiguous priorities, and zero-time cycles.
    let mut priority_buckets: BTreeMap<(Option<&str>, i32), Vec<&str>> = BTreeMap::new();
    let mut zero_time_adj: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut reachable_adj: BTreeMap<&str, Vec<&str>> = BTreeMap::new();

    for t in &sm.transitions {
        let t_loc = format!("{loc}.transitions.{}", t.rule_id);
        if let Some(from) = t.from.as_deref()
            && !sm.states.contains_key(from)
        {
            diagnostics.push(GraphDiagnostic::new(
                GraphDiagnosticSeverity::Error,
                E_AG_DANGLING_REF,
                asset_id,
                &t_loc,
                format!("transition `{}` from unknown state `{from}`", t.rule_id),
            ));
        }
        if !sm.states.contains_key(&t.to) {
            diagnostics.push(GraphDiagnostic::new(
                GraphDiagnosticSeverity::Error,
                E_AG_DANGLING_REF,
                asset_id,
                &t_loc,
                format!("transition `{}` to unknown state `{}`", t.rule_id, t.to),
            ));
        }
        if !t.crossfade_sec.is_finite() || t.crossfade_sec < 0.0 {
            diagnostics.push(GraphDiagnostic::new(
                GraphDiagnosticSeverity::Error,
                E_AG_NON_FINITE_FLOAT,
                asset_id,
                format!("{t_loc}.crossfade_sec"),
                "transition crossfade_sec must be finite and non-negative",
            ));
        }
        if let Some(exit_time) = t.exit_time
            && (!exit_time.is_finite() || !(0.0..=1.0).contains(&exit_time))
        {
            diagnostics.push(GraphDiagnostic::new(
                GraphDiagnosticSeverity::Error,
                E_AG_NON_FINITE_FLOAT,
                asset_id,
                format!("{t_loc}.exit_time"),
                "transition exit_time must be finite and within [0.0, 1.0]",
            ));
        }

        validate_transition_condition(doc, &t_loc, &t.condition, 1, diagnostics);

        priority_buckets
            .entry((t.from.as_deref(), t.priority))
            .or_default()
            .push(t.rule_id.as_str());

        if sm.states.contains_key(&t.to) {
            match t.from.as_deref() {
                Some(from) if sm.states.contains_key(from) => {
                    reachable_adj.entry(from).or_default().push(t.to.as_str());
                    if matches!(t.condition, TransitionConditionDoc::Always)
                        && t.crossfade_sec == 0.0
                        && t.exit_time.is_none()
                    {
                        zero_time_adj.entry(from).or_default().push(t.to.as_str());
                    }
                }
                None => {
                    for from in sm.states.keys() {
                        if from != &t.to || t.allow_self_transition {
                            reachable_adj
                                .entry(from.as_str())
                                .or_default()
                                .push(t.to.as_str());
                            if matches!(t.condition, TransitionConditionDoc::Always)
                                && t.crossfade_sec == 0.0
                                && t.exit_time.is_none()
                            {
                                zero_time_adj
                                    .entry(from.as_str())
                                    .or_default()
                                    .push(t.to.as_str());
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }

    // Ambiguous priority warnings.
    for ((from, priority), rules) in priority_buckets {
        if rules.len() > 1 {
            let from_label = from.unwrap_or("<any>");
            diagnostics.push(GraphDiagnostic::new(
                GraphDiagnosticSeverity::Warning,
                W_AG_AMBIGUOUS_PRIORITY,
                asset_id,
                format!("{loc}.transitions"),
                format!(
                    "multiple transitions from `{from_label}` share priority {priority}: {}",
                    rules.join(", ")
                ),
            ));
        }
    }

    // BFS reachability from entry_state.
    if sm.states.contains_key(&sm.entry_state) {
        let mut visited = BTreeSet::new();
        let mut queue = VecDeque::new();
        visited.insert(sm.entry_state.as_str());
        queue.push_back(sm.entry_state.as_str());
        while let Some(curr) = queue.pop_front() {
            if let Some(neighbors) = reachable_adj.get(curr) {
                for &next in neighbors {
                    if visited.insert(next) {
                        queue.push_back(next);
                    }
                }
            }
        }
        for state_id in sm.states.keys() {
            if !visited.contains(state_id.as_str()) {
                diagnostics.push(GraphDiagnostic::new(
                    GraphDiagnosticSeverity::Warning,
                    W_AG_UNREACHABLE_STATE,
                    asset_id,
                    format!("{loc}.states.{state_id}"),
                    format!(
                        "state `{state_id}` is unreachable from entry_state `{}`",
                        sm.entry_state
                    ),
                ));
            }
        }
    }

    // Tarjan SCC check for zero-time transition cycles.
    if has_tarjan_cycle(&sm.states, &zero_time_adj) {
        diagnostics.push(GraphDiagnostic::new(
            GraphDiagnosticSeverity::Error,
            E_AG_ZERO_TIME_TRANSITION_CYCLE,
            asset_id,
            format!("{loc}.transitions"),
            format!("state machine `{node_id}` contains a zero-time Always transition cycle"),
        ));
    }
}

fn validate_transition_condition(
    doc: &AnimGraphDocument,
    loc: &str,
    cond: &TransitionConditionDoc,
    depth: usize,
    diagnostics: &mut Vec<GraphDiagnostic>,
) {
    if depth > MAX_COND_EXPR_DEPTH {
        diagnostics.push(GraphDiagnostic::new(
            GraphDiagnosticSeverity::Error,
            E_AG_DEPTH_OR_BUDGET_EXCEEDED,
            doc.graph_id.as_str(),
            loc,
            format!("condition AST exceeds maximum depth {MAX_COND_EXPR_DEPTH}"),
        ));
        return;
    }
    match cond {
        TransitionConditionDoc::Always | TransitionConditionDoc::NotifyActive { .. } => {}
        TransitionConditionDoc::NormalizedTimeReached(t) => {
            if !t.is_finite() || !(0.0..=1.0).contains(t) {
                diagnostics.push(GraphDiagnostic::new(
                    GraphDiagnosticSeverity::Error,
                    E_AG_NON_FINITE_FLOAT,
                    doc.graph_id.as_str(),
                    loc,
                    format!("NormalizedTimeReached threshold {t} must be finite in [0.0, 1.0]"),
                ));
            }
        }
        TransitionConditionDoc::TriggerFired(param) => {
            validate_param_kind(doc, loc, param, AnimParamKindDoc::Trigger, diagnostics);
        }
        TransitionConditionDoc::ParamCmp { param, rhs, .. } => {
            if !rhs.is_finite() {
                diagnostics.push(GraphDiagnostic::new(
                    GraphDiagnosticSeverity::Error,
                    E_AG_NON_FINITE_FLOAT,
                    doc.graph_id.as_str(),
                    loc,
                    format!("ParamCmp rhs for `{param}` contains non-finite float"),
                ));
            }
            validate_param_kind(doc, loc, param, rhs.kind(), diagnostics);
        }
        TransitionConditionDoc::Not(inner) => {
            validate_transition_condition(doc, loc, inner, depth + 1, diagnostics);
        }
        TransitionConditionDoc::And(items) | TransitionConditionDoc::Or(items) => {
            for item in items {
                validate_transition_condition(doc, loc, item, depth + 1, diagnostics);
            }
        }
    }
}

fn pose_node_children(node: &PoseNodeDoc) -> Vec<&str> {
    match node {
        PoseNodeDoc::ClipPlayer { .. }
        | PoseNodeDoc::Blend1D { .. }
        | PoseNodeDoc::Blend2D { .. } => Vec::new(),
        PoseNodeDoc::StateMachine(sm) => sm.states.values().map(|s| s.pose_node.as_str()).collect(),
        PoseNodeDoc::SubStateMachine { machine_node } => vec![machine_node.as_str()],
        PoseNodeDoc::LayeredBlendPerBone { base, overlay, .. } => {
            vec![base.as_str(), overlay.as_str()]
        }
        PoseNodeDoc::AdditiveBlend { base, additive, .. } => {
            vec![base.as_str(), additive.as_str()]
        }
        PoseNodeDoc::TwoBoneIk { source, .. }
        | PoseNodeDoc::PoseCache { source }
        | PoseNodeDoc::OutputPose { source } => vec![source.as_str()],
    }
}

fn check_pose_dag_cycles(doc: &AnimGraphDocument, diagnostics: &mut Vec<GraphDiagnostic>) {
    let mut in_degree: BTreeMap<&str, usize> = BTreeMap::new();
    let mut reverse_edges: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for node_id in doc.nodes.keys() {
        in_degree.insert(node_id.as_str(), 0);
    }
    for (parent_id, node) in &doc.nodes {
        for child_id in pose_node_children(node) {
            if doc.nodes.contains_key(child_id) {
                *in_degree.entry(parent_id.as_str()).or_insert(0) += 1;
                reverse_edges
                    .entry(child_id)
                    .or_default()
                    .push(parent_id.as_str());
            }
        }
    }

    let mut queue: VecDeque<&str> = in_degree
        .iter()
        .filter_map(|(&k, &deg)| (deg == 0).then_some(k))
        .collect();
    let mut visited = 0usize;
    while let Some(curr) = queue.pop_front() {
        visited += 1;
        if let Some(parents) = reverse_edges.get(curr) {
            for &parent in parents {
                if let Some(deg) = in_degree.get_mut(parent) {
                    *deg = deg.saturating_sub(1);
                    if *deg == 0 {
                        queue.push_back(parent);
                    }
                }
            }
        }
    }

    if visited < doc.nodes.len() {
        let cycle_nodes: Vec<&str> = in_degree
            .iter()
            .filter_map(|(&k, &deg)| (deg > 0).then_some(k))
            .collect();
        diagnostics.push(GraphDiagnostic::new(
            GraphDiagnosticSeverity::Error,
            E_AG_POSE_DAG_CYCLE,
            doc.graph_id.as_str(),
            "nodes",
            format!(
                "Pose DAG contains a cycle involving: {}",
                cycle_nodes.join(", ")
            ),
        ));
    }
}

fn check_sub_state_machine_depth(doc: &AnimGraphDocument, diagnostics: &mut Vec<GraphDiagnostic>) {
    fn dfs_depth<'a>(
        doc: &'a AnimGraphDocument,
        node_id: &'a str,
        sm_depth: usize,
        visiting: &mut BTreeSet<&'a str>,
    ) -> usize {
        if !visiting.insert(node_id) {
            return sm_depth;
        }
        let Some(node) = doc.nodes.get(node_id) else {
            visiting.remove(node_id);
            return sm_depth;
        };
        let next_depth = match node {
            PoseNodeDoc::StateMachine(_) | PoseNodeDoc::SubStateMachine { .. } => sm_depth + 1,
            _ => sm_depth,
        };
        let mut max_depth = next_depth;
        for child in pose_node_children(node) {
            let child_depth = dfs_depth(doc, child, next_depth, visiting);
            if child_depth > max_depth {
                max_depth = child_depth;
            }
        }
        visiting.remove(node_id);
        max_depth
    }

    let mut visiting = BTreeSet::new();
    let max_depth = if doc.nodes.contains_key(&doc.root_node) {
        dfs_depth(doc, &doc.root_node, 0, &mut visiting)
    } else {
        0
    };
    if max_depth > MAX_SUB_STATE_MACHINE_DEPTH {
        diagnostics.push(GraphDiagnostic::new(
            GraphDiagnosticSeverity::Error,
            E_AG_DEPTH_OR_BUDGET_EXCEEDED,
            doc.graph_id.as_str(),
            "nodes",
            format!(
                "sub-state-machine nesting depth {max_depth} exceeds maximum {MAX_SUB_STATE_MACHINE_DEPTH}"
            ),
        ));
    }
}

fn has_tarjan_cycle<'a>(
    states: &'a BTreeMap<String, AnimGraphStateDoc>,
    adj: &BTreeMap<&'a str, Vec<&'a str>>,
) -> bool {
    struct TarjanState<'a> {
        index: usize,
        indices: BTreeMap<&'a str, usize>,
        lowlink: BTreeMap<&'a str, usize>,
        stack: Vec<&'a str>,
        on_stack: BTreeSet<&'a str>,
        has_cycle: bool,
    }

    fn strong_connect<'a>(
        v: &'a str,
        adj: &BTreeMap<&'a str, Vec<&'a str>>,
        st: &mut TarjanState<'a>,
    ) {
        let idx = st.index;
        st.index += 1;
        st.indices.insert(v, idx);
        st.lowlink.insert(v, idx);
        st.stack.push(v);
        st.on_stack.insert(v);

        if let Some(neighbors) = adj.get(v) {
            for &w in neighbors {
                if w == v {
                    st.has_cycle = true;
                }
                if !st.indices.contains_key(w) {
                    strong_connect(w, adj, st);
                    let low_v = st.lowlink[v];
                    let low_w = st.lowlink[w];
                    st.lowlink.insert(v, low_v.min(low_w));
                } else if st.on_stack.contains(w) {
                    let low_v = st.lowlink[v];
                    let idx_w = st.indices[w];
                    st.lowlink.insert(v, low_v.min(idx_w));
                }
            }
        }

        if st.lowlink[v] == st.indices[v] {
            let mut scc_size = 0usize;
            while let Some(w) = st.stack.pop() {
                st.on_stack.remove(w);
                scc_size += 1;
                if w == v {
                    break;
                }
            }
            if scc_size > 1 {
                st.has_cycle = true;
            }
        }
    }

    let mut st = TarjanState {
        index: 0,
        indices: BTreeMap::new(),
        lowlink: BTreeMap::new(),
        stack: Vec::new(),
        on_stack: BTreeSet::new(),
        has_cycle: false,
    };

    for state_id in states.keys() {
        if !st.indices.contains_key(state_id.as_str()) {
            strong_connect(state_id.as_str(), adj, &mut st);
        }
    }
    st.has_cycle
}

fn validate_bp_trigger(
    asset_id: &str,
    loc: &str,
    trigger: &EventTriggerDoc,
    diagnostics: &mut Vec<GraphDiagnostic>,
) {
    match trigger {
        EventTriggerDoc::OnAnimEvent { event_id, .. } if event_id.trim().is_empty() => {
            diagnostics.push(GraphDiagnostic::new(
                GraphDiagnosticSeverity::Error,
                E_BP_INVALID_ACTION_TARGET,
                asset_id,
                format!("{loc}.trigger"),
                "OnAnimEvent event_id must not be empty",
            ));
        }
        EventTriggerDoc::OnBlackboardChanged { key } if key.trim().is_empty() => {
            diagnostics.push(GraphDiagnostic::new(
                GraphDiagnosticSeverity::Error,
                E_BP_INVALID_ACTION_TARGET,
                asset_id,
                format!("{loc}.trigger"),
                "OnBlackboardChanged key must not be empty",
            ));
        }
        EventTriggerDoc::OnBtSignal { signal_id } if signal_id.trim().is_empty() => {
            diagnostics.push(GraphDiagnostic::new(
                GraphDiagnosticSeverity::Error,
                E_BP_INVALID_ACTION_TARGET,
                asset_id,
                format!("{loc}.trigger"),
                "OnBtSignal signal_id must not be empty",
            ));
        }
        EventTriggerDoc::OnGameplayTagChanged { tag, .. } if !is_valid_gameplay_tag(tag) => {
            diagnostics.push(GraphDiagnostic::new(
                GraphDiagnosticSeverity::Error,
                E_BP_INVALID_ACTION_TARGET,
                asset_id,
                format!("{loc}.trigger"),
                format!("invalid GameplayTag `{tag}`"),
            ));
        }
        _ => {}
    }
}

fn validate_bp_condition(
    asset_id: &str,
    loc: &str,
    cond: &BpConditionDoc,
    depth: usize,
    diagnostics: &mut Vec<GraphDiagnostic>,
) {
    if depth > MAX_COND_EXPR_DEPTH {
        diagnostics.push(GraphDiagnostic::new(
            GraphDiagnosticSeverity::Error,
            E_BP_DEPTH_OR_BUDGET_EXCEEDED,
            asset_id,
            format!("{loc}.guard"),
            format!("blueprint guard exceeds max depth {MAX_COND_EXPR_DEPTH}"),
        ));
        return;
    }
    match cond {
        BpConditionDoc::Always
        | BpConditionDoc::PayloadTagEquals(_)
        | BpConditionDoc::PayloadIntCmp { .. } => {}
        BpConditionDoc::HasGameplayTag(tag) => {
            if !is_valid_gameplay_tag(tag) {
                diagnostics.push(GraphDiagnostic::new(
                    GraphDiagnosticSeverity::Error,
                    E_BP_INVALID_ACTION_TARGET,
                    asset_id,
                    format!("{loc}.guard"),
                    format!("invalid GameplayTag `{tag}`"),
                ));
            }
        }
        BpConditionDoc::BlackboardCmp { key, rhs, .. } => {
            if key.trim().is_empty() {
                diagnostics.push(GraphDiagnostic::new(
                    GraphDiagnosticSeverity::Error,
                    E_BP_INVALID_ACTION_TARGET,
                    asset_id,
                    format!("{loc}.guard"),
                    "BlackboardCmp key must not be empty",
                ));
            }
            if let BpBlackboardLiteralDoc::F64(v) = rhs
                && !v.is_finite()
            {
                diagnostics.push(GraphDiagnostic::new(
                    GraphDiagnosticSeverity::Error,
                    E_BP_NON_FINITE_FLOAT,
                    asset_id,
                    format!("{loc}.guard"),
                    "BlackboardCmp rhs float must be finite",
                ));
            }
        }
        BpConditionDoc::AnimParamCmp { param, rhs, .. } => {
            if param.trim().is_empty() {
                diagnostics.push(GraphDiagnostic::new(
                    GraphDiagnosticSeverity::Error,
                    E_BP_INVALID_ACTION_TARGET,
                    asset_id,
                    format!("{loc}.guard"),
                    "AnimParamCmp param must not be empty",
                ));
            }
            if !rhs.is_finite() {
                diagnostics.push(GraphDiagnostic::new(
                    GraphDiagnosticSeverity::Error,
                    E_BP_NON_FINITE_FLOAT,
                    asset_id,
                    format!("{loc}.guard"),
                    "AnimParamCmp rhs float must be finite",
                ));
            }
        }
        BpConditionDoc::Not(inner) => {
            validate_bp_condition(asset_id, loc, inner, depth + 1, diagnostics);
        }
        BpConditionDoc::And(items) | BpConditionDoc::Or(items) => {
            for item in items {
                validate_bp_condition(asset_id, loc, item, depth + 1, diagnostics);
            }
        }
    }
}

fn validate_bp_action(
    asset_id: &str,
    loc: &str,
    action: &BpActionDoc,
    diagnostics: &mut Vec<GraphDiagnostic>,
) {
    match action {
        BpActionDoc::PlayAudio {
            cue_id,
            volume_scale,
            pitch,
            ..
        } => {
            if cue_id.trim().is_empty() {
                diagnostics.push(GraphDiagnostic::new(
                    GraphDiagnosticSeverity::Error,
                    E_BP_INVALID_ACTION_TARGET,
                    asset_id,
                    loc,
                    "PlayAudio cue_id must not be empty",
                ));
            }
            if !volume_scale.is_finite()
                || *volume_scale < 0.0
                || !pitch.is_finite()
                || *pitch <= 0.0
            {
                diagnostics.push(GraphDiagnostic::new(
                    GraphDiagnosticSeverity::Error,
                    E_BP_NON_FINITE_FLOAT,
                    asset_id,
                    loc,
                    "PlayAudio volume_scale (>= 0) and pitch (> 0) must be finite",
                ));
            }
        }
        BpActionDoc::TriggerHaptic {
            low_frequency,
            high_frequency,
            ..
        } => {
            if !low_frequency.is_finite()
                || !high_frequency.is_finite()
                || !(0.0..=1.0).contains(low_frequency)
                || !(0.0..=1.0).contains(high_frequency)
            {
                diagnostics.push(GraphDiagnostic::new(
                    GraphDiagnosticSeverity::Error,
                    E_BP_NON_FINITE_FLOAT,
                    asset_id,
                    loc,
                    "TriggerHaptic frequencies must be finite in [0.0, 1.0]",
                ));
            }
        }
        BpActionDoc::ApplyImpulse { impulse, .. } => {
            if !impulse.0.is_finite() || !impulse.1.is_finite() || !impulse.2.is_finite() {
                diagnostics.push(GraphDiagnostic::new(
                    GraphDiagnosticSeverity::Error,
                    E_BP_NON_FINITE_FLOAT,
                    asset_id,
                    loc,
                    "ApplyImpulse components must be finite",
                ));
            }
        }
        BpActionDoc::RecordTelemetry { metric_id } if metric_id.trim().is_empty() => {
            diagnostics.push(GraphDiagnostic::new(
                GraphDiagnosticSeverity::Error,
                E_BP_INVALID_ACTION_TARGET,
                asset_id,
                loc,
                "RecordTelemetry metric_id must not be empty",
            ));
        }
        BpActionDoc::SetAnimParam { param, value } => {
            if param.trim().is_empty() {
                diagnostics.push(GraphDiagnostic::new(
                    GraphDiagnosticSeverity::Error,
                    E_BP_INVALID_ACTION_TARGET,
                    asset_id,
                    loc,
                    "SetAnimParam param must not be empty",
                ));
            }
            if !value.is_finite() {
                diagnostics.push(GraphDiagnostic::new(
                    GraphDiagnosticSeverity::Error,
                    E_BP_NON_FINITE_FLOAT,
                    asset_id,
                    loc,
                    "SetAnimParam value must be finite",
                ));
            }
        }
        BpActionDoc::FireAnimTrigger { param } if param.trim().is_empty() => {
            diagnostics.push(GraphDiagnostic::new(
                GraphDiagnosticSeverity::Error,
                E_BP_INVALID_ACTION_TARGET,
                asset_id,
                loc,
                "FireAnimTrigger param must not be empty",
            ));
        }
        BpActionDoc::WriteBlackboard { key, value } => {
            if key.trim().is_empty() {
                diagnostics.push(GraphDiagnostic::new(
                    GraphDiagnosticSeverity::Error,
                    E_BP_INVALID_ACTION_TARGET,
                    asset_id,
                    loc,
                    "WriteBlackboard key must not be empty",
                ));
            }
            if let BpBlackboardWriteDoc::Literal(BpBlackboardLiteralDoc::F64(v)) = value
                && !v.is_finite()
            {
                diagnostics.push(GraphDiagnostic::new(
                    GraphDiagnosticSeverity::Error,
                    E_BP_NON_FINITE_FLOAT,
                    asset_id,
                    loc,
                    "WriteBlackboard f64 literal must be finite",
                ));
            }
        }
        BpActionDoc::ModifyGameplayTag { tag, .. } if !is_valid_gameplay_tag(tag) => {
            diagnostics.push(GraphDiagnostic::new(
                GraphDiagnosticSeverity::Error,
                E_BP_INVALID_ACTION_TARGET,
                asset_id,
                loc,
                format!("invalid GameplayTag `{tag}`"),
            ));
        }
        BpActionDoc::EmitBtSignal { signal_id } if signal_id.trim().is_empty() => {
            diagnostics.push(GraphDiagnostic::new(
                GraphDiagnosticSeverity::Error,
                E_BP_INVALID_ACTION_TARGET,
                asset_id,
                loc,
                "EmitBtSignal signal_id must not be empty",
            ));
        }
        _ => {}
    }
}

fn is_valid_gameplay_tag(tag: &str) -> bool {
    !tag.is_empty()
        && tag.split('.').all(|seg| {
            !seg.is_empty()
                && seg
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-')
        })
}

fn is_static_feedback_loop(rule: &EventBlueprintRuleDoc) -> bool {
    if !matches!(rule.guard, BpConditionDoc::Always) {
        return false;
    }
    match &rule.trigger {
        EventTriggerDoc::OnBlackboardChanged { key } => rule.actions.iter().any(|action| {
            matches!(action, BpActionDoc::WriteBlackboard { key: target, .. } if target == key)
        }),
        EventTriggerDoc::OnGameplayTagChanged { tag, change } => rule.actions.iter().any(|action| {
            matches!(
                (action, change),
                (
                    BpActionDoc::ModifyGameplayTag {
                        op: GameplayTagOpDoc::Add,
                        tag: target
                    },
                    GameplayTagChangeDoc::Added
                ) | (
                    BpActionDoc::ModifyGameplayTag {
                        op: GameplayTagOpDoc::Remove,
                        tag: target
                    },
                    GameplayTagChangeDoc::Removed
                ) if target == tag
            )
        }),
        EventTriggerDoc::OnBtSignal { signal_id } => rule.actions.iter().any(|action| {
            matches!(action, BpActionDoc::EmitBtSignal { signal_id: target } if target == signal_id)
        }),
        _ => false,
    }
}

fn hash_pose_node(node: &PoseNodeDoc, h: &mut Blake3Hasher) {
    match node {
        PoseNodeDoc::ClipPlayer {
            clip_key,
            looping,
            speed,
        } => {
            h.write_u32(1);
            h.write_str(clip_key);
            h.write_bool(*looping);
            h.write_u32(canonical_f32_bits(*speed));
        }
        PoseNodeDoc::Blend1D { param, samples } => {
            h.write_u32(2);
            h.write_str(param);
            h.write_u64(samples.len() as u64);
            for s in samples {
                h.write_str(&s.clip_key);
                h.write_u32(canonical_f32_bits(s.threshold));
                h.write_u32(canonical_f32_bits(s.speed));
            }
        }
        PoseNodeDoc::Blend2D { param, samples } => {
            h.write_u32(3);
            h.write_str(param);
            h.write_u64(samples.len() as u64);
            for s in samples {
                h.write_str(&s.clip_key);
                h.write_u32(canonical_f32_bits(s.position[0]));
                h.write_u32(canonical_f32_bits(s.position[1]));
                h.write_u32(canonical_f32_bits(s.speed));
            }
        }
        PoseNodeDoc::StateMachine(sm) => {
            h.write_u32(4);
            h.write_str(&sm.entry_state);
            h.write_u32(canonical_f32_bits(sm.min_transition_interval_sec));
            h.write_u64(sm.states.len() as u64);
            for (sid, s) in &sm.states {
                h.write_str(sid);
                h.write_str(&s.pose_node);
                h.write_bool(s.looping);
                h.write_u32(canonical_f32_bits(s.speed));
            }
            h.write_u64(sm.transitions.len() as u64);
            for t in &sm.transitions {
                h.write_str(&t.rule_id);
                h.write_bool(t.from.is_some());
                if let Some(f) = &t.from {
                    h.write_str(f);
                }
                h.write_str(&t.to);
                h.write_i32(t.priority);
                h.write_u32(canonical_f32_bits(t.crossfade_sec));
                h.write_bool(t.exit_time.is_some());
                if let Some(et) = t.exit_time {
                    h.write_u32(canonical_f32_bits(et));
                }
                h.write_bool(t.interruptible);
                h.write_bool(t.allow_self_transition);
                hash_transition_condition(&t.condition, h);
            }
        }
        PoseNodeDoc::SubStateMachine { machine_node } => {
            h.write_u32(5);
            h.write_str(machine_node);
        }
        PoseNodeDoc::LayeredBlendPerBone {
            base,
            overlay,
            mask_key,
            blend_mode,
            weight_param,
            weight_literal,
        } => {
            h.write_u32(6);
            h.write_str(base);
            h.write_str(overlay);
            h.write_str(mask_key);
            h.write_u32(match blend_mode {
                LayerBlendModeDoc::Override => 1,
                LayerBlendModeDoc::Additive => 2,
            });
            h.write_bool(weight_param.is_some());
            if let Some(p) = weight_param {
                h.write_str(p);
            }
            h.write_u32(canonical_f32_bits(*weight_literal));
        }
        PoseNodeDoc::AdditiveBlend {
            base,
            additive,
            weight_param,
            weight_literal,
        } => {
            h.write_u32(7);
            h.write_str(base);
            h.write_str(additive);
            h.write_bool(weight_param.is_some());
            if let Some(p) = weight_param {
                h.write_str(p);
            }
            h.write_u32(canonical_f32_bits(*weight_literal));
        }
        PoseNodeDoc::TwoBoneIk {
            source,
            root_bone,
            mid_bone,
            end_bone,
            target_param,
            weight,
        } => {
            h.write_u32(8);
            h.write_str(source);
            h.write_str(root_bone);
            h.write_str(mid_bone);
            h.write_str(end_bone);
            h.write_str(target_param);
            h.write_u32(canonical_f32_bits(*weight));
        }
        PoseNodeDoc::PoseCache { source } => {
            h.write_u32(9);
            h.write_str(source);
        }
        PoseNodeDoc::OutputPose { source } => {
            h.write_u32(10);
            h.write_str(source);
        }
    }
}

fn hash_transition_condition(cond: &TransitionConditionDoc, h: &mut Blake3Hasher) {
    match cond {
        TransitionConditionDoc::Always => h.write_u32(1),
        TransitionConditionDoc::ParamCmp { param, op, rhs } => {
            h.write_u32(2);
            h.write_str(param);
            h.write_u32(op.hash_tag());
            rhs.write_hash(h);
        }
        TransitionConditionDoc::TriggerFired(p) => {
            h.write_u32(3);
            h.write_str(p);
        }
        TransitionConditionDoc::NormalizedTimeReached(t) => {
            h.write_u32(4);
            h.write_u32(canonical_f32_bits(*t));
        }
        TransitionConditionDoc::NotifyActive { notify_name } => {
            h.write_u32(5);
            h.write_str(notify_name);
        }
        TransitionConditionDoc::Not(inner) => {
            h.write_u32(6);
            hash_transition_condition(inner, h);
        }
        TransitionConditionDoc::And(items) => {
            h.write_u32(7);
            h.write_u64(items.len() as u64);
            for item in items {
                hash_transition_condition(item, h);
            }
        }
        TransitionConditionDoc::Or(items) => {
            h.write_u32(8);
            h.write_u64(items.len() as u64);
            for item in items {
                hash_transition_condition(item, h);
            }
        }
    }
}

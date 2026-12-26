use std::collections::BTreeMap;

use unbound_engine_core::Blake3Hasher;

use crate::event_track::AnimEventPayload;
use crate::mixer::LayerBlendMode;
use crate::state_machine::CompareOp;

/// Supported schema version for `.animgraph.ron` / `AnimGraphAsset`.
pub const ANIM_GRAPH_SCHEMA_VERSION: u32 = 1;

/// Maximum number of state machine transitions allowed per fixed simulation tick.
pub const MAX_TRANSITIONS_PER_TICK: usize = 4;

/// Maximum nesting depth for `StateMachine` / `SubStateMachine` hierarchy.
pub const MAX_SUB_STATE_MACHINE_DEPTH: usize = 8;

/// Maximum nesting depth for `TransitionConditionExpr` AST nodes.
pub const MAX_COND_EXPR_DEPTH: usize = 16;

/// Domain separation prefix for `CompiledAnimGraph::structure_hash`.
pub const ANIM_GRAPH_STRUCTURE_HASH_DOMAIN: &str = "unbound.animgraph.structure.v1:";

/// Canonicalizes a signed `f32` value by mapping non-finite values and `-0.0` to `+0.0`.
#[inline]
#[must_use]
pub fn sanitize_signed_f32(value: f32) -> f32 {
    if !value.is_finite() || value == 0.0 {
        0.0
    } else {
        value
    }
}

/// Canonicalizes a non-negative `f32` value by clamping non-finite or negative values to `+0.0`.
#[inline]
#[must_use]
pub fn sanitize_non_negative_f32(value: f32) -> f32 {
    if !value.is_finite() || value <= 0.0 {
        0.0
    } else {
        value
    }
}

/// Canonicalizes a unit-range weight `[0.0, 1.0]`.
#[inline]
#[must_use]
pub fn sanitize_unit_weight(value: f32) -> f32 {
    if !value.is_finite() || value <= 0.0 {
        0.0
    } else if value >= 1.0 {
        1.0
    } else {
        value
    }
}

/// Type alias matching ADR-0009 Section 3.1 schema naming.
pub type AnimGraphAssetDef = AnimGraphAsset;

/// Pure-data deterministic animation state machine and pose DAG asset definition.
///
/// All nodes, states, clips, bone masks, and parameters are stored in `BTreeMap`
/// keyed by stable string IDs for deterministic hashing, serialization, and hot-reload
/// re-anchoring. `editor_layout` is view-only metadata and is strictly excluded from
/// `graph_structure_hash`.
#[derive(Debug, Clone, PartialEq)]
pub struct AnimGraphAsset {
    pub schema_version: u32,
    pub graph_id: String,
    pub skeleton_ref: String,
    pub clips: BTreeMap<String, String>,
    pub bone_masks: BTreeMap<String, BoneMaskDef>,
    pub parameters: BTreeMap<String, AnimParamDef>,
    pub blackboard_bindings: Vec<BlackboardParamBindingDef>,
    pub root_node: String,
    pub nodes: BTreeMap<String, PoseNodeDef>,
    pub editor_layout: Option<BTreeMap<String, [f32; 2]>>,
}

impl AnimGraphAsset {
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
}

#[derive(Debug, Clone, PartialEq)]
pub struct BoneMaskDef {
    pub include_bones: Vec<String>,
    pub exclude_bones: Vec<String>,
    pub default_weight: f32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AnimParamKind {
    Bool,
    Int,
    Float,
    Vec2,
    Trigger,
}

impl AnimParamKind {
    #[inline]
    #[must_use]
    pub const fn hash_tag(self) -> u32 {
        match self {
            Self::Bool => 0,
            Self::Int => 1,
            Self::Float => 2,
            Self::Vec2 => 3,
            Self::Trigger => 4,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum AnimParamLiteral {
    Bool(bool),
    Int(i64),
    Float(f32),
    Vec2([f32; 2]),
    Trigger(bool),
}

impl AnimParamLiteral {
    #[inline]
    #[must_use]
    pub const fn kind(self) -> AnimParamKind {
        match self {
            Self::Bool(_) => AnimParamKind::Bool,
            Self::Int(_) => AnimParamKind::Int,
            Self::Float(_) => AnimParamKind::Float,
            Self::Vec2(_) => AnimParamKind::Vec2,
            Self::Trigger(_) => AnimParamKind::Trigger,
        }
    }

    #[inline]
    #[must_use]
    pub fn is_finite(self) -> bool {
        match self {
            Self::Bool(_) | Self::Int(_) | Self::Trigger(_) => true,
            Self::Float(v) => v.is_finite(),
            Self::Vec2([x, y]) => x.is_finite() && y.is_finite(),
        }
    }

    #[inline]
    #[must_use]
    pub fn sanitized(self) -> Self {
        match self {
            Self::Bool(v) => Self::Bool(v),
            Self::Int(v) => Self::Int(v),
            Self::Float(v) => Self::Float(sanitize_signed_f32(v)),
            Self::Vec2([x, y]) => Self::Vec2([sanitize_signed_f32(x), sanitize_signed_f32(y)]),
            Self::Trigger(v) => Self::Trigger(v),
        }
    }

    #[inline]
    #[must_use]
    pub const fn as_bool(self) -> Option<bool> {
        match self {
            Self::Bool(v) => Some(v),
            Self::Int(_) | Self::Float(_) | Self::Vec2(_) | Self::Trigger(_) => None,
        }
    }

    #[inline]
    #[must_use]
    pub const fn as_int(self) -> Option<i64> {
        match self {
            Self::Int(v) => Some(v),
            Self::Bool(_) | Self::Float(_) | Self::Vec2(_) | Self::Trigger(_) => None,
        }
    }

    #[inline]
    #[must_use]
    pub const fn as_float(self) -> Option<f32> {
        match self {
            Self::Float(v) => Some(v),
            Self::Bool(_) | Self::Int(_) | Self::Vec2(_) | Self::Trigger(_) => None,
        }
    }

    #[inline]
    #[must_use]
    pub const fn as_vec2(self) -> Option<[f32; 2]> {
        match self {
            Self::Vec2(v) => Some(v),
            Self::Bool(_) | Self::Int(_) | Self::Float(_) | Self::Trigger(_) => None,
        }
    }

    #[inline]
    #[must_use]
    pub const fn as_trigger(self) -> Option<bool> {
        match self {
            Self::Trigger(v) => Some(v),
            Self::Bool(_) | Self::Int(_) | Self::Float(_) | Self::Vec2(_) => None,
        }
    }

    pub fn hash_into(self, hasher: &mut Blake3Hasher) {
        match self.sanitized() {
            Self::Bool(v) => {
                hasher.write_u32(0);
                hasher.write_bool(v);
            }
            Self::Int(v) => {
                hasher.write_u32(1);
                hasher.write_i64(v);
            }
            Self::Float(v) => {
                hasher.write_u32(2);
                hasher.write_f32(v);
            }
            Self::Vec2([x, y]) => {
                hasher.write_u32(3);
                hasher.write_f32(x);
                hasher.write_f32(y);
            }
            Self::Trigger(v) => {
                hasher.write_u32(4);
                hasher.write_bool(v);
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AnimParamDef {
    pub kind: AnimParamKind,
    pub default: AnimParamLiteral,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum BlackboardParamConversion {
    ExactBool,
    ExactI64,
    F64ToF32Clamp { min: f32, max: f32 },
    ExactVec2,
}

impl BlackboardParamConversion {
    #[inline]
    #[must_use]
    pub const fn target_kind(self) -> AnimParamKind {
        match self {
            Self::ExactBool => AnimParamKind::Bool,
            Self::ExactI64 => AnimParamKind::Int,
            Self::F64ToF32Clamp { .. } => AnimParamKind::Float,
            Self::ExactVec2 => AnimParamKind::Vec2,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct BlackboardParamBindingDef {
    pub blackboard_key: String,
    pub target_param: String,
    pub conversion: BlackboardParamConversion,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BlendSyncMode {
    #[default]
    NormalizedPhase,
    Independent,
}

impl BlendSyncMode {
    #[inline]
    #[must_use]
    pub const fn hash_tag(self) -> u32 {
        match self {
            Self::NormalizedPhase => 0,
            Self::Independent => 1,
        }
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq)]
pub enum BlendEventMode {
    #[default]
    DominantClipOnly,
    AllActiveAboveThreshold(f32),
}

#[derive(Debug, Clone, PartialEq)]
pub struct Blend1DSampleDef {
    pub clip_key: String,
    pub threshold: f32,
    pub speed: f32,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Blend2DSampleDef {
    pub clip_key: String,
    pub position: [f32; 2],
    pub speed: f32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateEventEmitDef {
    pub event_id: String,
    pub payload: AnimEventPayload,
}

#[derive(Debug, Clone, PartialEq)]
pub struct AnimGraphStateDef {
    pub pose_node: String,
    pub looping: bool,
    pub speed: f32,
    pub enter_events: Vec<StateEventEmitDef>,
    pub exit_events: Vec<StateEventEmitDef>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum TransitionConditionExpr {
    Always,
    ParamCmp {
        param: String,
        op: CompareOp,
        rhs: AnimParamLiteral,
    },
    TriggerFired(String),
    NormalizedTimeReached(f32),
    NotifyActive {
        notify_name: String,
    },
    Not(Box<TransitionConditionExpr>),
    And(Vec<TransitionConditionExpr>),
    Or(Vec<TransitionConditionExpr>),
}

impl TransitionConditionExpr {
    /// Computes the AST nesting depth (a leaf node has depth `1`).
    #[must_use]
    pub fn depth(&self) -> usize {
        match self {
            Self::Always
            | Self::ParamCmp { .. }
            | Self::TriggerFired(_)
            | Self::NormalizedTimeReached(_)
            | Self::NotifyActive { .. } => 1,
            Self::Not(inner) => 1 + inner.depth(),
            Self::And(children) | Self::Or(children) => {
                1 + children.iter().map(Self::depth).max().unwrap_or(0)
            }
        }
    }

    /// Returns `true` if the expression is statically equivalent to unconditional `Always`.
    #[must_use]
    pub fn is_trivially_always(&self) -> bool {
        match self {
            Self::Always => true,
            Self::And(children) => children.iter().all(Self::is_trivially_always),
            Self::Or(children) => children.iter().any(Self::is_trivially_always),
            Self::Not(_)
            | Self::ParamCmp { .. }
            | Self::TriggerFired(_)
            | Self::NormalizedTimeReached(_)
            | Self::NotifyActive { .. } => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct GraphTransitionDef {
    pub rule_id: String,
    pub from: Option<String>,
    pub to: String,
    pub priority: i32,
    pub crossfade_sec: f32,
    pub exit_time: Option<f32>,
    pub interruptible: bool,
    pub allow_self_transition: bool,
    pub condition: TransitionConditionExpr,
}

#[derive(Debug, Clone, PartialEq)]
pub struct StateMachineDef {
    pub entry_state: String,
    pub min_transition_interval_sec: f32,
    pub states: BTreeMap<String, AnimGraphStateDef>,
    pub transitions: Vec<GraphTransitionDef>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct TwoBoneIkNodeDef {
    pub source: String,
    pub root_bone: String,
    pub mid_bone: String,
    pub tip_bone: String,
    pub target_pos: [f32; 3],
    pub pole_target: [f32; 3],
    pub max_extension_margin: f32,
    pub weight_param: Option<String>,
    pub weight_literal: f32,
}

#[derive(Debug, Clone, PartialEq)]
pub enum PoseNodeDef {
    ClipPlayer {
        clip_key: String,
        looping: bool,
        speed: f32,
    },
    Blend1D {
        param: String,
        samples: Vec<Blend1DSampleDef>,
        sync_mode: BlendSyncMode,
        event_mode: BlendEventMode,
    },
    Blend2D {
        param: String,
        samples: Vec<Blend2DSampleDef>,
        sync_mode: BlendSyncMode,
        event_mode: BlendEventMode,
    },
    StateMachine(StateMachineDef),
    SubStateMachine {
        machine_node: String,
    },
    LayeredBlendPerBone {
        base: String,
        overlay: String,
        mask_key: String,
        blend_mode: LayerBlendMode,
        weight_param: Option<String>,
        weight_literal: f32,
    },
    TwoBoneIk(TwoBoneIkNodeDef),
    PoseCache {
        source: String,
    },
    OutputPose {
        source: String,
    },
}

impl PoseNodeDef {
    /// Collects all direct child `PoseNodeDef` IDs referenced by this node in deterministic order.
    pub fn direct_node_deps(&self, out: &mut Vec<String>) {
        match self {
            Self::ClipPlayer { .. } | Self::Blend1D { .. } | Self::Blend2D { .. } => {}
            Self::StateMachine(sm) => {
                for state in sm.states.values() {
                    out.push(state.pose_node.clone());
                }
            }
            Self::SubStateMachine { machine_node } => {
                out.push(machine_node.clone());
            }
            Self::LayeredBlendPerBone { base, overlay, .. } => {
                out.push(base.clone());
                out.push(overlay.clone());
            }
            Self::TwoBoneIk(ik) => {
                out.push(ik.source.clone());
            }
            Self::PoseCache { source } | Self::OutputPose { source } => {
                out.push(source.clone());
            }
        }
    }
}

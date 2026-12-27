use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use glam::{Mat4, Quat, Vec2, Vec3};
use unbound_engine_core::Blake3Hasher;

use crate::blend_tree::{
    BlendSample1D, BlendSample2D, BlendSpace1D, BlendTree2D, blend_clips_weighted,
};
use crate::clip::AnimationClip;
use crate::event_track::AnimEventPayload;
use crate::graph_schema::{
    ANIM_GRAPH_STRUCTURE_HASH_DOMAIN, AnimGraphAsset, AnimParamDef, AnimParamLiteral,
    BlackboardParamConversion, BlendEventMode, BlendSyncMode, BoneMaskDef,
    MAX_TRANSITIONS_PER_TICK, PoseNodeDef, StateEventEmitDef, StateMachineDef,
    TransitionConditionExpr, sanitize_non_negative_f32, sanitize_signed_f32, sanitize_unit_weight,
};
use crate::graph_validator::{GraphValidationReport, validate_anim_graph};
use crate::ik::{TwoBoneIkInput, solve_two_bone_ik};
use crate::mixer::{BoneMask, LayerBlendMode, blend_poses_additive, blend_poses_masked};
use crate::skeleton::{JointTransform, Skeleton, normalize_quat_safe, slerp_shortest_arc};
use crate::state_machine::CompareOp;

pub type CompiledNodeId = u32;
pub type CompiledParamId = u32;
pub type CompiledClipSlot = u32;
pub type CompiledMaskId = u32;
pub type CompiledStateId = u32;
pub type CompiledMachineId = u32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnimGraphError {
    ValidationFailed(GraphValidationReport),
    StructureHashMismatch {
        expected: [u8; 32],
        actual: [u8; 32],
    },
}

impl fmt::Display for AnimGraphError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ValidationFailed(report) => write!(
                f,
                "animation graph validation failed with {} error(s)",
                report.error_count()
            ),
            Self::StructureHashMismatch { .. } => {
                write!(f, "animation graph snapshot structure_hash mismatch")
            }
        }
    }
}

impl std::error::Error for AnimGraphError {}

#[derive(Debug, Clone, PartialEq)]
pub enum CompiledConditionExpr {
    Always,
    ParamCmp {
        param_id: CompiledParamId,
        op: CompareOp,
        rhs: AnimParamLiteral,
    },
    TriggerFired(CompiledParamId),
    NormalizedTimeReached(f32),
    NotifyActive {
        notify_name: String,
    },
    Not(Box<CompiledConditionExpr>),
    And(Vec<CompiledConditionExpr>),
    Or(Vec<CompiledConditionExpr>),
}

#[derive(Debug, Clone, PartialEq)]
pub struct CompiledState {
    pub state_id: String,
    pub pose_node: CompiledNodeId,
    pub looping: bool,
    pub speed: f32,
    pub enter_events: Vec<StateEventEmitDef>,
    pub exit_events: Vec<StateEventEmitDef>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CompiledTransition {
    pub rule_id: String,
    pub from: Option<CompiledStateId>,
    pub to: CompiledStateId,
    pub priority: i32,
    pub crossfade_sec: f32,
    pub exit_time: Option<f32>,
    pub interruptible: bool,
    pub allow_self_transition: bool,
    pub condition: CompiledConditionExpr,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CompiledStateMachine {
    pub node_id: String,
    pub entry_state: CompiledStateId,
    pub min_transition_interval_sec: f32,
    pub states: Vec<CompiledState>,
    pub state_index_by_id: BTreeMap<String, CompiledStateId>,
    pub transitions: Vec<CompiledTransition>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum CompiledPoseNode {
    ClipPlayer {
        clip_slot: CompiledClipSlot,
        looping: bool,
        speed: f32,
    },
    Blend1D {
        param_id: CompiledParamId,
        space: BlendSpace1D,
        sync_mode: BlendSyncMode,
        event_mode: BlendEventMode,
    },
    Blend2D {
        param_id: CompiledParamId,
        tree: BlendTree2D,
        sync_mode: BlendSyncMode,
        event_mode: BlendEventMode,
    },
    StateMachine {
        machine_id: CompiledMachineId,
    },
    SubStateMachine {
        target_node: CompiledNodeId,
    },
    LayeredBlendPerBone {
        base: CompiledNodeId,
        overlay: CompiledNodeId,
        mask_id: CompiledMaskId,
        blend_mode: LayerBlendMode,
        weight_param: Option<CompiledParamId>,
        weight_literal: f32,
    },
    TwoBoneIk {
        source: CompiledNodeId,
        root_bone: String,
        mid_bone: String,
        tip_bone: String,
        target_pos: [f32; 3],
        pole_target: [f32; 3],
        max_extension_margin: f32,
        weight_param: Option<CompiledParamId>,
        weight_literal: f32,
    },
    PoseCache {
        source: CompiledNodeId,
    },
    OutputPose {
        source: CompiledNodeId,
    },
}

/// Flattened, topologically sorted, dense-indexed animation graph ready for O(1) hot-path evaluation.
///
/// Every dependency edge satisfies `child_idx < parent_idx`, enabling single-pass linear forward
/// evaluation with zero recursion.
#[derive(Debug, Clone, PartialEq)]
pub struct CompiledAnimGraph {
    graph_id: String,
    skeleton_ref: String,
    structure_hash: [u8; 32],
    root_node: CompiledNodeId,
    clip_keys: Vec<String>,
    clip_index_by_key: BTreeMap<String, CompiledClipSlot>,
    mask_defs: Vec<(String, BoneMaskDef)>,
    mask_index_by_key: BTreeMap<String, CompiledMaskId>,
    param_names: Vec<String>,
    param_defs: Vec<AnimParamDef>,
    param_index_by_name: BTreeMap<String, CompiledParamId>,
    node_ids: Vec<String>,
    node_index_by_id: BTreeMap<String, CompiledNodeId>,
    nodes: Vec<CompiledPoseNode>,
    state_machines: Vec<CompiledStateMachine>,
}

impl CompiledAnimGraph {
    #[must_use]
    pub fn graph_id(&self) -> &str {
        &self.graph_id
    }

    #[must_use]
    pub fn skeleton_ref(&self) -> &str {
        &self.skeleton_ref
    }

    #[must_use]
    pub const fn structure_hash(&self) -> [u8; 32] {
        self.structure_hash
    }

    #[must_use]
    pub const fn root_node(&self) -> CompiledNodeId {
        self.root_node
    }

    #[must_use]
    pub fn nodes(&self) -> &[CompiledPoseNode] {
        &self.nodes
    }

    #[must_use]
    pub fn node_ids(&self) -> &[String] {
        &self.node_ids
    }

    #[must_use]
    pub fn node_index(&self, node_id: &str) -> Option<CompiledNodeId> {
        self.node_index_by_id.get(node_id).copied()
    }

    #[must_use]
    pub fn clip_keys(&self) -> &[String] {
        &self.clip_keys
    }

    #[must_use]
    pub fn clip_slot(&self, clip_key: &str) -> Option<CompiledClipSlot> {
        self.clip_index_by_key.get(clip_key).copied()
    }

    #[must_use]
    pub fn param_names(&self) -> &[String] {
        &self.param_names
    }

    #[must_use]
    pub fn param_defs(&self) -> &[AnimParamDef] {
        &self.param_defs
    }

    #[must_use]
    pub fn param_index(&self, name: &str) -> Option<CompiledParamId> {
        self.param_index_by_name.get(name).copied()
    }

    #[must_use]
    pub fn mask_index(&self, mask_key: &str) -> Option<CompiledMaskId> {
        self.mask_index_by_key.get(mask_key).copied()
    }

    #[must_use]
    pub fn state_machines(&self) -> &[CompiledStateMachine] {
        &self.state_machines
    }

    #[must_use]
    pub fn state_machine(&self, machine_id: CompiledMachineId) -> Option<&CompiledStateMachine> {
        self.state_machines.get(machine_id as usize)
    }

    pub(crate) fn resolve_bone_mask_weights_into(
        &self,
        mask_id: CompiledMaskId,
        skeleton: &Skeleton,
        out: &mut Vec<f32>,
    ) {
        let joint_count = skeleton.joint_count();
        out.clear();
        let Some((_, mask_def)) = self.mask_defs.get(mask_id as usize) else {
            out.resize(joint_count, 1.0);
            return;
        };
        let default_w = sanitize_unit_weight(mask_def.default_weight);
        out.resize(joint_count, default_w);
        for bone in &mask_def.include_bones {
            if let Some(idx) = skeleton.joint_index(bone) {
                out[idx] = 1.0;
            }
        }
        for bone in &mask_def.exclude_bones {
            if let Some(idx) = skeleton.joint_index(bone) {
                out[idx] = 0.0;
            }
        }
    }

    pub(crate) fn resolve_bone_mask(
        &self,
        mask_id: CompiledMaskId,
        skeleton: &Skeleton,
    ) -> BoneMask {
        let mut weights = Vec::with_capacity(skeleton.joint_count());
        self.resolve_bone_mask_weights_into(mask_id, skeleton, &mut weights);
        BoneMask::from_weights(weights)
    }

    pub(crate) fn representative_duration(
        &self,
        node_id: CompiledNodeId,
        clips: &[AnimationClip],
    ) -> f32 {
        let Some(node) = self.nodes.get(node_id as usize) else {
            return 1.0;
        };
        let raw = match node {
            CompiledPoseNode::ClipPlayer { clip_slot, .. } => clips
                .get(*clip_slot as usize)
                .map_or(1.0, |clip| clip.duration),
            CompiledPoseNode::Blend1D { space, .. } => space
                .samples()
                .iter()
                .filter_map(|s| clips.get(s.clip_index).map(|c| c.duration))
                .fold(0.0_f32, f32::max),
            CompiledPoseNode::Blend2D { tree, .. } => tree
                .samples()
                .iter()
                .filter_map(|s| clips.get(s.clip_index).map(|c| c.duration))
                .fold(0.0_f32, f32::max),
            CompiledPoseNode::PoseCache { source }
            | CompiledPoseNode::OutputPose { source }
            | CompiledPoseNode::TwoBoneIk { source, .. }
            | CompiledPoseNode::SubStateMachine {
                target_node: source,
            } => self.representative_duration(*source, clips),
            CompiledPoseNode::LayeredBlendPerBone { base, .. } => {
                self.representative_duration(*base, clips)
            }
            CompiledPoseNode::StateMachine { .. } => 1.0,
        };
        if raw.is_finite() && raw > 1e-6 {
            raw
        } else {
            1.0
        }
    }
}

/// Validates and compiles an [`AnimGraphAsset`] into a topologically flattened [`CompiledAnimGraph`].
pub fn compile_anim_graph(
    asset: &AnimGraphAsset,
) -> Result<CompiledAnimGraph, GraphValidationReport> {
    let report = validate_anim_graph(asset);
    if report.has_errors() {
        return Err(report);
    }

    let clip_keys: Vec<String> = asset.clips.keys().cloned().collect();
    let clip_index_by_key: BTreeMap<String, CompiledClipSlot> = clip_keys
        .iter()
        .enumerate()
        .map(|(i, k)| (k.clone(), i as CompiledClipSlot))
        .collect();

    let mask_defs: Vec<(String, BoneMaskDef)> = asset
        .bone_masks
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let mask_index_by_key: BTreeMap<String, CompiledMaskId> = mask_defs
        .iter()
        .enumerate()
        .map(|(i, (k, _))| (k.clone(), i as CompiledMaskId))
        .collect();

    let param_names: Vec<String> = asset.parameters.keys().cloned().collect();
    let param_defs: Vec<AnimParamDef> = asset
        .parameters
        .values()
        .map(|def| AnimParamDef {
            kind: def.kind,
            default: def.default.sanitized(),
        })
        .collect();
    let param_index_by_name: BTreeMap<String, CompiledParamId> = param_names
        .iter()
        .enumerate()
        .map(|(i, k)| (k.clone(), i as CompiledParamId))
        .collect();

    let node_ids = kahn_topological_order(asset);
    let node_index_by_id: BTreeMap<String, CompiledNodeId> = node_ids
        .iter()
        .enumerate()
        .map(|(i, id)| (id.clone(), i as CompiledNodeId))
        .collect();

    let mut nodes = Vec::with_capacity(node_ids.len());
    let mut state_machines = Vec::new();

    for node_id in &node_ids {
        let def = &asset.nodes[node_id];
        let compiled = match def {
            PoseNodeDef::ClipPlayer {
                clip_key,
                looping,
                speed,
            } => CompiledPoseNode::ClipPlayer {
                clip_slot: clip_index_by_key[clip_key],
                looping: *looping,
                speed: sanitize_signed_f32(*speed),
            },
            PoseNodeDef::Blend1D {
                param,
                samples,
                sync_mode,
                event_mode,
            } => {
                let blend_samples: Vec<BlendSample1D> = samples
                    .iter()
                    .map(|s| {
                        BlendSample1D::with_speed(
                            clip_index_by_key[&s.clip_key] as usize,
                            s.threshold,
                            s.speed,
                        )
                    })
                    .collect();
                CompiledPoseNode::Blend1D {
                    param_id: param_index_by_name[param],
                    space: BlendSpace1D::from_samples(blend_samples),
                    sync_mode: *sync_mode,
                    event_mode: *event_mode,
                }
            }
            PoseNodeDef::Blend2D {
                param,
                samples,
                sync_mode,
                event_mode,
            } => {
                let blend_samples: Vec<BlendSample2D> = samples
                    .iter()
                    .map(|s| {
                        BlendSample2D::with_speed(
                            clip_index_by_key[&s.clip_key] as usize,
                            Vec2::new(
                                sanitize_signed_f32(s.position[0]),
                                sanitize_signed_f32(s.position[1]),
                            ),
                            s.speed,
                        )
                    })
                    .collect();
                CompiledPoseNode::Blend2D {
                    param_id: param_index_by_name[param],
                    tree: BlendTree2D::from_samples(blend_samples),
                    sync_mode: *sync_mode,
                    event_mode: *event_mode,
                }
            }
            PoseNodeDef::StateMachine(sm) => {
                let machine_id = state_machines.len() as CompiledMachineId;
                let compiled_sm =
                    compile_state_machine(node_id, sm, &node_index_by_id, &param_index_by_name);
                state_machines.push(compiled_sm);
                CompiledPoseNode::StateMachine { machine_id }
            }
            PoseNodeDef::SubStateMachine { machine_node } => CompiledPoseNode::SubStateMachine {
                target_node: node_index_by_id[machine_node],
            },
            PoseNodeDef::LayeredBlendPerBone {
                base,
                overlay,
                mask_key,
                blend_mode,
                weight_param,
                weight_literal,
            } => CompiledPoseNode::LayeredBlendPerBone {
                base: node_index_by_id[base],
                overlay: node_index_by_id[overlay],
                mask_id: mask_index_by_key[mask_key],
                blend_mode: *blend_mode,
                weight_param: weight_param.as_ref().map(|p| param_index_by_name[p]),
                weight_literal: sanitize_unit_weight(*weight_literal),
            },
            PoseNodeDef::TwoBoneIk(ik) => CompiledPoseNode::TwoBoneIk {
                source: node_index_by_id[&ik.source],
                root_bone: ik.root_bone.clone(),
                mid_bone: ik.mid_bone.clone(),
                tip_bone: ik.tip_bone.clone(),
                target_pos: [
                    sanitize_signed_f32(ik.target_pos[0]),
                    sanitize_signed_f32(ik.target_pos[1]),
                    sanitize_signed_f32(ik.target_pos[2]),
                ],
                pole_target: [
                    sanitize_signed_f32(ik.pole_target[0]),
                    sanitize_signed_f32(ik.pole_target[1]),
                    sanitize_signed_f32(ik.pole_target[2]),
                ],
                max_extension_margin: sanitize_non_negative_f32(ik.max_extension_margin),
                weight_param: ik.weight_param.as_ref().map(|p| param_index_by_name[p]),
                weight_literal: sanitize_unit_weight(ik.weight_literal),
            },
            PoseNodeDef::PoseCache { source } => CompiledPoseNode::PoseCache {
                source: node_index_by_id[source],
            },
            PoseNodeDef::OutputPose { source } => CompiledPoseNode::OutputPose {
                source: node_index_by_id[source],
            },
        };
        nodes.push(compiled);
    }

    let root_node = node_index_by_id[&asset.root_node];
    let structure_hash = compute_structure_hash(asset);

    Ok(CompiledAnimGraph {
        graph_id: asset.graph_id.clone(),
        skeleton_ref: asset.skeleton_ref.clone(),
        structure_hash,
        root_node,
        clip_keys,
        clip_index_by_key,
        mask_defs,
        mask_index_by_key,
        param_names,
        param_defs,
        param_index_by_name,
        node_ids,
        node_index_by_id,
        nodes,
        state_machines,
    })
}

fn kahn_topological_order(asset: &AnimGraphAsset) -> Vec<String> {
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

    let mut order = Vec::with_capacity(asset.nodes.len());
    while let Some(node_id) = ready.pop_first() {
        order.push(node_id.to_string());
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
    order
}

fn compile_state_machine(
    node_id: &str,
    sm: &StateMachineDef,
    node_index_by_id: &BTreeMap<String, CompiledNodeId>,
    param_index_by_name: &BTreeMap<String, CompiledParamId>,
) -> CompiledStateMachine {
    let mut states = Vec::with_capacity(sm.states.len());
    let mut state_index_by_id = BTreeMap::new();

    for (idx, (state_id, state_def)) in sm.states.iter().enumerate() {
        state_index_by_id.insert(state_id.clone(), idx as CompiledStateId);
        states.push(CompiledState {
            state_id: state_id.clone(),
            pose_node: node_index_by_id[&state_def.pose_node],
            looping: state_def.looping,
            speed: sanitize_signed_f32(state_def.speed),
            enter_events: state_def.enter_events.clone(),
            exit_events: state_def.exit_events.clone(),
        });
    }

    let mut transitions: Vec<CompiledTransition> = sm
        .transitions
        .iter()
        .map(|rule| CompiledTransition {
            rule_id: rule.rule_id.clone(),
            from: rule.from.as_ref().map(|f| state_index_by_id[f]),
            to: state_index_by_id[&rule.to],
            priority: rule.priority,
            crossfade_sec: sanitize_non_negative_f32(rule.crossfade_sec),
            exit_time: rule.exit_time.map(sanitize_unit_weight),
            interruptible: rule.interruptible,
            allow_self_transition: rule.allow_self_transition,
            condition: compile_condition_expr(&rule.condition, param_index_by_name),
        })
        .collect();

    transitions.sort_by(|a, b| {
        (Reverse(a.priority), a.rule_id.as_str()).cmp(&(Reverse(b.priority), b.rule_id.as_str()))
    });

    CompiledStateMachine {
        node_id: node_id.to_string(),
        entry_state: state_index_by_id[&sm.entry_state],
        min_transition_interval_sec: sanitize_non_negative_f32(sm.min_transition_interval_sec),
        states,
        state_index_by_id,
        transitions,
    }
}

fn compile_condition_expr(
    expr: &TransitionConditionExpr,
    param_index_by_name: &BTreeMap<String, CompiledParamId>,
) -> CompiledConditionExpr {
    match expr {
        TransitionConditionExpr::Always => CompiledConditionExpr::Always,
        TransitionConditionExpr::ParamCmp { param, op, rhs } => CompiledConditionExpr::ParamCmp {
            param_id: param_index_by_name[param],
            op: *op,
            rhs: rhs.sanitized(),
        },
        TransitionConditionExpr::TriggerFired(param) => {
            CompiledConditionExpr::TriggerFired(param_index_by_name[param])
        }
        TransitionConditionExpr::NormalizedTimeReached(threshold) => {
            CompiledConditionExpr::NormalizedTimeReached(sanitize_unit_weight(*threshold))
        }
        TransitionConditionExpr::NotifyActive { notify_name } => {
            CompiledConditionExpr::NotifyActive {
                notify_name: notify_name.clone(),
            }
        }
        TransitionConditionExpr::Not(inner) => {
            CompiledConditionExpr::Not(Box::new(compile_condition_expr(inner, param_index_by_name)))
        }
        TransitionConditionExpr::And(children) => CompiledConditionExpr::And(
            children
                .iter()
                .map(|c| compile_condition_expr(c, param_index_by_name))
                .collect(),
        ),
        TransitionConditionExpr::Or(children) => CompiledConditionExpr::Or(
            children
                .iter()
                .map(|c| compile_condition_expr(c, param_index_by_name))
                .collect(),
        ),
    }
}

/// Computes the deterministic BLAKE3 semantic structure hash of an [`AnimGraphAsset`].
///
/// Explicitly excludes `editor_layout` so rearranging editor node coordinates never invalidates
/// snapshots, caches, or replay hashes.
#[must_use]
pub fn compute_structure_hash(asset: &AnimGraphAsset) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(ANIM_GRAPH_STRUCTURE_HASH_DOMAIN.as_bytes());
    hasher.write_u32(asset.schema_version);
    hasher.write_str(&asset.graph_id);
    hasher.write_str(&asset.skeleton_ref);
    hasher.write_str(&asset.root_node);

    hasher.write_u64(asset.clips.len() as u64);
    for (k, v) in &asset.clips {
        hasher.write_str(k);
        hasher.write_str(v);
    }

    hasher.write_u64(asset.bone_masks.len() as u64);
    for (k, mask) in &asset.bone_masks {
        hasher.write_str(k);
        hasher.write_u64(mask.include_bones.len() as u64);
        for bone in &mask.include_bones {
            hasher.write_str(bone);
        }
        hasher.write_u64(mask.exclude_bones.len() as u64);
        for bone in &mask.exclude_bones {
            hasher.write_str(bone);
        }
        hasher.write_f32(sanitize_unit_weight(mask.default_weight));
    }

    hasher.write_u64(asset.parameters.len() as u64);
    for (k, def) in &asset.parameters {
        hasher.write_str(k);
        hasher.write_u32(def.kind.hash_tag());
        def.default.hash_into(&mut hasher);
    }

    hasher.write_u64(asset.blackboard_bindings.len() as u64);
    for binding in &asset.blackboard_bindings {
        hasher.write_str(&binding.blackboard_key);
        hasher.write_str(&binding.target_param);
        match binding.conversion {
            BlackboardParamConversion::ExactBool => hasher.write_u32(0),
            BlackboardParamConversion::ExactI64 => hasher.write_u32(1),
            BlackboardParamConversion::F64ToF32Clamp { min, max } => {
                hasher.write_u32(2);
                hasher.write_f32(sanitize_signed_f32(min));
                hasher.write_f32(sanitize_signed_f32(max));
            }
            BlackboardParamConversion::ExactVec2 => hasher.write_u32(3),
        }
    }

    hasher.write_u64(asset.nodes.len() as u64);
    for (node_id, node) in &asset.nodes {
        hasher.write_str(node_id);
        hash_pose_node_def(node, &mut hasher);
    }

    hasher.finalize()
}

fn hash_pose_node_def(node: &PoseNodeDef, hasher: &mut Blake3Hasher) {
    match node {
        PoseNodeDef::ClipPlayer {
            clip_key,
            looping,
            speed,
        } => {
            hasher.write_u32(0);
            hasher.write_str(clip_key);
            hasher.write_bool(*looping);
            hasher.write_f32(sanitize_signed_f32(*speed));
        }
        PoseNodeDef::Blend1D {
            param,
            samples,
            sync_mode,
            event_mode,
        } => {
            hasher.write_u32(1);
            hasher.write_str(param);
            hasher.write_u32(sync_mode.hash_tag());
            hash_event_mode(*event_mode, hasher);
            hasher.write_u64(samples.len() as u64);
            for s in samples {
                hasher.write_str(&s.clip_key);
                hasher.write_f32(sanitize_signed_f32(s.threshold));
                hasher.write_f32(sanitize_signed_f32(s.speed));
            }
        }
        PoseNodeDef::Blend2D {
            param,
            samples,
            sync_mode,
            event_mode,
        } => {
            hasher.write_u32(2);
            hasher.write_str(param);
            hasher.write_u32(sync_mode.hash_tag());
            hash_event_mode(*event_mode, hasher);
            hasher.write_u64(samples.len() as u64);
            for s in samples {
                hasher.write_str(&s.clip_key);
                hasher.write_f32(sanitize_signed_f32(s.position[0]));
                hasher.write_f32(sanitize_signed_f32(s.position[1]));
                hasher.write_f32(sanitize_signed_f32(s.speed));
            }
        }
        PoseNodeDef::StateMachine(sm) => {
            hasher.write_u32(3);
            hasher.write_str(&sm.entry_state);
            hasher.write_f32(sanitize_non_negative_f32(sm.min_transition_interval_sec));
            hasher.write_u64(sm.states.len() as u64);
            for (state_id, state) in &sm.states {
                hasher.write_str(state_id);
                hasher.write_str(&state.pose_node);
                hasher.write_bool(state.looping);
                hasher.write_f32(sanitize_signed_f32(state.speed));
                hash_state_events(&state.enter_events, hasher);
                hash_state_events(&state.exit_events, hasher);
            }
            hasher.write_u64(sm.transitions.len() as u64);
            for rule in &sm.transitions {
                hasher.write_str(&rule.rule_id);
                match &rule.from {
                    Some(from) => {
                        hasher.write_bool(true);
                        hasher.write_str(from);
                    }
                    None => hasher.write_bool(false),
                }
                hasher.write_str(&rule.to);
                hasher.write_i32(rule.priority);
                hasher.write_f32(sanitize_non_negative_f32(rule.crossfade_sec));
                match rule.exit_time {
                    Some(t) => {
                        hasher.write_bool(true);
                        hasher.write_f32(sanitize_unit_weight(t));
                    }
                    None => hasher.write_bool(false),
                }
                hasher.write_bool(rule.interruptible);
                hasher.write_bool(rule.allow_self_transition);
                hash_condition_expr(&rule.condition, hasher);
            }
        }
        PoseNodeDef::SubStateMachine { machine_node } => {
            hasher.write_u32(4);
            hasher.write_str(machine_node);
        }
        PoseNodeDef::LayeredBlendPerBone {
            base,
            overlay,
            mask_key,
            blend_mode,
            weight_param,
            weight_literal,
        } => {
            hasher.write_u32(5);
            hasher.write_str(base);
            hasher.write_str(overlay);
            hasher.write_str(mask_key);
            hasher.write_u32(match blend_mode {
                LayerBlendMode::Override => 0,
                LayerBlendMode::Additive => 1,
            });
            match weight_param {
                Some(p) => {
                    hasher.write_bool(true);
                    hasher.write_str(p);
                }
                None => hasher.write_bool(false),
            }
            hasher.write_f32(sanitize_unit_weight(*weight_literal));
        }
        PoseNodeDef::TwoBoneIk(ik) => {
            hasher.write_u32(6);
            hasher.write_str(&ik.source);
            hasher.write_str(&ik.root_bone);
            hasher.write_str(&ik.mid_bone);
            hasher.write_str(&ik.tip_bone);
            for v in ik.target_pos {
                hasher.write_f32(sanitize_signed_f32(v));
            }
            for v in ik.pole_target {
                hasher.write_f32(sanitize_signed_f32(v));
            }
            hasher.write_f32(sanitize_non_negative_f32(ik.max_extension_margin));
            match &ik.weight_param {
                Some(p) => {
                    hasher.write_bool(true);
                    hasher.write_str(p);
                }
                None => hasher.write_bool(false),
            }
            hasher.write_f32(sanitize_unit_weight(ik.weight_literal));
        }
        PoseNodeDef::PoseCache { source } => {
            hasher.write_u32(7);
            hasher.write_str(source);
        }
        PoseNodeDef::OutputPose { source } => {
            hasher.write_u32(8);
            hasher.write_str(source);
        }
    }
}

fn hash_event_mode(mode: BlendEventMode, hasher: &mut Blake3Hasher) {
    match mode {
        BlendEventMode::DominantClipOnly => hasher.write_u32(0),
        BlendEventMode::AllActiveAboveThreshold(t) => {
            hasher.write_u32(1);
            hasher.write_f32(sanitize_unit_weight(t));
        }
    }
}

fn hash_state_events(events: &[StateEventEmitDef], hasher: &mut Blake3Hasher) {
    hasher.write_u64(events.len() as u64);
    for ev in events {
        hasher.write_str(&ev.event_id);
        match &ev.payload {
            AnimEventPayload::None => hasher.write_u32(0),
            AnimEventPayload::Tag(tag) => {
                hasher.write_u32(1);
                hasher.write_str(tag);
            }
            AnimEventPayload::Int(v) => {
                hasher.write_u32(2);
                hasher.write_i64(*v);
            }
            AnimEventPayload::FloatBits(bits) => {
                hasher.write_u32(3);
                hasher.write_u32(*bits);
            }
            AnimEventPayload::Vec3Bits(bits) => {
                hasher.write_u32(4);
                for b in bits {
                    hasher.write_u32(*b);
                }
            }
            AnimEventPayload::Pairs(pairs) => {
                hasher.write_u32(5);
                hasher.write_u64(pairs.len() as u64);
                for (k, v) in pairs {
                    hasher.write_str(k);
                    hasher.write_str(v);
                }
            }
        }
    }
}

fn hash_condition_expr(expr: &TransitionConditionExpr, hasher: &mut Blake3Hasher) {
    match expr {
        TransitionConditionExpr::Always => hasher.write_u32(0),
        TransitionConditionExpr::ParamCmp { param, op, rhs } => {
            hasher.write_u32(1);
            hasher.write_str(param);
            hasher.write_u32(compare_op_tag(*op));
            rhs.hash_into(hasher);
        }
        TransitionConditionExpr::TriggerFired(param) => {
            hasher.write_u32(2);
            hasher.write_str(param);
        }
        TransitionConditionExpr::NormalizedTimeReached(threshold) => {
            hasher.write_u32(3);
            hasher.write_f32(sanitize_unit_weight(*threshold));
        }
        TransitionConditionExpr::NotifyActive { notify_name } => {
            hasher.write_u32(4);
            hasher.write_str(notify_name);
        }
        TransitionConditionExpr::Not(inner) => {
            hasher.write_u32(5);
            hash_condition_expr(inner, hasher);
        }
        TransitionConditionExpr::And(children) => {
            hasher.write_u32(6);
            hasher.write_u64(children.len() as u64);
            for child in children {
                hash_condition_expr(child, hasher);
            }
        }
        TransitionConditionExpr::Or(children) => {
            hasher.write_u32(7);
            hasher.write_u64(children.len() as u64);
            for child in children {
                hash_condition_expr(child, hasher);
            }
        }
    }
}

#[inline]
const fn compare_op_tag(op: CompareOp) -> u32 {
    match op {
        CompareOp::Equal => 0,
        CompareOp::NotEqual => 1,
        CompareOp::Greater => 2,
        CompareOp::GreaterOrEqual => 3,
        CompareOp::Less => 4,
        CompareOp::LessOrEqual => 5,
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CompiledCrossFade {
    pub from_state: CompiledStateId,
    pub to_state: CompiledStateId,
    pub elapsed_sec: f32,
    pub duration_sec: f32,
    pub interruptible: bool,
}

impl CompiledCrossFade {
    #[must_use]
    pub fn alpha(&self) -> f32 {
        if !self.duration_sec.is_finite() || self.duration_sec <= 1e-6 {
            1.0
        } else {
            sanitize_unit_weight(self.elapsed_sec / self.duration_sec)
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct StateMachineEvalState {
    pub active_state: CompiledStateId,
    pub state_time_sec: f32,
    pub time_since_last_transition_sec: f32,
    pub active_crossfade: Option<CompiledCrossFade>,
    pub transition_count: u64,
    pub transitions_this_tick: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmittedGraphEvent {
    pub machine_id: CompiledMachineId,
    pub state_id: String,
    pub event_id: String,
    pub payload: AnimEventPayload,
    pub is_enter: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct AnimGraphStepOutput {
    pub local_poses: Vec<JointTransform>,
    pub emitted_events: Vec<EmittedGraphEvent>,
    pub total_transitions_this_tick: usize,
    pub capped_by_transition_budget: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct AnimGraphEvalSnapshot {
    pub structure_hash: [u8; 32],
    pub params: Vec<AnimParamLiteral>,
    pub machines: Vec<StateMachineEvalState>,
    pub clip_times: Vec<f32>,
    pub active_notifies: BTreeSet<String>,
}

/// Deterministic zero-wall-clock runtime evaluator for a [`CompiledAnimGraph`].
///
/// Evaluates multi-clip `Blend1D`/`Blend2D`, `LayeredBlendPerBone`, `TwoBoneIk`, and bounded
/// state machines (`MAX_TRANSITIONS_PER_TICK`) in a single linear forward pass over the
/// topologically flattened Pose DAG.
#[derive(Debug, Clone, PartialEq)]
pub struct AnimGraphEvalState {
    structure_hash: [u8; 32],
    params: Vec<AnimParamLiteral>,
    triggers_consumed_this_tick: Vec<bool>,
    machines: Vec<StateMachineEvalState>,
    clip_times: Vec<f32>,
    active_notifies: BTreeSet<String>,
}

impl AnimGraphEvalState {
    #[must_use]
    pub fn new(graph: &CompiledAnimGraph) -> Self {
        let params: Vec<AnimParamLiteral> = graph
            .param_defs
            .iter()
            .map(|def| def.default.sanitized())
            .collect();
        let triggers_consumed_this_tick = vec![false; params.len()];
        let machines: Vec<StateMachineEvalState> = graph
            .state_machines
            .iter()
            .map(|sm| StateMachineEvalState {
                active_state: sm.entry_state,
                state_time_sec: 0.0,
                time_since_last_transition_sec: sm.min_transition_interval_sec,
                active_crossfade: None,
                transition_count: 0,
                transitions_this_tick: 0,
            })
            .collect();
        let clip_times = vec![0.0; graph.nodes.len()];

        Self {
            structure_hash: graph.structure_hash,
            params,
            triggers_consumed_this_tick,
            machines,
            clip_times,
            active_notifies: BTreeSet::new(),
        }
    }

    pub fn set_param(
        &mut self,
        graph: &CompiledAnimGraph,
        name: &str,
        value: AnimParamLiteral,
    ) -> bool {
        let Some(param_id) = graph.param_index(name) else {
            return false;
        };
        let idx = param_id as usize;
        let Some(def) = graph.param_defs.get(idx) else {
            return false;
        };
        if def.kind != value.kind() {
            return false;
        }
        if let Some(slot) = self.params.get_mut(idx) {
            *slot = value.sanitized();
            return true;
        }
        false
    }

    pub fn fire_trigger(&mut self, graph: &CompiledAnimGraph, name: &str) -> bool {
        self.set_param(graph, name, AnimParamLiteral::Trigger(true))
    }

    pub fn set_notify_active(&mut self, notify_name: impl Into<String>, active: bool) {
        let name = notify_name.into();
        if active {
            self.active_notifies.insert(name);
        } else {
            self.active_notifies.remove(&name);
        }
    }

    #[must_use]
    pub fn param(&self, graph: &CompiledAnimGraph, name: &str) -> Option<AnimParamLiteral> {
        let idx = graph.param_index(name)? as usize;
        self.params.get(idx).copied()
    }

    #[must_use]
    pub fn machine_state(&self, machine_id: CompiledMachineId) -> Option<&StateMachineEvalState> {
        self.machines.get(machine_id as usize)
    }

    #[must_use]
    pub fn active_state_name<'a>(
        &self,
        graph: &'a CompiledAnimGraph,
        machine_id: CompiledMachineId,
    ) -> Option<&'a str> {
        let sm = graph.state_machine(machine_id)?;
        let st = self.machines.get(machine_id as usize)?;
        sm.states
            .get(st.active_state as usize)
            .map(|s| s.state_id.as_str())
    }

    /// Advances all state machines and clip clocks by `dt_fixed` and evaluates the Pose DAG
    /// in one linear forward pass.
    #[must_use]
    pub fn step_and_evaluate(
        &mut self,
        graph: &CompiledAnimGraph,
        skeleton: &Skeleton,
        clips: &[AnimationClip],
        dt_fixed: f32,
    ) -> AnimGraphStepOutput {
        let dt = sanitize_non_negative_f32(dt_fixed);
        for flag in &mut self.triggers_consumed_this_tick {
            *flag = false;
        }

        // Advance node playback clocks deterministically.
        for (node_idx, node) in graph.nodes.iter().enumerate() {
            if let Some(time_slot) = self.clip_times.get_mut(node_idx) {
                match node {
                    CompiledPoseNode::ClipPlayer { speed, .. } => {
                        *time_slot = sanitize_non_negative_f32(*time_slot + dt * speed.abs());
                    }
                    CompiledPoseNode::Blend1D { .. } | CompiledPoseNode::Blend2D { .. } => {
                        *time_slot = sanitize_non_negative_f32(*time_slot + dt);
                    }
                    _ => {}
                }
            }
        }

        let mut emitted_events = Vec::new();
        let mut total_transitions_this_tick = 0_usize;
        let mut capped_by_transition_budget = false;

        // Step every state machine with bounded transitions per tick.
        for (machine_idx, sm) in graph.state_machines.iter().enumerate() {
            let Some(m_state) = self.machines.get_mut(machine_idx) else {
                continue;
            };
            m_state.transitions_this_tick = 0;

            let active_speed = sm
                .states
                .get(m_state.active_state as usize)
                .map_or(1.0, |s| s.speed.abs());
            m_state.state_time_sec =
                sanitize_non_negative_f32(m_state.state_time_sec + dt * active_speed);
            m_state.time_since_last_transition_sec =
                sanitize_non_negative_f32(m_state.time_since_last_transition_sec + dt);

            if let Some(cf) = &mut m_state.active_crossfade {
                cf.elapsed_sec = sanitize_non_negative_f32(cf.elapsed_sec + dt);
                if cf.duration_sec <= 1e-6 || cf.elapsed_sec >= cf.duration_sec {
                    m_state.active_crossfade = None;
                }
            }

            let mut steps_done = 0_usize;
            loop {
                let in_uninterruptible_crossfade =
                    m_state.active_crossfade.is_some_and(|cf| !cf.interruptible);
                if in_uninterruptible_crossfade {
                    break;
                }
                if m_state.time_since_last_transition_sec < sm.min_transition_interval_sec
                    && steps_done == 0
                {
                    break;
                }

                let cur_state_idx = m_state.active_state;
                let cur_state = &sm.states[cur_state_idx as usize];
                let duration = graph.representative_duration(cur_state.pose_node, clips);
                let normalized_time = sanitize_unit_weight(m_state.state_time_sec / duration);

                let mut matched_rule: Option<&CompiledTransition> = None;
                let mut matched_triggers: Vec<CompiledParamId> = Vec::new();

                for rule in &sm.transitions {
                    let from_matches = match rule.from {
                        Some(f) => f == cur_state_idx,
                        None => true,
                    };
                    if !from_matches {
                        continue;
                    }
                    if rule.to == cur_state_idx && !rule.allow_self_transition {
                        continue;
                    }
                    if let Some(exit_time) = rule.exit_time
                        && normalized_time + 1e-6 < exit_time
                    {
                        continue;
                    }
                    matched_triggers.clear();
                    if eval_compiled_condition(
                        &rule.condition,
                        &self.params,
                        normalized_time,
                        &self.active_notifies,
                        &mut matched_triggers,
                    ) {
                        matched_rule = Some(rule);
                        break;
                    }
                }

                let Some(rule) = matched_rule else {
                    break;
                };

                if steps_done >= MAX_TRANSITIONS_PER_TICK {
                    capped_by_transition_budget = true;
                    break;
                }

                for trigger_id in &matched_triggers {
                    if let Some(slot) = self
                        .triggers_consumed_this_tick
                        .get_mut(*trigger_id as usize)
                    {
                        *slot = true;
                    }
                }

                // Emit exit events for previous state.
                let prev_state = &sm.states[cur_state_idx as usize];
                for ev in &prev_state.exit_events {
                    emitted_events.push(EmittedGraphEvent {
                        machine_id: machine_idx as CompiledMachineId,
                        state_id: prev_state.state_id.clone(),
                        event_id: ev.event_id.clone(),
                        payload: ev.payload.clone(),
                        is_enter: false,
                    });
                }

                // Apply transition.
                if rule.crossfade_sec > 1e-6 {
                    m_state.active_crossfade = Some(CompiledCrossFade {
                        from_state: cur_state_idx,
                        to_state: rule.to,
                        elapsed_sec: 0.0,
                        duration_sec: rule.crossfade_sec,
                        interruptible: rule.interruptible,
                    });
                } else {
                    m_state.active_crossfade = None;
                }
                m_state.active_state = rule.to;
                m_state.state_time_sec = 0.0;
                m_state.time_since_last_transition_sec = 0.0;
                m_state.transition_count = m_state.transition_count.saturating_add(1);
                m_state.transitions_this_tick = m_state.transitions_this_tick.saturating_add(1);
                steps_done += 1;
                total_transitions_this_tick += 1;

                // Emit enter events for new state.
                let next_state = &sm.states[rule.to as usize];
                for ev in &next_state.enter_events {
                    emitted_events.push(EmittedGraphEvent {
                        machine_id: machine_idx as CompiledMachineId,
                        state_id: next_state.state_id.clone(),
                        event_id: ev.event_id.clone(),
                        payload: ev.payload.clone(),
                        is_enter: true,
                    });
                }

                // Stop chaining if the new transition requires a non-zero crossfade or min interval.
                if rule.crossfade_sec > 1e-6 || sm.min_transition_interval_sec > 1e-6 {
                    break;
                }
            }
        }

        // Reset consumed triggers at end of fixed tick so parallel state machines saw consistent values.
        for (idx, consumed) in self.triggers_consumed_this_tick.iter().enumerate() {
            if *consumed && let Some(AnimParamLiteral::Trigger(flag)) = self.params.get_mut(idx) {
                *flag = false;
            }
        }

        // Single linear forward scan over topologically ordered Pose DAG (child_idx < parent_idx).
        let bind_pose = skeleton.default_local_poses();
        let mut node_poses: Vec<Vec<JointTransform>> = Vec::with_capacity(graph.nodes.len());

        for (node_idx, node) in graph.nodes.iter().enumerate() {
            let pose = match node {
                CompiledPoseNode::ClipPlayer {
                    clip_slot, looping, ..
                } => {
                    let time = self.clip_times.get(node_idx).copied().unwrap_or(0.0);
                    clips.get(*clip_slot as usize).map_or_else(
                        || bind_pose.clone(),
                        |clip| clip.sample(skeleton, time, *looping),
                    )
                }
                CompiledPoseNode::Blend1D {
                    param_id, space, ..
                } => {
                    let p = self
                        .params
                        .get(*param_id as usize)
                        .and_then(|v| v.as_float())
                        .unwrap_or(0.0);
                    let time = self.clip_times.get(node_idx).copied().unwrap_or(0.0);
                    let weights = space.evaluate_weights(p);
                    blend_clips_weighted(&weights, time, true, skeleton, clips)
                }
                CompiledPoseNode::Blend2D { param_id, tree, .. } => {
                    let [x, y] = self
                        .params
                        .get(*param_id as usize)
                        .and_then(|v| v.as_vec2())
                        .unwrap_or([0.0, 0.0]);
                    let time = self.clip_times.get(node_idx).copied().unwrap_or(0.0);
                    let weights = tree.evaluate_weights(Vec2::new(x, y));
                    blend_clips_weighted(&weights, time, true, skeleton, clips)
                }
                CompiledPoseNode::StateMachine { machine_id } => {
                    let sm = &graph.state_machines[*machine_id as usize];
                    let m_state = &self.machines[*machine_id as usize];
                    if let Some(cf) = m_state.active_crossfade {
                        let from_node = sm.states[cf.from_state as usize].pose_node as usize;
                        let to_node = sm.states[cf.to_state as usize].pose_node as usize;
                        let alpha = cf.alpha();
                        blend_pose_pair(&node_poses[from_node], &node_poses[to_node], alpha)
                    } else {
                        let active_node =
                            sm.states[m_state.active_state as usize].pose_node as usize;
                        node_poses[active_node].clone()
                    }
                }
                CompiledPoseNode::SubStateMachine { target_node } => {
                    node_poses[*target_node as usize].clone()
                }
                CompiledPoseNode::LayeredBlendPerBone {
                    base,
                    overlay,
                    mask_id,
                    blend_mode,
                    weight_param,
                    weight_literal,
                } => {
                    let weight = resolve_weight(&self.params, *weight_param, *weight_literal);
                    let mask = graph.resolve_bone_mask(*mask_id, skeleton);
                    match blend_mode {
                        LayerBlendMode::Override => blend_poses_masked(
                            &node_poses[*base as usize],
                            &node_poses[*overlay as usize],
                            &mask,
                            weight,
                        ),
                        LayerBlendMode::Additive => blend_poses_additive(
                            &node_poses[*base as usize],
                            &node_poses[*overlay as usize],
                            &bind_pose,
                            &mask,
                            weight,
                        ),
                    }
                }
                CompiledPoseNode::TwoBoneIk {
                    source,
                    root_bone,
                    mid_bone,
                    tip_bone,
                    target_pos,
                    pole_target,
                    max_extension_margin,
                    weight_param,
                    weight_literal,
                } => {
                    let mut pose = node_poses[*source as usize].clone();
                    let weight = resolve_weight(&self.params, *weight_param, *weight_literal);
                    if weight > 1e-6 {
                        apply_two_bone_ik_to_local_pose(
                            skeleton,
                            &mut pose,
                            root_bone,
                            mid_bone,
                            tip_bone,
                            Vec3::from_array(*target_pos),
                            Vec3::from_array(*pole_target),
                            *max_extension_margin,
                            weight,
                        );
                    }
                    pose
                }
                CompiledPoseNode::PoseCache { source }
                | CompiledPoseNode::OutputPose { source } => node_poses[*source as usize].clone(),
            };
            node_poses.push(pose);
        }

        let local_poses = node_poses
            .get(graph.root_node as usize)
            .cloned()
            .unwrap_or(bind_pose);

        AnimGraphStepOutput {
            local_poses,
            emitted_events,
            total_transitions_this_tick,
            capped_by_transition_budget,
        }
    }

    #[must_use]
    pub fn state_hash_blake3(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(b"unbound.animgraph.runtime.v1:");
        hasher.write_bytes(&self.structure_hash);

        hasher.write_u64(self.params.len() as u64);
        for p in &self.params {
            p.hash_into(&mut hasher);
        }

        hasher.write_u64(self.machines.len() as u64);
        for m in &self.machines {
            hasher.write_u32(m.active_state);
            hasher.write_f32(sanitize_non_negative_f32(m.state_time_sec));
            hasher.write_f32(sanitize_non_negative_f32(m.time_since_last_transition_sec));
            hasher.write_u64(m.transition_count);
            hasher.write_u32(m.transitions_this_tick);
            match m.active_crossfade {
                Some(cf) => {
                    hasher.write_bool(true);
                    hasher.write_u32(cf.from_state);
                    hasher.write_u32(cf.to_state);
                    hasher.write_f32(sanitize_non_negative_f32(cf.elapsed_sec));
                    hasher.write_f32(sanitize_non_negative_f32(cf.duration_sec));
                    hasher.write_bool(cf.interruptible);
                }
                None => hasher.write_bool(false),
            }
        }

        hasher.write_u64(self.clip_times.len() as u64);
        for &t in &self.clip_times {
            hasher.write_f32(sanitize_non_negative_f32(t));
        }

        hasher.write_u64(self.active_notifies.len() as u64);
        for notify in &self.active_notifies {
            hasher.write_str(notify);
        }

        hasher.finalize()
    }

    #[must_use]
    pub fn capture_snapshot(&self) -> AnimGraphEvalSnapshot {
        AnimGraphEvalSnapshot {
            structure_hash: self.structure_hash,
            params: self.params.clone(),
            machines: self.machines.clone(),
            clip_times: self.clip_times.clone(),
            active_notifies: self.active_notifies.clone(),
        }
    }

    pub fn restore_snapshot(
        &mut self,
        snapshot: &AnimGraphEvalSnapshot,
    ) -> Result<(), AnimGraphError> {
        if snapshot.structure_hash != self.structure_hash {
            return Err(AnimGraphError::StructureHashMismatch {
                expected: self.structure_hash,
                actual: snapshot.structure_hash,
            });
        }
        self.params = snapshot.params.clone();
        self.triggers_consumed_this_tick.fill(false);
        self.machines = snapshot.machines.clone();
        self.clip_times = snapshot.clip_times.clone();
        self.active_notifies = snapshot.active_notifies.clone();
        Ok(())
    }
}

pub(crate) fn resolve_weight(
    params: &[AnimParamLiteral],
    weight_param: Option<CompiledParamId>,
    weight_literal: f32,
) -> f32 {
    if let Some(param_id) = weight_param
        && let Some(v) = params.get(param_id as usize).and_then(|p| p.as_float())
    {
        return sanitize_unit_weight(v);
    }
    sanitize_unit_weight(weight_literal)
}

pub(crate) fn blend_pose_pair_into(
    from: &[JointTransform],
    to: &[JointTransform],
    alpha: f32,
    out: &mut Vec<JointTransform>,
) {
    let w = sanitize_unit_weight(alpha);
    out.clear();
    for (i, a) in from.iter().enumerate() {
        if let Some(&b) = to.get(i) {
            out.push(a.blend(b, w));
        } else {
            out.push(a.sanitized());
        }
    }
}

pub(crate) fn blend_pose_pair(
    from: &[JointTransform],
    to: &[JointTransform],
    alpha: f32,
) -> Vec<JointTransform> {
    let mut out = Vec::with_capacity(from.len());
    blend_pose_pair_into(from, to, alpha, &mut out);
    out
}

#[expect(clippy::too_many_arguments)]
pub(crate) fn apply_two_bone_ik_to_local_pose_with_scratch(
    skeleton: &Skeleton,
    local_poses: &mut [JointTransform],
    root_bone: &str,
    mid_bone: &str,
    tip_bone: &str,
    target_pos: Vec3,
    pole_target: Vec3,
    max_extension_margin: f32,
    weight: f32,
    model_matrices: &mut Vec<Mat4>,
) {
    let (Some(root_idx), Some(mid_idx), Some(tip_idx)) = (
        skeleton.joint_index(root_bone),
        skeleton.joint_index(mid_bone),
        skeleton.joint_index(tip_bone),
    ) else {
        return;
    };

    let joint_count = skeleton.joint_count();
    model_matrices.clear();
    model_matrices.resize(joint_count, Mat4::IDENTITY);
    for &idx in skeleton.eval_order() {
        let local_mat = local_poses
            .get(idx)
            .copied()
            .unwrap_or_default()
            .to_matrix();
        let parent_mat = skeleton
            .joint(idx)
            .and_then(|j| j.parent)
            .map_or(Mat4::IDENTITY, |p| model_matrices[p]);
        model_matrices[idx] = parent_mat * local_mat;
    }

    let root_pos = model_matrices[root_idx].col(3).truncate();
    let mid_pos = model_matrices[mid_idx].col(3).truncate();
    let tip_pos = model_matrices[tip_idx].col(3).truncate();

    let solution = solve_two_bone_ik(TwoBoneIkInput::new(
        root_pos,
        mid_pos,
        tip_pos,
        target_pos,
        pole_target,
        max_extension_margin,
    ));

    if solution.is_finite() {
        let w = sanitize_unit_weight(weight);
        let upper_delta = slerp_shortest_arc(Quat::IDENTITY, solution.upper_rotation, w);
        let lower_delta = slerp_shortest_arc(Quat::IDENTITY, solution.lower_local_delta(), w);
        if let Some(root_pose) = local_poses.get_mut(root_idx) {
            root_pose.rotation = normalize_quat_safe(upper_delta * root_pose.rotation);
        }
        if let Some(mid_pose) = local_poses.get_mut(mid_idx) {
            mid_pose.rotation = normalize_quat_safe(lower_delta * mid_pose.rotation);
        }
    }
}

#[expect(clippy::too_many_arguments)]
pub(crate) fn apply_two_bone_ik_to_local_pose(
    skeleton: &Skeleton,
    local_poses: &mut [JointTransform],
    root_bone: &str,
    mid_bone: &str,
    tip_bone: &str,
    target_pos: Vec3,
    pole_target: Vec3,
    max_extension_margin: f32,
    weight: f32,
) {
    let mut model_matrices = Vec::with_capacity(skeleton.joint_count());
    apply_two_bone_ik_to_local_pose_with_scratch(
        skeleton,
        local_poses,
        root_bone,
        mid_bone,
        tip_bone,
        target_pos,
        pole_target,
        max_extension_margin,
        weight,
        &mut model_matrices,
    );
}

pub(crate) fn eval_compiled_condition_with_lookup<F>(
    expr: &CompiledConditionExpr,
    params: &[AnimParamLiteral],
    normalized_time: f32,
    is_notify_active: &F,
    used_triggers: &mut Vec<CompiledParamId>,
) -> bool
where
    F: Fn(&str) -> bool,
{
    match expr {
        CompiledConditionExpr::Always => true,
        CompiledConditionExpr::ParamCmp { param_id, op, rhs } => {
            let Some(&actual) = params.get(*param_id as usize) else {
                return false;
            };
            match (actual, *rhs) {
                (AnimParamLiteral::Bool(a), AnimParamLiteral::Bool(b)) => match op {
                    CompareOp::Equal => a == b,
                    CompareOp::NotEqual => a != b,
                    _ => false,
                },
                (AnimParamLiteral::Int(a), AnimParamLiteral::Int(b)) => compare_i64(a, *op, b),
                (AnimParamLiteral::Float(a), AnimParamLiteral::Float(b)) => {
                    compare_f32(sanitize_signed_f32(a), *op, sanitize_signed_f32(b))
                }
                _ => false,
            }
        }
        CompiledConditionExpr::TriggerFired(param_id) => {
            let fired = params
                .get(*param_id as usize)
                .and_then(|v| v.as_trigger())
                .unwrap_or(false);
            if fired {
                used_triggers.push(*param_id);
            }
            fired
        }
        CompiledConditionExpr::NormalizedTimeReached(threshold) => {
            normalized_time + 1e-6 >= *threshold
        }
        CompiledConditionExpr::NotifyActive { notify_name } => is_notify_active(notify_name),
        CompiledConditionExpr::Not(inner) => {
            let saved_len = used_triggers.len();
            let result = !eval_compiled_condition_with_lookup(
                inner,
                params,
                normalized_time,
                is_notify_active,
                used_triggers,
            );
            used_triggers.truncate(saved_len);
            result
        }
        CompiledConditionExpr::And(children) => {
            let start_len = used_triggers.len();
            for child in children {
                if !eval_compiled_condition_with_lookup(
                    child,
                    params,
                    normalized_time,
                    is_notify_active,
                    used_triggers,
                ) {
                    used_triggers.truncate(start_len);
                    return false;
                }
            }
            true
        }
        CompiledConditionExpr::Or(children) => {
            for child in children {
                let start_len = used_triggers.len();
                if eval_compiled_condition_with_lookup(
                    child,
                    params,
                    normalized_time,
                    is_notify_active,
                    used_triggers,
                ) {
                    return true;
                }
                used_triggers.truncate(start_len);
            }
            false
        }
    }
}

pub(crate) fn eval_compiled_condition(
    expr: &CompiledConditionExpr,
    params: &[AnimParamLiteral],
    normalized_time: f32,
    active_notifies: &BTreeSet<String>,
    used_triggers: &mut Vec<CompiledParamId>,
) -> bool {
    eval_compiled_condition_with_lookup(
        expr,
        params,
        normalized_time,
        &|name| active_notifies.contains(name),
        used_triggers,
    )
}

#[inline]
const fn compare_i64(actual: i64, op: CompareOp, threshold: i64) -> bool {
    match op {
        CompareOp::Equal => actual == threshold,
        CompareOp::NotEqual => actual != threshold,
        CompareOp::Greater => actual > threshold,
        CompareOp::GreaterOrEqual => actual >= threshold,
        CompareOp::Less => actual < threshold,
        CompareOp::LessOrEqual => actual <= threshold,
    }
}

#[inline]
fn compare_f32(actual: f32, op: CompareOp, threshold: f32) -> bool {
    match op {
        CompareOp::Equal => (actual - threshold).abs() <= 1e-6,
        CompareOp::NotEqual => (actual - threshold).abs() > 1e-6,
        CompareOp::Greater => actual > threshold,
        CompareOp::GreaterOrEqual => actual >= threshold,
        CompareOp::Less => actual < threshold,
        CompareOp::LessOrEqual => actual <= threshold,
    }
}

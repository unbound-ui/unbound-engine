use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use glam::{Mat4, Quat, Vec2, Vec3};
use unbound_engine_core::canonical_f32_bits;
use unbound_engine_core::{Blake3Hasher, PieParticipant};

use crate::blend_tree::BlendSampleWeight;
use crate::clip::AnimationClip;
use crate::event_track::{AnimNotifyPhase, AnimationEvent, EventTriggerCursor, NotifyEndReason};
use crate::graph_compiler::{
    CompiledAnimGraph, CompiledMachineId, CompiledNodeId, CompiledParamId, CompiledPoseNode,
    CompiledStateId, CompiledStateMachine, CompiledTransition, EmittedGraphEvent,
    apply_two_bone_ik_to_local_pose_with_scratch, blend_pose_pair_into, compile_anim_graph,
    eval_compiled_condition_with_lookup, resolve_weight,
};
use crate::graph_schema::{
    AnimGraphAsset, AnimParamLiteral, BlendEventMode, BlendSyncMode, MAX_TRANSITIONS_PER_TICK,
    sanitize_non_negative_f32, sanitize_signed_f32, sanitize_unit_weight,
};
use crate::graph_validator::{DiagnosticSeverity, GraphDiagnostic, GraphValidationReport};
use crate::mixer::{
    FiredAnimationEvent, LayerBlendMode, blend_poses_additive_weights_into,
    blend_poses_masked_weights_into,
};
use crate::pose::SkeletonPose;
use crate::root_motion::{
    RootMotionConfig, RootMotionDelta, extract_clip_root_motion, strip_root_motion_from_pose,
};
use crate::skeleton::{JointTransform, Skeleton, normalize_quat_safe};

pub const E_AG_HOT_RELOAD_ORPHAN_STATE: &str = "E_AG_HOT_RELOAD_ORPHAN_STATE";
pub const W_AG_HOT_RELOAD_ORPHAN_RESET: &str = "W_AG_HOT_RELOAD_ORPHAN_RESET";
pub const I_AG_HOT_RELOAD_PARAM_DROPPED: &str = "I_AG_HOT_RELOAD_PARAM_DROPPED";
pub const I_AG_HOT_RELOAD_PARAM_RETYPED: &str = "I_AG_HOT_RELOAD_PARAM_RETYPED";
pub const I_AG_HOT_RELOAD_CROSSFADE_ENDED: &str = "I_AG_HOT_RELOAD_CROSSFADE_ENDED";

/// Policy controlling how [`AnimGraphRuntime`] handles an active state that no longer exists
/// after a frame-boundary hot-reload (ADR-0009 Section 6.3).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GraphHotReloadOrphanPolicy {
    /// Reset the affected state machine to the new graph's `entry_state` (`state_time = 0.0`)
    /// and emit [`NotifyEndReason::Cancelled`] for all active notify states lost in the reset.
    #[default]
    ResetToEntryState,
    /// Abort the hot-reload transaction with a diagnostic and retain 100% of the previous graph
    /// and runtime state.
    AbortWithDiagnostic,
}

/// Failure modes for [`AnimGraphRuntime::hot_reload`] and [`AnimGraphRuntime::hot_reload_compiled`].
///
/// Every error variant guarantees zero partial mutation: the previous compiled graph and runtime
/// state remain 100% intact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HotReloadError {
    /// Stage 1 static validation failed.
    ValidationFailed(GraphValidationReport),
    /// Stage 2 aborted because an active state was removed under
    /// [`GraphHotReloadOrphanPolicy::AbortWithDiagnostic`].
    OrphanStateAborted {
        machine_id: String,
        missing_state_id: String,
        diagnostics: Vec<GraphDiagnostic>,
    },
    /// Stage 2 commit is frozen because a `.replay` or `TimeMachine` session holds a lock.
    LockedByReplayOrTimeMachine,
}

impl fmt::Display for HotReloadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ValidationFailed(report) => write!(
                f,
                "anim graph hot-reload stage 1 validation failed with {} error(s)",
                report.error_count()
            ),
            Self::OrphanStateAborted {
                machine_id,
                missing_state_id,
                ..
            } => write!(
                f,
                "anim graph hot-reload aborted: state '{missing_state_id}' removed from machine '{machine_id}'"
            ),
            Self::LockedByReplayOrTimeMachine => {
                write!(
                    f,
                    "anim graph hot-reload frozen while replay/time-machine lock is active"
                )
            }
        }
    }
}

impl std::error::Error for HotReloadError {}

/// Deterministic summary produced by a successful hot-reload commit.
#[derive(Debug, Clone, PartialEq)]
pub struct HotReloadReport {
    pub old_structure_hash: [u8; 32],
    pub new_structure_hash: [u8; 32],
    pub preserved_params: Vec<String>,
    pub added_params: Vec<String>,
    pub dropped_params: Vec<String>,
    pub reanchored_machines: Vec<String>,
    pub reset_machines: Vec<String>,
    pub cancelled_events: Vec<FiredAnimationEvent>,
    pub diagnostics: Vec<GraphDiagnostic>,
}

/// Active cross-fade runtime state inside a [`StateMachineRuntime`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CrossFadeRuntime {
    pub from_state: CompiledStateId,
    pub to_state: CompiledStateId,
    pub elapsed_sec: f32,
    pub duration_sec: f32,
    pub interruptible: bool,
}

impl CrossFadeRuntime {
    #[must_use]
    pub fn alpha(&self) -> f32 {
        if !self.duration_sec.is_finite() || self.duration_sec <= 1e-6 {
            1.0
        } else {
            sanitize_unit_weight(self.elapsed_sec / self.duration_sec)
        }
    }
}

/// Deterministic runtime state for a single compiled state machine instance.
#[derive(Debug, Clone, PartialEq)]
pub struct StateMachineRuntime {
    pub active_state: CompiledStateId,
    pub state_time_sec: f32,
    pub time_since_last_transition_sec: f32,
    pub active_crossfade: Option<CrossFadeRuntime>,
    pub transition_count: u64,
    pub interrupt_count: u64,
    pub transitions_this_tick: u32,
}

/// Per-clip playback clock and event cursor for a `Blend1D` / `Blend2D` sample slot.
#[derive(Debug, Clone, PartialEq)]
pub struct SampleCursorState {
    pub time_sec: f32,
    pub cursor: EventTriggerCursor,
}

/// Per-node deterministic playback clock and event cursor state.
#[derive(Debug, Clone, PartialEq)]
pub enum NodePlaybackRuntime {
    None,
    Clip {
        time_sec: f32,
        cursor: EventTriggerCursor,
    },
    Blend {
        normalized_phase: f32,
        sample_cursors: BTreeMap<usize, SampleCursorState>,
    },
}

/// Output produced by a single fixed-step evaluation of [`AnimGraphRuntime`].
#[derive(Debug, Clone, PartialEq)]
pub struct AnimGraphRuntimeStepOutput {
    pub local_poses: Vec<JointTransform>,
    pub root_motion: RootMotionDelta,
    pub fired_events: Vec<FiredAnimationEvent>,
    pub state_events: Vec<EmittedGraphEvent>,
    pub total_transitions_this_tick: usize,
    pub capped_by_transition_budget: bool,
}

/// Summary metadata produced by [`AnimGraphRuntime::step_fixed_into`].
#[derive(Debug, Default, Clone, Copy, PartialEq)]
pub struct AnimGraphStepSummary {
    pub root_motion: RootMotionDelta,
    pub total_transitions_this_tick: usize,
    pub capped_by_transition_budget: bool,
}

/// Reusable scratch buffers for zero-allocation steady-state [`AnimGraphRuntime`] evaluation.
#[derive(Debug, Default, Clone)]
pub struct AnimGraphEvalScratch {
    node_root_motions: Vec<RootMotionDelta>,
    blend_weights_cache: Vec<Vec<BlendSampleWeight>>,
    blend_2d_raw_weights: Vec<f64>,
    event_scratch: Vec<AnimationEvent>,
    matched_triggers: Vec<CompiledParamId>,
    bind_pose: Vec<JointTransform>,
    node_poses: Vec<Vec<JointTransform>>,
    blend_accum_t: Vec<Vec3>,
    blend_accum_s: Vec<Vec3>,
    blend_accum_r: Vec<glam::Vec4>,
    blend_ref_r: Vec<Option<Quat>>,
    blend_sample_pose: Vec<JointTransform>,
    mask_weights: Vec<f32>,
    ik_model_matrices: Vec<Mat4>,
}

impl PartialEq for AnimGraphEvalScratch {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

/// Full deterministic runtime for a [`CompiledAnimGraph`] (ADR-0009 T2).
///
/// Features:
/// - Zero wall-clock, deterministic ordered collections only, canonicalized IEEE-754 float bits.
/// - Single linear forward pass over the Kahn-flattened Pose DAG (`child_idx < parent_idx`).
/// - True multi-clip `Blend1D`/`Blend2D` with `BlendSyncMode` and `BlendEventMode`.
/// - `LayeredBlendPerBone` (Override / Additive) and `TwoBoneIk` post-pass.
/// - Bounded state machine transitions (`MAX_TRANSITIONS_PER_TICK = 4`) with single-tick
///   trigger latching and end-of-tick self-consumption.
/// - Compact `ANGP` binary TimeMachine snapshots (`HashLayer::Animation`) with strict
///   `graph_structure_hash` verification.
/// - Safe frame-boundary hot-reload re-anchoring with [`GraphHotReloadOrphanPolicy`] and
///   [`NotifyEndReason::Cancelled`] cleanup.
#[derive(Debug, Clone, PartialEq)]
pub struct AnimGraphRuntime {
    pub(crate) compiled: CompiledAnimGraph,
    pub(crate) params: Vec<AnimParamLiteral>,
    pub(crate) triggers_consumed_this_tick: Vec<bool>,
    pub(crate) machines: Vec<StateMachineRuntime>,
    pub(crate) node_playbacks: Vec<NodePlaybackRuntime>,
    pub(crate) manual_active_notifies: BTreeSet<String>,
    pub(crate) derived_active_notifies: BTreeSet<String>,
    pub(crate) pose: SkeletonPose,
    pub(crate) last_root_motion: RootMotionDelta,
    pub(crate) last_events: Vec<FiredAnimationEvent>,
    pub(crate) reload_locked: bool,
    pub(crate) pie_snapshot: Option<Vec<u8>>,
    pub(crate) eval_scratch: AnimGraphEvalScratch,
}

impl AnimGraphRuntime {
    #[must_use]
    pub fn new(compiled: CompiledAnimGraph, skeleton: &Skeleton) -> Self {
        let params: Vec<AnimParamLiteral> = compiled
            .param_defs()
            .iter()
            .map(|def| def.default.sanitized())
            .collect();
        let triggers_consumed_this_tick = vec![false; params.len()];
        let machines = init_machine_states(&compiled);
        let node_playbacks = init_node_playbacks(&compiled);
        let pose = SkeletonPose::from_skeleton(skeleton);

        Self {
            compiled,
            params,
            triggers_consumed_this_tick,
            machines,
            node_playbacks,
            manual_active_notifies: BTreeSet::new(),
            derived_active_notifies: BTreeSet::new(),
            pose,
            last_root_motion: RootMotionDelta::ZERO,
            last_events: Vec::new(),
            reload_locked: false,
            pie_snapshot: None,
            eval_scratch: AnimGraphEvalScratch::default(),
        }
    }

    pub fn from_asset(
        asset: &AnimGraphAsset,
        skeleton: &Skeleton,
    ) -> Result<Self, GraphValidationReport> {
        let compiled = compile_anim_graph(asset)?;
        Ok(Self::new(compiled, skeleton))
    }

    #[must_use]
    pub const fn compiled(&self) -> &CompiledAnimGraph {
        &self.compiled
    }

    #[must_use]
    pub const fn structure_hash(&self) -> [u8; 32] {
        self.compiled.structure_hash()
    }

    #[must_use]
    pub const fn pose(&self) -> &SkeletonPose {
        &self.pose
    }

    #[must_use]
    pub const fn last_root_motion(&self) -> RootMotionDelta {
        self.last_root_motion
    }

    #[must_use]
    pub fn last_events(&self) -> &[FiredAnimationEvent] {
        &self.last_events
    }

    #[must_use]
    pub const fn is_reload_locked(&self) -> bool {
        self.reload_locked
    }

    /// Locks or unlocks Stage 2 hot-reload commits (e.g., while `.replay` or `TimeMachine` is active).
    pub const fn set_reload_locked(&mut self, locked: bool) {
        self.reload_locked = locked;
    }

    pub fn set_param(&mut self, name: &str, value: AnimParamLiteral) -> bool {
        let Some(param_id) = self.compiled.param_index(name) else {
            return false;
        };
        let idx = param_id as usize;
        let Some(def) = self.compiled.param_defs().get(idx) else {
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

    pub fn fire_trigger(&mut self, name: &str) -> bool {
        self.set_param(name, AnimParamLiteral::Trigger(true))
    }

    #[must_use]
    pub fn param(&self, name: &str) -> Option<AnimParamLiteral> {
        let idx = self.compiled.param_index(name)? as usize;
        self.params.get(idx).copied()
    }

    pub fn set_notify_active(&mut self, notify_name: impl Into<String>, active: bool) {
        let name = notify_name.into();
        if active {
            self.manual_active_notifies.insert(name);
        } else {
            self.manual_active_notifies.remove(&name);
        }
    }

    #[must_use]
    pub fn is_notify_active(&self, notify_name: &str) -> bool {
        self.derived_active_notifies.contains(notify_name)
            || self.manual_active_notifies.contains(notify_name)
    }

    #[must_use]
    pub fn active_notifies(&self) -> BTreeSet<String> {
        let mut combined = self.derived_active_notifies.clone();
        combined.extend(self.manual_active_notifies.iter().cloned());
        combined
    }

    #[must_use]
    pub fn machine_state(&self, machine_id: CompiledMachineId) -> Option<&StateMachineRuntime> {
        self.machines.get(machine_id as usize)
    }

    #[must_use]
    pub fn active_state_name(&self, machine_id: CompiledMachineId) -> Option<&str> {
        let sm = self.compiled.state_machine(machine_id)?;
        let st = self.machines.get(machine_id as usize)?;
        sm.states
            .get(st.active_state as usize)
            .map(|s| s.state_id.as_str())
    }

    #[must_use]
    pub fn machine_id_by_node(&self, node_id: &str) -> Option<CompiledMachineId> {
        let node_idx = self.compiled.node_index(node_id)?;
        match self.compiled.nodes().get(node_idx as usize) {
            Some(CompiledPoseNode::StateMachine { machine_id }) => Some(*machine_id),
            _ => None,
        }
    }

    #[must_use]
    pub fn node_playback(&self, node_id: CompiledNodeId) -> Option<&NodePlaybackRuntime> {
        self.node_playbacks.get(node_id as usize)
    }

    /// Resets runtime state back to initial defaults, emitting [`NotifyEndReason::Cancelled`] for
    /// all currently active clip notify states.
    pub fn reset_pie_state_with_events(
        &mut self,
        clips: &[AnimationClip],
        skeleton: &Skeleton,
    ) -> Vec<FiredAnimationEvent> {
        let mut ended = Vec::new();
        for (node_idx, playback) in self.node_playbacks.iter_mut().enumerate() {
            flush_playback_notifies(
                node_idx,
                self.compiled.nodes().get(node_idx),
                playback,
                clips,
                NotifyEndReason::Cancelled,
                &mut self.eval_scratch.event_scratch,
                &mut ended,
            );
        }
        self.reset_runtime_fields(Some(skeleton));
        ended
    }

    pub(crate) fn reset_runtime_fields(&mut self, skeleton: Option<&Skeleton>) {
        self.params = self
            .compiled
            .param_defs()
            .iter()
            .map(|def| def.default.sanitized())
            .collect();
        self.triggers_consumed_this_tick.fill(false);
        self.machines = init_machine_states(&self.compiled);
        self.node_playbacks = init_node_playbacks(&self.compiled);
        self.manual_active_notifies.clear();
        self.derived_active_notifies.clear();
        if let Some(skel) = skeleton {
            self.pose.reset_to_bind_pose(skel, Mat4::IDENTITY);
        }
        self.last_root_motion = RootMotionDelta::ZERO;
        self.last_events.clear();
    }

    /// Advances all node playback clocks, event cursors, and bounded state machines by `dt_fixed`
    /// and evaluates the flattened Pose DAG in one deterministic linear forward pass.
    #[must_use]
    pub fn step_fixed(
        &mut self,
        skeleton: &Skeleton,
        clips: &[AnimationClip],
        dt_fixed: f32,
        root_world: Mat4,
        root_motion_config: Option<RootMotionConfig>,
    ) -> AnimGraphRuntimeStepOutput {
        let mut fired_events = Vec::new();
        let mut state_events = Vec::new();
        let summary = self.step_fixed_into(
            skeleton,
            clips,
            dt_fixed,
            root_world,
            root_motion_config,
            &mut fired_events,
            &mut state_events,
        );
        let root_idx = self.compiled.root_node() as usize;
        let node_count = self.compiled.nodes().len();
        let local_poses = if root_idx < node_count {
            self.eval_scratch
                .node_poses
                .get(root_idx)
                .cloned()
                .unwrap_or_else(|| self.eval_scratch.bind_pose.clone())
        } else {
            self.eval_scratch.bind_pose.clone()
        };
        AnimGraphRuntimeStepOutput {
            local_poses,
            root_motion: summary.root_motion,
            fired_events,
            state_events,
            total_transitions_this_tick: summary.total_transitions_this_tick,
            capped_by_transition_budget: summary.capped_by_transition_budget,
        }
    }

    /// Zero-allocation steady-state variant of [`Self::step_fixed`] that reuses internal scratch
    /// buffers and writes emitted events into caller-supplied buffers.
    ///
    /// The evaluated local/world/skinning pose is committed into [`Self::pose`].
    #[expect(clippy::too_many_arguments)]
    pub fn step_fixed_into(
        &mut self,
        skeleton: &Skeleton,
        clips: &[AnimationClip],
        dt_fixed: f32,
        root_world: Mat4,
        root_motion_config: Option<RootMotionConfig>,
        out_fired_events: &mut Vec<FiredAnimationEvent>,
        out_state_events: &mut Vec<EmittedGraphEvent>,
    ) -> AnimGraphStepSummary {
        let dt = sanitize_non_negative_f32(dt_fixed);
        out_fired_events.clear();
        out_state_events.clear();

        let Self {
            compiled,
            params,
            triggers_consumed_this_tick,
            machines,
            node_playbacks,
            manual_active_notifies,
            derived_active_notifies,
            pose,
            last_root_motion,
            last_events,
            eval_scratch,
            ..
        } = self;

        triggers_consumed_this_tick.fill(false);

        let node_count = compiled.nodes().len();
        eval_scratch.node_root_motions.clear();
        eval_scratch
            .node_root_motions
            .resize(node_count, RootMotionDelta::ZERO);
        if eval_scratch.blend_weights_cache.len() < node_count {
            eval_scratch
                .blend_weights_cache
                .resize_with(node_count, Vec::new);
        }
        for cache in &mut eval_scratch.blend_weights_cache[..node_count] {
            cache.clear();
        }

        // Phase A: Advance playback clocks, event cursors, and extract per-leaf root motion.
        for node_idx in 0..node_count {
            let node = &compiled.nodes()[node_idx];
            match node {
                CompiledPoseNode::ClipPlayer {
                    clip_slot,
                    looping,
                    speed,
                } => {
                    let clip_idx = *clip_slot as usize;
                    let step_dt = sanitize_non_negative_f32(dt * speed.abs());
                    if let Some(NodePlaybackRuntime::Clip { time_sec, cursor }) =
                        node_playbacks.get_mut(node_idx)
                    {
                        let prev_time = *time_sec;
                        let next_time = sanitize_non_negative_f32(prev_time + step_dt);
                        *time_sec = next_time;
                        cursor.set_looping(*looping);

                        if let Some(clip) = clips.get(clip_idx) {
                            cursor.advance_into(
                                clip.event_track(),
                                step_dt,
                                &mut eval_scratch.event_scratch,
                            );
                            for ev in eval_scratch.event_scratch.drain(..) {
                                out_fired_events.push(FiredAnimationEvent {
                                    layer_index: node_idx,
                                    clip_index: clip_idx,
                                    event_id: ev.name,
                                    payload: ev.payload,
                                    phase: ev.phase,
                                });
                            }
                            if let Some(rm_cfg) = root_motion_config {
                                eval_scratch.node_root_motions[node_idx] = extract_clip_root_motion(
                                    clip, skeleton, rm_cfg, prev_time, step_dt, 1.0, *looping,
                                );
                            }
                        }
                    }
                }
                CompiledPoseNode::Blend1D {
                    param_id,
                    space,
                    sync_mode,
                    event_mode,
                } => {
                    let p = params
                        .get(*param_id as usize)
                        .and_then(|v| v.as_float())
                        .unwrap_or(0.0);
                    let weights = &mut eval_scratch.blend_weights_cache[node_idx];
                    space.evaluate_weights_into(p, weights);
                    if let Some(NodePlaybackRuntime::Blend {
                        normalized_phase,
                        sample_cursors,
                    }) = node_playbacks.get_mut(node_idx)
                    {
                        eval_scratch.node_root_motions[node_idx] = advance_blend_node_playback(
                            node_idx,
                            weights,
                            *sync_mode,
                            *event_mode,
                            dt,
                            skeleton,
                            clips,
                            root_motion_config,
                            normalized_phase,
                            sample_cursors,
                            &mut eval_scratch.event_scratch,
                            out_fired_events,
                        );
                    }
                }
                CompiledPoseNode::Blend2D {
                    param_id,
                    tree,
                    sync_mode,
                    event_mode,
                } => {
                    let [x, y] = params
                        .get(*param_id as usize)
                        .and_then(|v| v.as_vec2())
                        .unwrap_or([0.0, 0.0]);
                    let weights = &mut eval_scratch.blend_weights_cache[node_idx];
                    tree.evaluate_weights_into(
                        Vec2::new(x, y),
                        &mut eval_scratch.blend_2d_raw_weights,
                        weights,
                    );
                    if let Some(NodePlaybackRuntime::Blend {
                        normalized_phase,
                        sample_cursors,
                    }) = node_playbacks.get_mut(node_idx)
                    {
                        eval_scratch.node_root_motions[node_idx] = advance_blend_node_playback(
                            node_idx,
                            weights,
                            *sync_mode,
                            *event_mode,
                            dt,
                            skeleton,
                            clips,
                            root_motion_config,
                            normalized_phase,
                            sample_cursors,
                            &mut eval_scratch.event_scratch,
                            out_fired_events,
                        );
                    }
                }
                _ => {}
            }
        }

        // Rebuild derived active notify names from all live EventTriggerCursors.
        rebuild_derived_active_notifies_in_place(
            compiled,
            node_playbacks,
            clips,
            derived_active_notifies,
        );

        // Phase B: Advance every state machine with bounded transitions per tick.
        let mut total_transitions_this_tick = 0_usize;
        let mut capped_by_transition_budget = false;

        for machine_idx in 0..compiled.state_machines().len() {
            let sm = &compiled.state_machines()[machine_idx];
            let Some(m_state) = machines.get_mut(machine_idx) else {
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
                let duration = compiled.representative_duration(cur_state.pose_node, clips);
                let normalized_time = sanitize_unit_weight(m_state.state_time_sec / duration);

                let mut matched_rule: Option<&CompiledTransition> = None;
                eval_scratch.matched_triggers.clear();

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
                    eval_scratch.matched_triggers.clear();
                    if eval_compiled_condition_with_lookup(
                        &rule.condition,
                        params,
                        normalized_time,
                        &|name| {
                            derived_active_notifies.contains(name)
                                || manual_active_notifies.contains(name)
                        },
                        &mut eval_scratch.matched_triggers,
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

                for trigger_id in &eval_scratch.matched_triggers {
                    if let Some(slot) = triggers_consumed_this_tick.get_mut(*trigger_id as usize) {
                        *slot = true;
                    }
                }

                if m_state.active_crossfade.is_some() {
                    m_state.interrupt_count = m_state.interrupt_count.saturating_add(1);
                }

                let prev_state = &sm.states[cur_state_idx as usize];
                for ev in &prev_state.exit_events {
                    out_state_events.push(EmittedGraphEvent {
                        machine_id: machine_idx as CompiledMachineId,
                        state_id: prev_state.state_id.clone(),
                        event_id: ev.event_id.clone(),
                        payload: ev.payload.clone(),
                        is_enter: false,
                    });
                    out_fired_events.push(FiredAnimationEvent {
                        layer_index: prev_state.pose_node as usize,
                        clip_index: 0,
                        event_id: ev.event_id.clone(),
                        payload: ev.payload.clone(),
                        phase: AnimNotifyPhase::Instant,
                    });
                }

                if rule.crossfade_sec > 1e-6 {
                    m_state.active_crossfade = Some(CrossFadeRuntime {
                        from_state: cur_state_idx,
                        to_state: rule.to,
                        elapsed_sec: 0.0,
                        duration_sec: rule.crossfade_sec,
                        interruptible: rule.interruptible,
                    });
                } else {
                    m_state.active_crossfade = None;
                    let next_pose_node = sm.states[rule.to as usize].pose_node;
                    if prev_state.pose_node != next_pose_node {
                        let prev_idx = prev_state.pose_node as usize;
                        if let Some(playback) = node_playbacks.get_mut(prev_idx) {
                            flush_playback_notifies(
                                prev_idx,
                                compiled.nodes().get(prev_idx),
                                playback,
                                clips,
                                NotifyEndReason::StateExited,
                                &mut eval_scratch.event_scratch,
                                out_fired_events,
                            );
                        }
                    }
                }

                m_state.active_state = rule.to;
                m_state.state_time_sec = 0.0;
                m_state.time_since_last_transition_sec = 0.0;
                m_state.transition_count = m_state.transition_count.saturating_add(1);
                m_state.transitions_this_tick = m_state.transitions_this_tick.saturating_add(1);
                steps_done += 1;
                total_transitions_this_tick += 1;

                let next_state = &sm.states[rule.to as usize];
                for ev in &next_state.enter_events {
                    out_state_events.push(EmittedGraphEvent {
                        machine_id: machine_idx as CompiledMachineId,
                        state_id: next_state.state_id.clone(),
                        event_id: ev.event_id.clone(),
                        payload: ev.payload.clone(),
                        is_enter: true,
                    });
                    out_fired_events.push(FiredAnimationEvent {
                        layer_index: next_state.pose_node as usize,
                        clip_index: 0,
                        event_id: ev.event_id.clone(),
                        payload: ev.payload.clone(),
                        phase: AnimNotifyPhase::Instant,
                    });
                }

                if rule.crossfade_sec > 1e-6 || sm.min_transition_interval_sec > 1e-6 {
                    break;
                }
            }
        }

        // Phase C: Self-consume all latched Triggers at end of FixedUpdate so parallel state
        // machines observed identical trigger values within the same tick.
        for (idx, consumed) in triggers_consumed_this_tick.iter().enumerate() {
            if *consumed && let Some(AnimParamLiteral::Trigger(flag)) = params.get_mut(idx) {
                *flag = false;
            }
        }

        rebuild_derived_active_notifies_in_place(
            compiled,
            node_playbacks,
            clips,
            derived_active_notifies,
        );

        // Phase D: Single linear forward scan over Kahn-flattened Pose DAG (child_idx < parent_idx).
        eval_scratch.bind_pose.clear();
        eval_scratch
            .bind_pose
            .extend(skeleton.joints().iter().map(|j| j.default_local));
        if eval_scratch.node_poses.len() < node_count {
            eval_scratch.node_poses.resize_with(node_count, Vec::new);
        }

        for (node_idx, node) in compiled.nodes().iter().enumerate() {
            let (prev_poses, rest) = eval_scratch.node_poses.split_at_mut(node_idx);
            let dst_pose = &mut rest[0];
            match node {
                CompiledPoseNode::ClipPlayer {
                    clip_slot, looping, ..
                } => {
                    let time = match node_playbacks.get(node_idx) {
                        Some(NodePlaybackRuntime::Clip { time_sec, .. }) => *time_sec,
                        _ => 0.0,
                    };
                    if let Some(clip) = clips.get(*clip_slot as usize) {
                        dst_pose.resize(skeleton.joint_count(), JointTransform::IDENTITY);
                        clip.sample_into(skeleton, time, *looping, dst_pose);
                    } else {
                        dst_pose.clear();
                        dst_pose.extend_from_slice(&eval_scratch.bind_pose);
                    }
                    if let Some(rm_cfg) = root_motion_config {
                        strip_root_motion_from_pose(dst_pose, skeleton, rm_cfg);
                    }
                }
                CompiledPoseNode::Blend1D { .. } | CompiledPoseNode::Blend2D { .. } => {
                    let weights = &eval_scratch.blend_weights_cache[node_idx];
                    let sample_cursors = match node_playbacks.get(node_idx) {
                        Some(NodePlaybackRuntime::Blend { sample_cursors, .. }) => {
                            Some(sample_cursors)
                        }
                        _ => None,
                    };
                    blend_clips_with_sample_times_into(
                        weights,
                        sample_cursors,
                        skeleton,
                        clips,
                        &eval_scratch.bind_pose,
                        &mut eval_scratch.blend_accum_t,
                        &mut eval_scratch.blend_accum_s,
                        &mut eval_scratch.blend_accum_r,
                        &mut eval_scratch.blend_ref_r,
                        &mut eval_scratch.blend_sample_pose,
                        dst_pose,
                    );
                    if let Some(rm_cfg) = root_motion_config {
                        strip_root_motion_from_pose(dst_pose, skeleton, rm_cfg);
                    }
                }
                CompiledPoseNode::StateMachine { machine_id } => {
                    let sm = &compiled.state_machines()[*machine_id as usize];
                    let m_state = &machines[*machine_id as usize];
                    if let Some(cf) = m_state.active_crossfade {
                        let from_node = sm.states[cf.from_state as usize].pose_node as usize;
                        let to_node = sm.states[cf.to_state as usize].pose_node as usize;
                        let alpha = cf.alpha();
                        eval_scratch.node_root_motions[node_idx] = eval_scratch.node_root_motions
                            [from_node]
                            .lerp(eval_scratch.node_root_motions[to_node], alpha);
                        let from_pose = prev_poses
                            .get(from_node)
                            .map_or(eval_scratch.bind_pose.as_slice(), Vec::as_slice);
                        let to_pose = prev_poses
                            .get(to_node)
                            .map_or(eval_scratch.bind_pose.as_slice(), Vec::as_slice);
                        blend_pose_pair_into(from_pose, to_pose, alpha, dst_pose);
                    } else {
                        let active_node =
                            sm.states[m_state.active_state as usize].pose_node as usize;
                        eval_scratch.node_root_motions[node_idx] =
                            eval_scratch.node_root_motions[active_node];
                        let src_pose = prev_poses
                            .get(active_node)
                            .map_or(eval_scratch.bind_pose.as_slice(), Vec::as_slice);
                        dst_pose.clear();
                        dst_pose.extend_from_slice(src_pose);
                    }
                }
                CompiledPoseNode::SubStateMachine { target_node } => {
                    let target_idx = *target_node as usize;
                    eval_scratch.node_root_motions[node_idx] =
                        eval_scratch.node_root_motions[target_idx];
                    let src_pose = prev_poses
                        .get(target_idx)
                        .map_or(eval_scratch.bind_pose.as_slice(), Vec::as_slice);
                    dst_pose.clear();
                    dst_pose.extend_from_slice(src_pose);
                }
                CompiledPoseNode::LayeredBlendPerBone {
                    base,
                    overlay,
                    mask_id,
                    blend_mode,
                    weight_param,
                    weight_literal,
                } => {
                    let base_idx = *base as usize;
                    let overlay_idx = *overlay as usize;
                    eval_scratch.node_root_motions[node_idx] =
                        eval_scratch.node_root_motions[base_idx];
                    let weight = resolve_weight(params, *weight_param, *weight_literal);
                    compiled.resolve_bone_mask_weights_into(
                        *mask_id,
                        skeleton,
                        &mut eval_scratch.mask_weights,
                    );
                    let base_pose = prev_poses
                        .get(base_idx)
                        .map_or(eval_scratch.bind_pose.as_slice(), Vec::as_slice);
                    let overlay_pose = prev_poses
                        .get(overlay_idx)
                        .map_or(eval_scratch.bind_pose.as_slice(), Vec::as_slice);
                    match blend_mode {
                        LayerBlendMode::Override => blend_poses_masked_weights_into(
                            base_pose,
                            overlay_pose,
                            &eval_scratch.mask_weights,
                            weight,
                            dst_pose,
                        ),
                        LayerBlendMode::Additive => blend_poses_additive_weights_into(
                            base_pose,
                            overlay_pose,
                            &eval_scratch.bind_pose,
                            &eval_scratch.mask_weights,
                            weight,
                            dst_pose,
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
                    let src_idx = *source as usize;
                    eval_scratch.node_root_motions[node_idx] =
                        eval_scratch.node_root_motions[src_idx];
                    let src_pose = prev_poses
                        .get(src_idx)
                        .map_or(eval_scratch.bind_pose.as_slice(), Vec::as_slice);
                    dst_pose.clear();
                    dst_pose.extend_from_slice(src_pose);
                    let weight = resolve_weight(params, *weight_param, *weight_literal);
                    if weight > 1e-6 {
                        apply_two_bone_ik_to_local_pose_with_scratch(
                            skeleton,
                            dst_pose,
                            root_bone,
                            mid_bone,
                            tip_bone,
                            Vec3::from_array(*target_pos),
                            Vec3::from_array(*pole_target),
                            *max_extension_margin,
                            weight,
                            &mut eval_scratch.ik_model_matrices,
                        );
                    }
                }
                CompiledPoseNode::PoseCache { source }
                | CompiledPoseNode::OutputPose { source } => {
                    let src_idx = *source as usize;
                    eval_scratch.node_root_motions[node_idx] =
                        eval_scratch.node_root_motions[src_idx];
                    let src_pose = prev_poses
                        .get(src_idx)
                        .map_or(eval_scratch.bind_pose.as_slice(), Vec::as_slice);
                    dst_pose.clear();
                    dst_pose.extend_from_slice(src_pose);
                }
            }
        }

        let root_idx = compiled.root_node() as usize;
        let root_pose = if root_idx < node_count {
            eval_scratch
                .node_poses
                .get(root_idx)
                .map_or(eval_scratch.bind_pose.as_slice(), Vec::as_slice)
        } else {
            eval_scratch.bind_pose.as_slice()
        };
        let root_motion = eval_scratch
            .node_root_motions
            .get(root_idx)
            .copied()
            .unwrap_or(RootMotionDelta::ZERO)
            .sanitized();

        let _ = pose.commit_fixed_local_poses(skeleton, root_pose);
        pose.evaluate(skeleton, root_world);
        *last_root_motion = root_motion;
        last_events.clear();
        last_events.extend(out_fired_events.iter().cloned());

        AnimGraphStepSummary {
            root_motion,
            total_transitions_this_tick,
            capped_by_transition_budget,
        }
    }

    /// Two-stage safe frame-boundary hot-reload from an [`AnimGraphAsset`] (ADR-0009 Section 6.3).
    ///
    /// - Stage 1 validates and compiles `new_asset` with zero side effects; any error retains 100%
    ///   of the existing graph and runtime state.
    /// - Stage 2 atomically switches to the new compiled graph and re-anchors parameters, state
    ///   machines, and event cursors by stable string IDs, applying `policy` to orphan states and
    ///   emitting [`NotifyEndReason::Cancelled`] for any lost active notify states.
    pub fn hot_reload(
        &mut self,
        new_asset: &AnimGraphAsset,
        clips: &[AnimationClip],
        policy: GraphHotReloadOrphanPolicy,
    ) -> Result<HotReloadReport, HotReloadError> {
        if self.reload_locked {
            return Err(HotReloadError::LockedByReplayOrTimeMachine);
        }
        let new_compiled =
            compile_anim_graph(new_asset).map_err(HotReloadError::ValidationFailed)?;
        self.hot_reload_compiled(new_compiled, clips, policy)
    }

    /// Stage 2 atomic hot-reload commit from an already-validated [`CompiledAnimGraph`].
    pub fn hot_reload_compiled(
        &mut self,
        new_compiled: CompiledAnimGraph,
        clips: &[AnimationClip],
        policy: GraphHotReloadOrphanPolicy,
    ) -> Result<HotReloadReport, HotReloadError> {
        if self.reload_locked {
            return Err(HotReloadError::LockedByReplayOrTimeMachine);
        }

        let old_structure_hash = self.compiled.structure_hash();
        let new_structure_hash = new_compiled.structure_hash();
        let asset_id = new_compiled.graph_id().to_string();

        let mut diagnostics: Vec<GraphDiagnostic> = Vec::new();
        let mut preserved_params: Vec<String> = Vec::new();
        let mut added_params: Vec<String> = Vec::new();
        let mut dropped_params: Vec<String> = Vec::new();

        // 1. Re-anchor parameters by stable name + kind.
        let mut new_params = Vec::with_capacity(new_compiled.param_defs().len());
        for (new_idx, name) in new_compiled.param_names().iter().enumerate() {
            let new_def = new_compiled.param_defs()[new_idx];
            if let Some(old_idx) = self.compiled.param_index(name) {
                let old_def = self.compiled.param_defs()[old_idx as usize];
                if old_def.kind == new_def.kind {
                    let preserved = self
                        .params
                        .get(old_idx as usize)
                        .copied()
                        .unwrap_or(new_def.default)
                        .sanitized();
                    new_params.push(preserved);
                    preserved_params.push(name.clone());
                } else {
                    new_params.push(new_def.default.sanitized());
                    dropped_params.push(name.clone());
                    diagnostics.push(GraphDiagnostic {
                        severity: DiagnosticSeverity::Info,
                        code: I_AG_HOT_RELOAD_PARAM_RETYPED.to_string(),
                        asset_id: asset_id.clone(),
                        location: format!("parameters.{name}"),
                        message: format!(
                            "parameter '{name}' changed type from {:?} to {:?}; reset to default",
                            old_def.kind, new_def.kind
                        ),
                    });
                }
            } else {
                new_params.push(new_def.default.sanitized());
                added_params.push(name.clone());
            }
        }
        for old_name in self.compiled.param_names() {
            if new_compiled.param_index(old_name).is_none() {
                dropped_params.push(old_name.clone());
                diagnostics.push(GraphDiagnostic {
                    severity: DiagnosticSeverity::Info,
                    code: I_AG_HOT_RELOAD_PARAM_DROPPED.to_string(),
                    asset_id: asset_id.clone(),
                    location: format!("parameters.{old_name}"),
                    message: format!("parameter '{old_name}' removed during hot-reload"),
                });
            }
        }

        // 2. Re-anchor state machines by stable node_id & state_id.
        let mut old_machines_by_node: BTreeMap<
            &str,
            (&CompiledStateMachine, &StateMachineRuntime),
        > = BTreeMap::new();
        for (idx, sm) in self.compiled.state_machines().iter().enumerate() {
            if let Some(rt) = self.machines.get(idx) {
                old_machines_by_node.insert(sm.node_id.as_str(), (sm, rt));
            }
        }

        let mut new_machines = Vec::with_capacity(new_compiled.state_machines().len());
        let mut reanchored_machines = Vec::new();
        let mut reset_machines = Vec::new();
        let mut reset_old_node_ids: BTreeSet<String> = BTreeSet::new();

        for new_sm in new_compiled.state_machines() {
            if let Some(&(old_sm, old_rt)) = old_machines_by_node.get(new_sm.node_id.as_str()) {
                let old_active_state = &old_sm.states[old_rt.active_state as usize];
                let old_active_id = old_active_state.state_id.as_str();

                if let Some(&new_state_idx) = new_sm.state_index_by_id.get(old_active_id) {
                    let new_state_node = new_sm.states[new_state_idx as usize].pose_node;
                    let new_duration = new_compiled.representative_duration(new_state_node, clips);
                    let clamped_time = sanitize_non_negative_f32(old_rt.state_time_sec)
                        .min(sanitize_non_negative_f32(new_duration));

                    let active_crossfade = match old_rt.active_crossfade {
                        Some(old_cf) => {
                            let old_from_id =
                                old_sm.states[old_cf.from_state as usize].state_id.as_str();
                            let old_to_id =
                                old_sm.states[old_cf.to_state as usize].state_id.as_str();
                            match (
                                new_sm.state_index_by_id.get(old_from_id).copied(),
                                new_sm.state_index_by_id.get(old_to_id).copied(),
                            ) {
                                (Some(new_from), Some(new_to)) => Some(CrossFadeRuntime {
                                    from_state: new_from,
                                    to_state: new_to,
                                    elapsed_sec: sanitize_non_negative_f32(old_cf.elapsed_sec),
                                    duration_sec: sanitize_non_negative_f32(old_cf.duration_sec),
                                    interruptible: old_cf.interruptible,
                                }),
                                _ => {
                                    diagnostics.push(GraphDiagnostic {
                                        severity: DiagnosticSeverity::Info,
                                        code: I_AG_HOT_RELOAD_CROSSFADE_ENDED.to_string(),
                                        asset_id: asset_id.clone(),
                                        location: format!("nodes.{}", new_sm.node_id),
                                        message: format!(
                                            "active crossfade ('{old_from_id}' -> '{old_to_id}') ended because an endpoint state was removed"
                                        ),
                                    });
                                    None
                                }
                            }
                        }
                        None => None,
                    };

                    new_machines.push(StateMachineRuntime {
                        active_state: new_state_idx,
                        state_time_sec: clamped_time,
                        time_since_last_transition_sec: sanitize_non_negative_f32(
                            old_rt.time_since_last_transition_sec,
                        ),
                        active_crossfade,
                        transition_count: old_rt.transition_count,
                        interrupt_count: old_rt.interrupt_count,
                        transitions_this_tick: 0,
                    });
                    reanchored_machines.push(new_sm.node_id.clone());
                } else {
                    match policy {
                        GraphHotReloadOrphanPolicy::AbortWithDiagnostic => {
                            let abort_diag = GraphDiagnostic {
                                severity: DiagnosticSeverity::Error,
                                code: E_AG_HOT_RELOAD_ORPHAN_STATE.to_string(),
                                asset_id,
                                location: format!(
                                    "nodes.{}.states.{old_active_id}",
                                    new_sm.node_id
                                ),
                                message: format!(
                                    "active state '{old_active_id}' in machine '{}' was deleted and policy is AbortWithDiagnostic",
                                    new_sm.node_id
                                ),
                            };
                            diagnostics.push(abort_diag);
                            sort_diagnostics(&mut diagnostics);
                            return Err(HotReloadError::OrphanStateAborted {
                                machine_id: new_sm.node_id.clone(),
                                missing_state_id: old_active_id.to_string(),
                                diagnostics,
                            });
                        }
                        GraphHotReloadOrphanPolicy::ResetToEntryState => {
                            if let Some(old_pose_node_id) = self
                                .compiled
                                .node_ids()
                                .get(old_active_state.pose_node as usize)
                            {
                                reset_old_node_ids.insert(old_pose_node_id.clone());
                            }
                            if let Some(old_cf) = old_rt.active_crossfade {
                                if let Some(from_id) = self.compiled.node_ids().get(
                                    old_sm.states[old_cf.from_state as usize].pose_node as usize,
                                ) {
                                    reset_old_node_ids.insert(from_id.clone());
                                }
                                if let Some(to_id) = self
                                    .compiled
                                    .node_ids()
                                    .get(old_sm.states[old_cf.to_state as usize].pose_node as usize)
                                {
                                    reset_old_node_ids.insert(to_id.clone());
                                }
                            }
                            new_machines.push(StateMachineRuntime {
                                active_state: new_sm.entry_state,
                                state_time_sec: 0.0,
                                time_since_last_transition_sec: new_sm.min_transition_interval_sec,
                                active_crossfade: None,
                                transition_count: old_rt.transition_count,
                                interrupt_count: old_rt.interrupt_count,
                                transitions_this_tick: 0,
                            });
                            reset_machines.push(new_sm.node_id.clone());
                            diagnostics.push(GraphDiagnostic {
                                severity: DiagnosticSeverity::Warning,
                                code: W_AG_HOT_RELOAD_ORPHAN_RESET.to_string(),
                                asset_id: asset_id.clone(),
                                location: format!("nodes.{}.states.{old_active_id}", new_sm.node_id),
                                message: format!(
                                    "active state '{old_active_id}' was removed; machine '{}' reset to entry_state",
                                    new_sm.node_id
                                ),
                            });
                        }
                    }
                }
            } else {
                new_machines.push(StateMachineRuntime {
                    active_state: new_sm.entry_state,
                    state_time_sec: 0.0,
                    time_since_last_transition_sec: new_sm.min_transition_interval_sec,
                    active_crossfade: None,
                    transition_count: 0,
                    interrupt_count: 0,
                    transitions_this_tick: 0,
                });
                reset_machines.push(new_sm.node_id.clone());
            }
        }

        // 3. Re-anchor node playbacks & cancel active notifies on any lost/reset nodes.
        let mut preserved_old_node_indices: BTreeSet<usize> = BTreeSet::new();
        let mut new_playbacks = Vec::with_capacity(new_compiled.nodes().len());

        for (new_idx, new_node) in new_compiled.nodes().iter().enumerate() {
            let new_node_id = &new_compiled.node_ids()[new_idx];
            let can_preserve = !reset_old_node_ids.contains(new_node_id);

            let maybe_preserved = if can_preserve {
                self.compiled.node_index(new_node_id).and_then(|old_id| {
                    let old_idx = old_id as usize;
                    let old_node = self.compiled.nodes().get(old_idx)?;
                    let old_pb = self.node_playbacks.get(old_idx)?;
                    reanchor_node_playback(
                        &self.compiled,
                        old_node,
                        old_pb,
                        &new_compiled,
                        new_node,
                        clips,
                    )
                    .map(|pb| (old_idx, pb))
                })
            } else {
                None
            };

            if let Some((old_idx, pb)) = maybe_preserved {
                preserved_old_node_indices.insert(old_idx);
                new_playbacks.push(pb);
            } else {
                new_playbacks.push(init_single_node_playback(new_node));
            }
        }

        let mut cancelled_events = Vec::new();
        for (old_idx, old_pb) in self.node_playbacks.iter_mut().enumerate() {
            if !preserved_old_node_indices.contains(&old_idx) {
                flush_playback_notifies(
                    old_idx,
                    self.compiled.nodes().get(old_idx),
                    old_pb,
                    clips,
                    NotifyEndReason::Cancelled,
                    &mut self.eval_scratch.event_scratch,
                    &mut cancelled_events,
                );
            }
        }

        // 4. Atomic Stage 2 commit.
        self.compiled = new_compiled;
        self.params = new_params;
        self.triggers_consumed_this_tick = vec![false; self.params.len()];
        self.machines = new_machines;
        self.node_playbacks = new_playbacks;
        self.pie_snapshot = None;
        self.rebuild_derived_active_notifies(clips);

        sort_diagnostics(&mut diagnostics);
        Ok(HotReloadReport {
            old_structure_hash,
            new_structure_hash,
            preserved_params,
            added_params,
            dropped_params,
            reanchored_machines,
            reset_machines,
            cancelled_events,
            diagnostics,
        })
    }

    #[must_use]
    pub fn blake3_state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(b"unbound.animgraph.runtime.angp.v1:");
        hasher.write_bytes(&self.compiled.structure_hash());

        hasher.write_u64(self.params.len() as u64);
        for (name, param) in self.compiled.param_names().iter().zip(&self.params) {
            hasher.write_str(name);
            param.hash_into(&mut hasher);
        }

        hasher.write_u64(self.machines.len() as u64);
        for (sm, m) in self.compiled.state_machines().iter().zip(&self.machines) {
            let active_id = sm
                .states
                .get(m.active_state as usize)
                .map_or("", |s| s.state_id.as_str());
            hasher.write_str(&sm.node_id);
            hasher.write_str(active_id);
            hasher.write_u32(canonical_f32_bits(sanitize_non_negative_f32(
                m.state_time_sec,
            )));
            hasher.write_u32(canonical_f32_bits(sanitize_non_negative_f32(
                m.time_since_last_transition_sec,
            )));
            hasher.write_u64(m.transition_count);
            hasher.write_u64(m.interrupt_count);
            hasher.write_u32(m.transitions_this_tick);
            match m.active_crossfade {
                Some(cf) => {
                    let from_id = sm
                        .states
                        .get(cf.from_state as usize)
                        .map_or("", |s| s.state_id.as_str());
                    let to_id = sm
                        .states
                        .get(cf.to_state as usize)
                        .map_or("", |s| s.state_id.as_str());
                    hasher.write_bool(true);
                    hasher.write_str(from_id);
                    hasher.write_str(to_id);
                    hasher.write_u32(canonical_f32_bits(sanitize_non_negative_f32(
                        cf.elapsed_sec,
                    )));
                    hasher.write_u32(canonical_f32_bits(sanitize_non_negative_f32(
                        cf.duration_sec,
                    )));
                    hasher.write_bool(cf.interruptible);
                }
                None => hasher.write_bool(false),
            }
        }

        hasher.write_u64(self.node_playbacks.len() as u64);
        for (node_id, pb) in self.compiled.node_ids().iter().zip(&self.node_playbacks) {
            hasher.write_str(node_id);
            match pb {
                NodePlaybackRuntime::None => hasher.write_u32(0),
                NodePlaybackRuntime::Clip { time_sec, cursor } => {
                    hasher.write_u32(1);
                    hasher.write_u32(canonical_f32_bits(sanitize_non_negative_f32(*time_sec)));
                    hasher.write_bytes(&cursor.state_hash());
                }
                NodePlaybackRuntime::Blend {
                    normalized_phase,
                    sample_cursors,
                } => {
                    hasher.write_u32(2);
                    hasher.write_u32(canonical_f32_bits(sanitize_non_negative_f32(
                        *normalized_phase,
                    )));
                    hasher.write_u64(sample_cursors.len() as u64);
                    for (&clip_idx, sc) in sample_cursors {
                        hasher.write_u64(clip_idx as u64);
                        hasher
                            .write_u32(canonical_f32_bits(sanitize_non_negative_f32(sc.time_sec)));
                        hasher.write_bytes(&sc.cursor.state_hash());
                    }
                }
            }
        }

        hasher.write_u64(self.manual_active_notifies.len() as u64);
        for name in &self.manual_active_notifies {
            hasher.write_str(name);
        }

        hasher.write_u64(self.derived_active_notifies.len() as u64);
        for name in &self.derived_active_notifies {
            hasher.write_str(name);
        }

        hasher.write_bytes(&self.pose.blake3_hash());
        for v in self.last_root_motion.delta_translation.to_array() {
            hasher.write_f32(sanitize_signed_f32(v));
        }
        hasher.write_f32(sanitize_signed_f32(self.last_root_motion.delta_yaw));
        for v in self.last_root_motion.delta_rotation.to_array() {
            hasher.write_f32(sanitize_signed_f32(v));
        }

        hasher.write_u64(self.last_events.len() as u64);
        for ev in &self.last_events {
            hasher.write_u64(ev.layer_index as u64);
            hasher.write_u64(ev.clip_index as u64);
            hasher.write_str(&ev.event_id);
            ev.payload.hash_into(&mut hasher);
            ev.phase.hash_into(&mut hasher);
        }

        hasher.finalize()
    }

    fn rebuild_derived_active_notifies(&mut self, clips: &[AnimationClip]) {
        rebuild_derived_active_notifies_in_place(
            &self.compiled,
            &self.node_playbacks,
            clips,
            &mut self.derived_active_notifies,
        );
    }
}

fn init_machine_states(compiled: &CompiledAnimGraph) -> Vec<StateMachineRuntime> {
    compiled
        .state_machines()
        .iter()
        .map(|sm| StateMachineRuntime {
            active_state: sm.entry_state,
            state_time_sec: 0.0,
            time_since_last_transition_sec: sm.min_transition_interval_sec,
            active_crossfade: None,
            transition_count: 0,
            interrupt_count: 0,
            transitions_this_tick: 0,
        })
        .collect()
}

fn init_node_playbacks(compiled: &CompiledAnimGraph) -> Vec<NodePlaybackRuntime> {
    compiled
        .nodes()
        .iter()
        .map(init_single_node_playback)
        .collect()
}

fn init_single_node_playback(node: &CompiledPoseNode) -> NodePlaybackRuntime {
    match node {
        CompiledPoseNode::ClipPlayer { looping, .. } => NodePlaybackRuntime::Clip {
            time_sec: 0.0,
            cursor: EventTriggerCursor::new(*looping),
        },
        CompiledPoseNode::Blend1D { space, .. } => {
            let mut sample_cursors = BTreeMap::new();
            for s in space.samples() {
                sample_cursors.insert(
                    s.clip_index,
                    SampleCursorState {
                        time_sec: 0.0,
                        cursor: EventTriggerCursor::new(true),
                    },
                );
            }
            NodePlaybackRuntime::Blend {
                normalized_phase: 0.0,
                sample_cursors,
            }
        }
        CompiledPoseNode::Blend2D { tree, .. } => {
            let mut sample_cursors = BTreeMap::new();
            for s in tree.samples() {
                sample_cursors.insert(
                    s.clip_index,
                    SampleCursorState {
                        time_sec: 0.0,
                        cursor: EventTriggerCursor::new(true),
                    },
                );
            }
            NodePlaybackRuntime::Blend {
                normalized_phase: 0.0,
                sample_cursors,
            }
        }
        _ => NodePlaybackRuntime::None,
    }
}

fn reanchor_node_playback(
    old_graph: &CompiledAnimGraph,
    old_node: &CompiledPoseNode,
    old_pb: &NodePlaybackRuntime,
    new_graph: &CompiledAnimGraph,
    new_node: &CompiledPoseNode,
    clips: &[AnimationClip],
) -> Option<NodePlaybackRuntime> {
    match (old_node, old_pb, new_node) {
        (
            CompiledPoseNode::ClipPlayer {
                clip_slot: old_slot,
                ..
            },
            NodePlaybackRuntime::Clip { time_sec, cursor },
            CompiledPoseNode::ClipPlayer {
                clip_slot: new_slot,
                looping: new_looping,
                ..
            },
        ) => {
            let old_key = old_graph.clip_keys().get(*old_slot as usize)?;
            let new_key = new_graph.clip_keys().get(*new_slot as usize)?;
            if old_key != new_key {
                return None;
            }
            let mut clamped_time = sanitize_non_negative_f32(*time_sec);
            if !*new_looping
                && let Some(clip) = clips.get(*new_slot as usize)
                && clip.duration.is_finite()
                && clip.duration > 0.0
            {
                clamped_time = clamped_time.min(clip.duration);
            }
            let mut new_cursor = cursor.clone();
            new_cursor.set_looping(*new_looping);
            Some(NodePlaybackRuntime::Clip {
                time_sec: clamped_time,
                cursor: new_cursor,
            })
        }
        (
            CompiledPoseNode::Blend1D { .. },
            NodePlaybackRuntime::Blend {
                normalized_phase,
                sample_cursors: old_cursors,
            },
            CompiledPoseNode::Blend1D { space, .. },
        ) => reanchor_blend_cursors(
            old_graph,
            old_cursors,
            new_graph,
            space.samples().iter().map(|s| s.clip_index),
            *normalized_phase,
        ),
        (
            CompiledPoseNode::Blend2D { .. },
            NodePlaybackRuntime::Blend {
                normalized_phase,
                sample_cursors: old_cursors,
            },
            CompiledPoseNode::Blend2D { tree, .. },
        ) => reanchor_blend_cursors(
            old_graph,
            old_cursors,
            new_graph,
            tree.samples().iter().map(|s| s.clip_index),
            *normalized_phase,
        ),
        _ => None,
    }
}

fn reanchor_blend_cursors<I>(
    old_graph: &CompiledAnimGraph,
    old_cursors: &BTreeMap<usize, SampleCursorState>,
    new_graph: &CompiledAnimGraph,
    new_clip_indices: I,
    normalized_phase: f32,
) -> Option<NodePlaybackRuntime>
where
    I: IntoIterator<Item = usize>,
{
    let mut old_by_key: BTreeMap<&str, &SampleCursorState> = BTreeMap::new();
    for (&old_clip_idx, state) in old_cursors {
        if let Some(key) = old_graph.clip_keys().get(old_clip_idx) {
            old_by_key.insert(key.as_str(), state);
        }
    }
    let mut new_cursors = BTreeMap::new();
    let mut matched_any = false;
    for new_clip_idx in new_clip_indices {
        let key = new_graph.clip_keys().get(new_clip_idx)?.as_str();
        if let Some(old_state) = old_by_key.get(key) {
            new_cursors.insert(new_clip_idx, (*old_state).clone());
            matched_any = true;
        } else {
            new_cursors.insert(
                new_clip_idx,
                SampleCursorState {
                    time_sec: 0.0,
                    cursor: EventTriggerCursor::new(true),
                },
            );
        }
    }
    if matched_any {
        Some(NodePlaybackRuntime::Blend {
            normalized_phase: sanitize_non_negative_f32(normalized_phase),
            sample_cursors: new_cursors,
        })
    } else {
        None
    }
}

fn is_notify_name_active_in_playbacks(
    compiled: &CompiledAnimGraph,
    node_playbacks: &[NodePlaybackRuntime],
    clips: &[AnimationClip],
    target_name: &str,
) -> bool {
    for (node_idx, pb) in node_playbacks.iter().enumerate() {
        match pb {
            NodePlaybackRuntime::None => {}
            NodePlaybackRuntime::Clip { cursor, .. } => {
                if let Some(CompiledPoseNode::ClipPlayer { clip_slot, .. }) =
                    compiled.nodes().get(node_idx)
                    && let Some(clip) = clips.get(*clip_slot as usize)
                {
                    for &notify_id in cursor.active_notifies() {
                        if let Some(ns) = clip.event_track().notify_state(notify_id)
                            && ns.name == target_name
                        {
                            return true;
                        }
                    }
                }
            }
            NodePlaybackRuntime::Blend { sample_cursors, .. } => {
                for (&clip_idx, sc) in sample_cursors {
                    if let Some(clip) = clips.get(clip_idx) {
                        for &notify_id in sc.cursor.active_notifies() {
                            if let Some(ns) = clip.event_track().notify_state(notify_id)
                                && ns.name == target_name
                            {
                                return true;
                            }
                        }
                    }
                }
            }
        }
    }
    false
}

fn rebuild_derived_active_notifies_in_place(
    compiled: &CompiledAnimGraph,
    node_playbacks: &[NodePlaybackRuntime],
    clips: &[AnimationClip],
    derived_active_notifies: &mut BTreeSet<String>,
) {
    let mut any_active = false;
    for (node_idx, pb) in node_playbacks.iter().enumerate() {
        match pb {
            NodePlaybackRuntime::None => {}
            NodePlaybackRuntime::Clip { cursor, .. } => {
                if let Some(CompiledPoseNode::ClipPlayer { clip_slot, .. }) =
                    compiled.nodes().get(node_idx)
                    && let Some(clip) = clips.get(*clip_slot as usize)
                {
                    for &notify_id in cursor.active_notifies() {
                        if let Some(ns) = clip.event_track().notify_state(notify_id) {
                            any_active = true;
                            if !derived_active_notifies.contains(ns.name.as_str()) {
                                derived_active_notifies.insert(ns.name.clone());
                            }
                        }
                    }
                }
            }
            NodePlaybackRuntime::Blend { sample_cursors, .. } => {
                for (&clip_idx, sc) in sample_cursors {
                    if let Some(clip) = clips.get(clip_idx) {
                        for &notify_id in sc.cursor.active_notifies() {
                            if let Some(ns) = clip.event_track().notify_state(notify_id) {
                                any_active = true;
                                if !derived_active_notifies.contains(ns.name.as_str()) {
                                    derived_active_notifies.insert(ns.name.clone());
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if !any_active {
        if !derived_active_notifies.is_empty() {
            derived_active_notifies.clear();
        }
        return;
    }

    derived_active_notifies
        .retain(|name| is_notify_name_active_in_playbacks(compiled, node_playbacks, clips, name));
}

fn flush_playback_notifies(
    node_idx: usize,
    node: Option<&CompiledPoseNode>,
    playback: &mut NodePlaybackRuntime,
    clips: &[AnimationClip],
    reason: NotifyEndReason,
    event_scratch: &mut Vec<AnimationEvent>,
    out: &mut Vec<FiredAnimationEvent>,
) {
    match playback {
        NodePlaybackRuntime::None => {}
        NodePlaybackRuntime::Clip { cursor, .. } => {
            if let Some(CompiledPoseNode::ClipPlayer { clip_slot, .. }) = node {
                let clip_idx = *clip_slot as usize;
                if let Some(clip) = clips.get(clip_idx) {
                    cursor.flush_active_notifies_into(clip.event_track(), reason, event_scratch);
                    for ev in event_scratch.drain(..) {
                        out.push(FiredAnimationEvent {
                            layer_index: node_idx,
                            clip_index: clip_idx,
                            event_id: ev.name,
                            payload: ev.payload,
                            phase: ev.phase,
                        });
                    }
                }
            }
        }
        NodePlaybackRuntime::Blend { sample_cursors, .. } => {
            for (&clip_idx, sc) in sample_cursors {
                if let Some(clip) = clips.get(clip_idx) {
                    sc.cursor
                        .flush_active_notifies_into(clip.event_track(), reason, event_scratch);
                    for ev in event_scratch.drain(..) {
                        out.push(FiredAnimationEvent {
                            layer_index: node_idx,
                            clip_index: clip_idx,
                            event_id: ev.name,
                            payload: ev.payload,
                            phase: ev.phase,
                        });
                    }
                }
            }
        }
    }
}

#[expect(clippy::too_many_arguments)]
fn advance_blend_node_playback(
    node_idx: usize,
    weights: &[BlendSampleWeight],
    sync_mode: BlendSyncMode,
    event_mode: BlendEventMode,
    dt: f32,
    skeleton: &Skeleton,
    clips: &[AnimationClip],
    root_motion_config: Option<RootMotionConfig>,
    normalized_phase: &mut f32,
    sample_cursors: &mut BTreeMap<usize, SampleCursorState>,
    event_scratch: &mut Vec<AnimationEvent>,
    fired_events: &mut Vec<FiredAnimationEvent>,
) -> RootMotionDelta {
    if weights.is_empty() {
        return RootMotionDelta::ZERO;
    }

    // Determine dominant clip deterministically (highest weight, lowest clip_index tie-break).
    let dominant_clip_idx = weights
        .iter()
        .max_by(|a, b| {
            a.weight
                .total_cmp(&b.weight)
                .then_with(|| b.clip_index.cmp(&a.clip_index))
        })
        .map(|w| w.clip_index);

    // Compute phase increment for NormalizedPhase sync mode using f64 precision.
    let delta_phase = match sync_mode {
        BlendSyncMode::NormalizedPhase => {
            let mut weighted_duration = 0.0_f64;
            let mut weight_sum = 0.0_f64;
            for w in weights {
                let speed = f64::from(sanitize_non_negative_f32(w.speed.abs()).max(1e-4));
                let dur = clips.get(w.clip_index).map_or(1.0_f64, |c| {
                    f64::from(sanitize_non_negative_f32(c.duration))
                });
                let eff_dur = if dur > 1e-6 { dur / speed } else { 1.0_f64 };
                weighted_duration += f64::from(sanitize_unit_weight(w.weight)) * eff_dur;
                weight_sum += f64::from(sanitize_unit_weight(w.weight));
            }
            let effective_period = if weight_sum > 1e-9 && weighted_duration > 1e-9 {
                weighted_duration / weight_sum
            } else {
                1.0_f64
            };
            let dp = (f64::from(dt) / effective_period) as f32;
            *normalized_phase = sanitize_non_negative_f32(*normalized_phase + dp);
            sanitize_non_negative_f32(dp)
        }
        BlendSyncMode::Independent => 0.0,
    };

    let mut total_rm = RootMotionDelta::ZERO;

    for w in weights {
        let clip_idx = w.clip_index;
        let Some(clip) = clips.get(clip_idx) else {
            continue;
        };
        let entry = sample_cursors
            .entry(clip_idx)
            .or_insert_with(|| SampleCursorState {
                time_sec: 0.0,
                cursor: EventTriggerCursor::new(true),
            });

        let step_dt = match sync_mode {
            BlendSyncMode::NormalizedPhase => {
                let dur = sanitize_non_negative_f32(clip.duration);
                sanitize_non_negative_f32(delta_phase * if dur > 1e-6 { dur } else { 1.0 })
            }
            BlendSyncMode::Independent => sanitize_non_negative_f32(dt * w.speed.abs()),
        };

        let prev_time = entry.time_sec;
        let next_time = sanitize_non_negative_f32(prev_time + step_dt);
        entry.time_sec = next_time;

        let should_emit = match event_mode {
            BlendEventMode::DominantClipOnly => dominant_clip_idx == Some(clip_idx),
            BlendEventMode::AllActiveAboveThreshold(thresh) => {
                sanitize_unit_weight(w.weight) + 1e-6 >= sanitize_unit_weight(thresh)
            }
        };

        entry
            .cursor
            .advance_into(clip.event_track(), step_dt, event_scratch);
        if should_emit {
            for ev in event_scratch.drain(..) {
                fired_events.push(FiredAnimationEvent {
                    layer_index: node_idx,
                    clip_index: clip_idx,
                    event_id: ev.name,
                    payload: ev.payload,
                    phase: ev.phase,
                });
            }
        } else {
            event_scratch.clear();
        }

        if let Some(rm_cfg) = root_motion_config {
            let sample_rm =
                extract_clip_root_motion(clip, skeleton, rm_cfg, prev_time, step_dt, 1.0, true);
            total_rm.accumulate(sample_rm.scaled(sanitize_unit_weight(w.weight)));
        }
    }

    total_rm
}

#[expect(clippy::too_many_arguments)]
fn blend_clips_with_sample_times_into(
    weights: &[BlendSampleWeight],
    sample_cursors: Option<&BTreeMap<usize, SampleCursorState>>,
    skeleton: &Skeleton,
    clips: &[AnimationClip],
    bind_pose: &[JointTransform],
    accum_t: &mut Vec<Vec3>,
    accum_s: &mut Vec<Vec3>,
    accum_r: &mut Vec<glam::Vec4>,
    ref_r: &mut Vec<Option<Quat>>,
    scratch: &mut Vec<JointTransform>,
    out: &mut Vec<JointTransform>,
) {
    let joint_count = skeleton.joint_count();
    accum_t.clear();
    accum_t.resize(joint_count, Vec3::ZERO);
    accum_s.clear();
    accum_s.resize(joint_count, Vec3::ZERO);
    accum_r.clear();
    accum_r.resize(joint_count, glam::Vec4::ZERO);
    ref_r.clear();
    ref_r.resize(joint_count, None);
    scratch.resize(joint_count, JointTransform::IDENTITY);
    let mut total_weight = 0.0_f32;

    for sample in weights {
        let w = sanitize_unit_weight(sample.weight);
        if w <= 1e-6 {
            continue;
        }
        let Some(clip) = clips.get(sample.clip_index) else {
            continue;
        };
        let time = sample_cursors
            .and_then(|m| m.get(&sample.clip_index))
            .map_or(0.0, |sc| sc.time_sec);
        clip.sample_into(skeleton, time, true, scratch);

        for i in 0..joint_count {
            let jt = scratch[i].sanitized();
            accum_t[i] += jt.translation * w;
            accum_s[i] += jt.scale * w;
            let mut q = normalize_quat_safe(jt.rotation);
            if let Some(r0) = ref_r[i] {
                if r0.dot(q) < 0.0 {
                    q = -q;
                }
            } else {
                ref_r[i] = Some(q);
            }
            accum_r[i] += glam::Vec4::new(q.x, q.y, q.z, q.w) * w;
        }
        total_weight += w;
    }

    out.clear();
    if total_weight <= 1e-6 {
        out.extend_from_slice(bind_pose);
        return;
    }

    let inv_w = 1.0 / total_weight;
    for i in 0..joint_count {
        let translation = accum_t[i] * inv_w;
        let scale = accum_s[i] * inv_w;
        let r = accum_r[i];
        let rotation = normalize_quat_safe(Quat::from_xyzw(r.x, r.y, r.z, r.w));
        out.push(
            JointTransform {
                translation,
                rotation,
                scale,
            }
            .sanitized(),
        );
    }
}

fn sort_diagnostics(diagnostics: &mut [GraphDiagnostic]) {
    diagnostics.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.code.cmp(&b.code))
            .then_with(|| a.asset_id.cmp(&b.asset_id))
            .then_with(|| a.location.cmp(&b.location))
    });
}

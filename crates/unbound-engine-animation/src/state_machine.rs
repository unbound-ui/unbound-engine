use std::collections::BTreeMap;
use std::fmt;

use glam::{Mat4, Vec2};
use unbound_engine_core::{Blake3Hasher, PieParticipant};

use crate::blend_tree::{BlendSampleWeight, BlendSpace1D, BlendTree1D, BlendTree2D};
use crate::error::AnimationError;
use crate::mixer::{AnimationPlayer, PlaybackMode};
use crate::pose::SkeletonPose;
use crate::skeleton::{JointTransform, Skeleton};

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum AnimParamValue {
    Bool(bool),
    Int(i64),
    Float(f32),
}

impl AnimParamValue {
    #[must_use]
    pub fn sanitized(self) -> Self {
        match self {
            Self::Bool(v) => Self::Bool(v),
            Self::Int(v) => Self::Int(v),
            Self::Float(v) => Self::Float(sanitize_param_f32(v)),
        }
    }

    #[must_use]
    pub const fn as_bool(self) -> Option<bool> {
        match self {
            Self::Bool(v) => Some(v),
            Self::Int(_) | Self::Float(_) => None,
        }
    }

    #[must_use]
    pub const fn as_int(self) -> Option<i64> {
        match self {
            Self::Int(v) => Some(v),
            Self::Bool(_) | Self::Float(_) => None,
        }
    }

    #[must_use]
    pub const fn as_float(self) -> Option<f32> {
        match self {
            Self::Float(v) => Some(v),
            Self::Bool(_) | Self::Int(_) => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CompareOp {
    Equal,
    NotEqual,
    Greater,
    GreaterOrEqual,
    Less,
    LessOrEqual,
}

impl CompareOp {
    #[inline]
    const fn hash_tag(self) -> u32 {
        match self {
            Self::Equal => 0,
            Self::NotEqual => 1,
            Self::Greater => 2,
            Self::GreaterOrEqual => 3,
            Self::Less => 4,
            Self::LessOrEqual => 5,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum TransitionCondition {
    BoolEquals {
        param: String,
        expected: bool,
    },
    IntCompare {
        param: String,
        op: CompareOp,
        threshold: i64,
    },
    FloatCompare {
        param: String,
        op: CompareOp,
        threshold: f32,
    },
}

impl TransitionCondition {
    #[must_use]
    pub fn bool_equals(param: impl Into<String>, expected: bool) -> Self {
        Self::BoolEquals {
            param: param.into(),
            expected,
        }
    }

    #[must_use]
    pub fn int_compare(param: impl Into<String>, op: CompareOp, threshold: i64) -> Self {
        Self::IntCompare {
            param: param.into(),
            op,
            threshold,
        }
    }

    #[must_use]
    pub fn float_compare(param: impl Into<String>, op: CompareOp, threshold: f32) -> Self {
        Self::FloatCompare {
            param: param.into(),
            op,
            threshold: sanitize_param_f32(threshold),
        }
    }

    #[must_use]
    pub fn evaluate(&self, params: &BTreeMap<String, AnimParamValue>) -> bool {
        match self {
            Self::BoolEquals { param, expected } => params
                .get(param)
                .and_then(|v| v.as_bool())
                .is_some_and(|actual| actual == *expected),
            Self::IntCompare {
                param,
                op,
                threshold,
            } => params
                .get(param)
                .and_then(|v| v.as_int())
                .is_some_and(|actual| compare_i64(actual, *op, *threshold)),
            Self::FloatCompare {
                param,
                op,
                threshold,
            } => params
                .get(param)
                .and_then(|v| v.as_float())
                .is_some_and(|actual| {
                    compare_f32(
                        sanitize_param_f32(actual),
                        *op,
                        sanitize_param_f32(*threshold),
                    )
                }),
        }
    }

    fn hash_into(&self, hasher: &mut Blake3Hasher) {
        match self {
            Self::BoolEquals { param, expected } => {
                hasher.write_u32(0);
                hasher.write_str(param);
                hasher.write_bool(*expected);
            }
            Self::IntCompare {
                param,
                op,
                threshold,
            } => {
                hasher.write_u32(1);
                hasher.write_str(param);
                hasher.write_u32(op.hash_tag());
                hasher.write_i64(*threshold);
            }
            Self::FloatCompare {
                param,
                op,
                threshold,
            } => {
                hasher.write_u32(2);
                hasher.write_str(param);
                hasher.write_u32(op.hash_tag());
                hasher.write_f32(sanitize_param_f32(*threshold));
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum StateMotion {
    Clip {
        clip_index: usize,
    },
    Blend1D {
        param: String,
        tree: BlendTree1D,
    },
    Blend2D {
        param_x: String,
        param_y: String,
        tree: BlendTree2D,
    },
}

impl StateMotion {
    #[must_use]
    pub fn primary_clip_index(&self, params: &BTreeMap<String, AnimParamValue>) -> Option<usize> {
        match self {
            Self::Clip { clip_index } => Some(*clip_index),
            Self::Blend1D { param, tree } => {
                let value = params
                    .get(param)
                    .and_then(|v| v.as_float())
                    .map_or(0.0, sanitize_param_f32);
                let weights = tree.evaluate_weights(value);
                weights
                    .iter()
                    .max_by(|a, b| {
                        a.weight
                            .total_cmp(&b.weight)
                            .then_with(|| b.clip_index.cmp(&a.clip_index))
                    })
                    .map(|w| w.clip_index)
            }
            Self::Blend2D {
                param_x,
                param_y,
                tree,
            } => {
                let x = params
                    .get(param_x)
                    .and_then(|v| v.as_float())
                    .map_or(0.0, sanitize_param_f32);
                let y = params
                    .get(param_y)
                    .and_then(|v| v.as_float())
                    .map_or(0.0, sanitize_param_f32);
                let weights = tree.evaluate_weights(Vec2::new(x, y));
                weights
                    .iter()
                    .max_by(|a, b| {
                        a.weight
                            .total_cmp(&b.weight)
                            .then_with(|| b.clip_index.cmp(&a.clip_index))
                    })
                    .map(|w| w.clip_index)
            }
        }
    }

    fn hash_into(&self, hasher: &mut Blake3Hasher) {
        match self {
            Self::Clip { clip_index } => {
                hasher.write_u32(0);
                hasher.write_u64(*clip_index as u64);
            }
            Self::Blend1D { param, tree } => {
                hasher.write_u32(1);
                hasher.write_str(param);
                hasher.write_u64(tree.len() as u64);
                for s in tree.samples() {
                    hasher.write_u64(s.clip_index as u64);
                    hasher.write_f32(s.threshold);
                    hasher.write_f32(s.speed);
                }
            }
            Self::Blend2D {
                param_x,
                param_y,
                tree,
            } => {
                hasher.write_u32(2);
                hasher.write_str(param_x);
                hasher.write_str(param_y);
                hasher.write_u64(tree.len() as u64);
                for s in tree.samples() {
                    hasher.write_u64(s.clip_index as u64);
                    hasher.write_vec2(s.position);
                    hasher.write_f32(s.speed);
                }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct AnimationState {
    pub name: String,
    pub motion: StateMotion,
    pub layer_index: usize,
    pub mode: PlaybackMode,
    pub speed: f32,
    pub duration_override: Option<f32>,
}

impl AnimationState {
    #[must_use]
    pub fn from_clip(name: impl Into<String>, clip_index: usize) -> Self {
        Self {
            name: name.into(),
            motion: StateMotion::Clip { clip_index },
            layer_index: 0,
            mode: PlaybackMode::Loop,
            speed: 1.0,
            duration_override: None,
        }
    }

    #[must_use]
    pub fn from_blend_tree_1d(
        name: impl Into<String>,
        param: impl Into<String>,
        tree: BlendTree1D,
    ) -> Self {
        Self {
            name: name.into(),
            motion: StateMotion::Blend1D {
                param: param.into(),
                tree,
            },
            layer_index: 0,
            mode: PlaybackMode::Loop,
            speed: 1.0,
            duration_override: None,
        }
    }

    #[must_use]
    pub fn from_blend_tree_2d(
        name: impl Into<String>,
        param_x: impl Into<String>,
        param_y: impl Into<String>,
        tree: BlendTree2D,
    ) -> Self {
        Self {
            name: name.into(),
            motion: StateMotion::Blend2D {
                param_x: param_x.into(),
                param_y: param_y.into(),
                tree,
            },
            layer_index: 0,
            mode: PlaybackMode::Loop,
            speed: 1.0,
            duration_override: None,
        }
    }

    #[must_use]
    pub const fn with_layer(mut self, layer_index: usize) -> Self {
        self.layer_index = layer_index;
        self
    }

    #[must_use]
    pub const fn with_mode(mut self, mode: PlaybackMode) -> Self {
        self.mode = mode;
        self
    }

    #[must_use]
    pub fn with_speed(mut self, speed: f32) -> Self {
        self.speed = if speed.is_finite() { speed } else { 1.0 };
        self
    }

    #[must_use]
    pub fn with_duration_override(mut self, duration: f32) -> Self {
        self.duration_override = if duration.is_finite() && duration > 0.0 {
            Some(duration)
        } else {
            None
        };
        self
    }

    fn resolved_duration(
        &self,
        params: &BTreeMap<String, AnimParamValue>,
        player: &AnimationPlayer,
    ) -> f32 {
        if let Some(override_dur) = self.duration_override
            && override_dur.is_finite()
            && override_dur > 0.0
        {
            return override_dur;
        }
        if let Some(clip_idx) = self.motion.primary_clip_index(params)
            && let Some(clip) = player.clips().get(clip_idx)
            && clip.duration.is_finite()
            && clip.duration > 0.0
        {
            return clip.duration;
        }
        0.0
    }

    fn hash_into(&self, hasher: &mut Blake3Hasher) {
        hasher.write_str(&self.name);
        self.motion.hash_into(hasher);
        hasher.write_u64(self.layer_index as u64);
        match self.mode {
            PlaybackMode::Loop => {
                hasher.write_u32(0);
            }
            PlaybackMode::OnceClamp => {
                hasher.write_u32(1);
            }
            PlaybackMode::OnceAutoFadeOut { fade_out_duration } => {
                hasher.write_u32(2);
                hasher.write_f32(sanitize_non_negative_f32(fade_out_duration));
            }
        }
        hasher.write_f32(sanitize_param_f32(self.speed));
        match self.duration_override {
            Some(d) => {
                hasher.write_bool(true);
                hasher.write_f32(sanitize_non_negative_f32(d));
            }
            None => hasher.write_bool(false),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct StateTransition {
    pub from: Option<String>,
    pub to: String,
    pub priority: i32,
    pub exit_time: Option<f32>,
    pub crossfade_duration: f32,
    pub conditions: Vec<TransitionCondition>,
    pub allow_self_transition: bool,
    registration_order: u64,
}

impl StateTransition {
    #[must_use]
    pub fn new(from: impl Into<String>, to: impl Into<String>) -> Self {
        Self {
            from: Some(from.into()),
            to: to.into(),
            priority: 0,
            exit_time: None,
            crossfade_duration: 0.0,
            conditions: Vec::new(),
            allow_self_transition: false,
            registration_order: 0,
        }
    }

    #[must_use]
    pub fn from_any(to: impl Into<String>) -> Self {
        Self {
            from: None,
            to: to.into(),
            priority: 0,
            exit_time: None,
            crossfade_duration: 0.0,
            conditions: Vec::new(),
            allow_self_transition: false,
            registration_order: 0,
        }
    }

    #[must_use]
    pub const fn with_priority(mut self, priority: i32) -> Self {
        self.priority = priority;
        self
    }

    #[must_use]
    pub fn with_exit_time(mut self, exit_time: f32) -> Self {
        let clean = if exit_time.is_nan() {
            0.0
        } else {
            exit_time.clamp(0.0, 1.0)
        };
        self.exit_time = Some(clean);
        self
    }

    #[must_use]
    pub fn with_crossfade(mut self, duration: f32) -> Self {
        self.crossfade_duration = sanitize_non_negative_f32(duration);
        self
    }

    #[must_use]
    pub fn with_condition(mut self, condition: TransitionCondition) -> Self {
        self.conditions.push(condition);
        self
    }

    #[must_use]
    pub fn with_conditions(mut self, conditions: Vec<TransitionCondition>) -> Self {
        self.conditions = conditions;
        self
    }

    #[must_use]
    pub const fn with_allow_self_transition(mut self, allow: bool) -> Self {
        self.allow_self_transition = allow;
        self
    }

    fn hash_into(&self, hasher: &mut Blake3Hasher) {
        match &self.from {
            Some(name) => {
                hasher.write_bool(true);
                hasher.write_str(name);
            }
            None => hasher.write_bool(false),
        }
        hasher.write_str(&self.to);
        hasher.write_i32(self.priority);
        match self.exit_time {
            Some(et) => {
                hasher.write_bool(true);
                hasher.write_f32(et);
            }
            None => hasher.write_bool(false),
        }
        hasher.write_f32(self.crossfade_duration);
        hasher.write_bool(self.allow_self_transition);
        hasher.write_u64(self.registration_order);
        hasher.write_u64(self.conditions.len() as u64);
        for cond in &self.conditions {
            cond.hash_into(hasher);
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct StateTransitionRecord {
    pub from: String,
    pub to: String,
    pub crossfade_duration: f32,
    pub priority: i32,
}

impl StateTransitionRecord {
    fn hash_into(&self, hasher: &mut Blake3Hasher) {
        hasher.write_str(&self.from);
        hasher.write_str(&self.to);
        hasher.write_f32(self.crossfade_duration);
        hasher.write_i32(self.priority);
    }
}

#[derive(Debug, Clone, PartialEq)]
struct StateMachinePieSnapshot {
    params: BTreeMap<String, AnimParamValue>,
    current_state: Option<String>,
    state_elapsed: f32,
    time_since_last_transition: f32,
    initialized: bool,
    transition_count: u64,
    last_transition: Option<StateTransitionRecord>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct AnimationStateMachine {
    params: BTreeMap<String, AnimParamValue>,
    states: BTreeMap<String, AnimationState>,
    transitions: Vec<StateTransition>,
    next_transition_order: u64,
    initial_state: Option<String>,
    current_state: Option<String>,
    state_elapsed: f32,
    time_since_last_transition: f32,
    min_transition_interval: f32,
    initialized: bool,
    transition_count: u64,
    last_transition: Option<StateTransitionRecord>,
    pie_snapshot: Option<StateMachinePieSnapshot>,
}

impl Default for AnimationStateMachine {
    fn default() -> Self {
        Self::new()
    }
}

impl AnimationStateMachine {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            params: BTreeMap::new(),
            states: BTreeMap::new(),
            transitions: Vec::new(),
            next_transition_order: 0,
            initial_state: None,
            current_state: None,
            state_elapsed: 0.0,
            time_since_last_transition: 0.0,
            min_transition_interval: 0.0,
            initialized: false,
            transition_count: 0,
            last_transition: None,
            pie_snapshot: None,
        }
    }

    #[must_use]
    pub fn with_min_transition_interval(mut self, interval_seconds: f32) -> Self {
        self.set_min_transition_interval(interval_seconds);
        self
    }

    pub fn set_min_transition_interval(&mut self, interval_seconds: f32) {
        self.min_transition_interval = sanitize_non_negative_f32(interval_seconds);
    }

    #[must_use]
    pub const fn min_transition_interval(&self) -> f32 {
        self.min_transition_interval
    }

    pub fn add_state(&mut self, state: AnimationState) -> &mut Self {
        let name = state.name.clone();
        self.states.insert(name.clone(), state);
        if self.initial_state.is_none() {
            self.initial_state = Some(name.clone());
            self.current_state = Some(name);
        }
        self
    }

    pub fn set_initial_state(&mut self, name: &str) -> Result<(), AnimationError> {
        if !self.states.contains_key(name) {
            return Err(AnimationError::StateNotFound(name.to_string()));
        }
        self.initial_state = Some(name.to_string());
        self.current_state = Some(name.to_string());
        self.state_elapsed = 0.0;
        self.initialized = false;
        Ok(())
    }

    pub fn add_transition(&mut self, mut transition: StateTransition) -> &mut Self {
        transition.registration_order = self.next_transition_order;
        self.next_transition_order = self.next_transition_order.saturating_add(1);
        transition.crossfade_duration = sanitize_non_negative_f32(transition.crossfade_duration);
        self.transitions.push(transition);
        self.transitions.sort_by(|a, b| {
            b.priority
                .cmp(&a.priority)
                .then_with(|| a.registration_order.cmp(&b.registration_order))
        });
        self
    }

    pub fn set_param(&mut self, name: impl Into<String>, value: AnimParamValue) {
        self.params.insert(name.into(), value.sanitized());
    }

    pub fn set_bool(&mut self, name: impl Into<String>, value: bool) {
        self.set_param(name, AnimParamValue::Bool(value));
    }

    pub fn set_int(&mut self, name: impl Into<String>, value: i64) {
        self.set_param(name, AnimParamValue::Int(value));
    }

    pub fn set_float(&mut self, name: impl Into<String>, value: f32) {
        self.set_param(name, AnimParamValue::Float(value));
    }

    #[must_use]
    pub fn param(&self, name: &str) -> Option<AnimParamValue> {
        self.params.get(name).copied()
    }

    #[must_use]
    pub const fn params(&self) -> &BTreeMap<String, AnimParamValue> {
        &self.params
    }

    pub fn remove_param(&mut self, name: &str) -> Option<AnimParamValue> {
        self.params.remove(name)
    }

    #[must_use]
    pub fn current_state(&self) -> Option<&str> {
        self.current_state.as_deref()
    }

    #[must_use]
    pub fn current_state_def(&self) -> Option<&AnimationState> {
        self.current_state
            .as_deref()
            .and_then(|name| self.states.get(name))
    }

    #[must_use]
    pub const fn state_elapsed(&self) -> f32 {
        self.state_elapsed
    }

    #[must_use]
    pub const fn transition_count(&self) -> u64 {
        self.transition_count
    }

    #[must_use]
    pub const fn last_transition(&self) -> Option<&StateTransitionRecord> {
        self.last_transition.as_ref()
    }

    #[must_use]
    pub fn transitions(&self) -> &[StateTransition] {
        &self.transitions
    }

    pub fn step(
        &mut self,
        dt: f32,
        player: &mut AnimationPlayer,
    ) -> Result<Option<StateTransitionRecord>, AnimationError> {
        let clean_dt = sanitize_non_negative_f32(dt);
        let Some(curr_name) = self.current_state.clone() else {
            return Ok(None);
        };
        let Some(curr_state) = self.states.get(&curr_name).cloned() else {
            return Err(AnimationError::StateNotFound(curr_name));
        };

        if !self.initialized {
            if let Some(clip_idx) = curr_state.motion.primary_clip_index(&self.params)
                && clip_idx < player.clips().len()
                && curr_state.layer_index < player.layers().len()
            {
                player.play(
                    curr_state.layer_index,
                    clip_idx,
                    curr_state.mode,
                    curr_state.speed,
                )?;
            }
            self.initialized = true;
        }

        let speed_scale = sanitize_param_f32(curr_state.speed).abs();
        self.state_elapsed = sanitize_non_negative_f32(self.state_elapsed + clean_dt * speed_scale);
        if self.transition_count > 0 {
            self.time_since_last_transition =
                sanitize_non_negative_f32(self.time_since_last_transition + clean_dt);
        }

        if self.transition_count > 0
            && self.min_transition_interval > 0.0
            && self.time_since_last_transition + 1e-6 < self.min_transition_interval
        {
            return Ok(None);
        }

        let duration = curr_state.resolved_duration(&self.params, player);
        let normalized_time = if duration > 1e-6 {
            self.state_elapsed / duration
        } else {
            1.0
        };

        let mut chosen: Option<&StateTransition> = None;
        for rule in &self.transitions {
            if let Some(from_name) = &rule.from
                && from_name != &curr_name
            {
                continue;
            }
            if !rule.allow_self_transition && rule.to == curr_name {
                continue;
            }
            if !self.states.contains_key(&rule.to) {
                continue;
            }
            if let Some(exit_time) = rule.exit_time
                && normalized_time + 1e-6 < exit_time
            {
                continue;
            }
            if rule.conditions.iter().all(|c| c.evaluate(&self.params)) {
                chosen = Some(rule);
                break;
            }
        }

        let Some(rule) = chosen.cloned() else {
            return Ok(None);
        };

        let Some(target_state) = self.states.get(&rule.to).cloned() else {
            return Err(AnimationError::StateNotFound(rule.to));
        };

        if let Some(clip_idx) = target_state.motion.primary_clip_index(&self.params)
            && clip_idx < player.clips().len()
            && target_state.layer_index < player.layers().len()
        {
            player.crossfade(
                target_state.layer_index,
                clip_idx,
                rule.crossfade_duration,
                target_state.mode,
                target_state.speed,
            )?;
        }

        let record = StateTransitionRecord {
            from: curr_name,
            to: rule.to.clone(),
            crossfade_duration: rule.crossfade_duration,
            priority: rule.priority,
        };
        self.current_state = Some(rule.to);
        self.state_elapsed = 0.0;
        self.time_since_last_transition = 0.0;
        self.transition_count = self.transition_count.saturating_add(1);
        self.last_transition = Some(record.clone());

        Ok(Some(record))
    }

    #[must_use]
    pub fn evaluate_local_poses(
        &self,
        skeleton: &Skeleton,
        player: &AnimationPlayer,
    ) -> Vec<JointTransform> {
        let Some(state) = self.current_state_def() else {
            return player.evaluate_local_poses(skeleton);
        };
        let looping = matches!(state.mode, PlaybackMode::Loop);
        match &state.motion {
            StateMotion::Clip { .. } => player.evaluate_local_poses(skeleton),
            StateMotion::Blend1D { param, tree } => {
                let value = self
                    .params
                    .get(param)
                    .and_then(|v| v.as_float())
                    .map_or(0.0, sanitize_param_f32);
                tree.evaluate_with_player(value, self.state_elapsed, looping, skeleton, player)
            }
            StateMotion::Blend2D {
                param_x,
                param_y,
                tree,
            } => {
                let x = self
                    .params
                    .get(param_x)
                    .and_then(|v| v.as_float())
                    .map_or(0.0, sanitize_param_f32);
                let y = self
                    .params
                    .get(param_y)
                    .and_then(|v| v.as_float())
                    .map_or(0.0, sanitize_param_f32);
                tree.evaluate_with_player(
                    Vec2::new(x, y),
                    self.state_elapsed,
                    looping,
                    skeleton,
                    player,
                )
            }
        }
    }

    pub fn step_and_evaluate(
        &mut self,
        dt: f32,
        skeleton: &Skeleton,
        player: &mut AnimationPlayer,
        pose: &mut SkeletonPose,
        root_world: Mat4,
    ) -> Result<Option<StateTransitionRecord>, AnimationError> {
        let transition = self.step(dt, player)?;
        let is_blend_state = matches!(
            self.current_state_def().map(|s| &s.motion),
            Some(StateMotion::Blend1D { .. } | StateMotion::Blend2D { .. })
        );
        if is_blend_state {
            let _ = player.step_fixed(dt, skeleton, pose, root_world)?;
            let local = self.evaluate_local_poses(skeleton, player);
            pose.commit_fixed_local_poses(skeleton, &local)?;
            pose.evaluate(skeleton, root_world);
        } else {
            let _ = player.step_fixed(dt, skeleton, pose, root_world)?;
        }
        Ok(transition)
    }
}

impl PieParticipant for AnimationStateMachine {
    fn participant_name(&self) -> &'static str {
        "animation_state_machine"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(StateMachinePieSnapshot {
            params: self.params.clone(),
            current_state: self.current_state.clone(),
            state_elapsed: self.state_elapsed,
            time_since_last_transition: self.time_since_last_transition,
            initialized: self.initialized,
            transition_count: self.transition_count,
            last_transition: self.last_transition.clone(),
        });
    }

    fn reset_pie_state(&mut self) {
        self.params.clear();
        self.current_state = self.initial_state.clone();
        self.state_elapsed = 0.0;
        self.time_since_last_transition = 0.0;
        self.initialized = false;
        self.transition_count = 0;
        self.last_transition = None;
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.params = snapshot.params;
            self.current_state = snapshot.current_state;
            self.state_elapsed = snapshot.state_elapsed;
            self.time_since_last_transition = snapshot.time_since_last_transition;
            self.initialized = snapshot.initialized;
            self.transition_count = snapshot.transition_count;
            self.last_transition = snapshot.last_transition;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();

        match &self.initial_state {
            Some(name) => {
                hasher.write_bool(true);
                hasher.write_str(name);
            }
            None => hasher.write_bool(false),
        }
        match &self.current_state {
            Some(name) => {
                hasher.write_bool(true);
                hasher.write_str(name);
            }
            None => hasher.write_bool(false),
        }

        hasher.write_f32(sanitize_non_negative_f32(self.state_elapsed));
        hasher.write_f32(sanitize_non_negative_f32(self.time_since_last_transition));
        hasher.write_f32(sanitize_non_negative_f32(self.min_transition_interval));
        hasher.write_bool(self.initialized);
        hasher.write_u64(self.transition_count);

        match &self.last_transition {
            Some(record) => {
                hasher.write_bool(true);
                record.hash_into(&mut hasher);
            }
            None => hasher.write_bool(false),
        }

        hasher.write_u64(self.params.len() as u64);
        for (name, value) in &self.params {
            hasher.write_str(name);
            match *value {
                AnimParamValue::Bool(v) => {
                    hasher.write_u32(0);
                    hasher.write_bool(v);
                }
                AnimParamValue::Int(v) => {
                    hasher.write_u32(1);
                    hasher.write_i64(v);
                }
                AnimParamValue::Float(v) => {
                    hasher.write_u32(2);
                    hasher.write_f32(sanitize_param_f32(v));
                }
            }
        }

        hasher.write_u64(self.states.len() as u64);
        for (name, state) in &self.states {
            hasher.write_str(name);
            state.hash_into(&mut hasher);
        }

        hasher.write_u64(self.transitions.len() as u64);
        for rule in &self.transitions {
            rule.hash_into(&mut hasher);
        }

        hasher.finalize()
    }
}

#[inline]
fn sanitize_param_f32(value: f32) -> f32 {
    if !value.is_finite() || value == 0.0 {
        0.0
    } else {
        value
    }
}

#[inline]
fn sanitize_non_negative_f32(value: f32) -> f32 {
    if !value.is_finite() || value <= 0.0 {
        0.0
    } else {
        value
    }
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

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AnimStateId(pub String);

impl AnimStateId {
    #[must_use]
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<&str> for AnimStateId {
    fn from(value: &str) -> Self {
        Self(value.to_string())
    }
}

impl From<String> for AnimStateId {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl AsRef<str> for AnimStateId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for AnimStateId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct AnimStateNode {
    pub id: AnimStateId,
    pub clip_index: usize,
    pub looping: bool,
    pub speed: f32,
    pub duration: f32,
    pub blend_space: Option<(String, BlendSpace1D)>,
}

impl AnimStateNode {
    #[must_use]
    pub fn new(id: impl Into<AnimStateId>, clip_index: usize) -> Self {
        Self {
            id: id.into(),
            clip_index,
            looping: true,
            speed: 1.0,
            duration: 1.0,
            blend_space: None,
        }
    }

    #[must_use]
    pub fn from_blend_space(
        id: impl Into<AnimStateId>,
        param: impl Into<String>,
        blend_space: BlendSpace1D,
    ) -> Self {
        let primary_clip = blend_space
            .samples()
            .first()
            .map_or(0, |sample| sample.clip_index);
        Self {
            id: id.into(),
            clip_index: primary_clip,
            looping: true,
            speed: 1.0,
            duration: 1.0,
            blend_space: Some((param.into(), blend_space)),
        }
    }

    #[must_use]
    pub const fn with_looping(mut self, looping: bool) -> Self {
        self.looping = looping;
        self
    }

    #[must_use]
    pub fn with_speed(mut self, speed: f32) -> Self {
        self.speed = if speed.is_finite() {
            if speed == 0.0 { 0.0 } else { speed }
        } else {
            1.0
        };
        self
    }

    #[must_use]
    pub fn with_duration(mut self, duration: f32) -> Self {
        self.duration = if duration.is_finite() && duration > 0.0 {
            duration
        } else {
            1.0
        };
        self
    }

    fn hash_into(&self, hasher: &mut Blake3Hasher) {
        hasher.write_str(self.id.as_str());
        hasher.write_u64(self.clip_index as u64);
        hasher.write_bool(self.looping);
        hasher.write_f32(sanitize_param_f32(self.speed));
        hasher.write_f32(sanitize_non_negative_f32(self.duration));
        match &self.blend_space {
            Some((param, space)) => {
                hasher.write_bool(true);
                hasher.write_str(param);
                hasher.write_bytes(&space.state_hash());
            }
            None => hasher.write_bool(false),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct AnimTransitionRule {
    pub from: Option<AnimStateId>,
    pub to: AnimStateId,
    pub priority: i32,
    pub crossfade_duration: f32,
    pub exit_time: Option<f32>,
    pub conditions: Vec<TransitionCondition>,
    pub interruptible: bool,
    pub allow_self_transition: bool,
    registration_order: u64,
}

impl AnimTransitionRule {
    #[must_use]
    pub fn new(from: impl Into<AnimStateId>, to: impl Into<AnimStateId>) -> Self {
        Self {
            from: Some(from.into()),
            to: to.into(),
            priority: 0,
            crossfade_duration: 0.0,
            exit_time: None,
            conditions: Vec::new(),
            interruptible: true,
            allow_self_transition: false,
            registration_order: 0,
        }
    }

    #[must_use]
    pub fn from_any(to: impl Into<AnimStateId>) -> Self {
        Self {
            from: None,
            to: to.into(),
            priority: 0,
            crossfade_duration: 0.0,
            exit_time: None,
            conditions: Vec::new(),
            interruptible: true,
            allow_self_transition: false,
            registration_order: 0,
        }
    }

    #[must_use]
    pub const fn with_priority(mut self, priority: i32) -> Self {
        self.priority = priority;
        self
    }

    #[must_use]
    pub fn with_crossfade(mut self, duration: f32) -> Self {
        self.crossfade_duration = sanitize_non_negative_f32(duration);
        self
    }

    #[must_use]
    pub fn with_exit_time(mut self, exit_time: f32) -> Self {
        let clean = if exit_time.is_nan() {
            0.0
        } else {
            exit_time.clamp(0.0, 1.0)
        };
        self.exit_time = Some(clean);
        self
    }

    #[must_use]
    pub fn with_condition(mut self, condition: TransitionCondition) -> Self {
        self.conditions.push(condition);
        self
    }

    #[must_use]
    pub fn with_conditions(mut self, conditions: Vec<TransitionCondition>) -> Self {
        self.conditions = conditions;
        self
    }

    #[must_use]
    pub const fn with_interruptible(mut self, interruptible: bool) -> Self {
        self.interruptible = interruptible;
        self
    }

    #[must_use]
    pub const fn with_allow_self_transition(mut self, allow: bool) -> Self {
        self.allow_self_transition = allow;
        self
    }

    fn hash_into(&self, hasher: &mut Blake3Hasher) {
        match &self.from {
            Some(id) => {
                hasher.write_bool(true);
                hasher.write_str(id.as_str());
            }
            None => hasher.write_bool(false),
        }
        hasher.write_str(self.to.as_str());
        hasher.write_i32(self.priority);
        hasher.write_f32(self.crossfade_duration);
        match self.exit_time {
            Some(et) => {
                hasher.write_bool(true);
                hasher.write_f32(et);
            }
            None => hasher.write_bool(false),
        }
        hasher.write_bool(self.interruptible);
        hasher.write_bool(self.allow_self_transition);
        hasher.write_u64(self.registration_order);
        hasher.write_u64(self.conditions.len() as u64);
        for cond in &self.conditions {
            cond.hash_into(hasher);
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct CrossFadeTransition {
    pub from: AnimStateId,
    pub to: AnimStateId,
    pub duration: f32,
    pub elapsed: f32,
    pub priority: i32,
    pub interrupted: bool,
}

impl CrossFadeTransition {
    #[must_use]
    pub fn new(
        from: AnimStateId,
        to: AnimStateId,
        duration: f32,
        priority: i32,
        interrupted: bool,
    ) -> Self {
        Self {
            from,
            to,
            duration: sanitize_non_negative_f32(duration),
            elapsed: 0.0,
            priority,
            interrupted,
        }
    }

    #[must_use]
    pub fn progress(&self) -> f32 {
        if self.duration <= 1e-6 {
            return 1.0;
        }
        let ratio = (f64::from(self.elapsed) / f64::from(self.duration)).clamp(0.0, 1.0);
        let p = ratio as f32;
        if p == 0.0 { 0.0 } else { p }
    }

    #[must_use]
    pub fn weights(&self) -> (f32, f32) {
        let p = f64::from(self.progress());
        let src = (1.0 - p).clamp(0.0, 1.0);
        let dst = p.clamp(0.0, 1.0);
        if src >= dst {
            let big = src.clamp(0.5, 1.0) as f32;
            let small = 1.0_f32 - big;
            (big, if small == 0.0 { 0.0 } else { small })
        } else {
            let big = dst.clamp(0.5, 1.0) as f32;
            let small = 1.0_f32 - big;
            (if small == 0.0 { 0.0 } else { small }, big)
        }
    }

    #[must_use]
    pub fn source_weight(&self) -> f32 {
        self.weights().0
    }

    #[must_use]
    pub fn target_weight(&self) -> f32 {
        self.weights().1
    }

    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.duration <= 1e-6 || self.elapsed + 1e-6 >= self.duration
    }

    pub fn advance(&mut self, dt: f32) -> bool {
        let clean_dt = sanitize_non_negative_f32(dt);
        if self.duration <= 1e-6 {
            self.elapsed = self.duration;
            return true;
        }
        self.elapsed = sanitize_non_negative_f32(self.elapsed + clean_dt).min(self.duration);
        self.is_complete()
    }

    fn hash_into(&self, hasher: &mut Blake3Hasher) {
        hasher.write_str(self.from.as_str());
        hasher.write_str(self.to.as_str());
        hasher.write_f32(sanitize_non_negative_f32(self.duration));
        hasher.write_f32(sanitize_non_negative_f32(self.elapsed));
        hasher.write_i32(self.priority);
        hasher.write_bool(self.interrupted);
    }
}

#[derive(Debug, Clone, PartialEq)]
struct AnimStateMachinePieSnapshot {
    params: BTreeMap<String, AnimParamValue>,
    current_state: Option<AnimStateId>,
    state_time: f32,
    active_transition: Option<CrossFadeTransition>,
    transition_count: u64,
    interrupt_count: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct AnimStateMachine {
    states: BTreeMap<AnimStateId, AnimStateNode>,
    params: BTreeMap<String, AnimParamValue>,
    rules: Vec<AnimTransitionRule>,
    next_rule_order: u64,
    initial_state: Option<AnimStateId>,
    current_state: Option<AnimStateId>,
    state_time: f32,
    active_transition: Option<CrossFadeTransition>,
    transition_count: u64,
    interrupt_count: u64,
    pie_snapshot: Option<AnimStateMachinePieSnapshot>,
}

impl Default for AnimStateMachine {
    fn default() -> Self {
        Self::new()
    }
}

impl AnimStateMachine {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            states: BTreeMap::new(),
            params: BTreeMap::new(),
            rules: Vec::new(),
            next_rule_order: 0,
            initial_state: None,
            current_state: None,
            state_time: 0.0,
            active_transition: None,
            transition_count: 0,
            interrupt_count: 0,
            pie_snapshot: None,
        }
    }

    pub fn add_state(&mut self, node: AnimStateNode) -> &mut Self {
        let id = node.id.clone();
        self.states.insert(id.clone(), node);
        if self.initial_state.is_none() {
            self.initial_state = Some(id.clone());
            self.current_state = Some(id);
        }
        self
    }

    pub fn set_initial_state(&mut self, id: impl Into<AnimStateId>) -> Result<(), AnimationError> {
        let id = id.into();
        if !self.states.contains_key(&id) {
            return Err(AnimationError::StateNotFound(id.0));
        }
        self.initial_state = Some(id.clone());
        self.current_state = Some(id);
        self.state_time = 0.0;
        self.active_transition = None;
        Ok(())
    }

    pub fn add_rule(&mut self, mut rule: AnimTransitionRule) -> &mut Self {
        rule.registration_order = self.next_rule_order;
        self.next_rule_order = self.next_rule_order.saturating_add(1);
        rule.crossfade_duration = sanitize_non_negative_f32(rule.crossfade_duration);
        self.rules.push(rule);
        self.rules.sort_by(|a, b| {
            b.priority
                .cmp(&a.priority)
                .then_with(|| a.registration_order.cmp(&b.registration_order))
        });
        self
    }

    pub fn set_param(&mut self, name: impl Into<String>, value: AnimParamValue) {
        self.params.insert(name.into(), value.sanitized());
    }

    pub fn set_bool(&mut self, name: impl Into<String>, value: bool) {
        self.set_param(name, AnimParamValue::Bool(value));
    }

    pub fn set_int(&mut self, name: impl Into<String>, value: i64) {
        self.set_param(name, AnimParamValue::Int(value));
    }

    pub fn set_float(&mut self, name: impl Into<String>, value: f32) {
        self.set_param(name, AnimParamValue::Float(value));
    }

    #[must_use]
    pub fn param(&self, name: &str) -> Option<AnimParamValue> {
        self.params.get(name).copied()
    }

    #[must_use]
    pub const fn params(&self) -> &BTreeMap<String, AnimParamValue> {
        &self.params
    }

    pub fn remove_param(&mut self, name: &str) -> Option<AnimParamValue> {
        self.params.remove(name)
    }

    #[must_use]
    pub const fn current_state(&self) -> Option<&AnimStateId> {
        self.current_state.as_ref()
    }

    #[must_use]
    pub fn current_node(&self) -> Option<&AnimStateNode> {
        self.current_state
            .as_ref()
            .and_then(|id| self.states.get(id))
    }

    #[must_use]
    pub const fn active_transition(&self) -> Option<&CrossFadeTransition> {
        self.active_transition.as_ref()
    }

    #[must_use]
    pub const fn state_time(&self) -> f32 {
        self.state_time
    }

    #[must_use]
    pub const fn transition_count(&self) -> u64 {
        self.transition_count
    }

    #[must_use]
    pub const fn interrupt_count(&self) -> u64 {
        self.interrupt_count
    }

    #[must_use]
    pub fn rules(&self) -> &[AnimTransitionRule] {
        &self.rules
    }

    pub fn step(&mut self, dt: f32) -> Option<CrossFadeTransition> {
        let clean_dt = sanitize_non_negative_f32(dt);
        let curr_id = self.current_state.clone()?;
        let curr_node = self.states.get(&curr_id)?;

        if let Some(cf) = self.active_transition.as_mut()
            && cf.advance(clean_dt)
        {
            self.active_transition = None;
        }

        let speed_scale = sanitize_param_f32(curr_node.speed).abs();
        self.state_time = sanitize_non_negative_f32(self.state_time + clean_dt * speed_scale);

        let normalized_time = if curr_node.duration > 1e-6 {
            self.state_time / curr_node.duration
        } else {
            1.0
        };

        let in_transition = self.active_transition.is_some();
        let mut chosen: Option<&AnimTransitionRule> = None;
        for rule in &self.rules {
            if in_transition && !rule.interruptible {
                continue;
            }
            if let Some(from_id) = &rule.from
                && from_id != &curr_id
            {
                continue;
            }
            if !rule.allow_self_transition && rule.to == curr_id {
                continue;
            }
            if !self.states.contains_key(&rule.to) {
                continue;
            }
            if let Some(exit_time) = rule.exit_time
                && normalized_time + 1e-6 < exit_time
            {
                continue;
            }
            if rule.conditions.iter().all(|c| c.evaluate(&self.params)) {
                chosen = Some(rule);
                break;
            }
        }

        let rule = chosen?.clone();
        let interrupted = self.active_transition.is_some();
        if interrupted {
            self.interrupt_count = self.interrupt_count.saturating_add(1);
        }

        let transition = CrossFadeTransition::new(
            curr_id,
            rule.to.clone(),
            rule.crossfade_duration,
            rule.priority,
            interrupted,
        );
        self.current_state = Some(rule.to);
        self.state_time = 0.0;
        self.transition_count = self.transition_count.saturating_add(1);
        if transition.is_complete() {
            self.active_transition = None;
        } else {
            self.active_transition = Some(transition.clone());
        }

        Some(transition)
    }

    #[must_use]
    pub fn active_blend_weights(&self) -> Vec<(AnimStateId, f32)> {
        if let Some(cf) = &self.active_transition {
            if cf.from == cf.to {
                return vec![(cf.to.clone(), 1.0)];
            }
            let (sw, tw) = cf.weights();
            if sw <= 0.0 {
                return vec![(cf.to.clone(), 1.0)];
            }
            if tw <= 0.0 {
                return vec![(cf.from.clone(), 1.0)];
            }
            return vec![(cf.from.clone(), sw), (cf.to.clone(), tw)];
        }
        match &self.current_state {
            Some(id) => vec![(id.clone(), 1.0)],
            None => Vec::new(),
        }
    }

    #[must_use]
    pub fn evaluate_clip_weights(&self) -> Vec<BlendSampleWeight> {
        let state_weights = self.active_blend_weights();
        if state_weights.is_empty() {
            return Vec::new();
        }
        let mut raw = Vec::new();
        for (state_id, state_w) in state_weights {
            let Some(node) = self.states.get(&state_id) else {
                continue;
            };
            if let Some((param_name, space)) = &node.blend_space {
                let value = self
                    .params
                    .get(param_name)
                    .and_then(|v| v.as_float())
                    .map_or(0.0, sanitize_param_f32);
                for entry in space.evaluate_weights(value) {
                    raw.push(BlendSampleWeight {
                        clip_index: entry.clip_index,
                        weight: entry.weight * state_w,
                        speed: entry.speed * node.speed,
                    });
                }
            } else {
                raw.push(BlendSampleWeight {
                    clip_index: node.clip_index,
                    weight: state_w,
                    speed: node.speed,
                });
            }
        }
        BlendSpace1D::sanitize_and_normalize_weights(&raw)
    }
}

impl PieParticipant for AnimStateMachine {
    fn participant_name(&self) -> &'static str {
        "anim_state_machine"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(AnimStateMachinePieSnapshot {
            params: self.params.clone(),
            current_state: self.current_state.clone(),
            state_time: self.state_time,
            active_transition: self.active_transition.clone(),
            transition_count: self.transition_count,
            interrupt_count: self.interrupt_count,
        });
    }

    fn reset_pie_state(&mut self) {
        self.params.clear();
        self.current_state = self.initial_state.clone();
        self.state_time = 0.0;
        self.active_transition = None;
        self.transition_count = 0;
        self.interrupt_count = 0;
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.params = snapshot.params;
            self.current_state = snapshot.current_state;
            self.state_time = snapshot.state_time;
            self.active_transition = snapshot.active_transition;
            self.transition_count = snapshot.transition_count;
            self.interrupt_count = snapshot.interrupt_count;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();

        match &self.initial_state {
            Some(id) => {
                hasher.write_bool(true);
                hasher.write_str(id.as_str());
            }
            None => hasher.write_bool(false),
        }
        match &self.current_state {
            Some(id) => {
                hasher.write_bool(true);
                hasher.write_str(id.as_str());
            }
            None => hasher.write_bool(false),
        }
        hasher.write_f32(sanitize_non_negative_f32(self.state_time));
        hasher.write_u64(self.transition_count);
        hasher.write_u64(self.interrupt_count);

        match &self.active_transition {
            Some(cf) => {
                hasher.write_bool(true);
                cf.hash_into(&mut hasher);
            }
            None => hasher.write_bool(false),
        }

        hasher.write_u64(self.params.len() as u64);
        for (name, value) in &self.params {
            hasher.write_str(name);
            match *value {
                AnimParamValue::Bool(v) => {
                    hasher.write_u32(0);
                    hasher.write_bool(v);
                }
                AnimParamValue::Int(v) => {
                    hasher.write_u32(1);
                    hasher.write_i64(v);
                }
                AnimParamValue::Float(v) => {
                    hasher.write_u32(2);
                    hasher.write_f32(sanitize_param_f32(v));
                }
            }
        }

        hasher.write_u64(self.states.len() as u64);
        for (id, node) in &self.states {
            hasher.write_str(id.as_str());
            node.hash_into(&mut hasher);
        }

        hasher.write_u64(self.rules.len() as u64);
        for rule in &self.rules {
            rule.hash_into(&mut hasher);
        }

        hasher.finalize()
    }
}

#[cfg(test)]
mod tests {
    use unbound_engine_core::PieParticipant;

    use super::{
        AnimParamValue, AnimationState, AnimationStateMachine, CompareOp, StateTransition,
        TransitionCondition,
    };

    #[test]
    fn float_params_sanitize_nan_and_infinities() {
        let mut sm = AnimationStateMachine::new();
        sm.set_float("nan_v", f32::NAN);
        sm.set_float("pos_inf", f32::INFINITY);
        sm.set_float("neg_inf", f32::NEG_INFINITY);
        sm.set_float("neg_zero", -0.0);

        assert_eq!(sm.param("nan_v"), Some(AnimParamValue::Float(0.0)));
        assert_eq!(sm.param("pos_inf"), Some(AnimParamValue::Float(0.0)));
        assert_eq!(sm.param("neg_inf"), Some(AnimParamValue::Float(0.0)));
        assert_eq!(
            sm.param("neg_zero")
                .and_then(AnimParamValue::as_float)
                .map(f32::to_bits),
            Some(0.0_f32.to_bits())
        );
    }

    #[test]
    fn pie_participant_roundtrip_restores_exact_state_hash() {
        let mut sm = AnimationStateMachine::new().with_min_transition_interval(0.1);
        sm.add_state(AnimationState::from_clip("idle", 0))
            .add_state(AnimationState::from_clip("run", 1))
            .add_transition(
                StateTransition::new("idle", "run")
                    .with_priority(10)
                    .with_crossfade(0.2)
                    .with_condition(TransitionCondition::float_compare(
                        "speed",
                        CompareOp::Greater,
                        0.5,
                    )),
            );
        sm.set_float("speed", 0.0);

        let before = sm.state_hash();
        sm.capture_pie_snapshot();

        sm.set_float("speed", 5.0);
        sm.set_bool("is_airborne", true);
        assert_ne!(sm.state_hash(), before);

        sm.reset_pie_state();
        sm.restore_pie_snapshot();
        assert_eq!(sm.participant_name(), "animation_state_machine");
        assert_eq!(sm.state_hash(), before);
    }
}

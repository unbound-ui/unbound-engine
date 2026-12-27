use std::collections::BTreeMap;
use std::fmt;

use unbound_engine_core::{Blake3Hasher, PieParticipant};

use crate::blend_tree::{BlendSampleWeight, BlendSpace1D};
use crate::error::AnimationError;
use crate::event_track::AnimEventPayload;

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
    pub enter_events: Vec<(String, AnimEventPayload)>,
    pub exit_events: Vec<(String, AnimEventPayload)>,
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
            enter_events: Vec::new(),
            exit_events: Vec::new(),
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
            enter_events: Vec::new(),
            exit_events: Vec::new(),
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

    #[must_use]
    pub fn with_enter_event(mut self, name: impl Into<String>, payload: AnimEventPayload) -> Self {
        self.enter_events
            .push((name.into(), payload.canonicalized()));
        self
    }

    #[must_use]
    pub fn with_exit_event(mut self, name: impl Into<String>, payload: AnimEventPayload) -> Self {
        self.exit_events
            .push((name.into(), payload.canonicalized()));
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
        hasher.write_u64(self.enter_events.len() as u64);
        for (name, payload) in &self.enter_events {
            hasher.write_str(name);
            payload.hash_into(hasher);
        }
        hasher.write_u64(self.exit_events.len() as u64);
        for (name, payload) in &self.exit_events {
            hasher.write_str(name);
            payload.hash_into(hasher);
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
pub(crate) struct AnimStateMachineRuntimeParts {
    pub params: BTreeMap<String, AnimParamValue>,
    pub current_state: Option<AnimStateId>,
    pub state_time: f32,
    pub time_since_last_transition: f32,
    pub min_transition_interval: f32,
    pub active_transition: Option<CrossFadeTransition>,
    pub transition_count: u64,
    pub interrupt_count: u64,
}

#[derive(Debug, Clone, PartialEq)]
struct AnimStateMachinePieSnapshot {
    params: BTreeMap<String, AnimParamValue>,
    current_state: Option<AnimStateId>,
    state_time: f32,
    time_since_last_transition: f32,
    active_transition: Option<CrossFadeTransition>,
    transition_count: u64,
    interrupt_count: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct StateIndex(u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ParamIndex(u32);

#[derive(Debug, Clone, Copy)]
enum CompiledCondition {
    BoolEquals {
        param: ParamIndex,
        expected: bool,
    },
    IntCompare {
        param: ParamIndex,
        op: CompareOp,
        threshold: i64,
    },
    FloatCompare {
        param: ParamIndex,
        op: CompareOp,
        threshold: f32,
    },
}

impl CompiledCondition {
    #[inline]
    fn evaluate(self, param_values: &[Option<AnimParamValue>]) -> bool {
        match self {
            Self::BoolEquals { param, expected } => param_values
                .get(param.0 as usize)
                .copied()
                .flatten()
                .and_then(AnimParamValue::as_bool)
                .is_some_and(|actual| actual == expected),
            Self::IntCompare {
                param,
                op,
                threshold,
            } => param_values
                .get(param.0 as usize)
                .copied()
                .flatten()
                .and_then(AnimParamValue::as_int)
                .is_some_and(|actual| compare_i64(actual, op, threshold)),
            Self::FloatCompare {
                param,
                op,
                threshold,
            } => param_values
                .get(param.0 as usize)
                .copied()
                .flatten()
                .and_then(AnimParamValue::as_float)
                .is_some_and(|actual| compare_f32(sanitize_param_f32(actual), op, threshold)),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct CompiledStateMeta {
    speed_scale: f32,
    duration: f32,
}

#[derive(Debug, Clone)]
struct CompiledRule {
    rule_index: usize,
    from: Option<StateIndex>,
    to: StateIndex,
    exit_time: Option<f32>,
    interruptible: bool,
    allow_self_transition: bool,
    conditions: Vec<CompiledCondition>,
}

#[derive(Debug, Clone)]
struct CompiledStateMachine {
    dirty: bool,
    state_indices: BTreeMap<AnimStateId, StateIndex>,
    state_meta: Vec<CompiledStateMeta>,
    current_state_idx: Option<StateIndex>,
    param_indices: BTreeMap<String, ParamIndex>,
    param_values: Vec<Option<AnimParamValue>>,
    rules: Vec<CompiledRule>,
}

impl CompiledStateMachine {
    const fn new() -> Self {
        Self {
            dirty: true,
            state_indices: BTreeMap::new(),
            state_meta: Vec::new(),
            current_state_idx: None,
            param_indices: BTreeMap::new(),
            param_values: Vec::new(),
            rules: Vec::new(),
        }
    }

    #[inline]
    fn mark_dirty(&mut self) {
        self.dirty = true;
    }
}

impl PartialEq for CompiledStateMachine {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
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
    time_since_last_transition: f32,
    min_transition_interval: f32,
    active_transition: Option<CrossFadeTransition>,
    transition_count: u64,
    interrupt_count: u64,
    pie_snapshot: Option<AnimStateMachinePieSnapshot>,
    compiled: CompiledStateMachine,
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
            time_since_last_transition: 0.0,
            min_transition_interval: 0.0,
            active_transition: None,
            transition_count: 0,
            interrupt_count: 0,
            pie_snapshot: None,
            compiled: CompiledStateMachine::new(),
        }
    }

    fn ensure_compiled(&mut self) {
        if !self.compiled.dirty {
            return;
        }

        let compiled = &mut self.compiled;
        compiled.state_indices.clear();
        compiled.state_meta.clear();
        compiled.param_indices.clear();
        compiled.param_values.clear();
        compiled.rules.clear();

        for (idx, (id, node)) in self.states.iter().enumerate() {
            compiled
                .state_indices
                .insert(id.clone(), StateIndex(idx as u32));
            compiled.state_meta.push(CompiledStateMeta {
                speed_scale: sanitize_param_f32(node.speed).abs(),
                duration: node.duration,
            });
        }

        compiled.current_state_idx = self
            .current_state
            .as_ref()
            .and_then(|id| compiled.state_indices.get(id).copied());

        for (rule_index, rule) in self.rules.iter().enumerate() {
            let Some(&to_idx) = compiled.state_indices.get(&rule.to) else {
                continue;
            };
            let from_idx = match &rule.from {
                Some(from_id) => match compiled.state_indices.get(from_id) {
                    Some(&idx) => Some(idx),
                    None => continue,
                },
                None => None,
            };

            let mut compiled_conditions = Vec::with_capacity(rule.conditions.len());
            for cond in &rule.conditions {
                let param_name = match cond {
                    TransitionCondition::BoolEquals { param, .. }
                    | TransitionCondition::IntCompare { param, .. }
                    | TransitionCondition::FloatCompare { param, .. } => param,
                };
                let param_idx = if let Some(&existing) = compiled.param_indices.get(param_name) {
                    existing
                } else {
                    let next_idx = ParamIndex(compiled.param_values.len() as u32);
                    compiled.param_indices.insert(param_name.clone(), next_idx);
                    compiled
                        .param_values
                        .push(self.params.get(param_name).copied());
                    next_idx
                };
                let compiled_cond = match cond {
                    TransitionCondition::BoolEquals { expected, .. } => {
                        CompiledCondition::BoolEquals {
                            param: param_idx,
                            expected: *expected,
                        }
                    }
                    TransitionCondition::IntCompare { op, threshold, .. } => {
                        CompiledCondition::IntCompare {
                            param: param_idx,
                            op: *op,
                            threshold: *threshold,
                        }
                    }
                    TransitionCondition::FloatCompare { op, threshold, .. } => {
                        CompiledCondition::FloatCompare {
                            param: param_idx,
                            op: *op,
                            threshold: sanitize_param_f32(*threshold),
                        }
                    }
                };
                compiled_conditions.push(compiled_cond);
            }

            compiled.rules.push(CompiledRule {
                rule_index,
                from: from_idx,
                to: to_idx,
                exit_time: rule.exit_time,
                interruptible: rule.interruptible,
                allow_self_transition: rule.allow_self_transition,
                conditions: compiled_conditions,
            });
        }

        compiled.dirty = false;
    }

    #[must_use]
    pub(crate) fn runtime_parts(&self) -> AnimStateMachineRuntimeParts {
        AnimStateMachineRuntimeParts {
            params: self.params.clone(),
            current_state: self.current_state.clone(),
            state_time: sanitize_non_negative_f32(self.state_time),
            time_since_last_transition: sanitize_non_negative_f32(self.time_since_last_transition),
            min_transition_interval: sanitize_non_negative_f32(self.min_transition_interval),
            active_transition: self.active_transition.clone(),
            transition_count: self.transition_count,
            interrupt_count: self.interrupt_count,
        }
    }

    pub(crate) fn restore_runtime_parts(
        &mut self,
        parts: AnimStateMachineRuntimeParts,
    ) -> Result<(), String> {
        if !self.states.is_empty() {
            if let Some(ref curr) = parts.current_state
                && !self.states.contains_key(curr)
            {
                return Err(format!("unknown current state `{}`", curr.as_str()));
            }
            if let Some(ref cf) = parts.active_transition {
                if !self.states.contains_key(&cf.from) {
                    return Err(format!(
                        "unknown transition source state `{}`",
                        cf.from.as_str()
                    ));
                }
                if !self.states.contains_key(&cf.to) {
                    return Err(format!(
                        "unknown transition target state `{}`",
                        cf.to.as_str()
                    ));
                }
            }
        }
        self.params = parts
            .params
            .into_iter()
            .map(|(k, v)| (k, v.sanitized()))
            .collect();
        self.current_state = parts.current_state;
        self.state_time = sanitize_non_negative_f32(parts.state_time);
        self.time_since_last_transition =
            sanitize_non_negative_f32(parts.time_since_last_transition);
        self.min_transition_interval = sanitize_non_negative_f32(parts.min_transition_interval);
        self.active_transition = parts.active_transition.map(|mut cf| {
            cf.duration = sanitize_non_negative_f32(cf.duration);
            cf.elapsed = sanitize_non_negative_f32(cf.elapsed).min(cf.duration);
            cf
        });
        self.transition_count = parts.transition_count;
        self.interrupt_count = parts.interrupt_count;
        self.compiled.mark_dirty();
        Ok(())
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

    #[must_use]
    pub const fn time_since_last_transition(&self) -> f32 {
        self.time_since_last_transition
    }

    pub fn add_state(&mut self, node: AnimStateNode) -> &mut Self {
        let id = node.id.clone();
        self.states.insert(id.clone(), node);
        if self.initial_state.is_none() {
            self.initial_state = Some(id.clone());
            self.current_state = Some(id);
        }
        self.compiled.mark_dirty();
        self
    }

    pub fn set_initial_state(&mut self, id: impl Into<AnimStateId>) -> Result<(), AnimationError> {
        let id = id.into();
        if !self.states.contains_key(&id) {
            return Err(AnimationError::StateNotFound(id.0));
        }
        if !self.compiled.dirty {
            self.compiled.current_state_idx = self.compiled.state_indices.get(&id).copied();
        }
        self.initial_state = Some(id.clone());
        self.current_state = Some(id);
        self.state_time = 0.0;
        self.time_since_last_transition = 0.0;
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
        self.compiled.mark_dirty();
        self
    }

    pub fn set_param(&mut self, name: impl Into<String>, value: AnimParamValue) {
        let key = name.into();
        let sanitized = value.sanitized();
        if !self.compiled.dirty
            && let Some(&pidx) = self.compiled.param_indices.get(&key)
        {
            self.compiled.param_values[pidx.0 as usize] = Some(sanitized);
        }
        self.params.insert(key, sanitized);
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
        if !self.compiled.dirty
            && let Some(&pidx) = self.compiled.param_indices.get(name)
        {
            self.compiled.param_values[pidx.0 as usize] = None;
        }
        self.params.remove(name)
    }

    #[must_use]
    pub const fn current_state(&self) -> Option<&AnimStateId> {
        self.current_state.as_ref()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.states.is_empty()
    }

    #[must_use]
    pub fn state_count(&self) -> usize {
        self.states.len()
    }

    #[must_use]
    pub fn node(&self, id: &AnimStateId) -> Option<&AnimStateNode> {
        self.states.get(id)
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
        self.ensure_compiled();
        let curr_idx = self.compiled.current_state_idx?;
        let curr_meta = *self.compiled.state_meta.get(curr_idx.0 as usize)?;

        if let Some(cf) = self.active_transition.as_mut()
            && cf.advance(clean_dt)
        {
            self.active_transition = None;
        }

        self.state_time =
            sanitize_non_negative_f32(self.state_time + clean_dt * curr_meta.speed_scale);
        if self.transition_count > 0 {
            self.time_since_last_transition =
                sanitize_non_negative_f32(self.time_since_last_transition + clean_dt);
        }

        if self.transition_count > 0
            && self.min_transition_interval > 0.0
            && self.time_since_last_transition + 1e-6 < self.min_transition_interval
        {
            return None;
        }

        let normalized_time = if curr_meta.duration > 1e-6 {
            self.state_time / curr_meta.duration
        } else {
            1.0
        };

        let in_transition = self.active_transition.is_some();
        let mut chosen: Option<(usize, StateIndex)> = None;
        for crule in &self.compiled.rules {
            if in_transition && !crule.interruptible {
                continue;
            }
            if let Some(from_idx) = crule.from
                && from_idx != curr_idx
            {
                continue;
            }
            if !crule.allow_self_transition && crule.to == curr_idx {
                continue;
            }
            if let Some(exit_time) = crule.exit_time
                && normalized_time + 1e-6 < exit_time
            {
                continue;
            }
            let params = &self.compiled.param_values;
            if crule.conditions.iter().all(|c| c.evaluate(params)) {
                chosen = Some((crule.rule_index, crule.to));
                break;
            }
        }

        let (rule_index, to_idx) = chosen?;
        let interrupted = self.active_transition.is_some();
        if interrupted {
            self.interrupt_count = self.interrupt_count.saturating_add(1);
        }

        let from_id = self.current_state.take()?;
        let rule = &self.rules[rule_index];
        let to_id = rule.to.clone();
        let transition = CrossFadeTransition::new(
            from_id,
            to_id.clone(),
            rule.crossfade_duration,
            rule.priority,
            interrupted,
        );
        self.current_state = Some(to_id);
        self.compiled.current_state_idx = Some(to_idx);
        self.state_time = 0.0;
        self.time_since_last_transition = 0.0;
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

    pub fn evaluate_clip_weights_into(
        &self,
        space_scratch: &mut Vec<BlendSampleWeight>,
        raw_scratch: &mut Vec<BlendSampleWeight>,
        merged_scratch: &mut Vec<(usize, f64, f32)>,
        out: &mut Vec<BlendSampleWeight>,
    ) {
        out.clear();
        raw_scratch.clear();

        let state_weights: [Option<(&AnimStateId, f32)>; 2] =
            if let Some(cf) = &self.active_transition {
                if cf.from == cf.to {
                    [Some((&cf.to, 1.0)), None]
                } else {
                    let (sw, tw) = cf.weights();
                    if sw <= 0.0 {
                        [Some((&cf.to, 1.0)), None]
                    } else if tw <= 0.0 {
                        [Some((&cf.from, 1.0)), None]
                    } else {
                        [Some((&cf.from, sw)), Some((&cf.to, tw))]
                    }
                }
            } else {
                match &self.current_state {
                    Some(id) => [Some((id, 1.0)), None],
                    None => [None, None],
                }
            };

        for entry in state_weights.into_iter().flatten() {
            let (state_id, state_w) = entry;
            let Some(node) = self.states.get(state_id) else {
                continue;
            };
            if let Some((param_name, space)) = &node.blend_space {
                let value = self
                    .params
                    .get(param_name)
                    .and_then(|v| v.as_float())
                    .map_or(0.0, sanitize_param_f32);
                space.evaluate_weights_into(value, space_scratch);
                for sample in space_scratch.iter() {
                    raw_scratch.push(BlendSampleWeight {
                        clip_index: sample.clip_index,
                        weight: sample.weight * state_w,
                        speed: sample.speed * node.speed,
                    });
                }
            } else {
                raw_scratch.push(BlendSampleWeight {
                    clip_index: node.clip_index,
                    weight: state_w,
                    speed: node.speed,
                });
            }
        }

        if raw_scratch.is_empty() {
            return;
        }
        BlendSpace1D::sanitize_and_normalize_weights_into(raw_scratch, merged_scratch, out);
    }

    #[must_use]
    pub fn evaluate_clip_weights(&self) -> Vec<BlendSampleWeight> {
        let mut space_scratch = Vec::new();
        let mut raw_scratch = Vec::new();
        let mut merged_scratch = Vec::new();
        let mut out = Vec::new();
        self.evaluate_clip_weights_into(
            &mut space_scratch,
            &mut raw_scratch,
            &mut merged_scratch,
            &mut out,
        );
        out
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
            time_since_last_transition: self.time_since_last_transition,
            active_transition: self.active_transition.clone(),
            transition_count: self.transition_count,
            interrupt_count: self.interrupt_count,
        });
    }

    fn reset_pie_state(&mut self) {
        self.params.clear();
        self.current_state = self.initial_state.clone();
        self.state_time = 0.0;
        self.time_since_last_transition = 0.0;
        self.active_transition = None;
        self.transition_count = 0;
        self.interrupt_count = 0;
        self.compiled.mark_dirty();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.params = snapshot.params;
            self.current_state = snapshot.current_state;
            self.state_time = snapshot.state_time;
            self.time_since_last_transition = snapshot.time_since_last_transition;
            self.active_transition = snapshot.active_transition;
            self.transition_count = snapshot.transition_count;
            self.interrupt_count = snapshot.interrupt_count;
            self.compiled.mark_dirty();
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
        hasher.write_f32(sanitize_non_negative_f32(self.time_since_last_transition));
        hasher.write_f32(sanitize_non_negative_f32(self.min_transition_interval));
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
        AnimParamValue, AnimStateMachine, AnimStateNode, AnimTransitionRule, CompareOp,
        TransitionCondition,
    };

    #[test]
    fn float_params_sanitize_nan_and_infinities() {
        let mut sm = AnimStateMachine::new();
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
        let mut sm = AnimStateMachine::new().with_min_transition_interval(0.1);
        sm.add_state(AnimStateNode::new("idle", 0))
            .add_state(AnimStateNode::new("run", 1))
            .add_rule(
                AnimTransitionRule::new("idle", "run")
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
        let _ = sm.step(0.05);
        assert_ne!(sm.state_hash(), before);

        sm.reset_pie_state();
        sm.restore_pie_snapshot();
        assert_eq!(sm.participant_name(), "anim_state_machine");
        assert_eq!(sm.min_transition_interval(), 0.1);
        assert_eq!(sm.state_hash(), before);
    }
}

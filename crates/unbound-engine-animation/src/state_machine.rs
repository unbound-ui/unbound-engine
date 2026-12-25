//! 确定性动画状态机（`AnimationStateMachine`）：基于 `BTreeMap` 参数表、优先级排序的转换规则
//! （支持 `exit_time`、多条件守卫与高频切换防抖）、平滑 `crossfade` 驱动，以及完整的
//! `PieParticipant` 编辑态快照与退出零残留复位契约。

use std::collections::BTreeMap;

use glam::{Mat4, Vec2};
use unbound_engine_core::{Blake3Hasher, PieParticipant};

use crate::blend_tree::{BlendTree1D, BlendTree2D};
use crate::error::AnimationError;
use crate::mixer::{AnimationPlayer, PlaybackMode};
use crate::pose::SkeletonPose;
use crate::skeleton::{JointTransform, Skeleton};

/// 动画状态机参数值（支持布尔、整型与经过清洗的有限浮点）。
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum AnimParamValue {
    /// 布尔参数。
    Bool(bool),
    /// 64 位有符号整型参数。
    Int(i64),
    /// 有限 32 位浮点参数（`NaN`/`±Inf`/`-0.0` 自动清洗为 `+0.0`）。
    Float(f32),
}

impl AnimParamValue {
    /// 清洗参数值，确保浮点分支不存在 `NaN`/`±Inf` 或 `-0.0`。
    #[must_use]
    pub fn sanitized(self) -> Self {
        match self {
            Self::Bool(v) => Self::Bool(v),
            Self::Int(v) => Self::Int(v),
            Self::Float(v) => Self::Float(sanitize_param_f32(v)),
        }
    }

    /// 尝试读取布尔参数值。
    #[must_use]
    pub const fn as_bool(self) -> Option<bool> {
        match self {
            Self::Bool(v) => Some(v),
            Self::Int(_) | Self::Float(_) => None,
        }
    }

    /// 尝试读取整型参数值。
    #[must_use]
    pub const fn as_int(self) -> Option<i64> {
        match self {
            Self::Int(v) => Some(v),
            Self::Bool(_) | Self::Float(_) => None,
        }
    }

    /// 尝试读取浮点参数值。
    #[must_use]
    pub const fn as_float(self) -> Option<f32> {
        match self {
            Self::Float(v) => Some(v),
            Self::Bool(_) | Self::Int(_) => None,
        }
    }
}

/// 参数比较运算符。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CompareOp {
    /// 等于（`==`）。
    Equal,
    /// 不等于（`!=`）。
    NotEqual,
    /// 大于（`>`）。
    Greater,
    /// 大于等于（`>=`）。
    GreaterOrEqual,
    /// 小于（`<`）。
    Less,
    /// 小于等于（`<=`）。
    LessOrEqual,
}

impl CompareOp {
    /// 返回稳定整数标签用于确定性哈希。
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

/// 状态转换条件守卫（规则中的所有条件均满足时才允许触发）。
#[derive(Debug, Clone, PartialEq)]
pub enum TransitionCondition {
    /// 布尔参数精确匹配。
    BoolEquals {
        /// 参数名。
        param: String,
        /// 期望布尔值。
        expected: bool,
    },
    /// 整型参数比较。
    IntCompare {
        /// 参数名。
        param: String,
        /// 比较运算符。
        op: CompareOp,
        /// 比较阈值。
        threshold: i64,
    },
    /// 浮点参数比较（阈值自动清洗非有限值）。
    FloatCompare {
        /// 参数名。
        param: String,
        /// 比较运算符。
        op: CompareOp,
        /// 比较阈值。
        threshold: f32,
    },
}

impl TransitionCondition {
    /// 构造布尔匹配条件。
    #[must_use]
    pub fn bool_equals(param: impl Into<String>, expected: bool) -> Self {
        Self::BoolEquals {
            param: param.into(),
            expected,
        }
    }

    /// 构造整型比较条件。
    #[must_use]
    pub fn int_compare(param: impl Into<String>, op: CompareOp, threshold: i64) -> Self {
        Self::IntCompare {
            param: param.into(),
            op,
            threshold,
        }
    }

    /// 构造浮点比较条件（阈值自动清洗 `NaN`/`±Inf`/`-0.0`）。
    #[must_use]
    pub fn float_compare(param: impl Into<String>, op: CompareOp, threshold: f32) -> Self {
        Self::FloatCompare {
            param: param.into(),
            op,
            threshold: sanitize_param_f32(threshold),
        }
    }

    /// 在给定 `BTreeMap` 参数表上求值当前条件；参数缺失或类型不匹配返回 `false`。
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

    /// 将条件定义写入确定性哈希器。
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

/// 动画状态绑定的运动源（单剪辑、1D 混合树或 2D 混合树）。
#[derive(Debug, Clone, PartialEq)]
pub enum StateMotion {
    /// 单个动画剪辑索引。
    Clip {
        /// 剪辑在 `AnimationPlayer::clips` 中的索引。
        clip_index: usize,
    },
    /// 1D 混合树运动源。
    Blend1D {
        /// 驱动 1D 混合树的浮点参数名。
        param: String,
        /// 1D 混合树实例。
        tree: BlendTree1D,
    },
    /// 2D 混合树运动源。
    Blend2D {
        /// 驱动 X 轴的浮点参数名。
        param_x: String,
        /// 驱动 Y 轴的浮点参数名。
        param_y: String,
        /// 2D 混合树实例。
        tree: BlendTree2D,
    },
}

impl StateMotion {
    /// 解析当前参数下用于驱动 `AnimationPlayer` 的主剪辑索引（用于平滑 Crossfade）。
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

    /// 将运动源定义写入确定性哈希器。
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

/// 单个动画状态节点定义。
#[derive(Debug, Clone, PartialEq)]
pub struct AnimationState {
    /// 状态唯一名称。
    pub name: String,
    /// 状态绑定的运动源（剪辑或 1D/2D 混合树）。
    pub motion: StateMotion,
    /// 目标 `AnimationPlayer` 动画层索引（默认 `0`）。
    pub layer_index: usize,
    /// 播放模式（默认循环）。
    pub mode: PlaybackMode,
    /// 播放倍速（默认 `1.0`）。
    pub speed: f32,
    /// 可选显式周期时长（秒），用于 `exit_time` 归一化计算；未指定时自动取主剪辑时长。
    pub duration_override: Option<f32>,
}

impl AnimationState {
    /// 构造绑定单个动画剪辑的状态节点（默认第 `0` 层、`PlaybackMode::Loop`、`1.0` 倍速）。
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

    /// 构造绑定 1D 混合树的状态节点。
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

    /// 构造绑定 2D 混合树的状态节点。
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

    /// 设置目标动画层索引。
    #[must_use]
    pub const fn with_layer(mut self, layer_index: usize) -> Self {
        self.layer_index = layer_index;
        self
    }

    /// 设置播放模式。
    #[must_use]
    pub const fn with_mode(mut self, mode: PlaybackMode) -> Self {
        self.mode = mode;
        self
    }

    /// 设置播放倍速（非有限值清洗为 `1.0`）。
    #[must_use]
    pub fn with_speed(mut self, speed: f32) -> Self {
        self.speed = if speed.is_finite() { speed } else { 1.0 };
        self
    }

    /// 设置显式周期时长覆盖（仅接受有限正数，否则忽略）。
    #[must_use]
    pub fn with_duration_override(mut self, duration: f32) -> Self {
        self.duration_override = if duration.is_finite() && duration > 0.0 {
            Some(duration)
        } else {
            None
        };
        self
    }

    /// 计算状态在当前播放器与参数下的有效周期时长（用于归一化 `exit_time`）。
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

    /// 将状态定义写入确定性哈希器。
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

/// 状态转换规则定义（按 `priority` 降序、注册序号升序确定性求值）。
#[derive(Debug, Clone, PartialEq)]
pub struct StateTransition {
    /// 源状态名称；为 `None` 时表示任意状态通配转换（Any-State）。
    pub from: Option<String>,
    /// 目标状态名称。
    pub to: String,
    /// 优先级（数值越大越先求值；同优先级按注册顺序决定）。
    pub priority: i32,
    /// 可选归一化退出时间门槛 `[0.0, 1.0]`；达到后方允许触发转换。
    pub exit_time: Option<f32>,
    /// 平滑 Crossfade 过渡时长（秒，非有限或负值清洗为 `0.0`）。
    pub crossfade_duration: f32,
    /// 条件守卫列表（全部满足时触发；若为空则仅受 `exit_time` 约束）。
    pub conditions: Vec<TransitionCondition>,
    /// 是否允许自转换（默认 `false`，避免同状态无意义循环重置）。
    pub allow_self_transition: bool,
    /// 内部确定性注册序号，用于在优先级相同时打破平局。
    registration_order: u64,
}

impl StateTransition {
    /// 构造从指定源状态到目标状态的转换规则。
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

    /// 构造任意状态（Any-State）触发的通配转换规则。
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

    /// 设置规则优先级（数值越大越先求值）。
    #[must_use]
    pub const fn with_priority(mut self, priority: i32) -> Self {
        self.priority = priority;
        self
    }

    /// 设置归一化 `exit_time` 门槛（自动钳制至 `[0.0, 1.0]`，`NaN` 视为 `0.0`）。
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

    /// 设置平滑 Crossfade 过渡时长（秒）。
    #[must_use]
    pub fn with_crossfade(mut self, duration: f32) -> Self {
        self.crossfade_duration = sanitize_non_negative_f32(duration);
        self
    }

    /// 追加一条条件守卫。
    #[must_use]
    pub fn with_condition(mut self, condition: TransitionCondition) -> Self {
        self.conditions.push(condition);
        self
    }

    /// 批量设置条件守卫列表。
    #[must_use]
    pub fn with_conditions(mut self, conditions: Vec<TransitionCondition>) -> Self {
        self.conditions = conditions;
        self
    }

    /// 配置是否允许源状态与目标状态相同时自转换。
    #[must_use]
    pub const fn with_allow_self_transition(mut self, allow: bool) -> Self {
        self.allow_self_transition = allow;
        self
    }

    /// 将规则定义写入确定性哈希器。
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

/// 单次已触发的状态转换记录（便于测试断言与诊断追踪）。
#[derive(Debug, Clone, PartialEq)]
pub struct StateTransitionRecord {
    /// 源状态名称。
    pub from: String,
    /// 目标状态名称。
    pub to: String,
    /// 实际使用的 Crossfade 过渡时长（秒）。
    pub crossfade_duration: f32,
    /// 命中规则的优先级。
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

/// PIE 编辑态快照：仅保存进入 PIE 前的可变运行态与参数表。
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

/// 确定性动画状态机：管理 `BTreeMap` 参数表、有序状态节点、优先级转换规则与 PIE 零残留快照。
#[derive(Debug, Clone, PartialEq)]
pub struct AnimationStateMachine {
    /// 确定性参数表（按参数名字典序存储，严禁使用非确定性散列表）。
    params: BTreeMap<String, AnimParamValue>,
    /// 状态节点表（按状态名字典序存储）。
    states: BTreeMap<String, AnimationState>,
    /// 按 `(priority DESC, registration_order ASC)` 排序的转换规则列表。
    transitions: Vec<StateTransition>,
    /// 递增的规则注册序号。
    next_transition_order: u64,
    /// 初始入口状态名。
    initial_state: Option<String>,
    /// 当前活跃状态名。
    current_state: Option<String>,
    /// 当前状态累计已播放时长（秒）。
    state_elapsed: f32,
    /// 距离上次状态转换经过的时长（秒），用于高频切换防抖。
    time_since_last_transition: f32,
    /// 状态切换最小防抖冷却间隔（秒，默认 `0.0`）。
    min_transition_interval: f32,
    /// 是否已在 `AnimationPlayer` 上完成初始状态入场播放。
    initialized: bool,
    /// 累计已执行的状态转换次数。
    transition_count: u64,
    /// 最近一次触发的转换记录。
    last_transition: Option<StateTransitionRecord>,
    /// PIE 进入前捕获的编辑态快照（不参与 `state_hash` 计算）。
    pie_snapshot: Option<StateMachinePieSnapshot>,
}

impl Default for AnimationStateMachine {
    fn default() -> Self {
        Self::new()
    }
}

impl AnimationStateMachine {
    /// 创建空的确定性动画状态机。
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

    /// 配置多状态高频切换防抖的最小转换间隔（秒，非有限或负值清洗为 `0.0`）。
    #[must_use]
    pub fn with_min_transition_interval(mut self, interval_seconds: f32) -> Self {
        self.set_min_transition_interval(interval_seconds);
        self
    }

    /// 设置最小状态切换防抖间隔（秒）。
    pub fn set_min_transition_interval(&mut self, interval_seconds: f32) {
        self.min_transition_interval = sanitize_non_negative_f32(interval_seconds);
    }

    /// 返回当前配置的防抖最小转换间隔（秒）。
    #[must_use]
    pub const fn min_transition_interval(&self) -> f32 {
        self.min_transition_interval
    }

    /// 注册或更新一个状态节点；若尚未指定初始状态，自动以首个注册状态为初始状态。
    pub fn add_state(&mut self, state: AnimationState) -> &mut Self {
        let name = state.name.clone();
        self.states.insert(name.clone(), state);
        if self.initial_state.is_none() {
            self.initial_state = Some(name.clone());
            self.current_state = Some(name);
        }
        self
    }

    /// 显式设置初始状态（同时将当前状态重置至该初始状态）。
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

    /// 注册一条状态转换规则，并按 `(priority DESC, registration_order ASC)` 保持确定性排序。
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

    /// 写入任意类型参数（浮点自动清洗 `NaN`/`±Inf`/`-0.0`）。
    pub fn set_param(&mut self, name: impl Into<String>, value: AnimParamValue) {
        self.params.insert(name.into(), value.sanitized());
    }

    /// 写入布尔参数。
    pub fn set_bool(&mut self, name: impl Into<String>, value: bool) {
        self.set_param(name, AnimParamValue::Bool(value));
    }

    /// 写入整型参数。
    pub fn set_int(&mut self, name: impl Into<String>, value: i64) {
        self.set_param(name, AnimParamValue::Int(value));
    }

    /// 写入浮点参数（`NaN`/`±Inf`/`-0.0` 自动清洗为 `+0.0`）。
    pub fn set_float(&mut self, name: impl Into<String>, value: f32) {
        self.set_param(name, AnimParamValue::Float(value));
    }

    /// 查询参数值。
    #[must_use]
    pub fn param(&self, name: &str) -> Option<AnimParamValue> {
        self.params.get(name).copied()
    }

    /// 返回只读参数表引用。
    #[must_use]
    pub const fn params(&self) -> &BTreeMap<String, AnimParamValue> {
        &self.params
    }

    /// 移除指定参数并返回旧值。
    pub fn remove_param(&mut self, name: &str) -> Option<AnimParamValue> {
        self.params.remove(name)
    }

    /// 返回当前活跃状态名。
    #[must_use]
    pub fn current_state(&self) -> Option<&str> {
        self.current_state.as_deref()
    }

    /// 返回当前状态节点定义。
    #[must_use]
    pub fn current_state_def(&self) -> Option<&AnimationState> {
        self.current_state
            .as_deref()
            .and_then(|name| self.states.get(name))
    }

    /// 返回当前状态已运行时间（秒）。
    #[must_use]
    pub const fn state_elapsed(&self) -> f32 {
        self.state_elapsed
    }

    /// 返回累计状态转换次数。
    #[must_use]
    pub const fn transition_count(&self) -> u64 {
        self.transition_count
    }

    /// 返回最近一次触发的状态转换记录。
    #[must_use]
    pub const fn last_transition(&self) -> Option<&StateTransitionRecord> {
        self.last_transition.as_ref()
    }

    /// 返回状态机按优先级排序后的转换规则只读切片。
    #[must_use]
    pub fn transitions(&self) -> &[StateTransition] {
        &self.transitions
    }

    /// 按固定步长 `dt` 推进状态机：执行首次入场播放、防抖冷却计时、`exit_time` 与条件守卫评估，
    /// 并在命中最高优先级规则时向 `AnimationPlayer` 发起平滑 `crossfade`。
    ///
    /// 每个固定仿真 Tick 最多触发一次状态转换，杜绝同 Tick 零时长转换死循环。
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

        // 首次步进自动在 AnimationPlayer 上启动初始状态播放。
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

        // 推进当前状态时长与防抖计时。
        let speed_scale = sanitize_param_f32(curr_state.speed).abs();
        self.state_elapsed = sanitize_non_negative_f32(self.state_elapsed + clean_dt * speed_scale);
        if self.transition_count > 0 {
            self.time_since_last_transition =
                sanitize_non_negative_f32(self.time_since_last_transition + clean_dt);
        }

        // 高频切换防抖门禁：自上次转换未满 min_transition_interval 时屏蔽新转换。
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

        // 按 (priority DESC, registration_order ASC) 顺序挑选第一条满足所有条件的规则。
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

    /// 结合当前状态运动源与 `AnimationPlayer` 产出确定性局部骨骼姿态。
    ///
    /// - 当前状态为 `Blend1D` / `Blend2D` 时，基于参数表精确求值混合树；
    /// - 当前状态为 `Clip` 时，委托 `AnimationPlayer::evaluate_local_poses`（保留 Crossfade 过渡态）。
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

    /// 一步推进状态机并协同 `AnimationPlayer` 提交最新确定性姿态至 `SkeletonPose`。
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
            // 仍推进播放器保持时间与内部层状态同步，随后提交混合树精确姿态。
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

        // BTreeMap 按键严格有序遍历，保证跨平台逐比特一致。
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

/// 清洗浮点参数：`NaN`/`±Inf`/`-0.0` 统一映射为 `+0.0`。
#[inline]
fn sanitize_param_f32(value: f32) -> f32 {
    if !value.is_finite() || value == 0.0 {
        0.0
    } else {
        value
    }
}

/// 清洗非负浮点时长：`NaN`/`±Inf`/负数/`-0.0` 统一映射为 `+0.0`。
#[inline]
fn sanitize_non_negative_f32(value: f32) -> f32 {
    if !value.is_finite() || value <= 0.0 {
        0.0
    } else {
        value
    }
}

/// 确定性比较两个 `i64` 数值。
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

/// 确定性比较两个已清洗有限 `f32` 数值。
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

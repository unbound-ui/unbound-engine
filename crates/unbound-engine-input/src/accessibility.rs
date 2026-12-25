//! 确定性输入无障碍与摇杆响应曲线层：提供 Hold-to-Toggle（长按转切换）、
//! 径向/轴向死区预设、Linear/Quadratic/Cubic/S-Curve 响应曲线、非有限值零 panic 清洗，
//! 以及完整的 `PieParticipant` 复位与回滚支持。

use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_core::{Blake3Hasher, DeterministicHasher, PieParticipant, Vec2};

use crate::types::{
    ActionId, ActionSnapshot, ActionValue, DeadzoneConfig, DigitalState, canonical_f32,
};

/// 死区几何形状（径向圆形或轴向十字形）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeadzoneShape {
    /// 径向死区：按二维向量模长判定内外阈值并归一化至单位圆内。
    #[default]
    Radial,
    /// 轴向死区：对 X/Y 分量分别施加独立死区后再裁剪至单位圆内，适合精准四向移动。
    Axial,
}

impl DeadzoneShape {
    #[must_use]
    const fn to_u8(self) -> u8 {
        match self {
            Self::Radial => 0,
            Self::Axial => 1,
        }
    }
}

/// 常用径向与轴向死区预设。
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub enum DeadzonePreset {
    /// 无死区（仅保留 `[0.0, 1.0]` 饱和裁剪与非有限值清洗）。
    None,
    /// 紧凑径向死区（内死区 `0.08`，外死区 `0.98`），适合高精度新摇杆。
    Precise,
    /// 标准径向死区（内死区 `0.15`，外死区 `0.95`）。
    #[default]
    Standard,
    /// 宽松径向死区（内死区 `0.25`，外死区 `0.90`），缓解摇杆漂移与手部微颤。
    Relaxed,
    /// 标准轴向死区（内死区 `0.15`，外死区 `0.95`）。
    AxialStandard,
    /// 宽松轴向死区（内死区 `0.25`，外死区 `0.90`）。
    AxialRelaxed,
    /// 自定义死区形状与内外阈值。
    Custom {
        shape: DeadzoneShape,
        inner: f32,
        outer: f32,
    },
}

impl DeadzonePreset {
    /// 返回预设对应的死区几何形状。
    #[must_use]
    pub const fn shape(self) -> DeadzoneShape {
        match self {
            Self::None | Self::Precise | Self::Standard | Self::Relaxed => DeadzoneShape::Radial,
            Self::AxialStandard | Self::AxialRelaxed => DeadzoneShape::Axial,
            Self::Custom { shape, .. } => shape,
        }
    }

    /// 返回经过安全清洗后的 `(inner, outer)` 阈值对。
    #[must_use]
    pub fn sanitized_bounds(self) -> (f32, f32) {
        let (raw_inner, raw_outer) = match self {
            Self::None => (0.0, 1.0),
            Self::Precise => (0.08, 0.98),
            Self::Standard | Self::AxialStandard => (0.15, 0.95),
            Self::Relaxed | Self::AxialRelaxed => (0.25, 0.90),
            Self::Custom { inner, outer, .. } => (inner, outer),
        };
        let cfg = DeadzoneConfig::new(raw_inner, raw_outer);
        (canonical_f32(cfg.inner), canonical_f32(cfg.outer))
    }

    /// 转换为通用 `DeadzoneConfig`。
    #[must_use]
    pub fn to_deadzone_config(self) -> DeadzoneConfig {
        let (inner, outer) = self.sanitized_bounds();
        DeadzoneConfig { inner, outer }
    }

    /// 返回清洗后的预设副本（确保 `Custom` 参数不含非有限值或越界值）。
    #[must_use]
    pub fn sanitized(self) -> Self {
        match self {
            Self::Custom { shape, .. } => {
                let (inner, outer) = self.sanitized_bounds();
                Self::Custom {
                    shape,
                    inner,
                    outer,
                }
            }
            other => other,
        }
    }

    fn write_hash(self, hasher: &mut DeterministicHasher) {
        let (inner, outer) = self.sanitized_bounds();
        hasher.write_bytes(&[self.shape().to_u8()]);
        hasher.write_f32(inner);
        hasher.write_f32(outer);
    }

    fn write_blake3(self, hasher: &mut Blake3Hasher) {
        let (inner, outer) = self.sanitized_bounds();
        hasher.write_bytes(&[self.shape().to_u8()]);
        hasher.write_f32(inner);
        hasher.write_f32(outer);
    }
}

/// 确定性摇杆与模拟轴响应曲线（纯算术求值，跨平台逐比特一致）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ResponseCurve {
    /// 线性响应：`f(t) = t`。
    #[default]
    Linear,
    /// 二次曲线：`f(t) = t^2`，低推程微调更细腻。
    Quadratic,
    /// 三次曲线：`f(t) = t^3`，极细腻的中心微调与高推程快速拉满。
    Cubic,
    /// 平滑 Hermite S 曲线：`f(t) = t^2 * (3 - 2t)`，首尾零斜率且中段线性过渡。
    SCurve,
}

impl ResponseCurve {
    #[must_use]
    const fn to_u8(self) -> u8 {
        match self {
            Self::Linear => 0,
            Self::Quadratic => 1,
            Self::Cubic => 2,
            Self::SCurve => 3,
        }
    }

    /// 在 `[0.0, 1.0]` 区间上计算确定性响应曲线值；非有限值自动清洗为 `0.0`。
    #[must_use]
    pub fn eval(self, raw_t: f32) -> f32 {
        if !raw_t.is_finite() {
            return 0.0;
        }
        let t = raw_t.clamp(0.0, 1.0);
        let y = match self {
            Self::Linear => t,
            Self::Quadratic => t * t,
            Self::Cubic => t * t * t,
            Self::SCurve => t * t * (3.0 - 2.0 * t),
        };
        canonical_f32(y.clamp(0.0, 1.0))
    }
}

/// 1D/2D 模拟输入无障碍与响应曲线配置。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct StickResponseConfig {
    /// 死区预设与形状（径向或轴向）。
    pub deadzone: DeadzonePreset,
    /// 归一化幅值的响应曲线。
    pub curve: ResponseCurve,
    /// 输出灵敏度倍率（清洗后限制在 `[0.05, 4.0]`，最终结果仍裁剪到单位范围）。
    pub sensitivity: f32,
    /// 是否反转 X 轴（用于 2D 摇杆或 1D 轴）。
    pub invert_x: bool,
    /// 是否反转 Y 轴（仅用于 2D 摇杆）。
    pub invert_y: bool,
}

impl Default for StickResponseConfig {
    fn default() -> Self {
        Self {
            deadzone: DeadzonePreset::Standard,
            curve: ResponseCurve::Linear,
            sensitivity: 1.0,
            invert_x: false,
            invert_y: false,
        }
    }
}

impl StickResponseConfig {
    /// 构造指定死区预设与响应曲线的配置（默认灵敏度 `1.0`，不反转轴）。
    #[must_use]
    pub fn new(deadzone: DeadzonePreset, curve: ResponseCurve) -> Self {
        Self {
            deadzone: deadzone.sanitized(),
            curve,
            sensitivity: 1.0,
            invert_x: false,
            invert_y: false,
        }
    }

    /// 设置灵敏度倍率（非有限值回退为 `1.0`，有效值裁剪至 `[0.05, 4.0]`）。
    #[must_use]
    pub fn with_sensitivity(mut self, sensitivity: f32) -> Self {
        self.sensitivity = sanitize_sensitivity(sensitivity);
        self
    }

    /// 设置 X/Y 轴反转标志。
    #[must_use]
    pub const fn with_invert(mut self, invert_x: bool, invert_y: bool) -> Self {
        self.invert_x = invert_x;
        self.invert_y = invert_y;
        self
    }

    /// 返回经过非有限值与越界清洗的配置副本。
    #[must_use]
    pub fn sanitized(self) -> Self {
        Self {
            deadzone: self.deadzone.sanitized(),
            curve: self.curve,
            sensitivity: sanitize_sensitivity(self.sensitivity),
            invert_x: self.invert_x,
            invert_y: self.invert_y,
        }
    }

    /// 对一维模拟轴执行非有限值清洗、死区映射、响应曲线与饱和裁剪。
    #[must_use]
    pub fn remap_axis_1d(&self, raw: f32) -> f32 {
        if !raw.is_finite() {
            return 0.0;
        }
        let signed = if self.invert_x { -raw } else { raw };
        let (inner, outer) = self.deadzone.sanitized_bounds();
        let sensitivity = sanitize_sensitivity(self.sensitivity);
        remap_scalar(signed, inner, outer, self.curve, sensitivity)
    }

    /// 对二维摇杆向量执行非有限值清洗、径向/轴向死区、响应曲线与单位圆裁剪。
    ///
    /// 保证输出严格满足 `x.is_finite() && y.is_finite() && length() <= 1.0`，
    /// 且所有 `-0.0` 均规范化为 `+0.0`。
    #[must_use]
    pub fn remap_stick_2d(&self, raw: Vec2) -> Vec2 {
        if !raw.x.is_finite() || !raw.y.is_finite() {
            return Vec2::ZERO;
        }
        let v = Vec2::new(
            if self.invert_x { -raw.x } else { raw.x },
            if self.invert_y { -raw.y } else { raw.y },
        );
        let (inner, outer) = self.deadzone.sanitized_bounds();
        let sensitivity = sanitize_sensitivity(self.sensitivity);

        match self.deadzone.shape() {
            DeadzoneShape::Radial => {
                // 先归一化大值防止 `v.x * v.x + v.y * v.y` 溢出到 `f32::INFINITY`
                let max_abs = v.x.abs().max(v.y.abs());
                if !max_abs.is_finite() || max_abs <= f32::EPSILON {
                    return Vec2::ZERO;
                }
                let scaled = Vec2::new(v.x / max_abs, v.y / max_abs);
                let unit_len = scaled.length();
                if !unit_len.is_finite() || unit_len <= f32::EPSILON {
                    return Vec2::ZERO;
                }
                let dir = Vec2::new(scaled.x / unit_len, scaled.y / unit_len);
                let len = max_abs * unit_len;
                let linear = if !len.is_finite() {
                    1.0
                } else if len <= inner {
                    return Vec2::ZERO;
                } else {
                    let span = outer - inner;
                    if span <= f32::EPSILON {
                        1.0
                    } else {
                        ((len - inner) / span).clamp(0.0, 1.0)
                    }
                };
                let curved = (self.curve.eval(linear) * sensitivity).clamp(0.0, 1.0);
                clamp_unit_vec2(Vec2::new(dir.x * curved, dir.y * curved))
            }
            DeadzoneShape::Axial => {
                let rx = remap_scalar(v.x, inner, outer, self.curve, sensitivity);
                let ry = remap_scalar(v.y, inner, outer, self.curve, sensitivity);
                clamp_unit_vec2(Vec2::new(rx, ry))
            }
        }
    }

    fn write_hash(&self, hasher: &mut DeterministicHasher) {
        self.deadzone.write_hash(hasher);
        hasher.write_bytes(&[
            self.curve.to_u8(),
            u8::from(self.invert_x),
            u8::from(self.invert_y),
        ]);
        hasher.write_f32(sanitize_sensitivity(self.sensitivity));
    }

    fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        self.deadzone.write_blake3(hasher);
        hasher.write_bytes(&[
            self.curve.to_u8(),
            u8::from(self.invert_x),
            u8::from(self.invert_y),
        ]);
        hasher.write_f32(sanitize_sensitivity(self.sensitivity));
    }
}

/// 窗口失焦时对已锁存 Hold-to-Toggle 动作的处理策略。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ToggleFocusPolicy {
    /// 窗口失焦时自动解除锁存并合成 `just_released` 边沿，防止 Alt-Tab 后卡住冲刺/瞄准。
    #[default]
    ReleaseOnFocusLoss,
    /// 窗口失焦时保持锁存状态（适合自动奔跑等显式持久切换动作）。
    PreserveOnFocusLoss,
}

impl ToggleFocusPolicy {
    #[must_use]
    const fn to_u8(self) -> u8 {
        match self {
            Self::ReleaseOnFocusLoss => 0,
            Self::PreserveOnFocusLoss => 1,
        }
    }
}

/// 单个数字动作的 Hold-to-Toggle（长按转切换）规则。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HoldToToggleRule {
    /// 是否启用长按转切换。
    pub enabled: bool,
    /// 窗口失焦时的锁存处理策略。
    pub focus_policy: ToggleFocusPolicy,
}

impl Default for HoldToToggleRule {
    fn default() -> Self {
        Self {
            enabled: true,
            focus_policy: ToggleFocusPolicy::ReleaseOnFocusLoss,
        }
    }
}

impl HoldToToggleRule {
    /// 创建启用 Hold-to-Toggle 且失焦自动释放的默认规则。
    #[must_use]
    pub const fn enabled() -> Self {
        Self {
            enabled: true,
            focus_policy: ToggleFocusPolicy::ReleaseOnFocusLoss,
        }
    }

    /// 创建指定窗口失焦策略的 Hold-to-Toggle 规则。
    #[must_use]
    pub const fn with_focus_policy(focus_policy: ToggleFocusPolicy) -> Self {
        Self {
            enabled: true,
            focus_policy,
        }
    }
}

/// PIE 进入前捕获的无障碍层快照（退出 PIE 时用于零残留恢复）。
#[derive(Debug, Clone)]
struct InputAccessibilityPieSnapshot {
    hold_to_toggle: BTreeMap<ActionId, HoldToToggleRule>,
    axis_1d_curves: BTreeMap<ActionId, StickResponseConfig>,
    axis_2d_curves: BTreeMap<ActionId, StickResponseConfig>,
    default_stick_curve: Option<StickResponseConfig>,
}

/// 确定性输入无障碍与曲线后处理层。
///
/// 挂接在 `InputRuntime` 固定步长采样之后，负责：
/// 1. Hold-to-Toggle 状态锁存及与窗口失焦的确定性联动；
/// 2. 1D/2D 模拟轴的径向/轴向死区预设与响应曲线重映射；
/// 3. 非有限浮点值（`NaN`/`±Inf`）零 panic 清洗；
/// 4. 完整接入 `PieParticipant` 生命周期（退出 PIE 零残留）。
#[derive(Debug, Clone, Default)]
pub struct InputAccessibilityLayer {
    hold_to_toggle: BTreeMap<ActionId, HoldToToggleRule>,
    latched_toggles: BTreeSet<ActionId>,
    axis_1d_curves: BTreeMap<ActionId, StickResponseConfig>,
    axis_2d_curves: BTreeMap<ActionId, StickResponseConfig>,
    default_stick_curve: Option<StickResponseConfig>,
    pie_snapshot: Option<Box<InputAccessibilityPieSnapshot>>,
}

impl InputAccessibilityLayer {
    /// 创建空的无障碍层（处于 pristine 状态，对历史哈希零影响）。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 当无任何配置且无锁存状态时返回 `true`，用于保持历史黄金回放哈希兼容。
    #[must_use]
    pub fn is_pristine(&self) -> bool {
        self.hold_to_toggle.is_empty()
            && self.latched_toggles.is_empty()
            && self.axis_1d_curves.is_empty()
            && self.axis_2d_curves.is_empty()
            && self.default_stick_curve.is_none()
    }

    /// 为指定动作配置 Hold-to-Toggle 规则；若禁用规则会立即清除其锁存状态。
    pub fn set_hold_to_toggle(&mut self, action: ActionId, rule: HoldToToggleRule) {
        if !rule.enabled {
            self.latched_toggles.remove(&action);
        }
        self.hold_to_toggle.insert(action, rule);
    }

    /// 移除指定动作的 Hold-to-Toggle 规则并清除其锁存状态。
    pub fn remove_hold_to_toggle(&mut self, action: ActionId) -> bool {
        self.latched_toggles.remove(&action);
        self.hold_to_toggle.remove(&action).is_some()
    }

    /// 查询指定动作当前是否处于 Hold-to-Toggle 锁存激活状态。
    #[must_use]
    pub fn is_toggled(&self, action: ActionId) -> bool {
        self.latched_toggles.contains(&action)
    }

    /// 返回当前已锁存的 Hold-to-Toggle 动作数量。
    #[must_use]
    pub fn latched_toggle_count(&self) -> usize {
        self.latched_toggles.len()
    }

    /// 为指定 1D 轴动作配置死区与响应曲线。
    pub fn set_axis_1d_curve(&mut self, action: ActionId, config: StickResponseConfig) {
        self.axis_1d_curves.insert(action, config.sanitized());
    }

    /// 移除指定 1D 轴动作的响应曲线配置。
    pub fn remove_axis_1d_curve(&mut self, action: ActionId) -> bool {
        self.axis_1d_curves.remove(&action).is_some()
    }

    /// 为指定 2D 摇杆动作配置死区与响应曲线。
    pub fn set_axis_2d_curve(&mut self, action: ActionId, config: StickResponseConfig) {
        self.axis_2d_curves.insert(action, config.sanitized());
    }

    /// 移除指定 2D 摇杆动作的响应曲线配置。
    pub fn remove_axis_2d_curve(&mut self, action: ActionId) -> bool {
        self.axis_2d_curves.remove(&action).is_some()
    }

    /// 设置全局默认 2D 摇杆响应曲线（对未单独配置的 `Axis2D` 动作生效）。
    pub fn set_default_stick_curve(&mut self, config: Option<StickResponseConfig>) {
        self.default_stick_curve = config.map(StickResponseConfig::sanitized);
    }

    /// 查询全局默认 2D 摇杆响应曲线配置。
    #[must_use]
    pub const fn default_stick_curve(&self) -> Option<StickResponseConfig> {
        self.default_stick_curve
    }

    /// 对单帧 `ActionSnapshot` 原地执行无障碍变换：
    /// 1. 对 `Axis1D`/`Axis2D` 执行非有限值清洗与死区/曲线重映射；
    /// 2. 对启用 Hold-to-Toggle 的数字动作执行锁存翻转与窗口失焦释放联动。
    pub fn apply_snapshot(&mut self, snapshot: &mut ActionSnapshot, focus_lost: bool) {
        // 第一阶段：清洗并重映射所有模拟轴动作
        for (&action_id, value) in &mut snapshot.actions {
            match value {
                ActionValue::Axis1D(v) => {
                    let clean = if let Some(cfg) = self.axis_1d_curves.get(&action_id) {
                        cfg.remap_axis_1d(*v)
                    } else {
                        canonical_f32(*v)
                    };
                    *v = clean;
                }
                ActionValue::Axis2D(v) => {
                    let cfg_opt = self
                        .axis_2d_curves
                        .get(&action_id)
                        .copied()
                        .or(self.default_stick_curve);
                    let clean = if let Some(cfg) = cfg_opt {
                        cfg.remap_stick_2d(*v)
                    } else {
                        Vec2::new(canonical_f32(v.x), canonical_f32(v.y))
                    };
                    *v = clean;
                }
                ActionValue::Digital(_) => {}
            }
        }

        // 第二阶段：处理 Hold-to-Toggle 状态机与窗口失焦联动
        let mut updates: Vec<(ActionId, DigitalState)> = Vec::new();
        for (&action_id, &rule) in &self.hold_to_toggle {
            if !rule.enabled {
                continue;
            }
            let raw_digital = match snapshot.actions.get(&action_id) {
                Some(ActionValue::Digital(d)) => Some(*d),
                Some(_) => continue,
                None => None,
            };

            let was_latched = self.latched_toggles.contains(&action_id);
            let mut next_latched = was_latched;
            let mut next_state = DigitalState {
                pressed: was_latched,
                just_pressed: false,
                just_released: false,
            };

            if focus_lost {
                match rule.focus_policy {
                    ToggleFocusPolicy::ReleaseOnFocusLoss => {
                        if was_latched {
                            next_latched = false;
                            next_state = DigitalState {
                                pressed: false,
                                just_pressed: false,
                                just_released: true,
                            };
                        } else {
                            next_state = DigitalState::default();
                        }
                    }
                    ToggleFocusPolicy::PreserveOnFocusLoss => {
                        next_state = DigitalState {
                            pressed: was_latched,
                            just_pressed: false,
                            just_released: false,
                        };
                    }
                }
            } else if let Some(raw) = raw_digital
                && raw.just_pressed
            {
                next_latched = !was_latched;
                next_state = DigitalState {
                    pressed: next_latched,
                    just_pressed: next_latched,
                    just_released: !next_latched,
                };
            }

            if next_latched {
                self.latched_toggles.insert(action_id);
            } else {
                self.latched_toggles.remove(&action_id);
            }

            if raw_digital.is_some()
                || next_state.pressed
                || next_state.just_pressed
                || next_state.just_released
            {
                updates.push((action_id, next_state));
            }
        }

        for (action_id, state) in updates {
            snapshot.set(action_id, ActionValue::Digital(state));
        }
    }

    /// 清空全部瞬态锁存状态（用于 PIE 退出/复位）。
    pub fn reset_for_pie(&mut self) {
        self.latched_toggles.clear();
    }

    /// 计算 64 位确定性状态哈希。
    #[must_use]
    pub fn state_hash_u64(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_u64(self.hold_to_toggle.len() as u64);
        for (action, rule) in &self.hold_to_toggle {
            hasher.write_u32(action.0);
            hasher.write_bytes(&[u8::from(rule.enabled), rule.focus_policy.to_u8()]);
        }
        hasher.write_u64(self.latched_toggles.len() as u64);
        for action in &self.latched_toggles {
            hasher.write_u32(action.0);
        }
        hasher.write_u64(self.axis_1d_curves.len() as u64);
        for (action, cfg) in &self.axis_1d_curves {
            hasher.write_u32(action.0);
            cfg.write_hash(&mut hasher);
        }
        hasher.write_u64(self.axis_2d_curves.len() as u64);
        for (action, cfg) in &self.axis_2d_curves {
            hasher.write_u32(action.0);
            cfg.write_hash(&mut hasher);
        }
        match self.default_stick_curve {
            None => hasher.write_bytes(&[0]),
            Some(cfg) => {
                hasher.write_bytes(&[1]);
                cfg.write_hash(&mut hasher);
            }
        }
        hasher.finish()
    }

    /// 将无障碍层完整状态写入 `Blake3Hasher`。
    pub fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.hold_to_toggle.len() as u64);
        for (action, rule) in &self.hold_to_toggle {
            hasher.write_u32(action.0);
            hasher.write_bytes(&[u8::from(rule.enabled), rule.focus_policy.to_u8()]);
        }
        hasher.write_u64(self.latched_toggles.len() as u64);
        for action in &self.latched_toggles {
            hasher.write_u32(action.0);
        }
        hasher.write_u64(self.axis_1d_curves.len() as u64);
        for (action, cfg) in &self.axis_1d_curves {
            hasher.write_u32(action.0);
            cfg.write_blake3(hasher);
        }
        hasher.write_u64(self.axis_2d_curves.len() as u64);
        for (action, cfg) in &self.axis_2d_curves {
            hasher.write_u32(action.0);
            cfg.write_blake3(hasher);
        }
        match self.default_stick_curve {
            None => hasher.write_bytes(&[0]),
            Some(cfg) => {
                hasher.write_bytes(&[1]);
                cfg.write_blake3(hasher);
            }
        }
    }
}

impl PieParticipant for InputAccessibilityLayer {
    fn participant_name(&self) -> &'static str {
        "input_accessibility"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(Box::new(InputAccessibilityPieSnapshot {
            hold_to_toggle: self.hold_to_toggle.clone(),
            axis_1d_curves: self.axis_1d_curves.clone(),
            axis_2d_curves: self.axis_2d_curves.clone(),
            default_stick_curve: self.default_stick_curve,
        }));
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.hold_to_toggle = snapshot.hold_to_toggle;
            self.axis_1d_curves = snapshot.axis_1d_curves;
            self.axis_2d_curves = snapshot.axis_2d_curves;
            self.default_stick_curve = snapshot.default_stick_curve;
            self.latched_toggles.clear();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        self.write_blake3(&mut hasher);
        hasher.finalize()
    }
}

/// 清洗灵敏度参数（非有限值或非正值回退为 `1.0`，否则裁剪至 `[0.05, 4.0]`）。
#[must_use]
fn sanitize_sensitivity(sensitivity: f32) -> f32 {
    if !sensitivity.is_finite() || sensitivity <= 0.0 {
        1.0
    } else {
        canonical_f32(sensitivity.clamp(0.05, 4.0))
    }
}

/// 对单个标量分量施加死区、响应曲线与灵敏度缩放。
#[must_use]
fn remap_scalar(
    signed: f32,
    inner: f32,
    outer: f32,
    curve: ResponseCurve,
    sensitivity: f32,
) -> f32 {
    if !signed.is_finite() {
        return 0.0;
    }
    let abs_val = signed.abs();
    if abs_val <= inner {
        return 0.0;
    }
    let span = outer - inner;
    let linear = if span <= f32::EPSILON {
        1.0
    } else {
        ((abs_val - inner) / span).clamp(0.0, 1.0)
    };
    let curved = (curve.eval(linear) * sensitivity).clamp(0.0, 1.0);
    canonical_f32(curved.copysign(signed))
}

/// 将二维向量安全裁剪至单位圆内并规范化 `-0.0`。
#[must_use]
fn clamp_unit_vec2(v: Vec2) -> Vec2 {
    let x = canonical_f32(v.x);
    let y = canonical_f32(v.y);
    let len_sq = x * x + y * y;
    if !len_sq.is_finite() {
        return Vec2::ZERO;
    }
    if len_sq > 1.0 {
        let len = len_sq.sqrt();
        if !len.is_finite() || len <= f32::EPSILON {
            return Vec2::ZERO;
        }
        Vec2::new(canonical_f32(x / len), canonical_f32(y / len))
    } else {
        Vec2::new(x, y)
    }
}

#[cfg(test)]
mod tests {
    use unbound_engine_core::Vec2;

    use super::{DeadzonePreset, DeadzoneShape, ResponseCurve, StickResponseConfig};

    #[test]
    fn response_curves_monotonic_bounded_and_nan_immune() {
        let curves = [
            ResponseCurve::Linear,
            ResponseCurve::Quadratic,
            ResponseCurve::Cubic,
            ResponseCurve::SCurve,
        ];
        for curve in curves {
            assert_eq!(curve.eval(0.0).to_bits(), 0.0_f32.to_bits());
            assert_eq!(curve.eval(-0.0).to_bits(), 0.0_f32.to_bits());
            assert_eq!(curve.eval(1.0).to_bits(), 1.0_f32.to_bits());
            assert_eq!(curve.eval(f32::NAN).to_bits(), 0.0_f32.to_bits());
            assert_eq!(curve.eval(f32::INFINITY).to_bits(), 0.0_f32.to_bits());
            assert_eq!(curve.eval(f32::NEG_INFINITY).to_bits(), 0.0_f32.to_bits());
            assert_eq!(curve.eval(-5.0).to_bits(), 0.0_f32.to_bits());
            assert_eq!(curve.eval(5.0).to_bits(), 1.0_f32.to_bits());

            let mut prev = 0.0_f32;
            for step in 1..=20 {
                let t = step as f32 / 20.0;
                let y = curve.eval(t);
                assert!(y.is_finite());
                assert!(y >= prev);
                assert!(y <= 1.0);
                prev = y;
            }
        }

        // 验证中点特征值：Linear=0.5, Quadratic=0.25, Cubic=0.125, SCurve=0.5
        assert!((ResponseCurve::Linear.eval(0.5) - 0.5).abs() < 1e-6);
        assert!((ResponseCurve::Quadratic.eval(0.5) - 0.25).abs() < 1e-6);
        assert!((ResponseCurve::Cubic.eval(0.5) - 0.125).abs() < 1e-6);
        assert!((ResponseCurve::SCurve.eval(0.5) - 0.5).abs() < 1e-6);
        // SCurve 在 0.25 处应慢于 Linear，在 0.75 处应快于 Linear
        assert!(ResponseCurve::SCurve.eval(0.25) < 0.25);
        assert!(ResponseCurve::SCurve.eval(0.75) > 0.75);
    }

    #[test]
    fn radial_and_axial_presets_sanitize_extreme_values() {
        let radial = StickResponseConfig::new(DeadzonePreset::Standard, ResponseCurve::Quadratic);
        assert_eq!(radial.deadzone.shape(), DeadzoneShape::Radial);
        assert_eq!(radial.remap_stick_2d(Vec2::new(f32::NAN, 0.5)), Vec2::ZERO);
        assert_eq!(
            radial.remap_stick_2d(Vec2::new(f32::INFINITY, f32::NEG_INFINITY)),
            Vec2::ZERO
        );
        let huge = radial.remap_stick_2d(Vec2::new(f32::MAX, f32::MAX));
        assert!(huge.x.is_finite() && huge.y.is_finite());
        assert!(huge.length() <= 1.0 + 1e-6);

        // 轴向死区：当 X 超过内死区但 Y 位于内死区内时，Y 必须严格归零
        let axial = StickResponseConfig::new(DeadzonePreset::AxialStandard, ResponseCurve::Linear);
        assert_eq!(axial.deadzone.shape(), DeadzoneShape::Axial);
        let cardinal = axial.remap_stick_2d(Vec2::new(0.55, 0.10));
        assert!(cardinal.x > 0.4 && cardinal.x < 0.6);
        assert_eq!(cardinal.y.to_bits(), 0.0_f32.to_bits());
    }
}

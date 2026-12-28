//! 确定性径向轮盘菜单扇区滞回选择与多级子环导航控制器。
//!
//! 本模块是 `unbound-engine-ui` 径向轮盘菜单（武器切换、快捷指令、表情、战术标记等）的
//! 单一真值源（SSOT），在无头纯 Rust 环境下提供跨平台逐比特一致、零 Panic、完整兼容
//! `--no-default-features` 的轮盘状态机：
//! - **等分扇区与起始方位角**：将有效二维指针向量映射为规范化角度 $\theta \in [0, 360)$，
//!   按当前层级槽位数量 $N$ 均匀划分扇区，并支持中心取消死区 `inner_cancel_radius`。
//! - **角度滞回防抖**：当已有悬停扇区时，仅当指针角度越过当前扇区边界超过
//!   `hysteresis_angle_deg`（自动钳制至严格小于 `180 / N`）才切换悬停索引，彻底消除摇杆
//!   或鼠标在边界微颤造成的闪烁。
//! - **禁用槽位策略**：支持 [`RadialDisabledSlotPolicy::HighlightNoConfirm`]（显式高亮禁用态
//!   但不允许确认/进入子环）与 [`RadialDisabledSlotPolicy::SkipDisabled`]（悬停时跳过禁用槽位）。
//! - **多级子环导航栈**：支持按 `max_depth` 保护的递归子环进入、`back_pressed` 逐级返回、
//!   显式确认与 `confirm_on_release` 释放确认。
//! - **边界零 Panic 防御**：空槽（$N = 0$）、单槽（$N = 1$）、全禁用槽、`NaN`/`Inf` 指针向量、
//!   超大滞回角及超深子环嵌套全部安全降级或返回 [`RadialWheelError`]。
//! - **域隔离 BLAKE3 哈希与 PIE 零残留**：使用域前缀
//!   [`RADIAL_WHEEL_STATE_HASH_DOMAIN`] 计算 [`RadialWheelController::state_hash`]，并完整实现
//!   [`PieParticipant`] 快照捕获、零残留复位与退出恢复。

use std::collections::BTreeSet;
use std::fmt;

use unbound_engine_core::{Blake3Hasher, PieParticipant, hash_to_hex};

/// [`RadialWheelController::state_hash`] 使用的域隔离 BLAKE3 前缀。
pub const RADIAL_WHEEL_STATE_HASH_DOMAIN: &str = "unbound.ui.radial_wheel_controller.v1";

/// [`PieParticipant::participant_name`] 规范标识。
pub const RADIAL_WHEEL_PIE_PARTICIPANT_NAME: &str = "ui_radial_wheel_controller";

/// 默认中心取消死区半径。
pub const DEFAULT_INNER_CANCEL_RADIUS: f32 = 0.25;

/// 默认相邻扇区边界滞回防抖角（单位：度）。
pub const DEFAULT_HYSTERESIS_ANGLE_DEG: f32 = 8.0;

/// 默认 0 号扇区起始方位角（单位：度）。
pub const DEFAULT_START_ANGLE_DEG: f32 = 0.0;

/// 默认允许进入的最大子环嵌套深度。
pub const DEFAULT_MAX_DEPTH: usize = 4;

/// 滞回角上限相对 `180 / N` 保留的最小安全裕量（单位：度），确保严格小于 `180 / N`。
const HYSTERESIS_STRICT_UPPER_EPSILON_DEG: f64 = 1e-4;

/// 径向轮盘槽位唯一标识符。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RadialSlotId(pub u32);

impl RadialSlotId {
    /// 构造一个新的槽位标识符。
    #[must_use]
    pub const fn new(raw: u32) -> Self {
        Self(raw)
    }

    /// 返回底层 `u32` 数值。
    #[must_use]
    pub const fn raw(self) -> u32 {
        self.0
    }
}

/// 禁用槽位在扇区选择时的处理策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RadialDisabledSlotPolicy {
    /// 显式高亮禁用态槽位（可产生 `HoveredChanged(Some(id))`），但严禁触发确认或进入子环。
    #[default]
    HighlightNoConfirm,
    /// 悬停选择时跳过禁用槽位（指向禁用槽位时悬停变为 `None`）。
    SkipDisabled,
}

impl RadialDisabledSlotPolicy {
    #[inline]
    const fn discriminant(self) -> u32 {
        match self {
            Self::HighlightNoConfirm => 0,
            Self::SkipDisabled => 1,
        }
    }
}

/// 径向轮盘控制器配置。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RadialWheelConfig {
    /// 中心取消死区半径（指针向量模长小于该值时视为取消区，悬停为 `None`）。
    pub inner_cancel_radius: f32,
    /// 相邻扇区边界滞回防抖角（单位：度；运行时自动钳制至严格 `< 180 / N`）。
    pub hysteresis_angle_deg: f32,
    /// 0 号扇区起始方位角（单位：度）。
    pub start_angle_deg: f32,
    /// 释放轮盘（`open_held` 从 `true` 变为 `false`）时是否自动确认当前悬停的可用叶子槽位。
    pub confirm_on_release: bool,
    /// 允许进入的最大子环嵌套深度（根节点为深度 0，子环栈最大长度为 `max_depth`）。
    pub max_depth: usize,
    /// 禁用槽位处理策略。
    pub disabled_slot_policy: RadialDisabledSlotPolicy,
}

impl Default for RadialWheelConfig {
    fn default() -> Self {
        Self {
            inner_cancel_radius: DEFAULT_INNER_CANCEL_RADIUS,
            hysteresis_angle_deg: DEFAULT_HYSTERESIS_ANGLE_DEG,
            start_angle_deg: DEFAULT_START_ANGLE_DEG,
            confirm_on_release: true,
            max_depth: DEFAULT_MAX_DEPTH,
            disabled_slot_policy: RadialDisabledSlotPolicy::HighlightNoConfirm,
        }
    }
}

impl RadialWheelConfig {
    /// 严格校验配置字段合法性，拒绝 `NaN`/`Inf` 或负半径/负滞回角。
    pub fn validate(&self) -> Result<(), RadialWheelError> {
        if !self.inner_cancel_radius.is_finite() || self.inner_cancel_radius < 0.0 {
            return Err(RadialWheelError::InvalidInnerCancelRadius);
        }
        if !self.hysteresis_angle_deg.is_finite() || self.hysteresis_angle_deg < 0.0 {
            return Err(RadialWheelError::InvalidHysteresisAngle);
        }
        if !self.start_angle_deg.is_finite() {
            return Err(RadialWheelError::InvalidStartAngle);
        }
        Ok(())
    }

    /// 将潜在非法浮点配置（如 `NaN`/`Inf`/负值/`-0.0`）安全归一化，保证后续运行零 Panic。
    #[must_use]
    pub fn sanitized(&self) -> Self {
        let inner_cancel_radius =
            if self.inner_cancel_radius.is_finite() && self.inner_cancel_radius >= 0.0 {
                canonical_f32(self.inner_cancel_radius)
            } else {
                DEFAULT_INNER_CANCEL_RADIUS
            };
        let hysteresis_angle_deg =
            if self.hysteresis_angle_deg.is_finite() && self.hysteresis_angle_deg >= 0.0 {
                canonical_f32(self.hysteresis_angle_deg)
            } else {
                0.0
            };
        let start_angle_deg = if self.start_angle_deg.is_finite() {
            canonical_f32(normalize_angle_deg(f64::from(self.start_angle_deg)) as f32)
        } else {
            DEFAULT_START_ANGLE_DEG
        };
        Self {
            inner_cancel_radius,
            hysteresis_angle_deg,
            start_angle_deg,
            confirm_on_release: self.confirm_on_release,
            max_depth: self.max_depth,
            disabled_slot_policy: self.disabled_slot_policy,
        }
    }
}

/// 单个径向轮盘槽位规格（支持递归多级子环）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RadialSlotSpec {
    /// 槽位唯一标识。
    pub id: RadialSlotId,
    /// 本地化文本键（不直接做渲染，仅作为语义标识承载）。
    pub label_key: String,
    /// 槽位当前是否可用。
    pub enabled: bool,
    /// 可选子环槽位列表；非空表示该槽位为子环入口。
    pub submenu: Vec<RadialSlotSpec>,
}

impl RadialSlotSpec {
    /// 创建一个默认启用的叶子槽位规格。
    #[must_use]
    pub fn new(id: RadialSlotId, label_key: impl Into<String>) -> Self {
        Self {
            id,
            label_key: label_key.into(),
            enabled: true,
            submenu: Vec::new(),
        }
    }

    /// 设置槽位启用状态。
    #[must_use]
    pub const fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    /// 为槽位挂载下一级子环槽位列表。
    #[must_use]
    pub fn with_submenu(mut self, submenu: Vec<RadialSlotSpec>) -> Self {
        self.submenu = submenu;
        self
    }
}

/// 单帧输入快照（兼容手柄摇杆与鼠标相对位移）。
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct RadialInput {
    /// 轮盘呼出键是否按住。
    pub open_held: bool,
    /// 二维指向向量 `[x, y]`（摇杆归一化轴或鼠标相对位移）。
    pub pointer_vec: [f32; 2],
    /// 显式确认键边沿触发（点击/A 键进入子环或确认叶子槽位）。
    pub confirm_pressed: bool,
    /// 返回键边沿触发（在子环内返回上一级，在根节点则取消关闭）。
    pub back_pressed: bool,
}

/// 径向轮盘控制器发出的确定性状态事件。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RadialEvent {
    /// 轮盘打开。
    Opened,
    /// 悬停槽位发生变化（进入死区或无可用槽位时为 `None`）。
    HoveredChanged(Option<RadialSlotId>),
    /// 推入指定父槽位对应的子环。
    EnteredSubmenu(RadialSlotId),
    /// 从当前子环弹出返回上一级。
    PoppedSubmenu,
    /// 确认了某个可用叶子槽位并关闭轮盘。
    Confirmed(RadialSlotId),
    /// 取消操作并关闭轮盘。
    Cancelled,
}

/// 径向轮盘配置或槽位树校验错误。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RadialWheelError {
    /// `inner_cancel_radius` 为 `NaN`、`Inf` 或负值。
    InvalidInnerCancelRadius,
    /// `hysteresis_angle_deg` 为 `NaN`、`Inf` 或负值。
    InvalidHysteresisAngle,
    /// `start_angle_deg` 为 `NaN` 或 `Inf`。
    InvalidStartAngle,
    /// 槽位树子环嵌套深度超过 `config.max_depth`。
    MaxDepthExceeded {
        /// 实际发现的子环深度。
        depth: usize,
        /// 配置允许的最大深度。
        max_depth: usize,
    },
    /// 同一层级出现重复的槽位标识符。
    DuplicateSlotId {
        /// 重复出现的槽位标识符。
        id: RadialSlotId,
        /// 冲突所在层级深度（0 表示根环）。
        depth: usize,
    },
}

impl fmt::Display for RadialWheelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInnerCancelRadius => {
                f.write_str("inner_cancel_radius must be finite and non-negative")
            }
            Self::InvalidHysteresisAngle => {
                f.write_str("hysteresis_angle_deg must be finite and non-negative")
            }
            Self::InvalidStartAngle => f.write_str("start_angle_deg must be finite"),
            Self::MaxDepthExceeded { depth, max_depth } => {
                write!(f, "submenu depth {depth} exceeds max_depth {max_depth}")
            }
            Self::DuplicateSlotId { id, depth } => {
                write!(f, "duplicate radial slot id {} at depth {depth}", id.0)
            }
        }
    }
}

impl std::error::Error for RadialWheelError {}

#[derive(Debug, Clone)]
struct RadialWheelPieSnapshot {
    config: RadialWheelConfig,
    root_slots: Vec<RadialSlotSpec>,
    is_open: bool,
    submenu_path: Vec<SubmenuFrame>,
    hovered_index: Option<usize>,
    event_seq: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SubmenuFrame {
    slot_index: usize,
    slot_id: RadialSlotId,
}

/// 确定性径向轮盘菜单扇区滞回选择与多级子环导航控制器。
#[derive(Debug, Clone)]
pub struct RadialWheelController {
    config: RadialWheelConfig,
    root_slots: Vec<RadialSlotSpec>,
    is_open: bool,
    submenu_path: Vec<SubmenuFrame>,
    hovered_index: Option<usize>,
    event_seq: u64,
    pie_snapshot: Option<RadialWheelPieSnapshot>,
}

impl RadialWheelController {
    /// 构造控制器（对非法浮点配置自动执行安全归一化，永不 Panic）。
    #[must_use]
    pub fn new(config: RadialWheelConfig, root_slots: Vec<RadialSlotSpec>) -> Self {
        Self {
            config: config.sanitized(),
            root_slots,
            is_open: false,
            submenu_path: Vec::new(),
            hovered_index: None,
            event_seq: 0,
            pie_snapshot: None,
        }
    }

    /// 严格校验配置与槽位树（含最大子环深度与同级 ID 唯一性）后构造控制器。
    pub fn try_new(
        config: RadialWheelConfig,
        root_slots: Vec<RadialSlotSpec>,
    ) -> Result<Self, RadialWheelError> {
        config.validate()?;
        validate_slot_tree(&root_slots, 0, config.max_depth)?;
        Ok(Self::new(config, root_slots))
    }

    /// 返回当前生效的规范化配置。
    #[must_use]
    pub const fn config(&self) -> RadialWheelConfig {
        self.config
    }

    /// 更新配置（自动归一化；若当前子环深度超过新 `max_depth` 则安全截断并清除悬停）。
    pub fn set_config(&mut self, config: RadialWheelConfig) {
        self.config = config.sanitized();
        if self.submenu_path.len() > self.config.max_depth {
            self.submenu_path.truncate(self.config.max_depth);
            self.hovered_index = None;
        }
    }

    /// 严格校验并更新配置。
    pub fn try_set_config(&mut self, config: RadialWheelConfig) -> Result<(), RadialWheelError> {
        config.validate()?;
        validate_slot_tree(&self.root_slots, 0, config.max_depth)?;
        self.set_config(config);
        Ok(())
    }

    /// 返回根层级槽位列表。
    #[must_use]
    pub fn root_slots(&self) -> &[RadialSlotSpec] {
        &self.root_slots
    }

    /// 替换根槽位树，并安全复位子环路径与悬停索引。
    pub fn set_root_slots(&mut self, root_slots: Vec<RadialSlotSpec>) {
        self.root_slots = root_slots;
        self.submenu_path.clear();
        self.hovered_index = None;
    }

    /// 严格校验并替换根槽位树。
    pub fn try_set_root_slots(
        &mut self,
        root_slots: Vec<RadialSlotSpec>,
    ) -> Result<(), RadialWheelError> {
        validate_slot_tree(&root_slots, 0, self.config.max_depth)?;
        self.set_root_slots(root_slots);
        Ok(())
    }

    /// 返回当前激活层级的槽位切片（位于根节点时等同于 [`Self::root_slots`]）。
    #[must_use]
    pub fn current_slots(&self) -> &[RadialSlotSpec] {
        let mut cursor = self.root_slots.as_slice();
        for frame in &self.submenu_path {
            if let Some(slot) = cursor.get(frame.slot_index) {
                cursor = slot.submenu.as_slice();
            } else {
                return &[];
            }
        }
        cursor
    }

    /// 返回轮盘当前是否处于打开状态。
    #[must_use]
    pub const fn is_open(&self) -> bool {
        self.is_open
    }

    /// 返回当前子环嵌套深度（0 表示根环）。
    #[must_use]
    pub fn depth(&self) -> usize {
        self.submenu_path.len()
    }

    /// 返回当前子环路径上各级父槽位的 [`RadialSlotId`] 序列。
    #[must_use]
    pub fn submenu_path(&self) -> Vec<RadialSlotId> {
        self.submenu_path.iter().map(|f| f.slot_id).collect()
    }

    /// 返回当前悬停扇区在当前层级中的索引。
    #[must_use]
    pub const fn hovered_index(&self) -> Option<usize> {
        self.hovered_index
    }

    /// 返回当前悬停槽位的引用。
    #[must_use]
    pub fn hovered_slot(&self) -> Option<&RadialSlotSpec> {
        let idx = self.hovered_index?;
        self.current_slots().get(idx)
    }

    /// 返回当前悬停槽位的 [`RadialSlotId`]。
    #[must_use]
    pub fn hovered_slot_id(&self) -> Option<RadialSlotId> {
        self.hovered_slot().map(|slot| slot.id)
    }

    /// 返回累计发出的事件序列计数。
    #[must_use]
    pub const fn event_seq(&self) -> u64 {
        self.event_seq
    }

    /// 返回当前层级经 `< 180 / N` 钳制后的实际生效滞回角（单位：度）。
    #[must_use]
    pub fn effective_hysteresis_deg(&self) -> f32 {
        let slot_count = self.current_slots().len();
        clamp_hysteresis_deg(self.config.hysteresis_angle_deg, slot_count) as f32
    }

    /// 强制关闭轮盘并清空子环路径与悬停状态（不改变 `event_seq`）。
    pub fn close_and_clear(&mut self) {
        self.is_open = false;
        self.submenu_path.clear();
        self.hovered_index = None;
    }

    /// 步进一帧输入并返回本帧产生的所有 [`RadialEvent`]。
    #[must_use]
    pub fn step(&mut self, input: RadialInput) -> Vec<RadialEvent> {
        let mut events = Vec::new();
        self.step_into(input, &mut events);
        events
    }

    /// 步进一帧输入并将本帧产生的事件追加写入复用缓冲 `out`（适合热路径零额外分配）。
    pub fn step_into(&mut self, input: RadialInput, out: &mut Vec<RadialEvent>) {
        if !self.is_open {
            if !input.open_held {
                return;
            }
            self.is_open = true;
            self.submenu_path.clear();
            self.hovered_index = None;
            self.push_event(out, RadialEvent::Opened);
            self.update_hover(input.pointer_vec, out);
            if input.confirm_pressed {
                self.handle_confirm(out);
            }
            return;
        }

        // 轮盘已打开：若松开呼出键，则先按当前帧指针更新悬停，再决定释放确认或取消。
        if !input.open_held {
            self.update_hover(input.pointer_vec, out);
            if self.config.confirm_on_release {
                let confirm_leaf_id = self.hovered_slot().and_then(|slot| {
                    if slot.enabled && slot.submenu.is_empty() {
                        Some(slot.id)
                    } else {
                        None
                    }
                });
                self.close_and_clear();
                if let Some(id) = confirm_leaf_id {
                    self.push_event(out, RadialEvent::Confirmed(id));
                } else {
                    self.push_event(out, RadialEvent::Cancelled);
                }
            } else {
                self.close_and_clear();
                self.push_event(out, RadialEvent::Cancelled);
            }
            return;
        }

        // 保持打开状态：优先处理返回键。
        if input.back_pressed {
            if self.submenu_path.pop().is_some() {
                let prev_hover_id = None;
                self.hovered_index = None;
                self.push_event(out, RadialEvent::PoppedSubmenu);
                self.update_hover_from_prev(input.pointer_vec, prev_hover_id, out);
                return;
            }
            self.close_and_clear();
            self.push_event(out, RadialEvent::Cancelled);
            return;
        }

        // 更新扇区悬停（带角度滞回防抖与 NaN/Inf 防御）。
        self.update_hover(input.pointer_vec, out);

        // 处理显式确认键。
        if input.confirm_pressed {
            self.handle_confirm(out);
        }
    }

    /// 计算域隔离 BLAKE3 状态哈希（域前缀 [`RADIAL_WHEEL_STATE_HASH_DOMAIN`]）。
    ///
    /// 覆盖规范化配置、开关状态、子环路径栈、当前悬停槽位 ID 与事件序列计数，
    /// 忽略 `pie_snapshot` 内部元数据。
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_str(RADIAL_WHEEL_STATE_HASH_DOMAIN);

        // 规范化配置（对浮点使用 canonical_f32 位表示，避免 -0.0 与 +0.0 漂移）
        hasher.write_u32(canonical_f32(self.config.inner_cancel_radius).to_bits());
        hasher.write_u32(canonical_f32(self.config.hysteresis_angle_deg).to_bits());
        hasher.write_u32(canonical_f32(self.config.start_angle_deg).to_bits());
        hasher.write_bool(self.config.confirm_on_release);
        hasher.write_u64(self.config.max_depth as u64);
        hasher.write_u32(self.config.disabled_slot_policy.discriminant());

        // 运行时状态：开关、子环路径栈、当前悬停槽位 ID、事件序列计数
        hasher.write_bool(self.is_open);
        hasher.write_u64(self.submenu_path.len() as u64);
        for frame in &self.submenu_path {
            hasher.write_u32(frame.slot_id.0);
        }
        match self.hovered_slot_id() {
            Some(id) => {
                hasher.write_bool(true);
                hasher.write_u32(id.0);
            }
            None => {
                hasher.write_bool(false);
            }
        }
        hasher.write_u64(self.event_seq);
        hasher.finalize()
    }

    /// 返回十六进制编码的 [`Self::state_hash`]。
    #[must_use]
    pub fn state_hash_hex(&self) -> String {
        hash_to_hex(&self.state_hash())
    }

    fn clear_runtime_state(&mut self) {
        self.is_open = false;
        self.submenu_path.clear();
        self.hovered_index = None;
        self.event_seq = 0;
    }

    fn push_event(&mut self, out: &mut Vec<RadialEvent>, event: RadialEvent) {
        self.event_seq = self.event_seq.saturating_add(1);
        out.push(event);
    }

    fn update_hover(&mut self, pointer_vec: [f32; 2], out: &mut Vec<RadialEvent>) {
        let prev_id = self.hovered_slot_id();
        self.update_hover_from_prev(pointer_vec, prev_id, out);
    }

    fn update_hover_from_prev(
        &mut self,
        pointer_vec: [f32; 2],
        prev_id: Option<RadialSlotId>,
        out: &mut Vec<RadialEvent>,
    ) {
        let [px, py] = pointer_vec;
        // NaN / Inf 指针输入零 Panic 防御：忽略本次非法指针向量，保持状态稳定。
        if !px.is_finite() || !py.is_finite() {
            return;
        }
        let x = f64::from(px);
        let y = f64::from(py);
        let r2 = x * x + y * y;
        if !r2.is_finite() {
            return;
        }

        let slots = self.current_slots();
        let slot_count = slots.len();
        let cancel_r = f64::from(self.config.inner_cancel_radius);
        let in_cancel_zone = r2 == 0.0 || r2 < cancel_r * cancel_r;

        let next_index = if slot_count == 0 || in_cancel_zone {
            None
        } else {
            let raw_index = if slot_count == 1 {
                0
            } else {
                let raw_deg = y.atan2(x).to_degrees();
                let theta = normalize_angle_deg(raw_deg - f64::from(self.config.start_angle_deg));
                let sector_width = 360.0 / (slot_count as f64);
                let half_sector = sector_width * 0.5;
                let hyst = clamp_hysteresis_deg(self.config.hysteresis_angle_deg, slot_count);

                let candidate = ((theta / sector_width).floor() as usize).min(slot_count - 1);

                match self.hovered_index {
                    Some(curr) if curr < slot_count => {
                        let center = (curr as f64 + 0.5) * sector_width;
                        let delta = shortest_angular_distance_deg(theta, center).abs();
                        if delta <= half_sector + hyst {
                            curr
                        } else {
                            candidate
                        }
                    }
                    _ => candidate,
                }
            };

            match self.config.disabled_slot_policy {
                RadialDisabledSlotPolicy::HighlightNoConfirm => Some(raw_index),
                RadialDisabledSlotPolicy::SkipDisabled => {
                    if slots[raw_index].enabled {
                        Some(raw_index)
                    } else {
                        None
                    }
                }
            }
        };

        let next_id = next_index.and_then(|idx| slots.get(idx)).map(|s| s.id);
        self.hovered_index = next_index;
        if next_id != prev_id {
            self.push_event(out, RadialEvent::HoveredChanged(next_id));
        }
    }

    fn handle_confirm(&mut self, out: &mut Vec<RadialEvent>) {
        let Some(idx) = self.hovered_index else {
            return;
        };
        let Some(slot) = self.current_slots().get(idx) else {
            return;
        };
        if !slot.enabled {
            return;
        }
        let slot_id = slot.id;
        let has_submenu = !slot.submenu.is_empty();

        if has_submenu {
            if self.submenu_path.len() < self.config.max_depth {
                self.submenu_path.push(SubmenuFrame {
                    slot_index: idx,
                    slot_id,
                });
                self.hovered_index = None;
                self.push_event(out, RadialEvent::EnteredSubmenu(slot_id));
            }
        } else {
            self.close_and_clear();
            self.push_event(out, RadialEvent::Confirmed(slot_id));
        }
    }
}

impl PieParticipant for RadialWheelController {
    fn participant_name(&self) -> &'static str {
        RADIAL_WHEEL_PIE_PARTICIPANT_NAME
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(RadialWheelPieSnapshot {
            config: self.config,
            root_slots: self.root_slots.clone(),
            is_open: self.is_open,
            submenu_path: self.submenu_path.clone(),
            hovered_index: self.hovered_index,
            event_seq: self.event_seq,
        });
    }

    fn reset_pie_state(&mut self) {
        self.clear_runtime_state();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.config = snapshot.config;
            self.root_slots = snapshot.root_slots;
            self.is_open = snapshot.is_open;
            self.submenu_path = snapshot.submenu_path;
            self.hovered_index = snapshot.hovered_index;
            self.event_seq = snapshot.event_seq;
        } else {
            self.clear_runtime_state();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        RadialWheelController::state_hash(self)
    }
}

fn validate_slot_tree(
    slots: &[RadialSlotSpec],
    depth: usize,
    max_depth: usize,
) -> Result<(), RadialWheelError> {
    let mut seen_ids = BTreeSet::new();
    for slot in slots {
        if !seen_ids.insert(slot.id) {
            return Err(RadialWheelError::DuplicateSlotId { id: slot.id, depth });
        }
        if !slot.submenu.is_empty() {
            let next_depth = depth.saturating_add(1);
            if next_depth > max_depth {
                return Err(RadialWheelError::MaxDepthExceeded {
                    depth: next_depth,
                    max_depth,
                });
            }
            validate_slot_tree(&slot.submenu, next_depth, max_depth)?;
        }
    }
    Ok(())
}

#[inline]
fn canonical_f32(value: f32) -> f32 {
    if value == 0.0 { 0.0 } else { value }
}

/// 将任意有限角度规范化到半开区间 `[0.0, 360.0)`。
#[inline]
#[must_use]
pub fn normalize_angle_deg(deg: f64) -> f64 {
    if !deg.is_finite() {
        return 0.0;
    }
    let rem = deg.rem_euclid(360.0);
    if rem >= 360.0 || rem == 0.0 { 0.0 } else { rem }
}

/// 计算两个角度（单位：度）之间的最短有符号圆周角差，结果位于 `[-180.0, 180.0]`。
#[inline]
#[must_use]
pub fn shortest_angular_distance_deg(a_deg: f64, b_deg: f64) -> f64 {
    if !a_deg.is_finite() || !b_deg.is_finite() {
        return 0.0;
    }
    let diff = (a_deg - b_deg + 180.0).rem_euclid(360.0) - 180.0;
    if diff == -180.0 { 180.0 } else { diff }
}

/// 将滞回角钳制至 `[0.0, < 180.0 / N)`，避免相邻扇区死锁或反转。
#[inline]
#[must_use]
pub fn clamp_hysteresis_deg(hysteresis_deg: f32, slot_count: usize) -> f64 {
    if slot_count < 2 || !hysteresis_deg.is_finite() || hysteresis_deg <= 0.0 {
        return 0.0;
    }
    let upper = (180.0 / (slot_count as f64) - HYSTERESIS_STRICT_UPPER_EPSILON_DEG).max(0.0);
    f64::from(hysteresis_deg).min(upper)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_and_shortest_distance_handle_wraparound_and_non_finite() {
        assert_eq!(normalize_angle_deg(0.0), 0.0);
        assert_eq!(normalize_angle_deg(-0.0), 0.0);
        assert_eq!(normalize_angle_deg(360.0), 0.0);
        assert_eq!(normalize_angle_deg(-90.0), 270.0);
        assert_eq!(normalize_angle_deg(f64::NAN), 0.0);
        assert_eq!(normalize_angle_deg(f64::INFINITY), 0.0);

        assert!((shortest_angular_distance_deg(355.0, 5.0) + 10.0).abs() < 1e-9);
        assert!((shortest_angular_distance_deg(5.0, 355.0) - 10.0).abs() < 1e-9);
        assert_eq!(shortest_angular_distance_deg(f64::NAN, 10.0), 0.0);
    }

    #[test]
    fn clamp_hysteresis_strictly_below_half_sector() {
        assert_eq!(clamp_hysteresis_deg(10.0, 0), 0.0);
        assert_eq!(clamp_hysteresis_deg(10.0, 1), 0.0);
        assert_eq!(clamp_hysteresis_deg(-5.0, 4), 0.0);
        assert_eq!(clamp_hysteresis_deg(f32::NAN, 4), 0.0);

        let clamped = clamp_hysteresis_deg(999.0, 4);
        assert!(clamped < 45.0);
        assert!(clamped > 44.99);

        let clamped_eight = clamp_hysteresis_deg(90.0, 8);
        assert!(clamped_eight < 22.5);
    }
}

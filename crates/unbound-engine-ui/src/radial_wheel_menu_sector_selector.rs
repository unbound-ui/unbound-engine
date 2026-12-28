//! 确定性环形轮盘菜单扇区死区滞回与快捷绑定选择器。
//!
//! 本模块在纯整数、零浮点、无系统时钟/随机数的无头环境下，为手柄摇杆与指针径向菜单
//! 提供逐比特一致的扇区选择状态机：
//! - **槽位注册与快捷绑定**：支持多级轮盘菜单注册（每级 2..=16 个槽位）、槽位启用/禁用
//!   切换以及唯一快捷槽位按键绑定。
//! - **中心死区进入/退出滞回**：使用 `i128` 平方距离与进入/退出双阈值（千分比单位），
//!   消除摇杆在死区边缘微抖导致的悬停闪烁。
//! - **扇区边界滞回防抖**：基于纯整数毫度方位角与精确缩放整数扇区区间计算，仅当指针
//!   越过当前扇区边界超过滞回带才切换高亮扇区，全槽位数量（含 7、11、13 等非整除数）
//!   均无舍入漂移。
//! - **确认释放、取消与多级子轮盘**：支持显式确认、松手确认（`confirm_on_release`）、
//!   取消/逐级返回，以及受 `max_submenu_depth` 保护的多级子轮盘导航。
//! - **历史计数、BLAKE3 状态哈希与 PIE 回滚**：维护确定性 `BTreeMap` 选择计数，提供域隔离
//!   BLAKE3 状态摘要与完整 5 方法 [`PieParticipant`] 实现。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use unbound_engine_core::{Blake3Hasher, PieParticipant, hash_to_hex};

use crate::compass_bearing_marker_projector::atan2_mdeg;

/// Domain separator for [`RadialWheelMenuSectorSelector::state_hash`].
pub const RADIAL_WHEEL_SECTOR_SELECTOR_STATE_HASH_DOMAIN: &[u8] =
    b"unbound.ui.radial_wheel_menu_sector_selector.v1";

/// Canonical [`PieParticipant::participant_name`] for [`RadialWheelMenuSectorSelector`].
pub const RADIAL_WHEEL_SECTOR_SELECTOR_PIE_PARTICIPANT_NAME: &str =
    "ui_radial_wheel_menu_sector_selector";

/// Minimum number of sectors allowed in a registered wheel menu.
pub const MIN_WHEEL_SECTOR_COUNT: usize = 2;

/// Maximum number of sectors allowed in a registered wheel menu.
pub const MAX_WHEEL_SECTOR_COUNT: usize = 16;

/// Maximum allowed nested submenu stack depth.
pub const MAX_WHEEL_SUBMENU_DEPTH: usize = 4;

/// Full circle in millidegrees (`360_000` mdeg = 360 deg).
pub const WHEEL_FULL_CIRCLE_MDEG: u32 = 360_000;

/// Half circle in millidegrees (`180_000` mdeg = 180 deg).
pub const WHEEL_HALF_CIRCLE_MDEG: u32 = 180_000;

/// Default inner radius threshold (in permille) to enter the center deadzone.
pub const DEFAULT_DEADZONE_ENTER_PERMILLE: i64 = 200;

/// Default outer radius threshold (in permille) to exit the center deadzone.
pub const DEFAULT_DEADZONE_EXIT_PERMILLE: i64 = 300;

/// Default angular boundary hysteresis (in millidegrees = 6 deg).
pub const DEFAULT_SECTOR_HYSTERESIS_MDEG: u32 = 6_000;

/// Default starting offset angle for sector 0 center (in millidegrees, 0 = 12 o'clock / +Y).
pub const DEFAULT_START_OFFSET_MDEG: u32 = 0;

/// Identifier for a registered radial wheel menu (root or submenu).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WheelMenuId(pub u32);

impl WheelMenuId {
    /// Conventional identifier for the root wheel menu.
    pub const ROOT: Self = Self(0);

    /// Creates a new wheel menu identifier.
    #[must_use]
    pub const fn new(raw: u32) -> Self {
        Self(raw)
    }

    /// Returns the underlying raw `u32`.
    #[must_use]
    pub const fn raw(self) -> u32 {
        self.0
    }
}

/// Identifier for a radial wheel sector slot.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WheelSectorId(pub u32);

impl WheelSectorId {
    /// Creates a new sector identifier.
    #[must_use]
    pub const fn new(raw: u32) -> Self {
        Self(raw)
    }

    /// Returns the underlying raw `u32`.
    #[must_use]
    pub const fn raw(self) -> u32 {
        self.0
    }
}

/// Quick-slot shortcut key bound to a sector within a wheel menu.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WheelQuickBindKey(pub u8);

impl WheelQuickBindKey {
    /// Creates a new quick-bind key.
    #[must_use]
    pub const fn new(raw: u8) -> Self {
        Self(raw)
    }

    /// Returns the underlying raw `u8`.
    #[must_use]
    pub const fn raw(self) -> u8 {
        self.0
    }
}

/// Descriptor for a single sector slot in a radial wheel menu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WheelSectorSlot {
    /// Unique identifier of this sector within its menu.
    pub id: WheelSectorId,
    /// Whether this sector can be confirmed or entered.
    pub enabled: bool,
    /// Optional submenu opened when this sector is confirmed.
    pub submenu_id: Option<WheelMenuId>,
    /// Optional quick-bind key that directly triggers this sector.
    pub quick_bind: Option<WheelQuickBindKey>,
}

impl WheelSectorSlot {
    /// Creates an enabled leaf sector with no submenu and no quick-bind key.
    #[must_use]
    pub const fn new(id: WheelSectorId) -> Self {
        Self {
            id,
            enabled: true,
            submenu_id: None,
            quick_bind: None,
        }
    }

    /// Sets whether this sector is enabled.
    #[must_use]
    pub const fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    /// Attaches a submenu target to this sector.
    #[must_use]
    pub const fn with_submenu(mut self, submenu_id: WheelMenuId) -> Self {
        self.submenu_id = Some(submenu_id);
        self
    }

    /// Attaches a quick-bind key to this sector.
    #[must_use]
    pub const fn with_quick_bind(mut self, key: WheelQuickBindKey) -> Self {
        self.quick_bind = Some(key);
        self
    }
}

/// Pure-integer configuration for [`RadialWheelMenuSectorSelector`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WheelSectorSelectorConfig {
    /// Inner radius (permille) at or below which an active pointer re-enters the center deadzone.
    pub deadzone_enter_permille: i64,
    /// Outer radius (permille) at or above which a deadzone pointer exits into sector selection.
    pub deadzone_exit_permille: i64,
    /// Angular boundary hysteresis in millidegrees (clamped at runtime to strictly less than half a sector).
    pub sector_hysteresis_mdeg: u32,
    /// Center angle of sector 0 in millidegrees clockwise from +Y (`0..360_000`).
    pub start_offset_mdeg: u32,
    /// If true, releasing the wheel while a sector is highlighted confirms it (or enters its submenu).
    pub confirm_on_release: bool,
    /// If true, disabled sectors are not highlighted (`highlighted_index` becomes `None`).
    pub skip_disabled_sectors: bool,
    /// Maximum allowed menu stack depth (`1..=MAX_WHEEL_SUBMENU_DEPTH`).
    pub max_submenu_depth: usize,
}

impl Default for WheelSectorSelectorConfig {
    fn default() -> Self {
        Self {
            deadzone_enter_permille: DEFAULT_DEADZONE_ENTER_PERMILLE,
            deadzone_exit_permille: DEFAULT_DEADZONE_EXIT_PERMILLE,
            sector_hysteresis_mdeg: DEFAULT_SECTOR_HYSTERESIS_MDEG,
            start_offset_mdeg: DEFAULT_START_OFFSET_MDEG,
            confirm_on_release: true,
            skip_disabled_sectors: false,
            max_submenu_depth: MAX_WHEEL_SUBMENU_DEPTH,
        }
    }
}

impl WheelSectorSelectorConfig {
    /// Validates configuration invariants.
    pub fn validate(&self) -> Result<(), WheelSectorSelectorError> {
        if self.deadzone_enter_permille < 0 {
            return Err(WheelSectorSelectorError::InvalidConfig(
                "deadzone_enter_permille must be non-negative",
            ));
        }
        if self.deadzone_exit_permille <= 0 {
            return Err(WheelSectorSelectorError::InvalidConfig(
                "deadzone_exit_permille must be positive",
            ));
        }
        if self.deadzone_enter_permille > self.deadzone_exit_permille {
            return Err(WheelSectorSelectorError::InvalidConfig(
                "deadzone_enter_permille must not exceed deadzone_exit_permille",
            ));
        }
        if self.max_submenu_depth == 0 || self.max_submenu_depth > MAX_WHEEL_SUBMENU_DEPTH {
            return Err(WheelSectorSelectorError::InvalidConfig(
                "max_submenu_depth must be within 1..=MAX_WHEEL_SUBMENU_DEPTH",
            ));
        }
        Ok(())
    }
}

/// Per-step pure-integer input frame for [`RadialWheelMenuSectorSelector::step`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WheelSectorInput {
    /// Horizontal pointer or stick offset in permille (+X = right / 3 o'clock).
    pub pointer_x_permille: i64,
    /// Vertical pointer or stick offset in permille (+Y = up / 12 o'clock).
    pub pointer_y_permille: i64,
    /// Explicit confirm action pressed on this step.
    pub confirm_pressed: bool,
    /// Explicit cancel action pressed on this step.
    pub cancel_pressed: bool,
    /// Explicit back/up-one-level action pressed on this step.
    pub back_pressed: bool,
    /// Wheel activation trigger released on this step.
    pub released: bool,
    /// Optional quick-bind shortcut key pressed on this step.
    pub quick_bind_pressed: Option<WheelQuickBindKey>,
}

impl WheelSectorInput {
    /// Creates an input frame containing only a pointer/stick offset in permille.
    #[must_use]
    pub const fn pointer(pointer_x_permille: i64, pointer_y_permille: i64) -> Self {
        Self {
            pointer_x_permille,
            pointer_y_permille,
            confirm_pressed: false,
            cancel_pressed: false,
            back_pressed: false,
            released: false,
            quick_bind_pressed: None,
        }
    }
}

/// Deterministic event emitted by [`RadialWheelMenuSectorSelector`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WheelSectorEvent {
    /// The wheel menu was opened at `menu_id`.
    Opened { menu_id: WheelMenuId },
    /// The currently highlighted sector changed.
    HighlightChanged {
        menu_id: WheelMenuId,
        sector_index: Option<usize>,
        sector_id: Option<WheelSectorId>,
    },
    /// Pointer/stick radius fell into the center deadzone.
    EnteredDeadzone { menu_id: WheelMenuId },
    /// Pointer/stick radius exited the center deadzone.
    ExitedDeadzone { menu_id: WheelMenuId },
    /// Navigated into a child submenu.
    SubmenuEntered {
        from_menu: WheelMenuId,
        to_menu: WheelMenuId,
        depth: usize,
    },
    /// Returned from a child submenu to its parent menu.
    SubmenuExited {
        from_menu: WheelMenuId,
        to_menu: WheelMenuId,
        depth: usize,
    },
    /// A leaf sector was confirmed (either via radial selection or quick-bind).
    Confirmed {
        menu_id: WheelMenuId,
        sector_id: WheelSectorId,
        via_quick_bind: bool,
    },
    /// A confirmation or quick-bind targeted a disabled sector.
    RejectedDisabled {
        menu_id: WheelMenuId,
        sector_id: WheelSectorId,
    },
    /// The wheel menu was cancelled and closed without confirming a leaf sector.
    Cancelled { menu_id: WheelMenuId },
}

/// Validation and runtime errors for [`RadialWheelMenuSectorSelector`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WheelSectorSelectorError {
    /// Sector count was outside [`MIN_WHEEL_SECTOR_COUNT`]..=[`MAX_WHEEL_SECTOR_COUNT`].
    InvalidSectorCount { menu_id: WheelMenuId, count: usize },
    /// Duplicate sector identifier within a single menu.
    DuplicateSectorId {
        menu_id: WheelMenuId,
        sector_id: WheelSectorId,
    },
    /// Duplicate quick-bind key within a single menu.
    DuplicateQuickBind {
        menu_id: WheelMenuId,
        key: WheelQuickBindKey,
    },
    /// Referenced menu identifier is not registered.
    MenuNotFound(WheelMenuId),
    /// Referenced sector identifier does not exist in the specified menu.
    SectorNotFound {
        menu_id: WheelMenuId,
        sector_id: WheelSectorId,
    },
    /// Invalid selector configuration parameter.
    InvalidConfig(&'static str),
}

impl fmt::Display for WheelSectorSelectorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::InvalidSectorCount { menu_id, count } => write!(
                f,
                "menu {} has {} sectors; expected {}..={}",
                menu_id.0, count, MIN_WHEEL_SECTOR_COUNT, MAX_WHEEL_SECTOR_COUNT
            ),
            Self::DuplicateSectorId { menu_id, sector_id } => write!(
                f,
                "duplicate sector id {} in menu {}",
                sector_id.0, menu_id.0
            ),
            Self::DuplicateQuickBind { menu_id, key } => write!(
                f,
                "duplicate quick-bind key {} in menu {}",
                key.0, menu_id.0
            ),
            Self::MenuNotFound(menu_id) => write!(f, "wheel menu {} not found", menu_id.0),
            Self::SectorNotFound { menu_id, sector_id } => write!(
                f,
                "sector {} not found in wheel menu {}",
                sector_id.0, menu_id.0
            ),
            Self::InvalidConfig(reason) => write!(f, "invalid wheel selector config: {reason}"),
        }
    }
}

impl std::error::Error for WheelSectorSelectorError {}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RadialWheelMenuSectorSelectorPieSnapshot {
    config: WheelSectorSelectorConfig,
    menus: BTreeMap<WheelMenuId, Vec<WheelSectorSlot>>,
    active_stack: Vec<WheelMenuId>,
    in_deadzone: bool,
    highlighted_index: Option<usize>,
    selection_counts: BTreeMap<WheelSectorId, u64>,
    total_confirmations: u64,
    total_cancellations: u64,
    last_confirmed: Option<WheelSectorId>,
}

/// Deterministic radial wheel menu sector selector with integer deadzone hysteresis,
/// angular sector boundary anti-jitter, quick-slot bindings, and multi-level submenus.
#[derive(Debug, Clone)]
pub struct RadialWheelMenuSectorSelector {
    config: WheelSectorSelectorConfig,
    menus: BTreeMap<WheelMenuId, Vec<WheelSectorSlot>>,
    active_stack: Vec<WheelMenuId>,
    in_deadzone: bool,
    highlighted_index: Option<usize>,
    selection_counts: BTreeMap<WheelSectorId, u64>,
    total_confirmations: u64,
    total_cancellations: u64,
    last_confirmed: Option<WheelSectorId>,
    pie_snapshot: Option<RadialWheelMenuSectorSelectorPieSnapshot>,
}

impl Default for RadialWheelMenuSectorSelector {
    fn default() -> Self {
        Self::with_default_config()
    }
}

impl RadialWheelMenuSectorSelector {
    /// Creates a new selector with the provided configuration.
    pub fn new(config: WheelSectorSelectorConfig) -> Result<Self, WheelSectorSelectorError> {
        config.validate()?;
        Ok(Self {
            config,
            menus: BTreeMap::new(),
            active_stack: Vec::new(),
            in_deadzone: true,
            highlighted_index: None,
            selection_counts: BTreeMap::new(),
            total_confirmations: 0,
            total_cancellations: 0,
            last_confirmed: None,
            pie_snapshot: None,
        })
    }

    /// Creates a new selector using [`WheelSectorSelectorConfig::default`].
    #[must_use]
    pub fn with_default_config() -> Self {
        Self {
            config: WheelSectorSelectorConfig::default(),
            menus: BTreeMap::new(),
            active_stack: Vec::new(),
            in_deadzone: true,
            highlighted_index: None,
            selection_counts: BTreeMap::new(),
            total_confirmations: 0,
            total_cancellations: 0,
            last_confirmed: None,
            pie_snapshot: None,
        }
    }

    /// Returns the active configuration.
    #[must_use]
    pub const fn config(&self) -> WheelSectorSelectorConfig {
        self.config
    }

    /// Registers or replaces a wheel menu with `2..=16` unique sector slots.
    pub fn register_menu(
        &mut self,
        menu_id: WheelMenuId,
        slots: Vec<WheelSectorSlot>,
    ) -> Result<(), WheelSectorSelectorError> {
        let count = slots.len();
        if !(MIN_WHEEL_SECTOR_COUNT..=MAX_WHEEL_SECTOR_COUNT).contains(&count) {
            return Err(WheelSectorSelectorError::InvalidSectorCount { menu_id, count });
        }

        let mut seen_ids = BTreeSet::new();
        let mut seen_binds = BTreeSet::new();
        for slot in &slots {
            if !seen_ids.insert(slot.id) {
                return Err(WheelSectorSelectorError::DuplicateSectorId {
                    menu_id,
                    sector_id: slot.id,
                });
            }
            if let Some(key) = slot.quick_bind
                && !seen_binds.insert(key)
            {
                return Err(WheelSectorSelectorError::DuplicateQuickBind { menu_id, key });
            }
        }

        self.menus.insert(menu_id, slots);

        // If the currently active menu was replaced, keep highlight index in bounds.
        if self.active_menu_id() == Some(menu_id)
            && let Some(idx) = self.highlighted_index
            && idx >= count
        {
            self.highlighted_index = None;
        }

        Ok(())
    }

    /// Returns the registered slots for a menu, if present.
    #[must_use]
    pub fn menu_slots(&self, menu_id: WheelMenuId) -> Option<&[WheelSectorSlot]> {
        self.menus.get(&menu_id).map(Vec::as_slice)
    }

    /// Updates the enabled flag of a specific sector in a registered menu.
    pub fn set_sector_enabled(
        &mut self,
        menu_id: WheelMenuId,
        sector_id: WheelSectorId,
        enabled: bool,
    ) -> Result<(), WheelSectorSelectorError> {
        let slots = self
            .menus
            .get_mut(&menu_id)
            .ok_or(WheelSectorSelectorError::MenuNotFound(menu_id))?;

        let Some(pos) = slots.iter().position(|slot| slot.id == sector_id) else {
            return Err(WheelSectorSelectorError::SectorNotFound { menu_id, sector_id });
        };
        slots[pos].enabled = enabled;

        if !enabled
            && self.config.skip_disabled_sectors
            && self.active_menu_id() == Some(menu_id)
            && self.highlighted_index == Some(pos)
        {
            self.highlighted_index = None;
        }
        Ok(())
    }

    /// Binds or unbinds a quick-slot shortcut key on a sector, enforcing per-menu uniqueness.
    pub fn bind_quick_slot(
        &mut self,
        menu_id: WheelMenuId,
        sector_id: WheelSectorId,
        key: Option<WheelQuickBindKey>,
    ) -> Result<(), WheelSectorSelectorError> {
        let slots = self
            .menus
            .get_mut(&menu_id)
            .ok_or(WheelSectorSelectorError::MenuNotFound(menu_id))?;

        let Some(pos) = slots.iter().position(|slot| slot.id == sector_id) else {
            return Err(WheelSectorSelectorError::SectorNotFound { menu_id, sector_id });
        };

        if let Some(new_key) = key
            && slots
                .iter()
                .enumerate()
                .any(|(idx, slot)| idx != pos && slot.quick_bind == Some(new_key))
        {
            return Err(WheelSectorSelectorError::DuplicateQuickBind {
                menu_id,
                key: new_key,
            });
        }

        slots[pos].quick_bind = key;
        Ok(())
    }

    /// Opens the wheel at the specified root menu, starting inside the center deadzone.
    pub fn open(
        &mut self,
        root_menu_id: WheelMenuId,
    ) -> Result<Vec<WheelSectorEvent>, WheelSectorSelectorError> {
        if !self.menus.contains_key(&root_menu_id) {
            return Err(WheelSectorSelectorError::MenuNotFound(root_menu_id));
        }
        self.active_stack.clear();
        self.active_stack.push(root_menu_id);
        self.in_deadzone = true;
        self.highlighted_index = None;
        Ok(vec![WheelSectorEvent::Opened {
            menu_id: root_menu_id,
        }])
    }

    /// Immediately cancels and closes the wheel if currently open.
    pub fn close_cancel(&mut self) -> Vec<WheelSectorEvent> {
        let Some(menu_id) = self.active_menu_id() else {
            return Vec::new();
        };
        self.active_stack.clear();
        self.in_deadzone = true;
        self.highlighted_index = None;
        self.total_cancellations = self.total_cancellations.saturating_add(1);
        vec![WheelSectorEvent::Cancelled { menu_id }]
    }

    /// Returns whether the radial wheel is currently open.
    #[must_use]
    pub fn is_open(&self) -> bool {
        !self.active_stack.is_empty()
    }

    /// Returns the currently active menu identifier, or `None` when closed.
    #[must_use]
    pub fn active_menu_id(&self) -> Option<WheelMenuId> {
        self.active_stack.last().copied()
    }

    /// Returns the current navigation stack depth (`0` when closed, `1` at root).
    #[must_use]
    pub fn depth(&self) -> usize {
        self.active_stack.len()
    }

    /// Returns whether the pointer is currently inside the center deadzone.
    #[must_use]
    pub const fn in_deadzone(&self) -> bool {
        self.in_deadzone
    }

    /// Returns the currently highlighted sector index in the active menu.
    #[must_use]
    pub const fn highlighted_index(&self) -> Option<usize> {
        self.highlighted_index
    }

    /// Returns the currently highlighted sector slot descriptor, if any.
    #[must_use]
    pub fn highlighted_sector(&self) -> Option<&WheelSectorSlot> {
        let menu_id = self.active_menu_id()?;
        let idx = self.highlighted_index?;
        self.menus.get(&menu_id)?.get(idx)
    }

    /// Returns the currently highlighted sector identifier, if any.
    #[must_use]
    pub fn highlighted_sector_id(&self) -> Option<WheelSectorId> {
        self.highlighted_sector().map(|slot| slot.id)
    }

    /// Returns how many times `sector_id` has been confirmed.
    #[must_use]
    pub fn selection_count(&self, sector_id: WheelSectorId) -> u64 {
        self.selection_counts.get(&sector_id).copied().unwrap_or(0)
    }

    /// Returns the deterministic map of historical selection counts per sector.
    #[must_use]
    pub const fn selection_counts(&self) -> &BTreeMap<WheelSectorId, u64> {
        &self.selection_counts
    }

    /// Returns the total number of confirmed leaf selections.
    #[must_use]
    pub const fn total_confirmations(&self) -> u64 {
        self.total_confirmations
    }

    /// Returns the total number of cancelled wheel sessions.
    #[must_use]
    pub const fn total_cancellations(&self) -> u64 {
        self.total_cancellations
    }

    /// Returns the most recently confirmed sector identifier, if any.
    #[must_use]
    pub const fn last_confirmed(&self) -> Option<WheelSectorId> {
        self.last_confirmed
    }

    /// Advances the selector state machine by one deterministic input frame.
    pub fn step(&mut self, input: WheelSectorInput) -> Vec<WheelSectorEvent> {
        let Some(menu_id) = self.active_menu_id() else {
            return Vec::new();
        };

        // 1. Explicit cancel closes the wheel immediately.
        if input.cancel_pressed {
            return self.close_cancel();
        }

        // 2. Back pops a submenu or cancels at root.
        if input.back_pressed {
            if self.active_stack.len() > 1 {
                let from_menu = self.active_stack.pop().unwrap_or(menu_id);
                let to_menu = self.active_menu_id().unwrap_or(WheelMenuId::ROOT);
                self.in_deadzone = true;
                self.highlighted_index = None;
                return vec![WheelSectorEvent::SubmenuExited {
                    from_menu,
                    to_menu,
                    depth: self.active_stack.len(),
                }];
            }
            return self.close_cancel();
        }

        // 3. Quick-bind shortcut directly triggers the bound slot in the active menu.
        if let Some(key) = input.quick_bind_pressed
            && let Some(slot) = self
                .menus
                .get(&menu_id)
                .and_then(|slots| slots.iter().find(|s| s.quick_bind == Some(key)).copied())
        {
            return self.trigger_slot(menu_id, slot, true, false);
        }

        let mut events = Vec::new();

        // 4. Center deadzone enter/exit hysteresis using exact i128 squared distance.
        let r_sq = squared_distance_i128(input.pointer_x_permille, input.pointer_y_permille);
        let enter_sq = squared_threshold_i128(self.config.deadzone_enter_permille);
        let exit_sq = squared_threshold_i128(self.config.deadzone_exit_permille);

        if self.in_deadzone {
            if r_sq >= exit_sq {
                self.in_deadzone = false;
                events.push(WheelSectorEvent::ExitedDeadzone { menu_id });
            }
        } else if r_sq <= enter_sq {
            self.in_deadzone = true;
            events.push(WheelSectorEvent::EnteredDeadzone { menu_id });
            if self.highlighted_index.is_some() {
                self.highlighted_index = None;
                events.push(WheelSectorEvent::HighlightChanged {
                    menu_id,
                    sector_index: None,
                    sector_id: None,
                });
            }
        }

        // 5. Sector angle mapping with pure-integer boundary hysteresis.
        if !self.in_deadzone
            && let Some(slots) = self.menus.get(&menu_id)
            && !slots.is_empty()
        {
            let angle_mdeg =
                radial_sector_atan2_mdeg(input.pointer_x_permille, input.pointer_y_permille);
            let candidate_idx = resolve_sector_with_hysteresis(
                angle_mdeg,
                slots.len(),
                self.config.start_offset_mdeg,
                self.config.sector_hysteresis_mdeg,
                self.highlighted_index,
            );
            let next_highlight =
                if self.config.skip_disabled_sectors && !slots[candidate_idx].enabled {
                    None
                } else {
                    Some(candidate_idx)
                };

            if next_highlight != self.highlighted_index {
                self.highlighted_index = next_highlight;
                let sector_id = next_highlight.map(|idx| slots[idx].id);
                events.push(WheelSectorEvent::HighlightChanged {
                    menu_id,
                    sector_index: next_highlight,
                    sector_id,
                });
            }
        }

        // 6. Confirmation or release semantics.
        let should_confirm =
            input.confirm_pressed || (input.released && self.config.confirm_on_release);
        if should_confirm {
            if self.in_deadzone {
                if input.released {
                    events.extend(self.close_cancel());
                }
            } else if let Some(slot) = self.highlighted_sector().copied() {
                events.extend(self.trigger_slot(menu_id, slot, false, input.released));
            } else if input.released {
                events.extend(self.close_cancel());
            }
        } else if input.released {
            events.extend(self.close_cancel());
        }

        events
    }

    fn trigger_slot(
        &mut self,
        menu_id: WheelMenuId,
        slot: WheelSectorSlot,
        via_quick_bind: bool,
        cancel_on_blocked: bool,
    ) -> Vec<WheelSectorEvent> {
        let mut events = Vec::new();
        if !slot.enabled {
            events.push(WheelSectorEvent::RejectedDisabled {
                menu_id,
                sector_id: slot.id,
            });
            if cancel_on_blocked {
                events.extend(self.close_cancel());
            }
            return events;
        }

        if let Some(submenu_id) = slot.submenu_id {
            if self.menus.contains_key(&submenu_id)
                && self.active_stack.len() < self.config.max_submenu_depth
            {
                self.active_stack.push(submenu_id);
                self.in_deadzone = true;
                self.highlighted_index = None;
                events.push(WheelSectorEvent::SubmenuEntered {
                    from_menu: menu_id,
                    to_menu: submenu_id,
                    depth: self.active_stack.len(),
                });
                return events;
            }
            if cancel_on_blocked {
                events.extend(self.close_cancel());
            }
            return events;
        }

        let count = self.selection_counts.entry(slot.id).or_insert(0);
        *count = count.saturating_add(1);
        self.total_confirmations = self.total_confirmations.saturating_add(1);
        self.last_confirmed = Some(slot.id);
        self.active_stack.clear();
        self.in_deadzone = true;
        self.highlighted_index = None;
        events.push(WheelSectorEvent::Confirmed {
            menu_id,
            sector_id: slot.id,
            via_quick_bind,
        });
        events
    }

    /// Clears runtime navigation state and selection history for PIE entry.
    pub fn reset_for_pie(&mut self) {
        self.active_stack.clear();
        self.in_deadzone = true;
        self.highlighted_index = None;
        self.selection_counts.clear();
        self.total_confirmations = 0;
        self.total_cancellations = 0;
        self.last_confirmed = None;
    }

    /// Computes a deterministic domain-separated BLAKE3 digest of the full selector state.
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(RADIAL_WHEEL_SECTOR_SELECTOR_STATE_HASH_DOMAIN);

        // Config
        hasher.write_bytes(&self.config.deadzone_enter_permille.to_le_bytes());
        hasher.write_bytes(&self.config.deadzone_exit_permille.to_le_bytes());
        hasher.write_u32(self.config.sector_hysteresis_mdeg);
        hasher.write_u32(self.config.start_offset_mdeg);
        hasher.write_u32(u32::from(self.config.confirm_on_release));
        hasher.write_u32(u32::from(self.config.skip_disabled_sectors));
        hasher.write_u64(self.config.max_submenu_depth as u64);

        // Registered menus (BTreeMap guarantees canonical key ordering)
        hasher.write_u64(self.menus.len() as u64);
        for (menu_id, slots) in &self.menus {
            hasher.write_u32(menu_id.0);
            hasher.write_u64(slots.len() as u64);
            for slot in slots {
                hasher.write_u32(slot.id.0);
                hasher.write_u32(u32::from(slot.enabled));
                match slot.submenu_id {
                    Some(sub) => {
                        hasher.write_u32(1);
                        hasher.write_u32(sub.0);
                    }
                    None => {
                        hasher.write_u32(0);
                        hasher.write_u32(0);
                    }
                }
                match slot.quick_bind {
                    Some(key) => {
                        hasher.write_u32(1);
                        hasher.write_u32(u32::from(key.0));
                    }
                    None => {
                        hasher.write_u32(0);
                        hasher.write_u32(0);
                    }
                }
            }
        }

        // Active navigation stack & deadzone/highlight state
        hasher.write_u64(self.active_stack.len() as u64);
        for menu_id in &self.active_stack {
            hasher.write_u32(menu_id.0);
        }
        hasher.write_u32(u32::from(self.in_deadzone));
        match self.highlighted_index {
            Some(idx) => {
                hasher.write_u32(1);
                hasher.write_u64(idx as u64);
            }
            None => {
                hasher.write_u32(0);
                hasher.write_u64(0);
            }
        }

        // Selection history counters (BTreeMap guarantees canonical key ordering)
        hasher.write_u64(self.selection_counts.len() as u64);
        for (sector_id, count) in &self.selection_counts {
            hasher.write_u32(sector_id.0);
            hasher.write_u64(*count);
        }
        hasher.write_u64(self.total_confirmations);
        hasher.write_u64(self.total_cancellations);
        match self.last_confirmed {
            Some(sector_id) => {
                hasher.write_u32(1);
                hasher.write_u32(sector_id.0);
            }
            None => {
                hasher.write_u32(0);
                hasher.write_u32(0);
            }
        }

        hasher.finalize()
    }

    /// Returns [`Self::state_hash`] formatted as a lowercase 64-character hex string.
    #[must_use]
    pub fn state_hash_hex(&self) -> String {
        hash_to_hex(&self.state_hash())
    }
}

impl PieParticipant for RadialWheelMenuSectorSelector {
    fn participant_name(&self) -> &'static str {
        RADIAL_WHEEL_SECTOR_SELECTOR_PIE_PARTICIPANT_NAME
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(RadialWheelMenuSectorSelectorPieSnapshot {
            config: self.config,
            menus: self.menus.clone(),
            active_stack: self.active_stack.clone(),
            in_deadzone: self.in_deadzone,
            highlighted_index: self.highlighted_index,
            selection_counts: self.selection_counts.clone(),
            total_confirmations: self.total_confirmations,
            total_cancellations: self.total_cancellations,
            last_confirmed: self.last_confirmed,
        });
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.config = snapshot.config;
            self.menus = snapshot.menus;
            self.active_stack = snapshot.active_stack;
            self.in_deadzone = snapshot.in_deadzone;
            self.highlighted_index = snapshot.highlighted_index;
            self.selection_counts = snapshot.selection_counts;
            self.total_confirmations = snapshot.total_confirmations;
            self.total_cancellations = snapshot.total_cancellations;
            self.last_confirmed = snapshot.last_confirmed;
        } else {
            self.reset_for_pie();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

/// Computes pure-integer clockwise azimuth in millidegrees (`0..360_000`) from `+Y` (12 o'clock).
///
/// - `(0, 1000)` -> `0` (12 o'clock)
/// - `(1000, 0)` -> `90_000` (3 o'clock)
/// - `(0, -1000)` -> `180_000` (6 o'clock)
/// - `(-1000, 0)` -> `270_000` (9 o'clock)
#[must_use]
pub fn radial_sector_atan2_mdeg(dx: i64, dy: i64) -> u32 {
    atan2_mdeg(i128::from(dx), i128::from(dy))
}

/// Normalizes an arbitrary signed angle in millidegrees into `0..360_000`.
#[must_use]
pub const fn normalize_wheel_angle_mdeg(angle_mdeg: i64) -> u32 {
    angle_mdeg.rem_euclid(WHEEL_FULL_CIRCLE_MDEG as i64) as u32
}

/// Computes the shortest unsigned angular distance in millidegrees (`0..=180_000`) between two angles.
#[must_use]
pub const fn shortest_wheel_angle_diff_mdeg(a_mdeg: u32, b_mdeg: u32) -> u32 {
    let a = a_mdeg % WHEEL_FULL_CIRCLE_MDEG;
    let b = b_mdeg % WHEEL_FULL_CIRCLE_MDEG;
    let diff = a.abs_diff(b);
    if diff > WHEEL_HALF_CIRCLE_MDEG {
        WHEEL_FULL_CIRCLE_MDEG - diff
    } else {
        diff
    }
}

#[inline]
const fn squared_distance_i128(x: i64, y: i64) -> i128 {
    let xi = x as i128;
    let yi = y as i128;
    xi * xi + yi * yi
}

#[inline]
const fn squared_threshold_i128(radius: i64) -> i128 {
    let r = radius as i128;
    r * r
}

#[inline]
const fn shortest_cyclic_dist_u64(a: u64, b: u64, period: u64) -> u64 {
    let diff = a.abs_diff(b);
    let wrap = period - diff;
    if diff < wrap { diff } else { wrap }
}

/// Resolves the sector index in `0..sector_count` using exact `sector_count`-scaled integer
/// arithmetic with boundary hysteresis around the currently highlighted sector.
#[must_use]
pub fn resolve_sector_with_hysteresis(
    angle_mdeg: u32,
    sector_count: usize,
    start_offset_mdeg: u32,
    sector_hysteresis_mdeg: u32,
    current_index: Option<usize>,
) -> usize {
    debug_assert!(sector_count >= MIN_WHEEL_SECTOR_COUNT);
    let n = sector_count as u64;
    let full_mdeg = u64::from(WHEEL_FULL_CIRCLE_MDEG);
    let half_mdeg = u64::from(WHEEL_HALF_CIRCLE_MDEG);

    let offset = u64::from(start_offset_mdeg % WHEEL_FULL_CIRCLE_MDEG);
    let rel_mdeg =
        (u64::from(angle_mdeg % WHEEL_FULL_CIRCLE_MDEG) + full_mdeg - offset) % full_mdeg;

    // Work in exact n-scaled millidegrees:
    // - Full circle = n * 360_000
    // - Each sector i has exact center = i * 360_000 and exact half-span = 180_000.
    let period = n * full_mdeg;
    let rel_scaled = rel_mdeg * n;
    let raw_idx = (((rel_scaled + half_mdeg) % period) / full_mdeg) as usize;

    let Some(cur) = current_index else {
        return raw_idx;
    };
    if cur >= sector_count || raw_idx == cur {
        return raw_idx;
    }

    // Clamp hysteresis strictly below half a sector span so opposite boundaries never overlap.
    let max_hyst_scaled = half_mdeg - 1;
    let hyst_scaled = (u64::from(sector_hysteresis_mdeg) * n).min(max_hyst_scaled);
    let cur_center_scaled = (cur as u64) * full_mdeg;
    let dist_scaled = shortest_cyclic_dist_u64(rel_scaled, cur_center_scaled, period);

    if dist_scaled <= half_mdeg + hyst_scaled {
        cur
    } else {
        raw_idx
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn four_sector_slots() -> Vec<WheelSectorSlot> {
        vec![
            WheelSectorSlot::new(WheelSectorId(10)).with_quick_bind(WheelQuickBindKey(1)),
            WheelSectorSlot::new(WheelSectorId(20)).with_quick_bind(WheelQuickBindKey(2)),
            WheelSectorSlot::new(WheelSectorId(30)).with_quick_bind(WheelQuickBindKey(3)),
            WheelSectorSlot::new(WheelSectorId(40)).with_quick_bind(WheelQuickBindKey(4)),
        ]
    }

    #[test]
    fn config_and_menu_registration_validate_bounds_and_uniqueness() {
        let bad_cfg = WheelSectorSelectorConfig {
            deadzone_enter_permille: 400,
            deadzone_exit_permille: 300,
            ..WheelSectorSelectorConfig::default()
        };
        assert!(matches!(
            RadialWheelMenuSectorSelector::new(bad_cfg),
            Err(WheelSectorSelectorError::InvalidConfig(_))
        ));

        let mut selector = RadialWheelMenuSectorSelector::with_default_config();
        // 1 sector rejected (< 2)
        assert_eq!(
            selector.register_menu(
                WheelMenuId::ROOT,
                vec![WheelSectorSlot::new(WheelSectorId(1))]
            ),
            Err(WheelSectorSelectorError::InvalidSectorCount {
                menu_id: WheelMenuId::ROOT,
                count: 1,
            })
        );
        // 17 sectors rejected (> 16)
        let too_many = (0..17u32)
            .map(|i| WheelSectorSlot::new(WheelSectorId(i)))
            .collect();
        assert_eq!(
            selector.register_menu(WheelMenuId::ROOT, too_many),
            Err(WheelSectorSelectorError::InvalidSectorCount {
                menu_id: WheelMenuId::ROOT,
                count: 17,
            })
        );
        // Duplicate sector id rejected
        assert_eq!(
            selector.register_menu(
                WheelMenuId::ROOT,
                vec![
                    WheelSectorSlot::new(WheelSectorId(5)),
                    WheelSectorSlot::new(WheelSectorId(5)),
                ]
            ),
            Err(WheelSectorSelectorError::DuplicateSectorId {
                menu_id: WheelMenuId::ROOT,
                sector_id: WheelSectorId(5),
            })
        );
        // Duplicate quick bind rejected
        assert_eq!(
            selector.register_menu(
                WheelMenuId::ROOT,
                vec![
                    WheelSectorSlot::new(WheelSectorId(1)).with_quick_bind(WheelQuickBindKey(9)),
                    WheelSectorSlot::new(WheelSectorId(2)).with_quick_bind(WheelQuickBindKey(9)),
                ]
            ),
            Err(WheelSectorSelectorError::DuplicateQuickBind {
                menu_id: WheelMenuId::ROOT,
                key: WheelQuickBindKey(9),
            })
        );
        // Valid 16-sector menu accepted
        let sixteen = (0..16u32)
            .map(|i| WheelSectorSlot::new(WheelSectorId(100 + i)))
            .collect();
        assert!(selector.register_menu(WheelMenuId::ROOT, sixteen).is_ok());
    }

    #[test]
    fn deadzone_enter_and_exit_hysteresis_prevents_center_chatter() {
        let mut selector = RadialWheelMenuSectorSelector::new(WheelSectorSelectorConfig {
            deadzone_enter_permille: 200,
            deadzone_exit_permille: 300,
            ..WheelSectorSelectorConfig::default()
        })
        .expect("valid config");
        selector
            .register_menu(WheelMenuId::ROOT, four_sector_slots())
            .expect("register root");
        selector.open(WheelMenuId::ROOT).expect("open root");
        assert!(selector.in_deadzone());

        // Radius 250 is between enter (200) and exit (300): stays in deadzone.
        let ev1 = selector.step(WheelSectorInput::pointer(0, 250));
        assert!(ev1.is_empty());
        assert!(selector.in_deadzone());
        assert_eq!(selector.highlighted_index(), None);

        // Radius 300 reaches exit threshold: exits deadzone and highlights sector 0 (+Y).
        let ev2 = selector.step(WheelSectorInput::pointer(0, 300));
        assert!(!selector.in_deadzone());
        assert_eq!(selector.highlighted_index(), Some(0));
        assert_eq!(
            ev2,
            vec![
                WheelSectorEvent::ExitedDeadzone {
                    menu_id: WheelMenuId::ROOT
                },
                WheelSectorEvent::HighlightChanged {
                    menu_id: WheelMenuId::ROOT,
                    sector_index: Some(0),
                    sector_id: Some(WheelSectorId(10)),
                },
            ]
        );

        // Radius drops to 250 (inside hysteresis band > 200): stays outside deadzone!
        let ev3 = selector.step(WheelSectorInput::pointer(0, 250));
        assert!(ev3.is_empty());
        assert!(!selector.in_deadzone());
        assert_eq!(selector.highlighted_index(), Some(0));

        // Radius drops to 200 (<= enter threshold): re-enters deadzone and clears highlight.
        let ev4 = selector.step(WheelSectorInput::pointer(0, 200));
        assert!(selector.in_deadzone());
        assert_eq!(selector.highlighted_index(), None);
        assert_eq!(
            ev4,
            vec![
                WheelSectorEvent::EnteredDeadzone {
                    menu_id: WheelMenuId::ROOT
                },
                WheelSectorEvent::HighlightChanged {
                    menu_id: WheelMenuId::ROOT,
                    sector_index: None,
                    sector_id: None,
                },
            ]
        );
    }

    #[test]
    fn sector_boundary_hysteresis_holds_selection_across_jitter_and_wraparound() {
        // 4 sectors: sector 0 centered at 0 deg (boundary at 45 deg and 315 deg).
        // Hysteresis = 10_000 mdeg (10 deg), so leaving sector 0 requires > 55 deg or < 305 deg.
        assert_eq!(
            resolve_sector_with_hysteresis(50_000, 4, 0, 10_000, Some(0)),
            0
        );
        assert_eq!(
            resolve_sector_with_hysteresis(55_000, 4, 0, 10_000, Some(0)),
            0
        );
        assert_eq!(
            resolve_sector_with_hysteresis(55_001, 4, 0, 10_000, Some(0)),
            1
        );

        // Wrap-around across 0/360 deg boundary into sector 3 (centered at 270 deg).
        assert_eq!(
            resolve_sector_with_hysteresis(310_000, 4, 0, 10_000, Some(0)),
            0
        );
        assert_eq!(
            resolve_sector_with_hysteresis(304_999, 4, 0, 10_000, Some(0)),
            3
        );

        // Non-divisible sector count (7 sectors) works cleanly without rounding drift.
        let idx = resolve_sector_with_hysteresis(0, 7, 0, 5_000, None);
        assert_eq!(idx, 0);
        // Oversized hysteresis is safely clamped strictly below half a sector.
        // At 180 deg for 7 sectors, exact half-open boundary maps to sector 4.
        assert_eq!(
            resolve_sector_with_hysteresis(180_000, 7, 0, 999_999, Some(0)),
            4
        );
    }

    #[test]
    fn disabled_sectors_respect_skip_policy_and_reject_confirmation() {
        let mut selector = RadialWheelMenuSectorSelector::with_default_config();
        let mut slots = four_sector_slots();
        slots[1].enabled = false;
        selector
            .register_menu(WheelMenuId::ROOT, slots)
            .expect("register root");
        selector.open(WheelMenuId::ROOT).expect("open root");

        // Highlight disabled sector 1 (+X / 3 o'clock) when skip_disabled_sectors = false.
        let _ = selector.step(WheelSectorInput::pointer(800, 0));
        assert_eq!(selector.highlighted_sector_id(), Some(WheelSectorId(20)));

        // Explicit confirm rejects disabled sector and keeps wheel open.
        let ev = selector.step(WheelSectorInput {
            pointer_x_permille: 800,
            pointer_y_permille: 0,
            confirm_pressed: true,
            ..WheelSectorInput::default()
        });
        assert_eq!(
            ev,
            vec![WheelSectorEvent::RejectedDisabled {
                menu_id: WheelMenuId::ROOT,
                sector_id: WheelSectorId(20),
            }]
        );
        assert!(selector.is_open());
        assert_eq!(selector.total_confirmations(), 0);

        // With skip_disabled_sectors = true, pointing at disabled sector clears highlight.
        let mut skipping = RadialWheelMenuSectorSelector::new(WheelSectorSelectorConfig {
            skip_disabled_sectors: true,
            ..WheelSectorSelectorConfig::default()
        })
        .expect("valid config");
        let mut slots2 = four_sector_slots();
        slots2[1].enabled = false;
        skipping
            .register_menu(WheelMenuId::ROOT, slots2)
            .expect("register root");
        skipping.open(WheelMenuId::ROOT).expect("open root");
        let _ = skipping.step(WheelSectorInput::pointer(800, 0));
        assert_eq!(skipping.highlighted_index(), None);
    }

    #[test]
    fn quick_bind_and_submenu_navigation_update_counts_and_back_semantics() {
        let mut selector = RadialWheelMenuSectorSelector::with_default_config();
        let sub_id = WheelMenuId::new(1);
        selector
            .register_menu(
                WheelMenuId::ROOT,
                vec![
                    WheelSectorSlot::new(WheelSectorId(10)).with_quick_bind(WheelQuickBindKey(1)),
                    WheelSectorSlot::new(WheelSectorId(20))
                        .with_submenu(sub_id)
                        .with_quick_bind(WheelQuickBindKey(2)),
                ],
            )
            .expect("register root");
        selector
            .register_menu(
                sub_id,
                vec![
                    WheelSectorSlot::new(WheelSectorId(201)).with_quick_bind(WheelQuickBindKey(7)),
                    WheelSectorSlot::new(WheelSectorId(202)),
                ],
            )
            .expect("register submenu");

        selector.open(WheelMenuId::ROOT).expect("open root");
        // Enter submenu via quick-bind 2.
        let ev_enter = selector.step(WheelSectorInput {
            quick_bind_pressed: Some(WheelQuickBindKey(2)),
            ..WheelSectorInput::default()
        });
        assert_eq!(
            ev_enter,
            vec![WheelSectorEvent::SubmenuEntered {
                from_menu: WheelMenuId::ROOT,
                to_menu: sub_id,
                depth: 2,
            }]
        );
        assert_eq!(selector.active_menu_id(), Some(sub_id));
        assert!(selector.in_deadzone());

        // Back returns to root without closing.
        let ev_back = selector.step(WheelSectorInput {
            back_pressed: true,
            ..WheelSectorInput::default()
        });
        assert_eq!(
            ev_back,
            vec![WheelSectorEvent::SubmenuExited {
                from_menu: sub_id,
                to_menu: WheelMenuId::ROOT,
                depth: 1,
            }]
        );
        assert_eq!(selector.active_menu_id(), Some(WheelMenuId::ROOT));

        // Quick-bind 1 confirms leaf sector 10 and increments count.
        let ev_confirm = selector.step(WheelSectorInput {
            quick_bind_pressed: Some(WheelQuickBindKey(1)),
            ..WheelSectorInput::default()
        });
        assert_eq!(
            ev_confirm,
            vec![WheelSectorEvent::Confirmed {
                menu_id: WheelMenuId::ROOT,
                sector_id: WheelSectorId(10),
                via_quick_bind: true,
            }]
        );
        assert!(!selector.is_open());
        assert_eq!(selector.selection_count(WheelSectorId(10)), 1);
        assert_eq!(selector.total_confirmations(), 1);
        assert_eq!(selector.last_confirmed(), Some(WheelSectorId(10)));
    }

    #[test]
    fn pie_participant_roundtrip_and_state_hash_are_bit_exact() {
        let mut selector = RadialWheelMenuSectorSelector::with_default_config();
        selector
            .register_menu(WheelMenuId::ROOT, four_sector_slots())
            .expect("register root");
        selector.open(WheelMenuId::ROOT).expect("open root");
        let _ = selector.step(WheelSectorInput::pointer(0, 900));

        assert_eq!(
            selector.participant_name(),
            RADIAL_WHEEL_SECTOR_SELECTOR_PIE_PARTICIPANT_NAME
        );
        let pre_pie_hash = PieParticipant::state_hash(&selector);
        assert_eq!(selector.state_hash_hex().len(), 64);

        selector.capture_pie_snapshot();
        selector.reset_pie_state();
        assert!(!selector.is_open());
        assert_ne!(PieParticipant::state_hash(&selector), pre_pie_hash);

        // Mutate during PIE.
        selector.open(WheelMenuId::ROOT).expect("reopen in PIE");
        let _ = selector.step(WheelSectorInput {
            pointer_x_permille: 0,
            pointer_y_permille: -900,
            released: true,
            ..WheelSectorInput::default()
        });
        assert_eq!(selector.total_confirmations(), 1);

        // Restore snapshot and verify exact hash match.
        selector.restore_pie_snapshot();
        assert_eq!(PieParticipant::state_hash(&selector), pre_pie_hash);
        assert!(selector.is_open());
        assert_eq!(selector.highlighted_sector_id(), Some(WheelSectorId(10)));
        assert_eq!(selector.total_confirmations(), 0);
    }

    #[test]
    fn angle_helpers_handle_cardinals_and_shortest_wrap_distance() {
        assert_eq!(radial_sector_atan2_mdeg(0, 1000), 0);
        assert_eq!(radial_sector_atan2_mdeg(1000, 0), 90_000);
        assert_eq!(radial_sector_atan2_mdeg(0, -1000), 180_000);
        assert_eq!(radial_sector_atan2_mdeg(-1000, 0), 270_000);
        assert_eq!(normalize_wheel_angle_mdeg(-90_000), 270_000);
        assert_eq!(normalize_wheel_angle_mdeg(720_000), 0);
        assert_eq!(shortest_wheel_angle_diff_mdeg(355_000, 5_000), 10_000);
        assert_eq!(shortest_wheel_angle_diff_mdeg(0, 180_000), 180_000);
    }
}

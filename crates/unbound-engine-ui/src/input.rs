//! 键盘与指针输入到冻结契约 [`InputState`] 的完整映射及冲刺冷却追踪。

use unbound_app::{AppKey, Modifiers};
use unbound_engine_core::{InputState, Vec2};

/// 默认冲刺冷却时长（秒）。
pub const DEFAULT_DASH_COOLDOWN_SECS: f32 = 2.0;

/// 冲刺冷却指示器快照（供 HUD 渲染使用）。
#[derive(Debug, Clone, PartialEq)]
pub struct DashCooldownHud {
    /// 冲刺是否已就绪。
    pub ready: bool,
    /// 充能完成比例（`0.0..=1.0`，`1.0` 表示就绪）。
    pub readiness_ratio: f32,
    /// 剩余冷却秒数（就绪时为 `0.0`）。
    pub remaining_secs: f32,
    /// 总冷却时长（秒）。
    pub total_secs: f32,
}

impl Default for DashCooldownHud {
    fn default() -> Self {
        Self {
            ready: true,
            readiness_ratio: 1.0,
            remaining_secs: 0.0,
            total_secs: DEFAULT_DASH_COOLDOWN_SECS,
        }
    }
}

/// 轻量冲刺冷却追踪器，支持本地步进或外部仿真同步。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DashCooldownTracker {
    remaining_secs: f32,
    total_secs: f32,
}

impl Default for DashCooldownTracker {
    fn default() -> Self {
        Self::new(DEFAULT_DASH_COOLDOWN_SECS)
    }
}

impl DashCooldownTracker {
    /// 以指定总冷却时长创建冲刺追踪器（初始状态为就绪）。
    #[must_use]
    pub const fn new(total_secs: f32) -> Self {
        let clamped_total = if total_secs > 0.05 {
            total_secs
        } else {
            DEFAULT_DASH_COOLDOWN_SECS
        };
        Self {
            remaining_secs: 0.0,
            total_secs: clamped_total,
        }
    }

    /// 尝试触发一次冲刺；若当前就绪则进入冷却并返回 `true`。
    pub fn try_trigger(&mut self) -> bool {
        if self.remaining_secs > 0.0 {
            return false;
        }
        self.remaining_secs = self.total_secs;
        true
    }

    /// 推进冷却计时。
    pub fn tick(&mut self, delta_seconds: f32) {
        if delta_seconds.is_finite() && delta_seconds > 0.0 {
            self.remaining_secs = (self.remaining_secs - delta_seconds).max(0.0);
        }
    }

    /// 重置为完全就绪状态（开局或重开时调用）。
    pub fn reset(&mut self) {
        self.remaining_secs = 0.0;
    }

    /// 直接同步来自仿真或宿主的冲刺冷却数值。
    pub fn sync(&mut self, remaining_secs: f32, total_secs: f32) {
        if total_secs.is_finite() && total_secs > 0.0 {
            self.total_secs = total_secs;
        }
        if remaining_secs.is_finite() {
            self.remaining_secs = remaining_secs.clamp(0.0, self.total_secs);
        }
    }

    /// 生成供 HUD 消费的只读冲刺指示快照。
    #[must_use]
    pub fn snapshot(&self) -> DashCooldownHud {
        let ready = self.remaining_secs <= 1e-4;
        let ratio = if self.total_secs > 0.0 {
            (1.0 - self.remaining_secs / self.total_secs).clamp(0.0, 1.0)
        } else {
            1.0
        };
        DashCooldownHud {
            ready,
            readiness_ratio: if ready { 1.0 } else { ratio },
            remaining_secs: if ready { 0.0 } else { self.remaining_secs },
            total_secs: self.total_secs,
        }
    }
}

/// 按键与指针状态到 [`InputState`] 的纯 CPU 映射器。
///
/// 支持：
/// - `WASD` 与方向键 360° 移动（斜向自动归一化）；
/// - `Space` 冲刺（同时在冻结契约中映射为 `confirm_pressed` 边沿，供仿真层与菜单确认统一消费）；
/// - `Esc` 暂停切换边沿；
/// - `1` / `2` / `3` 升级三选一快捷选卡。
#[derive(Debug, Default, Clone, Copy)]
pub struct InputMapper {
    move_left: bool,
    move_right: bool,
    move_up: bool,
    move_down: bool,
    aim_dir: Option<Vec2>,
    pending_pause: bool,
    pending_confirm: bool,
    pending_dash: bool,
    pending_card_hotkey: Option<u8>,
}

impl InputMapper {
    /// 创建默认输入映射器。
    #[must_use]
    pub const fn new() -> Self {
        Self {
            move_left: false,
            move_right: false,
            move_up: false,
            move_down: false,
            aim_dir: None,
            pending_pause: false,
            pending_confirm: false,
            pending_dash: false,
            pending_card_hotkey: None,
        }
    }

    /// 处理一条来自 `unbound-app` 的键盘按下/抬起事件。
    pub fn on_key(&mut self, key: AppKey, pressed: bool, _modifiers: Modifiers) {
        match key {
            AppKey::Left | AppKey::Character('a' | 'A') => self.move_left = pressed,
            AppKey::Right | AppKey::Character('d' | 'D') => self.move_right = pressed,
            AppKey::Up | AppKey::Character('w' | 'W') => self.move_up = pressed,
            AppKey::Down | AppKey::Character('s' | 'S') => self.move_down = pressed,
            AppKey::Escape if pressed => self.pending_pause = true,
            AppKey::Space if pressed => {
                self.pending_dash = true;
                self.pending_confirm = true;
            }
            AppKey::Enter if pressed => self.pending_confirm = true,
            AppKey::Character('1') if pressed => self.pending_card_hotkey = Some(0),
            AppKey::Character('2') if pressed => self.pending_card_hotkey = Some(1),
            AppKey::Character('3') if pressed => self.pending_card_hotkey = Some(2),
            _ => {}
        }
    }

    /// 更新当前指针推导出的归一化瞄准方向。
    pub fn set_aim_dir(&mut self, dir: Option<Vec2>) {
        self.aim_dir = dir.map(Vec2::normalize_or_zero);
    }

    /// 根据视口内指针位置与视口宽高推导相对中心的归一化瞄准方向。
    pub fn set_aim_from_viewport_cursor(
        &mut self,
        cursor_x: f32,
        cursor_y: f32,
        width: f32,
        height: f32,
    ) {
        if !cursor_x.is_finite()
            || !cursor_y.is_finite()
            || !width.is_finite()
            || !height.is_finite()
            || width <= 0.0
            || height <= 0.0
        {
            self.aim_dir = None;
            return;
        }
        let dx = cursor_x - width * 0.5;
        let dy = cursor_y - height * 0.5;
        let dir = Vec2::new(dx, dy).normalize_or_zero();
        if dir.length_squared() > 1e-6 {
            self.aim_dir = Some(dir);
        } else {
            self.aim_dir = None;
        }
    }

    /// 查询本帧是否捕获了 `Space` 冲刺按键边沿（需在 [`Self::sample_and_clear_edges`] 前读取）。
    #[must_use]
    pub const fn dash_edge_pending(&self) -> bool {
        self.pending_dash
    }

    /// 清除所有持续按住状态（如窗口失焦或进入暂停菜单时调用，防止角色漂移）。
    pub fn clear_held_keys(&mut self) {
        self.move_left = false;
        self.move_right = false;
        self.move_up = false;
        self.move_down = false;
    }

    /// 采样当前帧输入快照并自动清除一次性边沿触发标记。
    pub fn sample_and_clear_edges(&mut self) -> InputState {
        let x = (i8::from(self.move_right) - i8::from(self.move_left)) as f32;
        let y = (i8::from(self.move_down) - i8::from(self.move_up)) as f32;
        let move_axis = Vec2::new(x, y).normalize_or_zero();

        let state = InputState {
            move_axis,
            aim_dir: self.aim_dir,
            pause_pressed: self.pending_pause,
            confirm_pressed: self.pending_confirm,
            select_card_hotkey: self.pending_card_hotkey,
        };
        self.pending_pause = false;
        self.pending_confirm = false;
        self.pending_dash = false;
        self.pending_card_hotkey = None;
        state
    }
}

//! 局内外 UI 状态控制器、输入映射器与 `unbound-ui` 覆层构建契约。

use unbound_3d_ui::ViewportId;
use unbound_app::{AppKey, Modifiers, ViewBuilder};
use unbound_engine_core::{GamePhase, HudSnapshot, InputState, UiAction, Vec2};

/// 按键与指针状态到 [`InputState`] 的纯 CPU 映射器。
#[derive(Debug, Default, Clone, Copy)]
pub struct InputMapper {
    move_left: bool,
    move_right: bool,
    move_up: bool,
    move_down: bool,
    aim_dir: Option<Vec2>,
    pending_pause: bool,
    pending_confirm: bool,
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
            AppKey::Enter | AppKey::Space if pressed => self.pending_confirm = true,
            AppKey::Character('1') if pressed => self.pending_card_hotkey = Some(0),
            AppKey::Character('2') if pressed => self.pending_card_hotkey = Some(1),
            AppKey::Character('3') if pressed => self.pending_card_hotkey = Some(2),
            _ => {}
        }
    }

    /// 更新当前指针推导出的归一化瞄准方向。
    pub fn set_aim_dir(&mut self, dir: Option<Vec2>) {
        self.aim_dir = dir.map(Vec2::normalized_or_zero);
    }

    /// 清除所有持续按住状态（如窗口失焦时调用，防止角色漂移）。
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
        let move_axis = Vec2::new(x, y).normalized_or_zero();

        let state = InputState {
            move_axis,
            aim_dir: self.aim_dir,
            pause_pressed: self.pending_pause,
            confirm_pressed: self.pending_confirm,
            select_card_hotkey: self.pending_card_hotkey,
        };
        self.pending_pause = false;
        self.pending_confirm = false;
        self.pending_card_hotkey = None;
        state
    }
}

/// 根据 [`GamePhase`] 映射的 UI 界面标识。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum UiScreen {
    /// 标题主菜单。
    #[default]
    TitleMenu,
    /// 局内实时 HUD。
    ActiveHud,
    /// 升级三选一弹卡界面。
    LevelUpModal,
    /// 暂停菜单。
    PauseMenu,
    /// 胜利结算界面。
    VictorySummary,
    /// 失败结算界面。
    DefeatSummary,
}

impl UiScreen {
    /// 从权威游戏阶段映射对应界面枚举。
    #[must_use]
    pub const fn from_phase(phase: GamePhase) -> Self {
        match phase {
            GamePhase::Title => Self::TitleMenu,
            GamePhase::Playing => Self::ActiveHud,
            GamePhase::LevelUp => Self::LevelUpModal,
            GamePhase::Paused => Self::PauseMenu,
            GamePhase::Victory => Self::VictorySummary,
            GamePhase::Defeat => Self::DefeatSummary,
        }
    }
}

/// Survivor-like 局内外 UI 控制器，维护当前界面与待提交的 [`UiAction`] 队列。
#[derive(Debug)]
pub struct SurvivorUiController {
    viewport_id: ViewportId,
    screen: UiScreen,
    master_volume: f32,
    muted: bool,
    pending_actions: Vec<UiAction>,
}

impl Default for SurvivorUiController {
    fn default() -> Self {
        Self::new(ViewportId::new(1))
    }
}

impl SurvivorUiController {
    /// 为指定 3D 视口 ID 创建 UI 控制器。
    #[must_use]
    pub const fn new(viewport_id: ViewportId) -> Self {
        Self {
            viewport_id,
            screen: UiScreen::TitleMenu,
            master_volume: 0.8,
            muted: false,
            pending_actions: Vec::new(),
        }
    }

    /// 返回关联的 3D 视口 ID。
    #[must_use]
    pub const fn viewport_id(&self) -> ViewportId {
        self.viewport_id
    }

    /// 返回当前激活界面。
    #[must_use]
    pub const fn active_screen(&self) -> UiScreen {
        self.screen
    }

    /// 返回当前记录的主音量。
    #[must_use]
    pub const fn master_volume(&self) -> f32 {
        self.master_volume
    }

    /// 返回当前静音状态。
    #[must_use]
    pub const fn is_muted(&self) -> bool {
        self.muted
    }

    /// 根据最新 [`HudSnapshot`] 同步当前界面状态。
    pub fn sync_hud(&mut self, hud: &HudSnapshot) {
        self.screen = UiScreen::from_phase(hud.phase);
    }

    /// 推入一条待由仿真或宿主执行的 [`UiAction`]。
    pub fn enqueue_action(&mut self, action: UiAction) {
        match action {
            UiAction::SetMasterVolume(vol) if vol.is_finite() => {
                self.master_volume = vol.clamp(0.0, 1.0);
            }
            UiAction::ToggleMute => {
                self.muted = !self.muted;
            }
            _ => {}
        }
        self.pending_actions.push(action);
    }

    /// 根据当前界面与快捷键边沿生成对应的默认 UI 动作。
    pub fn handle_input_edges(&mut self, input: &InputState) {
        match self.screen {
            UiScreen::TitleMenu if input.confirm_pressed => {
                self.enqueue_action(UiAction::StartGame);
            }
            UiScreen::ActiveHud if input.pause_pressed => {
                self.enqueue_action(UiAction::PauseGame);
            }
            UiScreen::PauseMenu if input.pause_pressed => {
                self.enqueue_action(UiAction::ResumeGame);
            }
            UiScreen::LevelUpModal => {
                if let Some(idx) = input.select_card_hotkey
                    && idx < 3
                {
                    self.enqueue_action(UiAction::SelectUpgrade(idx as usize));
                }
            }
            UiScreen::VictorySummary | UiScreen::DefeatSummary if input.confirm_pressed => {
                self.enqueue_action(UiAction::RestartGame);
            }
            _ => {}
        }
    }

    /// 取出全部待处理动作并清空内部队列。
    pub fn drain_actions(&mut self) -> Vec<UiAction> {
        let mut out = Vec::with_capacity(self.pending_actions.len());
        out.append(&mut self.pending_actions);
        out
    }
}

/// 声明式 `unbound-ui` 局内外覆层构建器契约（由 Track C 在 Wave 2 填充完整控件树）。
pub trait UiOverlayBuilder {
    /// 根据当前界面与 [`HudSnapshot`] 向 [`ViewBuilder`] 声明覆层节点。
    fn build_overlay(&self, screen: UiScreen, hud: &HudSnapshot, view: &mut ViewBuilder<'_>);
}

#[cfg(test)]
mod tests {
    use super::{InputMapper, SurvivorUiController, UiScreen};
    use unbound_app::{AppKey, Modifiers};
    use unbound_engine_core::{GamePhase, HudSnapshot, UiAction};

    #[test]
    fn input_mapper_normalizes_diagonal_movement_and_clears_edges() {
        let mut mapper = InputMapper::new();
        let mods = Modifiers::default();
        mapper.on_key(AppKey::Character('w'), true, mods);
        mapper.on_key(AppKey::Character('d'), true, mods);
        mapper.on_key(AppKey::Escape, true, mods);
        mapper.on_key(AppKey::Character('2'), true, mods);

        let first = mapper.sample_and_clear_edges();
        assert!((first.move_axis.length() - 1.0).abs() < 1e-5);
        assert!(first.move_axis.x > 0.0 && first.move_axis.y < 0.0);
        assert!(first.pause_pressed);
        assert_eq!(first.select_card_hotkey, Some(1));

        let second = mapper.sample_and_clear_edges();
        assert!(!second.pause_pressed);
        assert_eq!(second.select_card_hotkey, None);
    }

    #[test]
    fn ui_controller_routes_phase_actions_correctly() {
        let mut ui = SurvivorUiController::default();
        assert_eq!(ui.active_screen(), UiScreen::TitleMenu);

        let mut mapper = InputMapper::new();
        mapper.on_key(AppKey::Enter, true, Modifiers::default());
        ui.handle_input_edges(&mapper.sample_and_clear_edges());
        assert_eq!(ui.drain_actions(), vec![UiAction::StartGame]);

        let hud = HudSnapshot {
            phase: GamePhase::LevelUp,
            ..HudSnapshot::default()
        };
        ui.sync_hud(&hud);
        assert_eq!(ui.active_screen(), UiScreen::LevelUpModal);

        mapper.on_key(AppKey::Character('1'), true, Modifiers::default());
        ui.handle_input_edges(&mapper.sample_and_clear_edges());
        assert_eq!(ui.drain_actions(), vec![UiAction::SelectUpgrade(0)]);
    }
}

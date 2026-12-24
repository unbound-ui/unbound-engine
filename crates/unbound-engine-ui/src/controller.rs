//! Survivor-like 局内外 UI 状态机、多语言状态与 [`UiAction`] 动作控制器。

use unbound_3d_ui::ViewportId;
use unbound_engine_core::{GamePhase, HudSnapshot, InputState, UiAction};
use unbound_i18n::Locale;

use crate::i18n::LocalePreference;
use crate::input::{DashCooldownHud, DashCooldownTracker};
use crate::overlay::resolve_widget_action;
use crate::viewmodel::{
    HudViewModel, LevelUpViewModel, PauseMenuViewModel, SummaryViewModel, TitleMenuViewModel,
    build_hud_view_model_for_locale, build_level_up_view_model_for_locale,
    build_pause_view_model_for_locale, build_summary_view_model_for_locale,
};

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

/// Survivor-like 局内外 UI 控制器，维护当前界面、语言偏好、冲刺冷却与待提交的 [`UiAction`] 队列。
#[derive(Debug)]
pub struct SurvivorUiController {
    viewport_id: ViewportId,
    screen: UiScreen,
    locale_preference: LocalePreference,
    active_locale: Locale,
    master_volume: f32,
    muted: bool,
    available_upgrade_cards: usize,
    dash_tracker: DashCooldownTracker,
    pending_actions: Vec<UiAction>,
}

impl Default for SurvivorUiController {
    fn default() -> Self {
        Self::new(ViewportId::new(1))
    }
}

impl SurvivorUiController {
    /// 为指定 3D 视口 ID 创建 UI 控制器（默认自动跟随操作系统语言）。
    #[must_use]
    pub fn new(viewport_id: ViewportId) -> Self {
        Self::with_locale_preference(viewport_id, LocalePreference::Auto)
    }

    /// 为指定 3D 视口 ID 与语言偏好创建 UI 控制器，并立即同步 `unbound-i18n` 全局语种。
    #[must_use]
    pub fn with_locale_preference(viewport_id: ViewportId, preference: LocalePreference) -> Self {
        let active_locale = preference.apply_global();
        Self {
            viewport_id,
            screen: UiScreen::TitleMenu,
            locale_preference: preference,
            active_locale,
            master_volume: 0.8,
            muted: false,
            available_upgrade_cards: 3,
            dash_tracker: DashCooldownTracker::new(crate::input::DEFAULT_DASH_COOLDOWN_SECS),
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

    /// 返回当前语言偏好设置（`Auto` 或显式语种）。
    #[must_use]
    pub const fn locale_preference(&self) -> LocalePreference {
        self.locale_preference
    }

    /// 返回当前实际生效的内置语种。
    #[must_use]
    pub const fn active_locale(&self) -> Locale {
        self.active_locale
    }

    /// 更新语言偏好并立即同步 `unbound-i18n` 全局语种，返回新激活语种。
    pub fn set_locale_preference(&mut self, preference: LocalePreference) -> Locale {
        self.locale_preference = preference;
        self.active_locale = preference.apply_global();
        self.active_locale
    }

    /// 顺次循环切换语言偏好（`Auto -> en-US -> ... -> fr-FR -> Auto`），返回新偏好与生效语种。
    pub fn cycle_locale_preference(&mut self) -> (LocalePreference, Locale) {
        let next_pref = self.locale_preference.next();
        let resolved = self.set_locale_preference(next_pref);
        (next_pref, resolved)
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

    /// 返回当前冲刺冷却 HUD 快照。
    #[must_use]
    pub fn dash_hud(&self) -> DashCooldownHud {
        self.dash_tracker.snapshot()
    }

    /// 按帧步进本地冲刺冷却计时器。
    pub fn tick_dash_cooldown(&mut self, delta_seconds: f32) {
        if self.screen == UiScreen::ActiveHud {
            self.dash_tracker.tick(delta_seconds);
        }
    }

    /// 同步来自仿真层的权威冲刺冷却时间。
    pub fn sync_dash_cooldown(&mut self, remaining_secs: f32, total_secs: f32) {
        self.dash_tracker.sync(remaining_secs, total_secs);
    }

    /// 根据最新 [`HudSnapshot`] 同步当前界面状态与待选升级卡数量。
    pub fn sync_hud(&mut self, hud: &HudSnapshot) {
        let next_screen = UiScreen::from_phase(hud.phase);
        if next_screen == UiScreen::TitleMenu && self.screen != UiScreen::TitleMenu {
            self.dash_tracker.reset();
        }
        self.screen = next_screen;
        self.available_upgrade_cards = if next_screen == UiScreen::LevelUpModal {
            hud.upgrade_cards.len().min(3)
        } else if hud.upgrade_cards.is_empty() {
            3
        } else {
            hud.upgrade_cards.len().min(3)
        };
    }

    /// 推入一条待由仿真或宿主执行的 [`UiAction`]。
    pub fn enqueue_action(&mut self, action: UiAction) {
        match action {
            UiAction::StartGame | UiAction::RestartGame => {
                self.dash_tracker.reset();
            }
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

    /// 处理界面按钮点击事件（根据稳定控件键解析并入队对应 [`UiAction`]）。
    pub fn on_widget_click(&mut self, widget_key: u64) -> Option<UiAction> {
        let action = resolve_widget_action(widget_key)?;
        if let UiAction::SelectUpgrade(idx) = action
            && (self.screen != UiScreen::LevelUpModal || idx >= self.available_upgrade_cards)
        {
            return None;
        }
        self.enqueue_action(action);
        Some(action)
    }

    /// 根据当前界面与快捷键边沿生成对应的默认 UI 动作。
    pub fn handle_input_edges(&mut self, input: &InputState) {
        match self.screen {
            UiScreen::TitleMenu if input.confirm_pressed => {
                self.enqueue_action(UiAction::StartGame);
            }
            UiScreen::ActiveHud => {
                if input.pause_pressed {
                    self.enqueue_action(UiAction::PauseGame);
                } else if input.confirm_pressed {
                    // 局内 Space 触发本地冲刺冷却指示（仿真层若同步冷却会覆盖该状态）。
                    let _ = self.dash_tracker.try_trigger();
                }
            }
            UiScreen::PauseMenu if input.pause_pressed => {
                self.enqueue_action(UiAction::ResumeGame);
            }
            UiScreen::LevelUpModal => {
                if let Some(idx) = input.select_card_hotkey
                    && usize::from(idx) < self.available_upgrade_cards
                {
                    self.enqueue_action(UiAction::SelectUpgrade(usize::from(idx)));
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

    /// 构造标题主菜单视图模型。
    #[must_use]
    pub fn build_title_view_model(&self) -> TitleMenuViewModel {
        TitleMenuViewModel::for_locale(self.active_locale, self.locale_preference)
    }

    /// 构造局内 HUD 视图模型。
    #[must_use]
    pub fn build_hud_view_model(&self, hud: &HudSnapshot) -> HudViewModel {
        build_hud_view_model_for_locale(hud, self.dash_hud(), self.active_locale)
    }

    /// 构造升级三选一弹卡视图模型。
    #[must_use]
    pub fn build_level_up_view_model(&self, hud: &HudSnapshot) -> LevelUpViewModel {
        build_level_up_view_model_for_locale(hud, self.active_locale)
    }

    /// 构造暂停菜单视图模型。
    #[must_use]
    pub fn build_pause_view_model(&self, hud: &HudSnapshot) -> PauseMenuViewModel {
        build_pause_view_model_for_locale(
            hud,
            self.master_volume,
            self.muted,
            self.active_locale,
            self.locale_preference,
        )
    }

    /// 构造胜利或死亡结算页视图模型。
    #[must_use]
    pub fn build_summary_view_model(&self, hud: &HudSnapshot) -> SummaryViewModel {
        build_summary_view_model_for_locale(hud, self.active_locale)
    }
}

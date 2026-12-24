//! `survivor-demo` 整机集成应用控制器。
//!
//! 通过 `unbound_app::prelude::Application`、`Viewport3DHostController` 与
//! `mount_viewport_3d_with_overlay` 将仿真内核、3D 批次渲染、多语言声明式 UI 覆层与
//! 程序化无头降级音频引擎完整串联为闭环可玩的 3D 第三人称幸存者 Demo。

use unbound_engine::audio::{AudioEngine, ProceduralAudioBackend};
use unbound_engine::core::{
    AudioEvent, GamePhase, GameSimulation, HudSnapshot, InputState, RenderSceneSnapshot,
    SurvivorConfig, SurvivorSimulation, UiAction,
};
use unbound_engine::gpu::ViewportId;
use unbound_engine::prelude::{
    AppContext, AppEvent, Application, Dim, DirtyFlags, EventOutcome, LocalePreference,
    RawNodeDesc, SurvivorStrings, ViewBuilder, Viewport3DDesc, ViewportBridge,
    ViewportBridgeConfig, mount_viewport_3d_with_overlay,
};
use unbound_engine::render::{BatchStats, ProceduralSceneBatcher, SceneRenderer};
use unbound_engine::ui::{
    InputMapper, SurvivorOverlayBuilder, SurvivorUiController, save_default_locale_preference,
    widget_keys,
};

/// 主窗口根容器稳定节点键。
pub const NODE_ROOT: u64 = 0x5355_5256_9000;
/// 3D 主视口稳定节点键。
pub const NODE_VIEWPORT: u64 = 0x5355_5256_9001;
/// 3D 视口覆层根容器稳定节点键。
pub const NODE_OVERLAY_ROOT: u64 = 0x5355_5256_9002;

/// 默认窗口宽度（逻辑像素）。
pub const DEFAULT_WINDOW_WIDTH: f32 = 1280.0;
/// 默认窗口高度（逻辑像素）。
pub const DEFAULT_WINDOW_HEIGHT: f32 = 720.0;

/// Survivor Demo 运行期完整状态（归属 `Application::State` 托管）。
#[derive(Debug)]
pub struct SurvivorAppState {
    /// 纯 CPU 确定性 5 分钟幸存者仿真内核。
    pub simulation: SurvivorSimulation,
    /// CPU 批次合并渲染器与平滑跟随相机。
    pub renderer: ProceduralSceneBatcher,
    /// `unbound-3d-host` 离屏 3D 视口桥接对象。
    pub bridge: ViewportBridge,
    /// 局内外 UI 控制器（界面状态机、语言偏好、冲刺指示与音量状态）。
    pub ui_controller: SurvivorUiController,
    /// 键鼠输入映射器。
    pub input_mapper: InputMapper,
    /// 程序化音频引擎（无头环境自动静默降级）。
    pub audio: AudioEngine<ProceduralAudioBackend>,
    /// 最近一帧同步的只读 HUD 快照。
    pub last_hud: HudSnapshot,
    /// 最近一帧同步的只读 3D 场景快照。
    pub last_scene: RenderSceneSnapshot,
    /// 最近一次批次合并统计摘要。
    pub last_batch_stats: BatchStats,
    /// 最近一帧执行的固定仿真步数（用于校验暂停/选卡期物理冻结）。
    pub last_steps_executed: u32,
    /// 当前窗口逻辑尺寸 `(width, height)`。
    pub viewport_size: (f32, f32),
    /// 累计已路由至音频后端的事件总数。
    pub total_audio_events_routed: u64,
    /// 是否已收到退出应用请求。
    pub quit_requested: bool,
    /// 当前窗口是否处于最小化或不可见状态。
    window_minimized: bool,
}

impl SurvivorAppState {
    /// 返回当前权威游戏阶段。
    #[must_use]
    pub fn phase(&self) -> GamePhase {
        self.simulation.phase()
    }

    /// 返回当前逻辑视口宽高比（防零与非有限值）。
    #[must_use]
    pub fn aspect_ratio(&self) -> f32 {
        let (w, h) = self.viewport_size;
        if w.is_finite() && h.is_finite() && w > 0.0 && h > 0.0 {
            w / h
        } else {
            DEFAULT_WINDOW_WIDTH / DEFAULT_WINDOW_HEIGHT
        }
    }
}

/// 3D 第三人称吸血鬼幸存者 Demo 应用入口实现。
#[derive(Debug, Clone)]
pub struct SurvivorApp {
    config: SurvivorConfig,
    bridge_config: ViewportBridgeConfig,
    force_headless_audio: bool,
    locale_preference: LocalePreference,
    persist_preferences: bool,
}

impl Default for SurvivorApp {
    fn default() -> Self {
        Self::new(SurvivorConfig::default())
    }
}

impl SurvivorApp {
    /// 以指定玩法配置创建桌面/无头自适应应用实例（默认跟随操作系统语言并启用本地偏好持久化）。
    #[must_use]
    pub fn new(config: SurvivorConfig) -> Self {
        Self {
            config,
            bridge_config: ViewportBridgeConfig::default(),
            force_headless_audio: false,
            locale_preference: LocalePreference::Auto,
            persist_preferences: true,
        }
    }

    /// 创建显式启用无头静默降级音频的测试/离线应用实例（禁用磁盘偏好写入，避免污染宿主机配置）。
    #[must_use]
    pub fn new_headless(config: SurvivorConfig) -> Self {
        Self {
            config,
            bridge_config: ViewportBridgeConfig::default(),
            force_headless_audio: true,
            locale_preference: LocalePreference::Auto,
            persist_preferences: false,
        }
    }

    /// 自定义 3D 视口桥接配置。
    #[must_use]
    pub fn with_bridge_config(mut self, bridge_config: ViewportBridgeConfig) -> Self {
        self.bridge_config = bridge_config;
        self
    }

    /// 显式指定初始语言偏好（如由启动入口从本地偏好文件恢复）。
    #[must_use]
    pub fn with_locale_preference(mut self, preference: LocalePreference) -> Self {
        self.locale_preference = preference;
        self
    }

    fn sync_audio_mixer(state: &mut SurvivorAppState) {
        let vol = state.ui_controller.master_volume();
        let muted = state.ui_controller.is_muted();
        state.audio.mixer_mut().set_master_volume(vol);
        state.audio.mixer_mut().muted = muted;
    }

    fn route_audio_events(state: &mut SurvivorAppState, events: &[AudioEvent]) {
        if events.is_empty() {
            return;
        }
        Self::sync_audio_mixer(state);
        state.audio.submit_events(events);
        state.total_audio_events_routed = state
            .total_audio_events_routed
            .saturating_add(events.len() as u64);
    }

    fn sync_ui_and_render(
        state: &mut SurvivorAppState,
        scene: RenderSceneSnapshot,
        hud: HudSnapshot,
        dt: f32,
        snap_camera: bool,
    ) {
        state.ui_controller.sync_hud(&hud);
        let (dash_rem, dash_total) = state.simulation.dash_cooldown_remaining_and_total();
        state.ui_controller.sync_dash_cooldown(dash_rem, dash_total);

        if snap_camera {
            state.renderer.camera_rig_mut().snap_to(scene.camera_target);
            state.renderer.camera_rig_mut().clear_shake();
        } else {
            state.renderer.prepare_frame(&scene, dt);
        }

        state.last_batch_stats = state
            .bridge
            .sync_renderer_buffered(&mut state.renderer, &scene);
        state.last_scene = scene;
        state.last_hud = hud;
    }

    fn apply_ui_action(state: &mut SurvivorAppState, action: UiAction, ctx: &mut AppContext) {
        match action {
            UiAction::StartGame | UiAction::RestartGame | UiAction::ReturnToTitle => {
                // 开局/重开/回主菜单时彻底清空持续按键与残余瞄准，并立即对齐相机防止跨局漂移。
                state.input_mapper.clear_held_keys();
                state.input_mapper.set_aim_dir(None);
                state.simulation.apply_action(action);
                // 立刻抽取本次状态切换产生的 UI 确认与阶段切换音频事件并同步最新快照。
                let reset_out = state.simulation.tick(0.0, &InputState::default());
                state.last_steps_executed = reset_out.steps_executed;
                Self::route_audio_events(state, &reset_out.audio_events);
                Self::sync_ui_and_render(state, reset_out.scene, reset_out.hud, 0.0, true);
                if state.simulation.phase() == GamePhase::Playing && !state.window_minimized {
                    ctx.request_animation_frame();
                }
            }
            UiAction::PauseGame => {
                state.input_mapper.clear_held_keys();
                state.simulation.apply_action(action);
                let out = state.simulation.tick(0.0, &InputState::default());
                state.last_steps_executed = out.steps_executed;
                Self::route_audio_events(state, &out.audio_events);
                Self::sync_ui_and_render(state, out.scene, out.hud, 0.0, false);
            }
            UiAction::ResumeGame | UiAction::SelectUpgrade(_) => {
                state.simulation.apply_action(action);
                let out = state.simulation.tick(0.0, &InputState::default());
                state.last_steps_executed = out.steps_executed;
                Self::route_audio_events(state, &out.audio_events);
                Self::sync_ui_and_render(state, out.scene, out.hud, 0.0, false);
                if state.simulation.phase() == GamePhase::Playing && !state.window_minimized {
                    ctx.request_animation_frame();
                }
            }
            UiAction::SetMasterVolume(_) | UiAction::ToggleMute => {
                Self::sync_audio_mixer(state);
                Self::route_audio_events(state, &[AudioEvent::UiConfirm]);
            }
            UiAction::QuitApp => {
                state.quit_requested = true;
                Self::route_audio_events(state, &[AudioEvent::UiConfirm]);
                ctx.exit_app();
            }
        }
    }

    fn drain_and_apply_ui_actions(state: &mut SurvivorAppState, ctx: &mut AppContext) -> bool {
        let actions = state.ui_controller.drain_actions();
        if actions.is_empty() {
            return false;
        }
        for action in actions {
            Self::apply_ui_action(state, action, ctx);
        }
        true
    }

    fn step_simulation_frame(state: &mut SurvivorAppState, dt: f32, ctx: &mut AppContext) {
        let safe_dt = if dt.is_finite() && dt > 0.0 {
            dt.min(0.1)
        } else {
            0.0
        };

        let raw_input = state.input_mapper.sample_and_clear_edges();
        let was_playing = state.simulation.phase() == GamePhase::Playing;

        // 离散菜单/暂停/选卡边沿统一由 UI 控制器消费并翻译为 UiAction，防止与仿真层双触发。
        state.ui_controller.handle_input_edges(&raw_input);
        let _ = Self::drain_and_apply_ui_actions(state, ctx);

        let is_playing = state.simulation.phase() == GamePhase::Playing;
        let sim_input = InputState {
            move_axis: if is_playing {
                raw_input.move_axis
            } else {
                unbound_engine::core::Vec2::ZERO
            },
            aim_dir: if is_playing { raw_input.aim_dir } else { None },
            pause_pressed: false,
            confirm_pressed: was_playing && is_playing && raw_input.confirm_pressed,
            select_card_hotkey: None,
        };

        let output = state.simulation.tick(safe_dt, &sim_input);
        if matches!(output.hud.phase, GamePhase::Victory | GamePhase::Defeat) {
            state.input_mapper.clear_held_keys();
        }
        state.last_steps_executed = output.steps_executed;
        Self::route_audio_events(state, &output.audio_events);
        Self::sync_ui_and_render(state, output.scene, output.hud, safe_dt, false);

        if state.simulation.phase() == GamePhase::Playing && !state.window_minimized {
            ctx.request_animation_frame();
        }
    }
}

impl Application for SurvivorApp {
    type State = SurvivorAppState;

    fn init(&mut self, ctx: &mut AppContext) -> Self::State {
        let bridge = ViewportBridge::new(self.bridge_config.clone());
        let viewport_id = ViewportId::new(self.bridge_config.viewport_id);
        let host_for_factory = bridge.controller().clone();
        ctx.register_viewport_pass_factory(viewport_id, move || {
            Box::new(host_for_factory.build_pass())
        });

        let simulation = SurvivorSimulation::new(self.config);
        let mut renderer = ProceduralSceneBatcher::new();
        let mut ui_controller =
            SurvivorUiController::with_locale_preference(viewport_id, self.locale_preference);
        let audio = if self.force_headless_audio {
            AudioEngine::headless_procedural()
        } else {
            AudioEngine::auto_detect_procedural()
        };

        let initial = simulation.snapshot();
        ui_controller.sync_hud(&initial.hud);
        let (dash_rem, dash_total) = simulation.dash_cooldown_remaining_and_total();
        ui_controller.sync_dash_cooldown(dash_rem, dash_total);

        renderer
            .camera_rig_mut()
            .snap_to(initial.scene.camera_target);
        let last_batch_stats = bridge.sync_renderer_buffered(&mut renderer, &initial.scene);

        ctx.request_animation_frame();

        SurvivorAppState {
            simulation,
            renderer,
            bridge,
            ui_controller,
            input_mapper: InputMapper::new(),
            audio,
            last_hud: initial.hud,
            last_scene: initial.scene,
            last_batch_stats,
            last_steps_executed: 0,
            viewport_size: (DEFAULT_WINDOW_WIDTH, DEFAULT_WINDOW_HEIGHT),
            total_audio_events_routed: 0,
            quit_requested: false,
            window_minimized: false,
        }
    }

    fn reduce(
        &mut self,
        state: &mut Self::State,
        event: AppEvent,
        ctx: &mut AppContext,
    ) -> EventOutcome {
        match event {
            AppEvent::Key {
                key,
                pressed,
                modifiers,
            } => {
                state.input_mapper.on_key(key, pressed, modifiers);
                // 菜单/暂停/选卡阶段立即消费离散快捷键，保障冻结物理期间 UI 依然零延迟响应。
                if pressed && state.simulation.phase() != GamePhase::Playing {
                    let edge_input = state.input_mapper.sample_and_clear_edges();
                    state.ui_controller.handle_input_edges(&edge_input);
                    let acted = Self::drain_and_apply_ui_actions(state, ctx);
                    if acted {
                        return EventOutcome::new(DirtyFlags::ALL);
                    }
                }
                if state.simulation.phase() == GamePhase::Playing && !state.window_minimized {
                    ctx.request_animation_frame();
                }
                EventOutcome::new(DirtyFlags::PAINT)
            }
            AppEvent::PointerMove { pos, .. } => {
                let (w, h) = state.viewport_size;
                state
                    .input_mapper
                    .set_aim_from_viewport_cursor(pos.x, pos.y, w, h);
                EventOutcome::new(DirtyFlags::NONE)
            }
            AppEvent::Click { node, .. } => {
                if node == widget_keys::BTN_CYCLE_LANGUAGE {
                    let (next_pref, _resolved) = state.ui_controller.cycle_locale_preference();
                    if self.persist_preferences {
                        let _ = save_default_locale_preference(next_pref);
                    }
                    Self::route_audio_events(state, &[AudioEvent::UiConfirm]);
                    return EventOutcome::new(DirtyFlags::ALL);
                }
                if let Some(action) = ctx.action::<UiAction>(node) {
                    state.ui_controller.enqueue_action(action);
                } else {
                    let _ = state.ui_controller.on_widget_click(node);
                }
                let acted = Self::drain_and_apply_ui_actions(state, ctx);
                if acted {
                    EventOutcome::new(DirtyFlags::ALL)
                } else {
                    EventOutcome::new(DirtyFlags::NONE)
                }
            }
            AppEvent::Resize { size } => {
                if size.x.is_finite() && size.y.is_finite() && size.x > 0.0 && size.y > 0.0 {
                    state.viewport_size = (size.x, size.y);
                }
                EventOutcome::new(DirtyFlags::ALL)
            }
            AppEvent::WindowFocused(false) => {
                state.input_mapper.clear_held_keys();
                if state.simulation.phase() == GamePhase::Playing {
                    Self::apply_ui_action(state, UiAction::PauseGame, ctx);
                    return EventOutcome::new(DirtyFlags::ALL);
                }
                EventOutcome::new(DirtyFlags::NONE)
            }
            AppEvent::WindowMinimized(minimized) => {
                state.window_minimized = minimized;
                if minimized {
                    state.input_mapper.clear_held_keys();
                    if state.simulation.phase() == GamePhase::Playing {
                        Self::apply_ui_action(state, UiAction::PauseGame, ctx);
                        return EventOutcome::new(DirtyFlags::ALL);
                    }
                } else if state.simulation.phase() == GamePhase::Playing {
                    ctx.request_animation_frame();
                }
                EventOutcome::new(DirtyFlags::NONE)
            }
            AppEvent::CloseRequested => {
                state.quit_requested = true;
                ctx.exit_app();
                EventOutcome::new(DirtyFlags::NONE)
            }
            AppEvent::Tick { dt } => {
                Self::step_simulation_frame(state, dt, ctx);
                EventOutcome::new(DirtyFlags::ALL)
            }
            _ => EventOutcome::new(DirtyFlags::NONE),
        }
    }

    fn view(&mut self, state: &Self::State, view: &mut ViewBuilder<'_>) {
        let root_desc = RawNodeDesc::container()
            .column()
            .width(Dim::percent(100.0))
            .height(Dim::percent(100.0));

        let viewport_id = state.ui_controller.viewport_id();
        let strings = SurvivorStrings::for_locale(state.ui_controller.active_locale());
        let vp_desc = Viewport3DDesc::new(viewport_id).with_alt(strings.viewport_alt);
        let vp_node_desc = RawNodeDesc::container()
            .width(Dim::percent(100.0))
            .height(Dim::percent(100.0));

        view.container(NODE_ROOT, root_desc, |root| {
            mount_viewport_3d_with_overlay(root, NODE_VIEWPORT, vp_node_desc, &vp_desc, |ov| {
                let overlay_shell = RawNodeDesc::container()
                    .absolute()
                    .width(Dim::percent(100.0))
                    .height(Dim::percent(100.0));
                ov.container(NODE_OVERLAY_ROOT, overlay_shell, |hud_layer| {
                    SurvivorOverlayBuilder::new().build_for_controller(
                        &state.ui_controller,
                        &state.last_hud,
                        hud_layer,
                    );
                });
            });
        });
    }
}

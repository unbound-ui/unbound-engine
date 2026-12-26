//! 游戏宿主入口（`run_game`）、窗口配置（[`GameWindowConfig`]）与右上角悬停极简窗口控制。
//!
//! 本模块在 `unbound-engine` 门面层固定以 [`HostProfile::BareSurface`] 装配底层 `unbound-app`，
//! 提供零桌面泄漏的开箱即用游戏窗口：
//! - 默认采用 [`GameWindowMode::BorderlessWindowed`]（无原生边框、允许四边自由缩放且不锁宽高比、
//!   不注入桌面框架默认图标、默认 `1280×720`）；
//! - 默认开启、可配置关闭的右上角小范围鼠标悬停淡出极简窗口控制（拖动 / 最小化 / 关闭），
//!   平时完全隐形零视觉遮挡，关闭后完全不挂载；
//! - 暴露帧节拍 / 垂直同步、初始光标模式、与 `cfg!(debug_assertions)` 解耦的调试工具快捷开关
//!   以及底层 [`HostCapabilities`] 覆写逃生舱；
//! - 默认崩溃治理预设对齐 [`CrashPreset::BareSurface`]。

use std::any::Any;
use std::path::PathBuf;
use std::sync::Arc;

use unbound_app::crash::{CrashPreset, CrashRuntime, CrashRuntimeBuilder};
use unbound_app::prelude::{
    Align, AppContext, AppEvent, AppIcon, Application, Dim, DirtyFlags, EventOutcome,
    ExternalDragHudContext, ExternalDragHudOverride, HostCapabilities, HostProfile, Justify,
    LayerDepth, LayerTier, LayoutQuery, LifecycleEvent, NodeFlags, PlatformError, PointerButton,
    RawNodeDesc, Rect, ScaleOsdFrame, TextStyle, Vec2, ViewBuilder, WindowCommand, WindowConfig,
    WindowedRunOptions,
};
use unbound_app::{
    CursorKind, Edges, FramePacingConfig, FrameRateCap, NodeCursorIcon, PresentSyncMode,
    run_windowed_with_options,
};

/// 游戏窗口默认标题。
pub const DEFAULT_GAME_WINDOW_TITLE: &str = "Unbound Game";
/// 游戏窗口默认逻辑宽度（16:9 基准，不锁宽高比）。
pub const DEFAULT_GAME_WINDOW_WIDTH: u32 = 1280;
/// 游戏窗口默认逻辑高度（16:9 基准，不锁宽高比）。
pub const DEFAULT_GAME_WINDOW_HEIGHT: u32 = 720;
/// 游戏窗口默认最小逻辑宽度。
pub const DEFAULT_GAME_WINDOW_MIN_WIDTH: u32 = 320;
/// 游戏窗口默认最小逻辑高度。
pub const DEFAULT_GAME_WINDOW_MIN_HEIGHT: u32 = 240;
/// 游戏宿主默认崩溃预设（关闭阻塞弹窗、剪贴板改写与 10s 看门狗，保留原生硬件守卫与黑匣子）。
pub const DEFAULT_GAME_CRASH_PRESET: CrashPreset = CrashPreset::BareSurface;

/// 右上角悬停窗口控制根胶囊节点键。
pub const GAME_HOST_CONTROLS_ROOT_KEY: u64 = 0x6761_6d65_686f_7374;
/// 右上角悬停窗口控制：拖动窗口手柄节点键。
pub const GAME_HOST_CONTROL_DRAG_KEY: u64 = 0x6761_6d65_6472_6167;
/// 右上角悬停窗口控制：最小化按钮节点键。
pub const GAME_HOST_CONTROL_MINIMIZE_KEY: u64 = 0x6761_6d65_6d69_6e00;
/// 右上角悬停窗口控制：关闭按钮节点键。
pub const GAME_HOST_CONTROL_CLOSE_KEY: u64 = 0x6761_6d65_636c_6f73;

/// 悬停控制淡入/淡出可见阈值（低于该值时完全不挂载视觉节点，保证平时零遮挡）。
const HOVER_CONTROLS_VISIBLE_EPSILON: f32 = 0.001;
/// 单个极简窗口控制按钮尺寸（逻辑像素）。
const HOVER_CONTROL_BUTTON_SIZE: f32 = 28.0;
/// 胶囊内按钮间距（逻辑像素）。
const HOVER_CONTROL_BUTTON_GAP: f32 = 4.0;
/// 胶囊水平内边距（逻辑像素）。
const HOVER_CONTROL_PILL_PAD_X: f32 = 6.0;
/// 胶囊垂直内边距（逻辑像素）。
const HOVER_CONTROL_PILL_PAD_Y: f32 = 4.0;

/// 游戏窗口展示模式。
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub enum GameWindowMode {
    /// 无原生边框小窗（默认）：`decorations = false`、默认允许四边自由缩放且不锁宽高比。
    #[default]
    BorderlessWindowed,
    /// 无边框真全屏：`decorations = false`，启动后进入系统级全屏。
    BorderlessFullscreen,
    /// 原生操作系统标题栏与边框窗口：`decorations = true`。
    Windowed,
}

impl GameWindowMode {
    /// 判断该窗口模式是否启用操作系统原生标题栏与边框。
    #[must_use]
    pub const fn uses_native_decorations(self) -> bool {
        matches!(self, Self::Windowed)
    }

    /// 判断该窗口模式是否在启动时立即进入全屏状态。
    #[must_use]
    pub const fn starts_fullscreen(self) -> bool {
        matches!(self, Self::BorderlessFullscreen)
    }
}

/// 游戏窗口初始光标模式。
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum GameCursorMode {
    /// 系统常规指针（默认）。
    #[default]
    Normal,
    /// 隐藏系统指针（适用于自绘游戏准星或沉浸式镜头控制）。
    Hidden,
    /// 十字准星指针。
    Crosshair,
    /// 自定义底层 [`CursorKind`]。
    Custom(CursorKind),
}

impl GameCursorMode {
    /// 映射为底层 `unbound-app` 的 [`CursorKind`]。
    #[must_use]
    pub const fn to_cursor_kind(self) -> CursorKind {
        match self {
            Self::Normal => CursorKind::Default,
            Self::Hidden => CursorKind::Hidden,
            Self::Crosshair => CursorKind::Crosshair,
            Self::Custom(kind) => kind,
        }
    }
}

/// 右上角小范围悬停淡出极简窗口控制配置。
///
/// 仅在鼠标进入右上角局部触发热区时淡出拖动 / 最小化 / 关闭按钮，平时完全隐形零遮挡；
/// 将 `enabled` 设为 `false` 后完全不挂载任何控制逻辑或 UI 节点。
#[derive(Copy, Clone, Debug, PartialEq)]
pub struct HoverWindowControlsConfig {
    /// 是否启用右上角悬停极简窗口控制（默认 `true`）。
    pub enabled: bool,
    /// 右上角触发热区逻辑宽度（像素）。
    pub trigger_width: f32,
    /// 右上角触发热区逻辑高度（像素）。
    pub trigger_height: f32,
    /// 控制胶囊距右边缘的逻辑像素边距。
    pub inset_right: f32,
    /// 控制胶囊距顶边缘的逻辑像素边距。
    pub inset_top: f32,
    /// 鼠标进入热区时的淡入时长（秒）。
    pub fade_in_secs: f32,
    /// 鼠标离开热区时的淡出时长（秒）。
    pub fade_out_secs: f32,
}

impl Default for HoverWindowControlsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            trigger_width: 124.0,
            trigger_height: 46.0,
            inset_right: 10.0,
            inset_top: 10.0,
            fade_in_secs: 0.12,
            fade_out_secs: 0.20,
        }
    }
}

impl HoverWindowControlsConfig {
    /// 构造完全关闭悬停窗口控制的配置。
    #[must_use]
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            ..Self::default()
        }
    }

    /// 计算给定逻辑视口尺寸下的右上角悬停触发热区矩形。
    #[must_use]
    pub fn trigger_rect(&self, viewport: Vec2) -> Rect {
        let width = self.trigger_width.max(1.0).min(viewport.x.max(1.0));
        let height = self.trigger_height.max(1.0).min(viewport.y.max(1.0));
        let x = (viewport.x - width).max(0.0);
        Rect::new(x, 0.0, width, height)
    }

    /// 计算给定逻辑视口尺寸下的极简控制胶囊矩形。
    #[must_use]
    pub fn pill_rect(&self, viewport: Vec2) -> Rect {
        let pill_w = HOVER_CONTROL_PILL_PAD_X * 2.0
            + HOVER_CONTROL_BUTTON_SIZE * 3.0
            + HOVER_CONTROL_BUTTON_GAP * 2.0;
        let pill_h = HOVER_CONTROL_PILL_PAD_Y * 2.0 + HOVER_CONTROL_BUTTON_SIZE;
        let x = (viewport.x - pill_w - self.inset_right.max(0.0)).max(0.0);
        let y = self.inset_top.max(0.0);
        Rect::new(x, y, pill_w, pill_h)
    }
}

/// 游戏专属窗口与宿主配置。
///
/// 内部固定以 [`HostProfile::BareSurface`] 装配，确保零桌面壳泄漏；
/// 支持通过 [`Self::with_debug_tools`] 在 `--release` 构建中按需开启防误触调试套件，
/// 并通过 [`Self::with_host_capabilities`] 按字段覆写底层宿主能力。
#[derive(Clone, Debug)]
pub struct GameWindowConfig {
    /// 窗口标题。
    pub title: String,
    /// 初始逻辑宽度（默认 `1280`）。
    pub width: u32,
    /// 初始逻辑高度（默认 `720`）。
    pub height: u32,
    /// 最小逻辑宽度（默认 `320`）。
    pub min_width: u32,
    /// 最小逻辑高度（默认 `240`）。
    pub min_height: u32,
    /// 是否允许用户自由拖拽缩放（默认 `true`，不锁宽高比）。
    pub resizable: bool,
    /// 窗口模式（默认 [`GameWindowMode::BorderlessWindowed`]）。
    pub mode: GameWindowMode,
    /// 可选游戏自定义图标（默认 `None`，绝不注入桌面框架默认图标）。
    pub icon: Option<AppIcon>,
    /// 右上角悬停淡出极简窗口控制配置（默认开启，可配置关闭）。
    pub hover_window_controls: HoverWindowControlsConfig,
    /// 帧节拍与垂直同步配置。
    pub frame_pacing: FramePacingConfig,
    /// 初始光标模式（默认 [`GameCursorMode::Normal`]）。
    pub initial_cursor_mode: GameCursorMode,
    /// 调试工具快捷开关（默认 `false`；不绑定 `cfg!(debug_assertions)`，Release 构建同样生效）。
    pub debug_tools: bool,
    /// 崩溃治理预设（默认 [`CrashPreset::BareSurface`]）。
    pub crash_preset: CrashPreset,
    /// 底层宿主能力矩阵（内部固定维持 `profile == HostProfile::BareSurface`）。
    host_capabilities: HostCapabilities,
}

impl Default for GameWindowConfig {
    fn default() -> Self {
        Self {
            title: DEFAULT_GAME_WINDOW_TITLE.to_owned(),
            width: DEFAULT_GAME_WINDOW_WIDTH,
            height: DEFAULT_GAME_WINDOW_HEIGHT,
            min_width: DEFAULT_GAME_WINDOW_MIN_WIDTH,
            min_height: DEFAULT_GAME_WINDOW_MIN_HEIGHT,
            resizable: true,
            mode: GameWindowMode::BorderlessWindowed,
            icon: None,
            hover_window_controls: HoverWindowControlsConfig::default(),
            frame_pacing: FramePacingConfig::default(),
            initial_cursor_mode: GameCursorMode::Normal,
            debug_tools: false,
            crash_preset: DEFAULT_GAME_CRASH_PRESET,
            host_capabilities: HostCapabilities::bare_surface(),
        }
    }
}

impl GameWindowConfig {
    /// 使用指定窗口标题构造默认游戏窗口配置。
    #[must_use]
    pub fn new(title: impl Into<String>) -> Self {
        Self {
            title: title.into(),
            ..Self::default()
        }
    }

    /// 设置窗口标题。
    #[must_use]
    pub fn with_title(mut self, title: impl Into<String>) -> Self {
        self.title = title.into();
        self
    }

    /// 设置初始逻辑窗口尺寸（最小钳制为 `1×1`）。
    #[must_use]
    pub fn with_size(mut self, width: u32, height: u32) -> Self {
        self.width = width.max(1);
        self.height = height.max(1);
        self
    }

    /// 设置最小逻辑窗口尺寸。
    #[must_use]
    pub const fn with_min_size(mut self, min_width: u32, min_height: u32) -> Self {
        self.min_width = min_width;
        self.min_height = min_height;
        self
    }

    /// 设置是否允许四边/四角自由拖拽调整窗口尺寸。
    #[must_use]
    pub const fn with_resizable(mut self, resizable: bool) -> Self {
        self.resizable = resizable;
        self
    }

    /// 设置游戏窗口展示模式（`BorderlessWindowed` / `BorderlessFullscreen` / `Windowed`）。
    #[must_use]
    pub const fn with_mode(mut self, mode: GameWindowMode) -> Self {
        self.mode = mode;
        self
    }

    /// 绑定游戏自定义应用图标。
    #[must_use]
    pub fn with_icon(mut self, icon: AppIcon) -> Self {
        self.icon = Some(icon);
        self
    }

    /// 一键开启或关闭右上角悬停淡出极简窗口控制（关闭后完全不挂载）。
    #[must_use]
    pub const fn with_hover_window_controls(mut self, enabled: bool) -> Self {
        self.hover_window_controls.enabled = enabled;
        self
    }

    /// 自定义右上角悬停淡出极简窗口控制参数。
    #[must_use]
    pub const fn with_hover_window_controls_config(
        mut self,
        config: HoverWindowControlsConfig,
    ) -> Self {
        self.hover_window_controls = config;
        self
    }

    /// 设置完整的帧节拍与呈现同步配置。
    #[must_use]
    pub const fn with_frame_pacing(mut self, frame_pacing: FramePacingConfig) -> Self {
        self.frame_pacing = frame_pacing;
        self
    }

    /// 设置交换链垂直同步 / 呈现同步策略。
    #[must_use]
    pub const fn with_present_sync_mode(mut self, present_sync_mode: PresentSyncMode) -> Self {
        self.frame_pacing.present_sync_mode = present_sync_mode;
        self
    }

    /// 快捷开关严格垂直同步（`true` 映射为 [`PresentSyncMode::StrictVSync`]，`false` 映射为 [`PresentSyncMode::Auto`]）。
    #[must_use]
    pub const fn with_vsync(mut self, enabled: bool) -> Self {
        self.frame_pacing.present_sync_mode = if enabled {
            PresentSyncMode::StrictVSync
        } else {
            PresentSyncMode::Auto
        };
        self
    }

    /// 设置常规渲染帧率上限策略。
    #[must_use]
    pub const fn with_fps_cap(mut self, base_cap: FrameRateCap) -> Self {
        self.frame_pacing.base_cap = base_cap;
        self
    }

    /// 设置窗口启动时的初始光标模式。
    #[must_use]
    pub const fn with_initial_cursor_mode(mut self, cursor_mode: GameCursorMode) -> Self {
        self.initial_cursor_mode = cursor_mode;
        self
    }

    /// 快捷开启或关闭防误触调试工具套件（`DevTools` + 统一性能浮层）。
    ///
    /// 该开关完全不依赖 `cfg!(debug_assertions)`，在 `--release` 早期发布构建中同样生效；
    /// 底层仍保持 [`HostProfile::BareSurface`]，因此遵循 `Ctrl+Shift+I/C/O` 防误触快捷键与零右键拦截契约。
    #[must_use]
    pub const fn with_debug_tools(mut self, enabled: bool) -> Self {
        self.debug_tools = enabled;
        self.host_capabilities.devtools = enabled;
        self.host_capabilities.perf_overlay = enabled;
        self
    }

    /// 覆写游戏宿主崩溃治理预设（默认 [`CrashPreset::BareSurface`]）。
    #[must_use]
    pub const fn with_crash_preset(mut self, preset: CrashPreset) -> Self {
        self.crash_preset = preset;
        self
    }

    /// 底层 [`HostCapabilities`] 覆写逃生舱。
    ///
    /// 允许在保留 [`HostProfile::BareSurface`] 身份的前提下按字段覆写底层能力
    /// （例如沙盒游戏开启 `with_platform_file_drop(true)`，或商业发行版设置
    /// `with_allow_headless_routing(false)` 与 `with_control_plane_policy(ControlPlanePolicy::Disabled)`）。
    #[must_use]
    pub fn with_host_capabilities(
        mut self,
        configure: impl FnOnce(HostCapabilities) -> HostCapabilities,
    ) -> Self {
        let mut caps = configure(self.host_capabilities);
        caps.profile = HostProfile::BareSurface;
        self.host_capabilities = caps;
        self.debug_tools = caps.devtools || caps.perf_overlay;
        self
    }

    /// 返回当前解析生效的底层 [`HostCapabilities`] 能力矩阵。
    #[must_use]
    pub const fn host_capabilities(&self) -> HostCapabilities {
        self.host_capabilities
    }

    /// 判断当前配置下是否实际挂载右上角悬停极简窗口控制。
    ///
    /// 当用户关闭 `hover_window_controls` 或选用带原生 OS 标题栏的 [`GameWindowMode::Windowed`] 时返回 `false`。
    #[must_use]
    pub const fn effective_hover_window_controls(&self) -> bool {
        self.hover_window_controls.enabled && !self.mode.uses_native_decorations()
    }

    /// 构造与当前游戏窗口配置对齐的 [`CrashRuntimeBuilder`]（默认 [`CrashPreset::BareSurface`]）。
    #[must_use]
    pub fn crash_runtime_builder(
        &self,
        app_name: impl Into<String>,
        crash_dir: impl Into<PathBuf>,
    ) -> CrashRuntimeBuilder {
        CrashRuntime::builder(app_name, crash_dir).preset(self.crash_preset)
    }

    /// 将游戏窗口配置映射为经 [`HostCapabilities`] 收敛后的原生 [`WindowConfig`]。
    ///
    /// 保证：
    /// - `BorderlessWindowed` 下 `decorations == false`、`resizable` 沿用配置（默认 `true`）、
    ///   `max_width / max_height` 保持 `None`（绝不锁死宽高比）；
    /// - `enable_file_drop` 与 `enable_a11y` 严格遵循 [`HostCapabilities`] 单调收敛规则。
    #[must_use]
    pub fn to_window_config(&self) -> WindowConfig {
        let raw = WindowConfig {
            title: self.title.clone(),
            width: self.width.max(1),
            height: self.height.max(1),
            min_width: self.min_width,
            min_height: self.min_height,
            max_width: None,
            max_height: None,
            resizable: self.resizable,
            decorations: self.mode.uses_native_decorations(),
            frame_pacing: self.frame_pacing,
            ..WindowConfig::default()
        };
        self.host_capabilities.apply_to_window_config(raw)
    }

    /// 将游戏应用与窗口配置装配为底层 [`WindowedRunOptions`]。
    #[must_use]
    pub fn into_run_options<A: Application>(self, app: A) -> WindowedRunOptions<GameHostApp<A>> {
        let host_capabilities = self.host_capabilities;
        let window_config = self.to_window_config();
        let mount_hover_controls = self.effective_hover_window_controls();
        let host_app = GameHostApp::new(
            app,
            self.mode,
            self.initial_cursor_mode,
            self.hover_window_controls,
            mount_hover_controls,
        );
        let mut options =
            WindowedRunOptions::with_capabilities(host_capabilities, window_config, host_app);
        if let Some(icon) = self.icon {
            options = options.with_app_icon(icon);
        }
        options
    }
}

/// 构造默认采用 [`CrashPreset::BareSurface`] 的游戏崩溃运行时构建器。
#[must_use]
pub fn default_game_crash_runtime_builder(
    app_name: impl Into<String>,
    crash_dir: impl Into<PathBuf>,
) -> CrashRuntimeBuilder {
    CrashRuntime::builder(app_name, crash_dir).preset(DEFAULT_GAME_CRASH_PRESET)
}

/// 启动游戏宿主窗口（内部固定以 [`HostProfile::BareSurface`] 装配）。
///
/// 相比底层 `unbound_app::run_windowed_with_*`，本入口自动套用 [`GameWindowConfig`]
/// 的无边框自由缩放、零桌面图标注入、右上角悬停极简窗口控制与初始光标/全屏策略。
pub fn run_game<A: Application + 'static>(
    app: A,
    config: GameWindowConfig,
) -> Result<(), PlatformError> {
    run_windowed_with_options(config.into_run_options(app))
}

/// 右上角悬停淡出极简窗口控制的纯状态机。
#[derive(Copy, Clone, Debug, PartialEq)]
pub struct HoverWindowControlsState {
    config: HoverWindowControlsConfig,
    mounted: bool,
    pointer_in_zone: bool,
    opacity: f32,
}

impl HoverWindowControlsState {
    /// 构造悬停窗口控制状态机（初始不透明度为 `0.0`，平时零视觉遮挡）。
    #[must_use]
    pub const fn new(config: HoverWindowControlsConfig, mounted: bool) -> Self {
        Self {
            config,
            mounted,
            pointer_in_zone: false,
            opacity: 0.0,
        }
    }

    /// 返回该控制器是否处于挂载启用状态（关闭配置或原生边框模式下返回 `false`）。
    #[must_use]
    pub const fn is_mounted(&self) -> bool {
        self.mounted
    }

    /// 返回指针当前是否位于右上角触发热区内。
    #[must_use]
    pub const fn pointer_in_zone(&self) -> bool {
        self.mounted && self.pointer_in_zone
    }

    /// 返回当前不透明度（`0.0..=1.0`）。
    #[must_use]
    pub const fn opacity(&self) -> f32 {
        if self.mounted { self.opacity } else { 0.0 }
    }

    /// 返回当前帧是否需要挂载可见控制节点（未挂载或完全透明时返回 `false`）。
    #[must_use]
    pub fn is_visible(&self) -> bool {
        self.mounted && self.opacity > HOVER_CONTROLS_VISIBLE_EPSILON
    }

    /// 返回淡入/淡出动画是否仍在进行中。
    #[must_use]
    pub fn is_animating(&self) -> bool {
        if !self.mounted {
            return false;
        }
        let target = if self.pointer_in_zone { 1.0 } else { 0.0 };
        (self.opacity - target).abs() > HOVER_CONTROLS_VISIBLE_EPSILON
    }

    /// 根据当前指针逻辑坐标更新右上角悬停热区命中状态；返回是否产生视觉/挂载状态变化。
    pub fn handle_pointer_move(&mut self, pos: Vec2, viewport: Vec2) -> bool {
        if !self.mounted {
            return false;
        }
        let rect = self.config.trigger_rect(viewport);
        let in_zone = pos.x >= rect.origin.x
            && pos.x <= rect.origin.x + rect.width()
            && pos.y >= rect.origin.y
            && pos.y <= rect.origin.y + rect.height();
        let changed = self.pointer_in_zone != in_zone;
        self.pointer_in_zone = in_zone;
        changed
    }

    /// 失焦或指针取消时立即清除悬停态，触发平滑淡出。
    pub fn clear_hover(&mut self) -> bool {
        if !self.mounted || !self.pointer_in_zone {
            return false;
        }
        self.pointer_in_zone = false;
        true
    }

    /// 按帧增量时间推进淡入/淡出不透明度；返回 `(opacity_changed, visibility_changed)`。
    pub fn step_fade(&mut self, dt_secs: f32) -> (bool, bool) {
        if !self.mounted || !dt_secs.is_finite() || dt_secs <= 0.0 {
            return (false, false);
        }
        let was_visible = self.is_visible();
        let prev = self.opacity;
        let target = if self.pointer_in_zone { 1.0 } else { 0.0 };
        let duration = if self.pointer_in_zone {
            self.config.fade_in_secs
        } else {
            self.config.fade_out_secs
        };
        if !duration.is_finite() || duration <= f32::EPSILON {
            self.opacity = target;
        } else {
            let step = (dt_secs / duration).clamp(0.0, 1.0);
            if target > self.opacity {
                self.opacity = (self.opacity + step).min(1.0);
            } else {
                self.opacity = (self.opacity - step).max(0.0);
            }
        }
        let now_visible = self.is_visible();
        let opacity_changed = (self.opacity - prev).abs() > f32::EPSILON;
        (opacity_changed, was_visible != now_visible)
    }

    /// 在给定逻辑视口内计算胶囊布局矩形。
    #[must_use]
    pub fn pill_rect(&self, viewport: Vec2) -> Rect {
        self.config.pill_rect(viewport)
    }
}

/// [`GameHostApp`] 的包装状态，持有业务应用状态与右上角悬停控制状态机。
pub struct GameHostState<S> {
    /// 内层游戏应用状态。
    pub inner: S,
    /// 右上角悬停窗口控制状态机。
    pub controls: HoverWindowControlsState,
    /// 最近一帧已知的逻辑视口尺寸（用于定位右上角控制胶囊）。
    viewport: Vec2,
}

/// 包装用户游戏 [`Application`] 的宿主适配层。
///
/// 负责在初始化阶段应用初始光标模式与全屏请求，并在启用悬停窗口控制时挂载右上角极简控制胶囊。
pub struct GameHostApp<A: Application> {
    inner: A,
    mode: GameWindowMode,
    initial_cursor_mode: GameCursorMode,
    hover_controls_config: HoverWindowControlsConfig,
    mount_hover_controls: bool,
}

impl<A: Application> GameHostApp<A> {
    /// 构造游戏宿主包装应用。
    #[must_use]
    pub const fn new(
        inner: A,
        mode: GameWindowMode,
        initial_cursor_mode: GameCursorMode,
        hover_controls_config: HoverWindowControlsConfig,
        mount_hover_controls: bool,
    ) -> Self {
        Self {
            inner,
            mode,
            initial_cursor_mode,
            hover_controls_config,
            mount_hover_controls,
        }
    }

    /// 返回是否启用了右上角悬停极简窗口控制挂载。
    #[must_use]
    pub const fn mounts_hover_controls(&self) -> bool {
        self.mount_hover_controls
    }

    /// 只读借用内层业务应用实例。
    #[must_use]
    pub const fn inner(&self) -> &A {
        &self.inner
    }

    fn emit_hover_controls(&self, state: &GameHostState<A::State>, view: &mut ViewBuilder<'_>) {
        if !state.controls.is_visible() {
            return;
        }
        let opacity = state.controls.opacity();
        let pill = state.controls.pill_rect(state.viewport);
        let z = LayerDepth::tier(LayerTier::GlobalIsland, 0);

        let container_desc = RawNodeDesc::container()
            .absolute()
            .bounds(pill.origin.x, pill.origin.y, pill.width(), pill.height())
            .z_index(z)
            .row()
            .align(Align::Center)
            .justify(Justify::Center)
            .gap(HOVER_CONTROL_BUTTON_GAP)
            .padding(Edges::xy(
                HOVER_CONTROL_PILL_PAD_X,
                HOVER_CONTROL_PILL_PAD_Y,
            ))
            .fill_rgba([18, 20, 26, 208])
            .border_rgba([255, 255, 255, 42], 1.0)
            .radius(8.0)
            .opacity(opacity)
            .stop_pointer_bubble();

        let glyph_style = TextStyle {
            font_size: 13.0,
            weight: 600,
            ..TextStyle::default()
        };

        view.container(GAME_HOST_CONTROLS_ROOT_KEY, container_desc, |ui| {
            emit_control_button(
                ui,
                GAME_HOST_CONTROL_DRAG_KEY,
                "::",
                NodeCursorIcon::Move,
                [255, 255, 255, 26],
                &glyph_style,
            );
            emit_control_button(
                ui,
                GAME_HOST_CONTROL_MINIMIZE_KEY,
                "-",
                NodeCursorIcon::Pointer,
                [255, 255, 255, 26],
                &glyph_style,
            );
            emit_control_button(
                ui,
                GAME_HOST_CONTROL_CLOSE_KEY,
                "x",
                NodeCursorIcon::Pointer,
                [214, 62, 62, 220],
                &glyph_style,
            );
        });
    }
}

fn emit_control_button(
    ui: &mut ViewBuilder<'_>,
    key: u64,
    label: &str,
    cursor_icon: NodeCursorIcon,
    hover_fill: [u8; 4],
    text_style: &TextStyle,
) {
    let hovered = ui.ctx.is_hovered(key);
    let pressed = ui.ctx.is_pressed(key);
    let fill = if pressed {
        [
            hover_fill[0],
            hover_fill[1],
            hover_fill[2],
            hover_fill[3].saturating_add(24),
        ]
    } else if hovered {
        hover_fill
    } else {
        [0, 0, 0, 0]
    };
    let btn_desc = RawNodeDesc::container()
        .width(Dim::px(HOVER_CONTROL_BUTTON_SIZE))
        .height(Dim::px(HOVER_CONTROL_BUTTON_SIZE))
        .align(Align::Center)
        .justify(Justify::Center)
        .radius(6.0)
        .fill_rgba(fill)
        .flags(NodeFlags::INTERACTIVE | NodeFlags::STOP_POINTER_BUBBLE)
        .cursor_icon(cursor_icon);
    let label_key = key ^ 0x0000_0000_0000_00ff;
    ui.container(key, btn_desc, |btn| {
        let _ = btn.text(label_key, label, text_style.clone());
    });
}

impl<A: Application> Application for GameHostApp<A> {
    type State = GameHostState<A::State>;

    fn init(&mut self, ctx: &mut AppContext) -> Self::State {
        ctx.cursor = self.initial_cursor_mode.to_cursor_kind();
        if self.mode.starts_fullscreen() {
            ctx.set_fullscreen(true);
        }
        let viewport = ctx.viewport;
        let inner = self.inner.init(ctx);
        GameHostState {
            inner,
            controls: HoverWindowControlsState::new(
                self.hover_controls_config,
                self.mount_hover_controls,
            ),
            viewport,
        }
    }

    fn reduce(
        &mut self,
        state: &mut Self::State,
        event: AppEvent,
        ctx: &mut AppContext,
    ) -> EventOutcome {
        state.viewport = ctx.viewport;
        if !state.controls.is_mounted() {
            return self.inner.reduce(&mut state.inner, event, ctx);
        }

        let mut extra_dirty = DirtyFlags::NONE;
        match &event {
            AppEvent::PointerDown {
                target: Some(GAME_HOST_CONTROL_DRAG_KEY),
                button: PointerButton::Left,
                ..
            } if state.controls.is_visible() => {
                ctx.push_window_command(WindowCommand::StartDrag);
                return EventOutcome::new(DirtyFlags::NONE);
            }
            AppEvent::Click {
                node: GAME_HOST_CONTROL_MINIMIZE_KEY,
                ..
            } if state.controls.is_visible() => {
                ctx.push_window_command(WindowCommand::Minimize);
                return EventOutcome::new(DirtyFlags::NONE);
            }
            AppEvent::Click {
                node: GAME_HOST_CONTROL_CLOSE_KEY,
                ..
            } if state.controls.is_visible() => {
                ctx.push_window_command(WindowCommand::RequestClose);
                return EventOutcome::new(DirtyFlags::NONE);
            }
            AppEvent::PointerMove { pos, .. } => {
                let changed = state.controls.handle_pointer_move(*pos, ctx.viewport);
                if changed || state.controls.is_animating() {
                    ctx.request_animation_frame();
                    extra_dirty |= DirtyFlags::PAINT;
                }
            }
            AppEvent::WindowFocused(false) | AppEvent::PointerCancel { .. } => {
                if state.controls.clear_hover() || state.controls.is_animating() {
                    ctx.request_animation_frame();
                    extra_dirty |= DirtyFlags::PAINT;
                }
            }
            AppEvent::Tick { dt } => {
                let (opacity_changed, visibility_changed) = state.controls.step_fade(*dt);
                if visibility_changed {
                    extra_dirty |= DirtyFlags::LAYOUT | DirtyFlags::PAINT;
                } else if opacity_changed {
                    extra_dirty |= DirtyFlags::PAINT;
                }
                if state.controls.is_animating() {
                    ctx.request_animation_frame();
                }
            }
            _ => {}
        }

        let mut outcome = self.inner.reduce(&mut state.inner, event, ctx);
        outcome.dirty |= extra_dirty;
        outcome
    }

    fn lifecycle(&mut self, state: &mut Self::State, event: LifecycleEvent) -> DirtyFlags {
        self.inner.lifecycle(&mut state.inner, event)
    }

    fn view(&mut self, state: &Self::State, view: &mut ViewBuilder<'_>) {
        self.inner.view(&state.inner, view);
        self.emit_hover_controls(state, view);
    }

    fn draw_scale_osd(
        &mut self,
        state: &Self::State,
        frame: &ScaleOsdFrame,
        view: &mut ViewBuilder<'_>,
    ) -> bool {
        self.inner.draw_scale_osd(&state.inner, frame, view)
    }

    fn override_external_drag_hud(
        &mut self,
        state: &Self::State,
        hud_ctx: &ExternalDragHudContext<'_>,
    ) -> ExternalDragHudOverride {
        self.inner.override_external_drag_hud(&state.inner, hud_ctx)
    }

    fn on_after_layout(
        &mut self,
        state: &mut Self::State,
        layout: &LayoutQuery<'_>,
        ctx: &mut AppContext,
    ) -> DirtyFlags {
        self.inner.on_after_layout(&mut state.inner, layout, ctx)
    }

    fn snapshot_state(&self, state: &Self::State) -> Option<Arc<dyn Any>> {
        self.inner.snapshot_state(&state.inner)
    }

    fn restore_state(&mut self, state: &mut Self::State, snapshot: &dyn Any) {
        self.inner.restore_state(&mut state.inner, snapshot);
    }

    fn on_app_exit(&mut self, state: &mut Self::State, ctx: &mut AppContext) {
        self.inner.on_app_exit(&mut state.inner, ctx);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use unbound_app::ControlPlanePolicy;
    use unbound_app::prelude::{AppRuntime, HeadlessTestHarness};

    #[derive(Default)]
    struct ProbeGameApp {
        clicks_received: usize,
        pointer_downs_received: usize,
    }

    impl Application for ProbeGameApp {
        type State = ();

        fn init(&mut self, _ctx: &mut AppContext) -> Self::State {}

        fn reduce(
            &mut self,
            _state: &mut Self::State,
            event: AppEvent,
            _ctx: &mut AppContext,
        ) -> EventOutcome {
            match event {
                AppEvent::Click { .. } => self.clicks_received += 1,
                AppEvent::PointerDown { .. } => self.pointer_downs_received += 1,
                _ => {}
            }
            EventOutcome::new(DirtyFlags::NONE)
        }

        fn view(&mut self, _state: &Self::State, _view: &mut ViewBuilder<'_>) {}
    }

    #[test]
    fn default_game_window_config_binds_bare_surface_and_borderless_resizable() {
        let cfg = GameWindowConfig::default();
        assert_eq!(cfg.title, DEFAULT_GAME_WINDOW_TITLE);
        assert_eq!(cfg.width, 1280);
        assert_eq!(cfg.height, 720);
        assert!(cfg.resizable);
        assert_eq!(cfg.mode, GameWindowMode::BorderlessWindowed);
        assert!(cfg.icon.is_none());
        assert!(cfg.hover_window_controls.enabled);
        assert!(cfg.effective_hover_window_controls());
        assert_eq!(cfg.initial_cursor_mode, GameCursorMode::Normal);
        assert!(!cfg.debug_tools);
        assert_eq!(cfg.crash_preset, CrashPreset::BareSurface);

        let caps = cfg.host_capabilities();
        assert_eq!(caps, HostCapabilities::bare_surface());
        assert_eq!(caps.profile, HostProfile::BareSurface);
        assert!(!caps.devtools);
        assert!(!caps.perf_overlay);
        assert!(!caps.default_window_icon);
        assert!(!caps.platform_file_drop);
        assert!(!caps.platform_a11y);
        assert!(caps.allow_headless_routing);
        assert_eq!(caps.control_plane_policy, ControlPlanePolicy::Auto);

        let win = cfg.to_window_config();
        assert!(!win.decorations);
        assert!(win.resizable);
        assert_eq!(win.width, 1280);
        assert_eq!(win.height, 720);
        assert!(win.max_width.is_none());
        assert!(win.max_height.is_none());
        assert!(!win.enable_file_drop);
        assert!(!win.enable_a11y);
    }

    #[test]
    fn game_window_modes_map_decorations_and_hover_controls() {
        let borderless = GameWindowConfig::new("Borderless");
        assert!(!borderless.to_window_config().decorations);
        assert!(!borderless.mode.starts_fullscreen());
        assert!(borderless.effective_hover_window_controls());

        let fullscreen =
            GameWindowConfig::new("Fullscreen").with_mode(GameWindowMode::BorderlessFullscreen);
        assert!(!fullscreen.to_window_config().decorations);
        assert!(fullscreen.mode.starts_fullscreen());
        assert!(fullscreen.effective_hover_window_controls());

        let windowed = GameWindowConfig::new("Windowed").with_mode(GameWindowMode::Windowed);
        assert!(windowed.to_window_config().decorations);
        assert!(!windowed.mode.starts_fullscreen());
        assert!(!windowed.effective_hover_window_controls());

        let disabled_controls =
            GameWindowConfig::new("NoControls").with_hover_window_controls(false);
        assert!(!disabled_controls.effective_hover_window_controls());
    }

    #[test]
    fn debug_tools_frame_pacing_cursor_and_capabilities_escape_hatch() {
        let cfg = GameWindowConfig::new("EarlyRelease")
            .with_size(1920, 1080)
            .with_vsync(true)
            .with_fps_cap(FrameRateCap::Fixed(144))
            .with_initial_cursor_mode(GameCursorMode::Hidden)
            .with_debug_tools(true)
            .with_host_capabilities(|caps| {
                caps.with_platform_file_drop(true)
                    .with_allow_headless_routing(false)
                    .with_control_plane_policy(ControlPlanePolicy::Disabled)
            });

        assert!(cfg.debug_tools);
        assert_eq!(cfg.initial_cursor_mode.to_cursor_kind(), CursorKind::Hidden);
        let caps = cfg.host_capabilities();
        assert_eq!(caps.profile, HostProfile::BareSurface);
        assert!(caps.devtools);
        assert!(caps.perf_overlay);
        assert!(caps.platform_file_drop);
        assert!(!caps.allow_headless_routing);
        assert_eq!(caps.control_plane_policy, ControlPlanePolicy::Disabled);

        let win = cfg.to_window_config();
        assert_eq!(win.width, 1920);
        assert_eq!(win.height, 1080);
        assert_eq!(
            win.frame_pacing.present_sync_mode,
            PresentSyncMode::StrictVSync
        );
        assert_eq!(win.frame_pacing.base_cap, FrameRateCap::Fixed(144));
        assert!(win.enable_file_drop);
        assert!(!win.enable_a11y);
    }

    #[test]
    fn host_capabilities_escape_hatch_cannot_degrade_profile_to_desktop() {
        let cfg = GameWindowConfig::new("Guard")
            .with_host_capabilities(|_| HostCapabilities::desktop_app());
        assert_eq!(cfg.host_capabilities().profile, HostProfile::BareSurface);
    }

    #[test]
    fn hover_controls_stay_invisible_at_rest_and_fade_on_top_right_hover() {
        let viewport = Vec2::new(1280.0, 720.0);
        let mut ctrl = HoverWindowControlsState::new(HoverWindowControlsConfig::default(), true);
        assert!(ctrl.is_mounted());
        assert!(!ctrl.is_visible());
        assert_eq!(ctrl.opacity(), 0.0);

        // 指针位于游戏画布中央时保持完全隐形
        ctrl.handle_pointer_move(Vec2::new(640.0, 360.0), viewport);
        let (changed, vis_changed) = ctrl.step_fade(0.2);
        assert!(!changed);
        assert!(!vis_changed);
        assert!(!ctrl.is_visible());

        // 指针进入右上角触发热区后淡入显示
        assert!(ctrl.handle_pointer_move(Vec2::new(1240.0, 18.0), viewport));
        assert!(ctrl.pointer_in_zone());
        let (changed, vis_changed) = ctrl.step_fade(0.06);
        assert!(changed);
        assert!(vis_changed);
        assert!(ctrl.is_visible());
        assert!(ctrl.opacity() > 0.0 && ctrl.opacity() < 1.0);
        let _ = ctrl.step_fade(0.2);
        assert!((ctrl.opacity() - 1.0).abs() <= f32::EPSILON);

        // 指针离开热区后淡出至完全隐形
        assert!(ctrl.handle_pointer_move(Vec2::new(400.0, 400.0), viewport));
        let _ = ctrl.step_fade(0.5);
        assert!(!ctrl.is_visible());
        assert_eq!(ctrl.opacity(), 0.0);
    }

    #[test]
    fn disabled_hover_controls_never_mount_in_headless_view() {
        let cfg = GameWindowConfig::new("NoHoverControls").with_hover_window_controls(false);
        let options = cfg.into_run_options(ProbeGameApp::default());
        assert!(!options.app.mounts_hover_controls());

        let mut harness = HeadlessTestHarness::new(options.app, 1280, 720);
        let _ = harness.step_frame(1.0 / 60.0);
        harness.runtime_mut().dispatch(AppEvent::PointerMove {
            pos: Vec2::new(1240.0, 16.0),
            hovered: None,
        });
        let _ = harness.step_frame(0.25);
        assert!(
            harness
                .runtime_mut()
                .widget_rect(GAME_HOST_CONTROLS_ROOT_KEY)
                .is_none(),
            "hover controls must not mount when disabled"
        );
    }

    #[test]
    fn enabled_hover_controls_mount_on_hover_and_emit_window_commands() {
        let cfg = GameWindowConfig::new("WithHoverControls");
        let options = cfg.into_run_options(ProbeGameApp::default());
        assert!(options.app.mounts_hover_controls());

        let mut runtime = AppRuntime::with_host_capabilities(
            options.app,
            Vec2::new(1280.0, 720.0),
            options.host_capabilities,
        );
        let _ = runtime.frame(1.0 / 60.0);
        // 初始状态未悬停，控制胶囊零挂载
        assert!(runtime.widget_rect(GAME_HOST_CONTROLS_ROOT_KEY).is_none());

        // 移入右上角热区并推进淡入帧，控制胶囊出现
        runtime.dispatch(AppEvent::PointerMove {
            pos: Vec2::new(1240.0, 18.0),
            hovered: None,
        });
        let _ = runtime.tick(0.2);
        let _ = runtime.frame(0.2);
        assert!(
            runtime.widget_rect(GAME_HOST_CONTROLS_ROOT_KEY).is_some(),
            "hover controls pill should mount when pointer hovers top-right corner"
        );

        // 点击拖动 / 最小化 / 关闭按钮仅触发 WindowCommand 且绝不穿透给游戏应用
        runtime.dispatch(AppEvent::PointerDown {
            pos: Vec2::new(1180.0, 20.0),
            target: Some(GAME_HOST_CONTROL_DRAG_KEY),
            button: PointerButton::Left,
            click_count: 1,
        });
        runtime.dispatch(AppEvent::Click {
            node: GAME_HOST_CONTROL_MINIMIZE_KEY,
            pos: Vec2::new(1210.0, 20.0),
            count: 1,
        });
        runtime.dispatch(AppEvent::Click {
            node: GAME_HOST_CONTROL_CLOSE_KEY,
            pos: Vec2::new(1245.0, 20.0),
            count: 1,
        });

        let commands = runtime.drain_window_commands();
        assert!(
            commands
                .iter()
                .any(|c| matches!(c, WindowCommand::StartDrag))
        );
        assert!(
            commands
                .iter()
                .any(|c| matches!(c, WindowCommand::Minimize))
        );
        assert!(
            commands
                .iter()
                .any(|c| matches!(c, WindowCommand::RequestClose))
        );
        assert_eq!(runtime.app().inner().clicks_received, 0);
        assert_eq!(runtime.app().inner().pointer_downs_received, 0);
    }

    #[test]
    fn default_crash_preset_is_bare_surface() {
        let policy = DEFAULT_GAME_CRASH_PRESET.default_policy();
        assert!(!policy.interactive_dialog);
        assert!(!policy.copy_to_clipboard);
        assert!(!policy.include_full_memory_dump);
        assert!(policy.native_guard);
        assert!(policy.watchdog_threshold.is_none());

        let _builder = default_game_crash_runtime_builder("game-test", std::env::temp_dir());
    }
}

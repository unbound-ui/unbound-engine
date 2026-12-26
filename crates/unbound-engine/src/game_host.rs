use std::any::Any;
use std::error::Error;
use std::ffi::OsString;
use std::fmt;
#[cfg(any(feature = "live-ctl", feature = "debug-overlay", feature = "editor"))]
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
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
#[cfg(any(feature = "live-ctl", feature = "debug-overlay", feature = "editor"))]
use unbound_engine_core::EngineApp;
use unbound_engine_core::LayeredWorldHash;
use unbound_engine_input::ReplayHeader;

use crate::crash_blackbox::{
    CrashBlackboxConfig, CrashBlackboxRecorder, DEFAULT_CRASH_BLACKBOX_CHECKPOINT_INTERVAL,
    attach_blackbox_to_crash_runtime,
};

pub const DEFAULT_GAME_WINDOW_TITLE: &str = "Unbound Game";
pub const DEFAULT_GAME_WINDOW_WIDTH: u32 = 1280;
pub const DEFAULT_GAME_WINDOW_HEIGHT: u32 = 720;
pub const DEFAULT_GAME_WINDOW_MIN_WIDTH: u32 = 320;
pub const DEFAULT_GAME_WINDOW_MIN_HEIGHT: u32 = 240;
pub const DEFAULT_GAME_CRASH_PRESET: CrashPreset = CrashPreset::BareSurface;
pub const DEFAULT_GAME_CRASH_DIR_ENV: &str = "UNBOUND_CRASH_DIR";
pub const DEBUG_OVERLAY_ENV: &str = "UNBOUND_DEBUG_OVERLAY";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DebugOverlayEnvError {
    InvalidValue { raw: String },
    NotUnicode(OsString),
}

impl fmt::Display for DebugOverlayEnvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidValue { raw } => write!(
                f,
                "invalid {DEBUG_OVERLAY_ENV} value `{raw}`: expected one of `0`, `1`, `false`, or `true`"
            ),
            Self::NotUnicode(raw) => write!(
                f,
                "non-UTF-8 {DEBUG_OVERLAY_ENV} value `{}`: expected one of `0`, `1`, `false`, or `true`",
                raw.to_string_lossy()
            ),
        }
    }
}

impl Error for DebugOverlayEnvError {}

pub fn parse_debug_overlay_env(raw: Option<&str>) -> Result<bool, DebugOverlayEnvError> {
    match raw {
        None | Some("0" | "false") => Ok(false),
        Some("1" | "true") => Ok(true),
        Some(other) => Err(DebugOverlayEnvError::InvalidValue {
            raw: other.to_owned(),
        }),
    }
}

#[cfg(any(feature = "live-ctl", feature = "debug-overlay", feature = "editor"))]
pub const LIVE_CTL_ADDR_ENV: &str = "UNBOUND_LIVE_CTL_ADDR";

#[cfg(any(feature = "live-ctl", feature = "debug-overlay", feature = "editor"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LiveCtlEnvError {
    InvalidAddr { raw: String },
    NonLoopbackAddr { addr: SocketAddr },
    NotUnicode(OsString),
}

#[cfg(any(feature = "live-ctl", feature = "debug-overlay", feature = "editor"))]
impl fmt::Display for LiveCtlEnvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidAddr { raw } => write!(
                f,
                "invalid {LIVE_CTL_ADDR_ENV} value `{raw}`: expected loopback socket address like `127.0.0.1:0` or `127.0.0.1:9455`"
            ),
            Self::NonLoopbackAddr { addr } => write!(
                f,
                "refusing non-loopback {LIVE_CTL_ADDR_ENV} address `{addr}`: only loopback addresses are permitted"
            ),
            Self::NotUnicode(raw) => write!(
                f,
                "non-UTF-8 {LIVE_CTL_ADDR_ENV} value `{}`: expected loopback socket address",
                raw.to_string_lossy()
            ),
        }
    }
}

#[cfg(any(feature = "live-ctl", feature = "debug-overlay", feature = "editor"))]
impl Error for LiveCtlEnvError {}

#[cfg(any(feature = "live-ctl", feature = "debug-overlay", feature = "editor"))]
pub fn parse_live_ctl_addr_env(raw: Option<&str>) -> Result<Option<SocketAddr>, LiveCtlEnvError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    if raw.is_empty() {
        return Ok(None);
    }
    let addr: SocketAddr = raw.parse().map_err(|_| LiveCtlEnvError::InvalidAddr {
        raw: raw.to_owned(),
    })?;
    if !addr.ip().is_loopback() {
        return Err(LiveCtlEnvError::NonLoopbackAddr { addr });
    }
    Ok(Some(addr))
}

#[cfg(any(feature = "live-ctl", feature = "debug-overlay", feature = "editor"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GameLiveCtlConfig {
    pub bind_addr: SocketAddr,
    pub dispatcher_config: unbound_engine_inspector::LiveCtlConfig,
    pub max_frame_bytes: usize,
}

#[cfg(any(feature = "live-ctl", feature = "debug-overlay", feature = "editor"))]
impl Default for GameLiveCtlConfig {
    fn default() -> Self {
        Self::ephemeral()
    }
}

#[cfg(any(feature = "live-ctl", feature = "debug-overlay", feature = "editor"))]
impl GameLiveCtlConfig {
    #[must_use]
    pub fn new(bind_addr: SocketAddr) -> Self {
        Self {
            bind_addr,
            dispatcher_config: unbound_engine_inspector::LiveCtlConfig::default(),
            max_frame_bytes: unbound_engine_inspector::DEFAULT_MAX_FRAME_BYTES,
        }
    }

    #[must_use]
    pub fn ephemeral() -> Self {
        Self::on_port(0)
    }

    #[must_use]
    pub fn on_port(port: u16) -> Self {
        Self::new(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port))
    }

    #[must_use]
    pub const fn with_dispatcher_config(
        mut self,
        dispatcher_config: unbound_engine_inspector::LiveCtlConfig,
    ) -> Self {
        self.dispatcher_config = dispatcher_config;
        self
    }

    #[must_use]
    pub fn with_max_frame_bytes(mut self, max_frame_bytes: usize) -> Self {
        self.max_frame_bytes = max_frame_bytes.max(1);
        self
    }
}

#[cfg(any(feature = "live-ctl", feature = "debug-overlay", feature = "editor"))]
#[derive(Debug)]
pub struct LiveCtlHostBridge {
    server: unbound_engine_inspector::live_ctl::LoopbackCtlServer,
    dispatcher: unbound_engine_inspector::LiveCtlDispatcher,
    last_synced_tick: Option<u64>,
}

#[cfg(any(feature = "live-ctl", feature = "debug-overlay", feature = "editor"))]
impl LiveCtlHostBridge {
    pub fn bind(
        config: &GameLiveCtlConfig,
        inspector: unbound_engine_inspector::HeadlessInspector,
    ) -> Result<Self, unbound_engine_inspector::CtlError> {
        let codec = unbound_engine_inspector::NdjsonCodec::with_max_frame_bytes(
            config.max_frame_bytes.max(1),
        );
        let server = unbound_engine_inspector::live_ctl::LoopbackCtlServer::bind(config.bind_addr)?
            .with_codec(codec);
        let dispatcher = unbound_engine_inspector::LiveCtlDispatcher::with_config(
            inspector,
            config.dispatcher_config,
        );
        Ok(Self {
            server,
            dispatcher,
            last_synced_tick: None,
        })
    }

    pub fn bind_ephemeral(
        inspector: unbound_engine_inspector::HeadlessInspector,
    ) -> Result<Self, unbound_engine_inspector::CtlError> {
        Self::bind(&GameLiveCtlConfig::ephemeral(), inspector)
    }

    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.server.local_addr()
    }

    #[must_use]
    pub fn active_client_count(&self) -> usize {
        self.server.active_client_count()
    }

    #[must_use]
    pub const fn dispatcher(&self) -> &unbound_engine_inspector::LiveCtlDispatcher {
        &self.dispatcher
    }

    #[must_use]
    pub fn dispatcher_mut(&mut self) -> &mut unbound_engine_inspector::LiveCtlDispatcher {
        &mut self.dispatcher
    }

    pub fn poll_and_pump(
        &mut self,
        app: &mut EngineApp,
    ) -> Result<usize, unbound_engine_inspector::CtlError> {
        let current_tick = app.tick();
        if self.last_synced_tick != Some(current_tick) || self.server.active_client_count() > 0 {
            crate::assembly::sync_live_ctl_subsystems(app, &mut self.dispatcher);
            self.last_synced_tick = Some(current_tick);
        }
        let processed = self.server.poll_and_pump(&mut self.dispatcher, app)?;
        if processed > 0 {
            crate::assembly::sync_live_ctl_subsystems(app, &mut self.dispatcher);
            self.last_synced_tick = Some(app.tick());
        }
        Ok(processed)
    }
}

pub const GAME_HOST_CONTROLS_ROOT_KEY: u64 = 0x6761_6d65_686f_7374;
pub const GAME_HOST_CONTROL_DRAG_KEY: u64 = 0x6761_6d65_6472_6167;
pub const GAME_HOST_CONTROL_MINIMIZE_KEY: u64 = 0x6761_6d65_6d69_6e00;
pub const GAME_HOST_CONTROL_CLOSE_KEY: u64 = 0x6761_6d65_636c_6f73;

const HOVER_CONTROLS_VISIBLE_EPSILON: f32 = 0.001;
const HOVER_CONTROL_BUTTON_SIZE: f32 = 28.0;
const HOVER_CONTROL_BUTTON_GAP: f32 = 4.0;
const HOVER_CONTROL_PILL_PAD_X: f32 = 6.0;
const HOVER_CONTROL_PILL_PAD_Y: f32 = 4.0;

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub enum GameWindowMode {
    #[default]
    BorderlessWindowed,
    BorderlessFullscreen,
    Windowed,
}

impl GameWindowMode {
    #[must_use]
    pub const fn uses_native_decorations(self) -> bool {
        matches!(self, Self::Windowed)
    }

    #[must_use]
    pub const fn starts_fullscreen(self) -> bool {
        matches!(self, Self::BorderlessFullscreen)
    }
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum GameCursorMode {
    #[default]
    Normal,
    Hidden,
    Crosshair,
    Custom(CursorKind),
}

impl GameCursorMode {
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

#[derive(Copy, Clone, Debug, PartialEq)]
pub struct HoverWindowControlsConfig {
    pub enabled: bool,
    pub trigger_width: f32,
    pub trigger_height: f32,
    pub inset_right: f32,
    pub inset_top: f32,
    pub fade_in_secs: f32,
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
    #[must_use]
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            ..Self::default()
        }
    }

    #[must_use]
    pub fn trigger_rect(&self, viewport: Vec2) -> Rect {
        let width = self.trigger_width.max(1.0).min(viewport.x.max(1.0));
        let height = self.trigger_height.max(1.0).min(viewport.y.max(1.0));
        let x = (viewport.x - width).max(0.0);
        Rect::new(x, 0.0, width, height)
    }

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

#[derive(Clone, Debug)]
pub struct GameWindowConfig {
    pub title: String,
    pub width: u32,
    pub height: u32,
    pub min_width: u32,
    pub min_height: u32,
    pub resizable: bool,
    pub mode: GameWindowMode,
    pub icon: Option<AppIcon>,
    pub hover_window_controls: HoverWindowControlsConfig,
    pub frame_pacing: FramePacingConfig,
    pub initial_cursor_mode: GameCursorMode,
    pub debug_tools: bool,
    pub crash_preset: CrashPreset,
    pub crash_dir: Option<PathBuf>,
    pub auto_install_crash_runtime: bool,
    pub crash_blackbox_enabled: bool,
    pub crash_blackbox: Option<CrashBlackboxConfig>,
    crash_blackbox_recorder: Option<Arc<CrashBlackboxRecorder>>,
    #[cfg(any(feature = "live-ctl", feature = "debug-overlay", feature = "editor"))]
    pub live_ctl: Option<GameLiveCtlConfig>,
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
            crash_dir: None,
            auto_install_crash_runtime: true,
            crash_blackbox_enabled: true,
            crash_blackbox: None,
            crash_blackbox_recorder: None,
            #[cfg(any(feature = "live-ctl", feature = "debug-overlay", feature = "editor"))]
            live_ctl: None,
            host_capabilities: HostCapabilities::bare_surface(),
        }
    }
}

impl GameWindowConfig {
    #[must_use]
    pub fn new(title: impl Into<String>) -> Self {
        Self {
            title: title.into(),
            ..Self::default()
        }
    }

    #[must_use]
    pub fn with_title(mut self, title: impl Into<String>) -> Self {
        self.title = title.into();
        self
    }

    #[must_use]
    pub fn with_size(mut self, width: u32, height: u32) -> Self {
        self.width = width.max(1);
        self.height = height.max(1);
        self
    }

    #[must_use]
    pub const fn with_min_size(mut self, min_width: u32, min_height: u32) -> Self {
        self.min_width = min_width;
        self.min_height = min_height;
        self
    }

    #[must_use]
    pub const fn with_resizable(mut self, resizable: bool) -> Self {
        self.resizable = resizable;
        self
    }

    #[must_use]
    pub const fn with_mode(mut self, mode: GameWindowMode) -> Self {
        self.mode = mode;
        self
    }

    #[must_use]
    pub fn with_icon(mut self, icon: AppIcon) -> Self {
        self.icon = Some(icon);
        self
    }

    #[must_use]
    pub const fn with_hover_window_controls(mut self, enabled: bool) -> Self {
        self.hover_window_controls.enabled = enabled;
        self
    }

    #[must_use]
    pub const fn with_hover_window_controls_config(
        mut self,
        config: HoverWindowControlsConfig,
    ) -> Self {
        self.hover_window_controls = config;
        self
    }

    #[must_use]
    pub const fn with_frame_pacing(mut self, frame_pacing: FramePacingConfig) -> Self {
        self.frame_pacing = frame_pacing;
        self
    }

    #[must_use]
    pub const fn with_present_sync_mode(mut self, present_sync_mode: PresentSyncMode) -> Self {
        self.frame_pacing.present_sync_mode = present_sync_mode;
        self
    }

    #[must_use]
    pub const fn with_vsync(mut self, enabled: bool) -> Self {
        self.frame_pacing.present_sync_mode = if enabled {
            PresentSyncMode::StrictVSync
        } else {
            PresentSyncMode::Auto
        };
        self
    }

    #[must_use]
    pub const fn with_fps_cap(mut self, base_cap: FrameRateCap) -> Self {
        self.frame_pacing.base_cap = base_cap;
        self
    }

    #[must_use]
    pub const fn with_initial_cursor_mode(mut self, cursor_mode: GameCursorMode) -> Self {
        self.initial_cursor_mode = cursor_mode;
        self
    }

    #[must_use]
    pub const fn with_debug_tools(mut self, enabled: bool) -> Self {
        self.debug_tools = enabled;
        self.host_capabilities.devtools = enabled;
        self.host_capabilities.perf_overlay = enabled;
        self
    }

    pub fn with_debug_overlay_from_env(self) -> Result<Self, DebugOverlayEnvError> {
        let enabled = match std::env::var(DEBUG_OVERLAY_ENV) {
            Ok(raw) => parse_debug_overlay_env(Some(&raw))?,
            Err(std::env::VarError::NotPresent) => parse_debug_overlay_env(None)?,
            Err(std::env::VarError::NotUnicode(raw)) => {
                return Err(DebugOverlayEnvError::NotUnicode(raw));
            }
        };
        Ok(self.with_debug_tools(enabled))
    }

    #[must_use]
    pub const fn with_crash_preset(mut self, preset: CrashPreset) -> Self {
        self.crash_preset = preset;
        self
    }

    #[must_use]
    pub fn with_crash_dir(mut self, crash_dir: impl Into<PathBuf>) -> Self {
        self.crash_dir = Some(crash_dir.into());
        self
    }

    #[must_use]
    pub const fn with_auto_crash_runtime(mut self, enabled: bool) -> Self {
        self.auto_install_crash_runtime = enabled;
        self
    }

    #[must_use]
    pub fn with_crash_blackbox(mut self, config: CrashBlackboxConfig) -> Self {
        self.crash_blackbox_enabled = config.enabled;
        self.crash_blackbox = Some(config);
        self
    }

    #[must_use]
    pub fn with_crash_blackbox_enabled(mut self, enabled: bool) -> Self {
        self.crash_blackbox_enabled = enabled;
        if let Some(cfg) = &mut self.crash_blackbox {
            cfg.enabled = enabled;
        }
        self
    }

    #[must_use]
    pub fn with_crash_blackbox_recorder(mut self, recorder: Arc<CrashBlackboxRecorder>) -> Self {
        self.crash_blackbox_enabled = recorder.config().enabled;
        self.crash_blackbox = Some(recorder.config().clone());
        self.crash_blackbox_recorder = Some(recorder);
        self
    }

    #[must_use]
    pub fn crash_blackbox_recorder(&self) -> Option<Arc<CrashBlackboxRecorder>> {
        self.crash_blackbox_recorder.clone()
    }

    #[must_use]
    pub fn resolved_crash_blackbox_config(&self) -> Option<CrashBlackboxConfig> {
        if !self.crash_blackbox_enabled {
            return None;
        }
        if let Some(cfg) = &self.crash_blackbox {
            return cfg.enabled.then(|| cfg.clone());
        }
        Some(CrashBlackboxConfig::for_output_dir(
            self.resolved_crash_dir(),
        ))
    }

    #[must_use]
    pub fn resolve_or_create_crash_blackbox_recorder(&self) -> Option<Arc<CrashBlackboxRecorder>> {
        if !self.crash_blackbox_enabled {
            return None;
        }
        if let Some(recorder) = &self.crash_blackbox_recorder {
            return recorder.config().enabled.then(|| Arc::clone(recorder));
        }
        let cfg = self.resolved_crash_blackbox_config()?;
        let header = ReplayHeader::new_layered(
            0,
            env!("CARGO_PKG_VERSION"),
            &self.title,
            60,
            LayeredWorldHash::default(),
            DEFAULT_CRASH_BLACKBOX_CHECKPOINT_INTERVAL,
        );
        CrashBlackboxRecorder::new(cfg, header).ok().map(Arc::new)
    }

    #[must_use]
    pub fn resolved_crash_dir(&self) -> PathBuf {
        if let Some(dir) = &self.crash_dir {
            return dir.clone();
        }
        if let Some(env_dir) = std::env::var_os(DEFAULT_GAME_CRASH_DIR_ENV)
            && !env_dir.is_empty()
        {
            return PathBuf::from(env_dir);
        }
        default_game_crash_dir(&self.title)
    }

    #[must_use]
    pub fn default_crash_runtime_builder_with_blackbox(
        &self,
    ) -> (CrashRuntimeBuilder, Option<Arc<CrashBlackboxRecorder>>) {
        let base = default_game_crash_runtime_builder(&self.title, self.resolved_crash_dir())
            .preset(self.crash_preset);
        let recorder = self.resolve_or_create_crash_blackbox_recorder();
        let builder = match &recorder {
            Some(rec) => attach_blackbox_to_crash_runtime(base, Arc::clone(rec)),
            None => base,
        };
        (builder, recorder)
    }

    #[must_use]
    pub fn default_crash_runtime_builder(&self) -> CrashRuntimeBuilder {
        self.default_crash_runtime_builder_with_blackbox().0
    }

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

    #[must_use]
    pub const fn host_capabilities(&self) -> HostCapabilities {
        self.host_capabilities
    }

    #[cfg(any(feature = "debug-overlay", feature = "editor"))]
    #[must_use]
    pub fn create_debug_overlay_state(&self) -> unbound_engine_inspector::DebugOverlayState {
        let mut overlay = unbound_engine_inspector::DebugOverlayState::new();
        overlay.set_visible(self.debug_tools);
        overlay
    }

    #[must_use]
    pub const fn effective_hover_window_controls(&self) -> bool {
        self.hover_window_controls.enabled && !self.mode.uses_native_decorations()
    }

    #[must_use]
    pub fn crash_runtime_builder(
        &self,
        app_name: impl Into<String>,
        crash_dir: impl Into<PathBuf>,
    ) -> CrashRuntimeBuilder {
        CrashRuntime::builder(app_name, crash_dir).preset(self.crash_preset)
    }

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

    #[cfg(any(feature = "live-ctl", feature = "debug-overlay", feature = "editor"))]
    #[must_use]
    pub fn with_live_ctl(mut self, config: GameLiveCtlConfig) -> Self {
        self.live_ctl = Some(config);
        self
    }

    #[cfg(any(feature = "live-ctl", feature = "debug-overlay", feature = "editor"))]
    #[must_use]
    pub fn with_live_ctl_port(self, port: u16) -> Self {
        self.with_live_ctl(GameLiveCtlConfig::on_port(port))
    }

    #[cfg(any(feature = "live-ctl", feature = "debug-overlay", feature = "editor"))]
    #[must_use]
    pub fn with_live_ctl_ephemeral(self) -> Self {
        self.with_live_ctl(GameLiveCtlConfig::ephemeral())
    }

    #[cfg(any(feature = "live-ctl", feature = "debug-overlay", feature = "editor"))]
    #[must_use]
    pub fn without_live_ctl(mut self) -> Self {
        self.live_ctl = None;
        self
    }

    #[cfg(any(feature = "live-ctl", feature = "debug-overlay", feature = "editor"))]
    pub fn with_live_ctl_from_env(mut self) -> Result<Self, LiveCtlEnvError> {
        let addr = match std::env::var(LIVE_CTL_ADDR_ENV) {
            Ok(raw) => parse_live_ctl_addr_env(Some(&raw))?,
            Err(std::env::VarError::NotPresent) => parse_live_ctl_addr_env(None)?,
            Err(std::env::VarError::NotUnicode(raw)) => {
                return Err(LiveCtlEnvError::NotUnicode(raw));
            }
        };
        self.live_ctl = addr.map(GameLiveCtlConfig::new);
        Ok(self)
    }

    #[cfg(any(feature = "live-ctl", feature = "debug-overlay", feature = "editor"))]
    #[must_use]
    pub const fn live_ctl_config(&self) -> Option<&GameLiveCtlConfig> {
        self.live_ctl.as_ref()
    }

    #[cfg(any(feature = "live-ctl", feature = "debug-overlay", feature = "editor"))]
    pub fn create_live_ctl_host(
        &self,
        inspector: unbound_engine_inspector::HeadlessInspector,
    ) -> Result<Option<LiveCtlHostBridge>, unbound_engine_inspector::CtlError> {
        match &self.live_ctl {
            Some(cfg) => LiveCtlHostBridge::bind(cfg, inspector).map(Some),
            None => Ok(None),
        }
    }

    #[must_use]
    pub fn into_run_options<A: Application>(self, app: A) -> WindowedRunOptions<GameHostApp<A>> {
        let host_capabilities = self.host_capabilities;
        let window_config = self.to_window_config();
        let mount_hover_controls = self.effective_hover_window_controls();
        #[allow(unused_mut)]
        let mut host_app = GameHostApp::new(
            app,
            self.mode,
            self.initial_cursor_mode,
            self.hover_window_controls,
            mount_hover_controls,
        );
        #[cfg(any(feature = "live-ctl", feature = "debug-overlay", feature = "editor"))]
        {
            host_app.live_ctl_config = self.live_ctl;
        }
        let mut options =
            WindowedRunOptions::with_capabilities(host_capabilities, window_config, host_app);
        if let Some(icon) = self.icon {
            options = options.with_app_icon(icon);
        }
        options
    }

    #[cfg(any(feature = "live-ctl", feature = "debug-overlay", feature = "editor"))]
    pub fn into_run_options_with_live_ctl<A: Application>(
        self,
        app: A,
        inspector: unbound_engine_inspector::HeadlessInspector,
        engine_accessor: fn(&mut A::State) -> &mut EngineApp,
    ) -> Result<WindowedRunOptions<GameHostApp<A>>, unbound_engine_inspector::CtlError> {
        let bridge = self.create_live_ctl_host(inspector)?;
        let mut options = self.into_run_options(app);
        if let Some(bridge) = bridge {
            options
                .app
                .attach_live_ctl_bridge(bridge, Some(engine_accessor));
        }
        Ok(options)
    }
}

#[must_use]
pub fn default_game_crash_dir(app_name: &str) -> PathBuf {
    let mut slug = String::with_capacity(app_name.len());
    let mut prev_sep = false;
    for ch in app_name.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            prev_sep = false;
        } else if !slug.is_empty() && !prev_sep {
            slug.push('-');
            prev_sep = true;
        }
    }
    while slug.ends_with('-') {
        slug.pop();
    }
    if slug.is_empty() {
        slug.push_str("unbound-game");
    }
    std::env::temp_dir()
        .join("unbound-engine-crashes")
        .join(slug)
}

#[must_use]
pub fn default_game_crash_runtime_builder(
    app_name: impl Into<String>,
    crash_dir: impl Into<PathBuf>,
) -> CrashRuntimeBuilder {
    CrashRuntime::builder(app_name, crash_dir).preset(DEFAULT_GAME_CRASH_PRESET)
}

#[must_use]
pub fn install_default_game_crash_runtime(config: &GameWindowConfig) -> Option<CrashRuntime> {
    if !config.auto_install_crash_runtime {
        return None;
    }
    Some(config.default_crash_runtime_builder().install())
}

#[must_use]
pub fn format_startup_error_diagnostic(config: &GameWindowConfig, error: &PlatformError) -> String {
    let crash_dir = config.resolved_crash_dir();
    let hint = match error {
        PlatformError::EventLoop(_) => {
            "hint: ensure a desktop display server is active (Linux: DISPLAY or WAYLAND_DISPLAY) or run headless tests/replays in CI"
        }
        PlatformError::Window(_) => {
            "hint: check GPU drivers/display mode (override backend with WGPU_BACKEND=vulkan|dx12|metal|gl) or run `unbound-engine-hub doctor`"
        }
    };
    format!(
        "[unbound-engine] startup failed for `{}` (mode={:?}, size={}x{}, crash_dir={}): {error}\n{hint}",
        config.title,
        config.mode,
        config.width,
        config.height,
        crash_dir.display(),
    )
}

pub fn run_game_with_crash_runtime<A: Application + 'static>(
    app: A,
    config: GameWindowConfig,
    crash_runtime: Option<CrashRuntime>,
) -> Result<(), PlatformError> {
    let _crash_guard = crash_runtime;
    let diag_config = config.clone();
    let result = run_windowed_with_options(config.into_run_options(app));
    if let Err(ref err) = result {
        eprintln!("{}", format_startup_error_diagnostic(&diag_config, err));
    }
    result
}

pub fn run_game<A: Application + 'static>(
    app: A,
    config: GameWindowConfig,
) -> Result<(), PlatformError> {
    let crash_runtime = install_default_game_crash_runtime(&config);
    run_game_with_crash_runtime(app, config, crash_runtime)
}

#[cfg(any(feature = "debug-overlay", feature = "editor"))]
pub fn sync_game_host_r4_debug_overlay(
    config: &GameWindowConfig,
    viewport: &unbound_engine_render::ViewportBridge,
    overlay: &mut unbound_engine_inspector::DebugOverlayState,
) -> Option<unbound_engine_inspector::R4RenderDiagnosticsSummary> {
    if !config.debug_tools {
        return None;
    }
    overlay.sync_viewport_debug_panel(viewport.controller());
    Some(overlay.r4_diagnostics_summary())
}

#[cfg(any(feature = "debug-overlay", feature = "editor"))]
pub fn sync_game_host_r4_performance_metrics(
    config: &GameWindowConfig,
    overlay: &unbound_engine_inspector::DebugOverlayState,
    ctx: &mut AppContext,
) -> usize {
    if !config.debug_tools {
        return 0;
    }
    let metrics = overlay.r4_performance_custom_metrics();
    let count = metrics.len();
    for metric in metrics {
        ctx.set_custom_perf_metric(metric.label, metric.value, metric.detail);
    }
    count
}

pub fn configure_game_host_viewport_role(
    viewport: &unbound_engine_render::ViewportBridge,
    role: unbound_engine_render::ViewportRole,
    scene_domain_id: u64,
) {
    crate::bridge::configure_viewport_role_routing(viewport, role, scene_domain_id);
}

#[cfg(any(feature = "debug-overlay", feature = "editor"))]
pub fn sync_game_host_r5_debug_overlay(
    config: &GameWindowConfig,
    viewport: &unbound_engine_render::ViewportBridge,
    device_raw: u64,
    overlay: &mut unbound_engine_inspector::DebugOverlayState,
) -> Option<unbound_engine_inspector::R5RenderDiagnosticsSummary> {
    if !config.debug_tools {
        return None;
    }
    Some(crate::bridge::sync_viewport_r5_to_debug_overlay(
        viewport, device_raw, overlay,
    ))
}

#[cfg(any(feature = "debug-overlay", feature = "editor"))]
pub fn sync_game_host_r5_performance_metrics(
    config: &GameWindowConfig,
    overlay: &unbound_engine_inspector::DebugOverlayState,
    ctx: &mut AppContext,
) -> usize {
    if !config.debug_tools {
        return 0;
    }
    let metrics = overlay.r5_performance_custom_metrics();
    let count = metrics.len();
    for metric in metrics {
        ctx.set_custom_perf_metric(metric.label, metric.value, metric.detail);
    }
    count
}

#[derive(Copy, Clone, Debug, PartialEq)]
pub struct HoverWindowControlsState {
    config: HoverWindowControlsConfig,
    mounted: bool,
    pointer_in_zone: bool,
    opacity: f32,
}

impl HoverWindowControlsState {
    #[must_use]
    pub const fn new(config: HoverWindowControlsConfig, mounted: bool) -> Self {
        Self {
            config,
            mounted,
            pointer_in_zone: false,
            opacity: 0.0,
        }
    }

    #[must_use]
    pub const fn is_mounted(&self) -> bool {
        self.mounted
    }

    #[must_use]
    pub const fn pointer_in_zone(&self) -> bool {
        self.mounted && self.pointer_in_zone
    }

    #[must_use]
    pub const fn opacity(&self) -> f32 {
        if self.mounted { self.opacity } else { 0.0 }
    }

    #[must_use]
    pub fn is_visible(&self) -> bool {
        self.mounted && self.opacity > HOVER_CONTROLS_VISIBLE_EPSILON
    }

    #[must_use]
    pub fn is_animating(&self) -> bool {
        if !self.mounted {
            return false;
        }
        let target = if self.pointer_in_zone { 1.0 } else { 0.0 };
        (self.opacity - target).abs() > HOVER_CONTROLS_VISIBLE_EPSILON
    }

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

    pub fn clear_hover(&mut self) -> bool {
        if !self.mounted || !self.pointer_in_zone {
            return false;
        }
        self.pointer_in_zone = false;
        true
    }

    pub fn step_fade(&mut self, dt_secs: f32) -> (bool, bool) {
        if !self.mounted || !dt_secs.is_finite() || dt_secs <= 0.0 || !self.is_animating() {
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

    #[must_use]
    pub fn pill_rect(&self, viewport: Vec2) -> Rect {
        self.config.pill_rect(viewport)
    }
}

pub struct GameHostState<S> {
    pub inner: S,
    pub controls: HoverWindowControlsState,
    viewport: Vec2,
}

pub struct GameHostApp<A: Application> {
    inner: A,
    mode: GameWindowMode,
    initial_cursor_mode: GameCursorMode,
    hover_controls_config: HoverWindowControlsConfig,
    mount_hover_controls: bool,
    #[cfg(any(feature = "live-ctl", feature = "debug-overlay", feature = "editor"))]
    live_ctl_config: Option<GameLiveCtlConfig>,
    #[cfg(any(feature = "live-ctl", feature = "debug-overlay", feature = "editor"))]
    live_ctl_bridge: Option<LiveCtlHostBridge>,
    #[cfg(any(feature = "live-ctl", feature = "debug-overlay", feature = "editor"))]
    live_ctl_engine_accessor: Option<fn(&mut A::State) -> &mut EngineApp>,
}

impl<A: Application> GameHostApp<A> {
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
            #[cfg(any(feature = "live-ctl", feature = "debug-overlay", feature = "editor"))]
            live_ctl_config: None,
            #[cfg(any(feature = "live-ctl", feature = "debug-overlay", feature = "editor"))]
            live_ctl_bridge: None,
            #[cfg(any(feature = "live-ctl", feature = "debug-overlay", feature = "editor"))]
            live_ctl_engine_accessor: None,
        }
    }

    #[must_use]
    pub const fn mounts_hover_controls(&self) -> bool {
        self.mount_hover_controls
    }

    #[must_use]
    pub const fn inner(&self) -> &A {
        &self.inner
    }

    #[cfg(any(feature = "live-ctl", feature = "debug-overlay", feature = "editor"))]
    #[must_use]
    pub const fn live_ctl_config(&self) -> Option<&GameLiveCtlConfig> {
        self.live_ctl_config.as_ref()
    }

    #[cfg(any(feature = "live-ctl", feature = "debug-overlay", feature = "editor"))]
    #[must_use]
    pub fn live_ctl_addr(&self) -> Option<SocketAddr> {
        self.live_ctl_bridge
            .as_ref()
            .map(LiveCtlHostBridge::local_addr)
    }

    #[cfg(any(feature = "live-ctl", feature = "debug-overlay", feature = "editor"))]
    #[must_use]
    pub const fn is_live_ctl_mounted(&self) -> bool {
        self.live_ctl_bridge.is_some()
    }

    #[cfg(any(feature = "live-ctl", feature = "debug-overlay", feature = "editor"))]
    pub fn mount_live_ctl(
        &mut self,
        inspector: unbound_engine_inspector::HeadlessInspector,
    ) -> Result<Option<SocketAddr>, unbound_engine_inspector::CtlError> {
        if let Some(bridge) = &self.live_ctl_bridge {
            return Ok(Some(bridge.local_addr()));
        }
        let Some(cfg) = &self.live_ctl_config else {
            return Ok(None);
        };
        let bridge = LiveCtlHostBridge::bind(cfg, inspector)?;
        let addr = bridge.local_addr();
        self.live_ctl_bridge = Some(bridge);
        Ok(Some(addr))
    }

    #[cfg(any(feature = "live-ctl", feature = "debug-overlay", feature = "editor"))]
    pub fn attach_live_ctl_bridge(
        &mut self,
        bridge: LiveCtlHostBridge,
        engine_accessor: Option<fn(&mut A::State) -> &mut EngineApp>,
    ) {
        self.live_ctl_bridge = Some(bridge);
        self.live_ctl_engine_accessor = engine_accessor;
    }

    #[cfg(any(feature = "live-ctl", feature = "debug-overlay", feature = "editor"))]
    pub fn poll_live_ctl(
        &mut self,
        engine_app: &mut EngineApp,
    ) -> Result<usize, unbound_engine_inspector::CtlError> {
        match &mut self.live_ctl_bridge {
            Some(bridge) => bridge.poll_and_pump(engine_app),
            None => Ok(0),
        }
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
        #[cfg(any(feature = "live-ctl", feature = "debug-overlay", feature = "editor"))]
        if matches!(event, AppEvent::Tick { .. })
            && let (Some(bridge), Some(accessor)) =
                (&mut self.live_ctl_bridge, self.live_ctl_engine_accessor)
        {
            let engine_app = accessor(&mut state.inner);
            let _ = bridge.poll_and_pump(engine_app);
        }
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
        #[cfg(any(feature = "live-ctl", feature = "debug-overlay", feature = "editor"))]
        {
            self.live_ctl_bridge = None;
        }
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
        assert!(cfg.crash_blackbox_enabled);
        assert!(cfg.resolved_crash_blackbox_config().is_some());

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

        ctrl.handle_pointer_move(Vec2::new(640.0, 360.0), viewport);
        let (changed, vis_changed) = ctrl.step_fade(0.2);
        assert!(!changed);
        assert!(!vis_changed);
        assert!(!ctrl.is_visible());

        assert!(ctrl.handle_pointer_move(Vec2::new(1240.0, 18.0), viewport));
        assert!(ctrl.pointer_in_zone());
        let (changed, vis_changed) = ctrl.step_fade(0.06);
        assert!(changed);
        assert!(vis_changed);
        assert!(ctrl.is_visible());
        assert!(ctrl.opacity() > 0.0 && ctrl.opacity() < 1.0);
        let _ = ctrl.step_fade(0.2);
        assert!((ctrl.opacity() - 1.0).abs() <= f32::EPSILON);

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
        assert!(runtime.widget_rect(GAME_HOST_CONTROLS_ROOT_KEY).is_none());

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

    #[test]
    fn game_window_config_wires_default_crash_blackbox_with_override_and_startup_diagnostics() {
        let cfg = GameWindowConfig::new("My First Game!");
        assert!(cfg.auto_install_crash_runtime);
        assert!(cfg.crash_blackbox_enabled);
        assert!(cfg.crash_dir.is_none());
        let default_dir = default_game_crash_dir(&cfg.title);
        assert!(default_dir.ends_with("my-first-game"));
        assert_eq!(
            default_game_crash_dir("   "),
            std::env::temp_dir()
                .join("unbound-engine-crashes")
                .join("unbound-game")
        );

        let custom_dir = std::env::temp_dir().join("unbound-engine-custom-crash-test");
        let custom_cfg = GameWindowConfig::new("CustomCrash")
            .with_crash_dir(&custom_dir)
            .with_crash_preset(CrashPreset::DesktopApp);
        assert_eq!(custom_cfg.resolved_crash_dir(), custom_dir);
        let blackbox_cfg = custom_cfg
            .resolved_crash_blackbox_config()
            .expect("default crash blackbox enabled");
        assert_eq!(blackbox_cfg.output_dir, custom_dir);
        let (builder, recorder) = custom_cfg.default_crash_runtime_builder_with_blackbox();
        assert!(recorder.is_some());
        let policy = builder.resolve_policy();
        assert_eq!(policy, CrashPreset::DesktopApp.default_policy());

        let blackbox_opted_out =
            GameWindowConfig::new("NoBlackbox").with_crash_blackbox_enabled(false);
        assert!(
            blackbox_opted_out
                .resolved_crash_blackbox_config()
                .is_none()
        );
        assert!(
            blackbox_opted_out
                .default_crash_runtime_builder_with_blackbox()
                .1
                .is_none()
        );

        let opted_out = GameWindowConfig::new("ManualCrash").with_auto_crash_runtime(false);
        assert!(install_default_game_crash_runtime(&opted_out).is_none());

        let event_loop_diag = format_startup_error_diagnostic(
            &custom_cfg,
            &PlatformError::EventLoop(String::from("no display")),
        );
        assert!(event_loop_diag.contains("CustomCrash"));
        assert!(event_loop_diag.contains("DISPLAY"));
        assert!(event_loop_diag.contains("no display"));

        let window_diag = format_startup_error_diagnostic(
            &custom_cfg,
            &PlatformError::Window(String::from("adapter lost")),
        );
        assert!(window_diag.contains("WGPU_BACKEND"));
        assert!(window_diag.contains("unbound-engine-hub doctor"));
    }

    #[test]
    fn parse_debug_overlay_env_accepts_only_explicit_boolean_tokens() {
        assert_eq!(parse_debug_overlay_env(None), Ok(false));
        assert_eq!(parse_debug_overlay_env(Some("0")), Ok(false));
        assert_eq!(parse_debug_overlay_env(Some("false")), Ok(false));
        assert_eq!(parse_debug_overlay_env(Some("1")), Ok(true));
        assert_eq!(parse_debug_overlay_env(Some("true")), Ok(true));

        for invalid in [
            "", "yes", "no", "2", " 1 ", " 0 ", "TRUE", "False", "on", "invalid",
        ] {
            let err = parse_debug_overlay_env(Some(invalid)).expect_err("must reject invalid env");
            assert_eq!(
                err,
                DebugOverlayEnvError::InvalidValue {
                    raw: invalid.to_owned()
                }
            );
            let msg = err.to_string();
            assert!(msg.contains(DEBUG_OVERLAY_ENV));
            assert!(msg.contains(invalid));
        }
    }

    #[test]
    fn debug_overlay_syncs_host_capability_bits_explicitly() {
        let clean = GameWindowConfig::new("Clean")
            .with_debug_tools(parse_debug_overlay_env(Some("0")).expect("0 must parse as false"));
        assert!(!clean.debug_tools);
        assert!(!clean.host_capabilities().devtools);
        assert!(!clean.host_capabilities().perf_overlay);

        let debug = GameWindowConfig::new("Debug")
            .with_debug_tools(parse_debug_overlay_env(Some("1")).expect("1 must parse as true"));
        assert!(debug.debug_tools);
        assert!(debug.host_capabilities().devtools);
        assert!(debug.host_capabilities().perf_overlay);

        let toggled_off = debug.with_debug_tools(false);
        assert!(!toggled_off.debug_tools);
        assert!(!toggled_off.host_capabilities().devtools);
        assert!(!toggled_off.host_capabilities().perf_overlay);
    }
}

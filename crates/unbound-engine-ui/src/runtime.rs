//! ECS runtime resource ([`UiRuntime`]) and four-stage loop plugin ([`UiPlugin`])
//! integrating screen stack, input arbitration, high-frequency HUD, and `RenderExtract` projection.

use unbound_engine_core::{EngineApp, Mat4, Plugin, Stage, Vec2};

use crate::arbiter::UiInputArbiter;
use crate::hud::{HudFastPath, HudTimeDelta};
use crate::i18n::LocalePreference;
use crate::nav_bridge::UiNavBridge;
use crate::projection::{
    CanvasScaler, ProjectedAnchor2D, REFERENCE_RESOLUTION, ScreenLayoutMetrics,
    UiRenderPassContract, extract_ecs_world_anchors,
};
use crate::stack::UiScreenStack;

/// Default system order for UI animation and HUD stepping inside `Stage::Update`.
pub const UI_UPDATE_SYSTEM_ORDER: i32 = 100;

/// Default system order for 3D-to-2D world anchor projection inside `Stage::RenderExtract`.
pub const UI_RENDER_EXTRACT_SYSTEM_ORDER: i32 = 200;

/// Marker type for the L1 UI subsystem.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct UiSubsystem;

/// Primary L1 UI runtime resource stored inside `EngineApp::resources()`.
#[derive(Debug)]
pub struct UiRuntime {
    /// Declarative Screen / Popup / Modal stack and nested focus trap state.
    pub stack: UiScreenStack,
    /// Abstract engine action to semantic `unbound-ui` navigation bridge.
    pub nav_bridge: UiNavBridge,
    /// Hit-test pass-through arbiter and `swallowed_until_released` guard.
    pub arbiter: UiInputArbiter,
    /// Pooled high-frequency HUD fast-path and SPIR-V custom UI shader registry.
    pub hud: HudFastPath,
    /// `1920x1080` reference resolution, Safe Area, and `Expand`/`Integer` scaler.
    pub scaler: CanvasScaler,
    /// Post-tonemap UI render pass ordering contract.
    pub pass_contract: UiRenderPassContract,
    /// Active physical viewport size in pixels.
    pub viewport_size: Vec2,
    /// Active camera `view_proj` matrix supplied for `RenderExtract` world-anchor projection.
    pub active_view_proj: Option<Mat4>,
    /// Projected 2D screen anchors extracted during the latest `RenderExtract` stage.
    pub projected_anchors: Vec<ProjectedAnchor2D>,
    /// Active locale preference (defaults to [`LocalePreference::Auto`]).
    pub locale_preference: LocalePreference,
}

impl Default for UiRuntime {
    fn default() -> Self {
        Self::new()
    }
}

impl UiRuntime {
    /// Creates a default [`UiRuntime`] with `1920x1080` viewport, transparent HUD root,
    /// post-tonemap pass contract, and `LocalePreference::Auto`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            stack: UiScreenStack::new(),
            nav_bridge: UiNavBridge::new(),
            arbiter: UiInputArbiter::new(),
            hud: HudFastPath::default(),
            scaler: CanvasScaler::default(),
            pass_contract: UiRenderPassContract::default(),
            viewport_size: REFERENCE_RESOLUTION,
            active_view_proj: None,
            projected_anchors: Vec::new(),
            locale_preference: LocalePreference::Auto,
        }
    }

    /// Resolves current [`ScreenLayoutMetrics`] from `self.scaler` and `self.viewport_size`.
    #[must_use]
    pub fn layout_metrics(&self) -> ScreenLayoutMetrics {
        self.scaler.resolve(self.viewport_size)
    }

    /// Steps UI animations and pooled HUD items using dual-clock `(scaled_dt, unscaled_dt)`.
    pub fn step_animations(&mut self, scaled_dt: f32, unscaled_dt: f32) -> bool {
        self.hud.step(HudTimeDelta::new(scaled_dt, unscaled_dt))
    }

    /// Clears transient stack, swallowed keys, and projected anchors (for PIE enter/exit reset).
    pub fn reset_pie_state(&mut self) {
        self.stack.clear();
        self.arbiter.clear_swallowed();
        self.projected_anchors.clear();
    }
}

/// Registers [`UiRuntime`] and its `Update` / `RenderExtract` systems into an [`EngineApp`].
#[derive(Debug, Default)]
pub struct UiPlugin;

impl UiPlugin {
    /// Creates a new [`UiPlugin`].
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl Plugin for UiPlugin {
    fn name(&self) -> &'static str {
        "unbound-engine-ui"
    }

    fn build(&self, app: &mut EngineApp) {
        app.insert_resource(UiRuntime::new());
        app.add_system_with_order(
            Stage::Update,
            UI_UPDATE_SYSTEM_ORDER,
            "ui_step_animations_and_hud",
            |ctx| {
                if let Some(ui) = ctx.resources.get_mut::<UiRuntime>() {
                    let scaled_dt = if ui.stack.simulation_paused() {
                        0.0
                    } else {
                        ctx.time.frame_dt
                    };
                    let _ = ui.step_animations(scaled_dt, ctx.time.unscaled_dt);
                }
            },
        );
        app.add_system_with_order(
            Stage::RenderExtract,
            UI_RENDER_EXTRACT_SYSTEM_ORDER,
            "ui_extract_world_anchors",
            |ctx| {
                if let Some(ui) = ctx.resources.get_mut::<UiRuntime>()
                    && let Some(view_proj) = ui.active_view_proj
                {
                    let metrics = ui.layout_metrics();
                    extract_ecs_world_anchors(
                        ctx.world,
                        view_proj,
                        ctx.time.alpha,
                        metrics.logical_canvas_size,
                        &mut ui.projected_anchors,
                    );
                }
            },
        );
    }
}

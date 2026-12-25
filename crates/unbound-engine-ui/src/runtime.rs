//! ECS runtime resource ([`UiRuntime`]) and four-stage loop plugin ([`UiPlugin`])
//! integrating screen stack, input arbitration, high-frequency HUD, and `RenderExtract` projection.

use unbound_engine_core::{DeterministicHasher, EngineApp, Mat4, Plugin, Stage, Vec2, World};

use crate::anchor_layout::{
    FloatingAnchorItem, FloatingAnchorLayoutConfig, ResolvedFloatingAnchor, TooltipAnchorLayout,
    TooltipAnchorRequest, resolve_floating_anchors_batch, resolve_tooltip_anchor,
};
use crate::arbiter::{UiInputArbiter, UiInputArbiterSnapshot};
use crate::hud::{HudAnimClockKind, HudFastPath, HudFastPathSnapshot, HudTimeDelta};
use crate::i18n::LocalePreference;
use crate::nav_bridge::{UiNavBridge, UiNavBridgeSnapshot};
use crate::projection::{
    CanvasScaler, EdgeIndicatorProjectedAnchor, ProjectedAnchor2D, REFERENCE_RESOLUTION,
    SafeAreaProjectedAnchor, ScalePolicy, ScreenLayoutMetrics, UiPassOrder, UiRenderPassContract,
    WorldAnchor3D, extract_ecs_world_anchors, project_world_anchor_with_edge_indicator,
    project_world_anchors_batch, project_world_anchors_with_edge_indicator_batch,
    project_world_to_screen,
};
use crate::stack::{UiScreenStack, UiScreenStackSnapshot};

/// Default system order for UI animation and HUD stepping inside `Stage::Update`.
pub const UI_UPDATE_SYSTEM_ORDER: i32 = 100;

/// Default system order for 3D-to-2D world anchor projection inside `Stage::RenderExtract`.
pub const UI_RENDER_EXTRACT_SYSTEM_ORDER: i32 = 200;

/// Marker type for the L1 UI subsystem.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct UiSubsystem;

/// Complete PIE snapshot of [`UiRuntime`] enabling deterministic rollback on normal or panic exit.
#[derive(Debug, Clone)]
pub struct UiRuntimePieSnapshot {
    stack: UiScreenStackSnapshot,
    nav_bridge: UiNavBridgeSnapshot,
    arbiter: UiInputArbiterSnapshot,
    hud: HudFastPathSnapshot,
    scaler: CanvasScaler,
    pass_contract: UiRenderPassContract,
    viewport_size: Vec2,
    active_view_proj: Option<Mat4>,
    projected_anchors: Vec<ProjectedAnchor2D>,
    locale_preference: LocalePreference,
}

impl UiRuntimePieSnapshot {
    /// Returns the captured screen stack snapshot.
    #[must_use]
    pub const fn stack(&self) -> &UiScreenStackSnapshot {
        &self.stack
    }

    /// Returns the captured input arbiter snapshot.
    #[must_use]
    pub const fn arbiter(&self) -> &UiInputArbiterSnapshot {
        &self.arbiter
    }

    /// Returns the captured HUD fast-path snapshot.
    #[must_use]
    pub const fn hud(&self) -> &HudFastPathSnapshot {
        &self.hud
    }
}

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

    /// Updates `self.viewport_size` (ignoring non-finite or non-positive inputs) and returns the
    /// resolved [`ScreenLayoutMetrics`].
    pub fn set_viewport(&mut self, viewport_size: Vec2) -> ScreenLayoutMetrics {
        if viewport_size.x.is_finite()
            && viewport_size.y.is_finite()
            && viewport_size.x > 0.0
            && viewport_size.y > 0.0
        {
            self.viewport_size = viewport_size;
        }
        self.layout_metrics()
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

    /// Captures a deterministic PIE snapshot across stack, focus traps, arbiter, nav bridge,
    /// HUD pools, scaler, viewport, and projected anchors.
    #[must_use]
    pub fn capture_pie_snapshot(&self) -> UiRuntimePieSnapshot {
        UiRuntimePieSnapshot {
            stack: self.stack.capture_pie_snapshot(),
            nav_bridge: self.nav_bridge.capture_pie_snapshot(),
            arbiter: self.arbiter.capture_pie_snapshot(),
            hud: self.hud.capture_pie_snapshot(),
            scaler: self.scaler,
            pass_contract: self.pass_contract,
            viewport_size: self.viewport_size,
            active_view_proj: self.active_view_proj,
            projected_anchors: self.projected_anchors.clone(),
            locale_preference: self.locale_preference,
        }
    }

    /// Enters PIE by capturing the current editor-state snapshot and resetting all transient
    /// runtime UI state to a clean baseline.
    #[must_use]
    pub fn enter_pie(&mut self) -> UiRuntimePieSnapshot {
        let snapshot = self.capture_pie_snapshot();
        self.reset_pie_state();
        snapshot
    }

    /// Thoroughly zeroes all transient PIE state: focus traps, screen/popup/modal stack,
    /// `swallowed_until_released` locked keys, stick latch, HUD bars/cooldowns/floating text pool,
    /// pause-menu spring, projected anchors, and active camera matrix.
    pub fn reset_pie_state(&mut self) {
        self.stack.reset_pie_state();
        self.nav_bridge.reset_pie_state();
        self.arbiter.reset_pie_state();
        self.hud.reset_pie_state();
        self.projected_anchors.clear();
        self.active_view_proj = None;
    }

    /// Restores [`UiRuntime`] from a pre-PIE [`UiRuntimePieSnapshot`] while guaranteeing
    /// `swallowed_until_released` and stick latch are cleared.
    pub fn restore_pie_snapshot(&mut self, snapshot: &UiRuntimePieSnapshot) {
        self.stack.restore_pie_snapshot(&snapshot.stack);
        self.nav_bridge.restore_pie_snapshot(&snapshot.nav_bridge);
        self.arbiter.restore_pie_snapshot(&snapshot.arbiter);
        self.hud.restore_pie_snapshot(&snapshot.hud);
        self.scaler = snapshot.scaler;
        self.pass_contract = snapshot.pass_contract;
        self.viewport_size = snapshot.viewport_size;
        self.active_view_proj = snapshot.active_view_proj;
        self.projected_anchors
            .clone_from(&snapshot.projected_anchors);
        self.locale_preference = snapshot.locale_preference;
    }

    /// Exits PIE (including panic-abort rollback): first tears down all PIE focus traps, popups,
    /// floating text pool slots, and locked keys, then restores the pre-PIE snapshot.
    pub fn exit_pie(&mut self, snapshot: &UiRuntimePieSnapshot) {
        self.reset_pie_state();
        self.restore_pie_snapshot(snapshot);
    }

    /// Extracts and projects all ECS [`WorldAnchor3D`] entities for `view_proj` and `alpha`
    /// using the active [`ScreenLayoutMetrics`], storing sorted results in `projected_anchors`.
    pub fn extract_world_anchors(
        &mut self,
        world: &World,
        view_proj: Mat4,
        alpha: f32,
    ) -> &[ProjectedAnchor2D] {
        self.active_view_proj = Some(view_proj);
        let metrics = self.layout_metrics();
        extract_ecs_world_anchors(
            world,
            view_proj,
            alpha,
            metrics.logical_canvas_size,
            &mut self.projected_anchors,
        );
        &self.projected_anchors
    }

    /// Batch-projects standalone [`WorldAnchor3D`] entries against the active layout metrics,
    /// reusing caller buffer `out` in deterministic `id` order.
    pub fn project_world_anchors(
        &self,
        anchors: &[WorldAnchor3D],
        view_proj: Mat4,
        out: &mut Vec<ProjectedAnchor2D>,
    ) {
        let metrics = self.layout_metrics();
        project_world_anchors_batch(anchors, view_proj, &metrics, out);
    }

    /// Batch-projects standalone [`WorldAnchor3D`] entries directly into safe-area-clamped
    /// [`SafeAreaProjectedAnchor`] results, reusing caller buffer `out` in deterministic order.
    pub fn project_world_anchors_safe(
        &self,
        anchors: &[WorldAnchor3D],
        view_proj: Mat4,
        padding: Vec2,
        out: &mut Vec<SafeAreaProjectedAnchor>,
    ) {
        let metrics = self.layout_metrics();
        out.clear();
        out.reserve(anchors.len());
        for anchor in anchors {
            let projected = project_world_to_screen(
                anchor.id,
                anchor.fallback_world_pos,
                anchor.world_offset,
                view_proj,
                metrics.logical_canvas_size,
            );
            let safe_position = projected.clamped_to_safe_area(&metrics, padding);
            let physical_position = projected.physical_position(&metrics);
            let in_safe_area = projected.is_in_safe_area(&metrics);
            out.push(SafeAreaProjectedAnchor {
                projected,
                safe_position,
                physical_position,
                in_safe_area,
            });
        }
        out.sort_by_key(|item| item.projected.id);
    }

    /// Projects a single [`WorldAnchor3D`] into safe-area coordinates with deterministic off-screen
    /// edge clamping and directional indicator angle using the active [`ScreenLayoutMetrics`].
    #[must_use]
    pub fn project_world_anchor_with_edge_indicator(
        &self,
        anchor: WorldAnchor3D,
        view_proj: Mat4,
        padding: Vec2,
    ) -> EdgeIndicatorProjectedAnchor {
        let metrics = self.layout_metrics();
        project_world_anchor_with_edge_indicator(anchor, view_proj, &metrics, padding)
    }

    /// 批量将 3D 世界锚点投影为带离屏边缘钳制与指向角的指示器结果，按 `anchor.id` 确定性排序。
    pub fn project_world_anchors_with_edge_indicators(
        &self,
        anchors: &[WorldAnchor3D],
        view_proj: Mat4,
        padding: Vec2,
        out: &mut Vec<EdgeIndicatorProjectedAnchor>,
    ) {
        let metrics = self.layout_metrics();
        project_world_anchors_with_edge_indicator_batch(anchors, view_proj, &metrics, padding, out);
    }

    /// 基于当前视口与安全区求解单个浮动面板 / Tooltip 的防裁切锚点布局。
    #[must_use]
    pub fn resolve_tooltip_anchor(&self, request: TooltipAnchorRequest) -> TooltipAnchorLayout {
        let metrics = self.layout_metrics();
        resolve_tooltip_anchor(request, &metrics)
    }

    /// 基于当前视口与安全区批量求解多 HUD 浮标的防裁切与防重叠布局，按 `id` 升序输出。
    pub fn resolve_floating_anchors(
        &self,
        items: &[FloatingAnchorItem],
        config: FloatingAnchorLayoutConfig,
        out: &mut Vec<ResolvedFloatingAnchor>,
    ) {
        let metrics = self.layout_metrics();
        resolve_floating_anchors_batch(items, &metrics, config, out);
    }

    /// Looks up a projected anchor by `id` from the latest `RenderExtract` batch via binary search.
    #[must_use]
    pub fn projected_anchor(&self, id: u64) -> Option<ProjectedAnchor2D> {
        let idx = self
            .projected_anchors
            .binary_search_by_key(&id, |anchor| anchor.id)
            .ok()?;
        self.projected_anchors.get(idx).copied()
    }

    /// Projects a 3D world anchor into 2D logical UI space and spawns a pooled floating text
    /// entry if the anchor is in front of the camera (`visible == true`).
    ///
    /// Returns `None` when the world anchor is behind the camera (`clip_w <= 0`), preventing
    /// inverted ghost labels.
    #[allow(clippy::too_many_arguments)]
    pub fn spawn_world_floating_text(
        &mut self,
        anchor: WorldAnchor3D,
        view_proj: Mat4,
        text: impl Into<String>,
        velocity: Vec2,
        lifetime_secs: f32,
        clock: HudAnimClockKind,
        clamp_to_safe_area: bool,
        padding: Vec2,
    ) -> Option<u64> {
        let metrics = self.layout_metrics();
        let projected = project_world_to_screen(
            anchor.id,
            anchor.fallback_world_pos,
            anchor.world_offset,
            view_proj,
            metrics.logical_canvas_size,
        );
        if !projected.visible {
            return None;
        }
        let origin = if clamp_to_safe_area {
            projected.clamped_to_safe_area(&metrics, padding)
        } else {
            projected.screen_position
        };
        Some(
            self.hud
                .spawn_floating_text(text, origin, velocity, lifetime_secs, clock),
        )
    }

    /// Computes a deterministic 64-bit state hash across all [`UiRuntime`] state for PIE
    /// rollback and headless replay verification.
    #[must_use]
    pub fn state_hash(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_u64(self.stack.state_hash());
        hasher.write_u64(self.nav_bridge.state_hash());
        hasher.write_u64(self.arbiter.state_hash());
        hasher.write_u64(self.hud.state_hash());
        hasher.write_u64(u64::from(canonical_f32_bits(
            self.scaler.reference_resolution.x,
        )));
        hasher.write_u64(u64::from(canonical_f32_bits(
            self.scaler.reference_resolution.y,
        )));
        hasher.write_u64(match self.scaler.policy {
            ScalePolicy::Expand => 1,
            ScalePolicy::Integer => 2,
        });
        hasher.write_u64(u64::from(canonical_f32_bits(self.scaler.safe_area.left)));
        hasher.write_u64(u64::from(canonical_f32_bits(self.scaler.safe_area.top)));
        hasher.write_u64(u64::from(canonical_f32_bits(self.scaler.safe_area.right)));
        hasher.write_u64(u64::from(canonical_f32_bits(self.scaler.safe_area.bottom)));
        hasher.write_u64(match self.pass_contract.pass_order {
            UiPassOrder::PostTonemap => 1,
        });
        hasher.write_u64(u64::from(self.pass_contract.premultiplied_alpha));
        hasher.write_u64(u64::from(self.pass_contract.bypass_scene_tonemap));
        hasher.write_u64(u64::from(canonical_f32_bits(self.viewport_size.x)));
        hasher.write_u64(u64::from(canonical_f32_bits(self.viewport_size.y)));
        match self.active_view_proj {
            Some(mat) => {
                hasher.write_u64(1);
                for value in mat.to_cols_array() {
                    hasher.write_u64(u64::from(canonical_f32_bits(value)));
                }
            }
            None => hasher.write_u64(0),
        }
        hasher.write_u64(self.projected_anchors.len() as u64);
        for anchor in &self.projected_anchors {
            hasher.write_u64(anchor.id);
            hasher.write_u64(u64::from(canonical_f32_bits(anchor.screen_position.x)));
            hasher.write_u64(u64::from(canonical_f32_bits(anchor.screen_position.y)));
            hasher.write_u64(u64::from(anchor.visible));
            hasher.write_u64(u64::from(anchor.in_viewport));
        }
        hasher.write_bytes(self.locale_preference.as_tag().as_bytes());
        hasher.finish()
    }
}

fn canonical_f32_bits(v: f32) -> u32 {
    if v == 0.0 {
        0.0_f32.to_bits()
    } else if v.is_nan() {
        f32::NAN.to_bits()
    } else {
        v.to_bits()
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

use unbound_engine_core::{DeterministicHasher, EngineApp, Mat4, Plugin, Stage, Vec2, World};

use crate::anchor_layout::{
    FloatingAnchorItem, FloatingAnchorLayoutConfig, ResolvedFloatingAnchor, TooltipAnchorLayout,
    TooltipAnchorRequest, resolve_floating_anchors_batch,
    resolve_floating_anchors_batch_with_scratch, resolve_tooltip_anchor,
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
use crate::prompt_glyph::{ActivePromptGlyphSnapshot, ActivePromptGlyphState};
use crate::stack::{UiInputSourceKind, UiScreenStack, UiScreenStackSnapshot};

pub const UI_UPDATE_SYSTEM_ORDER: i32 = 100;

pub const UI_RENDER_EXTRACT_SYSTEM_ORDER: i32 = 200;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct UiSubsystem;

#[derive(Debug, Clone)]
pub struct UiRuntimePieSnapshot {
    stack: UiScreenStackSnapshot,
    nav_bridge: UiNavBridgeSnapshot,
    arbiter: UiInputArbiterSnapshot,
    hud: HudFastPathSnapshot,
    prompt_glyphs: ActivePromptGlyphSnapshot,
    scaler: CanvasScaler,
    pass_contract: UiRenderPassContract,
    viewport_size: Vec2,
    active_view_proj: Option<Mat4>,
    projected_anchors: Vec<ProjectedAnchor2D>,
    locale_preference: LocalePreference,
}

impl UiRuntimePieSnapshot {
    #[must_use]
    pub const fn stack(&self) -> &UiScreenStackSnapshot {
        &self.stack
    }

    #[must_use]
    pub const fn arbiter(&self) -> &UiInputArbiterSnapshot {
        &self.arbiter
    }

    #[must_use]
    pub const fn hud(&self) -> &HudFastPathSnapshot {
        &self.hud
    }

    #[must_use]
    pub const fn prompt_glyphs(&self) -> &ActivePromptGlyphSnapshot {
        &self.prompt_glyphs
    }
}

#[derive(Debug)]
pub struct UiRuntime {
    pub stack: UiScreenStack,
    pub nav_bridge: UiNavBridge,
    pub arbiter: UiInputArbiter,
    pub hud: HudFastPath,
    pub prompt_glyphs: ActivePromptGlyphState,
    pub scaler: CanvasScaler,
    pub pass_contract: UiRenderPassContract,
    pub viewport_size: Vec2,
    pub active_view_proj: Option<Mat4>,
    pub projected_anchors: Vec<ProjectedAnchor2D>,
    pub locale_preference: LocalePreference,
    pub(crate) pie_snapshot_slot: Option<UiRuntimePieSnapshot>,
}

impl Default for UiRuntime {
    fn default() -> Self {
        Self::new()
    }
}

impl UiRuntime {
    #[must_use]
    pub fn new() -> Self {
        Self {
            stack: UiScreenStack::new(),
            nav_bridge: UiNavBridge::new(),
            arbiter: UiInputArbiter::new(),
            hud: HudFastPath::default(),
            prompt_glyphs: ActivePromptGlyphState::new(),
            scaler: CanvasScaler::default(),
            pass_contract: UiRenderPassContract::default(),
            viewport_size: REFERENCE_RESOLUTION,
            active_view_proj: None,
            projected_anchors: Vec::new(),
            locale_preference: LocalePreference::Auto,
            pie_snapshot_slot: None,
        }
    }

    pub fn sync_prompt_glyph_source(&mut self, source: UiInputSourceKind) -> bool {
        self.stack.set_input_source(source);
        self.prompt_glyphs
            .set_active_source(source.canonical_prompt_source())
    }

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

    #[must_use]
    pub fn layout_metrics(&self) -> ScreenLayoutMetrics {
        self.scaler.resolve(self.viewport_size)
    }

    pub fn step_animations(&mut self, scaled_dt: f32, unscaled_dt: f32) -> bool {
        self.hud.step(HudTimeDelta::new(scaled_dt, unscaled_dt))
    }

    #[must_use]
    pub fn capture_pie_snapshot(&self) -> UiRuntimePieSnapshot {
        UiRuntimePieSnapshot {
            stack: self.stack.capture_pie_snapshot(),
            nav_bridge: self.nav_bridge.capture_pie_snapshot(),
            arbiter: self.arbiter.capture_pie_snapshot(),
            hud: self.hud.capture_pie_snapshot(),
            prompt_glyphs: self.prompt_glyphs.capture_pie_snapshot(),
            scaler: self.scaler,
            pass_contract: self.pass_contract,
            viewport_size: self.viewport_size,
            active_view_proj: self.active_view_proj,
            projected_anchors: self.projected_anchors.clone(),
            locale_preference: self.locale_preference,
        }
    }

    #[must_use]
    pub fn enter_pie(&mut self) -> UiRuntimePieSnapshot {
        let snapshot = self.capture_pie_snapshot();
        self.reset_pie_state();
        snapshot
    }

    pub fn reset_pie_state(&mut self) {
        self.stack.reset_pie_state();
        self.nav_bridge.reset_pie_state();
        self.arbiter.reset_pie_state();
        self.hud.reset_pie_state();
        self.prompt_glyphs.reset_pie_state();
        self.projected_anchors.clear();
        self.active_view_proj = None;
    }

    pub fn restore_pie_snapshot(&mut self, snapshot: &UiRuntimePieSnapshot) {
        self.stack.restore_pie_snapshot(&snapshot.stack);
        self.nav_bridge.restore_pie_snapshot(&snapshot.nav_bridge);
        self.arbiter.restore_pie_snapshot(&snapshot.arbiter);
        self.hud.restore_pie_snapshot(&snapshot.hud);
        self.prompt_glyphs
            .restore_pie_snapshot(&snapshot.prompt_glyphs);
        self.scaler = snapshot.scaler;
        self.pass_contract = snapshot.pass_contract;
        self.viewport_size = snapshot.viewport_size;
        self.active_view_proj = snapshot.active_view_proj;
        self.projected_anchors
            .clone_from(&snapshot.projected_anchors);
        self.locale_preference = snapshot.locale_preference;
    }

    pub fn exit_pie(&mut self, snapshot: &UiRuntimePieSnapshot) {
        self.reset_pie_state();
        self.restore_pie_snapshot(snapshot);
    }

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

    pub fn project_world_anchors(
        &self,
        anchors: &[WorldAnchor3D],
        view_proj: Mat4,
        out: &mut Vec<ProjectedAnchor2D>,
    ) {
        let metrics = self.layout_metrics();
        project_world_anchors_batch(anchors, view_proj, &metrics, out);
    }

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
        out.sort_unstable_by_key(|item| item.projected.id);
    }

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

    #[must_use]
    pub fn resolve_tooltip_anchor(&self, request: TooltipAnchorRequest) -> TooltipAnchorLayout {
        let metrics = self.layout_metrics();
        resolve_tooltip_anchor(request, &metrics)
    }

    pub fn resolve_floating_anchors(
        &self,
        items: &[FloatingAnchorItem],
        config: FloatingAnchorLayoutConfig,
        out: &mut Vec<ResolvedFloatingAnchor>,
    ) {
        let metrics = self.layout_metrics();
        resolve_floating_anchors_batch(items, &metrics, config, out);
    }

    pub fn resolve_floating_anchors_with_scratch(
        &self,
        items: &[FloatingAnchorItem],
        config: FloatingAnchorLayoutConfig,
        scratch: &mut Vec<FloatingAnchorItem>,
        out: &mut Vec<ResolvedFloatingAnchor>,
    ) {
        let metrics = self.layout_metrics();
        resolve_floating_anchors_batch_with_scratch(items, &metrics, config, scratch, out);
    }

    #[must_use]
    pub fn projected_anchor(&self, id: u64) -> Option<ProjectedAnchor2D> {
        let idx = self
            .projected_anchors
            .binary_search_by_key(&id, |anchor| anchor.id)
            .ok()?;
        self.projected_anchors.get(idx).copied()
    }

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

    #[must_use]
    pub fn state_hash(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_u64(self.stack.state_hash());
        hasher.write_u64(self.nav_bridge.state_hash());
        hasher.write_u64(self.arbiter.state_hash());
        hasher.write_u64(self.hud.state_hash());
        hasher.write_u64(self.prompt_glyphs.state_hash());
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

#[derive(Debug, Default)]
pub struct UiPlugin;

impl UiPlugin {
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

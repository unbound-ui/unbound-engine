use std::collections::VecDeque;

use serde::{Deserialize, Serialize};
use unbound_3d_host::{HostDiagnosticsSnapshot, Viewport3DHostController};
use unbound_3d_render::cache_store::{PipelineCacheInvalidateReason, PipelineCacheLoadOutcome};
use unbound_3d_render::render_graph::{PassChannelRemap, PassInspectionTarget};
use unbound_3d_render::vk_helpers::{
    AsyncComputeDiagnostics, AsyncComputeFallbackReason, AsyncComputeMode,
};
use unbound_3d_render::{CullingDiagnostics, RenderDiagnosticsSnapshot, RenderPassStatus};
use unbound_3d_ui::{
    DebugInspectorAction, Viewport3DDebugInspectorPanel, apply_debug_panel_action_to_host,
    remap_display_label, sync_debug_panel_from_host,
};
use unbound_engine_core::{Entity, FrameReport, World};
use unbound_ui::app::AppContext;
use unbound_ui::input::InputChord;
use unbound_ui::math::Rect;
use unbound_ui::widgets::{ControlState, CustomMetric, PerformanceSnapshot, WidgetOutput};

use crate::error::InspectorError;
use crate::protocol::{
    R4InspectionViewState, R4RenderDiagnosticsSummary, R5FeatureStateSnapshot,
    R5RenderDiagnosticsSummary,
};
use crate::registry::{EntitySnapshot, InspectorComponentRegistry};

pub const DEFAULT_TIMING_WINDOW: usize = 60;

pub const DEFAULT_DEBUG_OVERLAY_HOTKEY: InputChord =
    InputChord::character('d').with_ctrl().with_shift();

pub const DEBUG_OVERLAY_TOGGLE_COMMAND_ID: &str = "inspector.debug_overlay.toggle";

pub const PERF_METRIC_GROUP_3D: &str = "3D Engine";

pub const PERF_METRIC_FIXED_UPDATE: &str = "3D FixedUpdate";

pub const PERF_METRIC_DRAW_CALLS: &str = "3D DrawCalls";

pub const PERF_METRIC_TRIANGLES: &str = "3D Triangles";

pub const PERF_METRIC_RENDER_PASSES: &str = "3D Render Passes";

pub const PERF_METRIC_CULLING: &str = "3D Culling";

pub const PERF_METRIC_VRAM: &str = "3D VRAM";

pub const PERF_METRIC_R4_PIPELINE: &str = "3D R4 Pipeline";

pub const PERF_METRIC_R4_INSPECTION: &str = "3D Pass Inspect";

pub const PERF_METRIC_R5_PIPELINE: &str = "3D R5 Pipeline";

pub const PERF_METRIC_R5_FOG_MODE: &str = "3D Fog Mode";

pub const PERF_METRIC_R5_VIEWPORT_ROLE: &str = "3D Viewport Role";

pub const PERF_METRIC_R6_PIPELINE: &str = "3D R6 Pipeline";

pub const PERF_METRIC_R6_ATMOSPHERE_COUPLING: &str = "3D Sky/Cloud R6";

pub const PERF_METRIC_R6_DDGI_FOG: &str = "3D DDGI/Fog R6";

pub const PERF_METRIC_R7_BACKEND: &str = "3D R7 Backend";

pub const PERF_METRIC_R7_ASYNC_COMPUTE: &str = "3D Async Compute";

pub const PERF_METRIC_R7_PIPELINE_CACHE: &str = "3D Pipeline Cache";

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct R6PipelineFeatureStateSnapshot {
    #[serde(default)]
    pub hiz_mdi_enabled: bool,
    #[serde(default)]
    pub sky_cloud_coupling_enabled: bool,
    #[serde(default)]
    pub volumetric_cloud_shadow_enabled: bool,
    #[serde(default)]
    pub ddgi_probe_relocation_enabled: bool,
    #[serde(default)]
    pub volumetric_fog_gi_indirect_weight: f32,
}

impl Default for R6PipelineFeatureStateSnapshot {
    fn default() -> Self {
        Self::new()
    }
}

impl R6PipelineFeatureStateSnapshot {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            hiz_mdi_enabled: false,
            sky_cloud_coupling_enabled: false,
            volumetric_cloud_shadow_enabled: false,
            ddgi_probe_relocation_enabled: false,
            volumetric_fog_gi_indirect_weight: 0.0,
        }
    }

    #[must_use]
    pub const fn with_hiz_mdi_enabled(mut self, enabled: bool) -> Self {
        self.hiz_mdi_enabled = enabled;
        self
    }

    #[must_use]
    pub const fn with_sky_cloud_coupling_enabled(mut self, enabled: bool) -> Self {
        self.sky_cloud_coupling_enabled = enabled;
        self
    }

    #[must_use]
    pub const fn with_volumetric_cloud_shadow_enabled(mut self, enabled: bool) -> Self {
        self.volumetric_cloud_shadow_enabled = enabled;
        self
    }

    #[must_use]
    pub const fn with_ddgi_probe_relocation_enabled(mut self, enabled: bool) -> Self {
        self.ddgi_probe_relocation_enabled = enabled;
        self
    }

    #[must_use]
    pub fn with_volumetric_fog_gi_indirect_weight(mut self, weight: f32) -> Self {
        self.volumetric_fog_gi_indirect_weight = sanitize_r6_weight(weight);
        self
    }

    #[must_use]
    pub fn sanitized_gi_indirect_weight(&self) -> f32 {
        sanitize_r6_weight(self.volumetric_fog_gi_indirect_weight)
    }

    #[must_use]
    pub fn volumetric_fog_gi_indirect_active(&self) -> bool {
        self.sanitized_gi_indirect_weight() > 0.0
    }

    #[must_use]
    pub fn is_any_feature_enabled(&self) -> bool {
        self.hiz_mdi_enabled
            || self.sky_cloud_coupling_enabled
            || self.volumetric_cloud_shadow_enabled
            || self.ddgi_probe_relocation_enabled
            || self.volumetric_fog_gi_indirect_active()
    }

    #[must_use]
    pub fn active_feature_labels(&self) -> Vec<&'static str> {
        let mut labels = Vec::new();
        if self.hiz_mdi_enabled {
            labels.push("HiZ-MDI");
        }
        if self.sky_cloud_coupling_enabled {
            labels.push("SkyCloudCoupling");
        }
        if self.volumetric_cloud_shadow_enabled {
            labels.push("CloudShadow2D");
        }
        if self.ddgi_probe_relocation_enabled {
            labels.push("DDGI-Relocation");
        }
        if self.volumetric_fog_gi_indirect_active() {
            labels.push("VolFog-GI");
        }
        labels
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct R6PipelineDiagnosticsSummary {
    pub executed_pass_count: u32,
    pub culled_pass_count: u32,
    pub hiz_mdi_pass_executed: bool,
    pub cloud_shadow_pass_executed: bool,
    pub ddgi_relocation_pass_executed: bool,
    pub volumetric_fog_gi_pass_executed: bool,
    #[serde(default)]
    pub active_r6_pass_names: Vec<String>,
    #[serde(default)]
    pub feature_state: R6PipelineFeatureStateSnapshot,
}

impl R6PipelineDiagnosticsSummary {
    #[must_use]
    pub fn from_render_diagnostics_and_state(
        diag: &RenderDiagnosticsSnapshot,
        mut feature_state: R6PipelineFeatureStateSnapshot,
    ) -> Self {
        feature_state.volumetric_fog_gi_indirect_weight =
            feature_state.sanitized_gi_indirect_weight();
        let fog_gi_active = feature_state.volumetric_fog_gi_indirect_active();
        let mut active_r6_pass_names = Vec::new();
        let mut hiz_mdi_pass_executed = false;
        let mut cloud_shadow_pass_executed = false;
        let mut ddgi_relocation_pass_executed = false;
        let mut volumetric_fog_gi_pass_executed = false;

        for pass in &diag.passes {
            if pass.status != RenderPassStatus::Executed {
                continue;
            }
            let lower = pass.name.to_ascii_lowercase();
            let mut matched = false;
            if lower.contains("hiz_mdi")
                || lower.contains("mdi_compact")
                || lower.contains("indirect_compact")
            {
                hiz_mdi_pass_executed = true;
                matched = true;
            }
            if lower.contains("cloud_shadow") {
                cloud_shadow_pass_executed = true;
                matched = true;
            }
            if lower.contains("ddgi_reloc") || lower.contains("probe_reloc") {
                ddgi_relocation_pass_executed = true;
                matched = true;
            }
            if fog_gi_active && (lower.contains("volumetric_fog") || lower.contains("froxel")) {
                volumetric_fog_gi_pass_executed = true;
                matched = true;
            }
            if matched {
                active_r6_pass_names.push(pass.name.clone());
            }
        }

        Self {
            executed_pass_count: diag.executed_pass_count,
            culled_pass_count: diag.culled_pass_count,
            hiz_mdi_pass_executed,
            cloud_shadow_pass_executed,
            ddgi_relocation_pass_executed,
            volumetric_fog_gi_pass_executed,
            active_r6_pass_names,
            feature_state,
        }
    }

    #[must_use]
    pub fn active_r6_stage_labels(&self) -> Vec<&'static str> {
        let mut stages = Vec::new();
        if self.hiz_mdi_pass_executed {
            stages.push("HiZ-MDI");
        }
        if self.cloud_shadow_pass_executed {
            stages.push("CloudShadow2D");
        }
        if self.ddgi_relocation_pass_executed {
            stages.push("DDGI-Relocation");
        }
        if self.volumetric_fog_gi_pass_executed {
            stages.push("VolFog-GI");
        }
        stages
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum R7ExecutionBackendView {
    #[default]
    RenderGraphUnified,
    DirectLegacy,
}

impl R7ExecutionBackendView {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::RenderGraphUnified => "RenderGraphUnified",
            Self::DirectLegacy => "DirectLegacy",
        }
    }

    #[must_use]
    pub fn from_backend_name(name: &str) -> Option<Self> {
        match name.trim() {
            "RenderGraphUnified" | "render_graph_unified" => Some(Self::RenderGraphUnified),
            "DirectLegacy" | "direct_legacy" => Some(Self::DirectLegacy),
            _ => None,
        }
    }
}

#[must_use]
pub const fn async_compute_mode_label(mode: AsyncComputeMode) -> &'static str {
    match mode {
        AsyncComputeMode::SingleQueueFallback => "SingleQueueFallback",
        AsyncComputeMode::DedicatedAsyncCompute => "DedicatedAsyncCompute",
    }
}

#[must_use]
pub const fn async_compute_fallback_reason_label(
    reason: AsyncComputeFallbackReason,
) -> &'static str {
    match reason {
        AsyncComputeFallbackReason::DisabledByRequest => "DisabledByRequest",
        AsyncComputeFallbackReason::CpuDeviceForcedFallback => "CpuDeviceForcedFallback",
        AsyncComputeFallbackReason::NoDedicatedComputeFamily => "NoDedicatedComputeFamily",
        AsyncComputeFallbackReason::MissingTimelineSemaphoreFeature => {
            "MissingTimelineSemaphoreFeature"
        }
        AsyncComputeFallbackReason::MissingSynchronization2Feature => {
            "MissingSynchronization2Feature"
        }
        AsyncComputeFallbackReason::MissingComputeQueueHandle => "MissingComputeQueueHandle",
        AsyncComputeFallbackReason::SameQueueFamilyAsGraphics => "SameQueueFamilyAsGraphics",
    }
}

#[must_use]
pub const fn pipeline_cache_status_label(outcome: PipelineCacheLoadOutcome) -> &'static str {
    match outcome {
        PipelineCacheLoadOutcome::Loaded => "Loaded",
        PipelineCacheLoadOutcome::Rebuilt(_) => "Rebuilt",
    }
}

#[must_use]
pub const fn pipeline_cache_invalidate_reason_label(
    reason: PipelineCacheInvalidateReason,
) -> &'static str {
    match reason {
        PipelineCacheInvalidateReason::MissingFile => "MissingFile",
        PipelineCacheInvalidateReason::IoError => "IoError",
        PipelineCacheInvalidateReason::EmptyInput => "EmptyInput",
        PipelineCacheInvalidateReason::TruncatedHeader => "TruncatedHeader",
        PipelineCacheInvalidateReason::InvalidMagic => "InvalidMagic",
        PipelineCacheInvalidateReason::UnsupportedFormatVersion { .. } => {
            "UnsupportedFormatVersion"
        }
        PipelineCacheInvalidateReason::VendorIdMismatch { .. } => "VendorIdMismatch",
        PipelineCacheInvalidateReason::DeviceIdMismatch { .. } => "DeviceIdMismatch",
        PipelineCacheInvalidateReason::PipelineCacheUuidMismatch => "PipelineCacheUuidMismatch",
        PipelineCacheInvalidateReason::EmptyPayload => "EmptyPayload",
        PipelineCacheInvalidateReason::CrcMismatch { .. } => "CrcMismatch",
        PipelineCacheInvalidateReason::DriverRejected => "DriverRejected",
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct R7AsyncComputeDiagnosticsSummary {
    pub requested_enabled: bool,
    pub active_mode: String,
    pub async_compute_active: bool,
    #[serde(default)]
    pub fallback_reason: Option<String>,
    pub active_compute_queue_family: u32,
    pub requires_qfot: bool,
    pub is_cpu_device: bool,
}

impl R7AsyncComputeDiagnosticsSummary {
    #[must_use]
    pub fn from_diagnostics(diag: &AsyncComputeDiagnostics) -> Self {
        Self {
            requested_enabled: diag.requested_enabled,
            active_mode: async_compute_mode_label(diag.active_mode).to_owned(),
            async_compute_active: diag.async_compute_active,
            fallback_reason: diag
                .fallback_reason
                .map(|reason| async_compute_fallback_reason_label(reason).to_owned()),
            active_compute_queue_family: diag.active_compute_queue_family,
            requires_qfot: diag.requires_qfot,
            is_cpu_device: diag.capabilities.is_cpu_device,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct R7PipelineCacheDiagnosticsSummary {
    pub status: String,
    pub loaded: bool,
    #[serde(default)]
    pub invalidate_reason: Option<String>,
    #[serde(default)]
    pub invalidate_detail: Option<String>,
}

impl R7PipelineCacheDiagnosticsSummary {
    #[must_use]
    pub fn from_outcome(outcome: PipelineCacheLoadOutcome) -> Self {
        match outcome {
            PipelineCacheLoadOutcome::Loaded => Self {
                status: pipeline_cache_status_label(outcome).to_owned(),
                loaded: true,
                invalidate_reason: None,
                invalidate_detail: None,
            },
            PipelineCacheLoadOutcome::Rebuilt(reason) => Self {
                status: pipeline_cache_status_label(outcome).to_owned(),
                loaded: false,
                invalidate_reason: Some(pipeline_cache_invalidate_reason_label(reason).to_owned()),
                invalidate_detail: Some(reason.to_string()),
            },
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct R7RenderDiagnosticsSummary {
    #[serde(default)]
    pub execution_backend: R7ExecutionBackendView,
    #[serde(default)]
    pub async_compute: Option<R7AsyncComputeDiagnosticsSummary>,
    #[serde(default)]
    pub pipeline_cache: Option<R7PipelineCacheDiagnosticsSummary>,
}

impl R7RenderDiagnosticsSummary {
    #[must_use]
    pub fn from_parts(
        execution_backend: R7ExecutionBackendView,
        async_compute: Option<AsyncComputeDiagnostics>,
        pipeline_cache_outcome: Option<PipelineCacheLoadOutcome>,
    ) -> Self {
        Self {
            execution_backend,
            async_compute: async_compute
                .as_ref()
                .map(R7AsyncComputeDiagnosticsSummary::from_diagnostics),
            pipeline_cache: pipeline_cache_outcome
                .map(R7PipelineCacheDiagnosticsSummary::from_outcome),
        }
    }
}

#[must_use]
fn sanitize_r6_weight(weight: f32) -> f32 {
    if weight.is_finite() && weight > 0.0 {
        weight
    } else {
        0.0
    }
}

#[must_use]
const fn on_off_label(enabled: bool) -> &'static str {
    if enabled { "On" } else { "Off" }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DebugVizToggles {
    #[serde(default)]
    pub physics_kcc: bool,
    #[serde(default)]
    pub camera_arm: bool,
    #[serde(default)]
    pub navmesh: bool,
    #[serde(default)]
    pub flow_field: bool,
    #[serde(default)]
    pub skin_bounds: bool,
}

impl DebugVizToggles {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            physics_kcc: false,
            camera_arm: false,
            navmesh: false,
            flow_field: false,
            skin_bounds: false,
        }
    }

    #[must_use]
    pub const fn any_enabled(&self) -> bool {
        self.physics_kcc || self.camera_arm || self.navmesh || self.flow_field || self.skin_bounds
    }

    pub fn reset(&mut self) {
        *self = Self::new();
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct FrameTimingStats {
    window_capacity: usize,
    samples_ms: VecDeque<f32>,
    last_frame_ms: f32,
    last_fixed_steps: u32,
    last_tick: u64,
    last_frame_count: u64,
}

impl Default for FrameTimingStats {
    fn default() -> Self {
        Self::new(DEFAULT_TIMING_WINDOW)
    }
}

impl FrameTimingStats {
    #[must_use]
    pub fn new(window_capacity: usize) -> Self {
        let cap = window_capacity.max(1);
        Self {
            window_capacity: cap,
            samples_ms: VecDeque::with_capacity(cap),
            last_frame_ms: 0.0,
            last_fixed_steps: 0,
            last_tick: 0,
            last_frame_count: 0,
        }
    }

    pub fn record(&mut self, frame_dt_seconds: f32, report: FrameReport) {
        let clamped = if frame_dt_seconds.is_finite() && frame_dt_seconds > 0.0 {
            frame_dt_seconds * 1000.0
        } else {
            0.0
        };
        if self.samples_ms.len() >= self.window_capacity {
            let _ = self.samples_ms.pop_front();
        }
        self.samples_ms.push_back(clamped);
        self.last_frame_ms = clamped;
        self.last_fixed_steps = report.fixed_steps;
        self.last_tick = report.tick;
        self.last_frame_count = report.frame_count;
    }

    #[must_use]
    pub const fn last_frame_ms(&self) -> f32 {
        self.last_frame_ms
    }

    #[must_use]
    pub fn avg_frame_ms(&self) -> f32 {
        if self.samples_ms.is_empty() {
            return 0.0;
        }
        let sum: f32 = self.samples_ms.iter().copied().sum();
        sum / (self.samples_ms.len() as f32)
    }

    #[must_use]
    pub fn max_frame_ms(&self) -> f32 {
        self.samples_ms.iter().copied().fold(0.0_f32, f32::max)
    }

    #[must_use]
    pub fn fps(&self) -> f32 {
        let avg = self.avg_frame_ms();
        if avg > 1e-4 { 1000.0 / avg } else { 0.0 }
    }

    #[must_use]
    pub const fn last_fixed_steps(&self) -> u32 {
        self.last_fixed_steps
    }

    #[must_use]
    pub const fn last_tick(&self) -> u64 {
        self.last_tick
    }

    #[must_use]
    pub const fn last_frame_count(&self) -> u64 {
        self.last_frame_count
    }

    #[must_use]
    pub fn sample_count(&self) -> usize {
        self.samples_ms.len()
    }

    pub fn reset(&mut self) {
        self.samples_ms.clear();
        self.last_frame_ms = 0.0;
        self.last_fixed_steps = 0;
        self.last_tick = 0;
        self.last_frame_count = 0;
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DebugOverlaySummary {
    pub visible: bool,
    pub toggle_hotkey: Option<InputChord>,
    pub fixed_steps: u32,
    pub tick: u64,
    pub draw_calls: u32,
    pub triangles: u64,
    pub executed_pass_count: u32,
    pub culled_pass_count: u32,
    pub executed_pass_names: Vec<String>,
    pub culling: CullingDiagnostics,
    pub vram_bytes: u64,
    pub inspected_entity_bits: Option<u64>,
    #[serde(default)]
    pub viz_toggles: DebugVizToggles,
    #[serde(default)]
    pub active_inspection: Option<R4InspectionViewState>,
    #[serde(default)]
    pub r4_diagnostics: R4RenderDiagnosticsSummary,
    #[serde(default)]
    pub r5_diagnostics: R5RenderDiagnosticsSummary,
    #[serde(default)]
    pub r6_diagnostics: R6PipelineDiagnosticsSummary,
    #[serde(default)]
    pub r7_diagnostics: R7RenderDiagnosticsSummary,
}

#[derive(Debug, Clone)]
pub struct DebugOverlayState {
    visible: bool,
    toggle_hotkey: Option<InputChord>,
    timing: FrameTimingStats,
    diagnostics: RenderDiagnosticsSnapshot,
    inspected_entity: Option<EntitySnapshot>,
    viz_toggles: DebugVizToggles,
    viewport_debug_panel: Viewport3DDebugInspectorPanel,
    inspection_mip_level: u32,
    inspection_remap_override: Option<PassChannelRemap>,
    active_inspection: Option<R4InspectionViewState>,
    host_diagnostics: Option<HostDiagnosticsSnapshot>,
    r5_feature_state: R5FeatureStateSnapshot,
    r6_feature_state: R6PipelineFeatureStateSnapshot,
    r7_execution_backend: R7ExecutionBackendView,
    r7_async_compute: Option<AsyncComputeDiagnostics>,
    r7_pipeline_cache_outcome: Option<PipelineCacheLoadOutcome>,
}

impl Default for DebugOverlayState {
    fn default() -> Self {
        Self::new()
    }
}

impl DebugOverlayState {
    #[must_use]
    pub fn new() -> Self {
        Self {
            visible: false,
            toggle_hotkey: Some(DEFAULT_DEBUG_OVERLAY_HOTKEY),
            timing: FrameTimingStats::default(),
            diagnostics: RenderDiagnosticsSnapshot::default(),
            inspected_entity: None,
            viz_toggles: DebugVizToggles::new(),
            viewport_debug_panel: Viewport3DDebugInspectorPanel::new(),
            inspection_mip_level: 0,
            inspection_remap_override: None,
            active_inspection: None,
            host_diagnostics: None,
            r5_feature_state: R5FeatureStateSnapshot::default(),
            r6_feature_state: R6PipelineFeatureStateSnapshot::default(),
            r7_execution_backend: R7ExecutionBackendView::default(),
            r7_async_compute: None,
            r7_pipeline_cache_outcome: None,
        }
    }

    #[must_use]
    pub const fn with_toggle_hotkey(mut self, hotkey: Option<InputChord>) -> Self {
        self.toggle_hotkey = match hotkey {
            Some(chord) => Some(chord.normalized()),
            None => None,
        };
        self
    }

    #[must_use]
    pub const fn toggle_hotkey(&self) -> Option<InputChord> {
        self.toggle_hotkey
    }

    pub const fn set_toggle_hotkey(&mut self, hotkey: Option<InputChord>) {
        self.toggle_hotkey = match hotkey {
            Some(chord) => Some(chord.normalized()),
            None => None,
        };
    }

    pub const fn reset_toggle_hotkey(&mut self) {
        self.toggle_hotkey = Some(DEFAULT_DEBUG_OVERLAY_HOTKEY);
    }

    pub fn handle_hotkey(&mut self, chord: InputChord) -> bool {
        let Some(expected) = self.toggle_hotkey else {
            return false;
        };
        if chord.normalized() == expected {
            let _ = self.toggle();
            true
        } else {
            false
        }
    }

    pub fn toggle(&mut self) -> bool {
        self.visible = !self.visible;
        self.visible
    }

    pub fn set_visible(&mut self, visible: bool) {
        self.visible = visible;
    }

    #[must_use]
    pub const fn is_visible(&self) -> bool {
        self.visible
    }

    #[must_use]
    pub const fn timing(&self) -> &FrameTimingStats {
        &self.timing
    }

    #[must_use]
    pub const fn render_diagnostics(&self) -> &RenderDiagnosticsSnapshot {
        &self.diagnostics
    }

    #[must_use]
    pub const fn inspected_entity(&self) -> Option<&EntitySnapshot> {
        self.inspected_entity.as_ref()
    }

    #[must_use]
    pub const fn viz_toggles(&self) -> DebugVizToggles {
        self.viz_toggles
    }

    #[must_use]
    pub fn viz_toggles_mut(&mut self) -> &mut DebugVizToggles {
        &mut self.viz_toggles
    }

    pub fn set_viz_toggles(&mut self, toggles: DebugVizToggles) {
        self.viz_toggles = toggles;
    }

    #[must_use]
    pub const fn viewport_debug_panel(&self) -> &Viewport3DDebugInspectorPanel {
        &self.viewport_debug_panel
    }

    #[must_use]
    pub fn viewport_debug_panel_mut(&mut self) -> &mut Viewport3DDebugInspectorPanel {
        &mut self.viewport_debug_panel
    }

    pub fn sync_viewport_debug_panel(&mut self, host: &Viewport3DHostController) {
        sync_debug_panel_from_host(&mut self.viewport_debug_panel, host);
        self.active_inspection = host
            .active_pass_inspection()
            .as_ref()
            .map(R4InspectionViewState::from_target);
        if let Some(active) = &self.active_inspection {
            self.inspection_mip_level = active.mip_level;
        }
        self.host_diagnostics = Some(host.diagnostics());
        self.r5_feature_state.viewport_routing.viewport_role = host.viewport_role();
        self.r5_feature_state.viewport_routing.scene_domain_id = host.scene_domain_id();
    }

    pub fn apply_viewport_debug_action(
        &mut self,
        action: &DebugInspectorAction,
        host: &Viewport3DHostController,
    ) -> Result<(), String> {
        apply_debug_panel_action_to_host(&mut self.viewport_debug_panel, action, host)?;
        if matches!(action, DebugInspectorAction::SelectBuffer { .. })
            && (self.inspection_mip_level > 0 || self.inspection_remap_override.is_some())
            && let Some(mut target) = host.active_pass_inspection()
        {
            target.mip_level = self.inspection_mip_level;
            if let Some(remap) = self.inspection_remap_override {
                target.remap = remap;
            }
            host.set_pass_inspection(Some(target))
                .map_err(|err| err.to_string())?;
        }
        self.active_inspection = host
            .active_pass_inspection()
            .as_ref()
            .map(R4InspectionViewState::from_target);
        self.host_diagnostics = Some(host.diagnostics());
        Ok(())
    }

    pub fn handle_viewport_debug_hit(
        &mut self,
        base_node_id: u64,
        hit_node_id: u64,
        host: &Viewport3DHostController,
    ) -> Option<DebugInspectorAction> {
        let action = self
            .viewport_debug_panel
            .handle_hit(base_node_id, hit_node_id)?;
        let _ = self.apply_viewport_debug_action(&action, host);
        Some(action)
    }

    #[must_use]
    pub const fn inspection_mip_level(&self) -> u32 {
        self.inspection_mip_level
    }

    pub fn set_inspection_mip_level(
        &mut self,
        mip_level: u32,
        host: &Viewport3DHostController,
    ) -> Result<(), String> {
        self.inspection_mip_level = mip_level;
        if let Some(mut active) = host.active_pass_inspection() {
            active.mip_level = mip_level;
            host.set_pass_inspection(Some(active))
                .map_err(|err| err.to_string())?;
        }
        self.sync_viewport_debug_panel(host);
        Ok(())
    }

    #[must_use]
    pub const fn inspection_remap_override(&self) -> Option<PassChannelRemap> {
        self.inspection_remap_override
    }

    pub fn set_inspection_remap_override(
        &mut self,
        remap: Option<PassChannelRemap>,
        host: &Viewport3DHostController,
    ) -> Result<(), String> {
        self.inspection_remap_override = remap;
        if let Some(mut active) = host.active_pass_inspection() {
            if let Some(override_remap) = remap {
                active.remap = override_remap;
            } else {
                let entries = host.list_inspectable_passes();
                if let Some(entry) = entries.iter().find(|entry| {
                    entry.pass_name == active.capture.pass_name
                        && active.capture.canvas_name.as_deref() == Some(entry.canvas_name.as_str())
                }) {
                    active.remap = entry.default_remap;
                }
            }
            active.mip_level = self.inspection_mip_level;
            host.set_pass_inspection(Some(active))
                .map_err(|err| err.to_string())?;
        }
        self.sync_viewport_debug_panel(host);
        Ok(())
    }

    pub fn set_pass_inspection_target(
        &mut self,
        target: Option<PassInspectionTarget>,
        host: &Viewport3DHostController,
    ) -> Result<(), String> {
        if let Some(ref resolved) = target {
            self.inspection_mip_level = resolved.mip_level;
        }
        host.set_pass_inspection(target)
            .map_err(|err| err.to_string())?;
        self.sync_viewport_debug_panel(host);
        Ok(())
    }

    pub fn inspect_octahedral_normal(
        &mut self,
        pass_name: impl Into<String>,
        canvas_name: impl Into<String>,
        mip_level: u32,
        host: &Viewport3DHostController,
    ) -> Result<(), String> {
        self.inspection_remap_override = Some(PassChannelRemap::OctahedralNormal);
        let target = PassInspectionTarget::pass_canvas(
            pass_name,
            canvas_name,
            PassChannelRemap::OctahedralNormal,
        )
        .with_mip_level(mip_level);
        self.set_pass_inspection_target(Some(target), host)
    }

    pub fn inspect_hiz_mip(
        &mut self,
        pass_name: impl Into<String>,
        canvas_name: impl Into<String>,
        mip_level: u32,
        host: &Viewport3DHostController,
    ) -> Result<(), String> {
        self.inspection_remap_override = Some(PassChannelRemap::LinearDepth);
        let target = PassInspectionTarget::pass_canvas(
            pass_name,
            canvas_name,
            PassChannelRemap::LinearDepth,
        )
        .with_mip_level(mip_level);
        self.set_pass_inspection_target(Some(target), host)
    }

    #[must_use]
    pub const fn active_inspection(&self) -> Option<&R4InspectionViewState> {
        self.active_inspection.as_ref()
    }

    #[must_use]
    pub const fn host_diagnostics(&self) -> Option<&HostDiagnosticsSnapshot> {
        self.host_diagnostics.as_ref()
    }

    #[must_use]
    pub fn r4_diagnostics_summary(&self) -> R4RenderDiagnosticsSummary {
        R4RenderDiagnosticsSummary::from_render_diagnostics(&self.diagnostics)
    }

    pub fn set_r5_feature_state(&mut self, state: R5FeatureStateSnapshot) {
        self.r5_feature_state = state;
    }

    #[must_use]
    pub const fn r5_feature_state(&self) -> &R5FeatureStateSnapshot {
        &self.r5_feature_state
    }

    pub fn set_r6_feature_state(&mut self, mut state: R6PipelineFeatureStateSnapshot) {
        state.volumetric_fog_gi_indirect_weight = state.sanitized_gi_indirect_weight();
        self.r6_feature_state = state;
    }

    #[must_use]
    pub const fn r6_feature_state(&self) -> &R6PipelineFeatureStateSnapshot {
        &self.r6_feature_state
    }

    #[must_use]
    pub const fn hiz_mdi_enabled(&self) -> bool {
        self.r6_feature_state.hiz_mdi_enabled
    }

    #[must_use]
    pub const fn sky_cloud_coupling_enabled(&self) -> bool {
        self.r6_feature_state.sky_cloud_coupling_enabled
    }

    #[must_use]
    pub const fn volumetric_cloud_shadow_enabled(&self) -> bool {
        self.r6_feature_state.volumetric_cloud_shadow_enabled
    }

    #[must_use]
    pub const fn ddgi_probe_relocation_enabled(&self) -> bool {
        self.r6_feature_state.ddgi_probe_relocation_enabled
    }

    #[must_use]
    pub fn volumetric_fog_gi_indirect_weight(&self) -> f32 {
        self.r6_feature_state.sanitized_gi_indirect_weight()
    }

    #[must_use]
    pub fn r6_diagnostics_summary(&self) -> R6PipelineDiagnosticsSummary {
        R6PipelineDiagnosticsSummary::from_render_diagnostics_and_state(
            &self.diagnostics,
            self.r6_feature_state,
        )
    }

    #[must_use]
    pub fn r6_performance_custom_metrics(&self) -> Vec<CustomMetric> {
        let r6 = self.r6_diagnostics_summary();
        let stages = r6.active_r6_stage_labels();
        let configured = r6.feature_state.active_feature_labels();
        let pipeline_value = if !stages.is_empty() {
            stages.join(" | ")
        } else if !configured.is_empty() {
            configured.join(" | ")
        } else {
            "Off".to_owned()
        };
        let state = &r6.feature_state;
        vec![
            CustomMetric::new(PERF_METRIC_R6_PIPELINE, pipeline_value)
                .with_detail(format!(
                    "{} passes | mdi:{}",
                    r6.active_r6_pass_names.len(),
                    on_off_label(state.hiz_mdi_enabled)
                ))
                .with_group(PERF_METRIC_GROUP_3D),
            CustomMetric::new(
                PERF_METRIC_R6_ATMOSPHERE_COUPLING,
                format!(
                    "sky-cloud:{} | shadow2d:{}",
                    on_off_label(state.sky_cloud_coupling_enabled),
                    on_off_label(state.volumetric_cloud_shadow_enabled)
                ),
            )
            .with_group(PERF_METRIC_GROUP_3D),
            CustomMetric::new(
                PERF_METRIC_R6_DDGI_FOG,
                format!(
                    "reloc:{} | fog-gi:{:.2}",
                    on_off_label(state.ddgi_probe_relocation_enabled),
                    state.sanitized_gi_indirect_weight()
                ),
            )
            .with_group(PERF_METRIC_GROUP_3D),
        ]
    }

    pub fn set_r7_execution_backend(&mut self, backend: R7ExecutionBackendView) {
        self.r7_execution_backend = backend;
    }

    #[must_use]
    pub const fn r7_execution_backend(&self) -> R7ExecutionBackendView {
        self.r7_execution_backend
    }

    pub fn set_r7_async_compute_diagnostics(
        &mut self,
        diagnostics: Option<AsyncComputeDiagnostics>,
    ) {
        self.r7_async_compute = diagnostics;
    }

    #[must_use]
    pub const fn r7_async_compute_diagnostics(&self) -> Option<AsyncComputeDiagnostics> {
        self.r7_async_compute
    }

    pub fn set_r7_pipeline_cache_outcome(&mut self, outcome: Option<PipelineCacheLoadOutcome>) {
        self.r7_pipeline_cache_outcome = outcome;
    }

    #[must_use]
    pub const fn r7_pipeline_cache_outcome(&self) -> Option<PipelineCacheLoadOutcome> {
        self.r7_pipeline_cache_outcome
    }

    pub fn update_r7_diagnostics(
        &mut self,
        execution_backend: R7ExecutionBackendView,
        async_compute: Option<AsyncComputeDiagnostics>,
        pipeline_cache_outcome: Option<PipelineCacheLoadOutcome>,
    ) {
        self.r7_execution_backend = execution_backend;
        self.r7_async_compute = async_compute;
        self.r7_pipeline_cache_outcome = pipeline_cache_outcome;
    }

    #[must_use]
    pub fn r7_diagnostics_summary(&self) -> R7RenderDiagnosticsSummary {
        R7RenderDiagnosticsSummary::from_parts(
            self.r7_execution_backend,
            self.r7_async_compute,
            self.r7_pipeline_cache_outcome,
        )
    }

    #[must_use]
    pub fn r7_performance_custom_metrics(&self) -> Vec<CustomMetric> {
        let r7 = self.r7_diagnostics_summary();
        let backend_metric =
            CustomMetric::new(PERF_METRIC_R7_BACKEND, r7.execution_backend.label())
                .with_detail(format!(
                    "{} exec / {} culled",
                    self.diagnostics.executed_pass_count, self.diagnostics.culled_pass_count
                ))
                .with_group(PERF_METRIC_GROUP_3D);

        let async_compute_metric = if let Some(ac) = &r7.async_compute {
            let detail = if let Some(reason) = &ac.fallback_reason {
                format!(
                    "active:{} | reason:{} | qf:{} | qfot:{}",
                    on_off_label(ac.async_compute_active),
                    reason,
                    ac.active_compute_queue_family,
                    on_off_label(ac.requires_qfot)
                )
            } else {
                format!(
                    "active:{} | qf:{} | qfot:{}",
                    on_off_label(ac.async_compute_active),
                    ac.active_compute_queue_family,
                    on_off_label(ac.requires_qfot)
                )
            };
            CustomMetric::new(PERF_METRIC_R7_ASYNC_COMPUTE, ac.active_mode.clone())
                .with_detail(detail)
                .with_group(PERF_METRIC_GROUP_3D)
        } else {
            CustomMetric::new(PERF_METRIC_R7_ASYNC_COMPUTE, "Unavailable")
                .with_detail("unreported")
                .with_group(PERF_METRIC_GROUP_3D)
        };

        let pipeline_cache_metric = if let Some(cache) = &r7.pipeline_cache {
            let detail = match (&cache.invalidate_reason, &cache.invalidate_detail) {
                (Some(reason), Some(desc)) => format!("{reason} | {desc}"),
                (Some(reason), None) => reason.clone(),
                (None, _) => "persisted cache hit".to_owned(),
            };
            CustomMetric::new(PERF_METRIC_R7_PIPELINE_CACHE, cache.status.clone())
                .with_detail(detail)
                .with_group(PERF_METRIC_GROUP_3D)
        } else {
            CustomMetric::new(PERF_METRIC_R7_PIPELINE_CACHE, "Unavailable")
                .with_detail("unreported")
                .with_group(PERF_METRIC_GROUP_3D)
        };

        vec![backend_metric, async_compute_metric, pipeline_cache_metric]
    }

    pub fn sync_viewport_r5_routing(
        &mut self,
        host: &Viewport3DHostController,
        viewport_id: u64,
        device_raw: u64,
    ) {
        let scene_domain_id = host.scene_domain_id();
        let domain = host
            .shared_world_state()
            .domain_diagnostics(device_raw, scene_domain_id);
        self.r5_feature_state.viewport_routing.viewport_id = viewport_id;
        self.r5_feature_state.viewport_routing.viewport_role = host.viewport_role();
        self.r5_feature_state.viewport_routing.scene_domain_id = scene_domain_id;
        self.r5_feature_state.viewport_routing.primary_viewport_id = domain.primary_viewport_id;
        self.r5_feature_state.viewport_routing.registered_viewports = domain.registered_viewports;
        self.r5_feature_state.viewport_routing.published_canvases = domain.published_canvases;
        self.r5_feature_state.viewport_routing.last_publish_frame = domain.last_publish_frame;
        self.r5_feature_state.viewport_routing.invalidation_count = domain.invalidation_count;
    }

    #[must_use]
    pub fn r5_diagnostics_summary(&self) -> R5RenderDiagnosticsSummary {
        R5RenderDiagnosticsSummary::from_render_diagnostics_and_state(
            &self.diagnostics,
            self.r5_feature_state.clone(),
        )
    }

    #[must_use]
    pub fn r5_performance_custom_metrics(&self) -> Vec<CustomMetric> {
        let r5 = self.r5_diagnostics_summary();
        let stages = r5.active_r5_stage_labels();
        let configured = r5.feature_state.active_feature_labels();
        let pipeline_value = if !stages.is_empty() {
            stages.join(" | ")
        } else if !configured.is_empty() {
            configured.join(" | ")
        } else {
            "Idle".to_owned()
        };
        let routing = &r5.feature_state.viewport_routing;
        let stencil = &r5.feature_state.stencil_bit_table;
        vec![
            CustomMetric::new(PERF_METRIC_R5_PIPELINE, pipeline_value)
                .with_detail(format!(
                    "{} passes | stencil 0x{:02X} ({} groups)",
                    r5.active_r5_pass_names.len(),
                    stencil.active_mask,
                    stencil.write_group_count
                ))
                .with_group(PERF_METRIC_GROUP_3D),
            CustomMetric::new(
                PERF_METRIC_R5_FOG_MODE,
                r5.feature_state.effective_fog_mode.clone(),
            )
            .with_detail(format!(
                "fog:{} | cloud:{}",
                r5.feature_state
                    .volumetric_fog_tier
                    .as_deref()
                    .unwrap_or("Off"),
                r5.feature_state
                    .volumetric_cloud_quality
                    .as_deref()
                    .unwrap_or("Off")
            ))
            .with_group(PERF_METRIC_GROUP_3D),
            CustomMetric::new(
                PERF_METRIC_R5_VIEWPORT_ROLE,
                format!(
                    "{} (domain {})",
                    routing.role_label(),
                    routing.scene_domain_id
                ),
            )
            .with_detail(format!(
                "vp {} | {} viewports | {} shared canvases",
                routing.viewport_id,
                routing.registered_viewports,
                routing.published_canvases.len()
            ))
            .with_group(PERF_METRIC_GROUP_3D),
        ]
    }

    #[must_use]
    pub fn r4_performance_custom_metrics(&self) -> Vec<CustomMetric> {
        let r4 = self.r4_diagnostics_summary();
        let stages = r4.active_r4_stage_labels();
        let pipeline_value = if stages.is_empty() {
            "Idle".to_owned()
        } else {
            stages.join(" | ")
        };
        let mut metrics = vec![
            CustomMetric::new(PERF_METRIC_R4_PIPELINE, pipeline_value)
                .with_detail(format!(
                    "{} exec / {} culled | MSAA {}x",
                    r4.executed_pass_count, r4.culled_pass_count, r4.msaa_samples
                ))
                .with_group(PERF_METRIC_GROUP_3D),
        ];
        if let Some(active) = &self.active_inspection {
            let canvas = active.canvas_name.as_deref().unwrap_or("primary");
            metrics.push(
                CustomMetric::new(
                    PERF_METRIC_R4_INSPECTION,
                    format!(
                        "{} (mip {})",
                        remap_display_label(active.remap),
                        active.mip_level
                    ),
                )
                .with_detail(format!(
                    "{}::{} layer {}",
                    active.pass_name, canvas, active.array_layer
                ))
                .with_group(PERF_METRIC_GROUP_3D),
            );
        }
        metrics
    }

    #[must_use]
    pub fn emit_viewport_debug_panel(
        &self,
        node_id: u64,
        rect: Rect,
        state: ControlState,
    ) -> WidgetOutput {
        self.viewport_debug_panel.emit(node_id, rect, state)
    }

    pub fn update_frame(
        &mut self,
        frame_dt_seconds: f32,
        report: FrameReport,
        diagnostics: RenderDiagnosticsSnapshot,
    ) {
        self.timing.record(frame_dt_seconds, report);
        self.diagnostics = diagnostics;
    }

    pub fn inspect_entity(
        &mut self,
        world: &World,
        entity: Entity,
        registry: &InspectorComponentRegistry,
    ) -> Result<&EntitySnapshot, InspectorError> {
        let snapshot = registry.inspect_entity(world, entity)?;
        self.inspected_entity = Some(snapshot);
        self.inspected_entity
            .as_ref()
            .ok_or(InspectorError::EntityNotFound {
                entity_bits: entity.to_bits().get(),
            })
    }

    pub fn clear_inspected_entity(&mut self) {
        self.inspected_entity = None;
    }

    #[must_use]
    pub fn performance_custom_metrics(&self) -> Vec<CustomMetric> {
        let executed_pass_names: Vec<&str> = self
            .diagnostics
            .passes
            .iter()
            .filter(|p| p.status == RenderPassStatus::Executed)
            .map(|p| p.name.as_str())
            .collect();

        let mut render_passes_metric = CustomMetric::new(
            PERF_METRIC_RENDER_PASSES,
            format!(
                "{} exec / {} culled",
                self.diagnostics.executed_pass_count, self.diagnostics.culled_pass_count
            ),
        )
        .with_group(PERF_METRIC_GROUP_3D);
        if !executed_pass_names.is_empty() {
            render_passes_metric = render_passes_metric.with_detail(executed_pass_names.join(", "));
        }

        vec![
            CustomMetric::new(
                PERF_METRIC_FIXED_UPDATE,
                format!("{} steps", self.timing.last_fixed_steps()),
            )
            .with_detail(format!(
                "tick {} | frame {} | avg {:.2} ms",
                self.timing.last_tick(),
                self.timing.last_frame_count(),
                self.timing.avg_frame_ms()
            ))
            .with_group(PERF_METRIC_GROUP_3D),
            CustomMetric::new(
                PERF_METRIC_DRAW_CALLS,
                self.diagnostics.draw_calls.to_string(),
            )
            .with_detail(format!(
                "{} batches",
                self.diagnostics.culling.total_batches
            ))
            .with_group(PERF_METRIC_GROUP_3D),
            CustomMetric::new(
                PERF_METRIC_TRIANGLES,
                self.diagnostics.triangles.to_string(),
            )
            .with_group(PERF_METRIC_GROUP_3D),
            render_passes_metric,
            CustomMetric::new(
                PERF_METRIC_CULLING,
                format!(
                    "{}/{} visible",
                    self.diagnostics.culling.visible_instances,
                    self.diagnostics.culling.total_instances
                ),
            )
            .with_detail(format!(
                "main -{} | shadow -{}",
                self.diagnostics.culling.main_view_culled_instances,
                self.diagnostics.culling.shadow_view_culled_instances
            ))
            .with_group(PERF_METRIC_GROUP_3D),
            CustomMetric::new(
                PERF_METRIC_VRAM,
                format_vram_bytes(self.diagnostics.vram_bytes),
            )
            .with_detail(format!("{} B", self.diagnostics.vram_bytes))
            .with_group(PERF_METRIC_GROUP_3D),
        ]
    }

    pub fn sync_performance_metrics(&self, ctx: &mut AppContext) {
        for metric in self.performance_custom_metrics() {
            ctx.set_custom_perf_metric(metric.label, metric.value, metric.detail);
        }
    }

    pub fn clear_performance_metrics(ctx: &mut AppContext) {
        ctx.clear_custom_perf_metrics();
    }

    pub fn apply_to_performance_snapshot(&self, snapshot: &mut PerformanceSnapshot) {
        for metric in self.performance_custom_metrics() {
            if let Some(existing) = snapshot
                .custom_metrics
                .iter_mut()
                .find(|entry| entry.label == metric.label)
            {
                *existing = metric;
            } else {
                snapshot.custom_metrics.push(metric);
            }
        }
    }

    #[must_use]
    pub fn summary(&self) -> DebugOverlaySummary {
        let executed_pass_names = self
            .diagnostics
            .passes
            .iter()
            .filter(|p| p.status == RenderPassStatus::Executed)
            .map(|p| p.name.clone())
            .collect();

        DebugOverlaySummary {
            visible: self.visible,
            toggle_hotkey: self.toggle_hotkey,
            fixed_steps: self.timing.last_fixed_steps(),
            tick: self.timing.last_tick(),
            draw_calls: self.diagnostics.draw_calls,
            triangles: self.diagnostics.triangles,
            executed_pass_count: self.diagnostics.executed_pass_count,
            culled_pass_count: self.diagnostics.culled_pass_count,
            executed_pass_names,
            culling: self.diagnostics.culling,
            vram_bytes: self.diagnostics.vram_bytes,
            inspected_entity_bits: self.inspected_entity.as_ref().map(|e| e.entity_bits),
            viz_toggles: self.viz_toggles,
            active_inspection: self.active_inspection.clone(),
            r4_diagnostics: self.r4_diagnostics_summary(),
            r5_diagnostics: self.r5_diagnostics_summary(),
            r6_diagnostics: self.r6_diagnostics_summary(),
            r7_diagnostics: self.r7_diagnostics_summary(),
        }
    }

    pub fn reset(&mut self) {
        self.visible = false;
        self.timing.reset();
        self.diagnostics = RenderDiagnosticsSnapshot::default();
        self.inspected_entity = None;
        self.viz_toggles.reset();
        self.viewport_debug_panel = Viewport3DDebugInspectorPanel::new();
        self.inspection_mip_level = 0;
        self.inspection_remap_override = None;
        self.active_inspection = None;
        self.host_diagnostics = None;
        self.r5_feature_state = R5FeatureStateSnapshot::default();
        self.r6_feature_state = R6PipelineFeatureStateSnapshot::default();
        self.r7_execution_backend = R7ExecutionBackendView::default();
        self.r7_async_compute = None;
        self.r7_pipeline_cache_outcome = None;
    }
}

#[must_use]
fn format_vram_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;

    if bytes >= 1_073_741_824 {
        format!("{:.2} GiB", bytes as f64 / GIB)
    } else if bytes >= 1_048_576 {
        format!("{:.1} MiB", bytes as f64 / MIB)
    } else if bytes >= 1024 {
        format!("{:.1} KiB", bytes as f64 / KIB)
    } else {
        format!("{bytes} B")
    }
}

#[cfg(test)]
mod tests {
    use unbound_3d_render::{
        CullingDiagnostics, RenderDiagnosticsSnapshot, RenderPassDiagnostics, RenderPassStatus,
    };
    use unbound_engine_core::FrameReport;
    use unbound_ui::app::AppContext;
    use unbound_ui::input::InputChord;
    use unbound_ui::math::Vec2 as UiVec2;
    use unbound_ui::widgets::{CustomMetric, PerformanceSnapshot};

    use super::{
        DEFAULT_DEBUG_OVERLAY_HOTKEY, DebugOverlayState, PERF_METRIC_CULLING,
        PERF_METRIC_DRAW_CALLS, PERF_METRIC_FIXED_UPDATE, PERF_METRIC_GROUP_3D,
        PERF_METRIC_RENDER_PASSES, PERF_METRIC_TRIANGLES, PERF_METRIC_VRAM,
    };

    #[test]
    fn default_hotkey_is_ctrl_shift_d_and_ignores_bare_f12() {
        let mut overlay = DebugOverlayState::new();
        assert_eq!(overlay.toggle_hotkey(), Some(DEFAULT_DEBUG_OVERLAY_HOTKEY));
        assert!(!overlay.is_visible());

        assert!(!overlay.handle_hotkey(InputChord::function(12)));
        assert!(!overlay.is_visible());

        assert!(!overlay.handle_hotkey(InputChord::character('d')));
        assert!(!overlay.handle_hotkey(InputChord::character('d').with_ctrl()));
        assert!(!overlay.is_visible());

        assert!(overlay.handle_hotkey(InputChord::character('d').with_ctrl().with_shift()));
        assert!(overlay.is_visible());
        assert!(overlay.handle_hotkey(InputChord::character('D').with_ctrl().with_shift()));
        assert!(!overlay.is_visible());
    }

    #[test]
    fn caller_can_override_disable_and_restore_toggle_hotkey() {
        let custom = InputChord::character('k').with_ctrl().with_alt();
        let mut overlay = DebugOverlayState::new().with_toggle_hotkey(Some(custom));
        assert_eq!(overlay.toggle_hotkey(), Some(custom));

        assert!(!overlay.handle_hotkey(DEFAULT_DEBUG_OVERLAY_HOTKEY));
        assert!(overlay.handle_hotkey(InputChord::character('K').with_ctrl().with_alt()));
        assert!(overlay.is_visible());

        overlay.reset();
        assert!(!overlay.is_visible());
        assert_eq!(overlay.toggle_hotkey(), Some(custom));

        overlay.set_toggle_hotkey(None);
        assert_eq!(overlay.toggle_hotkey(), None);
        assert!(!overlay.handle_hotkey(custom));
        assert!(!overlay.is_visible());

        overlay.reset_toggle_hotkey();
        assert_eq!(overlay.toggle_hotkey(), Some(DEFAULT_DEBUG_OVERLAY_HOTKEY));
        assert!(overlay.handle_hotkey(DEFAULT_DEBUG_OVERLAY_HOTKEY));
        assert!(overlay.is_visible());
    }

    #[test]
    fn performance_metrics_feed_into_unified_snapshot_and_app_context() {
        let mut overlay = DebugOverlayState::new();
        let report = FrameReport {
            fixed_steps: 2,
            tick: 42,
            frame_count: 100,
            alpha: 0.25,
        };
        let diag = RenderDiagnosticsSnapshot {
            passes: vec![
                RenderPassDiagnostics {
                    name: "gbuffer".to_owned(),
                    execution_order: Some(0),
                    status: RenderPassStatus::Executed,
                    reads: Vec::new(),
                    writes: vec!["albedo".to_owned()],
                    draw_calls: 12,
                    triangles: 24_000,
                    cpu_record_time_us: 120,
                },
                RenderPassDiagnostics {
                    name: "dead_ssr".to_owned(),
                    execution_order: None,
                    status: RenderPassStatus::Culled,
                    reads: Vec::new(),
                    writes: Vec::new(),
                    draw_calls: 0,
                    triangles: 0,
                    cpu_record_time_us: 0,
                },
            ],
            executed_pass_count: 1,
            culled_pass_count: 1,
            draw_calls: 12,
            triangles: 24_000,
            culling: CullingDiagnostics {
                total_batches: 4,
                total_instances: 50,
                visible_instances: 32,
                main_view_culled_instances: 10,
                shadow_view_culled_instances: 8,
            },
            vram_bytes: 3 * 1_048_576,
            ..RenderDiagnosticsSnapshot::default()
        };
        overlay.update_frame(1.0 / 60.0, report, diag);

        let metrics = overlay.performance_custom_metrics();
        assert_eq!(metrics.len(), 6);
        assert!(
            metrics
                .iter()
                .all(|m| m.group.as_deref() == Some(PERF_METRIC_GROUP_3D))
        );

        let find = |label: &str| {
            metrics
                .iter()
                .find(|m| m.label == label)
                .expect("expected 3D custom metric")
        };
        assert_eq!(find(PERF_METRIC_FIXED_UPDATE).value, "2 steps");
        assert_eq!(find(PERF_METRIC_DRAW_CALLS).value, "12");
        assert_eq!(find(PERF_METRIC_TRIANGLES).value, "24000");
        assert_eq!(find(PERF_METRIC_RENDER_PASSES).value, "1 exec / 1 culled");
        assert_eq!(
            find(PERF_METRIC_RENDER_PASSES).detail.as_deref(),
            Some("gbuffer")
        );
        assert_eq!(find(PERF_METRIC_CULLING).value, "32/50 visible");
        assert_eq!(find(PERF_METRIC_VRAM).value, "3.0 MiB");

        let mut snapshot = PerformanceSnapshot {
            custom_metrics: vec![CustomMetric::new("Audio Voices", "16")],
            ..PerformanceSnapshot::default()
        };
        overlay.apply_to_performance_snapshot(&mut snapshot);
        assert_eq!(snapshot.custom_metrics.len(), 7);
        assert_eq!(snapshot.custom_metrics[0].label, "Audio Voices");

        overlay.apply_to_performance_snapshot(&mut snapshot);
        assert_eq!(snapshot.custom_metrics.len(), 7);

        let mut ctx = AppContext::new(UiVec2::new(1280.0, 720.0));
        overlay.sync_performance_metrics(&mut ctx);
        DebugOverlayState::clear_performance_metrics(&mut ctx);
    }

    #[test]
    fn r7_diagnostics_default_state_metrics_and_backward_compat_deserialization() {
        use super::{
            DebugOverlaySummary, PERF_METRIC_R7_ASYNC_COMPUTE, PERF_METRIC_R7_BACKEND,
            PERF_METRIC_R7_PIPELINE_CACHE, R7ExecutionBackendView, R7RenderDiagnosticsSummary,
        };

        let overlay = DebugOverlayState::new();
        assert_eq!(
            overlay.r7_execution_backend(),
            R7ExecutionBackendView::RenderGraphUnified
        );
        assert!(overlay.r7_async_compute_diagnostics().is_none());
        assert!(overlay.r7_pipeline_cache_outcome().is_none());

        let summary = overlay.r7_diagnostics_summary();
        assert_eq!(summary, R7RenderDiagnosticsSummary::default());
        assert_eq!(
            summary.execution_backend,
            R7ExecutionBackendView::RenderGraphUnified
        );
        assert!(summary.async_compute.is_none());
        assert!(summary.pipeline_cache.is_none());

        let metrics = overlay.r7_performance_custom_metrics();
        assert_eq!(metrics.len(), 3);
        assert!(
            metrics
                .iter()
                .all(|m| m.group.as_deref() == Some(PERF_METRIC_GROUP_3D))
        );
        assert_eq!(metrics[0].label, PERF_METRIC_R7_BACKEND);
        assert_eq!(metrics[0].value, "RenderGraphUnified");
        assert_eq!(metrics[0].detail.as_deref(), Some("0 exec / 0 culled"));
        assert_eq!(metrics[1].label, PERF_METRIC_R7_ASYNC_COMPUTE);
        assert_eq!(metrics[1].value, "Unavailable");
        assert_eq!(metrics[1].detail.as_deref(), Some("unreported"));
        assert_eq!(metrics[2].label, PERF_METRIC_R7_PIPELINE_CACHE);
        assert_eq!(metrics[2].value, "Unavailable");
        assert_eq!(metrics[2].detail.as_deref(), Some("unreported"));

        assert_eq!(overlay.performance_custom_metrics().len(), 6);

        let full_summary = overlay.summary();
        let mut legacy_json: serde_json::Value =
            serde_json::to_value(&full_summary).expect("serialize overlay summary to json value");
        let _ = legacy_json
            .as_object_mut()
            .expect("summary json object")
            .remove("r7_diagnostics");
        let decoded: DebugOverlaySummary = serde_json::from_value(legacy_json)
            .expect("deserialize legacy overlay summary without r7_diagnostics");
        assert_eq!(
            decoded.r7_diagnostics,
            R7RenderDiagnosticsSummary::default()
        );
    }

    #[test]
    fn r7_diagnostics_readonly_formatting_determinism_and_pie_reset() {
        use unbound_3d_render::cache_store::{
            PipelineCacheInvalidateReason, PipelineCacheLoadOutcome,
        };
        use unbound_3d_render::vk_helpers::{
            AsyncComputeCapabilities, AsyncComputeDiagnostics, AsyncComputeFallbackReason,
            AsyncComputeMode,
        };

        use super::{
            DebugOverlaySummary, PERF_METRIC_R7_ASYNC_COMPUTE, PERF_METRIC_R7_BACKEND,
            PERF_METRIC_R7_PIPELINE_CACHE, R7ExecutionBackendView, R7RenderDiagnosticsSummary,
            async_compute_fallback_reason_label, async_compute_mode_label,
            pipeline_cache_invalidate_reason_label, pipeline_cache_status_label,
        };

        assert_eq!(
            R7ExecutionBackendView::from_backend_name("RenderGraphUnified"),
            Some(R7ExecutionBackendView::RenderGraphUnified)
        );
        assert_eq!(
            R7ExecutionBackendView::from_backend_name("DirectLegacy"),
            Some(R7ExecutionBackendView::DirectLegacy)
        );
        assert_eq!(R7ExecutionBackendView::from_backend_name("unknown"), None);

        assert_eq!(
            async_compute_mode_label(AsyncComputeMode::SingleQueueFallback),
            "SingleQueueFallback"
        );
        assert_eq!(
            async_compute_mode_label(AsyncComputeMode::DedicatedAsyncCompute),
            "DedicatedAsyncCompute"
        );
        for (reason, expected) in [
            (
                AsyncComputeFallbackReason::DisabledByRequest,
                "DisabledByRequest",
            ),
            (
                AsyncComputeFallbackReason::CpuDeviceForcedFallback,
                "CpuDeviceForcedFallback",
            ),
            (
                AsyncComputeFallbackReason::NoDedicatedComputeFamily,
                "NoDedicatedComputeFamily",
            ),
            (
                AsyncComputeFallbackReason::MissingTimelineSemaphoreFeature,
                "MissingTimelineSemaphoreFeature",
            ),
            (
                AsyncComputeFallbackReason::MissingSynchronization2Feature,
                "MissingSynchronization2Feature",
            ),
            (
                AsyncComputeFallbackReason::MissingComputeQueueHandle,
                "MissingComputeQueueHandle",
            ),
            (
                AsyncComputeFallbackReason::SameQueueFamilyAsGraphics,
                "SameQueueFamilyAsGraphics",
            ),
        ] {
            assert_eq!(async_compute_fallback_reason_label(reason), expected);
        }

        assert_eq!(
            pipeline_cache_status_label(PipelineCacheLoadOutcome::Loaded),
            "Loaded"
        );
        assert_eq!(
            pipeline_cache_status_label(PipelineCacheLoadOutcome::Rebuilt(
                PipelineCacheInvalidateReason::MissingFile
            )),
            "Rebuilt"
        );
        for (reason, expected) in [
            (PipelineCacheInvalidateReason::MissingFile, "MissingFile"),
            (PipelineCacheInvalidateReason::IoError, "IoError"),
            (PipelineCacheInvalidateReason::EmptyInput, "EmptyInput"),
            (
                PipelineCacheInvalidateReason::TruncatedHeader,
                "TruncatedHeader",
            ),
            (PipelineCacheInvalidateReason::InvalidMagic, "InvalidMagic"),
            (
                PipelineCacheInvalidateReason::UnsupportedFormatVersion {
                    found: 2,
                    expected: 1,
                },
                "UnsupportedFormatVersion",
            ),
            (
                PipelineCacheInvalidateReason::VendorIdMismatch {
                    found: 0x10DE,
                    expected: 0x1002,
                },
                "VendorIdMismatch",
            ),
            (
                PipelineCacheInvalidateReason::DeviceIdMismatch {
                    found: 1,
                    expected: 2,
                },
                "DeviceIdMismatch",
            ),
            (
                PipelineCacheInvalidateReason::PipelineCacheUuidMismatch,
                "PipelineCacheUuidMismatch",
            ),
            (PipelineCacheInvalidateReason::EmptyPayload, "EmptyPayload"),
            (
                PipelineCacheInvalidateReason::CrcMismatch {
                    expected: 0x1111_2222,
                    actual: 0x3333_4444,
                },
                "CrcMismatch",
            ),
            (
                PipelineCacheInvalidateReason::DriverRejected,
                "DriverRejected",
            ),
        ] {
            assert_eq!(pipeline_cache_invalidate_reason_label(reason), expected);
        }

        let fallback_async = AsyncComputeDiagnostics {
            requested_enabled: true,
            active_mode: AsyncComputeMode::SingleQueueFallback,
            async_compute_active: false,
            fallback_reason: Some(AsyncComputeFallbackReason::CpuDeviceForcedFallback),
            capabilities: AsyncComputeCapabilities {
                is_cpu_device: true,
                graphics_queue_family: 0,
                compute_queue_family: None,
                dedicated_compute_family: false,
                compute_queue_count: 0,
                timeline_semaphore_feature: true,
                synchronization2_feature: true,
            },
            active_compute_queue_family: 0,
            requires_qfot: false,
        };
        let rebuilt_cache =
            PipelineCacheLoadOutcome::Rebuilt(PipelineCacheInvalidateReason::CrcMismatch {
                expected: 0xDEAD_BEEF,
                actual: 0xCAFE_BABE,
            });

        let mut overlay = DebugOverlayState::new();
        overlay.update_r7_diagnostics(
            R7ExecutionBackendView::DirectLegacy,
            Some(fallback_async),
            Some(rebuilt_cache),
        );
        assert_eq!(
            overlay.r7_execution_backend(),
            R7ExecutionBackendView::DirectLegacy
        );
        assert_eq!(overlay.r7_async_compute_diagnostics(), Some(fallback_async));
        assert_eq!(overlay.r7_pipeline_cache_outcome(), Some(rebuilt_cache));

        let metrics_a = overlay.r7_performance_custom_metrics();
        let metrics_b = overlay.r7_performance_custom_metrics();
        assert_eq!(metrics_a, metrics_b);
        assert_eq!(metrics_a[0].label, PERF_METRIC_R7_BACKEND);
        assert_eq!(metrics_a[0].value, "DirectLegacy");
        assert_eq!(metrics_a[1].label, PERF_METRIC_R7_ASYNC_COMPUTE);
        assert_eq!(metrics_a[1].value, "SingleQueueFallback");
        assert_eq!(
            metrics_a[1].detail.as_deref(),
            Some("active:Off | reason:CpuDeviceForcedFallback | qf:0 | qfot:Off")
        );
        assert_eq!(metrics_a[2].label, PERF_METRIC_R7_PIPELINE_CACHE);
        assert_eq!(metrics_a[2].value, "Rebuilt");
        let cache_detail = metrics_a[2].detail.as_deref().expect("cache detail");
        assert!(cache_detail.starts_with("CrcMismatch | "));
        assert!(cache_detail.contains("0xdeadbeef"));

        let summary = overlay.summary();
        let json_a = serde_json::to_string(&summary).expect("serialize summary a");
        let json_b = serde_json::to_string(&overlay.summary()).expect("serialize summary b");
        assert_eq!(json_a, json_b);
        let decoded: DebugOverlaySummary =
            serde_json::from_str(&json_a).expect("deserialize summary with r7");
        assert_eq!(decoded.r7_diagnostics, summary.r7_diagnostics);

        let dedicated_async = AsyncComputeDiagnostics {
            requested_enabled: true,
            active_mode: AsyncComputeMode::DedicatedAsyncCompute,
            async_compute_active: true,
            fallback_reason: None,
            capabilities: AsyncComputeCapabilities {
                is_cpu_device: false,
                graphics_queue_family: 0,
                compute_queue_family: Some(2),
                dedicated_compute_family: true,
                compute_queue_count: 1,
                timeline_semaphore_feature: true,
                synchronization2_feature: true,
            },
            active_compute_queue_family: 2,
            requires_qfot: true,
        };
        overlay.set_r7_execution_backend(R7ExecutionBackendView::RenderGraphUnified);
        overlay.set_r7_async_compute_diagnostics(Some(dedicated_async));
        overlay.set_r7_pipeline_cache_outcome(Some(PipelineCacheLoadOutcome::Loaded));

        let dedicated_metrics = overlay.r7_performance_custom_metrics();
        assert_eq!(dedicated_metrics[0].value, "RenderGraphUnified");
        assert_eq!(dedicated_metrics[1].value, "DedicatedAsyncCompute");
        assert_eq!(
            dedicated_metrics[1].detail.as_deref(),
            Some("active:On | qf:2 | qfot:On")
        );
        assert_eq!(dedicated_metrics[2].value, "Loaded");
        assert_eq!(
            dedicated_metrics[2].detail.as_deref(),
            Some("persisted cache hit")
        );

        overlay.reset();
        assert_eq!(
            overlay.r7_execution_backend(),
            R7ExecutionBackendView::RenderGraphUnified
        );
        assert!(overlay.r7_async_compute_diagnostics().is_none());
        assert!(overlay.r7_pipeline_cache_outcome().is_none());
        assert_eq!(
            overlay.r7_diagnostics_summary(),
            R7RenderDiagnosticsSummary::default()
        );
        let reset_metrics = overlay.r7_performance_custom_metrics();
        assert_eq!(reset_metrics[0].value, "RenderGraphUnified");
        assert_eq!(reset_metrics[1].value, "Unavailable");
        assert_eq!(reset_metrics[2].value, "Unavailable");
    }
}

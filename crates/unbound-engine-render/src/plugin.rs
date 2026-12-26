//! `RenderExtractPlugin`：将保留式增量同步、主/辅相机提取、PIE 重置与诊断快照桥接接入 `EngineApp`。

use unbound_3d_core::LightingConfig;
use unbound_engine_core::{EngineApp, Plugin, Resources, Stage, SystemContext};

use crate::batching::RenderBatchPipeline;
use crate::bridge::ViewportBridge;
use crate::camera::{
    ExtractedCameras, FollowCameraRig, SpringArmState, TargetLockCameraRig, extract_cameras,
};
use crate::debug_draw::DebugWireframeQueue;
use crate::diagnostics::RenderDiagnosticsResource;
use crate::light_culling::LightCullingPipeline;
use crate::retained::{RetainedRenderWorld, SkinMatrixPalette};
use crate::shadow_cascades::CsmCascadeSet;
use crate::shake::CameraTraumaShake;
use crate::visibility::VisibilityPolicy;

/// 渲染桥接插件：向 [`EngineApp`] 注册全部保留式渲染资源与 `Stage::RenderExtract` 提取系统。
#[derive(Debug, Default, Clone, Copy)]
pub struct RenderExtractPlugin;

impl Plugin for RenderExtractPlugin {
    fn name(&self) -> &'static str {
        "unbound_engine_render_extract"
    }

    fn build(&self, app: &mut EngineApp) {
        let resources = app.resources_mut();
        let _ = resources.get_or_insert_default::<VisibilityPolicy>();
        let _ = resources.get_or_insert_default::<RetainedRenderWorld>();
        let _ = resources.get_or_insert_default::<SkinMatrixPalette>();
        let _ = resources.get_or_insert_default::<ExtractedCameras>();
        let _ = resources.get_or_insert_default::<DebugWireframeQueue>();
        let _ = resources.get_or_insert_default::<RenderDiagnosticsResource>();

        app.add_system(
            Stage::RenderExtract,
            "render_extract_dirty_sync",
            render_extract_system,
        );
    }
}

/// PIE 进入/退出或场景硬切换时，统一重置 `Resources` 内全部渲染与相机运行时状态（零残留）。
///
/// 覆盖：[`RetainedRenderWorld`]、[`SkinMatrixPalette`]、[`ExtractedCameras`]、
/// [`DebugWireframeQueue`]、[`VisibilityPolicy`]、[`RenderDiagnosticsResource`]、
/// [`FollowCameraRig`]、[`SpringArmState`]、[`TargetLockCameraRig`]、
/// [`CameraTraumaShake`]、[`CsmCascadeSet`]、[`RenderBatchPipeline`]、[`LightCullingPipeline`]
/// 以及可选 [`ViewportBridge`]。
pub fn reset_render_resources_for_pie(resources: &mut Resources) {
    let bridge = resources.get::<ViewportBridge>().cloned();
    if let Some(ref vb) = bridge {
        vb.reset_incremental_cursor();
        vb.clear_r1_state();
        vb.clear_r2_state();
    }
    if let Some(retained) = resources.get_mut::<RetainedRenderWorld>() {
        if let Some(ref vb) = bridge {
            retained.reset_for_pie_with_host(vb.controller());
        } else {
            retained.reset_for_pie();
        }
    } else if let Some(ref vb) = bridge {
        vb.clear_instances();
        vb.clear_skin_matrices();
        vb.set_camera(None);
        vb.set_lighting(LightingConfig::default());
    }

    if let Some(palette) = resources.get_mut::<SkinMatrixPalette>() {
        palette.reset_for_pie();
    }
    if let Some(cameras) = resources.get_mut::<ExtractedCameras>() {
        cameras.reset_for_pie();
    }
    if let Some(debug_queue) = resources.get_mut::<DebugWireframeQueue>() {
        debug_queue.reset();
    }
    if let Some(policy) = resources.get_mut::<VisibilityPolicy>() {
        policy.reset_for_pie();
    }
    if let Some(diag) = resources.get_mut::<RenderDiagnosticsResource>() {
        diag.reset_for_pie();
    }
    if let Some(rig) = resources.get_mut::<FollowCameraRig>() {
        rig.reset_for_pie();
    }
    if let Some(arm) = resources.get_mut::<SpringArmState>() {
        arm.reset_for_pie();
    }
    if let Some(lock_rig) = resources.get_mut::<TargetLockCameraRig>() {
        lock_rig.reset_for_pie();
    }
    if let Some(trauma_shake) = resources.get_mut::<CameraTraumaShake>() {
        trauma_shake.reset_for_pie();
    }
    if let Some(csm) = resources.get_mut::<CsmCascadeSet>() {
        csm.reset();
    }
    if let Some(batch_pipeline) = resources.get_mut::<RenderBatchPipeline>() {
        batch_pipeline.reset();
    }
    if let Some(light_culling) = resources.get_mut::<LightCullingPipeline>() {
        light_culling.reset();
    }
}

/// `Stage::RenderExtract` 核心提取系统（纯 CPU 无头可测）。
///
/// 执行顺序：
/// 1. 仅消费 `DirtySet` 中的 `Transform` 与 `Render` 脏域，增量更新 [`RetainedRenderWorld`]；
/// 2. 按 `ctx.time.alpha` 插值提取主/辅 [`ExtractedCameras`]；
/// 3. 若已注册 [`ViewportBridge`] 资源，则按修订号增量推送实例与骨骼池、同步主相机，
///    并将上游 [`unbound_3d_render::RenderDiagnosticsSnapshot`] 写入 [`RenderDiagnosticsResource`]。
pub fn render_extract_system(ctx: &mut SystemContext<'_>) {
    let policy = ctx
        .resources
        .get::<VisibilityPolicy>()
        .cloned()
        .unwrap_or_default();

    let alpha = ctx.time.alpha;
    let cameras = extract_cameras(ctx.world, alpha);
    let primary_camera_state = cameras.primary_state();
    let primary_camera_layer_mask = cameras.primary_layer_mask();
    let _ = ctx.resources.insert(cameras);

    let skin_palette = ctx.resources.get::<SkinMatrixPalette>().cloned();
    let bridge = ctx.resources.get::<ViewportBridge>().cloned();

    let extract_stats = {
        let retained = ctx.resources.get_or_insert_default::<RetainedRenderWorld>();
        let mut stats = retained.extract_dirty(ctx.world, ctx.dirty, &policy, alpha);
        if let Some(cam_mask) = primary_camera_layer_mask {
            let _ = retained.sync_primary_camera_layer_mask(cam_mask);
        }
        if let Some(ref vb) = bridge {
            let _ = retained.sync_to_host(vb.controller(), skin_palette.as_ref());
            let r1_pushed = vb.sync_r1_from_retained(retained);
            retained.set_host_r1_pushed(r1_pushed);
            let r2_pushed = vb.sync_r2_from_retained(retained);
            retained.set_host_r2_pushed(r2_pushed);
            stats = *retained.last_stats();
            if let Some(cam_state) = primary_camera_state {
                vb.set_camera(Some(cam_state));
            }
        }
        stats
    };

    let diag = ctx
        .resources
        .get_or_insert_default::<RenderDiagnosticsResource>();
    if let Some(ref vb) = bridge {
        diag.update_from_host(vb.controller(), extract_stats);
    } else {
        diag.update_extract_stats(extract_stats);
    }
}

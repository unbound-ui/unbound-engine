//! `RenderExtractPlugin`：将保留式增量同步、主/辅相机提取与诊断快照桥接接入 `EngineApp`。

use unbound_engine_core::{EngineApp, Plugin, Stage, SystemContext};

use crate::bridge::ViewportBridge;
use crate::camera::{ExtractedCameras, extract_cameras};
use crate::debug_draw::DebugWireframeQueue;
use crate::diagnostics::RenderDiagnosticsResource;
use crate::retained::{RetainedRenderWorld, SkinMatrixPalette};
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
    let _ = ctx.resources.insert(cameras);

    let skin_palette = ctx.resources.get::<SkinMatrixPalette>().cloned();
    let bridge = ctx.resources.get::<ViewportBridge>().cloned();

    let extract_stats = {
        let retained = ctx.resources.get_or_insert_default::<RetainedRenderWorld>();
        let mut stats = retained.extract_dirty(ctx.world, ctx.dirty, &policy, alpha);
        if let Some(ref vb) = bridge {
            let _ = retained.sync_to_host(vb.controller(), skin_palette.as_ref());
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

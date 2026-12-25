//! `ViewportBridge` / `SceneRenderer` 按视口挂载与热切换 `RenderStrategy`、
//! 跨视口共享显存池、`SrgbEncodedUnorm8` 出口契约与 `unbound-3d-pipelines` 规划零件对齐集成测试。

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use unbound_3d_core::{CameraState, LightingConfig, MeshData, PbrMaterial, PbrVertex, Submesh};
use unbound_3d_render::{
    CanvasDesc, CanvasDimension, CanvasExtent, CanvasFormat, CanvasLifetime, CanvasUsage,
    ColorAttachmentDesc, LoadOp, PassDesc, PassKind, PassResourceAccess, PassResourceBinding,
    RenderResult, StoreOp,
};
use unbound_engine_core::{DirtyDomain, EngineApp, Mat4, Transform, Vec3};
use unbound_engine_render::{
    BindlessBufferHandle, BindlessResourcePool, BindlessSamplerHandle, CsmCameraInput,
    CsmCascadeSet, CsmConfig, CsmShadowConfig, DEFAULT_PBR_STRATEGY_NAME, FrustumPlanes,
    LightCullingConfig, LightCullingPipeline, LightInput, Mat3x4, MaterialHandle, MeshId,
    OutputColorContract, RenderExtractPlugin, RenderLayerMask, RenderMesh, RenderStrategy,
    RetainedRenderWorld, SceneRenderer, SharedHostAssetPool, SkinMatrixPalette, StrategyFrameInput,
    StrategyFramePlan, TextureRgba8, ViewportBridge, ViewportBridgeConfig, ViewportFrameCommit,
    compute_csm_cascades, reset_render_resources_for_pie,
};
use unbound_gpu::ViewportId;

/// 最小纯 CPU 自定义风格化策略（零 PBR 依赖，记录 `on_detach` 次数）。
struct RecordingCustomStrategy {
    label: &'static str,
    detach_counter: Arc<AtomicU64>,
}

impl RenderStrategy for RecordingCustomStrategy {
    fn name(&self) -> &str {
        self.label
    }

    fn on_detach(&mut self) {
        self.detach_counter.fetch_add(1, Ordering::Relaxed);
    }

    fn build_frame_plan(&mut self, input: &StrategyFrameInput) -> RenderResult<StrategyFramePlan> {
        let mut plan = StrategyFramePlan::new(CanvasDesc {
            name: input.output_canvas_name.clone(),
            format: input.output_format,
            dimension: CanvasDimension::D2,
            extent: CanvasExtent::FULL_VIEWPORT,
            msaa_samples: 1,
            lifetime: CanvasLifetime::Transient,
            usage: CanvasUsage::COLOR_ATTACHMENT | CanvasUsage::SAMPLED,
        });
        let output = plan.output_canvas;
        plan.add_pass(PassDesc {
            name: format!("{}_pass", self.label),
            kind: PassKind::Graphics,
            accesses: vec![PassResourceBinding {
                canvas: output,
                access: PassResourceAccess::ColorAttachmentWrite,
            }],
            color_attachments: vec![ColorAttachmentDesc {
                canvas: output,
                load_op: LoadOp::Clear([0.1, 0.2, 0.3, 1.0]),
                store_op: StoreOp::Store,
                resolve_target: None,
            }],
            depth_stencil_attachment: None,
            side_effect: true,
            capture_output: true,
            commands: Vec::new(),
        });
        plan.validate()?;
        Ok(plan)
    }
}

/// 记录型 `SceneRenderer`：按视口 ID 分发不同 `RenderStrategy`，并记录每次增量提交快照。
#[derive(Debug, Clone)]
struct RecordedCommit {
    viewport_id: ViewportId,
    strategy_name: String,
    output_color_contract: OutputColorContract,
    instances_revision: u64,
    instances_changed: bool,
    instance_count: usize,
    layer_masks: Vec<RenderLayerMask>,
    material_handles: Vec<MaterialHandle>,
    skin_revision: u64,
    skin_changed: bool,
    skin_count: usize,
}

struct RecordingMultiViewportRenderer {
    stylized_viewport_id: ViewportId,
    stylized_detach_counter: Arc<AtomicU64>,
    camera: CameraState,
    lighting: LightingConfig,
    commits: Vec<RecordedCommit>,
    prepare_calls: u64,
}

impl RecordingMultiViewportRenderer {
    fn new(stylized_viewport_id: ViewportId, stylized_detach_counter: Arc<AtomicU64>) -> Self {
        Self {
            stylized_viewport_id,
            stylized_detach_counter,
            camera: CameraState::default(),
            lighting: LightingConfig::default(),
            commits: Vec::new(),
            prepare_calls: 0,
        }
    }
}

impl SceneRenderer<()> for RecordingMultiViewportRenderer {
    fn prepare_frame(&mut self, _scene: &(), _delta_seconds: f32) {
        self.prepare_calls = self.prepare_calls.saturating_add(1);
    }

    fn build_mesh_data(&self, _scene: &()) -> MeshData {
        make_triangle_mesh()
    }

    fn camera_state(&self) -> CameraState {
        self.camera
    }

    fn lighting_config(&self) -> LightingConfig {
        self.lighting
    }

    fn create_viewport_strategy(&self, viewport_id: ViewportId) -> Option<Box<dyn RenderStrategy>> {
        if viewport_id == self.stylized_viewport_id {
            Some(Box::new(RecordingCustomStrategy {
                label: "stylized_cel_outline",
                detach_counter: Arc::clone(&self.stylized_detach_counter),
            }))
        } else {
            None
        }
    }

    fn submit_viewport_frame(&mut self, commit: &ViewportFrameCommit<'_>) {
        self.commits.push(RecordedCommit {
            viewport_id: commit.viewport_id,
            strategy_name: commit.strategy_name.to_owned(),
            output_color_contract: commit.output_color_contract,
            instances_revision: commit.instances_revision,
            instances_changed: commit.instances_changed,
            instance_count: commit.instances.len(),
            layer_masks: commit.instances.iter().map(|i| i.layer_mask).collect(),
            material_handles: commit.instances.iter().map(|i| i.material_handle).collect(),
            skin_revision: commit.skin_revision,
            skin_changed: commit.skin_changed,
            skin_count: commit.skin_matrices.len(),
        });
    }
}

fn make_triangle_mesh() -> MeshData {
    MeshData::new(
        vec![
            PbrVertex::new([0.0, 0.0, 0.0], [0.0, 0.0, 1.0]),
            PbrVertex::new([1.0, 0.0, 0.0], [0.0, 0.0, 1.0]),
            PbrVertex::new([0.0, 1.0, 0.0], [0.0, 0.0, 1.0]),
        ],
        vec![0, 1, 2],
        vec![Submesh::new(0, 3, 0)],
        vec![PbrMaterial::default()],
    )
}

#[test]
fn viewport_bridge_defaults_to_pbr_supports_hot_swap_and_shares_asset_pool() {
    let shared_pool = SharedHostAssetPool::new();
    let detach_a = Arc::new(AtomicU64::new(0));
    let detach_b = Arc::new(AtomicU64::new(0));

    // 1. 未指定策略时默认挂载上游 DefaultPbrStrategy，并保持 SrgbEncodedUnorm8 出口契约。
    let main_vp = ViewportBridge::with_shared_assets(
        ViewportBridgeConfig {
            viewport_id: 101,
            debug_label: String::from("main-viewport"),
            ..ViewportBridgeConfig::default()
        },
        shared_pool.clone(),
    );
    assert_eq!(main_vp.active_strategy_name(), DEFAULT_PBR_STRATEGY_NAME);
    assert_eq!(
        main_vp.output_color_contract(),
        OutputColorContract::SrgbEncodedUnorm8
    );

    // 2. 启动/初始化时可直接按视口挂载自定义 RenderStrategy，并与主视口共享全局显存池。
    let preview_vp = main_vp.spawn_shared_viewport_with_strategy(
        ViewportBridgeConfig {
            viewport_id: 102,
            debug_label: String::from("preview-viewport"),
            ..ViewportBridgeConfig::default()
        },
        RecordingCustomStrategy {
            label: "stylized_preview",
            detach_counter: Arc::clone(&detach_a),
        },
    );
    assert_eq!(main_vp.active_strategy_name(), DEFAULT_PBR_STRATEGY_NAME);
    assert_eq!(preview_vp.active_strategy_name(), "stylized_preview");
    assert_eq!(
        preview_vp.output_color_contract(),
        OutputColorContract::SrgbEncodedUnorm8
    );
    assert_eq!(preview_vp.diagnostics().strategy_swap_count, 1);
    assert_eq!(main_vp.diagnostics().strategy_swap_count, 0);

    // 3. 主视口写入网格、贴图、通用材质 SSBO 与骨骼矩阵后，共享池与副视口立即可见。
    main_vp.set_pool_mesh(MeshId::new(10), make_triangle_mesh());
    let tex = TextureRgba8::new(2, 2, vec![255; 16]).expect("valid 2x2 rgba8 texture");
    let tex_handle = shared_pool.upload_texture(77, tex);
    let mat_handle = MaterialHandle::new(5);
    main_vp.set_material_bytes(mat_handle, vec![1, 2, 3, 4, 5, 6, 7, 8]);
    main_vp.set_skin_matrices(vec![Mat3x4::IDENTITY]);

    assert!(shared_pool.is_texture_valid(tex_handle));
    assert!(shared_pool.is_material_valid(mat_handle));
    assert!(shared_pool.is_buffer_valid(BindlessBufferHandle::new(0)));
    assert!(shared_pool.is_sampler_valid(BindlessSamplerHandle::new(0)));

    let preview_snap = preview_vp.scene_snapshot();
    assert_eq!(preview_snap.pool_mesh_count, 1);
    assert_eq!(preview_snap.texture_ids, vec![77]);
    assert_eq!(preview_snap.material_count, 1);
    assert_eq!(preview_snap.skin_matrix_count, 1);
    assert_eq!(preview_vp.shared_asset_diagnostics().pool_mesh_count, 1);

    // 4. 运行期热切换策略触发旧策略 on_detach，且不影响另一视口。
    preview_vp.set_render_strategy(RecordingCustomStrategy {
        label: "stylized_watercolor",
        detach_counter: Arc::clone(&detach_b),
    });
    assert_eq!(detach_a.load(Ordering::Relaxed), 1);
    assert_eq!(preview_vp.active_strategy_name(), "stylized_watercolor");
    assert_eq!(main_vp.active_strategy_name(), DEFAULT_PBR_STRATEGY_NAME);
    assert_eq!(preview_vp.diagnostics().strategy_swap_count, 2);
    assert_eq!(
        preview_vp.output_color_contract(),
        OutputColorContract::SrgbEncodedUnorm8
    );

    // 5. 重置回官方默认 DefaultPbrStrategy。
    preview_vp.reset_default_render_strategy();
    assert_eq!(detach_b.load(Ordering::Relaxed), 1);
    assert_eq!(preview_vp.active_strategy_name(), DEFAULT_PBR_STRATEGY_NAME);
    assert_eq!(preview_vp.diagnostics().strategy_swap_count, 3);
}

#[test]
fn recording_scene_renderer_verifies_multi_viewport_strategy_routing_and_incremental_commits() {
    let mut app = EngineApp::new();
    app.add_plugin(RenderExtractPlugin);

    let shared_pool = SharedHostAssetPool::new();
    let main_vp = ViewportBridge::with_shared_assets(
        ViewportBridgeConfig {
            viewport_id: 201,
            debug_label: String::from("game-main"),
            ..ViewportBridgeConfig::default()
        },
        shared_pool.clone(),
    );
    let preview_vp = ViewportBridge::with_shared_assets(
        ViewportBridgeConfig {
            viewport_id: 202,
            debug_label: String::from("asset-preview"),
            ..ViewportBridgeConfig::default()
        },
        shared_pool,
    );

    let detach_counter = Arc::new(AtomicU64::new(0));
    let mut renderer =
        RecordingMultiViewportRenderer::new(ViewportId::new(201), Arc::clone(&detach_counter));

    // 1. 按 SceneRenderer 路由挂载策略：主视口挂载自定义风格化策略，预览视口回落默认 DefaultPbrStrategy。
    assert_eq!(
        main_vp.apply_renderer_strategy(&renderer),
        "stylized_cel_outline"
    );
    assert_eq!(
        preview_vp.apply_renderer_strategy(&renderer),
        DEFAULT_PBR_STRATEGY_NAME
    );

    // 2. 注入带 RenderLayerMask 与 MaterialHandle 的实体及骨骼矩阵。
    let custom_layer = RenderLayerMask::layer(0) | RenderLayerMask::layer(33);
    let custom_mat = MaterialHandle::new(19);
    let hero = app.world_mut().spawn((
        Transform::from_xyz(1.0, 2.0, 3.0),
        RenderMesh::new(MeshId::new(1)),
        custom_layer,
        custom_mat,
    ));
    app.dirty_mut().mark(DirtyDomain::Render, hero);
    app.resources_mut()
        .get_mut::<SkinMatrixPalette>()
        .expect("skin palette")
        .push_palette(&[Mat3x4::IDENTITY, Mat3x4::IDENTITY]);

    app.step_fixed_ticks(1);

    // 3. 首帧双视口增量提交：两个视口应各自独立收到完整实例与骨骼提交，不互相吞掉游标。
    {
        let retained = app
            .resources()
            .get::<RetainedRenderWorld>()
            .expect("retained");
        let palette = app.resources().get::<SkinMatrixPalette>().expect("palette");

        let rep_main = main_vp.sync_renderer_incremental(
            &mut renderer,
            &(),
            retained,
            Some(palette),
            1.0 / 60.0,
        );
        let rep_preview = preview_vp.sync_renderer_incremental(
            &mut renderer,
            &(),
            retained,
            Some(palette),
            1.0 / 60.0,
        );

        assert!(rep_main.instances_pushed);
        assert!(rep_main.skin_pushed);
        assert_eq!(rep_main.pushed_instance_count, 1);
        assert_eq!(rep_main.pushed_skin_matrix_count, 2);
        assert_eq!(rep_main.strategy_name, "stylized_cel_outline");
        assert_eq!(
            rep_main.output_color_contract,
            OutputColorContract::SrgbEncodedUnorm8
        );

        assert!(rep_preview.instances_pushed);
        assert!(rep_preview.skin_pushed);
        assert_eq!(rep_preview.pushed_instance_count, 1);
        assert_eq!(rep_preview.pushed_skin_matrix_count, 2);
        assert_eq!(rep_preview.strategy_name, DEFAULT_PBR_STRATEGY_NAME);
        assert_eq!(
            rep_preview.output_color_contract,
            OutputColorContract::SrgbEncodedUnorm8
        );
    }

    // 4. 零变更帧：双视口均不应重复推送实例或骨骼。
    app.step_fixed_ticks(1);
    {
        let retained = app
            .resources()
            .get::<RetainedRenderWorld>()
            .expect("retained");
        let palette = app.resources().get::<SkinMatrixPalette>().expect("palette");

        let rep_main = main_vp.sync_renderer_incremental(
            &mut renderer,
            &(),
            retained,
            Some(palette),
            1.0 / 60.0,
        );
        let rep_preview = preview_vp.sync_renderer_incremental(
            &mut renderer,
            &(),
            retained,
            Some(palette),
            1.0 / 60.0,
        );
        assert!(!rep_main.instances_pushed);
        assert!(!rep_main.skin_pushed);
        assert!(!rep_preview.instances_pushed);
        assert!(!rep_preview.skin_pushed);
    }

    // 5. 脏更新 1 个实体（不改骨骼）：两视口均只推送新修订号实例，不重复推送骨骼。
    *app.world_mut()
        .get_mut::<Transform>(hero)
        .expect("hero transform") = Transform::from_xyz(5.0, 2.0, 3.0);
    app.dirty_mut().mark(DirtyDomain::Transform, hero);
    app.step_fixed_ticks(1);
    {
        let retained = app
            .resources()
            .get::<RetainedRenderWorld>()
            .expect("retained");
        let palette = app.resources().get::<SkinMatrixPalette>().expect("palette");

        let rep_main = main_vp.sync_renderer_incremental(
            &mut renderer,
            &(),
            retained,
            Some(palette),
            1.0 / 60.0,
        );
        let rep_preview = preview_vp.sync_renderer_incremental(
            &mut renderer,
            &(),
            retained,
            Some(palette),
            1.0 / 60.0,
        );
        assert!(rep_main.instances_pushed);
        assert!(!rep_main.skin_pushed);
        assert!(rep_preview.instances_pushed);
        assert!(!rep_preview.skin_pushed);
    }

    // 6. 校验记录型 SceneRenderer 捕获到的 6 次路由提交记录。
    assert_eq!(renderer.prepare_calls, 6);
    assert_eq!(renderer.commits.len(), 6);

    // 首帧两视口提交均携带正确策略名、色彩契约与 RenderLayerMask/MaterialHandle。
    for (idx, expected_vp, expected_strategy) in [
        (0, ViewportId::new(201), "stylized_cel_outline"),
        (1, ViewportId::new(202), DEFAULT_PBR_STRATEGY_NAME),
    ] {
        let c = &renderer.commits[idx];
        assert_eq!(c.viewport_id, expected_vp);
        assert_eq!(c.strategy_name, expected_strategy);
        assert_eq!(
            c.output_color_contract,
            OutputColorContract::SrgbEncodedUnorm8
        );
        assert!(c.instances_changed);
        assert!(c.skin_changed);
        assert!(c.skin_revision > 0);
        assert_eq!(c.instance_count, 1);
        assert_eq!(c.skin_count, 2);
        assert_eq!(c.layer_masks, vec![custom_layer]);
        assert_eq!(c.material_handles, vec![custom_mat]);
    }
    // 零变更帧（idx 2, 3）
    assert!(!renderer.commits[2].instances_changed);
    assert!(!renderer.commits[3].instances_changed);
    // 增量更新帧（idx 4, 5）
    assert!(renderer.commits[4].instances_changed);
    assert!(!renderer.commits[4].skin_changed);
    assert!(renderer.commits[5].instances_changed);
    assert!(!renderer.commits[5].skin_changed);
    assert!(renderer.commits[4].instances_revision > renderer.commits[0].instances_revision);
    assert_eq!(
        renderer.commits[4].instances_revision,
        renderer.commits[5].instances_revision
    );

    // 7. PIE 重置清理 ViewportBridge 增量游标，重放首帧时可重新推送。
    app.insert_resource(main_vp.clone());
    reset_render_resources_for_pie(app.resources_mut());
    {
        let retained = app
            .resources()
            .get::<RetainedRenderWorld>()
            .expect("retained");
        let rep_after_pie = main_vp.sync_retained_incremental(retained, None, None, None);
        assert!(rep_after_pie.instances_pushed);
        assert_eq!(rep_after_pie.pushed_instance_count, 0);
    }
}

#[test]
fn light_culling_and_shadow_cascades_align_with_upstream_pipelines_parts() {
    // 1. LightCullingPipeline 裁剪排序后接通上游 LightingConfig 与 CsmShadowConfig。
    let mut light_pipe = LightCullingPipeline::new(LightCullingConfig::default());
    let proj = super::make_rh_zo_perspective(std::f32::consts::FRAC_PI_4, 16.0 / 9.0, 0.1, 200.0);
    let view = super::make_look_at_rh(Vec3::new(0.0, 5.0, 12.0), Vec3::ZERO, Vec3::Y);
    let frustum = FrustumPlanes::from_view_proj(proj * view);

    let sun_dir = Vec3::new(-0.4, -0.85, -0.35).normalize();
    let fill_dir = Vec3::new(0.5, -0.5, 0.5).normalize();
    let candidates = [
        LightInput::directional(1, fill_dir, [0.4, 0.5, 0.7], 0.8).with_cast_shadows(false),
        LightInput::directional(2, sun_dir, [1.0, 0.95, 0.85], 3.0).with_cast_shadows(true),
        LightInput::point(3, Vec3::new(0.0, 2.0, 0.0), 10.0, [1.0, 0.6, 0.2], 5.0),
    ];
    let stats = light_pipe.cull_and_sort(&frustum, Vec3::new(0.0, 5.0, 12.0), &candidates);
    assert_eq!(stats.active_directional_lights, 2);

    // 方向约定校验：LightingConfig::key_light_direction 指向光源（-sun_dir）。
    let lighting_cfg = light_pipe.to_lighting_config(LightingConfig::default());
    let expected_to_light = (-sun_dir).to_array();
    for (actual, expected) in lighting_cfg
        .key_light_direction
        .iter()
        .zip(expected_to_light)
    {
        assert!((actual - expected).abs() < 1e-5);
    }
    assert_eq!(lighting_cfg.key_light_color, [1.0, 0.95, 0.85]);
    assert!((lighting_cfg.key_light_intensity - 3.0).abs() < 1e-5);

    // 方向约定校验：CsmShadowConfig::light_direction 从光源指向场景（sun_dir）。
    let base_csm_cfg = CsmShadowConfig::standard([0.0, -1.0, 0.0], RenderLayerMask::DEFAULT);
    let aligned_csm_cfg = light_pipe
        .to_csm_shadow_config(base_csm_cfg)
        .expect("shadow-casting directional light must produce CsmShadowConfig");
    for (actual, expected) in aligned_csm_cfg
        .light_direction
        .iter()
        .zip(sun_dir.to_array())
    {
        assert!((actual - expected).abs() < 1e-5);
    }
    assert!(aligned_csm_cfg.validate().is_ok());

    // 2. shadow_cascades 与上游 unbound-3d-pipelines::passes::csm_shadow 对齐接通。
    let engine_cfg = CsmConfig::default()
        .with_cascade_count(3)
        .with_lambda(0.65)
        .with_resolution(1024)
        .with_max_shadow_distance(80.0);
    let cam_input = CsmCameraInput::default();
    let cascade_set = CsmCascadeSet::compute(cam_input, sun_dir, engine_cfg);

    let upstream_plan = cascade_set.to_upstream_cascade_plan();
    assert_eq!(upstream_plan.cascades.len(), 3);
    for (idx, info) in upstream_plan.cascades.iter().enumerate() {
        assert_eq!(info.index, idx as u32);
        assert!(info.split_far > info.split_near);
        assert_eq!(
            info.light_view_proj,
            cascade_set.cascades()[idx].view_proj.to_cols_array_2d()
        );
    }

    // 通过 build_upstream_shadow_part 直接构建上游 CsmShadowPart 并挂载到 StrategyFramePlan。
    let shadow_layer = RenderLayerMask::layer(0) | RenderLayerMask::layer(1);
    let shadow_part = cascade_set
        .build_upstream_shadow_part(&cam_input, shadow_layer)
        .expect("valid upstream CsmShadowPart");
    let mut frame_plan = StrategyFramePlan::new(CanvasDesc {
        name: String::from("output_color"),
        format: CanvasFormat::Rgba8Unorm,
        dimension: CanvasDimension::D2,
        extent: CanvasExtent::FULL_VIEWPORT,
        msaa_samples: 1,
        lifetime: CanvasLifetime::Transient,
        usage: CanvasUsage::COLOR_ATTACHMENT | CanvasUsage::SAMPLED,
    });
    let cam_state = CameraState::default();
    let outputs = shadow_part
        .attach(
            &mut frame_plan,
            &cam_state,
            Mat4::IDENTITY.to_cols_array_2d(),
        )
        .expect("attach upstream CsmShadowPart to StrategyFramePlan");
    assert_eq!(outputs.cascade_plan.cascades.len(), 3);
    assert_eq!(outputs.pass_names.len(), 3);
    assert_eq!(outputs.shadow_canvases.len(), 3);
    assert!(frame_plan.validate().is_ok());

    // 反向对齐与直接委托 compute_csm_cascades 校验。
    let roundtrip_cfg = CsmConfig::from_upstream_shadow_config(shadow_part.config());
    assert_eq!(roundtrip_cfg.cascade_count, 3);
    assert_eq!(roundtrip_cfg.shadow_map_resolution, 1024);
    assert!((roundtrip_cfg.lambda - 0.65).abs() < 1e-5);
    let direct_plan = CsmCascadeSet::compute_upstream_plan(shadow_part.config(), &cam_state)
        .expect("direct upstream compute_csm_cascades");
    let expected_plan = compute_csm_cascades(shadow_part.config(), &cam_state)
        .expect("upstream compute_csm_cascades");
    assert_eq!(direct_plan, expected_plan);
}

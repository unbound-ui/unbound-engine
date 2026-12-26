//! R1 薄 ECS 光照（CSM 级联阴影、点光、聚光）、程序化天空盒与 Bloom 后处理组件壳
//! 增量透传集成测试（覆盖 `unbound-ui/unbound-engine#221` 全部验收条款）。

use std::f32::consts::FRAC_PI_2;
use std::fs;
use std::path::Path;

use unbound_3d_core::{
    CameraState, LightingConfig, MeshData, PbrMaterial, PointLightDesc, RenderLayerMask,
    SpotLightDesc, Submesh,
};
use unbound_3d_pipelines::{
    BloomTonemapPart, CsmShadowConfig, compute_csm_cascades,
    passes::{SkyAtmosphereConfig, SkyAtmospherePart},
};
use unbound_3d_render::{MeshId, OutputColorContract};
use unbound_engine_core::{
    DirtyDomain, EngineApp, GlobalTransform, Mat4, PieParticipant, Quat, Transform, Vec3, Vec4,
};
use unbound_engine_render::{
    BloomSettingsComponent, DirectionalLightComponent, LightCullingConfig, LightCullingPipeline,
    LightInput, PointLightComponent, RenderExtractPlugin, RenderMesh, RetainedRenderWorld,
    SceneRenderer, SkyAtmosphereComponent, SpotLightComponent, ViewFrustumPlanes, ViewportBridge,
    ViewportBridgeConfig, ViewportFrameCommit, reset_render_resources_for_pie,
};

#[derive(Debug, Clone)]
struct RecordedR1Commit {
    lighting_revision: u64,
    lighting_changed: bool,
    has_primary_csm: bool,
    point_light_count: usize,
    spot_light_count: usize,
    sky_revision: u64,
    sky_changed: bool,
    has_sky_atmosphere: bool,
    bloom_revision: u64,
    bloom_changed: bool,
    bloom_enabled: Option<bool>,
    exposure: f32,
    output_color_contract: OutputColorContract,
}

#[derive(Default)]
struct RecordingR1Renderer {
    commits: Vec<RecordedR1Commit>,
}

impl SceneRenderer<()> for RecordingR1Renderer {
    fn prepare_frame(&mut self, _scene: &(), _delta_seconds: f32) {}

    fn build_mesh_data(&self, _scene: &()) -> MeshData {
        MeshData::new(
            Vec::new(),
            Vec::new(),
            vec![Submesh::new(0, 0, 0)],
            vec![PbrMaterial::default()],
        )
    }

    fn camera_state(&self) -> CameraState {
        CameraState::default()
    }

    fn lighting_config(&self) -> LightingConfig {
        LightingConfig::default()
    }

    fn submit_viewport_frame(&mut self, commit: &ViewportFrameCommit<'_>) {
        self.commits.push(RecordedR1Commit {
            lighting_revision: commit.lighting_revision,
            lighting_changed: commit.lighting_changed,
            has_primary_csm: commit.primary_csm.is_some(),
            point_light_count: commit.point_lights.len(),
            spot_light_count: commit.spot_lights.len(),
            sky_revision: commit.sky_revision,
            sky_changed: commit.sky_changed,
            has_sky_atmosphere: commit.sky_atmosphere.is_some(),
            bloom_revision: commit.bloom_revision,
            bloom_changed: commit.bloom_changed,
            bloom_enabled: commit.bloom_tonemap.map(|b| b.bloom_enabled),
            exposure: commit.lighting.exposure,
            output_color_contract: commit.output_color_contract,
        });
    }
}

#[test]
fn r1_ecs_incremental_passthrough_without_full_rebuild() {
    let mut app = EngineApp::new();
    app.add_plugin(RenderExtractPlugin);
    let bridge = ViewportBridge::new(ViewportBridgeConfig {
        viewport_id: 221,
        debug_label: String::from("r1-ecs-passthrough"),
        ..ViewportBridgeConfig::default()
    });
    app.insert_resource(bridge.clone());

    // 额外放置一个网格实体，用于验证仅修改 R1 组件时不会触发实例列表修订号递增。
    let mesh_tf = Transform::from_xyz(0.0, 0.0, 0.0);
    let mesh_entity = app.world_mut().spawn((
        mesh_tf,
        GlobalTransform::from_transform(mesh_tf),
        RenderMesh::new(MeshId::new(1)),
    ));

    // 1. 方向光 + CSM 级联阴影薄组件壳。
    let mut csm = CsmShadowConfig::standard([-0.3, -0.9, -0.2], RenderLayerMask::DEFAULT);
    csm.cascade_count = 4;
    let sun_entity = app.world_mut().spawn((DirectionalLightComponent::new(
        [-0.3, -0.9, -0.2],
        [1.0, 0.96, 0.90],
        4.2,
    )
    .with_csm_config(csm)
    .with_priority(10),));

    // 2. 点光源薄组件壳（随实体 Transform 自动同步世界坐标）。
    let point_tf = Transform::from_xyz(3.0, 4.5, -2.0);
    let point_entity = app.world_mut().spawn((
        point_tf,
        GlobalTransform::from_transform(point_tf),
        PointLightComponent::from_params([0.0, 0.0, 0.0], [1.0, 0.6, 0.2], 12.0, 18.0),
    ));

    // 3. 聚光灯薄组件壳（随实体 Transform 同步位置与 -Z 照射方向，绕 Y 轴旋转 +90 度使 -Z 指向 -X）。
    let spot_tf = Transform {
        translation: Vec3::new(-5.0, 6.0, 1.0),
        rotation: Quat::from_rotation_y(FRAC_PI_2),
        scale: Vec3::ONE,
    };
    let spot_entity = app.world_mut().spawn((
        spot_tf,
        GlobalTransform::from_transform(spot_tf),
        SpotLightComponent::from_params(
            [0.0, 0.0, 0.0],
            [0.0, -1.0, 0.0],
            [0.4, 0.8, 1.0],
            25.0,
            24.0,
            0.25,
            0.55,
        ),
    ));

    // 4. 程序化天空盒薄组件壳。
    let sky_entity = app
        .world_mut()
        .spawn((SkyAtmosphereComponent::sunset().with_priority(5),));

    // 5. Bloom/Tonemap 后处理薄组件壳。
    let bloom_entity = app
        .world_mut()
        .spawn((BloomSettingsComponent::with_bloom(1.1, 0.45, 1.35),));

    app.dirty_mut().mark(DirtyDomain::Render, mesh_entity);
    app.dirty_mut().mark(DirtyDomain::Render, sun_entity);
    app.dirty_mut().mark(DirtyDomain::Render, point_entity);
    app.dirty_mut().mark(DirtyDomain::Render, spot_entity);
    app.dirty_mut().mark(DirtyDomain::Render, sky_entity);
    app.dirty_mut().mark(DirtyDomain::Render, bloom_entity);

    app.step_frame(1.0 / 60.0);

    let retained = app
        .resources()
        .get::<RetainedRenderWorld>()
        .expect("retained");
    assert_eq!(retained.directional_light_count(), 1);
    assert_eq!(retained.point_light_count(), 1);
    assert_eq!(retained.spot_light_count(), 1);
    assert!(!retained.is_r1_empty());
    assert!(retained.last_stats().host_r1_pushed);
    assert_eq!(retained.last_stats().r1_lighting_synced, 3);
    assert_eq!(retained.last_stats().r1_sky_synced, 1);
    assert_eq!(retained.last_stats().r1_bloom_synced, 1);

    let inst_rev_1 = retained.instances_revision();
    let light_rev_1 = retained.lighting_revision();
    let sky_rev_1 = retained.sky_revision();
    let bloom_rev_1 = retained.bloom_revision();
    assert!(inst_rev_1 >= 1);
    assert_eq!(light_rev_1, 1);
    assert_eq!(sky_rev_1, 1);
    assert_eq!(bloom_rev_1, 1);

    // 校验点光与聚光的 Transform 位置/方向自动同步透传至 ViewportBridge。
    let bridge_r1 = bridge.r1_state();
    assert_eq!(
        bridge_r1.primary_csm.as_ref().map(|c| c.cascade_count),
        Some(4)
    );
    assert_eq!(bridge_r1.point_lights.len(), 1);
    assert_eq!(bridge_r1.point_lights[0].position, [3.0, 4.5, -2.0]);
    assert_eq!(bridge_r1.spot_lights.len(), 1);
    assert_eq!(bridge_r1.spot_lights[0].position, [-5.0, 6.0, 1.0]);
    assert!((bridge_r1.spot_lights[0].direction[0] - (-1.0)).abs() < 1e-4);
    assert!(bridge_r1.sky_atmosphere.is_some());
    assert_eq!(
        bridge_r1.bloom_tonemap.as_ref().map(|b| b.bloom_enabled),
        Some(true)
    );
    assert!((bridge.scene_snapshot().lighting.exposure - 1.35).abs() < 1e-5);

    // 零脏帧：不得触发任何 R1 重建或宿主推送。
    app.step_frame(1.0 / 60.0);
    let retained = app
        .resources()
        .get::<RetainedRenderWorld>()
        .expect("retained");
    assert_eq!(retained.last_stats().r1_lighting_synced, 0);
    assert_eq!(retained.last_stats().r1_sky_synced, 0);
    assert_eq!(retained.last_stats().r1_bloom_synced, 0);
    assert!(!retained.last_stats().host_r1_pushed);
    assert_eq!(retained.instances_revision(), inst_rev_1);
    assert_eq!(retained.lighting_revision(), light_rev_1);
    assert_eq!(retained.sky_revision(), sky_rev_1);
    assert_eq!(retained.bloom_revision(), bloom_rev_1);

    // 仅切换 Bloom 开关与曝光：仅递增 bloom_revision，不触碰实例/光照/天空修订号。
    {
        let mut bloom = app
            .world_mut()
            .get_mut::<BloomSettingsComponent>(bloom_entity)
            .expect("bloom");
        bloom.config.bloom_enabled = false;
        bloom.config.exposure = 0.85;
    }
    app.dirty_mut().mark(DirtyDomain::Render, bloom_entity);
    app.step_frame(1.0 / 60.0);

    let retained = app
        .resources()
        .get::<RetainedRenderWorld>()
        .expect("retained");
    assert_eq!(retained.instances_revision(), inst_rev_1);
    assert_eq!(retained.lighting_revision(), light_rev_1);
    assert_eq!(retained.sky_revision(), sky_rev_1);
    assert_eq!(retained.bloom_revision(), bloom_rev_1 + 1);
    assert!(retained.last_stats().host_r1_pushed);
    assert_eq!(
        bridge
            .r1_state()
            .bloom_tonemap
            .as_ref()
            .map(|b| b.bloom_enabled),
        Some(false)
    );
    assert!((bridge.scene_snapshot().lighting.exposure - 0.85).abs() < 1e-5);

    // 仅更新天空盒：仅递增 sky_revision。
    {
        let mut sky = app
            .world_mut()
            .get_mut::<SkyAtmosphereComponent>(sky_entity)
            .expect("sky");
        sky.config = SkyAtmosphereConfig::noon();
    }
    app.dirty_mut().mark(DirtyDomain::Render, sky_entity);
    app.step_frame(1.0 / 60.0);

    let retained = app
        .resources()
        .get::<RetainedRenderWorld>()
        .expect("retained");
    assert_eq!(retained.instances_revision(), inst_rev_1);
    assert_eq!(retained.lighting_revision(), light_rev_1);
    assert_eq!(retained.sky_revision(), sky_rev_1 + 1);
    assert_eq!(retained.bloom_revision(), bloom_rev_1 + 1);
    assert_eq!(
        bridge.r1_state().sky_atmosphere,
        Some(SkyAtmosphereConfig::noon())
    );

    // 移除点光源组件并销毁聚光灯实体：通过 DirtySet 增量移除，不触发全量重建。
    app.world_mut()
        .remove_one::<PointLightComponent>(point_entity)
        .expect("remove point light");
    let _ = app.world_mut().despawn(spot_entity);
    app.dirty_mut().mark(DirtyDomain::Render, point_entity);
    app.dirty_mut().mark(DirtyDomain::Render, spot_entity);
    app.step_frame(1.0 / 60.0);

    let retained = app
        .resources()
        .get::<RetainedRenderWorld>()
        .expect("retained");
    assert_eq!(retained.point_light_count(), 0);
    assert_eq!(retained.spot_light_count(), 0);
    assert_eq!(retained.directional_light_count(), 1);
    assert_eq!(retained.lighting_revision(), light_rev_1 + 1);
    assert!(bridge.r1_state().point_lights.is_empty());
    assert!(bridge.r1_state().spot_lights.is_empty());
}

#[test]
fn r1_multi_viewport_incremental_commits_and_independent_cursors() {
    let mut app = EngineApp::new();
    app.add_plugin(RenderExtractPlugin);

    let vp_a = ViewportBridge::new(ViewportBridgeConfig {
        viewport_id: 301,
        debug_label: String::from("r1-vp-a"),
        ..ViewportBridgeConfig::default()
    });
    let vp_b = vp_a.spawn_shared_viewport(ViewportBridgeConfig {
        viewport_id: 302,
        debug_label: String::from("r1-vp-b"),
        ..ViewportBridgeConfig::default()
    });

    let sun = app
        .world_mut()
        .spawn((DirectionalLightComponent::default(),));
    let pt = app.world_mut().spawn((PointLightComponent::from_params(
        [1.0, 2.0, 3.0],
        [1.0, 0.8, 0.5],
        8.0,
        15.0,
    )
    .with_sync_transform_position(false),));
    let sky = app.world_mut().spawn((SkyAtmosphereComponent::noon(),));
    let bloom = app
        .world_mut()
        .spawn((BloomSettingsComponent::with_bloom(1.0, 0.4, 1.2),));

    app.dirty_mut().mark(DirtyDomain::Render, sun);
    app.dirty_mut().mark(DirtyDomain::Render, pt);
    app.dirty_mut().mark(DirtyDomain::Render, sky);
    app.dirty_mut().mark(DirtyDomain::Render, bloom);
    app.step_frame(1.0 / 60.0);

    let mut renderer_a = RecordingR1Renderer::default();
    let mut renderer_b = RecordingR1Renderer::default();
    {
        let retained = app
            .resources()
            .get::<RetainedRenderWorld>()
            .expect("retained");
        let rep_a1 = vp_a.sync_renderer_incremental(&mut renderer_a, &(), retained, None, 0.016);
        assert!(rep_a1.lighting_pushed);
        assert!(rep_a1.sky_pushed);
        assert!(rep_a1.bloom_pushed);
        assert_eq!(rep_a1.pushed_point_light_count, 1);

        // 视口 A 再次同步零变更帧：不得重复推送。
        let rep_a2 = vp_a.sync_renderer_incremental(&mut renderer_a, &(), retained, None, 0.016);
        assert!(!rep_a2.lighting_pushed);
        assert!(!rep_a2.sky_pushed);
        assert!(!rep_a2.bloom_pushed);
        assert_eq!(rep_a2.pushed_point_light_count, 0);

        // 视口 B 拥有独立增量游标，首次同步必须完整收到所有 R1 域。
        let rep_b1 = vp_b.sync_renderer_incremental(&mut renderer_b, &(), retained, None, 0.016);
        assert!(rep_b1.lighting_pushed);
        assert!(rep_b1.sky_pushed);
        assert!(rep_b1.bloom_pushed);
        assert_eq!(rep_b1.pushed_point_light_count, 1);
    }

    assert_eq!(renderer_a.commits.len(), 2);
    assert!(renderer_a.commits[0].lighting_changed);
    assert!(renderer_a.commits[0].has_primary_csm);
    assert!(renderer_a.commits[0].has_sky_atmosphere);
    assert_eq!(renderer_a.commits[0].bloom_enabled, Some(true));
    assert_eq!(
        renderer_a.commits[0].output_color_contract,
        OutputColorContract::SrgbEncodedUnorm8
    );
    assert!(!renderer_a.commits[1].lighting_changed);
    assert!(!renderer_a.commits[1].sky_changed);
    assert!(!renderer_a.commits[1].bloom_changed);
    assert_eq!(renderer_a.commits[1].point_light_count, 0);
    assert_eq!(renderer_a.commits[1].spot_light_count, 0);

    // 仅关闭 Bloom 后再同步视口 A：仅 bloom_changed == true。
    app.world_mut()
        .get_mut::<BloomSettingsComponent>(bloom)
        .expect("bloom")
        .config
        .bloom_enabled = false;
    app.dirty_mut().mark(DirtyDomain::Render, bloom);
    app.step_frame(1.0 / 60.0);

    let retained = app
        .resources()
        .get::<RetainedRenderWorld>()
        .expect("retained");
    let rep_a3 = vp_a.sync_renderer_incremental(&mut renderer_a, &(), retained, None, 0.016);
    assert!(!rep_a3.lighting_pushed);
    assert!(!rep_a3.sky_pushed);
    assert!(rep_a3.bloom_pushed);
    let last_a = renderer_a.commits.last().expect("last commit");
    assert!(!last_a.lighting_changed);
    assert!(!last_a.sky_changed);
    assert!(last_a.bloom_changed);
    assert_eq!(last_a.bloom_enabled, Some(false));
    assert_eq!(last_a.bloom_revision, retained.bloom_revision());
    assert_eq!(last_a.lighting_revision, retained.lighting_revision());
    assert_eq!(last_a.sky_revision, retained.sky_revision());
    assert!((last_a.exposure - 1.2).abs() < 1e-5);
}

#[test]
fn r1_upstream_parts_direct_interop_zero_duplication() {
    let mut app = EngineApp::new();
    app.add_plugin(RenderExtractPlugin);

    let sun = app
        .world_mut()
        .spawn((DirectionalLightComponent::default(),));
    let pt = app
        .world_mut()
        .spawn((PointLightComponent::new(PointLightDesc::new(
            [0.0, 2.0, 0.0],
            [1.0, 0.7, 0.3],
            10.0,
            16.0,
        ))
        .with_sync_transform_position(false),));
    let sp = app
        .world_mut()
        .spawn((SpotLightComponent::new(SpotLightDesc::new(
            [1.0, 3.0, 0.0],
            [0.0, -1.0, 0.0],
            [0.5, 0.9, 1.0],
            18.0,
            20.0,
            0.2,
            0.5,
        ))
        .with_sync_transform(false),));
    let sky = app
        .world_mut()
        .spawn((SkyAtmosphereComponent::from_sun_direction([0.3, 0.85, 0.4]),));
    let bloom = app
        .world_mut()
        .spawn((BloomSettingsComponent::with_bloom(1.0, 0.35, 1.15),));

    app.dirty_mut().mark(DirtyDomain::Render, sun);
    app.dirty_mut().mark(DirtyDomain::Render, pt);
    app.dirty_mut().mark(DirtyDomain::Render, sp);
    app.dirty_mut().mark(DirtyDomain::Render, sky);
    app.dirty_mut().mark(DirtyDomain::Render, bloom);
    app.step_frame(1.0 / 60.0);

    let r1 = app
        .resources()
        .get::<RetainedRenderWorld>()
        .expect("retained")
        .r1_render_state();

    // 1. 直接将 ECS 透传的 CsmShadowConfig 交由上游 unbound-3d 计算 CSM 级联。
    let csm_cfg = r1.primary_csm.expect("primary_csm");
    csm_cfg.validate().expect("valid csm config");
    let cam = CameraState::default();
    let plan = compute_csm_cascades(&csm_cfg, &cam).expect("csm cascades");
    assert_eq!(plan.cascades.len(), csm_cfg.cascade_count as usize);

    // 2. 直接将 ECS 透传的 PointLightDesc / SpotLightDesc 交由上游 LightCullingPipeline 打包 GPU Buffer。
    let mut inputs = Vec::new();
    for (i, d) in r1.directional_lights.iter().enumerate() {
        inputs.push(
            LightInput::directional(
                i as u32 + 1,
                Vec3::from_array(d.direction),
                d.color,
                d.intensity,
            )
            .with_cast_shadows(d.cast_shadows),
        );
    }
    for (i, p) in r1.point_lights.iter().enumerate() {
        inputs.push(LightInput::from_point_desc(i as u32 + 100, *p));
    }
    for (i, s) in r1.spot_lights.iter().enumerate() {
        inputs.push(LightInput::from_spot_desc(i as u32 + 200, *s));
    }
    let eye = Vec3::from_array(cam.position);
    let target = Vec3::from_array(cam.target);
    let f = (target - eye).normalize();
    let s = f.cross(Vec3::Y).normalize();
    let u = s.cross(f);
    let view = Mat4::from_cols(
        Vec4::new(s.x, u.x, -f.x, 0.0),
        Vec4::new(s.y, u.y, -f.y, 0.0),
        Vec4::new(s.z, u.z, -f.z, 0.0),
        Vec4::new(-s.dot(eye), -u.dot(eye), f.dot(eye), 1.0),
    );
    let fl = 1.0 / (FRAC_PI_2 * 0.5).tan();
    let (near, far, aspect) = (0.1_f32, 200.0_f32, 16.0_f32 / 9.0_f32);
    let r = far / (near - far);
    let proj = Mat4::from_cols(
        Vec4::new(fl / aspect, 0.0, 0.0, 0.0),
        Vec4::new(0.0, fl, 0.0, 0.0),
        Vec4::new(0.0, 0.0, r, -1.0),
        Vec4::new(0.0, 0.0, r * near, 0.0),
    );
    let frustum = ViewFrustumPlanes::from_view_proj(proj * view);
    let mut pipeline = LightCullingPipeline::new(LightCullingConfig::default());
    let _cull_stats = pipeline.cull_and_sort(&frustum, Vec3::from_array(cam.position), &inputs);
    let gpu_buf = pipeline.pack_gpu_light_buffer();
    assert_eq!(gpu_buf.header.directional_count, 1);
    assert_eq!(gpu_buf.header.point_count, 1);
    assert_eq!(gpu_buf.header.spot_count, 1);

    // 3. 直接将 ECS 透传的 SkyAtmosphereConfig 构造上游 SkyAtmospherePart 与 IBL 参数。
    let sky_cfg = r1.sky_atmosphere.expect("sky_atmosphere");
    let sky_part = SkyAtmospherePart::new(sky_cfg).expect("valid sky part");
    let ibl_params = sky_part.config().to_ibl_params();
    assert!(ibl_params.sun_direction.iter().all(|v| v.is_finite()));

    // 4. 直接将 ECS 透传的 BloomTonemapConfig 构造上游 BloomTonemapPart。
    let bloom_cfg = r1.bloom_tonemap.expect("bloom_tonemap");
    let bloom_part = BloomTonemapPart::new(bloom_cfg).expect("valid bloom part");
    assert!(bloom_part.config().bloom_enabled);
    assert!((bloom_part.config().exposure - 1.15).abs() < 1e-5);
}

#[test]
fn r1_pie_reset_and_participant_restore_zero_residue() {
    let mut app = EngineApp::new();
    app.add_plugin(RenderExtractPlugin);
    let bridge = ViewportBridge::new(ViewportBridgeConfig {
        viewport_id: 404,
        debug_label: String::from("r1-pie-reset"),
        ..ViewportBridgeConfig::default()
    });
    app.insert_resource(bridge.clone());

    let sun = app
        .world_mut()
        .spawn((DirectionalLightComponent::default(),));
    let pt = app
        .world_mut()
        .spawn((PointLightComponent::default().with_sync_transform_position(false),));
    let sp = app
        .world_mut()
        .spawn((SpotLightComponent::default().with_sync_transform(false),));
    let sky = app.world_mut().spawn((SkyAtmosphereComponent::sunset(),));
    let bloom = app
        .world_mut()
        .spawn((BloomSettingsComponent::with_bloom(0.9, 0.5, 1.4),));

    app.dirty_mut().mark(DirtyDomain::Render, sun);
    app.dirty_mut().mark(DirtyDomain::Render, pt);
    app.dirty_mut().mark(DirtyDomain::Render, sp);
    app.dirty_mut().mark(DirtyDomain::Render, sky);
    app.dirty_mut().mark(DirtyDomain::Render, bloom);
    app.step_frame(1.0 / 60.0);

    let hash_before = {
        let retained = app
            .resources_mut()
            .get_mut::<RetainedRenderWorld>()
            .expect("retained");
        assert!(!retained.is_r1_empty());
        assert!(!bridge.r1_state().is_empty());
        retained.capture_pie_snapshot();
        retained.state_hash()
    };

    // PIE 重置：彻底清空 RetainedRenderWorld 与 ViewportBridge 中的所有 R1 状态（零残留）。
    reset_render_resources_for_pie(app.resources_mut());
    {
        let retained = app
            .resources()
            .get::<RetainedRenderWorld>()
            .expect("retained");
        assert!(retained.is_r1_empty());
        assert_eq!(retained.directional_light_count(), 0);
        assert_eq!(retained.point_light_count(), 0);
        assert_eq!(retained.spot_light_count(), 0);
        assert_eq!(retained.lighting_revision(), 0);
        assert_eq!(retained.sky_revision(), 0);
        assert_eq!(retained.bloom_revision(), 0);
        assert!(retained.active_primary_csm().is_none());
        assert!(retained.active_sky_atmosphere().is_none());
        assert!(retained.active_bloom_tonemap().is_none());
    }
    assert!(bridge.r1_state().is_empty());
    assert_eq!(bridge.scene_snapshot().lighting, LightingConfig::default());

    // 从 PIE 快照精确恢复并校验 state_hash 比特一致。
    {
        let retained = app
            .resources_mut()
            .get_mut::<RetainedRenderWorld>()
            .expect("retained");
        retained.restore_pie_snapshot();
        assert_eq!(retained.state_hash(), hash_before);
        assert_eq!(retained.directional_light_count(), 1);
        assert_eq!(retained.point_light_count(), 1);
        assert_eq!(retained.spot_light_count(), 1);
        assert!(retained.active_sky_atmosphere().is_some());
        assert!(retained.active_bloom_tonemap().is_some());
    }
}

#[test]
fn r1_architecture_zero_algorithm_duplication_guard() {
    let src_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let forbidden_tokens = [
        "@compute",
        "@fragment",
        "@vertex",
        "fn compute_csm",
        "fn evaluate_sky_radiance",
        "struct CsmShadowConfig",
        "struct SkyAtmosphereConfig",
        "struct BloomTonemapConfig",
        "struct PointLightDesc",
        "struct SpotLightDesc",
    ];
    for entry in fs::read_dir(&src_dir).expect("read src dir") {
        let path = entry.expect("dir entry").path();
        if path.extension().and_then(|s| s.to_str()) != Some("rs") {
            continue;
        }
        let text = fs::read_to_string(&path).expect("read rs");
        for (line_idx, raw_line) in text.lines().enumerate() {
            let line = raw_line.trim();
            if line.starts_with("//") {
                continue;
            }
            for token in forbidden_tokens {
                assert!(
                    !line.contains(token),
                    "forbidden algorithm/type duplication `{token}` in {}:{}",
                    path.display(),
                    line_idx + 1
                );
            }
        }
    }
}

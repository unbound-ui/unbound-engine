//! R2 thin ECS rendering configuration (GTAO, HeightFog, AntiAliasing), 64-bit RenderLayerMask,
//! `prev_model_matrix` history transform, and transparent/refraction passthrough integration tests
//! (covering all acceptance criteria of `unbound-ui/unbound-engine#224`).

use std::fs;
use std::path::Path;

use unbound_3d_core::{
    AntiAliasingConfig, AntiAliasingMode, CameraState, GtaoConfig, HeightFogConfig, LightingConfig,
    MeshData, PbrMaterial, RenderLayerMask, Submesh,
};
use unbound_3d_pipelines::{
    AntiAliasingPart, AntiAliasingPassConfig, GtaoPart, GtaoPassConfig, HeightFogPart,
    HeightFogPassConfig, MotionVectorsConfig, MotionVectorsPart, SceneSnapshotConfig,
    SceneSnapshotPart, TransparentHeightFogHook, TransparentRefractionConfig,
    TransparentRefractionPart, pack_dynamic_motion_instances,
};
use unbound_3d_render::{MeshId, OutputColorContract};
use unbound_engine_core::{
    DirtyDomain, EngineApp, GlobalTransform, Mat4, PieParticipant, Transform,
};
use unbound_engine_render::{
    AntiAliasingSettingsComponent, GtaoSettingsComponent, HeightFogSettingsComponent, RenderCamera,
    RenderExtractPlugin, RenderMaterialOverride, RenderMesh, RenderPassBucket, RetainedRenderWorld,
    SceneRenderer, ViewportBridge, ViewportBridgeConfig, ViewportFrameCommit,
    reset_render_resources_for_pie,
};

#[derive(Debug, Clone)]
struct RecordedR2Commit {
    gtao_revision: u64,
    gtao_changed: bool,
    gtao_enabled: Option<bool>,
    height_fog_revision: u64,
    height_fog_changed: bool,
    height_fog_enabled: Option<bool>,
    anti_aliasing_revision: u64,
    anti_aliasing_changed: bool,
    anti_aliasing_mode: Option<AntiAliasingMode>,
    camera_layer_mask_revision: u64,
    camera_layer_mask_changed: bool,
    camera_layer_mask: RenderLayerMask,
    output_color_contract: OutputColorContract,
}

#[derive(Default)]
struct RecordingR2Renderer {
    commits: Vec<RecordedR2Commit>,
}

impl SceneRenderer<()> for RecordingR2Renderer {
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
        self.commits.push(RecordedR2Commit {
            gtao_revision: commit.gtao_revision,
            gtao_changed: commit.gtao_changed,
            gtao_enabled: commit.gtao.map(|c| c.enabled),
            height_fog_revision: commit.height_fog_revision,
            height_fog_changed: commit.height_fog_changed,
            height_fog_enabled: commit.height_fog.map(|c| c.enabled),
            anti_aliasing_revision: commit.anti_aliasing_revision,
            anti_aliasing_changed: commit.anti_aliasing_changed,
            anti_aliasing_mode: commit.anti_aliasing.map(|c| c.mode),
            camera_layer_mask_revision: commit.camera_layer_mask_revision,
            camera_layer_mask_changed: commit.camera_layer_mask_changed,
            camera_layer_mask: commit.camera_layer_mask,
            output_color_contract: commit.output_color_contract,
        });
    }
}

#[test]
fn r2_ecs_incremental_passthrough_and_state_hash() {
    let mut app = EngineApp::new();
    app.add_plugin(RenderExtractPlugin);
    let bridge = ViewportBridge::new(ViewportBridgeConfig {
        viewport_id: 224,
        debug_label: String::from("r2-ecs-passthrough"),
        ..ViewportBridgeConfig::default()
    });
    app.insert_resource(bridge.clone());

    let mesh_tf = Transform::from_xyz(0.0, 0.0, 0.0);
    let mesh_entity = app.world_mut().spawn((
        mesh_tf,
        GlobalTransform::from_transform(mesh_tf),
        RenderMesh::new(MeshId::new(1)),
    ));

    let gtao_entity = app
        .world_mut()
        .spawn((GtaoSettingsComponent::enabled().with_priority(10),));
    let fog_entity = app
        .world_mut()
        .spawn((HeightFogSettingsComponent::enabled().with_priority(5),));
    let aa_entity = app
        .world_mut()
        .spawn((AntiAliasingSettingsComponent::fxaa().with_priority(3),));

    app.dirty_mut().mark(DirtyDomain::Render, mesh_entity);
    app.dirty_mut().mark(DirtyDomain::Render, gtao_entity);
    app.dirty_mut().mark(DirtyDomain::Render, fog_entity);
    app.dirty_mut().mark(DirtyDomain::Render, aa_entity);

    app.step_frame(1.0 / 60.0);

    let retained = app
        .resources()
        .get::<RetainedRenderWorld>()
        .expect("retained");
    assert!(!retained.is_r2_empty());
    assert!(retained.last_stats().host_r2_pushed);
    assert_eq!(retained.last_stats().r2_gtao_synced, 1);
    assert_eq!(retained.last_stats().r2_height_fog_synced, 1);
    assert_eq!(retained.last_stats().r2_anti_aliasing_synced, 1);

    let inst_rev_1 = retained.instances_revision();
    let gtao_rev_1 = retained.gtao_revision();
    let fog_rev_1 = retained.height_fog_revision();
    let aa_rev_1 = retained.anti_aliasing_revision();
    let hash_1 = retained.state_hash();
    assert_eq!(gtao_rev_1, 1);
    assert_eq!(fog_rev_1, 1);
    assert_eq!(aa_rev_1, 1);

    let bridge_r2 = bridge.r2_state();
    assert_eq!(bridge_r2.gtao.map(|c| c.enabled), Some(true));
    assert_eq!(bridge_r2.height_fog.map(|c| c.enabled), Some(true));
    assert_eq!(
        bridge_r2.anti_aliasing.map(|c| c.mode),
        Some(AntiAliasingMode::Fxaa)
    );

    // Zero-dirty frame must not trigger rebuilds or host R2 push.
    app.step_frame(1.0 / 60.0);
    let retained = app
        .resources()
        .get::<RetainedRenderWorld>()
        .expect("retained");
    assert_eq!(retained.last_stats().r2_gtao_synced, 0);
    assert_eq!(retained.last_stats().r2_height_fog_synced, 0);
    assert_eq!(retained.last_stats().r2_anti_aliasing_synced, 0);
    assert!(!retained.last_stats().host_r2_pushed);
    assert_eq!(retained.instances_revision(), inst_rev_1);
    assert_eq!(retained.gtao_revision(), gtao_rev_1);
    assert_eq!(retained.height_fog_revision(), fog_rev_1);
    assert_eq!(retained.anti_aliasing_revision(), aa_rev_1);
    assert_eq!(retained.state_hash(), hash_1);

    // Modify only GTAO (including 64-bit high bit layer_mask): only gtao_revision increments.
    let high_mask = RenderLayerMask::from_raw((1u64 << 42) | 1u64);
    {
        let mut gtao = app
            .world_mut()
            .get_mut::<GtaoSettingsComponent>(gtao_entity)
            .expect("gtao");
        gtao.config.intensity = 1.75;
        gtao.config.layer_mask = high_mask;
    }
    app.dirty_mut().mark(DirtyDomain::Render, gtao_entity);
    app.step_frame(1.0 / 60.0);

    let retained = app
        .resources()
        .get::<RetainedRenderWorld>()
        .expect("retained");
    let hash_2 = retained.state_hash();
    assert_ne!(hash_2, hash_1);
    assert_eq!(retained.instances_revision(), inst_rev_1);
    assert_eq!(retained.gtao_revision(), gtao_rev_1 + 1);
    assert_eq!(retained.height_fog_revision(), fog_rev_1);
    assert_eq!(retained.anti_aliasing_revision(), aa_rev_1);
    assert!(retained.last_stats().host_r2_pushed);
    assert_eq!(
        bridge.r2_state().gtao.map(|c| c.layer_mask),
        Some(high_mask)
    );

    // Modify only HeightFog: only height_fog_revision increments.
    {
        let mut fog = app
            .world_mut()
            .get_mut::<HeightFogSettingsComponent>(fog_entity)
            .expect("fog");
        fog.config.density = 0.045;
        fog.config.base_height = 12.0;
    }
    app.dirty_mut().mark(DirtyDomain::Render, fog_entity);
    app.step_frame(1.0 / 60.0);

    let retained = app
        .resources()
        .get::<RetainedRenderWorld>()
        .expect("retained");
    let hash_3 = retained.state_hash();
    assert_ne!(hash_3, hash_2);
    assert_eq!(retained.instances_revision(), inst_rev_1);
    assert_eq!(retained.gtao_revision(), gtao_rev_1 + 1);
    assert_eq!(retained.height_fog_revision(), fog_rev_1 + 1);
    assert_eq!(retained.anti_aliasing_revision(), aa_rev_1);
    assert!((bridge.r2_state().height_fog.expect("fog").base_height - 12.0).abs() < 1e-5);

    // Modify only AntiAliasing to SMAA: only anti_aliasing_revision increments.
    {
        let mut aa = app
            .world_mut()
            .get_mut::<AntiAliasingSettingsComponent>(aa_entity)
            .expect("aa");
        aa.config.mode = AntiAliasingMode::Smaa;
    }
    app.dirty_mut().mark(DirtyDomain::Render, aa_entity);
    app.step_frame(1.0 / 60.0);

    let retained = app
        .resources()
        .get::<RetainedRenderWorld>()
        .expect("retained");
    let hash_4 = retained.state_hash();
    assert_ne!(hash_4, hash_3);
    assert_eq!(retained.instances_revision(), inst_rev_1);
    assert_eq!(retained.anti_aliasing_revision(), aa_rev_1 + 1);
    assert_eq!(
        bridge.r2_state().anti_aliasing.map(|c| c.mode),
        Some(AntiAliasingMode::Smaa)
    );

    // Remove/despawn R2 entities via DirtySet without full rebuild.
    app.world_mut()
        .remove_one::<GtaoSettingsComponent>(gtao_entity)
        .expect("remove gtao");
    let _ = app.world_mut().despawn(fog_entity);
    let _ = app.world_mut().despawn(aa_entity);
    app.dirty_mut().mark(DirtyDomain::Render, gtao_entity);
    app.dirty_mut().mark(DirtyDomain::Render, fog_entity);
    app.dirty_mut().mark(DirtyDomain::Render, aa_entity);
    app.step_frame(1.0 / 60.0);

    let retained = app
        .resources()
        .get::<RetainedRenderWorld>()
        .expect("retained");
    assert!(retained.active_gtao().is_none());
    assert!(retained.active_height_fog().is_none());
    assert!(retained.active_anti_aliasing().is_none());
    assert!(bridge.r2_state().gtao.is_none());
    assert!(bridge.r2_state().height_fog.is_none());
    assert!(bridge.r2_state().anti_aliasing.is_none());
}

#[test]
fn r2_64bit_render_layer_mask_camera_retained_bridge_passthrough() {
    let mut app = EngineApp::new();
    app.add_plugin(RenderExtractPlugin);
    let bridge = ViewportBridge::new(ViewportBridgeConfig {
        viewport_id: 225,
        debug_label: String::from("r2-layer-mask-64"),
        ..ViewportBridgeConfig::default()
    });
    app.insert_resource(bridge.clone());

    let high_bit_40 = RenderLayerMask::from_raw(1u64 << 40);
    let high_bit_55 = RenderLayerMask::from_raw(1u64 << 55);
    let cam_mask = RenderLayerMask::from_raw((1u64 << 40) | (1u64 << 63));

    let cam_tf = Transform::from_xyz(0.0, 2.0, 6.0);
    let cam_entity = app.world_mut().spawn((
        cam_tf,
        GlobalTransform::from_transform(cam_tf),
        RenderCamera::primary().with_layer_mask(cam_mask),
    ));

    let e_match = app.world_mut().spawn((
        Transform::from_xyz(1.0, 0.0, 0.0),
        RenderMesh::new(MeshId::new(10)),
        high_bit_40,
    ));
    let e_other = app.world_mut().spawn((
        Transform::from_xyz(-1.0, 0.0, 0.0),
        RenderMesh::new(MeshId::new(11)),
        high_bit_55,
    ));
    app.dirty_mut().mark(DirtyDomain::Render, e_match);
    app.dirty_mut().mark(DirtyDomain::Render, e_other);

    app.step_frame(1.0 / 60.0);

    let retained = app
        .resources()
        .get::<RetainedRenderWorld>()
        .expect("retained");
    assert_eq!(retained.camera_layer_mask(), cam_mask);
    assert_eq!(retained.camera_layer_mask_revision(), 1);
    assert_eq!(bridge.camera_layer_mask(), cam_mask);
    assert_eq!(bridge.r2_state().camera_layer_mask, cam_mask);

    let visible = retained.visible_instances_in_layer(bridge.camera_layer_mask());
    assert_eq!(visible.len(), 1);
    assert_eq!(visible[0].mesh_id, MeshId::new(10));
    assert_eq!(visible[0].layer_mask, high_bit_40);

    // Zero-change frame does not increment camera_layer_mask_revision.
    app.step_frame(1.0 / 60.0);
    let retained = app
        .resources()
        .get::<RetainedRenderWorld>()
        .expect("retained");
    assert_eq!(retained.camera_layer_mask_revision(), 1);
    assert!(!retained.last_stats().host_r2_pushed);

    // Switching camera layer mask propagates to bit 55.
    app.world_mut()
        .get_mut::<RenderCamera>(cam_entity)
        .expect("cam")
        .layer_mask = high_bit_55;
    app.step_frame(1.0 / 60.0);

    let retained = app
        .resources()
        .get::<RetainedRenderWorld>()
        .expect("retained");
    assert_eq!(retained.camera_layer_mask(), high_bit_55);
    assert_eq!(retained.camera_layer_mask_revision(), 2);
    assert_eq!(bridge.camera_layer_mask(), high_bit_55);
    let visible2 = retained.visible_instances_in_layer(bridge.camera_layer_mask());
    assert_eq!(visible2.len(), 1);
    assert_eq!(visible2[0].mesh_id, MeshId::new(11));
}

#[test]
fn r2_prev_model_matrix_history_and_motion_vectors_interop() {
    let mut app = EngineApp::new();
    app.add_plugin(RenderExtractPlugin);

    let tf1 = Transform::from_xyz(1.0, 2.0, 3.0);
    let entity = app.world_mut().spawn((
        tf1,
        GlobalTransform::from_transform(tf1),
        RenderMesh::new(MeshId::new(21)),
    ));
    app.dirty_mut().mark(DirtyDomain::Render, entity);

    // Frame 1 (first insert): prev_model_matrix must equal current model_matrix to prevent fly-lines.
    app.step_frame(1.0 / 60.0);
    let (m1, p1) = {
        let retained = app
            .resources()
            .get::<RetainedRenderWorld>()
            .expect("retained");
        let inst = retained.instance_of(entity).expect("inst frame 1");
        assert_eq!(inst.prev_model_matrix, Some(inst.model_matrix));
        (inst.model_matrix, inst.prev_model_matrix.expect("prev 1"))
    };
    assert!((m1[3][0] - 1.0).abs() < 1e-5);
    assert_eq!(p1, m1);

    // Frame 2: translate entity to x = 4.0; prev_model_matrix must equal frame 1 model_matrix.
    let tf2 = Transform::from_xyz(4.0, 2.0, 3.0);
    *app.world_mut().get_mut::<Transform>(entity).expect("tf") = tf2;
    *app.world_mut()
        .get_mut::<GlobalTransform>(entity)
        .expect("gtf") = GlobalTransform::from_transform(tf2);
    app.dirty_mut().mark(DirtyDomain::Transform, entity);
    app.step_frame(1.0 / 60.0);

    let (m2, p2) = {
        let retained = app
            .resources()
            .get::<RetainedRenderWorld>()
            .expect("retained");
        let inst = retained.instance_of(entity).expect("inst frame 2");
        assert_eq!(inst.prev_model_matrix, Some(m1));
        assert!((inst.model_matrix[3][0] - 4.0).abs() < 1e-5);
        assert!((inst.effective_prev_model_mat4().w_axis.x - 1.0).abs() < 1e-5);
        (inst.model_matrix, inst.prev_model_matrix.expect("prev 2"))
    };
    assert_eq!(p2, m1);

    // Frame 3: translate entity to x = 9.0; prev_model_matrix must equal frame 2 model_matrix.
    let tf3 = Transform::from_xyz(9.0, 2.0, 3.0);
    *app.world_mut().get_mut::<Transform>(entity).expect("tf") = tf3;
    *app.world_mut()
        .get_mut::<GlobalTransform>(entity)
        .expect("gtf") = GlobalTransform::from_transform(tf3);
    app.dirty_mut().mark(DirtyDomain::Transform, entity);
    app.step_frame(1.0 / 60.0);

    let retained = app
        .resources()
        .get::<RetainedRenderWorld>()
        .expect("retained");
    let inst3 = retained.instance_of(entity).expect("inst frame 3");
    assert_eq!(inst3.prev_model_matrix, Some(m2));
    assert!((inst3.model_matrix[3][0] - 9.0).abs() < 1e-5);

    // Verify zero-duplication interop with upstream unbound-3d MotionVectors packing.
    let identity = Mat4::IDENTITY.to_cols_array_2d();
    let packed = pack_dynamic_motion_instances(&[*inst3], identity, identity);
    assert_eq!(packed.len(), 1);
    assert!((packed[0].curr_mvp[3][0] - 9.0).abs() < 1e-5);
    assert!((packed[0].prev_mvp[3][0] - 4.0).abs() < 1e-5);
}

#[test]
fn r2_transparent_pass_bucket_refraction_and_upstream_parts_interop() {
    let mut app = EngineApp::new();
    app.add_plugin(RenderExtractPlugin);

    let opaque_e = app.world_mut().spawn((
        Transform::from_xyz(0.0, 0.0, 0.0),
        RenderMesh::new(MeshId::new(30)),
        RenderMaterialOverride::default(),
    ));
    let glass_e = app.world_mut().spawn((
        Transform::from_xyz(0.0, 1.0, -2.0),
        RenderMesh::new(MeshId::new(31)),
        RenderMaterialOverride::default()
            .with_tint([0.8, 0.95, 1.0, 0.65])
            .with_pass_bucket(RenderPassBucket::Transparent)
            .with_refraction(0.88, 1.48, 0.4),
    ));
    let fog_e = app
        .world_mut()
        .spawn((HeightFogSettingsComponent::enabled(),));
    let gtao_e = app.world_mut().spawn((GtaoSettingsComponent::enabled(),));
    let aa_e = app
        .world_mut()
        .spawn((AntiAliasingSettingsComponent::smaa(),));

    app.dirty_mut().mark(DirtyDomain::Render, opaque_e);
    app.dirty_mut().mark(DirtyDomain::Render, glass_e);
    app.dirty_mut().mark(DirtyDomain::Render, fog_e);
    app.dirty_mut().mark(DirtyDomain::Render, gtao_e);
    app.dirty_mut().mark(DirtyDomain::Render, aa_e);
    app.step_frame(1.0 / 60.0);

    let retained = app
        .resources()
        .get::<RetainedRenderWorld>()
        .expect("retained");
    assert_eq!(
        retained.instance_of(opaque_e).expect("opaque").pass_bucket,
        RenderPassBucket::Opaque
    );
    assert_eq!(
        retained.instance_of(glass_e).expect("glass").pass_bucket,
        RenderPassBucket::Transparent
    );
    assert!(retained.has_transparent_instances());
    assert_eq!(retained.transparent_instance_count(), 1);

    let refract = retained
        .transparent_material_params_of(glass_e)
        .expect("refraction params");
    assert!((refract.transmission - 0.88).abs() < 1e-5);
    assert!((refract.ior - 1.48).abs() < 1e-5);
    assert!((refract.thickness - 0.4).abs() < 1e-5);
    assert!((refract.base_color[3] - 0.65).abs() < 1e-5);

    // Direct zero-duplication handoff to upstream unbound-3d R2 render parts.
    let gtao_cfg = *retained.active_gtao().expect("gtao");
    let fog_cfg = *retained.active_height_fog().expect("fog");
    let aa_cfg = *retained.active_anti_aliasing().expect("aa");
    let _gtao_part = GtaoPart::new(GtaoPassConfig::standard(gtao_cfg));
    let _fog_part = HeightFogPart::new(HeightFogPassConfig::new(fog_cfg));
    let _aa_part = AntiAliasingPart::new(AntiAliasingPassConfig::from_aa_config(aa_cfg));
    let _mv_part = MotionVectorsPart::new(MotionVectorsConfig::standard());
    let _snap_part = SceneSnapshotPart::new(SceneSnapshotConfig::default());
    let fog_hook = TransparentHeightFogHook::from_height_fog_config(&fog_cfg);
    assert!(fog_hook.enabled);
    let _trans_part = TransparentRefractionPart::new(TransparentRefractionConfig::default());
}

#[test]
fn r2_multi_viewport_independent_cursors_and_commits() {
    let mut app = EngineApp::new();
    app.add_plugin(RenderExtractPlugin);

    let vp_a = ViewportBridge::new(ViewportBridgeConfig {
        viewport_id: 401,
        debug_label: String::from("r2-vp-a"),
        ..ViewportBridgeConfig::default()
    });
    let vp_b = vp_a.spawn_shared_viewport(ViewportBridgeConfig {
        viewport_id: 402,
        debug_label: String::from("r2-vp-b"),
        ..ViewportBridgeConfig::default()
    });

    let mask = RenderLayerMask::from_raw(1u64 << 48);
    let cam = app.world_mut().spawn((
        Transform::from_xyz(0.0, 2.0, 5.0),
        RenderCamera::primary().with_layer_mask(mask),
    ));
    let _ = cam;
    let gtao = app.world_mut().spawn((GtaoSettingsComponent::enabled(),));
    let fog = app
        .world_mut()
        .spawn((HeightFogSettingsComponent::enabled(),));
    let aa = app
        .world_mut()
        .spawn((AntiAliasingSettingsComponent::fxaa(),));

    app.dirty_mut().mark(DirtyDomain::Render, gtao);
    app.dirty_mut().mark(DirtyDomain::Render, fog);
    app.dirty_mut().mark(DirtyDomain::Render, aa);
    app.step_frame(1.0 / 60.0);

    let mut renderer_a = RecordingR2Renderer::default();
    let mut renderer_b = RecordingR2Renderer::default();
    {
        let retained = app
            .resources()
            .get::<RetainedRenderWorld>()
            .expect("retained");
        let rep_a1 = vp_a.sync_renderer_incremental(&mut renderer_a, &(), retained, None, 0.016);
        assert!(rep_a1.gtao_pushed);
        assert!(rep_a1.height_fog_pushed);
        assert!(rep_a1.anti_aliasing_pushed);
        assert!(rep_a1.camera_layer_mask_pushed);

        // Zero-change resync on viewport A must not re-push R2 domains.
        let rep_a2 = vp_a.sync_renderer_incremental(&mut renderer_a, &(), retained, None, 0.016);
        assert!(!rep_a2.gtao_pushed);
        assert!(!rep_a2.height_fog_pushed);
        assert!(!rep_a2.anti_aliasing_pushed);
        assert!(!rep_a2.camera_layer_mask_pushed);

        // Viewport B has an independent cursor and must receive all R2 domains on first sync.
        let rep_b1 = vp_b.sync_renderer_incremental(&mut renderer_b, &(), retained, None, 0.016);
        assert!(rep_b1.gtao_pushed);
        assert!(rep_b1.height_fog_pushed);
        assert!(rep_b1.anti_aliasing_pushed);
        assert!(rep_b1.camera_layer_mask_pushed);
    }

    assert_eq!(renderer_a.commits.len(), 2);
    assert!(renderer_a.commits[0].gtao_changed);
    assert_eq!(renderer_a.commits[0].gtao_enabled, Some(true));
    assert_eq!(renderer_a.commits[0].height_fog_enabled, Some(true));
    assert_eq!(
        renderer_a.commits[0].anti_aliasing_mode,
        Some(AntiAliasingMode::Fxaa)
    );
    assert_eq!(renderer_a.commits[0].camera_layer_mask, mask);
    assert_eq!(
        renderer_a.commits[0].output_color_contract,
        OutputColorContract::SrgbEncodedUnorm8
    );
    assert!(!renderer_a.commits[1].gtao_changed);
    assert!(!renderer_a.commits[1].height_fog_changed);
    assert!(!renderer_a.commits[1].anti_aliasing_changed);
    assert!(!renderer_a.commits[1].camera_layer_mask_changed);

    // Mutate only AntiAliasing -> only anti_aliasing_changed is true on viewport A.
    app.world_mut()
        .get_mut::<AntiAliasingSettingsComponent>(aa)
        .expect("aa")
        .config
        .mode = AntiAliasingMode::Smaa;
    app.dirty_mut().mark(DirtyDomain::Render, aa);
    app.step_frame(1.0 / 60.0);

    let retained = app
        .resources()
        .get::<RetainedRenderWorld>()
        .expect("retained");
    let rep_a3 = vp_a.sync_renderer_incremental(&mut renderer_a, &(), retained, None, 0.016);
    assert!(!rep_a3.gtao_pushed);
    assert!(!rep_a3.height_fog_pushed);
    assert!(rep_a3.anti_aliasing_pushed);
    assert!(!rep_a3.camera_layer_mask_pushed);
    let last_a = renderer_a.commits.last().expect("last commit");
    assert_eq!(last_a.anti_aliasing_mode, Some(AntiAliasingMode::Smaa));
    assert_eq!(
        last_a.anti_aliasing_revision,
        retained.anti_aliasing_revision()
    );
    assert_eq!(last_a.gtao_revision, retained.gtao_revision());
    assert_eq!(last_a.height_fog_revision, retained.height_fog_revision());
    assert_eq!(
        last_a.camera_layer_mask_revision,
        retained.camera_layer_mask_revision()
    );
}

#[test]
fn r2_pie_reset_and_restore_zero_residue() {
    let mut app = EngineApp::new();
    app.add_plugin(RenderExtractPlugin);
    let bridge = ViewportBridge::new(ViewportBridgeConfig {
        viewport_id: 501,
        debug_label: String::from("r2-pie-reset"),
        ..ViewportBridgeConfig::default()
    });
    app.insert_resource(bridge.clone());

    let mask = RenderLayerMask::from_raw(1u64 << 52);
    let _cam = app.world_mut().spawn((
        Transform::from_xyz(0.0, 2.0, 5.0),
        RenderCamera::primary().with_layer_mask(mask),
    ));
    let mesh = app.world_mut().spawn((
        Transform::from_xyz(2.0, 0.0, 0.0),
        RenderMesh::new(MeshId::new(50)),
        RenderMaterialOverride::default()
            .with_pass_bucket(RenderPassBucket::Transparent)
            .with_refraction(0.7, 1.5, 0.25),
    ));
    let gtao = app.world_mut().spawn((GtaoSettingsComponent::enabled(),));
    let fog = app
        .world_mut()
        .spawn((HeightFogSettingsComponent::enabled(),));
    let aa = app
        .world_mut()
        .spawn((AntiAliasingSettingsComponent::smaa(),));

    app.dirty_mut().mark(DirtyDomain::Render, mesh);
    app.dirty_mut().mark(DirtyDomain::Render, gtao);
    app.dirty_mut().mark(DirtyDomain::Render, fog);
    app.dirty_mut().mark(DirtyDomain::Render, aa);
    app.step_frame(1.0 / 60.0);

    let baseline_hash = {
        let retained = app
            .resources_mut()
            .get_mut::<RetainedRenderWorld>()
            .expect("retained");
        retained.capture_pie_snapshot();
        retained.state_hash()
    };

    // Mutate R2 state during PIE session.
    app.world_mut()
        .get_mut::<GtaoSettingsComponent>(gtao)
        .expect("gtao")
        .config = GtaoConfig {
        enabled: false,
        ..GtaoConfig::default()
    };
    app.world_mut()
        .get_mut::<HeightFogSettingsComponent>(fog)
        .expect("fog")
        .config = HeightFogConfig {
        enabled: false,
        ..HeightFogConfig::default()
    };
    app.world_mut()
        .get_mut::<AntiAliasingSettingsComponent>(aa)
        .expect("aa")
        .config = AntiAliasingConfig {
        mode: AntiAliasingMode::Off,
        ..AntiAliasingConfig::default()
    };
    app.dirty_mut().mark(DirtyDomain::Render, gtao);
    app.dirty_mut().mark(DirtyDomain::Render, fog);
    app.dirty_mut().mark(DirtyDomain::Render, aa);
    app.step_frame(1.0 / 60.0);

    {
        let retained = app
            .resources_mut()
            .get_mut::<RetainedRenderWorld>()
            .expect("retained");
        assert_ne!(retained.state_hash(), baseline_hash);
        retained.reset_pie_state();
        assert!(retained.is_r2_empty());
        assert_eq!(retained.camera_layer_mask(), RenderLayerMask::DEFAULT);
        retained.restore_pie_snapshot();
        assert_eq!(retained.state_hash(), baseline_hash);
        assert_eq!(retained.camera_layer_mask(), mask);
    }

    // Full PIE resource reset must clear both RetainedRenderWorld and ViewportBridge R2 state.
    reset_render_resources_for_pie(app.resources_mut());
    let retained = app
        .resources()
        .get::<RetainedRenderWorld>()
        .expect("retained");
    assert!(retained.is_r2_empty());
    assert!(retained.is_empty());
    assert_eq!(retained.gtao_revision(), 0);
    assert_eq!(retained.height_fog_revision(), 0);
    assert_eq!(retained.anti_aliasing_revision(), 0);
    assert_eq!(retained.camera_layer_mask_revision(), 0);
    assert!(bridge.r2_state().is_empty());
    assert_eq!(bridge.camera_layer_mask(), RenderLayerMask::DEFAULT);
}

#[test]
fn r2_zero_algorithm_duplication_and_zero_shader_guard() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let src_dir = manifest_dir.join("src");
    let forbidden_tokens = [
        "struct GtaoConfig",
        "struct HeightFogConfig",
        "struct AntiAliasingConfig",
        "enum AntiAliasingMode",
        "fn eval_height_fog",
        "fn compute_motion_vector",
        "@compute",
        "@fragment",
        "@vertex",
    ];

    for entry in fs::read_dir(&src_dir).expect("read src dir") {
        let entry = entry.expect("dir entry");
        let path = entry.path();
        if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
            assert!(
                ext != "wgsl" && ext != "slang",
                "unbound-engine-render must not contain shader files: {}",
                path.display()
            );
        }
        if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            let content = fs::read_to_string(&path).expect("read rs");
            for token in forbidden_tokens {
                assert!(
                    !content.contains(token),
                    "forbidden R2 algorithm/shader token `{token}` found in {}",
                    path.display()
                );
            }
        }
    }
}

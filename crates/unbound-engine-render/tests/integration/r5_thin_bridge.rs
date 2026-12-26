use unbound_3d_core::{CameraState, LightingConfig, MeshData};
use unbound_engine_core::{DirtyDomain, EngineApp, PieParticipant};
use unbound_engine_render::{
    ComputeVfxSettingsComponent, DdgiCascadeConfig, DecalClusterSettingsComponent,
    DiffuseGiSettingsComponent, FogMode, GiBaseSource, HiZOcclusionCullSettingsComponent,
    RenderExtractPlugin, RetainedRenderWorld, SceneRenderer, SsgiSettingsComponent, SsgiTraceMode,
    ViewportBridge, ViewportBridgeConfig, ViewportFrameCommit, ViewportRole,
    VolumetricCloudQuality, VolumetricCloudSettingsComponent, VolumetricFogSettingsComponent,
    VolumetricFogTier, reset_render_resources_for_pie,
};

#[derive(Debug, Clone)]
struct RecordedR5Commit {
    hiz_cull_revision: u64,
    hiz_cull_changed: bool,
    hiz_cull_enabled: Option<bool>,
    decal_cluster_revision: u64,
    decal_cluster_changed: bool,
    decal_max_active: Option<u32>,
    ddgi_revision: u64,
    ddgi_changed: bool,
    ddgi_cascade_count: Option<usize>,
    ssgi_revision: u64,
    ssgi_changed: bool,
    ssgi_trace_mode: Option<SsgiTraceMode>,
    ssgi_base_source: Option<GiBaseSource>,
    volumetric_fog_revision: u64,
    volumetric_fog_changed: bool,
    volumetric_fog_tier: Option<VolumetricFogTier>,
    effective_fog_mode: FogMode,
    volumetric_cloud_revision: u64,
    volumetric_cloud_changed: bool,
    volumetric_cloud_quality: Option<VolumetricCloudQuality>,
    compute_vfx_revision: u64,
    compute_vfx_changed: bool,
    compute_vfx_max_particles: Option<u32>,
}

#[derive(Default)]
struct RecordingR5Renderer {
    commits: Vec<RecordedR5Commit>,
}

impl SceneRenderer<()> for RecordingR5Renderer {
    fn prepare_frame(&mut self, _scene: &(), _delta_seconds: f32) {}

    fn build_mesh_data(&self, _scene: &()) -> MeshData {
        MeshData::new(Vec::new(), Vec::new(), Vec::new(), Vec::new())
    }

    fn camera_state(&self) -> CameraState {
        CameraState::default()
    }

    fn lighting_config(&self) -> LightingConfig {
        LightingConfig::default()
    }

    fn submit_viewport_frame(&mut self, commit: &ViewportFrameCommit<'_>) {
        self.commits.push(RecordedR5Commit {
            hiz_cull_revision: commit.hiz_cull_revision,
            hiz_cull_changed: commit.hiz_cull_changed,
            hiz_cull_enabled: commit.hiz_cull.map(|cfg| cfg.enabled),
            decal_cluster_revision: commit.decal_cluster_revision,
            decal_cluster_changed: commit.decal_cluster_changed,
            decal_max_active: commit.decal_cluster.map(|cfg| cfg.max_active_decals),
            ddgi_revision: commit.ddgi_revision,
            ddgi_changed: commit.ddgi_changed,
            ddgi_cascade_count: commit.ddgi.map(|cfg| cfg.cascades.len()),
            ssgi_revision: commit.ssgi_revision,
            ssgi_changed: commit.ssgi_changed,
            ssgi_trace_mode: commit.ssgi.map(|cfg| cfg.trace_mode),
            ssgi_base_source: commit.ssgi.map(|cfg| cfg.base_source),
            volumetric_fog_revision: commit.volumetric_fog_revision,
            volumetric_fog_changed: commit.volumetric_fog_changed,
            volumetric_fog_tier: commit.volumetric_fog.map(|cfg| cfg.tier),
            effective_fog_mode: commit.effective_fog_mode,
            volumetric_cloud_revision: commit.volumetric_cloud_revision,
            volumetric_cloud_changed: commit.volumetric_cloud_changed,
            volumetric_cloud_quality: commit.volumetric_cloud.map(|cfg| cfg.quality),
            compute_vfx_revision: commit.compute_vfx_revision,
            compute_vfx_changed: commit.compute_vfx_changed,
            compute_vfx_max_particles: commit.compute_vfx.map(|cfg| cfg.max_particles),
        });
    }
}

#[test]
fn r5_thin_bridge_ecs_passthrough_priority_and_assembly_config() {
    let mut app = EngineApp::new();
    app.add_plugin(RenderExtractPlugin);
    let bridge = ViewportBridge::new(ViewportBridgeConfig {
        viewport_id: 501,
        ..ViewportBridgeConfig::default()
    });
    let _ = app.resources_mut().insert(bridge.clone());

    let hiz_cull_low = app
        .world_mut()
        .spawn((HiZOcclusionCullSettingsComponent::disabled().with_priority(1),));
    let hiz_cull_high = app
        .world_mut()
        .spawn((HiZOcclusionCullSettingsComponent::enabled()
            .with_priority(10)
            .with_side_effect(true)
            .with_capture_output(true),));

    let decal_low = app
        .world_mut()
        .spawn((DecalClusterSettingsComponent::disabled().with_priority(2),));
    let decal_high = app
        .world_mut()
        .spawn((DecalClusterSettingsComponent::enabled()
            .with_priority(12)
            .with_max_active_decals(512)
            .with_side_effect(true),));

    let ddgi_low = app
        .world_mut()
        .spawn((DiffuseGiSettingsComponent::disabled().with_priority(1),));
    let ddgi_high = app.world_mut().spawn((DiffuseGiSettingsComponent::enabled()
        .with_priority(15)
        .with_cascades(vec![
            DdgiCascadeConfig::standard_preset(),
            DdgiCascadeConfig::standard_preset(),
        ]),));

    let ssgi_low = app
        .world_mut()
        .spawn((SsgiSettingsComponent::disabled().with_priority(1),));
    let ssgi_high = app.world_mut().spawn((SsgiSettingsComponent::enabled()
        .with_priority(9)
        .with_trace_mode(SsgiTraceMode::LinearFallback)
        .with_base_source(GiBaseSource::Sh9Probe)
        .with_ray_count(6)
        .with_near_radius_m(3.5)
        .with_side_effect(true),));

    let fog_low = app
        .world_mut()
        .spawn((
            VolumetricFogSettingsComponent::for_tier(VolumetricFogTier::LavapipeCi)
                .with_priority(1)
                .with_fog_mode(FogMode::AnalyticOnly),
        ));
    let fog_high = app
        .world_mut()
        .spawn((
            VolumetricFogSettingsComponent::for_tier(VolumetricFogTier::Studio)
                .with_priority(11)
                .with_fog_mode(FogMode::VolumetricWithDistantHeightFog { fog_far: 180.0 })
                .with_history_weight(0.92)
                .with_side_effect(true),
        ));

    let cloud_low = app
        .world_mut()
        .spawn((VolumetricCloudSettingsComponent::with_quality_preset(
            VolumetricCloudQuality::LavapipeCi,
        )
        .with_priority(1),));
    let cloud_high =
        app.world_mut()
            .spawn((VolumetricCloudSettingsComponent::with_quality_preset(
                VolumetricCloudQuality::Studio,
            )
            .with_priority(14)
            .with_global_coverage(0.55)
            .with_side_effect(true),));

    let vfx_low = app
        .world_mut()
        .spawn((ComputeVfxSettingsComponent::disabled().with_priority(1),));
    let vfx_high = app
        .world_mut()
        .spawn((ComputeVfxSettingsComponent::enabled()
            .with_priority(13)
            .with_max_particles(32_768)
            .with_side_effect(true),));

    for entity in [
        hiz_cull_low,
        hiz_cull_high,
        decal_low,
        decal_high,
        ddgi_low,
        ddgi_high,
        ssgi_low,
        ssgi_high,
        fog_low,
        fog_high,
        cloud_low,
        cloud_high,
        vfx_low,
        vfx_high,
    ] {
        app.dirty_mut().mark(DirtyDomain::Render, entity);
    }

    app.step_frame(1.0 / 60.0);

    let retained = app
        .resources()
        .get::<RetainedRenderWorld>()
        .expect("retained render world");
    let stats = retained.last_stats();
    assert_eq!(stats.r5_hiz_cull_synced, 2);
    assert_eq!(stats.r5_decal_cluster_synced, 2);
    assert_eq!(stats.r5_ddgi_synced, 2);
    assert_eq!(stats.r5_ssgi_synced, 2);
    assert_eq!(stats.r5_volumetric_fog_synced, 2);
    assert_eq!(stats.r5_volumetric_cloud_synced, 2);
    assert_eq!(stats.r5_compute_vfx_synced, 2);
    assert!(stats.host_r5_pushed);
    assert!(!retained.is_r5_empty());

    let r5 = bridge.r5_state();
    assert!(!r5.is_empty());
    assert!(r5.hiz_cull.as_ref().expect("hiz_cull").enabled);
    assert!(r5.hiz_cull.as_ref().expect("hiz_cull").capture_output);
    assert_eq!(
        r5.decal_cluster.as_ref().expect("decal").max_active_decals,
        512
    );
    assert_eq!(r5.ddgi.as_ref().expect("ddgi").cascades.len(), 2);

    let ssgi = r5.ssgi.as_ref().expect("ssgi");
    assert_eq!(ssgi.trace_mode, SsgiTraceMode::LinearFallback);
    assert_eq!(ssgi.base_source, GiBaseSource::Sh9Probe);
    assert_eq!(ssgi.ray_count, 6);
    assert!((ssgi.near_radius_m - 3.5).abs() < 1e-6);

    let fog = r5.volumetric_fog.as_ref().expect("volumetric_fog");
    assert_eq!(fog.tier, VolumetricFogTier::Studio);
    assert_eq!(
        r5.effective_fog_mode(),
        FogMode::VolumetricWithDistantHeightFog { fog_far: 180.0 }
    );
    assert!((fog.history_weight - 0.92).abs() < 1e-6);

    let cloud = r5.volumetric_cloud.as_ref().expect("volumetric_cloud");
    assert_eq!(cloud.quality, VolumetricCloudQuality::Studio);
    assert!((cloud.global_coverage - 0.55).abs() < 1e-6);

    let vfx = r5.compute_vfx.as_ref().expect("compute_vfx");
    assert_eq!(vfx.max_particles, 32_768);
    assert!(vfx.side_effect);

    let assembly = bridge.r5_assembly_config();
    assert!(assembly.hiz_cull.is_some());
    assert!(assembly.decal_cluster.is_some());
    assert!(assembly.ddgi.is_some());
    assert!(assembly.ssgi.is_some());
    assert!(assembly.volumetric_fog.is_some());
    assert!(assembly.volumetric_cloud.is_some());
    assert!(assembly.compute_vfx.is_some());

    // Second frame with no dirty entities must not re-push R5 state.
    app.step_frame(1.0 / 60.0);
    let retained = app
        .resources()
        .get::<RetainedRenderWorld>()
        .expect("retained render world");
    assert!(!retained.last_stats().host_r5_pushed);
}

#[test]
fn r5_incremental_renderer_commit_and_viewport_role_passthrough() {
    let mut app = EngineApp::new();
    app.add_plugin(RenderExtractPlugin);

    let hiz_cull_e = app
        .world_mut()
        .spawn((HiZOcclusionCullSettingsComponent::enabled(),));
    let decal_e = app
        .world_mut()
        .spawn((DecalClusterSettingsComponent::enabled().with_max_active_decals(256),));
    let ddgi_e = app
        .world_mut()
        .spawn((DiffuseGiSettingsComponent::enabled(),));
    let ssgi_e = app.world_mut().spawn((SsgiSettingsComponent::enabled()
        .with_trace_mode(SsgiTraceMode::HiZ)
        .with_base_source(GiBaseSource::Ddgi),));
    let fog_e = app
        .world_mut()
        .spawn((
            VolumetricFogSettingsComponent::for_tier(VolumetricFogTier::Preview)
                .with_fog_mode(FogMode::VolumetricOnly),
        ));
    let cloud_e = app
        .world_mut()
        .spawn((VolumetricCloudSettingsComponent::with_quality_preset(
            VolumetricCloudQuality::Preview,
        ),));
    let vfx_e = app
        .world_mut()
        .spawn((ComputeVfxSettingsComponent::enabled().with_max_particles(8192),));

    for entity in [hiz_cull_e, decal_e, ddgi_e, ssgi_e, fog_e, cloud_e, vfx_e] {
        app.dirty_mut().mark(DirtyDomain::Render, entity);
    }
    app.step_frame(1.0 / 60.0);

    let bridge = ViewportBridge::new(ViewportBridgeConfig {
        viewport_id: 502,
        ..ViewportBridgeConfig::default()
    });
    assert_eq!(bridge.viewport_role(), ViewportRole::Primary);
    bridge.set_viewport_role(ViewportRole::Secondary);
    assert_eq!(bridge.viewport_role(), ViewportRole::Secondary);
    bridge.set_scene_domain_id(42);
    assert_eq!(bridge.scene_domain_id(), 42);

    let mut renderer = RecordingR5Renderer::default();
    let report_1 = {
        let retained = app
            .resources()
            .get::<RetainedRenderWorld>()
            .expect("retained");
        bridge.sync_renderer_incremental(&mut renderer, &(), retained, None, 1.0 / 60.0)
    };
    assert!(report_1.hiz_cull_pushed);
    assert!(report_1.decal_cluster_pushed);
    assert!(report_1.ddgi_pushed);
    assert!(report_1.ssgi_pushed);
    assert!(report_1.volumetric_fog_pushed);
    assert!(report_1.volumetric_cloud_pushed);
    assert!(report_1.compute_vfx_pushed);

    let commit_1 = renderer.commits[0].clone();
    assert!(commit_1.hiz_cull_changed);
    assert_eq!(commit_1.hiz_cull_enabled, Some(true));
    assert!(commit_1.decal_cluster_changed);
    assert_eq!(commit_1.decal_max_active, Some(256));
    assert!(commit_1.ddgi_changed);
    assert_eq!(commit_1.ddgi_cascade_count, Some(1));
    assert!(commit_1.ssgi_changed);
    assert_eq!(commit_1.ssgi_trace_mode, Some(SsgiTraceMode::HiZ));
    assert_eq!(commit_1.ssgi_base_source, Some(GiBaseSource::Ddgi));
    assert!(commit_1.volumetric_fog_changed);
    assert_eq!(
        commit_1.volumetric_fog_tier,
        Some(VolumetricFogTier::Preview)
    );
    assert_eq!(commit_1.effective_fog_mode, FogMode::VolumetricOnly);
    assert!(commit_1.volumetric_cloud_changed);
    assert_eq!(
        commit_1.volumetric_cloud_quality,
        Some(VolumetricCloudQuality::Preview)
    );
    assert!(commit_1.compute_vfx_changed);
    assert_eq!(commit_1.compute_vfx_max_particles, Some(8192));

    let report_2 = {
        let retained = app
            .resources()
            .get::<RetainedRenderWorld>()
            .expect("retained");
        bridge.sync_renderer_incremental(&mut renderer, &(), retained, None, 1.0 / 60.0)
    };
    assert!(!report_2.hiz_cull_pushed);
    assert!(!report_2.decal_cluster_pushed);
    assert!(!report_2.ddgi_pushed);
    assert!(!report_2.ssgi_pushed);
    assert!(!report_2.volumetric_fog_pushed);
    assert!(!report_2.volumetric_cloud_pushed);
    assert!(!report_2.compute_vfx_pushed);
    assert!(!renderer.commits[1].hiz_cull_changed);
    assert_eq!(
        renderer.commits[1].hiz_cull_revision,
        commit_1.hiz_cull_revision
    );
    assert_eq!(
        renderer.commits[1].decal_cluster_revision,
        commit_1.decal_cluster_revision
    );
    assert_eq!(renderer.commits[1].ddgi_revision, commit_1.ddgi_revision);
    assert_eq!(renderer.commits[1].ssgi_revision, commit_1.ssgi_revision);
    assert_eq!(
        renderer.commits[1].volumetric_fog_revision,
        commit_1.volumetric_fog_revision
    );
    assert_eq!(
        renderer.commits[1].volumetric_cloud_revision,
        commit_1.volumetric_cloud_revision
    );
    assert_eq!(
        renderer.commits[1].compute_vfx_revision,
        commit_1.compute_vfx_revision
    );
    assert_eq!(
        renderer.commits[1].effective_fog_mode,
        FogMode::VolumetricOnly
    );
}

#[test]
fn r5_state_hash_determinism_and_pie_roundtrip() {
    let build_world = || {
        let mut app = EngineApp::new();
        app.add_plugin(RenderExtractPlugin);
        let bridge = ViewportBridge::new(ViewportBridgeConfig {
            viewport_id: 503,
            ..ViewportBridgeConfig::default()
        });
        let _ = app.resources_mut().insert(bridge);

        let e1 = app
            .world_mut()
            .spawn((HiZOcclusionCullSettingsComponent::enabled(),));
        let e2 = app
            .world_mut()
            .spawn((DecalClusterSettingsComponent::enabled().with_max_active_decals(128),));
        let e3 = app
            .world_mut()
            .spawn((DiffuseGiSettingsComponent::enabled(),));
        let e4 = app
            .world_mut()
            .spawn((SsgiSettingsComponent::enabled().with_ray_count(4),));
        let e5 = app
            .world_mut()
            .spawn((
                VolumetricFogSettingsComponent::for_tier(VolumetricFogTier::Preview)
                    .with_fog_mode(FogMode::VolumetricWithDistantHeightFog { fog_far: 120.0 }),
            ));
        let e6 = app
            .world_mut()
            .spawn((VolumetricCloudSettingsComponent::with_quality_preset(
                VolumetricCloudQuality::Preview,
            ),));
        let e7 = app
            .world_mut()
            .spawn((ComputeVfxSettingsComponent::enabled().with_max_particles(4096),));

        for entity in [e1, e2, e3, e4, e5, e6, e7] {
            app.dirty_mut().mark(DirtyDomain::Render, entity);
        }
        app.step_frame(1.0 / 60.0);
        app
    };

    let mut app_a = build_world();
    let app_b = build_world();

    let hash_a = app_a
        .resources()
        .get::<RetainedRenderWorld>()
        .expect("retained a")
        .state_hash();
    let hash_b = app_b
        .resources()
        .get::<RetainedRenderWorld>()
        .expect("retained b")
        .state_hash();
    assert_eq!(
        hash_a, hash_b,
        "identical R5 ECS scenes must hash identically"
    );

    {
        let retained = app_a
            .resources_mut()
            .get_mut::<RetainedRenderWorld>()
            .expect("retained a");
        retained.capture_pie_snapshot();
    }

    reset_render_resources_for_pie(app_a.resources_mut());
    assert!(
        app_a
            .resources()
            .get::<RetainedRenderWorld>()
            .expect("retained a after reset")
            .is_r5_empty()
    );
    assert!(
        app_a
            .resources()
            .get::<ViewportBridge>()
            .expect("bridge a after reset")
            .r5_state()
            .is_empty()
    );

    {
        let retained = app_a
            .resources_mut()
            .get_mut::<RetainedRenderWorld>()
            .expect("retained a mut");
        retained.restore_pie_snapshot();
    }
    let restored_hash = app_a
        .resources()
        .get::<RetainedRenderWorld>()
        .expect("retained a restored")
        .state_hash();
    assert_eq!(
        restored_hash, hash_a,
        "PIE snapshot restore must preserve exact R5 state hash"
    );
}

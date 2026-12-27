use unbound_3d_core::{CameraState, LightingConfig, MeshData};
use unbound_engine_core::{DirtyDomain, EngineApp, PieParticipant};
use unbound_engine_render::{
    ComputeVfxSettingsComponent, DdgiCascadeConfig, DdgiProbeRelocationConfig,
    DecalClusterSettingsComponent, DiffuseGiSettingsComponent, FogMode, GiBaseSource,
    HiZOcclusionCullSettingsComponent, RenderExtractPlugin, RetainedRenderWorld, SceneRenderer,
    SsgiSettingsComponent, SsgiTraceMode, ViewportBridge, ViewportBridgeConfig,
    ViewportFrameCommit, ViewportRole, VolumetricCloudQuality, VolumetricCloudSettingsComponent,
    VolumetricCloudShadowConfig, VolumetricFogSettingsComponent, VolumetricFogTier,
    reset_render_resources_for_pie,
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

#[test]
fn r6_thin_bridge_passthrough_assembly_commit_and_pie_zero_residual() {
    let custom_relocation = DdgiProbeRelocationConfig {
        enabled: true,
        min_frontface_distance_fraction: 0.28,
        max_offset_fraction: 0.35,
        relocation_lerp: 0.15,
        backface_sleep_ratio: 0.22,
    };
    let custom_cloud_shadow = VolumetricCloudShadowConfig {
        enabled: true,
        resolution: 256,
        coverage_extent_m: 1500.0,
        shadow_strength: 0.85,
        ..VolumetricCloudShadowConfig::lavapipe_ci()
    };

    let build_r6_world = || {
        let mut app = EngineApp::new();
        app.add_plugin(RenderExtractPlugin);
        let bridge = ViewportBridge::new(ViewportBridgeConfig {
            viewport_id: 601,
            ..ViewportBridgeConfig::default()
        });
        let _ = app.resources_mut().insert(bridge);

        let hiz_e = app
            .world_mut()
            .spawn((HiZOcclusionCullSettingsComponent::enabled()
                .with_priority(20)
                .with_hiz_mdi_enabled(true),));
        let ddgi_e = app.world_mut().spawn((DiffuseGiSettingsComponent::enabled()
            .with_priority(20)
            .with_relocation(custom_relocation),));
        let fog_e = app
            .world_mut()
            .spawn((
                VolumetricFogSettingsComponent::for_tier(VolumetricFogTier::Studio)
                    .with_priority(20)
                    .with_gi_indirect_weight(1.75),
            ));
        let cloud_e =
            app.world_mut()
                .spawn((VolumetricCloudSettingsComponent::with_quality_preset(
                    VolumetricCloudQuality::Studio,
                )
                .with_priority(20)
                .with_sky_cloud_coupling_enabled(true)
                .with_cloud_shadow(custom_cloud_shadow.clone()),));

        for entity in [hiz_e, ddgi_e, fog_e, cloud_e] {
            app.dirty_mut().mark(DirtyDomain::Render, entity);
        }
        app.step_frame(1.0 / 60.0);
        app
    };

    let mut app_a = build_r6_world();
    let app_b = build_r6_world();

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
        "identical R6 ECS scenes must produce deterministic identical state hashes"
    );

    let bridge = app_a
        .resources()
        .get::<ViewportBridge>()
        .expect("bridge a")
        .clone();
    let r5 = bridge.r5_state();
    assert!(r5.hiz_mdi_enabled);
    assert!(r5.sky_cloud_coupling_enabled);
    assert_eq!(r5.ddgi_relocation, Some(custom_relocation));
    assert_eq!(
        r5.volumetric_cloud_shadow,
        Some(custom_cloud_shadow.clone())
    );
    assert!(
        (r5.volumetric_fog
            .as_ref()
            .expect("volumetric_fog")
            .gi_indirect_weight
            - 1.75)
            .abs()
            < 1e-6
    );

    let assembly = bridge.r5_assembly_config();
    assert!(assembly.hiz_mdi_enabled);
    assert!(assembly.sky_cloud_coupling_enabled);
    assert_eq!(
        assembly.volumetric_cloud_shadow,
        Some(custom_cloud_shadow.clone())
    );
    assert!(
        (assembly
            .volumetric_fog
            .as_ref()
            .expect("assembly volumetric_fog")
            .gi_indirect_weight
            - 1.75)
            .abs()
            < 1e-6
    );

    #[derive(Default)]
    struct R6CommitProbe {
        hiz_mdi_enabled: bool,
        sky_cloud_coupling_enabled: bool,
        ddgi_relocation: Option<DdgiProbeRelocationConfig>,
        volumetric_cloud_shadow: Option<VolumetricCloudShadowConfig>,
        gi_indirect_weight: Option<f32>,
    }

    impl SceneRenderer<()> for R6CommitProbe {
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
            self.hiz_mdi_enabled = commit.hiz_mdi_enabled;
            self.sky_cloud_coupling_enabled = commit.sky_cloud_coupling_enabled;
            self.ddgi_relocation = commit.ddgi_relocation.copied();
            self.volumetric_cloud_shadow = commit.volumetric_cloud_shadow.cloned();
            self.gi_indirect_weight = commit.volumetric_fog.map(|cfg| cfg.gi_indirect_weight);
        }
    }

    let fresh_bridge = ViewportBridge::new(ViewportBridgeConfig {
        viewport_id: 602,
        ..ViewportBridgeConfig::default()
    });
    let mut probe = R6CommitProbe::default();
    {
        let retained = app_a
            .resources()
            .get::<RetainedRenderWorld>()
            .expect("retained a");
        let _ = fresh_bridge.sync_renderer_incremental(&mut probe, &(), retained, None, 1.0 / 60.0);
    }
    assert!(probe.hiz_mdi_enabled);
    assert!(probe.sky_cloud_coupling_enabled);
    assert_eq!(probe.ddgi_relocation, Some(custom_relocation));
    assert_eq!(probe.volumetric_cloud_shadow, Some(custom_cloud_shadow));
    assert!((probe.gi_indirect_weight.expect("gi_indirect_weight") - 1.75).abs() < 1e-6);

    {
        let retained = app_a
            .resources_mut()
            .get_mut::<RetainedRenderWorld>()
            .expect("retained a mut");
        retained.capture_pie_snapshot();
    }

    reset_render_resources_for_pie(app_a.resources_mut());
    {
        let retained = app_a
            .resources()
            .get::<RetainedRenderWorld>()
            .expect("retained after reset");
        assert!(retained.is_r5_empty());
        assert!(!retained.active_hiz_mdi_enabled());
        assert!(!retained.active_sky_cloud_coupling_enabled());
        assert!(retained.active_ddgi_relocation().is_none());
        assert!(retained.active_volumetric_cloud_shadow().is_none());

        let reset_r5 = bridge.r5_state();
        assert!(reset_r5.is_empty());
        assert!(!reset_r5.hiz_mdi_enabled);
        assert!(!reset_r5.sky_cloud_coupling_enabled);
        assert!(reset_r5.ddgi_relocation.is_none());
        assert!(reset_r5.volumetric_cloud_shadow.is_none());

        let reset_assembly = bridge.r5_assembly_config();
        assert!(!reset_assembly.hiz_mdi_enabled);
        assert!(!reset_assembly.sky_cloud_coupling_enabled);
        assert!(reset_assembly.volumetric_cloud_shadow.is_none());
    }

    {
        let retained = app_a
            .resources_mut()
            .get_mut::<RetainedRenderWorld>()
            .expect("retained a mut restore");
        retained.restore_pie_snapshot();
    }
    let restored_hash = app_a
        .resources()
        .get::<RetainedRenderWorld>()
        .expect("retained a restored")
        .state_hash();
    assert_eq!(
        restored_hash, hash_a,
        "PIE snapshot restore must preserve exact R6 state hash with zero residual"
    );
}

#[test]
fn r7_thin_bridge_passthrough_diagnostics_and_pie_zero_residual() {
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use unbound_3d_render::vk_helpers::AsyncComputeCapabilities;
    use unbound_engine_render::{
        AsyncComputeDiagnostics, AsyncComputeFallbackReason, AsyncComputeMode, MainPbrMdiConfig,
        MainPbrMdiPart, MainPbrPassInjection, PassQueueHint, PbrExecutionBackend,
        PipelineCacheInvalidateReason, PipelineCacheLoadOutcome, RenderDiagnosticsResource,
        RenderQualityTier,
    };

    let custom_mdi = MainPbrMdiConfig {
        enabled: true,
        side_effect: true,
        clear_color: [0.1, 0.2, 0.3, 1.0],
        ..MainPbrMdiConfig::standard()
    };
    let mdi_part = MainPbrMdiPart::new(custom_mdi.clone()).expect("valid MainPbrMdiConfig");
    assert_eq!(mdi_part.config(), &custom_mdi);
    let empty_injection = MainPbrPassInjection::new();
    assert!(empty_injection.pipelines.is_empty());

    let cache_path = PathBuf::from("cache/r7_pipeline.bin");
    let cfg = ViewportBridgeConfig {
        viewport_id: 701,
        debug_label: String::from("r7-config-passthrough"),
        quality_tier: RenderQualityTier::Studio,
        shadows_enabled: true,
        clear_color: [0.03, 0.04, 0.06, 1.0],
    };
    let mut initial_r7 = cfg.default_r7_state();
    initial_r7.execution_backend = PbrExecutionBackend::DirectLegacy;
    initial_r7.async_compute_enabled = true;
    initial_r7.pipeline_cache_path = Some(cache_path.clone());
    let configured_bridge = cfg.build_bridge_with_r7(initial_r7);
    let configured_r7 = configured_bridge.r7_state();
    assert_eq!(
        configured_r7.execution_backend,
        PbrExecutionBackend::DirectLegacy
    );
    assert!(configured_r7.async_compute_enabled);
    assert_eq!(configured_r7.pipeline_cache_path, Some(cache_path.clone()));

    let build_r7_world = || {
        let mut app = EngineApp::new();
        app.add_plugin(RenderExtractPlugin);
        let bridge = ViewportBridge::new(ViewportBridgeConfig {
            viewport_id: 702,
            ..ViewportBridgeConfig::default()
        });
        let _ = app.resources_mut().insert(bridge);
        {
            let retained = app
                .resources_mut()
                .get_mut::<RetainedRenderWorld>()
                .expect("retained");
            retained.set_execution_backend(PbrExecutionBackend::DirectLegacy);
            retained.set_main_pbr_mdi(Some(custom_mdi.clone()));
            retained.set_pass_queue_hint("ddgi_trace_shade", PassQueueHint::AsyncCompute);
            retained.set_pass_queue_hint("main_hdr_pbr", PassQueueHint::Graphics);
            retained.set_async_compute_enabled(true);
            retained.set_pipeline_cache_path(Some(cache_path.clone()));
        }
        app.step_frame(1.0 / 60.0);
        app
    };

    let mut app_a = build_r7_world();
    let app_b = build_r7_world();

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
        "identical R7 retained states must produce deterministic identical state hashes"
    );

    let bridge = app_a
        .resources()
        .get::<ViewportBridge>()
        .expect("bridge a")
        .clone();
    let r7 = bridge.r7_state();
    assert!(!r7.is_empty());
    assert_eq!(r7.execution_backend, PbrExecutionBackend::DirectLegacy);
    assert_eq!(r7.main_pbr_mdi, Some(custom_mdi.clone()));
    assert_eq!(
        r7.pass_queue_hints.get("ddgi_trace_shade"),
        Some(&PassQueueHint::AsyncCompute)
    );
    assert_eq!(
        r7.pass_queue_hints.get("main_hdr_pbr"),
        Some(&PassQueueHint::Graphics)
    );
    assert!(r7.async_compute_enabled);
    assert_eq!(r7.pipeline_cache_path, Some(cache_path.clone()));

    #[derive(Default)]
    struct R7CommitProbe {
        r7_revision: u64,
        r7_changed: bool,
        execution_backend: PbrExecutionBackend,
        main_pbr_mdi: Option<MainPbrMdiConfig>,
        pass_queue_hints: BTreeMap<String, PassQueueHint>,
        async_compute_enabled: bool,
        pipeline_cache_path: Option<PathBuf>,
    }

    impl SceneRenderer<()> for R7CommitProbe {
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
            self.r7_revision = commit.r7_revision;
            self.r7_changed = commit.r7_changed;
            self.execution_backend = commit.execution_backend;
            self.main_pbr_mdi = commit.main_pbr_mdi.cloned();
            self.pass_queue_hints = commit.pass_queue_hints.clone();
            self.async_compute_enabled = commit.async_compute_enabled;
            self.pipeline_cache_path = commit.pipeline_cache_path.cloned();
        }
    }

    let fresh_bridge = ViewportBridge::new(ViewportBridgeConfig {
        viewport_id: 703,
        ..ViewportBridgeConfig::default()
    });
    let mut probe = R7CommitProbe::default();
    let (report_1, report_2) = {
        let retained = app_a
            .resources()
            .get::<RetainedRenderWorld>()
            .expect("retained a");
        let r1 =
            fresh_bridge.sync_renderer_incremental(&mut probe, &(), retained, None, 1.0 / 60.0);
        let r2 =
            fresh_bridge.sync_renderer_incremental(&mut probe, &(), retained, None, 1.0 / 60.0);
        (r1, r2)
    };
    assert!(report_1.r7_pushed);
    assert!(!report_2.r7_pushed);
    assert!(!probe.r7_changed);
    assert_eq!(probe.execution_backend, PbrExecutionBackend::DirectLegacy);
    assert_eq!(probe.main_pbr_mdi, Some(custom_mdi));
    assert_eq!(
        probe.pass_queue_hints.get("ddgi_trace_shade"),
        Some(&PassQueueHint::AsyncCompute)
    );
    assert!(probe.async_compute_enabled);
    assert_eq!(probe.pipeline_cache_path, Some(cache_path));

    let async_diag = AsyncComputeDiagnostics {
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
    let cache_outcome =
        PipelineCacheLoadOutcome::Rebuilt(PipelineCacheInvalidateReason::MissingFile);
    {
        let diag = app_a
            .resources_mut()
            .get_mut::<RenderDiagnosticsResource>()
            .expect("diagnostics");
        diag.update_r7_diagnostics(
            PbrExecutionBackend::DirectLegacy,
            Some(async_diag),
            Some(cache_outcome),
        );
        assert_eq!(diag.execution_backend(), PbrExecutionBackend::DirectLegacy);
        assert_eq!(diag.async_compute(), Some(async_diag));
        assert_eq!(diag.pipeline_cache_outcome(), Some(cache_outcome));
    }

    {
        let retained = app_a
            .resources_mut()
            .get_mut::<RetainedRenderWorld>()
            .expect("retained a mut");
        retained.capture_pie_snapshot();
    }

    reset_render_resources_for_pie(app_a.resources_mut());
    {
        let retained = app_a
            .resources()
            .get::<RetainedRenderWorld>()
            .expect("retained after reset");
        assert!(retained.is_r7_empty());
        assert_eq!(
            retained.execution_backend(),
            PbrExecutionBackend::RenderGraphUnified
        );
        assert!(retained.main_pbr_mdi().is_none());
        assert!(retained.pass_queue_hints().is_empty());
        assert!(!retained.async_compute_enabled());
        assert!(retained.pipeline_cache_path().is_none());

        let reset_r7 = bridge.r7_state();
        assert!(reset_r7.is_empty());
        assert_eq!(
            reset_r7.execution_backend,
            PbrExecutionBackend::RenderGraphUnified
        );
        assert!(reset_r7.main_pbr_mdi.is_none());
        assert!(reset_r7.pass_queue_hints.is_empty());
        assert!(!reset_r7.async_compute_enabled);
        assert!(reset_r7.pipeline_cache_path.is_none());

        let diag = app_a
            .resources()
            .get::<RenderDiagnosticsResource>()
            .expect("diagnostics after reset");
        assert_eq!(
            diag.execution_backend(),
            PbrExecutionBackend::RenderGraphUnified
        );
        assert!(diag.async_compute().is_none());
        assert!(diag.pipeline_cache_outcome().is_none());
    }

    {
        let retained = app_a
            .resources_mut()
            .get_mut::<RetainedRenderWorld>()
            .expect("retained a mut restore");
        retained.restore_pie_snapshot();
    }
    let restored_hash = app_a
        .resources()
        .get::<RetainedRenderWorld>()
        .expect("retained a restored")
        .state_hash();
    assert_eq!(
        restored_hash, hash_a,
        "PIE snapshot restore must preserve exact R7 state hash with zero residual"
    );
}

#[test]
fn r8_thin_bridge_passthrough_host_forwarding_diagnostics_and_pie_zero_residual() {
    use std::path::PathBuf;
    use unbound_3d_render::vk_helpers::AsyncComputeCapabilities;
    use unbound_engine_render::{
        AsyncComputeDiagnostics, AsyncComputeFallbackReason, AsyncComputeMode, DefaultPbrStrategy,
        PbrExecutionBackend, PbrGeometryPath, PbrShadowPath, PipelineCacheInvalidateReason,
        PipelineCacheLoadOutcome, RenderDiagnosticsResource, RenderQualityTier,
        VisibilityBufferConfig, VsmPageTableConfig,
    };

    let visbuf_cfg = VisibilityBufferConfig {
        enable_backface_cull: false,
        clear_color: [0.05, 0.08, 0.12, 1.0],
        ..VisibilityBufferConfig::standard(1280, 720)
    };
    let vsm_cfg = VsmPageTableConfig {
        page_size: 128,
        page_table_dim: 8,
        sun_clipmap_levels: 3,
        max_local_lights: 4,
        physical_pool_pages_x: 8,
        physical_pool_pages_y: 8,
        max_dirty_pages_per_frame: 64,
        clipmap_base_world_extent: 24.0,
        clipmap_depth_range: 160.0,
        reverse_z: true,
    };
    let cache_path = PathBuf::from("cache/r8_pipeline.bin");

    let cfg = ViewportBridgeConfig {
        viewport_id: 801,
        debug_label: String::from("r8-config-passthrough"),
        quality_tier: RenderQualityTier::Studio,
        shadows_enabled: true,
        clear_color: [0.03, 0.04, 0.06, 1.0],
    };
    let mut initial_r8 = cfg.default_r8_state();
    initial_r8.geometry_path = PbrGeometryPath::VisibilityBuffer;
    initial_r8.shadow_path = PbrShadowPath::Vsm;
    initial_r8.visibility_buffer = Some(visbuf_cfg.clone());
    initial_r8.vsm = Some(vsm_cfg);

    let mut strategy = DefaultPbrStrategy::new();
    initial_r8
        .apply_to_strategy(&mut strategy)
        .expect("valid R8 strategy config");
    assert_eq!(strategy.geometry_path(), PbrGeometryPath::VisibilityBuffer);
    assert_eq!(strategy.shadow_path(), PbrShadowPath::Vsm);
    assert_eq!(strategy.r8_visibility_buffer_config(), Some(&visbuf_cfg));
    assert_eq!(strategy.r8_vsm_config(), Some(&vsm_cfg));

    let configured_bridge = cfg.build_bridge_with_r8(initial_r8);
    let configured_r8 = configured_bridge.r8_state();
    assert_eq!(
        configured_r8.geometry_path,
        PbrGeometryPath::VisibilityBuffer
    );
    assert_eq!(configured_r8.shadow_path, PbrShadowPath::Vsm);
    assert_eq!(configured_r8.visibility_buffer, Some(visbuf_cfg.clone()));
    assert_eq!(configured_r8.vsm, Some(vsm_cfg));
    assert!(configured_bridge.async_compute_diagnostics().is_none());
    assert!(configured_bridge.pipeline_cache_load_outcome().is_none());

    configured_bridge.set_execution_backend(PbrExecutionBackend::DirectLegacy);
    configured_bridge.set_pipeline_cache_path(Some(cache_path.clone()));
    assert_eq!(
        configured_bridge.pbr_execution_backend(),
        PbrExecutionBackend::DirectLegacy
    );
    assert_eq!(
        configured_bridge.controller().pbr_execution_backend(),
        PbrExecutionBackend::DirectLegacy
    );
    assert_eq!(
        configured_bridge.pipeline_cache_path(),
        Some(cache_path.clone())
    );
    assert_eq!(
        configured_bridge.controller().pipeline_cache_path(),
        Some(cache_path.clone())
    );

    let build_r8_world = || {
        let mut app = EngineApp::new();
        app.add_plugin(RenderExtractPlugin);
        let bridge = ViewportBridge::new(ViewportBridgeConfig {
            viewport_id: 802,
            ..ViewportBridgeConfig::default()
        });
        let _ = app.resources_mut().insert(bridge);
        {
            let retained = app
                .resources_mut()
                .get_mut::<RetainedRenderWorld>()
                .expect("retained");
            retained.set_execution_backend(PbrExecutionBackend::DirectLegacy);
            retained.set_pipeline_cache_path(Some(cache_path.clone()));
            retained.set_geometry_path(PbrGeometryPath::VisibilityBuffer);
            retained.set_shadow_path(PbrShadowPath::Vsm);
            retained.set_visibility_buffer(Some(visbuf_cfg.clone()));
            retained.set_vsm(Some(vsm_cfg));
        }
        app.step_frame(1.0 / 60.0);
        app
    };

    let mut app_a = build_r8_world();
    let app_b = build_r8_world();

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
        "identical R8 retained states must produce deterministic identical state hashes"
    );

    let bridge = app_a
        .resources()
        .get::<ViewportBridge>()
        .expect("bridge a")
        .clone();
    assert_eq!(
        bridge.pbr_execution_backend(),
        PbrExecutionBackend::DirectLegacy
    );
    assert_eq!(bridge.pipeline_cache_path(), Some(cache_path.clone()));
    let r8 = bridge.r8_state();
    assert!(!r8.is_empty());
    assert_eq!(r8.geometry_path, PbrGeometryPath::VisibilityBuffer);
    assert_eq!(r8.shadow_path, PbrShadowPath::Vsm);
    assert_eq!(r8.visibility_buffer, Some(visbuf_cfg.clone()));
    assert_eq!(r8.vsm, Some(vsm_cfg));

    {
        let diag = app_a
            .resources()
            .get::<RenderDiagnosticsResource>()
            .expect("diagnostics after extract");
        assert_eq!(diag.execution_backend(), PbrExecutionBackend::DirectLegacy);
        assert_eq!(diag.geometry_path(), PbrGeometryPath::VisibilityBuffer);
        assert_eq!(diag.shadow_path(), PbrShadowPath::Vsm);
    }

    #[derive(Default)]
    struct R8CommitProbe {
        r8_revision: u64,
        r8_changed: bool,
        geometry_path: PbrGeometryPath,
        shadow_path: PbrShadowPath,
        visibility_buffer: Option<VisibilityBufferConfig>,
        vsm: Option<VsmPageTableConfig>,
    }

    impl SceneRenderer<()> for R8CommitProbe {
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
            self.r8_revision = commit.r8_revision;
            self.r8_changed = commit.r8_changed;
            self.geometry_path = commit.geometry_path;
            self.shadow_path = commit.shadow_path;
            self.visibility_buffer = commit.visibility_buffer.cloned();
            self.vsm = commit.vsm.copied();
        }
    }

    let fresh_bridge = ViewportBridge::new(ViewportBridgeConfig {
        viewport_id: 803,
        ..ViewportBridgeConfig::default()
    });
    let mut probe = R8CommitProbe::default();
    let (report_1, report_2) = {
        let retained = app_a
            .resources()
            .get::<RetainedRenderWorld>()
            .expect("retained a");
        let r1 =
            fresh_bridge.sync_renderer_incremental(&mut probe, &(), retained, None, 1.0 / 60.0);
        let r2 =
            fresh_bridge.sync_renderer_incremental(&mut probe, &(), retained, None, 1.0 / 60.0);
        (r1, r2)
    };
    assert!(report_1.r8_pushed);
    assert!(!report_2.r8_pushed);
    assert!(!probe.r8_changed);
    assert!(probe.r8_revision > 0);
    assert_eq!(probe.geometry_path, PbrGeometryPath::VisibilityBuffer);
    assert_eq!(probe.shadow_path, PbrShadowPath::Vsm);
    assert_eq!(probe.visibility_buffer, Some(visbuf_cfg));
    assert_eq!(probe.vsm, Some(vsm_cfg));
    assert_eq!(
        fresh_bridge.pbr_execution_backend(),
        PbrExecutionBackend::DirectLegacy
    );
    assert_eq!(fresh_bridge.pipeline_cache_path(), Some(cache_path));

    let async_diag = AsyncComputeDiagnostics {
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
    let cache_outcome =
        PipelineCacheLoadOutcome::Rebuilt(PipelineCacheInvalidateReason::MissingFile);
    {
        let diag = app_a
            .resources_mut()
            .get_mut::<RenderDiagnosticsResource>()
            .expect("diagnostics");
        diag.update_r8_diagnostics(
            PbrExecutionBackend::DirectLegacy,
            PbrGeometryPath::VisibilityBuffer,
            PbrShadowPath::Vsm,
            Some(async_diag),
            Some(cache_outcome),
        );
        assert_eq!(diag.execution_backend(), PbrExecutionBackend::DirectLegacy);
        assert_eq!(diag.geometry_path(), PbrGeometryPath::VisibilityBuffer);
        assert_eq!(diag.shadow_path(), PbrShadowPath::Vsm);
        assert_eq!(diag.async_compute(), Some(async_diag));
        assert_eq!(diag.pipeline_cache_outcome(), Some(cache_outcome));
    }

    {
        let retained = app_a
            .resources_mut()
            .get_mut::<RetainedRenderWorld>()
            .expect("retained a mut");
        retained.capture_pie_snapshot();
    }

    reset_render_resources_for_pie(app_a.resources_mut());
    {
        let retained = app_a
            .resources()
            .get::<RetainedRenderWorld>()
            .expect("retained after reset");
        assert!(retained.is_r8_empty());
        assert_eq!(retained.geometry_path(), PbrGeometryPath::ClassicMainPbr);
        assert_eq!(retained.shadow_path(), PbrShadowPath::Csm);
        assert!(retained.visibility_buffer().is_none());
        assert!(retained.vsm().is_none());

        let reset_r8 = bridge.r8_state();
        assert!(reset_r8.is_empty());
        assert_eq!(reset_r8.geometry_path, PbrGeometryPath::ClassicMainPbr);
        assert_eq!(reset_r8.shadow_path, PbrShadowPath::Csm);
        assert!(reset_r8.visibility_buffer.is_none());
        assert!(reset_r8.vsm.is_none());
        assert_eq!(
            bridge.pbr_execution_backend(),
            PbrExecutionBackend::RenderGraphUnified
        );
        assert!(bridge.pipeline_cache_path().is_none());

        let diag = app_a
            .resources()
            .get::<RenderDiagnosticsResource>()
            .expect("diagnostics after reset");
        assert_eq!(
            diag.execution_backend(),
            PbrExecutionBackend::RenderGraphUnified
        );
        assert_eq!(diag.geometry_path(), PbrGeometryPath::ClassicMainPbr);
        assert_eq!(diag.shadow_path(), PbrShadowPath::Csm);
        assert!(diag.async_compute().is_none());
        assert!(diag.pipeline_cache_outcome().is_none());
    }

    {
        let retained = app_a
            .resources_mut()
            .get_mut::<RetainedRenderWorld>()
            .expect("retained a mut restore");
        retained.restore_pie_snapshot();
    }
    let restored_hash = app_a
        .resources()
        .get::<RetainedRenderWorld>()
        .expect("retained a restored")
        .state_hash();
    assert_eq!(
        restored_hash, hash_a,
        "PIE snapshot restore must preserve exact R8 state hash with zero residual"
    );
}

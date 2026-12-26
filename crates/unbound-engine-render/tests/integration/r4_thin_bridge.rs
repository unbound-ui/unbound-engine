use unbound_3d_core::{AntiAliasingMode, CameraState, LightingConfig, MeshData};
use unbound_3d_host::{PassCaptureTarget, PassChannelRemap, PassInspectionTarget};
use unbound_3d_render::OutputColorContract;
use unbound_engine_core::{DirtyDomain, EngineApp, PieParticipant};
use unbound_engine_render::{
    AntiAliasingSettingsComponent, GpuSh9VolumeDesc, HiZPyramidSettingsComponent,
    RenderExtractPlugin, RetainedRenderWorld, SH9_VOLUME_FLAG_ENABLED,
    SH9_VOLUME_FLAG_WRAP_FALLBACK_SKY, SceneRenderer, SceneSnapshotSettingsComponent,
    Sh9IrradianceVolumeComponent, Sh9VolumeDescInput, SkyAtmosphereComponent, SsrSettingsComponent,
    SsrTraceMode, TaaJitterPeriod, TaaSettingsComponent, ViewportBridge, ViewportBridgeConfig,
    ViewportFrameCommit, reset_render_resources_for_pie,
};

#[derive(Debug, Clone)]
struct RecordedR4Commit {
    output_color_contract: OutputColorContract,
    taa_revision: u64,
    taa_changed: bool,
    taa_jitter: Option<TaaJitterPeriod>,
    hiz_revision: u64,
    hiz_changed: bool,
    hiz_enabled: Option<bool>,
    ssr_revision: u64,
    ssr_changed: bool,
    ssr_trace_mode: Option<SsrTraceMode>,
    sh9_revision: u64,
    sh9_changed: bool,
    sh9_volume_count: usize,
    scene_snapshot_revision: u64,
    scene_snapshot_changed: bool,
    scene_snapshot_depth: Option<bool>,
    has_sky_ibl: bool,
    anti_aliasing_mode: Option<AntiAliasingMode>,
}

#[derive(Default)]
struct RecordingR4Renderer {
    commits: Vec<RecordedR4Commit>,
}

impl SceneRenderer<()> for RecordingR4Renderer {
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
        self.commits.push(RecordedR4Commit {
            output_color_contract: commit.output_color_contract,
            taa_revision: commit.taa_revision,
            taa_changed: commit.taa_changed,
            taa_jitter: commit.taa.map(|cfg| cfg.jitter_period),
            hiz_revision: commit.hiz_revision,
            hiz_changed: commit.hiz_changed,
            hiz_enabled: commit.hiz.map(|cfg| cfg.enabled),
            ssr_revision: commit.ssr_revision,
            ssr_changed: commit.ssr_changed,
            ssr_trace_mode: commit.ssr.map(|cfg| cfg.trace_mode),
            sh9_revision: commit.sh9_revision,
            sh9_changed: commit.sh9_changed,
            sh9_volume_count: commit.sh9_volumes.len(),
            scene_snapshot_revision: commit.scene_snapshot_revision,
            scene_snapshot_changed: commit.scene_snapshot_changed,
            scene_snapshot_depth: commit.scene_snapshot.map(|cfg| cfg.depth_snapshot_enabled),
            has_sky_ibl: commit.sky_ibl_params.is_some(),
            anti_aliasing_mode: commit.anti_aliasing.map(|cfg| cfg.mode),
        });
    }
}

#[test]
fn r4_thin_bridge_ecs_passthrough_priority_and_validation() {
    let mut app = EngineApp::new();
    app.add_plugin(RenderExtractPlugin);
    let bridge = ViewportBridge::new(ViewportBridgeConfig {
        viewport_id: 402,
        ..ViewportBridgeConfig::default()
    });
    let _ = app.resources_mut().insert(bridge.clone());

    let taa_low = app.world_mut().spawn((TaaSettingsComponent::default()
        .with_priority(1)
        .with_jitter_period(TaaJitterPeriod::Period8)
        .with_history_blend_max(0.85),));
    let taa_high = app.world_mut().spawn((TaaSettingsComponent::default()
        .with_priority(10)
        .with_jitter_period(TaaJitterPeriod::Period16)
        .with_history_blend_max(0.95)
        .with_variance_clip_gamma(1.25)
        .with_reactive_strength(0.75)
        .with_side_effect(true)
        .with_capture_output(true),));
    let taa_disabled = app.world_mut().spawn((TaaSettingsComponent::default()
        .with_priority(99)
        .with_enabled(false),));

    let hiz_low = app
        .world_mut()
        .spawn((HiZPyramidSettingsComponent::disabled().with_priority(2),));
    let hiz_high = app
        .world_mut()
        .spawn((HiZPyramidSettingsComponent::enabled()
            .with_priority(8)
            .with_is_history(true)
            .with_mip_levels(5)
            .with_side_effect(true),));

    let ssr_low = app
        .world_mut()
        .spawn((SsrSettingsComponent::disabled().with_priority(1),));
    let ssr_high = app.world_mut().spawn((SsrSettingsComponent::enabled()
        .with_priority(7)
        .with_trace_mode(SsrTraceMode::HiZ)
        .with_resolution_scale(0.5)
        .with_max_steps(32)
        .with_prev_hdr_canvas(Some(String::from("prev_taa_hdr")), 4.0)
        .with_side_effect(true),));

    let sh9_primary =
        app.world_mut()
            .spawn((Sh9IrradianceVolumeComponent::new(Sh9VolumeDescInput {
                aabb_min: [-8.0, -1.0, -8.0],
                aabb_max: [8.0, 6.0, 8.0],
                grid_dims: [4, 2, 4],
                blend_distance: 1.5,
                priority: 20,
                probe_offset: 0,
                probe_buffer_handle: 7,
                flags: SH9_VOLUME_FLAG_ENABLED | SH9_VOLUME_FLAG_WRAP_FALLBACK_SKY,
            }),));
    let sh9_secondary = app
        .world_mut()
        .spawn((Sh9IrradianceVolumeComponent::default()
            .with_priority(5)
            .with_probe_binding(32, 8),));
    let sh9_disabled = app
        .world_mut()
        .spawn((Sh9IrradianceVolumeComponent::default()
            .with_priority(99)
            .with_enabled(false),));

    let snap_low = app
        .world_mut()
        .spawn((SceneSnapshotSettingsComponent::half_resolution().with_priority(1),));
    let snap_high = app
        .world_mut()
        .spawn((SceneSnapshotSettingsComponent::full_resolution()
            .with_priority(9)
            .with_depth_snapshot(true)
            .with_side_effect(true)
            .with_capture_output(true),));

    let sky_entity = app.world_mut().spawn((SkyAtmosphereComponent::sunset()
        .with_priority(5)
        .with_side_effect(true)
        .with_capture_output(true),));
    let aa_entity = app
        .world_mut()
        .spawn((AntiAliasingSettingsComponent::taa().with_priority(5),));

    for entity in [
        taa_low,
        taa_high,
        taa_disabled,
        hiz_low,
        hiz_high,
        ssr_low,
        ssr_high,
        sh9_primary,
        sh9_secondary,
        sh9_disabled,
        snap_low,
        snap_high,
        sky_entity,
        aa_entity,
    ] {
        app.dirty_mut().mark(DirtyDomain::Render, entity);
    }

    app.step_frame(1.0 / 60.0);

    let retained = app
        .resources()
        .get::<RetainedRenderWorld>()
        .expect("retained render world");
    let stats = retained.last_stats();
    assert_eq!(stats.r4_taa_synced, 3);
    assert_eq!(stats.r4_hiz_synced, 2);
    assert_eq!(stats.r4_ssr_synced, 2);
    assert_eq!(stats.r4_sh9_synced, 3);
    assert_eq!(stats.r4_scene_snapshot_synced, 2);
    assert!(stats.host_r4_pushed);
    assert!(!retained.is_r4_empty());
    assert_eq!(retained.sh9_volume_count(), 2);

    let r4 = bridge.r4_state();
    assert!(!r4.is_empty());
    let taa = r4.taa.as_ref().expect("active taa");
    assert_eq!(taa.jitter_period, TaaJitterPeriod::Period16);
    assert!((taa.history_blend_max - 0.95).abs() < 1e-6);
    assert!((taa.variance_clip_gamma - 1.25).abs() < 1e-6);
    assert!((taa.reactive_strength - 0.75).abs() < 1e-6);
    assert!(taa.side_effect);
    assert!(taa.capture_output);

    let hiz = r4.hiz.as_ref().expect("active hiz");
    assert!(hiz.enabled);
    assert!(hiz.is_history);
    assert_eq!(hiz.mip_levels, 5);
    assert!(hiz.side_effect);

    let ssr = r4.ssr.as_ref().expect("active ssr");
    assert!(ssr.enabled);
    assert_eq!(ssr.trace_mode, SsrTraceMode::HiZ);
    assert_eq!(ssr.max_steps, 32);
    assert_eq!(ssr.prev_hdr_canvas.as_deref(), Some("prev_taa_hdr"));
    assert!(ssr.side_effect);

    assert_eq!(r4.sh9_volumes.len(), 2);
    assert_eq!(r4.sh9_volumes[0].priority, 20);
    assert_eq!(r4.sh9_volumes[0].probe_buffer_handle, 7);
    assert_eq!(r4.sh9_volumes[1].priority, 5);
    assert_eq!(r4.sh9_volumes[1].probe_offset, 32);
    let gpu_descs = r4.validated_sh9_gpu_descs();
    assert_eq!(gpu_descs.len(), 2);
    assert_eq!(
        gpu_descs[0],
        GpuSh9VolumeDesc::try_from_input(&r4.sh9_volumes[0]).expect("valid sh9 desc")
    );

    let snap = r4.scene_snapshot.as_ref().expect("active scene snapshot");
    assert!(snap.depth_snapshot_enabled);
    assert!(snap.side_effect);
    assert!(snap.capture_output);

    let sky_ibl = r4.sky_ibl_params.expect("sky ibl params");
    assert!(sky_ibl.sun_intensity > 0.0);

    let r2 = bridge.r2_state();
    assert_eq!(
        r2.anti_aliasing.map(|cfg| cfg.mode),
        Some(AntiAliasingMode::Taa)
    );

    app.step_frame(1.0 / 60.0);
    let retained = app
        .resources()
        .get::<RetainedRenderWorld>()
        .expect("retained render world");
    assert!(!retained.last_stats().host_r4_pushed);
}

#[test]
fn r4_incremental_renderer_commit_and_headless_inspection_passthrough() {
    let mut app = EngineApp::new();
    app.add_plugin(RenderExtractPlugin);

    let taa_e = app
        .world_mut()
        .spawn((TaaSettingsComponent::default().with_jitter_period(TaaJitterPeriod::Period8),));
    let hiz_e = app
        .world_mut()
        .spawn((HiZPyramidSettingsComponent::enabled(),));
    let ssr_e = app
        .world_mut()
        .spawn((SsrSettingsComponent::enabled().with_trace_mode(SsrTraceMode::LinearBinary),));
    let sh9_e = app
        .world_mut()
        .spawn((Sh9IrradianceVolumeComponent::default(),));
    let snap_e = app
        .world_mut()
        .spawn((SceneSnapshotSettingsComponent::full_resolution().with_depth_snapshot(true),));
    let sky_e = app.world_mut().spawn((SkyAtmosphereComponent::noon(),));
    let aa_e = app
        .world_mut()
        .spawn((AntiAliasingSettingsComponent::taa(),));

    for entity in [taa_e, hiz_e, ssr_e, sh9_e, snap_e, sky_e, aa_e] {
        app.dirty_mut().mark(DirtyDomain::Render, entity);
    }
    app.step_frame(1.0 / 60.0);

    let bridge = ViewportBridge::new(ViewportBridgeConfig {
        viewport_id: 403,
        ..ViewportBridgeConfig::default()
    });
    let mut renderer = RecordingR4Renderer::default();

    let report_1 = {
        let retained = app
            .resources()
            .get::<RetainedRenderWorld>()
            .expect("retained");
        bridge.sync_renderer_incremental(&mut renderer, &(), retained, None, 1.0 / 60.0)
    };
    assert!(report_1.taa_pushed);
    assert!(report_1.hiz_pushed);
    assert!(report_1.ssr_pushed);
    assert!(report_1.sh9_pushed);
    assert!(report_1.scene_snapshot_pushed);
    assert!(report_1.sky_pushed);
    assert_eq!(report_1.pushed_sh9_volume_count, 1);

    let commit_1 = renderer.commits[0].clone();
    assert!(commit_1.taa_changed);
    assert_eq!(commit_1.taa_jitter, Some(TaaJitterPeriod::Period8));
    assert!(commit_1.hiz_changed);
    assert_eq!(commit_1.hiz_enabled, Some(true));
    assert!(commit_1.ssr_changed);
    assert_eq!(commit_1.ssr_trace_mode, Some(SsrTraceMode::LinearBinary));
    assert!(commit_1.sh9_changed);
    assert_eq!(commit_1.sh9_volume_count, 1);
    assert!(commit_1.scene_snapshot_changed);
    assert_eq!(commit_1.scene_snapshot_depth, Some(true));
    assert!(commit_1.has_sky_ibl);
    assert_eq!(commit_1.anti_aliasing_mode, Some(AntiAliasingMode::Taa));
    assert_eq!(
        commit_1.output_color_contract,
        bridge.output_color_contract()
    );

    let report_2 = {
        let retained = app
            .resources()
            .get::<RetainedRenderWorld>()
            .expect("retained");
        bridge.sync_renderer_incremental(&mut renderer, &(), retained, None, 1.0 / 60.0)
    };
    assert!(!report_2.taa_pushed);
    assert!(!report_2.hiz_pushed);
    assert!(!report_2.ssr_pushed);
    assert!(!report_2.sh9_pushed);
    assert!(!report_2.scene_snapshot_pushed);
    assert_eq!(report_2.pushed_sh9_volume_count, 0);
    assert!(!renderer.commits[1].taa_changed);
    assert_eq!(renderer.commits[1].taa_revision, commit_1.taa_revision);
    assert!(!renderer.commits[1].hiz_changed);
    assert_eq!(renderer.commits[1].hiz_revision, commit_1.hiz_revision);
    assert!(!renderer.commits[1].ssr_changed);
    assert_eq!(renderer.commits[1].ssr_revision, commit_1.ssr_revision);
    assert!(!renderer.commits[1].sh9_changed);
    assert_eq!(renderer.commits[1].sh9_revision, commit_1.sh9_revision);
    assert!(!renderer.commits[1].scene_snapshot_changed);
    assert_eq!(
        renderer.commits[1].scene_snapshot_revision,
        commit_1.scene_snapshot_revision
    );

    let entries = bridge.list_inspectable_passes();
    assert!(!entries.is_empty());
    let oct_target = PassInspectionTarget::primary_output(
        entries[0].pass_name.clone(),
        PassChannelRemap::OctahedralNormal,
    )
    .with_mip_level(2);
    bridge
        .set_pass_inspection(Some(oct_target.clone()))
        .expect("octahedral normal mip inspection passthrough");
    let active = bridge
        .active_pass_inspection()
        .expect("active pass inspection");
    assert_eq!(active.remap, PassChannelRemap::OctahedralNormal);
    assert_eq!(active.mip_level, 2);

    assert_eq!(bridge.pending_capture_count(), 0);
    let capture_id = bridge
        .capture_pass_snapshot(PassCaptureTarget::primary_output(
            entries[0].pass_name.clone(),
        ))
        .expect("capture pass snapshot");
    assert!(capture_id >= 1);
    assert_eq!(bridge.pending_capture_count(), 1);
    assert!(bridge.poll_captured_snapshots().is_empty());
    assert!(bridge.last_captured_snapshot().is_none());
}

#[test]
fn r4_state_hash_determinism_and_pie_roundtrip() {
    let build_world = || {
        let mut app = EngineApp::new();
        app.add_plugin(RenderExtractPlugin);
        let bridge = ViewportBridge::new(ViewportBridgeConfig {
            viewport_id: 404,
            ..ViewportBridgeConfig::default()
        });
        let _ = app.resources_mut().insert(bridge);

        let taa = app
            .world_mut()
            .spawn((TaaSettingsComponent::default().with_jitter_period(TaaJitterPeriod::Period8),));
        let hiz = app
            .world_mut()
            .spawn((HiZPyramidSettingsComponent::enabled().with_mip_levels(4),));
        let ssr = app
            .world_mut()
            .spawn((SsrSettingsComponent::enabled().with_max_steps(24),));
        let sh9 = app
            .world_mut()
            .spawn((Sh9IrradianceVolumeComponent::default().with_priority(3),));
        let snap = app
            .world_mut()
            .spawn((SceneSnapshotSettingsComponent::half_resolution().with_depth_snapshot(true),));
        let sky = app
            .world_mut()
            .spawn((SkyAtmosphereComponent::noon().with_side_effect(true),));

        for entity in [taa, hiz, ssr, sh9, snap, sky] {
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
    assert_eq!(hash_a, hash_b);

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
            .expect("retained a")
            .is_r4_empty()
    );
    assert!(
        app_a
            .resources()
            .get::<ViewportBridge>()
            .expect("bridge a")
            .r4_state()
            .is_empty()
    );

    {
        let retained = app_a
            .resources_mut()
            .get_mut::<RetainedRenderWorld>()
            .expect("retained a");
        retained.restore_pie_snapshot();
    }
    let restored_hash = app_a
        .resources()
        .get::<RetainedRenderWorld>()
        .expect("retained a")
        .state_hash();
    assert_eq!(restored_hash, hash_a);
}

use unbound_engine::assets::ComponentRegistry;
use unbound_engine::core::{DirtyDomain, DirtySet, EngineApp, Entity, PieParticipant};
use unbound_engine::render::{
    ComputeVfxSettings, DdgiCascadeConfig, DebugWireframeQueue, DecalClusterSettings,
    DiffuseGiSettings, FogMode, GiBaseSource, HiZOcclusionCullSettings, SharedWorldStatePool,
    SsgiSettings, SsgiTraceMode, ViewportBridge, ViewportBridgeConfig, ViewportRole,
    VisibilityPolicy, VolumetricCloudQuality, VolumetricCloudSettings, VolumetricFogSettings,
    VolumetricFogTier,
};
use unbound_engine::{
    DdgiDebugVizConfig, EnginePieParticipants, R5DebugVizToggles, R5DefaultSwitches,
    StandardEngineConfig, assemble_headless_app, assemble_standard_app, compute_layered_world_hash,
    configure_game_host_viewport_role, emit_ddgi_cascade_debug_wireframe,
    emit_r5_state_debug_wireframe, extract_r5_render_state, has_active_r5_render_state,
    register_viewport_role_in_world_state, sync_r5_render_state_to_viewport,
    unregister_viewport_from_world_state, viewport_world_domain_diagnostics,
};
use unbound_engine_inspector::{
    EntityName, InspectorComponentRegistry, PieSession, PieState, PieStepOutcome,
};

fn spawn_r5_scene_components(app: &mut EngineApp) -> [Entity; 7] {
    let hiz_cull = app
        .world_mut()
        .spawn((HiZOcclusionCullSettings::enabled().with_priority(10),));
    let decals = app.world_mut().spawn((DecalClusterSettings::enabled()
        .with_priority(10)
        .with_max_active_decals(256),));
    let ddgi = app.world_mut().spawn((DiffuseGiSettings::enabled()
        .with_priority(10)
        .with_cascades(vec![
            DdgiCascadeConfig::standard_preset(),
            DdgiCascadeConfig::standard_preset(),
        ]),));
    let ssgi = app.world_mut().spawn((SsgiSettings::enabled()
        .with_priority(10)
        .with_trace_mode(SsgiTraceMode::HiZ)
        .with_base_source(GiBaseSource::Ddgi)
        .with_ray_count(6),));
    let fog = app
        .world_mut()
        .spawn((VolumetricFogSettings::for_tier(VolumetricFogTier::Studio)
            .with_priority(10)
            .with_fog_mode(FogMode::VolumetricWithDistantHeightFog { fog_far: 160.0 }),));
    let cloud = app
        .world_mut()
        .spawn((
            VolumetricCloudSettings::with_quality_preset(VolumetricCloudQuality::Studio)
                .with_priority(10),
        ));
    let vfx = app.world_mut().spawn((ComputeVfxSettings::enabled()
        .with_priority(10)
        .with_max_particles(16_384),));

    let entities = [hiz_cull, decals, ddgi, ssgi, fog, cloud, vfx];
    for entity in entities {
        app.dirty_mut().mark(DirtyDomain::Render, entity);
    }
    entities
}

#[test]
fn standard_assembly_r5_default_switches_extract_sync_and_hash_deterministically() {
    let default_app = assemble_headless_app(0x2026_0505);
    assert!(!has_active_r5_render_state(&default_app));
    assert!(extract_r5_render_state(&default_app).is_empty());

    let baseline_hash = compute_layered_world_hash(&default_app);

    let cfg_a = StandardEngineConfig::headless(0x2026_0505)
        .with_r5_defaults(R5DefaultSwitches::all_enabled());
    let cfg_b = StandardEngineConfig::headless(0x2026_0505)
        .with_r5_defaults(R5DefaultSwitches::all_enabled());
    let mut app_a = assemble_standard_app(cfg_a);
    let mut app_b = assemble_standard_app(cfg_b);

    let bridge_a = ViewportBridge::new(ViewportBridgeConfig::default());
    let bridge_b = ViewportBridge::new(ViewportBridgeConfig::default());
    app_a.insert_resource(bridge_a.clone());
    app_b.insert_resource(bridge_b.clone());

    app_a.step_frame(1.0 / 60.0);
    app_b.step_frame(1.0 / 60.0);

    assert!(has_active_r5_render_state(&app_a));
    let r5_a = extract_r5_render_state(&app_a);
    let r5_b = extract_r5_render_state(&app_b);
    assert_eq!(r5_a, r5_b);
    assert!(r5_a.hiz_cull.as_ref().is_some_and(|c| c.enabled));
    assert!(r5_a.decal_cluster.as_ref().is_some_and(|c| c.enabled));
    assert!(r5_a.ddgi.as_ref().is_some_and(|c| c.enabled));
    assert!(r5_a.ssgi.as_ref().is_some_and(|c| c.enabled));
    assert!(r5_a.volumetric_fog.as_ref().is_some_and(|c| c.enabled));
    assert!(r5_a.volumetric_cloud.as_ref().is_some_and(|c| c.enabled));
    assert!(r5_a.compute_vfx.as_ref().is_some_and(|c| c.enabled));

    assert_eq!(bridge_a.r5_state(), r5_a);
    assert_eq!(bridge_b.r5_state(), r5_b);

    let external_bridge = ViewportBridge::new(ViewportBridgeConfig::default());
    assert!(sync_r5_render_state_to_viewport(&app_a, &external_bridge));
    assert_eq!(external_bridge.r5_state(), r5_a);
    assert!(!sync_r5_render_state_to_viewport(&app_a, &external_bridge));

    let hash_a = compute_layered_world_hash(&app_a);
    let hash_b = compute_layered_world_hash(&app_b);
    assert!(hash_a.verify_world_hash());
    assert_eq!(hash_a, hash_b);
    assert_ne!(hash_a.ecs_hash, baseline_hash.ecs_hash);
    assert_ne!(hash_a.world_hash, baseline_hash.world_hash);
}

#[test]
fn r5_multi_viewport_role_routing_primary_secondary_preview_and_failover() {
    let world_state = SharedWorldStatePool::new();
    let device_raw = 0xDEAD_BEEF_u64;
    let domain_id = 77_u64;

    let primary = ViewportBridge::new(ViewportBridgeConfig {
        viewport_id: 701,
        ..ViewportBridgeConfig::default()
    });
    let secondary = ViewportBridge::new(ViewportBridgeConfig {
        viewport_id: 702,
        ..ViewportBridgeConfig::default()
    });
    let preview = ViewportBridge::new(ViewportBridgeConfig {
        viewport_id: 703,
        ..ViewportBridgeConfig::default()
    });

    assert_eq!(
        register_viewport_role_in_world_state(
            &primary,
            &world_state,
            device_raw,
            ViewportRole::Primary,
            domain_id,
        ),
        ViewportRole::Primary
    );
    assert_eq!(
        register_viewport_role_in_world_state(
            &secondary,
            &world_state,
            device_raw,
            ViewportRole::Secondary,
            domain_id,
        ),
        ViewportRole::Secondary
    );
    assert_eq!(
        register_viewport_role_in_world_state(
            &preview,
            &world_state,
            device_raw,
            ViewportRole::Preview,
            domain_id,
        ),
        ViewportRole::Preview
    );

    assert_eq!(primary.viewport_role(), ViewportRole::Primary);
    assert_eq!(secondary.viewport_role(), ViewportRole::Secondary);
    assert_eq!(preview.viewport_role(), ViewportRole::Preview);
    assert_eq!(primary.scene_domain_id(), domain_id);
    assert_eq!(secondary.scene_domain_id(), domain_id);
    assert_eq!(preview.scene_domain_id(), domain_id);

    let diag = world_state.domain_diagnostics(device_raw, domain_id);
    assert_eq!(diag.scene_domain_id, domain_id);
    assert_eq!(diag.registered_viewports, 3);
    assert_eq!(diag.primary_viewport_id, Some(primary.viewport_id().raw()));

    let promoted = unregister_viewport_from_world_state(&primary, &world_state, device_raw);
    assert_eq!(promoted, Some(secondary.viewport_id()));
    assert_eq!(
        world_state.effective_role(
            device_raw,
            domain_id,
            secondary.viewport_id(),
            ViewportRole::Secondary,
        ),
        ViewportRole::Primary
    );
    assert_eq!(
        world_state.effective_role(
            device_raw,
            domain_id,
            preview.viewport_id(),
            ViewportRole::Preview,
        ),
        ViewportRole::Preview
    );

    configure_game_host_viewport_role(&preview, ViewportRole::Preview, 88);
    assert_eq!(preview.viewport_role(), ViewportRole::Preview);
    assert_eq!(preview.scene_domain_id(), 88);
    let local_diag = viewport_world_domain_diagnostics(&preview, device_raw);
    assert_eq!(local_diag.scene_domain_id, 88);
}

#[test]
fn r5_pie_roundtrip_normal_and_panic_rollback_zero_leak_with_viewport_bridge() {
    let inspector_reg = InspectorComponentRegistry::new();
    let asset_reg = ComponentRegistry::new();

    let mut editing_app = EngineApp::new();
    let _editor_ent = editing_app.world_mut().spawn((EntityName::new("R5Stage"),));

    let mut r5_world = EngineApp::new();
    let r5_entities = spawn_r5_scene_components(&mut r5_world);
    let mut dirty = DirtySet::new();
    for entity in r5_entities {
        dirty.mark(DirtyDomain::Render, entity);
    }

    let mut pie_parts = EnginePieParticipants::new_headless(0x2026_5501);
    assert!(pie_parts.is_r5_clean());

    let policy = VisibilityPolicy::new();
    let _ =
        pie_parts
            .render_camera
            .retained
            .extract_dirty(r5_world.world(), &mut dirty, &policy, 1.0);
    assert!(!pie_parts.is_r5_clean());
    let pre_r5 = pie_parts.r5_render_state();
    assert_eq!(pre_r5.ddgi.as_ref().map(|c| c.cascades.len()), Some(2));
    assert_eq!(
        pre_r5.effective_fog_mode(),
        FogMode::VolumetricWithDistantHeightFog { fog_far: 160.0 }
    );

    let bridge = ViewportBridge::new(ViewportBridgeConfig::default());
    assert!(bridge.sync_r5_from_retained(&pie_parts.render_camera.retained));
    assert_eq!(bridge.r5_state(), pre_r5);

    let pre_render_hash = pie_parts.render_camera.state_hash();
    let mut session = PieSession::new();

    let mut play_app = {
        let mut bundle = pie_parts.bundle();
        session
            .enter(
                &editing_app,
                &inspector_reg,
                &asset_reg,
                bundle.as_mut_slice(),
                0,
            )
            .expect("enter R5 PIE round")
    };
    assert_eq!(session.state(), &PieState::Playing);

    pie_parts.render_camera.reset_pie_state_with_bridge(&bridge);
    assert!(pie_parts.is_r5_clean());
    assert!(bridge.r5_state().is_empty());

    let panic_outcome = session
        .step_play_guarded(&mut play_app, |_app| {
            panic!("simulated R5 PIE panic");
        })
        .expect("catch_unwind intercepts R5 panic");
    assert!(matches!(panic_outcome, PieStepOutcome::Panicked { .. }));

    let panic_report = {
        let mut bundle = pie_parts.bundle();
        session
            .exit(
                &mut editing_app,
                play_app,
                &inspector_reg,
                &asset_reg,
                bundle.as_mut_slice(),
                0,
            )
            .expect("exit panic R5 PIE round")
    };
    assert!(panic_report.recovered_from_panic);
    assert!(panic_report.is_zero_leak());
    assert_eq!(pie_parts.render_camera.state_hash(), pre_render_hash);
    assert_eq!(pie_parts.r5_render_state(), pre_r5);

    pie_parts.render_camera.capture_pie_snapshot();
    pie_parts.render_camera.reset_pie_state_with_bridge(&bridge);
    assert!(bridge.r5_state().is_empty());
    assert!(
        pie_parts
            .render_camera
            .restore_pie_snapshot_with_bridge(&bridge)
    );
    assert_eq!(bridge.r5_state(), pre_r5);
}

#[test]
fn r5_debug_viz_ddgi_cascades_toggles_finite_and_reset() {
    let mut queue = DebugWireframeQueue::new();
    let cfg = DdgiDebugVizConfig::default();
    let cascade = DdgiCascadeConfig::standard_preset();

    let disabled = R5DebugVizToggles::new();
    assert!(!disabled.any_enabled());
    assert_eq!(
        emit_ddgi_cascade_debug_wireframe(&mut queue, &disabled, &cascade, &cfg),
        0
    );
    assert!(queue.vertices().is_empty());

    let enabled = R5DebugVizToggles::all_enabled();
    assert!(enabled.any_enabled());

    let mut app = assemble_headless_app(0x2026_5502);
    spawn_r5_scene_components(&mut app);
    app.step_frame(1.0 / 60.0);
    let r5_state = extract_r5_render_state(&app);

    let emitted = emit_r5_state_debug_wireframe(&mut queue, &enabled, &r5_state, &cfg);
    assert!(emitted > 0);
    assert_eq!(queue.vertices().len(), emitted);

    let mut bad_cascade = cascade.clone();
    bad_cascade.origin_ws[0] = f32::NAN;
    assert_eq!(
        emit_ddgi_cascade_debug_wireframe(&mut queue, &enabled, &bad_cascade, &cfg),
        0
    );

    let mut zero_spacing = cascade;
    zero_spacing.probe_spacing_ws[1] = 0.0;
    assert_eq!(
        emit_ddgi_cascade_debug_wireframe(&mut queue, &enabled, &zero_spacing, &cfg),
        0
    );

    for vertex in queue.vertices() {
        assert!(vertex.position.iter().all(|c| c.is_finite()));
        assert!(vertex.color.iter().all(|c| c.is_finite()));
    }

    queue.reset();
    assert!(queue.vertices().is_empty());
    assert_eq!(queue.line_count(), 0);
}

#[cfg(any(feature = "debug-overlay", feature = "editor"))]
#[test]
fn r5_inspector_diagnostics_snapshot_stencil_table_and_metrics_contract() {
    use unbound_engine::core::FrameReport;
    use unbound_engine::host_3d::{
        RenderDiagnosticsSnapshot, RenderPassDiagnostics, RenderPassStatus,
    };
    use unbound_engine::inspector::{
        PERF_METRIC_R5_FOG_MODE, PERF_METRIC_R5_PIPELINE, PERF_METRIC_R5_VIEWPORT_ROLE,
        R5_STENCIL_BIT_RECEIVE_DECALS, R5_STENCIL_BIT_SHADING_MODEL_TAG,
        R5_STENCIL_BIT_STYLIZED_OUTLINE_EXCLUDE,
    };
    use unbound_engine::{
        GameWindowConfig, configure_viewport_role_routing, sync_game_host_r5_debug_overlay,
        sync_game_host_r5_performance_metrics, sync_viewport_r5_to_debug_overlay,
    };

    let mut app = assemble_headless_app(0x2026_5503);
    let bridge = ViewportBridge::new(ViewportBridgeConfig {
        viewport_id: 755,
        ..ViewportBridgeConfig::default()
    });
    configure_viewport_role_routing(&bridge, ViewportRole::Secondary, 99);
    app.insert_resource(bridge.clone());
    spawn_r5_scene_components(&mut app);
    app.step_frame(1.0 / 60.0);

    let device_raw = 0x1234_u64;
    let clean_cfg = GameWindowConfig::new("R5Clean").with_debug_tools(false);
    let mut clean_overlay = clean_cfg.create_debug_overlay_state();
    assert!(!clean_overlay.is_visible());
    assert!(
        sync_game_host_r5_debug_overlay(&clean_cfg, &bridge, device_raw, &mut clean_overlay)
            .is_none()
    );

    let debug_cfg = GameWindowConfig::new("R5Debug").with_debug_tools(true);
    let mut overlay = debug_cfg.create_debug_overlay_state();
    assert!(overlay.is_visible());

    let pass_names = [
        "hiz_cull_pass1",
        "decal_cluster",
        "ddgi_update",
        "ssgi_trace",
        "volumetric_fog_integrate",
        "volumetric_cloud_trace",
        "compute_vfx_sim",
    ];
    let passes = pass_names
        .iter()
        .enumerate()
        .map(|(idx, name)| RenderPassDiagnostics {
            name: (*name).to_owned(),
            execution_order: Some(idx as u32),
            status: RenderPassStatus::Executed,
            reads: Vec::new(),
            writes: Vec::new(),
            draw_calls: 1,
            triangles: 100,
            cpu_record_time_us: 20,
        })
        .collect();
    let diag = RenderDiagnosticsSnapshot {
        passes,
        executed_pass_count: pass_names.len() as u32,
        culled_pass_count: 0,
        draw_calls: 7,
        triangles: 700,
        ..RenderDiagnosticsSnapshot::default()
    };
    overlay.update_frame(
        1.0 / 60.0,
        FrameReport {
            fixed_steps: 1,
            tick: 1,
            frame_count: 1,
            alpha: 0.0,
        },
        diag,
    );

    let summary_from_host =
        sync_game_host_r5_debug_overlay(&debug_cfg, &bridge, device_raw, &mut overlay)
            .expect("debug_tools enabled must sync R5 overlay");
    let summary_direct = sync_viewport_r5_to_debug_overlay(&bridge, device_raw, &mut overlay);
    assert_eq!(summary_from_host, summary_direct);

    assert_eq!(
        summary_from_host.active_r5_stage_labels(),
        vec![
            "HiZ-Cull",
            "Decals",
            "DDGI",
            "SSGI",
            "VolumetricFog",
            "VolumetricCloud",
            "ComputeVFX",
        ]
    );
    let fs = &summary_from_host.feature_state;
    assert!(fs.hiz_cull_enabled);
    assert!(fs.decal_cluster_enabled);
    assert_eq!(fs.decal_max_active, 256);
    assert!(fs.ddgi_enabled);
    assert_eq!(fs.ddgi_cascade_count, 2);
    assert!(fs.ssgi_enabled);
    assert_eq!(fs.ssgi_trace_mode.as_deref(), Some("HiZ"));
    assert_eq!(fs.ssgi_base_source.as_deref(), Some("DDGI"));
    assert_eq!(fs.ssgi_ray_count, 6);
    assert!(fs.volumetric_fog_enabled);
    assert_eq!(fs.volumetric_fog_tier.as_deref(), Some("Studio"));
    assert_eq!(
        fs.effective_fog_mode,
        "VolumetricWithDistantHeightFog(160.0m)"
    );
    assert!(fs.volumetric_cloud_enabled);
    assert_eq!(fs.volumetric_cloud_quality.as_deref(), Some("Studio"));
    assert!(fs.compute_vfx_enabled);
    assert_eq!(fs.compute_vfx_max_particles, 16_384);

    assert_eq!(fs.stencil_bit_table.entries.len(), 3);
    assert_eq!(
        fs.stencil_bit_table.entries[0].bit_mask,
        R5_STENCIL_BIT_RECEIVE_DECALS
    );
    assert_eq!(
        fs.stencil_bit_table.entries[1].bit_mask,
        R5_STENCIL_BIT_STYLIZED_OUTLINE_EXCLUDE
    );
    assert_eq!(
        fs.stencil_bit_table.entries[2].bit_mask,
        R5_STENCIL_BIT_SHADING_MODEL_TAG
    );

    assert_eq!(fs.viewport_routing.viewport_id, 755);
    assert_eq!(fs.viewport_routing.viewport_role, ViewportRole::Secondary);
    assert_eq!(fs.viewport_routing.scene_domain_id, 99);
    assert_eq!(fs.viewport_routing.role_label(), "Secondary");

    assert_eq!(overlay.performance_custom_metrics().len(), 6);
    let r5_metrics = overlay.r5_performance_custom_metrics();
    assert_eq!(r5_metrics.len(), 3);
    assert_eq!(r5_metrics[0].label, PERF_METRIC_R5_PIPELINE);
    assert_eq!(r5_metrics[1].label, PERF_METRIC_R5_FOG_MODE);
    assert_eq!(r5_metrics[2].label, PERF_METRIC_R5_VIEWPORT_ROLE);

    let mut ctx = unbound_engine::app::prelude::AppContext::new(
        unbound_engine::app::prelude::Vec2::new(1280.0, 720.0),
    );
    assert_eq!(
        sync_game_host_r5_performance_metrics(&clean_cfg, &overlay, &mut ctx),
        0
    );
    assert_eq!(
        sync_game_host_r5_performance_metrics(&debug_cfg, &overlay, &mut ctx),
        3
    );

    let full_summary = overlay.summary();
    let json = serde_json::to_string(&full_summary).expect("serialize DebugOverlaySummary");
    let decoded: unbound_engine::inspector::DebugOverlaySummary =
        serde_json::from_str(&json).expect("deserialize DebugOverlaySummary");
    assert_eq!(decoded.r5_diagnostics, summary_from_host);
}

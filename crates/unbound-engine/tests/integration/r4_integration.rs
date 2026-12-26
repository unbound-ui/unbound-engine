use unbound_engine::assets::ComponentRegistry;
use unbound_engine::core::{DirtyDomain, DirtyTracker, EngineApp, Entity, PieParticipant};
use unbound_engine::render::{
    DebugWireframeQueue, HiZPyramidSettings, SH9_VOLUME_FLAG_ENABLED,
    SH9_VOLUME_FLAG_WRAP_FALLBACK_SKY, SceneSnapshotSettings, Sh9IrradianceVolume,
    Sh9VolumeDescInput, SkyAtmosphereComponent, SsrSettings, SsrTraceMode, TaaJitterPeriod,
    TaaSettings, ViewportBridge, ViewportBridgeConfig, VisibilityPolicy,
};
use unbound_engine::{
    EnginePieParticipants, R4DebugVizToggles, Sh9DebugVizConfig, assemble_headless_app,
    compute_layered_world_hash, emit_r4_state_debug_wireframe, emit_sh9_volume_debug_wireframe,
    extract_r4_render_state, has_active_r4_render_state, sync_r4_render_state_to_viewport,
};
use unbound_engine_inspector::{
    EntityName, InspectorComponentRegistry, PieSession, PieState, PieStepOutcome,
};

fn sample_sh9_volume(priority: i32) -> Sh9VolumeDescInput {
    Sh9VolumeDescInput {
        aabb_min: [-6.0, 0.0, -6.0],
        aabb_max: [6.0, 4.0, 6.0],
        grid_dims: [3, 2, 3],
        blend_distance: 1.25,
        priority,
        probe_offset: 0,
        probe_buffer_handle: 11,
        flags: SH9_VOLUME_FLAG_ENABLED | SH9_VOLUME_FLAG_WRAP_FALLBACK_SKY,
    }
}

fn spawn_r4_scene_components(app: &mut EngineApp) -> [Entity; 6] {
    let taa = app.world_mut().spawn((TaaSettings::default()
        .with_jitter_period(TaaJitterPeriod::Period16)
        .with_history_blend_max(0.92),));
    let hiz = app
        .world_mut()
        .spawn((HiZPyramidSettings::enabled().with_mip_levels(6),));
    let ssr = app.world_mut().spawn((SsrSettings::enabled()
        .with_trace_mode(SsrTraceMode::HiZ)
        .with_max_steps(32),));
    let sh9 = app
        .world_mut()
        .spawn((Sh9IrradianceVolume::new(sample_sh9_volume(10)),));
    let snapshot = app
        .world_mut()
        .spawn((SceneSnapshotSettings::half_resolution().with_depth_snapshot(true),));
    let sky = app.world_mut().spawn((SkyAtmosphereComponent::default(),));

    let entities = [taa, hiz, ssr, sh9, snapshot, sky];
    for entity in entities {
        app.dirty_mut().mark(DirtyDomain::Render, entity);
    }
    entities
}

#[test]
fn standard_assembly_extracts_r4_components_syncs_viewport_and_hashes_deterministically() {
    let mut app_a = assemble_headless_app(0x2026_0404);
    let mut app_b = assemble_headless_app(0x2026_0404);

    assert!(!has_active_r4_render_state(&app_a));
    assert!(extract_r4_render_state(&app_a).is_empty());

    let baseline_a = compute_layered_world_hash(&app_a);
    let baseline_b = compute_layered_world_hash(&app_b);
    assert_eq!(baseline_a, baseline_b);

    let bridge_a = ViewportBridge::new(ViewportBridgeConfig::default());
    let bridge_b = ViewportBridge::new(ViewportBridgeConfig::default());
    app_a.insert_resource(bridge_a.clone());
    app_b.insert_resource(bridge_b.clone());

    spawn_r4_scene_components(&mut app_a);
    spawn_r4_scene_components(&mut app_b);

    app_a.step_frame(1.0 / 60.0);
    app_b.step_frame(1.0 / 60.0);

    assert!(has_active_r4_render_state(&app_a));
    let r4_a = extract_r4_render_state(&app_a);
    let r4_b = extract_r4_render_state(&app_b);
    assert_eq!(r4_a, r4_b);
    assert!(r4_a.taa.is_some());
    assert!(r4_a.hiz.is_some());
    assert!(r4_a.ssr.is_some());
    assert_eq!(r4_a.sh9_volumes.len(), 1);
    assert!(r4_a.scene_snapshot.is_some());
    assert!(r4_a.sky_ibl_params.is_some());

    assert_eq!(bridge_a.r4_state(), r4_a);
    assert_eq!(bridge_b.r4_state(), r4_b);

    let external_bridge = ViewportBridge::new(ViewportBridgeConfig::default());
    assert!(sync_r4_render_state_to_viewport(&app_a, &external_bridge));
    assert_eq!(external_bridge.r4_state(), r4_a);
    assert!(!sync_r4_render_state_to_viewport(&app_a, &external_bridge));

    let hash_a = compute_layered_world_hash(&app_a);
    let hash_b = compute_layered_world_hash(&app_b);
    assert!(hash_a.verify_world_hash());
    assert_eq!(hash_a, hash_b);
    assert_ne!(hash_a.ecs_hash, baseline_a.ecs_hash);
    assert_ne!(hash_a.world_hash, baseline_a.world_hash);
}

#[test]
fn r4_pie_roundtrip_normal_and_panic_rollback_zero_leak_with_viewport_bridge() {
    let inspector_reg = InspectorComponentRegistry::new();
    let asset_reg = ComponentRegistry::new();

    let mut editing_app = EngineApp::new();
    let _editor_ent = editing_app.world_mut().spawn((EntityName::new("R4Stage"),));

    let mut r4_world = EngineApp::new();
    let r4_entities = spawn_r4_scene_components(&mut r4_world);
    let mut dirty = DirtyTracker::new();
    for entity in r4_entities {
        dirty.mark(DirtyDomain::Render, entity);
    }

    let mut pie_parts = EnginePieParticipants::new_headless(0x2026_4401);
    assert!(pie_parts.is_r4_clean());

    let policy = VisibilityPolicy::new();
    let _ =
        pie_parts
            .render_camera
            .retained
            .extract_dirty(r4_world.world(), &mut dirty, &policy, 1.0);
    assert!(!pie_parts.is_r4_clean());
    let pre_r4 = pie_parts.r4_render_state();
    assert!(pre_r4.taa.is_some());
    assert_eq!(pre_r4.sh9_volumes.len(), 1);

    let bridge = ViewportBridge::new(ViewportBridgeConfig::default());
    assert!(bridge.sync_r4_from_retained(&pie_parts.render_camera.retained));
    assert_eq!(bridge.r4_state(), pre_r4);

    let pre_pie_hash = pie_parts.full_pie_state_hash(&editing_app);
    let pre_render_hash = pie_parts.render_camera.state_hash();

    let mut session = PieSession::new();

    for round in 0..3_u64 {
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
                .expect("enter normal R4 PIE round")
        };
        assert_eq!(session.state(), &PieState::Playing);

        let outcome = session
            .step_play_guarded(&mut play_app, |app| {
                app.step_fixed_ticks(1);
            })
            .expect("step play guarded");
        assert_eq!(outcome, PieStepOutcome::Completed);

        let mut play_r4_world = EngineApp::new();
        let extra_sh9 =
            play_r4_world
                .world_mut()
                .spawn((Sh9IrradianceVolume::new(sample_sh9_volume(
                    100 + round as i32,
                )),));
        let mut play_dirty = DirtyTracker::new();
        play_dirty.mark(DirtyDomain::Render, extra_sh9);
        let _ = pie_parts.render_camera.retained.extract_dirty(
            play_r4_world.world(),
            &mut play_dirty,
            &policy,
            1.0,
        );
        let _ = bridge.sync_r4_from_retained(&pie_parts.render_camera.retained);
        assert_ne!(pie_parts.render_camera.state_hash(), pre_render_hash);

        let report = {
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
                .expect("exit normal R4 PIE round")
        };
        assert!(report.is_zero_leak(), "round {round} leaked: {report:?}");
        assert_eq!(pie_parts.render_camera.state_hash(), pre_render_hash);
        assert_eq!(pie_parts.r4_render_state(), pre_r4);
        assert_eq!(pie_parts.full_pie_state_hash(&editing_app), pre_pie_hash);
    }

    let mut play_app_panic = {
        let mut bundle = pie_parts.bundle();
        session
            .enter(
                &editing_app,
                &inspector_reg,
                &asset_reg,
                bundle.as_mut_slice(),
                0,
            )
            .expect("enter panic R4 PIE round")
    };

    pie_parts.render_camera.reset_pie_state_with_bridge(&bridge);
    assert!(pie_parts.is_r4_clean());
    assert!(bridge.r4_state().is_empty());

    let panic_outcome = session
        .step_play_guarded(&mut play_app_panic, |_app| {
            panic!("simulated R4 PIE panic");
        })
        .expect("catch_unwind intercepts panic");
    assert!(matches!(panic_outcome, PieStepOutcome::Panicked { .. }));

    let panic_report = {
        let mut bundle = pie_parts.bundle();
        session
            .exit(
                &mut editing_app,
                play_app_panic,
                &inspector_reg,
                &asset_reg,
                bundle.as_mut_slice(),
                0,
            )
            .expect("exit panic R4 PIE round")
    };
    assert!(panic_report.recovered_from_panic);
    assert!(panic_report.is_zero_leak());
    assert_eq!(pie_parts.render_camera.state_hash(), pre_render_hash);
    assert_eq!(pie_parts.r4_render_state(), pre_r4);

    pie_parts.render_camera.capture_pie_snapshot();
    pie_parts.render_camera.reset_pie_state_with_bridge(&bridge);
    assert!(bridge.r4_state().is_empty());
    assert!(
        pie_parts
            .render_camera
            .restore_pie_snapshot_with_bridge(&bridge)
    );
    assert_eq!(bridge.r4_state(), pre_r4);
}

#[test]
fn r4_debug_viz_sh9_volumes_toggles_finite_and_reset() {
    let mut queue = DebugWireframeQueue::new();
    let cfg = Sh9DebugVizConfig::default();
    let vol = sample_sh9_volume(10);

    let disabled = R4DebugVizToggles::new();
    assert!(!disabled.any_enabled());
    assert_eq!(
        emit_sh9_volume_debug_wireframe(&mut queue, &disabled, &vol, &cfg),
        0
    );
    assert!(queue.vertices().is_empty());

    let enabled = R4DebugVizToggles::all_enabled();
    assert!(enabled.any_enabled());

    let mut app = assemble_headless_app(0x2026_4402);
    spawn_r4_scene_components(&mut app);
    app.step_frame(1.0 / 60.0);
    let r4_state = extract_r4_render_state(&app);
    assert_eq!(r4_state.sh9_volumes.len(), 1);

    let emitted = emit_r4_state_debug_wireframe(&mut queue, &enabled, &r4_state, &cfg);
    assert!(emitted > 0);
    assert_eq!(queue.vertices().len(), emitted);

    let mut bad_vol = vol;
    bad_vol.aabb_min[0] = f32::NAN;
    assert_eq!(
        emit_sh9_volume_debug_wireframe(&mut queue, &enabled, &bad_vol, &cfg),
        0
    );

    let mut inverted_vol = vol;
    inverted_vol.aabb_min[1] = 10.0;
    inverted_vol.aabb_max[1] = 2.0;
    assert_eq!(
        emit_sh9_volume_debug_wireframe(&mut queue, &enabled, &inverted_vol, &cfg),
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
fn r4_debug_overlay_and_game_host_bridge_passthrough() {
    use unbound_engine::inspector::PassChannelRemap;
    use unbound_engine::{
        GameWindowConfig, inspect_viewport_hiz_mip, inspect_viewport_octahedral_normal,
        sync_game_host_r4_debug_overlay, sync_viewport_r4_to_debug_overlay,
    };

    let bridge = ViewportBridge::new(ViewportBridgeConfig::default());

    let clean_cfg = GameWindowConfig::new("R4Clean").with_debug_tools(false);
    let mut clean_overlay = clean_cfg.create_debug_overlay_state();
    assert!(!clean_overlay.is_visible());
    assert!(sync_game_host_r4_debug_overlay(&clean_cfg, &bridge, &mut clean_overlay).is_none());

    let debug_cfg = GameWindowConfig::new("R4Debug").with_debug_tools(true);
    let mut overlay = debug_cfg.create_debug_overlay_state();
    assert!(overlay.is_visible());

    let summary_from_host = sync_game_host_r4_debug_overlay(&debug_cfg, &bridge, &mut overlay)
        .expect("debug_tools enabled must sync R4 overlay");
    let summary_direct = sync_viewport_r4_to_debug_overlay(&bridge, &mut overlay);
    assert_eq!(summary_from_host, summary_direct);

    inspect_viewport_octahedral_normal(
        &bridge,
        &mut overlay,
        "depth_normal_prepass",
        "prepass_normal",
        1,
    )
    .expect("octahedral normal inspection passthrough");
    let active_oct = overlay
        .active_inspection()
        .expect("active octahedral normal inspection");
    assert_eq!(active_oct.remap, PassChannelRemap::OctahedralNormal);
    assert_eq!(active_oct.mip_level, 1);

    inspect_viewport_hiz_mip(&bridge, &mut overlay, "hiz_pyramid", "hiz_depth", 3)
        .expect("hiz mip inspection passthrough");
    let active_hiz = overlay
        .active_inspection()
        .expect("active hiz mip inspection");
    assert_eq!(active_hiz.remap, PassChannelRemap::LinearDepth);
    assert_eq!(active_hiz.mip_level, 3);

    let r4_metrics = overlay.r4_performance_custom_metrics();
    assert_eq!(r4_metrics.len(), 2);
}

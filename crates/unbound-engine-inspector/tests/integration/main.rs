mod anim_graph_and_event_bp;
mod asset_browser;
#[cfg(feature = "editor")]
mod editor_pie_passthrough;
mod i18n_asset_variant_panel;
mod i18n_font_fallback_delta_patch_panel;
mod i18n_font_fallback_panel;
mod i18n_font_locale_panel;
mod i18n_glossary_term_panel;
mod i18n_key_coverage_panel;
mod i18n_locale_catalog_delta_patch_panel;
mod i18n_plural_rule_delta_patch_panel;
mod i18n_qa_panel;
mod i18n_subtitle_timing_delta_patch_panel;
mod i18n_variant_history_panel;
mod live_ctl;
mod live_ctl_gateway;
mod memory_budget_audit_panel;
mod mod_capability_policy_panel;
mod mod_conflict_panel;
mod mod_delta_bundle_panel;
mod mod_dependency_lock_panel;
mod mod_hot_reload_panel;
mod mod_hot_reload_plan_delta_patch_panel;
mod mod_load_order_delta_patch_panel;
mod mod_lockfile_panel;
mod mod_manifest_lockfile_delta_patch_panel;
mod mod_quarantine_delta_patch_panel;
mod mod_sandbox_attestation_panel;
mod mod_sandbox_quota_delta_patch_panel;
mod mod_sandbox_quota_panel;
mod mod_save_quarantine_panel;
mod mod_stack_panel;
mod narrative_checkpoint_panel;
mod narrative_dialogue_state_panel;
mod narrative_media_bundle_panel;
mod narrative_media_delta_patch_panel;
mod narrative_quest_delta_patch_panel;
mod perf_budget_panel;
mod perf_flamegraph_ctl;
mod perf_telemetry_zero_alloc_and_fault_injection;
mod r4_inspector_passthrough;
mod repro_and_filtering;
#[cfg(feature = "editor")]
mod scene_edit_and_asset_browser;
mod scene_hierarchy_diff;
mod timeline_compression_and_export;
mod value_bridge;
mod watchpoint_debugger;

use unbound_engine_assets::{ComponentRegistry, SerializedFieldValue};
use unbound_engine_core::{
    EngineApp, FieldValue, InspectError, Inspectable, Stage, Vec2, Vec3, set_parent,
};
#[allow(deprecated)]
use unbound_engine_inspector::{
    EntityName, EntityQuery, HeadlessCommand, HeadlessInspector, HeadlessResponse,
    InspectorComponentRegistry, InspectorError, MergeKey, PieParticipant, PieSession, PieState,
    PieStepOutcome, SceneUndoManager, SnapshotFormat,
};

#[derive(Debug, Default, Clone, PartialEq, Inspectable)]
struct TransformProxy {
    position: Vec3,
    #[inspect(min = 0.1, max = 100.0, step = 0.25)]
    scale: f32,
    #[inspect(read_only)]
    id_tag: u64,
    enabled: bool,
}

#[derive(Debug, Default, Clone, PartialEq, Inspectable)]
struct MotorConfig {
    #[inspect(min = 0.0, max = 50.0, step = 0.5)]
    speed: f32,
    direction: Vec2,
    label: String,
}

fn build_registries() -> (InspectorComponentRegistry, ComponentRegistry) {
    let mut inspector_reg = InspectorComponentRegistry::new();
    inspector_reg.register::<TransformProxy>();
    inspector_reg.register::<MotorConfig>();

    let mut asset_reg = ComponentRegistry::new();
    asset_reg.register::<TransformProxy>();
    asset_reg.register::<MotorConfig>();

    (inspector_reg, asset_reg)
}

#[test]
fn layer1_headless_protocol_inspects_mutates_steps_and_exports_deterministically() {
    let (registry, _) = build_registries();
    let inspector = HeadlessInspector::with_registry(registry);

    let mut app = EngineApp::new();
    app.add_system(Stage::FixedUpdate, "advance_motor", |ctx| {
        ctx.world
            .for_each_deterministic_mut::<TransformProxy>(|_entity, tf| {
                tf.position.x += 0.5;
            });
    });

    let root = app.world_mut().spawn((
        EntityName::new("RootRig"),
        TransformProxy {
            position: Vec3::new(1.0, 2.0, 3.0),
            scale: 1.0,
            id_tag: 42,
            enabled: true,
        },
        MotorConfig {
            speed: 10.0,
            direction: Vec2::new(1.0, 0.0),
            label: "drive_a".to_owned(),
        },
    ));
    let child = app.world_mut().spawn((
        EntityName::new("ChildNode"),
        TransformProxy {
            position: Vec3::new(4.0, 5.0, 6.0),
            scale: 2.0,
            id_tag: 99,
            enabled: true,
        },
    ));
    set_parent(app.world_mut(), child, root, None).expect("set_parent must succeed");

    let json_a = inspector
        .export_world_snapshot(&app, &EntityQuery::default(), SnapshotFormat::Json)
        .expect("json export a");
    let json_b = inspector
        .export_world_snapshot(&app, &EntityQuery::default(), SnapshotFormat::Json)
        .expect("json export b");
    assert_eq!(json_a, json_b);

    let ron_a = inspector
        .export_world_snapshot(&app, &EntityQuery::default(), SnapshotFormat::Ron)
        .expect("ron export a");
    let ron_b = inspector
        .export_world_snapshot(&app, &EntityQuery::default(), SnapshotFormat::Ron)
        .expect("ron export b");
    assert_eq!(ron_a, ron_b);

    let filtered = inspector.snapshot_world(
        &app,
        &EntityQuery {
            component: Some("MotorConfig".to_owned()),
            entity_bits: None,
            offset: 0,
            limit: Some(10),
        },
    );
    assert_eq!(filtered.total_entity_count, 2);
    assert_eq!(filtered.matched_entity_count, 1);
    assert_eq!(filtered.entities[0].name.as_deref(), Some("RootRig"));

    let root_bits = root.to_bits().get();
    let get_res = inspector
        .execute(
            &mut app,
            HeadlessCommand::GetField {
                entity_bits: root_bits,
                component: "MotorConfig".to_owned(),
                field: "speed".to_owned(),
            },
        )
        .expect("get speed");
    assert_eq!(
        get_res,
        HeadlessResponse::FieldValue {
            entity_bits: root_bits,
            component: "MotorConfig".to_owned(),
            field: "speed".to_owned(),
            value: SerializedFieldValue::F32(10.0),
        }
    );

    let set_res = inspector
        .execute(
            &mut app,
            HeadlessCommand::SetField {
                entity_bits: root_bits,
                component: "MotorConfig".to_owned(),
                field: "speed".to_owned(),
                value: SerializedFieldValue::F32(25.0),
            },
        )
        .expect("set speed");
    assert_eq!(
        set_res,
        HeadlessResponse::FieldUpdated {
            entity_bits: root_bits,
            component: "MotorConfig".to_owned(),
            field: "speed".to_owned(),
            previous: SerializedFieldValue::F32(10.0),
            current: SerializedFieldValue::F32(25.0),
        }
    );

    let ro_err = inspector
        .execute(
            &mut app,
            HeadlessCommand::SetField {
                entity_bits: root_bits,
                component: "TransformProxy".to_owned(),
                field: "id_tag".to_owned(),
                value: SerializedFieldValue::U64(7),
            },
        )
        .expect_err("read_only must reject write");
    assert!(matches!(
        ro_err,
        InspectorError::Inspect(InspectError::ReadOnly(_))
    ));

    let range_err = inspector
        .execute(
            &mut app,
            HeadlessCommand::SetField {
                entity_bits: root_bits,
                component: "MotorConfig".to_owned(),
                field: "speed".to_owned(),
                value: SerializedFieldValue::F32(999.0),
            },
        )
        .expect_err("out of range must fail");
    assert!(matches!(
        range_err,
        InspectorError::Inspect(InspectError::OutOfRange { .. })
    ));

    let hash_before = inspector.compute_world_hash(&app);
    let step_res = inspector
        .execute(&mut app, HeadlessCommand::StepFixedTicks { ticks: 4 })
        .expect("step fixed ticks");
    match step_res {
        HeadlessResponse::Stepped(report) => {
            assert_eq!(report.tick, 4);
            assert_eq!(report.fixed_steps, 4);
            assert_ne!(report.world_hash, hash_before);
        }
        other => panic!("unexpected response: {other:?}"),
    }
    let pos = inspector
        .registry()
        .get_field(app.world(), root, "TransformProxy", "position")
        .expect("read updated position");
    assert_eq!(pos, FieldValue::Vec3(Vec3::new(3.0, 2.0, 3.0)));
}

#[test]
#[allow(deprecated)]
fn layer1_scene_isolated_undo_redo_and_drag_coalescing() {
    let (registry, _) = build_registries();
    let mut world_a = unbound_engine_core::World::new();
    let mut world_b = unbound_engine_core::World::new();

    let ent_a = world_a.spawn((TransformProxy {
        position: Vec3::new(0.0, 0.0, 0.0),
        scale: 1.0,
        id_tag: 1,
        enabled: true,
    },));
    let ent_b = world_b.spawn((TransformProxy {
        position: Vec3::new(10.0, 0.0, 0.0),
        scale: 2.0,
        id_tag: 2,
        enabled: true,
    },));

    let mut undo = SceneUndoManager::new();
    let drag_key = MergeKey::new(ent_a.to_bits().get(), "TransformProxy", "scale", 77);

    for step in 1..=5 {
        undo.apply_and_record(
            "scene_a",
            &mut world_a,
            &registry,
            ent_a,
            "TransformProxy",
            "scale",
            FieldValue::F32(1.0 + step as f32),
            Some(drag_key.clone()),
            "Scrub scale",
        )
        .expect("scrub step");
    }
    assert_eq!(undo.stack("scene_a").map(|s| s.undo_len()), Some(1));
    assert_eq!(
        registry
            .get_field(&world_a, ent_a, "TransformProxy", "scale")
            .expect("scale after drag"),
        FieldValue::F32(6.0)
    );

    undo.apply_and_record(
        "scene_b",
        &mut world_b,
        &registry,
        ent_b,
        "TransformProxy",
        "scale",
        FieldValue::F32(9.5),
        None,
        "Set scene B scale",
    )
    .expect("scene b edit");
    assert_eq!(undo.stack("scene_b").map(|s| s.undo_len()), Some(1));

    let undone = undo
        .undo("scene_a", &mut world_a, &registry)
        .expect("undo scene a");
    assert!(undone.is_some());
    assert_eq!(
        registry
            .get_field(&world_a, ent_a, "TransformProxy", "scale")
            .expect("scale after undo"),
        FieldValue::F32(1.0)
    );
    assert_eq!(
        registry
            .get_field(&world_b, ent_b, "TransformProxy", "scale")
            .expect("scene b unaffected"),
        FieldValue::F32(9.5)
    );

    let redone = undo
        .redo("scene_a", &mut world_a, &registry)
        .expect("redo scene a");
    assert!(redone.is_some());
    assert_eq!(
        registry
            .get_field(&world_a, ent_a, "TransformProxy", "scale")
            .expect("scale after redo"),
        FieldValue::F32(6.0)
    );
}

struct MockSubsystemParticipant {
    name: &'static str,
    active_count: u32,
    snapshot: Option<u32>,
}

impl PieParticipant for MockSubsystemParticipant {
    fn participant_name(&self) -> &'static str {
        self.name
    }

    fn capture_pie_snapshot(&mut self) {
        self.snapshot = Some(self.active_count);
    }

    fn reset_pie_state(&mut self) {
        self.active_count = 0;
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.snapshot.take() {
            self.active_count = saved;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        *blake3::hash(&self.active_count.to_le_bytes()).as_bytes()
    }
}

#[test]
fn layer1_pie_normal_exit_and_catch_unwind_panic_recovery_guarantee_zero_leak() {
    let (inspector_reg, asset_reg) = build_registries();
    let mut editing_app = EngineApp::new();
    let ent = editing_app.world_mut().spawn((
        EntityName::new("Hero"),
        TransformProxy {
            position: Vec3::new(0.0, 1.0, 0.0),
            scale: 1.5,
            id_tag: 0,
            enabled: true,
        },
    ));

    let mut audio_participant = MockSubsystemParticipant {
        name: "mock_audio",
        active_count: 0,
        snapshot: None,
    };
    let mut pie = PieSession::new();
    let undo_len_before = 3;

    let mut play_app = pie
        .enter(
            &editing_app,
            &inspector_reg,
            &asset_reg,
            &mut [&mut audio_participant],
            undo_len_before,
        )
        .expect("enter pie");
    assert!(pie.is_playing());
    assert!(pie.auto_snapshot_ron().is_some());

    audio_participant.active_count = 7;
    let step_ok = pie
        .step_play_guarded(&mut play_app, |app| {
            app.step_fixed_ticks(3);
            app.world_mut()
                .for_each_deterministic_mut::<TransformProxy>(|_e, tf| {
                    tf.position.y += 50.0;
                });
        })
        .expect("guarded normal step");
    assert_eq!(step_ok, PieStepOutcome::Completed);

    let report = pie
        .exit(
            &mut editing_app,
            play_app,
            &inspector_reg,
            &asset_reg,
            &mut [&mut audio_participant],
            undo_len_before,
        )
        .expect("exit pie");
    assert!(!report.recovered_from_panic);
    assert!(report.world_hash_matched);
    assert!(!report.reloaded_from_auto_snapshot);
    assert!(report.undo_stack_unpolluted);
    assert!(report.participants_clean);
    assert_eq!(audio_participant.active_count, 0);
    assert_eq!(*pie.state(), PieState::Editing);

    let mut play_app_2 = pie
        .enter(
            &editing_app,
            &inspector_reg,
            &asset_reg,
            &mut [&mut audio_participant],
            undo_len_before,
        )
        .expect("re-enter pie");
    audio_participant.active_count = 12;

    let step_panic = pie
        .step_play_guarded(&mut play_app_2, |_app| {
            panic!("simulated gameplay crash during pie");
        })
        .expect("catch_unwind must intercept panic");
    assert!(matches!(
        step_panic,
        PieStepOutcome::Panicked { ref reason } if reason.contains("simulated gameplay crash")
    ));
    assert!(matches!(pie.state(), PieState::Aborted { .. }));

    inspector_reg
        .set_field(
            editing_app.world_mut(),
            ent,
            "TransformProxy",
            "scale",
            FieldValue::F32(88.0),
        )
        .expect("taint editing world");

    let panic_report = pie
        .exit(
            &mut editing_app,
            play_app_2,
            &inspector_reg,
            &asset_reg,
            &mut [&mut audio_participant],
            undo_len_before,
        )
        .expect("exit after panic");
    assert!(panic_report.recovered_from_panic);
    assert!(panic_report.reloaded_from_auto_snapshot);
    assert!(panic_report.world_hash_matched);
    assert!(panic_report.undo_stack_unpolluted);
    assert!(panic_report.participants_clean);
    assert_eq!(audio_participant.active_count, 0);
    assert_eq!(*pie.state(), PieState::Editing);

    let restored_ent = editing_app.world().entities_sorted()[0];
    assert_eq!(
        inspector_reg
            .get_field(editing_app.world(), restored_ent, "TransformProxy", "scale")
            .expect("restored scale"),
        FieldValue::F32(1.5)
    );
}

#[cfg(feature = "debug-overlay")]
#[test]
fn layer2_debug_overlay_consumes_render_diagnostics_and_frame_timing() {
    use unbound_3d_render::{
        CullingDiagnostics, RenderDiagnosticsSnapshot, RenderPassDiagnostics, RenderPassStatus,
    };
    use unbound_engine_inspector::DebugOverlayState;

    let (registry, _) = build_registries();
    let mut app = EngineApp::new();
    let ent = app.world_mut().spawn((
        EntityName::new("CameraRig"),
        TransformProxy {
            position: Vec3::new(0.0, 2.0, -5.0),
            scale: 1.0,
            id_tag: 7,
            enabled: true,
        },
    ));

    let mut overlay = DebugOverlayState::new();
    assert!(!overlay.is_visible());
    assert!(overlay.toggle());

    let frame = app.step_frame(1.0 / 60.0);
    let diag = RenderDiagnosticsSnapshot {
        passes: vec![
            RenderPassDiagnostics {
                name: "shadow_depth".to_owned(),
                execution_order: Some(0),
                status: RenderPassStatus::Executed,
                reads: Vec::new(),
                writes: vec!["shadow_depth".to_owned()],
                draw_calls: 4,
                triangles: 1_200,
                cpu_record_time_us: 40,
            },
            RenderPassDiagnostics {
                name: "unused_bloom".to_owned(),
                execution_order: None,
                status: RenderPassStatus::Culled,
                reads: Vec::new(),
                writes: Vec::new(),
                draw_calls: 0,
                triangles: 0,
                cpu_record_time_us: 0,
            },
        ],
        executed_pass_count: 1,
        culled_pass_count: 1,
        draw_calls: 4,
        triangles: 1_200,
        culling: CullingDiagnostics {
            total_batches: 2,
            total_instances: 10,
            visible_instances: 7,
            main_view_culled_instances: 3,
            shadow_view_culled_instances: 2,
        },
        vram_bytes: 2_097_152,
        ..RenderDiagnosticsSnapshot::default()
    };

    overlay.update_frame(1.0 / 60.0, frame, diag);
    let _ = overlay
        .inspect_entity(app.world(), ent, &registry)
        .expect("readonly inspect entity");

    let summary = overlay.summary();
    assert!(summary.visible);
    assert_eq!(
        summary.toggle_hotkey,
        Some(unbound_engine_inspector::DEFAULT_DEBUG_OVERLAY_HOTKEY)
    );
    assert!((overlay.timing().fps() - 60.0).abs() < 0.5);
    assert_eq!(summary.draw_calls, 4);
    assert_eq!(summary.triangles, 1_200);
    assert_eq!(summary.executed_pass_count, 1);
    assert_eq!(summary.culled_pass_count, 1);
    assert_eq!(summary.executed_pass_names, vec!["shadow_depth".to_owned()]);
    assert_eq!(summary.culling.visible_instances, 7);
    assert_eq!(summary.culling.main_view_culled_instances, 3);
    assert_eq!(summary.inspected_entity_bits, Some(ent.to_bits().get()));

    let perf_metrics = overlay.performance_custom_metrics();
    assert_eq!(perf_metrics.len(), 6);
    assert!(
        perf_metrics
            .iter()
            .any(|m| m.label == unbound_engine_inspector::PERF_METRIC_DRAW_CALLS && m.value == "4")
    );
    assert!(
        perf_metrics.iter().any(
            |m| m.label == unbound_engine_inspector::PERF_METRIC_TRIANGLES && m.value == "1200"
        )
    );
    assert!(
        perf_metrics
            .iter()
            .any(|m| m.label == unbound_engine_inspector::PERF_METRIC_VRAM && m.value == "2.0 MiB")
    );

    overlay.reset();
    assert!(!overlay.is_visible());
    assert!(overlay.inspected_entity().is_none());
    assert_eq!(overlay.timing().sample_count(), 0);
}

#[cfg(feature = "debug-overlay")]
#[test]
fn m4_debug_overlay_hotkey_migration_override_and_unified_perf_metrics() {
    use unbound_3d_render::{
        CullingDiagnostics, RenderDiagnosticsSnapshot, RenderPassDiagnostics, RenderPassStatus,
    };
    use unbound_engine_inspector::{
        DEFAULT_DEBUG_OVERLAY_HOTKEY, DebugOverlayState, DebugVizToggles, PERF_METRIC_CULLING,
        PERF_METRIC_DRAW_CALLS, PERF_METRIC_FIXED_UPDATE, PERF_METRIC_GROUP_3D,
        PERF_METRIC_RENDER_PASSES, PERF_METRIC_TRIANGLES, PERF_METRIC_VRAM,
    };
    use unbound_ui::app::AppContext;
    use unbound_ui::input::InputChord;
    use unbound_ui::math::Vec2 as UiVec2;
    use unbound_ui::widgets::{CustomMetric, PerformanceSnapshot};

    let (registry, _) = build_registries();
    let mut app = EngineApp::new();
    let entity = app.world_mut().spawn((
        EntityName::new("PlayerRig"),
        TransformProxy {
            position: Vec3::new(3.0, 1.0, -2.0),
            scale: 1.25,
            id_tag: 11,
            enabled: true,
        },
    ));

    let mut overlay = DebugOverlayState::new();
    assert_eq!(overlay.toggle_hotkey(), Some(DEFAULT_DEBUG_OVERLAY_HOTKEY));
    assert!(!overlay.handle_hotkey(InputChord::function(12)));
    assert!(!overlay.is_visible());
    assert!(overlay.handle_hotkey(InputChord::character('d').with_ctrl().with_shift()));
    assert!(overlay.is_visible());

    let custom_chord = InputChord::character('g').with_ctrl().with_alt();
    overlay.set_toggle_hotkey(Some(custom_chord));
    assert!(!overlay.handle_hotkey(DEFAULT_DEBUG_OVERLAY_HOTKEY));
    assert!(overlay.handle_hotkey(custom_chord));
    assert!(!overlay.is_visible());
    overlay.set_toggle_hotkey(None);
    assert!(!overlay.handle_hotkey(custom_chord));
    overlay.reset_toggle_hotkey();
    assert!(overlay.handle_hotkey(DEFAULT_DEBUG_OVERLAY_HOTKEY));
    assert!(overlay.is_visible());

    overlay.set_viz_toggles(DebugVizToggles {
        physics_kcc: true,
        camera_arm: true,
        navmesh: false,
        flow_field: true,
        skin_bounds: true,
    });
    let inspected = overlay
        .inspect_entity(app.world(), entity, &registry)
        .expect("readonly inspect entity");
    assert_eq!(inspected.name.as_deref(), Some("PlayerRig"));
    assert!(overlay.summary().viz_toggles.physics_kcc);
    assert_eq!(
        overlay.summary().inspected_entity_bits,
        Some(entity.to_bits().get())
    );

    let frame = app.step_frame(1.0 / 60.0);
    let diag = RenderDiagnosticsSnapshot {
        passes: vec![RenderPassDiagnostics {
            name: "main_pbr".to_owned(),
            execution_order: Some(0),
            status: RenderPassStatus::Executed,
            reads: Vec::new(),
            writes: vec!["hdr_color".to_owned()],
            draw_calls: 18,
            triangles: 45_000,
            cpu_record_time_us: 95,
        }],
        executed_pass_count: 1,
        culled_pass_count: 2,
        draw_calls: 18,
        triangles: 45_000,
        culling: CullingDiagnostics {
            total_batches: 6,
            total_instances: 120,
            visible_instances: 84,
            main_view_culled_instances: 24,
            shadow_view_culled_instances: 12,
        },
        vram_bytes: 8 * 1_048_576,
        ..RenderDiagnosticsSnapshot::default()
    };
    overlay.update_frame(1.0 / 60.0, frame, diag);

    let mut perf_snapshot = PerformanceSnapshot {
        custom_metrics: vec![CustomMetric::new("Host Metric", "ok")],
        ..PerformanceSnapshot::default()
    };
    overlay.apply_to_performance_snapshot(&mut perf_snapshot);
    assert_eq!(perf_snapshot.custom_metrics.len(), 7);
    let metric_by_label = |label: &str| {
        perf_snapshot
            .custom_metrics
            .iter()
            .find(|m| m.label == label)
            .expect("expected 3D metric in PerformanceSnapshot")
    };
    assert_eq!(
        metric_by_label(PERF_METRIC_FIXED_UPDATE).group.as_deref(),
        Some(PERF_METRIC_GROUP_3D)
    );
    assert_eq!(metric_by_label(PERF_METRIC_DRAW_CALLS).value, "18");
    assert_eq!(metric_by_label(PERF_METRIC_TRIANGLES).value, "45000");
    assert_eq!(
        metric_by_label(PERF_METRIC_RENDER_PASSES).value,
        "1 exec / 2 culled"
    );
    assert_eq!(metric_by_label(PERF_METRIC_CULLING).value, "84/120 visible");
    assert_eq!(metric_by_label(PERF_METRIC_VRAM).value, "8.0 MiB");

    let mut ctx = AppContext::new(UiVec2::new(1280.0, 720.0));
    overlay.sync_performance_metrics(&mut ctx);
    DebugOverlayState::clear_performance_metrics(&mut ctx);
}

#[cfg(feature = "editor")]
#[test]
fn m4_editor_shortcut_router_binds_ctrl_shift_d_not_f12() {
    use unbound_engine_inspector::{
        DEBUG_OVERLAY_TOGGLE_COMMAND_ID, DEFAULT_DEBUG_OVERLAY_HOTKEY, EditorShortcutRouter,
    };
    use unbound_ui::input::{CommandId, InputChord, TriggerPhase};
    use unbound_ui::widgets::ShortcutDispatchOutcome;

    let router = EditorShortcutRouter::with_default_bindings();
    assert_eq!(
        router.dispatch(DEFAULT_DEBUG_OVERLAY_HOTKEY, TriggerPhase::Press),
        ShortcutDispatchOutcome::Triggered {
            command_id: CommandId::new(DEBUG_OVERLAY_TOGGLE_COMMAND_ID),
            matched_scope: unbound_ui::widgets::ShortcutScopeKind::Global,
            target_node: None,
        }
    );
    assert_eq!(
        router.dispatch(InputChord::function(12), TriggerPhase::Press),
        ShortcutDispatchOutcome::Unmatched
    );
}

#[cfg(feature = "editor")]
#[test]
fn layer3_editor_shell_hierarchy_property_grid_dock_tree_shortcuts_and_viewport() {
    use unbound_engine_inspector::{
        EditorDockLayout, EditorShell, HIERARCHY_ACTION_LOCK, HIERARCHY_ACTION_VISIBILITY,
        SceneEditSession,
    };
    use unbound_engine_persist::{
        ComponentData as PersistComponentData, PrefabLibrary,
        PropertyValue as PersistPropertyValue, SceneDocument, SceneNode,
    };
    use unbound_ui::input::{CommandId, InputChord, TriggerPhase};
    use unbound_ui::math::{Rect, Vec2 as UiVec2};
    use unbound_ui::widgets::{
        PropertyAxis, PropertyValue, ShortcutDispatchOutcome, ShortcutScope, ShortcutScopeKind,
        TreeHitClickOutcome, TreeSelectionModifiers, ViewportOverlayRegion, ViewportPointerAction,
        ViewportPointerOutcome,
    };

    let (registry, spawner) = build_registries();
    let mut app = EngineApp::new();
    let mut doc = SceneDocument::new("main_scene", "MainScene");
    let mut root_comp = PersistComponentData::new();
    root_comp.fields.insert(
        String::from("position"),
        PersistPropertyValue::Vec3([1.0, 2.0, 3.0]),
    );
    root_comp
        .fields
        .insert(String::from("scale"), PersistPropertyValue::Float(1.0));
    root_comp
        .fields
        .insert(String::from("id_tag"), PersistPropertyValue::Uint(1));
    root_comp
        .fields
        .insert(String::from("enabled"), PersistPropertyValue::Bool(true));
    let mut root_node = SceneNode::new("root", "Root");
    root_node
        .components
        .insert(String::from("TransformProxy"), root_comp);
    doc.insert_node(root_node);

    let mut child_a_comp = PersistComponentData::new();
    child_a_comp.fields.insert(
        String::from("position"),
        PersistPropertyValue::Vec3([0.0, 0.0, 0.0]),
    );
    child_a_comp
        .fields
        .insert(String::from("scale"), PersistPropertyValue::Float(1.0));
    child_a_comp
        .fields
        .insert(String::from("id_tag"), PersistPropertyValue::Uint(2));
    child_a_comp
        .fields
        .insert(String::from("enabled"), PersistPropertyValue::Bool(true));
    let mut child_a = SceneNode::new("child_a", "ChildA");
    child_a.parent = Some(String::from("root"));
    child_a
        .components
        .insert(String::from("TransformProxy"), child_a_comp);
    doc.insert_node(child_a);

    let mut child_b_comp = PersistComponentData::new();
    child_b_comp.fields.insert(
        String::from("position"),
        PersistPropertyValue::Vec3([0.0, 0.0, 0.0]),
    );
    child_b_comp
        .fields
        .insert(String::from("scale"), PersistPropertyValue::Float(1.0));
    child_b_comp
        .fields
        .insert(String::from("id_tag"), PersistPropertyValue::Uint(3));
    child_b_comp
        .fields
        .insert(String::from("enabled"), PersistPropertyValue::Bool(true));
    let mut child_b = SceneNode::new("child_b", "ChildB");
    child_b.parent = Some(String::from("root"));
    child_b
        .components
        .insert(String::from("TransformProxy"), child_b_comp);
    doc.insert_node(child_b);

    let mut session =
        SceneEditSession::new("main_scene.scene.ron", doc, PrefabLibrary::new()).expect("session");
    let _ = session
        .materialize_world(app.world_mut(), &registry, &spawner)
        .expect("materialize world");
    let e1 = session
        .entity_map()
        .resolve_entity(app.world(), "root")
        .expect("root entity");
    let e2 = session
        .entity_map()
        .resolve_entity(app.world(), "child_a")
        .expect("child_a entity");
    let e3 = session
        .entity_map()
        .resolve_entity(app.world(), "child_b")
        .expect("child_b entity");

    let mut shell = EditorShell::new("main_scene");
    shell.set_scene_session(session);

    shell.hierarchy.sync_from_world(app.world());
    shell.hierarchy.set_expanded(e1.to_bits().get(), true);
    assert!(
        shell
            .hierarchy
            .select_entity(e1.to_bits().get(), TreeSelectionModifiers::NONE)
    );
    assert!(
        shell
            .hierarchy
            .select_entity(e3.to_bits().get(), TreeSelectionModifiers::SHIFT)
    );
    assert_eq!(
        shell.hierarchy.selected_entities(),
        vec![e1.to_bits().get(), e2.to_bits().get(), e3.to_bits().get()]
    );

    let vis_click = shell
        .hierarchy
        .click_trailing_action(e1.to_bits().get(), 0)
        .expect("visibility click");
    assert_eq!(
        vis_click,
        TreeHitClickOutcome::TrailingAction {
            occurrence_key: e1.to_bits().get(),
            action_id: HIERARCHY_ACTION_VISIBILITY,
        }
    );
    assert!(!shell.hierarchy.entity_flags(e1.to_bits().get()).visible);

    let lock_click = shell
        .hierarchy
        .click_trailing_action(e1.to_bits().get(), 1)
        .expect("lock click");
    assert_eq!(
        lock_click,
        TreeHitClickOutcome::TrailingAction {
            occurrence_key: e1.to_bits().get(),
            action_id: HIERARCHY_ACTION_LOCK,
        }
    );
    assert!(shell.hierarchy.entity_flags(e1.to_bits().get()).locked);
    assert_eq!(shell.hierarchy.selected_entities().len(), 3);

    let desc = shell
        .property_panel
        .build_descriptor(
            Rect::new(0.0, 0.0, 320.0, 480.0),
            app.world(),
            e1,
            &registry,
        )
        .expect("build property grid desc");
    assert_eq!(desc.sections.len(), 1);
    assert_eq!(desc.sections[0].title, "TransformProxy");
    assert_eq!(desc.sections[0].rows[0].label, "position");
    assert_eq!(desc.sections[0].rows[0].value.axis_count(), 3);

    assert!(shell.property_panel.begin_axis_scrub(
        0,
        0,
        Some(PropertyAxis::X),
        PropertyValue::Vec3([1.0, 2.0, 3.0]),
        100.0,
        0.5,
    ));
    {
        let session = shell.scene_session.as_mut().expect("bound scene session");
        let _ = shell
            .property_panel
            .update_axis_scrub(104.0, session, app.world_mut(), &registry, &spawner)
            .expect("scrub step 1");
        let _ = shell
            .property_panel
            .update_axis_scrub(110.0, session, app.world_mut(), &registry, &spawner)
            .expect("scrub step 2");
        let _ = shell
            .property_panel
            .commit_axis_scrub(session, app.world_mut(), &registry, &spawner)
            .expect("commit scrub");
    }

    assert_eq!(
        shell.scene_session().map(SceneEditSession::undo_len),
        Some(1)
    );
    assert_eq!(
        registry
            .get_field(app.world(), e1, "TransformProxy", "position")
            .expect("updated vec3"),
        FieldValue::Vec3(Vec3::new(6.0, 2.0, 3.0))
    );

    let _ = shell
        .undo_scene_edit(app.world_mut(), &registry, &spawner)
        .expect("undo merged scrub");
    assert_eq!(
        registry
            .get_field(app.world(), e1, "TransformProxy", "position")
            .expect("restored vec3"),
        FieldValue::Vec3(Vec3::new(1.0, 2.0, 3.0))
    );

    let json = shell.dock_layout.to_json().expect("dock json");
    let from_json = EditorDockLayout::from_json(&json).expect("dock from json");
    assert!(
        shell
            .dock_layout
            .is_topology_equivalent(&from_json, 1e-6)
            .expect("json topology eq")
    );

    let ron = shell.dock_layout.to_ron().expect("dock ron");
    let from_ron = EditorDockLayout::from_ron(&ron).expect("dock from ron");
    assert!(
        shell
            .dock_layout
            .is_topology_equivalent(&from_ron, 1e-6)
            .expect("ron topology eq")
    );

    shell
        .shortcuts
        .push_scope(ShortcutScope::viewport(Some(10)));
    assert_eq!(
        shell
            .shortcuts
            .dispatch(InputChord::character('w'), TriggerPhase::Press),
        ShortcutDispatchOutcome::Triggered {
            command_id: CommandId::new("editor.viewport.translate"),
            matched_scope: ShortcutScopeKind::Viewport,
            target_node: Some(10),
        }
    );

    shell
        .shortcuts
        .push_scope(ShortcutScope::panel("SceneHierarchy", Some(20)));
    assert_eq!(
        shell
            .shortcuts
            .dispatch(InputChord::character('x'), TriggerPhase::Press),
        ShortcutDispatchOutcome::Triggered {
            command_id: CommandId::new("editor.hierarchy.delete"),
            matched_scope: ShortcutScopeKind::panel("SceneHierarchy"),
            target_node: Some(20),
        }
    );

    shell
        .shortcuts
        .push_scope(ShortcutScope::text_input(Some(30)));
    assert_eq!(
        shell
            .shortcuts
            .dispatch(InputChord::character('w'), TriggerPhase::Press),
        ShortcutDispatchOutcome::BlockedByTextInput {
            chord: InputChord::character('w'),
        }
    );
    assert_eq!(
        shell
            .shortcuts
            .dispatch(InputChord::character('s').with_ctrl(), TriggerPhase::Press),
        ShortcutDispatchOutcome::Triggered {
            command_id: CommandId::new("editor.global.save"),
            matched_scope: ShortcutScopeKind::Global,
            target_node: Some(30),
        }
    );

    let hud_ignore = ViewportOverlayRegion::ignore(1, Rect::new(260.0, 0.0, 760.0, 540.0), 10);
    let toolbar_hit = ViewportOverlayRegion::new(2, Rect::new(270.0, 10.0, 120.0, 32.0), 20);
    shell.viewport.set_overlays(vec![hud_ignore, toolbar_hit]);

    assert_eq!(
        shell
            .viewport
            .route_pointer(UiVec2::new(500.0, 200.0), ViewportPointerAction::Press),
        ViewportPointerOutcome::DeliveredToViewport
    );
    let _ = shell
        .viewport
        .route_pointer(UiVec2::new(500.0, 200.0), ViewportPointerAction::Release);

    assert_eq!(
        shell
            .viewport
            .route_pointer(UiVec2::new(300.0, 20.0), ViewportPointerAction::Press),
        ViewportPointerOutcome::SwallowedByOverlay { overlay_node: 2 }
    );
    assert!(shell.viewport.is_swallowed_until_released());
    assert_eq!(
        shell
            .viewport
            .route_pointer(UiVec2::new(600.0, 300.0), ViewportPointerAction::Move),
        ViewportPointerOutcome::SwallowedByOverlay { overlay_node: 2 }
    );
    assert_eq!(
        shell
            .viewport
            .route_pointer(UiVec2::new(600.0, 300.0), ViewportPointerAction::Release),
        ViewportPointerOutcome::SwallowedByOverlay { overlay_node: 2 }
    );
    assert!(!shell.viewport.is_swallowed_until_released());

    shell.reset();
    assert!(shell.hierarchy.selected_entities().is_empty());
    assert!(!shell.viewport.is_swallowed_until_released());
}

struct TrackedCoreParticipant {
    name: &'static str,
    editing_value: u64,
    transient_count: u32,
    snapshot: Option<u64>,
    capture_calls: u32,
    reset_calls: u32,
    restore_calls: u32,
    simulate_leak: bool,
}

impl TrackedCoreParticipant {
    fn new(name: &'static str, editing_value: u64) -> Self {
        Self {
            name,
            editing_value,
            transient_count: 0,
            snapshot: None,
            capture_calls: 0,
            reset_calls: 0,
            restore_calls: 0,
            simulate_leak: false,
        }
    }
}

impl unbound_engine_core::PieParticipant for TrackedCoreParticipant {
    fn participant_name(&self) -> &'static str {
        self.name
    }

    fn capture_pie_snapshot(&mut self) {
        self.capture_calls += 1;
        self.snapshot = Some(self.editing_value);
    }

    fn reset_pie_state(&mut self) {
        self.reset_calls += 1;
        if !self.simulate_leak {
            self.transient_count = 0;
        }
    }

    fn restore_pie_snapshot(&mut self) {
        self.restore_calls += 1;
        if let Some(saved) = self.snapshot.take() {
            self.editing_value = saved;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        let mut hasher = unbound_engine_core::Blake3Hasher::new();
        hasher.write_str(self.name);
        hasher.write_u64(self.editing_value);
        hasher.write_u32(self.transient_count);
        hasher.finalize()
    }
}

#[test]
fn layer1_unified_core_pie_participant_multi_subsystem_zero_leak_and_leak_detection() {
    let (inspector_reg, asset_reg) = build_registries();
    let mut editing_app = EngineApp::new();
    let _ = editing_app.world_mut().spawn((
        EntityName::new("PlayerRig"),
        TransformProxy {
            position: Vec3::new(1.0, 2.0, 3.0),
            scale: 1.0,
            id_tag: 10,
            enabled: true,
        },
    ));

    let mut physics = TrackedCoreParticipant::new("physics", 101);
    let mut audio = TrackedCoreParticipant::new("audio", 202);
    let mut input = TrackedCoreParticipant::new("input", 303);
    let mut nav = TrackedCoreParticipant::new("nav", 404);

    let mut pie = PieSession::new();
    let undo_len = 2;

    let mut play_app = pie
        .enter(
            &editing_app,
            &inspector_reg,
            &asset_reg,
            &mut [&mut physics, &mut audio, &mut input, &mut nav],
            undo_len,
        )
        .expect("enter pie with core participants");

    physics.editing_value = 999;
    physics.transient_count = 16;
    audio.transient_count = 8;
    input.transient_count = 4;
    nav.editing_value = 888;
    nav.transient_count = 12;

    let step = pie
        .step_play_guarded(&mut play_app, |app| {
            app.step_fixed_ticks(2);
        })
        .expect("normal guarded step");
    assert_eq!(step, PieStepOutcome::Completed);

    let report = pie
        .exit(
            &mut editing_app,
            play_app,
            &inspector_reg,
            &asset_reg,
            &mut [&mut physics, &mut audio, &mut input, &mut nav],
            undo_len,
        )
        .expect("normal exit pie");
    assert!(!report.recovered_from_panic);
    assert_eq!(report.participant_count, 4);
    assert!(report.participants_clean);
    assert!(report.leaked_participants.is_empty());
    assert!(report.is_zero_leak());
    assert_eq!((physics.editing_value, physics.transient_count), (101, 0));
    assert_eq!((audio.editing_value, audio.transient_count), (202, 0));
    assert_eq!((input.editing_value, input.transient_count), (303, 0));
    assert_eq!((nav.editing_value, nav.transient_count), (404, 0));
    assert_eq!(
        (
            physics.reset_calls,
            audio.reset_calls,
            input.reset_calls,
            nav.reset_calls,
        ),
        (1, 1, 1, 1)
    );
    assert_eq!(
        (
            physics.restore_calls,
            audio.restore_calls,
            input.restore_calls,
            nav.restore_calls,
        ),
        (1, 1, 1, 1)
    );

    let mut play_app_panic = pie
        .enter(
            &editing_app,
            &inspector_reg,
            &asset_reg,
            &mut [&mut physics, &mut audio, &mut input, &mut nav],
            undo_len,
        )
        .expect("re-enter pie for panic test");
    physics.transient_count = 32;
    audio.transient_count = 6;
    input.transient_count = 9;
    nav.transient_count = 20;

    let panicked = pie
        .step_play_guarded(&mut play_app_panic, |_app| {
            panic!("multi-participant panic recovery test");
        })
        .expect("catch_unwind intercepts panic");
    assert!(matches!(panicked, PieStepOutcome::Panicked { .. }));

    let panic_report = pie
        .exit(
            &mut editing_app,
            play_app_panic,
            &inspector_reg,
            &asset_reg,
            &mut [&mut physics, &mut audio, &mut input, &mut nav],
            undo_len,
        )
        .expect("exit after panic");
    assert!(panic_report.recovered_from_panic);
    assert_eq!(panic_report.participant_count, 4);
    assert!(panic_report.participants_clean);
    assert!(panic_report.leaked_participants.is_empty());
    assert!(panic_report.is_zero_leak());
    assert_eq!(
        (
            physics.reset_calls,
            audio.reset_calls,
            input.reset_calls,
            nav.reset_calls,
        ),
        (2, 2, 2, 2)
    );
    assert_eq!(
        (
            physics.restore_calls,
            audio.restore_calls,
            input.restore_calls,
            nav.restore_calls,
        ),
        (2, 2, 2, 2)
    );

    let mut leaky = TrackedCoreParticipant::new("leaky_audio", 55);
    leaky.simulate_leak = true;
    let play_app_leak = pie
        .enter(
            &editing_app,
            &inspector_reg,
            &asset_reg,
            &mut [&mut physics, &mut leaky],
            undo_len,
        )
        .expect("enter pie for leak detection");
    leaky.transient_count = 3;

    let leak_report = pie
        .exit(
            &mut editing_app,
            play_app_leak,
            &inspector_reg,
            &asset_reg,
            &mut [&mut physics, &mut leaky],
            undo_len,
        )
        .expect("exit pie with leak");
    assert_eq!(leak_report.participant_count, 2);
    assert!(!leak_report.participants_clean);
    assert!(!leak_report.is_zero_leak());
    assert_eq!(
        leak_report.leaked_participants,
        vec!["leaky_audio".to_owned()]
    );
}

#[test]
fn layer1_world_summary_and_step_report_layered_hash_budget_roundtrip() {
    use unbound_engine_core::{DeterministicRng, blake3_hash};
    use unbound_engine_inspector::{StepExecutionReport, SubsystemHashes, WorldSummary};

    let (registry, _) = build_registries();
    let inspector = HeadlessInspector::with_registry(registry);

    let mut app = EngineApp::new();
    app.insert_resource(DeterministicRng::new(2026));
    app.add_system(Stage::FixedUpdate, "step_motion", |ctx| {
        if let Some(rng) = ctx.resources.get_mut::<DeterministicRng>() {
            let _ = rng.next_u64();
        }
        ctx.world
            .for_each_deterministic_mut::<TransformProxy>(|_entity, tf| {
                tf.position.x += 0.25;
            });
    });

    let _ = app.world_mut().spawn((
        EntityName::new("Alpha"),
        TransformProxy {
            position: Vec3::new(0.0, 1.0, 0.0),
            scale: 1.0,
            id_tag: 1,
            enabled: true,
        },
    ));
    let _ = app.world_mut().spawn((
        EntityName::new("Beta"),
        TransformProxy {
            position: Vec3::new(2.0, 0.0, -1.0),
            scale: 2.0,
            id_tag: 2,
            enabled: true,
        },
    ));

    let subsystems = SubsystemHashes::new()
        .with_physics(blake3_hash(b"physics_v1"))
        .with_nav(blake3_hash(b"nav_v1"))
        .with_input(blake3_hash(b"input_v1"))
        .with_animation(blake3_hash(b"anim_v1"));

    let summary =
        inspector.snapshot_world_with_subsystems(&app, &EntityQuery::default(), &subsystems);
    assert_eq!(summary.total_entity_count, 2);
    assert_eq!(summary.matched_entity_count, 2);
    assert_eq!(summary.world_hash, summary.layered_hash.world_hash);
    assert!(
        summary
            .layered_hash
            .to_layered()
            .expect("decode world summary layered hash")
            .verify_world_hash()
    );
    assert!((summary.frame_budget.fixed_dt_ms - (1000.0 / 60.0)).abs() < 0.05);
    assert_eq!(summary.frame_budget.max_fixed_steps_per_frame, 6);
    assert!(!summary.frame_budget.clamped);

    let summary_json_a = summary.to_json().expect("summary json a");
    let summary_json_b = summary.to_json().expect("summary json b");
    assert_eq!(summary_json_a, summary_json_b);
    let summary_from_json = WorldSummary::from_json(&summary_json_a).expect("summary from json");
    assert_eq!(summary_from_json, summary);

    let summary_ron_a = summary.to_ron().expect("summary ron a");
    let summary_ron_b = summary.to_ron().expect("summary ron b");
    assert_eq!(summary_ron_a, summary_ron_b);
    let summary_from_ron = WorldSummary::from_ron(&summary_ron_a).expect("summary from ron");
    assert_eq!(summary_from_ron, summary);

    let step_resp = inspector
        .execute_with_subsystems(
            &mut app,
            HeadlessCommand::StepFrame {
                delta_seconds: 0.25,
            },
            &subsystems,
        )
        .expect("step frame with subsystems");
    let step_report = match step_resp {
        HeadlessResponse::Stepped(report) => report,
        other => panic!("unexpected response: {other:?}"),
    };
    assert_eq!(step_report.entity_count, 2);
    assert_eq!(step_report.fixed_steps, 6);
    assert_eq!(step_report.world_hash, step_report.layered_hash.world_hash);
    assert_ne!(step_report.world_hash, summary.world_hash);
    assert!(step_report.frame_budget.clamped);
    assert!(step_report.frame_budget.budget_utilization > 10.0);
    assert!(
        step_report
            .layered_hash
            .to_layered()
            .expect("decode step layered hash")
            .verify_world_hash()
    );

    let step_json = step_report.to_json().expect("step report json");
    let step_from_json = StepExecutionReport::from_json(&step_json).expect("step report from json");
    assert_eq!(step_from_json, step_report);

    let step_ron = step_report.to_ron().expect("step report ron");
    let step_from_ron = StepExecutionReport::from_ron(&step_ron).expect("step report from ron");
    assert_eq!(step_from_ron, step_report);
}

#[test]
fn layer1_replay_bisect_pinpoints_single_tick_perturbation_in_256_ticks() {
    use unbound_engine_core::{Blake3Hasher, LayeredWorldHash};
    use unbound_engine_inspector::{DivergenceReport, ReplayBisector, ReplayCheckpoint};

    fn simulate_tick_hash(target_tick: u64, perturb_tick: Option<u64>) -> LayeredWorldHash {
        let mut ecs_pos = 0.0_f32;
        let mut phys_vel = 1.5_f32;
        let mut nav_step = 0_u64;
        let mut input_acc = 0_u64;
        let mut rng_state = 0x1234_5678_9ABC_DEF0_u64;
        let mut anim_phase = 0.0_f32;

        for tick in 0..=target_tick {
            ecs_pos += 0.125;
            phys_vel += 0.01;
            if perturb_tick == Some(tick) {
                phys_vel += 1e-4;
            }
            nav_step = nav_step.wrapping_add(tick + 1);
            input_acc = input_acc.wrapping_mul(31).wrapping_add(tick ^ 0x55);
            rng_state = rng_state.wrapping_mul(6364136223846793005).wrapping_add(1);
            anim_phase = (anim_phase + 0.05) % 1.0;
        }

        let hash_f32 = |tag: &str, v: f32| {
            let mut h = Blake3Hasher::new();
            h.write_str(tag);
            h.write_f32(v);
            h.finalize()
        };
        let hash_u64 = |tag: &str, v: u64| {
            let mut h = Blake3Hasher::new();
            h.write_str(tag);
            h.write_u64(v);
            h.finalize()
        };

        LayeredWorldHash::from_layers(
            hash_f32("ecs", ecs_pos),
            hash_f32("physics", phys_vel),
            hash_u64("nav", nav_step),
            hash_u64("input", input_acc),
            hash_u64("rng_clock", rng_state),
            hash_f32("animation", anim_phase),
        )
    }

    let checkpoints: Vec<ReplayCheckpoint> = (0..256_u64)
        .map(|tick| ReplayCheckpoint::new(tick, simulate_tick_hash(tick, None)))
        .collect();

    let mut clean_calls = 0_usize;
    let clean_res = ReplayBisector::bisect_against_checkpoints(&checkpoints, |tick| {
        clean_calls += 1;
        simulate_tick_hash(tick, None)
    })
    .expect("clean bisect");
    assert!(clean_res.is_none());
    assert_eq!(clean_calls, 1);

    let injected_tick = 173_u64;
    let report = ReplayBisector::bisect_against_checkpoints(&checkpoints, |tick| {
        simulate_tick_hash(tick, Some(injected_tick))
    })
    .expect("perturbed bisect")
    .expect("must detect divergence");

    assert_eq!(report.search_start_tick, 0);
    assert_eq!(report.search_end_tick, 255);
    assert_eq!(report.first_divergent_tick, injected_tick);
    assert_eq!(report.first_divergent_subsystem, "physics");
    assert!(
        report.replay_evaluations <= 9,
        "expected O(log2 256) + 1 <= 9 evaluations, got {}",
        report.replay_evaluations
    );
    assert_eq!(report.divergent_layers.len(), 1);
    assert_eq!(report.divergent_layers[0].layer, "physics");
    assert_ne!(
        report.divergent_layers[0].expected_hash,
        report.divergent_layers[0].actual_hash
    );
    assert!(
        report
            .expected
            .to_layered()
            .expect("expected layered hash")
            .verify_world_hash()
    );
    assert!(
        report
            .actual
            .to_layered()
            .expect("actual layered hash")
            .verify_world_hash()
    );

    let json = report.to_json().expect("divergence json");
    assert_eq!(
        DivergenceReport::from_json(&json).expect("divergence from json"),
        report
    );
    let ron = report.to_ron().expect("divergence ron");
    assert_eq!(
        DivergenceReport::from_ron(&ron).expect("divergence from ron"),
        report
    );

    let range_report = ReplayBisector::bisect_tick_range(
        0,
        255,
        |tick| simulate_tick_hash(tick, None),
        |tick| simulate_tick_hash(tick, Some(injected_tick)),
    )
    .expect("tick range bisect")
    .expect("must detect tick range divergence");
    assert_eq!(range_report, report);

    for boundary_tick in [0_u64, 255_u64] {
        let boundary_report = ReplayBisector::bisect_against_checkpoints(&checkpoints, |tick| {
            simulate_tick_hash(tick, Some(boundary_tick))
        })
        .expect("boundary bisect")
        .expect("must detect boundary divergence");
        assert_eq!(boundary_report.first_divergent_tick, boundary_tick);
        assert_eq!(boundary_report.first_divergent_subsystem, "physics");
        assert!(boundary_report.replay_evaluations <= 9);
    }
}

#[cfg(feature = "editor")]
#[test]
fn m3_editor_controller_gizmo_drag_coalescing_and_editing_play_gate() {
    use unbound_engine_inspector::{EditorController, PlayStepGateOutcome};

    let (registry, _) = build_registries();
    let mut editing_app = EngineApp::new();
    let initial_pos = Vec3::new(1.5, 2.5, -3.5);
    let hero = editing_app.world_mut().spawn((
        EntityName::new("GizmoHero"),
        TransformProxy {
            position: initial_pos,
            scale: 1.0,
            id_tag: 101,
            enabled: true,
        },
    ));

    let mut controller = EditorController::new("m3_scene");
    controller.sync_hierarchy(editing_app.world());

    let mut stepped_in_editing = false;
    let gate_outcome = controller
        .step_play_guarded(&mut editing_app, |app| {
            stepped_in_editing = true;
            app.step_fixed_ticks(1);
        })
        .expect("editing play gate must return Halted rather than error");
    assert_eq!(
        gate_outcome,
        PlayStepGateOutcome::Halted {
            state: PieState::Editing,
        }
    );
    assert!(!stepped_in_editing);
    assert_eq!(editing_app.tick(), 0);

    let _merge_key = controller
        .begin_gizmo_drag(hero, "TransformProxy", "position")
        .expect("begin gizmo drag");
    for step in 1..=20 {
        let next_pos = Vec3::new(
            initial_pos.x + (step as f32) * 0.25,
            initial_pos.y + (step as f32) * 0.5,
            initial_pos.z,
        );
        controller
            .update_gizmo_drag(
                editing_app.world_mut(),
                &registry,
                hero,
                FieldValue::Vec3(next_pos),
            )
            .expect("update gizmo drag step");
    }
    assert!(controller.end_gizmo_drag().is_some());
    assert_eq!(controller.undo_len(), 1);

    let expected_final = Vec3::new(6.5, 12.5, -3.5);
    assert_eq!(
        registry
            .get_field(editing_app.world(), hero, "TransformProxy", "position")
            .expect("final dragged position"),
        FieldValue::Vec3(expected_final)
    );

    let undone = controller
        .undo(editing_app.world_mut(), &registry)
        .expect("undo gizmo drag");
    assert!(undone.is_some());
    assert_eq!(controller.undo_len(), 0);
    assert_eq!(controller.redo_len(), 1);
    assert_eq!(
        registry
            .get_field(editing_app.world(), hero, "TransformProxy", "position")
            .expect("restored initial position"),
        FieldValue::Vec3(initial_pos)
    );

    let redone = controller
        .redo(editing_app.world_mut(), &registry)
        .expect("redo gizmo drag");
    assert!(redone.is_some());
    assert_eq!(
        registry
            .get_field(editing_app.world(), hero, "TransformProxy", "position")
            .expect("redone dragged position"),
        FieldValue::Vec3(expected_final)
    );
}

#[cfg(feature = "editor")]
#[test]
fn m3_editor_controller_pie_multiview_observe_panic_recovery_and_tainted_reload() {
    use unbound_engine_inspector::{EditorController, EditorHealth, PlayStepGateOutcome};

    let (inspector_reg, asset_reg) = build_registries();
    let mut editing_app = EngineApp::new();
    let hero = editing_app.world_mut().spawn((
        EntityName::new("PieHero"),
        TransformProxy {
            position: Vec3::new(2.0, 4.0, 6.0),
            scale: 2.0,
            id_tag: 0,
            enabled: true,
        },
    ));

    let mut controller = EditorController::new("pie_scene");
    controller.sync_hierarchy(editing_app.world());

    let _ = controller
        .begin_gizmo_drag(hero, "TransformProxy", "scale")
        .expect("begin pre-pie edit");
    controller
        .update_gizmo_drag(
            editing_app.world_mut(),
            &inspector_reg,
            hero,
            FieldValue::F32(3.0),
        )
        .expect("apply pre-pie edit");
    let _ = controller.end_gizmo_drag();
    assert_eq!(controller.undo_len(), 1);

    controller.bind_observer_viewport(10, "MainPerspective");
    controller.bind_observer_viewport(20, "TopDownOrthographic");
    assert_eq!(controller.bound_observer_viewport_ids(), vec![10, 20]);

    let mut physics = TrackedCoreParticipant::new("physics", 42);
    let mut audio = TrackedCoreParticipant::new("audio", 84);

    let mut play_app = controller
        .enter_pie(
            &editing_app,
            &inspector_reg,
            &asset_reg,
            &mut [&mut physics, &mut audio],
        )
        .expect("enter pie via controller");
    assert!(controller.is_playing());

    physics.transient_count = 5;
    audio.transient_count = 3;

    let step_ok = controller
        .step_play_guarded(&mut play_app, |app| {
            app.step_fixed_ticks(3);
            app.world_mut()
                .for_each_deterministic_mut::<TransformProxy>(|_e, tf| {
                    tf.position.x += 10.0;
                });
        })
        .expect("step play ticks");
    assert_eq!(step_ok, PlayStepGateOutcome::Stepped);

    let obs_main = controller
        .observe_play_viewport(10, &play_app, &inspector_reg)
        .expect("observe main viewport");
    let obs_top = controller
        .observe_play_viewport(20, &play_app, &inspector_reg)
        .expect("observe top viewport");
    assert_eq!(obs_main.tick, 3);
    assert_eq!(obs_top.tick, 3);
    assert_eq!(obs_main.entities.len(), 1);
    assert_eq!(obs_main.entities[0].bounds, obs_top.entities[0].bounds);
    assert_eq!(obs_main.entities[0].bounds.min, [10.5, 2.5, 4.5]);
    assert_eq!(obs_main.entities[0].bounds.max, [13.5, 5.5, 7.5]);
    assert_eq!(controller.undo_len(), 1);

    let panic_outcome = controller
        .step_play_guarded(&mut play_app, |_app| {
            panic!("injected gameplay panic at tick k");
        })
        .expect("catch_unwind must intercept panic");
    assert!(matches!(
        panic_outcome,
        PlayStepGateOutcome::Panicked { ref reason } if reason.contains("injected gameplay panic")
    ));

    let halted_after_panic = controller
        .step_play_guarded(&mut play_app, |app| {
            app.step_fixed_ticks(1);
        })
        .expect("aborted state must halt stepping");
    assert!(matches!(
        halted_after_panic,
        PlayStepGateOutcome::Halted {
            state: PieState::Aborted { .. }
        }
    ));

    let exit_summary = controller
        .exit_pie(
            &mut editing_app,
            play_app,
            &inspector_reg,
            &asset_reg,
            &mut [&mut physics, &mut audio],
        )
        .expect("exit pie after panic");
    assert!(exit_summary.report.recovered_from_panic);
    assert!(exit_summary.report.is_zero_leak());
    assert!(!exit_summary.forced_taint_reload);
    assert_eq!(exit_summary.health, EditorHealth::Healthy);
    assert!(controller.health().is_healthy());
    assert_eq!(controller.undo_len(), 1);
    assert_eq!(*controller.pie_state(), PieState::Editing);

    let mut leaky = TrackedCoreParticipant::new("leaky_nav", 77);
    leaky.simulate_leak = true;
    let play_app_leak = controller
        .enter_pie(
            &editing_app,
            &inspector_reg,
            &asset_reg,
            &mut [&mut physics, &mut leaky],
        )
        .expect("enter pie for taint test");
    leaky.transient_count = 9;

    let taint_summary = controller
        .exit_pie(
            &mut editing_app,
            play_app_leak,
            &inspector_reg,
            &asset_reg,
            &mut [&mut physics, &mut leaky],
        )
        .expect("exit pie with artificial leak");
    assert!(!taint_summary.report.is_zero_leak());
    assert!(taint_summary.forced_taint_reload);
    assert!(taint_summary.report.reloaded_from_auto_snapshot);
    assert!(taint_summary.report.world_hash_matched);
    assert!(taint_summary.health.is_tainted());
    assert!(controller.health().is_tainted());
    assert!(matches!(
        controller.health(),
        EditorHealth::Tainted { reason } if reason.contains("leaky_nav")
    ));
    assert_eq!(controller.undo_len(), 1);
}

#[cfg(feature = "debug-overlay")]
#[test]
fn m3_debug_viz_toggles_switch_summary_and_reset_zero_leak() {
    use unbound_engine_inspector::{DebugOverlayState, DebugVizToggles};

    let mut overlay = DebugOverlayState::new();
    let default_toggles = overlay.viz_toggles();
    assert_eq!(default_toggles, DebugVizToggles::default());
    assert!(!default_toggles.physics_kcc);
    assert!(!default_toggles.camera_arm);
    assert!(!default_toggles.navmesh);
    assert!(!default_toggles.flow_field);
    assert!(!default_toggles.skin_bounds);
    assert!(!default_toggles.any_enabled());

    {
        let toggles = overlay.viz_toggles_mut();
        toggles.physics_kcc = true;
        toggles.camera_arm = true;
        toggles.navmesh = true;
        toggles.flow_field = true;
        toggles.skin_bounds = true;
    }
    assert!(overlay.viz_toggles().any_enabled());

    let summary = overlay.summary();
    assert!(summary.viz_toggles.physics_kcc);
    assert!(summary.viz_toggles.camera_arm);
    assert!(summary.viz_toggles.navmesh);
    assert!(summary.viz_toggles.flow_field);
    assert!(summary.viz_toggles.skin_bounds);

    overlay.reset();
    let cleared = overlay.viz_toggles();
    assert_eq!(cleared, DebugVizToggles::new());
    assert!(!cleared.any_enabled());
    assert_eq!(overlay.summary().viz_toggles, DebugVizToggles::new());
}

#[test]
fn m3_divergence_report_input_window_and_top5_entity_diffs_byte_deterministic() {
    use unbound_engine_core::{LayeredWorldHash, blake3_hash};
    use unbound_engine_inspector::{
        DivergenceReport, EntityComponentDiff, MAX_TOP_ENTITY_DIFFS, compute_top_entity_diffs,
        format_input_window,
    };

    let (registry, _) = build_registries();
    let mut expected_app = EngineApp::new();
    let mut actual_app = EngineApp::new();

    for idx in 0..7_u32 {
        let base_pos = Vec3::new(idx as f32, 0.0, 0.0);
        let _ = expected_app.world_mut().spawn((
            EntityName::new(format!("Unit_{idx}")),
            TransformProxy {
                position: base_pos,
                scale: 1.0,
                id_tag: u64::from(idx),
                enabled: true,
            },
        ));
        let _ = actual_app.world_mut().spawn((
            EntityName::new(format!("Unit_{idx}")),
            TransformProxy {
                position: Vec3::new(base_pos.x + 0.5, 0.0, 0.0),
                scale: 1.0,
                id_tag: u64::from(idx),
                enabled: true,
            },
        ));
    }

    let inspector = HeadlessInspector::with_registry(registry);
    let expected_summary = inspector.snapshot_world(&expected_app, &EntityQuery::default());
    let actual_summary = inspector.snapshot_world(&actual_app, &EntityQuery::default());

    let top_diffs = compute_top_entity_diffs(&expected_summary.entities, &actual_summary.entities);
    assert_eq!(top_diffs.len(), MAX_TOP_ENTITY_DIFFS);
    for pair in top_diffs.windows(2) {
        assert!(
            (pair[0].entity_bits, &pair[0].component, &pair[0].field)
                <= (pair[1].entity_bits, &pair[1].component, &pair[1].field)
        );
    }

    let first_tick = 173_u64;
    let input_window = format_input_window(first_tick, |t| format!("move_x=1.0,jump={}", t % 2));
    assert_eq!(input_window.len(), 6);
    assert_eq!(input_window[0], "tick=168: move_x=1.0,jump=0");
    assert_eq!(input_window[5], "tick=173: move_x=1.0,jump=1");

    let expected_hash = LayeredWorldHash::from_layers(
        blake3_hash(b"ecs_expected"),
        blake3_hash(b"phys_same"),
        blake3_hash(b"nav_same"),
        blake3_hash(b"input_same"),
        blake3_hash(b"rng_same"),
        blake3_hash(b"anim_same"),
    );
    let actual_hash = LayeredWorldHash::from_layers(
        blake3_hash(b"ecs_actual"),
        blake3_hash(b"phys_same"),
        blake3_hash(b"nav_same"),
        blake3_hash(b"input_same"),
        blake3_hash(b"rng_same"),
        blake3_hash(b"anim_same"),
    );

    let report = DivergenceReport::from_hashes(0, 255, first_tick, 8, &expected_hash, &actual_hash)
        .with_input_window(input_window)
        .with_top_entity_diffs(top_diffs);

    assert_eq!(report.input_window.len(), 6);
    assert_eq!(report.top_entity_diffs.len(), 5);
    assert!(
        report
            .top_entity_diffs
            .iter()
            .all(|d: &EntityComponentDiff| d.component == "TransformProxy" && d.field == "position")
    );

    let json_a = report.to_json().expect("divergence report json a");
    let json_b = report.to_json().expect("divergence report json b");
    assert_eq!(json_a, json_b);
    assert_eq!(
        DivergenceReport::from_json(&json_a).expect("divergence report from json"),
        report
    );

    let ron_a = report.to_ron().expect("divergence report ron a");
    let ron_b = report.to_ron().expect("divergence report ron b");
    assert_eq!(ron_a, ron_b);
    assert_eq!(
        DivergenceReport::from_ron(&ron_a).expect("divergence report from ron"),
        report
    );

    let mut legacy_val: serde_json::Value =
        serde_json::from_str(&json_a).expect("parse report json value");
    let obj = legacy_val.as_object_mut().expect("json object");
    let _ = obj.remove("input_window");
    let _ = obj.remove("top_entity_diffs");
    let legacy_json = serde_json::to_string(&legacy_val).expect("serialize legacy json");
    let parsed_legacy =
        DivergenceReport::from_json(&legacy_json).expect("legacy divergence report must parse");
    assert!(parsed_legacy.input_window.is_empty());
    assert!(parsed_legacy.top_entity_diffs.is_empty());
}

#[test]
fn layer1_world_summary_diff_detects_empty_single_layer_and_roundtrips_json_ron() {
    use std::collections::BTreeSet;

    use unbound_engine_core::blake3_hash;
    use unbound_engine_inspector::{
        HashLayer, SubsystemHashes, WorldSummaryDiff, diff_world_summaries,
    };

    let (registry, _) = build_registries();
    let inspector = HeadlessInspector::with_registry(registry);
    let mut app = EngineApp::new();
    let _ = app.world_mut().spawn((
        EntityName::new("PhysicsProbe"),
        TransformProxy {
            position: Vec3::new(1.0, 2.0, 3.0),
            scale: 1.0,
            id_tag: 101,
            enabled: true,
        },
    ));

    let base_subsystems = SubsystemHashes::new()
        .with_physics(blake3_hash(b"physics_frame_0"))
        .with_nav(blake3_hash(b"nav_frame_0"))
        .with_input(blake3_hash(b"input_frame_0"))
        .with_animation(blake3_hash(b"anim_frame_0"));

    let summary_a =
        inspector.snapshot_world_with_subsystems(&app, &EntityQuery::default(), &base_subsystems);
    let summary_a_dup =
        inspector.snapshot_world_with_subsystems(&app, &EntityQuery::default(), &base_subsystems);

    let empty_diff = diff_world_summaries(&summary_a, &summary_a_dup);
    assert!(empty_diff.is_empty());
    assert!(!empty_diff.has_hash_changes());
    assert!(!empty_diff.world_hash_changed);
    assert_eq!(empty_diff.tick_delta, 0);
    assert_eq!(empty_diff.frame_delta, 0);
    assert_eq!(empty_diff.total_entity_delta, 0);
    assert_eq!(empty_diff.matched_entity_delta, 0);
    assert!(empty_diff.changed_layers.is_empty());
    assert!(empty_diff.layer_diffs.is_empty());

    let physics_only_subsystems = base_subsystems.with_physics(blake3_hash(b"physics_frame_1"));
    let summary_phys = inspector.snapshot_world_with_subsystems(
        &app,
        &EntityQuery::default(),
        &physics_only_subsystems,
    );
    let phys_diff = diff_world_summaries(&summary_a, &summary_phys);
    assert!(!phys_diff.is_empty());
    assert!(phys_diff.has_hash_changes());
    assert!(phys_diff.world_hash_changed);
    assert_eq!(phys_diff.tick_delta, 0);
    assert_eq!(phys_diff.total_entity_delta, 0);
    assert!(phys_diff.only_layer_changed(HashLayer::Physics));
    assert!(phys_diff.only_layers_changed(&[HashLayer::Physics]));
    assert!(phys_diff.layer_changed(HashLayer::Physics));
    assert!(!phys_diff.layer_changed(HashLayer::Ecs));
    assert!(!phys_diff.layer_changed(HashLayer::Nav));
    assert!(!phys_diff.layer_changed(HashLayer::Input));
    assert!(!phys_diff.layer_changed(HashLayer::RngClock));
    assert!(!phys_diff.layer_changed(HashLayer::Animation));
    assert_eq!(
        phys_diff.changed_layers,
        BTreeSet::from([HashLayer::Physics])
    );
    assert_eq!(phys_diff.layer_diffs.len(), 1);
    assert_eq!(phys_diff.layer_diffs[0].layer, HashLayer::Physics);
    assert_ne!(
        phys_diff.layer_diffs[0].before_hash,
        phys_diff.layer_diffs[0].after_hash
    );

    let json_a = phys_diff.to_json().expect("world summary diff json a");
    let json_b = phys_diff.to_json().expect("world summary diff json b");
    assert_eq!(json_a, json_b);
    assert_eq!(
        WorldSummaryDiff::from_json(&json_a).expect("world summary diff from json"),
        phys_diff
    );

    let ron_a = phys_diff.to_ron().expect("world summary diff ron a");
    let ron_b = phys_diff.to_ron().expect("world summary diff ron b");
    assert_eq!(ron_a, ron_b);
    assert_eq!(
        WorldSummaryDiff::from_ron(&ron_a).expect("world summary diff from ron"),
        phys_diff
    );

    let _ = app.world_mut().spawn((
        EntityName::new("SpawnedUnit"),
        TransformProxy {
            position: Vec3::new(9.0, 0.0, 0.0),
            scale: 2.0,
            id_tag: 202,
            enabled: true,
        },
    ));
    app.step_fixed_ticks(5);
    let summary_after = inspector.snapshot_world_with_subsystems(
        &app,
        &EntityQuery::default(),
        &physics_only_subsystems,
    );
    let step_diff = diff_world_summaries(&summary_a, &summary_after);
    assert_eq!(step_diff.before_tick, 0);
    assert_eq!(step_diff.after_tick, 5);
    assert_eq!(step_diff.tick_delta, 5);
    assert_eq!(step_diff.before_total_entity_count, 1);
    assert_eq!(step_diff.after_total_entity_count, 2);
    assert_eq!(step_diff.total_entity_delta, 1);
    assert_eq!(step_diff.matched_entity_delta, 1);
    assert!(step_diff.layer_changed(HashLayer::Ecs));
    assert!(step_diff.layer_changed(HashLayer::Physics));
    assert!(step_diff.layer_changed(HashLayer::RngClock));
    assert!(!step_diff.layer_changed(HashLayer::Nav));
    assert!(!step_diff.layer_changed(HashLayer::Input));
    assert!(!step_diff.layer_changed(HashLayer::Animation));
}

#[test]
fn layer1_frame_timeline_ring_bounds_overflow_queries_ticks_exports_and_resets() {
    use unbound_engine_inspector::{
        DEFAULT_TIMELINE_CAPACITY, FrameTimelineRing, FrameTimelineSnapshot,
    };

    let default_ring = FrameTimelineRing::default();
    assert_eq!(default_ring.capacity(), DEFAULT_TIMELINE_CAPACITY);
    assert_eq!(default_ring.capacity(), 120);
    assert!(default_ring.is_empty());

    let (registry, _) = build_registries();
    let inspector = HeadlessInspector::with_registry(registry);
    let mut app = EngineApp::new();
    app.add_system(Stage::FixedUpdate, "timeline_mover", |ctx| {
        ctx.world
            .for_each_deterministic_mut::<TransformProxy>(|_entity, tf| {
                tf.position.x += 1.0;
            });
    });
    let _ = app.world_mut().spawn((
        EntityName::new("TimelineRunner"),
        TransformProxy {
            position: Vec3::new(0.0, 0.0, 0.0),
            scale: 1.0,
            id_tag: 1,
            enabled: true,
        },
    ));

    let mut ring = FrameTimelineRing::new(4);
    assert_eq!(ring.capacity(), 4);
    assert!(ring.oldest().is_none());
    assert!(ring.latest().is_none());

    for _ in 0..7 {
        let response = inspector
            .execute(&mut app, HeadlessCommand::StepFixedTicks { ticks: 1 })
            .expect("step single tick");
        match response {
            HeadlessResponse::Stepped(report) => ring.push(report),
            other => panic!("unexpected headless response: {other:?}"),
        }
    }

    assert_eq!(ring.capacity(), 4);
    assert_eq!(ring.len(), 4);
    assert!(!ring.is_empty());
    assert_eq!(ring.total_recorded(), 7);
    assert_eq!(ring.evicted_count(), 3);
    assert_eq!(ring.oldest().map(|r| r.tick), Some(4));
    assert_eq!(ring.latest().map(|r| r.tick), Some(7));

    let ordered_ticks: Vec<u64> = ring
        .entries_chronological()
        .iter()
        .map(|entry| entry.tick)
        .collect();
    assert_eq!(ordered_ticks, vec![4, 5, 6, 7]);

    let sliced = ring.query_tick_range(5, 6);
    let sliced_ticks: Vec<u64> = sliced.iter().map(|entry| entry.tick).collect();
    assert_eq!(sliced_ticks, vec![5, 6]);
    assert!(ring.query_tick_range(7, 5).is_empty());
    assert!(ring.query_tick_range(1, 3).is_empty());

    let ranged_snapshot = ring.snapshot_tick_range(5, 6);
    assert_eq!(ranged_snapshot.capacity, 4);
    assert_eq!(ranged_snapshot.total_recorded, 7);
    assert_eq!(ranged_snapshot.entries.len(), 2);
    assert_eq!(ranged_snapshot.entries[0].tick, 5);
    assert_eq!(ranged_snapshot.entries[1].tick, 6);

    let json_a = ring.export(SnapshotFormat::Json).expect("timeline json a");
    let json_b = ring.to_json().expect("timeline json b");
    assert_eq!(json_a, json_b);
    let parsed_json =
        FrameTimelineSnapshot::from_json(&json_a).expect("timeline snapshot from json");
    assert_eq!(parsed_json, ring.snapshot());

    let ron_a = ring.export(SnapshotFormat::Ron).expect("timeline ron a");
    let ron_b = ring.to_ron().expect("timeline ron b");
    assert_eq!(ron_a, ron_b);
    let parsed_ron = FrameTimelineSnapshot::from_ron(&ron_a).expect("timeline snapshot from ron");
    assert_eq!(parsed_ron, ring.snapshot());

    ring.reset();
    assert_eq!(ring.capacity(), 4);
    assert_eq!(ring.len(), 0);
    assert!(ring.is_empty());
    assert_eq!(ring.total_recorded(), 0);
    assert_eq!(ring.evicted_count(), 0);
    assert!(ring.oldest().is_none());
    assert!(ring.latest().is_none());
    assert!(ring.entries_chronological().is_empty());
    assert!(ring.query_tick_range(0, 100).is_empty());

    let after_reset = inspector
        .execute(&mut app, HeadlessCommand::StepFixedTicks { ticks: 1 })
        .expect("step after reset");
    if let HeadlessResponse::Stepped(report) = after_reset {
        ring.push(report);
    } else {
        panic!("expected HeadlessResponse::Stepped");
    }
    assert_eq!(ring.len(), 1);
    assert_eq!(ring.total_recorded(), 1);
    assert_eq!(ring.oldest().map(|r| r.tick), Some(8));
    assert_eq!(ring.latest().map(|r| r.tick), Some(8));
}

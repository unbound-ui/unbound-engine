//! `unbound-engine-inspector` 无头集成测试套件（覆盖三层同心圆、Feature 裁剪、Undo/Redo 与 PIE 兜底）。

use unbound_engine_assets::{ComponentRegistry, SerializedFieldValue};
use unbound_engine_core::{
    EngineApp, FieldValue, InspectError, Inspectable, Stage, Vec2, Vec3, set_parent,
};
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

    // 1. 连续两次导出 JSON/RON 快照必须逐字节一致。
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

    // 2. 组件过滤与分页查询。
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

    // 3. 通过无头命令读写 #[derive(Inspectable)] 字段并校验只读/范围约束。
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

    // 4. 确定性按帧推进命令。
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

    // 连续 5 步拖拽微调应合并为单条 Undo 命令。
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

    // 场景 B 的独立编辑绝不与场景 A 互相影响。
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

    // 撤销场景 A 一步即回到拖拽前初始值 1.0，场景 B 不受影响。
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

    // 重做场景 A 一步即回到最终拖拽值 6.0。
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

    // 1. 正常进入 -> 试玩推进修改试玩世界 -> 正常退出。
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

    // 2. 再次进入 PIE 并在第 2 步注入 panic + 模拟编辑态被意外污染，验证 catch_unwind 与自动快照硬重载。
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

    // 故意污染编辑态实体字段，验证退出回滚时触发 .scene.ron 自动快照硬重载。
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

    // 硬重载后编辑态实体恢复为原始 scale = 1.5。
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
    assert!((summary.fps - 60.0).abs() < 0.5);
    assert_eq!(summary.draw_calls, 4);
    assert_eq!(summary.triangles, 1_200);
    assert_eq!(summary.executed_pass_count, 1);
    assert_eq!(summary.culled_pass_count, 1);
    assert_eq!(summary.executed_pass_names, vec!["shadow_depth".to_owned()]);
    assert_eq!(summary.culling.visible_instances, 7);
    assert_eq!(summary.culling.main_view_culled_instances, 3);
    assert_eq!(summary.inspected_entity_bits, Some(ent.to_bits().get()));

    overlay.reset();
    assert!(!overlay.is_visible());
    assert!(overlay.inspected_entity().is_none());
    assert_eq!(overlay.timing().sample_count(), 0);
}

#[cfg(feature = "editor")]
#[test]
fn layer3_editor_shell_hierarchy_property_grid_dock_tree_shortcuts_and_viewport() {
    use unbound_engine_inspector::{
        EditorDockLayout, EditorShell, HIERARCHY_ACTION_LOCK, HIERARCHY_ACTION_VISIBILITY,
    };
    use unbound_ui::input::{CommandId, InputChord, TriggerPhase};
    use unbound_ui::math::{Rect, Vec2 as UiVec2};
    use unbound_ui::widgets::{
        PropertyAxis, PropertyValue, ShortcutDispatchOutcome, ShortcutScope, ShortcutScopeKind,
        TreeHitClickOutcome, TreeSelectionModifiers, ViewportOverlayRegion, ViewportPointerAction,
        ViewportPointerOutcome,
    };

    let (registry, _) = build_registries();
    let mut app = EngineApp::new();
    let e1 = app.world_mut().spawn((
        EntityName::new("Root"),
        TransformProxy {
            position: Vec3::new(1.0, 2.0, 3.0),
            scale: 1.0,
            id_tag: 1,
            enabled: true,
        },
    ));
    let e2 = app.world_mut().spawn((
        EntityName::new("ChildA"),
        TransformProxy {
            position: Vec3::new(0.0, 0.0, 0.0),
            scale: 1.0,
            id_tag: 2,
            enabled: true,
        },
    ));
    let e3 = app.world_mut().spawn((
        EntityName::new("ChildB"),
        TransformProxy {
            position: Vec3::new(0.0, 0.0, 0.0),
            scale: 1.0,
            id_tag: 3,
            enabled: true,
        },
    ));
    set_parent(app.world_mut(), e2, e1, None).expect("parent e2");
    set_parent(app.world_mut(), e3, e1, None).expect("parent e3");

    let mut shell = EditorShell::new("main_scene");

    // 1. 场景树：多选与行尾显隐/锁定图标不破坏选区与折叠态。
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

    // 2. 多轴 PropertyGrid 构建与 Vec3 拖拽微调自动合并为单条 Undo。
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
    let _ = shell
        .property_panel
        .update_axis_scrub(
            "main_scene",
            104.0,
            app.world_mut(),
            &registry,
            &mut shell.undo,
        )
        .expect("scrub step 1");
    let _ = shell
        .property_panel
        .update_axis_scrub(
            "main_scene",
            110.0,
            app.world_mut(),
            &registry,
            &mut shell.undo,
        )
        .expect("scrub step 2");
    let _ = shell
        .property_panel
        .commit_axis_scrub("main_scene", app.world_mut(), &registry, &mut shell.undo)
        .expect("commit scrub");

    assert_eq!(
        shell.undo.stack("main_scene").map(|s| s.undo_len()),
        Some(1)
    );
    assert_eq!(
        registry
            .get_field(app.world(), e1, "TransformProxy", "position")
            .expect("updated vec3"),
        FieldValue::Vec3(Vec3::new(6.0, 2.0, 3.0))
    );

    let _ = shell
        .undo
        .undo("main_scene", app.world_mut(), &registry)
        .expect("undo merged scrub");
    assert_eq!(
        registry
            .get_field(app.world(), e1, "TransformProxy", "position")
            .expect("restored vec3"),
        FieldValue::Vec3(Vec3::new(1.0, 2.0, 3.0))
    );

    // 3. DockTree JSON/RON 布局序列化往返与拓扑等价校验。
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

    // 4. ShortcutScope 快捷键分层仲裁与文本输入裸键隔离。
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

    // 5. 3D 视口穿透仲裁（HitTest::Ignore 放行，HitTest::Hit 锁定至释放）。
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
    // 拖入 3D 视口仍归属覆盖层，严禁泄漏给底层视口。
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

    // 6. 编辑器外壳干净重置。
    shell.reset();
    assert!(shell.hierarchy.selected_entities().is_empty());
    assert!(!shell.viewport.is_swallowed_until_released());
}

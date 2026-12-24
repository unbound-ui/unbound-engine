//! `unbound-engine-render` 纯 CPU 无头集成测试与架构红线验收。

use std::fs;
use std::path::Path;

use unbound_engine_core::{
    DirtyDomain, EngineApp, Entity, EntityFlags, GlobalTransform, Mat4, PreviousTransform, Stage,
    Transform, Vec3,
};
use unbound_engine_render::{
    Aabb, BoundsMode, CameraObstacleQuery, CameraProjection, CameraRole, CullingDiagnostics,
    DebugWireframeQueue, ExtractedCameras, GroundGridConfig, HostDiagnosticsSnapshot, Mat3x4,
    MeshId, NoObstacleQuery, RenderCamera, RenderDiagnosticsResource, RenderDiagnosticsSnapshot,
    RenderExtractPlugin, RenderLayer, RenderMaterialOverride, RenderMesh, RenderPassDiagnostics,
    RenderPassStatus, RenderResourceDiagnostics, RenderSkinning, RenderVisibility,
    RetainedRenderWorld, SkinMatrixPalette, SpringArmConfig, SpringArmState, ViewportBridge,
    ViewportBridgeConfig, VisibilityPolicy, extract_cameras, interpolate_camera_target,
};

#[test]
fn render_extract_syncs_only_dirty_entities_in_1000_static_plus_5_dynamic_scene() {
    let mut app = EngineApp::new();
    app.add_plugin(RenderExtractPlugin);
    app.insert_resource(ViewportBridge::new(ViewportBridgeConfig::default()));

    let mut static_entities = Vec::with_capacity(1000);
    for i in 0..1000_u32 {
        let e = app.world_mut().spawn((
            Transform::from_xyz(i as f32 * 0.5, 0.0, 0.0),
            GlobalTransform::from_transform(Transform::from_xyz(i as f32 * 0.5, 0.0, 0.0)),
            RenderMesh::new(MeshId::new(1)),
            RenderVisibility::new().with_layers(RenderLayer::DEFAULT),
            EntityFlags::DEFAULT_ALIVE | EntityFlags::STATIC,
        ));
        app.dirty_mut().mark(DirtyDomain::Render, e);
        static_entities.push(e);
    }

    let mut dynamic_entities = Vec::with_capacity(5);
    for i in 0..5_u32 {
        let start = Transform::from_xyz(0.0, 1.0, i as f32 * 2.0);
        let e = app.world_mut().spawn((
            start,
            PreviousTransform(start),
            RenderMesh::new(MeshId::new(2)),
            RenderVisibility::new().with_layers(RenderLayer::CHARACTERS),
            EntityFlags::DEFAULT_ALIVE,
        ));
        app.dirty_mut().mark(DirtyDomain::Render, e);
        dynamic_entities.push(e);
    }

    // 首帧：全部 1,005 个新实体入表并推送至宿主控制器。
    app.step_fixed_ticks(1);
    {
        let diag = app
            .resources()
            .get::<RenderDiagnosticsResource>()
            .expect("diagnostics resource");
        let stats = diag.extract();
        assert_eq!(stats.dirty_entities_considered, 1005);
        assert_eq!(stats.synced_entities, 1005);
        assert_eq!(stats.inserted_instances, 1005);
        assert_eq!(stats.retained_total_instances, 1005);
        assert_eq!(stats.visible_submitted_instances, 1005);
        assert_eq!(stats.active_mesh_batches, 2);
        assert!(stats.host_instances_pushed);
    }

    // 稳态帧：仅移动 5 个动态实体并标记 Transform 脏，严禁遍历或重同步 1,000 个静态实体。
    for step in 1..=3_u32 {
        for (idx, &e) in dynamic_entities.iter().enumerate() {
            let prev = *app.world().get::<Transform>(e).expect("transform");
            let next = Transform::from_xyz(step as f32 * 1.5, 1.0, idx as f32 * 2.0);
            *app.world_mut()
                .get_mut::<PreviousTransform>(e)
                .expect("prev") = PreviousTransform(prev);
            *app.world_mut().get_mut::<Transform>(e).expect("transform") = next;
            app.dirty_mut().mark(DirtyDomain::Transform, e);
        }

        app.step_fixed_ticks(1);
        let diag = app
            .resources()
            .get::<RenderDiagnosticsResource>()
            .expect("diagnostics resource");
        let stats = diag.extract();
        assert_eq!(stats.dirty_entities_considered, 5);
        assert_eq!(stats.synced_entities, 5);
        assert_eq!(stats.inserted_instances, 0);
        assert_eq!(stats.updated_instances, 5);
        assert_eq!(stats.removed_instances, 0);
        assert_eq!(stats.retained_total_instances, 1005);
        assert!(stats.host_instances_pushed);
    }

    // 零变更帧：同步计数必须严格为 0，且不再重复向宿主推送实例列表。
    app.step_fixed_ticks(1);
    {
        let diag = app
            .resources()
            .get::<RenderDiagnosticsResource>()
            .expect("diagnostics resource");
        let stats = diag.extract();
        assert_eq!(stats.dirty_entities_considered, 0);
        assert_eq!(stats.synced_entities, 0);
        assert!(!stats.host_instances_pushed);
    }

    // 销毁 1 个静态实体并标记脏：仅增量移除该实体。
    let doomed = static_entities[0];
    app.world_mut().despawn(doomed).expect("despawn");
    app.dirty_mut().mark(DirtyDomain::Render, doomed);
    app.step_fixed_ticks(1);
    {
        let retained = app
            .resources()
            .get::<RetainedRenderWorld>()
            .expect("retained");
        assert!(retained.instance_of(doomed).is_none());
        let stats = retained.last_stats();
        assert_eq!(stats.synced_entities, 1);
        assert_eq!(stats.removed_instances, 1);
        assert_eq!(stats.retained_total_instances, 1004);
    }
}

#[test]
fn visibility_policy_layers_groups_and_entity_flags_filter_instances() {
    let mut app = EngineApp::new();
    app.add_plugin(RenderExtractPlugin);

    let e_world = app.world_mut().spawn((
        Transform::IDENTITY,
        RenderMesh::new(MeshId::new(1)),
        RenderVisibility::new()
            .with_layers(RenderLayer::DEFAULT)
            .with_group(10),
        EntityFlags::DEFAULT_ALIVE,
    ));
    let e_char = app.world_mut().spawn((
        Transform::from_xyz(1.0, 0.0, 0.0),
        RenderMesh::new(MeshId::new(2)),
        RenderVisibility::new()
            .with_layers(RenderLayer::CHARACTERS)
            .with_group(20),
        EntityFlags::DEFAULT_ALIVE,
    ));
    let e_fx = app.world_mut().spawn((
        Transform::from_xyz(2.0, 0.0, 0.0),
        RenderMesh::new(MeshId::new(3)),
        RenderVisibility::new()
            .with_layers(RenderLayer::EFFECTS)
            .with_group(20),
        EntityFlags::DEFAULT_ALIVE,
    ));
    let e_flag_hidden = app.world_mut().spawn((
        Transform::from_xyz(3.0, 0.0, 0.0),
        RenderMesh::new(MeshId::new(1)),
        RenderVisibility::new().with_layers(RenderLayer::DEFAULT),
        EntityFlags::ACTIVE,
    ));

    for e in [e_world, e_char, e_fx, e_flag_hidden] {
        app.dirty_mut().mark(DirtyDomain::Render, e);
    }

    app.step_fixed_ticks(1);
    {
        let retained = app
            .resources()
            .get::<RetainedRenderWorld>()
            .expect("retained");
        assert_eq!(retained.last_stats().retained_total_instances, 4);
        assert_eq!(retained.last_stats().visible_submitted_instances, 3);
        assert!(retained.instance_of(e_world).expect("e_world").visible);
        assert!(!retained.instance_of(e_flag_hidden).expect("hidden").visible);
    }

    // 关闭 EFFECTS 层：仅刷新策略影响的可见性，且未标脏实体不计入 dirty_entities_considered。
    app.resources_mut()
        .get_mut::<VisibilityPolicy>()
        .expect("policy")
        .set_layer_enabled(RenderLayer::EFFECTS, false);
    app.step_fixed_ticks(1);
    {
        let retained = app
            .resources()
            .get::<RetainedRenderWorld>()
            .expect("retained");
        assert!(retained.last_stats().policy_resync_triggered);
        assert_eq!(retained.last_stats().dirty_entities_considered, 0);
        assert_eq!(retained.last_stats().visible_submitted_instances, 2);
        assert!(!retained.instance_of(e_fx).expect("e_fx").visible);
    }

    // 再次步进且策略未变：不重复触发策略重算。
    app.step_fixed_ticks(1);
    assert!(
        !app.resources()
            .get::<RetainedRenderWorld>()
            .expect("retained")
            .last_stats()
            .policy_resync_triggered
    );

    // 隐藏业务分组 20：同时隐藏 e_char 与 e_fx。
    app.resources_mut()
        .get_mut::<VisibilityPolicy>()
        .expect("policy")
        .hide_group(20);
    app.step_fixed_ticks(1);
    {
        let retained = app
            .resources()
            .get::<RetainedRenderWorld>()
            .expect("retained");
        assert_eq!(retained.last_stats().visible_submitted_instances, 1);
        assert!(retained.instance_of(e_world).expect("e_world").visible);
        assert!(!retained.instance_of(e_char).expect("e_char").visible);
    }

    // 全局关闭可见性：所有实例均隐藏。
    app.resources_mut()
        .get_mut::<VisibilityPolicy>()
        .expect("policy")
        .set_global_visible(false);
    app.step_fixed_ticks(1);
    assert_eq!(
        app.resources()
            .get::<RetainedRenderWorld>()
            .expect("retained")
            .visible_instances()
            .len(),
        0
    );
}

#[test]
fn instancing_and_gpu_skinning_bridge_forwards_bounds_mode_and_palette_offsets() {
    let mut app = EngineApp::new();
    app.add_plugin(RenderExtractPlugin);
    app.insert_resource(ViewportBridge::new(ViewportBridgeConfig::default()));

    let (hero_offset, crowd_offset) = {
        let palette = app
            .resources_mut()
            .get_mut::<SkinMatrixPalette>()
            .expect("skin palette");
        let off0 = palette.push_palette(&[Mat3x4::IDENTITY, Mat3x4::IDENTITY]);
        let off1 = palette.push_palette(&[
            Mat3x4::from_mat4(Mat4::from_translation(Vec3::new(0.0, 1.0, 0.0))),
            Mat3x4::IDENTITY,
        ]);
        (off0, off1)
    };
    assert_eq!(hero_offset, 0);
    assert_eq!(crowd_offset, 2);

    let union_aabb = Aabb::new([-1.0, 0.0, -1.0], [1.0, 2.2, 1.0]);
    let hero = app.world_mut().spawn((
        Transform::from_xyz(2.0, 0.0, 3.0),
        RenderMesh::new(MeshId::new(10)),
        RenderMaterialOverride::default()
            .with_tint([0.9, 0.8, 0.7, 1.0])
            .with_params(0.8, 0.2, 1.5),
        RenderSkinning::new(Some(hero_offset), BoundsMode::per_joint_union(union_aabb)),
    ));
    let crowd = app.world_mut().spawn((
        Transform::from_xyz(-4.0, 0.0, 1.0),
        RenderMesh::new(MeshId::new(10)),
        RenderSkinning::new(Some(crowd_offset), BoundsMode::conservative_static(0.5)),
    ));
    let sky = app.world_mut().spawn((
        Transform::IDENTITY,
        RenderMesh::new(MeshId::new(20)),
        RenderVisibility::new().with_cast_shadow(false),
        RenderSkinning::new(None, BoundsMode::disabled()),
    ));

    for e in [hero, crowd, sky] {
        app.dirty_mut().mark(DirtyDomain::Render, e);
    }

    app.step_fixed_ticks(1);

    let retained = app
        .resources()
        .get::<RetainedRenderWorld>()
        .expect("retained");
    let hero_inst = retained.instance_of(hero).expect("hero instance");
    assert_eq!(hero_inst.mesh_id, MeshId::new(10));
    assert_eq!(hero_inst.skin_palette_offset, Some(0));
    assert_eq!(
        hero_inst.bounds_mode,
        BoundsMode::per_joint_union(union_aabb)
    );
    assert_eq!(hero_inst.base_color_tint, [0.9, 0.8, 0.7, 1.0]);

    let crowd_inst = retained.instance_of(crowd).expect("crowd instance");
    assert_eq!(crowd_inst.skin_palette_offset, Some(2));
    assert_eq!(crowd_inst.bounds_mode, BoundsMode::conservative_static(0.5));

    let sky_inst = retained.instance_of(sky).expect("sky instance");
    assert_eq!(sky_inst.bounds_mode, BoundsMode::disabled());
    assert!(!sky_inst.cast_shadow);
}

#[test]
fn diagnostics_resource_bridges_snapshot_and_strips_timings_deterministically() {
    let snap_a = RenderDiagnosticsSnapshot {
        passes: vec![RenderPassDiagnostics {
            name: "main_hdr_pbr".to_owned(),
            execution_order: Some(0),
            status: RenderPassStatus::Executed,
            reads: vec!["shadow_depth".to_owned()],
            writes: vec!["hdr_color".to_owned()],
            draw_calls: 4,
            triangles: 1200,
            cpu_record_time_us: 42,
        }],
        resources: vec![RenderResourceDiagnostics {
            name: "hdr_color".to_owned(),
            imported: true,
            first_pass: Some(0),
            last_pass: Some(0),
            aliased: false,
            culled: false,
        }],
        executed_pass_count: 1,
        culled_pass_count: 0,
        draw_calls: 4,
        triangles: 1200,
        culling: CullingDiagnostics {
            total_batches: 2,
            total_instances: 1005,
            visible_instances: 800,
            main_view_culled_instances: 205,
            shadow_view_culled_instances: 310,
        },
        vram_bytes: 2_097_152,
        shadow_resolution: 1024,
        hdr_extent: Some((1280, 720)),
        target_extent: Some((1280, 720)),
        msaa_samples: 4,
        cpu_record_time_us: 115,
    };

    let mut snap_b = snap_a.clone();
    snap_b.cpu_record_time_us = 9999;
    snap_b.passes[0].cpu_record_time_us = 888;

    let mut res_a = RenderDiagnosticsResource::new();
    let mut res_b = RenderDiagnosticsResource::new();
    res_a.update_snapshot(
        snap_a,
        HostDiagnosticsSnapshot::default(),
        Default::default(),
    );
    res_b.update_snapshot(
        snap_b,
        HostDiagnosticsSnapshot::default(),
        Default::default(),
    );

    assert_ne!(res_a.snapshot(), res_b.snapshot());
    assert!(res_a.eq_deterministic(&res_b));
    assert_eq!(res_a.deterministic_snapshot().cpu_record_time_us, 0);
    assert_eq!(
        res_a.deterministic_snapshot(),
        res_b.deterministic_snapshot()
    );
    assert_eq!(res_a.revision(), 1);
}

#[test]
fn primary_and_secondary_cameras_extract_with_alpha_interpolation_and_priority() {
    let mut app = EngineApp::new();
    app.add_plugin(RenderExtractPlugin);

    let low_primary = app.world_mut().spawn((
        Transform::from_xyz(0.0, 5.0, 10.0),
        RenderCamera::primary()
            .with_priority(1)
            .with_look_at(Vec3::ZERO),
    ));
    let high_primary = app.world_mut().spawn((
        Transform::from_xyz(10.0, 4.0, 0.0),
        PreviousTransform(Transform::from_xyz(0.0, 4.0, 0.0)),
        RenderCamera::primary()
            .with_priority(10)
            .with_look_at(Vec3::new(5.0, 0.0, 0.0)),
    ));
    let sec_a = app.world_mut().spawn((
        Transform::from_xyz(0.0, 50.0, 0.0),
        RenderCamera::secondary(5)
            .with_render_layers(RenderLayer::DEFAULT | RenderLayer::CHARACTERS)
            .with_projection(CameraProjection::Orthographic { half_height: 20.0 })
            .with_look_at(Vec3::ZERO),
    ));
    let sec_b = app.world_mut().spawn((
        Transform::from_xyz(0.0, 10.0, 10.0),
        RenderCamera::secondary(20).with_look_at(Vec3::ZERO),
    ));
    let _inactive = app.world_mut().spawn((
        Transform::IDENTITY,
        RenderCamera {
            active: false,
            priority: 100,
            ..RenderCamera::primary()
        },
    ));

    let extracted = extract_cameras(app.world(), 0.25);
    assert_eq!(extracted.total_count(), 3);

    let primary = extracted.primary.expect("primary camera");
    assert_eq!(primary.entity, Some(high_primary));
    assert_ne!(primary.entity, Some(low_primary));
    assert_eq!(primary.role, CameraRole::Primary);
    assert!((primary.state.position[0] - 2.5).abs() < 1e-5);
    assert!((primary.state.position[1] - 4.0).abs() < 1e-5);

    assert_eq!(extracted.secondary.len(), 2);
    assert_eq!(extracted.secondary[0].entity, Some(sec_b));
    assert_eq!(extracted.secondary[1].entity, Some(sec_a));
    assert!(matches!(
        extracted.secondary[1].state.projection,
        CameraProjection::Orthographic { .. }
    ));

    // 通过 EngineApp::step_frame 验证非整步 alpha 自动写入 ExtractedCameras 资源。
    let report = app.step_frame(0.008);
    assert!(report.alpha > 0.4 && report.alpha < 0.6);
    let cams = app
        .resources()
        .get::<ExtractedCameras>()
        .expect("extracted cameras");
    let expected_x = 10.0 * report.alpha;
    assert!((cams.primary_state().expect("primary").position[0] - expected_x).abs() < 1e-4);

    let interp_target = interpolate_camera_target(
        Vec3::ZERO,
        Vec3::new(10.0, 0.0, 0.0),
        Vec3::new(0.0, 10.0, 10.0),
        0.5,
        0.5,
    );
    assert!((interp_target.focus.x - 5.0).abs() < 1e-5);
}

struct FixedHitObstacle(Option<f32>);

impl CameraObstacleQuery for FixedHitObstacle {
    fn sphere_cast(
        &self,
        _origin: Vec3,
        _direction: Vec3,
        _max_distance: f32,
        _probe_radius: f32,
    ) -> Option<f32> {
        self.0
    }
}

#[test]
fn spring_arm_pulls_in_immediately_and_recovers_framerate_independently() {
    let cfg = SpringArmConfig {
        desired_arm_len: 5.0,
        min_arm_len: 0.6,
        return_speed: 6.0,
        probe_radius: 0.2,
    };
    let mut arm_60 = SpringArmState::new(cfg);
    let mut arm_144 = SpringArmState::new(cfg);

    // 遮挡物突入至 40% 臂长（2.0m）：当帧必须立即拉近防穿模。
    let hit = FixedHitObstacle(Some(2.0));
    let _ = arm_60.resolve(Vec3::ZERO, Vec3::Z, 1.0 / 60.0, &hit);
    let _ = arm_144.resolve(Vec3::ZERO, Vec3::Z, 1.0 / 144.0, &hit);
    assert!((arm_60.current_arm_len() - 2.0).abs() <= 0.01);
    assert!((arm_60.arm_ratio() - 0.4).abs() <= 1e-4);

    // 遮挡解除后首帧应平滑回弹（< 25% 剩余距离），且 60Hz 与 144Hz 推进 0.5s 偏差 <= 0.02m。
    let clear = NoObstacleQuery;
    let _ = arm_60.resolve(Vec3::ZERO, Vec3::Z, 1.0 / 60.0, &clear);
    assert!(arm_60.current_arm_len() - 2.0 < 0.25 * (5.0 - 2.0));

    for _ in 1..30 {
        let _ = arm_60.resolve(Vec3::ZERO, Vec3::Z, 1.0 / 60.0, &clear);
    }
    for _ in 0..72 {
        let _ = arm_144.resolve(Vec3::ZERO, Vec3::Z, 1.0 / 144.0, &clear);
    }
    assert!(
        (arm_60.current_arm_len() - arm_144.current_arm_len()).abs() <= 0.02,
        "60Hz={} vs 144Hz={}",
        arm_60.current_arm_len(),
        arm_144.current_arm_len()
    );
}

#[test]
fn debug_wireframe_queue_respects_toggle_layers_and_sanitizes_inputs() {
    let mut queue = DebugWireframeQueue::new();
    queue.line(Vec3::ZERO, Vec3::X, [1.0, 0.0, 0.0, 1.0]);
    queue.line(Vec3::new(f32::NAN, 0.0, 0.0), Vec3::Y, [1.0; 4]);
    assert_eq!(queue.line_count(), 1);

    queue.aabb(
        Aabb::new([-1.0, -1.0, -1.0], [1.0, 1.0, 1.0]),
        [0.0, 1.0, 0.0, 1.0],
    );
    assert_eq!(queue.line_count(), 13);

    queue.axes(Vec3::ZERO, 2.0);
    assert_eq!(queue.line_count(), 16);

    queue.sphere_wireframe(Vec3::ZERO, 1.0, 8, [0.2, 0.6, 1.0, 1.0]);
    assert_eq!(queue.line_count(), 16 + 24);

    queue.set_enabled_layers(RenderLayer::EDITOR);
    queue.line_on_layer(RenderLayer::DEBUG, Vec3::ZERO, Vec3::Y, [1.0; 4]);
    assert_eq!(queue.line_count(), 40);

    queue.line_on_layer(RenderLayer::EDITOR, Vec3::ZERO, Vec3::Y, [1.0; 4]);
    assert_eq!(queue.line_count(), 41);

    queue.set_enabled_layers(RenderLayer::ALL);
    queue.ground_grid(&GroundGridConfig::default());
    assert!(queue.line_count() > 41);

    queue.set_enabled(false);
    let before = queue.line_count();
    queue.line(Vec3::ZERO, Vec3::Z, [1.0; 4]);
    assert_eq!(queue.line_count(), before);

    let drained = queue.take_vertices();
    assert_eq!(drained.len(), before * 2);
    assert!(queue.is_empty());
}

#[test]
fn engine_app_four_stage_loop_integrates_dirty_sync_and_interpolation() {
    let mut app = EngineApp::new();
    app.add_plugin(RenderExtractPlugin);

    let mover: Entity = app.world_mut().spawn((
        Transform::from_xyz(0.0, 0.0, 0.0),
        PreviousTransform(Transform::from_xyz(0.0, 0.0, 0.0)),
        RenderMesh::new(MeshId::new(7)),
    ));
    app.dirty_mut().mark(DirtyDomain::Render, mover);

    app.add_system(Stage::FixedUpdate, "move_entity", move |ctx| {
        let cur = *ctx.world.get::<Transform>(mover).expect("transform");
        *ctx.world.get_mut::<PreviousTransform>(mover).expect("prev") = PreviousTransform(cur);
        *ctx.world.get_mut::<Transform>(mover).expect("transform") =
            Transform::from_translation(cur.translation + Vec3::new(2.0, 0.0, 0.0));
        ctx.dirty.mark(DirtyDomain::Transform, mover);
    });

    // 推进 1.5 个固定步（1/60s + 1/120s）：执行 1 次 FixedUpdate，alpha ≈ 0.5。
    let report = app.step_frame(1.0 / 60.0 + 1.0 / 120.0);
    assert_eq!(report.fixed_steps, 1);
    assert!((report.alpha - 0.5).abs() < 0.02);

    let retained = app
        .resources()
        .get::<RetainedRenderWorld>()
        .expect("retained");
    let inst = retained.instance_of(mover).expect("mover instance");
    let model = inst.model_mat4();
    let tx = model.w_axis.x;
    assert!(
        (tx - 1.0).abs() < 0.05,
        "expected interpolated x ≈ 1.0, got {tx}"
    );
}

#[test]
fn static_architecture_guardrails_forbid_physics_duplicate_culling_and_nondeterminism() {
    let crate_root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let manifest = fs::read_to_string(crate_root.join("Cargo.toml")).expect("read Cargo.toml");

    for forbidden_dep in [
        "unbound-engine-physics",
        "rapier3d",
        "unbound-engine-animation",
        "unbound-engine-assets",
        "unbound-engine-audio",
        "unbound-engine-input",
        "unbound-engine-ui",
        "unbound-engine-nav",
        "unbound-engine-persist",
        "unbound-engine-inspector",
    ] {
        assert!(
            !manifest.contains(forbidden_dep),
            "unbound-engine-render must not depend on {forbidden_dep}"
        );
    }

    let src_dir = crate_root.join("src");
    for entry in fs::read_dir(&src_dir).expect("read src dir") {
        let path = entry.expect("dir entry").path();
        if path.extension().and_then(|s| s.to_str()) != Some("rs") {
            continue;
        }
        let code = fs::read_to_string(&path).expect("read rs file");
        let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
        for forbidden_token in [
            "std::collections::HashMap",
            "Instant::now",
            "SystemTime::now",
            "struct Frustum",
            "struct Bvh",
            "struct RenderGraph",
        ] {
            assert!(
                !code.contains(forbidden_token),
                "forbidden token `{forbidden_token}` found in src/{name}"
            );
        }
    }
}

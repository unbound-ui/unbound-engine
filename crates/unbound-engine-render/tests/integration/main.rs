//! `unbound-engine-render` 纯 CPU 无头集成测试与架构红线验收。

mod layer_mask_and_material_handle;
mod viewport_strategy_and_parts;
mod w5_lights;

use std::fs;
use std::path::Path;

use unbound_3d_core::CameraState;
use unbound_engine_core::{
    CameraTarget, DirtyDomain, EngineApp, Entity, EntityFlags, GlobalTransform, Mat4,
    PreviousTransform, Stage, Transform, Vec3, Vec4,
};
use unbound_engine_render::{
    Aabb, BatchPipelineStats, BoundsMode, CameraObstacleQuery, CameraProjection, CameraRole,
    CameraShakeSample, CameraTraumaShake, CameraTraumaShakeConfig, CsmCameraInput, CsmCascadeSet,
    CsmConfig, CullingDiagnostics, DebugWireframeQueue, DrawSortKey, ExtractedCameras,
    FollowCameraConfig, FollowCameraRig, FrameDiffConfig, FrustumPlanes, GroundGridConfig,
    HostDiagnosticsSnapshot, KeyframeSampleContract, LOCK_ON_MAX_PITCH_RAD, LOCK_ON_MIN_PITCH_RAD,
    LodHysteresisSelector, MAX_SHADOW_CASCADES, Mat3x4, MeshId, NoObstacleQuery,
    RenderBatchPipeline, RenderCamera, RenderDiagnosticsResource, RenderDiagnosticsSnapshot,
    RenderError, RenderExtractPlugin, RenderExtractStats, RenderLayer, RenderLayerMask,
    RenderMaterialOverride, RenderMesh, RenderPassBucket, RenderPassDiagnostics, RenderPassStatus,
    RenderResourceDiagnostics, RenderSkinning, RenderVisibility, RenderableInstanceInput,
    RetainedRenderWorld, RgbaFrameBuffer, ShakePreset, SkinMatrixPalette, SpringArmConfig,
    SpringArmState, TargetLockCameraRig, TargetLockConfig, ViewportBridge, ViewportBridgeConfig,
    VisibilityPolicy, apply_camera_deadzone, clamp_lock_on_pitch, compare_rgba_frames,
    compute_practical_splits, extract_cameras, interpolate_camera_target,
    render_debug_queue_reference_frame, reset_render_resources_for_pie,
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

    queue.set_enabled_layers(RenderLayer::EDITOR.into());
    queue.line_on_layer(RenderLayer::DEBUG.into(), Vec3::ZERO, Vec3::Y, [1.0; 4]);
    assert_eq!(queue.line_count(), 40);

    queue.line_on_layer(RenderLayer::EDITOR.into(), Vec3::ZERO, Vec3::Y, [1.0; 4]);
    assert_eq!(queue.line_count(), 41);

    queue.set_enabled_layers(RenderLayerMask::ALL);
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
            "HeadlessFrameGraph",
            "mod frame_graph",
            "struct FrameGraph",
        ] {
            assert!(
                !code.contains(forbidden_token),
                "forbidden token `{forbidden_token}` found in src/{name}"
            );
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct StaticBoxObstacle {
    min: Vec3,
    max: Vec3,
}

impl StaticBoxObstacle {
    fn new(min: Vec3, max: Vec3) -> Self {
        Self { min, max }
    }

    fn signed_distance(&self, point: Vec3) -> f32 {
        let clamped = Vec3::new(
            point.x.clamp(self.min.x, self.max.x),
            point.y.clamp(self.min.y, self.max.y),
            point.z.clamp(self.min.z, self.max.z),
        );
        let outside = (point - clamped).length();
        if outside > 0.0 {
            outside
        } else {
            let dx = (point.x - self.min.x).min(self.max.x - point.x);
            let dy = (point.y - self.min.y).min(self.max.y - point.y);
            let dz = (point.z - self.min.z).min(self.max.z - point.z);
            -dx.min(dy).min(dz)
        }
    }

    fn sphere_cast(
        &self,
        origin: Vec3,
        dir: Vec3,
        max_distance: f32,
        probe_radius: f32,
    ) -> Option<f32> {
        let pad = Vec3::splat(probe_radius);
        let bmin = self.min - pad;
        let bmax = self.max + pad;

        let mut t_min = 0.0_f32;
        let mut t_max = max_distance;
        let orig = origin.to_array();
        let d = dir.to_array();
        let mn = bmin.to_array();
        let mx = bmax.to_array();

        for i in 0..3 {
            if d[i].abs() < 1e-8 {
                if orig[i] < mn[i] || orig[i] > mx[i] {
                    return None;
                }
            } else {
                let inv = 1.0 / d[i];
                let mut t0 = (mn[i] - orig[i]) * inv;
                let mut t1 = (mx[i] - orig[i]) * inv;
                if t0 > t1 {
                    std::mem::swap(&mut t0, &mut t1);
                }
                t_min = t_min.max(t0);
                t_max = t_max.min(t1);
                if t_min > t_max {
                    return None;
                }
            }
        }
        Some(t_min)
    }
}

struct WhiteboxCourtyardObstacle {
    boxes: Vec<StaticBoxObstacle>,
}

impl WhiteboxCourtyardObstacle {
    fn standard() -> Self {
        Self {
            boxes: vec![
                // 地面（防止低俯仰角穿地）
                StaticBoxObstacle::new(Vec3::new(-20.0, -1.0, -20.0), Vec3::new(20.0, 0.0, 20.0)),
                // 东侧直墙
                StaticBoxObstacle::new(Vec3::new(3.0, 0.0, -10.0), Vec3::new(3.5, 6.0, 10.0)),
                // 西北 90° 内角（西墙 + 北墙）
                StaticBoxObstacle::new(Vec3::new(-3.5, 0.0, -10.0), Vec3::new(-3.0, 6.0, 10.0)),
                StaticBoxObstacle::new(Vec3::new(-10.0, 0.0, -3.5), Vec3::new(10.0, 6.0, -3.0)),
                // 南侧窄门廊（宽 1.8m 门洞）
                StaticBoxObstacle::new(Vec3::new(-10.0, 0.0, 3.0), Vec3::new(-0.9, 6.0, 3.6)),
                StaticBoxObstacle::new(Vec3::new(0.9, 0.0, 3.0), Vec3::new(10.0, 6.0, 3.6)),
                // 庭院立柱
                StaticBoxObstacle::new(Vec3::new(0.9, 0.0, 0.9), Vec3::new(1.5, 6.0, 1.5)),
            ],
        }
    }

    fn min_signed_distance(&self, point: Vec3) -> f32 {
        self.boxes
            .iter()
            .map(|b| b.signed_distance(point))
            .fold(f32::INFINITY, f32::min)
    }
}

impl CameraObstacleQuery for WhiteboxCourtyardObstacle {
    fn sphere_cast(
        &self,
        origin: Vec3,
        direction: Vec3,
        max_distance: f32,
        probe_radius: f32,
    ) -> Option<f32> {
        let mut nearest: Option<f32> = None;
        for b in &self.boxes {
            if let Some(hit) = b.sphere_cast(origin, direction, max_distance, probe_radius) {
                nearest = Some(nearest.map_or(hit, |prev| prev.min(hit)));
            }
        }
        nearest
    }
}

#[test]
fn ac_cam_01_render_crate_forbids_physics_deps_and_hash_collections() {
    let crate_root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let manifest = fs::read_to_string(crate_root.join("Cargo.toml")).expect("read Cargo.toml");
    assert!(!manifest.contains("unbound-engine-physics"));
    assert!(!manifest.contains("rapier3d"));

    let src_dir = crate_root.join("src");
    for entry in fs::read_dir(&src_dir).expect("read src dir") {
        let path = entry.expect("dir entry").path();
        if path.extension().and_then(|s| s.to_str()) != Some("rs") {
            continue;
        }
        let code = fs::read_to_string(&path).expect("read rs file");
        let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
        for line in code.lines() {
            let trimmed = line.trim_start();
            if trimmed.starts_with("//") {
                continue;
            }
            for forbidden in ["HashMap", "HashSet", "Instant::now", "SystemTime::now"] {
                assert!(
                    !trimmed.contains(forbidden),
                    "forbidden nondeterministic token `{forbidden}` in src/{name}"
                );
            }
        }
    }
}

#[test]
fn ac_cam_02_whitebox_courtyard_1440_samples_never_clip_near_plane() {
    let courtyard = WhiteboxCourtyardObstacle::standard();
    let near = 0.1_f32;
    let probe_radius = SpringArmConfig::probe_radius_for_near(near);
    assert!(probe_radius >= near * 1.5);

    let arm_cfg = SpringArmConfig {
        desired_arm_len: 5.0,
        min_arm_len: 0.6,
        return_speed: 6.0,
        probe_radius,
    };

    // 4 处典型白盒锚点：东直墙旁、西北 90° 内角旁、南窄门廊口、立柱旁
    let anchors = [
        Vec3::new(2.0, 1.5, 0.0),
        Vec3::new(-2.0, 1.5, -2.0),
        Vec3::new(0.0, 1.5, 2.1),
        Vec3::new(0.0, 1.5, 0.0),
    ];
    let pitches_deg = [-20.0_f32, 0.0, 25.0, 55.0];
    let mut sample_count = 0usize;

    for &anchor in &anchors {
        assert!(
            courtyard.min_signed_distance(anchor) >= arm_cfg.min_arm_len + probe_radius,
            "anchor {anchor:?} too close to wall"
        );
        for yaw_step in 0..90_u32 {
            let yaw = (yaw_step as f32 * 4.0).to_radians();
            let (sin_y, cos_y) = yaw.sin_cos();
            let right = Vec3::new(cos_y, 0.0, -sin_y);
            for &pitch_deg in &pitches_deg {
                let pitch = pitch_deg.to_radians();
                let (sin_p, cos_p) = pitch.sin_cos();
                let arm_dir = Vec3::new(sin_y * cos_p, sin_p, cos_y * cos_p);

                let mut arm = SpringArmState::new(arm_cfg);
                let (cam_pos, _shoulder) =
                    arm.resolve_with_shoulder(anchor, arm_dir, right, 0.45, 1.0 / 60.0, &courtyard);
                let signed_dist = courtyard.min_signed_distance(cam_pos);
                assert!(
                    signed_dist >= near * 1.1 - 1e-4,
                    "near-plane clipping at anchor={anchor:?} yaw={yaw_step}*4 pitch={pitch_deg}: dist={signed_dist}"
                );
                sample_count += 1;
            }
        }
    }
    assert_eq!(sample_count, 1440);
}

#[test]
fn ac_cam_03_deadzone_shoulder_ratio_and_target_lock_pitch_clamp() {
    // 1. 3D 死区（deadzone_xz / deadzone_y）抑制微抖，超出边界连续平滑追随。
    let deadzoned = apply_camera_deadzone(Vec3::ZERO, Vec3::new(0.3, 0.2, 0.3), 0.5, 0.25);
    assert_eq!(deadzoned, Vec3::ZERO);

    let outside = apply_camera_deadzone(Vec3::ZERO, Vec3::new(1.5, 0.75, 0.0), 0.5, 0.25);
    assert!((outside.x - 1.0).abs() < 1e-5);
    assert!((outside.y - 0.5).abs() < 1e-5);
    assert!(outside.z.abs() < 1e-5);

    let mut follow_rig =
        FollowCameraRig::with_config(FollowCameraConfig::default().with_deadzone(0.5, 0.3));
    for _ in 0..10 {
        follow_rig.update(
            CameraTarget {
                focus: Vec3::new(0.25, 0.15, -0.25),
                offset: Vec3::new(0.0, 18.0, 14.0),
                shake_intensity: 0.0,
            },
            1.0 / 60.0,
        );
    }
    assert_eq!(follow_rig.focus(), Vec3::ZERO);

    follow_rig.update(
        CameraTarget {
            focus: Vec3::new(2.0, 1.0, 0.0),
            offset: Vec3::new(0.0, 18.0, 14.0),
            shake_intensity: 0.0,
        },
        0.1,
    );
    assert!(follow_rig.focus().x > 0.0);
    assert!(follow_rig.focus().y > 0.0);

    // 2. 越肩偏移随 arm_ratio 自适应收拢，防近墙穿模。
    let mut arm = SpringArmState::new(SpringArmConfig {
        desired_arm_len: 5.0,
        min_arm_len: 0.6,
        return_speed: 6.0,
        probe_radius: 0.2,
    });
    let full_offset = arm.scaled_shoulder_offset(Vec3::new(0.5, 0.0, 0.0));
    assert!((full_offset.x - 0.5).abs() < 1e-5);

    let wall_40 = FixedHitObstacle(Some(2.0));
    let (_cam_pos, applied_shoulder) =
        arm.resolve_with_shoulder(Vec3::ZERO, Vec3::Z, Vec3::X, 0.5, 1.0 / 60.0, &wall_40);
    assert!((arm.arm_ratio() - 0.4).abs() < 1e-4);
    assert!((applied_shoulder.x - 0.2).abs() < 1e-4);
    assert!((arm.scaled_shoulder_offset(Vec3::new(0.5, 0.0, 0.0)).x - 0.2).abs() < 1e-4);

    // 3. 目标锁定俯仰角严格钳位至 [-55°, +75°]，并受最大偏航角速度限制。
    assert!((clamp_lock_on_pitch(-2.0) - LOCK_ON_MIN_PITCH_RAD).abs() < 1e-6);
    assert!((clamp_lock_on_pitch(2.0) - LOCK_ON_MAX_PITCH_RAD).abs() < 1e-6);
    assert_eq!(clamp_lock_on_pitch(f32::NAN), 0.0);

    let mut lock_rig = TargetLockCameraRig::new(
        SpringArmConfig::default(),
        TargetLockConfig {
            max_yaw_speed_rad: 3.0,
            max_pitch_speed_rad: 10.0,
            shoulder_offset: 0.5,
            deadzone_xz: 0.2,
            deadzone_y: 0.2,
            ..TargetLockConfig::default()
        },
    );

    // 锁定高空目标（期望仰角约 -88°）-> 钳位至 -55°
    lock_rig.set_locked_target(Some(Vec3::new(0.0, 50.0, -1.0)));
    for _ in 0..120 {
        let state = lock_rig.update(Vec3::ZERO, 1.0 / 60.0, &NoObstacleQuery);
        assert!(state.position.iter().all(|v| v.is_finite()));
        assert!(state.target.iter().all(|v| v.is_finite()));
        assert!(lock_rig.pitch_rad() >= LOCK_ON_MIN_PITCH_RAD - 1e-5);
        assert!(lock_rig.pitch_rad() <= LOCK_ON_MAX_PITCH_RAD + 1e-5);
    }
    assert!((lock_rig.pitch_rad() - LOCK_ON_MIN_PITCH_RAD).abs() < 1e-3);

    // 锁定深谷目标（期望俯角约 +88°）-> 钳位至 +75°
    lock_rig.set_locked_target(Some(Vec3::new(0.0, -50.0, -1.0)));
    for _ in 0..120 {
        let state = lock_rig.update(Vec3::ZERO, 1.0 / 60.0, &NoObstacleQuery);
        assert!(state.position.iter().all(|v| v.is_finite()));
        assert!(lock_rig.pitch_rad() >= LOCK_ON_MIN_PITCH_RAD - 1e-5);
        assert!(lock_rig.pitch_rad() <= LOCK_ON_MAX_PITCH_RAD + 1e-5);
    }
    assert!((lock_rig.pitch_rad() - LOCK_ON_MAX_PITCH_RAD).abs() < 1e-3);

    // 背后目标瞬切：单帧偏航步进严格受 max_yaw_speed_rad * dt 限制
    lock_rig.snap_to(Vec3::ZERO, 0.0, 0.0);
    lock_rig.set_locked_target(Some(Vec3::new(0.0, 0.0, 10.0)));
    let dt = 1.0 / 60.0;
    let _ = lock_rig.update(Vec3::ZERO, dt, &NoObstacleQuery);
    assert!(lock_rig.yaw_rad().abs() <= 3.0 * dt + 1e-4);
}

#[test]
fn ac_cam_04_60hz_sim_144hz_render_interpolation_has_near_zero_jitter() {
    let mut app = EngineApp::new();
    app.add_plugin(RenderExtractPlugin);

    let cam_offset = Vec3::new(0.0, 3.0, 6.0);
    let velocity = Vec3::new(5.0, 0.0, 0.0);

    let hero = app
        .world_mut()
        .spawn((Transform::IDENTITY, PreviousTransform(Transform::IDENTITY)));
    let cam = app.world_mut().spawn((
        Transform::from_translation(cam_offset),
        PreviousTransform(Transform::from_translation(cam_offset)),
        RenderCamera::primary(),
    ));

    app.add_system(Stage::FixedUpdate, "move_hero_and_cam", move |ctx| {
        let step_delta = velocity * ctx.time.fixed_dt;
        let prev_hero = *ctx.world.get::<Transform>(hero).expect("hero");
        let next_hero = Transform::from_translation(prev_hero.translation + step_delta);
        *ctx.world.get_mut::<PreviousTransform>(hero).expect("prev") = PreviousTransform(prev_hero);
        *ctx.world.get_mut::<Transform>(hero).expect("hero") = next_hero;

        let prev_cam = *ctx.world.get::<Transform>(cam).expect("cam");
        let next_cam = Transform::from_translation(next_hero.translation + cam_offset);
        *ctx.world.get_mut::<PreviousTransform>(cam).expect("prev") = PreviousTransform(prev_cam);
        *ctx.world.get_mut::<Transform>(cam).expect("cam") = next_cam;
    });

    let render_dt = 1.0 / 144.0;
    let total_frames = 288usize; // 2.0s @ 144Hz
    let mut prev_rel: Option<Vec3> = None;
    let mut deltas = Vec::with_capacity(total_frames);

    for _ in 0..total_frames {
        let report = app.step_frame(render_dt);
        let hero_prev = app
            .world()
            .get::<PreviousTransform>(hero)
            .expect("hero prev")
            .0
            .translation;
        let hero_cur = app
            .world()
            .get::<Transform>(hero)
            .expect("hero")
            .translation;
        let interp_target =
            interpolate_camera_target(hero_prev, hero_cur, cam_offset, 0.0, report.alpha);

        let extracted = app
            .resources()
            .get::<ExtractedCameras>()
            .expect("extracted cameras");
        let cam_state = extracted.primary_state().expect("primary camera");
        let cam_pos = Vec3::from_array(cam_state.position);
        let rel = cam_pos - interp_target.focus;

        if let Some(prev) = prev_rel {
            deltas.push((rel - prev).length());
        }
        prev_rel = Some(rel);
    }

    let n = deltas.len() as f32;
    let mean = deltas.iter().sum::<f32>() / n;
    let variance = deltas.iter().map(|d| (d - mean).powi(2)).sum::<f32>() / n;
    let std_dev = variance.sqrt();
    assert!(
        std_dev <= 0.005,
        "144Hz camera relative jitter std_dev={std_dev} exceeded 0.005m"
    );
}

#[test]
fn pie_reset_isolates_retained_world_cameras_debug_queue_and_visibility_policy() {
    let mut app = EngineApp::new();
    app.add_plugin(RenderExtractPlugin);
    app.insert_resource(ViewportBridge::new(ViewportBridgeConfig::default()));
    app.insert_resource(FollowCameraRig::default());
    app.insert_resource(SpringArmState::default());
    app.insert_resource(TargetLockCameraRig::default());

    // 制造完整试玩态脏数据
    let e = app.world_mut().spawn((
        Transform::from_xyz(3.0, 1.0, -2.0),
        RenderMesh::new(MeshId::new(9)),
        RenderVisibility::new().with_group(42),
    ));
    let _cam = app.world_mut().spawn((
        Transform::from_xyz(0.0, 4.0, 8.0),
        RenderCamera::primary().with_look_at(Vec3::ZERO),
    ));
    app.dirty_mut().mark(DirtyDomain::Render, e);

    app.resources_mut()
        .get_mut::<SkinMatrixPalette>()
        .expect("palette")
        .push_palette(&[Mat3x4::IDENTITY]);
    {
        let policy = app
            .resources_mut()
            .get_mut::<VisibilityPolicy>()
            .expect("policy");
        policy.hide_group(42);
        policy.set_layer_enabled(RenderLayer::EFFECTS, false);
        policy.set_global_visible(false);
    }
    {
        let debug = app
            .resources_mut()
            .get_mut::<DebugWireframeQueue>()
            .expect("debug");
        debug.line(Vec3::ZERO, Vec3::X, [1.0, 0.0, 0.0, 1.0]);
        debug.set_enabled_layers(RenderLayer::EDITOR.into());
        debug.set_enabled(false);
    }
    {
        let rig = app
            .resources_mut()
            .get_mut::<FollowCameraRig>()
            .expect("follow rig");
        rig.trigger_shake_preset(ShakePreset::Ultimate);
        rig.update(
            CameraTarget {
                focus: Vec3::new(12.0, 3.0, -4.0),
                offset: Vec3::new(1.0, 10.0, 10.0),
                shake_intensity: 1.0,
            },
            0.1,
        );
    }
    {
        let arm = app
            .resources_mut()
            .get_mut::<SpringArmState>()
            .expect("arm");
        let _ = arm.resolve(
            Vec3::ZERO,
            Vec3::Z,
            1.0 / 60.0,
            &FixedHitObstacle(Some(1.5)),
        );
    }
    {
        let lock_rig = app
            .resources_mut()
            .get_mut::<TargetLockCameraRig>()
            .expect("lock rig");
        lock_rig.set_locked_target(Some(Vec3::new(5.0, 8.0, -5.0)));
        lock_rig.add_shake(1.2);
        let _ = lock_rig.update(Vec3::new(4.0, 1.0, 2.0), 0.1, &FixedHitObstacle(Some(1.8)));
    }

    app.step_fixed_ticks(1);

    // 确认退出 PIE 前存在试玩态残留
    assert_eq!(
        app.resources()
            .get::<RetainedRenderWorld>()
            .expect("retained")
            .len(),
        1
    );
    assert!(
        app.resources()
            .get::<ExtractedCameras>()
            .expect("cams")
            .primary
            .is_some()
    );
    assert_eq!(
        app.resources()
            .get::<DebugWireframeQueue>()
            .expect("debug")
            .line_count(),
        1
    );

    // 执行 PIE 重置
    reset_render_resources_for_pie(app.resources_mut());

    // 断言全量零残留
    let retained = app
        .resources()
        .get::<RetainedRenderWorld>()
        .expect("retained");
    assert!(retained.is_empty());
    assert_eq!(retained.instances_revision(), 0);
    assert_eq!(retained.last_stats(), &RenderExtractStats::default());

    let palette = app.resources().get::<SkinMatrixPalette>().expect("palette");
    assert!(palette.is_empty());
    assert_eq!(palette.revision(), 0);

    let cams = app.resources().get::<ExtractedCameras>().expect("cams");
    assert!(cams.primary.is_none());
    assert!(cams.secondary.is_empty());

    let debug = app.resources().get::<DebugWireframeQueue>().expect("debug");
    assert!(debug.is_empty());
    assert!(debug.is_enabled());
    assert_eq!(debug.enabled_layers(), RenderLayerMask::ALL);

    let policy = app.resources().get::<VisibilityPolicy>().expect("policy");
    assert_eq!(policy, &VisibilityPolicy::new());
    assert_eq!(policy.revision(), 0);
    assert!(policy.global_visible());
    assert_eq!(policy.enabled_layers(), RenderLayer::ALL);
    assert!(!policy.is_group_hidden(42));

    let diag = app
        .resources()
        .get::<RenderDiagnosticsResource>()
        .expect("diag");
    assert_eq!(diag.revision(), 0);

    let rig = app
        .resources()
        .get::<FollowCameraRig>()
        .expect("follow rig");
    assert_eq!(rig.focus(), Vec3::ZERO);
    assert_eq!(rig.offset(), rig.config().default_offset);
    assert_eq!(rig.shake_intensity(), 0.0);

    let arm = app.resources().get::<SpringArmState>().expect("arm");
    assert!((arm.arm_ratio() - 1.0).abs() < 1e-6);

    let lock_rig = app
        .resources()
        .get::<TargetLockCameraRig>()
        .expect("lock rig");
    assert_eq!(lock_rig.focus(), Vec3::ZERO);
    assert!(lock_rig.locked_target().is_none());
    assert_eq!(lock_rig.shake_intensity(), 0.0);
    assert!((lock_rig.arm_ratio() - 1.0).abs() < 1e-6);
}

#[test]
fn m3_render_manifest_forbids_physics_nav_wgpu_and_naga_dependencies() {
    let crate_root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let manifest = fs::read_to_string(crate_root.join("Cargo.toml")).expect("read Cargo.toml");

    for forbidden_dep in [
        "unbound-engine-physics",
        "rapier3d",
        "unbound-engine-nav",
        "wgpu",
        "naga",
    ] {
        assert!(
            !manifest.contains(forbidden_dep),
            "unbound-engine-render Cargo.toml must not depend on {forbidden_dep}"
        );
    }
}

#[test]
fn m3_debug_wireframe_capsule_arrow_polygon_primitives_and_pie_reset() {
    let mut queue = DebugWireframeQueue::new();

    queue.capsule_wireframe(Vec3::new(0.0, 1.0, 0.0), 0.5, 0.35, [0.2, 0.9, 0.4, 1.0]);
    let after_capsule = queue.vertices().len();
    assert!(after_capsule > 0);
    assert_eq!(after_capsule % 2, 0);

    queue.arrow(
        Vec3::new(0.0, 0.2, 0.0),
        Vec3::new(2.0, 0.2, 1.0),
        0.4,
        [1.0, 0.8, 0.1, 1.0],
    );
    let after_arrow = queue.vertices().len();
    assert!(after_arrow > after_capsule);
    assert_eq!(after_arrow % 2, 0);

    let poly = [
        Vec3::new(-2.0, 0.0, -2.0),
        Vec3::new(2.0, 0.0, -2.0),
        Vec3::new(2.0, 0.0, 2.0),
        Vec3::new(-2.0, 0.0, 2.0),
    ];
    queue.polygon_outline(&poly, [0.1, 0.7, 1.0, 1.0]);
    let after_poly = queue.vertices().len();
    assert_eq!(after_poly - after_arrow, 8);
    assert_eq!(after_poly % 2, 0);

    for v in queue.vertices() {
        assert!(v.position.iter().all(|c| c.is_finite()));
        assert!(v.color.iter().all(|c| c.is_finite()));
    }

    // Invalid or non-finite inputs must be ignored without appending vertices.
    let valid_count = queue.vertices().len();
    queue.capsule_wireframe(Vec3::new(f32::NAN, 0.0, 0.0), 0.5, 0.3, [1.0; 4]);
    queue.capsule_wireframe(Vec3::ZERO, -0.1, 0.3, [1.0; 4]);
    queue.capsule_wireframe(Vec3::ZERO, 0.5, 0.0, [1.0; 4]);
    queue.arrow(Vec3::ZERO, Vec3::ZERO, 0.3, [1.0; 4]);
    queue.arrow(
        Vec3::ZERO,
        Vec3::new(f32::INFINITY, 0.0, 0.0),
        0.3,
        [1.0; 4],
    );
    queue.polygon_outline(&[Vec3::ZERO], [1.0; 4]);
    queue.polygon_outline(&[Vec3::ZERO, Vec3::new(0.0, f32::NAN, 0.0)], [1.0; 4]);
    assert_eq!(queue.vertices().len(), valid_count);

    // Layer mask excluding RenderLayer::DEBUG must reject all three primitives.
    queue.set_enabled_layers(RenderLayer::EDITOR.into());
    queue.capsule_wireframe(Vec3::ZERO, 0.5, 0.3, [1.0; 4]);
    queue.arrow(Vec3::ZERO, Vec3::X, 0.2, [1.0; 4]);
    queue.polygon_outline(&poly, [1.0; 4]);
    assert_eq!(queue.vertices().len(), valid_count);

    // Disabling the queue must reject all submissions with zero vertices written.
    queue.set_enabled_layers(RenderLayerMask::ALL);
    queue.set_enabled(false);
    queue.capsule_wireframe(Vec3::ZERO, 0.5, 0.3, [1.0; 4]);
    queue.arrow(Vec3::ZERO, Vec3::X, 0.2, [1.0; 4]);
    queue.polygon_outline(&poly, [1.0; 4]);
    assert_eq!(queue.vertices().len(), valid_count);

    // Reset must completely clear vertices and restore enabled state and layers.
    queue.reset();
    assert!(queue.is_empty());
    assert_eq!(queue.line_count(), 0);
    assert!(queue.is_enabled());
    assert_eq!(queue.enabled_layers(), RenderLayerMask::ALL);
}

#[test]
fn m3_offscreen_qa_compare_rgba_frames_and_reference_wireframe_synthesis() {
    let default_contract = KeyframeSampleContract::default();
    assert_eq!(default_contract.interpolation_alpha, 0.0);
    assert!(default_contract.validate().is_ok());

    let bg = [16, 20, 28, 255];
    let expected = RgbaFrameBuffer::new_filled(10, 10, bg).expect("expected frame");
    let same = expected.clone();

    let identical_report =
        compare_rgba_frames(&expected, &same, FrameDiffConfig::strict()).expect("identical diff");
    assert_eq!(identical_report.total_pixels, 100);
    assert_eq!(identical_report.diff_pixels, 0);
    assert_eq!(identical_report.diff_ratio, 0.0);
    assert_eq!(identical_report.max_channel_delta, 0);
    assert!(identical_report.passed);

    // Small perturbation within channel_tolerance must pass with zero diff pixels.
    let mut within_tol = expected.clone();
    assert!(within_tol.set_pixel(3, 4, [18, 22, 26, 255]));
    assert_eq!(within_tol.get_pixel(3, 4), Some([18, 22, 26, 255]));
    let tol_report = compare_rgba_frames(&expected, &within_tol, FrameDiffConfig::new(4, 0.0))
        .expect("within tolerance diff");
    assert_eq!(tol_report.diff_pixels, 0);
    assert_eq!(tol_report.max_channel_delta, 2);
    assert!(tol_report.passed);

    // Perturbation exceeding channel_tolerance must report exact diff_ratio and fail when above max_diff_ratio.
    let mut perturbed = expected.clone();
    for x in 0..5_u32 {
        assert!(perturbed.set_pixel(x, 0, [100, 20, 28, 255]));
    }
    let fail_report = compare_rgba_frames(&expected, &perturbed, FrameDiffConfig::new(4, 0.02))
        .expect("exceeding tolerance diff");
    assert_eq!(fail_report.total_pixels, 100);
    assert_eq!(fail_report.diff_pixels, 5);
    assert!((fail_report.diff_ratio - 0.05).abs() < 1e-6);
    assert_eq!(fail_report.max_channel_delta, 84);
    assert!(!fail_report.passed);

    // Dimension mismatch must return an explicit RenderError.
    let mismatched = RgbaFrameBuffer::new_filled(8, 10, bg).expect("mismatched frame");
    let err = compare_rgba_frames(&expected, &mismatched, FrameDiffConfig::default())
        .expect_err("dimension mismatch must error");
    assert_eq!(
        err,
        RenderError::DimensionMismatch {
            expected: (10, 10),
            actual: (8, 10),
        }
    );

    // Deterministic software wireframe reference synthesis must produce non-empty repeatable frames.
    let mut queue = DebugWireframeQueue::new();
    queue.capsule_wireframe(Vec3::new(0.0, 1.0, 0.0), 0.6, 0.4, [0.2, 1.0, 0.4, 1.0]);
    queue.arrow(
        Vec3::ZERO,
        Vec3::new(2.0, 1.0, 0.0),
        0.4,
        [1.0, 0.7, 0.1, 1.0],
    );
    queue.polygon_outline(
        &[
            Vec3::new(-2.0, 0.0, -2.0),
            Vec3::new(2.0, 0.0, -2.0),
            Vec3::new(2.0, 0.0, 2.0),
            Vec3::new(-2.0, 0.0, 2.0),
        ],
        [0.2, 0.7, 1.0, 1.0],
    );

    let rig = FollowCameraRig::default();
    let cam = rig.camera_state();
    let contract = KeyframeSampleContract::new(120, 160, 90);
    let frame_a =
        render_debug_queue_reference_frame(contract, &cam, &queue, bg).expect("reference frame a");
    let frame_b =
        render_debug_queue_reference_frame(contract, &cam, &queue, bg).expect("reference frame b");

    assert!(frame_a.is_non_empty(bg));
    assert!(frame_a.non_empty_pixel_ratio(bg) > 0.0);
    assert_eq!(frame_a.fnv1a_64_hash(), frame_b.fnv1a_64_hash());
    assert_eq!(frame_a.digest_hex(), frame_b.digest_hex());
    let synth_report = compare_rgba_frames(&frame_a, &frame_b, FrameDiffConfig::strict())
        .expect("synth strict diff");
    assert!(synth_report.passed);
    assert_eq!(synth_report.diff_pixels, 0);
}

#[test]
fn frustum_planes_cull_spheres_and_aabbs_accurately_and_guard_non_finite_inputs() {
    // Right-handed [0, 1] depth perspective looking down -Z from origin.
    // With 90 deg vertical FOV and aspect 1.0, at depth d along -Z the frustum spans [-d, +d].
    let view = Mat4::IDENTITY;
    let near = 1.0_f32;
    let far = 100.0_f32;
    let r = far / (near - far);
    let proj = Mat4::from_cols(
        Vec4::new(1.0, 0.0, 0.0, 0.0),
        Vec4::new(0.0, 1.0, 0.0, 0.0),
        Vec4::new(0.0, 0.0, r, -1.0),
        Vec4::new(0.0, 0.0, r * near, 0.0),
    );
    let frustum = FrustumPlanes::from_view_proj(proj * view);
    assert!(frustum.is_valid());

    // Every extracted plane normal must be unit-normalized.
    for plane in frustum.planes() {
        let normal_len = (plane.x * plane.x + plane.y * plane.y + plane.z * plane.z).sqrt();
        assert!((normal_len - 1.0).abs() < 1e-5, "normal_len = {normal_len}");
    }

    // Center point and sphere well inside frustum.
    assert!(frustum.contains_point(Vec3::new(0.0, 0.0, -10.0)));
    assert!(frustum.intersects_sphere(Vec3::new(0.0, 0.0, -10.0), 1.0));

    // Spheres outside each of the 6 clip planes.
    assert!(!frustum.intersects_sphere(Vec3::new(-12.0, 0.0, -10.0), 0.5)); // Left
    assert!(!frustum.intersects_sphere(Vec3::new(12.0, 0.0, -10.0), 0.5)); // Right
    assert!(!frustum.intersects_sphere(Vec3::new(0.0, -12.0, -10.0), 0.5)); // Bottom
    assert!(!frustum.intersects_sphere(Vec3::new(0.0, 12.0, -10.0), 0.5)); // Top
    assert!(!frustum.intersects_sphere(Vec3::new(0.0, 0.0, -0.2), 0.5)); // Near
    assert!(!frustum.intersects_sphere(Vec3::new(0.0, 0.0, -102.0), 1.0)); // Far
    assert!(!frustum.intersects_sphere(Vec3::new(0.0, 0.0, 5.0), 1.0)); // Behind camera

    // Boundary-straddling sphere at right plane (at z = -10, right edge is x = +10).
    assert!(frustum.intersects_sphere(Vec3::new(10.5, 0.0, -10.0), 1.0));
    assert!(frustum.intersects_sphere(Vec3::new(0.0, 0.0, -0.8), 0.5)); // Straddling near
    assert!(frustum.intersects_sphere(Vec3::new(0.0, 0.0, -100.4), 0.6)); // Straddling far

    // AABB inside, straddling boundary, and outside.
    assert!(frustum.intersects_aabb(Aabb::new([-1.0, -1.0, -12.0], [1.0, 1.0, -8.0])));
    assert!(frustum.intersects_aabb(Aabb::new([9.5, -1.0, -10.5], [15.0, 1.0, -9.5])));
    assert!(!frustum.intersects_aabb(Aabb::new([12.0, -1.0, -10.5], [15.0, 1.0, -9.5])));
    assert!(!frustum.intersects_aabb(Aabb::new([-1.0, -1.0, -0.5], [1.0, 1.0, -0.1])));
    assert!(!frustum.intersects_aabb(Aabb::new([-1.0, -1.0, -105.0], [1.0, 1.0, -101.0])));

    // Orthographic right-handed [0, 1] depth frustum check.
    let ortho_near = 1.0_f32;
    let ortho_far = 50.0_f32;
    let rcp_z = 1.0 / (ortho_near - ortho_far);
    let ortho = Mat4::from_cols(
        Vec4::new(1.0 / 5.0, 0.0, 0.0, 0.0),
        Vec4::new(0.0, 1.0 / 5.0, 0.0, 0.0),
        Vec4::new(0.0, 0.0, rcp_z, 0.0),
        Vec4::new(0.0, 0.0, ortho_near * rcp_z, 1.0),
    );
    let ortho_frustum = FrustumPlanes::from_view_proj(ortho * view);
    assert!(ortho_frustum.is_valid());
    assert!(ortho_frustum.intersects_aabb(Aabb::new([-4.0, -4.0, -25.0], [4.0, 4.0, -20.0])));
    assert!(!ortho_frustum.intersects_aabb(Aabb::new([6.0, -1.0, -25.0], [8.0, 1.0, -20.0])));

    // Non-finite inputs and degenerate matrices must be safely rejected.
    assert!(!frustum.intersects_sphere(Vec3::new(f32::NAN, 0.0, -10.0), 1.0));
    assert!(!frustum.intersects_sphere(Vec3::new(0.0, 0.0, -10.0), -0.5));
    assert!(!frustum.intersects_sphere(Vec3::new(0.0, 0.0, -10.0), f32::INFINITY));
    assert!(!frustum.intersects_aabb(Aabb::new([f32::NAN, -1.0, -10.0], [1.0, 1.0, -8.0])));

    let invalid_zero = FrustumPlanes::from_view_proj(Mat4::ZERO);
    assert!(!invalid_zero.is_valid());
    assert!(!invalid_zero.intersects_sphere(Vec3::new(0.0, 0.0, -10.0), 1.0));
    assert!(!invalid_zero.intersects_aabb(Aabb::new([-1.0, -1.0, -12.0], [1.0, 1.0, -8.0])));

    let invalid_nan = FrustumPlanes::from_view_proj(Mat4::from_cols_array(&[f32::NAN; 16]));
    assert!(!invalid_nan.is_valid());
    assert!(!invalid_nan.contains_point(Vec3::new(0.0, 0.0, -10.0)));
}

#[test]
fn camera_trauma_shake_is_bit_exact_decays_to_zero_and_resets_cleanly_for_pie() {
    let config = CameraTraumaShakeConfig {
        decay_per_sec: 2.0,
        max_offset: Vec3::new(0.5, 0.4, 0.25),
        max_roll_rad: 0.1,
        base_frequency_hz: 12.0,
    };

    let run_trace = |shake: &mut CameraTraumaShake| -> Vec<CameraShakeSample> {
        shake.add_trauma(0.8);
        let mut samples = Vec::new();
        for _ in 0..40 {
            samples.push(shake.step(1.0 / 60.0));
        }
        samples
    };

    // Dual-run bit-exact determinism without any wall-clock dependency.
    let mut run_a = CameraTraumaShake::new(config);
    let mut run_b = CameraTraumaShake::new(config);
    let trace_a = run_trace(&mut run_a);
    let trace_b = run_trace(&mut run_b);

    assert_eq!(trace_a.len(), trace_b.len());
    for (a, b) in trace_a.iter().zip(trace_b.iter()) {
        assert_eq!(a.offset.x.to_bits(), b.offset.x.to_bits());
        assert_eq!(a.offset.y.to_bits(), b.offset.y.to_bits());
        assert_eq!(a.offset.z.to_bits(), b.offset.z.to_bits());
        assert_eq!(a.roll_rad.to_bits(), b.roll_rad.to_bits());
    }

    // First active samples must produce bounded non-zero displacement and roll.
    assert!(
        trace_a
            .iter()
            .take(10)
            .any(|s| s.offset.length_squared() > 0.0)
    );
    assert!(trace_a.iter().take(10).any(|s| s.roll_rad.abs() > 0.0));
    for s in &trace_a {
        assert!(s.offset.x.abs() <= config.max_offset.x + 1e-6);
        assert!(s.offset.y.abs() <= config.max_offset.y + 1e-6);
        assert!(s.offset.z.abs() <= config.max_offset.z + 1e-6);
        assert!(s.roll_rad.abs() <= config.max_roll_rad + 1e-6);
    }

    // Trauma 0.8 decays at 2.0/s -> reaches exact 0.0 after 0.4s (24 ticks at 60 Hz).
    assert_eq!(run_a.trauma(), 0.0);
    assert!(!run_a.is_active());
    assert_eq!(run_a.offset(), Vec3::ZERO);
    assert_eq!(run_a.roll_rad(), 0.0);
    assert_eq!(trace_a.last().copied(), Some(CameraShakeSample::default()));

    // Non-finite inputs must never corrupt state.
    run_a.add_trauma(f32::NAN);
    run_a.add_trauma(f32::INFINITY);
    run_a.add_trauma(-0.5);
    assert_eq!(run_a.trauma(), 0.0);
    let bad_dt = run_a.step(f32::NAN);
    assert_eq!(bad_dt, CameraShakeSample::default());

    // PIE reset must clear trauma, phase, and cached sample so a replay matches bit-for-bit.
    run_a.add_trauma(0.95);
    let _ = run_a.step(1.0 / 60.0);
    assert!(run_a.is_active());
    assert!(run_a.phase() > 0.0);

    run_a.reset_for_pie();
    assert_eq!(run_a.trauma(), 0.0);
    assert_eq!(run_a.phase(), 0.0);
    assert_eq!(run_a.last_sample(), CameraShakeSample::default());

    let replay_after_pie = run_trace(&mut run_a);
    for (orig, replay) in trace_b.iter().zip(replay_after_pie.iter()) {
        assert_eq!(orig.offset.x.to_bits(), replay.offset.x.to_bits());
        assert_eq!(orig.offset.y.to_bits(), replay.offset.y.to_bits());
        assert_eq!(orig.offset.z.to_bits(), replay.offset.z.to_bits());
        assert_eq!(orig.roll_rad.to_bits(), replay.roll_rad.to_bits());
    }

    // EngineApp PIE resource reset integration must also zero CameraTraumaShake.
    let mut app = EngineApp::new();
    let mut res_shake = CameraTraumaShake::new(config);
    res_shake.add_trauma(0.75);
    let _ = res_shake.step(1.0 / 60.0);
    app.insert_resource(res_shake);
    reset_render_resources_for_pie(app.resources_mut());
    let cleared = app
        .resources()
        .get::<CameraTraumaShake>()
        .expect("trauma shake resource");
    assert_eq!(cleared.trauma(), 0.0);
    assert_eq!(cleared.phase(), 0.0);
    assert_eq!(cleared.last_sample(), CameraShakeSample::default());
}

#[test]
fn lod_hysteresis_selector_prevents_boundary_flicker_and_handles_jumps() {
    // Thresholds: 10m, 25m, 60m with 10% symmetric hysteresis band.
    // Boundary 0<->1: coarsen at >= 11.0m, refine at < 9.0m.
    // Boundary 1<->2: coarsen at >= 27.5m, refine at < 22.5m.
    // Boundary 2<->3: coarsen at >= 66.0m, refine at < 54.0m.
    let selector = LodHysteresisSelector::new(vec![60.0, 10.0, -5.0, f32::NAN, 25.0, 10.0], 0.10);
    assert_eq!(selector.thresholds(), &[10.0, 25.0, 60.0]);
    assert_eq!(selector.lod_count(), 4);
    assert_eq!(selector.max_lod(), 3);

    // Initial selection without hysteresis.
    assert_eq!(selector.select_initial(5.0), 0);
    assert_eq!(selector.select_initial(10.0), 1);
    assert_eq!(selector.select_initial(30.0), 2);
    assert_eq!(selector.select_initial(80.0), 3);

    // Start at LOD 0 and oscillate around the 10.0m boundary within [9.0, 11.0): zero switches.
    let mut lod = 0;
    let boundary_jitter = [9.5, 10.2, 9.8, 10.9, 9.1, 10.5, 10.0, 9.05, 10.95];
    for &dist in &boundary_jitter {
        lod = selector.select(lod, dist);
        assert_eq!(lod, 0, "unexpected flicker at dist={dist}");
    }

    // Cross the upper hysteresis edge (>= 11.0m) -> transitions once to LOD 1.
    lod = selector.select(lod, 11.0);
    assert_eq!(lod, 1);

    // Oscillating back and forth across 10.0m within [9.0, 11.0) must stay stably at LOD 1.
    for &dist in &boundary_jitter {
        lod = selector.select(lod, dist);
        assert_eq!(lod, 1, "unexpected flicker after coarsen at dist={dist}");
    }

    // Cross the lower hysteresis edge (< 9.0m) -> transitions cleanly back to LOD 0.
    lod = selector.select(lod, 8.99);
    assert_eq!(lod, 0);

    // Single-call multi-level jump (camera cut / teleport) from LOD 0 -> LOD 3 and back.
    assert_eq!(selector.select(0, 70.0), 3);
    assert_eq!(selector.select(3, 5.0), 0);

    // Non-finite distances safely preserve current LOD; out-of-range LOD clamps cleanly.
    assert_eq!(selector.select(2, f32::NAN), 2);
    assert_eq!(selector.select(2, f32::INFINITY), 2);
    assert_eq!(selector.select(99, 100.0), 3);

    // Empty thresholds always yield LOD 0.
    let single_lod = LodHysteresisSelector::new(Vec::new(), 0.15);
    assert_eq!(single_lod.lod_count(), 1);
    assert_eq!(single_lod.select_or_init(None, 50.0), 0);
    assert_eq!(single_lod.select(0, 500.0), 0);
}
fn make_look_at_rh(eye: Vec3, target: Vec3, up: Vec3) -> Mat4 {
    let f = (target - eye).normalize();
    let s = f.cross(up).normalize();
    let u = s.cross(f);
    Mat4::from_cols(
        Vec4::new(s.x, u.x, -f.x, 0.0),
        Vec4::new(s.y, u.y, -f.y, 0.0),
        Vec4::new(s.z, u.z, -f.z, 0.0),
        Vec4::new(-s.dot(eye), -u.dot(eye), f.dot(eye), 1.0),
    )
}

fn make_rh_zo_perspective(fov_y_rad: f32, aspect: f32, near: f32, far: f32) -> Mat4 {
    let f = 1.0 / (fov_y_rad * 0.5).tan();
    let r = far / (near - far);
    Mat4::from_cols(
        Vec4::new(f / aspect, 0.0, 0.0, 0.0),
        Vec4::new(0.0, f, 0.0, 0.0),
        Vec4::new(0.0, 0.0, r, -1.0),
        Vec4::new(0.0, 0.0, r * near, 0.0),
    )
}

#[test]
fn csm_practical_splits_texel_snapping_stability_and_degenerate_guards() {
    // 1. Practical Split Scheme monotonicity & lambda interpolation invariants.
    let splits_uni = compute_practical_splits(0.1, 120.0, 4, 0.0);
    let splits_prac = compute_practical_splits(0.1, 120.0, 4, 0.75);
    let splits_log = compute_practical_splits(0.1, 120.0, 4, 1.0);

    for splits in [&splits_uni, &splits_prac, &splits_log] {
        assert_eq!(splits.len(), 5);
        assert!((splits[0] - 0.1).abs() < 1e-5);
        assert!((splits[4] - 120.0).abs() < 1e-4);
        for w in splits.windows(2) {
            assert!(w[0].is_finite() && w[1].is_finite());
            assert!(w[1] > w[0], "splits must strictly increase: {splits:?}");
        }
    }
    for i in 1..4 {
        assert!(
            splits_log[i] < splits_prac[i] && splits_prac[i] < splits_uni[i],
            "expected log < practical < uniform at split {i}: log={}, prac={}, uni={}",
            splits_log[i],
            splits_prac[i],
            splits_uni[i]
        );
    }

    // Cascade count clamping [1, MAX_SHADOW_CASCADES].
    assert_eq!(compute_practical_splits(0.1, 100.0, 0, 0.75).len(), 2);
    assert_eq!(
        compute_practical_splits(0.1, 100.0, 99, 0.75).len(),
        MAX_SHADOW_CASCADES + 1
    );

    // 2. Texel-snapping anti-swimming stability under arbitrary camera translation.
    let cfg = CsmConfig::default()
        .with_cascade_count(4)
        .with_lambda(0.75)
        .with_resolution(2048)
        .with_max_shadow_distance(120.0)
        .with_stabilize_texels(true);
    let light_dir = Vec3::new(-0.4, -0.85, -0.35).normalize();
    let base_cam = CsmCameraInput::perspective(
        Vec3::new(0.0, 6.0, 12.0),
        Vec3::new(0.0, -0.25, -1.0).normalize(),
        Vec3::Y,
        std::f32::consts::FRAC_PI_4,
        16.0 / 9.0,
        0.1,
        200.0,
    );

    let baseline = CsmCascadeSet::compute(base_cam, light_dir, cfg);
    assert_eq!(baseline.cascades().len(), 4);
    assert!(baseline.all_finite());
    assert_eq!(baseline.cascade_for_view_depth(0.05), None);
    assert_eq!(baseline.cascade_for_view_depth(0.5), Some(0));
    assert_eq!(baseline.cascade_for_view_depth(119.5), Some(3));
    assert_eq!(baseline.cascade_for_view_depth(150.0), None);

    // Every cascade's frustum must be valid and contain its own bounding center.
    for cascade in baseline.cascades() {
        assert!(cascade.frustum.is_valid());
        assert!(cascade.frustum.contains_point(cascade.bounding_center));
    }

    let landmarks = [
        Vec3::new(0.0, 0.0, 0.0),
        Vec3::new(4.25, 1.5, -8.75),
        Vec3::new(-12.3, 0.5, -24.1),
        Vec3::new(18.0, 3.0, -60.0),
    ];

    let base_fracs: Vec<Vec<[f32; 2]>> = baseline
        .cascades()
        .iter()
        .map(|c| {
            landmarks
                .iter()
                .map(|&p| {
                    let uv = c.project_world_to_texel(p, cfg.shadow_map_resolution);
                    [uv[0] - uv[0].floor(), uv[1] - uv[1].floor()]
                })
                .collect()
        })
        .collect();

    // Translate camera across 24 sub-texel and multi-texel offsets without rotating.
    for step in 1..=24_u32 {
        let s = step as f32;
        let offset = Vec3::new(s * 0.137, (s * 0.29).sin() * 0.41, -s * 0.193);
        let moved_cam = CsmCameraInput {
            position: base_cam.position + offset,
            ..base_cam
        };
        let moved = CsmCascadeSet::compute(moved_cam, light_dir, cfg);
        assert!(moved.all_finite());

        for (ci, cascade) in moved.cascades().iter().enumerate() {
            assert_eq!(
                cascade.texel_world_size.to_bits(),
                baseline.cascades()[ci].texel_world_size.to_bits(),
                "cascade {ci} texel_world_size drifted on translation step {step}"
            );
            for (li, &p) in landmarks.iter().enumerate() {
                let uv = cascade.project_world_to_texel(p, cfg.shadow_map_resolution);
                let frac_u = uv[0] - uv[0].floor();
                let frac_v = uv[1] - uv[1].floor();
                let mut du = (frac_u - base_fracs[ci][li][0]).abs();
                let mut dv = (frac_v - base_fracs[ci][li][1]).abs();
                if du > 0.5 {
                    du = 1.0 - du;
                }
                if dv > 0.5 {
                    dv = 1.0 - dv;
                }
                assert!(
                    du < 1e-3 && dv < 1e-3,
                    "shadow texel swimming detected at cascade={ci} landmark={li} step={step}: du={du}, dv={dv}"
                );
            }
        }
    }

    // 3. Dual-run bit-exact determinism.
    let run_a = CsmCascadeSet::compute(base_cam, light_dir, cfg);
    let run_b = CsmCascadeSet::compute(base_cam, light_dir, cfg);
    assert_eq!(run_a.state_hash(), run_b.state_hash());
    for (ca, cb) in run_a.cascades().iter().zip(run_b.cascades().iter()) {
        for (ea, eb) in ca
            .view_proj
            .to_cols_array()
            .iter()
            .zip(cb.view_proj.to_cols_array().iter())
        {
            assert_eq!(ea.to_bits(), eb.to_bits());
        }
    }

    // 4. Degenerate camera, inverted/zero near-far, collinear up, zero/NaN light, and ortho CameraState guards.
    let degenerate_cases = [
        (
            CsmCameraInput::perspective(
                Vec3::new(f32::NAN, f32::INFINITY, f32::NEG_INFINITY),
                Vec3::ZERO,
                Vec3::ZERO,
                f32::NAN,
                -2.0,
                -10.0,
                -5.0,
            ),
            Vec3::ZERO,
            CsmConfig {
                cascade_count: 0,
                lambda: f32::NAN,
                shadow_map_resolution: 0,
                max_shadow_distance: f32::NEG_INFINITY,
                z_extension_back: -50.0,
                stabilize_texels: true,
            },
        ),
        (
            // Inverted near > far and looking straight down (forward collinear with Vec3::Y).
            CsmCameraInput::perspective(
                Vec3::new(5.0, 20.0, 5.0),
                Vec3::new(0.0, -1.0, 0.0),
                Vec3::Y,
                0.0,
                0.0,
                100.0,
                1.0,
            ),
            Vec3::new(0.0, -1.0, 0.0),
            CsmConfig::default(),
        ),
        (
            // Orthographic CameraState with coincident position == target.
            CsmCameraInput::from_camera_state(
                &CameraState {
                    position: [1.0, 2.0, 3.0],
                    target: [1.0, 2.0, 3.0],
                    up: [0.0, 1.0, 0.0],
                    near: 0.0,
                    far: 0.0,
                    projection: CameraProjection::Orthographic { half_height: 15.0 },
                },
                1.5,
            ),
            Vec3::new(f32::NAN, -1.0, 0.0),
            CsmConfig::default().with_cascade_count(3),
        ),
    ];

    for (case_idx, (cam, light, csm_cfg)) in degenerate_cases.into_iter().enumerate() {
        let set = CsmCascadeSet::compute(cam, light, csm_cfg);
        assert!(
            set.all_finite(),
            "degenerate CSM case {case_idx} produced non-finite or invalid cascades"
        );
        for c in set.cascades() {
            assert!(c.view.is_finite());
            assert!(c.proj.is_finite());
            assert!(c.view_proj.is_finite());
            assert!(c.frustum.is_valid());
        }
    }
}

#[test]
fn draw_sort_key_and_1000_instance_cull_lod_batch_pipeline_bit_exact_determinism() {
    // 1. DrawSortKey ordering contract: Opaque < AlphaTest < Transparent.
    let opaque_pipe0_near =
        DrawSortKey::encode(RenderPassBucket::Opaque, 0, 10, MeshId::new(1), 0, 100);
    let opaque_pipe0_far =
        DrawSortKey::encode(RenderPassBucket::Opaque, 0, 10, MeshId::new(1), 0, 500);
    let opaque_pipe1 = DrawSortKey::encode(RenderPassBucket::Opaque, 1, 0, MeshId::new(1), 0, 10);
    let alpha_test = DrawSortKey::encode(RenderPassBucket::AlphaTest, 0, 0, MeshId::new(1), 0, 10);
    let trans_far =
        DrawSortKey::encode(RenderPassBucket::Transparent, 5, 20, MeshId::new(9), 0, 900);
    let trans_near =
        DrawSortKey::encode(RenderPassBucket::Transparent, 0, 0, MeshId::new(1), 0, 100);

    // Opaque sorts state-first, then front-to-back.
    assert!(opaque_pipe0_near < opaque_pipe0_far);
    assert!(opaque_pipe0_far < opaque_pipe1);
    assert!(opaque_pipe1 < alpha_test);
    assert!(alpha_test < trans_far);
    // Transparent sorts strictly back-to-front even if nearer item has lower pipeline/material ID.
    assert!(trans_far < trans_near);
    assert_eq!(opaque_pipe0_near.pass_bucket(), RenderPassBucket::Opaque);
    assert_eq!(alpha_test.pass_bucket(), RenderPassBucket::AlphaTest);
    assert_eq!(trans_near.pass_bucket(), RenderPassBucket::Transparent);
    assert_eq!(DrawSortKey::quantize_depth_u16(f32::NAN, 100.0), 0);
    assert_eq!(DrawSortKey::quantize_depth_u16(-5.0, 100.0), 0);
    assert_eq!(DrawSortKey::quantize_depth_u16(200.0, 100.0), u16::MAX);

    // 2. Build 1,200-instance scene (mix of visible/culled/hidden/invalid, opaque/alpha-test/transparent).
    let mut candidates = Vec::with_capacity(1200);
    for i in 0..1200_u32 {
        let lod_meshes = [
            MeshId::new(10 + (i % 4)),
            MeshId::new(20 + (i % 4)),
            MeshId::new(30 + (i % 4)),
            MeshId::new(40 + (i % 4)),
        ];
        let bucket = match i % 10 {
            0..=6 => RenderPassBucket::Opaque,
            7..=8 => RenderPassBucket::AlphaTest,
            _ => RenderPassBucket::Transparent,
        };
        let pipeline_id = (i % 3) as u16;
        let material_id = (i % 7) as u16;

        // Place ~850 instances inside the frustum along -Z, ~250 behind/outside, ~50 hidden, ~50 NaN AABB.
        let (aabb, visible, layer) = if i >= 1150 {
            (
                Aabb::new([f32::NAN, 0.0, -10.0], [1.0, 1.0, -9.0]),
                true,
                RenderLayer::DEFAULT,
            )
        } else if i >= 1100 {
            (
                Aabb::new([-0.5, -0.5, -15.0], [0.5, 0.5, -14.0]),
                false,
                RenderLayer::DEFAULT,
            )
        } else if i >= 850 {
            // Behind camera (+Z) -> frustum culled.
            let z = 10.0 + (i - 850) as f32 * 0.5;
            (
                Aabb::new([-0.5, -0.5, z - 0.5], [0.5, 0.5, z + 0.5]),
                true,
                RenderLayer::DEFAULT,
            )
        } else {
            let depth = 4.0 + (i as f32) * 0.14;
            let spread = (depth * 0.35).min(30.0);
            let x = (((i * 37) % 101) as f32 / 50.0 - 1.0) * spread;
            let y = (((i * 53) % 101) as f32 / 50.0 - 1.0) * (spread * 0.5);
            (
                Aabb::new(
                    [x - 0.4, y - 0.4, -depth - 0.4],
                    [x + 0.4, y + 0.4, -depth + 0.4],
                ),
                true,
                if i % 25 == 0 {
                    RenderLayer::EFFECTS
                } else {
                    RenderLayer::DEFAULT
                },
            )
        };

        candidates.push(
            RenderableInstanceInput::new(i + 1, lod_meshes[0], aabb)
                .with_pass_bucket(bucket)
                .with_pipeline(pipeline_id)
                .with_material(material_id)
                .with_lod_meshes(lod_meshes)
                .with_visible(visible)
                .with_layers(layer.into()),
        );
    }

    // Add a dedicated LOD hysteresis probe at z = -19.5 (near 20.0m threshold with 10% hysteresis -> [18.0, 22.0)).
    let probe_id = 9999_u32;
    let probe_lod_meshes = [
        MeshId::new(100),
        MeshId::new(101),
        MeshId::new(102),
        MeshId::new(103),
    ];
    candidates.push(
        RenderableInstanceInput::new(
            probe_id,
            probe_lod_meshes[0],
            Aabb::new([-0.5, -0.5, -20.0], [0.5, 0.5, -19.0]),
        )
        .with_lod_meshes(probe_lod_meshes),
    );

    let selector = LodHysteresisSelector::new(vec![20.0, 50.0, 95.0], 0.10);
    let proj = make_rh_zo_perspective(std::f32::consts::FRAC_PI_2, 16.0 / 9.0, 0.5, 250.0);

    // Deterministic reversed/permuted copy of the same candidates for input-order invariance test.
    let mut permuted = candidates.clone();
    permuted.reverse();

    let mut pipe_a = RenderBatchPipeline::new(selector.clone(), 250.0);
    let mut pipe_b = RenderBatchPipeline::new(selector, 250.0);

    // Camera Z trajectory: starts at 0.0 (probe dist = 19.5 -> LOD 0), jitters inside [18.0, 22.0)
    // (must stay LOD 0), then pulls back to z = 3.5 (probe dist = 23.0 >= 22.0 -> coarsens to LOD 1).
    let cam_z_steps = [0.0_f32, 1.0, 2.0, 0.5, 2.2, 3.5];

    for (frame_idx, &cam_z) in cam_z_steps.iter().enumerate() {
        let cam_pos = Vec3::new(0.0, 0.0, cam_z);
        let view = make_look_at_rh(cam_pos, cam_pos - Vec3::Z, Vec3::Y);
        let frustum = FrustumPlanes::from_view_proj(proj * view);
        assert!(frustum.is_valid());

        let stats_a =
            pipe_a.process_frame(&frustum, cam_pos, RenderLayer::DEFAULT.into(), &candidates);
        let stats_b =
            pipe_b.process_frame(&frustum, cam_pos, RenderLayer::DEFAULT.into(), &permuted);

        // Bit-exact dual-run equivalence even under reversed input ordering.
        assert_eq!(stats_a, stats_b, "stats mismatch at frame {frame_idx}");
        assert_eq!(
            pipe_a.state_hash(),
            pipe_b.state_hash(),
            "state_hash mismatch at frame {frame_idx}"
        );
        assert_eq!(pipe_a.sorted_items(), pipe_b.sorted_items());
        assert_eq!(pipe_a.batches(), pipe_b.batches());

        // Sanity checks on culling & batching invariants.
        assert_eq!(stats_a.total_candidates, 1201);
        assert!(stats_a.visible_instances > 700);
        assert_eq!(stats_a.culled_by_invalid_bounds, 50);
        assert!(stats_a.culled_by_visibility >= 50);
        assert!(stats_a.culled_by_frustum >= 250);
        assert_eq!(
            stats_a.total_batches,
            stats_a.opaque_batches + stats_a.alpha_test_batches + stats_a.transparent_batches
        );

        // Verify sort order & batch homogeneity.
        let items = pipe_a.sorted_items();
        for w in items.windows(2) {
            assert!(w[0].sort_key <= w[1].sort_key);
        }
        let mut covered = 0usize;
        for batch in pipe_a.batches() {
            assert_eq!(batch.first_item, covered);
            assert!(batch.instance_count > 0);
            for item in &items[batch.first_item..batch.first_item + batch.instance_count] {
                assert_eq!(item.pass_bucket, batch.pass_bucket);
                assert_eq!(item.pipeline_id, batch.pipeline_id);
                assert_eq!(item.material_id, batch.material_id);
                assert_eq!(item.mesh_id, batch.mesh_id);
                assert_eq!(item.lod_level, batch.lod_level);
            }
            covered += batch.instance_count;
        }
        assert_eq!(covered, items.len());

        // Check LOD hysteresis probe stability vs transition.
        let probe_lod = pipe_a.cached_lod(probe_id).expect("probe tracked");
        if frame_idx < 5 {
            assert_eq!(
                probe_lod, 0,
                "probe flickered prematurely at frame {frame_idx} (cam_z={cam_z})"
            );
        } else {
            assert_eq!(probe_lod, 1, "probe failed to coarsen at cam_z={cam_z}");
        }
    }

    // Non-finite camera position and invalid frustum must safely reject all candidates.
    let valid_frustum = FrustumPlanes::from_view_proj(proj);
    let nan_cam_stats = pipe_a.process_frame(
        &valid_frustum,
        Vec3::new(f32::NAN, 0.0, 0.0),
        RenderLayerMask::ALL,
        &candidates,
    );
    assert_eq!(nan_cam_stats.visible_instances, 0);
    assert_eq!(nan_cam_stats.culled_by_invalid_bounds, candidates.len());

    let bad_frustum = FrustumPlanes::invalid();
    let bad_frustum_stats =
        pipe_a.process_frame(&bad_frustum, Vec3::ZERO, RenderLayerMask::ALL, &candidates);
    assert_eq!(bad_frustum_stats.visible_instances, 0);
    assert_eq!(bad_frustum_stats.culled_by_frustum, candidates.len());
}

#[test]
fn pie_reset_clears_csm_batch_pipeline_and_all_render_resources_with_zero_residue() {
    let mut app = EngineApp::new();
    app.add_plugin(RenderExtractPlugin);
    app.insert_resource(ViewportBridge::new(ViewportBridgeConfig::default()));
    app.insert_resource(FollowCameraRig::default());
    app.insert_resource(SpringArmState::default());
    app.insert_resource(TargetLockCameraRig::default());
    app.insert_resource(CameraTraumaShake::default());
    app.insert_resource(CsmCascadeSet::new());
    app.insert_resource(RenderBatchPipeline::default());

    let cam_input = CsmCameraInput::default();
    let light_dir = Vec3::new(-0.3, -0.9, -0.3).normalize();
    let csm_cfg = CsmConfig::default();

    let proj = make_rh_zo_perspective(std::f32::consts::FRAC_PI_4, 16.0 / 9.0, 0.1, 200.0);
    let view = make_look_at_rh(Vec3::new(0.0, 4.0, 10.0), Vec3::ZERO, Vec3::Y);
    let frustum = FrustumPlanes::from_view_proj(proj * view);

    let batch_candidates: Vec<RenderableInstanceInput> = (0..64_u32)
        .map(|i| {
            let x = (i % 8) as f32 - 3.5;
            let z = -((i / 8) as f32) * 2.0 - 2.0;
            RenderableInstanceInput::new(
                i + 1,
                MeshId::new(1 + (i % 3)),
                Aabb::new([x - 0.3, -0.3, z - 0.3], [x + 0.3, 0.3, z + 0.3]),
            )
            .with_material((i % 4) as u16)
        })
        .collect();

    // Record clean baseline hashes before PIE dirties state.
    let baseline_csm_hash = CsmCascadeSet::compute(cam_input, light_dir, csm_cfg).state_hash();
    let mut baseline_pipe = RenderBatchPipeline::default();
    let _ = baseline_pipe.process_frame(
        &frustum,
        Vec3::new(0.0, 4.0, 10.0),
        RenderLayerMask::ALL,
        &batch_candidates,
    );
    let baseline_pipe_hash = baseline_pipe.state_hash();

    // Populate PIE runtime state across all render resources.
    let e = app.world_mut().spawn((
        Transform::from_xyz(1.0, 0.0, -5.0),
        RenderMesh::new(MeshId::new(7)),
    ));
    app.dirty_mut().mark(DirtyDomain::Render, e);
    app.step_fixed_ticks(1);

    {
        let csm = app
            .resources_mut()
            .get_mut::<CsmCascadeSet>()
            .expect("csm resource");
        csm.update(cam_input, light_dir, csm_cfg);
        assert_eq!(csm.cascades().len(), 4);
        assert_eq!(csm.revision(), 1);
    }
    {
        let pipe = app
            .resources_mut()
            .get_mut::<RenderBatchPipeline>()
            .expect("batch pipeline resource");
        let stats = pipe.process_frame(
            &frustum,
            Vec3::new(0.0, 4.0, 10.0),
            RenderLayerMask::ALL,
            &batch_candidates,
        );
        assert!(stats.visible_instances > 0);
        assert!(pipe.lod_cache_len() > 0);
        assert_eq!(pipe.frame_count(), 1);
    }
    {
        let shake = app
            .resources_mut()
            .get_mut::<CameraTraumaShake>()
            .expect("trauma shake");
        shake.add_trauma(0.8);
        let _ = shake.step(1.0 / 60.0);
    }

    // Execute PIE reset and verify strict zero residue.
    reset_render_resources_for_pie(app.resources_mut());

    let csm = app
        .resources()
        .get::<CsmCascadeSet>()
        .expect("csm resource");
    assert!(csm.is_empty());
    assert!(csm.split_depths().is_empty());
    assert_eq!(csm.revision(), 0);

    let pipe = app
        .resources()
        .get::<RenderBatchPipeline>()
        .expect("batch pipeline resource");
    assert!(pipe.sorted_items().is_empty());
    assert!(pipe.batches().is_empty());
    assert_eq!(pipe.lod_cache_len(), 0);
    assert_eq!(pipe.frame_count(), 0);
    assert_eq!(pipe.last_stats(), &BatchPipelineStats::default());

    let retained = app
        .resources()
        .get::<RetainedRenderWorld>()
        .expect("retained");
    assert!(retained.is_empty());
    assert_eq!(retained.instances_revision(), 0);

    let shake = app
        .resources()
        .get::<CameraTraumaShake>()
        .expect("trauma shake");
    assert_eq!(shake.trauma(), 0.0);
    assert_eq!(shake.phase(), 0.0);

    // Replaying the exact same frame after PIE reset must match the clean baseline bit-for-bit.
    {
        let csm_mut = app
            .resources_mut()
            .get_mut::<CsmCascadeSet>()
            .expect("csm resource");
        csm_mut.update(cam_input, light_dir, csm_cfg);
        assert_eq!(csm_mut.state_hash(), baseline_csm_hash);
    }
    {
        let pipe_mut = app
            .resources_mut()
            .get_mut::<RenderBatchPipeline>()
            .expect("batch pipeline resource");
        let _ = pipe_mut.process_frame(
            &frustum,
            Vec3::new(0.0, 4.0, 10.0),
            RenderLayerMask::ALL,
            &batch_candidates,
        );
        assert_eq!(pipe_mut.state_hash(), baseline_pipe_hash);
    }
}

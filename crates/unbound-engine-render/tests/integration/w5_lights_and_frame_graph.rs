//! Wave-5 集成测试：确定性光源剔除排序、无头帧图拓扑与冲突校验、畸形输入清洗及 PIE 零残留复位。

use std::f32::consts::FRAC_PI_4;

use unbound_engine_core::{EngineApp, Mat4, Vec3};
use unbound_engine_render::{
    FrameGraphError, FramePassDesc, FrameResourceDesc, FrameResourceKind, FrustumPlanes,
    HeadlessFrameGraph, LightCullingConfig, LightCullingPipeline, LightCullingStats, LightInput,
    LightKind, RenderExtractPlugin, reset_render_resources_for_pie,
};

fn make_rh_zo_perspective(fov_y_rad: f32, aspect: f32, near: f32, far: f32) -> Mat4 {
    Mat4::perspective_rh(fov_y_rad, aspect, near, far)
}

fn make_look_at_rh(eye: Vec3, target: Vec3, up: Vec3) -> Mat4 {
    Mat4::look_at_rh(eye, target, up)
}

#[test]
fn w5_light_culling_540_lights_shuffled_dual_run_is_bit_exact_and_budgeted() {
    let cam_pos = Vec3::new(0.0, 2.0, 0.0);
    let proj = make_rh_zo_perspective(std::f32::consts::FRAC_PI_2, 16.0 / 9.0, 0.2, 220.0);
    let view = make_look_at_rh(cam_pos, Vec3::new(0.0, 2.0, -20.0), Vec3::Y);
    let frustum = FrustumPlanes::from_view_proj(proj * view);
    assert!(frustum.is_valid());

    let mut candidates = Vec::with_capacity(550);

    // 8 directional lights (budget will keep top 4).
    for i in 0..8_u32 {
        let intensity = 1.0 + ((i % 4) as f32) * 1.5;
        candidates.push(
            LightInput::directional(
                100 + i,
                Vec3::new(-0.2 - i as f32 * 0.05, -1.0, -0.3),
                [1.0, 0.95, 0.9],
                intensity,
            )
            .with_cast_shadows(i < 2),
        );
    }

    // 320 point lights: mix of in-frustum, behind camera, far beyond cull distance, and disabled.
    for i in 0..320_u32 {
        let light_id = 1000 + i;
        let (pos, range, intensity, enabled) = if i < 200 {
            // In front of camera inside frustum.
            let x = ((i % 10) as f32 - 4.5) * 4.0;
            let y = ((i / 10) % 4) as f32 * 1.5;
            let z = -6.0 - (i / 40) as f32 * 12.0;
            let inten = 2.0 + ((i % 7) as f32) * 1.25;
            (Vec3::new(x, y, z), 12.0 + (i % 5) as f32 * 2.0, inten, true)
        } else if i < 270 {
            // Behind camera (frustum culled).
            let z = 30.0 + (i - 200) as f32 * 2.0;
            (Vec3::new(0.0, 2.0, z), 5.0, 8.0, true)
        } else if i < 300 {
            // Far beyond max_cull_distance (180.0m).
            let z = -320.0 - (i - 270) as f32 * 5.0;
            (Vec3::new(0.0, 2.0, z), 6.0, 10.0, true)
        } else {
            // Disabled lights.
            (Vec3::new(0.0, 2.0, -10.0), 10.0, 5.0, false)
        };
        candidates.push(
            LightInput::point(light_id, pos, range, [1.0, 0.85, 0.7], intensity)
                .with_enabled(enabled),
        );
    }

    // 220 spot lights: mix of in-frustum, off-frustum, and tied-score pairs.
    for i in 0..220_u32 {
        let light_id = 2000 + i;
        let (pos, dir, range, outer, intensity) = if i < 160 {
            let x = ((i % 8) as f32 - 3.5) * 5.0;
            let z = -8.0 - (i / 8) as f32 * 6.0;
            (
                Vec3::new(x, 6.0, z),
                Vec3::new(0.0, -1.0, -0.1),
                18.0,
                FRAC_PI_4,
                3.0 + ((i % 5) as f32) * 1.5,
            )
        } else {
            // Pointing away behind the camera near plane.
            (
                Vec3::new(0.0, 2.0, 15.0 + (i - 160) as f32),
                Vec3::Z,
                8.0,
                0.4,
                12.0,
            )
        };
        candidates.push(LightInput::spot(
            light_id,
            pos,
            dir,
            range,
            outer * 0.5,
            outer,
            [0.8, 0.9, 1.0],
            intensity,
        ));
    }

    assert!(candidates.len() >= 540);

    // Deterministic permutation via LCG shuffle to prove input-order invariance.
    let mut shuffled = candidates.clone();
    let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
    for i in (1..shuffled.len()).rev() {
        seed = seed
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        let j = (seed as usize) % (i + 1);
        shuffled.swap(i, j);
    }

    let cfg = LightCullingConfig::default()
        .with_max_directional_lights(4)
        .with_max_local_lights(48)
        .with_max_total_lights(52)
        .with_max_cull_distance(180.0);

    let mut pipe_a = LightCullingPipeline::new(cfg);
    let mut pipe_b = LightCullingPipeline::new(cfg);

    let stats_a = pipe_a.cull_and_sort(&frustum, cam_pos, &candidates);
    let stats_b = pipe_b.cull_and_sort(&frustum, cam_pos, &shuffled);

    // Bit-exact dual-run equivalence under arbitrary input permutation.
    assert_eq!(stats_a, stats_b);
    assert_eq!(pipe_a.state_hash(), pipe_b.state_hash());
    assert_eq!(pipe_a.active_lights(), pipe_b.active_lights());

    // Budget enforcement checks.
    assert_eq!(stats_a.total_candidates, candidates.len());
    assert_eq!(stats_a.active_directional_lights, 4);
    assert_eq!(stats_a.active_point_lights + stats_a.active_spot_lights, 48);
    assert_eq!(stats_a.active_total_lights, 52);
    assert_eq!(stats_a.culled_by_disabled, 20);
    assert!(stats_a.culled_by_distance >= 30);
    assert!(stats_a.culled_by_frustum >= 100);
    assert!(stats_a.culled_by_budget > 200);

    // Strict total-order invariant: directional first, then local; within each group
    // score descending, then light_id ascending on exact score ties.
    let active = pipe_a.active_lights();
    let dir_slice = &active[..stats_a.active_directional_lights];
    let local_slice = &active[stats_a.active_directional_lights..];
    assert!(dir_slice.iter().all(|l| l.kind == LightKind::Directional));
    assert!(local_slice.iter().all(|l| l.kind != LightKind::Directional));

    for slice in [dir_slice, local_slice] {
        for pair in slice.windows(2) {
            let (a, b) = (pair[0], pair[1]);
            assert!(
                a.score >= b.score,
                "score order violated: {} < {}",
                a.score,
                b.score
            );
            if a.score.to_bits() == b.score.to_bits() {
                assert!(
                    a.light_id < b.light_id,
                    "tie-break light_id order violated: {} >= {}",
                    a.light_id,
                    b.light_id
                );
            }
        }
    }
}

#[test]
fn w5_light_culling_spot_cone_cull_and_strict_tie_break() {
    let cam_pos = Vec3::ZERO;
    let proj = make_rh_zo_perspective(FRAC_PI_4, 16.0 / 9.0, 0.5, 100.0);
    let view = make_look_at_rh(cam_pos, Vec3::new(0.0, 0.0, -10.0), Vec3::Y);
    let frustum = FrustumPlanes::from_view_proj(proj * view);

    // Spot light positioned slightly behind the near plane, pointing away (+Z):
    // tight cone bounding sphere lies completely behind near plane -> must be culled.
    let away_spot = LightInput::spot(
        10,
        Vec3::new(0.0, 0.0, 0.0),
        Vec3::Z,
        10.0,
        0.1,
        0.3,
        [1.0, 1.0, 1.0],
        10.0,
    );
    // Spot light at the same apex pointing into the frustum (-Z) -> must survive.
    let forward_spot = LightInput::spot(
        11,
        Vec3::new(0.0, 0.0, 0.0),
        Vec3::NEG_Z,
        10.0,
        0.1,
        0.3,
        [1.0, 1.0, 1.0],
        10.0,
    );

    // Three identical-score point lights with reversed IDs to test strict ID tie-break.
    let tied_lights = [
        LightInput::point(50, Vec3::new(0.0, 0.0, -10.0), 8.0, [1.0, 1.0, 1.0], 5.0),
        LightInput::point(20, Vec3::new(0.0, 0.0, -10.0), 8.0, [1.0, 1.0, 1.0], 5.0),
        LightInput::point(35, Vec3::new(0.0, 0.0, -10.0), 8.0, [1.0, 1.0, 1.0], 5.0),
    ];

    let candidates = [
        away_spot,
        tied_lights[0],
        forward_spot,
        tied_lights[1],
        tied_lights[2],
    ];

    let mut pipe = LightCullingPipeline::default();
    let stats = pipe.cull_and_sort(&frustum, cam_pos, &candidates);
    assert_eq!(stats.culled_by_frustum, 1);
    assert_eq!(stats.active_spot_lights, 1);
    assert_eq!(stats.active_point_lights, 3);

    let point_ids: Vec<u32> = pipe
        .active_lights()
        .iter()
        .filter(|l| l.kind == LightKind::Point)
        .map(|l| l.light_id)
        .collect();
    assert_eq!(point_ids, vec![20, 35, 50]);
}

#[test]
fn w5_light_culling_sanitizes_or_rejects_malformed_non_finite_inputs_without_panic() {
    let cam_pos = Vec3::ZERO;
    let proj = make_rh_zo_perspective(FRAC_PI_4, 16.0 / 9.0, 0.1, 100.0);
    let view = make_look_at_rh(cam_pos, Vec3::NEG_Z, Vec3::Y);
    let frustum = FrustumPlanes::from_view_proj(proj * view);

    let malformed = vec![
        // Non-finite position on directional light -> position sanitized to ZERO, light survives!
        LightInput {
            position: Vec3::new(f32::NAN, f32::INFINITY, f32::NEG_INFINITY),
            color: [f32::NAN, 1.0, 2.5],
            ..LightInput::directional(1, Vec3::new(0.0, -2.0, 0.0), [1.0; 3], 4.0)
        },
        // Non-finite direction on directional -> safely rejected.
        LightInput::directional(2, Vec3::new(f32::NAN, -1.0, 0.0), [1.0; 3], 4.0),
        // Zero direction on directional -> safely rejected.
        LightInput::directional(3, Vec3::ZERO, [1.0; 3], 4.0),
        // Non-finite position on point -> safely rejected.
        LightInput::point(4, Vec3::new(f32::INFINITY, 0.0, -5.0), 10.0, [1.0; 3], 5.0),
        // Non-finite / non-positive range on point -> safely rejected.
        LightInput::point(5, Vec3::new(0.0, 0.0, -5.0), f32::NAN, [1.0; 3], 5.0),
        LightInput::point(6, Vec3::new(0.0, 0.0, -5.0), -3.0, [1.0; 3], 5.0),
        // Non-finite / negative intensity -> safely rejected.
        LightInput::point(7, Vec3::new(0.0, 0.0, -5.0), 10.0, [1.0; 3], f32::INFINITY),
        LightInput::point(8, Vec3::new(0.0, 0.0, -5.0), 10.0, [1.0; 3], -1.0),
        // All-NaN color -> luminance 0.0 -> safely rejected.
        LightInput::point(9, Vec3::new(0.0, 0.0, -5.0), 10.0, [f32::NAN; 3], 5.0),
        // Spot with NaN outer cone -> safely rejected.
        LightInput::spot(
            10,
            Vec3::new(0.0, 0.0, -5.0),
            Vec3::NEG_Z,
            10.0,
            0.1,
            f32::NAN,
            [1.0; 3],
            5.0,
        ),
        // Spot with NaN inner cone & valid outer cone -> inner sanitized to 0.0, survives!
        LightInput::spot(
            11,
            Vec3::new(0.0, 0.0, -5.0),
            Vec3::NEG_Z,
            10.0,
            f32::NAN,
            0.5,
            [0.5, f32::NEG_INFINITY, 1.0],
            5.0,
        ),
    ];

    let mut pipe = LightCullingPipeline::new(
        LightCullingConfig::default()
            .with_min_effective_intensity(f32::NAN)
            .with_max_cull_distance(f32::NEG_INFINITY),
    );
    let stats = pipe.cull_and_sort(&frustum, cam_pos, &malformed);

    assert_eq!(stats.active_total_lights, 2);
    assert_eq!(stats.culled_by_invalid_input, malformed.len() - 2);
    for light in pipe.active_lights() {
        assert!(light.position.is_finite());
        assert!(light.direction.is_finite());
        assert!((light.direction.length() - 1.0).abs() < 1e-4);
        assert!(
            light
                .color
                .iter()
                .all(|c| c.is_finite() && (0.0..=1.0).contains(c))
        );
        assert!(light.intensity.is_finite() && light.intensity > 0.0);
        assert!(light.range.is_finite() && light.range >= 0.0);
        assert!(light.inner_cone_angle_rad.is_finite() && light.inner_cone_angle_rad >= 0.0);
        assert!(light.outer_cone_angle_rad.is_finite() && light.outer_cone_angle_rad >= 0.0);
        assert!(light.score.is_finite() && light.score > 0.0);
    }

    // Non-finite camera position rejects all candidates safely.
    let bad_cam = pipe.cull_and_sort(&frustum, Vec3::new(f32::NAN, 0.0, 0.0), &malformed);
    assert_eq!(bad_cam.active_total_lights, 0);
    assert_eq!(bad_cam.culled_by_invalid_input, malformed.len());

    // Invalid frustum rejects all candidates safely.
    let bad_frustum = pipe.cull_and_sort(&FrustumPlanes::invalid(), cam_pos, &malformed);
    assert_eq!(bad_frustum.active_total_lights, 0);
    assert_eq!(bad_frustum.culled_by_frustum, malformed.len());
}

#[test]
fn w5_frame_graph_kahn_toposort_lexicographical_tie_break_and_order_invariance() {
    let build_graph = |reverse_registration: bool| -> HeadlessFrameGraph {
        let mut resources = vec![
            FrameResourceDesc::imported("swapchain_color", FrameResourceKind::ColorTarget),
            FrameResourceDesc::imported("scene_lights", FrameResourceKind::Buffer),
            FrameResourceDesc::transient("shadow_depth", FrameResourceKind::ShadowMap),
            FrameResourceDesc::transient("scene_depth", FrameResourceKind::DepthTarget),
            FrameResourceDesc::transient("hdr_color", FrameResourceKind::ColorTarget),
            FrameResourceDesc::transient("bloom_tex", FrameResourceKind::ColorTarget),
        ];

        let mut passes = vec![
            FramePassDesc::new("shadow_csm").writes("shadow_depth"),
            FramePassDesc::new("depth_prepass").writes("scene_depth"),
            FramePassDesc::new("opaque_pbr")
                .reads("shadow_depth")
                .reads("scene_depth")
                .reads("scene_lights")
                .writes("hdr_color"),
            FramePassDesc::new("transparent_pbr")
                .depends_on("opaque_pbr")
                .reads("scene_depth")
                .reads("scene_lights")
                .writes("hdr_color"),
            FramePassDesc::new("bloom_extract")
                .reads("hdr_color")
                .writes("bloom_tex"),
            FramePassDesc::new("tonemap")
                .reads("hdr_color")
                .reads("bloom_tex")
                .writes("swapchain_color"),
        ];

        if reverse_registration {
            resources.reverse();
            passes.reverse();
        }

        let mut graph = HeadlessFrameGraph::new();
        for res in resources {
            graph.declare_resource(res).expect("declare resource");
        }
        for pass in passes {
            graph.add_pass(pass).expect("add pass");
        }
        graph
    };

    let mut graph_a = build_graph(false);
    let mut graph_b = build_graph(true);

    let compiled_a = graph_a.compile().expect("compile graph A");
    let compiled_b = graph_b.compile().expect("compile graph B");

    assert_eq!(compiled_a, compiled_b);
    assert_eq!(compiled_a.state_hash(), compiled_b.state_hash());
    assert_eq!(graph_a.state_hash(), graph_b.state_hash());

    // Lexicographical tie-break: `depth_prepass` and `shadow_csm` both have in-degree 0,
    // so `depth_prepass` must strictly precede `shadow_csm`.
    assert_eq!(
        compiled_a.execution_order(),
        &[
            "depth_prepass",
            "shadow_csm",
            "opaque_pbr",
            "transparent_pbr",
            "bloom_extract",
            "tonemap",
        ]
    );

    let hdr_life = compiled_a
        .resource_lifetimes
        .get("hdr_color")
        .expect("hdr_color lifetime");
    assert_eq!(hdr_life.first_pass, Some(2));
    assert_eq!(hdr_life.last_pass, Some(5));
    assert_eq!(hdr_life.writers, vec!["opaque_pbr", "transparent_pbr"]);
    assert_eq!(hdr_life.readers, vec!["bloom_extract", "tonemap"]);

    // Independent passes always resolve in strict lexicographical order.
    let mut indep = HeadlessFrameGraph::new();
    for name in ["z_pass", "a_pass", "m_pass", "b_pass"] {
        indep.add_pass(FramePassDesc::new(name)).expect("add pass");
    }
    let indep_compiled = indep.compile().expect("compile independent");
    assert_eq!(
        indep_compiled.execution_order(),
        &["a_pass", "b_pass", "m_pass", "z_pass"]
    );
}

#[test]
fn w5_frame_graph_rejects_cycles_duplicates_conflicts_and_undeclared_resources() {
    // 1. Duplicate resource & duplicate pass rejection.
    let mut dup = HeadlessFrameGraph::new();
    dup.declare_resource(FrameResourceDesc::transient(
        "color",
        FrameResourceKind::ColorTarget,
    ))
    .expect("first resource");
    assert_eq!(
        dup.declare_resource(FrameResourceDesc::transient(
            "color",
            FrameResourceKind::ColorTarget,
        ))
        .unwrap_err(),
        FrameGraphError::DuplicateResource {
            name: "color".to_owned(),
        }
    );

    dup.add_pass(FramePassDesc::new("main_pass"))
        .expect("first pass");
    assert_eq!(
        dup.add_pass(FramePassDesc::new("main_pass")).unwrap_err(),
        FrameGraphError::DuplicatePass {
            name: "main_pass".to_owned(),
        }
    );

    // 2. Undeclared resource read / write diagnostics.
    let mut undecl_read = HeadlessFrameGraph::new();
    undecl_read
        .add_pass(FramePassDesc::new("reader").reads("ghost_tex"))
        .expect("add pass");
    assert_eq!(
        undecl_read.compile().unwrap_err(),
        FrameGraphError::UndeclaredResourceRead {
            pass: "reader".to_owned(),
            resource: "ghost_tex".to_owned(),
        }
    );

    let mut undecl_write = HeadlessFrameGraph::new();
    undecl_write
        .add_pass(FramePassDesc::new("writer").writes("ghost_rt"))
        .expect("add pass");
    assert_eq!(
        undecl_write.compile().unwrap_err(),
        FrameGraphError::UndeclaredResourceWrite {
            pass: "writer".to_owned(),
            resource: "ghost_rt".to_owned(),
        }
    );

    // 3. Self-dependency & missing dependency pass.
    let mut self_dep = HeadlessFrameGraph::new();
    self_dep
        .add_pass(FramePassDesc::new("loop_self").depends_on("loop_self"))
        .expect("add pass");
    assert_eq!(
        self_dep.compile().unwrap_err(),
        FrameGraphError::SelfDependency {
            pass: "loop_self".to_owned(),
        }
    );

    let mut missing_dep = HeadlessFrameGraph::new();
    missing_dep
        .add_pass(FramePassDesc::new("child").depends_on("nonexistent"))
        .expect("add pass");
    assert_eq!(
        missing_dep.compile().unwrap_err(),
        FrameGraphError::MissingDependencyPass {
            pass: "child".to_owned(),
            dependency: "nonexistent".to_owned(),
        }
    );

    // 4. Transient resource read without writer.
    let mut no_writer = HeadlessFrameGraph::new();
    no_writer
        .declare_resource(FrameResourceDesc::transient(
            "gbuffer",
            FrameResourceKind::ColorTarget,
        ))
        .expect("declare");
    no_writer
        .add_pass(FramePassDesc::new("lighting").reads("gbuffer"))
        .expect("add");
    assert_eq!(
        no_writer.compile().unwrap_err(),
        FrameGraphError::ReadWithoutWriter {
            pass: "lighting".to_owned(),
            resource: "gbuffer".to_owned(),
        }
    );

    // 5. Unordered write-write conflict.
    let mut conflict = HeadlessFrameGraph::new();
    conflict
        .declare_resource(FrameResourceDesc::transient(
            "hdr_color",
            FrameResourceKind::ColorTarget,
        ))
        .expect("declare");
    conflict
        .add_pass(FramePassDesc::new("pass_a").writes("hdr_color"))
        .expect("add a");
    conflict
        .add_pass(FramePassDesc::new("pass_b").writes("hdr_color"))
        .expect("add b");
    assert_eq!(
        conflict.compile().unwrap_err(),
        FrameGraphError::ResourceWriteWriteConflict {
            resource: "hdr_color".to_owned(),
            writers: vec!["pass_a".to_owned(), "pass_b".to_owned()],
        }
    );

    // 6. Structured deterministic cycle detection (3-node cycle A -> B -> C -> A).
    let mut cyclic = HeadlessFrameGraph::new();
    cyclic
        .add_pass(FramePassDesc::new("pass_a").depends_on("pass_c"))
        .expect("a");
    cyclic
        .add_pass(FramePassDesc::new("pass_b").depends_on("pass_a"))
        .expect("b");
    cyclic
        .add_pass(FramePassDesc::new("pass_c").depends_on("pass_b"))
        .expect("c");

    let err = cyclic.compile().unwrap_err();
    match err {
        FrameGraphError::CycleDetected { cycle } => {
            assert_eq!(cycle, vec!["pass_a", "pass_b", "pass_c", "pass_a"]);
        }
        other => panic!("expected CycleDetected, got {other:?}"),
    }
}

#[test]
fn w5_pie_reset_clears_light_culling_and_frame_graph_with_zero_residue() {
    let mut app = EngineApp::new();
    app.add_plugin(RenderExtractPlugin);
    app.insert_resource(LightCullingPipeline::default());
    app.insert_resource(HeadlessFrameGraph::new());

    let cam_pos = Vec3::new(0.0, 2.0, 5.0);
    let proj = make_rh_zo_perspective(FRAC_PI_4, 16.0 / 9.0, 0.1, 150.0);
    let view = make_look_at_rh(cam_pos, Vec3::ZERO, Vec3::Y);
    let frustum = FrustumPlanes::from_view_proj(proj * view);

    let lights = vec![
        LightInput::directional(1, Vec3::new(-0.3, -1.0, -0.4), [1.0, 0.98, 0.92], 3.0),
        LightInput::point(2, Vec3::new(0.0, 1.0, -4.0), 12.0, [1.0, 0.8, 0.5], 6.0),
        LightInput::spot(
            3,
            Vec3::new(2.0, 4.0, -3.0),
            Vec3::new(0.0, -1.0, 0.0),
            15.0,
            0.2,
            0.5,
            [0.6, 0.8, 1.0],
            8.0,
        ),
    ];

    // Record clean baselines.
    let mut baseline_lights = LightCullingPipeline::default();
    let _ = baseline_lights.cull_and_sort(&frustum, cam_pos, &lights);
    let baseline_lights_hash = baseline_lights.state_hash();

    let mut baseline_graph = HeadlessFrameGraph::new();
    baseline_graph
        .declare_resource(FrameResourceDesc::transient(
            "hdr_color",
            FrameResourceKind::ColorTarget,
        ))
        .expect("declare");
    baseline_graph
        .add_pass(FramePassDesc::new("opaque").writes("hdr_color"))
        .expect("opaque");
    baseline_graph
        .add_pass(FramePassDesc::new("post").reads("hdr_color"))
        .expect("post");
    let _ = baseline_graph.compile().expect("compile baseline");
    let baseline_graph_hash = baseline_graph.state_hash();

    // Dirty both resources during PIE session.
    {
        let lc = app
            .resources_mut()
            .get_mut::<LightCullingPipeline>()
            .expect("light culling resource");
        let stats = lc.cull_and_sort(&frustum, cam_pos, &lights);
        assert_eq!(stats.active_total_lights, 3);
        assert_eq!(lc.frame_count(), 1);
    }
    {
        let fg = app
            .resources_mut()
            .get_mut::<HeadlessFrameGraph>()
            .expect("frame graph resource");
        fg.declare_resource(FrameResourceDesc::transient(
            "hdr_color",
            FrameResourceKind::ColorTarget,
        ))
        .expect("declare");
        fg.add_pass(FramePassDesc::new("opaque").writes("hdr_color"))
            .expect("opaque");
        fg.add_pass(FramePassDesc::new("post").reads("hdr_color"))
            .expect("post");
        let _ = fg.compile().expect("compile");
        assert_eq!(fg.compile_count(), 1);
        assert!(fg.last_compiled().is_some());
    }

    // Trigger unified PIE reset.
    reset_render_resources_for_pie(app.resources_mut());

    {
        let lc = app
            .resources()
            .get::<LightCullingPipeline>()
            .expect("light culling resource");
        assert!(lc.active_lights().is_empty());
        assert_eq!(lc.frame_count(), 0);
        assert_eq!(lc.last_stats(), &LightCullingStats::default());
    }
    {
        let fg = app
            .resources()
            .get::<HeadlessFrameGraph>()
            .expect("frame graph resource");
        assert!(fg.is_empty());
        assert_eq!(fg.resource_count(), 0);
        assert_eq!(fg.pass_count(), 0);
        assert_eq!(fg.compile_count(), 0);
        assert!(fg.last_compiled().is_none());
    }

    // Replaying identical workload after PIE reset must match fresh baselines bit-for-bit.
    {
        let lc = app
            .resources_mut()
            .get_mut::<LightCullingPipeline>()
            .expect("light culling resource");
        let _ = lc.cull_and_sort(&frustum, cam_pos, &lights);
        assert_eq!(lc.state_hash(), baseline_lights_hash);
    }
    {
        let fg = app
            .resources_mut()
            .get_mut::<HeadlessFrameGraph>()
            .expect("frame graph resource");
        fg.declare_resource(FrameResourceDesc::transient(
            "hdr_color",
            FrameResourceKind::ColorTarget,
        ))
        .expect("declare");
        fg.add_pass(FramePassDesc::new("opaque").writes("hdr_color"))
            .expect("opaque");
        fg.add_pass(FramePassDesc::new("post").reads("hdr_color"))
            .expect("post");
        let _ = fg.compile().expect("compile");
        assert_eq!(fg.state_hash(), baseline_graph_hash);
    }
}

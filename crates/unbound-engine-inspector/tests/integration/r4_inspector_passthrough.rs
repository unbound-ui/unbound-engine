use unbound_3d_render::{
    CullingDiagnostics, RenderDiagnosticsSnapshot, RenderPassDiagnostics, RenderPassStatus,
};
use unbound_engine_inspector::{
    PassChannelRemap, PassInspectionTarget, R4InspectionViewState, R4RenderDiagnosticsSummary,
};

#[test]
fn r4_inspection_view_state_roundtrips_octahedral_normal_and_mip_level() {
    let oct_view =
        R4InspectionViewState::octahedral_normal("depth_normal_prepass", "prepass_normal")
            .with_mip_level(2);
    assert_eq!(oct_view.remap, PassChannelRemap::OctahedralNormal);
    assert_eq!(oct_view.mip_level, 2);

    let target: PassInspectionTarget = oct_view.to_target();
    assert_eq!(target.capture.pass_name, "depth_normal_prepass");
    assert_eq!(
        target.capture.canvas_name.as_deref(),
        Some("prepass_normal")
    );
    assert_eq!(target.remap, PassChannelRemap::OctahedralNormal);
    assert_eq!(target.mip_level, 2);

    let roundtrip = R4InspectionViewState::from_target(&target);
    assert_eq!(roundtrip, oct_view);

    let json = serde_json::to_string(&oct_view).expect("serialize r4 inspection view");
    let decoded: R4InspectionViewState =
        serde_json::from_str(&json).expect("deserialize r4 inspection view");
    assert_eq!(decoded, oct_view);

    let hiz_view = R4InspectionViewState::hiz_depth_mip("hiz_pyramid", "hiz_depth", 4);
    assert_eq!(hiz_view.remap, PassChannelRemap::LinearDepth);
    assert_eq!(hiz_view.mip_level, 4);
    assert_eq!(hiz_view.to_target().mip_level, 4);
}

#[test]
fn r4_render_diagnostics_summary_extracts_executed_r4_stages() {
    let diag = RenderDiagnosticsSnapshot {
        passes: vec![
            RenderPassDiagnostics {
                name: "depth_normal_prepass".to_owned(),
                execution_order: Some(0),
                status: RenderPassStatus::Executed,
                reads: Vec::new(),
                writes: vec!["prepass_normal".to_owned(), "prepass_depth".to_owned()],
                draw_calls: 8,
                triangles: 12_000,
                cpu_record_time_us: 90,
            },
            RenderPassDiagnostics {
                name: "hiz_pyramid_mip_0".to_owned(),
                execution_order: Some(1),
                status: RenderPassStatus::Executed,
                reads: vec!["prepass_depth".to_owned()],
                writes: vec!["hiz_depth".to_owned()],
                draw_calls: 1,
                triangles: 0,
                cpu_record_time_us: 25,
            },
            RenderPassDiagnostics {
                name: "sky_atmosphere".to_owned(),
                execution_order: Some(2),
                status: RenderPassStatus::Executed,
                reads: Vec::new(),
                writes: vec!["hdr_color".to_owned()],
                draw_calls: 1,
                triangles: 2,
                cpu_record_time_us: 20,
            },
            RenderPassDiagnostics {
                name: "ssr_trace".to_owned(),
                execution_order: None,
                status: RenderPassStatus::Culled,
                reads: Vec::new(),
                writes: Vec::new(),
                draw_calls: 0,
                triangles: 0,
                cpu_record_time_us: 0,
            },
            RenderPassDiagnostics {
                name: "taa_resolve".to_owned(),
                execution_order: Some(3),
                status: RenderPassStatus::Executed,
                reads: vec!["hdr_color".to_owned()],
                writes: vec!["taa_history".to_owned()],
                draw_calls: 1,
                triangles: 2,
                cpu_record_time_us: 30,
            },
            RenderPassDiagnostics {
                name: "scene_snapshot_color".to_owned(),
                execution_order: Some(4),
                status: RenderPassStatus::Executed,
                reads: vec!["hdr_color".to_owned()],
                writes: vec!["scene_color_snapshot".to_owned()],
                draw_calls: 1,
                triangles: 2,
                cpu_record_time_us: 15,
            },
        ],
        executed_pass_count: 5,
        culled_pass_count: 1,
        draw_calls: 12,
        triangles: 12_006,
        culling: CullingDiagnostics::default(),
        vram_bytes: 8 * 1_048_576,
        hdr_extent: Some((1280, 720)),
        target_extent: Some((1280, 720)),
        msaa_samples: 1,
        ..RenderDiagnosticsSnapshot::default()
    };

    let summary = R4RenderDiagnosticsSummary::from_render_diagnostics(&diag);
    assert!(summary.prepass_executed);
    assert!(summary.hiz_pass_executed);
    assert!(summary.sky_pass_executed);
    assert!(!summary.ssr_pass_executed);
    assert!(summary.taa_pass_executed);
    assert!(!summary.sh9_pass_executed);
    assert!(summary.scene_snapshot_pass_executed);
    assert_eq!(summary.executed_pass_count, 5);
    assert_eq!(summary.culled_pass_count, 1);
    assert_eq!(
        summary.active_r4_stage_labels(),
        vec!["Prepass", "Hi-Z", "TAA", "Sky", "Snapshot"]
    );
}

#[cfg(feature = "debug-overlay")]
#[test]
fn debug_overlay_passthroughs_octahedral_normal_mip_level_and_r4_metrics() {
    use unbound_3d_host::Viewport3DHostController;
    use unbound_engine_core::FrameReport;
    use unbound_engine_inspector::{
        DebugInspectorAction, DebugOverlayState, PERF_METRIC_R4_INSPECTION,
        PERF_METRIC_R4_PIPELINE, remap_display_label,
    };
    use unbound_ui::widgets::ViewportId;

    let host = Viewport3DHostController::new(ViewportId::new(4301));
    let mut overlay = DebugOverlayState::new();
    overlay.sync_viewport_debug_panel(&host);
    assert!(overlay.host_diagnostics().is_some());
    assert!(overlay.active_inspection().is_none());

    let entries = host.list_inspectable_passes();
    assert!(!entries.is_empty());
    let first = &entries[0];

    overlay
        .inspect_octahedral_normal(first.pass_name.clone(), first.canvas_name.clone(), 2, &host)
        .expect("octahedral normal inspection passthrough");
    assert_eq!(overlay.inspection_mip_level(), 2);
    assert_eq!(
        overlay.inspection_remap_override(),
        Some(PassChannelRemap::OctahedralNormal)
    );
    let active_host = host
        .active_pass_inspection()
        .expect("host active pass inspection");
    assert_eq!(active_host.remap, PassChannelRemap::OctahedralNormal);
    assert_eq!(active_host.mip_level, 2);

    let active_overlay = overlay.active_inspection().expect("overlay active view");
    assert_eq!(active_overlay.remap, PassChannelRemap::OctahedralNormal);
    assert_eq!(active_overlay.mip_level, 2);
    assert_eq!(
        remap_display_label(active_overlay.remap),
        "Octahedral Normal"
    );

    overlay
        .set_inspection_mip_level(4, &host)
        .expect("update mip level");
    assert_eq!(overlay.inspection_mip_level(), 4);
    assert_eq!(
        host.active_pass_inspection()
            .expect("host active after mip update")
            .mip_level,
        4
    );

    overlay
        .set_inspection_remap_override(None, &host)
        .expect("clear remap override");
    assert_eq!(overlay.inspection_remap_override(), None);
    let restored = host
        .active_pass_inspection()
        .expect("host active after clearing override");
    assert_eq!(restored.remap, first.default_remap);
    assert_eq!(restored.mip_level, 4);

    let diag = RenderDiagnosticsSnapshot {
        passes: vec![RenderPassDiagnostics {
            name: "taa_resolve".to_owned(),
            execution_order: Some(0),
            status: RenderPassStatus::Executed,
            reads: Vec::new(),
            writes: vec!["taa_history".to_owned()],
            draw_calls: 1,
            triangles: 2,
            cpu_record_time_us: 40,
        }],
        executed_pass_count: 1,
        culled_pass_count: 0,
        msaa_samples: 1,
        ..RenderDiagnosticsSnapshot::default()
    };
    overlay.update_frame(
        1.0 / 60.0,
        FrameReport {
            fixed_steps: 1,
            tick: 10,
            frame_count: 10,
            alpha: 0.0,
        },
        diag,
    );

    let r4_metrics = overlay.r4_performance_custom_metrics();
    assert_eq!(r4_metrics.len(), 2);
    assert_eq!(r4_metrics[0].label, PERF_METRIC_R4_PIPELINE);
    assert_eq!(r4_metrics[0].value, "TAA");
    assert_eq!(r4_metrics[1].label, PERF_METRIC_R4_INSPECTION);
    assert!(r4_metrics[1].value.contains("mip 4"));

    let summary = overlay.summary();
    assert!(summary.r4_diagnostics.taa_pass_executed);
    assert_eq!(
        summary.active_inspection.as_ref().map(|v| v.mip_level),
        Some(4)
    );

    overlay
        .apply_viewport_debug_action(&DebugInspectorAction::SelectBeauty, &host)
        .expect("select beauty");
    assert!(host.active_pass_inspection().is_none());
    assert!(overlay.active_inspection().is_none());

    overlay.reset();
    assert_eq!(overlay.inspection_mip_level(), 0);
    assert_eq!(overlay.inspection_remap_override(), None);
    assert!(overlay.host_diagnostics().is_none());
}

#[cfg(feature = "editor")]
#[test]
fn editor_controller_and_shell_passthrough_r4_inspection_views() {
    use unbound_3d_host::Viewport3DHostController;
    use unbound_engine_inspector::{DebugInspectorAction, EditorController};
    use unbound_ui::widgets::ViewportId;

    let host = Viewport3DHostController::new(ViewportId::new(4302));
    let mut controller = EditorController::new("r4_inspector_scene");
    controller.sync_debug_inspector(&host);
    assert!(controller.debug_host_diagnostics().is_some());

    let entries = host.list_inspectable_passes();
    assert!(!entries.is_empty());
    let first = &entries[0];

    controller
        .inspect_hiz_mip(first.pass_name.clone(), first.canvas_name.clone(), 3, &host)
        .expect("inspect hiz mip");
    assert_eq!(controller.debug_inspection_mip_level(), 3);
    assert_eq!(
        controller.debug_inspection_remap_override(),
        Some(PassChannelRemap::LinearDepth)
    );
    let active = host.active_pass_inspection().expect("active hiz target");
    assert_eq!(active.remap, PassChannelRemap::LinearDepth);
    assert_eq!(active.mip_level, 3);

    controller
        .set_debug_inspection_remap_override(Some(PassChannelRemap::OctahedralNormal), &host)
        .expect("override to octahedral normal");
    let active_oct = host.active_pass_inspection().expect("active oct target");
    assert_eq!(active_oct.remap, PassChannelRemap::OctahedralNormal);
    assert_eq!(active_oct.mip_level, 3);
    assert_eq!(
        controller.active_debug_inspection().map(|v| v.remap),
        Some(PassChannelRemap::OctahedralNormal)
    );

    if controller
        .shell()
        .debug_inspector_panel()
        .buffer_options
        .len()
        > 1
    {
        controller
            .apply_debug_inspector_action(&DebugInspectorAction::SelectBuffer { index: 1 }, &host)
            .expect("select buffer preserving mip and remap override");
        let after_select = host
            .active_pass_inspection()
            .expect("active target after buffer select");
        assert_eq!(after_select.mip_level, 3);
        assert_eq!(after_select.remap, PassChannelRemap::OctahedralNormal);
    }

    controller
        .set_debug_pass_inspection(None, &host)
        .expect("clear debug pass inspection");
    assert!(host.active_pass_inspection().is_none());
    assert!(controller.active_debug_inspection().is_none());
}

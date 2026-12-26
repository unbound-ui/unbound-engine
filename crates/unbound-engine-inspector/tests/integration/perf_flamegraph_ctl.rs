use serde_json::json;
use unbound_engine_core::{
    AllocBudgetReport, AllocSnapshot, DeterministicMockClock, EngineApp, FrameRingConfig,
    FrameSpanRingBuffer, SpanCategory, Stage, TelemetryClock,
};
use unbound_engine_inspector::{
    CTL_METHOD_PERF_BUDGET_REPORT, CTL_METHOD_PERF_FLAMEGRAPH, CTL_METHOD_PERF_PROFILER_CONTROL,
    CTL_METHOD_PERF_TRACE_EXPORT, CapabilitiesReply, ChromeTraceDocument, CtlCommand, CtlErrorCode,
    HeadlessInspector, InMemoryCtlTransport, LiveCtlConfig, LiveCtlDispatcher,
    PerfBudgetReportParams, PerfBudgetReportReply, PerfBudgetVerdictKind, PerfFlamegraphParams,
    PerfFlamegraphReply, PerfProfilerControlParams, PerfProfilerControlReply, PerfTelemetryReply,
    PerfTraceExportParams, PerfTraceExportReply, ProfilerControlAction,
    SerializedPerfBudgetBaseline, TraceExportFormat, TraceExportMode, compute_sha256_hex,
};

fn build_profiled_app() -> (EngineApp, LiveCtlDispatcher) {
    let mut app = EngineApp::new();
    let mut clock = DeterministicMockClock::new(10_000_000);
    let mut ring = FrameSpanRingBuffer::new(FrameRingConfig {
        max_frames: 32,
        max_spans_per_frame: 64,
        max_total_spans: 1_024,
        max_interned_names: 64,
    });

    // Record 5 deterministic frames; frame 4 is a deliberate spike exceeding 16.667ms budget.
    for frame_idx in 1..=5_u64 {
        let is_spike = frame_idx == 4;
        let frame_start = clock.now_ns();
        ring.begin_frame(frame_idx, frame_idx, frame_start);

        let fixed_tok = ring
            .enter_span(
                "FixedUpdate",
                SpanCategory::Stage,
                Some(Stage::FixedUpdate),
                frame_idx,
                clock.now_ns(),
                AllocSnapshot::default(),
            )
            .expect("FixedUpdate stage span");

        let phys_tok = ring
            .enter_span(
                "physics_fixed_step",
                SpanCategory::Physics,
                Some(Stage::FixedUpdate),
                frame_idx,
                clock.now_ns(),
                AllocSnapshot::default(),
            )
            .expect("physics span");

        let rapier_start = clock.advance_us(200);
        let rapier_dur_us = if is_spike { 14_000 } else { 1_800 };
        clock.advance_us(rapier_dur_us);
        ring.record_span(
            "rapier_step",
            SpanCategory::Physics,
            Some(Stage::FixedUpdate),
            frame_idx,
            rapier_start,
            rapier_dur_us * 1_000,
            AllocSnapshot::new(1, 128),
        );

        let phys_end = clock.advance_us(500);
        ring.exit_span(phys_tok, phys_end, AllocSnapshot::new(2, 256));

        let anim_start = clock.now_ns();
        let anim_dur_us = if is_spike { 2_400 } else { 900 };
        clock.advance_us(anim_dur_us);
        ring.record_span(
            "animation_fixed_step",
            SpanCategory::Animation,
            Some(Stage::FixedUpdate),
            frame_idx,
            anim_start,
            anim_dur_us * 1_000,
            AllocSnapshot::default(),
        );
        ring.exit_span(fixed_tok, clock.now_ns(), AllocSnapshot::default());

        let update_tok = ring
            .enter_span(
                "Update",
                SpanCategory::Stage,
                Some(Stage::Update),
                frame_idx,
                clock.now_ns(),
                AllocSnapshot::default(),
            )
            .expect("Update stage span");
        let ui_start = clock.now_ns();
        clock.advance_us(450);
        ring.record_span(
            "ui_layout_step",
            SpanCategory::System,
            Some(Stage::Update),
            frame_idx,
            ui_start,
            450_000,
            AllocSnapshot::default(),
        );
        ring.exit_span(update_tok, clock.now_ns(), AllocSnapshot::default());

        let render_tok = ring
            .enter_span(
                "RenderExtract",
                SpanCategory::Stage,
                Some(Stage::RenderExtract),
                frame_idx,
                clock.now_ns(),
                AllocSnapshot::default(),
            )
            .expect("RenderExtract stage span");
        let extract_start = clock.now_ns();
        clock.advance_us(650);
        ring.record_span(
            "extract_meshes",
            SpanCategory::RenderExtract,
            Some(Stage::RenderExtract),
            frame_idx,
            extract_start,
            650_000,
            AllocSnapshot::default(),
        );
        ring.exit_span(render_tok, clock.now_ns(), AllocSnapshot::default());

        let frame_end = clock.advance_us(300);
        ring.end_frame(frame_end, if is_spike { 2 } else { 1 }, false);
        clock.advance_us(1_000);
    }

    app.insert_resource(ring);
    app.insert_resource(AllocBudgetReport::new("sim_hot_path", 0, 0, 0));

    let dispatcher = LiveCtlDispatcher::new(HeadlessInspector::new());
    (app, dispatcher)
}

#[test]
fn live_ctl_capabilities_and_perf_flamegraph_drilldown_are_deterministic() {
    let (mut app, mut dispatcher) = build_profiled_app();
    let mut transport = InMemoryCtlTransport::new();

    let caps: CapabilitiesReply = transport
        .roundtrip_command(
            &mut dispatcher,
            &mut app,
            "cap-perf",
            &CtlCommand::Capabilities,
        )
        .expect("capabilities roundtrip")
        .decode_result()
        .expect("decode capabilities");

    for method in [
        CTL_METHOD_PERF_FLAMEGRAPH,
        CTL_METHOD_PERF_BUDGET_REPORT,
        CTL_METHOD_PERF_TRACE_EXPORT,
        CTL_METHOD_PERF_PROFILER_CONTROL,
    ] {
        assert!(
            caps.methods.iter().any(|m| m == method),
            "capabilities missing ADR-0007 method `{method}`"
        );
    }

    let telemetry: PerfTelemetryReply = transport
        .roundtrip_command(
            &mut dispatcher,
            &mut app,
            "tel-1",
            &CtlCommand::PerfTelemetry,
        )
        .expect("telemetry roundtrip")
        .decode_result()
        .expect("decode telemetry");
    assert_eq!(telemetry.profiler_enabled, Some(true));
    assert_eq!(telemetry.dropped_spans, Some(0));

    let params = PerfFlamegraphParams {
        last_n_frames: Some(5),
        frame_range: None,
        stage_filter: Some(vec!["FixedUpdate".to_owned(), "Update".to_owned()]),
        min_duration_us: 100,
        max_depth: 8,
        top_k_hotspots: 10,
        include_folded_stacks: true,
        include_frame_trees: true,
        include_node_tree: true,
    };

    let fg_a: PerfFlamegraphReply = transport
        .roundtrip_command(
            &mut dispatcher,
            &mut app,
            "fg-1",
            &CtlCommand::PerfFlamegraph(params.clone()),
        )
        .expect("flamegraph a")
        .decode_result()
        .expect("decode flamegraph a");
    let fg_b: PerfFlamegraphReply = transport
        .roundtrip_command(
            &mut dispatcher,
            &mut app,
            "fg-2",
            &CtlCommand::PerfFlamegraph(params),
        )
        .expect("flamegraph b")
        .decode_result()
        .expect("decode flamegraph b");

    assert_eq!(fg_a, fg_b);
    assert_eq!(fg_a.captured_frames, 5);
    assert_eq!(fg_a.frame_index_range, Some([1, 5]));
    assert!(!fg_a.truncated);
    assert!(fg_a.stage_totals_us.contains_key("FixedUpdate"));
    assert!(fg_a.stage_totals_us.contains_key("Update"));
    assert_eq!(fg_a.hotspots[0].name, "physics_fixed_step");
    assert_eq!(
        fg_a.folded_stacks[0].stack,
        "Frame;FixedUpdate;physics_fixed_step;rapier_step"
    );
    assert_eq!(fg_a.frames.len(), 5);
    assert_eq!(fg_a.node_tree.len(), 1);
    assert!(!fg_a.spike_frames.is_empty());
    assert_eq!(fg_a.spike_frames[0].frame_index, 4);
    assert_eq!(fg_a.spike_frames[0].tick, 4);

    // Verify 3 MiB / configurable inline soft-cap pruning sets truncated = true cleanly.
    dispatcher.set_profiler_max_inline_bytes(1_200);
    let fg_pruned: PerfFlamegraphReply = transport
        .roundtrip_command(
            &mut dispatcher,
            &mut app,
            "fg-pruned",
            &CtlCommand::PerfFlamegraph(PerfFlamegraphParams {
                include_frame_trees: true,
                include_node_tree: true,
                ..PerfFlamegraphParams::default()
            }),
        )
        .expect("pruned flamegraph")
        .decode_result()
        .expect("decode pruned flamegraph");
    assert!(fg_pruned.truncated);
    assert!(fg_pruned.frames.is_empty());
}

#[test]
fn live_ctl_perf_budget_report_evaluates_pass_warn_and_fail_verdicts() {
    let (mut app, mut dispatcher) = build_profiled_app();
    let mut transport = InMemoryCtlTransport::new();

    // Pass + Warn + Fail in one report using explicit baseline overrides.
    let report: PerfBudgetReportReply = transport
        .roundtrip_command(
            &mut dispatcher,
            &mut app,
            "budget-1",
            &CtlCommand::PerfBudgetReport(PerfBudgetReportParams {
                last_n_frames: 5,
                baselines: Some(vec![
                    SerializedPerfBudgetBaseline {
                        metric_name: "stage.Update".to_owned(),
                        baseline_p95_us: 1_000,
                        hard_max_p95_us: 2_000,
                        warn_regression_pct: 25,
                        fail_regression_pct: 50,
                    },
                    SerializedPerfBudgetBaseline {
                        metric_name: "stage.RenderExtract".to_owned(),
                        baseline_p95_us: 500,
                        hard_max_p95_us: 2_000,
                        warn_regression_pct: 25,
                        fail_regression_pct: 50,
                    },
                    SerializedPerfBudgetBaseline {
                        metric_name: "system.physics_fixed_step".to_owned(),
                        baseline_p95_us: 3_000,
                        hard_max_p95_us: 5_000,
                        warn_regression_pct: 25,
                        fail_regression_pct: 50,
                    },
                ]),
            }),
        )
        .expect("budget report roundtrip")
        .decode_result()
        .expect("decode budget report");

    assert_eq!(report.captured_frames, 5);
    assert_eq!(report.frame_index_range, Some([1, 5]));
    assert_eq!(report.metrics.len(), 3);
    assert_eq!(report.metrics[0].verdict, PerfBudgetVerdictKind::Pass);
    assert_eq!(report.metrics[1].verdict, PerfBudgetVerdictKind::Warn);
    assert!(report.metrics[1].regression_pct.is_some());
    assert_eq!(report.metrics[2].verdict, PerfBudgetVerdictKind::Fail);
    assert!(report.metrics[2].reason.is_some());
    assert_eq!(report.overall_verdict, PerfBudgetVerdictKind::Fail);
    assert!(
        report
            .alloc_budget
            .as_ref()
            .is_some_and(|alloc| alloc.within_budget)
    );
}

#[test]
fn live_ctl_perf_trace_export_supports_inline_frame_limit_and_safe_file_mode() {
    let (mut app, mut dispatcher) = build_profiled_app();
    let mut transport = InMemoryCtlTransport::new();

    let inline_reply: PerfTraceExportReply = transport
        .roundtrip_command(
            &mut dispatcher,
            &mut app,
            "trace-inline-1",
            &CtlCommand::PerfTraceExport(PerfTraceExportParams {
                format: TraceExportFormat::ChromeTraceJson,
                last_n_frames: Some(5),
                frame_range: None,
                mode: TraceExportMode::Inline,
                output_path: None,
            }),
        )
        .expect("inline trace export")
        .decode_result()
        .expect("decode inline trace export");

    let raw_json = inline_reply
        .trace_json
        .as_deref()
        .expect("inline trace_json must be present");
    assert_eq!(inline_reply.bytes, raw_json.len());
    assert_eq!(inline_reply.sha256, compute_sha256_hex(raw_json.as_bytes()));
    assert_eq!(inline_reply.captured_frames, 5);
    assert_eq!(inline_reply.frame_index_range, Some([1, 5]));

    let parsed: ChromeTraceDocument =
        serde_json::from_str(raw_json).expect("valid chrome trace json");
    assert_eq!(parsed.display_time_unit, "ms");
    assert_eq!(parsed.metadata.engine, "unbound-engine");
    assert_eq!(parsed.trace_events.len(), inline_reply.event_count);

    // Inline payload exceeding max_inline_bytes must return FrameTooLarge (-32008).
    dispatcher.set_profiler_max_inline_bytes(128);
    let oversized_resp = transport
        .roundtrip_command(
            &mut dispatcher,
            &mut app,
            "trace-too-large",
            &CtlCommand::PerfTraceExport(PerfTraceExportParams::default()),
        )
        .expect("oversized trace export roundtrip");
    let err = oversized_resp
        .error
        .expect("oversized inline trace must error");
    assert_eq!(err.kind, CtlErrorCode::FrameTooLarge);
    assert_eq!(err.code, CtlErrorCode::FrameTooLarge.numeric_code());
    assert!(err.data.is_some());

    // File export mode rejects path traversal and writes safely inside authorized directory.
    let export_dir =
        std::env::temp_dir().join(format!("unbound_trace_export_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&export_dir);
    dispatcher.set_profiler_export_dir(Some(export_dir.clone()));

    let traversal_resp = transport
        .roundtrip_command(
            &mut dispatcher,
            &mut app,
            "trace-traversal",
            &CtlCommand::PerfTraceExport(PerfTraceExportParams {
                format: TraceExportFormat::ChromeTraceJson,
                last_n_frames: Some(2),
                frame_range: None,
                mode: TraceExportMode::File,
                output_path: Some("../escape.trace.json".to_owned()),
            }),
        )
        .expect("traversal roundtrip");
    assert_eq!(
        traversal_resp.error.expect("traversal must fail").kind,
        CtlErrorCode::InvalidParams
    );

    let file_reply: PerfTraceExportReply = transport
        .roundtrip_command(
            &mut dispatcher,
            &mut app,
            "trace-file-ok",
            &CtlCommand::PerfTraceExport(PerfTraceExportParams {
                format: TraceExportFormat::ChromeTraceJson,
                last_n_frames: Some(2),
                frame_range: None,
                mode: TraceExportMode::File,
                output_path: Some("captures/session_a.trace.json".to_owned()),
            }),
        )
        .expect("file trace export")
        .decode_result()
        .expect("decode file trace export");

    assert!(file_reply.trace_json.is_none());
    let written_path = file_reply
        .output_path
        .as_deref()
        .expect("output_path must be returned");
    let disk_bytes = std::fs::read(written_path).expect("read exported trace file");
    assert_eq!(disk_bytes.len(), file_reply.bytes);
    assert_eq!(compute_sha256_hex(&disk_bytes), file_reply.sha256);

    let _ = std::fs::remove_dir_all(&export_dir);
}

#[test]
fn live_ctl_profiler_control_and_read_only_mode_enforce_safety_boundaries() {
    let (mut app, mut dispatcher) = build_profiled_app();
    let mut transport = InMemoryCtlTransport::new();

    // Switch to read-only mode: read-only perf queries & status must succeed; mutations must fail.
    dispatcher.set_config(LiveCtlConfig {
        max_step_ticks: 100,
        allow_world_mutations: false,
    });

    let fg_ro: PerfFlamegraphReply = transport
        .roundtrip_command(
            &mut dispatcher,
            &mut app,
            "ro-fg",
            &CtlCommand::PerfFlamegraph(PerfFlamegraphParams::default()),
        )
        .expect("ro flamegraph")
        .decode_result()
        .expect("decode ro flamegraph");
    assert_eq!(fg_ro.captured_frames, 5);

    let budget_ro: PerfBudgetReportReply = transport
        .roundtrip_command(
            &mut dispatcher,
            &mut app,
            "ro-budget",
            &CtlCommand::PerfBudgetReport(PerfBudgetReportParams::default()),
        )
        .expect("ro budget")
        .decode_result()
        .expect("decode ro budget");
    assert_eq!(budget_ro.overall_verdict, PerfBudgetVerdictKind::Pass);

    let status_ro: PerfProfilerControlReply = transport
        .roundtrip_command(
            &mut dispatcher,
            &mut app,
            "ro-status",
            &CtlCommand::PerfProfilerControl(PerfProfilerControlParams {
                action: ProfilerControlAction::Status,
                ..PerfProfilerControlParams::default()
            }),
        )
        .expect("ro status")
        .decode_result()
        .expect("decode ro status");
    assert!(status_ro.enabled);
    assert!(status_ro.ring_attached);
    assert_eq!(status_ro.captured_frames, 5);

    let denied_clear = transport
        .roundtrip_command(
            &mut dispatcher,
            &mut app,
            "ro-clear",
            &CtlCommand::PerfProfilerControl(PerfProfilerControlParams {
                action: ProfilerControlAction::Clear,
                ..PerfProfilerControlParams::default()
            }),
        )
        .expect("ro clear roundtrip");
    assert_eq!(
        denied_clear.error.expect("clear must fail in ro").kind,
        CtlErrorCode::MutationDisabled
    );

    // Re-enable mutations and verify SetFilter, Disable, Enable, and Clear.
    dispatcher.set_config(LiveCtlConfig::default());

    let filtered_state: PerfProfilerControlReply = transport
        .roundtrip_command(
            &mut dispatcher,
            &mut app,
            "ctl-filter",
            &CtlCommand::PerfProfilerControl(PerfProfilerControlParams {
                action: ProfilerControlAction::SetFilter,
                stage_filter: Some(vec!["Update".to_owned()]),
                min_duration_us: Some(200),
                max_depth: Some(4),
                clear_filter: false,
            }),
        )
        .expect("set filter")
        .decode_result()
        .expect("decode set filter");
    assert_eq!(filtered_state.stage_filter, Some(vec!["Update".to_owned()]));
    assert_eq!(filtered_state.min_duration_us, 200);
    assert_eq!(filtered_state.max_depth, 4);

    // Default perf.flamegraph should now inherit dispatcher's Update stage filter.
    let fg_inherited: PerfFlamegraphReply = transport
        .roundtrip_command(
            &mut dispatcher,
            &mut app,
            "fg-inherited",
            &CtlCommand::PerfFlamegraph(PerfFlamegraphParams::default()),
        )
        .expect("inherited flamegraph")
        .decode_result()
        .expect("decode inherited flamegraph");
    assert_eq!(fg_inherited.hotspots.len(), 1);
    assert_eq!(fg_inherited.hotspots[0].name, "ui_layout_step");

    let disabled: PerfProfilerControlReply = transport
        .roundtrip_command(
            &mut dispatcher,
            &mut app,
            "ctl-disable",
            &CtlCommand::PerfProfilerControl(PerfProfilerControlParams {
                action: ProfilerControlAction::Disable,
                ..PerfProfilerControlParams::default()
            }),
        )
        .expect("disable")
        .decode_result()
        .expect("decode disable");
    assert!(!disabled.enabled);

    let cleared: PerfProfilerControlReply = transport
        .roundtrip_command(
            &mut dispatcher,
            &mut app,
            "ctl-clear",
            &CtlCommand::PerfProfilerControl(PerfProfilerControlParams {
                action: ProfilerControlAction::Clear,
                ..PerfProfilerControlParams::default()
            }),
        )
        .expect("clear")
        .decode_result()
        .expect("decode clear");
    assert_eq!(cleared.captured_frames, 0);
    assert_eq!(cleared.live_spans, 0);

    // Invalid stage name in stage_filter must return InvalidParams.
    let bad_req = unbound_engine_inspector::CtlRequest::new(
        "fg-bad-stage",
        CTL_METHOD_PERF_FLAMEGRAPH,
        json!({ "stage_filter": ["NonExistentStage"] }),
    );
    let bad_resp = transport
        .roundtrip(&mut dispatcher, &mut app, &bad_req)
        .expect("bad stage roundtrip");
    assert_eq!(
        bad_resp.error.expect("invalid stage must error").kind,
        CtlErrorCode::InvalidParams
    );
}

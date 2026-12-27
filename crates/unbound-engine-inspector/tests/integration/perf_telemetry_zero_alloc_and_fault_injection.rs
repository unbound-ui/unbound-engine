use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::io::Cursor;

use serde_json::json;
use unbound_3d_render::{RenderDiagnosticsSnapshot, RenderPassDiagnostics, RenderPassStatus};
use unbound_engine_assets::SerializedFieldValue;
use unbound_engine_core::{
    AllocSnapshot, DeterministicMockClock, EngineApp, FlamegraphQuery, FrameRingConfig,
    FrameSpanRingBuffer, Inspectable, SimPerfRecorder, SpanCategory, Stage, TelemetryClock, Vec3,
};
use unbound_engine_inspector::{
    AnimGraphSetParamParams, AnimParamValueDoc, CTL_METHOD_PING, ChromeTraceExportConfig,
    ChromeTraceExporter, CompressedTimeline, CtlCommand, CtlError, CtlErrorCode, CtlRequest,
    CtlRequestId, CtlResponse, EntityFilterQuery, EntityName, EntityQuery, FrameBudgetSummary,
    FrameTimelineRing, FrameTimelineSnapshot, HeadlessCommand, HeadlessInspector, HeadlessResponse,
    InputInjectParams, InspectorComponentRegistry, InspectorError, LIVE_CTL_PROTOCOL_VERSION,
    LiveCtlConfig, LiveCtlDispatcher, NdjsonCodec, PerfProfilerControlParams, PerfTelemetryReply,
    PerfTraceExportParams, PingReply, ProfilerControlAction, R4RenderDiagnosticsSummary,
    R5FeatureStateSnapshot, R5RenderDiagnosticsSummary, SerializedLayeredWorldHash, SetFieldParams,
    SnapshotCursor, SnapshotFormat, StepExecutionReport, StepTicksParams, TimeMachineBranchParams,
    TimeMachineSeekParams, TimeMachineStepParams, TimelineCodecConfig, TimelinePanel,
    TraceExportFormat, TraceExportMode, compute_sha256_hex, compute_sha256_hex_into,
    serve_ndjson_stream, summarize_flamegraph,
};

struct CountingAllocator;

thread_local! {
    static COUNTING_ENABLED: Cell<bool> = const { Cell::new(false) };
    static ALLOC_COUNT: Cell<usize> = const { Cell::new(0) };
    static ALLOC_BYTES: Cell<usize> = const { Cell::new(0) };
}

#[global_allocator]
static GLOBAL_ALLOC: CountingAllocator = CountingAllocator;

// SAFETY: Delegates directly to `std::alloc::System` and only updates thread-local counters.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let _ = COUNTING_ENABLED.try_with(|enabled| {
            if enabled.get() {
                let _ = ALLOC_COUNT.try_with(|c| c.set(c.get() + 1));
                let _ = ALLOC_BYTES.try_with(|b| b.set(b.get() + layout.size()));
            }
        });
        // SAFETY: Forwarded directly to the system allocator with the same layout.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: Forwarded directly to the system allocator with the same pointer and layout.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let _ = COUNTING_ENABLED.try_with(|enabled| {
            if enabled.get() {
                let _ = ALLOC_COUNT.try_with(|c| c.set(c.get() + 1));
                let _ = ALLOC_BYTES.try_with(|b| b.set(b.get() + new_size));
            }
        });
        // SAFETY: Forwarded directly to the system allocator with identical invariants.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

fn measure_allocs<F: FnOnce()>(f: F) -> (usize, usize) {
    ALLOC_COUNT.with(|c| c.set(0));
    ALLOC_BYTES.with(|b| b.set(0));
    COUNTING_ENABLED.with(|e| e.set(true));
    f();
    COUNTING_ENABLED.with(|e| e.set(false));
    (ALLOC_COUNT.with(Cell::get), ALLOC_BYTES.with(Cell::get))
}

#[derive(Debug, Default, Clone, PartialEq, Inspectable)]
struct TelemetryProbe {
    position: Vec3,
    #[inspect(min = 0.0, max = 100.0, step = 1.0)]
    energy: f32,
    active: bool,
}

fn build_probe_app() -> (EngineApp, HeadlessInspector) {
    let mut registry = InspectorComponentRegistry::new();
    registry.register::<TelemetryProbe>();
    let inspector = HeadlessInspector::with_registry(registry);

    let mut app = EngineApp::new();
    app.add_system(Stage::FixedUpdate, "advance_probe", |ctx| {
        ctx.world
            .for_each_deterministic_mut::<TelemetryProbe>(|_entity, probe| {
                probe.position.x += 0.25;
                probe.energy = (probe.energy + 1.0) % 100.0;
            });
    });

    for idx in 0..8_u32 {
        app.world_mut().spawn((
            EntityName::new(format!("Probe_{idx:02}")),
            TelemetryProbe {
                position: Vec3::new(idx as f32, 1.0, -(idx as f32)),
                energy: 10.0 + idx as f32,
                active: idx % 2 == 0,
            },
        ));
    }

    (app, inspector)
}

fn make_step_report(tick: u64) -> StepExecutionReport {
    let layered_hash = SerializedLayeredWorldHash::default();
    StepExecutionReport {
        tick,
        frame_count: tick,
        fixed_steps: 1,
        entity_count: 8,
        world_hash: layered_hash.world_hash.clone(),
        layered_hash,
        frame_budget: FrameBudgetSummary {
            fixed_dt_ms: 16.666_666,
            max_frame_dt_ms: 100.0,
            max_fixed_steps_per_frame: 6,
            time_scale: 1.0,
            accumulator_ms: 0.0,
            interpolation_alpha: 0.0,
            frame_dt_ms: 16.666_666,
            budget_utilization: 1.0,
            clamped: false,
        },
    }
}

fn build_deterministic_span_ring(frame_count: u64) -> FrameSpanRingBuffer {
    let mut clock = DeterministicMockClock::new(1_000_000);
    let mut ring = FrameSpanRingBuffer::new(FrameRingConfig {
        max_frames: 64,
        max_spans_per_frame: 32,
        max_total_spans: 2_048,
        max_interned_names: 64,
    });

    for frame_idx in 1..=frame_count {
        let start = clock.now_ns();
        ring.begin_frame(frame_idx, frame_idx, start);

        let stage_tok = ring
            .enter_span(
                "FixedUpdate",
                SpanCategory::Stage,
                Some(Stage::FixedUpdate),
                frame_idx,
                clock.now_ns(),
                AllocSnapshot::default(),
            )
            .expect("stage span");

        let phys_start = clock.advance_us(100);
        let phys_dur = if frame_idx % 8 == 0 { 12_000 } else { 1_200 };
        clock.advance_us(phys_dur);
        ring.record_span(
            "physics_step",
            SpanCategory::Physics,
            Some(Stage::FixedUpdate),
            frame_idx,
            phys_start,
            phys_dur * 1_000,
            AllocSnapshot::new(0, 0),
        );

        ring.exit_span(stage_tok, clock.now_ns(), AllocSnapshot::default());
        ring.end_frame(clock.advance_us(50), 1, false);
    }

    ring
}

#[test]
fn zero_alloc_steady_state_frame_timeline_ring_and_panel_hot_paths() {
    let mut ring = FrameTimelineRing::new(32);
    let mut panel = TimelinePanel::with_capacity(32);

    // Pre-build reports outside the measured window so push/record_step only moves owned values.
    let mut ring_reports: Vec<StepExecutionReport> = (1..=96_u64).map(make_step_report).collect();
    let mut panel_reports: Vec<StepExecutionReport> = (1..=96_u64).map(make_step_report).collect();

    // Warm up ring & panel to full capacity.
    for report in ring_reports.drain(..32) {
        ring.push(report);
    }
    for report in panel_reports.drain(..32) {
        panel.record_step(report);
    }

    let mut refs_buf: Vec<&StepExecutionReport> = Vec::with_capacity(32);
    let mut range_buf: Vec<&StepExecutionReport> = Vec::with_capacity(32);
    let mut json_buf: Vec<u8> = Vec::with_capacity(64 * 1024);

    // Warm up JSON serializer buffer.
    ring.to_json_into(&mut json_buf).expect("warmup json");
    assert_eq!(
        std::str::from_utf8(&json_buf).expect("utf8"),
        ring.to_json().expect("reference json")
    );

    // Steady-state ring wrap-around push + chronological queries + JSON export: 0 heap allocs.
    let (push_allocs, push_bytes) = measure_allocs(|| {
        for report in ring_reports.drain(..) {
            ring.push(report);
        }
    });
    assert_eq!(
        (push_allocs, push_bytes),
        (0, 0),
        "FrameTimelineRing::push steady state must allocate 0 bytes"
    );

    let (query_allocs, query_bytes) = measure_allocs(|| {
        for _ in 0..32 {
            assert!(ring.latest().is_some());
            assert!(ring.oldest().is_some());
            assert!(ring.get_chronological(0).is_some());
            assert!(ring.get_chronological(31).is_some());
            assert!(ring.get_chronological(32).is_none());
            assert!(ring.find_by_tick(80).is_some());
            assert!(ring.find_by_tick(1).is_none());
            ring.entries_chronological_into(&mut refs_buf);
            ring.query_tick_range_into(70, 90, &mut range_buf);
            ring.to_json_into(&mut json_buf).expect("zero-alloc json");
        }
    });
    assert_eq!(
        (query_allocs, query_bytes),
        (0, 0),
        "FrameTimelineRing query/export hot paths must allocate 0 bytes"
    );
    assert_eq!(refs_buf.len(), 32);
    assert_eq!(range_buf.len(), 21);
    assert_eq!(
        std::str::from_utf8(&json_buf).expect("utf8"),
        ring.to_json().expect("reference json after wrap")
    );

    // Steady-state TimelinePanel record_step + scrub + step + selected_report: 0 heap allocs.
    let (panel_allocs, panel_bytes) = measure_allocs(|| {
        for report in panel_reports.drain(..) {
            panel.record_step(report);
            let _ = panel.scrub_to(panel.tick_range().1);
            let _ = panel.step_backward();
            let _ = panel.step_forward();
            assert!(panel.selected_report().is_some());
        }
    });
    assert_eq!(
        (panel_allocs, panel_bytes),
        (0, 0),
        "TimelinePanel steady-state sampling and selection must allocate 0 bytes"
    );
}

#[test]
fn zero_alloc_steady_state_ndjson_codec_and_live_ctl_dispatch() {
    let codec = NdjsonCodec::new();
    let req = CtlRequest::from_command(42_u64, &CtlCommand::Ping).expect("ping request");
    let req_batch = [req.clone(), req.clone()];
    let resp = CtlResponse::ok(CtlRequestId::Number(42), json!({ "pong": true }));
    let err = CtlError::new(CtlErrorCode::MutationDisabled, "read-only");
    let req_id = CtlRequestId::Number(42);

    let mut enc_buf = Vec::with_capacity(4096);
    let mut read_buf = Vec::with_capacity(4096);
    let mut wire_out = Vec::with_capacity(4096);
    let mut dispatch_buf = Vec::with_capacity(4096);

    let (mut app, inspector) = build_probe_app();
    app.insert_resource(SimPerfRecorder::new());
    app.insert_resource(build_deterministic_span_ring(4));
    let mut dispatcher = LiveCtlDispatcher::new(inspector);

    // Warm up codec & dispatcher buffers.
    codec
        .encode_request_into(&req, &mut enc_buf)
        .expect("warmup encode_request_into");
    let encoded_req_bytes = enc_buf.clone();
    codec
        .encode_response_into(&resp, &mut enc_buf)
        .expect("warmup encode_response_into");
    dispatcher
        .dispatch_command_into(
            &mut app,
            &req_id,
            CtlCommand::Ping,
            &codec,
            &mut dispatch_buf,
        )
        .expect("warmup ping dispatch");
    dispatcher
        .dispatch_command_into(
            &mut app,
            &req_id,
            CtlCommand::PerfTelemetry,
            &codec,
            &mut dispatch_buf,
        )
        .expect("warmup telemetry dispatch");

    let (codec_allocs, codec_bytes) = measure_allocs(|| {
        for _ in 0..64 {
            codec
                .encode_request_into(&req, &mut enc_buf)
                .expect("encode_request_into");
            codec
                .encode_response_into(&resp, &mut enc_buf)
                .expect("encode_response_into");
            codec
                .encode_err_response_into(&req_id, &err, &mut enc_buf)
                .expect("encode_err_response_into");
            codec
                .encode_requests_stream_into(&req_batch, &mut enc_buf)
                .expect("encode_requests_stream_into");

            let mut reader = Cursor::new(encoded_req_bytes.as_slice());
            let has_frame = codec
                .read_line_frame_into(&mut reader, &mut read_buf)
                .expect("read_line_frame_into");
            assert!(has_frame);

            wire_out.clear();
            codec
                .write_line_frame_bytes(&mut wire_out, &read_buf)
                .expect("write_line_frame_bytes");
        }
    });
    assert_eq!(
        (codec_allocs, codec_bytes),
        (0, 0),
        "NdjsonCodec steady-state *_into framing must allocate 0 bytes"
    );

    let (dispatch_allocs, dispatch_bytes) = measure_allocs(|| {
        for _ in 0..64 {
            dispatcher
                .dispatch_command_into(
                    &mut app,
                    &req_id,
                    CtlCommand::Ping,
                    &codec,
                    &mut dispatch_buf,
                )
                .expect("ping dispatch_command_into");
            dispatcher
                .dispatch_command_into(
                    &mut app,
                    &req_id,
                    CtlCommand::PerfTelemetry,
                    &codec,
                    &mut dispatch_buf,
                )
                .expect("telemetry dispatch_command_into");
        }
    });
    assert_eq!(
        (dispatch_allocs, dispatch_bytes),
        (0, 0),
        "LiveCtlDispatcher::dispatch_command_into for Ping & PerfTelemetry must allocate 0 bytes"
    );

    let decoded = codec
        .decode_response_bytes(&dispatch_buf)
        .expect("decode zero-alloc telemetry response");
    let telemetry: PerfTelemetryReply = decoded.decode_result().expect("decode PerfTelemetryReply");
    assert_eq!(telemetry.entity_count, 8);
    assert_eq!(telemetry.profiler_enabled, Some(true));
}

#[test]
fn zero_alloc_steady_state_snapshot_serialization_cursor_and_sha256() {
    let (app, inspector) = build_probe_app();
    let world_summary = inspector.snapshot_world(&app, &EntityQuery::default());
    let filtered = inspector
        .query_world(&app, &EntityFilterQuery::new().with_limit(4))
        .expect("filtered snapshot");
    let step_report = make_step_report(7);
    let timeline_snap = FrameTimelineSnapshot {
        capacity: 4,
        total_recorded: 1,
        entries: vec![step_report.clone()],
    };
    let compressed = CompressedTimeline::encode(
        std::slice::from_ref(&world_summary),
        TimelineCodecConfig::default(),
    )
    .expect("encode timeline");
    let cursor = SnapshotCursor::new(0x0123_4567_89ab_cdef, filtered.query_fingerprint.clone());

    let diag = RenderDiagnosticsSnapshot {
        passes: vec![
            RenderPassDiagnostics {
                name: "Main_Prepass_HiZ_TAA".to_owned(),
                execution_order: Some(0),
                status: RenderPassStatus::Executed,
                reads: Vec::new(),
                writes: Vec::new(),
                draw_calls: 2,
                triangles: 100,
                cpu_record_time_us: 10,
            },
            RenderPassDiagnostics {
                name: "Volumetric_Fog_DDGI_Decal".to_owned(),
                execution_order: Some(1),
                status: RenderPassStatus::Executed,
                reads: Vec::new(),
                writes: Vec::new(),
                draw_calls: 3,
                triangles: 200,
                cpu_record_time_us: 20,
            },
        ],
        executed_pass_count: 2,
        culled_pass_count: 0,
        ..RenderDiagnosticsSnapshot::default()
    };
    let r4_summary = R4RenderDiagnosticsSummary::from_render_diagnostics(&diag);
    let r5_state = R5FeatureStateSnapshot {
        hiz_cull_enabled: true,
        ddgi_enabled: true,
        volumetric_fog_enabled: true,
        ..R5FeatureStateSnapshot::default()
    };
    let r5_summary =
        R5RenderDiagnosticsSummary::from_render_diagnostics_and_state(&diag, r5_state.clone());

    let mut json_buf = Vec::with_capacity(64 * 1024);
    let mut cursor_buf = String::with_capacity(128);
    let mut sha_buf = String::with_capacity(64);
    let mut labels_buf: Vec<&'static str> = Vec::with_capacity(16);

    let payloads: [&[u8]; 4] = [
        b"",
        b"abc",
        b"0123456789abcdef0123456789abcdef0123456789abcdef01234567", // 56 bytes boundary
        b"unbound-engine-inspector-zero-alloc-sha256-streaming-verification-payload-exceeding-128-bytes-0123456789abcdef0123456789abcdef",
    ];
    let expected_shas: Vec<String> = payloads.iter().map(|p| compute_sha256_hex(p)).collect();
    let expected_cursor = cursor.encode();

    let (allocs, bytes) = measure_allocs(|| {
        for _ in 0..16 {
            world_summary
                .to_json_into(&mut json_buf)
                .expect("world_summary json");
            filtered.to_json_into(&mut json_buf).expect("filtered json");
            step_report
                .to_json_into(&mut json_buf)
                .expect("step_report json");
            timeline_snap
                .to_json_into(&mut json_buf)
                .expect("timeline_snap json");
            compressed
                .to_json_into(&mut json_buf)
                .expect("compressed json");
            cursor.encode_into(&mut cursor_buf);
            assert_eq!(cursor_buf, expected_cursor);

            for (payload, expected) in payloads.iter().zip(expected_shas.iter()) {
                compute_sha256_hex_into(payload, &mut sha_buf);
                assert_eq!(sha_buf, *expected);
            }

            r4_summary.active_r4_stage_labels_into(&mut labels_buf);
            assert!(!labels_buf.is_empty());
            r5_state.active_feature_labels_into(&mut labels_buf);
            assert_eq!(labels_buf.len(), 3);
            r5_summary.active_r5_stage_labels_into(&mut labels_buf);
            assert!(!labels_buf.is_empty());
        }
    });
    assert_eq!(
        (allocs, bytes),
        (0, 0),
        "Snapshot serialization, cursor encoding, SHA-256, and stage label extraction must allocate 0 bytes"
    );
}

#[test]
fn fault_injection_malformed_frames_oversized_payloads_and_gated_commands() {
    let (mut app, inspector) = build_probe_app();
    app.insert_resource(build_deterministic_span_ring(4));
    let mut dispatcher = LiveCtlDispatcher::with_config(
        inspector,
        LiveCtlConfig {
            max_step_ticks: 10,
            allow_world_mutations: false,
        },
    );
    dispatcher.set_profiler_max_inline_bytes(64);
    let codec = NdjsonCodec::new();

    // 1. Malformed NDJSON frames & invalid UTF-8 bytes -> deterministic ParseError, zero panic.
    let malformed_lines: [&[u8]; 7] = [
        b"",
        b"   \t  \r\n",
        b"{not valid json",
        b"[]",
        b"12345",
        b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"",
        &[0xff, 0xfe, 0x00, b'\n'],
    ];
    for raw in malformed_lines {
        let resp = dispatcher.dispatch_ndjson_bytes(&mut app, raw, &codec);
        let err = resp.error.expect("malformed frame must return error");
        assert_eq!(err.kind, CtlErrorCode::ParseError);
        assert_eq!(err.code, CtlErrorCode::ParseError.numeric_code());
    }

    // 2. Envelope / protocol version / unknown method / invalid params -> deterministic error codes.
    let mut bad_rpc = CtlRequest::new(1_u64, CTL_METHOD_PING, json!(null));
    bad_rpc.jsonrpc = "1.0".to_owned();
    let resp = dispatcher.dispatch_request(&mut app, &bad_rpc);
    assert_eq!(
        resp.error.expect("bad rpc").kind,
        CtlErrorCode::InvalidRequest
    );

    let mut bad_ver = CtlRequest::new(2_u64, CTL_METHOD_PING, json!(null));
    bad_ver.protocol_version = LIVE_CTL_PROTOCOL_VERSION + 7;
    let resp = dispatcher.dispatch_request(&mut app, &bad_ver);
    assert_eq!(
        resp.error.expect("bad version").kind,
        CtlErrorCode::UnsupportedProtocolVersion
    );

    let empty_method = CtlRequest::new(3_u64, "   ", json!(null));
    let resp = dispatcher.dispatch_request(&mut app, &empty_method);
    assert_eq!(
        resp.error.expect("empty method").kind,
        CtlErrorCode::InvalidRequest
    );

    let unknown_method = CtlRequest::new(4_u64, "engine.nonexistent_command", json!({}));
    let resp = dispatcher.dispatch_request(&mut app, &unknown_method);
    assert_eq!(
        resp.error.expect("unknown method").kind,
        CtlErrorCode::MethodNotFound
    );

    let bad_ping_params = CtlRequest::new(5_u64, CTL_METHOD_PING, json!({ "unexpected": 1 }));
    let resp = dispatcher.dispatch_request(&mut app, &bad_ping_params);
    assert_eq!(
        resp.error.expect("bad ping params").kind,
        CtlErrorCode::InvalidParams
    );

    // 3. Oversized payloads (both newline-terminated and unbounded streams without '\n').
    let tiny_codec = NdjsonCodec::with_max_frame_bytes(32);
    let ping_req = CtlRequest::from_command(6_u64, &CtlCommand::Ping).expect("ping");
    let mut buf = Vec::from(b"stale_data".as_slice());
    let err = tiny_codec
        .encode_request_into(&ping_req, &mut buf)
        .expect_err("oversized encode must fail");
    assert_eq!(err.kind, CtlErrorCode::FrameTooLarge);
    assert!(
        buf.is_empty(),
        "out buffer must be cleared on FrameTooLarge"
    );

    let unbounded_payload = vec![b'a'; 1024];
    let mut unbounded_reader = Cursor::new(unbounded_payload.as_slice());
    let err = tiny_codec
        .read_line_frame_into(&mut unbounded_reader, &mut buf)
        .expect_err("unbounded line without newline must fail with FrameTooLarge");
    assert_eq!(err.kind, CtlErrorCode::FrameTooLarge);
    assert!(buf.is_empty());

    let mut sink = Vec::new();
    let err = tiny_codec
        .write_line_frame_bytes(&mut sink, &unbounded_payload)
        .expect_err("oversized write must fail");
    assert_eq!(err.kind, CtlErrorCode::FrameTooLarge);

    // Oversized inline trace export & unauthorized / path-traversal file trace export.
    let err = dispatcher
        .dispatch_command(
            &mut app,
            CtlCommand::PerfTraceExport(PerfTraceExportParams {
                format: TraceExportFormat::ChromeTraceJson,
                last_n_frames: Some(4),
                frame_range: None,
                mode: TraceExportMode::Inline,
                output_path: None,
            }),
        )
        .expect_err("oversized inline trace must fail");
    assert_eq!(err.kind, CtlErrorCode::FrameTooLarge);

    let err = dispatcher
        .dispatch_command(
            &mut app,
            CtlCommand::PerfTraceExport(PerfTraceExportParams {
                format: TraceExportFormat::ChromeTraceJson,
                last_n_frames: Some(4),
                frame_range: None,
                mode: TraceExportMode::File,
                output_path: Some("trace.json".to_owned()),
            }),
        )
        .expect_err("file export without export_dir must fail");
    assert_eq!(err.kind, CtlErrorCode::InvalidParams);

    dispatcher.set_profiler_export_dir(Some(std::env::temp_dir()));
    for bad_path in ["../escape.json", "/etc/passwd", "   "] {
        let err = dispatcher
            .dispatch_command(
                &mut app,
                CtlCommand::PerfTraceExport(PerfTraceExportParams {
                    format: TraceExportFormat::ChromeTraceJson,
                    last_n_frames: Some(1),
                    frame_range: None,
                    mode: TraceExportMode::File,
                    output_path: Some(bad_path.to_owned()),
                }),
            )
            .expect_err("unsafe export path must fail");
        assert_eq!(err.kind, CtlErrorCode::InvalidParams);
    }

    // 4. Unenabled gated commands in read-only mode -> deterministic MutationDisabled.
    let tick_before = app.tick();
    let gated_commands = [
        CtlCommand::WorldSetField(SetFieldParams {
            entity_bits: 1,
            component: "TelemetryProbe".to_owned(),
            field: "energy".to_owned(),
            value: SerializedFieldValue::F32(50.0),
        }),
        CtlCommand::WorldStepTicks(StepTicksParams { ticks: 1 }),
        CtlCommand::InputInject(InputInjectParams {
            move_axis: Some([1.0, 0.0]),
            ..InputInjectParams::default()
        }),
        CtlCommand::TimeMachineSeek(TimeMachineSeekParams {
            target_tick: 0,
            branch_id: None,
        }),
        CtlCommand::TimeMachineStep(TimeMachineStepParams {
            ticks: 1,
            capture_keyframe: false,
        }),
        CtlCommand::TimeMachineBranch(TimeMachineBranchParams {
            fork_tick: 0,
            source_branch_id: None,
            new_branch_id: None,
        }),
        CtlCommand::AnimGraphSetParam(AnimGraphSetParamParams {
            entity_bits: 1,
            param_name: "speed".to_owned(),
            value: AnimParamValueDoc::Float(1.0),
        }),
        CtlCommand::PerfProfilerControl(PerfProfilerControlParams {
            action: ProfilerControlAction::Disable,
            stage_filter: None,
            min_duration_us: None,
            max_depth: None,
            clear_filter: false,
        }),
        CtlCommand::PerfProfilerControl(PerfProfilerControlParams {
            action: ProfilerControlAction::Clear,
            stage_filter: None,
            min_duration_us: None,
            max_depth: None,
            clear_filter: false,
        }),
    ];
    for cmd in gated_commands {
        let err = dispatcher
            .dispatch_command(&mut app, cmd)
            .expect_err("gated command must fail in read-only mode");
        assert_eq!(err.kind, CtlErrorCode::MutationDisabled);
        assert_eq!(err.code, CtlErrorCode::MutationDisabled.numeric_code());
    }
    assert_eq!(
        app.tick(),
        tick_before,
        "read-only mode must not mutate tick"
    );

    // Step limit boundary when mutations are enabled.
    dispatcher.set_config(LiveCtlConfig {
        max_step_ticks: 10,
        allow_world_mutations: true,
    });
    let zero_step = dispatcher
        .dispatch_command(
            &mut app,
            CtlCommand::WorldStepTicks(StepTicksParams { ticks: 0 }),
        )
        .expect_err("ticks=0 must fail");
    assert_eq!(zero_step.kind, CtlErrorCode::InvalidParams);
    let over_step = dispatcher
        .dispatch_command(
            &mut app,
            CtlCommand::WorldStepTicks(StepTicksParams { ticks: 11 }),
        )
        .expect_err("ticks>max_step_ticks must fail");
    assert_eq!(over_step.kind, CtlErrorCode::StepLimitExceeded);

    // Stream recovery: malformed line followed by valid ping line in serve_ndjson_stream.
    let ping_line = codec.encode_request(&ping_req).expect("encode ping");
    let stream_input = format!("{{broken_json\n{ping_line}");
    let mut reader = Cursor::new(stream_input.as_bytes());
    let mut writer = Vec::new();
    let processed =
        serve_ndjson_stream(&mut dispatcher, &mut app, &mut reader, &mut writer, &codec)
            .expect("serve_ndjson_stream must not fail on malformed JSON line");
    assert_eq!(processed, 2);
    let output_str = std::str::from_utf8(&writer).expect("utf8 output");
    let lines: Vec<&str> = output_str.lines().collect();
    assert_eq!(lines.len(), 2);
    let resp0 = codec.decode_response_line(lines[0]).expect("resp 0");
    assert_eq!(resp0.error.expect("err 0").kind, CtlErrorCode::ParseError);
    let resp1 = codec.decode_response_line(lines[1]).expect("resp 1");
    let pong: PingReply = resp1.decode_result().expect("pong reply");
    assert!(pong.pong);
}

#[test]
fn fault_injection_out_of_bounds_indices_corrupt_payloads_and_sequential_determinism() {
    // 1. Out-of-bounds indices & edge ranges on FrameTimelineRing and TimelinePanel.
    let mut clamped_ring = FrameTimelineRing::new(0);
    assert_eq!(clamped_ring.capacity(), 1);
    assert!(clamped_ring.get_chronological(0).is_none());
    assert!(clamped_ring.get_chronological(usize::MAX).is_none());
    assert!(clamped_ring.find_by_tick(0).is_none());

    clamped_ring.push(make_step_report(10));
    clamped_ring.push(make_step_report(20));
    assert_eq!(clamped_ring.len(), 1);
    assert_eq!(clamped_ring.evicted_count(), 1);
    assert_eq!(clamped_ring.get_chronological(0).map(|r| r.tick), Some(20));
    assert!(clamped_ring.get_chronological(1).is_none());
    assert!(clamped_ring.find_by_tick(10).is_none());

    let mut inverted_range = Vec::new();
    clamped_ring.query_tick_range_into(50, 10, &mut inverted_range);
    assert!(inverted_range.is_empty());

    let mut panel = TimelinePanel::with_capacity(4);
    panel.set_playback_rate(f32::NAN);
    panel.set_zoom(f32::INFINITY);
    assert!((panel.playback_rate() - 1.0).abs() < f32::EPSILON);
    assert!((panel.zoom() - 1.0).abs() < f32::EPSILON);
    panel.record_step(make_step_report(5));
    assert_eq!(panel.scrub_to(u64::MAX), 5);
    assert_eq!(panel.step_backward(), 5);
    assert_eq!(panel.step_forward(), 5);

    // 2. Corrupt cursors & out-of-bounds pagination on HeadlessInspector.
    let (app, inspector) = build_probe_app();
    for bad_cursor in [
        "",
        "v2:0000000000000001:00",
        "v1:short:deadbeef",
        "v1:0000000000000001:zzzz",
        "v1:0000000000000001:0000000000000000000000000000000000000000000000000000000000000000:extra",
    ] {
        let err = SnapshotCursor::decode(bad_cursor).expect_err("corrupt cursor must fail");
        assert!(matches!(
            err,
            InspectorError::Serialization {
                format: "cursor",
                ..
            }
        ));
    }

    let oob_summary = inspector.snapshot_world(
        &app,
        &EntityQuery {
            component: None,
            entity_bits: None,
            offset: usize::MAX,
            limit: Some(usize::MAX),
        },
    );
    assert!(oob_summary.entities.is_empty());
    assert_eq!(oob_summary.matched_entity_count, 8);

    let zero_limit = inspector
        .query_world(&app, &EntityFilterQuery::new().with_limit(0))
        .expect("limit=0 query");
    assert!(zero_limit.entities.is_empty());
    assert!(zero_limit.has_more);

    // 3. Corrupt binary timeline & out-of-range tick reconstruction.
    let err = CompressedTimeline::from_bytes(&[]).expect_err("empty bytes must fail");
    assert!(matches!(
        err,
        InspectorError::TimelineCodec {
            kind: "truncated_input",
            ..
        }
    ));
    let err = CompressedTimeline::from_bytes(&[0_u8; 48]).expect_err("bad magic must fail");
    assert!(matches!(
        err,
        InspectorError::TimelineCodec {
            kind: "corrupt_payload",
            ..
        }
    ));

    // 4. Sequential sampling snapshot determinism across two independent runs.
    let run_sequential_capture = || -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, String) {
        let (mut sim_app, sim_inspector) = build_probe_app();
        let mut ring = FrameTimelineRing::new(16);
        let mut summaries = Vec::with_capacity(24);
        for _ in 0..24 {
            let res = sim_inspector
                .execute(&mut sim_app, HeadlessCommand::StepFixedTicks { ticks: 1 })
                .expect("step fixed tick");
            if let HeadlessResponse::Stepped(report) = res {
                ring.push(report);
            }
            summaries.push(sim_inspector.snapshot_world(&sim_app, &EntityQuery::default()));
        }

        let mut ring_json = Vec::new();
        ring.to_json_into(&mut ring_json).expect("ring json");

        let mut world_json = Vec::new();
        sim_inspector
            .export_world_snapshot_into(
                &sim_app,
                &EntityQuery::default(),
                SnapshotFormat::Json,
                &mut world_json,
            )
            .expect("world json");

        let compressed = CompressedTimeline::encode(&summaries, TimelineCodecConfig::new(8))
            .expect("compress timeline");
        let err = compressed
            .reconstruct_tick(u64::MAX)
            .expect_err("out-of-range tick must fail");
        assert!(matches!(
            err,
            InspectorError::TimelineCodec {
                kind: "tick_out_of_range",
                ..
            }
        ));

        let mut timeline_bytes = Vec::new();
        compressed
            .to_bytes_into(&mut timeline_bytes)
            .expect("to_bytes_into");
        assert_eq!(
            timeline_bytes,
            compressed.to_bytes().expect("to_bytes parity")
        );

        let mut corrupted = timeline_bytes.clone();
        let last_idx = corrupted.len() - 1;
        corrupted[last_idx] ^= 0x01;
        assert!(CompressedTimeline::from_bytes(&corrupted).is_err());

        let span_ring = build_deterministic_span_ring(16);
        let flame_summary = summarize_flamegraph(&span_ring, &FlamegraphQuery::default());
        assert!(!flame_summary.node_tree.is_empty());

        let mut trace_json = Vec::new();
        ChromeTraceExporter::export_json_into(
            &span_ring,
            &ChromeTraceExportConfig::default(),
            &mut trace_json,
        )
        .expect("chrome trace json_into");
        let mut trace_sha = String::with_capacity(64);
        compute_sha256_hex_into(&trace_json, &mut trace_sha);

        (ring_json, world_json, timeline_bytes, trace_json, trace_sha)
    };

    let run_a = run_sequential_capture();
    let run_b = run_sequential_capture();
    assert_eq!(
        run_a, run_b,
        "sequential sampling snapshots must be bit-for-bit deterministic"
    );
}

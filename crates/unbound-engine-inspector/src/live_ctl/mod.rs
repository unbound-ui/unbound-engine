pub mod codec;
pub mod dispatcher;
pub mod protocol;
pub mod time_machine;
pub mod transport;

pub use codec::{DEFAULT_MAX_FRAME_BYTES, NdjsonCodec};
pub use dispatcher::{DEFAULT_MAX_STEP_TICKS, LiveCtlConfig, LiveCtlDispatcher};
pub use protocol::{
    ANIM_GRAPH_INSPECT_MAX_RECENT_EVENTS, AnimGraphInspectParams, AnimGraphInspectReply,
    AnimGraphSetParamParams, AnimGraphSetParamReply, AnimGraphValidateParams,
    AnimGraphValidateReply, CTL_METHOD_ANIM_GRAPH_INSPECT, CTL_METHOD_ANIM_GRAPH_SET_PARAM,
    CTL_METHOD_ANIM_GRAPH_VALIDATE, CTL_METHOD_CAPABILITIES, CTL_METHOD_EVENT_BP_TRACE_TICK, CTL_METHOD_INPUT_INJECT, CTL_METHOD_PERF_BUDGET_REPORT,
    CTL_METHOD_PERF_FLAMEGRAPH, CTL_METHOD_PERF_PROFILER_CONTROL, CTL_METHOD_PERF_TELEMETRY,
    CTL_METHOD_PERF_TRACE_EXPORT, CTL_METHOD_PING, CTL_METHOD_SNAPSHOT_HASH,
    CTL_METHOD_TIME_MACHINE_BRANCH, CTL_METHOD_TIME_MACHINE_DIFF, CTL_METHOD_TIME_MACHINE_SEEK,
    CTL_METHOD_TIME_MACHINE_SNAPSHOT, CTL_METHOD_TIME_MACHINE_STATUS, CTL_METHOD_TIME_MACHINE_STEP,
    CTL_METHOD_WORLD_INSPECT_ENTITY, CTL_METHOD_WORLD_QUERY_ENTITIES, CTL_METHOD_WORLD_SET_FIELD,
    CTL_METHOD_WORLD_STEP_TICKS, CTL_METHOD_WORLD_SUMMARY, CapabilitiesReply, CtlCommand,
    CtlCommandResult, CtlError, CtlErrorCode, CtlRequest, CtlRequestId, CtlResponse,
    FieldUpdatedReply, InputInjectParams, InputInjectReply, InspectEntityParams,
    EventBpTraceTickParams, EventBpTraceTickReply, LIVE_CTL_JSONRPC_VERSION,
    LIVE_CTL_PROTOCOL_VERSION, LIVE_CTL_SUPPORTED_METHODS, LiveAnimGraphState,
    LiveAnimMachineState, LiveEventBpTraceEntry,
    PerfBudgetMetricEntry, PerfBudgetReportParams, PerfBudgetReportReply, PerfBudgetVerdictKind,
    PerfFlamegraphParams, PerfFlamegraphReply, PerfProfilerControlParams, PerfProfilerControlReply,
    PerfTelemetryReply, PerfTraceExportParams, PerfTraceExportReply, PingReply,
    ProfilerControlAction, SerializedAllocBudgetReport, SerializedPerfBudgetBaseline,
    SerializedPerfPercentiles, SetFieldParams, SnapshotHashReply, StepTicksParams,
    TimeMachineBranchParams, TimeMachineBranchReply, TimeMachineDiffParams, TimeMachineDiffReply,
    TimeMachineDiffStrategy, TimeMachineSeekParams, TimeMachineSeekReply,
    TimeMachineSnapshotParams, TimeMachineSnapshotReply, TimeMachineStatusReply,
    TimeMachineStepParams, TimeMachineStepReply, TraceExportFormat, TraceExportMode,
    WorldSummaryParams,
};
pub use time_machine::{
    DEFAULT_TM_KEYFRAME_INTERVAL, DEFAULT_TM_MAX_KEYFRAMES, DEFAULT_TM_MAX_MEMORY_BYTES,
    LiveCtlTimeMachine, default_live_ctl_timeline_config,
};
pub use transport::{
    DEFAULT_LOOPBACK_IO_TIMEOUT, InMemoryCtlTransport, LoopbackCtlClient, LoopbackCtlServer,
    serve_ndjson_stream,
};

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{
        CTL_METHOD_PING, CtlCommand, CtlErrorCode, CtlRequest, CtlRequestId, CtlResponse,
        LIVE_CTL_PROTOCOL_VERSION, NdjsonCodec,
    };

    #[test]
    fn ndjson_codec_roundtrips_request_and_response_and_enforces_frame_limit() {
        let codec = NdjsonCodec::new();
        let req = CtlRequest::from_command(7_u64, &CtlCommand::Ping).expect("build ping request");
        let encoded = codec.encode_request(&req).expect("encode ping request");
        assert!(encoded.ends_with('\n'));
        assert_eq!(encoded.matches('\n').count(), 1);
        let decoded = codec
            .decode_request_line(&encoded)
            .expect("decode ping request");
        assert_eq!(decoded, req);

        let resp = CtlResponse::ok(CtlRequestId::Number(7), json!({ "pong": true }));
        let encoded_resp = codec.encode_response(&resp).expect("encode response");
        let decoded_resp = codec
            .decode_response_line(&encoded_resp)
            .expect("decode response");
        assert_eq!(decoded_resp, resp);

        let tiny_codec = NdjsonCodec::with_max_frame_bytes(16);
        let too_large = tiny_codec
            .encode_request(&req)
            .expect_err("oversized frame must fail");
        assert_eq!(too_large.kind, CtlErrorCode::FrameTooLarge);
        assert_eq!(too_large.code, CtlErrorCode::FrameTooLarge.numeric_code());
    }

    #[test]
    fn request_envelope_rejects_mismatched_versions_and_empty_method() {
        let mut bad_proto = CtlRequest::new(1_u64, CTL_METHOD_PING, json!(null));
        bad_proto.protocol_version = LIVE_CTL_PROTOCOL_VERSION + 99;
        let err = CtlCommand::from_request(&bad_proto).expect_err("bad protocol_version must fail");
        assert_eq!(err.kind, CtlErrorCode::UnsupportedProtocolVersion);

        let mut bad_rpc = CtlRequest::new(2_u64, CTL_METHOD_PING, json!(null));
        bad_rpc.jsonrpc = "1.0".to_owned();
        let err = CtlCommand::from_request(&bad_rpc).expect_err("bad jsonrpc version must fail");
        assert_eq!(err.kind, CtlErrorCode::InvalidRequest);

        let empty_method = CtlRequest::new("req-3", "   ", json!(null));
        let err = CtlCommand::from_request(&empty_method).expect_err("empty method must fail");
        assert_eq!(err.kind, CtlErrorCode::InvalidRequest);
    }
}

pub mod capability;
pub mod codec;
pub mod dispatcher;
pub mod gateway;
pub mod protocol;
pub mod time_machine;
pub mod transport;

pub use capability::{
    CAP_LIVE_CTL_CAPABILITIES, CAP_LIVE_CTL_PING, LIVE_CTL_CAPABILITY_PROVIDER_ID,
    LiveCtlCapabilityProvider, canonical_capability_name, capability_risk_for_method,
    ctl_error_to_capability_error, live_ctl_method_from_capability,
};
pub use codec::{DEFAULT_MAX_FRAME_BYTES, NdjsonCodec};
pub use dispatcher::{DEFAULT_MAX_STEP_TICKS, LiveCtlConfig, LiveCtlDispatcher};
pub use gateway::{
    DEFAULT_CONTROL_PLANE_APP_NAME, DEFAULT_CONTROL_PLANE_QUEUE_CAPACITY,
    DEFAULT_CONTROL_PLANE_REQUEST_TIMEOUT, LiveCtlControlPlaneConfig, LiveCtlControlPlaneHost,
    LocalIpcHttpResponse, send_local_ipc_http_request,
};
pub use protocol::{
    ANIM_GRAPH_INSPECT_MAX_RECENT_EVENTS, AnimGraphInspectParams, AnimGraphInspectReply,
    AnimGraphSetParamParams, AnimGraphSetParamReply, AnimGraphValidateParams,
    AnimGraphValidateReply, CTL_METHOD_ANIM_GRAPH_INSPECT, CTL_METHOD_ANIM_GRAPH_SET_PARAM,
    CTL_METHOD_ANIM_GRAPH_VALIDATE, CTL_METHOD_CAPABILITIES, CTL_METHOD_EVENT_BP_TRACE_TICK,
    CTL_METHOD_INPUT_INJECT, CTL_METHOD_PERF_BUDGET_REPORT, CTL_METHOD_PERF_FLAMEGRAPH,
    CTL_METHOD_PERF_PROFILER_CONTROL, CTL_METHOD_PERF_TELEMETRY, CTL_METHOD_PERF_TRACE_EXPORT,
    CTL_METHOD_PING, CTL_METHOD_SNAPSHOT_HASH, CTL_METHOD_TIME_MACHINE_BRANCH,
    CTL_METHOD_TIME_MACHINE_DIFF, CTL_METHOD_TIME_MACHINE_SEEK, CTL_METHOD_TIME_MACHINE_SNAPSHOT,
    CTL_METHOD_TIME_MACHINE_STATUS, CTL_METHOD_TIME_MACHINE_STEP, CTL_METHOD_WORLD_INSPECT_ENTITY,
    CTL_METHOD_WORLD_QUERY_ENTITIES, CTL_METHOD_WORLD_SET_FIELD, CTL_METHOD_WORLD_STEP_TICKS,
    CTL_METHOD_WORLD_SUMMARY, CapabilitiesReply, CtlCommand, CtlCommandResult, CtlError,
    CtlErrorCode, CtlRequest, CtlRequestId, CtlResponse, EventBpTraceTickParams,
    EventBpTraceTickReply, FieldUpdatedReply, InputInjectParams, InputInjectReply,
    InspectEntityParams, LIVE_CTL_JSONRPC_VERSION, LIVE_CTL_PROTOCOL_VERSION,
    LIVE_CTL_SUPPORTED_METHODS, LiveAnimGraphState, LiveAnimMachineState, LiveEventBpTraceEntry,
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

    #[test]
    fn capability_provider_registers_all_live_ctl_specs_with_schemas_and_risk_tiers() {
        use std::collections::BTreeSet;

        use unbound_app_control_plane::capability::{
            CapabilityProvider, CapabilityRegistry, CapabilityRisk, validate_capability_name,
        };

        use super::{
            CAP_LIVE_CTL_CAPABILITIES, CAP_LIVE_CTL_PING, CTL_METHOD_TIME_MACHINE_BRANCH,
            CTL_METHOD_TIME_MACHINE_SEEK, CTL_METHOD_WORLD_SET_FIELD, CTL_METHOD_WORLD_STEP_TICKS,
            CTL_METHOD_WORLD_SUMMARY, LIVE_CTL_CAPABILITY_PROVIDER_ID, LIVE_CTL_SUPPORTED_METHODS,
            LiveCtlCapabilityProvider, canonical_capability_name, capability_risk_for_method,
            live_ctl_method_from_capability,
        };

        let provider = LiveCtlCapabilityProvider::new();
        assert_eq!(provider.provider_id(), LIVE_CTL_CAPABILITY_PROVIDER_ID);

        let specs = provider.specs();
        assert_eq!(specs.len(), LIVE_CTL_SUPPORTED_METHODS.len());

        let mut registry = CapabilityRegistry::new();
        registry
            .register_provider(&provider)
            .expect("all live_ctl capability specs must register cleanly");
        assert_eq!(registry.len(), LIVE_CTL_SUPPORTED_METHODS.len());

        let mut mcp_names = BTreeSet::new();
        let mut read_only_count = 0usize;
        let mut mutating_count = 0usize;
        let mut destructive_count = 0usize;

        for spec in &specs {
            validate_capability_name(&spec.name).expect("canonical <namespace>.<verb> name");
            assert!(!spec.description.is_empty());
            assert!(spec.group.is_some());
            assert_eq!(
                spec.input_schema.get("type").and_then(|v| v.as_str()),
                Some("object")
            );
            assert!(spec.input_schema.get("properties").is_some());
            assert!(mcp_names.insert(spec.mcp_tool_name()));
            let raw_method = live_ctl_method_from_capability(&spec.name)
                .expect("every capability must map back to a live_ctl method");
            assert_eq!(
                canonical_capability_name(raw_method),
                Some(spec.name.as_str())
            );
            assert_eq!(capability_risk_for_method(&spec.name), Some(spec.risk));
            match spec.risk {
                CapabilityRisk::ReadOnly => read_only_count += 1,
                CapabilityRisk::Mutating => mutating_count += 1,
                CapabilityRisk::Destructive => destructive_count += 1,
            }
        }

        assert_eq!(read_only_count, 15);
        assert_eq!(mutating_count, 7);
        assert_eq!(destructive_count, 2);
        assert_eq!(
            capability_risk_for_method(CAP_LIVE_CTL_PING),
            Some(CapabilityRisk::ReadOnly)
        );
        assert_eq!(
            capability_risk_for_method(CAP_LIVE_CTL_CAPABILITIES),
            Some(CapabilityRisk::ReadOnly)
        );
        assert_eq!(
            capability_risk_for_method(CTL_METHOD_WORLD_SUMMARY),
            Some(CapabilityRisk::ReadOnly)
        );
        assert_eq!(
            capability_risk_for_method(CTL_METHOD_WORLD_SET_FIELD),
            Some(CapabilityRisk::Mutating)
        );
        assert_eq!(
            capability_risk_for_method(CTL_METHOD_WORLD_STEP_TICKS),
            Some(CapabilityRisk::Mutating)
        );
        assert_eq!(
            capability_risk_for_method(CTL_METHOD_TIME_MACHINE_SEEK),
            Some(CapabilityRisk::Destructive)
        );
        assert_eq!(
            capability_risk_for_method(CTL_METHOD_TIME_MACHINE_BRANCH),
            Some(CapabilityRisk::Destructive)
        );

        let ro_provider = LiveCtlCapabilityProvider::read_only();
        let ro_specs = ro_provider.specs();
        assert_eq!(ro_specs.len(), 15);
        assert!(
            ro_specs
                .iter()
                .all(|spec| spec.risk == CapabilityRisk::ReadOnly)
        );
    }

    #[test]
    fn ctl_error_maps_to_expected_capability_error_variants() {
        use unbound_app_control_plane::capability::{CapabilityError, CapabilityRisk};

        use super::{CtlError, CtlErrorCode, ctl_error_to_capability_error};

        let not_found = ctl_error_to_capability_error(
            &CtlError::new(CtlErrorCode::MethodNotFound, "unknown method")
                .with_data(json!({ "method": "foo.bar" })),
        );
        assert!(matches!(
            not_found,
            CapabilityError::NotFound {
                capability: Some(ref cap),
                ..
            } if cap == "foo.bar"
        ));

        let denied = ctl_error_to_capability_error(&CtlError::new(
            CtlErrorCode::MutationDisabled,
            "mutations disabled",
        ));
        assert!(matches!(
            denied,
            CapabilityError::PermissionDenied {
                required_risk: Some(CapabilityRisk::Mutating),
                ..
            }
        ));

        let invalid =
            ctl_error_to_capability_error(&CtlError::new(CtlErrorCode::InvalidParams, "bad ticks"));
        assert!(matches!(invalid, CapabilityError::InvalidInput { .. }));

        let busy =
            ctl_error_to_capability_error(&CtlError::new(CtlErrorCode::TransportClosed, "closed"));
        assert!(matches!(busy, CapabilityError::Busy { .. }));
    }
}

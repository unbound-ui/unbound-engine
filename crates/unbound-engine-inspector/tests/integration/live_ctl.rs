use std::io::Cursor;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use serde_json::json;
use unbound_engine_assets::SerializedFieldValue;
use unbound_engine_core::{
    DeterministicRng, EngineApp, EvictionPolicy, InputState, Inspectable, SimPerfRecorder, Stage,
    TimelineConfig, Vec2, Vec3, blake3_hash,
};
use unbound_engine_inspector::live_ctl::{LoopbackCtlClient, LoopbackCtlServer};
use unbound_engine_inspector::{
    CTL_METHOD_CAPABILITIES, CTL_METHOD_INPUT_INJECT, CTL_METHOD_PERF_TELEMETRY, CTL_METHOD_PING,
    CTL_METHOD_SNAPSHOT_HASH, CTL_METHOD_TIME_MACHINE_BRANCH, CTL_METHOD_TIME_MACHINE_DIFF,
    CTL_METHOD_TIME_MACHINE_SEEK, CTL_METHOD_TIME_MACHINE_SNAPSHOT, CTL_METHOD_TIME_MACHINE_STATUS,
    CTL_METHOD_TIME_MACHINE_STEP, CTL_METHOD_WORLD_INSPECT_ENTITY, CTL_METHOD_WORLD_QUERY_ENTITIES,
    CTL_METHOD_WORLD_STEP_TICKS, CTL_METHOD_WORLD_SUMMARY, CapabilitiesReply, CtlCommand,
    CtlErrorCode, CtlRequest, CtlRequestId, CtlResponse, EntityFilterQuery, EntityName,
    EntityPersistentId, EntitySnapshot, FieldUpdatedReply, FilteredWorldSnapshot,
    HeadlessInspector, InMemoryCtlTransport, InputInjectParams, InputInjectReply,
    InspectEntityParams, InspectorComponentRegistry, LIVE_CTL_JSONRPC_VERSION,
    LIVE_CTL_PROTOCOL_VERSION, LiveCtlConfig, LiveCtlDispatcher, NdjsonCodec, PerfTelemetryReply,
    PingReply, SetFieldParams, SnapshotHashReply, SpatialAabb, StepExecutionReport,
    StepTicksParams, SubsystemHashes, TimeMachineBranchParams, TimeMachineBranchReply,
    TimeMachineDiffParams, TimeMachineDiffReply, TimeMachineDiffStrategy, TimeMachineSeekParams,
    TimeMachineSeekReply, TimeMachineSnapshotParams, TimeMachineSnapshotReply,
    TimeMachineStatusReply, TimeMachineStepParams, TimeMachineStepReply, WorldSummary,
    WorldSummaryParams, serve_ndjson_stream,
};

#[derive(Debug, Default, Clone, PartialEq, Inspectable)]
struct LiveCtlBody {
    position: Vec3,
    #[inspect(min = 0.0, max = 100.0, step = 1.0)]
    speed: f32,
    #[inspect(read_only)]
    tag_id: u64,
    active: bool,
}

#[derive(Debug, Default, Clone, PartialEq, Inspectable)]
struct LiveCtlAgent {
    label: String,
    hp: i32,
}

fn build_live_ctl_app() -> (EngineApp, LiveCtlDispatcher, u64, u64) {
    let mut registry = InspectorComponentRegistry::new();
    registry.register::<LiveCtlBody>();
    registry.register::<LiveCtlAgent>();

    let mut app = EngineApp::new();
    app.insert_resource(DeterministicRng::new(20261226));
    app.insert_resource(InputState::default());

    let mut perf = SimPerfRecorder::with_capacity(8);
    for sample in [120_u64, 150, 200, 180, 250] {
        perf.record_sample_us(sample);
    }
    app.insert_resource(perf);

    app.add_system(Stage::FixedUpdate, "live_ctl_motion", |ctx| {
        let move_axis = ctx
            .resources
            .get::<InputState>()
            .map_or(Vec2::ZERO, |input| input.move_axis);
        if let Some(rng) = ctx.resources.get_mut::<DeterministicRng>() {
            let _ = rng.next_u64();
        }
        ctx.world
            .for_each_deterministic_mut::<LiveCtlBody>(|_entity, body| {
                if body.active {
                    body.position.x += move_axis.x * body.speed * 0.1;
                    body.position.z += move_axis.y * body.speed * 0.1;
                }
            });
    });

    let hero = app.world_mut().spawn((
        EntityName::new("HeroUnit"),
        EntityPersistentId::new("unit:hero:01"),
        LiveCtlBody {
            position: Vec3::new(0.0, 0.0, 0.0),
            speed: 10.0,
            tag_id: 1001,
            active: true,
        },
        LiveCtlAgent {
            label: "alpha".to_owned(),
            hp: 100,
        },
    ));
    let drone = app.world_mut().spawn((
        EntityName::new("ScoutDrone"),
        EntityPersistentId::new("unit:drone:02"),
        LiveCtlBody {
            position: Vec3::new(50.0, 2.0, -30.0),
            speed: 5.0,
            tag_id: 2002,
            active: false,
        },
    ));

    let mut dispatcher = LiveCtlDispatcher::new(HeadlessInspector::with_registry(registry));
    dispatcher.set_subsystems(
        SubsystemHashes::new()
            .with_physics(blake3_hash(b"live_ctl_phys_v1"))
            .with_nav(blake3_hash(b"live_ctl_nav_v1"))
            .with_animation(blake3_hash(b"live_ctl_anim_v1")),
    );

    (app, dispatcher, hero.to_bits().get(), drone.to_bits().get())
}

#[test]
fn live_ctl_in_memory_transport_covers_all_core_commands_and_deterministic_stepping() {
    let (mut app, mut dispatcher, hero_bits, drone_bits) = build_live_ctl_app();
    let mut transport = InMemoryCtlTransport::new();

    let ping_resp = transport
        .roundtrip_command(&mut dispatcher, &mut app, 1_u64, &CtlCommand::Ping)
        .expect("ping roundtrip");
    assert!(ping_resp.is_ok());
    assert_eq!(ping_resp.jsonrpc, LIVE_CTL_JSONRPC_VERSION);
    assert_eq!(ping_resp.protocol_version, LIVE_CTL_PROTOCOL_VERSION);
    assert_eq!(ping_resp.id, CtlRequestId::Number(1));
    let ping: PingReply = ping_resp.decode_result().expect("decode ping");
    assert!(ping.pong);
    assert_eq!(ping.protocol_version, LIVE_CTL_PROTOCOL_VERSION);
    assert_eq!(ping.tick, 0);

    let caps_resp = transport
        .roundtrip_command(
            &mut dispatcher,
            &mut app,
            "caps-1",
            &CtlCommand::Capabilities,
        )
        .expect("capabilities roundtrip");
    let caps: CapabilitiesReply = caps_resp.decode_result().expect("decode capabilities");
    assert_eq!(caps.protocol_version, LIVE_CTL_PROTOCOL_VERSION);
    assert!(caps.headless_in_memory);
    assert!(caps.ndjson_framing);
    for method in [
        CTL_METHOD_PING,
        CTL_METHOD_CAPABILITIES,
        CTL_METHOD_WORLD_SUMMARY,
        CTL_METHOD_WORLD_QUERY_ENTITIES,
        CTL_METHOD_WORLD_INSPECT_ENTITY,
        CTL_METHOD_WORLD_STEP_TICKS,
        CTL_METHOD_INPUT_INJECT,
        CTL_METHOD_SNAPSHOT_HASH,
        CTL_METHOD_PERF_TELEMETRY,
    ] {
        assert!(
            caps.methods.iter().any(|m| m == method),
            "capabilities missing required method `{method}`"
        );
    }
    assert!(
        caps.registered_components
            .iter()
            .any(|c| c == "LiveCtlBody")
    );

    let summary_resp = transport
        .roundtrip_command(
            &mut dispatcher,
            &mut app,
            2_u64,
            &CtlCommand::WorldSummary(WorldSummaryParams::default()),
        )
        .expect("world.summary roundtrip");
    let summary: WorldSummary = summary_resp.decode_result().expect("decode summary");
    assert_eq!(summary.total_entity_count, 2);
    assert_eq!(summary.matched_entity_count, 2);
    assert_eq!(summary.tick, 0);

    let query_resp = transport
        .roundtrip_command(
            &mut dispatcher,
            &mut app,
            3_u64,
            &CtlCommand::WorldQueryEntities(
                EntityFilterQuery::new()
                    .with_required_component("LiveCtlAgent")
                    .with_persistent_id_prefix("unit:hero:")
                    .with_spatial_aabb(SpatialAabb::new([-5.0, -5.0, -5.0], [5.0, 5.0, 5.0]))
                    .with_limit(10),
            ),
        )
        .expect("world.query_entities roundtrip");
    let queried: FilteredWorldSnapshot = query_resp.decode_result().expect("decode query");
    assert_eq!(queried.total_entity_count, 2);
    assert_eq!(queried.matched_entity_count, 1);
    assert_eq!(queried.entities[0].snapshot.entity_bits, hero_bits);
    assert_eq!(
        queried.entities[0].persistent_id.as_deref(),
        Some("unit:hero:01")
    );

    let inspect_resp = transport
        .roundtrip_command(
            &mut dispatcher,
            &mut app,
            4_u64,
            &CtlCommand::WorldInspectEntity(InspectEntityParams {
                entity_bits: drone_bits,
            }),
        )
        .expect("world.inspect_entity roundtrip");
    let inspected: EntitySnapshot = inspect_resp.decode_result().expect("decode inspect");
    assert_eq!(inspected.entity_bits, drone_bits);
    assert_eq!(inspected.name.as_deref(), Some("ScoutDrone"));
    assert_eq!(inspected.components.len(), 1);
    assert_eq!(inspected.components[0].name, "LiveCtlBody");

    let hash_before: SnapshotHashReply = transport
        .roundtrip_command(&mut dispatcher, &mut app, 5_u64, &CtlCommand::SnapshotHash)
        .expect("snapshot.hash before")
        .decode_result()
        .expect("decode hash before");
    assert_eq!(hash_before.tick, 0);
    assert_eq!(hash_before.entity_count, 2);
    assert!(
        hash_before
            .layered_hash
            .to_layered()
            .expect("layered hash before")
            .verify_world_hash()
    );

    let inject_resp = transport
        .roundtrip_command(
            &mut dispatcher,
            &mut app,
            6_u64,
            &CtlCommand::InputInject(InputInjectParams {
                move_axis: Some([1.0, -0.5]),
                aim_dir: Some([0.0, 1.0]),
                clear_aim_dir: false,
                pause_pressed: Some(false),
                confirm_pressed: Some(true),
                reset: false,
            }),
        )
        .expect("input.inject roundtrip");
    let injected: InputInjectReply = inject_resp.decode_result().expect("decode input.inject");
    assert_eq!(injected.move_axis, [1.0, -0.5]);
    assert_eq!(injected.aim_dir, Some([0.0, 1.0]));
    assert!(injected.confirm_pressed);
    assert_eq!(injected.input_hash.len(), 64);

    let hash_after_input: SnapshotHashReply = transport
        .roundtrip_command(&mut dispatcher, &mut app, 7_u64, &CtlCommand::SnapshotHash)
        .expect("snapshot.hash after input")
        .decode_result()
        .expect("decode hash after input");
    assert_eq!(
        hash_after_input.layered_hash.input_hash,
        injected.input_hash
    );
    assert_ne!(hash_after_input.world_hash, hash_before.world_hash);

    let set_resp = transport
        .roundtrip_command(
            &mut dispatcher,
            &mut app,
            8_u64,
            &CtlCommand::WorldSetField(SetFieldParams {
                entity_bits: hero_bits,
                component: "LiveCtlBody".to_owned(),
                field: "speed".to_owned(),
                value: SerializedFieldValue::F32(20.0),
            }),
        )
        .expect("world.set_field roundtrip");
    let updated: FieldUpdatedReply = set_resp.decode_result().expect("decode set_field");
    assert_eq!(updated.previous, SerializedFieldValue::F32(10.0));
    assert_eq!(updated.current, SerializedFieldValue::F32(20.0));

    let step_resp = transport
        .roundtrip_command(
            &mut dispatcher,
            &mut app,
            9_u64,
            &CtlCommand::WorldStepTicks(StepTicksParams { ticks: 5 }),
        )
        .expect("world.step_ticks roundtrip");
    let stepped: StepExecutionReport = step_resp.decode_result().expect("decode step_ticks");
    assert_eq!(stepped.tick, 5);
    assert_eq!(stepped.fixed_steps, 5);
    assert_ne!(stepped.world_hash, hash_after_input.world_hash);

    let hero_after: EntitySnapshot = transport
        .roundtrip_command(
            &mut dispatcher,
            &mut app,
            10_u64,
            &CtlCommand::WorldInspectEntity(InspectEntityParams {
                entity_bits: hero_bits,
            }),
        )
        .expect("inspect hero after step")
        .decode_result()
        .expect("decode hero after step");
    let body_comp = hero_after
        .components
        .iter()
        .find(|c| c.name == "LiveCtlBody")
        .expect("LiveCtlBody component must exist");
    let pos_field = body_comp
        .fields
        .iter()
        .find(|f| f.name == "position")
        .expect("position field must exist");
    assert_eq!(
        pos_field.value,
        SerializedFieldValue::Vec3([10.0, 0.0, -5.0])
    );

    let hash_after_step: SnapshotHashReply = transport
        .roundtrip_command(&mut dispatcher, &mut app, 11_u64, &CtlCommand::SnapshotHash)
        .expect("snapshot.hash after step")
        .decode_result()
        .expect("decode hash after step");
    assert_eq!(hash_after_step.world_hash, stepped.world_hash);

    let telemetry: PerfTelemetryReply = transport
        .roundtrip_command(
            &mut dispatcher,
            &mut app,
            12_u64,
            &CtlCommand::PerfTelemetry,
        )
        .expect("perf.telemetry roundtrip")
        .decode_result()
        .expect("decode perf.telemetry");
    assert_eq!(telemetry.tick, 5);
    assert_eq!(telemetry.entity_count, 2);
    assert_eq!(telemetry.last_step_fixed_ticks, 5);
    assert_eq!(telemetry.commands_failed, 0);
    assert_eq!(telemetry.commands_dispatched, 13);
    let pct = telemetry
        .sim_percentiles
        .expect("SimPerfRecorder percentiles must be reported");
    assert_eq!(pct.sample_count, 5);
    assert_eq!(pct.p50_us, 180);
    assert_eq!(pct.max_us, 250);
}

#[test]
fn live_ctl_returns_structured_errors_without_panicking_for_invalid_inputs_and_unknown_entities() {
    let (mut app, mut dispatcher, hero_bits, _drone_bits) = build_live_ctl_app();
    let mut transport = InMemoryCtlTransport::new();

    let unknown_method = transport
        .roundtrip(
            &mut dispatcher,
            &mut app,
            &CtlRequest::new("err-method", "world.nonexistent", json!({})),
        )
        .expect("unknown method roundtrip");
    assert!(unknown_method.is_err());
    assert_eq!(
        unknown_method.error.as_ref().map(|e| e.kind),
        Some(CtlErrorCode::MethodNotFound)
    );

    let unknown_entity = transport
        .roundtrip_command(
            &mut dispatcher,
            &mut app,
            "err-entity",
            &CtlCommand::WorldInspectEntity(InspectEntityParams {
                entity_bits: 0xDEAD_BEEF_CAFE_BABE,
            }),
        )
        .expect("unknown entity roundtrip");
    assert_eq!(
        unknown_entity.error.as_ref().map(|e| e.kind),
        Some(CtlErrorCode::EntityNotFound)
    );

    let zero_step = transport
        .roundtrip_command(
            &mut dispatcher,
            &mut app,
            "err-zero-step",
            &CtlCommand::WorldStepTicks(StepTicksParams { ticks: 0 }),
        )
        .expect("zero ticks roundtrip");
    assert_eq!(
        zero_step.error.as_ref().map(|e| e.kind),
        Some(CtlErrorCode::InvalidParams)
    );

    dispatcher.set_config(LiveCtlConfig {
        max_step_ticks: 16,
        allow_world_mutations: true,
    });
    let over_step = transport
        .roundtrip_command(
            &mut dispatcher,
            &mut app,
            "err-over-step",
            &CtlCommand::WorldStepTicks(StepTicksParams { ticks: 17 }),
        )
        .expect("over max_step_ticks roundtrip");
    assert_eq!(
        over_step.error.as_ref().map(|e| e.kind),
        Some(CtlErrorCode::StepLimitExceeded)
    );

    let nan_input = dispatcher.dispatch_command(
        &mut app,
        CtlCommand::InputInject(InputInjectParams {
            move_axis: Some([f32::NAN, 0.0]),
            ..InputInjectParams::default()
        }),
    );
    assert_eq!(
        nan_input.expect_err("NaN move_axis must fail").kind,
        CtlErrorCode::InvalidParams
    );

    let ro_field = transport
        .roundtrip_command(
            &mut dispatcher,
            &mut app,
            "err-readonly",
            &CtlCommand::WorldSetField(SetFieldParams {
                entity_bits: hero_bits,
                component: "LiveCtlBody".to_owned(),
                field: "tag_id".to_owned(),
                value: SerializedFieldValue::U64(99),
            }),
        )
        .expect("readonly field roundtrip");
    assert_eq!(
        ro_field.error.as_ref().map(|e| e.kind),
        Some(CtlErrorCode::FieldError)
    );

    transport
        .send_raw_line("{not valid json")
        .expect("enqueue malformed NDJSON");
    assert_eq!(
        transport
            .pump_server(&mut dispatcher, &mut app)
            .expect("pump malformed line"),
        1
    );
    let malformed_resp = transport
        .try_recv_response()
        .expect("receive parse error response")
        .expect("must emit structured parse error response");
    assert_eq!(
        malformed_resp.error.as_ref().map(|e| e.kind),
        Some(CtlErrorCode::ParseError)
    );

    dispatcher.set_config(LiveCtlConfig {
        max_step_ticks: 16,
        allow_world_mutations: false,
    });
    let blocked_step = transport
        .roundtrip_command(
            &mut dispatcher,
            &mut app,
            "err-ro-mode",
            &CtlCommand::WorldStepTicks(StepTicksParams { ticks: 1 }),
        )
        .expect("read-only mode roundtrip");
    assert_eq!(
        blocked_step.error.as_ref().map(|e| e.kind),
        Some(CtlErrorCode::MutationDisabled)
    );

    transport.close();
    let closed_err = transport
        .send_command("closed", &CtlCommand::Ping)
        .expect_err("closed transport must reject sends");
    assert_eq!(closed_err.kind, CtlErrorCode::TransportClosed);
}

#[test]
fn live_ctl_ndjson_stream_is_byte_deterministic_across_independent_sessions() {
    let codec = NdjsonCodec::new();
    let requests = vec![
        CtlRequest::from_command(1_u64, &CtlCommand::Ping).expect("req 1"),
        CtlRequest::from_command(
            2_u64,
            &CtlCommand::InputInject(InputInjectParams {
                move_axis: Some([0.5, 0.25]),
                aim_dir: None,
                clear_aim_dir: false,
                pause_pressed: Some(false),
                confirm_pressed: Some(false),
                reset: false,
            }),
        )
        .expect("req 2"),
        CtlRequest::from_command(
            3_u64,
            &CtlCommand::WorldStepTicks(StepTicksParams { ticks: 4 }),
        )
        .expect("req 3"),
        CtlRequest::from_command(4_u64, &CtlCommand::SnapshotHash).expect("req 4"),
    ];
    let ndjson_in = codec
        .encode_requests_stream(&requests)
        .expect("encode request stream");

    let run_once = |input: &str| -> String {
        let (mut app, mut dispatcher, _, _) = build_live_ctl_app();
        let mut reader = Cursor::new(input.as_bytes());
        let mut out_bytes = Vec::new();
        let count = serve_ndjson_stream(
            &mut dispatcher,
            &mut app,
            &mut reader,
            &mut out_bytes,
            &codec,
        )
        .expect("serve ndjson stream");
        assert_eq!(count, 4);
        String::from_utf8(out_bytes).expect("utf-8 ndjson output")
    };

    let out_a = run_once(&ndjson_in);
    let out_b = run_once(&ndjson_in);
    assert_eq!(out_a, out_b);

    let responses: Vec<CtlResponse> = out_a
        .lines()
        .map(|line| codec.decode_response_line(line).expect("decode response"))
        .collect();
    assert_eq!(responses.len(), 4);
    assert!(responses.iter().all(CtlResponse::is_ok));
    let final_hash: SnapshotHashReply = responses[3]
        .decode_result()
        .expect("decode final snapshot hash");
    assert_eq!(final_hash.tick, 4);
}

#[test]
fn live_ctl_time_machine_snapshot_step_seek_branch_and_diff_are_bit_exact() {
    let (mut app, mut dispatcher, hero_bits, _drone_bits) = build_live_ctl_app();
    let mut transport = InMemoryCtlTransport::new();

    let caps: CapabilitiesReply = transport
        .roundtrip_command(
            &mut dispatcher,
            &mut app,
            "tm-caps",
            &CtlCommand::Capabilities,
        )
        .expect("caps roundtrip")
        .decode_result()
        .expect("decode caps");
    for method in [
        CTL_METHOD_TIME_MACHINE_STATUS,
        CTL_METHOD_TIME_MACHINE_SNAPSHOT,
        CTL_METHOD_TIME_MACHINE_SEEK,
        CTL_METHOD_TIME_MACHINE_STEP,
        CTL_METHOD_TIME_MACHINE_BRANCH,
        CTL_METHOD_TIME_MACHINE_DIFF,
    ] {
        assert!(
            caps.methods.iter().any(|m| m == method),
            "capabilities missing time machine method `{method}`"
        );
    }

    let initial_status: TimeMachineStatusReply = transport
        .roundtrip_command(
            &mut dispatcher,
            &mut app,
            1_u64,
            &CtlCommand::TimeMachineStatus,
        )
        .expect("tm status")
        .decode_result()
        .expect("decode tm status");
    assert_eq!(initial_status.active_branch_id, 0);
    assert_eq!(initial_status.branch_ids, vec![0]);
    assert_eq!(initial_status.current_tick, 0);
    assert_eq!(initial_status.keyframe_count, 0);

    let snap0: TimeMachineSnapshotReply = transport
        .roundtrip_command(
            &mut dispatcher,
            &mut app,
            2_u64,
            &CtlCommand::TimeMachineSnapshot(TimeMachineSnapshotParams::default()),
        )
        .expect("tm snapshot 0")
        .decode_result()
        .expect("decode tm snapshot 0");
    assert_eq!(snap0.branch_id, 0);
    assert_eq!(snap0.tick, 0);
    assert_eq!(snap0.remaining_keyframes, 1);

    let _ = transport
        .roundtrip_command(
            &mut dispatcher,
            &mut app,
            3_u64,
            &CtlCommand::InputInject(InputInjectParams {
                move_axis: Some([1.0, 0.0]),
                ..InputInjectParams::default()
            }),
        )
        .expect("inject move east");

    let step1: TimeMachineStepReply = transport
        .roundtrip_command(
            &mut dispatcher,
            &mut app,
            4_u64,
            &CtlCommand::TimeMachineStep(TimeMachineStepParams {
                ticks: 6,
                capture_keyframe: false,
            }),
        )
        .expect("tm step 1")
        .decode_result()
        .expect("decode tm step 1");
    assert_eq!(step1.branch_id, 0);
    assert_eq!(step1.start_tick, 0);
    assert_eq!(step1.end_tick, 6);
    assert_eq!(step1.stepped_ticks, 6);
    let hash_at_6 = step1.world_hash.clone();

    let _ = transport
        .roundtrip_command(
            &mut dispatcher,
            &mut app,
            5_u64,
            &CtlCommand::InputInject(InputInjectParams {
                move_axis: Some([0.0, 1.0]),
                ..InputInjectParams::default()
            }),
        )
        .expect("inject move south");

    let step2: TimeMachineStepReply = transport
        .roundtrip_command(
            &mut dispatcher,
            &mut app,
            6_u64,
            &CtlCommand::TimeMachineStep(TimeMachineStepParams {
                ticks: 6,
                capture_keyframe: false,
            }),
        )
        .expect("tm step 2")
        .decode_result()
        .expect("decode tm step 2");
    assert_eq!(step2.end_tick, 12);
    assert!(step2.keyframes_captured.contains(&10));
    let hash_at_12 = step2.world_hash.clone();

    let seek6: TimeMachineSeekReply = transport
        .roundtrip_command(
            &mut dispatcher,
            &mut app,
            7_u64,
            &CtlCommand::TimeMachineSeek(TimeMachineSeekParams {
                target_tick: 6,
                branch_id: None,
            }),
        )
        .expect("tm seek 6")
        .decode_result()
        .expect("decode tm seek 6");
    assert_eq!(seek6.branch_id, 0);
    assert_eq!(seek6.target_tick, 6);
    assert_eq!(seek6.restored_from_keyframe_tick, 0);
    assert_eq!(seek6.replayed_ticks, 6);
    assert_eq!(seek6.world_hash, hash_at_6);
    assert_eq!(app.tick(), 6);

    let hero_at_6: EntitySnapshot = transport
        .roundtrip_command(
            &mut dispatcher,
            &mut app,
            8_u64,
            &CtlCommand::WorldInspectEntity(InspectEntityParams {
                entity_bits: hero_bits,
            }),
        )
        .expect("inspect hero at 6")
        .decode_result()
        .expect("decode hero at 6");
    let pos_at_6 = hero_at_6
        .components
        .iter()
        .find(|c| c.name == "LiveCtlBody")
        .and_then(|c| c.fields.iter().find(|f| f.name == "position"))
        .expect("position field at 6");
    assert_eq!(pos_at_6.value, SerializedFieldValue::Vec3([6.0, 0.0, 0.0]));

    let seek12: TimeMachineSeekReply = transport
        .roundtrip_command(
            &mut dispatcher,
            &mut app,
            9_u64,
            &CtlCommand::TimeMachineSeek(TimeMachineSeekParams {
                target_tick: 12,
                branch_id: Some(0),
            }),
        )
        .expect("tm seek 12")
        .decode_result()
        .expect("decode tm seek 12");
    assert_eq!(seek12.restored_from_keyframe_tick, 10);
    assert_eq!(seek12.replayed_ticks, 2);
    assert_eq!(seek12.world_hash, hash_at_12);

    let branch: TimeMachineBranchReply = transport
        .roundtrip_command(
            &mut dispatcher,
            &mut app,
            10_u64,
            &CtlCommand::TimeMachineBranch(TimeMachineBranchParams {
                fork_tick: 6,
                source_branch_id: Some(0),
                new_branch_id: None,
            }),
        )
        .expect("tm branch at 6")
        .decode_result()
        .expect("decode tm branch");
    assert_eq!(branch.branch_id, 1);
    assert_eq!(branch.parent_branch_id, 0);
    assert_eq!(branch.forked_from_tick, 6);
    assert_eq!(branch.world_hash, hash_at_6);
    assert_eq!(branch.keyframe_count, 2);

    let _ = transport
        .roundtrip_command(
            &mut dispatcher,
            &mut app,
            11_u64,
            &CtlCommand::InputInject(InputInjectParams {
                move_axis: Some([-1.0, 0.0]),
                ..InputInjectParams::default()
            }),
        )
        .expect("inject move west on branch 1");

    let branch_step: TimeMachineStepReply = transport
        .roundtrip_command(
            &mut dispatcher,
            &mut app,
            12_u64,
            &CtlCommand::TimeMachineStep(TimeMachineStepParams {
                ticks: 6,
                capture_keyframe: false,
            }),
        )
        .expect("tm step branch 1")
        .decode_result()
        .expect("decode tm step branch 1");
    assert_eq!(branch_step.branch_id, 1);
    assert_eq!(branch_step.end_tick, 12);
    assert_ne!(branch_step.world_hash, hash_at_12);

    let diff_bin: TimeMachineDiffReply = transport
        .roundtrip_command(
            &mut dispatcher,
            &mut app,
            13_u64,
            &CtlCommand::TimeMachineDiff(TimeMachineDiffParams {
                expected_branch_id: 0,
                actual_branch_id: 1,
                strategy: TimeMachineDiffStrategy::Binary,
            }),
        )
        .expect("tm diff binary")
        .decode_result()
        .expect("decode tm diff binary");
    assert_eq!(diff_bin.status, "diverged");
    assert_eq!(diff_bin.common_tick_range, Some([0, 12]));
    assert_eq!(diff_bin.last_matching_tick, Some(6));
    assert_eq!(diff_bin.first_divergent_tick, Some(7));
    assert!(diff_bin.divergent_layers.iter().any(|l| l == "ecs"));
    assert!(diff_bin.divergent_layers.iter().any(|l| l == "input"));

    let diff_lin: TimeMachineDiffReply = transport
        .roundtrip_command(
            &mut dispatcher,
            &mut app,
            14_u64,
            &CtlCommand::TimeMachineDiff(TimeMachineDiffParams {
                expected_branch_id: 0,
                actual_branch_id: 1,
                strategy: TimeMachineDiffStrategy::Linear,
            }),
        )
        .expect("tm diff linear")
        .decode_result()
        .expect("decode tm diff linear");
    assert_eq!(diff_lin.first_divergent_tick, diff_bin.first_divergent_tick);
    assert_eq!(
        diff_lin.first_divergent_layer,
        diff_bin.first_divergent_layer
    );
    assert_eq!(diff_lin.divergent_mask, diff_bin.divergent_mask);

    let restored_branch0: TimeMachineSeekReply = transport
        .roundtrip_command(
            &mut dispatcher,
            &mut app,
            15_u64,
            &CtlCommand::TimeMachineSeek(TimeMachineSeekParams {
                target_tick: 12,
                branch_id: Some(0),
            }),
        )
        .expect("seek back to branch 0 tick 12")
        .decode_result()
        .expect("decode branch 0 tick 12");
    assert_eq!(restored_branch0.world_hash, hash_at_12);
}

#[test]
fn live_ctl_time_machine_returns_structured_errors_without_panicking() {
    let (mut app, mut dispatcher, _, _) = build_live_ctl_app();
    let mut transport = InMemoryCtlTransport::new();

    let empty_seek = transport
        .roundtrip_command(
            &mut dispatcher,
            &mut app,
            "err-empty-seek",
            &CtlCommand::TimeMachineSeek(TimeMachineSeekParams {
                target_tick: 1,
                branch_id: None,
            }),
        )
        .expect("empty seek roundtrip");
    assert_eq!(
        empty_seek.error.as_ref().map(|e| e.kind),
        Some(CtlErrorCode::TimeMachineError)
    );

    let zero_step = transport
        .roundtrip_command(
            &mut dispatcher,
            &mut app,
            "err-tm-zero-step",
            &CtlCommand::TimeMachineStep(TimeMachineStepParams {
                ticks: 0,
                capture_keyframe: false,
            }),
        )
        .expect("zero tm step roundtrip");
    assert_eq!(
        zero_step.error.as_ref().map(|e| e.kind),
        Some(CtlErrorCode::InvalidParams)
    );

    dispatcher.set_config(LiveCtlConfig {
        max_step_ticks: 8,
        allow_world_mutations: true,
    });
    let over_step = transport
        .roundtrip_command(
            &mut dispatcher,
            &mut app,
            "err-tm-over-step",
            &CtlCommand::TimeMachineStep(TimeMachineStepParams {
                ticks: 9,
                capture_keyframe: false,
            }),
        )
        .expect("over tm step roundtrip");
    assert_eq!(
        over_step.error.as_ref().map(|e| e.kind),
        Some(CtlErrorCode::StepLimitExceeded)
    );

    let _ = transport
        .roundtrip_command(
            &mut dispatcher,
            &mut app,
            "step-5",
            &CtlCommand::TimeMachineStep(TimeMachineStepParams {
                ticks: 5,
                capture_keyframe: false,
            }),
        )
        .expect("step 5");

    let _ = transport
        .roundtrip_command(
            &mut dispatcher,
            &mut app,
            "seek-2",
            &CtlCommand::TimeMachineSeek(TimeMachineSeekParams {
                target_tick: 2,
                branch_id: None,
            }),
        )
        .expect("seek 2");

    let non_monotonic = transport
        .roundtrip_command(
            &mut dispatcher,
            &mut app,
            "err-non-monotonic",
            &CtlCommand::TimeMachineStep(TimeMachineStepParams {
                ticks: 1,
                capture_keyframe: false,
            }),
        )
        .expect("non monotonic step");
    assert_eq!(
        non_monotonic.error.as_ref().map(|e| e.kind),
        Some(CtlErrorCode::TimeMachineError)
    );

    let dup_branch = transport
        .roundtrip_command(
            &mut dispatcher,
            &mut app,
            "err-dup-branch",
            &CtlCommand::TimeMachineBranch(TimeMachineBranchParams {
                fork_tick: 2,
                source_branch_id: Some(0),
                new_branch_id: Some(0),
            }),
        )
        .expect("dup branch");
    assert_eq!(
        dup_branch.error.as_ref().map(|e| e.kind),
        Some(CtlErrorCode::InvalidParams)
    );

    let unknown_branch_seek = transport
        .roundtrip_command(
            &mut dispatcher,
            &mut app,
            "err-unknown-branch",
            &CtlCommand::TimeMachineSeek(TimeMachineSeekParams {
                target_tick: 2,
                branch_id: Some(99),
            }),
        )
        .expect("unknown branch seek");
    assert_eq!(
        unknown_branch_seek.error.as_ref().map(|e| e.kind),
        Some(CtlErrorCode::TimeMachineError)
    );

    let unknown_diff = transport
        .roundtrip_command(
            &mut dispatcher,
            &mut app,
            "err-unknown-diff",
            &CtlCommand::TimeMachineDiff(TimeMachineDiffParams {
                expected_branch_id: 0,
                actual_branch_id: 42,
                strategy: TimeMachineDiffStrategy::Binary,
            }),
        )
        .expect("unknown diff branch");
    assert_eq!(
        unknown_diff.error.as_ref().map(|e| e.kind),
        Some(CtlErrorCode::TimeMachineError)
    );

    dispatcher.set_config(LiveCtlConfig {
        max_step_ticks: 8,
        allow_world_mutations: false,
    });
    for (id, cmd) in [
        (
            "ro-step",
            CtlCommand::TimeMachineStep(TimeMachineStepParams {
                ticks: 1,
                capture_keyframe: false,
            }),
        ),
        (
            "ro-seek",
            CtlCommand::TimeMachineSeek(TimeMachineSeekParams {
                target_tick: 1,
                branch_id: None,
            }),
        ),
        (
            "ro-branch",
            CtlCommand::TimeMachineBranch(TimeMachineBranchParams {
                fork_tick: 1,
                source_branch_id: None,
                new_branch_id: None,
            }),
        ),
    ] {
        let resp = transport
            .roundtrip_command(&mut dispatcher, &mut app, id, &cmd)
            .expect("read-only mode roundtrip");
        assert_eq!(
            resp.error.as_ref().map(|e| e.kind),
            Some(CtlErrorCode::MutationDisabled)
        );
    }

    let ro_status = transport
        .roundtrip_command(
            &mut dispatcher,
            &mut app,
            "ro-status",
            &CtlCommand::TimeMachineStatus,
        )
        .expect("read-only status");
    assert!(ro_status.is_ok());
}

#[test]
fn live_ctl_time_machine_enforces_eviction_budget_and_ndjson_stream_determinism() {
    let build_bounded = || {
        let (app, mut base_dispatcher, _, _) = build_live_ctl_app();
        let mut registry = InspectorComponentRegistry::new();
        registry.register::<LiveCtlBody>();
        registry.register::<LiveCtlAgent>();
        let timeline_cfg = TimelineConfig::new(2, 3, 256 * 1024, EvictionPolicy::RingOldest, true);
        let mut dispatcher = LiveCtlDispatcher::with_time_machine_config(
            HeadlessInspector::with_registry(registry),
            LiveCtlConfig::default(),
            timeline_cfg,
        )
        .expect("bounded timeline dispatcher");
        dispatcher.set_subsystems(*base_dispatcher.subsystems());
        let _ = &mut base_dispatcher;
        (app, dispatcher)
    };

    let (mut app_budget, mut disp_budget) = build_bounded();
    let mut transport = InMemoryCtlTransport::new();
    let step: TimeMachineStepReply = transport
        .roundtrip_command(
            &mut disp_budget,
            &mut app_budget,
            1_u64,
            &CtlCommand::TimeMachineStep(TimeMachineStepParams {
                ticks: 10,
                capture_keyframe: false,
            }),
        )
        .expect("bounded step 10")
        .decode_result()
        .expect("decode bounded step 10");
    assert!(!step.evicted_ticks.is_empty());

    let status: TimeMachineStatusReply = transport
        .roundtrip_command(
            &mut disp_budget,
            &mut app_budget,
            2_u64,
            &CtlCommand::TimeMachineStatus,
        )
        .expect("bounded status")
        .decode_result()
        .expect("decode bounded status");
    assert!(status.keyframe_count <= 3);
    assert!(status.evicted_count > 0);
    assert_eq!(status.earliest_keyframe_tick, Some(0));

    let codec = NdjsonCodec::new();
    let requests = vec![
        CtlRequest::from_command(1_u64, &CtlCommand::TimeMachineStatus).expect("req 1"),
        CtlRequest::from_command(
            2_u64,
            &CtlCommand::TimeMachineSnapshot(TimeMachineSnapshotParams::default()),
        )
        .expect("req 2"),
        CtlRequest::from_command(
            3_u64,
            &CtlCommand::InputInject(InputInjectParams {
                move_axis: Some([1.0, 0.5]),
                ..InputInjectParams::default()
            }),
        )
        .expect("req 3"),
        CtlRequest::from_command(
            4_u64,
            &CtlCommand::TimeMachineStep(TimeMachineStepParams {
                ticks: 6,
                capture_keyframe: false,
            }),
        )
        .expect("req 4"),
        CtlRequest::from_command(
            5_u64,
            &CtlCommand::TimeMachineSeek(TimeMachineSeekParams {
                target_tick: 3,
                branch_id: None,
            }),
        )
        .expect("req 5"),
        CtlRequest::from_command(
            6_u64,
            &CtlCommand::TimeMachineBranch(TimeMachineBranchParams {
                fork_tick: 3,
                source_branch_id: Some(0),
                new_branch_id: None,
            }),
        )
        .expect("req 6"),
        CtlRequest::from_command(
            7_u64,
            &CtlCommand::InputInject(InputInjectParams {
                move_axis: Some([-0.5, 1.0]),
                ..InputInjectParams::default()
            }),
        )
        .expect("req 7"),
        CtlRequest::from_command(
            8_u64,
            &CtlCommand::TimeMachineStep(TimeMachineStepParams {
                ticks: 3,
                capture_keyframe: true,
            }),
        )
        .expect("req 8"),
        CtlRequest::from_command(
            9_u64,
            &CtlCommand::TimeMachineDiff(TimeMachineDiffParams {
                expected_branch_id: 0,
                actual_branch_id: 1,
                strategy: TimeMachineDiffStrategy::Binary,
            }),
        )
        .expect("req 9"),
    ];
    let ndjson_in = codec
        .encode_requests_stream(&requests)
        .expect("encode tm ndjson stream");

    let run_once = |input: &str| -> String {
        let (mut app, mut dispatcher) = build_bounded();
        let mut reader = Cursor::new(input.as_bytes());
        let mut out_bytes = Vec::new();
        let count = serve_ndjson_stream(
            &mut dispatcher,
            &mut app,
            &mut reader,
            &mut out_bytes,
            &codec,
        )
        .expect("serve tm ndjson stream");
        assert_eq!(count, requests.len());
        String::from_utf8(out_bytes).expect("utf-8 tm ndjson output")
    };

    let out_a = run_once(&ndjson_in);
    let out_b = run_once(&ndjson_in);
    assert_eq!(out_a, out_b);
    let responses: Vec<CtlResponse> = out_a
        .lines()
        .map(|line| {
            codec
                .decode_response_line(line)
                .expect("decode tm response")
        })
        .collect();
    assert_eq!(responses.len(), requests.len());
    assert!(responses.iter().all(CtlResponse::is_ok));
}

#[test]
fn live_ctl_loopback_tcp_roundtrips_core_and_time_machine_rpcs() {
    let non_loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 9000);
    let bind_err = LoopbackCtlServer::bind(non_loopback)
        .expect_err("non-loopback bind address must be rejected");
    assert_eq!(bind_err.kind, CtlErrorCode::InvalidRequest);
    let connect_err = LoopbackCtlClient::connect(non_loopback)
        .expect_err("non-loopback connect address must be rejected");
    assert_eq!(connect_err.kind, CtlErrorCode::InvalidRequest);

    let (mut app, mut dispatcher, _hero_bits, _drone_bits) = build_live_ctl_app();
    let mut server = LoopbackCtlServer::bind_ephemeral().expect("bind ephemeral loopback server");
    let addr = server.local_addr();
    assert!(addr.ip().is_loopback());

    let stop = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::clone(&stop);
    let server_thread = thread::spawn(move || {
        while !stop_flag.load(Ordering::Relaxed) {
            let processed = server
                .poll_and_pump(&mut dispatcher, &mut app)
                .expect("loopback server poll_and_pump");
            if processed == 0 {
                thread::sleep(Duration::from_millis(1));
            }
        }
    });

    let mut client = LoopbackCtlClient::connect(addr).expect("connect loopback client");
    assert_eq!(client.peer_addr(), addr);

    let ping: PingReply = client
        .send_command(1_u64, &CtlCommand::Ping)
        .expect("loopback ping")
        .decode_result()
        .expect("decode loopback ping");
    assert!(ping.pong);
    assert_eq!(ping.tick, 0);

    let status0: TimeMachineStatusReply = client
        .send_command(2_u64, &CtlCommand::TimeMachineStatus)
        .expect("loopback tm status")
        .decode_result()
        .expect("decode tm status");
    assert_eq!(status0.active_branch_id, 0);

    let snap0: TimeMachineSnapshotReply = client
        .send_command(
            3_u64,
            &CtlCommand::TimeMachineSnapshot(TimeMachineSnapshotParams::default()),
        )
        .expect("loopback tm snapshot")
        .decode_result()
        .expect("decode tm snapshot");
    assert_eq!(snap0.tick, 0);
    assert_eq!(snap0.remaining_keyframes, 1);

    let _ = client
        .send_command(
            4_u64,
            &CtlCommand::InputInject(InputInjectParams {
                move_axis: Some([1.0, 0.0]),
                ..InputInjectParams::default()
            }),
        )
        .expect("loopback input inject");

    let step1: TimeMachineStepReply = client
        .send_command(
            5_u64,
            &CtlCommand::TimeMachineStep(TimeMachineStepParams {
                ticks: 5,
                capture_keyframe: false,
            }),
        )
        .expect("loopback tm step 1")
        .decode_result()
        .expect("decode tm step 1");
    assert_eq!(step1.end_tick, 5);
    let hash_at_5 = step1.world_hash.clone();

    let step2: TimeMachineStepReply = client
        .send_command(
            6_u64,
            &CtlCommand::TimeMachineStep(TimeMachineStepParams {
                ticks: 5,
                capture_keyframe: true,
            }),
        )
        .expect("loopback tm step 2")
        .decode_result()
        .expect("decode tm step 2");
    assert_eq!(step2.end_tick, 10);

    let seek5: TimeMachineSeekReply = client
        .send_command(
            7_u64,
            &CtlCommand::TimeMachineSeek(TimeMachineSeekParams {
                target_tick: 5,
                branch_id: Some(0),
            }),
        )
        .expect("loopback tm seek 5")
        .decode_result()
        .expect("decode tm seek 5");
    assert_eq!(seek5.world_hash, hash_at_5);

    let branch: TimeMachineBranchReply = client
        .send_command(
            8_u64,
            &CtlCommand::TimeMachineBranch(TimeMachineBranchParams {
                fork_tick: 5,
                source_branch_id: Some(0),
                new_branch_id: None,
            }),
        )
        .expect("loopback tm branch")
        .decode_result()
        .expect("decode tm branch");
    assert_eq!(branch.branch_id, 1);

    let _ = client
        .send_command(
            9_u64,
            &CtlCommand::InputInject(InputInjectParams {
                move_axis: Some([-1.0, 0.0]),
                ..InputInjectParams::default()
            }),
        )
        .expect("loopback branch input inject");

    let _ = client
        .send_command(
            10_u64,
            &CtlCommand::TimeMachineStep(TimeMachineStepParams {
                ticks: 5,
                capture_keyframe: false,
            }),
        )
        .expect("loopback branch step");

    let diff: TimeMachineDiffReply = client
        .send_command(
            11_u64,
            &CtlCommand::TimeMachineDiff(TimeMachineDiffParams {
                expected_branch_id: 0,
                actual_branch_id: 1,
                strategy: TimeMachineDiffStrategy::Binary,
            }),
        )
        .expect("loopback tm diff")
        .decode_result()
        .expect("decode tm diff");
    assert_eq!(diff.status, "diverged");
    assert_eq!(diff.first_divergent_tick, Some(6));

    let bad_resp = client
        .send_raw_line("{malformed_json")
        .expect("malformed line returns structured response");
    assert_eq!(
        bad_resp.error.as_ref().map(|e| e.kind),
        Some(CtlErrorCode::ParseError)
    );

    drop(client);
    stop.store(true, Ordering::Relaxed);
    server_thread.join().expect("join loopback server thread");
}

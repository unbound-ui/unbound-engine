//! Wave-5 确定性双缓冲事件总线与调度图健壮性纯 CPU 无头高压集成测试：
//! - 100,000 事件吞吐下的双缓冲生命周期、多游标独立消费与双跑逐比特一致；
//! - 100,000 事件吞吐下环形缓冲（`DropOldest`）与背压尾丢弃（`DropNewest`）容量上限截断统计与双跑一致；
//! - PIE 正常退出与 mid-PIE panic 回滚零残留校验（覆盖 `EventBus`、`EventRegistry`、`EventReaderCursor` 与 `EngineApp` 阶段系统守卫）；
//! - 调度器边界（空阶段、重复系统名诊断、极端 `i32::MIN`/`i32::MAX` 优先级排序、畸形帧步长与 `schedule_hash` 确定性）。

use std::panic::{AssertUnwindSafe, catch_unwind};

use unbound_engine_core::{
    Blake3Hasher, EngineApp, EventBus, EventOverflowPolicy, EventQueue, EventReaderCursor,
    EventRegistry, PieParticipant, Stage,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SimSignal {
    frame: u32,
    ordinal: u32,
    payload: u64,
}

fn hash_signal(hasher: &mut Blake3Hasher, signal: &SimSignal) {
    hasher.write_u32(signal.frame);
    hasher.write_u32(signal.ordinal);
    hasher.write_u64(signal.payload);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ThroughputRunSummary {
    final_bus_hash: [u8; 32],
    final_registry_hash: [u8; 32],
    fast_checksum: [u8; 32],
    two_frame_checksum: [u8; 32],
    three_frame_checksum: [u8; 32],
    fast_read: u64,
    two_frame_read: u64,
    three_frame_read: u64,
    three_frame_missed: u64,
}

fn run_hundred_thousand_event_pipeline() -> ThroughputRunSummary {
    const FRAMES: u32 = 20;
    const EVENTS_PER_FRAME: u32 = 5_000;
    const TOTAL_EVENTS: u64 = (FRAMES as u64) * (EVENTS_PER_FRAME as u64);

    let mut registry = EventRegistry::new();
    registry.register::<SimSignal>();

    let mut fast_cursor = EventReaderCursor::<SimSignal>::new();
    let mut two_frame_cursor = EventReaderCursor::<SimSignal>::new();
    let mut three_frame_cursor = EventReaderCursor::<SimSignal>::new();

    let mut fast_hasher = Blake3Hasher::new();
    let mut two_frame_hasher = Blake3Hasher::new();
    let mut three_frame_hasher = Blake3Hasher::new();

    let mut expected_fast_seq = 0_u64;
    let mut expected_two_frame_seq = 0_u64;

    for frame in 0..FRAMES {
        let base = u64::from(frame) * u64::from(EVENTS_PER_FRAME);
        registry
            .bus_mut::<SimSignal>()
            .extend((0..EVENTS_PER_FRAME).map(|ordinal| SimSignal {
                frame,
                ordinal,
                payload: (base + u64::from(ordinal)).wrapping_mul(0x9E37_79B9_7F4A_7C15),
            }));

        // 消费者 1：每帧实时消费，校验严格单调连续序列号。
        for (seq, signal) in fast_cursor.read_from_registry_with_sequence(&registry) {
            assert_eq!(seq, expected_fast_seq);
            expected_fast_seq += 1;
            fast_hasher.write_u64(seq);
            hash_signal(&mut fast_hasher, signal);
        }

        // 消费者 2：每 2 帧消费一次，依赖双缓冲 previous + current 窗口实现零遗漏。
        if frame % 2 == 1 {
            for (seq, signal) in two_frame_cursor.read_from_registry_with_sequence(&registry) {
                assert_eq!(seq, expected_two_frame_seq);
                expected_two_frame_seq += 1;
                two_frame_hasher.write_u64(seq);
                hash_signal(&mut two_frame_hasher, signal);
            }
        }

        // 消费者 3：每 3 帧消费一次，刻意跨越双缓冲生命周期窗口，校验漏读统计精确性。
        if frame % 3 == 2 || frame + 1 == FRAMES {
            for (seq, signal) in three_frame_cursor.read_from_registry_with_sequence(&registry) {
                three_frame_hasher.write_u64(seq);
                hash_signal(&mut three_frame_hasher, signal);
            }
        }

        registry.update();
    }

    assert_eq!(fast_cursor.read_total(), TOTAL_EVENTS);
    assert_eq!(fast_cursor.missed_count(), 0);
    assert_eq!(fast_cursor.next_sequence(), TOTAL_EVENTS);

    assert_eq!(two_frame_cursor.read_total(), TOTAL_EVENTS);
    assert_eq!(two_frame_cursor.missed_count(), 0);
    assert_eq!(two_frame_cursor.next_sequence(), TOTAL_EVENTS);

    assert_eq!(
        three_frame_cursor.read_total() + three_frame_cursor.missed_count(),
        TOTAL_EVENTS
    );
    assert!(three_frame_cursor.missed_count() > 0);
    assert_eq!(three_frame_cursor.next_sequence(), TOTAL_EVENTS);

    let fast_checksum = fast_hasher.finalize();
    let two_frame_checksum = two_frame_hasher.finalize();
    assert_eq!(
        fast_checksum, two_frame_checksum,
        "1-frame and 2-frame cursors must observe identical 100k event stream"
    );

    let bus = registry.bus::<SimSignal>().expect("registered channel");
    assert_eq!(bus.next_sequence(), TOTAL_EVENTS);
    assert_eq!(bus.swap_count(), u64::from(FRAMES));
    assert_eq!(bus.telemetry().pushed_total, TOTAL_EVENTS);
    assert_eq!(bus.telemetry().accepted_total, TOTAL_EVENTS);
    assert_eq!(bus.telemetry().dropped_total, 0);

    ThroughputRunSummary {
        final_bus_hash: bus.state_hash_with(hash_signal),
        final_registry_hash: registry.state_hash(),
        fast_checksum,
        two_frame_checksum,
        three_frame_checksum: three_frame_hasher.finalize(),
        fast_read: fast_cursor.read_total(),
        two_frame_read: two_frame_cursor.read_total(),
        three_frame_read: three_frame_cursor.read_total(),
        three_frame_missed: three_frame_cursor.missed_count(),
    }
}

#[test]
fn hundred_thousand_events_double_buffer_multi_cursor_and_dual_run_bitwise_match() {
    let run_a = run_hundred_thousand_event_pipeline();
    let run_b = run_hundred_thousand_event_pipeline();
    assert_eq!(run_a, run_b);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CapacityStressSummary {
    ring_state_hash: [u8; 32],
    ring_telemetry_hash: [u8; 32],
    ring_cursor_read: u64,
    ring_cursor_missed: u64,
    bp_state_hash: [u8; 32],
    bp_telemetry_hash: [u8; 32],
    bp_cursor_read: u64,
    bp_cursor_missed: u64,
}

fn run_hundred_thousand_capacity_stress() -> CapacityStressSummary {
    const FRAMES: u32 = 10;
    const PER_FRAME: u32 = 10_000;
    const CAP: usize = 2_048;
    const TOTAL_PUSHED: u64 = (FRAMES as u64) * (PER_FRAME as u64);
    const EXPECTED_DROPPED: u64 = (FRAMES as u64) * ((PER_FRAME as u64) - (CAP as u64));

    let mut ring: EventQueue<SimSignal> = EventQueue::with_ring_capacity(CAP);
    let mut bp: EventQueue<SimSignal> = EventQueue::with_backpressure_capacity(CAP);
    let mut ring_cursor = ring.cursor();
    let mut bp_cursor = bp.cursor();

    for frame in 0..FRAMES {
        // 混合逐条 push 与批量 extend，验证摊还 O(1) 环形压缩与背压路径一致。
        for ordinal in 0..512_u32 {
            let signal = SimSignal {
                frame,
                ordinal,
                payload: u64::from(frame) * 100_000 + u64::from(ordinal),
            };
            ring.push(signal);
            bp.push(signal);
        }
        ring.extend((512..PER_FRAME).map(|ordinal| SimSignal {
            frame,
            ordinal,
            payload: u64::from(frame) * 100_000 + u64::from(ordinal),
        }));
        bp.extend((512..PER_FRAME).map(|ordinal| SimSignal {
            frame,
            ordinal,
            payload: u64::from(frame) * 100_000 + u64::from(ordinal),
        }));

        assert_eq!(ring.len(), CAP);
        assert!(ring.total_len() <= CAP * 2);
        assert_eq!(bp.len(), CAP);
        assert!(bp.total_len() <= CAP * 2);

        // 验证 DropOldest 保留本帧最后 CAP 条，DropNewest 保留本帧最前 CAP 条。
        assert_eq!(ring.as_slice()[0].ordinal, PER_FRAME - CAP as u32);
        assert_eq!(ring.as_slice()[CAP - 1].ordinal, PER_FRAME - 1);
        assert_eq!(bp.as_slice()[0].ordinal, 0);
        assert_eq!(bp.as_slice()[CAP - 1].ordinal, (CAP as u32) - 1);

        let ring_batch: Vec<&SimSignal> = ring_cursor.read(&ring).collect();
        assert_eq!(ring_batch.len(), CAP);
        let bp_batch: Vec<&SimSignal> = bp_cursor.read(&bp).collect();
        assert_eq!(bp_batch.len(), CAP);

        ring.swap_buffers();
        bp.swap_buffers();
    }

    let ring_t = ring.telemetry();
    assert_eq!(ring_t.pushed_total, TOTAL_PUSHED);
    assert_eq!(ring_t.accepted_total, TOTAL_PUSHED);
    assert_eq!(ring_t.dropped_total, EXPECTED_DROPPED);
    assert_eq!(ring_t.peak_buffered, CAP);
    assert_eq!(ring_t.policy, EventOverflowPolicy::DropOldest);
    assert_eq!(
        ring_cursor.read_total() + ring_cursor.missed_count(),
        ring.next_sequence()
    );
    assert_eq!(ring_cursor.read_total(), (FRAMES as u64) * (CAP as u64));
    assert_eq!(ring_cursor.missed_count(), EXPECTED_DROPPED);

    let bp_t = bp.telemetry();
    assert_eq!(bp_t.pushed_total, TOTAL_PUSHED);
    assert_eq!(bp_t.accepted_total, (FRAMES as u64) * (CAP as u64));
    assert_eq!(bp_t.dropped_total, EXPECTED_DROPPED);
    assert_eq!(bp_t.peak_buffered, CAP);
    assert_eq!(bp_t.policy, EventOverflowPolicy::DropNewest);
    assert_eq!(bp_cursor.read_total(), (FRAMES as u64) * (CAP as u64));
    assert_eq!(bp_cursor.missed_count(), 0);

    CapacityStressSummary {
        ring_state_hash: ring.state_hash_with(hash_signal),
        ring_telemetry_hash: ring.telemetry_hash(),
        ring_cursor_read: ring_cursor.read_total(),
        ring_cursor_missed: ring_cursor.missed_count(),
        bp_state_hash: bp.state_hash_with(hash_signal),
        bp_telemetry_hash: bp.telemetry_hash(),
        bp_cursor_read: bp_cursor.read_total(),
        bp_cursor_missed: bp_cursor.missed_count(),
    }
}

#[test]
fn hundred_thousand_events_capacity_backpressure_and_ring_overflow_determinism() {
    let run_a = run_hundred_thousand_capacity_stress();
    let run_b = run_hundred_thousand_capacity_stress();
    assert_eq!(run_a, run_b);
}

#[derive(Debug, Clone, Copy)]
struct TransientPieEvent(u64);

#[derive(Default)]
struct PanicToggle {
    should_panic: bool,
    runs: u64,
}

#[test]
fn pie_normal_exit_and_mid_pie_panic_rollback_leave_zero_residual() {
    let mut standalone_bus = EventBus::<SimSignal>::with_ring_capacity(64);
    let standalone_baseline = standalone_bus.state_hash();

    let mut app = EngineApp::new();
    app.register_event_with_policy::<SimSignal>(Some(128), EventOverflowPolicy::DropOldest)
        .insert_resource(PanicToggle::default())
        .add_system_with_order(Stage::FixedUpdate, -5, "emit_pie_burst", |ctx| {
            let tick = ctx.time.tick;
            ctx.events
                .bus_mut::<SimSignal>()
                .extend((0..200_u32).map(|ordinal| SimSignal {
                    frame: tick as u32,
                    ordinal,
                    payload: tick * 1_000 + u64::from(ordinal),
                }));
            ctx.events.send(TransientPieEvent(tick));

            let toggle = ctx.resources.get_mut::<PanicToggle>().expect("toggle");
            toggle.runs += 1;
            if toggle.should_panic {
                panic!("simulated mid-PIE fixed update crash");
            }
        })
        .add_system_with_order(Stage::FixedUpdate, 5, "post_emit_marker", |ctx| {
            let toggle = ctx.resources.get_mut::<PanicToggle>().expect("toggle");
            toggle.runs += 100;
        });

    let app_schedule_baseline = app.schedule_hash();
    let events_baseline = app.events().state_hash();
    let mut cursor = EventReaderCursor::<SimSignal>::new();

    // 第 0 轮正常退出 PIE，第 1 轮模拟 mid-PIE panic 回滚。
    for round in 0..2 {
        standalone_bus.capture_pie_snapshot();
        app.events_mut().capture_pie_snapshot();
        app.resources_mut()
            .get_mut::<PanicToggle>()
            .expect("toggle")
            .should_panic = round == 1;

        let outcome = catch_unwind(AssertUnwindSafe(|| {
            standalone_bus.extend((0..256_u32).map(|ordinal| SimSignal {
                frame: round,
                ordinal,
                payload: u64::from(ordinal),
            }));
            standalone_bus.swap_buffers();
            standalone_bus.set_overflow_policy(Some(8), EventOverflowPolicy::DropNewest);

            app.step_fixed_ticks(1);
            let consumed = cursor.read_from_registry(app.events()).count();
            assert!(consumed > 0);
        }));

        if round == 0 {
            assert!(outcome.is_ok());
            assert_ne!(app.events().state_hash(), events_baseline);
        } else {
            assert!(outcome.is_err());
        }

        // PIE 退出回滚：复位瞬态状态并还原编辑态快照。
        standalone_bus.reset_pie_state();
        standalone_bus.restore_pie_snapshot();

        app.reset_pie_transient_state();
        app.events_mut().restore_pie_snapshot();
        cursor.reset();

        assert_eq!(
            standalone_bus.state_hash(),
            standalone_baseline,
            "round {round}: standalone EventBus must restore exact pre-PIE hash"
        );
        assert_eq!(standalone_bus.max_capacity(), Some(64));
        assert_eq!(
            standalone_bus.overflow_policy(),
            EventOverflowPolicy::DropOldest
        );
        assert!(standalone_bus.is_all_empty());

        assert_eq!(
            app.events().state_hash(),
            events_baseline,
            "round {round}: EventRegistry must restore exact pre-PIE hash"
        );
        assert_eq!(app.events().channel_count(), 1);
        assert!(app.events().bus::<TransientPieEvent>().is_none());
        assert_eq!(app.events().total_buffered(), 0);
        assert_eq!(app.events().total_dropped(), 0);
        let sim_bus = app
            .events()
            .bus::<SimSignal>()
            .expect("baseline SimSignal channel preserved");
        assert_eq!(sim_bus.max_capacity(), Some(128));
        assert_eq!(sim_bus.overflow_policy(), EventOverflowPolicy::DropOldest);
        assert_eq!(sim_bus.next_sequence(), 0);
        assert_eq!(sim_bus.swap_count(), 0);

        // mid-PIE panic 后调度图系统不得丢失。
        assert_eq!(app.schedule_hash(), app_schedule_baseline);
        assert_eq!(app.stage_system_count(Stage::FixedUpdate), 2);
    }

    // 确认回滚后的引擎与游标可立即恢复正常无残留运行。
    app.resources_mut()
        .get_mut::<PanicToggle>()
        .expect("toggle")
        .should_panic = false;
    app.step_fixed_ticks(1);
    let post_events: Vec<(u64, SimSignal)> = cursor
        .read_from_registry_with_sequence(app.events())
        .map(|(seq, &ev)| (seq, ev))
        .collect();
    assert_eq!(post_events.len(), 128);
    assert_eq!(post_events[0].0, 72);
    assert_eq!(post_events[127].0, 199);
}

#[derive(Default)]
struct ExecLog(Vec<&'static str>);

fn build_ordered_schedule_app() -> EngineApp {
    let mut app = EngineApp::new();
    app.insert_resource(ExecLog::default())
        .add_system(Stage::Init, "init_once", |ctx| {
            ctx.resources
                .get_mut::<ExecLog>()
                .expect("log")
                .0
                .push("init_once");
        })
        .add_system_with_order(Stage::FixedUpdate, i32::MAX, "extreme_tail", |ctx| {
            ctx.resources
                .get_mut::<ExecLog>()
                .expect("log")
                .0
                .push("extreme_tail");
        })
        .add_system_with_order(Stage::FixedUpdate, 0, "shared_name", |ctx| {
            ctx.resources
                .get_mut::<ExecLog>()
                .expect("log")
                .0
                .push("shared_name#1");
        })
        .add_system_with_order(Stage::FixedUpdate, 0, "shared_name", |ctx| {
            ctx.resources
                .get_mut::<ExecLog>()
                .expect("log")
                .0
                .push("shared_name#2");
        })
        .add_system_with_order(Stage::FixedUpdate, i32::MIN, "extreme_head", |ctx| {
            ctx.resources
                .get_mut::<ExecLog>()
                .expect("log")
                .0
                .push("extreme_head");
        })
        .add_system_with_order(Stage::RenderExtract, -1, "shared_name", |ctx| {
            ctx.resources
                .get_mut::<ExecLog>()
                .expect("log")
                .0
                .push("render_shared");
        });
    app
}

#[test]
fn schedule_determinism_empty_stages_duplicates_and_malformed_frame_boundaries() {
    // 1. 全空调度器边界验证（含 0 tick、0 dt、NaN、负 dt）。
    let mut empty_app = EngineApp::new();
    let empty_diag = empty_app.schedule_diagnostics();
    assert_eq!(empty_diag.total_systems, 0);
    assert_eq!(empty_diag.empty_stages, Stage::ALL.to_vec());
    assert!(!empty_diag.has_duplicates());
    assert!(!empty_app.is_initialized());

    empty_app.step_fixed_ticks(0);
    assert!(empty_app.is_initialized());
    assert_eq!(empty_app.tick(), 0);
    assert_eq!(empty_app.frame_count(), 0);

    for &dt in &[0.0_f32, -1.0, f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
        let report = empty_app.step_frame(dt);
        assert_eq!(report.fixed_steps, 0);
        assert!(report.alpha.is_finite());
    }
    assert_eq!(empty_app.tick(), 0);
    assert_eq!(empty_app.frame_count(), 5);

    // 2. 多阶段极端优先级、同优先级 FIFO 序列号与重复系统名诊断校验。
    let mut app_a = build_ordered_schedule_app();
    let mut app_b = build_ordered_schedule_app();

    assert_eq!(app_a.schedule_hash(), app_b.schedule_hash());
    let diag = app_a.schedule_diagnostics();
    assert_eq!(diag.total_systems, 6);
    assert_eq!(diag.empty_stages, vec![Stage::Update]);
    assert!(diag.is_stage_empty(Stage::Update));
    assert!(!diag.is_stage_empty(Stage::FixedUpdate));
    assert!(diag.has_duplicates());
    assert_eq!(diag.duplicate_names_in_stage.len(), 1);
    assert_eq!(diag.duplicate_names_in_stage[0].stage, Stage::FixedUpdate);
    assert_eq!(diag.duplicate_names_in_stage[0].name, "shared_name");
    assert_eq!(diag.duplicate_names_in_stage[0].count, 2);
    assert_eq!(
        diag.stage_system_names(Stage::FixedUpdate),
        vec!["extreme_head", "shared_name", "shared_name", "extreme_tail"]
    );

    // Init 幂等性与双跑轨迹逐条一致。
    app_a.initialize();
    app_a.initialize();
    app_a.step_fixed_ticks(0);
    app_a.step_fixed_ticks(2);

    app_b.step_fixed_ticks(2);

    let log_a = &app_a.resources().get::<ExecLog>().expect("log_a").0;
    let log_b = &app_b.resources().get::<ExecLog>().expect("log_b").0;
    assert_eq!(log_a, log_b);
    assert_eq!(
        log_a.as_slice(),
        &[
            "init_once",
            "extreme_head",
            "shared_name#1",
            "shared_name#2",
            "extreme_tail",
            "render_shared",
            "extreme_head",
            "shared_name#1",
            "shared_name#2",
            "extreme_tail",
            "render_shared",
        ]
    );

    // 改变优先级应产生不同的调度拓扑指纹。
    let mut app_diff = build_ordered_schedule_app();
    app_diff.add_system_with_order(Stage::Update, 0, "extra_update", |_| {});
    assert_ne!(app_diff.schedule_hash(), app_a.schedule_hash());
}

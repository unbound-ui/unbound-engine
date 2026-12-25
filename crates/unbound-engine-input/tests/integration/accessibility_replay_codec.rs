//! 集成与对抗模糊测试：覆盖 `InputReplayCodec` 往返逐字节一致、畸形字节流对抗、
//! Hold-to-Toggle 与窗口失焦联动、径向/轴向死区预设与响应曲线，以及 `PieParticipant` 复位零残留。

use std::panic::{AssertUnwindSafe, catch_unwind};

use unbound_engine_core::{DeterministicHasher, DeterministicRng, PieParticipant, Vec2};
use unbound_engine_input::{
    ActionBinding, ActionId, ActionMap, DeadzoneConfig, DeadzonePreset, DeadzoneShape,
    GamepadAxis, GamepadButton, GamepadId, HoldToToggleRule, INPUT_STREAM_MAGIC,
    INPUT_STREAM_VERSION, InputAccessibilityLayer, InputContext, InputContextId, InputContextStack,
    InputError, InputReplayCodec, InputRuntime, InputStreamHeader, KeyCode,
    MAX_INPUT_STREAM_EVENTS, MouseButton, RawInputEvent, ResponseCurve, StickResponseConfig,
    TickInputEvent, ToggleFocusPolicy,
};

/// 为带校验和的自定义测试载荷附加正确的 8 字节确定性校验和。
fn seal_test_stream(mut payload: Vec<u8>) -> Vec<u8> {
    let mut hasher = DeterministicHasher::new();
    hasher.write_bytes(&payload);
    let checksum = hasher.finish();
    payload.extend_from_slice(&checksum.to_le_bytes());
    payload
}

/// 构造包含移动、冲刺、自动奔跑与油门绑定的标准测试输入运行时。
fn build_accessibility_runtime(
    sprint_id: ActionId,
    autorun_id: ActionId,
    move_id: ActionId,
    throttle_id: ActionId,
) -> InputRuntime {
    let gameplay_id = InputContextId(1);
    let mut gameplay = InputContext::new(gameplay_id, "gameplay", 0, false);
    gameplay
        .add_binding(ActionBinding::key(sprint_id, KeyCode::ShiftLeft))
        .add_binding(ActionBinding::key(autorun_id, KeyCode::KeyR))
        .add_binding(ActionBinding::gamepad_stick_2d(
            move_id,
            GamepadAxis::LeftStickX,
            GamepadAxis::LeftStickY,
            false,
            false,
            DeadzoneConfig::none(),
        ))
        .add_binding(ActionBinding::gamepad_axis(
            throttle_id,
            GamepadAxis::RightTrigger,
            false,
            DeadzoneConfig::none(),
        ));

    let mut map = ActionMap::new();
    map.insert_context(gameplay);
    let mut stack = InputContextStack::new();
    stack.push(gameplay_id);
    InputRuntime::new(map, stack)
}

#[test]
fn input_replay_codec_byte_exact_roundtrip_across_all_variants_and_deltas() {
    let events = vec![
        TickInputEvent::new(
            42,
            RawInputEvent::Key {
                code: KeyCode::KeyW,
                pressed: true,
            },
        ),
        TickInputEvent::new(
            42,
            RawInputEvent::Key {
                code: KeyCode::KeyD,
                pressed: true,
            },
        ),
        TickInputEvent::new(
            42,
            RawInputEvent::MouseButton {
                button: MouseButton::Right,
                pressed: true,
            },
        ),
        TickInputEvent::new(
            43,
            RawInputEvent::MouseDelta {
                delta: Vec2::new(-0.0, f32::NAN),
            },
        ),
        TickInputEvent::new(
            44,
            RawInputEvent::MouseDelta {
                delta: Vec2::new(14.5, -8.25),
            },
        ),
        TickInputEvent::new(50, RawInputEvent::GamepadConnected { id: GamepadId(7) }),
        TickInputEvent::new(
            51,
            RawInputEvent::GamepadButton {
                id: GamepadId(7),
                button: GamepadButton::North,
                pressed: true,
            },
        ),
        TickInputEvent::new(
            51,
            RawInputEvent::GamepadAxis {
                id: GamepadId(7),
                axis: GamepadAxis::RightStickY,
                value: f32::INFINITY,
            },
        ),
        TickInputEvent::new(
            120_000,
            RawInputEvent::GamepadAxis {
                id: GamepadId(7),
                axis: GamepadAxis::LeftStickX,
                value: -0.625,
            },
        ),
        TickInputEvent::new(
            120_005,
            RawInputEvent::WindowFocusChanged { focused: false },
        ),
        TickInputEvent::new(120_010, RawInputEvent::WindowFocusChanged { focused: true }),
        TickInputEvent::new(
            5_000_000,
            RawInputEvent::GamepadDisconnected { id: GamepadId(7) },
        ),
    ];

    let bytes_first = InputReplayCodec::encode(&events)
        .unwrap_or_else(|err| panic!("first encode failed: {err}"));
    let header = InputReplayCodec::peek_header(&bytes_first)
        .unwrap_or_else(|err| panic!("peek_header failed: {err}"));
    assert_eq!(
        header,
        InputStreamHeader {
            version: INPUT_STREAM_VERSION,
            flags: 0,
            base_tick: 42,
            event_count: events.len() as u32,
        }
    );

    let (decoded_header, decoded) = InputReplayCodec::decode_with_header(&bytes_first)
        .unwrap_or_else(|err| panic!("decode_with_header failed: {err}"));
    assert_eq!(decoded_header, header);
    assert_eq!(decoded.len(), events.len());
    for (orig, dec) in events.iter().zip(decoded.iter()) {
        assert!(orig.bit_eq(dec));
    }

    // 二次编码必须与首次编码逐字节完全一致
    let bytes_second = InputReplayCodec::encode(&decoded)
        .unwrap_or_else(|err| panic!("second encode failed: {err}"));
    assert_eq!(bytes_first, bytes_second);
}

#[test]
fn input_replay_codec_adversarial_malformed_and_fuzz_streams_zero_panic() {
    let valid_events = vec![
        TickInputEvent::new(
            10,
            RawInputEvent::Key {
                code: KeyCode::Space,
                pressed: true,
            },
        ),
        TickInputEvent::new(
            11,
            RawInputEvent::GamepadAxis {
                id: GamepadId(0),
                axis: GamepadAxis::LeftStickX,
                value: 0.75,
            },
        ),
        TickInputEvent::new(
            20,
            RawInputEvent::MouseDelta {
                delta: Vec2::new(2.0, -3.5),
            },
        ),
        TickInputEvent::new(25, RawInputEvent::WindowFocusChanged { focused: false }),
    ];
    let valid_bytes = InputReplayCodec::encode(&valid_events)
        .unwrap_or_else(|err| panic!("valid encode failed: {err}"));

    // 1. 任意前缀截断均不得 panic 且必须返回结构化错误
    for cut in 0..valid_bytes.len() {
        let truncated = &valid_bytes[..cut];
        let res = catch_unwind(|| InputReplayCodec::decode(truncated));
        assert!(res.is_ok(), "decode panicked on truncated len {cut}");
        assert!(
            res.unwrap_or_else(|_| panic!("unreachable")).is_err(),
            "truncated len {cut} unexpectedly succeeded"
        );
    }

    // 2. 任意单字节比特翻转均不得 panic 且必须返回结构化错误
    for idx in 0..valid_bytes.len() {
        let mut flipped = valid_bytes.clone();
        flipped[idx] ^= 0x5A;
        let res = catch_unwind(|| InputReplayCodec::decode(&flipped));
        assert!(res.is_ok(), "decode panicked on bit flip at index {idx}");
        assert!(
            res.unwrap_or_else(|_| panic!("unreachable")).is_err(),
            "bit flip at index {idx} unexpectedly succeeded"
        );
    }

    // 3. 构造带合法校验和的对抗性协议畸形载荷，直击解析器各分支
    // 3a. 错误魔数
    let mut bad_magic = valid_bytes.clone();
    bad_magic[0] = b'X';
    assert!(matches!(
        InputReplayCodec::decode(&bad_magic),
        Err(InputError::InvalidReplayHeader(_))
    ));

    // 3b. 不支持的版本号
    let mut bad_ver = Vec::new();
    bad_ver.extend_from_slice(INPUT_STREAM_MAGIC);
    bad_ver.extend_from_slice(&2_u16.to_le_bytes());
    bad_ver.extend_from_slice(&0_u16.to_le_bytes());
    let bad_ver_stream = seal_test_stream(bad_ver);
    assert_eq!(
        InputReplayCodec::decode(&bad_ver_stream),
        Err(InputError::UnsupportedReplayVersion {
            found: 2,
            expected: INPUT_STREAM_VERSION,
        })
    );

    // 3c. 非零保留标志位
    let mut bad_flags = Vec::new();
    bad_flags.extend_from_slice(INPUT_STREAM_MAGIC);
    bad_flags.extend_from_slice(&INPUT_STREAM_VERSION.to_le_bytes());
    bad_flags.extend_from_slice(&1_u16.to_le_bytes());
    bad_flags.extend_from_slice(&[0, 0]);
    assert!(matches!(
        InputReplayCodec::decode(&seal_test_stream(bad_flags)),
        Err(InputError::InvalidReplayHeader(_))
    ));

    // 3d. 超大 event_count（防 OOM 拒绝服务）
    let mut huge_count = Vec::new();
    huge_count.extend_from_slice(INPUT_STREAM_MAGIC);
    huge_count.extend_from_slice(&INPUT_STREAM_VERSION.to_le_bytes());
    huge_count.extend_from_slice(&0_u16.to_le_bytes());
    huge_count.push(0); // base_tick = 0
    // 编码 MAX_INPUT_STREAM_EVENTS + 1
    let mut over = (MAX_INPUT_STREAM_EVENTS as u64) + 1;
    loop {
        let mut b = (over & 0x7F) as u8;
        over >>= 7;
        if over != 0 {
            b |= 0x80;
        }
        huge_count.push(b);
        if over == 0 {
            break;
        }
    }
    assert!(matches!(
        InputReplayCodec::decode(&seal_test_stream(huge_count)),
        Err(InputError::InvalidReplayHeader(_))
    ));

    // 3e. 非规范冗余 varint（0x80 0x00）
    let mut non_canonical_varint = Vec::new();
    non_canonical_varint.extend_from_slice(INPUT_STREAM_MAGIC);
    non_canonical_varint.extend_from_slice(&INPUT_STREAM_VERSION.to_le_bytes());
    non_canonical_varint.extend_from_slice(&0_u16.to_le_bytes());
    non_canonical_varint.extend_from_slice(&[0x80, 0x00, 0x00]);
    assert!(matches!(
        InputReplayCodec::decode(&seal_test_stream(non_canonical_varint)),
        Err(InputError::InvalidReplayHeader(_))
    ));

    // 3f. 溢出 10 字节 varint
    let mut overflow_varint = Vec::new();
    overflow_varint.extend_from_slice(INPUT_STREAM_MAGIC);
    overflow_varint.extend_from_slice(&INPUT_STREAM_VERSION.to_le_bytes());
    overflow_varint.extend_from_slice(&0_u16.to_le_bytes());
    overflow_varint.extend_from_slice(&[0xFF; 10]);
    assert!(matches!(
        InputReplayCodec::decode(&seal_test_stream(overflow_varint)),
        Err(InputError::InvalidReplayHeader(_))
    ));

    // 3g. 非法 KeyCode / 未知事件标签 / 非零保留位 / 尾部冗余字节
    let malformed_bodies: &[&[u8]] = &[
        // event_count=1, delta=0, Key tag=0, invalid KeyCode=250
        &[0, 1, 0, 0x00, 250],
        // event_count=1, delta=0, unknown tag=0x0F
        &[0, 1, 0, 0x0F],
        // event_count=1, delta=0, reserved bits set (0x10)
        &[0, 1, 0, 0x10, 0],
        // event_count=1, delta=0, MouseDelta with illegal flag bit (0x82)
        &[0, 1, 0, 0x82, 0, 0, 0, 0, 0, 0, 0, 0],
        // event_count=0 + 1 trailing garbage byte
        &[0, 0, 0xAA],
    ];
    for (idx, body) in malformed_bodies.iter().enumerate() {
        let mut payload = Vec::new();
        payload.extend_from_slice(INPUT_STREAM_MAGIC);
        payload.extend_from_slice(&INPUT_STREAM_VERSION.to_le_bytes());
        payload.extend_from_slice(&0_u16.to_le_bytes());
        payload.extend_from_slice(body);
        let sealed = seal_test_stream(payload);
        let decoded = InputReplayCodec::decode(&sealed);
        assert!(
            matches!(decoded, Err(InputError::InvalidReplayHeader(_))),
            "malformed body #{idx} expected InvalidReplayHeader, got {decoded:?}"
        );
    }

    // 4. 512 组确定性伪随机模糊字节流（含带合法头与校验和的变异体）：严格零 panic
    let mut rng = DeterministicRng::new(0xF022_5EED_0000_0512);
    for case in 0..512 {
        let len = (rng.next_u64() % 96) as usize;
        let mut buf = Vec::with_capacity(len + 16);
        if case % 2 == 0 {
            buf.extend_from_slice(INPUT_STREAM_MAGIC);
            buf.extend_from_slice(&INPUT_STREAM_VERSION.to_le_bytes());
            buf.extend_from_slice(&0_u16.to_le_bytes());
            for _ in 0..len {
                buf.push((rng.next_u64() & 0xFF) as u8);
            }
            buf = seal_test_stream(buf);
        } else {
            for _ in 0..len {
                buf.push((rng.next_u64() & 0xFF) as u8);
            }
        }
        let outcome = catch_unwind(|| InputReplayCodec::decode(&buf));
        assert!(outcome.is_ok(), "fuzz case {case} panicked");
        // 若偶然解码成功，则再次编码也必须安全且逐字节往返一致
        if let Ok(Ok(decoded_events)) = outcome {
            let reencoded = InputReplayCodec::encode(&decoded_events)
                .unwrap_or_else(|err| panic!("re-encode on fuzz case {case} failed: {err}"));
            let redecoded = InputReplayCodec::decode(&reencoded)
                .unwrap_or_else(|err| panic!("re-decode on fuzz case {case} failed: {err}"));
            assert_eq!(decoded_events.len(), redecoded.len());
        }
    }
}

#[test]
fn hold_to_toggle_and_window_focus_loss_coordination() {
    let sprint = ActionId::from_name("sprint");
    let autorun = ActionId::from_name("autorun");
    let move_id = ActionId::from_name("move");
    let throttle = ActionId::from_name("throttle");

    let mut runtime = build_accessibility_runtime(sprint, autorun, move_id, throttle);
    runtime.accessibility.set_hold_to_toggle(
        sprint,
        HoldToToggleRule::with_focus_policy(ToggleFocusPolicy::ReleaseOnFocusLoss),
    );
    runtime.accessibility.set_hold_to_toggle(
        autorun,
        HoldToToggleRule::with_focus_policy(ToggleFocusPolicy::PreserveOnFocusLoss),
    );

    // Tick 0：按下 Shift 与 R，两个动作均进入锁存激活态
    runtime.push_raw(RawInputEvent::Key {
        code: KeyCode::ShiftLeft,
        pressed: true,
    });
    runtime.push_raw(RawInputEvent::Key {
        code: KeyCode::KeyR,
        pressed: true,
    });
    let s0 = runtime.step_fixed_tick(0, true);
    assert!(s0.is_pressed(sprint) && s0.just_pressed(sprint) && !s0.just_released(sprint));
    assert!(s0.is_pressed(autorun) && s0.just_pressed(autorun) && !s0.just_released(autorun));
    assert!(runtime.accessibility.is_toggled(sprint));
    assert!(runtime.accessibility.is_toggled(autorun));

    // Tick 1：物理松开 Shift 与 R，Hold-to-Toggle 必须保持持续按下且不触发松开边沿
    runtime.push_raw(RawInputEvent::Key {
        code: KeyCode::ShiftLeft,
        pressed: false,
    });
    runtime.push_raw(RawInputEvent::Key {
        code: KeyCode::KeyR,
        pressed: false,
    });
    let s1 = runtime.step_fixed_tick(1, true);
    assert!(s1.is_pressed(sprint) && !s1.just_pressed(sprint) && !s1.just_released(sprint));
    assert!(s1.is_pressed(autorun) && !s1.just_pressed(autorun) && !s1.just_released(autorun));

    // Tick 2：窗口失焦 -> ReleaseOnFocusLoss 解除锁存并合成 just_released，PreserveOnFocusLoss 维持激活
    runtime.on_focus_lost();
    let s2 = runtime.step_fixed_tick(2, true);
    assert!(!s2.is_pressed(sprint) && !s2.just_pressed(sprint) && s2.just_released(sprint));
    assert!(s2.is_pressed(autorun) && !s2.just_pressed(autorun) && !s2.just_released(autorun));
    assert!(!runtime.accessibility.is_toggled(sprint));
    assert!(runtime.accessibility.is_toggled(autorun));

    // Tick 3：无新输入，sprint 释放边沿已清零，autorun 仍保持锁存
    let s3 = runtime.step_fixed_tick(3, true);
    assert!(!s3.is_pressed(sprint) && !s3.just_released(sprint));
    assert!(s3.is_pressed(autorun));

    // Tick 4：恢复焦点后再次按下 R 关闭 autorun，按下 Shift 重新激活 sprint
    runtime.on_focus_gained();
    runtime.push_raw(RawInputEvent::Key {
        code: KeyCode::KeyR,
        pressed: true,
    });
    runtime.push_raw(RawInputEvent::Key {
        code: KeyCode::ShiftLeft,
        pressed: true,
    });
    let s4 = runtime.step_fixed_tick(4, true);
    assert!(!s4.is_pressed(autorun) && s4.just_released(autorun));
    assert!(s4.is_pressed(sprint) && s4.just_pressed(sprint));
}

#[test]
fn accessibility_deadzone_presets_curves_and_non_finite_sanitization() {
    let sprint = ActionId::from_name("sprint");
    let autorun = ActionId::from_name("autorun");
    let move_id = ActionId::from_name("move");
    let throttle = ActionId::from_name("throttle");

    let mut runtime = build_accessibility_runtime(sprint, autorun, move_id, throttle);

    // 配置轴向死区 + Cubic 响应曲线于 move，配置 Relaxed 死区 + SCurve 于 throttle
    runtime.accessibility.set_axis_2d_curve(
        move_id,
        StickResponseConfig::new(DeadzonePreset::AxialStandard, ResponseCurve::Cubic),
    );
    runtime.accessibility.set_axis_1d_curve(
        throttle,
        StickResponseConfig::new(DeadzonePreset::Relaxed, ResponseCurve::SCurve),
    );

    // Tick 0：注入非有限值（NaN 与 -Inf），必须零 panic 且清洗为规范 +0.0
    runtime.push_raw(RawInputEvent::GamepadAxis {
        id: GamepadId(0),
        axis: GamepadAxis::LeftStickX,
        value: f32::NAN,
    });
    runtime.push_raw(RawInputEvent::GamepadAxis {
        id: GamepadId(0),
        axis: GamepadAxis::LeftStickY,
        value: f32::NEG_INFINITY,
    });
    runtime.push_raw(RawInputEvent::GamepadAxis {
        id: GamepadId(0),
        axis: GamepadAxis::RightTrigger,
        value: f32::INFINITY,
    });
    let s0 = runtime.step_fixed_tick(0, true);
    assert_eq!(s0.axis_2d(move_id).x.to_bits(), 0.0_f32.to_bits());
    assert_eq!(s0.axis_2d(move_id).y.to_bits(), 0.0_f32.to_bits());
    assert_eq!(s0.axis_1d(throttle).to_bits(), 0.0_f32.to_bits());

    // Tick 1：轴向死区中点测试（X=0.55 -> linear 0.5 -> Cubic 0.125；Y=0.10 <= 0.15 -> 0.0）
    runtime.push_raw(RawInputEvent::GamepadAxis {
        id: GamepadId(0),
        axis: GamepadAxis::LeftStickX,
        value: 0.55,
    });
    runtime.push_raw(RawInputEvent::GamepadAxis {
        id: GamepadId(0),
        axis: GamepadAxis::LeftStickY,
        value: 0.10,
    });
    // Relaxed 死区 [0.25, 0.90] 中点 0.575 -> linear 0.5 -> SCurve 0.5
    runtime.push_raw(RawInputEvent::GamepadAxis {
        id: GamepadId(0),
        axis: GamepadAxis::RightTrigger,
        value: 0.575,
    });
    let s1 = runtime.step_fixed_tick(1, true);
    assert!((s1.axis_2d(move_id).x - 0.125).abs() < 1e-5);
    assert_eq!(s1.axis_2d(move_id).y.to_bits(), 0.0_f32.to_bits());
    assert!((s1.axis_1d(throttle) - 0.5).abs() < 1e-5);

    // 畸形自定义参数（NaN/Infinity）仍可安全工作且不 panic
    let broken = StickResponseConfig {
        deadzone: DeadzonePreset::Custom {
            shape: DeadzoneShape::Radial,
            inner: f32::NAN,
            outer: f32::INFINITY,
        },
        curve: ResponseCurve::Quadratic,
        sensitivity: f32::NAN,
        invert_x: false,
        invert_y: false,
    };
    let remapped = broken.remap_stick_2d(Vec2::new(0.5, 0.0));
    assert!(remapped.x.is_finite() && remapped.y.is_finite());
    assert!((remapped.x - 0.25).abs() < 1e-5);
}

#[test]
fn accessibility_pie_participant_zero_leak_normal_and_panic_rollback() {
    let sprint = ActionId::from_name("sprint");
    let autorun = ActionId::from_name("autorun");
    let move_id = ActionId::from_name("move");
    let throttle = ActionId::from_name("throttle");

    // 1. 独立 InputAccessibilityLayer 的 PieParticipant 零残留校验
    let mut layer = InputAccessibilityLayer::new();
    layer.set_hold_to_toggle(sprint, HoldToToggleRule::enabled());
    let layer_pre_hash = layer.state_hash();
    {
        let participant: &mut dyn PieParticipant = &mut layer;
        assert_eq!(participant.participant_name(), "input_accessibility");
        participant.capture_pie_snapshot();
    }
    layer.set_hold_to_toggle(autorun, HoldToToggleRule::enabled());
    layer.set_default_stick_curve(Some(StickResponseConfig::new(
        DeadzonePreset::Relaxed,
        ResponseCurve::SCurve,
    )));
    let mut snap = unbound_engine_input::ActionSnapshot::new(
        1,
        unbound_engine_input::InputSourceKind::KeyboardMouse,
    );
    snap.set(
        sprint,
        unbound_engine_input::ActionValue::Digital(unbound_engine_input::DigitalState {
            pressed: true,
            just_pressed: true,
            just_released: false,
        }),
    );
    layer.apply_snapshot(&mut snap, false);
    assert!(layer.is_toggled(sprint));
    assert_eq!(layer.latched_toggle_count(), 1);
    assert_ne!(layer.state_hash(), layer_pre_hash);

    {
        let participant: &mut dyn PieParticipant = &mut layer;
        participant.reset_pie_state();
        participant.restore_pie_snapshot();
    }
    assert_eq!(layer.latched_toggle_count(), 0);
    assert!(!layer.is_toggled(sprint));
    assert!(layer.default_stick_curve().is_none());
    assert_eq!(layer.state_hash(), layer_pre_hash);

    // 2. 完整 InputRuntime（含无障碍层）在正常退出与 mid-PIE panic 下的零残留与历史哈希兼容
    let mut runtime = build_accessibility_runtime(sprint, autorun, move_id, throttle);
    assert!(runtime.accessibility.is_pristine());
    let pristine_runtime_hash = runtime.runtime_hash();
    let pristine_layer_hash = runtime.state_hash();

    let mutate_pie = |rt: &mut InputRuntime| {
        rt.accessibility
            .set_hold_to_toggle(sprint, HoldToToggleRule::enabled());
        rt.accessibility.set_axis_2d_curve(
            move_id,
            StickResponseConfig::new(DeadzonePreset::Precise, ResponseCurve::Quadratic),
        );
        rt.push_raw(RawInputEvent::Key {
            code: KeyCode::ShiftLeft,
            pressed: true,
        });
        let _ = rt.step_fixed_tick(10, true);
        assert!(rt.accessibility.is_toggled(sprint));
    };

    // 正常 PIE 退出
    runtime.capture_pie_snapshot();
    mutate_pie(&mut runtime);
    assert_ne!(runtime.state_hash(), pristine_layer_hash);

    <InputRuntime as PieParticipant>::reset_pie_state(&mut runtime);
    runtime.restore_pie_snapshot();
    assert!(runtime.accessibility.is_pristine());
    assert_eq!(runtime.accessibility.latched_toggle_count(), 0);
    assert_eq!(runtime.runtime_hash(), pristine_runtime_hash);
    assert_eq!(runtime.state_hash(), pristine_layer_hash);

    // mid-PIE panic 经 catch_unwind 捕获后回滚，仍保持逐比特一致零残留
    runtime.capture_pie_snapshot();
    let caught = catch_unwind(AssertUnwindSafe(|| {
        mutate_pie(&mut runtime);
        panic!("simulated panic with active hold-to-toggle latch during PIE");
    }));
    assert!(caught.is_err());

    <InputRuntime as PieParticipant>::reset_pie_state(&mut runtime);
    runtime.restore_pie_snapshot();
    assert!(runtime.accessibility.is_pristine());
    assert_eq!(runtime.accessibility.latched_toggle_count(), 0);
    assert_eq!(runtime.runtime_hash(), pristine_runtime_hash);
    assert_eq!(runtime.state_hash(), pristine_layer_hash);

    // 回滚后下一帧不应残留任何锁存激活态
    let post_pie = runtime.step_fixed_tick(11, true);
    assert!(!post_pie.is_pressed(sprint));
}

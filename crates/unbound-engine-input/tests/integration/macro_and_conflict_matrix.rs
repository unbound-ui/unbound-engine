//! 集成测试：覆盖多阶段确定性输入宏与 `InputReplayCodec` 闭环往返、
//! 跨 `InputContext` 优先级遮蔽与冲突诊断矩阵确定性排序、畸形/越界 Tick 与非有限轴值零 panic 清洗，
//! 以及多轮 `PieParticipant` 正常退出与异常回滚零残留。

use std::panic::{AssertUnwindSafe, catch_unwind};

use unbound_engine_core::{PieParticipant, Vec2};
use unbound_engine_input::{
    ActionBinding, ActionId, ActionMap, BindingRelationKind, DeadzoneConfig, DigitalBinding,
    GamepadAxis, GamepadButton, GamepadId, InputContext, InputContextId, InputContextStack,
    InputMacroStep, InputReplayCodec, InputRuntime, InputScriptPlayer, KeyCode, MouseButton,
    PhysicalInput, RawInputEvent, TickInputEvent, analyze_all_context_conflicts,
    analyze_binding_conflicts,
};

/// 构造包含键盘、鼠标与手柄动作绑定的标准测试 `InputRuntime`。
fn build_macro_test_runtime(
    move_id: ActionId,
    jump_id: ActionId,
    fire_id: ActionId,
    throttle_id: ActionId,
) -> InputRuntime {
    let gameplay_id = InputContextId(1);
    let mut gameplay = InputContext::new(gameplay_id, "gameplay", 0, false);
    gameplay
        .add_binding(ActionBinding::composite_axis_2d(
            move_id,
            DigitalBinding::Key(KeyCode::KeyW),
            DigitalBinding::Key(KeyCode::KeyS),
            DigitalBinding::Key(KeyCode::KeyA),
            DigitalBinding::Key(KeyCode::KeyD),
        ))
        .add_binding(ActionBinding::gamepad_stick_2d(
            move_id,
            GamepadAxis::LeftStickX,
            GamepadAxis::LeftStickY,
            false,
            false,
            DeadzoneConfig::new(0.15, 0.95),
        ))
        .add_binding(ActionBinding::key(jump_id, KeyCode::Space))
        .add_binding(ActionBinding::gamepad_button(jump_id, GamepadButton::South))
        .add_binding(ActionBinding::mouse(fire_id, MouseButton::Left))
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
fn multi_stage_macro_and_replay_codec_roundtrip_bit_exact() {
    let move_id = ActionId::from_name("move");
    let jump_id = ActionId::from_name("jump");
    let fire_id = ActionId::from_name("fire");
    let throttle_id = ActionId::from_name("throttle");

    let start_tick: u64 = 100;
    let mut player = InputScriptPlayer::with_start_tick(start_tick);

    // 阶段 1（offset 0..=4）：键盘对角移动 + 快按跳跃 + 鼠标左键开火与位移
    player
        .push_step(InputMacroStep::key(0, KeyCode::KeyW, true))
        .push_step(InputMacroStep::key(0, KeyCode::KeyD, true))
        .push_key_hold(2, 1, KeyCode::Space)
        .push_step(InputMacroStep::mouse_button(2, MouseButton::Left, true))
        .push_step(InputMacroStep::mouse_delta(3, Vec2::new(12.5, -4.25)))
        .push_step(InputMacroStep::key(4, KeyCode::KeyW, false))
        .push_step(InputMacroStep::key(4, KeyCode::KeyD, false));

    // 阶段 2（offset 6..=9）：手柄连接 + 摇杆与扳机轴值 + 手柄跳跃
    player
        .push_step(InputMacroStep::new(
            6,
            RawInputEvent::GamepadConnected { id: GamepadId(0) },
        ))
        .push_axis(6, GamepadId(0), GamepadAxis::LeftStickX, 0.75)
        .push_axis(6, GamepadId(0), GamepadAxis::RightTrigger, 0.5)
        .push_step(InputMacroStep::gamepad_button(
            7,
            GamepadId(0),
            GamepadButton::South,
            true,
        ))
        .push_step(InputMacroStep::gamepad_button(
            8,
            GamepadId(0),
            GamepadButton::South,
            false,
        ));

    // 阶段 3（offset 10..=12）：窗口失焦自动释放持续按键并归零轴值，随后恢复焦点再按跳跃
    player
        .push_focus_lost(10)
        .push_focus_gained(11)
        .push_key_hold(12, 0, KeyCode::Space);

    // 导出为 InputReplayCodec 紧凑二进制流并验证往返逐字节一致
    let encoded_first = player
        .to_replay_codec_bytes()
        .unwrap_or_else(|err| panic!("macro encode failed: {err}"));
    let decoded_events = InputReplayCodec::decode(&encoded_first)
        .unwrap_or_else(|err| panic!("codec decode failed: {err}"));
    assert_eq!(decoded_events.len(), player.step_count());

    let mut replayed_player = InputScriptPlayer::from_replay_codec_bytes(&encoded_first)
        .unwrap_or_else(|err| panic!("from_replay_codec_bytes failed: {err}"));
    assert_eq!(replayed_player.start_tick(), start_tick);
    assert_eq!(replayed_player.step_count(), player.step_count());

    let encoded_second = replayed_player
        .to_replay_codec_bytes()
        .unwrap_or_else(|err| panic!("second macro encode failed: {err}"));
    assert_eq!(encoded_first, encoded_second);

    // 将原始宏播放器与解码重建后的宏播放器分别注入两份独立 InputRuntime，校验逐 Tick 哈希完全一致
    let mut rt_a = build_macro_test_runtime(move_id, jump_id, fire_id, throttle_id);
    let mut rt_b = build_macro_test_runtime(move_id, jump_id, fire_id, throttle_id);

    for tick in 98..=115 {
        let snap_a = player.step_runtime_tick(tick, true, &mut rt_a).clone();
        let snap_b = replayed_player
            .step_runtime_tick(tick, true, &mut rt_b)
            .clone();
        assert_eq!(snap_a.canonical_hash(), snap_b.canonical_hash());

        match tick {
            100 => {
                // 对角移动归一化至单位圆
                let mv = snap_a.axis_2d(move_id);
                assert!((mv.length() - 1.0).abs() < 1e-5);
            }
            102 => {
                assert!(snap_a.just_pressed(jump_id));
                assert!(snap_a.just_pressed(fire_id));
            }
            106 => {
                assert!((snap_a.axis_1d(throttle_id) - 0.5).abs() < 1e-5);
                assert!(snap_a.axis_2d(move_id).x > 0.5);
            }
            110 => {
                // 窗口失焦必须合成开火松开边沿并归零模拟轴
                assert!(!snap_a.is_pressed(fire_id));
                assert!(snap_a.just_released(fire_id));
                assert_eq!(snap_a.axis_1d(throttle_id).to_bits(), 0.0_f32.to_bits());
                assert_eq!(snap_a.axis_2d(move_id), Vec2::ZERO);
            }
            112 => {
                // hold_ticks == 0 的同 Tick 快按必须同时保留按下与松开边沿
                assert!(snap_a.just_pressed(jump_id));
                assert!(snap_a.just_released(jump_id));
                assert!(!snap_a.is_pressed(jump_id));
            }
            _ => {}
        }
    }

    assert!(player.is_finished());
    assert!(replayed_player.is_finished());
    assert_eq!(player.injected_event_count(), player.step_count() as u64);
    assert_eq!(rt_a.runtime_hash(), rt_b.runtime_hash());
    assert_eq!(rt_a.input_layer_hash(), rt_b.input_layer_hash());
}

#[test]
fn multi_context_priority_shadowing_and_conflict_matrix_deterministic_order() {
    let jump = ActionId::from_name("jump");
    let interact = ActionId::from_name("interact");
    let reload = ActionId::from_name("reload");
    let open_map = ActionId::from_name("open_map");
    let hud_ping = ActionId::from_name("hud_ping");
    let ui_confirm = ActionId::from_name("ui_confirm");
    let ambient_hint = ActionId::from_name("ambient_hint");

    let ambient_id = InputContextId(10);
    let gameplay_id = InputContextId(20);
    let hud_id = InputContextId(30);
    let modal_id = InputContextId(40);

    let build_contexts = || {
        let mut ambient = InputContext::new(ambient_id, "ambient", -10, false);
        ambient.add_binding(ActionBinding::key(ambient_hint, KeyCode::KeyH));

        let mut gameplay = InputContext::new(gameplay_id, "gameplay", 0, false);
        gameplay
            // 同上下文内部冲突：interact 与 reload 共享 KeyE
            .add_binding(ActionBinding::key(interact, KeyCode::KeyE))
            .add_binding(ActionBinding::key(reload, KeyCode::KeyE))
            // 与 hud_overlay 共享 Tab 但映射到不同动作（CrossContextOverlap）
            .add_binding(ActionBinding::key(open_map, KeyCode::Tab))
            // 与 hud_overlay 绑定同名动作 jump 但物理键不同（ActionClaimShadow, physical_input = None）
            .add_binding(ActionBinding::key(jump, KeyCode::Space));

        let mut hud = InputContext::new(hud_id, "hud_overlay", 50, false);
        hud.add_binding(ActionBinding::key(hud_ping, KeyCode::Tab))
            .add_binding(ActionBinding::key(jump, KeyCode::KeyJ));

        let mut modal = InputContext::new(modal_id, "modal_dialog", 100, true);
        modal
            .add_binding(ActionBinding::key(ui_confirm, KeyCode::Space))
            .add_binding(ActionBinding::key(hud_ping, KeyCode::Tab));

        (ambient, gameplay, hud, modal)
    };

    // 场景 A：无模态阻断层（gameplay + hud_overlay 同时生效）
    let (ambient_a, gameplay_a, hud_a, modal_a) = build_contexts();
    let mut map_a = ActionMap::new();
    map_a.insert_context(ambient_a);
    map_a.insert_context(gameplay_a);
    map_a.insert_context(hud_a);
    map_a.insert_context(modal_a);

    let mut stack_no_modal = InputContextStack::new();
    stack_no_modal.push(gameplay_id);
    stack_no_modal.push(hud_id);

    let matrix_no_modal = analyze_binding_conflicts(&map_a, &stack_no_modal);
    assert_eq!(
        matrix_no_modal.evaluated_context_order,
        vec![hud_id, gameplay_id]
    );
    assert!(matrix_no_modal.blocked_contexts.is_empty());
    assert_eq!(
        matrix_no_modal.count_by_kind(BindingRelationKind::IntraContextConflict),
        1
    );
    assert_eq!(
        matrix_no_modal.count_by_kind(BindingRelationKind::CrossContextOverlap),
        1
    );
    assert_eq!(
        matrix_no_modal.count_by_kind(BindingRelationKind::ActionClaimShadow),
        1
    );
    assert_eq!(
        matrix_no_modal.count_by_kind(BindingRelationKind::PriorityBlockedShadow),
        0
    );
    // 校验 ActionClaimShadow 的物理键为 None 且主导侧是更高优先级的 hud_overlay
    let claim_entries = matrix_no_modal.entries_by_kind(BindingRelationKind::ActionClaimShadow);
    assert_eq!(claim_entries.len(), 1);
    assert_eq!(claim_entries[0].physical_input, None);
    assert_eq!(claim_entries[0].dominant.context_id, hud_id);
    assert_eq!(claim_entries[0].affected.context_id, gameplay_id);

    // 场景 B：压入高优先级阻断层 modal_dialog，按两种不同插入顺序构建 ActionMap 与栈，校验确定性排序与哈希完全一致
    let mut stack_with_modal_1 = InputContextStack::new();
    stack_with_modal_1.push(ambient_id);
    stack_with_modal_1.push(gameplay_id);
    stack_with_modal_1.push(hud_id);
    stack_with_modal_1.push(modal_id);

    let (ambient_b, gameplay_b, hud_b, modal_b) = build_contexts();
    let mut map_b = ActionMap::new();
    // 刻意逆序插入上下文
    map_b.insert_context(modal_b);
    map_b.insert_context(hud_b);
    map_b.insert_context(gameplay_b);
    map_b.insert_context(ambient_b);

    let mut stack_with_modal_2 = InputContextStack::new();
    stack_with_modal_2.push(modal_id);
    stack_with_modal_2.push(hud_id);
    stack_with_modal_2.push(gameplay_id);
    stack_with_modal_2.push(ambient_id);

    let m1 = analyze_binding_conflicts(&map_a, &stack_with_modal_1);
    let m2 = analyze_binding_conflicts(&map_b, &stack_with_modal_2);
    let m_all = analyze_all_context_conflicts(&map_a);

    assert_eq!(m1, m2);
    assert_eq!(m1, m_all);
    assert_eq!(m1.deterministic_hash_u64(), m2.deterministic_hash_u64());
    assert_eq!(m1.state_hash(), m2.state_hash());
    assert_eq!(m1.to_diagnostic_report(), m2.to_diagnostic_report());

    assert_eq!(
        m1.evaluated_context_order,
        vec![modal_id, hud_id, gameplay_id, ambient_id]
    );
    assert!(m1.active_unblocked_contexts.contains(&modal_id));
    assert_eq!(m1.active_unblocked_contexts.len(), 1);
    assert!(m1.is_context_blocked(hud_id));
    assert!(m1.is_context_blocked(gameplay_id));
    assert!(m1.is_context_blocked(ambient_id));
    assert_eq!(m1.blocking_context_of(gameplay_id), Some(modal_id));

    // modal 阻断了 hud(Tab)、gameplay(Tab) 与 gameplay(Space) 共 3 条 PriorityBlockedShadow
    assert_eq!(
        m1.count_by_kind(BindingRelationKind::PriorityBlockedShadow),
        3
    );
    assert_eq!(m1.entries_between(modal_id, gameplay_id).len(), 2);
    assert_eq!(
        m1.entries_for_input(PhysicalInput::Digital(DigitalBinding::Key(KeyCode::Space)))
            .len(),
        1
    );
    assert!(
        m1.to_diagnostic_report()
            .contains("priority_blocked_shadow")
    );
}

#[test]
fn malformed_overflow_tick_and_nan_axis_zero_panic_sanitization() {
    let move_id = ActionId::from_name("move");
    let jump_id = ActionId::from_name("jump");
    let fire_id = ActionId::from_name("fire");
    let throttle_id = ActionId::from_name("throttle");

    let mut runtime = build_macro_test_runtime(move_id, jump_id, fire_id, throttle_id);

    let outcome = catch_unwind(AssertUnwindSafe(|| {
        // 1. 极端起始 Tick 与溢出偏移、乱序 Tick、重复 Tick、非首帧补步 Tick
        let mut overflow_player = InputScriptPlayer::with_start_tick(u64::MAX - 2);
        overflow_player
            .push_key_hold(0, u64::MAX, KeyCode::Space)
            .push_step(InputMacroStep::key(u64::MAX, KeyCode::KeyW, true))
            .push_axis(1, GamepadId(0), GamepadAxis::LeftStickX, f32::NAN)
            .push_axis(1, GamepadId(0), GamepadAxis::LeftStickY, f32::INFINITY)
            .push_axis(
                1,
                GamepadId(0),
                GamepadAxis::RightTrigger,
                f32::NEG_INFINITY,
            )
            .push_step(InputMacroStep::mouse_delta(
                1,
                Vec2::new(f32::NAN, -0.0_f32),
            ));

        // 起始 Tick 之前的调用必须安全返回 0 且不推进游标
        assert_eq!(overflow_player.inject_into_runtime(0, &mut runtime), 0);
        assert_eq!(overflow_player.last_dispatched_tick(), None);

        // 在 u64::MAX - 2 注入 Space 按下
        let s0 = overflow_player
            .step_runtime_tick(u64::MAX - 2, true, &mut runtime)
            .clone();
        assert!(s0.just_pressed(jump_id));

        // 同帧后续补步（is_first_fixed_tick_in_frame = false）不得重复触发边沿
        let s0_catchup = overflow_player
            .step_runtime_tick(u64::MAX - 2, false, &mut runtime)
            .clone();
        assert!(s0_catchup.is_pressed(jump_id));
        assert!(!s0_catchup.just_pressed(jump_id));

        // 在 u64::MAX - 1 注入全部 NaN/±Inf/-0.0 轴值与鼠标位移：必须清洗为规范 +0.0
        let s1 = overflow_player
            .step_runtime_tick(u64::MAX - 1, true, &mut runtime)
            .clone();
        assert_eq!(s1.axis_2d(move_id).x.to_bits(), 0.0_f32.to_bits());
        assert_eq!(s1.axis_2d(move_id).y.to_bits(), 0.0_f32.to_bits());
        assert_eq!(s1.axis_1d(throttle_id).to_bits(), 0.0_f32.to_bits());
        assert_eq!(runtime.queue.mouse_delta().x.to_bits(), 0.0_f32.to_bits());
        assert_eq!(runtime.queue.mouse_delta().y.to_bits(), 0.0_f32.to_bits());

        // 回退到历史 Tick 必须被防重游标安全忽略
        assert!(overflow_player.collect_events_for_tick(50).is_empty());

        // 导出为编码字节流时不可达溢出偏移自动跳过，且结果可稳定往返解码
        let bytes = overflow_player
            .to_replay_codec_bytes()
            .unwrap_or_else(|err| panic!("overflow export encode failed: {err}"));
        let decoded = InputReplayCodec::decode(&bytes)
            .unwrap_or_else(|err| panic!("overflow export decode failed: {err}"));
        assert_eq!(decoded.len(), 5);
        for ev in &decoded {
            match ev.event {
                RawInputEvent::GamepadAxis { value, .. } => {
                    assert_eq!(value.to_bits(), 0.0_f32.to_bits());
                }
                RawInputEvent::MouseDelta { delta } => {
                    assert_eq!(delta.x.to_bits(), 0.0_f32.to_bits());
                    assert_eq!(delta.y.to_bits(), 0.0_f32.to_bits());
                }
                _ => {}
            }
        }

        // 2. 乱序且含非有限值的 TickInputEvent 切片直接构建 InputScriptPlayer 也不得 panic
        let unsorted = vec![
            TickInputEvent::new(
                50,
                RawInputEvent::GamepadAxis {
                    id: GamepadId(1),
                    axis: GamepadAxis::RightTrigger,
                    value: f32::NAN,
                },
            ),
            TickInputEvent::new(
                10,
                RawInputEvent::Key {
                    code: KeyCode::KeyA,
                    pressed: true,
                },
            ),
        ];
        let from_unsorted = InputScriptPlayer::from_tick_events(&unsorted);
        assert_eq!(from_unsorted.start_tick(), 10);
        assert_eq!(from_unsorted.max_tick_offset(), 40);
        let re_encoded = from_unsorted
            .to_replay_codec_bytes()
            .unwrap_or_else(|err| panic!("unsorted re-encode failed: {err}"));
        assert!(InputReplayCodec::decode(&re_encoded).is_ok());
    }));

    assert!(outcome.is_ok(), "malformed input macro handling panicked");
}

#[test]
fn multi_round_pie_reset_zero_leak_normal_and_panic_rollback() {
    let move_id = ActionId::from_name("move");
    let jump_id = ActionId::from_name("jump");
    let fire_id = ActionId::from_name("fire");
    let throttle_id = ActionId::from_name("throttle");

    let mut runtime = build_macro_test_runtime(move_id, jump_id, fire_id, throttle_id);
    let mut player = InputScriptPlayer::with_start_tick(10);
    player
        .push_key_hold(0, 2, KeyCode::Space)
        .push_axis(1, GamepadId(0), GamepadAxis::RightTrigger, 0.8)
        .push_focus_lost(3);

    assert_eq!(player.participant_name(), "input_script_player");
    let pre_runtime_hash = runtime.runtime_hash();
    let pre_runtime_layer_hash = runtime.state_hash();
    let pre_player_hash = player.state_hash();
    let pre_player_u64 = player.state_hash_u64();

    // 第 1 轮 PIE：正常捕获 -> 播放完整个宏 -> 退出复位与恢复快照
    {
        let p_rt: &mut dyn PieParticipant = &mut runtime;
        p_rt.capture_pie_snapshot();
        let p_macro: &mut dyn PieParticipant = &mut player;
        p_macro.capture_pie_snapshot();
    }

    let mut round1_snap_hashes = Vec::new();
    for tick in 10..=14 {
        let snap = player.step_runtime_tick(tick, true, &mut runtime);
        round1_snap_hashes.push(snap.canonical_hash());
    }
    assert!(player.is_finished());
    assert_ne!(player.state_hash(), pre_player_hash);
    assert_ne!(runtime.state_hash(), pre_runtime_layer_hash);

    {
        let p_rt: &mut dyn PieParticipant = &mut runtime;
        p_rt.reset_pie_state();
        p_rt.restore_pie_snapshot();
        let p_macro: &mut dyn PieParticipant = &mut player;
        p_macro.reset_pie_state();
        p_macro.restore_pie_snapshot();
    }

    assert_eq!(runtime.runtime_hash(), pre_runtime_hash);
    assert_eq!(runtime.state_hash(), pre_runtime_layer_hash);
    assert_eq!(player.state_hash(), pre_player_hash);
    assert_eq!(player.state_hash_u64(), pre_player_u64);
    assert_eq!(player.last_dispatched_tick(), None);
    assert_eq!(player.injected_event_count(), 0);

    // 第 2 轮 PIE：中途篡改宏脚本、修改 start_tick、停用并触发 panic，经 catch_unwind 回滚
    runtime.capture_pie_snapshot();
    player.capture_pie_snapshot();
    let caught = catch_unwind(AssertUnwindSafe(|| {
        player.push_step(InputMacroStep::key(0, KeyCode::KeyW, true));
        let _ = player.step_runtime_tick(10, true, &mut runtime);
        player.set_start_tick(999);
        player.set_active(false);
        panic!("simulated mid-PIE panic inside macro playback");
    }));
    assert!(caught.is_err());

    <InputRuntime as PieParticipant>::reset_pie_state(&mut runtime);
    runtime.restore_pie_snapshot();
    <InputScriptPlayer as PieParticipant>::reset_pie_state(&mut player);
    player.restore_pie_snapshot();

    assert_eq!(runtime.runtime_hash(), pre_runtime_hash);
    assert_eq!(runtime.state_hash(), pre_runtime_layer_hash);
    assert_eq!(player.state_hash(), pre_player_hash);
    assert_eq!(player.state_hash_u64(), pre_player_u64);
    assert_eq!(player.start_tick(), 10);
    assert!(player.is_active());

    // 第 3 轮 PIE：再次完整回放，必须产出与第 1 轮逐 Tick 完全一致的快照哈希，证明零残留
    runtime.capture_pie_snapshot();
    player.capture_pie_snapshot();
    let mut round3_snap_hashes = Vec::new();
    for tick in 10..=14 {
        let snap = player.step_runtime_tick(tick, true, &mut runtime);
        round3_snap_hashes.push(snap.canonical_hash());
    }
    assert_eq!(round1_snap_hashes, round3_snap_hashes);

    <InputRuntime as PieParticipant>::reset_pie_state(&mut runtime);
    runtime.restore_pie_snapshot();
    <InputScriptPlayer as PieParticipant>::reset_pie_state(&mut player);
    player.restore_pie_snapshot();

    assert_eq!(runtime.state_hash(), pre_runtime_layer_hash);
    assert_eq!(player.state_hash(), pre_player_hash);
}

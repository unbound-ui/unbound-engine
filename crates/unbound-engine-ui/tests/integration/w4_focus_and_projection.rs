//! Wave-4 UI 方向焦点导航图、模态焦点陷阱、批量 HUD 投影确定性、畸形输入清洗与 PIE 复位测试。

use std::panic::{AssertUnwindSafe, catch_unwind};

use unbound_app::{
    AppKey, FocusCause, FocusId, FocusTrapLevel, Modifiers, NavAction, PointerButton, ScopeId,
};
use unbound_engine_core::{Mat4, Transform, Vec2, Vec3, Vec4, World};
use unbound_engine_ui::{
    CanvasScaler, EdgeIndicatorProjectedAnchor, FrameInputSignals, HudFastPath, HudRootContainer,
    InputMapper, InputRouteTarget, LocalePreference, REFERENCE_RESOLUTION, SafeAreaInsets,
    SafeAreaProjectedAnchor, ScalePolicy, ScreenDescriptor, ScreenId, ScreenLayoutMetrics,
    Spatial2DNavigator, SpatialFocusConfig, SpatialFocusNeighbors, SpatialFocusNode, SwallowKey,
    UiAbstractAction, UiActionFrame, UiInputArbiter, UiInputMode, UiInputSourceKind, UiNavBridge,
    UiRuntime, UiScreenStack, UiSemanticNavEvent, WorldAnchor3D, clamp_to_viewport_margin,
    interpolate_world_position, map_anchors_to_safe_area, project_world_anchor_with_edge_indicator,
    project_world_anchors_batch, project_world_anchors_batch_visible,
    project_world_anchors_with_edge_indicator_batch, project_world_to_screen,
};
use unbound_ui::gpu::NineSliceInsets;
use unbound_ui::math::Rect;
use unbound_widgets::{HitTest, ViewportOverlayRegion};

use super::test_view_proj;

/// 方向焦点导航测试夹具：包含背景界面节点、禁用/隐藏节点与显式死环节点。
struct FocusGraphFixture {
    bg_near: FocusId,
    m_a: FocusId,
    m_b_disabled: FocusId,
    m_c_hidden: FocusId,
    m_d: FocusId,
    m_e: FocusId,
    m_f_disabled_loop: FocusId,
    m_g_disabled_loop: FocusId,
    nodes: Vec<SpatialFocusNode>,
}

fn build_focus_graph_fixture() -> FocusGraphFixture {
    let bg_near = FocusId::new(10);
    let m_a = FocusId::new(101);
    let m_b_disabled = FocusId::new(102);
    let m_c_hidden = FocusId::new(103);
    let m_d = FocusId::new(104);
    let m_e = FocusId::new(105);
    let m_f_disabled_loop = FocusId::new(106);
    let m_g_disabled_loop = FocusId::new(107);

    let nodes = vec![
        // 故意紧邻 m_a 右侧的下层背景节点，用于验证模态 FocusTrap 绝对不会被下层几何更近节点截胡。
        SpatialFocusNode::new(bg_near, [115.0, 0.0, 80.0, 40.0]),
        // 第一行：m_a -> m_b_disabled -> m_c_hidden -> m_d（显式邻居链穿插禁用与隐藏节点）。
        SpatialFocusNode::new(m_a, [0.0, 0.0, 100.0, 40.0]).with_neighbors(SpatialFocusNeighbors {
            right: Some(m_b_disabled),
            down: Some(m_f_disabled_loop),
            ..Default::default()
        }),
        SpatialFocusNode::new(m_b_disabled, [140.0, 0.0, 100.0, 40.0])
            .with_enabled(false)
            .with_neighbors(SpatialFocusNeighbors {
                right: Some(m_c_hidden),
                ..Default::default()
            }),
        SpatialFocusNode::new(m_c_hidden, [280.0, 0.0, 100.0, 40.0])
            .with_visible(false)
            .with_neighbors(SpatialFocusNeighbors {
                right: Some(m_d),
                ..Default::default()
            }),
        SpatialFocusNode::new(m_d, [420.0, 0.0, 100.0, 40.0]),
        // 第二行：m_e 位于 m_a 正下方；显式邻居链 m_f <-> m_g 形成全禁用死环，必须安全回退至几何评分选中 m_e。
        SpatialFocusNode::new(m_e, [0.0, 100.0, 100.0, 40.0]),
        SpatialFocusNode::new(m_f_disabled_loop, [200.0, 100.0, 100.0, 40.0])
            .with_enabled(false)
            .with_neighbors(SpatialFocusNeighbors {
                down: Some(m_g_disabled_loop),
                ..Default::default()
            }),
        SpatialFocusNode::new(m_g_disabled_loop, [340.0, 100.0, 100.0, 40.0])
            .with_enabled(false)
            .with_neighbors(SpatialFocusNeighbors {
                down: Some(m_f_disabled_loop),
                ..Default::default()
            }),
    ];

    FocusGraphFixture {
        bg_near,
        m_a,
        m_b_disabled,
        m_c_hidden,
        m_d,
        m_e,
        m_f_disabled_loop,
        m_g_disabled_loop,
        nodes,
    }
}

#[test]
fn deep_modal_focus_trap_dpad_tab_disabled_skip_and_recovery() {
    let FocusGraphFixture {
        bg_near,
        m_a,
        m_b_disabled,
        m_c_hidden,
        m_d,
        m_e,
        m_f_disabled_loop,
        m_g_disabled_loop,
        mut nodes,
    } = build_focus_graph_fixture();

    let mut stack = UiScreenStack::new();
    let bridge = UiNavBridge::new();

    // 1. 压入 4 层深层界面栈：BaseScreen -> InventoryScreen -> ItemPopup -> ConfirmModal -> SubWarningModal。
    let base_id = ScreenId::from_name("base_screen");
    let inv_id = ScreenId::from_name("inventory_screen");
    let popup_id = ScreenId::from_name("item_popup");
    let modal_id = ScreenId::from_name("confirm_modal");
    let sub_modal_id = ScreenId::from_name("sub_warning_modal");

    let inv_slot_1 = FocusId::new(20);
    let inv_slot_2 = FocusId::new(21);
    let pop_action_1 = FocusId::new(30);
    let pop_action_2 = FocusId::new(31);
    let sub_ok = FocusId::new(201);
    let sub_cancel = FocusId::new(202);

    assert_eq!(
        stack.push(ScreenDescriptor::screen(
            base_id,
            ScopeId::from_raw(1),
            false,
            Some(bg_near),
            vec![bg_near],
        )),
        Some(bg_near)
    );
    assert_eq!(
        stack.push(ScreenDescriptor::screen(
            inv_id,
            ScopeId::from_raw(2),
            true,
            Some(inv_slot_1),
            vec![inv_slot_1, inv_slot_2],
        )),
        Some(inv_slot_1)
    );
    assert!(stack.set_focus(inv_slot_2, FocusCause::Keyboard));

    assert_eq!(
        stack.push(ScreenDescriptor::popup(
            popup_id,
            ScopeId::from_raw(3),
            Some(pop_action_1),
            vec![pop_action_1, pop_action_2],
        )),
        Some(pop_action_1)
    );
    assert!(stack.set_focus(pop_action_2, FocusCause::Gamepad));

    assert_eq!(
        stack.push(ScreenDescriptor::modal(
            modal_id,
            ScopeId::from_raw(4),
            true,
            Some(m_a),
            vec![
                m_a,
                m_b_disabled,
                m_c_hidden,
                m_d,
                m_e,
                m_f_disabled_loop,
                m_g_disabled_loop,
            ],
        )),
        Some(m_a)
    );
    assert_eq!(stack.trap_depth(), 4);

    // 2. D-pad Right 沿显式邻居链跳过禁用 (m_b_disabled) 与隐藏 (m_c_hidden)，直接命中 m_d，绝不命中几何更近的背景 bg_near。
    let right_hit = bridge.apply_nav_action(NavAction::Right, &nodes, &mut stack);
    assert_eq!(right_hit, Some(m_d));
    assert_eq!(stack.active_focus(), Some(m_d));

    // 3. D-pad Left 返回 m_a，随后 D-pad Down 遇到禁用死环 (m_f <-> m_g)，环路保护安全回退至几何评分命中 m_e。
    assert_eq!(
        bridge.apply_nav_action(NavAction::Left, &nodes, &mut stack),
        Some(m_a)
    );
    assert_eq!(
        bridge.apply_nav_action(NavAction::Down, &nodes, &mut stack),
        Some(m_e)
    );

    // 4. Tab (TabNext) 与 Shift+Tab (TabPrev) 严格跳过禁用/隐藏节点并在栈顶 Modal 内循环回绕。
    assert_eq!(
        bridge.apply_nav_action(NavAction::TabNext, &nodes, &mut stack),
        Some(m_a)
    );
    assert_eq!(
        bridge.apply_nav_action(NavAction::TabNext, &nodes, &mut stack),
        Some(m_d)
    );
    assert_eq!(
        bridge.apply_nav_action(NavAction::TabNext, &nodes, &mut stack),
        Some(m_e)
    );
    assert_eq!(
        bridge.apply_nav_action(NavAction::TabPrev, &nodes, &mut stack),
        Some(m_d)
    );
    assert_eq!(
        bridge.apply_nav_action(NavAction::TabPrev, &nodes, &mut stack),
        Some(m_a)
    );
    assert_eq!(
        bridge.apply_nav_action(NavAction::TabPrev, &nodes, &mut stack),
        Some(m_e)
    );
    assert_eq!(
        bridge.apply_nav_action(NavAction::Home, &nodes, &mut stack),
        Some(m_a)
    );
    assert_eq!(
        bridge.apply_nav_action(NavAction::End, &nodes, &mut stack),
        Some(m_e)
    );

    // 5. 当前聚焦节点 m_e 在运行期被动态禁用时，后续导航自动恢复焦点至栈顶可用目标 m_a，不软锁。
    if let Some(node_e) = nodes.iter_mut().find(|n| n.id == m_e) {
        node_e.enabled = false;
    }
    let recovered = bridge.apply_semantic_event(
        UiSemanticNavEvent::Spatial2D {
            direction: Vec2::new(1.0, 0.0),
        },
        &nodes,
        &mut stack,
    );
    assert_eq!(recovered, Some(m_a));
    assert_eq!(stack.active_focus(), Some(m_a));

    // 6. 栈顶焦点列表动态移除当前焦点 ID，update_screen_focusables 自动恢复至剩余首个有效目标 m_d。
    assert!(stack.update_screen_focusables(modal_id, vec![m_d], Some(m_d)));
    assert!(stack.is_focus_valid());
    assert_eq!(stack.active_focus(), Some(m_d));

    // 7. 压入第 5 层子模态框，验证深层 FocusTrap 阻断及逐层弹出焦点精确恢复。
    assert_eq!(
        stack.push(ScreenDescriptor::modal(
            sub_modal_id,
            ScopeId::from_raw(5),
            true,
            Some(sub_cancel),
            vec![sub_ok, sub_cancel],
        )),
        Some(sub_cancel)
    );
    assert_eq!(stack.trap_depth(), 5);
    assert_eq!(
        stack.active_focus_trap().map(|t| t.level),
        Some(FocusTrapLevel::Modal)
    );
    assert!(!stack.set_focus(m_d, FocusCause::Keyboard));
    assert!(!stack.set_focus(bg_near, FocusCause::Gamepad));

    // 逐层弹出：SubWarningModal -> ConfirmModal(m_d) -> ItemPopup(pop_action_2) -> InventoryScreen(inv_slot_2) -> BaseScreen(bg_near) -> Game。
    assert_eq!(stack.pop().map(|d| d.id), Some(sub_modal_id));
    assert_eq!(stack.active_focus(), Some(m_d));

    assert_eq!(stack.pop().map(|d| d.id), Some(modal_id));
    assert_eq!(stack.active_focus(), Some(pop_action_2));

    // 故意在弹出前把被埋在下层的 InventoryScreen 的焦点列表改成不再包含 inv_slot_2，验证恢复回退至新 desired_focus_target。
    assert!(stack.update_screen_focusables(inv_id, vec![inv_slot_1], Some(inv_slot_1)));
    assert_eq!(stack.dismiss_light_popups(), 1);
    assert_eq!(stack.active_focus(), Some(inv_slot_1));

    assert_eq!(stack.pop().map(|d| d.id), Some(inv_id));
    assert_eq!(stack.active_focus(), Some(bg_near));

    assert_eq!(stack.pop().map(|d| d.id), Some(base_id));
    assert!(stack.is_empty());
    assert_eq!(stack.active_input_mode(), UiInputMode::Game);
    assert!(!stack.is_focus_valid());
    assert_eq!(stack.recover_focus(), None);
}

#[test]
fn input_consumption_priority_swallow_modal_hud_and_source_hysteresis() {
    let mut stack = UiScreenStack::new();
    let mut arbiter = UiInputArbiter::new();

    // 1. 透明 HUD + 多层级覆盖区域 + 退化/NaN 区域：仅有效 HitTest::Hit 按最高 (z, node_id) 捕获。
    let overlays = [
        ViewportOverlayRegion::ignore(1, Rect::new(0.0, 0.0, 1920.0, 1080.0), 100),
        ViewportOverlayRegion::new(10, Rect::new(100.0, 100.0, 200.0, 80.0), 5),
        ViewportOverlayRegion::new(20, Rect::new(100.0, 100.0, 200.0, 80.0), 5),
        ViewportOverlayRegion::new(30, Rect::new(100.0, 100.0, 0.0, 80.0), 99),
        ViewportOverlayRegion::new(31, Rect::new(f32::NAN, 100.0, 200.0, 80.0), 99),
    ];

    // 同 z 下较高 node_id (20 > 10) 确定性胜出，且点击交互 HUD 同步鼠标源。
    assert_eq!(
        arbiter.route_pointer_and_sync(
            Vec2::new(150.0, 140.0),
            Some(PointerButton::Left),
            true,
            &mut stack,
            &overlays,
        ),
        InputRouteTarget::Ui { node_id: Some(20) }
    );
    assert_eq!(stack.input_source(), UiInputSourceKind::Mouse);

    // 点击透明区穿透给 Game。
    assert_eq!(
        arbiter.route_pointer_and_sync(
            Vec2::new(800.0, 600.0),
            Some(PointerButton::Left),
            true,
            &mut stack,
            &overlays,
        ),
        InputRouteTarget::Game
    );

    // 2. 压入模态层后，键盘、手柄与空白区指针均由 UI 独占消费并同步设备源。
    let btn = FocusId::new(401);
    stack.push(ScreenDescriptor::modal(
        ScreenId::from_name("modal_priority"),
        ScopeId::from_raw(40),
        true,
        Some(btn),
        vec![btn],
    ));
    let pad_a = SwallowKey::GamepadButton(0);
    assert_eq!(
        arbiter.route_digital_and_sync(pad_a, true, true, &mut stack),
        InputRouteTarget::Ui { node_id: None }
    );
    assert_eq!(stack.input_source(), UiInputSourceKind::Gamepad);
    assert!(stack.focus_ring_visible());

    // 3. swallowed_until_released 优先级高于一切，且被吞噬期间不篡改当前输入源。
    let esc = SwallowKey::from_app_key(AppKey::Escape);
    arbiter.swallow_until_released(esc);
    assert_eq!(
        arbiter.route_digital_and_sync(esc, true, false, &mut stack),
        InputRouteTarget::Swallowed
    );
    assert_eq!(stack.input_source(), UiInputSourceKind::Gamepad);
    assert_eq!(
        arbiter.route_digital_and_sync(esc, false, false, &mut stack),
        InputRouteTarget::Swallowed
    );
    assert!(!arbiter.is_swallowed(esc));

    // 4. 多设备同帧输入源裁决优先级与防闪烁滞回契约。
    // 手柄摇杆活跃时，被动鼠标微动不得夺走手柄源。
    assert_eq!(
        arbiter.resolve_input_source(
            UiInputSourceKind::Gamepad,
            FrameInputSignals {
                gamepad_axis_active: true,
                pointer_moved: true,
                ..Default::default()
            }
        ),
        UiInputSourceKind::Gamepad
    );
    // 键盘与手柄同帧同时按下离散键时，当前活跃源保持滞回不闪烁。
    assert_eq!(
        arbiter.resolve_input_source(
            UiInputSourceKind::Gamepad,
            FrameInputSignals {
                keyboard_discrete: true,
                gamepad_discrete: true,
                ..Default::default()
            }
        ),
        UiInputSourceKind::Gamepad
    );
    // 当前为鼠标时，键盘与手柄同帧离散按键按 Keyboard > Gamepad 确定性决胜。
    assert_eq!(
        arbiter.resolve_input_source(
            UiInputSourceKind::Mouse,
            FrameInputSignals {
                keyboard_discrete: true,
                gamepad_discrete: true,
                ..Default::default()
            }
        ),
        UiInputSourceKind::Keyboard
    );
    // 仅存在被动指针移动时切回 Mouse。
    assert_eq!(
        arbiter.resolve_input_source(
            UiInputSourceKind::Keyboard,
            FrameInputSignals {
                pointer_moved: true,
                ..Default::default()
            }
        ),
        UiInputSourceKind::Mouse
    );
    // 无任何信号时保持原设备源。
    assert_eq!(
        arbiter.resolve_input_source(UiInputSourceKind::Touch, FrameInputSignals::default()),
        UiInputSourceKind::Touch
    );
}

#[test]
fn batch_hud_anchor_projection_and_edge_indicators_dual_run_bit_exact() {
    let view_proj = test_view_proj(
        Vec3::new(0.0, 3.0, 12.0),
        Vec3::new(0.0, 1.0, 0.0),
        Vec3::Y,
        std::f32::consts::FRAC_PI_2,
        16.0 / 9.0,
    );

    // 构造 64 个覆盖屏幕内外、相机后方、相机平面与极远偏轴的混合世界锚点。
    let mut anchors = Vec::with_capacity(64);
    for i in 0..64u64 {
        let angle = (i as f32) * 0.37;
        let radius = 2.0 + (i % 9) as f32 * 5.0;
        let z = if i % 7 == 0 {
            12.0 + radius
        } else if i % 11 == 0 {
            12.0
        } else {
            -radius * angle.cos()
        };
        let x = radius * angle.sin();
        let y = ((i % 5) as f32 - 2.0) * 3.0;
        let id = (i.wrapping_mul(37).wrapping_add(13)) % 1000;
        anchors.push(WorldAnchor3D::at_world_pos(
            id,
            Vec3::new(x, y, z),
            Vec3::new(0.0, 1.25, 0.0),
        ));
    }

    let mut reversed = anchors.clone();
    reversed.reverse();

    fn push_f32(bits: &mut Vec<u32>, v: f32) {
        assert!(v.is_finite(), "batch projected output must remain finite");
        bits.push(if v == 0.0 {
            0.0_f32.to_bits()
        } else {
            v.to_bits()
        });
    }

    let run_once = |input: &[WorldAnchor3D]| -> Vec<u32> {
        let mut bits = Vec::new();
        let configs = [
            (ScalePolicy::Expand, Vec2::new(1920.0, 1080.0), 1.0),
            (ScalePolicy::Expand, Vec2::new(2560.0, 1080.0), 1.25),
            (ScalePolicy::Integer, Vec2::new(2560.0, 1440.0), 1.5),
            (ScalePolicy::Expand, Vec2::new(1440.0, 1080.0), 1.75),
        ];

        let mut raw_buf = Vec::new();
        let mut vis_buf = Vec::new();
        let mut safe_buf: Vec<SafeAreaProjectedAnchor> = Vec::new();
        let mut edge_buf: Vec<EdgeIndicatorProjectedAnchor> = Vec::new();
        let pad = Vec2::new(28.0, 20.0);

        for (policy, win, dpi) in configs {
            let scaler = CanvasScaler::new(
                REFERENCE_RESOLUTION,
                policy,
                SafeAreaInsets::new(48.0, 24.0, 48.0, 24.0),
            );
            let metrics = scaler.resolve_with_hidpi(win, dpi);

            project_world_anchors_batch(input, view_proj, &metrics, &mut raw_buf);
            project_world_anchors_batch_visible(input, view_proj, &metrics, &mut vis_buf);
            map_anchors_to_safe_area(&vis_buf, &metrics, pad, &mut safe_buf);
            project_world_anchors_with_edge_indicator_batch(
                input,
                view_proj,
                &metrics,
                pad,
                &mut edge_buf,
            );

            assert_eq!(raw_buf.len(), input.len());
            assert_eq!(edge_buf.len(), input.len());
            assert!(raw_buf.windows(2).all(|w| w[0].id <= w[1].id));
            assert!(
                edge_buf
                    .windows(2)
                    .all(|w| w[0].projected.id <= w[1].projected.id)
            );

            for item in &raw_buf {
                bits.push(item.id as u32);
                push_f32(&mut bits, item.screen_position.x);
                push_f32(&mut bits, item.screen_position.y);
                push_f32(&mut bits, item.ndc.x);
                push_f32(&mut bits, item.ndc.y);
                push_f32(&mut bits, item.ndc.z);
                push_f32(&mut bits, item.clip_w);
                bits.push(u32::from(item.visible));
                bits.push(u32::from(item.in_viewport));
            }
            for item in &safe_buf {
                push_f32(&mut bits, item.safe_position.x);
                push_f32(&mut bits, item.safe_position.y);
                push_f32(&mut bits, item.physical_position.x);
                push_f32(&mut bits, item.physical_position.y);
                bits.push(u32::from(item.in_safe_area));
            }
            for item in &edge_buf {
                bits.push(item.projected.id as u32);
                push_f32(&mut bits, item.position.x);
                push_f32(&mut bits, item.position.y);
                push_f32(&mut bits, item.physical_position.x);
                push_f32(&mut bits, item.physical_position.y);
                push_f32(&mut bits, item.edge_angle_rad);
                bits.push(u32::from(item.is_offscreen));
            }
        }
        bits
    };

    let run_a = run_once(&anchors);
    let run_b = run_once(&anchors);
    let run_rev = run_once(&reversed);
    assert!(!run_a.is_empty());
    assert_eq!(
        run_a, run_b,
        "dual-run batch HUD projection must be bit-identical"
    );
    assert_eq!(
        run_a, run_rev,
        "input-order permutation must produce bit-identical sorted batch HUD projection"
    );
}

#[test]
fn nan_inf_and_degenerate_viewport_zero_panic_sanitization() {
    // 1. 极端纵横比与非有限视口进入 CanvasScaler::resolve / resolve_with_hidpi 不得产生 Inf/NaN。
    let weird_viewports = [
        Vec2::ZERO,
        Vec2::new(-1920.0, 1080.0),
        Vec2::new(f32::NAN, f32::INFINITY),
        Vec2::new(f32::NEG_INFINITY, 0.0),
        Vec2::new(1.0, 1.0e36),
        Vec2::new(f32::MAX, f32::MAX),
        Vec2::new(1.0e-35, 1.0e-35),
    ];
    for policy in [ScalePolicy::Expand, ScalePolicy::Integer] {
        let scaler = CanvasScaler::new(
            Vec2::new(f32::NAN, -10.0),
            policy,
            SafeAreaInsets::new(f32::NAN, -5.0, f32::INFINITY, 12.0),
        );
        for &vp in &weird_viewports {
            let m = scaler.resolve(vp);
            assert!(m.scale_factor.is_finite() && m.scale_factor > 0.0);
            assert!(m.logical_canvas_size.is_finite());
            assert!(m.canvas_offset_px.is_finite());
            assert!(m.safe_area_rect.iter().all(|v| v.is_finite()));
            assert!(
                m.physical_to_logical(Vec2::new(f32::NAN, f32::INFINITY))
                    .is_finite()
            );
            assert!(
                m.logical_to_physical(Vec2::new(f32::MAX, f32::NEG_INFINITY))
                    .is_finite()
            );

            let m_hi = scaler.resolve_with_hidpi(vp, f32::NAN);
            assert!(m_hi.logical_canvas_size.is_finite());
        }
    }

    // 2. 手动构造被污染的 ScreenLayoutMetrics 仍保证所有安全区与钳制方法严格有限且零 panic。
    let corrupted_metrics = ScreenLayoutMetrics {
        physical_viewport: Vec2::new(f32::NAN, -1.0),
        reference_resolution: Vec2::ZERO,
        scale_factor: f32::NAN,
        logical_canvas_size: Vec2::new(f32::INFINITY, f32::NAN),
        canvas_offset_px: Vec2::new(f32::NEG_INFINITY, 0.0),
        safe_area_rect: [f32::NAN, f32::INFINITY, -20.0, f32::MAX],
    };
    assert!(corrupted_metrics.safe_area_max().is_finite());
    assert!(!corrupted_metrics.contains_in_safe_area(Vec2::ZERO));
    assert!(
        corrupted_metrics
            .clamp_to_safe_area(Vec2::new(f32::NAN, 10.0), Vec2::new(f32::INFINITY, -3.0))
            .is_finite()
    );
    assert!(
        corrupted_metrics
            .map_normalized_to_safe_area(Vec2::new(f32::NAN, f32::NEG_INFINITY))
            .is_finite()
    );
    assert!(
        clamp_to_viewport_margin(
            Vec2::new(f32::NAN, f32::NEG_INFINITY),
            Vec2::new(-10.0, f32::INFINITY),
            Vec2::new(f32::NAN, 50.0),
        )
        .is_finite()
    );

    // 3. 非有限 view_proj、极远后方点、插值双 NaN 清洗。
    let nan_mat = Mat4::from_cols(
        Vec4::splat(f32::NAN),
        Vec4::splat(f32::INFINITY),
        Vec4::splat(f32::NEG_INFINITY),
        Vec4::ZERO,
    );
    let proj_nan = project_world_to_screen(
        1,
        Vec3::new(1.0, 2.0, 3.0),
        Vec3::ZERO,
        nan_mat,
        REFERENCE_RESOLUTION,
    );
    assert!(!proj_nan.visible);
    assert!(proj_nan.screen_position.is_finite());
    assert!(proj_nan.ndc.is_finite());
    assert!(proj_nan.clip_w.is_finite());

    let normal_vp = test_view_proj(
        Vec3::new(0.0, 2.0, 10.0),
        Vec3::ZERO,
        Vec3::Y,
        std::f32::consts::FRAC_PI_2,
        16.0 / 9.0,
    );
    let normal_metrics = CanvasScaler::default().resolve(REFERENCE_RESOLUTION);
    let huge_behind = project_world_anchor_with_edge_indicator(
        WorldAnchor3D::at_world_pos(2, Vec3::new(1.0e35, 0.0, 25.0), Vec3::ZERO),
        normal_vp,
        &normal_metrics,
        Vec2::new(24.0, 24.0),
    );
    assert!(huge_behind.is_offscreen);
    assert!(huge_behind.position.is_finite());
    assert!(huge_behind.physical_position.is_finite());
    assert!(huge_behind.edge_angle_rad.is_finite());

    assert_eq!(
        interpolate_world_position(Vec3::splat(f32::NAN), Vec3::splat(f32::INFINITY), 0.0),
        Vec3::ZERO
    );
    assert_eq!(
        interpolate_world_position(Vec3::splat(f32::NAN), Vec3::new(1.0, 2.0, 3.0), 0.0),
        Vec3::new(1.0, 2.0, 3.0)
    );
    assert_eq!(
        interpolate_world_position(
            Vec3::new(4.0, 5.0, 6.0),
            Vec3::splat(f32::NEG_INFINITY),
            1.0
        ),
        Vec3::new(4.0, 5.0, 6.0)
    );

    // 4. 导航图、手柄摇杆桥接与 InputMapper 对 NaN/±Inf 的零 panic 清洗。
    let nav = Spatial2DNavigator::new(SpatialFocusConfig {
        min_direction_cos: f32::NAN,
        cross_gap_weight: f32::INFINITY,
        cross_center_weight: -5.0,
        angle_weight: f32::NAN,
        primary_center_weight: f32::NEG_INFINITY,
    });
    let n1 = SpatialFocusNode::new(FocusId::new(1), [0.0, 0.0, 50.0, 50.0]);
    let n2 = SpatialFocusNode::new(FocusId::new(2), [100.0, 0.0, 50.0, 50.0]);
    let n_bad = SpatialFocusNode::new(FocusId::new(3), [f32::NAN, 0.0, 50.0, 50.0]);
    assert_eq!(
        nav.find_next_by_vector(&n1, Vec2::new(1.0, 0.0), &[n1, n2, n_bad]),
        Some(FocusId::new(2))
    );
    assert_eq!(
        nav.find_next_by_vector(&n1, Vec2::new(f32::NAN, f32::INFINITY), &[n1, n2]),
        None
    );

    let mut bridge = UiNavBridge::new();
    bridge.stick_deadzone = f32::NAN;
    bridge.scroll_deadzone = f32::INFINITY;
    let mut stack = UiScreenStack::new();
    let bad_frame = UiActionFrame {
        source: UiInputSourceKind::Gamepad,
        triggered_actions: Vec::new(),
        nav_stick: Vec2::new(f32::INFINITY, f32::NAN),
        scroll_stick: Vec2::new(f32::NEG_INFINITY, f32::NAN),
    };
    let events = bridge.translate_frame(&bad_frame, &mut stack);
    assert!(events.is_empty());
    assert_eq!(stack.input_source(), UiInputSourceKind::Keyboard);

    let mut mapper = InputMapper::new();
    mapper.set_aim_dir(Some(Vec2::new(f32::NAN, f32::INFINITY)));
    assert!(mapper.sample_and_clear_edges().aim_dir.is_none());
    mapper.set_aim_dir(Some(Vec2::ZERO));
    assert!(mapper.sample_and_clear_edges().aim_dir.is_none());
}

#[test]
fn pie_full_runtime_and_nav_focus_reset_zero_residual() {
    let mut ui = UiRuntime::new();
    ui.hud = HudFastPath::with_floating_capacity(12);
    ui.arbiter
        .set_hud_root(HudRootContainer::new(7).with_hit_test(HitTest::Ignore));
    let _ = ui.set_viewport(Vec2::new(1920.0, 1080.0));

    let editor_screen = ScreenId::from_name("w4_editor_root");
    let ed_f1 = FocusId::new(8001);
    let ed_f2 = FocusId::new(8002);
    ui.stack.push(ScreenDescriptor::screen(
        editor_screen,
        ScopeId::from_raw(80),
        false,
        Some(ed_f1),
        vec![ed_f1, ed_f2],
    ));
    assert!(ui.stack.set_focus(ed_f2, FocusCause::Keyboard));

    let baseline_hash = ui.state_hash();
    let view_proj = test_view_proj(
        Vec3::new(0.0, 3.0, 10.0),
        Vec3::ZERO,
        Vec3::Y,
        std::f32::consts::FRAC_PI_2,
        16.0 / 9.0,
    );

    let mut mapper = InputMapper::new();

    for cycle in 0..3u32 {
        let snap = ui.enter_pie();
        assert!(ui.stack.is_empty());
        assert_eq!(ui.stack.active_input_mode(), UiInputMode::Game);
        assert_eq!(ui.arbiter.swallowed_count(), 0);
        assert!(!ui.nav_bridge.is_stick_engaged());

        let outcome = catch_unwind(AssertUnwindSafe(|| {
            let m_f1 = FocusId::new(9101);
            let m_f2 = FocusId::new(9102);
            ui.stack.push(ScreenDescriptor::modal(
                ScreenId::from_name("pie_modal_w4"),
                ScopeId::from_raw(91),
                true,
                Some(m_f1),
                vec![m_f1, m_f2],
            ));
            let frame = UiActionFrame {
                source: UiInputSourceKind::Gamepad,
                triggered_actions: vec![UiAbstractAction::TabNext],
                nav_stick: Vec2::new(0.95, 0.0),
                scroll_stick: Vec2::new(0.0, -0.5),
            };
            let events = ui.nav_bridge.translate_frame(&frame, &mut ui.stack);
            assert!(!events.is_empty());
            assert!(ui.nav_bridge.is_stick_engaged());

            ui.arbiter
                .swallow_until_released(SwallowKey::from_app_key(AppKey::Escape));
            ui.arbiter
                .swallow_until_released(SwallowKey::GamepadButton(4));

            mapper.on_key(AppKey::Character('w'), true, Modifiers::default());
            mapper.on_key(AppKey::Escape, true, Modifiers::default());
            mapper.set_aim_dir(Some(Vec2::new(1.0, 0.0)));

            ui.hud
                .upsert_bar(1, 0.2, [128.0, 16.0], NineSliceInsets::uniform(4.0));
            ui.hud.upsert_cooldown_slot(1, None).trigger(4.0);
            let _ = ui.step_animations(1.0 / 60.0, 1.0 / 60.0);

            let mut world = World::new();
            let _ = world.spawn((
                Transform::from_translation(Vec3::new(1.0, 0.0, 0.0)),
                WorldAnchor3D::new(42, Vec3::new(0.0, 1.0, 0.0)),
            ));
            let _ = ui.extract_world_anchors(&world, view_proj, 0.5);
            let mut edge_out = Vec::new();
            ui.project_world_anchors_with_edge_indicators(
                &[WorldAnchor3D::at_world_pos(42, Vec3::ZERO, Vec3::ZERO)],
                view_proj,
                Vec2::new(16.0, 16.0),
                &mut edge_out,
            );
            assert_eq!(edge_out.len(), 1);
            ui.locale_preference = LocalePreference::from_tag("fr-FR");

            if cycle == 2 {
                panic!("simulated w4 pie abort");
            }
        }));

        if cycle == 2 {
            assert!(outcome.is_err());
        } else {
            assert!(outcome.is_ok());
        }

        mapper.reset();
        let clean_input = mapper.sample_and_clear_edges();
        assert_eq!(clean_input.move_axis, Vec2::ZERO);
        assert!(clean_input.aim_dir.is_none());
        assert!(!clean_input.pause_pressed);
        assert!(!clean_input.confirm_pressed);

        ui.exit_pie(&snap);
        assert_eq!(ui.state_hash(), baseline_hash);
        assert_eq!(ui.stack.len(), 1);
        assert_eq!(ui.stack.active_focus(), Some(ed_f2));
        assert_eq!(ui.arbiter.swallowed_count(), 0);
        assert!(!ui.nav_bridge.is_stick_engaged());
        assert!(ui.hud.bars().is_empty());
        assert!(ui.hud.cooldown_slots().is_empty());
        assert_eq!(ui.hud.active_floating_text_count(), 0);
        assert!(ui.projected_anchors.is_empty());
        assert!(ui.active_view_proj.is_none());
        assert_eq!(ui.locale_preference, LocalePreference::Auto);
    }
}

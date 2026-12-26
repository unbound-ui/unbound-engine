//! Consolidated headless integration tests for `unbound-engine-ui`.
//!
//! Covers:
//! 1. Declarative Screen / Popup / Modal stack, nested `FocusTrap`, empty-stack fallback to
//!    `Game` input mode, `InputSourceKind` switching, and semantic navigation bridging.
//! 2. Transparent HUD `HitTest::Ignore` pass-through and `swallowed_until_released` anti-leak.
//! 3. 3D-to-2D world anchor projection (`w <= 0` behind-camera culling), `1920x1080`
//!    `Expand` / `Integer` scaling, Safe Area offsets, and post-tonemap UI pass contract.
//! 4. Headless `unbound-headless` (`TestClock`) virtual-clock pause-state unscaled UI animation
//!    convergence, pooled `Volatile` HUD widgets, and pure Vulkan 1.3 SPIR-V shader validation.
//! 5. Repeated PIE enter/exit snapshot rollback (including panic-abort recovery), locked-key
//!    teardown, and batch 3D anchor + multi-resolution safe-area integration APIs.

mod pie_viewport_passthrough;
mod w4_focus_and_projection;
mod w5_hud_pool_and_anchors;
mod w5_minimap_and_floating_text;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::panic::{AssertUnwindSafe, catch_unwind};

use unbound_app::{
    AppKey, ClockMode, FocusCause, FocusId, FocusTrapLevel, NavAction, PointerButton, ScopeId,
    TestClock,
};
use unbound_engine_core::{
    EngineApp, FixedTimestepClock, Mat4, PreviousTransform, Transform, Vec2, Vec3, Vec4, World,
};
use unbound_engine_ui::{
    CanvasScaler, FloatingHudPool, FloatingHudSpawnDesc, HudAnimClockKind, HudFastPath,
    HudRootContainer, HudTimeDelta, InputRouteTarget, LocalePreference, REFERENCE_RESOLUTION,
    RenderTransform2D, SafeAreaInsets, SafeAreaProjectedAnchor, ScalePolicy, ScreenDescriptor,
    ScreenId, SpatialFocusNeighbors, SpatialFocusNode, SwallowKey, UiAbstractAction, UiActionFrame,
    UiInputArbiter, UiInputMode, UiInputSourceKind, UiNavBridge, UiPassOrder, UiPlugin,
    UiRenderPassContract, UiRuntime, UiScreenStack, UiSemanticNavEvent, WorldAnchor3D,
    clamp_to_viewport_margin, map_anchors_to_safe_area, project_world_anchor_with_edge_indicator,
    project_world_anchors_batch, project_world_anchors_batch_visible, project_world_to_screen,
    sanitize_hidpi_scale,
};
use unbound_ui::gpu::NineSliceInsets;
use unbound_ui::math::Rect;
use unbound_widgets::{HitTest, ViewportOverlayRegion};

fn test_view_proj(eye: Vec3, target: Vec3, up: Vec3, fov_y: f32, aspect: f32) -> Mat4 {
    let f = (target - eye).normalize();
    let s = f.cross(up).normalize();
    let u = s.cross(f);
    let view = Mat4::from_cols(
        Vec4::new(s.x, u.x, -f.x, 0.0),
        Vec4::new(s.y, u.y, -f.y, 0.0),
        Vec4::new(s.z, u.z, -f.z, 0.0),
        Vec4::new(-s.dot(eye), -u.dot(eye), f.dot(eye), 1.0),
    );
    let near = 0.1_f32;
    let far = 100.0_f32;
    let focal = 1.0 / (fov_y * 0.5).tan();
    let r = far / (near - far);
    let proj = Mat4::from_cols(
        Vec4::new(focal / aspect, 0.0, 0.0, 0.0),
        Vec4::new(0.0, focal, 0.0, 0.0),
        Vec4::new(0.0, 0.0, r, -1.0),
        Vec4::new(0.0, 0.0, r * near, 0.0),
    );
    proj * view
}

fn minimal_valid_spirv() -> Vec<u8> {
    let mut valid_spirv = Vec::with_capacity(20);
    valid_spirv.extend_from_slice(&0x0723_0203u32.to_le_bytes());
    valid_spirv.extend_from_slice(&0x0001_0300u32.to_le_bytes());
    valid_spirv.extend_from_slice(&0u32.to_le_bytes());
    valid_spirv.extend_from_slice(&1u32.to_le_bytes());
    valid_spirv.extend_from_slice(&0u32.to_le_bytes());
    valid_spirv
}

#[test]
fn screen_popup_modal_stack_enforces_nested_focus_traps_and_game_fallback() {
    let mut stack = UiScreenStack::new();
    assert!(stack.is_empty());
    assert_eq!(stack.active_input_mode(), UiInputMode::Game);
    assert!(stack.active_focus().is_none());
    assert!(!stack.simulation_paused());

    let screen_scope = ScopeId::from_raw(10);
    let btn_resume = FocusId::new(101);
    let btn_settings = FocusId::new(102);
    let pause_screen = ScreenDescriptor::screen(
        ScreenId::from_name("pause_screen"),
        screen_scope,
        true,
        Some(btn_resume),
        vec![btn_resume, btn_settings],
    );

    let focused = stack.push(pause_screen);
    assert_eq!(focused, Some(btn_resume));
    assert_eq!(stack.active_input_mode(), UiInputMode::UiOnly);
    assert_eq!(stack.trap_depth(), 1);
    assert!(stack.simulation_paused());
    assert!(stack.focus_ring_visible());

    // Move focus to settings button inside pause screen.
    assert!(stack.set_focus(btn_settings, FocusCause::Keyboard));
    assert_eq!(stack.active_focus(), Some(btn_settings));

    // Push a nested LightDismiss Popup on top of Screen.
    let popup_scope = ScopeId::from_raw(20);
    let pop_item_a = FocusId::new(201);
    let pop_item_b = FocusId::new(202);
    let popup = ScreenDescriptor::popup(
        ScreenId::from_name("quick_popup"),
        popup_scope,
        Some(pop_item_a),
        vec![pop_item_a, pop_item_b],
    );
    assert_eq!(stack.push(popup), Some(pop_item_a));
    assert_eq!(stack.trap_depth(), 2);
    assert_eq!(
        stack.active_focus_trap().map(|t| t.level),
        Some(FocusTrapLevel::LightDismiss)
    );

    // FocusTrap must reject focusing a node belonging to the underlying screen.
    assert!(!stack.set_focus(btn_resume, FocusCause::Keyboard));
    assert_eq!(stack.active_focus(), Some(pop_item_a));
    assert_eq!(stack.cycle_focus(true), Some(pop_item_b));
    assert_eq!(stack.cycle_focus(true), Some(pop_item_a));

    // Push a nested blocking Modal on top of Popup.
    let modal_scope = ScopeId::from_raw(30);
    let modal_ok = FocusId::new(301);
    let modal_cancel = FocusId::new(302);
    let modal = ScreenDescriptor::modal(
        ScreenId::from_name("confirm_modal"),
        modal_scope,
        true,
        Some(modal_cancel),
        vec![modal_ok, modal_cancel],
    );
    assert_eq!(stack.push(modal), Some(modal_cancel));
    assert_eq!(stack.trap_depth(), 3);
    assert_eq!(
        stack.active_focus_trap().map(|t| t.level),
        Some(FocusTrapLevel::Modal)
    );
    assert!(!stack.set_focus(pop_item_a, FocusCause::Gamepad));

    // Switch InputSourceKind: Mouse hides focus ring, Gamepad restores focus ring.
    stack.set_input_source(UiInputSourceKind::Mouse);
    assert!(!stack.focus_ring_visible());
    stack.set_input_source(UiInputSourceKind::Gamepad);
    assert!(stack.input_source().is_gamepad());
    assert!(stack.focus_ring_visible());

    // Pop Modal -> restores Popup focus (pop_item_a).
    let popped_modal = stack.pop();
    assert_eq!(
        popped_modal.map(|d| d.id),
        Some(ScreenId::from_name("confirm_modal"))
    );
    assert_eq!(stack.active_focus(), Some(pop_item_a));
    assert_eq!(stack.trap_depth(), 2);

    // Light-dismiss Popup -> restores Pause Screen focus (btn_settings).
    assert_eq!(stack.dismiss_light_popups(), 1);
    assert_eq!(stack.active_focus(), Some(btn_settings));
    assert_eq!(stack.trap_depth(), 1);

    // Pop final Screen -> stack empty automatically falls back to Game input mode.
    assert!(stack.pop().is_some());
    assert!(stack.is_empty());
    assert_eq!(stack.active_input_mode(), UiInputMode::Game);
    assert!(stack.active_focus().is_none());
    assert!(!stack.focus_ring_visible());
    assert!(!stack.simulation_paused());
}

#[test]
fn nav_bridge_translates_abstract_actions_to_semantic_nav_scroll_and_spatial_2d() {
    let mut stack = UiScreenStack::new();
    let f_tl = FocusId::new(1);
    let f_tr = FocusId::new(2);
    let f_bl = FocusId::new(3);
    let f_br = FocusId::new(4);

    let screen = ScreenDescriptor::screen(
        ScreenId::from_name("grid_menu"),
        ScopeId::from_raw(50),
        false,
        Some(f_tl),
        vec![f_tl, f_tr, f_bl, f_br],
    );
    stack.push(screen);

    let mut bridge = UiNavBridge::new();
    let frame = UiActionFrame {
        source: UiInputSourceKind::Gamepad,
        triggered_actions: vec![
            UiAbstractAction::TabPrev,
            UiAbstractAction::TabNext,
            UiAbstractAction::Cancel,
        ],
        nav_stick: Vec2::new(0.95, 0.0),
        scroll_stick: Vec2::new(0.0, 0.6),
    };

    let events = bridge.translate_frame(&frame, &mut stack);
    assert_eq!(stack.input_source(), UiInputSourceKind::Gamepad);
    assert!(events.contains(&UiSemanticNavEvent::Nav(NavAction::TabPrev)));
    assert!(events.contains(&UiSemanticNavEvent::Nav(NavAction::TabNext)));
    assert!(events.contains(&UiSemanticNavEvent::Nav(NavAction::Cancel)));
    assert!(
        events
            .iter()
            .any(|e| matches!(e, UiSemanticNavEvent::ScrollAxis(axis) if axis.y() > 0.0))
    );
    let spatial_dir = events.iter().find_map(|e| match *e {
        UiSemanticNavEvent::Spatial2D { direction } => Some(direction),
        _ => None,
    });
    assert!(spatial_dir.is_some());

    let nodes = [
        SpatialFocusNode::new(f_tl, [0.0, 0.0, 100.0, 40.0]),
        SpatialFocusNode::new(f_tr, [140.0, 0.0, 100.0, 40.0]).with_neighbors(
            SpatialFocusNeighbors {
                down: Some(f_bl),
                ..Default::default()
            },
        ),
        SpatialFocusNode::new(f_bl, [0.0, 80.0, 100.0, 40.0]),
        SpatialFocusNode::new(f_br, [140.0, 80.0, 100.0, 40.0]),
    ];

    // Move right via Spatial2D from f_tl -> f_tr.
    let moved =
        bridge.apply_spatial_2d(spatial_dir.expect("spatial direction"), &nodes, &mut stack);
    assert_eq!(moved, Some(f_tr));
    assert_eq!(stack.active_focus(), Some(f_tr));

    // Explicit neighbor override on f_tr routes Down -> f_bl instead of f_br.
    let overridden = bridge.apply_spatial_2d(Vec2::new(0.0, 1.0), &nodes, &mut stack);
    assert_eq!(overridden, Some(f_bl));
}

#[test]
fn transparent_hud_passthrough_and_swallowed_until_released_prevent_input_bleed() {
    let stack = UiScreenStack::new();
    let mut arbiter = UiInputArbiter::new();

    // Transparent HUD root defaults to HitTest::Ignore.
    assert_eq!(arbiter.hud_root(), HudRootContainer::new(0));
    assert_eq!(arbiter.hud_root().hit_test, HitTest::Ignore);

    let overlays = [
        ViewportOverlayRegion::ignore(1, Rect::new(0.0, 0.0, 1920.0, 1080.0), 1),
        ViewportOverlayRegion::new(42, Rect::new(20.0, 20.0, 160.0, 48.0), 10),
    ];

    // Click on interactive HUD button -> captured by UI.
    assert_eq!(
        arbiter.route_pointer(
            Vec2::new(80.0, 40.0),
            Some(PointerButton::Left),
            true,
            &stack,
            &overlays,
        ),
        InputRouteTarget::Ui { node_id: Some(42) }
    );

    // Click on empty transparent HUD region -> passes through to Game.
    assert_eq!(
        arbiter.route_pointer(
            Vec2::new(960.0, 540.0),
            Some(PointerButton::Left),
            true,
            &stack,
            &overlays,
        ),
        InputRouteTarget::Game
    );

    // Closing a menu swallows Escape until physically released, preventing gameplay bleed.
    let esc_key = SwallowKey::from_app_key(AppKey::Escape);
    arbiter.swallow_until_released(esc_key);
    assert!(arbiter.is_swallowed(esc_key));

    // While still held, Escape is swallowed even though stack is empty (Game mode).
    assert_eq!(
        arbiter.route_digital(esc_key, true, false, &stack),
        InputRouteTarget::Swallowed
    );
    // Physical release clears the swallow lock and consumes the release edge.
    assert_eq!(
        arbiter.route_digital(esc_key, false, false, &stack),
        InputRouteTarget::Swallowed
    );
    assert!(!arbiter.is_swallowed(esc_key));
    // Next fresh press reaches Game cleanly.
    assert_eq!(
        arbiter.route_digital(esc_key, true, false, &stack),
        InputRouteTarget::Game
    );
}

#[test]
fn world_to_screen_projection_culls_behind_camera_and_adapts_resolutions_and_safe_area() {
    let view_proj = test_view_proj(
        Vec3::new(0.0, 2.0, 10.0),
        Vec3::ZERO,
        Vec3::Y,
        std::f32::consts::FRAC_PI_2,
        16.0 / 9.0,
    );

    // Point directly at camera look-at target maps to viewport center (960, 540).
    let front = project_world_to_screen(1, Vec3::ZERO, Vec3::ZERO, view_proj, REFERENCE_RESOLUTION);
    assert!(front.visible);
    assert!(!front.behind_camera);
    assert!(front.in_viewport);
    assert!(front.clip_w > 0.0);
    assert!((front.screen_position.x - 960.0).abs() < 1e-2);
    assert!((front.screen_position.y - 540.0).abs() < 1e-2);

    // Point behind the camera (z = 20.0 when camera is at z = 10.0 looking toward -Z) has w <= 0.
    let behind = project_world_to_screen(
        2,
        Vec3::new(0.0, 2.0, 20.0),
        Vec3::ZERO,
        view_proj,
        REFERENCE_RESOLUTION,
    );
    assert!(!behind.visible);
    assert!(behind.behind_camera);
    assert!(!behind.in_viewport);
    assert!(behind.clip_w <= 0.0);

    // Point on camera plane (w == 0) is also safely culled without NaN/Inf.
    let on_plane = project_world_to_screen(
        3,
        Vec3::new(0.0, 2.0, 10.0),
        Vec3::ZERO,
        view_proj,
        REFERENCE_RESOLUTION,
    );
    assert!(!on_plane.visible);
    assert!(on_plane.behind_camera);
    assert!(on_plane.screen_position.is_finite());

    // Post-tonemap UI pass contract verification.
    let pass = UiRenderPassContract::default();
    assert_eq!(pass.pass_order, UiPassOrder::PostTonemap);
    assert!(pass.is_post_tonemap());

    // 1920x1080 Expand scaling on 21:9 ultrawide (2560x1080) preserves height and expands width.
    let safe = SafeAreaInsets::new(48.0, 24.0, 48.0, 24.0);
    let expand_scaler = CanvasScaler::new(REFERENCE_RESOLUTION, ScalePolicy::Expand, safe);
    let ultrawide = expand_scaler.resolve(Vec2::new(2560.0, 1080.0));
    assert!((ultrawide.scale_factor - 1.0).abs() < 1e-5);
    assert!((ultrawide.logical_canvas_size.x - 2560.0).abs() < 1e-3);
    assert!((ultrawide.logical_canvas_size.y - 1080.0).abs() < 1e-3);
    assert_eq!(ultrawide.safe_area_rect, [48.0, 24.0, 2464.0, 1032.0]);

    // 1920x1080 Expand scaling on 1280x720 scales uniformly by 2/3.
    let hd720 = expand_scaler.resolve(Vec2::new(1280.0, 720.0));
    assert!((hd720.scale_factor - (2.0 / 3.0)).abs() < 1e-5);
    assert!((hd720.logical_canvas_size.x - 1920.0).abs() < 1e-2);
    assert!((hd720.logical_canvas_size.y - 1080.0).abs() < 1e-2);

    // 1920x1080 Integer scaling on 4K (3840x2160) gives exact 2x pixel scale with zero offset.
    let int_scaler = CanvasScaler::new(REFERENCE_RESOLUTION, ScalePolicy::Integer, safe);
    let uhd = int_scaler.resolve(Vec2::new(3840.0, 2160.0));
    assert_eq!(uhd.scale_factor, 2.0);
    assert_eq!(uhd.logical_canvas_size, REFERENCE_RESOLUTION);
    assert_eq!(uhd.canvas_offset_px, Vec2::ZERO);
    assert_eq!(uhd.safe_area_rect, [48.0, 24.0, 1824.0, 1032.0]);

    // 1920x1080 Integer scaling on 2560x1440 uses 1x integer scale and centers with exact pixel offset.
    let qhd = int_scaler.resolve(Vec2::new(2560.0, 1440.0));
    assert_eq!(qhd.scale_factor, 1.0);
    assert_eq!(qhd.canvas_offset_px, Vec2::new(320.0, 180.0));
    assert_eq!(qhd.physical_to_logical(Vec2::new(320.0, 180.0)), Vec2::ZERO);
}

#[test]
fn headless_virtual_clock_drives_unscaled_pause_animations_and_engine_app_extract() {
    // 1. Headless TestClock (from unbound-headless) with time_scale = 0.0 (paused game).
    let mut clock = TestClock::virtual_default().with_time_scale(0.0);
    assert_eq!(clock.mode(), ClockMode::Virtual);
    assert_eq!(clock.time_scale(), 0.0);

    let mut hud = HudFastPath::with_floating_capacity(8);
    hud.upsert_bar(1, 1.0, [128.0, 16.0], NineSliceInsets::uniform(4.0));
    if let Some(bar) = hud.bar_mut(1) {
        bar.set_ratio(0.25);
        bar.set_transform(RenderTransform2D::from_translation(Vec2::new(32.0, 16.0)));
        assert!(bar.dirty.volatile);
        assert!(bar.dirty.paint);
        assert!(!bar.dirty.needs_layout());
    }
    hud.spawn_floating_text(
        "-42",
        Vec2::new(400.0, 300.0),
        Vec2::new(0.0, -40.0),
        0.5,
        HudAnimClockKind::Scaled,
    );
    hud.upsert_cooldown_slot(0, None).trigger(2.0);
    hud.pause_menu_spring_mut().set_target(1.0);

    // Advance headless virtual clock while paused: unscaled pause menu converges to 1.0,
    // while scaled gameplay HUD bar, floating text, and cooldown remain completely frozen.
    let report = clock.advance_until_settled_split(240, |scaled_dt, unscaled_dt| {
        assert_eq!(scaled_dt, 0.0);
        assert!(unscaled_dt > 0.0);
        hud.step(HudTimeDelta::new(scaled_dt, unscaled_dt))
    });
    assert!(report.steps > 0 && report.steps < 240);
    assert!(hud.pause_menu_spring().is_settled());
    assert_eq!(hud.pause_menu_spring().value, 1.0);
    assert_eq!(hud.bars()[0].fill_spring.value, 1.0);
    assert_eq!(hud.active_floating_text_count(), 1);
    assert_eq!(hud.cooldown_slots()[0].remaining_secs, 2.0);

    // Resume simulation (time_scale = 1.0): scaled HUD elements now advance and settle deterministically.
    clock.set_time_scale(1.0);
    let resume = clock.advance_ms_split(2500, |scaled_dt, unscaled_dt| {
        let _ = hud.step(HudTimeDelta::new(scaled_dt, unscaled_dt));
    });
    assert!(resume.steps > 0);
    assert!((hud.bars()[0].fill_spring.value - 0.25).abs() < 0.01);
    assert_eq!(hud.active_floating_text_count(), 0);
    assert!(hud.cooldown_slots()[0].is_ready());

    // Pure Vulkan 1.3 SPIR-V shader validation contract (rejects invalid bytes, accepts valid header).
    assert!(hud.register_spirv_shader("bad", &[0u8; 8]).is_err());
    let valid_spirv = minimal_valid_spirv();
    let shader_id = hud
        .register_spirv_shader("cooldown_mask", &valid_spirv)
        .expect("valid SPIR-V header should register");
    assert!(hud.shader_registry().get(shader_id).is_some());

    // 2. End-to-end EngineApp + UiPlugin integration (Update + RenderExtract with interpolation).
    let mut app = EngineApp::with_clock(FixedTimestepClock::default());
    app.add_plugin(UiPlugin::new());

    let view_proj = test_view_proj(
        Vec3::new(0.0, 0.0, 10.0),
        Vec3::ZERO,
        Vec3::Y,
        std::f32::consts::FRAC_PI_2,
        16.0 / 9.0,
    );
    {
        let ui = app
            .resources_mut()
            .get_mut::<UiRuntime>()
            .expect("UiRuntime inserted by UiPlugin");
        assert_eq!(ui.locale_preference, LocalePreference::Auto);
        ui.active_view_proj = Some(view_proj);
        ui.hud.pause_menu_spring_mut().set_target(1.0);
    }

    let _entity = app.world_mut().spawn((
        Transform::from_translation(Vec3::new(2.0, 0.0, 0.0)),
        PreviousTransform(Transform::from_translation(Vec3::new(-2.0, 0.0, 0.0))),
        WorldAnchor3D::new(77, Vec3::new(0.0, 0.0, 0.0)),
    ));

    // Advance half a fixed tick (alpha ~ 0.5) so interpolated world X ~ 0.0 -> screen center X ~ 960.
    let frame_report = app.step_frame(1.0 / 120.0);
    assert_eq!(frame_report.fixed_steps, 0);
    assert!((frame_report.alpha - 0.5).abs() < 0.02);

    let ui = app
        .resources()
        .get::<UiRuntime>()
        .expect("UiRuntime exists");
    assert_eq!(ui.projected_anchors.len(), 1);
    let anchor = ui.projected_anchors[0];
    assert_eq!(anchor.id, 77);
    assert!(anchor.visible);
    assert!((anchor.screen_position.x - 960.0).abs() < 15.0);
    assert!(ui.hud.pause_menu_spring().value > 0.0);
}

#[test]
fn pie_repeated_enter_exit_cycles_leave_zero_residual_state_and_preserve_hash() {
    let mut ui = UiRuntime::new();
    ui.hud = HudFastPath::with_floating_capacity(8);
    ui.scaler = CanvasScaler::new(
        REFERENCE_RESOLUTION,
        ScalePolicy::Expand,
        SafeAreaInsets::new(32.0, 16.0, 32.0, 16.0),
    );
    let _ = ui.set_viewport(Vec2::new(2560.0, 1080.0));
    let shader_id = ui
        .hud
        .register_spirv_shader("pie_surviving_shader", &minimal_valid_spirv())
        .expect("valid SPIR-V shader registers");

    let pre_enter_hash = ui.state_hash();
    let view_proj = test_view_proj(
        Vec3::new(0.0, 4.0, 10.0),
        Vec3::ZERO,
        Vec3::Y,
        std::f32::consts::FRAC_PI_2,
        16.0 / 9.0,
    );

    // Repeat 3 normal PIE sessions plus 1 panic-aborted PIE session.
    for cycle in 0..4u64 {
        let snapshot = ui.enter_pie();
        assert!(snapshot.stack().is_empty());
        assert_eq!(snapshot.hud().floating_capacity(), 8);
        assert_eq!(snapshot.hud().active_floating_text_count(), 0);

        let pie_result = catch_unwind(AssertUnwindSafe(|| {
            // Push nested Screen -> Popup -> Modal focus traps.
            let f_resume = FocusId::new(10 + cycle * 10);
            let f_pop = FocusId::new(11 + cycle * 10);
            let f_modal = FocusId::new(12 + cycle * 10);
            ui.stack.push(ScreenDescriptor::screen(
                ScreenId::from_name("pie_pause"),
                ScopeId::from_raw(100),
                true,
                Some(f_resume),
                vec![f_resume],
            ));
            ui.stack.push(ScreenDescriptor::popup(
                ScreenId::from_name("pie_popup"),
                ScopeId::from_raw(200),
                Some(f_pop),
                vec![f_pop],
            ));
            ui.stack.push(ScreenDescriptor::modal(
                ScreenId::from_name("pie_modal"),
                ScopeId::from_raw(300),
                true,
                Some(f_modal),
                vec![f_modal],
            ));
            assert_eq!(ui.stack.trap_depth(), 3);
            assert_eq!(ui.stack.active_input_mode(), UiInputMode::UiOnly);

            // Engage navigation stick and lock multiple keys in swallowed_until_released.
            let frame = UiActionFrame {
                source: UiInputSourceKind::Gamepad,
                triggered_actions: vec![UiAbstractAction::Confirm],
                nav_stick: Vec2::new(0.9, 0.0),
                scroll_stick: Vec2::ZERO,
            };
            let _ = ui.nav_bridge.translate_frame(&frame, &mut ui.stack);
            assert!(ui.nav_bridge.is_stick_engaged());

            ui.arbiter
                .swallow_until_released(SwallowKey::from_app_key(AppKey::Escape));
            ui.arbiter
                .swallow_until_released(SwallowKey::from_pointer_button(PointerButton::Left));
            ui.arbiter
                .swallow_until_released(SwallowKey::GamepadButton(1));
            assert_eq!(ui.arbiter.swallowed_count(), 3);

            // Overflow floating text pool and dirty bars, cooldowns, pause spring, and anchors.
            ui.hud
                .upsert_bar(1, 0.4, [128.0, 16.0], NineSliceInsets::uniform(4.0));
            ui.hud.upsert_cooldown_slot(0, None).trigger(3.0);
            ui.hud.pause_menu_spring_mut().set_target(1.0);
            let _ = ui.step_animations(1.0 / 60.0, 1.0 / 60.0);
            for i in 0..16u32 {
                ui.hud.spawn_floating_text(
                    format!("-{}", 10 + i),
                    Vec2::new(100.0 + i as f32 * 4.0, 200.0),
                    Vec2::new(0.0, -30.0),
                    0.8,
                    HudAnimClockKind::Scaled,
                );
            }
            assert_eq!(ui.hud.active_floating_text_count(), 8);

            let mut world = World::new();
            let _ = world.spawn((
                Transform::from_translation(Vec3::ZERO),
                WorldAnchor3D::new(99, Vec3::new(0.0, 1.5, 0.0)),
            ));
            let extracted = ui.extract_world_anchors(&world, view_proj, 1.0);
            assert_eq!(extracted.len(), 1);

            if cycle == 3 {
                panic!("simulated PIE gameplay panic");
            }
        }));

        if cycle == 3 {
            assert!(pie_result.is_err());
        } else {
            assert!(pie_result.is_ok());
        }

        // Unconditional PIE rollback (both normal exit and panic recovery).
        ui.exit_pie(&snapshot);

        assert_eq!(ui.state_hash(), pre_enter_hash);
        assert!(ui.stack.is_empty());
        assert_eq!(ui.stack.trap_depth(), 0);
        assert!(ui.stack.active_focus().is_none());
        assert!(!ui.stack.focus_ring_visible());
        assert_eq!(ui.stack.active_input_mode(), UiInputMode::Game);
        assert!(!ui.stack.simulation_paused());
        assert!(!ui.nav_bridge.is_stick_engaged());
        assert_eq!(ui.arbiter.swallowed_count(), 0);
        assert_eq!(ui.hud.active_floating_text_count(), 0);
        assert_eq!(ui.hud.floating_capacity(), 8);
        assert!(ui.hud.bars().is_empty());
        assert!(ui.hud.cooldown_slots().is_empty());
        assert_eq!(ui.hud.pause_menu_spring().value, 0.0);
        assert!(ui.projected_anchors.is_empty());
        assert!(ui.active_view_proj.is_none());
        assert!(ui.hud.shader_registry().get(shader_id).is_some());
    }

    // Verify restoring a non-empty pre-PIE editor stack while still clearing swallowed keys.
    let editor_btn = FocusId::new(501);
    ui.stack.push(ScreenDescriptor::screen(
        ScreenId::from_name("editor_shell"),
        ScopeId::from_raw(500),
        false,
        Some(editor_btn),
        vec![editor_btn],
    ));
    let editor_hash = ui.state_hash();
    let editor_snapshot = ui.enter_pie();
    assert!(ui.stack.is_empty());
    ui.arbiter
        .swallow_until_released(SwallowKey::LogicalAction(7));
    ui.exit_pie(&editor_snapshot);
    assert_eq!(ui.state_hash(), editor_hash);
    assert_eq!(ui.stack.len(), 1);
    assert_eq!(ui.stack.active_focus(), Some(editor_btn));
    assert_eq!(ui.arbiter.swallowed_count(), 0);
}

#[test]
fn pie_exit_clears_swallowed_keys_and_prevents_stuck_input_locks() {
    let mut ui = UiRuntime::new();
    let snapshot = ui.enter_pie();

    let esc = SwallowKey::from_app_key(AppKey::Escape);
    let left_click = SwallowKey::from_pointer_button(PointerButton::Left);
    let pad_b = SwallowKey::GamepadButton(2);
    let cancel_action = SwallowKey::LogicalAction(42);

    ui.arbiter.swallow_until_released(esc);
    ui.arbiter.swallow_until_released(left_click);
    ui.arbiter.swallow_until_released(pad_b);
    ui.arbiter.swallow_until_released(cancel_action);
    assert_eq!(ui.arbiter.swallowed_count(), 4);

    // Before PIE exit, every locked key/button is suppressed even when stack is empty.
    assert_eq!(
        ui.arbiter.route_digital(esc, true, false, &ui.stack),
        InputRouteTarget::Swallowed
    );
    assert_eq!(
        ui.arbiter.route_digital(pad_b, true, true, &ui.stack),
        InputRouteTarget::Swallowed
    );
    assert_eq!(
        ui.arbiter.route_pointer(
            Vec2::new(400.0, 300.0),
            Some(PointerButton::Left),
            true,
            &ui.stack,
            &[],
        ),
        InputRouteTarget::Swallowed
    );

    // Exit PIE without ever receiving physical release events: locks must be completely cleared.
    ui.exit_pie(&snapshot);
    assert_eq!(ui.arbiter.swallowed_count(), 0);
    assert!(!ui.arbiter.is_swallowed(esc));
    assert!(!ui.arbiter.is_swallowed(left_click));
    assert!(!ui.arbiter.is_swallowed(pad_b));
    assert!(!ui.arbiter.is_swallowed(cancel_action));

    // Fresh presses immediately route to Game without requiring phantom release edges.
    assert_eq!(
        ui.arbiter.route_digital(esc, true, false, &ui.stack),
        InputRouteTarget::Game
    );
    assert_eq!(
        ui.arbiter.route_digital(pad_b, true, true, &ui.stack),
        InputRouteTarget::Game
    );
    assert_eq!(
        ui.arbiter.route_pointer(
            Vec2::new(400.0, 300.0),
            Some(PointerButton::Left),
            true,
            &ui.stack,
            &[],
        ),
        InputRouteTarget::Game
    );
}

#[test]
fn batch_world_anchor_projection_and_multi_resolution_safe_area_mapping() {
    let view_proj = test_view_proj(
        Vec3::new(0.0, 2.0, 10.0),
        Vec3::ZERO,
        Vec3::Y,
        std::f32::consts::FRAC_PI_2,
        16.0 / 9.0,
    );

    // Unsorted standalone anchors: center visible, far-right off-safe-area, and behind camera.
    let anchors = [
        WorldAnchor3D::at_world_pos(30, Vec3::new(0.0, 2.0, 25.0), Vec3::ZERO),
        WorldAnchor3D::at_world_pos(10, Vec3::ZERO, Vec3::ZERO),
        WorldAnchor3D::at_world_pos(20, Vec3::new(22.0, 0.0, 0.0), Vec3::new(0.0, 1.0, 0.0)),
    ];

    let safe = SafeAreaInsets::new(64.0, 36.0, 64.0, 36.0);
    let mut ui = UiRuntime::new();
    ui.scaler = CanvasScaler::new(REFERENCE_RESOLUTION, ScalePolicy::Expand, safe);

    // 1. 21:9 ultrawide Expand mode: batch projection sorts deterministically by id.
    let ultrawide = ui.set_viewport(Vec2::new(2560.0, 1080.0));
    let mut all_projected = Vec::new();
    project_world_anchors_batch(&anchors, view_proj, &ultrawide, &mut all_projected);
    assert_eq!(
        all_projected.iter().map(|a| a.id).collect::<Vec<_>>(),
        vec![10, 20, 30]
    );
    assert!(all_projected[0].is_on_screen());
    assert!(all_projected[0].is_in_safe_area(&ultrawide));
    assert!(!all_projected[2].visible);
    assert!(all_projected[2].behind_camera);

    // Visible-only batch drops behind-camera entry cleanly.
    let mut visible_only = Vec::new();
    project_world_anchors_batch_visible(&anchors, view_proj, &ultrawide, &mut visible_only);
    assert_eq!(
        visible_only.iter().map(|a| a.id).collect::<Vec<_>>(),
        vec![10, 20]
    );

    // Safe-area mapping clamps out-of-bounds prompt into [safe_min + pad, safe_max - pad].
    let pad = Vec2::new(40.0, 20.0);
    let mut mapped: Vec<SafeAreaProjectedAnchor> = Vec::new();
    map_anchors_to_safe_area(&visible_only, &ultrawide, pad, &mut mapped);
    assert_eq!(mapped.len(), 2);
    assert!(mapped[0].in_safe_area);
    assert!(!mapped[1].in_safe_area);
    assert!(
        (mapped[1].safe_position.x - (ultrawide.safe_area_max().x - pad.x)).abs() < 1e-3,
        "off-right anchor should clamp to right safe-area bound minus padding"
    );

    // 2. 2560x1440 Integer mode: verify logical <-> physical pixel roundtrip & normalized anchors.
    ui.scaler.policy = ScalePolicy::Integer;
    let qhd = ui.set_viewport(Vec2::new(2560.0, 1440.0));
    let top_left_hud = qhd.map_normalized_to_safe_area(Vec2::new(0.0, 0.0));
    let bottom_right_hud = qhd.map_normalized_to_safe_area(Vec2::new(1.0, 1.0));
    assert_eq!(top_left_hud, Vec2::new(64.0, 36.0));
    assert_eq!(bottom_right_hud, Vec2::new(1856.0, 1044.0));
    let physical = qhd.logical_to_physical(top_left_hud);
    assert_eq!(physical, Vec2::new(384.0, 216.0));
    assert_eq!(qhd.physical_to_logical(physical), top_left_hud);

    // 3. UiRuntime integration helpers: safe batch + ECS binary-search lookup + world floating text.
    let mut runtime_safe = Vec::new();
    ui.project_world_anchors_safe(&anchors, view_proj, pad, &mut runtime_safe);
    assert_eq!(
        runtime_safe
            .iter()
            .map(|a| a.projected.id)
            .collect::<Vec<_>>(),
        vec![10, 20, 30]
    );

    let mut world = World::new();
    let _ = world.spawn((
        Transform::from_translation(Vec3::ZERO),
        WorldAnchor3D::new(500, Vec3::ZERO),
    ));
    let _ = world.spawn((
        Transform::from_translation(Vec3::new(0.0, 2.0, 25.0)),
        WorldAnchor3D::new(250, Vec3::ZERO),
    ));
    let extracted = ui.extract_world_anchors(&world, view_proj, 1.0);
    assert_eq!(extracted.len(), 2);
    assert!(ui.projected_anchor(500).is_some_and(|a| a.visible));
    assert!(ui.projected_anchor(250).is_some_and(|a| a.behind_camera));
    assert!(ui.projected_anchor(999).is_none());

    // Behind-camera floating text is culled (returns None); front anchor spawns clamped floating text.
    let culled = ui.spawn_world_floating_text(
        anchors[0],
        view_proj,
        "hidden",
        Vec2::new(0.0, -20.0),
        0.5,
        HudAnimClockKind::Scaled,
        true,
        pad,
    );
    assert!(culled.is_none());
    assert_eq!(ui.hud.active_floating_text_count(), 0);

    let spawned = ui.spawn_world_floating_text(
        anchors[2],
        view_proj,
        "-128",
        Vec2::new(0.0, -40.0),
        0.6,
        HudAnimClockKind::Scaled,
        true,
        pad,
    );
    assert!(spawned.is_some());
    assert_eq!(ui.hud.active_floating_text_count(), 1);
    let active_entry = ui
        .hud
        .floating_texts()
        .iter()
        .find(|entry| entry.active)
        .expect("active floating text entry");
    assert!(qhd.contains_in_safe_area(active_entry.transform.translation));
}

struct CountingAllocator;

thread_local! {
    static COUNTING_ENABLED: Cell<bool> = const { Cell::new(false) };
    static THREAD_ALLOC_COUNT: Cell<usize> = const { Cell::new(0) };
}

unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let _ = COUNTING_ENABLED.try_with(|enabled| {
            if enabled.get() {
                let _ = THREAD_ALLOC_COUNT.try_with(|count| {
                    count.set(count.get().saturating_add(1));
                });
            }
        });
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let _ = COUNTING_ENABLED.try_with(|enabled| {
            if enabled.get() {
                let _ = THREAD_ALLOC_COUNT.try_with(|count| {
                    count.set(count.get().saturating_add(1));
                });
            }
        });
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let _ = COUNTING_ENABLED.try_with(|enabled| {
            if enabled.get() {
                let _ = THREAD_ALLOC_COUNT.try_with(|count| {
                    count.set(count.get().saturating_add(1));
                });
            }
        });
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL_ALLOC: CountingAllocator = CountingAllocator;

fn measure_thread_allocations<F: FnOnce()>(f: F) -> usize {
    struct ResetGuard;
    impl Drop for ResetGuard {
        fn drop(&mut self) {
            let _ = COUNTING_ENABLED.try_with(|enabled| enabled.set(false));
        }
    }

    THREAD_ALLOC_COUNT.with(|c| c.set(0));
    COUNTING_ENABLED.with(|e| e.set(true));
    let _guard = ResetGuard;
    f();
    THREAD_ALLOC_COUNT.with(Cell::get)
}

#[test]
fn floating_hud_pool_zero_alloc_steady_state_eviction_and_pie_reset() {
    let mut pool = FloatingHudPool::with_capacity(16);
    assert_eq!(pool.capacity(), 16);
    assert_eq!(pool.active_count(), 0);
    assert!(pool.is_empty());

    // Fill all 16 slots: slot 0 gets the shortest lifetime so it must be evicted first when full.
    let mut first_id = 0u64;
    for i in 0..16u32 {
        let lifetime = if i == 0 { 0.30 } else { 1.00 };
        let id = pool
            .spawn(FloatingHudSpawnDesc {
                tag: i,
                value: i as f32,
                label: "VAL",
                origin: Vec2::new(100.0 + i as f32, 200.0),
                velocity: Vec2::new(0.0, -24.0),
                lifetime_secs: lifetime,
                clock: HudAnimClockKind::Scaled,
            })
            .expect("slot available");
        if i == 0 {
            first_id = id;
        }
    }
    assert!(pool.is_full());
    assert_eq!(pool.active_count(), 16);

    // Advance slightly so slot 0 has the smallest remaining lifetime (0.20s vs 0.90s).
    assert_eq!(pool.tick(0.10), 16);

    // Spawning a 17th entry deterministically recycles slot 0 (smallest remaining lifetime).
    let replacement_id = pool
        .spawn(FloatingHudSpawnDesc {
            tag: 99,
            value: 42.0,
            label: "+42",
            origin: Vec2::new(500.0, 300.0),
            velocity: Vec2::new(0.0, -32.0),
            lifetime_secs: 0.75,
            clock: HudAnimClockKind::Scaled,
        })
        .expect("full pool recycles oldest remaining slot");
    assert_eq!(pool.active_count(), 16);
    assert!(pool.active_items().all(|item| item.id != first_id));
    assert!(
        pool.active_items()
            .any(|item| item.id == replacement_id && item.label() == "+42")
    );

    // PIE reset zeroes active count while preserving capacity.
    pool.reset_for_pie();
    assert_eq!(pool.active_count(), 0);
    assert!(pool.is_empty());
    assert_eq!(pool.capacity(), 16);
    assert_eq!(pool.active_items().count(), 0);

    // Steady-state loop: 1,000 consecutive spawn + tick + active_items + reset_for_pie = 0 allocs.
    let labels = ["-12", "+8", "999", "OK"];
    let mut visited_total = 0usize;
    let allocs = measure_thread_allocations(|| {
        for i in 0..1000u32 {
            let _ = pool.spawn(FloatingHudSpawnDesc {
                tag: i % 4,
                value: i as f32,
                label: labels[(i as usize) % labels.len()],
                origin: Vec2::new(120.0 + (i % 10) as f32, 240.0),
                velocity: Vec2::new(0.0, -40.0),
                lifetime_secs: 0.20 + (i % 5) as f32 * 0.05,
                clock: HudAnimClockKind::Scaled,
            });
            let _ = pool.tick(1.0 / 60.0);
            for item in pool.active_items() {
                if item.transform.translation.is_finite() && !item.label().is_empty() {
                    visited_total += 1;
                }
            }
        }
        pool.reset_for_pie();
    });

    assert_eq!(
        allocs, 0,
        "steady-state pool loop must perform 0 heap allocs"
    );
    assert!(visited_total > 0);
    assert_eq!(pool.active_count(), 0);
    assert!(pool.is_empty());
    assert_eq!(pool.capacity(), 16);
    assert_eq!(pool.active_items().count(), 0);
}

#[test]
fn offscreen_edge_indicator_clamps_front_left_right_and_behind_across_aspect_ratios() {
    let viewports = [
        ("16:9", Vec2::new(1920.0, 1080.0)),
        ("21:9", Vec2::new(2560.0, 1080.0)),
        ("4:3", Vec2::new(1440.0, 1080.0)),
    ];
    let safe = SafeAreaInsets::new(64.0, 36.0, 64.0, 36.0);
    let scaler = CanvasScaler::new(REFERENCE_RESOLUTION, ScalePolicy::Expand, safe);
    let pad = Vec2::new(24.0, 24.0);

    for (label, viewport) in viewports {
        let metrics = scaler.resolve(viewport);
        let view_proj = test_view_proj(
            Vec3::new(0.0, 2.0, 10.0),
            Vec3::new(0.0, 2.0, 0.0),
            Vec3::Y,
            std::f32::consts::FRAC_PI_2,
            viewport.x / viewport.y,
        );

        let safe_min = metrics.safe_area_min();
        let safe_max = metrics.safe_area_max();
        let min_x = safe_min.x + pad.x;
        let max_x = safe_max.x - pad.x;
        let min_y = safe_min.y + pad.y;
        let max_y = safe_max.y - pad.y;
        let center_x = (safe_min.x + safe_max.x) * 0.5;
        let center_y = (safe_min.y + safe_max.y) * 0.5;

        // 1. Directly in front of camera: on-screen at safe-area center, zero edge angle.
        let front = project_world_anchor_with_edge_indicator(
            WorldAnchor3D::at_world_pos(1, Vec3::new(0.0, 2.0, 0.0), Vec3::ZERO),
            view_proj,
            &metrics,
            pad,
        );
        assert!(!front.is_offscreen, "{label} front must be on-screen");
        assert!(front.projected.visible);
        assert!(front.position.is_finite());
        assert!((front.position.x - center_x).abs() < 1e-2);
        assert!((front.position.y - center_y).abs() < 1e-2);
        assert_eq!(front.edge_angle_rad, 0.0);

        // 2. Far off-screen right: clamps to right edge, angle ~ 0 rad (+X).
        let right = project_world_anchor_with_edge_indicator(
            WorldAnchor3D::at_world_pos(2, Vec3::new(40.0, 2.0, 0.0), Vec3::ZERO),
            view_proj,
            &metrics,
            pad,
        );
        assert!(right.is_offscreen, "{label} right must be off-screen");
        assert!(right.position.is_finite() && right.edge_angle_rad.is_finite());
        assert!((right.position.x - max_x).abs() < 1e-2);
        assert!((right.position.y - center_y).abs() < 1e-2);
        assert!(right.edge_angle_rad.abs() < 1e-3);

        // 3. Far off-screen left: clamps to left edge, angle ~ +/-PI rad (-X).
        let left = project_world_anchor_with_edge_indicator(
            WorldAnchor3D::at_world_pos(3, Vec3::new(-40.0, 2.0, 0.0), Vec3::ZERO),
            view_proj,
            &metrics,
            pad,
        );
        assert!(left.is_offscreen, "{label} left must be off-screen");
        assert!(left.position.is_finite() && left.edge_angle_rad.is_finite());
        assert!((left.position.x - min_x).abs() < 1e-2);
        assert!((left.position.y - center_y).abs() < 1e-2);
        assert!((left.edge_angle_rad.abs() - std::f32::consts::PI).abs() < 1e-3);

        // 4. Directly behind camera: deterministically clamps to bottom-center, angle ~ +PI/2.
        let behind = project_world_anchor_with_edge_indicator(
            WorldAnchor3D::at_world_pos(4, Vec3::new(0.0, 2.0, 25.0), Vec3::ZERO),
            view_proj,
            &metrics,
            pad,
        );
        assert!(behind.is_offscreen, "{label} behind must be off-screen");
        assert!(behind.projected.behind_camera);
        assert!(behind.position.is_finite() && behind.edge_angle_rad.is_finite());
        assert!((behind.position.x - center_x).abs() < 1e-2);
        assert!((behind.position.y - max_y).abs() < 1e-2);
        assert!((behind.edge_angle_rad - std::f32::consts::FRAC_PI_2).abs() < 1e-3);

        // 5. Behind camera and to the right: preserves right-side direction without inversion.
        let behind_right = project_world_anchor_with_edge_indicator(
            WorldAnchor3D::at_world_pos(5, Vec3::new(15.0, 2.0, 25.0), Vec3::ZERO),
            view_proj,
            &metrics,
            pad,
        );
        assert!(behind_right.is_offscreen);
        assert!(behind_right.projected.behind_camera);
        assert!(behind_right.position.is_finite() && behind_right.edge_angle_rad.is_finite());
        assert!((behind_right.position.x - max_x).abs() < 1e-2);
        assert!(behind_right.edge_angle_rad.abs() < 1e-3);

        // 6. Camera plane (w == 0) singularity: finite output with zero NaN.
        let on_plane = project_world_anchor_with_edge_indicator(
            WorldAnchor3D::at_world_pos(6, Vec3::new(0.0, 2.0, 10.0), Vec3::ZERO),
            view_proj,
            &metrics,
            pad,
        );
        assert!(on_plane.is_offscreen);
        assert!(on_plane.position.is_finite());
        assert!(on_plane.edge_angle_rad.is_finite());
        assert!(on_plane.position.x >= min_x && on_plane.position.x <= max_x);
        assert!(on_plane.position.y >= min_y && on_plane.position.y <= max_y);
    }
}

#[test]
fn world_projection_hardening_boundaries_hidpi_and_dual_run_bit_exact() {
    let run_projection_suite = || -> Vec<u32> {
        let mut bits = Vec::new();
        let mut record_f32 = |v: f32| {
            assert!(v.is_finite(), "projected value must be strictly finite");
            bits.push(v.to_bits());
        };

        let view_proj = test_view_proj(
            Vec3::new(0.0, 2.0, 10.0),
            Vec3::new(0.0, 2.0, 0.0),
            Vec3::Y,
            std::f32::consts::FRAC_PI_2,
            16.0 / 9.0,
        );

        let safe = SafeAreaInsets::new(40.0, 20.0, 40.0, 20.0);
        let scaler = CanvasScaler::new(REFERENCE_RESOLUTION, ScalePolicy::Expand, safe);
        let margin = Vec2::new(32.0, 24.0);

        // Non-standard HiDPI scales plus malformed scales (0, negative, NaN, Inf).
        let hidpi_cases = [
            (Vec2::new(1280.0, 720.0), 1.25),
            (Vec2::new(1280.0, 720.0), 1.5),
            (Vec2::new(1536.0, 864.0), 1.75),
            (Vec2::new(1440.0, 900.0), 2.25),
            (Vec2::new(1920.0, 1080.0), 0.0),
            (Vec2::new(1920.0, 1080.0), -1.5),
            (Vec2::new(1920.0, 1080.0), f32::NAN),
            (Vec2::new(1920.0, 1080.0), f32::INFINITY),
            (Vec2::ZERO, 1.5),
        ];

        let probe_anchors = [
            // Front center
            WorldAnchor3D::at_world_pos(1, Vec3::new(0.0, 2.0, 0.0), Vec3::ZERO),
            // Behind camera (clip.w < 0)
            WorldAnchor3D::at_world_pos(2, Vec3::new(3.0, 2.0, 22.0), Vec3::ZERO),
            // Exact camera plane (clip.w == 0)
            WorldAnchor3D::at_world_pos(3, Vec3::new(0.0, 2.0, 10.0), Vec3::ZERO),
            // Near-plane tiny positive depth (between camera plane and near=0.1)
            WorldAnchor3D::at_world_pos(4, Vec3::new(1.5, 2.0, 9.999_995), Vec3::ZERO),
            // Extreme off-axis near-plane coordinate stressing perspective divide overflow
            WorldAnchor3D::at_world_pos(5, Vec3::new(1.0e35, 2.0, 9.999_99), Vec3::ZERO),
            // Malformed NaN / +/-Inf world positions and offsets
            WorldAnchor3D::at_world_pos(6, Vec3::new(f32::NAN, 2.0, 0.0), Vec3::ZERO),
            WorldAnchor3D::at_world_pos(7, Vec3::new(f32::INFINITY, 0.0, 0.0), Vec3::ZERO),
            WorldAnchor3D::at_world_pos(8, Vec3::ZERO, Vec3::new(0.0, f32::NEG_INFINITY, 0.0)),
        ];

        for &(logical_win, dpi) in &hidpi_cases {
            let clean_dpi = sanitize_hidpi_scale(dpi);
            assert!(clean_dpi.is_finite() && clean_dpi > 0.0);
            let metrics = scaler.resolve_with_hidpi(logical_win, dpi);
            assert!(metrics.scale_factor.is_finite() && metrics.scale_factor > 0.0);
            assert!(metrics.logical_canvas_size.is_finite());

            for &anchor in &probe_anchors {
                let edge =
                    project_world_anchor_with_edge_indicator(anchor, view_proj, &metrics, margin);
                assert!(edge.projected.screen_position.is_finite());
                assert!(edge.projected.ndc.is_finite());
                assert!(edge.projected.clip_w.is_finite());
                assert!(edge.position.is_finite());
                assert!(edge.physical_position.is_finite());
                assert!(edge.edge_angle_rad.is_finite());

                let clamped = edge.projected.clamp_to_viewport_margin(&metrics, margin);
                assert!(clamped.is_finite());
                assert!(clamped.x >= margin.x - 1e-3);
                assert!(clamped.x <= metrics.logical_canvas_size.x - margin.x + 1e-3);
                assert!(clamped.y >= margin.y - 1e-3);
                assert!(clamped.y <= metrics.logical_canvas_size.y - margin.y + 1e-3);

                record_f32(edge.position.x);
                record_f32(edge.position.y);
                record_f32(edge.physical_position.x);
                record_f32(edge.physical_position.y);
                record_f32(edge.edge_angle_rad);
                record_f32(clamped.x);
                record_f32(clamped.y);
            }
        }

        // Degenerate zero-size viewport passed to project_world_to_screen and clamp helper.
        let zero_vp_proj = project_world_to_screen(
            99,
            Vec3::new(0.0, 2.0, 0.0),
            Vec3::ZERO,
            view_proj,
            Vec2::ZERO,
        );
        assert!(!zero_vp_proj.visible);
        assert!(!zero_vp_proj.in_viewport);
        assert!(!zero_vp_proj.behind_camera);
        assert!(zero_vp_proj.screen_position.is_finite());
        assert!(zero_vp_proj.clip_w.is_finite());

        let clamped_zero =
            clamp_to_viewport_margin(Vec2::new(f32::NAN, f32::INFINITY), Vec2::ZERO, margin);
        assert_eq!(clamped_zero, Vec2::ZERO);
        let clamped_oversized = clamp_to_viewport_margin(
            Vec2::new(-500.0, 9999.0),
            Vec2::new(100.0, 80.0),
            Vec2::new(80.0, 60.0),
        );
        assert_eq!(clamped_oversized, Vec2::new(50.0, 40.0));
        record_f32(clamped_oversized.x);
        record_f32(clamped_oversized.y);

        bits
    };

    let run_a = run_projection_suite();
    let run_b = run_projection_suite();
    assert!(!run_a.is_empty());
    assert_eq!(
        run_a, run_b,
        "dual-run 3D-to-2D projection and HiDPI edge clamping must be bit-identical"
    );
}

#[test]
fn ui_stack_reentrancy_empty_pop_and_nested_modal_focus_restoration() {
    let mut stack = UiScreenStack::new();

    // Popping an empty stack repeatedly must remain deterministic and stay in Game mode.
    for _ in 0..3 {
        assert!(stack.pop().is_none());
        assert!(stack.pop_by_id(ScreenId::from_name("missing")).is_none());
        assert_eq!(stack.dismiss_light_popups(), 0);
        assert!(stack.is_empty());
        assert_eq!(stack.active_input_mode(), UiInputMode::Game);
        assert!(stack.active_focus().is_none());
        assert!(!stack.focus_ring_visible());
    }

    let id_pause = ScreenId::from_name("pause_menu");
    let id_popup = ScreenId::from_name("settings_popup");
    let id_modal = ScreenId::from_name("confirm_modal");
    let id_empty_modal = ScreenId::from_name("non_focusable_modal");

    let f_p1 = FocusId::new(1001);
    let f_p2 = FocusId::new(1002);
    let f_q1 = FocusId::new(2001);
    let f_q2 = FocusId::new(2002);
    let f_m1 = FocusId::new(3001);

    // Push pause menu and move focus to f_p2.
    assert_eq!(
        stack.push(ScreenDescriptor::screen(
            id_pause,
            ScopeId::from_raw(10),
            true,
            Some(f_p1),
            vec![f_p1, f_p2],
        )),
        Some(f_p1)
    );
    assert!(stack.set_focus(f_p2, FocusCause::Keyboard));
    assert_eq!(stack.active_focus(), Some(f_p2));

    // Re-entrant duplicate push of topmost screen must be idempotent and keep f_p2 focused.
    assert_eq!(
        stack.push(ScreenDescriptor::screen(
            id_pause,
            ScopeId::from_raw(10),
            true,
            Some(f_p1),
            vec![f_p1, f_p2],
        )),
        Some(f_p2)
    );
    assert_eq!(stack.len(), 1);
    assert_eq!(stack.trap_depth(), 1);

    // Push popup and modal on top of pause menu.
    assert_eq!(
        stack.push(ScreenDescriptor::popup(
            id_popup,
            ScopeId::from_raw(20),
            Some(f_q1),
            vec![f_q1, f_q2],
        )),
        Some(f_q1)
    );
    assert!(stack.set_focus(f_q2, FocusCause::Keyboard));
    assert_eq!(
        stack.push(ScreenDescriptor::modal(
            id_modal,
            ScopeId::from_raw(30),
            true,
            Some(f_m1),
            vec![f_m1],
        )),
        Some(f_m1)
    );
    assert_eq!(stack.len(), 3);

    // Push a modal with zero focusable targets: traps focus and restores f_m1 on pop.
    assert_eq!(
        stack.push(ScreenDescriptor::modal(
            id_empty_modal,
            ScopeId::from_raw(40),
            true,
            None,
            Vec::new(),
        )),
        None
    );
    assert!(!stack.set_focus(f_m1, FocusCause::Keyboard));
    assert_eq!(stack.cycle_focus(true), None);
    assert!(stack.pop().is_some());
    assert_eq!(stack.active_focus(), Some(f_m1));

    // Remove intermediate popup by ID while modal is on top: return_focus chain must relink
    // so popping modal restores pause menu's exact remembered focus (f_p2).
    assert!(stack.pop_by_id(id_popup).is_some());
    assert!(!stack.contains_screen(id_popup));
    assert_eq!(stack.len(), 2);
    assert_eq!(stack.active_focus(), Some(f_m1));

    assert!(stack.pop().is_some());
    assert_eq!(stack.len(), 1);
    assert_eq!(stack.active_focus(), Some(f_p2));

    // Re-pushing a buried screen promotes it without creating duplicates.
    assert_eq!(
        stack.push(ScreenDescriptor::popup(
            id_popup,
            ScopeId::from_raw(20),
            Some(f_q1),
            vec![f_q1, f_q2],
        )),
        Some(f_q1)
    );
    assert_eq!(
        stack.push(ScreenDescriptor::screen(
            id_pause,
            ScopeId::from_raw(10),
            true,
            Some(f_p1),
            vec![f_p1, f_p2],
        )),
        Some(f_p1)
    );
    assert_eq!(stack.len(), 2);
    assert_eq!(stack.top().map(|d| d.id), Some(id_pause));

    // Popping promoted pause menu restores popup focus (f_q1), then popping popup returns to Game.
    assert!(stack.pop().is_some());
    assert_eq!(stack.active_focus(), Some(f_q1));
    assert!(stack.pop().is_some());
    assert!(stack.is_empty());
    assert_eq!(stack.active_input_mode(), UiInputMode::Game);
    assert!(stack.active_focus().is_none());
}

#[test]
fn pie_editor_stack_focus_memory_and_hud_pool_zero_leak_recovery() {
    let mut ui = UiRuntime::new();
    ui.hud = HudFastPath::with_floating_capacity(6);
    ui.scaler = CanvasScaler::new(
        REFERENCE_RESOLUTION,
        ScalePolicy::Expand,
        SafeAreaInsets::new(24.0, 12.0, 24.0, 12.0),
    );
    let _ = ui.set_viewport(Vec2::new(1920.0, 1080.0));

    // Pre-PIE editor state: nested editor shell + inspector popup with remembered focus.
    let editor_shell_id = ScreenId::from_name("editor_shell");
    let editor_inspector_id = ScreenId::from_name("editor_inspector");
    let ed_btn_play = FocusId::new(7001);
    let ed_btn_hierarchy = FocusId::new(7002);
    let ed_prop_transform = FocusId::new(7101);
    let ed_prop_material = FocusId::new(7102);

    ui.stack.push(ScreenDescriptor::screen(
        editor_shell_id,
        ScopeId::from_raw(70),
        false,
        Some(ed_btn_play),
        vec![ed_btn_play, ed_btn_hierarchy],
    ));
    assert!(ui.stack.set_focus(ed_btn_hierarchy, FocusCause::Keyboard));
    ui.stack.push(ScreenDescriptor::popup(
        editor_inspector_id,
        ScopeId::from_raw(71),
        Some(ed_prop_transform),
        vec![ed_prop_transform, ed_prop_material],
    ));
    assert!(ui.stack.set_focus(ed_prop_material, FocusCause::Keyboard));

    ui.hud
        .upsert_bar(77, 0.8, [96.0, 12.0], NineSliceInsets::uniform(2.0));
    ui.hud.spawn_floating_text(
        "ED",
        Vec2::new(120.0, 80.0),
        Vec2::ZERO,
        2.0,
        HudAnimClockKind::Unscaled,
    );

    let mut pool = FloatingHudPool::with_capacity(8);
    let editor_pool_item_id = pool
        .spawn(FloatingHudSpawnDesc {
            tag: 7,
            value: 1.0,
            label: "ED_GIZMO",
            origin: Vec2::new(64.0, 64.0),
            velocity: Vec2::ZERO,
            lifetime_secs: 5.0,
            clock: HudAnimClockKind::Unscaled,
        })
        .expect("editor pool slot");

    let pre_ui_hash = ui.state_hash();
    let pre_pool_hash = pool.state_hash();

    // Run both a normal PIE exit (cycle 0) and a panic-aborted PIE exit (cycle 1).
    for cycle in 0..2u32 {
        let ui_snap = ui.enter_pie();
        let pool_snap = pool.capture_pie_snapshot();
        pool.reset_for_pie();

        assert!(ui.stack.is_empty());
        assert!(pool.is_empty());

        let result = catch_unwind(AssertUnwindSafe(|| {
            let play_hud = ScreenId::from_name("play_hud_overlay");
            let play_pause = ScreenId::from_name("play_pause_menu");
            let play_confirm = ScreenId::from_name("play_quit_modal");
            let f_play_1 = FocusId::new(9001);
            let f_play_2 = FocusId::new(9002);
            let f_play_3 = FocusId::new(9003);

            ui.stack.push(ScreenDescriptor::screen(
                play_hud,
                ScopeId::from_raw(90),
                false,
                Some(f_play_1),
                vec![f_play_1],
            ));
            ui.stack.push(ScreenDescriptor::screen(
                play_pause,
                ScopeId::from_raw(91),
                true,
                Some(f_play_2),
                vec![f_play_2],
            ));
            // Duplicate push during gameplay must not leak extra entries.
            ui.stack.push(ScreenDescriptor::screen(
                play_pause,
                ScopeId::from_raw(91),
                true,
                Some(f_play_2),
                vec![f_play_2],
            ));
            ui.stack.push(ScreenDescriptor::modal(
                play_confirm,
                ScopeId::from_raw(92),
                true,
                Some(f_play_3),
                vec![f_play_3],
            ));
            ui.stack.set_input_source(UiInputSourceKind::Gamepad);
            ui.arbiter
                .swallow_until_released(SwallowKey::from_app_key(AppKey::Escape));

            for i in 0..12u32 {
                ui.hud.spawn_floating_text(
                    format!("-{}", i + 1),
                    Vec2::new(300.0 + i as f32, 400.0),
                    Vec2::new(0.0, -30.0),
                    0.5,
                    HudAnimClockKind::Scaled,
                );
                let _ = pool.spawn(FloatingHudSpawnDesc {
                    tag: i,
                    value: -(i as f32),
                    label: "HIT",
                    origin: Vec2::new(200.0, 200.0),
                    velocity: Vec2::new(0.0, -40.0),
                    lifetime_secs: 0.4,
                    clock: HudAnimClockKind::Scaled,
                });
            }
            let _ = pool.tick(0.05);
            let _ = ui.set_viewport(Vec2::new(1280.0, 720.0));
            ui.locale_preference = LocalePreference::from_tag("ja-JP");

            if cycle == 1 {
                panic!("simulated PIE abort");
            }
        }));

        if cycle == 1 {
            assert!(result.is_err());
        } else {
            assert!(result.is_ok());
        }

        ui.exit_pie(&ui_snap);
        pool.restore_pie_snapshot(&pool_snap);

        assert_eq!(ui.state_hash(), pre_ui_hash);
        assert_eq!(pool.state_hash(), pre_pool_hash);
        assert_eq!(ui.stack.len(), 2);
        assert_eq!(ui.stack.active_focus(), Some(ed_prop_material));
        assert!(
            !ui.stack
                .contains_screen(ScreenId::from_name("play_pause_menu"))
        );
        assert!(
            !ui.stack
                .contains_screen(ScreenId::from_name("play_quit_modal"))
        );
        assert_eq!(ui.arbiter.swallowed_count(), 0);
        assert_eq!(ui.hud.active_floating_text_count(), 1);
        assert_eq!(ui.hud.bars().len(), 1);
        assert_eq!(pool.active_count(), 1);
        assert_eq!(pool.capacity(), 8);
        assert!(
            pool.active_items()
                .any(|item| item.id == editor_pool_item_id && item.label() == "ED_GIZMO")
        );
    }

    // Verify restored editor focus memory actually works: popping editor inspector restores
    // ed_btn_hierarchy (not the default ed_btn_play).
    assert_eq!(ui.stack.pop().map(|d| d.id), Some(editor_inspector_id));
    assert_eq!(ui.stack.active_focus(), Some(ed_btn_hierarchy));
}

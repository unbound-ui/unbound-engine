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

use unbound_app::{
    AppKey, ClockMode, FocusCause, FocusId, FocusTrapLevel, NavAction, PointerButton, ScopeId,
    TestClock,
};
use unbound_engine_core::{
    EngineApp, FixedTimestepClock, Mat4, PreviousTransform, Transform, Vec2, Vec3, Vec4,
};
use unbound_engine_ui::{
    CanvasScaler, HudAnimClockKind, HudFastPath, HudRootContainer, HudTimeDelta, InputRouteTarget,
    LocalePreference, REFERENCE_RESOLUTION, RenderTransform2D, SafeAreaInsets, ScalePolicy,
    ScreenDescriptor, ScreenId, SpatialFocusNeighbors, SpatialFocusNode, SwallowKey,
    UiAbstractAction, UiActionFrame, UiInputArbiter, UiInputMode, UiInputSourceKind, UiNavBridge,
    UiPassOrder, UiPlugin, UiRenderPassContract, UiRuntime, UiScreenStack, UiSemanticNavEvent,
    WorldAnchor3D, project_world_to_screen,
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
    let mut valid_spirv = Vec::with_capacity(20);
    valid_spirv.extend_from_slice(&0x0723_0203u32.to_le_bytes());
    valid_spirv.extend_from_slice(&0x0001_0300u32.to_le_bytes());
    valid_spirv.extend_from_slice(&0u32.to_le_bytes());
    valid_spirv.extend_from_slice(&1u32.to_le_bytes());
    valid_spirv.extend_from_slice(&0u32.to_le_bytes());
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

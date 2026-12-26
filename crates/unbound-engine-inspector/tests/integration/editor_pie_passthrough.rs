use unbound_engine_assets::ComponentRegistry;
use unbound_engine_core::EngineApp;
use unbound_engine_inspector::{EditorController, InspectorComponentRegistry};
use unbound_ui::app::{
    AppContext, AppEvent, AppRuntime, Application, EventOutcome, HostCapabilities, HostProfile,
    ViewBuilder,
};
use unbound_ui::input::{FocusScope, Modifiers, PointerButton, ScopeId};
use unbound_ui::math::{Rect, Vec2};
use unbound_ui::widgets::{
    ButtonDesc, SelectableTextDesc, TextInputDesc, ViewportOverlayRegion, ViewportPointerAction,
    ViewportPointerOutcome, ViewportWheelOutcome,
};

const PANEL_SCOPE_KEY: u64 = 0xED17_1001;
const PANEL_BTN_KEY: u64 = 0xED17_1002;
const PANEL_TEXT_KEY: u64 = 0xED17_1003;
const VP_HUD_TEXT_KEY: u64 = 0xED17_2001;
const VP_INPUT_KEY: u64 = 0xED17_2002;
const VP_SELECTABLE_KEY: u64 = 0xED17_2003;

struct EditorPieRuntimeState {
    controller: EditorController,
    received_wheels: u32,
}

struct EditorPieHostApp;

impl Application for EditorPieHostApp {
    type State = EditorPieRuntimeState;

    fn init(&mut self, _ctx: &mut AppContext) -> Self::State {
        EditorPieRuntimeState {
            controller: EditorController::new("editor_pie_passthrough_scene"),
            received_wheels: 0,
        }
    }

    fn reduce(
        &mut self,
        state: &mut Self::State,
        event: AppEvent,
        _ctx: &mut AppContext,
    ) -> EventOutcome {
        if matches!(event, AppEvent::Wheel { .. }) {
            state.received_wheels += 1;
        }
        EventOutcome::default()
    }

    fn view(&mut self, state: &Self::State, view: &mut ViewBuilder<'_>) {
        view.focus_scope(
            FocusScope::new(ScopeId::from_raw(PANEL_SCOPE_KEY)).with_landmark(true),
            |panel| {
                panel.selectable_text(
                    PANEL_TEXT_KEY,
                    SelectableTextDesc::new(
                        Rect::new(20.0, 20.0, 220.0, 40.0),
                        "Editor Console Output",
                    ),
                );
                panel.button(
                    PANEL_BTN_KEY,
                    ButtonDesc::new(Rect::new(20.0, 80.0, 200.0, 40.0), "Scene Hierarchy"),
                );
            },
        );

        state.controller.mount_viewport_scope(view, |vp| {
            vp.button(
                VP_HUD_TEXT_KEY,
                ButtonDesc::new(Rect::new(300.0, 20.0, 260.0, 40.0), "PIE Viewport Surface"),
            );
            vp.text_input(
                VP_INPUT_KEY,
                TextInputDesc::new(Rect::new(300.0, 80.0, 260.0, 36.0))
                    .with_value("pie editable".to_owned()),
            );
            vp.selectable_text(
                VP_SELECTABLE_KEY,
                SelectableTextDesc::new(Rect::new(300.0, 140.0, 260.0, 40.0), "PIE selectable log"),
            );
        });
    }
}

fn click_at<A: Application>(rt: &mut AppRuntime<A>, pos: Vec2, button: PointerButton) {
    rt.pointer_move(pos);
    rt.pointer_down(pos, button);
    rt.pointer_up(pos, button);
    let _ = rt.frame(0.016);
}

#[test]
fn editor_controller_keeps_desktop_app_host_and_toggles_pie_viewport_passthrough() {
    let inspector = InspectorComponentRegistry::new();
    let spawner = ComponentRegistry::new();
    let mut editing_app = EngineApp::new();
    let mut controller = EditorController::new("pie_passthrough_unit");

    let expected_caps = HostCapabilities::desktop_app();
    assert_eq!(controller.host_profile(), HostProfile::DesktopApp);
    assert_eq!(controller.host_capabilities(), expected_caps);
    assert!(!controller.is_pie_passthrough_enabled());
    assert!(!controller.is_pie_viewport_passthrough_active());
    assert!(!controller.shell().viewport.focus_scope().input_passthrough);

    controller.shell_mut().viewport.set_overlays(vec![
        ViewportOverlayRegion::ignore(1, Rect::new(260.0, 0.0, 760.0, 540.0), 1),
        ViewportOverlayRegion::new(2, Rect::new(270.0, 10.0, 100.0, 32.0), 10),
    ]);

    let play_app = controller
        .enter_pie(&editing_app, &inspector, &spawner, &mut [])
        .expect("enter PIE");
    assert_eq!(controller.host_profile(), HostProfile::DesktopApp);
    assert_eq!(controller.host_capabilities(), expected_caps);
    assert!(controller.is_pie_passthrough_enabled());
    assert!(controller.shell().viewport.focus_scope().input_passthrough);
    assert!(!controller.is_pie_viewport_passthrough_active());

    let vp_press =
        controller.route_viewport_pointer(Vec2::new(520.0, 260.0), ViewportPointerAction::Press);
    assert_eq!(vp_press, ViewportPointerOutcome::DeliveredToViewport);
    assert!(controller.is_pie_viewport_passthrough_active());

    let _ =
        controller.route_viewport_pointer(Vec2::new(520.0, 260.0), ViewportPointerAction::Release);
    assert!(controller.is_pie_viewport_passthrough_active());

    let overlay_press =
        controller.route_viewport_pointer(Vec2::new(300.0, 20.0), ViewportPointerAction::Press);
    assert_eq!(
        overlay_press,
        ViewportPointerOutcome::SwallowedByOverlay { overlay_node: 2 }
    );
    assert!(!controller.is_pie_viewport_passthrough_active());
    let _ =
        controller.route_viewport_pointer(Vec2::new(300.0, 20.0), ViewportPointerAction::Release);

    let wheel_in = controller.route_viewport_wheel(Vec2::new(600.0, 300.0));
    assert_eq!(
        wheel_in,
        ViewportWheelOutcome::DeliveredToViewport { consumed: false }
    );
    assert!(controller.is_pie_viewport_passthrough_active());

    let wheel_out = controller.route_viewport_wheel(Vec2::new(40.0, 120.0));
    assert_eq!(wheel_out, ViewportWheelOutcome::Ignored);
    assert!(!controller.is_pie_viewport_passthrough_active());

    controller.set_viewport_focused(true);
    assert!(controller.is_pie_viewport_passthrough_active());
    controller.set_viewport_focused(false);
    assert!(!controller.is_pie_viewport_passthrough_active());

    let summary = controller
        .exit_pie(&mut editing_app, play_app, &inspector, &spawner, &mut [])
        .expect("exit PIE");
    assert!(summary.report.is_zero_leak());
    assert_eq!(controller.host_profile(), HostProfile::DesktopApp);
    assert_eq!(controller.host_capabilities(), expected_caps);
    assert!(!controller.is_pie_passthrough_enabled());
    assert!(!controller.is_pie_viewport_passthrough_active());
    assert!(!controller.shell().viewport.focus_scope().input_passthrough);
}

#[test]
fn editor_pie_viewport_focus_enter_and_leave_switches_bare_surface_and_desktop_rules() {
    let inspector = InspectorComponentRegistry::new();
    let spawner = ComponentRegistry::new();
    let mut editing_app = EngineApp::new();

    let desktop_caps = HostCapabilities::desktop_app();
    let mut rt =
        AppRuntime::with_host_capabilities(EditorPieHostApp, Vec2::new(880.0, 520.0), desktop_caps);
    let _ = rt.frame(0.016);

    let panel_btn_rect = rt.widget_rect(PANEL_BTN_KEY).expect("panel button rect");
    let panel_text_rect = rt.widget_rect(PANEL_TEXT_KEY).expect("panel text rect");
    let vp_surface_rect = rt.widget_rect(VP_HUD_TEXT_KEY).expect("vp surface rect");
    let vp_input_rect = rt.widget_rect(VP_INPUT_KEY).expect("vp input rect");
    let vp_selectable_rect = rt
        .widget_rect(VP_SELECTABLE_KEY)
        .expect("vp selectable rect");

    let ctrl = Modifiers {
        ctrl: true,
        ..Modifiers::default()
    };

    let play_app = rt
        .state_mut()
        .controller
        .enter_pie(&editing_app, &inspector, &spawner, &mut [])
        .expect("enter PIE");
    assert_eq!(
        rt.state().controller.host_profile(),
        HostProfile::DesktopApp
    );
    assert_eq!(rt.state().controller.host_capabilities(), desktop_caps);
    assert_eq!(*rt.host_capabilities(), desktop_caps);

    rt.invalidate();
    let _ = rt.frame(0.016);

    click_at(&mut rt, vp_surface_rect.center(), PointerButton::Left);
    rt.set_modifiers(ctrl);
    let wheels_before = rt.state().received_wheels;
    let (_, vp_wheel_consumed) = rt.wheel_consumed(vp_surface_rect.center(), Vec2::new(0.0, 1.0));
    assert!(!vp_wheel_consumed);
    assert!((rt.context().ui_scale() - 1.0).abs() < f32::EPSILON);
    assert_eq!(rt.state().received_wheels, wheels_before + 1);
    rt.set_modifiers(Modifiers::default());

    click_at(&mut rt, vp_surface_rect.center(), PointerButton::Right);
    assert!(
        rt.builtin_text_context_menu_item_rect(0).is_none(),
        "Non-editable surface inside PIE passthrough scope must not open desktop text menu"
    );

    click_at(&mut rt, vp_selectable_rect.center(), PointerButton::Right);
    assert!(
        rt.builtin_text_context_menu_item_rect(1).is_some(),
        "Explicit SelectableText inside PIE passthrough scope must retain Copy/Select All"
    );
    click_at(&mut rt, Vec2::new(4.0, 4.0), PointerButton::Left);

    click_at(&mut rt, vp_input_rect.center(), PointerButton::Right);
    assert!(
        rt.builtin_text_context_menu_item_rect(3).is_some(),
        "Explicit TextInput inside PIE passthrough scope must keep edit context menu"
    );
    click_at(&mut rt, Vec2::new(4.0, 4.0), PointerButton::Left);

    click_at(&mut rt, panel_text_rect.center(), PointerButton::Right);
    assert!(
        rt.builtin_text_context_menu_item_rect(0).is_some(),
        "Editor panel must keep desktop context menu while PIE is running"
    );
    click_at(&mut rt, Vec2::new(4.0, 4.0), PointerButton::Left);

    rt.pointer_move(panel_btn_rect.center());
    rt.set_modifiers(ctrl);
    let (_, panel_wheel_consumed) = rt.wheel_consumed(panel_btn_rect.center(), Vec2::new(0.0, 1.0));
    assert!(panel_wheel_consumed);
    assert!(rt.context().ui_scale() > 1.0);
    rt.context_mut().set_ui_scale(1.0);
    rt.set_modifiers(Modifiers::default());
    let _ = rt.frame(0.016);

    let summary = rt
        .state_mut()
        .controller
        .exit_pie(&mut editing_app, play_app, &inspector, &spawner, &mut [])
        .expect("exit PIE");
    assert!(summary.report.is_zero_leak());
    assert_eq!(*rt.host_capabilities(), desktop_caps);
    assert_eq!(
        rt.state().controller.host_profile(),
        HostProfile::DesktopApp
    );

    rt.invalidate();
    let _ = rt.frame(0.016);
    rt.pointer_move(vp_surface_rect.center());
    rt.set_modifiers(ctrl);
    let (_, post_pie_wheel_consumed) =
        rt.wheel_consumed(vp_surface_rect.center(), Vec2::new(0.0, 1.0));
    assert!(
        post_pie_wheel_consumed,
        "After exiting PIE, viewport scope must restore DesktopApp zoom rules"
    );
    assert!(rt.context().ui_scale() > 1.0);
}

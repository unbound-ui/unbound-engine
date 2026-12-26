//! `ViewportPassthroughScope` 与 `ViewportInputArbiter` 协同及 `DesktopApp` 局部输入直通集成测试。

use unbound_app::prelude::{Dim, RawNodeDesc, TextStyle};
use unbound_app::{
    AppContext, AppEvent, AppKey, AppRuntime, Application, CommandId, DirtyFlags, EventOutcome,
    FocusScope, HostCapabilities, HostProfile, Modifiers, PointerButton, ScopeId, ViewBuilder,
    builtin_commands,
};
use unbound_engine_ui::ViewportPassthroughScope;
use unbound_ui::math::{Rect, Vec2};
use unbound_widgets::{
    ButtonDesc, CustomViewportDesc, HitTest, SelectableTextDesc, TextInputDesc, ViewportId,
    ViewportInputArbiter, ViewportOverlayRegion, ViewportPointerAction, ViewportPointerOutcome,
    ViewportWheelOutcome,
};

const ROOT_KEY: u64 = 0x0213_0001;
const PANEL_SCOPE_KEY: u64 = 0x0213_0010;
const PANEL_CONTAINER_KEY: u64 = 0x0213_0011;
const PANEL_TEXT_KEY: u64 = 0x0213_0012;
const PANEL_BUTTON_KEY: u64 = 0x0213_0013;
const VIEWPORT_CONTAINER_KEY: u64 = 0x0213_0020;
const VIEWPORT_HUD_TEXT_KEY: u64 = 0x0213_0021;
const VIEWPORT_CHAT_INPUT_KEY: u64 = 0x0213_0022;
const VIEWPORT_LOG_SELECTABLE_KEY: u64 = 0x0213_0023;

#[derive(Default)]
struct EditorPieAppState {
    passthrough: Option<ViewportPassthroughScope>,
    received_keys: Vec<(AppKey, Modifiers)>,
    received_commands: Vec<CommandId>,
    received_wheels: u32,
    chat_text: String,
}

struct EditorPieDemoApp;

impl Application for EditorPieDemoApp {
    type State = EditorPieAppState;

    fn init(&mut self, _ctx: &mut AppContext) -> Self::State {
        EditorPieAppState {
            passthrough: Some(ViewportPassthroughScope::from_viewport_id(ViewportId::new(
                7,
            ))),
            chat_text: "pie chat input".to_owned(),
            ..Default::default()
        }
    }

    fn reduce(
        &mut self,
        state: &mut Self::State,
        event: AppEvent,
        _ctx: &mut AppContext,
    ) -> EventOutcome {
        match event {
            AppEvent::Key {
                key,
                pressed: true,
                modifiers,
            } => {
                state.received_keys.push((key, modifiers));
                EventOutcome::default()
            }
            AppEvent::Command { id, .. } => {
                state.received_commands.push(id);
                EventOutcome::stopping(DirtyFlags::NONE)
            }
            AppEvent::Wheel { .. } => {
                state.received_wheels += 1;
                EventOutcome::default()
            }
            _ => EventOutcome::default(),
        }
    }

    fn view(&mut self, state: &Self::State, view: &mut ViewBuilder<'_>) {
        let passthrough = state
            .passthrough
            .unwrap_or_else(|| ViewportPassthroughScope::from_viewport_id(ViewportId::new(7)));
        view.container(
            ROOT_KEY,
            RawNodeDesc::container()
                .row()
                .gap(20.0)
                .width(Dim::px(860.0))
                .height(Dim::px(500.0)),
            move |root| {
                // 左侧编辑器面板：维持常规 DesktopApp 桌面交互。
                root.focus_scope(
                    FocusScope::new(ScopeId::from_raw(PANEL_SCOPE_KEY)).with_landmark(true),
                    |panel| {
                        panel.container(
                            PANEL_CONTAINER_KEY,
                            RawNodeDesc::container()
                                .column()
                                .gap(12.0)
                                .width(Dim::px(360.0))
                                .height(Dim::px(480.0)),
                            |col| {
                                col.text(
                                    PANEL_TEXT_KEY,
                                    "Inspector property text",
                                    TextStyle::default(),
                                );
                                col.button(
                                    PANEL_BUTTON_KEY,
                                    ButtonDesc::new(
                                        Rect::new(0.0, 0.0, 160.0, 36.0),
                                        "Hierarchy Item",
                                    ),
                                );
                            },
                        );
                    },
                );

                // 右侧 PIE 视口节点：通过 ViewportPassthroughScope 挂载局部输入直通域。
                passthrough.mount_view_scope(root, |vp| {
                    vp.container(
                        VIEWPORT_CONTAINER_KEY,
                        RawNodeDesc::container()
                            .column()
                            .gap(12.0)
                            .width(Dim::px(440.0))
                            .height(Dim::px(480.0)),
                        |col| {
                            col.text(
                                VIEWPORT_HUD_TEXT_KEY,
                                "PIE HUD Health 100",
                                TextStyle::default(),
                            );
                            col.text_input(
                                VIEWPORT_CHAT_INPUT_KEY,
                                TextInputDesc::new(Rect::new(0.0, 0.0, 300.0, 36.0))
                                    .with_value(state.chat_text.clone()),
                            );
                            col.selectable_text(
                                VIEWPORT_LOG_SELECTABLE_KEY,
                                SelectableTextDesc::new(
                                    Rect::new(0.0, 0.0, 300.0, 40.0),
                                    "PIE selectable combat log",
                                ),
                            );
                        },
                    );
                });
            },
        );
    }
}

fn click_at<A: Application>(rt: &mut AppRuntime<A>, pos: Vec2, button: PointerButton) {
    rt.pointer_move(pos);
    rt.pointer_down(pos, button);
    rt.pointer_up(pos, button);
    let _ = rt.frame(0.016);
}

#[test]
fn viewport_passthrough_scope_coordinates_with_viewport_input_arbiter() {
    let viewport_id = ViewportId::new(42);
    let viewport_rect = Rect::new(260.0, 0.0, 760.0, 540.0);
    let desc = CustomViewportDesc::new(viewport_id)
        .with_hit_test(HitTest::Hit)
        .with_consume_wheel(true);
    let overlays = [
        ViewportOverlayRegion::ignore(100, viewport_rect, 10),
        ViewportOverlayRegion::new(201, Rect::new(280.0, 20.0, 120.0, 36.0), 20),
    ];

    let mut arbiter = ViewportInputArbiter::new();
    let mut scope = ViewportPassthroughScope::from_viewport_id(viewport_id);

    // 默认未进入 PIE：即使指针命中视口，直通域标记也不应激活。
    assert!(!scope.is_enabled());
    assert!(!scope.focus_scope().input_passthrough);
    let hit = arbiter.route_pointer(
        Vec2::new(500.0, 260.0),
        ViewportPointerAction::Press,
        viewport_rect,
        &desc,
        &overlays,
    );
    assert_eq!(hit, ViewportPointerOutcome::DeliveredToViewport);
    assert!(!scope.sync_from_pointer_outcome(ViewportPointerAction::Press, hit));

    // 进入 PIE：启用局部直通域标记，视口内点击激活 BareSurface 直通。
    scope.set_enabled(true);
    assert!(scope.focus_scope().input_passthrough);
    let press_in_vp = arbiter.route_pointer(
        Vec2::new(500.0, 260.0),
        ViewportPointerAction::Press,
        viewport_rect,
        &desc,
        &overlays,
    );
    assert_eq!(press_in_vp, ViewportPointerOutcome::DeliveredToViewport);
    assert!(scope.sync_from_pointer_outcome(ViewportPointerAction::Press, press_in_vp));
    assert!(scope.is_viewport_focused());
    assert!(scope.is_pointer_in_viewport());

    let release_in_vp = arbiter.route_pointer(
        Vec2::new(500.0, 260.0),
        ViewportPointerAction::Release,
        viewport_rect,
        &desc,
        &overlays,
    );
    assert!(scope.sync_from_pointer_outcome(ViewportPointerAction::Release, release_in_vp));

    // 点击遮挡覆盖层（如编辑器工具栏按钮）：视口失焦且直通退让。
    let press_overlay = arbiter.route_pointer(
        Vec2::new(300.0, 36.0),
        ViewportPointerAction::Press,
        viewport_rect,
        &desc,
        &overlays,
    );
    assert_eq!(
        press_overlay,
        ViewportPointerOutcome::SwallowedByOverlay { overlay_node: 201 }
    );
    assert!(!scope.sync_from_pointer_outcome(ViewportPointerAction::Press, press_overlay));
    assert!(!scope.is_viewport_focused());
    assert!(!scope.is_pointer_in_viewport());

    // 释放覆盖层按下锁定。
    let _ = arbiter.route_pointer(
        Vec2::new(300.0, 36.0),
        ViewportPointerAction::Release,
        viewport_rect,
        &desc,
        &overlays,
    );

    // 滚轮落入视口激活直通，移出视口立即恢复桌面态。
    let wheel_in = arbiter.route_wheel(Vec2::new(600.0, 300.0), viewport_rect, &desc, &overlays);
    assert_eq!(
        wheel_in,
        ViewportWheelOutcome::DeliveredToViewport { consumed: true }
    );
    assert!(scope.sync_from_wheel_outcome(wheel_in));

    let wheel_out = arbiter.route_wheel(Vec2::new(40.0, 100.0), viewport_rect, &desc, &overlays);
    assert_eq!(wheel_out, ViewportWheelOutcome::Ignored);
    assert!(!scope.sync_from_wheel_outcome(wheel_out));

    // 退出 PIE：重置状态并清零所有瞬态焦点与指针标志。
    scope.reset_pie_state();
    assert!(!scope.is_enabled());
    assert!(!scope.is_passthrough_active());
    assert!(!scope.focus_scope().input_passthrough);
}

#[test]
fn desktop_app_pie_viewport_passthrough_isolates_gameplay_and_restores_editor_panels() {
    let desktop_caps = HostCapabilities::from_profile(HostProfile::DesktopApp);
    let mut rt =
        AppRuntime::with_host_capabilities(EditorPieDemoApp, Vec2::new(880.0, 520.0), desktop_caps);
    let _ = rt.frame(0.016);

    let panel_text_rect = rt.widget_rect(PANEL_TEXT_KEY).expect("panel text rect");
    let panel_btn_rect = rt.widget_rect(PANEL_BUTTON_KEY).expect("panel button rect");
    let vp_text_rect = rt
        .widget_rect(VIEWPORT_HUD_TEXT_KEY)
        .expect("viewport hud text rect");
    let vp_input_rect = rt
        .widget_rect(VIEWPORT_CHAT_INPUT_KEY)
        .expect("viewport chat input rect");
    let vp_selectable_rect = rt
        .widget_rect(VIEWPORT_LOG_SELECTABLE_KEY)
        .expect("viewport selectable rect");

    let ctrl = Modifiers {
        ctrl: true,
        ..Modifiers::default()
    };
    let ctrl_shift = Modifiers {
        ctrl: true,
        shift: true,
        ..Modifiers::default()
    };

    // 1. 进入 PIE 前（编辑态）：视口区域尚未启用直通，整窗保持 DesktopApp 能力。
    assert_eq!(*rt.host_capabilities(), desktop_caps);
    click_at(&mut rt, vp_text_rect.center(), PointerButton::Right);
    assert!(
        rt.builtin_text_context_menu_item_rect(0).is_some(),
        "Before PIE, viewport plain text follows DesktopApp rules"
    );
    let _ = rt.key_with_repeat_consumed(AppKey::Escape, true, Modifiers::default(), false);
    let _ = rt.frame(0.016);

    // 2. 进入 PIE：仅切换视口节点的局部输入直通域标记，不修改整窗 HostCapabilities。
    if let Some(scope) = rt.state_mut().passthrough.as_mut() {
        scope.set_enabled(true);
    }
    rt.invalidate();
    let _ = rt.frame(0.016);
    assert_eq!(
        *rt.host_capabilities(),
        desktop_caps,
        "Entering PIE must never mutate window-level DesktopApp HostCapabilities"
    );

    // 2a. 焦点与指针落入 PIE 视口：自动套用 BareSurface 输入放行规则。
    click_at(&mut rt, vp_text_rect.center(), PointerButton::Left);
    assert!(rt.context().focused_raw().is_none());

    click_at(&mut rt, vp_text_rect.center(), PointerButton::Right);
    assert!(
        rt.builtin_text_context_menu_item_rect(0).is_none(),
        "PIE viewport plain HUD text must block desktop right-click copy fallback"
    );

    // 视口内显式可编辑输入控件与可选文本保留编辑/复制右键菜单。
    click_at(&mut rt, vp_input_rect.center(), PointerButton::Right);
    assert!(
        rt.builtin_text_context_menu_item_rect(3).is_some(),
        "PIE viewport editable text input must retain Cut/Copy/Paste/Select All"
    );
    let _ = rt.key_with_repeat_consumed(AppKey::Escape, true, Modifiers::default(), false);
    let _ = rt.frame(0.016);

    click_at(&mut rt, vp_selectable_rect.center(), PointerButton::Right);
    assert!(
        rt.builtin_text_context_menu_item_rect(1).is_some(),
        "PIE viewport selectable text must retain Copy/Select All"
    );
    let _ = rt.key_with_repeat_consumed(AppKey::Escape, true, Modifiers::default(), false);
    let _ = rt.frame(0.016);

    // 视口内 Ctrl+滚轮不缩放 UI，直接透传给游戏。
    click_at(&mut rt, vp_text_rect.center(), PointerButton::Left);
    rt.set_modifiers(ctrl);
    let wheels_before = rt.state().received_wheels;
    let (_, vp_wheel_consumed) = rt.wheel_consumed(vp_text_rect.center(), Vec2::new(0.0, 1.0));
    assert!(
        !vp_wheel_consumed,
        "Ctrl+Wheel inside PIE viewport must pass through without zooming UI"
    );
    assert!((rt.context().ui_scale() - 1.0).abs() < f32::EPSILON);
    assert_eq!(rt.state().received_wheels, wheels_before + 1);
    rt.set_modifiers(Modifiers::default());

    // 视口内桌面快捷键（Ctrl+Shift+P / Ctrl+= / F6 / Tab）全部透传给游戏。
    rt.state_mut().received_commands.clear();
    rt.state_mut().received_keys.clear();
    for (key, mods) in [
        (AppKey::Character('p'), ctrl_shift),
        (AppKey::Character('='), ctrl),
        (AppKey::F(6), Modifiers::default()),
        (AppKey::Tab, Modifiers::default()),
    ] {
        let (_, consumed) = rt.key_with_repeat_consumed(key, true, mods, false);
        assert!(
            !consumed,
            "Desktop shortcut {key:?} must pass through inside PIE viewport"
        );
    }
    assert!(rt.state().received_commands.is_empty());
    assert_eq!(rt.state().received_keys.len(), 4);

    // 2b. PIE 仍在运行，焦点与指针离开视口回到外围编辑器面板：桌面交互立即无损恢复。
    click_at(&mut rt, panel_text_rect.center(), PointerButton::Right);
    assert!(
        rt.builtin_text_context_menu_item_rect(0).is_some(),
        "Outside editor panel must retain desktop right-click copy menu during PIE"
    );
    let _ = rt.key_with_repeat_consumed(AppKey::Escape, true, Modifiers::default(), false);
    let _ = rt.frame(0.016);

    rt.pointer_move(panel_btn_rect.center());
    rt.set_modifiers(ctrl);
    let (_, panel_wheel_consumed) = rt.wheel_consumed(panel_btn_rect.center(), Vec2::new(0.0, 1.0));
    assert!(panel_wheel_consumed);
    assert!(rt.context().ui_scale() > 1.0);
    rt.context_mut().set_ui_scale(1.0);
    rt.set_modifiers(Modifiers::default());
    let _ = rt.frame(0.016);

    click_at(&mut rt, panel_btn_rect.center(), PointerButton::Left);
    rt.state_mut().received_commands.clear();
    let (_, palette_consumed) =
        rt.key_with_repeat_consumed(AppKey::Character('p'), true, ctrl_shift, false);
    assert!(palette_consumed);
    assert_eq!(
        rt.state().received_commands,
        vec![CommandId::new(builtin_commands::PALETTE_TOGGLE)]
    );
    let (_, zoom_consumed) = rt.key_with_repeat_consumed(AppKey::Character('='), true, ctrl, false);
    assert!(zoom_consumed);
    assert!(
        rt.state()
            .received_commands
            .contains(&CommandId::new(builtin_commands::VIEW_ZOOM_IN))
    );

    // 3. 退出 PIE：关闭视口局部直通域，整窗 HostCapabilities 保持 DesktopApp 不变。
    if let Some(scope) = rt.state_mut().passthrough.as_mut() {
        scope.reset_pie_state();
    }
    rt.invalidate();
    let _ = rt.frame(0.016);
    assert_eq!(*rt.host_capabilities(), desktop_caps);
    click_at(&mut rt, vp_text_rect.center(), PointerButton::Right);
    assert!(
        rt.builtin_text_context_menu_item_rect(0).is_some(),
        "After exiting PIE, viewport reverts to DesktopApp rules"
    );
}

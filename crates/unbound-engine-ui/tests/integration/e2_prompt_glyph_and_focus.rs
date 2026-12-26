use unbound_app::{FocusCause, FocusId, FocusTrapLevel, NavAction, ScopeId};
use unbound_engine_core::Vec2;
use unbound_engine_ui::{
    ActivePromptGlyphState, DEFAULT_FALLBACK_GLYPH_ICON_ID, FrameInputSignals, PromptGlyphIconKind,
    PromptGlyphResolutionKind, PromptGlyphSlot, PromptGlyphSpec, PromptGlyphStyleTable,
    ScreenDescriptor, ScreenId, SpatialFocusNeighbors, SpatialFocusNode, UiAbstractAction,
    UiActionFrame, UiInputArbiter, UiInputSourceKind, UiNavBridge, UiRuntime, UiScreenStack,
};

#[test]
fn prompt_glyph_resolves_across_all_input_sources_and_canonical_aliases() {
    let mut state = ActivePromptGlyphState::new();
    assert_eq!(state.active_source(), UiInputSourceKind::KeyboardMouse);
    assert_eq!(state.revision(), 0);

    state.upsert_slot(
        PromptGlyphSlot::new("confirm_btn", "ui.confirm")
            .with_prompt_text("Confirm")
            .with_order(10),
    );
    state.upsert_slot(
        PromptGlyphSlot::new("cancel_btn", "ui.cancel")
            .with_prompt_text("Back")
            .with_order(20),
    );
    assert_eq!(state.slot_count(), 2);
    let rev_after_slots = state.revision();
    assert!(rev_after_slots >= 2);

    let expectations = [
        (
            UiInputSourceKind::KeyboardMouse,
            "glyph.kb.enter",
            "Enter",
            "Enter key",
            PromptGlyphResolutionKind::Exact,
        ),
        (
            UiInputSourceKind::Xbox,
            "glyph.xbox.a",
            "A",
            "Xbox A button",
            PromptGlyphResolutionKind::Exact,
        ),
        (
            UiInputSourceKind::PlayStation,
            "glyph.ps.cross",
            "Cross",
            "PlayStation Cross button",
            PromptGlyphResolutionKind::Exact,
        ),
        (
            UiInputSourceKind::Nintendo,
            "glyph.nintendo.a",
            "A",
            "Nintendo A button",
            PromptGlyphResolutionKind::Exact,
        ),
        (
            UiInputSourceKind::Touch,
            "glyph.touch.tap",
            "Tap",
            "Tap to confirm",
            PromptGlyphResolutionKind::Exact,
        ),
        (
            UiInputSourceKind::GenericGamepad,
            "glyph.gamepad.south",
            "South",
            "Gamepad South button",
            PromptGlyphResolutionKind::Exact,
        ),
    ];

    for (source, icon_id, label, a11y, resolution) in expectations {
        let prev_rev = state.revision();
        let changed = state.set_active_source(source);
        if source != UiInputSourceKind::KeyboardMouse {
            assert!(changed);
            assert_eq!(state.revision(), prev_rev + 1);
        }
        assert!(!state.set_active_source(source));

        let resolved = state.resolve_slot("confirm_btn").expect("confirm slot");
        assert_eq!(resolved.icon_id, icon_id);
        assert_eq!(resolved.label, label);
        assert_eq!(resolved.accessible_label, a11y);
        assert_eq!(resolved.resolution, resolution);
        assert_eq!(resolved.full_accessible_text(), format!("Confirm ({a11y})"));
    }

    // Legacy Keyboard/Mouse/Gamepad sources resolve deterministically via canonical family
    let kb_resolved = state.resolve_action_for_source("ui.confirm", UiInputSourceKind::Keyboard);
    assert_eq!(kb_resolved.icon_id, "glyph.kb.enter");
    assert_eq!(
        kb_resolved.resolution,
        PromptGlyphResolutionKind::CanonicalFamily
    );
    assert_eq!(
        kb_resolved.resolved_source,
        UiInputSourceKind::KeyboardMouse
    );

    let pad_resolved = state.resolve_action_for_source("ui.confirm", UiInputSourceKind::Gamepad);
    assert_eq!(pad_resolved.icon_id, "glyph.gamepad.south");
    assert_eq!(
        pad_resolved.resolution,
        PromptGlyphResolutionKind::CanonicalFamily
    );
    assert_eq!(
        pad_resolved.resolved_source,
        UiInputSourceKind::GenericGamepad
    );
}

#[test]
fn prompt_glyph_missing_mappings_degrade_gracefully_without_panics() {
    let mut table = PromptGlyphStyleTable::new();
    table.register(
        "gameplay.interact",
        UiInputSourceKind::GenericGamepad,
        PromptGlyphSpec::new("glyph.gamepad.west", "West", "Gamepad West button")
            .with_icon_kind(PromptGlyphIconKind::FaceButton),
    );
    table.register(
        "gameplay.interact",
        UiInputSourceKind::KeyboardMouse,
        PromptGlyphSpec::new("glyph.kb.f", "F", "F key")
            .with_icon_kind(PromptGlyphIconKind::KeyCap),
    );

    let mut state = ActivePromptGlyphState::with_style_table(table);

    // Xbox missing exact binding -> GenericGamepadFallback
    state.set_active_source(UiInputSourceKind::Xbox);
    let xbox_interact = state.resolve_action("gameplay.interact");
    assert_eq!(
        xbox_interact.resolution,
        PromptGlyphResolutionKind::GenericGamepadFallback
    );
    assert_eq!(xbox_interact.icon_id, "glyph.gamepad.west");
    assert_eq!(xbox_interact.label, "West");

    // Touch missing exact binding -> KeyboardMouseFallback
    state.set_active_source(UiInputSourceKind::Touch);
    let touch_interact = state.resolve_action("gameplay.interact");
    assert_eq!(
        touch_interact.resolution,
        PromptGlyphResolutionKind::KeyboardMouseFallback
    );
    assert_eq!(touch_interact.icon_id, "glyph.kb.f");

    // Unregistered action -> ActionNameFallback using slot fallback_label and accessible_hint
    state.upsert_slot(
        PromptGlyphSlot::new("custom_slot", "gameplay.unmapped_skill")
            .with_prompt_text("Special")
            .with_fallback_label("Skill")
            .with_accessible_hint("Activate special skill"),
    );
    let degraded = state.resolve_slot("custom_slot").expect("custom slot");
    assert_eq!(
        degraded.resolution,
        PromptGlyphResolutionKind::ActionNameFallback
    );
    assert_eq!(degraded.icon_id, DEFAULT_FALLBACK_GLYPH_ICON_ID);
    assert_eq!(degraded.label, "Skill");
    assert_eq!(degraded.accessible_label, "Activate special skill");
    assert_eq!(
        degraded.full_accessible_text(),
        "Special (Activate special skill)"
    );
    assert_eq!(degraded.icon_kind, PromptGlyphIconKind::TextPill);

    // Empty action name with no fallback label degrades to "Unbound"
    let empty = state.resolve_action("   ");
    assert_eq!(
        empty.resolution,
        PromptGlyphResolutionKind::ActionNameFallback
    );
    assert_eq!(empty.label, "Unbound");
    assert!(!empty.accessible_label.is_empty());
}

#[test]
fn prompt_glyph_visible_slot_ordering_and_runtime_pie_snapshot_restore() {
    let mut ui = UiRuntime::new();
    ui.sync_prompt_glyph_source(UiInputSourceKind::PlayStation);
    assert_eq!(ui.stack.input_source(), UiInputSourceKind::PlayStation);
    assert_eq!(
        ui.prompt_glyphs.active_source(),
        UiInputSourceKind::PlayStation
    );

    ui.prompt_glyphs.upsert_slot(
        PromptGlyphSlot::new("b_cancel", "ui.cancel")
            .with_prompt_text("Cancel")
            .with_order(20),
    );
    ui.prompt_glyphs.upsert_slot(
        PromptGlyphSlot::new("a_confirm", "ui.confirm")
            .with_prompt_text("Confirm")
            .with_order(10),
    );
    ui.prompt_glyphs.upsert_slot(
        PromptGlyphSlot::new("hidden_slot", "ui.pause")
            .with_visible(false)
            .with_order(0),
    );
    ui.prompt_glyphs.upsert_slot(
        PromptGlyphSlot::new("disabled_slot", "ui.tab_next")
            .with_enabled(false)
            .with_order(10),
    );

    let visible = ui.prompt_glyphs.resolve_visible_slots();
    assert_eq!(visible.len(), 3);
    // Sorted by (order, slot_id): (10, "a_confirm"), (10, "disabled_slot"), (20, "b_cancel")
    assert_eq!(visible[0].0, "a_confirm");
    assert_eq!(visible[0].1.label, "Cross");
    assert!(visible[0].1.enabled);
    assert_eq!(visible[1].0, "disabled_slot");
    assert!(!visible[1].1.enabled);
    assert_eq!(visible[2].0, "b_cancel");
    assert_eq!(visible[2].1.label, "Circle");

    let baseline_hash = ui.state_hash();
    let pie_snap = ui.enter_pie();
    assert_eq!(ui.prompt_glyphs.slot_count(), 0);
    assert_eq!(
        ui.prompt_glyphs.active_source(),
        UiInputSourceKind::KeyboardMouse
    );

    ui.sync_prompt_glyph_source(UiInputSourceKind::Nintendo);
    ui.prompt_glyphs
        .upsert_slot(PromptGlyphSlot::new("pie_only", "ui.pause"));
    assert_eq!(ui.prompt_glyphs.slot_count(), 1);

    ui.exit_pie(&pie_snap);
    assert_eq!(ui.state_hash(), baseline_hash);
    assert_eq!(
        ui.prompt_glyphs.active_source(),
        UiInputSourceKind::PlayStation
    );
    assert_eq!(ui.prompt_glyphs.slot_count(), 4);
}

#[test]
fn focus_navigation_wrap_around_disabled_skip_and_popup_filtered_fallback() {
    let mut stack = UiScreenStack::new();
    let bridge = UiNavBridge::new().with_wrap_around(true);

    let f_left = FocusId::new(10);
    let f_mid_disabled = FocusId::new(11);
    let f_right = FocusId::new(12);
    let f_bottom = FocusId::new(13);

    let pop_1 = FocusId::new(50);
    let pop_2 = FocusId::new(51);

    let mut nodes = vec![
        SpatialFocusNode::new(f_left, [0.0, 0.0, 100.0, 40.0]),
        SpatialFocusNode::new(f_mid_disabled, [140.0, 0.0, 100.0, 40.0]).with_enabled(false),
        SpatialFocusNode::new(f_right, [280.0, 0.0, 100.0, 40.0]),
        SpatialFocusNode::new(f_bottom, [0.0, 120.0, 100.0, 40.0]),
        SpatialFocusNode::new(pop_1, [40.0, 40.0, 80.0, 32.0]).with_enabled(false),
        SpatialFocusNode::new(pop_2, [40.0, 90.0, 80.0, 32.0]),
    ];

    let menu_id = ScreenId::from_name("main_menu");
    let popup_id = ScreenId::from_name("quick_popup");

    let is_eligible_initial = |id: FocusId| {
        nodes
            .iter()
            .find(|n| n.id == id)
            .is_some_and(SpatialFocusNode::is_focusable)
    };

    // Push menu with desired target = disabled mid node -> push_filtered skips to first eligible (f_left)
    let initial = stack.push_filtered(
        ScreenDescriptor::screen(
            menu_id,
            ScopeId::from_raw(1),
            false,
            Some(f_mid_disabled),
            vec![f_left, f_mid_disabled, f_right, f_bottom],
        ),
        is_eligible_initial,
    );
    assert_eq!(initial, Some(f_left));

    // Preserve specific gamepad brand across directional navigation
    stack.set_input_source(UiInputSourceKind::Xbox);
    assert!(stack.focus_ring_visible());

    // Right skips disabled f_mid_disabled -> f_right
    assert_eq!(
        bridge.apply_nav_action(NavAction::Right, &nodes, &mut stack),
        Some(f_right)
    );
    assert_eq!(stack.input_source(), UiInputSourceKind::Xbox);

    // Right again wraps around row -> f_left
    assert_eq!(
        bridge.apply_nav_action(NavAction::Right, &nodes, &mut stack),
        Some(f_left)
    );
    // Left wraps around row -> f_right
    assert_eq!(
        bridge.apply_nav_action(NavAction::Left, &nodes, &mut stack),
        Some(f_right)
    );

    // Push popup whose desired target pop_1 is disabled -> skips to pop_2
    let popup_focus = stack.push_filtered(
        ScreenDescriptor::popup(
            popup_id,
            ScopeId::from_raw(2),
            Some(pop_1),
            vec![pop_1, pop_2],
        ),
        is_eligible_initial,
    );
    assert_eq!(popup_focus, Some(pop_2));
    assert_eq!(stack.trap_depth(), 2);

    // Focus trap prevents escaping to underlying menu
    assert!(!stack.set_focus(f_left, FocusCause::Gamepad));
    assert_eq!(stack.active_focus(), Some(pop_2));

    // Disable the underlying screen's prior focused node (f_right) while popup is open
    if let Some(node) = nodes.iter_mut().find(|n| n.id == f_right) {
        node.enabled = false;
    }

    // Dismiss popup with eligibility filter -> falls back from disabled f_right to eligible f_left
    let dismissed = stack.dismiss_light_popups_filtered(|id| {
        nodes
            .iter()
            .find(|n| n.id == id)
            .is_some_and(SpatialFocusNode::is_focusable)
    });
    assert_eq!(dismissed, 1);
    assert_eq!(stack.active_focus(), Some(f_left));
    assert_eq!(stack.input_source(), UiInputSourceKind::Xbox);

    // Disable ALL nodes on menu -> Home / End clear stale active focus cleanly
    for node in &mut nodes {
        node.enabled = false;
    }
    assert_eq!(
        bridge.apply_nav_action(NavAction::Home, &nodes, &mut stack),
        None
    );
    assert_eq!(stack.active_focus(), None);
    assert!(!stack.focus_ring_visible());

    assert_eq!(
        bridge.apply_nav_action(NavAction::End, &nodes, &mut stack),
        None
    );
    assert_eq!(stack.active_focus(), None);
}

#[test]
fn arbiter_preserves_specific_gamepad_brand_on_hysteresis() {
    let arbiter = UiInputArbiter::new();

    assert_eq!(
        arbiter.resolve_input_source(
            UiInputSourceKind::PlayStation,
            FrameInputSignals {
                gamepad_discrete: true,
                keyboard_discrete: true,
                ..Default::default()
            }
        ),
        UiInputSourceKind::PlayStation
    );
    assert_eq!(
        arbiter.resolve_input_source(
            UiInputSourceKind::Nintendo,
            FrameInputSignals {
                gamepad_axis_active: true,
                pointer_moved: true,
                ..Default::default()
            }
        ),
        UiInputSourceKind::Nintendo
    );
}

#[test]
fn prompt_glyph_and_focus_navigation_dual_run_bit_exact_determinism() {
    let run_scenario = |reverse_slots: bool| -> (u64, u64, u64) {
        let mut ui = UiRuntime::new();
        ui.nav_bridge.set_wrap_around(true);

        let mut slots = vec![
            PromptGlyphSlot::new("slot_confirm", "ui.confirm")
                .with_prompt_text("Accept")
                .with_order(1),
            PromptGlyphSlot::new("slot_cancel", "ui.cancel")
                .with_prompt_text("Back")
                .with_order(2),
            PromptGlyphSlot::new("slot_custom", "game.dash")
                .with_prompt_text("Dash")
                .with_fallback_label("Shift")
                .with_order(3),
        ];
        if reverse_slots {
            slots.reverse();
        }
        for slot in slots {
            ui.prompt_glyphs.upsert_slot(slot);
        }

        let n1 = FocusId::new(1);
        let n2 = FocusId::new(2);
        let n3 = FocusId::new(3);
        let nodes = vec![
            SpatialFocusNode::new(n1, [0.0, 0.0, 80.0, 40.0]).with_neighbors(
                SpatialFocusNeighbors {
                    right: Some(n2),
                    ..Default::default()
                },
            ),
            SpatialFocusNode::new(n2, [120.0, 0.0, 80.0, 40.0]).with_enabled(false),
            SpatialFocusNode::new(n3, [240.0, 0.0, 80.0, 40.0]),
        ];

        let _ = ui.stack.push(ScreenDescriptor::modal(
            ScreenId::from_name("det_modal"),
            ScopeId::from_raw(77),
            true,
            Some(n1),
            vec![n1, n2, n3],
        ));

        ui.sync_prompt_glyph_source(UiInputSourceKind::Xbox);
        let frame = UiActionFrame {
            source: UiInputSourceKind::Xbox,
            triggered_actions: vec![UiAbstractAction::Right, UiAbstractAction::TabNext],
            nav_stick: Vec2::new(0.9, 0.0),
            scroll_stick: Vec2::new(0.0, 0.4),
        };
        let events = ui.nav_bridge.translate_frame(&frame, &mut ui.stack);
        for ev in events {
            let _ = ui
                .nav_bridge
                .apply_semantic_event(ev, &nodes, &mut ui.stack);
        }

        let focus_snap = ui.nav_bridge.capture_focus_snapshot(&ui.stack);
        assert_eq!(focus_snap.focus.trap_level, Some(FocusTrapLevel::Modal));
        assert_eq!(focus_snap.focus.input_source, UiInputSourceKind::Xbox);

        let visible = ui.prompt_glyphs.resolve_visible_slots();
        let glyph_hash = visible
            .iter()
            .fold(0u64, |acc, (_, g)| acc.wrapping_mul(31) ^ g.state_hash());

        (
            focus_snap.combined_state_hash,
            glyph_hash,
            ui.prompt_glyphs.state_hash(),
        )
    };

    let run_a = run_scenario(false);
    let run_b = run_scenario(false);
    let run_rev = run_scenario(true);

    assert_eq!(run_a, run_b, "dual-run must be bit-identical");
    assert_eq!(
        run_a.0, run_rev.0,
        "focus navigation snapshot hash must be invariant"
    );
    assert_eq!(
        run_a.1, run_rev.1,
        "resolved visible prompt glyphs must be invariant to slot insertion order"
    );
    assert_eq!(
        run_a.2, run_rev.2,
        "ActivePromptGlyphState hash must be invariant to slot insertion order"
    );
}

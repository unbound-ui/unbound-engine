use unbound_engine_core::PieParticipant;
use unbound_engine_ui::{
    RADIAL_WHEEL_SECTOR_SELECTOR_PIE_PARTICIPANT_NAME, RadialWheelMenuSectorSelector, WheelMenuId,
    WheelQuickBindKey, WheelSectorEvent, WheelSectorId, WheelSectorInput,
    WheelSectorSelectorConfig, WheelSectorSlot,
};

fn build_tactical_wheel() -> RadialWheelMenuSectorSelector {
    let mut selector = RadialWheelMenuSectorSelector::new(WheelSectorSelectorConfig {
        deadzone_enter_permille: 200,
        deadzone_exit_permille: 320,
        sector_hysteresis_mdeg: 8_000,
        start_offset_mdeg: 0,
        confirm_on_release: true,
        skip_disabled_sectors: false,
        max_submenu_depth: 3,
    })
    .expect("valid tactical wheel config");

    let weapon_sub = WheelMenuId::new(10);
    let utility_sub = WheelMenuId::new(20);

    selector
        .register_menu(
            WheelMenuId::ROOT,
            vec![
                WheelSectorSlot::new(WheelSectorId(1))
                    .with_submenu(weapon_sub)
                    .with_quick_bind(WheelQuickBindKey(1)),
                WheelSectorSlot::new(WheelSectorId(2))
                    .with_submenu(utility_sub)
                    .with_quick_bind(WheelQuickBindKey(2)),
                WheelSectorSlot::new(WheelSectorId(3)).with_quick_bind(WheelQuickBindKey(3)),
                WheelSectorSlot::new(WheelSectorId(4)).with_enabled(false),
            ],
        )
        .expect("register root menu");

    selector
        .register_menu(
            weapon_sub,
            vec![
                WheelSectorSlot::new(WheelSectorId(101)).with_quick_bind(WheelQuickBindKey(1)),
                WheelSectorSlot::new(WheelSectorId(102)).with_quick_bind(WheelQuickBindKey(2)),
                WheelSectorSlot::new(WheelSectorId(103)).with_quick_bind(WheelQuickBindKey(3)),
            ],
        )
        .expect("register weapon submenu");

    selector
        .register_menu(
            utility_sub,
            vec![
                WheelSectorSlot::new(WheelSectorId(201)),
                WheelSectorSlot::new(WheelSectorId(202)),
            ],
        )
        .expect("register utility submenu");

    selector
}

#[test]
fn radial_wheel_menu_sector_selector_end_to_end_deadzone_hysteresis_and_submenu_flow() {
    let mut selector = build_tactical_wheel();
    let opened = selector.open(WheelMenuId::ROOT).expect("open root");
    assert_eq!(
        opened,
        vec![WheelSectorEvent::Opened {
            menu_id: WheelMenuId::ROOT
        }]
    );
    assert!(selector.in_deadzone());

    // Deflect to 280 permille (< exit 320): remains in deadzone.
    assert!(selector.step(WheelSectorInput::pointer(0, 280)).is_empty());
    assert!(selector.in_deadzone());

    // Deflect to 800 permille up (+Y -> sector 0 / weapon submenu).
    let ev_exit = selector.step(WheelSectorInput::pointer(0, 800));
    assert!(!selector.in_deadzone());
    assert_eq!(selector.highlighted_sector_id(), Some(WheelSectorId(1)));
    assert!(ev_exit.contains(&WheelSectorEvent::ExitedDeadzone {
        menu_id: WheelMenuId::ROOT
    }));

    // Jitter near 45 deg boundary (50 deg -> x=766, y=643): hysteresis (8 deg) keeps sector 0!
    let ev_jitter = selector.step(WheelSectorInput::pointer(766, 643));
    assert!(ev_jitter.is_empty());
    assert_eq!(selector.highlighted_sector_id(), Some(WheelSectorId(1)));

    // Confirm enters weapon submenu and resets to deadzone.
    let ev_sub = selector.step(WheelSectorInput {
        pointer_x_permille: 0,
        pointer_y_permille: 800,
        confirm_pressed: true,
        ..WheelSectorInput::default()
    });
    assert_eq!(
        ev_sub,
        vec![WheelSectorEvent::SubmenuEntered {
            from_menu: WheelMenuId::ROOT,
            to_menu: WheelMenuId::new(10),
            depth: 2,
        }]
    );
    assert!(selector.in_deadzone());
    assert_eq!(selector.depth(), 2);

    // Move to bottom-right (~120 deg -> sector 1 in 3-sector submenu = WheelSectorId(102)) and release.
    let ev_confirm = selector.step(WheelSectorInput {
        pointer_x_permille: 866,
        pointer_y_permille: -500,
        released: true,
        ..WheelSectorInput::default()
    });
    assert!(ev_confirm.contains(&WheelSectorEvent::Confirmed {
        menu_id: WheelMenuId::new(10),
        sector_id: WheelSectorId(102),
        via_quick_bind: false,
    }));
    assert!(!selector.is_open());
    assert_eq!(selector.selection_count(WheelSectorId(102)), 1);
    assert_eq!(selector.total_confirmations(), 1);
    assert_eq!(selector.last_confirmed(), Some(WheelSectorId(102)));
}

#[test]
fn radial_wheel_menu_sector_selector_quick_bind_dynamic_toggle_and_cancel_semantics() {
    let mut selector = build_tactical_wheel();
    selector
        .bind_quick_slot(
            WheelMenuId::ROOT,
            WheelSectorId(4),
            Some(WheelQuickBindKey(4)),
        )
        .expect("bind disabled slot");

    selector.open(WheelMenuId::ROOT).expect("open root");
    // Pressing quick-bind 4 on disabled slot rejects without closing.
    let ev_rej = selector.step(WheelSectorInput {
        quick_bind_pressed: Some(WheelQuickBindKey(4)),
        ..WheelSectorInput::default()
    });
    assert_eq!(
        ev_rej,
        vec![WheelSectorEvent::RejectedDisabled {
            menu_id: WheelMenuId::ROOT,
            sector_id: WheelSectorId(4),
        }]
    );
    assert!(selector.is_open());

    // Enable slot 4 dynamically and confirm via quick-bind 4.
    selector
        .set_sector_enabled(WheelMenuId::ROOT, WheelSectorId(4), true)
        .expect("enable slot 4");
    let ev_ok = selector.step(WheelSectorInput {
        quick_bind_pressed: Some(WheelQuickBindKey(4)),
        ..WheelSectorInput::default()
    });
    assert_eq!(
        ev_ok,
        vec![WheelSectorEvent::Confirmed {
            menu_id: WheelMenuId::ROOT,
            sector_id: WheelSectorId(4),
            via_quick_bind: true,
        }]
    );
    assert_eq!(selector.selection_count(WheelSectorId(4)), 1);

    // Reopen and release inside deadzone -> cancels cleanly.
    selector.open(WheelMenuId::ROOT).expect("reopen root");
    let ev_cancel = selector.step(WheelSectorInput {
        pointer_x_permille: 50,
        pointer_y_permille: 50,
        released: true,
        ..WheelSectorInput::default()
    });
    assert_eq!(
        ev_cancel,
        vec![WheelSectorEvent::Cancelled {
            menu_id: WheelMenuId::ROOT,
        }]
    );
    assert!(!selector.is_open());
    assert_eq!(selector.total_cancellations(), 1);
}

#[test]
fn radial_wheel_menu_sector_selector_pie_rollback_and_dual_run_determinism() {
    let mut selector = build_tactical_wheel();
    assert_eq!(
        selector.participant_name(),
        RADIAL_WHEEL_SECTOR_SELECTOR_PIE_PARTICIPANT_NAME
    );

    // Pre-PIE state: one confirmed selection on sector 3.
    selector.open(WheelMenuId::ROOT).expect("open root");
    let _ = selector.step(WheelSectorInput {
        quick_bind_pressed: Some(WheelQuickBindKey(3)),
        ..WheelSectorInput::default()
    });
    let baseline_hash = PieParticipant::state_hash(&selector);
    assert_eq!(selector.selection_count(WheelSectorId(3)), 1);

    // Capture PIE snapshot, reset, and heavily mutate during simulated PIE session.
    selector.capture_pie_snapshot();
    selector.reset_pie_state();
    assert_eq!(selector.total_confirmations(), 0);
    assert_eq!(selector.selection_count(WheelSectorId(3)), 0);
    assert_ne!(PieParticipant::state_hash(&selector), baseline_hash);

    selector.open(WheelMenuId::ROOT).expect("open during PIE");
    let _ = selector.step(WheelSectorInput {
        pointer_x_permille: 900,
        pointer_y_permille: 0,
        confirm_pressed: true,
        ..WheelSectorInput::default()
    });
    assert_eq!(selector.active_menu_id(), Some(WheelMenuId::new(20)));

    // Restore snapshot after PIE exit: zero residual state and identical hash.
    selector.restore_pie_snapshot();
    assert_eq!(PieParticipant::state_hash(&selector), baseline_hash);
    assert!(!selector.is_open());
    assert_eq!(selector.selection_count(WheelSectorId(3)), 1);
    assert_eq!(selector.total_confirmations(), 1);

    // Dual-run replay determinism check.
    let mut run_a = selector.clone();
    let mut run_b = selector.clone();
    let script = [
        WheelSectorInput::pointer(0, 400),
        WheelSectorInput::pointer(500, 500),
        WheelSectorInput::pointer(900, -100),
        WheelSectorInput {
            pointer_x_permille: 900,
            pointer_y_permille: -100,
            confirm_pressed: true,
            ..WheelSectorInput::default()
        },
        WheelSectorInput::pointer(0, -900),
        WheelSectorInput {
            pointer_x_permille: 0,
            pointer_y_permille: -900,
            released: true,
            ..WheelSectorInput::default()
        },
    ];
    run_a.open(WheelMenuId::ROOT).expect("open a");
    run_b.open(WheelMenuId::ROOT).expect("open b");
    for input in script {
        let ev_a = run_a.step(input);
        let ev_b = run_b.step(input);
        assert_eq!(ev_a, ev_b);
        assert_eq!(run_a.state_hash(), run_b.state_hash());
    }
}

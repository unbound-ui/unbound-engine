//! `RadialWheelController` 独立集成测试（Issue #751）。
//!
//! 覆盖：
//! - 扇区等分与 `start_angle_deg` 起始方位映射
//! - 角度滞回防抖（含跨 `0°/360°` 边界抖动防闪烁与超大滞回角 `< 180/N` 钳制）
//! - 禁用槽位两种策略（`HighlightNoConfirm` 与 `SkipDisabled`）及全禁用槽位
//! - 多级子环导航栈（进入、逐级弹出、根节点返回取消、`max_depth` 防护）
//! - 释放确认（`confirm_on_release: true/false`）与中心死区取消
//! - 空槽（`N == 0`）、单槽（`N == 1`）、`NaN`/`Inf` 指针与非法配置零 Panic 防御
//! - 域隔离 BLAKE3 `state_hash()` 逐比特一致性与 `PieParticipant` 零残留验收

use unbound_engine_core::PieParticipant;
use unbound_engine_ui::{
    RADIAL_WHEEL_PIE_PARTICIPANT_NAME, RADIAL_WHEEL_STATE_HASH_DOMAIN, RadialDisabledSlotPolicy,
    RadialEvent, RadialInput, RadialSlotId, RadialSlotSpec, RadialWheelConfig,
    RadialWheelController, RadialWheelError,
};

fn vec_from_deg(deg: f32, radius: f32) -> [f32; 2] {
    let rad = deg.to_radians();
    [rad.cos() * radius, rad.sin() * radius]
}

fn four_weapon_slots() -> Vec<RadialSlotSpec> {
    vec![
        RadialSlotSpec::new(RadialSlotId(10), "weapon.rifle"),
        RadialSlotSpec::new(RadialSlotId(20), "weapon.shotgun"),
        RadialSlotSpec::new(RadialSlotId(30), "weapon.sniper"),
        RadialSlotSpec::new(RadialSlotId(40), "weapon.pistol"),
    ]
}

#[test]
fn equal_sector_partition_and_start_angle_offset() {
    let cfg = RadialWheelConfig {
        inner_cancel_radius: 0.2,
        hysteresis_angle_deg: 0.0,
        start_angle_deg: 45.0,
        confirm_on_release: true,
        ..RadialWheelConfig::default()
    };
    let mut ctrl = RadialWheelController::try_new(cfg, four_weapon_slots()).expect("valid wheel");

    // 0 号扇区覆盖 [45°, 135°)，1 号 [135°, 225°)，2 号 [225°, 315°)，3 号 [315°, 45°)
    let ev = ctrl.step(RadialInput {
        open_held: true,
        pointer_vec: vec_from_deg(90.0, 0.8),
        ..RadialInput::default()
    });
    assert_eq!(
        ev,
        vec![
            RadialEvent::Opened,
            RadialEvent::HoveredChanged(Some(RadialSlotId(10))),
        ]
    );

    let ev = ctrl.step(RadialInput {
        open_held: true,
        pointer_vec: vec_from_deg(180.0, 0.8),
        ..RadialInput::default()
    });
    assert_eq!(
        ev,
        vec![RadialEvent::HoveredChanged(Some(RadialSlotId(20)))]
    );

    let ev = ctrl.step(RadialInput {
        open_held: true,
        pointer_vec: vec_from_deg(270.0, 0.8),
        ..RadialInput::default()
    });
    assert_eq!(
        ev,
        vec![RadialEvent::HoveredChanged(Some(RadialSlotId(30)))]
    );

    let ev = ctrl.step(RadialInput {
        open_held: true,
        pointer_vec: vec_from_deg(10.0, 0.8),
        ..RadialInput::default()
    });
    assert_eq!(
        ev,
        vec![RadialEvent::HoveredChanged(Some(RadialSlotId(40)))]
    );
}

#[test]
fn angular_hysteresis_prevents_boundary_flicker_including_wraparound() {
    let cfg = RadialWheelConfig {
        inner_cancel_radius: 0.2,
        hysteresis_angle_deg: 10.0,
        start_angle_deg: 0.0,
        confirm_on_release: true,
        ..RadialWheelConfig::default()
    };
    let mut ctrl = RadialWheelController::try_new(cfg, four_weapon_slots()).expect("valid wheel");

    // 悬停在 0 号扇区 [0°, 90°)，中心 45°
    let _ = ctrl.step(RadialInput {
        open_held: true,
        pointer_vec: vec_from_deg(45.0, 1.0),
        ..RadialInput::default()
    });
    assert_eq!(ctrl.hovered_slot_id(), Some(RadialSlotId(10)));

    // 在 90° 边界附近反复抖动（越界 <= 10°），不得产生任何 HoveredChanged 闪烁
    for &angle in &[89.0_f32, 91.0, 95.0, 99.5, 92.0, 88.0, 99.9] {
        let ev = ctrl.step(RadialInput {
            open_held: true,
            pointer_vec: vec_from_deg(angle, 1.0),
            ..RadialInput::default()
        });
        assert!(
            ev.is_empty(),
            "angle {angle} within hysteresis band should not flicker: {ev:?}"
        );
        assert_eq!(ctrl.hovered_slot_id(), Some(RadialSlotId(10)));
    }

    // 越过 90° + 10° = 100° 后稳定切换到 1 号扇区
    let ev = ctrl.step(RadialInput {
        open_held: true,
        pointer_vec: vec_from_deg(101.0, 1.0),
        ..RadialInput::default()
    });
    assert_eq!(
        ev,
        vec![RadialEvent::HoveredChanged(Some(RadialSlotId(20)))]
    );

    // 回抖至 95° 仍在 1 号扇区滞回带内（>= 90° - 10° = 80°），保持 1 号扇区
    let ev = ctrl.step(RadialInput {
        open_held: true,
        pointer_vec: vec_from_deg(95.0, 1.0),
        ..RadialInput::default()
    });
    assert!(ev.is_empty());
    assert_eq!(ctrl.hovered_slot_id(), Some(RadialSlotId(20)));

    // 回到 0 号扇区，再测试 0°/360° 环绕边界防抖
    let _ = ctrl.step(RadialInput {
        open_held: true,
        pointer_vec: vec_from_deg(45.0, 1.0),
        ..RadialInput::default()
    });
    assert_eq!(ctrl.hovered_slot_id(), Some(RadialSlotId(10)));

    for &angle in &[1.0_f32, 359.0, 355.0, 350.5] {
        let ev = ctrl.step(RadialInput {
            open_held: true,
            pointer_vec: vec_from_deg(angle, 1.0),
            ..RadialInput::default()
        });
        assert!(ev.is_empty(), "wraparound angle {angle} should not flicker");
        assert_eq!(ctrl.hovered_slot_id(), Some(RadialSlotId(10)));
    }

    // 越过 350° 进入 3 号扇区
    let ev = ctrl.step(RadialInput {
        open_held: true,
        pointer_vec: vec_from_deg(349.0, 1.0),
        ..RadialInput::default()
    });
    assert_eq!(
        ev,
        vec![RadialEvent::HoveredChanged(Some(RadialSlotId(40)))]
    );
}

#[test]
fn oversized_hysteresis_is_clamped_strictly_below_half_sector() {
    let cfg = RadialWheelConfig {
        inner_cancel_radius: 0.2,
        hysteresis_angle_deg: 500.0,
        start_angle_deg: 0.0,
        ..RadialWheelConfig::default()
    };
    let mut ctrl = RadialWheelController::try_new(cfg, four_weapon_slots()).expect("valid wheel");
    // N = 4 => 180 / 4 = 45°, 钳制后必须严格小于 45°
    assert!(ctrl.effective_hysteresis_deg() < 45.0);

    let _ = ctrl.step(RadialInput {
        open_held: true,
        pointer_vec: vec_from_deg(45.0, 1.0),
        ..RadialInput::default()
    });
    assert_eq!(ctrl.hovered_slot_id(), Some(RadialSlotId(10)));

    // 指向 1 号扇区中心（135°），距 0 号中心 90° > 45° + clamped_hyst，必须能正常切换不死锁
    let ev = ctrl.step(RadialInput {
        open_held: true,
        pointer_vec: vec_from_deg(135.0, 1.0),
        ..RadialInput::default()
    });
    assert_eq!(
        ev,
        vec![RadialEvent::HoveredChanged(Some(RadialSlotId(20)))]
    );
}

#[test]
fn disabled_slots_highlight_no_confirm_and_skip_disabled_policies() {
    let slots = vec![
        RadialSlotSpec::new(RadialSlotId(1), "slot.enabled"),
        RadialSlotSpec::new(RadialSlotId(2), "slot.disabled").with_enabled(false),
    ];

    // 1. HighlightNoConfirm：允许悬停高亮，但显式确认与释放确认均不可触发 Confirmed
    let mut ctrl_hl = RadialWheelController::try_new(
        RadialWheelConfig {
            disabled_slot_policy: RadialDisabledSlotPolicy::HighlightNoConfirm,
            confirm_on_release: true,
            ..RadialWheelConfig::default()
        },
        slots.clone(),
    )
    .expect("valid wheel");

    let ev = ctrl_hl.step(RadialInput {
        open_held: true,
        pointer_vec: vec_from_deg(270.0, 0.9),
        confirm_pressed: true,
        back_pressed: false,
    });
    assert_eq!(
        ev,
        vec![
            RadialEvent::Opened,
            RadialEvent::HoveredChanged(Some(RadialSlotId(2))),
        ]
    );
    assert!(ctrl_hl.is_open());

    // 释放时因为悬停的是禁用槽位，必须发出 Cancelled 而非 Confirmed
    let ev = ctrl_hl.step(RadialInput {
        open_held: false,
        pointer_vec: vec_from_deg(270.0, 0.9),
        ..RadialInput::default()
    });
    assert_eq!(ev, vec![RadialEvent::Cancelled]);
    assert!(!ctrl_hl.is_open());

    // 2. SkipDisabled：指向禁用槽位时直接跳过，悬停保持 None
    let mut ctrl_skip = RadialWheelController::try_new(
        RadialWheelConfig {
            disabled_slot_policy: RadialDisabledSlotPolicy::SkipDisabled,
            confirm_on_release: true,
            ..RadialWheelConfig::default()
        },
        slots,
    )
    .expect("valid wheel");

    let ev = ctrl_skip.step(RadialInput {
        open_held: true,
        pointer_vec: vec_from_deg(270.0, 0.9),
        ..RadialInput::default()
    });
    assert_eq!(ev, vec![RadialEvent::Opened]);
    assert_eq!(ctrl_skip.hovered_slot_id(), None);

    // 3. 全禁用槽位安全无确认、零 Panic
    let all_disabled = vec![
        RadialSlotSpec::new(RadialSlotId(100), "d1").with_enabled(false),
        RadialSlotSpec::new(RadialSlotId(101), "d2").with_enabled(false),
    ];
    let mut ctrl_all = RadialWheelController::new(RadialWheelConfig::default(), all_disabled);
    let _ = ctrl_all.step(RadialInput {
        open_held: true,
        pointer_vec: vec_from_deg(45.0, 1.0),
        confirm_pressed: true,
        back_pressed: false,
    });
    assert!(ctrl_all.is_open());
    let ev = ctrl_all.step(RadialInput {
        open_held: false,
        pointer_vec: vec_from_deg(45.0, 1.0),
        ..RadialInput::default()
    });
    assert_eq!(ev, vec![RadialEvent::Cancelled]);
}

#[test]
fn multi_level_submenu_stack_navigation_and_release_confirm() {
    let deep_leaf = RadialSlotSpec::new(RadialSlotId(301), "emote.salute");
    let level2 = RadialSlotSpec::new(RadialSlotId(201), "emote.tactical").with_submenu(vec![
        deep_leaf,
        RadialSlotSpec::new(RadialSlotId(302), "emote.hold"),
    ]);
    let root = vec![
        RadialSlotSpec::new(RadialSlotId(101), "cat.emotes").with_submenu(vec![
            level2,
            RadialSlotSpec::new(RadialSlotId(202), "emote.wave"),
        ]),
        RadialSlotSpec::new(RadialSlotId(102), "quick.ping"),
    ];

    let mut ctrl = RadialWheelController::try_new(
        RadialWheelConfig {
            max_depth: 3,
            confirm_on_release: true,
            ..RadialWheelConfig::default()
        },
        root,
    )
    .expect("valid submenu tree");

    // 打开并悬停 101（0..180°），按确认进入一级子环
    let ev = ctrl.step(RadialInput {
        open_held: true,
        pointer_vec: vec_from_deg(90.0, 0.9),
        confirm_pressed: true,
        back_pressed: false,
    });
    assert_eq!(
        ev,
        vec![
            RadialEvent::Opened,
            RadialEvent::HoveredChanged(Some(RadialSlotId(101))),
            RadialEvent::EnteredSubmenu(RadialSlotId(101)),
        ]
    );
    assert_eq!(ctrl.depth(), 1);
    assert_eq!(ctrl.submenu_path(), vec![RadialSlotId(101)]);

    // 在一级子环选 201 并进入二级子环
    let ev = ctrl.step(RadialInput {
        open_held: true,
        pointer_vec: vec_from_deg(90.0, 0.9),
        confirm_pressed: true,
        back_pressed: false,
    });
    assert_eq!(
        ev,
        vec![
            RadialEvent::HoveredChanged(Some(RadialSlotId(201))),
            RadialEvent::EnteredSubmenu(RadialSlotId(201)),
        ]
    );
    assert_eq!(ctrl.depth(), 2);
    assert_eq!(
        ctrl.submenu_path(),
        vec![RadialSlotId(101), RadialSlotId(201)]
    );

    // 按返回弹出二级子环回到一级子环
    let ev = ctrl.step(RadialInput {
        open_held: true,
        pointer_vec: vec_from_deg(270.0, 0.9),
        confirm_pressed: false,
        back_pressed: true,
    });
    assert_eq!(
        ev,
        vec![
            RadialEvent::PoppedSubmenu,
            RadialEvent::HoveredChanged(Some(RadialSlotId(202))),
        ]
    );
    assert_eq!(ctrl.depth(), 1);

    // 释放呼出键触发叶子槽位 202 确认并关闭
    let ev = ctrl.step(RadialInput {
        open_held: false,
        pointer_vec: vec_from_deg(270.0, 0.9),
        ..RadialInput::default()
    });
    assert_eq!(ev, vec![RadialEvent::Confirmed(RadialSlotId(202))]);
    assert!(!ctrl.is_open());
    assert_eq!(ctrl.depth(), 0);

    // 在根节点按 back_pressed 直接取消关闭
    let _ = ctrl.step(RadialInput {
        open_held: true,
        pointer_vec: vec_from_deg(270.0, 0.9),
        ..RadialInput::default()
    });
    let ev = ctrl.step(RadialInput {
        open_held: true,
        pointer_vec: vec_from_deg(270.0, 0.9),
        back_pressed: true,
        ..RadialInput::default()
    });
    assert_eq!(ev, vec![RadialEvent::Cancelled]);
    assert!(!ctrl.is_open());
}

#[test]
fn confirm_on_release_false_and_center_cancel_radius() {
    let mut ctrl = RadialWheelController::try_new(
        RadialWheelConfig {
            inner_cancel_radius: 0.3,
            confirm_on_release: false,
            ..RadialWheelConfig::default()
        },
        four_weapon_slots(),
    )
    .expect("valid wheel");

    let _ = ctrl.step(RadialInput {
        open_held: true,
        pointer_vec: vec_from_deg(45.0, 0.8),
        ..RadialInput::default()
    });
    assert_eq!(ctrl.hovered_slot_id(), Some(RadialSlotId(10)));

    // confirm_on_release == false 时，释放必须取消而非确认
    let ev = ctrl.step(RadialInput {
        open_held: false,
        pointer_vec: vec_from_deg(45.0, 0.8),
        ..RadialInput::default()
    });
    assert_eq!(ev, vec![RadialEvent::Cancelled]);

    // 再次打开并在中心死区内释放（即使 confirm_on_release == true 也取消）
    ctrl.set_config(RadialWheelConfig {
        inner_cancel_radius: 0.3,
        confirm_on_release: true,
        ..RadialWheelConfig::default()
    });
    let _ = ctrl.step(RadialInput {
        open_held: true,
        pointer_vec: vec_from_deg(45.0, 0.8),
        ..RadialInput::default()
    });
    let ev = ctrl.step(RadialInput {
        open_held: true,
        pointer_vec: [0.1, 0.1],
        ..RadialInput::default()
    });
    assert_eq!(ev, vec![RadialEvent::HoveredChanged(None)]);

    let ev = ctrl.step(RadialInput {
        open_held: false,
        pointer_vec: [0.0, 0.0],
        ..RadialInput::default()
    });
    assert_eq!(ev, vec![RadialEvent::Cancelled]);
}

#[test]
fn boundary_zero_panic_empty_single_nan_inf_and_max_depth_guard() {
    // 1. 空槽列表 N == 0
    let mut empty_ctrl = RadialWheelController::new(RadialWheelConfig::default(), Vec::new());
    let ev = empty_ctrl.step(RadialInput {
        open_held: true,
        pointer_vec: [1.0, 0.0],
        confirm_pressed: true,
        back_pressed: false,
    });
    assert_eq!(ev, vec![RadialEvent::Opened]);
    assert_eq!(empty_ctrl.hovered_slot_id(), None);
    let ev = empty_ctrl.step(RadialInput {
        open_held: false,
        pointer_vec: [1.0, 0.0],
        ..RadialInput::default()
    });
    assert_eq!(ev, vec![RadialEvent::Cancelled]);

    // 2. 单槽轮盘 N == 1
    let mut single_ctrl = RadialWheelController::try_new(
        RadialWheelConfig::default(),
        vec![RadialSlotSpec::new(RadialSlotId(77), "solo.action")],
    )
    .expect("valid single slot");
    let ev = single_ctrl.step(RadialInput {
        open_held: true,
        pointer_vec: vec_from_deg(213.0, 0.7),
        ..RadialInput::default()
    });
    assert_eq!(
        ev,
        vec![
            RadialEvent::Opened,
            RadialEvent::HoveredChanged(Some(RadialSlotId(77))),
        ]
    );
    let ev = single_ctrl.step(RadialInput {
        open_held: false,
        pointer_vec: vec_from_deg(12.0, 0.7),
        ..RadialInput::default()
    });
    assert_eq!(ev, vec![RadialEvent::Confirmed(RadialSlotId(77))]);

    // 3. NaN / Inf / -Inf / 极大值指针向量零 Panic，且不破坏现有悬停
    let mut nan_ctrl = RadialWheelController::new(
        RadialWheelConfig {
            inner_cancel_radius: f32::NAN,
            hysteresis_angle_deg: f32::INFINITY,
            start_angle_deg: f32::NEG_INFINITY,
            ..RadialWheelConfig::default()
        },
        four_weapon_slots(),
    );
    let _ = nan_ctrl.step(RadialInput {
        open_held: true,
        pointer_vec: vec_from_deg(45.0, 0.9),
        ..RadialInput::default()
    });
    assert_eq!(nan_ctrl.hovered_slot_id(), Some(RadialSlotId(10)));

    for bad_vec in [
        [f32::NAN, 0.0],
        [0.0, f32::NAN],
        [f32::INFINITY, 1.0],
        [1.0, f32::NEG_INFINITY],
        [f32::MAX, f32::MAX],
    ] {
        let ev = nan_ctrl.step(RadialInput {
            open_held: true,
            pointer_vec: bad_vec,
            ..RadialInput::default()
        });
        assert!(ev.is_empty());
        assert_eq!(nan_ctrl.hovered_slot_id(), Some(RadialSlotId(10)));
    }

    // 4. try_new 校验非法配置与超深子环返回明确 RadialWheelError
    assert_eq!(
        RadialWheelController::try_new(
            RadialWheelConfig {
                inner_cancel_radius: -0.1,
                ..RadialWheelConfig::default()
            },
            Vec::new()
        )
        .unwrap_err(),
        RadialWheelError::InvalidInnerCancelRadius
    );
    assert_eq!(
        RadialWheelController::try_new(
            RadialWheelConfig {
                hysteresis_angle_deg: f32::NAN,
                ..RadialWheelConfig::default()
            },
            Vec::new()
        )
        .unwrap_err(),
        RadialWheelError::InvalidHysteresisAngle
    );
    assert_eq!(
        RadialWheelController::try_new(
            RadialWheelConfig {
                start_angle_deg: f32::INFINITY,
                ..RadialWheelConfig::default()
            },
            Vec::new()
        )
        .unwrap_err(),
        RadialWheelError::InvalidStartAngle
    );

    let too_deep = vec![
        RadialSlotSpec::new(RadialSlotId(1), "l0").with_submenu(vec![
            RadialSlotSpec::new(RadialSlotId(2), "l1")
                .with_submenu(vec![RadialSlotSpec::new(RadialSlotId(3), "l2")]),
        ]),
    ];
    assert_eq!(
        RadialWheelController::try_new(
            RadialWheelConfig {
                max_depth: 1,
                ..RadialWheelConfig::default()
            },
            too_deep.clone()
        )
        .unwrap_err(),
        RadialWheelError::MaxDepthExceeded {
            depth: 2,
            max_depth: 1
        }
    );

    // 经 new 构造的超深树在运行时也会受 max_depth 保护不越界、不 panic
    let mut guarded = RadialWheelController::new(
        RadialWheelConfig {
            max_depth: 1,
            ..RadialWheelConfig::default()
        },
        too_deep,
    );
    let _ = guarded.step(RadialInput {
        open_held: true,
        pointer_vec: [1.0, 0.0],
        confirm_pressed: true,
        back_pressed: false,
    });
    assert_eq!(guarded.depth(), 1);
    let ev = guarded.step(RadialInput {
        open_held: true,
        pointer_vec: [1.0, 0.0],
        confirm_pressed: true,
        back_pressed: false,
    });
    // 悬停到槽位 2，但因已达 max_depth=1，不会发出 EnteredSubmenu
    assert_eq!(ev, vec![RadialEvent::HoveredChanged(Some(RadialSlotId(2)))]);
    assert_eq!(guarded.depth(), 1);
}

#[test]
fn deterministic_state_hash_and_pie_participant_zero_residue() {
    assert_eq!(
        RADIAL_WHEEL_STATE_HASH_DOMAIN,
        "unbound.ui.radial_wheel_controller.v1"
    );
    assert_eq!(
        RADIAL_WHEEL_PIE_PARTICIPANT_NAME,
        "ui_radial_wheel_controller"
    );

    let root = vec![
        RadialSlotSpec::new(RadialSlotId(1), "cat.weapons").with_submenu(vec![
            RadialSlotSpec::new(RadialSlotId(11), "weapon.a"),
            RadialSlotSpec::new(RadialSlotId(12), "weapon.b"),
        ]),
        RadialSlotSpec::new(RadialSlotId(2), "quick.heal"),
    ];
    let inputs = [
        RadialInput {
            open_held: true,
            pointer_vec: vec_from_deg(60.0, 0.8),
            confirm_pressed: true,
            back_pressed: false,
        },
        RadialInput {
            open_held: true,
            pointer_vec: vec_from_deg(250.0, 0.8),
            confirm_pressed: false,
            back_pressed: false,
        },
        RadialInput {
            open_held: true,
            pointer_vec: vec_from_deg(255.0, 0.8),
            confirm_pressed: false,
            back_pressed: false,
        },
    ];

    let mut run_a = RadialWheelController::try_new(RadialWheelConfig::default(), root.clone())
        .expect("valid wheel");
    let mut run_b =
        RadialWheelController::try_new(RadialWheelConfig::default(), root).expect("valid wheel");

    let initial_hash = run_a.state_hash();
    assert_eq!(initial_hash, run_b.state_hash());
    assert_eq!(run_a.participant_name(), RADIAL_WHEEL_PIE_PARTICIPANT_NAME);

    run_a.capture_pie_snapshot();
    // 捕获快照本身不得污染 state_hash
    assert_eq!(run_a.state_hash(), initial_hash);

    for input in inputs {
        let ev_a = run_a.step(input);
        let ev_b = run_b.step(input);
        assert_eq!(ev_a, ev_b);
        assert_eq!(run_a.state_hash(), run_b.state_hash());
    }
    assert_ne!(run_a.state_hash(), initial_hash);
    assert!(run_a.is_open());
    assert_eq!(run_a.depth(), 1);
    assert_eq!(run_a.hovered_slot_id(), Some(RadialSlotId(12)));

    // PIE 零残留重置：重置后立即关闭轮盘、清空子环栈与悬停状态，state_hash 与初始态逐比特一致
    run_a.reset_pie_state();
    assert!(!run_a.is_open());
    assert_eq!(run_a.depth(), 0);
    assert_eq!(run_a.hovered_slot_id(), None);
    assert_eq!(run_a.event_seq(), 0);
    assert_eq!(run_a.state_hash(), initial_hash);

    // 再次操作后执行 restore_pie_snapshot，也应逐比特恢复到初始快照态
    let _ = run_a.step(inputs[0]);
    assert_ne!(run_a.state_hash(), initial_hash);
    run_a.restore_pie_snapshot();
    assert_eq!(run_a.state_hash(), initial_hash);
}

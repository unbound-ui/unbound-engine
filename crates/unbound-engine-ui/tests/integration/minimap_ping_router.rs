//! `ui::minimap_ping_router` 独立集成测试套件（Issue #781）。
//!
//! 覆盖验收项：
//! - 发起者冷却窗口防刷屏与多发起者互不干扰
//! - 同源同类型标记在合并半径内合并更新、刷新寿命与跨源/跨类型不误合并
//! - 最大活跃数确定性淘汰（最低优先级优先、最早过期次之、`PingId` 升序决胜）与到期清理
//! - 视口内/外矩形边缘投影、稳定指向角与零除/零尺寸视口/视口中心/非有限坐标零 Panic 防御
//! - 零容量配置、零生存时长与 tick 回退显式报错保护
//! - 双跑域隔离 BLAKE3 `state_hash()` 与 `edge_indicators_hash()` 逐比特一致
//! - `PieParticipant` 快照捕获、零残留重置与退出恢复验证

use core::f32::consts::{FRAC_PI_2, PI};

use unbound_engine_core::{PieParticipant, Vec2};
use unbound_engine_ui::{
    EdgeIndicator, MINIMAP_PING_ROUTER_PIE_PARTICIPANT_NAME, MINIMAP_PING_ROUTER_STATE_HASH_DOMAIN,
    MinimapPingRouter, PingId, PingKind, PingOwnerId, PingRequest, PingRouteOutcome,
    PingRouterConfig, PingRouterError, PingViewportRect, edge_indicators_hash,
};

#[test]
fn owner_cooldown_rate_limits_spam_without_blocking_other_owners() {
    let cfg = PingRouterConfig {
        max_active_pings: 8,
        lifetime_ticks: 100,
        cooldown_ticks: 20,
        merge_radius: 4.0,
    };
    let mut router = MinimapPingRouter::try_new(cfg).expect("valid config");
    let alice = PingOwnerId::new(1);
    let bob = PingOwnerId::new(2);

    let first = router
        .submit(PingRequest::new(
            Vec2::new(10.0, 20.0),
            PingKind::Move,
            alice,
            10,
        ))
        .expect("alice first ping");
    assert_eq!(
        first,
        PingRouteOutcome::Created {
            id: PingId::new(1),
            evicted: None
        }
    );
    assert_eq!(router.owner_cooldown_remaining(alice, 10), 20);
    assert_eq!(router.owner_cooldown_remaining(alice, 25), 5);
    assert_eq!(router.owner_cooldown_remaining(alice, 30), 0);

    // 冷却窗口内同源请求必须被拒绝，且不污染状态
    let pre_reject_hash = router.state_hash();
    let rejected = router.submit(PingRequest::new(
        Vec2::new(50.0, 50.0),
        PingKind::Danger,
        alice,
        29,
    ));
    assert_eq!(
        rejected,
        Err(PingRouterError::CooldownActive {
            owner: alice,
            next_allowed_tick: 30,
        })
    );
    assert_eq!(router.active_count(), 1);
    assert_eq!(router.next_ping_id(), 2);
    // 推进到 tick=29 后状态哈希仅反映时钟推进，未新增标记
    assert_ne!(router.state_hash(), pre_reject_hash);
    assert_eq!(router.current_tick(), 29);

    // 其他发起者（bob）不受 alice 冷却影响
    let bob_ping = router
        .submit(PingRequest::new(
            Vec2::new(10.0, 20.0),
            PingKind::Move,
            bob,
            29,
        ))
        .expect("bob ping succeeds independently");
    assert_eq!(
        bob_ping,
        PingRouteOutcome::Created {
            id: PingId::new(2),
            evicted: None
        }
    );

    // 冷却到期（tick=30）后 alice 可再次提交
    let alice_second = router
        .submit(PingRequest::new(
            Vec2::new(80.0, -40.0),
            PingKind::Assist,
            alice,
            30,
        ))
        .expect("alice second ping after cooldown");
    assert_eq!(
        alice_second,
        PingRouteOutcome::Created {
            id: PingId::new(3),
            evicted: None
        }
    );
    assert_eq!(router.active_count(), 3);
}

#[test]
fn same_owner_and_kind_within_merge_radius_merges_and_refreshes_expiry() {
    let cfg = PingRouterConfig {
        max_active_pings: 8,
        lifetime_ticks: 60,
        cooldown_ticks: 5,
        merge_radius: 10.0,
    };
    let mut router = MinimapPingRouter::try_new(cfg).expect("valid config");
    let alice = PingOwnerId::new(10);
    let bob = PingOwnerId::new(20);

    let created = router
        .submit(PingRequest::new(
            Vec2::new(100.0, 100.0),
            PingKind::Danger,
            alice,
            10,
        ))
        .expect("initial ping");
    let ping_id = match created {
        PingRouteOutcome::Created { id, .. } => id,
        PingRouteOutcome::Merged { .. } => panic!("expected created"),
    };

    // 距离 = hypot(6, 8) = 10.0 <= 10.0，同源同类型 -> 触发合并并刷新到期时间
    let merged = router
        .submit(
            PingRequest::new(Vec2::new(106.0, 108.0), PingKind::Danger, alice, 20).with_priority(9),
        )
        .expect("merged ping");
    assert_eq!(
        merged,
        PingRouteOutcome::Merged {
            id: ping_id,
            merge_count: 2,
        }
    );
    assert_eq!(router.active_count(), 1);
    let updated = router.get(ping_id).expect("merged ping still exists");
    assert_eq!(updated.world_pos, Vec2::new(106.0, 108.0));
    assert_eq!(updated.priority, 9);
    assert_eq!(updated.created_tick, 10);
    assert_eq!(updated.updated_tick, 20);
    assert_eq!(updated.expires_at_tick, 80);
    assert_eq!(updated.merge_count, 2);

    // 同源不同类型（即使完全同点）不得合并
    let diff_kind = router
        .submit(PingRequest::new(
            Vec2::new(106.0, 108.0),
            PingKind::Objective,
            alice,
            25,
        ))
        .expect("different kind creates new ping");
    assert!(matches!(diff_kind, PingRouteOutcome::Created { .. }));

    // 不同发起者同类型同点不得合并
    let diff_owner = router
        .submit(PingRequest::new(
            Vec2::new(106.0, 108.0),
            PingKind::Danger,
            bob,
            25,
        ))
        .expect("different owner creates new ping");
    assert!(matches!(diff_owner, PingRouteOutcome::Created { .. }));

    // 超出合并半径（> 10.0）不得合并
    let far_same = router
        .submit(PingRequest::new(
            Vec2::new(130.0, 108.0),
            PingKind::Danger,
            alice,
            30,
        ))
        .expect("far ping creates new ping");
    assert!(matches!(far_same, PingRouteOutcome::Created { .. }));
    assert_eq!(router.active_count(), 4);
}

#[test]
fn deterministic_eviction_prefers_lowest_priority_then_earliest_expiry_then_lowest_id() {
    let cfg = PingRouterConfig {
        max_active_pings: 3,
        lifetime_ticks: 100,
        cooldown_ticks: 0,
        merge_radius: 0.0,
    };
    let mut router = MinimapPingRouter::try_new(cfg).expect("valid config");

    // id=1: priority=3, expires=110
    let _ = router
        .submit(
            PingRequest::new(
                Vec2::new(10.0, 0.0),
                PingKind::Assist,
                PingOwnerId::new(1),
                10,
            )
            .with_lifetime_ticks(100),
        )
        .expect("ping 1");
    // id=2: priority=1 (最低), expires=210
    let _ = router
        .submit(
            PingRequest::new(
                Vec2::new(20.0, 0.0),
                PingKind::Info,
                PingOwnerId::new(2),
                10,
            )
            .with_lifetime_ticks(200),
        )
        .expect("ping 2");
    // id=3: priority=3, expires=90 (比 id=1 更早过期)
    let _ = router
        .submit(
            PingRequest::new(
                Vec2::new(30.0, 0.0),
                PingKind::Assist,
                PingOwnerId::new(3),
                10,
            )
            .with_lifetime_ticks(80),
        )
        .expect("ping 3");

    // 插入第 4 条（priority=3, expires=110）：应淘汰最低优先级的 id=2
    let out4 = router
        .submit(
            PingRequest::new(
                Vec2::new(40.0, 0.0),
                PingKind::Assist,
                PingOwnerId::new(4),
                10,
            )
            .with_lifetime_ticks(100),
        )
        .expect("ping 4");
    assert_eq!(
        out4,
        PingRouteOutcome::Created {
            id: PingId::new(4),
            evicted: Some(PingId::new(2)),
        }
    );

    // 插入第 5 条（priority=5）：剩余 id=1(p3,e110), id=3(p3,e90), id=4(p3,e110) -> 淘汰最早过期的 id=3
    let out5 = router
        .submit(
            PingRequest::new(
                Vec2::new(50.0, 0.0),
                PingKind::Danger,
                PingOwnerId::new(5),
                10,
            )
            .with_lifetime_ticks(100),
        )
        .expect("ping 5");
    assert_eq!(
        out5,
        PingRouteOutcome::Created {
            id: PingId::new(5),
            evicted: Some(PingId::new(3)),
        }
    );

    // 插入第 6 条（priority=5）：剩余 id=1(p3,e110), id=4(p3,e110), id=5(p5,e110) -> 同优先级同过期，PingId 升序淘汰 id=1
    let out6 = router
        .submit(
            PingRequest::new(
                Vec2::new(60.0, 0.0),
                PingKind::Danger,
                PingOwnerId::new(6),
                10,
            )
            .with_lifetime_ticks(100),
        )
        .expect("ping 6");
    assert_eq!(
        out6,
        PingRouteOutcome::Created {
            id: PingId::new(6),
            evicted: Some(PingId::new(1)),
        }
    );

    // 推进到过期时间后自动全部清理
    let pruned = router.advance_to(110).expect("advance to expiry");
    assert_eq!(pruned, 3);
    assert!(router.is_empty());
}

#[test]
fn edge_projection_clamps_offscreen_and_guards_zero_viewport_center_and_non_finite() {
    let cfg = PingRouterConfig {
        max_active_pings: 8,
        lifetime_ticks: 100,
        cooldown_ticks: 0,
        merge_radius: 0.0,
    };
    let mut router = MinimapPingRouter::try_new(cfg).expect("valid config");

    // 1. 视口中心（零方向向量）
    let _ = router
        .submit(PingRequest::new(
            Vec2::new(100.0, 50.0),
            PingKind::Info,
            PingOwnerId::new(1),
            1,
        ))
        .expect("center ping");
    // 2. 视口内偏右
    let _ = router
        .submit(PingRequest::new(
            Vec2::new(150.0, 75.0),
            PingKind::Move,
            PingOwnerId::new(2),
            1,
        ))
        .expect("inside ping");
    // 3. 视口外正右方（dx=200, dy=0）
    let _ = router
        .submit(PingRequest::new(
            Vec2::new(300.0, 50.0),
            PingKind::Danger,
            PingOwnerId::new(3),
            1,
        ))
        .expect("outside right");
    // 4. 视口外左上方对角（dx=-200, dy=100）
    let _ = router
        .submit(PingRequest::new(
            Vec2::new(-100.0, 150.0),
            PingKind::Objective,
            PingOwnerId::new(4),
            1,
        ))
        .expect("outside top-left");

    let viewport = PingViewportRect::new(Vec2::new(100.0, 50.0), Vec2::new(100.0, 50.0))
        .with_edge_margin_norm(0.1);
    let indicators = router.project_indicators(viewport);
    assert_eq!(indicators.len(), 4);
    for ind in &indicators {
        assert!(ind.is_finite());
        assert!(ind.normalized_pos.x.abs() <= 0.9 + 1e-5);
        assert!(ind.normalized_pos.y.abs() <= 0.9 + 1e-5);
    }

    // 中心点零向量防护
    assert!(!indicators[0].clamped);
    assert_eq!(indicators[0].normalized_pos, Vec2::ZERO);
    assert_eq!(indicators[0].angle_rad, 0.0);
    assert_eq!(indicators[0].distance_from_center, 0.0);

    // 视口内点：nx = 50/100 = 0.5, ny = 25/50 = 0.5，未钳制
    assert!(!indicators[1].clamped);
    assert!((indicators[1].normalized_pos.x - 0.5).abs() < 1e-5);
    assert!((indicators[1].normalized_pos.y - 0.5).abs() < 1e-5);

    // 视口外正右方：钳制到 (0.9, 0.0)，angle = 0
    assert!(indicators[2].clamped);
    assert!((indicators[2].normalized_pos.x - 0.9).abs() < 1e-5);
    assert!(indicators[2].normalized_pos.y.abs() < 1e-5);
    assert!(indicators[2].angle_rad.abs() < 1e-5);
    assert!((indicators[2].distance_from_center - 200.0).abs() < 1e-4);

    // 视口外左上方：nx=-2, ny=2 -> 钳制到 (-0.9, 0.9)
    assert!(indicators[3].clamped);
    assert!((indicators[3].normalized_pos.x + 0.9).abs() < 1e-5);
    assert!((indicators[3].normalized_pos.y - 0.9).abs() < 1e-5);
    assert!(indicators[3].angle_rad > FRAC_PI_2 && indicators[3].angle_rad < PI);

    // 零尺寸视口与 NaN/Inf 视口参数零除/零 Panic 防御
    let degenerate_viewports = [
        PingViewportRect::new(Vec2::new(100.0, 50.0), Vec2::ZERO),
        PingViewportRect::new(Vec2::new(100.0, 50.0), Vec2::new(-10.0, 0.0)),
        PingViewportRect::new(
            Vec2::new(f32::NAN, f32::INFINITY),
            Vec2::new(f32::NAN, f32::NEG_INFINITY),
        )
        .with_edge_margin_norm(f32::NAN),
    ];
    let mut scratch: Vec<EdgeIndicator> = Vec::new();
    for vp in degenerate_viewports {
        assert!(vp.is_degenerate());
        router.project_indicators_into(vp, &mut scratch);
        assert_eq!(scratch.len(), 4);
        for ind in &scratch {
            assert!(ind.is_finite());
            assert!(ind.normalized_pos.x.abs() <= 1.0 + 1e-5);
            assert!(ind.normalized_pos.y.abs() <= 1.0 + 1e-5);
        }
    }
}

#[test]
fn boundary_errors_for_nan_coords_zero_capacity_and_tick_regression_never_panic() {
    let mut zero_cap_router = MinimapPingRouter::new(PingRouterConfig {
        max_active_pings: 0,
        lifetime_ticks: 60,
        cooldown_ticks: 0,
        merge_radius: f32::NAN,
    });
    assert_eq!(zero_cap_router.config().merge_radius, 0.0);
    assert_eq!(
        zero_cap_router.submit(PingRequest::new(
            Vec2::new(1.0, 2.0),
            PingKind::Info,
            PingOwnerId::new(1),
            1,
        )),
        Err(PingRouterError::ZeroCapacity)
    );

    let mut router = MinimapPingRouter::default();
    assert_eq!(
        router.submit(PingRequest::new(
            Vec2::new(f32::NAN, 0.0),
            PingKind::Danger,
            PingOwnerId::new(1),
            10,
        )),
        Err(PingRouterError::InvalidWorldPosition)
    );
    assert_eq!(
        router.submit(PingRequest::new(
            Vec2::new(0.0, f32::INFINITY),
            PingKind::Danger,
            PingOwnerId::new(1),
            10,
        )),
        Err(PingRouterError::InvalidWorldPosition)
    );

    let _ = router
        .submit(PingRequest::new(
            Vec2::new(10.0, 10.0),
            PingKind::Move,
            PingOwnerId::new(1),
            50,
        ))
        .expect("valid tick 50");

    assert_eq!(
        router.advance_to(49),
        Err(PingRouterError::TickRegression {
            current_tick: 50,
            requested_tick: 49,
        })
    );
    assert_eq!(
        router.submit(PingRequest::new(
            Vec2::new(20.0, 20.0),
            PingKind::Move,
            PingOwnerId::new(2),
            40,
        )),
        Err(PingRouterError::TickRegression {
            current_tick: 50,
            requested_tick: 40,
        })
    );
    assert_eq!(
        router.submit(
            PingRequest::new(
                Vec2::new(20.0, 20.0),
                PingKind::Move,
                PingOwnerId::new(2),
                60,
            )
            .with_lifetime_ticks(0)
        ),
        Err(PingRouterError::ZeroLifetime)
    );
}

#[test]
fn dual_run_hash_determinism_and_pie_participant_zero_residual_restore() {
    assert!(!MINIMAP_PING_ROUTER_STATE_HASH_DOMAIN.is_empty());

    let cfg = PingRouterConfig {
        max_active_pings: 4,
        lifetime_ticks: 90,
        cooldown_ticks: 10,
        merge_radius: 12.0,
    };
    let viewport = PingViewportRect::new(Vec2::new(50.0, -25.0), Vec2::new(80.0, 60.0))
        .with_edge_margin_norm(0.05);

    let script = [
        PingRequest::new(
            Vec2::new(10.0, 20.0),
            PingKind::Info,
            PingOwnerId::new(1),
            10,
        ),
        PingRequest::new(
            Vec2::new(14.0, 23.0),
            PingKind::Info,
            PingOwnerId::new(1),
            15,
        ), // 冷却拒绝
        PingRequest::new(
            Vec2::new(14.0, 23.0),
            PingKind::Info,
            PingOwnerId::new(1),
            20,
        ), // 同源合并
        PingRequest::new(
            Vec2::new(200.0, -150.0),
            PingKind::Danger,
            PingOwnerId::new(2),
            22,
        ),
        PingRequest::new(
            Vec2::new(-300.0, 120.0),
            PingKind::Objective,
            PingOwnerId::new(3),
            25,
        ),
        PingRequest::new(
            Vec2::new(50.0, -25.0),
            PingKind::Assist,
            PingOwnerId::new(4),
            28,
        ),
        PingRequest::new(
            Vec2::new(400.0, 400.0),
            PingKind::Custom(7),
            PingOwnerId::new(5),
            35,
        ), // 触发满容量淘汰
    ];

    let mut run_a = MinimapPingRouter::try_new(cfg).expect("valid router a");
    let mut run_b = MinimapPingRouter::try_new(cfg).expect("valid router b");
    assert_eq!(
        run_a.participant_name(),
        MINIMAP_PING_ROUTER_PIE_PARTICIPANT_NAME
    );

    // 编辑器态预先放入一条初始标记并捕获 PIE 快照
    let _ = run_a
        .submit(PingRequest::new(
            Vec2::new(0.0, 0.0),
            PingKind::Objective,
            PingOwnerId::new(99),
            1,
        ))
        .expect("editor baseline ping");
    let _ = run_b
        .submit(PingRequest::new(
            Vec2::new(0.0, 0.0),
            PingKind::Objective,
            PingOwnerId::new(99),
            1,
        ))
        .expect("editor baseline ping b");

    let baseline_hash = run_a.state_hash();
    assert_eq!(baseline_hash, run_b.state_hash());

    // 捕获 PIE 快照不得污染 state_hash
    run_a.capture_pie_snapshot();
    assert_eq!(run_a.state_hash(), baseline_hash);

    // 进入 PIE 前清零运行态
    run_a.reset_pie_state();
    run_b.reset_pie_state();
    assert!(run_a.is_empty());
    assert_eq!(run_a.current_tick(), 0);
    assert_eq!(run_a.next_ping_id(), 1);
    assert_eq!(run_a.state_hash(), run_b.state_hash());

    // 双跑执行完全相同的指令序列，每步状态哈希与边缘指示哈希必须逐比特一致
    for req in script {
        let res_a = run_a.submit(req);
        let res_b = run_b.submit(req);
        assert_eq!(res_a, res_b);
        assert_eq!(run_a.state_hash(), run_b.state_hash());

        let ind_a = run_a.project_indicators(viewport);
        let ind_b = run_b.project_indicators(viewport);
        assert_eq!(ind_a, ind_b);
        assert_eq!(edge_indicators_hash(&ind_a), edge_indicators_hash(&ind_b));
    }

    assert_ne!(run_a.state_hash(), baseline_hash);

    // 退出 PIE 恢复快照：零残留，state_hash 与初始编辑器基线逐比特一致
    run_a.restore_pie_snapshot();
    assert_eq!(run_a.state_hash(), baseline_hash);
    assert_eq!(run_a.active_count(), 1);
    assert_eq!(run_a.current_tick(), 1);
    assert_eq!(run_a.next_ping_id(), 2);
    assert!(run_a.get(PingId::new(1)).is_some());
    assert!(run_a.owner_last_ping_tick(PingOwnerId::new(1)).is_none());
    assert_eq!(run_a.owner_last_ping_tick(PingOwnerId::new(99)), Some(1));
}

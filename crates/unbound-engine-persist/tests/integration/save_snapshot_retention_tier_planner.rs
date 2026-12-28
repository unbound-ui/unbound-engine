use std::panic::{AssertUnwindSafe, catch_unwind};

use unbound_engine_core::pie::PieParticipant;
use unbound_engine_persist::{
    RetentionActionKind, RetentionActionReason, RetentionTier, RetentionTierPlannerConfig,
    RetentionTierPlannerError, SaveSnapshotRetentionTierPlanner, SnapshotRetentionMetadata,
    SnapshotRetentionPriority, TierQuotaPolicy,
};

#[allow(clippy::too_many_arguments)]
fn make_snapshot(
    id: &str,
    tier: RetentionTier,
    size_bytes: u64,
    created_tick: u64,
    last_accessed_tick: u64,
    priority: SnapshotRetentionPriority,
    pinned: bool,
    protected_milestone: bool,
) -> SnapshotRetentionMetadata {
    SnapshotRetentionMetadata {
        snapshot_id: String::from(id),
        slot_key: String::from("campaign_alpha"),
        tier,
        size_bytes,
        created_tick,
        last_accessed_tick,
        priority,
        pinned,
        protected_milestone,
    }
}

fn compact_config() -> RetentionTierPlannerConfig {
    RetentionTierPlannerConfig {
        hot: TierQuotaPolicy {
            max_snapshots: 2,
            max_bytes: 2048,
            max_age_ticks: Some(100),
            min_retain_count: 1,
        },
        warm: TierQuotaPolicy {
            max_snapshots: 2,
            max_bytes: 4096,
            max_age_ticks: Some(300),
            min_retain_count: 1,
        },
        cold: TierQuotaPolicy {
            max_snapshots: 2,
            max_bytes: 4096,
            max_age_ticks: Some(600),
            min_retain_count: 1,
        },
        global_max_bytes: None,
        global_min_retain_count: 1,
        max_tracked_snapshots: 32,
        pin_exempts_from_demotion: true,
    }
}

#[test]
fn cascade_demotion_and_eviction_on_tier_quota_overflow() {
    let Ok(mut planner) = SaveSnapshotRetentionTierPlanner::with_config(compact_config()) else {
        panic!("valid config expected");
    };

    // Hot 层放入 3 个快照（上限 2），最低优先级/最旧的应降级到 Warm。
    // Warm 层已有 2 个快照，接收 Hot 降级后变 3 个，再把最旧的降级到 Cold。
    // Cold 层已有 2 个快照，接收 Warm 降级后变 3 个，再把最旧的淘汰。
    let initial = [
        make_snapshot(
            "hot_auto_old",
            RetentionTier::Hot,
            512,
            10,
            10,
            SnapshotRetentionPriority::Autosave,
            false,
            false,
        ),
        make_snapshot(
            "hot_manual_mid",
            RetentionTier::Hot,
            512,
            20,
            25,
            SnapshotRetentionPriority::Manual,
            false,
            false,
        ),
        make_snapshot(
            "hot_checkpoint_new",
            RetentionTier::Hot,
            512,
            30,
            35,
            SnapshotRetentionPriority::Checkpoint,
            false,
            false,
        ),
        make_snapshot(
            "warm_auto_old",
            RetentionTier::Warm,
            1024,
            5,
            5,
            SnapshotRetentionPriority::Autosave,
            false,
            false,
        ),
        make_snapshot(
            "warm_manual_keep",
            RetentionTier::Warm,
            1024,
            15,
            20,
            SnapshotRetentionPriority::Manual,
            false,
            false,
        ),
        make_snapshot(
            "cold_auto_oldest",
            RetentionTier::Cold,
            1024,
            1,
            1,
            SnapshotRetentionPriority::Autosave,
            false,
            false,
        ),
        make_snapshot(
            "cold_quick_keep",
            RetentionTier::Cold,
            1024,
            8,
            8,
            SnapshotRetentionPriority::Quicksave,
            false,
            false,
        ),
    ];

    for snap in initial {
        assert!(planner.register_snapshot(snap).is_ok());
    }

    let plan = planner.plan_retention(50);
    assert_eq!(plan.demoted_count, 2);
    assert_eq!(plan.evicted_count, 1);
    assert_eq!(plan.reclaimed_bytes, 1024);
    assert!(!plan.unresolved_hot_overflow);
    assert!(!plan.unresolved_warm_overflow);
    assert!(!plan.unresolved_cold_overflow);

    assert_eq!(plan.actions.len(), 3);
    assert_eq!(plan.actions[0].snapshot_id, "hot_auto_old");
    assert_eq!(
        plan.actions[0].kind,
        RetentionActionKind::Demote {
            from: RetentionTier::Hot,
            to: RetentionTier::Warm,
        }
    );
    assert_eq!(
        plan.actions[0].reason,
        RetentionActionReason::TierCountExceeded
    );

    assert_eq!(plan.actions[1].snapshot_id, "warm_auto_old");
    assert_eq!(
        plan.actions[1].kind,
        RetentionActionKind::Demote {
            from: RetentionTier::Warm,
            to: RetentionTier::Cold,
        }
    );

    assert_eq!(plan.actions[2].snapshot_id, "cold_auto_oldest");
    assert_eq!(
        plan.actions[2].kind,
        RetentionActionKind::Evict {
            from: RetentionTier::Cold,
        }
    );

    assert!(planner.commit_plan(&plan).is_ok());
    assert_eq!(
        planner.get_snapshot("hot_auto_old").map(|s| s.tier),
        Some(RetentionTier::Warm)
    );
    assert_eq!(
        planner.get_snapshot("warm_auto_old").map(|s| s.tier),
        Some(RetentionTier::Cold)
    );
    assert!(planner.get_snapshot("cold_auto_oldest").is_none());

    let stats = planner.stats();
    assert_eq!(stats.tracked_snapshots, 6);
    assert_eq!(stats.hot.snapshot_count, 2);
    assert_eq!(stats.warm.snapshot_count, 2);
    assert_eq!(stats.cold.snapshot_count, 2);
    assert_eq!(stats.total_plans_committed, 1);
    assert_eq!(stats.total_demotions_committed, 2);
    assert_eq!(stats.total_evictions_committed, 1);
    assert_eq!(stats.total_reclaimed_bytes, 1024);
}

#[test]
fn pinned_and_milestone_snapshots_are_exempt_from_demotion_and_eviction() {
    let mut cfg = compact_config();
    cfg.hot.max_snapshots = 1;
    cfg.hot.max_bytes = 1024;
    cfg.hot.min_retain_count = 0;
    cfg.cold.max_snapshots = 1;
    cfg.cold.max_bytes = 1024;
    cfg.cold.min_retain_count = 0;
    cfg.global_min_retain_count = 0;

    let Ok(mut planner) = SaveSnapshotRetentionTierPlanner::with_config(cfg) else {
        panic!("valid config expected");
    };

    // Hot 层 2 个全部受保护（1 个 pinned，1 个 protected_milestone），均不可降级。
    assert!(
        planner
            .register_snapshot(make_snapshot(
                "hot_pinned",
                RetentionTier::Hot,
                900,
                1,
                1,
                SnapshotRetentionPriority::Autosave,
                true,
                false,
            ))
            .is_ok()
    );
    assert!(
        planner
            .register_snapshot(make_snapshot(
                "hot_milestone",
                RetentionTier::Hot,
                900,
                2,
                2,
                SnapshotRetentionPriority::Milestone,
                false,
                true,
            ))
            .is_ok()
    );
    // Cold 层 2 个全部受保护，均不可淘汰。
    assert!(
        planner
            .register_snapshot(make_snapshot(
                "cold_pinned",
                RetentionTier::Cold,
                800,
                1,
                1,
                SnapshotRetentionPriority::Autosave,
                true,
                false,
            ))
            .is_ok()
    );
    assert!(
        planner
            .register_snapshot(make_snapshot(
                "cold_milestone",
                RetentionTier::Cold,
                800,
                2,
                2,
                SnapshotRetentionPriority::Milestone,
                false,
                true,
            ))
            .is_ok()
    );

    let plan = planner.plan_retention(999);
    assert!(plan.actions.is_empty());
    assert!(plan.unresolved_hot_overflow);
    assert!(plan.unresolved_cold_overflow);
    assert!(plan.protected_skipped_ids.contains("hot_pinned"));
    assert!(plan.protected_skipped_ids.contains("hot_milestone"));
    assert!(plan.protected_skipped_ids.contains("cold_pinned"));
    assert!(plan.protected_skipped_ids.contains("cold_milestone"));

    // 取消 cold_pinned 钉选后，即可正常被淘汰。
    assert!(planner.set_pinned("cold_pinned", false).is_ok());
    let plan_after_unpin = planner.plan_and_commit(1000);
    assert_eq!(plan_after_unpin.evicted_count, 1);
    assert!(planner.get_snapshot("cold_pinned").is_none());
    assert!(planner.get_snapshot("cold_milestone").is_some());
}

#[test]
fn min_retain_floor_prevents_over_eviction_and_over_demotion() {
    let mut cfg = compact_config();
    cfg.hot.max_snapshots = 2;
    cfg.hot.max_bytes = 512; // 单快照即超字节预算
    cfg.hot.min_retain_count = 1; // 热层至少兜底保留 1 个
    cfg.cold.max_snapshots = 2;
    cfg.cold.max_bytes = 512;
    cfg.cold.min_retain_count = 1;
    cfg.global_max_bytes = Some(1024);
    cfg.global_min_retain_count = 2; // 全局至少保留 2 个

    let Ok(mut planner) = SaveSnapshotRetentionTierPlanner::with_config(cfg) else {
        panic!("valid config expected");
    };

    assert!(
        planner
            .register_snapshot(make_snapshot(
                "hot_large_1",
                RetentionTier::Hot,
                1024,
                10,
                10,
                SnapshotRetentionPriority::Autosave,
                false,
                false,
            ))
            .is_ok()
    );
    assert!(
        planner
            .register_snapshot(make_snapshot(
                "hot_large_2",
                RetentionTier::Hot,
                1024,
                20,
                20,
                SnapshotRetentionPriority::Manual,
                false,
                false,
            ))
            .is_ok()
    );
    assert!(
        planner
            .register_snapshot(make_snapshot(
                "cold_large_old",
                RetentionTier::Cold,
                1024,
                5,
                5,
                SnapshotRetentionPriority::Autosave,
                false,
                false,
            ))
            .is_ok()
    );

    let plan = planner.plan_and_commit(50);
    // hot_large_1 降级到 Warm，hot_large_2 受 Hot min_retain_count=1 兜底保留在 Hot。
    assert_eq!(
        planner.get_snapshot("hot_large_2").map(|s| s.tier),
        Some(RetentionTier::Hot)
    );
    assert_eq!(planner.tier_usage(RetentionTier::Hot).snapshot_count, 1);
    assert!(plan.unresolved_hot_overflow);
    // 全局至少保留 2 个快照（即使总字节超出 global_max_bytes = 1024）。
    assert!(planner.stats().tracked_snapshots >= 2);
    assert!(plan.unresolved_global_overflow);
}

#[test]
fn state_digest_is_order_independent_and_commit_rejects_stale_plan() {
    let cfg = compact_config();
    let Ok(mut planner_a) = SaveSnapshotRetentionTierPlanner::with_config(cfg.clone()) else {
        panic!("planner_a creation failed");
    };
    let Ok(mut planner_b) = SaveSnapshotRetentionTierPlanner::with_config(cfg) else {
        panic!("planner_b creation failed");
    };

    let s1 = make_snapshot(
        "snap_01",
        RetentionTier::Hot,
        600,
        10,
        12,
        SnapshotRetentionPriority::Autosave,
        false,
        false,
    );
    let s2 = make_snapshot(
        "snap_02",
        RetentionTier::Hot,
        700,
        11,
        15,
        SnapshotRetentionPriority::Quicksave,
        false,
        false,
    );
    let s3 = make_snapshot(
        "snap_03",
        RetentionTier::Hot,
        800,
        12,
        18,
        SnapshotRetentionPriority::Manual,
        false,
        false,
    );

    // 不同顺序注册同一组快照
    for s in [s1.clone(), s2.clone(), s3.clone()] {
        assert!(planner_a.register_snapshot(s).is_ok());
    }
    for s in [s3, s1, s2] {
        assert!(planner_b.register_snapshot(s).is_ok());
    }

    assert_eq!(planner_a.state_digest(), planner_b.state_digest());

    let plan_a = planner_a.plan_retention(40);
    let plan_b = planner_b.plan_retention(40);
    assert_eq!(plan_a, plan_b);

    // 若在 commit 前目标快照被钉选，commit_plan 必须整批拒绝且状态摘要零变化。
    let digest_before_pin = planner_a.state_digest();
    assert!(
        planner_a
            .set_pinned(&plan_a.actions[0].snapshot_id, true)
            .is_ok()
    );
    let digest_after_pin = planner_a.state_digest();
    assert_ne!(digest_before_pin, digest_after_pin);

    let err = planner_a.commit_plan(&plan_a);
    assert!(matches!(
        err,
        Err(RetentionTierPlannerError::PlanMismatch { .. })
    ));
    assert_eq!(planner_a.state_digest(), digest_after_pin);
    assert_eq!(planner_a.stats().total_plans_committed, 0);

    // planner_b 正常提交后状态推进。
    assert!(planner_b.commit_plan(&plan_b).is_ok());
    assert_eq!(planner_b.stats().total_plans_committed, 1);
}

#[test]
fn pie_snapshot_rollback_covers_normal_and_panic_paths() {
    let cfg = compact_config();
    let Ok(mut planner) = SaveSnapshotRetentionTierPlanner::with_config(cfg.clone()) else {
        panic!("planner creation failed");
    };

    assert!(
        planner
            .register_snapshot(make_snapshot(
                "editor/baseline_hot",
                RetentionTier::Hot,
                1024,
                10,
                10,
                SnapshotRetentionPriority::Checkpoint,
                false,
                false,
            ))
            .is_ok()
    );
    assert!(
        planner
            .register_snapshot(make_snapshot(
                "editor/baseline_cold",
                RetentionTier::Cold,
                1024,
                5,
                5,
                SnapshotRetentionPriority::Autosave,
                false,
                false,
            ))
            .is_ok()
    );

    let baseline_digest = planner.state_digest();
    assert_eq!(PieParticipant::state_hash(&planner), baseline_digest);
    assert_eq!(
        PieParticipant::participant_name(&planner),
        "SaveSnapshotRetentionTierPlanner"
    );

    // 1. 正常 PIE 会话：capture -> 变更 + 规划提交 -> restore 零残留。
    planner.capture_pie_snapshot();
    assert!(
        planner
            .register_snapshot(make_snapshot(
                "pie/ephemeral_hot_1",
                RetentionTier::Hot,
                1024,
                20,
                20,
                SnapshotRetentionPriority::Autosave,
                false,
                false,
            ))
            .is_ok()
    );
    assert!(
        planner
            .register_snapshot(make_snapshot(
                "pie/ephemeral_hot_2",
                RetentionTier::Hot,
                1024,
                21,
                21,
                SnapshotRetentionPriority::Autosave,
                false,
                false,
            ))
            .is_ok()
    );
    let _ = planner.plan_and_commit(200);
    assert_ne!(planner.state_digest(), baseline_digest);

    planner.restore_pie_snapshot();
    assert_eq!(planner.state_digest(), baseline_digest);
    assert_eq!(planner.stats().tracked_snapshots, 2);
    assert_eq!(planner.stats().total_plans_committed, 0);
    assert!(planner.get_snapshot("pie/ephemeral_hot_1").is_none());

    // 2. Panic 路径 PIE 会话：capture -> 变更并触发 panic -> unwind -> restore 零残留。
    planner.capture_pie_snapshot();
    let unwind_result = catch_unwind(AssertUnwindSafe(|| {
        let _ = planner.register_snapshot(make_snapshot(
            "pie/panic_temp",
            RetentionTier::Hot,
            512,
            30,
            30,
            SnapshotRetentionPriority::Autosave,
            false,
            false,
        ));
        let _ = planner.touch_snapshot("editor/baseline_hot", 99);
        let _ = planner.plan_and_commit(999);
        panic!("simulated PIE session panic");
    }));
    assert!(unwind_result.is_err());
    assert_ne!(planner.state_digest(), baseline_digest);

    planner.restore_pie_snapshot();
    assert_eq!(planner.state_digest(), baseline_digest);
    assert_eq!(planner.stats().tracked_snapshots, 2);
    assert!(planner.get_snapshot("editor/baseline_hot").is_some());
    assert!(planner.get_snapshot("pie/panic_temp").is_none());

    // 3. 显式 PIE 重置清空全部运行态并保留配置。
    planner.reset_pie_state();
    assert_eq!(planner.stats().tracked_snapshots, 0);
    assert_eq!(planner.stats().total_plans_committed, 0);
    assert_eq!(planner.config(), &cfg);
}

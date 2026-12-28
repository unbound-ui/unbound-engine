use unbound_engine_assets::{
    ASSET_LOD_TIER_BUDGET_PLANNER_STATE_HASH_DOMAIN, AssetLodTierBudgetPlanner, LodAssetDescriptor,
    LodAssetId, LodDemandSample, LodPlannerConfig, LodTierSpec, LodTransitionAction,
};

fn three_tier_asset(
    id: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    pinned_base_tier: u8,
) -> LodAssetDescriptor {
    LodAssetDescriptor {
        asset_id: LodAssetId(id),
        tiers: vec![
            LodTierSpec {
                tier: 0,
                cumulative_bytes: t0,
            },
            LodTierSpec {
                tier: 1,
                cumulative_bytes: t1,
            },
            LodTierSpec {
                tier: 2,
                cumulative_bytes: t2,
            },
        ],
        pinned_base_tier,
    }
}

fn demand(
    id: u64,
    desired_tier: u8,
    importance_score: u32,
    pin_high_detail: bool,
) -> LodDemandSample {
    LodDemandSample {
        asset_id: LodAssetId(id),
        desired_tier,
        importance_score,
        pin_high_detail,
    }
}

#[test]
fn pinned_baseline_guard_prevents_illegal_demotion_and_halts_promotions() {
    let config = LodPlannerConfig {
        total_budget_bytes: 150,
        max_promotions_per_tick: 4,
        tier_switch_cooldown_ticks: 2,
        upgrade_headroom_bytes: 0,
    };
    let mut planner = AssetLodTierBudgetPlanner::new(config);
    planner.register_asset(three_tier_asset(1, 500, 300, 100, 2));
    planner.register_asset(three_tier_asset(2, 500, 300, 100, 2));

    let summary = planner.plan_tick(1, &[demand(1, 0, 100, true), demand(2, 0, 100, true)]);

    assert!(summary.budget_exceeded_by_pinned);
    assert!(summary.actions.is_empty());
    assert_eq!(summary.projected_used_bytes, 200);
    assert_eq!(planner.current_tier(LodAssetId(1)), Some(2));
    assert_eq!(planner.current_tier(LodAssetId(2)), Some(2));
}

#[test]
fn pinned_exceeded_still_demotes_previously_upgraded_assets_down_to_pinned_base() {
    let config = LodPlannerConfig {
        total_budget_bytes: 600,
        max_promotions_per_tick: 4,
        tier_switch_cooldown_ticks: 2,
        upgrade_headroom_bytes: 0,
    };
    let mut planner = AssetLodTierBudgetPlanner::new(config);
    planner.register_asset(three_tier_asset(1, 500, 300, 100, 2));
    let _ = planner.plan_tick(1, &[demand(1, 0, 50, false)]);
    assert_eq!(planner.current_tier(LodAssetId(1)), Some(0));

    planner.register_asset(three_tier_asset(2, 800, 700, 600, 2));

    let summary = planner.plan_tick(2, &[demand(1, 0, 50, false), demand(2, 0, 100, true)]);
    assert!(summary.budget_exceeded_by_pinned);
    assert_eq!(planner.current_tier(LodAssetId(1)), Some(2));
    assert_eq!(planner.current_tier(LodAssetId(2)), Some(2));
    assert_eq!(summary.projected_used_bytes, 700);
    assert_eq!(
        summary.actions,
        vec![LodTransitionAction::Demote {
            asset_id: LodAssetId(1),
            from_tier: 0,
            to_tier: 2,
            freed_bytes: 400,
        }]
    );
}

#[test]
fn demote_before_promote_and_strict_headroom_enforcement() {
    let config = LodPlannerConfig {
        total_budget_bytes: 650,
        max_promotions_per_tick: 4,
        tier_switch_cooldown_ticks: 2,
        upgrade_headroom_bytes: 50,
    };
    let mut planner = AssetLodTierBudgetPlanner::new(config);
    planner.register_asset(three_tier_asset(1, 500, 300, 100, 2));
    planner.register_asset(three_tier_asset(2, 500, 300, 100, 2));

    let tick1 = planner.plan_tick(1, &[demand(1, 0, 90, false)]);
    assert_eq!(
        tick1.actions,
        vec![LodTransitionAction::Promote {
            asset_id: LodAssetId(1),
            from_tier: 2,
            to_tier: 0,
            delta_bytes: 400,
        }]
    );
    assert_eq!(tick1.projected_used_bytes, 600);

    let tick2 = planner.plan_tick(2, &[demand(1, 2, 10, false), demand(2, 0, 100, false)]);
    assert_eq!(
        tick2.actions,
        vec![
            LodTransitionAction::Demote {
                asset_id: LodAssetId(1),
                from_tier: 0,
                to_tier: 2,
                freed_bytes: 400,
            },
            LodTransitionAction::Promote {
                asset_id: LodAssetId(2),
                from_tier: 2,
                to_tier: 0,
                delta_bytes: 400,
            },
        ]
    );
    assert_eq!(tick2.projected_used_bytes, 600);
    assert_eq!(planner.current_tier(LodAssetId(1)), Some(2));
    assert_eq!(planner.current_tier(LodAssetId(2)), Some(0));

    let config_tight = LodPlannerConfig {
        total_budget_bytes: 649,
        max_promotions_per_tick: 4,
        tier_switch_cooldown_ticks: 2,
        upgrade_headroom_bytes: 50,
    };
    let mut tight_planner = AssetLodTierBudgetPlanner::new(config_tight);
    tight_planner.register_asset(three_tier_asset(1, 500, 300, 100, 2));
    tight_planner.register_asset(three_tier_asset(2, 500, 300, 100, 2));

    let tight_tick = tight_planner.plan_tick(1, &[demand(1, 0, 100, false)]);
    assert_eq!(
        tight_tick.actions,
        vec![LodTransitionAction::Promote {
            asset_id: LodAssetId(1),
            from_tier: 2,
            to_tier: 1,
            delta_bytes: 200,
        }]
    );
    assert_eq!(tight_tick.projected_used_bytes, 400);
}

#[test]
fn budget_pressure_demotion_follows_exact_deterministic_tie_breaking_order() {
    let config = LodPlannerConfig {
        total_budget_bytes: 1200,
        max_promotions_per_tick: 10,
        tier_switch_cooldown_ticks: 0,
        upgrade_headroom_bytes: 0,
    };
    let mut planner = AssetLodTierBudgetPlanner::new(config);
    planner.register_asset(three_tier_asset(10, 300, 100, 50, 2));
    planner.register_asset(three_tier_asset(20, 300, 100, 50, 2));
    planner.register_asset(three_tier_asset(30, 300, 200, 50, 2));
    planner.register_asset(three_tier_asset(40, 300, 100, 50, 2));

    let up = planner.plan_tick(
        1,
        &[
            demand(10, 0, 50, false),
            demand(20, 0, 50, false),
            demand(30, 0, 50, false),
            demand(40, 0, 50, true),
        ],
    );
    assert_eq!(up.projected_used_bytes, 1200);

    planner.register_asset(LodAssetDescriptor {
        asset_id: LodAssetId(99),
        tiers: vec![LodTierSpec {
            tier: 0,
            cumulative_bytes: 450,
        }],
        pinned_base_tier: 0,
    });

    let pressure = planner.plan_tick(
        2,
        &[
            demand(10, 0, 50, false),
            demand(20, 0, 50, false),
            demand(30, 0, 50, false),
            demand(40, 0, 10, true),
        ],
    );
    assert!(!pressure.budget_exceeded_by_pinned);
    assert_eq!(pressure.projected_used_bytes, 1150);
    assert_eq!(planner.current_tier(LodAssetId(40)), Some(0));
    assert_eq!(planner.current_tier(LodAssetId(20)), Some(1));
    assert_eq!(planner.current_tier(LodAssetId(10)), Some(1));
    assert_eq!(planner.current_tier(LodAssetId(30)), Some(1));

    let demoted_ids: Vec<LodAssetId> = pressure
        .actions
        .iter()
        .filter_map(|action| match *action {
            LodTransitionAction::Demote { asset_id, .. } => Some(asset_id),
            LodTransitionAction::Promote { .. } => None,
        })
        .collect();
    assert_eq!(
        demoted_ids,
        vec![LodAssetId(20), LodAssetId(10), LodAssetId(30)]
    );
}

#[test]
fn lower_importance_is_demoted_before_higher_importance_and_duplicate_demands_merge() {
    let config = LodPlannerConfig {
        total_budget_bytes: 800,
        max_promotions_per_tick: 4,
        tier_switch_cooldown_ticks: 0,
        upgrade_headroom_bytes: 0,
    };
    let mut planner = AssetLodTierBudgetPlanner::new(config);
    planner.register_asset(three_tier_asset(1, 400, 300, 100, 2));
    planner.register_asset(three_tier_asset(2, 400, 100, 50, 2));

    let _ = planner.plan_tick(
        1,
        &[
            demand(1, 2, 10, false),
            demand(1, 0, 20, false),
            demand(2, 0, 90, false),
        ],
    );
    assert_eq!(planner.current_tier(LodAssetId(1)), Some(0));
    assert_eq!(planner.current_tier(LodAssetId(2)), Some(0));

    planner.register_asset(LodAssetDescriptor {
        asset_id: LodAssetId(3),
        tiers: vec![LodTierSpec {
            tier: 0,
            cumulative_bytes: 100,
        }],
        pinned_base_tier: 0,
    });

    let summary = planner.plan_tick(2, &[demand(1, 0, 20, false), demand(2, 0, 90, false)]);
    assert_eq!(summary.projected_used_bytes, 800);
    assert_eq!(planner.current_tier(LodAssetId(1)), Some(1));
    assert_eq!(planner.current_tier(LodAssetId(2)), Some(0));
    assert_eq!(
        summary.actions,
        vec![LodTransitionAction::Demote {
            asset_id: LodAssetId(1),
            from_tier: 0,
            to_tier: 1,
            freed_bytes: 100,
        }]
    );
}

#[test]
fn cooldown_prevents_thrashing_unless_pin_high_detail_override() {
    let config = LodPlannerConfig {
        total_budget_bytes: 1000,
        max_promotions_per_tick: 4,
        tier_switch_cooldown_ticks: 5,
        upgrade_headroom_bytes: 0,
    };
    let mut planner = AssetLodTierBudgetPlanner::new(config);
    planner.register_asset(three_tier_asset(1, 400, 200, 100, 2));
    planner.register_asset(three_tier_asset(2, 400, 200, 100, 2));

    let _ = planner.plan_tick(1, &[demand(1, 0, 80, false), demand(2, 0, 80, false)]);
    assert_eq!(planner.current_tier(LodAssetId(1)), Some(0));
    assert_eq!(planner.current_tier(LodAssetId(2)), Some(0));

    let demote_tick = planner.plan_tick(10, &[demand(1, 2, 10, false), demand(2, 2, 10, false)]);
    assert_eq!(demote_tick.actions.len(), 2);
    assert_eq!(planner.current_tier(LodAssetId(1)), Some(2));
    assert_eq!(planner.current_tier(LodAssetId(2)), Some(2));

    let tick12 = planner.plan_tick(12, &[demand(1, 0, 90, false), demand(2, 0, 90, true)]);
    assert_eq!(
        tick12.actions,
        vec![LodTransitionAction::Promote {
            asset_id: LodAssetId(2),
            from_tier: 2,
            to_tier: 0,
            delta_bytes: 300,
        }]
    );
    assert_eq!(planner.current_tier(LodAssetId(1)), Some(2));
    assert_eq!(planner.current_tier(LodAssetId(2)), Some(0));

    let tick14 = planner.plan_tick(14, &[demand(1, 0, 90, false), demand(2, 0, 90, true)]);
    assert!(tick14.actions.is_empty());
    assert_eq!(planner.current_tier(LodAssetId(1)), Some(2));

    let tick15 = planner.plan_tick(15, &[demand(1, 0, 90, false), demand(2, 0, 90, true)]);
    assert_eq!(
        tick15.actions,
        vec![LodTransitionAction::Promote {
            asset_id: LodAssetId(1),
            from_tier: 2,
            to_tier: 0,
            delta_bytes: 300,
        }]
    );
    assert_eq!(planner.current_tier(LodAssetId(1)), Some(0));
}

#[test]
fn max_promotions_per_tick_caps_upgrade_throughput_by_priority() {
    let config = LodPlannerConfig {
        total_budget_bytes: 10_000,
        max_promotions_per_tick: 2,
        tier_switch_cooldown_ticks: 0,
        upgrade_headroom_bytes: 0,
    };
    let mut planner = AssetLodTierBudgetPlanner::new(config);
    for id in 1..=4 {
        planner.register_asset(three_tier_asset(id, 400, 200, 100, 2));
    }

    let demands = vec![
        demand(1, 0, 10, false),
        demand(2, 0, 50, false),
        demand(3, 0, 30, true),
        demand(4, 0, 80, false),
    ];

    let tick1 = planner.plan_tick(1, &demands);
    assert_eq!(tick1.actions.len(), 2);
    assert_eq!(
        tick1.actions,
        vec![
            LodTransitionAction::Promote {
                asset_id: LodAssetId(3),
                from_tier: 2,
                to_tier: 0,
                delta_bytes: 300,
            },
            LodTransitionAction::Promote {
                asset_id: LodAssetId(4),
                from_tier: 2,
                to_tier: 0,
                delta_bytes: 300,
            },
        ]
    );

    let tick2 = planner.plan_tick(2, &demands);
    assert_eq!(tick2.actions.len(), 2);
    assert_eq!(
        tick2.actions,
        vec![
            LodTransitionAction::Promote {
                asset_id: LodAssetId(2),
                from_tier: 2,
                to_tier: 0,
                delta_bytes: 300,
            },
            LodTransitionAction::Promote {
                asset_id: LodAssetId(1),
                from_tier: 2,
                to_tier: 0,
                delta_bytes: 300,
            },
        ]
    );
}

#[test]
fn boundary_zero_budget_u64_max_saturation_and_unknown_assets_never_panic() {
    let zero_cfg = LodPlannerConfig {
        total_budget_bytes: 0,
        max_promotions_per_tick: 4,
        tier_switch_cooldown_ticks: 2,
        upgrade_headroom_bytes: u64::MAX,
    };
    let mut planner = AssetLodTierBudgetPlanner::new(zero_cfg);
    planner.register_asset(LodAssetDescriptor {
        asset_id: LodAssetId(1),
        tiers: vec![
            LodTierSpec {
                tier: 0,
                cumulative_bytes: u64::MAX,
            },
            LodTierSpec {
                tier: 1,
                cumulative_bytes: u64::MAX - 10,
            },
        ],
        pinned_base_tier: 1,
    });
    planner.register_asset(LodAssetDescriptor {
        asset_id: LodAssetId(2),
        tiers: vec![LodTierSpec {
            tier: 0,
            cumulative_bytes: 100,
        }],
        pinned_base_tier: 0,
    });

    let summary = planner.plan_tick(
        1,
        &[
            demand(1, 0, u32::MAX, true),
            demand(999, 0, 100, true),
            demand(2, 0, 50, false),
        ],
    );
    assert!(summary.budget_exceeded_by_pinned);
    assert_eq!(summary.projected_used_bytes, u64::MAX);
    assert!(summary.actions.is_empty());
    assert_eq!(planner.current_tier(LodAssetId(999)), None);

    let huge_budget_cfg = LodPlannerConfig {
        total_budget_bytes: u64::MAX,
        max_promotions_per_tick: 4,
        tier_switch_cooldown_ticks: 0,
        upgrade_headroom_bytes: u64::MAX,
    };
    let mut huge_planner = AssetLodTierBudgetPlanner::new(huge_budget_cfg);
    huge_planner.register_asset(three_tier_asset(1, 500, 300, 100, 2));
    let huge_summary = huge_planner.plan_tick(1, &[demand(1, 0, 100, false)]);
    assert!(huge_summary.actions.is_empty());
    assert!(!huge_summary.budget_exceeded_by_pinned);
}

#[test]
fn state_hash_is_deterministic_domain_separated_and_pie_reset_is_byte_exact() {
    assert_eq!(
        ASSET_LOD_TIER_BUDGET_PLANNER_STATE_HASH_DOMAIN,
        b"unbound.assets.asset_lod_tier_budget_planner.v1"
    );

    let config = LodPlannerConfig {
        total_budget_bytes: 2048,
        max_promotions_per_tick: 3,
        tier_switch_cooldown_ticks: 4,
        upgrade_headroom_bytes: 64,
    };
    let fresh = AssetLodTierBudgetPlanner::new(config);

    let mut planner_a = AssetLodTierBudgetPlanner::new(config);
    planner_a.register_asset(three_tier_asset(1, 600, 300, 100, 2));
    planner_a.register_asset(three_tier_asset(2, 700, 350, 120, 2));

    let mut planner_b = AssetLodTierBudgetPlanner::new(config);
    planner_b.register_asset(three_tier_asset(2, 700, 350, 120, 2));
    planner_b.register_asset(three_tier_asset(1, 600, 300, 100, 2));

    assert_eq!(planner_a.state_hash(), planner_b.state_hash());
    assert_ne!(planner_a.state_hash(), fresh.state_hash());

    let demands_a = vec![demand(1, 0, 80, false), demand(2, 1, 60, false)];
    let demands_b = vec![demand(2, 1, 60, false), demand(1, 0, 80, false)];

    let sum_a = planner_a.plan_tick(10, &demands_a);
    let sum_b = planner_b.plan_tick(10, &demands_b);
    assert_eq!(sum_a, sum_b);
    assert_eq!(planner_a.state_hash(), planner_b.state_hash());

    planner_a.reset_for_pie();
    assert_eq!(planner_a.asset_count(), 0);
    assert_eq!(planner_a.current_used_bytes(), 0);
    assert_eq!(planner_a.current_tier(LodAssetId(1)), None);
    assert_eq!(planner_a.state_hash(), fresh.state_hash());
}

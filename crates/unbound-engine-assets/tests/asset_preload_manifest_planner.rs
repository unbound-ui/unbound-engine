use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_assets::{
    AssetPreloadManifestPlanner, PreloadAssetEntry, PreloadAssetId, PreloadBudget, PreloadPlan,
    PreloadPlanError, PreloadPriority,
};

fn make_entry(
    id: u64,
    size_bytes: u64,
    priority: PreloadPriority,
    deps: &[u64],
    already_resident: bool,
) -> PreloadAssetEntry {
    PreloadAssetEntry {
        asset_id: PreloadAssetId(id),
        size_bytes,
        priority,
        dependencies: deps.iter().copied().map(PreloadAssetId).collect(),
        already_resident,
    }
}

fn flatten_plan_positions(plan: &PreloadPlan) -> BTreeMap<PreloadAssetId, (u32, usize)> {
    let mut positions = BTreeMap::new();
    for slice in &plan.slices {
        for (offset, &asset_id) in slice.assets.iter().enumerate() {
            let prev = positions.insert(asset_id, (slice.slice_index, offset));
            assert!(prev.is_none(), "duplicate asset in plan: {asset_id}");
        }
    }
    positions
}

#[test]
fn topological_order_and_priority_promotion_respects_all_dependencies() {
    let mut planner = AssetPreloadManifestPlanner::new();
    planner.add_entry(make_entry(1, 200, PreloadPriority::Background, &[], false));
    planner.add_entry(make_entry(2, 300, PreloadPriority::WarmCache, &[1], false));
    planner.add_entry(make_entry(
        3,
        400,
        PreloadPriority::CriticalPath,
        &[2],
        false,
    ));
    planner.add_entry(make_entry(
        4,
        100,
        PreloadPriority::GameplayRequired,
        &[],
        false,
    ));

    let plan = planner
        .plan(PreloadBudget {
            max_bytes_per_slice: 500,
            max_items_per_slice: 4,
            allow_oversized_single_item: false,
        })
        .expect("plan should succeed");

    let flat: Vec<PreloadAssetId> = plan
        .slices
        .iter()
        .flat_map(|slice| slice.assets.iter().copied())
        .collect();
    assert_eq!(
        flat,
        vec![
            PreloadAssetId(1),
            PreloadAssetId(2),
            PreloadAssetId(3),
            PreloadAssetId(4),
        ]
    );
    assert_eq!(plan.slices.len(), 2);
    assert_eq!(plan.slices[0].slice_index, 0);
    assert_eq!(
        plan.slices[0].assets,
        vec![PreloadAssetId(1), PreloadAssetId(2)]
    );
    assert_eq!(plan.slices[0].total_bytes, 500);
    assert_eq!(plan.slices[1].slice_index, 1);
    assert_eq!(
        plan.slices[1].assets,
        vec![PreloadAssetId(3), PreloadAssetId(4)]
    );
    assert_eq!(plan.slices[1].total_bytes, 500);
    assert_eq!(plan.total_scheduled_bytes, 1000);
    assert_eq!(plan.critical_path_slice_count, 2);
    assert!(plan.skipped_resident.is_empty());
}

#[test]
fn deterministic_tie_breaking_uses_priority_fanout_size_then_id() {
    let mut planner = AssetPreloadManifestPlanner::new();
    planner.add_entry(make_entry(10, 500, PreloadPriority::WarmCache, &[], false));
    planner.add_entry(make_entry(20, 300, PreloadPriority::WarmCache, &[], false));
    planner.add_entry(make_entry(30, 300, PreloadPriority::WarmCache, &[], false));
    planner.add_entry(make_entry(40, 900, PreloadPriority::WarmCache, &[], false));
    planner.add_entry(make_entry(
        100,
        50,
        PreloadPriority::Background,
        &[40],
        false,
    ));
    planner.add_entry(make_entry(
        101,
        50,
        PreloadPriority::Background,
        &[40],
        false,
    ));
    planner.add_entry(make_entry(
        102,
        50,
        PreloadPriority::Background,
        &[10],
        false,
    ));

    let plan = planner
        .plan(PreloadBudget {
            max_bytes_per_slice: 10_000,
            max_items_per_slice: 16,
            allow_oversized_single_item: false,
        })
        .expect("plan should succeed");

    assert_eq!(plan.slices.len(), 1);
    assert_eq!(
        plan.slices[0].assets,
        vec![
            PreloadAssetId(40),
            PreloadAssetId(10),
            PreloadAssetId(20),
            PreloadAssetId(30),
            PreloadAssetId(100),
            PreloadAssetId(101),
            PreloadAssetId(102),
        ]
    );
    assert_eq!(plan.critical_path_slice_count, 0);
}

#[test]
fn resident_assets_are_skipped_and_do_not_consume_budget() {
    let mut planner = AssetPreloadManifestPlanner::new();
    planner.add_entry(make_entry(
        1,
        999_999,
        PreloadPriority::CriticalPath,
        &[],
        true,
    ));
    planner.add_entry(make_entry(
        2,
        400,
        PreloadPriority::CriticalPath,
        &[1],
        false,
    ));
    planner.add_entry(make_entry(
        3,
        400,
        PreloadPriority::GameplayRequired,
        &[2],
        false,
    ));
    planner.add_entry(make_entry(4, 200, PreloadPriority::Background, &[], false));
    assert!(planner.mark_resident(PreloadAssetId(4), true));

    let plan = planner
        .plan(PreloadBudget {
            max_bytes_per_slice: 500,
            max_items_per_slice: 2,
            allow_oversized_single_item: false,
        })
        .expect("resident oversized asset must be skipped without error");

    assert_eq!(
        plan.skipped_resident,
        vec![PreloadAssetId(1), PreloadAssetId(4)]
    );
    assert_eq!(plan.total_scheduled_bytes, 800);
    assert_eq!(plan.slices.len(), 2);
    assert_eq!(plan.slices[0].assets, vec![PreloadAssetId(2)]);
    assert_eq!(plan.slices[1].assets, vec![PreloadAssetId(3)]);
    assert_eq!(plan.critical_path_slice_count, 1);

    assert!(planner.mark_resident(PreloadAssetId(4), false));
    let plan_after_unmark = planner
        .plan(PreloadBudget {
            max_bytes_per_slice: 500,
            max_items_per_slice: 2,
            allow_oversized_single_item: false,
        })
        .expect("re-planning after unmarking resident should succeed");
    assert_eq!(plan_after_unmark.skipped_resident, vec![PreloadAssetId(1)]);
    assert_eq!(plan_after_unmark.total_scheduled_bytes, 1000);
}

#[test]
fn invalid_budget_returns_error() {
    let planner = AssetPreloadManifestPlanner::new();
    assert_eq!(
        planner.plan(PreloadBudget {
            max_bytes_per_slice: 0,
            max_items_per_slice: 4,
            allow_oversized_single_item: true,
        }),
        Err(PreloadPlanError::InvalidBudget)
    );
    assert_eq!(
        planner.plan(PreloadBudget {
            max_bytes_per_slice: 1024,
            max_items_per_slice: 0,
            allow_oversized_single_item: true,
        }),
        Err(PreloadPlanError::InvalidBudget)
    );
}

#[test]
fn missing_dependency_returns_exact_error() {
    let mut planner = AssetPreloadManifestPlanner::new();
    planner.add_entry(make_entry(
        10,
        256,
        PreloadPriority::CriticalPath,
        &[42],
        false,
    ));

    let err = planner
        .plan(PreloadBudget {
            max_bytes_per_slice: 1024,
            max_items_per_slice: 4,
            allow_oversized_single_item: false,
        })
        .expect_err("missing dependency must fail");
    assert_eq!(
        err,
        PreloadPlanError::MissingDependency {
            asset_id: PreloadAssetId(10),
            missing_dep: PreloadAssetId(42),
        }
    );
}

#[test]
fn cyclic_dependency_returns_exact_cycle_nodes() {
    let mut planner = AssetPreloadManifestPlanner::new();
    planner.add_entry(make_entry(1, 100, PreloadPriority::WarmCache, &[], false));
    planner.add_entry(make_entry(
        2,
        100,
        PreloadPriority::CriticalPath,
        &[1, 4],
        false,
    ));
    planner.add_entry(make_entry(
        3,
        100,
        PreloadPriority::GameplayRequired,
        &[2],
        false,
    ));
    planner.add_entry(make_entry(4, 100, PreloadPriority::Background, &[3], false));
    planner.add_entry(make_entry(5, 100, PreloadPriority::Background, &[4], false));

    let err = planner
        .plan(PreloadBudget {
            max_bytes_per_slice: 1024,
            max_items_per_slice: 8,
            allow_oversized_single_item: false,
        })
        .expect_err("cycle must fail");
    assert_eq!(
        err,
        PreloadPlanError::CyclicDependency {
            cycle_nodes: vec![PreloadAssetId(2), PreloadAssetId(3), PreloadAssetId(4)],
        }
    );
}

#[test]
fn oversized_asset_respects_allow_oversized_single_item_flag() {
    let mut planner = AssetPreloadManifestPlanner::new();
    planner.add_entry(make_entry(
        1,
        200,
        PreloadPriority::CriticalPath,
        &[],
        false,
    ));
    planner.add_entry(make_entry(
        2,
        2000,
        PreloadPriority::CriticalPath,
        &[1],
        false,
    ));
    planner.add_entry(make_entry(
        3,
        300,
        PreloadPriority::GameplayRequired,
        &[2],
        false,
    ));

    let disallowed = planner.plan(PreloadBudget {
        max_bytes_per_slice: 1000,
        max_items_per_slice: 4,
        allow_oversized_single_item: false,
    });
    assert_eq!(
        disallowed,
        Err(PreloadPlanError::OversizedAsset {
            asset_id: PreloadAssetId(2),
            size_bytes: 2000,
        })
    );

    let allowed = planner
        .plan(PreloadBudget {
            max_bytes_per_slice: 1000,
            max_items_per_slice: 4,
            allow_oversized_single_item: true,
        })
        .expect("oversized single item should get dedicated slice");
    assert_eq!(allowed.slices.len(), 3);
    assert_eq!(allowed.slices[0].assets, vec![PreloadAssetId(1)]);
    assert_eq!(allowed.slices[0].total_bytes, 200);
    assert_eq!(allowed.slices[1].assets, vec![PreloadAssetId(2)]);
    assert_eq!(allowed.slices[1].total_bytes, 2000);
    assert_eq!(allowed.slices[2].assets, vec![PreloadAssetId(3)]);
    assert_eq!(allowed.slices[2].total_bytes, 300);
    assert_eq!(allowed.total_scheduled_bytes, 2500);
    assert_eq!(allowed.critical_path_slice_count, 2);
}

#[test]
fn slice_item_limit_is_enforced_alongside_byte_limit() {
    let mut planner = AssetPreloadManifestPlanner::new();
    for id in 1..=5 {
        planner.add_entry(make_entry(
            id,
            10,
            PreloadPriority::GameplayRequired,
            &[],
            false,
        ));
    }

    let plan = planner
        .plan(PreloadBudget {
            max_bytes_per_slice: 1000,
            max_items_per_slice: 2,
            allow_oversized_single_item: false,
        })
        .expect("plan should succeed");

    assert_eq!(plan.slices.len(), 3);
    assert_eq!(
        plan.slices[0].assets,
        vec![PreloadAssetId(1), PreloadAssetId(2)]
    );
    assert_eq!(
        plan.slices[1].assets,
        vec![PreloadAssetId(3), PreloadAssetId(4)]
    );
    assert_eq!(plan.slices[2].assets, vec![PreloadAssetId(5)]);
    assert_eq!(plan.total_scheduled_bytes, 50);
}

#[test]
fn state_hash_is_insertion_order_independent_and_pie_reset_matches_fresh_instance() {
    let fresh_hash = AssetPreloadManifestPlanner::new().state_hash();

    let entries = vec![
        make_entry(10, 128, PreloadPriority::Background, &[], false),
        make_entry(20, 256, PreloadPriority::WarmCache, &[10], false),
        make_entry(30, 512, PreloadPriority::CriticalPath, &[10, 20], true),
    ];

    let mut forward = AssetPreloadManifestPlanner::new();
    for item in &entries {
        forward.add_entry(item.clone());
    }

    let mut reverse = AssetPreloadManifestPlanner::new();
    for item in entries.iter().rev() {
        reverse.add_entry(item.clone());
    }

    assert_eq!(forward.state_hash(), reverse.state_hash());
    assert_ne!(forward.state_hash(), fresh_hash);

    let budget = PreloadBudget {
        max_bytes_per_slice: 512,
        max_items_per_slice: 2,
        allow_oversized_single_item: false,
    };
    assert_eq!(forward.plan(budget), reverse.plan(budget));

    let hash_before_toggle = forward.state_hash();
    assert!(forward.mark_resident(PreloadAssetId(10), true));
    assert_ne!(forward.state_hash(), hash_before_toggle);

    forward.reset_for_pie();
    assert_eq!(forward.state_hash(), fresh_hash);
    assert_eq!(
        forward.plan(budget).expect("empty plan after reset"),
        AssetPreloadManifestPlanner::new()
            .plan(budget)
            .expect("fresh empty plan")
    );
}

#[test]
fn complex_dag_preserves_dependency_order_across_slices() {
    let mut planner = AssetPreloadManifestPlanner::new();
    let specs: Vec<(u64, u64, PreloadPriority, Vec<u64>, bool)> = vec![
        (1, 120, PreloadPriority::Background, vec![], false),
        (2, 180, PreloadPriority::Background, vec![1], false),
        (3, 90, PreloadPriority::WarmCache, vec![1], false),
        (4, 210, PreloadPriority::GameplayRequired, vec![2, 3], false),
        (5, 150, PreloadPriority::CriticalPath, vec![3], false),
        (6, 300, PreloadPriority::Background, vec![4, 5], false),
        (7, 50, PreloadPriority::CriticalPath, vec![], true),
        (8, 110, PreloadPriority::CriticalPath, vec![5, 7], false),
    ];

    let mut non_resident_deps: BTreeMap<PreloadAssetId, BTreeSet<PreloadAssetId>> = BTreeMap::new();
    let resident_ids: BTreeSet<PreloadAssetId> = specs
        .iter()
        .filter(|spec| spec.4)
        .map(|spec| PreloadAssetId(spec.0))
        .collect();

    for (id, size, prio, deps, resident) in &specs {
        planner.add_entry(make_entry(*id, *size, *prio, deps, *resident));
        if !resident {
            let active_deps = deps
                .iter()
                .copied()
                .map(PreloadAssetId)
                .filter(|d| !resident_ids.contains(d))
                .collect();
            non_resident_deps.insert(PreloadAssetId(*id), active_deps);
        }
    }

    let plan = planner
        .plan(PreloadBudget {
            max_bytes_per_slice: 300,
            max_items_per_slice: 3,
            allow_oversized_single_item: false,
        })
        .expect("complex DAG should plan cleanly");

    let positions = flatten_plan_positions(&plan);
    assert_eq!(positions.len(), non_resident_deps.len());

    for (asset_id, deps) in &non_resident_deps {
        let asset_pos = positions[asset_id];
        for dep in deps {
            let dep_pos = positions[dep];
            assert!(
                dep_pos < asset_pos,
                "dependency {dep} at {dep_pos:?} must precede {asset_id} at {asset_pos:?}"
            );
        }
    }

    let sum_slice_bytes: u64 = plan.slices.iter().map(|s| s.total_bytes).sum();
    assert_eq!(sum_slice_bytes, plan.total_scheduled_bytes);
}

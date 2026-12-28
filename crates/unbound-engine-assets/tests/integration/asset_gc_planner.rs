use std::collections::BTreeSet;

use unbound_engine_assets::{
    ASSET_GC_PLANNER_SCHEMA_VERSION, AssetEntry, AssetGcPlanner, AssetGcPlannerError,
    AssetGcPlannerSnapshot, AssetNodeId, GcDiagnosticCode, GcPolicy,
};
use unbound_engine_core::PieParticipant;

fn node(raw: &str) -> AssetNodeId {
    match AssetNodeId::new(raw) {
        Ok(id) => id,
        Err(err) => panic!("failed to construct AssetNodeId `{raw}`: {err}"),
    }
}

fn deps(items: &[&str]) -> BTreeSet<AssetNodeId> {
    items.iter().map(|raw| node(raw)).collect()
}

#[test]
fn detects_unreachable_cycle_islands_and_ignores_reachable_cycles() {
    let mut planner = AssetGcPlanner::new(GcPolicy::new(10, 10_000, 64));

    planner.register_asset(
        node("root_a"),
        AssetEntry::new(100, deps(&["root_b"]), false, 1),
    );
    planner.register_asset(
        node("root_b"),
        AssetEntry::new(200, deps(&["root_a"]), false, 1),
    );
    planner.add_root(node("root_a"));

    planner.register_asset(
        node("cyc_1"),
        AssetEntry::new(300, deps(&["cyc_2"]), false, 5),
    );
    planner.register_asset(
        node("cyc_2"),
        AssetEntry::new(400, deps(&["cyc_1"]), false, 6),
    );

    planner.register_asset(
        node("self_loop"),
        AssetEntry::new(150, deps(&["self_loop"]), true, 2),
    );

    planner.register_asset(
        node("multi_a"),
        AssetEntry::new(10, deps(&["multi_b"]), false, 3),
    );
    planner.register_asset(
        node("multi_b"),
        AssetEntry::new(20, deps(&["multi_c"]), false, 4),
    );
    planner.register_asset(
        node("multi_c"),
        AssetEntry::new(30, deps(&["multi_a"]), false, 5),
    );

    let plan = planner.plan_gc(100);

    assert_eq!(plan.reachable_ids, deps(&["root_a", "root_b"]));
    assert_eq!(plan.unreachable_cycles.len(), 3);

    assert_eq!(
        plan.unreachable_cycles[0].nodes,
        vec![node("cyc_1"), node("cyc_2")]
    );
    assert_eq!(plan.unreachable_cycles[0].total_bytes, 700);
    assert!(!plan.unreachable_cycles[0].has_pinned_member);

    assert_eq!(
        plan.unreachable_cycles[1].nodes,
        vec![node("multi_a"), node("multi_b"), node("multi_c")]
    );
    assert_eq!(plan.unreachable_cycles[1].total_bytes, 60);
    assert!(!plan.unreachable_cycles[1].has_pinned_member);

    assert_eq!(plan.unreachable_cycles[2].nodes, vec![node("self_loop")]);
    assert_eq!(plan.unreachable_cycles[2].total_bytes, 150);
    assert!(plan.unreachable_cycles[2].has_pinned_member);

    assert!(plan.protected_by_pin.contains(&node("self_loop")));
    assert!(!plan.reclaim_ids.contains(&node("self_loop")));
    assert!(!plan.reclaim_ids.contains(&node("root_a")));
    assert!(!plan.reclaim_ids.contains(&node("root_b")));
    assert!(plan.reclaim_ids.contains(&node("cyc_1")));
    assert!(plan.reclaim_ids.contains(&node("cyc_2")));
    assert!(plan.reclaim_ids.contains(&node("multi_a")));
    assert!(plan.reclaim_ids.contains(&node("multi_b")));
    assert!(plan.reclaim_ids.contains(&node("multi_c")));
    assert!(
        plan.diagnostics
            .iter()
            .any(|d| d.code == GcDiagnosticCode::SelfLoop)
    );
    assert_eq!(
        plan.diagnostics
            .iter()
            .filter(|d| d.code == GcDiagnosticCode::UnreachableCycleIsland)
            .count(),
        3
    );
}

#[test]
fn enforces_grace_window_and_handles_tick_rollback_safely() {
    let mut planner = AssetGcPlanner::new(GcPolicy::new(50, 10_000, 64));

    planner.register_asset(
        node("expired"),
        AssetEntry::new(256, BTreeSet::new(), false, 100),
    );
    planner.register_asset(
        node("boundary"),
        AssetEntry::new(256, BTreeSet::new(), false, 150),
    );
    planner.register_asset(
        node("fresh"),
        AssetEntry::new(256, BTreeSet::new(), false, 151),
    );
    planner.register_asset(
        node("future_tick"),
        AssetEntry::new(256, BTreeSet::new(), false, 300),
    );

    let plan = planner.plan_gc(200);
    assert_eq!(plan.reclaim_ids, vec![node("expired"), node("boundary")]);
    assert_eq!(plan.estimated_reclaim_bytes, 512);
    assert_eq!(plan.protected_by_grace, deps(&["fresh", "future_tick"]));
    assert!(plan.diagnostics.iter().any(
        |d| d.code == GcDiagnosticCode::TickRollback && d.asset_id == Some(node("future_tick"))
    ));

    let rollback_plan = planner.plan_gc(120);
    assert!(
        rollback_plan
            .diagnostics
            .iter()
            .any(|d| d.code == GcDiagnosticCode::TickRollback && d.asset_id.is_none())
    );
    assert!(rollback_plan.reclaim_ids.is_empty());
    assert_eq!(
        rollback_plan.protected_by_grace,
        deps(&["expired", "boundary", "fresh", "future_tick"])
    );
}

#[test]
fn handles_deep_chain_and_large_unreachable_cycle_without_stack_overflow() {
    let depth = 25_000usize;
    let mut planner = AssetGcPlanner::new(GcPolicy::new(0, u64::MAX, depth * 2));

    for i in 0..depth {
        let current = node(&format!("reach_{i:06}"));
        let mut next_deps = BTreeSet::new();
        if i + 1 < depth {
            next_deps.insert(node(&format!("reach_{:06}", i + 1)));
        }
        planner.register_asset(current, AssetEntry::new(8, next_deps, false, 1));
    }
    planner.add_root(node("reach_000000"));

    for i in 0..depth {
        let current = node(&format!("unreach_cyc_{i:06}"));
        let next = node(&format!("unreach_cyc_{:06}", (i + 1) % depth));
        let mut next_deps = BTreeSet::new();
        next_deps.insert(next);
        planner.register_asset(current, AssetEntry::new(4, next_deps, false, 1));
    }

    let plan = planner.plan_gc(10);
    assert_eq!(plan.reachable_ids.len(), depth);
    assert_eq!(plan.unreachable_cycles.len(), 1);
    assert_eq!(plan.unreachable_cycles[0].nodes.len(), depth);
    assert_eq!(plan.unreachable_cycles[0].total_bytes, (depth as u64) * 4);
    assert_eq!(plan.reclaim_ids.len(), depth);
    assert_eq!(plan.estimated_reclaim_bytes, (depth as u64) * 4);
}

#[test]
fn deterministic_batching_order_and_hashes_independent_of_insertion_order() {
    let policy = GcPolicy::new(10, 500, 2);

    let mut planner_a = AssetGcPlanner::new(policy);
    planner_a.register_asset(
        node("asset_c"),
        AssetEntry::new(200, BTreeSet::new(), false, 10),
    );
    planner_a.register_asset(
        node("asset_a"),
        AssetEntry::new(200, BTreeSet::new(), false, 10),
    );
    planner_a.register_asset(
        node("asset_b"),
        AssetEntry::new(200, BTreeSet::new(), false, 5),
    );
    planner_a.register_asset(
        node("asset_d"),
        AssetEntry::new(400, BTreeSet::new(), false, 20),
    );
    planner_a.register_asset(
        node("asset_pinned"),
        AssetEntry::new(100, BTreeSet::new(), true, 1),
    );
    planner_a.register_asset(
        node("root"),
        AssetEntry::new(100, BTreeSet::new(), false, 1),
    );
    planner_a.add_root(node("root"));

    let mut planner_b = AssetGcPlanner::new(policy);
    planner_b.add_root(node("root"));
    planner_b.register_asset(
        node("root"),
        AssetEntry::new(100, BTreeSet::new(), false, 1),
    );
    planner_b.register_asset(
        node("asset_pinned"),
        AssetEntry::new(100, BTreeSet::new(), true, 1),
    );
    planner_b.register_asset(
        node("asset_d"),
        AssetEntry::new(400, BTreeSet::new(), false, 20),
    );
    planner_b.register_asset(
        node("asset_b"),
        AssetEntry::new(200, BTreeSet::new(), false, 5),
    );
    planner_b.register_asset(
        node("asset_a"),
        AssetEntry::new(200, BTreeSet::new(), false, 10),
    );
    planner_b.register_asset(
        node("asset_c"),
        AssetEntry::new(200, BTreeSet::new(), false, 10),
    );

    assert_eq!(planner_a.state_hash(), planner_b.state_hash());

    let plan_a1 = planner_a.plan_gc(100);
    let plan_b1 = planner_b.plan_gc(100);

    assert_eq!(plan_a1, plan_b1);
    assert_eq!(plan_a1.plan_hash, plan_b1.plan_hash);
    assert_eq!(planner_a.state_hash(), planner_b.state_hash());

    assert_eq!(plan_a1.reclaim_ids, vec![node("asset_b"), node("asset_a")]);
    assert_eq!(plan_a1.estimated_reclaim_bytes, 400);
    assert_eq!(plan_a1.deferred_ids, vec![node("asset_c"), node("asset_d")]);

    let receipt_1 = planner_a.apply_plan(&plan_a1);
    assert_eq!(
        receipt_1.reclaimed_ids,
        vec![node("asset_b"), node("asset_a")]
    );
    assert_eq!(receipt_1.reclaimed_bytes, 400);
    assert!(receipt_1.missing_ids.is_empty());

    let plan_a2 = planner_a.plan_gc(101);
    assert_eq!(plan_a2.reclaim_ids, vec![node("asset_c")]);
    assert_eq!(plan_a2.estimated_reclaim_bytes, 200);
    assert_eq!(plan_a2.deferred_ids, vec![node("asset_d")]);

    let receipt_2 = planner_a.apply_plan(&plan_a2);
    assert_eq!(receipt_2.reclaimed_ids, vec![node("asset_c")]);
    assert_eq!(receipt_2.reclaimed_bytes, 200);

    let plan_a3 = planner_a.plan_gc(102);
    assert_eq!(plan_a3.reclaim_ids, vec![node("asset_d")]);
    assert_eq!(plan_a3.estimated_reclaim_bytes, 400);
    assert!(plan_a3.deferred_ids.is_empty());
}

#[test]
fn boundary_conditions_produce_diagnostics_without_panic() {
    let mut empty_planner = AssetGcPlanner::new(GcPolicy::new(0, 0, 0));
    empty_planner.add_root(node("ghost_root"));
    let empty_plan = empty_planner.plan_gc(10);

    assert!(empty_plan.reclaim_ids.is_empty());
    assert_eq!(empty_plan.estimated_reclaim_bytes, 0);
    assert!(
        empty_plan
            .diagnostics
            .iter()
            .any(|d| d.code == GcDiagnosticCode::EmptyAssetGraph)
    );
    assert!(
        empty_plan
            .diagnostics
            .iter()
            .any(|d| d.code == GcDiagnosticCode::MissingRootAsset)
    );
    assert!(
        empty_plan
            .diagnostics
            .iter()
            .any(|d| d.code == GcDiagnosticCode::ZeroByteBudget)
    );
    assert!(
        empty_plan
            .diagnostics
            .iter()
            .any(|d| d.code == GcDiagnosticCode::ZeroAssetBudget)
    );

    let mut dangling_planner = AssetGcPlanner::new(GcPolicy::new(0, 0, 8));
    dangling_planner.register_asset(
        node("orphan_with_dangling"),
        AssetEntry::new(512, deps(&["missing_dep"]), false, 1),
    );
    dangling_planner.add_root(node("missing_root"));
    let dangling_plan = dangling_planner.plan_gc(50);

    assert!(dangling_plan.reclaim_ids.is_empty());
    assert_eq!(
        dangling_plan.deferred_ids,
        vec![node("orphan_with_dangling")]
    );
    assert!(
        dangling_plan
            .diagnostics
            .iter()
            .any(|d| d.code == GcDiagnosticCode::DanglingDependency
                && d.asset_id == Some(node("orphan_with_dangling"))
                && d.related_id == Some(node("missing_dep")))
    );
    assert!(
        dangling_plan
            .diagnostics
            .iter()
            .any(|d| d.code == GcDiagnosticCode::ZeroByteBudget)
    );

    let bad_snapshot = AssetGcPlannerSnapshot {
        schema_version: ASSET_GC_PLANNER_SCHEMA_VERSION + 99,
        policy: GcPolicy::default(),
        assets: Default::default(),
        roots: Default::default(),
        last_planned_tick: None,
        sweep_generation: 0,
        last_plan_hash: None,
    };
    assert_eq!(
        dangling_planner.restore_snapshot(&bad_snapshot),
        Err(AssetGcPlannerError::UnsupportedSchemaVersion {
            expected: ASSET_GC_PLANNER_SCHEMA_VERSION,
            found: ASSET_GC_PLANNER_SCHEMA_VERSION + 99,
        })
    );
}

#[test]
fn pie_participant_zero_residue_across_temp_pins_and_sweeps() {
    let mut planner = AssetGcPlanner::new(GcPolicy::new(10, 4096, 16));
    planner.register_asset(
        node("level_root"),
        AssetEntry::new(1024, deps(&["mesh_hero"]), false, 1),
    );
    planner.register_asset(
        node("mesh_hero"),
        AssetEntry::new(2048, BTreeSet::new(), false, 1),
    );
    planner.register_asset(
        node("unused_tex"),
        AssetEntry::new(512, BTreeSet::new(), false, 1),
    );
    planner.add_root(node("level_root"));

    assert_eq!(planner.participant_name(), "assets.asset_gc_planner");
    let baseline_hash = PieParticipant::state_hash(&planner);
    let baseline_readonly_plan = planner.plan_gc_readonly(100);

    planner.capture_pie_snapshot();

    assert_eq!(planner.set_pinned(&node("unused_tex"), true), Ok(false));
    planner.register_asset(
        node("pie_spawned_vfx"),
        AssetEntry::new(256, BTreeSet::new(), false, 5),
    );
    let pie_plan = planner.plan_gc(100);
    let _ = planner.apply_plan(&pie_plan);
    assert_ne!(PieParticipant::state_hash(&planner), baseline_hash);

    planner.reset_pie_state();
    assert_eq!(planner.asset_count(), 0);
    assert_eq!(planner.sweep_generation(), 0);
    assert_ne!(PieParticipant::state_hash(&planner), baseline_hash);

    planner.restore_pie_snapshot();
    assert_eq!(PieParticipant::state_hash(&planner), baseline_hash);
    assert_eq!(planner.asset_count(), 3);
    assert_eq!(planner.sweep_generation(), 0);
    assert_eq!(planner.last_planned_tick(), None);
    assert_eq!(planner.plan_gc_readonly(100), baseline_readonly_plan);
    assert_eq!(
        planner.get_asset(&node("unused_tex")).map(|e| e.pinned),
        Some(false)
    );
}

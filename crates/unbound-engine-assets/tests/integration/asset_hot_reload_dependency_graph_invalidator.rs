use unbound_engine_assets::{
    AssetHotReloadDependencyGraphInvalidator, HotReloadInvalidatorConfig, HotReloadInvalidatorError,
};
use unbound_engine_core::pie::PieParticipant;

#[test]
fn integration_asset_hot_reload_dag_cascade_and_generation_tracking() {
    let mut inv = AssetHotReloadDependencyGraphInvalidator::new(HotReloadInvalidatorConfig {
        max_nodes: 128,
        max_edges: 256,
        max_history_entries: 16,
    })
    .expect("valid invalidator");

    // 模拟真实资产依赖图：
    // 10(纹理) -> 20(材质A), 21(材质B) -> 30(模型Prefab) -> 40(关卡场景)
    // 11(着色器) -> 21(材质B)
    // 50(独立音效，无依赖关系)
    for id in [10, 11, 20, 21, 30, 40, 50] {
        inv.register_asset(id).expect("register asset");
    }
    inv.register_dependency(20, 10).expect("20 -> 10");
    inv.register_dependency(21, 10).expect("21 -> 10");
    inv.register_dependency(21, 11).expect("21 -> 11");
    inv.register_dependency(30, 20).expect("30 -> 20");
    inv.register_dependency(30, 21).expect("30 -> 21");
    inv.register_dependency(40, 30).expect("40 -> 30");

    // 尝试注入跨多层的环路 (10 依赖 40) 必须被显式拒绝
    let cycle_err = inv
        .register_dependency(10, 40)
        .expect_err("deep cycle must fail");
    assert_eq!(
        cycle_err,
        HotReloadInvalidatorError::CycleDetected {
            dependent_asset_id: 10,
            dependency_asset_id: 40,
            cycle_path: vec![10, 40, 30, 20, 10],
        }
    );

    // 仅纹理 10 变更：层级应严格为 [10] -> [20, 21] -> [30] -> [40]
    let plan1 = inv.plan_and_apply_invalidation(&[10]).expect("plan1");
    assert_eq!(plan1.sequence, 1);
    assert_eq!(plan1.max_depth, 3);
    assert_eq!(plan1.total_affected_assets, 5);
    assert_eq!(plan1.flattened_reload_order(), vec![10, 20, 21, 30, 40]);
    assert_eq!(inv.asset_generation(10), Some(2));
    assert_eq!(inv.asset_generation(20), Some(2));
    assert_eq!(inv.asset_generation(21), Some(2));
    assert_eq!(inv.asset_generation(30), Some(2));
    assert_eq!(inv.asset_generation(40), Some(2));
    assert_eq!(inv.asset_generation(11), Some(1));
    assert_eq!(inv.asset_generation(50), Some(1));

    // 接着着色器 11 变更：仅影响 [11] -> [21] -> [30] -> [40]，不波及 10 与 20
    let plan2 = inv.plan_and_apply_invalidation(&[11]).expect("plan2");
    assert_eq!(plan2.sequence, 2);
    assert_eq!(plan2.flattened_reload_order(), vec![11, 21, 30, 40]);
    assert_eq!(inv.asset_generation(11), Some(2));
    assert_eq!(inv.asset_generation(21), Some(3));
    assert_eq!(inv.asset_generation(30), Some(3));
    assert_eq!(inv.asset_generation(40), Some(3));
    assert_eq!(inv.asset_generation(20), Some(2));
    assert_eq!(inv.asset_generation(50), Some(1));

    let stats = inv.graph_stats();
    assert_eq!(stats.node_count, 7);
    assert_eq!(stats.edge_count, 6);
    assert_eq!(stats.max_dag_depth, 3);
    assert_eq!(stats.total_invalidation_runs, 2);
    assert_eq!(stats.total_invalidated_asset_instances, 9);
    assert_eq!(inv.invalidation_history().len(), 2);
}

#[test]
fn integration_permutation_invariance_and_dynamic_topology_mutation() {
    let cfg = HotReloadInvalidatorConfig::default();
    let mut inv_a = AssetHotReloadDependencyGraphInvalidator::new(cfg).expect("inv a");
    let mut inv_b = AssetHotReloadDependencyGraphInvalidator::new(cfg).expect("inv b");

    let assets = [101_u64, 102, 103, 104, 105, 106];
    let edges = [
        (103_u64, 101_u64),
        (104, 101),
        (104, 102),
        (105, 103),
        (105, 104),
        (106, 105),
    ];

    for id in assets {
        inv_a.register_asset(id).expect("a node");
    }
    for id in assets.into_iter().rev() {
        inv_b.register_asset(id).expect("b node");
    }
    for (dependent, dependency) in edges {
        inv_a
            .register_dependency(dependent, dependency)
            .expect("a edge");
    }
    for (dependent, dependency) in edges.into_iter().rev() {
        inv_b
            .register_dependency(dependent, dependency)
            .expect("b edge");
    }

    assert_eq!(inv_a.state_hash(), inv_b.state_hash());

    // 不同输入顺序的多根失效必须产出完全一致的计划与状态哈希
    let plan_a = inv_a
        .plan_and_apply_invalidation(&[102, 101])
        .expect("plan a");
    let plan_b = inv_b
        .plan_and_apply_invalidation(&[101, 102, 101])
        .expect("plan b");
    assert_eq!(plan_a, plan_b);
    assert_eq!(plan_a.plan_hash, plan_b.plan_hash);
    assert_eq!(inv_a.state_hash(), inv_b.state_hash());

    // 动态断边 (105 -> 104) 后，变更 102 仅影响 [102] -> [104]，不再波及 105/106
    inv_a.unregister_dependency(105, 104).expect("cut edge a");
    inv_b.unregister_dependency(105, 104).expect("cut edge b");
    let post_cut_a = inv_a.plan_and_apply_invalidation(&[102]).expect("cut a");
    let post_cut_b = inv_b.plan_and_apply_invalidation(&[102]).expect("cut b");
    assert_eq!(post_cut_a, post_cut_b);
    assert_eq!(post_cut_a.flattened_reload_order(), vec![102, 104]);
    assert_eq!(inv_a.state_hash(), inv_b.state_hash());
}

#[test]
fn integration_pie_participant_snapshot_reset_and_rollback_isolation() {
    let mut inv =
        AssetHotReloadDependencyGraphInvalidator::new(HotReloadInvalidatorConfig::default())
            .expect("valid invalidator");

    // 编辑器态构图并执行一次基线失效
    for id in [1, 2, 3] {
        inv.register_asset(id).expect("register");
    }
    inv.register_dependency(2, 1).expect("2 -> 1");
    inv.register_dependency(3, 2).expect("3 -> 2");
    inv.plan_and_apply_invalidation(&[1])
        .expect("editor baseline invalidation");

    let editor_hash = PieParticipant::state_hash(&inv);
    let editor_hex = inv.state_hash_hex();
    assert_eq!(
        inv.participant_name(),
        "assets.asset_hot_reload_dependency_graph_invalidator"
    );

    // 进入 PIE：捕获快照 -> 模拟运行期新增节点/依赖与多次热重载 -> 重置 -> 回滚
    inv.capture_pie_snapshot();
    assert_eq!(PieParticipant::state_hash(&inv), editor_hash);

    inv.register_asset(4).expect("pie asset 4");
    inv.register_dependency(4, 3).expect("pie edge 4 -> 3");
    inv.plan_and_apply_invalidation(&[1, 2])
        .expect("pie invalidation");
    assert_ne!(PieParticipant::state_hash(&inv), editor_hash);
    assert_eq!(inv.asset_generation(3), Some(3));

    inv.reset_pie_state();
    assert_eq!(inv.node_count(), 0);
    assert_eq!(inv.edge_count(), 0);
    assert_eq!(inv.invalidation_sequence(), 0);
    assert!(inv.invalidation_history().is_empty());

    inv.restore_pie_snapshot();
    assert_eq!(PieParticipant::state_hash(&inv), editor_hash);
    assert_eq!(inv.state_hash_hex(), editor_hex);
    assert_eq!(inv.node_count(), 3);
    assert_eq!(inv.edge_count(), 2);
    assert_eq!(inv.invalidation_sequence(), 1);
    assert_eq!(inv.asset_generation(3), Some(2));
    assert!(!inv.contains_asset(4));
}

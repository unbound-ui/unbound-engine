//! `destructible_structural_integrity_graph` 集成测试。

use unbound_engine_core::pie::PieParticipant;
use unbound_engine_physics::{
    DESTRUCTIBLE_STRUCTURAL_INTEGRITY_GRAPH_HASH_DOMAIN, DestructibleStructuralIntegrityGraph,
    StructuralGraphError, StructuralNodeId, StructuralNodeSpec,
};

fn node_spec(
    id: u64,
    max_hp: u32,
    mass_kg: u32,
    support_capacity_kg: u32,
    is_foundation: bool,
) -> StructuralNodeSpec {
    StructuralNodeSpec {
        id: StructuralNodeId(id),
        max_hp,
        mass_kg,
        support_capacity_kg,
        is_foundation,
    }
}

#[test]
fn bridge_dual_foundation_redundancy_and_cascade_collapse() {
    // 构造双桥墩桥梁拓扑：
    // 地基 10 -- 桥面 30 -- 桥面 20 -- 地基 40
    //                |
    //             灯柱 50
    let mut graph = DestructibleStructuralIntegrityGraph::new();
    assert_eq!(
        DESTRUCTIBLE_STRUCTURAL_INTEGRITY_GRAPH_HASH_DOMAIN,
        b"unbound.physics.destructible_structural_integrity_graph.v1"
    );

    graph
        .upsert_node(node_spec(10, 200, 1_000, 5_000, true))
        .expect("左侧桥墩地基");
    graph
        .upsert_node(node_spec(40, 200, 1_000, 5_000, true))
        .expect("右侧桥墩地基");
    graph
        .upsert_node(node_spec(30, 100, 400, 1_500, false))
        .expect("左桥面");
    graph
        .upsert_node(node_spec(20, 100, 400, 1_500, false))
        .expect("右桥面");
    graph
        .upsert_node(node_spec(50, 50, 80, 200, false))
        .expect("桥面灯柱");

    graph
        .link_nodes(StructuralNodeId(10), StructuralNodeId(30))
        .expect("10-30");
    graph
        .link_nodes(StructuralNodeId(30), StructuralNodeId(20))
        .expect("30-20");
    graph
        .link_nodes(StructuralNodeId(20), StructuralNodeId(40))
        .expect("20-40");
    graph
        .link_nodes(StructuralNodeId(30), StructuralNodeId(50))
        .expect("30-50");

    // 摧毁左侧地基 10：右侧地基 40 仍通过 40-20-30-50 支撑全部剩余构件，不应发生坍塌。
    let r1 = graph
        .apply_damage(StructuralNodeId(10), 200)
        .expect("摧毁左侧地基");
    assert_eq!(r1.destroyed_directly, vec![StructuralNodeId(10)]);
    assert!(r1.collapsed_unsupported.is_empty());
    assert_eq!(r1.remaining_intact, 4);
    assert!(!graph.is_intact(StructuralNodeId(10)));
    assert!(graph.is_intact(StructuralNodeId(30)));
    assert!(graph.is_intact(StructuralNodeId(50)));

    // 再摧毁右桥面 20：节点 30 与 50 失去通往右侧地基 40 的唯一路径，按 ID 升序级联坍塌。
    let r2 = graph
        .apply_damage(StructuralNodeId(20), 100)
        .expect("摧毁右桥面");
    assert_eq!(r2.destroyed_directly, vec![StructuralNodeId(20)]);
    assert_eq!(
        r2.collapsed_unsupported,
        vec![StructuralNodeId(30), StructuralNodeId(50)]
    );
    assert_eq!(r2.remaining_intact, 1);
    assert!(graph.is_intact(StructuralNodeId(40)));
    assert!(!graph.is_intact(StructuralNodeId(20)));
    assert!(!graph.is_intact(StructuralNodeId(30)));
    assert!(!graph.is_intact(StructuralNodeId(50)));
}

#[test]
fn deterministic_order_independent_hash_and_sorted_collapse_output() {
    let build_and_collapse = |insert_order: &[u64], edge_order: &[(u64, u64)]| {
        let mut graph = DestructibleStructuralIntegrityGraph::new();
        for &id in insert_order {
            graph
                .upsert_node(node_spec(id, 80, 150, 600, id == 1))
                .expect("注册节点");
        }
        for &(a, b) in edge_order {
            graph
                .link_nodes(StructuralNodeId(a), StructuralNodeId(b))
                .expect("建立连接");
        }
        let hash_before = graph.state_hash();
        let report = graph
            .apply_damage(StructuralNodeId(1), 100)
            .expect("摧毁唯一地基");
        let hash_after = graph.state_hash();
        (hash_before, report, hash_after)
    };

    let (h1_before, r1, h1_after) =
        build_and_collapse(&[1, 2, 5, 3, 4], &[(1, 5), (5, 3), (3, 2), (5, 4), (4, 5)]);
    let (h2_before, r2, h2_after) =
        build_and_collapse(&[4, 3, 2, 5, 1], &[(2, 3), (4, 5), (3, 5), (5, 1)]);

    assert_eq!(h1_before, h2_before);
    assert_eq!(r1, r2);
    assert_eq!(h1_after, h2_after);
    assert_eq!(r1.destroyed_directly, vec![StructuralNodeId(1)]);
    assert_eq!(
        r1.collapsed_unsupported,
        vec![
            StructuralNodeId(2),
            StructuralNodeId(3),
            StructuralNodeId(4),
            StructuralNodeId(5),
        ]
    );
    assert_eq!(r1.remaining_intact, 0);
}

#[test]
fn boundary_validation_saturating_damage_and_idempotent_destroyed_hits() {
    let mut graph = DestructibleStructuralIntegrityGraph::new();

    assert_eq!(
        graph.upsert_node(node_spec(1, 0, 100, 100, true)),
        Err(StructuralGraphError::InvalidSpec("max_hp 必须大于 0"))
    );

    graph
        .upsert_node(node_spec(1, 60, 200, 1_000, true))
        .expect("地基");
    graph
        .upsert_node(node_spec(2, 40, 100, 500, false))
        .expect("墙体");

    assert_eq!(
        graph.link_nodes(StructuralNodeId(1), StructuralNodeId(1)),
        Err(StructuralGraphError::SelfLink(StructuralNodeId(1)))
    );
    assert_eq!(
        graph.link_nodes(StructuralNodeId(1), StructuralNodeId(777)),
        Err(StructuralGraphError::UnknownNode(StructuralNodeId(777)))
    );
    assert_eq!(
        graph.apply_damage(StructuralNodeId(777), 10),
        Err(StructuralGraphError::UnknownNode(StructuralNodeId(777)))
    );

    graph
        .link_nodes(StructuralNodeId(1), StructuralNodeId(2))
        .expect("连接 1-2");

    // 施加超大伤害触发饱和减法，不会下溢 Panic。
    let destroyed = graph
        .apply_damage(StructuralNodeId(2), u32::MAX)
        .expect("饱和销毁墙体");
    assert_eq!(destroyed.destroyed_directly, vec![StructuralNodeId(2)]);
    assert!(destroyed.collapsed_unsupported.is_empty());
    assert_eq!(destroyed.remaining_intact, 1);

    let hash_after_destroy = graph.state_hash();

    // 重复打击已销毁节点：不报错、不 Panic、返回空坍塌增量、哈希不变。
    let repeated = graph
        .apply_damage(StructuralNodeId(2), 500)
        .expect("重复打击已销毁节点");
    assert!(repeated.destroyed_directly.is_empty());
    assert!(repeated.collapsed_unsupported.is_empty());
    assert_eq!(repeated.remaining_intact, 1);
    assert_eq!(graph.state_hash(), hash_after_destroy);
}

#[test]
fn pie_lifecycle_capture_mutate_restore_and_reset_zero_residue() {
    let mut graph = DestructibleStructuralIntegrityGraph::new();
    graph
        .upsert_node(node_spec(1, 100, 300, 1_000, true))
        .expect("地基");
    graph
        .upsert_node(node_spec(2, 100, 200, 800, false))
        .expect("一层立柱");
    graph
        .upsert_node(node_spec(3, 100, 150, 400, false))
        .expect("二层楼板");
    graph
        .link_nodes(StructuralNodeId(1), StructuralNodeId(2))
        .expect("1-2");
    graph
        .link_nodes(StructuralNodeId(2), StructuralNodeId(3))
        .expect("2-3");

    let baseline_hash = graph.state_hash();
    graph.capture_pie_snapshot();

    let collapse = graph
        .apply_damage(StructuralNodeId(2), 100)
        .expect("PIE 期间炸毁立柱");
    assert_eq!(collapse.destroyed_directly, vec![StructuralNodeId(2)]);
    assert_eq!(collapse.collapsed_unsupported, vec![StructuralNodeId(3)]);
    assert_eq!(collapse.remaining_intact, 1);
    assert_ne!(graph.state_hash(), baseline_hash);

    // 退出 PIE 恢复快照：节点与连接、耐久、哈希严格还原。
    graph.restore_pie_snapshot();
    assert_eq!(graph.state_hash(), baseline_hash);
    assert!(graph.is_intact(StructuralNodeId(1)));
    assert!(graph.is_intact(StructuralNodeId(2)));
    assert!(graph.is_intact(StructuralNodeId(3)));
    assert_eq!(graph.intact_count(), 3);

    // 显式清空重置：与全新空实例状态哈希完全一致。
    graph.reset_for_pie();
    assert_eq!(graph.node_count(), 0);
    assert_eq!(graph.intact_count(), 0);
    assert_eq!(
        graph.state_hash(),
        DestructibleStructuralIntegrityGraph::new().state_hash()
    );
}

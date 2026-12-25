//! Wave-5 确定性延迟命令缓冲与实体层级防环加固纯 CPU 无头集成测试：
//! - 5,000+ 实体批量延迟命令排队、组件写入/移除、重复销毁与过期代际句柄幂等防呆及双跑逐比特一致；
//! - 2,048 深度链式层级与自环/任意深度祖先环对抗检测、拓扑遍历与变换传播确定性；
//! - 父节点销毁时的孤儿化与级联清理策略、脏集合同步清除与悬空引用清洗；
//! - `WorldCommandQueue` 与 `EntityHierarchy` 的 PIE 正常退出与 mid-PIE panic 零残留回滚。

use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind};

use unbound_engine_core::{
    Blake3Hasher, DirtyDomain, DirtySet, EntityHierarchy, GlobalTransform, HierarchyCleanupPolicy,
    HierarchyError, PieParticipant, Transform, World, WorldCommandQueue,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct UnitTag(u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Health(i32);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Armor(u16);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BatchRunSummary {
    alive_count: usize,
    queue_state_hash: [u8; 32],
    world_state_hash: [u8; 32],
    spawned_total: u64,
    despawned_total: u64,
    skipped_stale_total: u64,
    skipped_duplicate_despawn_total: u64,
}

fn hash_world_units(world: &World) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    let entities = world.entities_sorted();
    hasher.write_u64(entities.len() as u64);
    for entity in entities {
        hasher.write_u64(entity.to_bits().get());
        if let Ok(tag) = world.get::<UnitTag>(entity) {
            hasher.write_bool(true);
            hasher.write_u32(tag.0);
        } else {
            hasher.write_bool(false);
        }
        if let Ok(hp) = world.get::<Health>(entity) {
            hasher.write_bool(true);
            hasher.write_i32(hp.0);
        } else {
            hasher.write_bool(false);
        }
        if let Ok(armor) = world.get::<Armor>(entity) {
            hasher.write_bool(true);
            hasher.write_u32(u32::from(armor.0));
        } else {
            hasher.write_bool(false);
        }
    }
    hasher.finalize()
}

fn run_five_thousand_plus_command_pipeline() -> BatchRunSummary {
    const BATCH_SPAWN_COUNT: u32 = 4_000;
    const SINGLE_SPAWN_COUNT: u32 = 1_200;
    const INITIAL_TOTAL: usize = (BATCH_SPAWN_COUNT + SINGLE_SPAWN_COUNT) as usize;
    const DESPAWN_COUNT: usize = 1_000;
    const DUPLICATE_DESPAWN_COUNT: usize = 200;
    const RESPAWN_COUNT: u32 = 600;

    let mut world = World::new();
    let mut dirty = DirtySet::new();
    let mut queue = WorldCommandQueue::new();

    // 空队列 flush 必须严格幂等、零 panic。
    let empty_report = queue.flush_with_dirty(&mut world, Some(&mut dirty));
    assert!(empty_report.is_empty());
    assert_eq!(world.alive_count(), 0);

    // 批次 1：5,200 实体批量延迟生成（混合 spawn_batch 与逐条 spawn）。
    let batch_seq = queue.spawn_batch((0..BATCH_SPAWN_COUNT).map(|i| {
        (
            UnitTag(i),
            Health(100 + (i as i32 % 50)),
            Transform::from_xyz(i as f32 * 0.25, 0.0, 0.0),
        )
    }));
    assert_eq!(batch_seq.raw(), 0);
    for i in 0..SINGLE_SPAWN_COUNT {
        let id = BATCH_SPAWN_COUNT + i;
        let _ = queue.spawn((UnitTag(id), Health(200 + (i as i32 % 25))));
    }
    assert_eq!(queue.len(), 1 + SINGLE_SPAWN_COUNT as usize);

    let report1 = queue.flush_with_dirty(&mut world, Some(&mut dirty));
    assert_eq!(report1.spawned_entities.len(), INITIAL_TOTAL);
    assert_eq!(world.alive_count(), INITIAL_TOTAL);
    assert!(queue.is_empty());

    let spawned = report1.spawned_entities;
    for &entity in &spawned[..DESPAWN_COUNT] {
        dirty.mark(DirtyDomain::Transform, entity);
    }

    // 批次 2：组件写入、组件移除、批量销毁 + 同批次重复销毁 + 销毁后写入对抗。
    for (idx, &entity) in spawned.iter().enumerate() {
        if idx < DESPAWN_COUNT {
            let _ = queue.despawn(entity);
        } else if idx % 2 == 0 {
            let _ = queue.insert_one(entity, Armor((idx % 256) as u16));
        } else {
            let _ = queue.insert_bundle(entity, (Health(500 + (idx as i32 % 100)), Armor(10)));
        }
    }
    for &entity in &spawned[..DUPLICATE_DESPAWN_COUNT] {
        // 同批次重复销毁：必须被计入 skipped_duplicate_despawns 且零 panic。
        let _ = queue.despawn(entity);
    }
    for &entity in &spawned[..50] {
        // 对同批次已排队的待销毁实体再写入/移除组件：必须记入 skipped_stale_handles。
        let _ = queue.insert_one(entity, Armor(999));
        let _ = queue.remove_one::<Health>(entity);
    }
    for &entity in &spawned[DESPAWN_COUNT..DESPAWN_COUNT + 100] {
        let _ = queue.remove_one::<Health>(entity);
    }

    let report2 = queue.flush_with_dirty(&mut world, Some(&mut dirty));
    assert_eq!(report2.despawned_entities.len(), DESPAWN_COUNT);
    assert_eq!(report2.skipped_duplicate_despawns, DUPLICATE_DESPAWN_COUNT);
    assert_eq!(report2.skipped_stale_handles, 100);
    assert_eq!(report2.component_removals, 100);
    assert_eq!(world.alive_count(), INITIAL_TOTAL - DESPAWN_COUNT);
    for &entity in &spawned[..DESPAWN_COUNT] {
        assert!(!world.is_alive(entity));
        assert!(!dirty.is_dirty(DirtyDomain::Transform, entity));
    }

    // 批次 3：重新生成 600 实体触发代际槽位复用，再对旧代际句柄提交销毁与组件写入。
    let _ = queue.spawn_batch((0..RESPAWN_COUNT).map(|i| (UnitTag(100_000 + i), Health(777))));
    let report3 = queue.flush(&mut world);
    assert_eq!(report3.spawned_entities.len(), RESPAWN_COUNT as usize);

    let stale_handles = &spawned[..RESPAWN_COUNT as usize];
    for &stale in stale_handles {
        let _ = queue.despawn(stale);
        let _ = queue.insert_one(stale, Health(-1));
    }
    let report4 = queue.flush(&mut world);
    assert_eq!(report4.despawned_entities.len(), 0);
    assert_eq!(report4.applied_commands, 0);
    assert_eq!(report4.skipped_stale_handles, (RESPAWN_COUNT as usize) * 2);

    // 验证新代际复用实体完全不受旧代际命令影响。
    for &fresh in &report3.spawned_entities {
        assert!(world.is_alive(fresh));
        assert_eq!(
            *world.get::<Health>(fresh).expect("fresh health"),
            Health(777)
        );
    }

    let stats = queue.stats();
    BatchRunSummary {
        alive_count: world.alive_count(),
        queue_state_hash: queue.state_hash(),
        world_state_hash: hash_world_units(&world),
        spawned_total: stats.spawned_total,
        despawned_total: stats.despawned_total,
        skipped_stale_total: stats.skipped_stale_total,
        skipped_duplicate_despawn_total: stats.skipped_duplicate_despawn_total,
    }
}

#[test]
fn five_thousand_plus_deferred_commands_dual_run_is_bitwise_deterministic() {
    let run_a = run_five_thousand_plus_command_pipeline();
    let run_b = run_five_thousand_plus_command_pipeline();

    assert_eq!(run_a, run_b);
    assert_eq!(run_a.alive_count, 4_800);
    assert_eq!(run_a.spawned_total, 5_800);
    assert_eq!(run_a.despawned_total, 1_000);
    assert_eq!(run_a.skipped_duplicate_despawn_total, 200);
    assert_eq!(run_a.skipped_stale_total, 1_300);
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DeepChainSummary {
    hierarchy_hash: [u8; 32],
    topo_len: usize,
    leaf_depth: usize,
    reparented_hash: [u8; 32],
    leaf_translation_bits: [u32; 3],
}

fn run_deep_chain_and_cycle_adversarial() -> DeepChainSummary {
    const DEPTH: usize = 2_048;

    let mut world = World::new();
    let mut hierarchy = EntityHierarchy::new();
    let mut nodes = Vec::with_capacity(DEPTH);
    for _ in 0..DEPTH {
        nodes.push(world.spawn((Transform::from_xyz(1.0, 0.0, 0.0),)));
    }

    for i in 1..DEPTH {
        hierarchy
            .set_parent_checked(&world, nodes[i], nodes[i - 1])
            .expect("attach deep chain node");
    }

    let root = nodes[0];
    let mid = nodes[DEPTH / 2];
    let leaf = nodes[DEPTH - 1];

    assert_eq!(hierarchy.depth_of(root), 0);
    assert_eq!(hierarchy.depth_of(leaf), DEPTH - 1);
    assert_eq!(hierarchy.ancestors(leaf).len(), DEPTH - 1);
    assert!(hierarchy.is_ancestor_of(root, leaf));
    assert!(hierarchy.is_ancestor_of(mid, leaf));
    assert!(!hierarchy.is_ancestor_of(leaf, root));

    let pre_adversarial_hash = hierarchy.state_hash();

    // 对抗用例 1：自环检测（根、中段、叶节点）。
    for &target in &[root, mid, leaf] {
        assert_eq!(
            hierarchy.set_parent(target, target),
            Err(HierarchyError::SelfParent(target))
        );
    }

    // 对抗用例 2：直接 2 节点环、中段祖先环与 2,048 深度满链环。
    assert_eq!(
        hierarchy.set_parent(nodes[0], nodes[1]),
        Err(HierarchyError::CycleDetected {
            child: nodes[0],
            parent: nodes[1],
        })
    );
    assert_eq!(
        hierarchy.set_parent(nodes[128], nodes[1_536]),
        Err(HierarchyError::CycleDetected {
            child: nodes[128],
            parent: nodes[1_536],
        })
    );
    assert_eq!(
        hierarchy.set_parent(root, leaf),
        Err(HierarchyError::CycleDetected {
            child: root,
            parent: leaf,
        })
    );

    // 校验所有被拒绝的环路操作均未污染层级结构。
    assert_eq!(hierarchy.state_hash(), pre_adversarial_hash);

    // 校验拓扑遍历严格满足“父先于子”。
    let topo = hierarchy.topological_order();
    assert_eq!(topo.len(), DEPTH);
    let mut index_of = BTreeMap::new();
    for (pos, &entity) in topo.iter().enumerate() {
        index_of.insert(entity, pos);
    }
    for i in 1..DEPTH {
        assert!(index_of[&nodes[i - 1]] < index_of[&nodes[i]]);
    }

    // 重挂中段子树至新独立根节点，验证变换传播精确性。
    let alt_root = world.spawn((Transform::from_xyz(0.0, 10.0, 0.0),));
    hierarchy
        .set_parent_checked(&world, mid, alt_root)
        .expect("reparent mid subtree");
    assert!(!hierarchy.is_ancestor_of(root, leaf));
    assert!(hierarchy.is_ancestor_of(alt_root, leaf));

    let updated = hierarchy.propagate_transforms(&mut world, None);
    assert_eq!(updated, DEPTH + 1);
    let leaf_global = *world
        .get::<GlobalTransform>(leaf)
        .expect("leaf global transform");
    let expected_x = (DEPTH - DEPTH / 2) as f32;
    assert!((leaf_global.translation().x - expected_x).abs() < 1e-3);
    assert!((leaf_global.translation().y - 10.0).abs() < 1e-4);

    let t = leaf_global.translation();
    DeepChainSummary {
        hierarchy_hash: pre_adversarial_hash,
        topo_len: topo.len(),
        leaf_depth: DEPTH - 1,
        reparented_hash: hierarchy.state_hash(),
        leaf_translation_bits: [t.x.to_bits(), t.y.to_bits(), t.z.to_bits()],
    }
}

#[test]
fn deep_chain_and_adversarial_cycle_detection_guards() {
    let run_a = run_deep_chain_and_cycle_adversarial();
    let run_b = run_deep_chain_and_cycle_adversarial();
    assert_eq!(run_a, run_b);
}

#[test]
fn orphan_and_cascade_cleanup_policies_with_dirty_and_idempotency() {
    let mut world = World::new();
    let mut dirty = DirtySet::new();
    let mut hierarchy = EntityHierarchy::new();

    // 树 1：root_a -> mid_a -> {leaf_a1, leaf_a2}
    let root_a = world.spawn((Transform::from_xyz(1.0, 0.0, 0.0),));
    let mid_a = world.spawn((Transform::from_xyz(2.0, 0.0, 0.0),));
    let leaf_a1 = world.spawn((Transform::from_xyz(3.0, 0.0, 0.0),));
    let leaf_a2 = world.spawn((Transform::from_xyz(4.0, 0.0, 0.0),));
    hierarchy.set_parent(mid_a, root_a).expect("mid_a");
    hierarchy.set_parent(leaf_a1, mid_a).expect("leaf_a1");
    hierarchy.set_parent(leaf_a2, mid_a).expect("leaf_a2");

    // 树 2：root_b -> {b1 -> b1_leaf, b2}
    let root_b = world.spawn((Transform::from_xyz(0.0, 1.0, 0.0),));
    let b1 = world.spawn((Transform::from_xyz(0.0, 2.0, 0.0),));
    let b1_leaf = world.spawn((Transform::from_xyz(0.0, 3.0, 0.0),));
    let b2 = world.spawn((Transform::from_xyz(0.0, 4.0, 0.0),));
    hierarchy.set_parent(b1, root_b).expect("b1");
    hierarchy.set_parent(b1_leaf, b1).expect("b1_leaf");
    hierarchy.set_parent(b2, root_b).expect("b2");

    dirty.mark(DirtyDomain::Render, mid_a);
    dirty.mark(DirtyDomain::Render, root_b);
    dirty.mark(DirtyDomain::Render, b1_leaf);

    // 孤儿化销毁 mid_a：仅销毁 mid_a，leaf_a1/leaf_a2 存活并提升为无父节点，且自动标脏。
    let orphaned_removed = hierarchy.despawn_with_policy(
        &mut world,
        mid_a,
        HierarchyCleanupPolicy::OrphanChildren,
        Some(&mut dirty),
    );
    assert_eq!(orphaned_removed, vec![mid_a]);
    assert!(!world.is_alive(mid_a));
    assert!(world.is_alive(root_a));
    assert!(world.is_alive(leaf_a1));
    assert!(world.is_alive(leaf_a2));
    assert_eq!(hierarchy.parent_of(leaf_a1), None);
    assert_eq!(hierarchy.parent_of(leaf_a2), None);
    assert!(hierarchy.children_of(root_a).is_empty());
    assert!(!dirty.is_dirty(DirtyDomain::Render, mid_a));
    assert!(dirty.is_dirty(DirtyDomain::Hierarchy, leaf_a1));
    assert!(dirty.is_dirty(DirtyDomain::Transform, leaf_a2));

    // 级联销毁 root_b：应按确定性前序连同 b1、b1_leaf、b2 全部销毁并清空脏集残留。
    let cascade_removed = hierarchy.despawn_with_policy(
        &mut world,
        root_b,
        HierarchyCleanupPolicy::CascadeDescendants,
        Some(&mut dirty),
    );
    assert_eq!(cascade_removed, vec![root_b, b1, b1_leaf, b2]);
    for &entity in &[root_b, b1, b1_leaf, b2] {
        assert!(!world.is_alive(entity));
        assert!(!dirty.is_dirty(DirtyDomain::Render, entity));
    }

    // 重复调用销毁保持幂等零 panic 且不改变结构哈希。
    let hash_after_cascade = hierarchy.state_hash();
    let repeat = hierarchy.despawn_with_policy(
        &mut world,
        root_b,
        HierarchyCleanupPolicy::CascadeDescendants,
        Some(&mut dirty),
    );
    assert!(repeat.is_empty());
    assert_eq!(hierarchy.state_hash(), hash_after_cascade);

    // 验证外部直接 despawn 后可通过 prune_dead_entities 清洗悬空引用。
    let p = world.spawn((Transform::from_xyz(0.0, 0.0, 0.0),));
    let c = world.spawn((Transform::from_xyz(1.0, 0.0, 0.0),));
    hierarchy.set_parent(c, p).expect("c -> p");
    world.despawn(p).expect("external despawn p");
    let pruned = hierarchy.prune_dead_entities(&world, HierarchyCleanupPolicy::OrphanChildren);
    assert_eq!(pruned, vec![p]);
    assert_eq!(hierarchy.parent_of(c), None);
}

#[test]
fn pie_normal_exit_and_mid_pie_panic_rollback_zero_residual() {
    let mut world = World::new();
    let mut dirty = DirtySet::new();
    let mut queue = WorldCommandQueue::new();
    let mut hierarchy = EntityHierarchy::new();

    // 建立编辑态基线状态。
    let _ = queue
        .spawn_batch((0..6_u32).map(|i| (UnitTag(i), Transform::from_xyz(i as f32, 0.0, 0.0))));
    let base_report = queue.flush(&mut world);
    let base_entities = base_report.spawned_entities;
    hierarchy
        .set_parent(base_entities[1], base_entities[0])
        .expect("e1 -> e0");
    hierarchy
        .set_parent(base_entities[2], base_entities[1])
        .expect("e2 -> e1");
    dirty.mark(DirtyDomain::Transform, base_entities[0]);

    let baseline_queue_hash = queue.state_hash();
    let baseline_hierarchy_hash = hierarchy.state_hash();
    let baseline_dirty_hash = dirty.state_hash();
    let baseline_topo = hierarchy.topological_order();

    // 场景 A：正常 PIE 会话结束后通过 dyn PieParticipant 回滚零残留。
    {
        let participants: &mut [&mut dyn PieParticipant] =
            &mut [&mut queue, &mut hierarchy, &mut dirty];
        for participant in participants.iter_mut() {
            participant.capture_pie_snapshot();
        }
    }

    let _ = queue.spawn((UnitTag(900), Transform::from_xyz(9.0, 0.0, 0.0)));
    let pie_report = queue.flush(&mut world);
    let pie_entity = pie_report.spawned_entities[0];
    let _ = queue.spawn((UnitTag(901),)); // 刻意保留 1 条未提交瞬态命令
    hierarchy
        .set_parent(pie_entity, base_entities[2])
        .expect("attach pie entity");
    dirty.mark(DirtyDomain::Render, pie_entity);

    assert_ne!(queue.state_hash(), baseline_queue_hash);
    assert_ne!(hierarchy.state_hash(), baseline_hierarchy_hash);
    assert_ne!(dirty.state_hash(), baseline_dirty_hash);

    {
        let participants: &mut [&mut dyn PieParticipant] =
            &mut [&mut queue, &mut hierarchy, &mut dirty];
        assert_eq!(
            participants[0].participant_name(),
            "core_world_command_queue"
        );
        assert_eq!(participants[1].participant_name(), "core_entity_hierarchy");
        assert_eq!(participants[2].participant_name(), "core_dirty_set");
        for participant in participants.iter_mut() {
            participant.reset_pie_state();
            participant.restore_pie_snapshot();
        }
    }

    assert!(queue.is_empty());
    assert_eq!(queue.state_hash(), baseline_queue_hash);
    assert_eq!(hierarchy.state_hash(), baseline_hierarchy_hash);
    assert_eq!(hierarchy.topological_order(), baseline_topo);
    assert_eq!(dirty.state_hash(), baseline_dirty_hash);

    // 场景 B：mid-PIE 发生 panic 后异常回滚，验证零瞬态命令/层级边残留。
    queue.capture_pie_snapshot();
    hierarchy.capture_pie_snapshot();
    dirty.capture_pie_snapshot();

    let panic_result = catch_unwind(AssertUnwindSafe(|| {
        let _ = queue.spawn((UnitTag(1_000),));
        let _ = queue.despawn(base_entities[0]);
        hierarchy
            .set_parent(base_entities[4], base_entities[3])
            .expect("e4 -> e3");
        let _ = hierarchy
            .on_entity_despawned(base_entities[0], HierarchyCleanupPolicy::CascadeDescendants);
        dirty.mark(DirtyDomain::Physics, base_entities[4]);
        panic!("simulated mid-PIE gameplay panic");
    }));
    assert!(panic_result.is_err());

    // 捕获 panic 后执行 PIE 统一清理与快照恢复。
    queue.reset_pie_state();
    queue.restore_pie_snapshot();
    hierarchy.reset_pie_state();
    hierarchy.restore_pie_snapshot();
    dirty.reset_pie_state();
    dirty.restore_pie_snapshot();

    assert!(queue.is_empty());
    assert_eq!(queue.state_hash(), baseline_queue_hash);
    assert_eq!(hierarchy.state_hash(), baseline_hierarchy_hash);
    assert_eq!(hierarchy.topological_order(), baseline_topo);
    assert_eq!(dirty.state_hash(), baseline_dirty_hash);

    // 校验无效实体引用在 set_parent_checked 中被明确拒绝。
    let dead = world.spawn_empty();
    world.despawn(dead).expect("despawn dead");
    assert_eq!(
        hierarchy.set_parent_checked(&world, dead, base_entities[0]),
        Err(HierarchyError::NoSuchEntity(dead))
    );
    assert_eq!(
        hierarchy.set_parent_checked(&world, base_entities[0], dead),
        Err(HierarchyError::NoSuchEntity(dead))
    );
}

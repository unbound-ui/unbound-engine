use unbound_engine_core::pie::PieParticipant;
use unbound_engine_persist::{
    LineageError, SAVE_BRANCH_LINEAGE_TRACKER_STATE_DOMAIN, SaveBranchId, SaveBranchLineageTracker,
    SaveNodeId,
};

fn digest(byte: u8) -> [u8; 32] {
    [byte; 32]
}

#[test]
fn multi_branch_fork_ancestry_and_lca_queries() {
    let mut tracker = SaveBranchLineageTracker::new();
    let main_branch = SaveBranchId(1);
    let side_branch = SaveBranchId(2);
    let deep_branch = SaveBranchId(3);

    let root = tracker
        .commit_save(main_branch, None, digest(0x01), 1_024)
        .expect("root save must succeed");
    let m1 = tracker
        .commit_save(main_branch, Some(root), digest(0x02), 2_048)
        .expect("m1 save must succeed");
    let m2 = tracker
        .commit_save(main_branch, Some(m1), digest(0x03), 4_096)
        .expect("m2 save must succeed");

    assert_eq!(tracker.branch_head(main_branch), Some(m2));
    assert_eq!(tracker.node(root).map(|n| n.generation), Some(0));
    assert_eq!(tracker.node(m1).map(|n| n.generation), Some(1));
    assert_eq!(tracker.node(m2).map(|n| n.generation), Some(2));

    // 从 m1 分叉出 side_branch
    tracker
        .fork_branch(m1, side_branch)
        .expect("fork side_branch from m1 must succeed");
    assert_eq!(tracker.branch_head(side_branch), Some(m1));

    // 重复分叉同名分支应报错
    assert_eq!(
        tracker.fork_branch(m2, side_branch),
        Err(LineageError::BranchAlreadyExists(side_branch))
    );
    // 从不存在节点分叉应报错
    assert_eq!(
        tracker.fork_branch(SaveNodeId(999), deep_branch),
        Err(LineageError::NodeNotFound(SaveNodeId(999)))
    );

    let s1 = tracker
        .commit_save(side_branch, Some(m1), digest(0x11), 512)
        .expect("s1 save must succeed");
    let s2 = tracker
        .commit_save(side_branch, Some(s1), digest(0x12), 768)
        .expect("s2 save must succeed");
    assert_eq!(tracker.branch_head(side_branch), Some(s2));

    // 从 s1 再分叉出 deep_branch
    tracker
        .fork_branch(s1, deep_branch)
        .expect("fork deep_branch from s1 must succeed");
    let d1 = tracker
        .commit_save(deep_branch, Some(s1), digest(0x21), 256)
        .expect("d1 save must succeed");

    // 祖先链检查（从查询节点回溯到根）
    assert_eq!(tracker.ancestry_chain(m2), Ok(vec![m2, m1, root]));
    assert_eq!(tracker.ancestry_chain(s2), Ok(vec![s2, s1, m1, root]));
    assert_eq!(tracker.ancestry_chain(d1), Ok(vec![d1, s1, m1, root]));
    assert_eq!(
        tracker.ancestry_chain(SaveNodeId(404)),
        Err(LineageError::NodeNotFound(SaveNodeId(404)))
    );

    // 最近公共祖先（LCA）查询
    assert_eq!(tracker.lowest_common_ancestor(m2, s2), Ok(Some(m1)));
    assert_eq!(tracker.lowest_common_ancestor(s2, m2), Ok(Some(m1)));
    assert_eq!(tracker.lowest_common_ancestor(s2, d1), Ok(Some(s1)));
    assert_eq!(tracker.lowest_common_ancestor(m2, root), Ok(Some(root)));
    assert_eq!(tracker.lowest_common_ancestor(m2, m2), Ok(Some(m2)));

    // 另一棵独立根树的节点与原树无公共祖先（返回 Ok(None)）
    let other_branch = SaveBranchId(9);
    let other_root = tracker
        .commit_save(other_branch, None, digest(0x90), 128)
        .expect("other root must succeed");
    assert_eq!(tracker.lowest_common_ancestor(m2, other_root), Ok(None));
    assert_eq!(
        tracker.lowest_common_ancestor(m2, SaveNodeId(777)),
        Err(LineageError::NodeNotFound(SaveNodeId(777)))
    );
}

#[test]
fn prune_unreachable_respects_active_heads_and_pinned_ancestors() {
    let mut tracker = SaveBranchLineageTracker::new();
    let b_main = SaveBranchId(1);
    let b_alt = SaveBranchId(2);
    let b_temp = SaveBranchId(3);

    let root = tracker
        .commit_save(b_main, None, digest(0x01), 100)
        .expect("root");
    let m1 = tracker
        .commit_save(b_main, Some(root), digest(0x02), 200)
        .expect("m1");
    let m2 = tracker
        .commit_save(b_main, Some(m1), digest(0x03), 300)
        .expect("m2");

    tracker.fork_branch(m1, b_alt).expect("fork b_alt");
    let a1 = tracker
        .commit_save(b_alt, Some(m1), digest(0x11), 400)
        .expect("a1");
    let a2 = tracker
        .commit_save(b_alt, Some(a1), digest(0x12), 500)
        .expect("a2");

    tracker.fork_branch(root, b_temp).expect("fork b_temp");
    let t1 = tracker
        .commit_save(b_temp, Some(root), digest(0x21), 600)
        .expect("t1");
    let t2 = tracker
        .commit_save(b_temp, Some(t1), digest(0x22), 700)
        .expect("t2");

    // 钉选 a1，然后删除 b_alt 与 b_temp 分支头
    tracker.set_pinned(a1, true).expect("pin a1");
    assert_eq!(
        tracker.set_pinned(SaveNodeId(888), true),
        Err(LineageError::NodeNotFound(SaveNodeId(888)))
    );

    assert!(tracker.delete_branch_head(b_alt));
    assert!(!tracker.delete_branch_head(b_alt));
    assert!(tracker.delete_branch_head(b_temp));
    assert_eq!(tracker.branch_head(b_alt), None);
    assert_eq!(tracker.branch_head(b_main), Some(m2));

    // a2、t1、t2 均不可达；a1 因 pinned 保留，root/m1/m2 因 b_main 保留
    let report = tracker.prune_unreachable();
    assert_eq!(report.pruned_nodes, vec![a2, t1, t2]);
    assert_eq!(report.reclaimed_bytes, 500 + 600 + 700);
    assert_eq!(report.remaining_nodes, 4);
    assert!(tracker.node(a1).is_some());
    assert!(tracker.node(a2).is_none());
    assert!(tracker.node(t1).is_none());
    assert!(tracker.node(t2).is_none());

    // 再次裁剪应幂等（零裁剪）
    let second_report = tracker.prune_unreachable();
    assert!(second_report.pruned_nodes.is_empty());
    assert_eq!(second_report.reclaimed_bytes, 0);
    assert_eq!(second_report.remaining_nodes, 4);

    // 取消钉选 a1 后再次裁剪，a1 应被回收
    tracker.set_pinned(a1, false).expect("unpin a1");
    let third_report = tracker.prune_unreachable();
    assert_eq!(third_report.pruned_nodes, vec![a1]);
    assert_eq!(third_report.reclaimed_bytes, 400);
    assert_eq!(third_report.remaining_nodes, 3);
}

#[test]
fn state_hash_is_deterministic_domain_separated_and_pie_zero_residue() {
    assert_eq!(
        SAVE_BRANCH_LINEAGE_TRACKER_STATE_DOMAIN,
        b"unbound.persist.save_branch_lineage_tracker.v1"
    );

    let fresh = SaveBranchLineageTracker::new();
    let fresh_hash = fresh.state_hash();

    let mut run_a = SaveBranchLineageTracker::new();
    let mut run_b = SaveBranchLineageTracker::new();

    for tracker in [&mut run_a, &mut run_b] {
        let r = tracker
            .commit_save(SaveBranchId(1), None, digest(0x10), 1024)
            .expect("root");
        let c1 = tracker
            .commit_save(SaveBranchId(1), Some(r), digest(0x20), 2048)
            .expect("c1");
        tracker.fork_branch(r, SaveBranchId(2)).expect("fork");
        let _c2 = tracker
            .commit_save(SaveBranchId(2), Some(r), digest(0x30), 512)
            .expect("c2");
        tracker.set_pinned(c1, true).expect("pin");
    }

    assert_eq!(run_a.state_hash(), run_b.state_hash());
    assert_ne!(run_a.state_hash(), fresh_hash);

    // PIE 生命周期：快照 -> 运行期修改 -> 恢复快照 -> 字节级一致
    assert_eq!(run_a.participant_name(), "SaveBranchLineageTracker");
    let pre_pie_hash = PieParticipant::state_hash(&run_a);
    assert_eq!(pre_pie_hash, run_a.state_hash());

    run_a.capture_pie_snapshot();
    let head = run_a
        .branch_head(SaveBranchId(1))
        .expect("branch 1 head exists");
    let _pie_node = run_a
        .commit_save(SaveBranchId(1), Some(head), digest(0xEE), 9999)
        .expect("pie commit");
    assert_ne!(run_a.state_hash(), pre_pie_hash);

    run_a.restore_pie_snapshot();
    assert_eq!(run_a.state_hash(), pre_pie_hash);

    // PIE 重置必须与全新实例字节级一致（零残留）
    run_a.reset_pie_state();
    assert!(run_a.is_empty());
    assert_eq!(run_a.node_count(), 0);
    assert_eq!(run_a.branch_count(), 0);
    assert_eq!(run_a.state_hash(), fresh_hash);

    // 无快照时调用 restore_pie_snapshot 应安全重置为空
    let _ = run_a
        .commit_save(SaveBranchId(5), None, digest(0x55), 42)
        .expect("commit");
    run_a.restore_pie_snapshot();
    assert_eq!(run_a.state_hash(), fresh_hash);
}

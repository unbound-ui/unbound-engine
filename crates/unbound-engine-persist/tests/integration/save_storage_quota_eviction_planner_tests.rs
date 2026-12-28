use unbound_engine_core::pie::PieParticipant;
use unbound_engine_persist::{
    EvictionPlan, QuotaSlotEntry, QuotaSlotId, SAVE_STORAGE_QUOTA_EVICTION_PLANNER_STATE_DOMAIN,
    SaveQuotaConfig, SaveQuotaError, SaveSlotCategory, SaveStorageQuotaEvictionPlanner,
};

fn slot_entry(
    id: u64,
    category: SaveSlotCategory,
    size_bytes: u64,
    last_written_tick: u64,
    pinned: bool,
) -> QuotaSlotEntry {
    QuotaSlotEntry {
        slot_id: QuotaSlotId(id),
        category,
        size_bytes,
        last_written_tick,
        pinned,
    }
}

#[test]
fn end_to_end_quota_eviction_priority_and_commit_flow() {
    let config = SaveQuotaConfig {
        total_quota_bytes: 1_000,
        min_autosave_keep_count: 1,
        max_tracked_slots: 16,
    };
    let mut planner =
        SaveStorageQuotaEvictionPlanner::new(config).expect("valid quota config must succeed");

    // 登记多分类槽位：系统配置、钉选手工存档、普通手工存档、快速存档、多个自动存档。
    planner
        .register_existing_slot(slot_entry(1, SaveSlotCategory::SystemConfig, 150, 1, false))
        .expect("register system config");
    planner
        .register_existing_slot(slot_entry(2, SaveSlotCategory::ManualSave, 150, 2, true))
        .expect("register pinned manual save");
    planner
        .register_existing_slot(slot_entry(3, SaveSlotCategory::ManualSave, 200, 3, false))
        .expect("register manual save");
    planner
        .register_existing_slot(slot_entry(4, SaveSlotCategory::QuickSave, 150, 4, false))
        .expect("register quick save");
    planner
        .register_existing_slot(slot_entry(5, SaveSlotCategory::AutoSave, 100, 5, false))
        .expect("register oldest autosave");
    planner
        .register_existing_slot(slot_entry(6, SaveSlotCategory::AutoSave, 100, 5, false))
        .expect("register tie-tick autosave");
    planner
        .register_existing_slot(slot_entry(7, SaveSlotCategory::AutoSave, 150, 10, false))
        .expect("register latest protected autosave");

    assert_eq!(planner.used_bytes(), 1_000);
    let pre_plan_hash = planner.state_hash();

    // 写入 400 字节的新手工存档：需要回收 >= 400 字节。
    // 可淘汰候选按序为：AutoSave(5, 100) -> AutoSave(6, 100) -> QuickSave(4, 150) -> ManualSave(3, 200)。
    // 累计 100 + 100 + 150 = 350 不足，加入 ManualSave(3) 后达到 550 >= 400。
    let plan = planner
        .plan_write(QuotaSlotId(8), 400)
        .expect("plan write must succeed");
    assert_eq!(
        plan.evict_slots,
        vec![
            QuotaSlotId(5),
            QuotaSlotId(6),
            QuotaSlotId(4),
            QuotaSlotId(3),
        ]
    );
    assert_eq!(plan.reclaimed_bytes, 550);
    assert_eq!(plan.projected_used_bytes, 850);

    // plan_write 必须为纯只读操作，不得改变状态哈希与账本。
    assert_eq!(planner.state_hash(), pre_plan_hash);
    assert_eq!(planner.slot_count(), 7);

    // 提交淘汰与写入计划。
    let new_entry = slot_entry(8, SaveSlotCategory::ManualSave, 400, 20, false);
    planner
        .commit_plan(&plan, new_entry.clone())
        .expect("commit plan must succeed");

    assert_eq!(planner.used_bytes(), 850);
    assert_eq!(planner.slot_count(), 4);
    assert_eq!(planner.slot(QuotaSlotId(8)), Some(&new_entry));
    // 受保护槽位（SystemConfig 1、Pinned ManualSave 2、最新 AutoSave 7）均完好保留。
    assert!(planner.slot(QuotaSlotId(1)).is_some());
    assert!(planner.slot(QuotaSlotId(2)).is_some());
    assert!(planner.slot(QuotaSlotId(7)).is_some());
    assert!(planner.slot(QuotaSlotId(3)).is_none());
    assert!(planner.slot(QuotaSlotId(4)).is_none());
    assert!(planner.slot(QuotaSlotId(5)).is_none());
    assert!(planner.slot(QuotaSlotId(6)).is_none());
}

#[test]
fn protected_slots_never_evicted_and_insufficient_space_reports_exact_deficit() {
    let config = SaveQuotaConfig {
        total_quota_bytes: 1_000,
        min_autosave_keep_count: 2,
        max_tracked_slots: 8,
    };
    let mut planner =
        SaveStorageQuotaEvictionPlanner::new(config).expect("valid quota config must succeed");

    planner
        .register_existing_slot(slot_entry(1, SaveSlotCategory::SystemConfig, 300, 1, false))
        .expect("system config");
    planner
        .register_existing_slot(slot_entry(2, SaveSlotCategory::ManualSave, 250, 2, true))
        .expect("pinned manual");
    planner
        .register_existing_slot(slot_entry(3, SaveSlotCategory::AutoSave, 150, 10, false))
        .expect("protected autosave 1");
    planner
        .register_existing_slot(slot_entry(4, SaveSlotCategory::AutoSave, 150, 20, false))
        .expect("protected autosave 2");
    planner
        .register_existing_slot(slot_entry(5, SaveSlotCategory::AutoSave, 100, 5, false))
        .expect("evictable old autosave");

    // 总占用 950，唯一可回收的是 slot 5（100 字节），受保护总占用为 850 字节。
    // 尝试写入 200 字节新槽位：淘汰 slot 5 后仍需 850 + 200 = 1050，缺口精确为 50 字节。
    let err = planner.plan_write(QuotaSlotId(6), 200);
    assert_eq!(
        err,
        Err(SaveQuotaError::InsufficientReclaimableSpace { deficit_bytes: 50 })
    );

    // 写入 150 字节恰好可以通过淘汰 slot 5 满足（850 + 150 == 1000）。
    let plan = planner
        .plan_write(QuotaSlotId(6), 150)
        .expect("150 bytes must fit after evicting slot 5");
    assert_eq!(plan.evict_slots, vec![QuotaSlotId(5)]);
    assert_eq!(plan.reclaimed_bytes, 100);
    assert_eq!(plan.projected_used_bytes, 1_000);
}

#[test]
fn commit_plan_is_atomic_and_rejects_stale_or_invalid_plans() {
    let config = SaveQuotaConfig {
        total_quota_bytes: 500,
        min_autosave_keep_count: 1,
        max_tracked_slots: 4,
    };
    let mut planner =
        SaveStorageQuotaEvictionPlanner::new(config).expect("valid quota config must succeed");

    planner
        .register_existing_slot(slot_entry(1, SaveSlotCategory::AutoSave, 200, 1, false))
        .expect("slot 1");
    planner
        .register_existing_slot(slot_entry(2, SaveSlotCategory::AutoSave, 200, 2, false))
        .expect("slot 2");

    let plan = planner
        .plan_write(QuotaSlotId(3), 250)
        .expect("plan must evict slot 1");
    assert_eq!(plan.evict_slots, vec![QuotaSlotId(1)]);

    // 场景 1：规划后、提交前槽位 1 被钉选，commit_plan 必须拒绝且保持状态零变化。
    assert!(planner.set_pinned(QuotaSlotId(1), true));
    let hash_after_pin = planner.state_hash();
    let err_pinned = planner.commit_plan(
        &plan,
        slot_entry(3, SaveSlotCategory::QuickSave, 250, 3, false),
    );
    assert!(matches!(err_pinned, Err(SaveQuotaError::InvalidConfig(_))));
    assert_eq!(planner.state_hash(), hash_after_pin);
    assert!(planner.slot(QuotaSlotId(1)).is_some());
    assert!(planner.slot(QuotaSlotId(3)).is_none());

    // 取消钉选后测试场景 2：伪造未淘汰任何槽位的超配额计划。
    assert!(planner.set_pinned(QuotaSlotId(1), false));
    let hash_before_forged = planner.state_hash();
    let forged_under_evict = EvictionPlan {
        target_slot: QuotaSlotId(3),
        incoming_bytes: 250,
        evict_slots: Vec::new(),
        reclaimed_bytes: 0,
        projected_used_bytes: 650,
    };
    assert_eq!(
        planner.commit_plan(
            &forged_under_evict,
            slot_entry(3, SaveSlotCategory::QuickSave, 250, 3, false),
        ),
        Err(SaveQuotaError::InsufficientReclaimableSpace { deficit_bytes: 150 })
    );
    assert_eq!(planner.state_hash(), hash_before_forged);

    // 场景 3：重复待淘汰槽位或包含不存在槽位均被拒绝且状态不变。
    let duplicate_evict = EvictionPlan {
        target_slot: QuotaSlotId(3),
        incoming_bytes: 250,
        evict_slots: vec![QuotaSlotId(1), QuotaSlotId(1)],
        reclaimed_bytes: 400,
        projected_used_bytes: 250,
    };
    assert!(matches!(
        planner.commit_plan(
            &duplicate_evict,
            slot_entry(3, SaveSlotCategory::QuickSave, 250, 3, false),
        ),
        Err(SaveQuotaError::InvalidConfig(_))
    ));
    assert_eq!(planner.state_hash(), hash_before_forged);

    let missing_evict = EvictionPlan {
        target_slot: QuotaSlotId(3),
        incoming_bytes: 250,
        evict_slots: vec![QuotaSlotId(99)],
        reclaimed_bytes: 200,
        projected_used_bytes: 450,
    };
    assert!(matches!(
        planner.commit_plan(
            &missing_evict,
            slot_entry(3, SaveSlotCategory::QuickSave, 250, 3, false),
        ),
        Err(SaveQuotaError::InvalidConfig(_))
    ));
    assert_eq!(planner.state_hash(), hash_before_forged);

    // 场景 4：原合法计划现在可以正常原子提交。
    planner
        .commit_plan(
            &plan,
            slot_entry(3, SaveSlotCategory::QuickSave, 250, 3, false),
        )
        .expect("valid plan must commit cleanly");
    assert_eq!(planner.used_bytes(), 450);
    assert!(planner.slot(QuotaSlotId(1)).is_none());
    assert!(planner.slot(QuotaSlotId(3)).is_some());
}

#[test]
fn state_hash_is_deterministic_domain_separated_and_pie_zero_residue() {
    assert_eq!(
        SAVE_STORAGE_QUOTA_EVICTION_PLANNER_STATE_DOMAIN,
        b"unbound.persist.save_storage_quota_eviction_planner.v1"
    );

    let config = SaveQuotaConfig {
        total_quota_bytes: 4_096,
        min_autosave_keep_count: 2,
        max_tracked_slots: 16,
    };
    let fresh = SaveStorageQuotaEvictionPlanner::new(config.clone()).expect("fresh planner");
    let fresh_hash = fresh.state_hash();

    // 双实例以不同插入顺序登记相同槽位，状态哈希必须字节级一致。
    let mut run_a = SaveStorageQuotaEvictionPlanner::new(config.clone()).expect("run_a");
    let mut run_b = SaveStorageQuotaEvictionPlanner::new(config).expect("run_b");

    let e1 = slot_entry(10, SaveSlotCategory::AutoSave, 512, 100, false);
    let e2 = slot_entry(2, SaveSlotCategory::ManualSave, 1024, 50, true);
    let e3 = slot_entry(7, SaveSlotCategory::SystemConfig, 256, 10, false);

    run_a.register_existing_slot(e1.clone()).expect("a e1");
    run_a.register_existing_slot(e2.clone()).expect("a e2");
    run_a.register_existing_slot(e3.clone()).expect("a e3");

    run_b.register_existing_slot(e3).expect("b e3");
    run_b.register_existing_slot(e1).expect("b e1");
    run_b.register_existing_slot(e2).expect("b e2");

    assert_eq!(run_a.state_hash(), run_b.state_hash());
    assert_ne!(run_a.state_hash(), fresh_hash);

    // PIE 生命周期：capture_pie_snapshot -> 运行期变更 -> restore_pie_snapshot -> 哈希精确复原。
    assert_eq!(run_a.participant_name(), "SaveStorageQuotaEvictionPlanner");
    let pre_pie_hash = PieParticipant::state_hash(&run_a);
    assert_eq!(pre_pie_hash, run_a.state_hash());

    run_a.capture_pie_snapshot();
    let pie_plan = run_a
        .plan_write(QuotaSlotId(99), 768)
        .expect("pie plan must succeed");
    run_a
        .commit_plan(
            &pie_plan,
            slot_entry(99, SaveSlotCategory::QuickSave, 768, 999, false),
        )
        .expect("pie commit must succeed");
    assert_ne!(run_a.state_hash(), pre_pie_hash);

    run_a.restore_pie_snapshot();
    assert_eq!(run_a.state_hash(), pre_pie_hash);
    assert!(run_a.slot(QuotaSlotId(99)).is_none());

    // PIE 重置：清空所有槽位记录并保留不可变配置，哈希恢复为初始空实例值（零残留）。
    run_a.reset_pie_state();
    assert!(run_a.is_empty());
    assert_eq!(run_a.slot_count(), 0);
    assert_eq!(run_a.used_bytes(), 0);
    assert_eq!(run_a.state_hash(), fresh_hash);

    // 无快照时调用 restore_pie_snapshot 也应安全回退至初始空状态。
    run_a
        .register_existing_slot(slot_entry(42, SaveSlotCategory::AutoSave, 64, 1, false))
        .expect("re-register");
    assert_ne!(run_a.state_hash(), fresh_hash);
    run_a.restore_pie_snapshot();
    assert_eq!(run_a.state_hash(), fresh_hash);
}

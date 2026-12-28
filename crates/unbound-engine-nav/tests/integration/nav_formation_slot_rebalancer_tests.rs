//! 确定性编队阵型动态补位与成员损毁重排器集成测试。

use unbound_engine_core::pie::PieParticipant;
use unbound_engine_nav::{
    FormationRebalanceError, FormationSlotId, FormationSlotSpec, NavFormationSlotRebalancer,
    SlotAssignment, SquadMemberId, SquadMemberState,
};

fn build_v_formation_slots() -> Vec<FormationSlotSpec> {
    vec![
        FormationSlotSpec {
            id: FormationSlotId(1),
            offset_x_mm: 0,
            offset_z_mm: 2_000,
            rank_priority: 300, // 前锋尖兵位（最高优先级）
        },
        FormationSlotSpec {
            id: FormationSlotId(2),
            offset_x_mm: -1_500,
            offset_z_mm: 0,
            rank_priority: 200, // 左翼位
        },
        FormationSlotSpec {
            id: FormationSlotId(3),
            offset_x_mm: 1_500,
            offset_z_mm: 0,
            rank_priority: 200, // 右翼位（同级按 FormationSlotId 升序排在左翼后）
        },
        FormationSlotSpec {
            id: FormationSlotId(4),
            offset_x_mm: 0,
            offset_z_mm: -2_000,
            rank_priority: 100, // 后卫殿后位
        },
    ]
}

#[test]
fn member_loss_triggers_deterministic_promotion_and_rebalance() {
    let mut rebalancer =
        NavFormationSlotRebalancer::new(build_v_formation_slots()).expect("应成功构造编队重排器");

    // 初始 4 名成员：坦克（高优先级）占前锋，两名步兵分占左右翼，射手殿后。
    rebalancer.upsert_member(SquadMemberState {
        id: SquadMemberId(101),
        pos_x_mm: 0,
        pos_z_mm: 1_900,
        role_priority: 900,
    });
    rebalancer.upsert_member(SquadMemberState {
        id: SquadMemberId(102),
        pos_x_mm: -1_400,
        pos_z_mm: 200,
        role_priority: 500,
    });
    rebalancer.upsert_member(SquadMemberState {
        id: SquadMemberId(103),
        pos_x_mm: 1_400,
        pos_z_mm: -100,
        role_priority: 500,
    });
    rebalancer.upsert_member(SquadMemberState {
        id: SquadMemberId(104),
        pos_x_mm: 0,
        pos_z_mm: -1_800,
        role_priority: 200,
    });

    let initial = rebalancer.rebalance(0, 0);
    assert_eq!(initial.len(), 4);
    assert_eq!(initial[0].slot_id, FormationSlotId(1));
    assert_eq!(initial[0].member_id, SquadMemberId(101));
    assert_eq!(initial[1].slot_id, FormationSlotId(2));
    assert_eq!(initial[1].member_id, SquadMemberId(102));
    assert_eq!(initial[2].slot_id, FormationSlotId(3));
    assert_eq!(initial[2].member_id, SquadMemberId(103));
    assert_eq!(initial[3].slot_id, FormationSlotId(4));
    assert_eq!(initial[3].member_id, SquadMemberId(104));

    // 前锋阵亡：remove_member 应返回 true 并立即清除其悬空分配。
    assert!(rebalancer.remove_member(SquadMemberId(101)));
    assert!(!rebalancer.remove_member(SquadMemberId(101)));
    assert!(
        rebalancer
            .current_assignments()
            .iter()
            .all(|a| a.member_id != SquadMemberId(101))
    );

    // 重排后：成员 102 与 103 角色优先级相同（500），但 102 距前锋点 (0, 2000) 更近，
    // 因此 102 自动补位前锋，103 补左翼，104 补右翼，后卫位安全空置。
    let after_loss = rebalancer.rebalance(0, 0);
    assert_eq!(after_loss.len(), 3);
    assert_eq!(after_loss[0].slot_id, FormationSlotId(1));
    assert_eq!(after_loss[0].member_id, SquadMemberId(102));
    assert_eq!(after_loss[1].slot_id, FormationSlotId(2));
    assert_eq!(after_loss[1].member_id, SquadMemberId(103));
    assert_eq!(after_loss[2].slot_id, FormationSlotId(3));
    assert_eq!(after_loss[2].member_id, SquadMemberId(104));
    assert_eq!(rebalancer.current_assignments(), after_loss);
}

#[test]
fn surplus_members_and_empty_squad_are_handled_safely() {
    let mut rebalancer =
        NavFormationSlotRebalancer::new(build_v_formation_slots()).expect("应成功构造编队重排器");

    // 注入 6 名成员（超过 4 个槽位），验证仅前 4 名最优成员入位且不 Panic。
    for idx in 1_u64..=6_u64 {
        rebalancer.upsert_member(SquadMemberState {
            id: SquadMemberId(idx),
            pos_x_mm: (idx as i64) * 100,
            pos_z_mm: 0,
            role_priority: (idx as u32) * 100,
        });
    }

    let full = rebalancer.rebalance(1_000, -1_000);
    assert_eq!(full.len(), 4);
    // 优先级最高的成员 6、5、4、3 应当占据 4 个槽位。
    let assigned_ids: Vec<SquadMemberId> = full.iter().map(|a| a.member_id).collect();
    assert_eq!(
        assigned_ids,
        vec![
            SquadMemberId(6),
            SquadMemberId(5),
            SquadMemberId(4),
            SquadMemberId(3),
        ]
    );

    // 清空所有成员后，重排应安全返回空列表。
    for idx in 1_u64..=6_u64 {
        assert!(rebalancer.remove_member(SquadMemberId(idx)));
    }
    let empty = rebalancer.rebalance(1_000, -1_000);
    assert!(empty.is_empty());
    assert!(rebalancer.current_assignments().is_empty());
}

#[test]
fn anti_jitter_preserves_incumbent_across_equal_cost_rebalances() {
    let slots = vec![
        FormationSlotSpec {
            id: FormationSlotId(10),
            offset_x_mm: -1_000,
            offset_z_mm: 0,
            rank_priority: 100,
        },
        FormationSlotSpec {
            id: FormationSlotId(20),
            offset_x_mm: 1_000,
            offset_z_mm: 0,
            rank_priority: 100,
        },
    ];
    let mut rebalancer = NavFormationSlotRebalancer::new(slots).expect("有效槽位");

    // 第一轮让 ID 较大的 200 号占据槽位 10，ID 较小的 100 号占据槽位 20。
    rebalancer.upsert_member(SquadMemberState {
        id: SquadMemberId(100),
        pos_x_mm: 1_000,
        pos_z_mm: 0,
        role_priority: 500,
    });
    rebalancer.upsert_member(SquadMemberState {
        id: SquadMemberId(200),
        pos_x_mm: -1_000,
        pos_z_mm: 0,
        role_priority: 500,
    });
    let first = rebalancer.rebalance(0, 0);
    assert_eq!(
        first,
        vec![
            SlotAssignment {
                slot_id: FormationSlotId(10),
                member_id: SquadMemberId(200),
                target_x_mm: -1_000,
                target_z_mm: 0,
                dist_sq_mm: 0,
            },
            SlotAssignment {
                slot_id: FormationSlotId(20),
                member_id: SquadMemberId(100),
                target_x_mm: 1_000,
                target_z_mm: 0,
                dist_sq_mm: 0,
            },
        ]
    );

    // 第二轮两名成员移动至完全对称的中轴线 (0, 500)，对两个槽位距离平方相等；
    // 防抖规则应确保各自保留原槽位，不发生无意义的左右交叉互换。
    rebalancer.upsert_member(SquadMemberState {
        id: SquadMemberId(100),
        pos_x_mm: 0,
        pos_z_mm: 500,
        role_priority: 500,
    });
    rebalancer.upsert_member(SquadMemberState {
        id: SquadMemberId(200),
        pos_x_mm: 0,
        pos_z_mm: 500,
        role_priority: 500,
    });
    let second = rebalancer.rebalance(0, 0);
    assert_eq!(second[0].slot_id, FormationSlotId(10));
    assert_eq!(second[0].member_id, SquadMemberId(200));
    assert_eq!(second[1].slot_id, FormationSlotId(20));
    assert_eq!(second[1].member_id, SquadMemberId(100));
    assert_eq!(second[0].dist_sq_mm, 1_250_000);
    assert_eq!(second[1].dist_sq_mm, 1_250_000);
}

#[test]
fn extreme_i64_boundaries_and_validation_errors_are_safe() {
    assert_eq!(
        NavFormationSlotRebalancer::new(vec![]).unwrap_err(),
        FormationRebalanceError::EmptySlots
    );

    let slots = vec![
        FormationSlotSpec {
            id: FormationSlotId(1),
            offset_x_mm: i64::MAX,
            offset_z_mm: i64::MAX,
            rank_priority: u32::MAX,
        },
        FormationSlotSpec {
            id: FormationSlotId(2),
            offset_x_mm: i64::MIN,
            offset_z_mm: i64::MIN,
            rank_priority: 0,
        },
    ];
    let mut rebalancer = NavFormationSlotRebalancer::new(slots).expect("有效槽位");
    rebalancer.upsert_member(SquadMemberState {
        id: SquadMemberId(1),
        pos_x_mm: i64::MIN,
        pos_z_mm: i64::MIN,
        role_priority: u32::MAX,
    });
    rebalancer.upsert_member(SquadMemberState {
        id: SquadMemberId(2),
        pos_x_mm: i64::MAX,
        pos_z_mm: i64::MAX,
        role_priority: 0,
    });

    let result = rebalancer.rebalance(i64::MAX, i64::MIN);
    assert_eq!(result.len(), 2);
    assert_eq!(result[0].target_x_mm, i64::MAX);
    assert_eq!(result[0].target_z_mm, -1);
    assert_eq!(result[0].dist_sq_mm, u128::MAX);
}

#[test]
fn pie_participant_lifecycle_guarantees_zero_residue_and_bit_exact_hash() {
    let mut rebalancer =
        NavFormationSlotRebalancer::new(build_v_formation_slots()).expect("有效槽位");
    assert_eq!(
        rebalancer.participant_name(),
        "unbound_engine_nav::nav_formation_slot_rebalancer"
    );
    let baseline_hash = PieParticipant::state_hash(&rebalancer);

    // 预置编辑态初始小队并捕获 PIE 快照。
    rebalancer.upsert_member(SquadMemberState {
        id: SquadMemberId(1),
        pos_x_mm: 0,
        pos_z_mm: 2_000,
        role_priority: 500,
    });
    rebalancer.rebalance(0, 0);
    let pre_pie_hash = rebalancer.state_hash();
    rebalancer.capture_pie_snapshot();

    // 模拟 PIE 运行期间增援与阵型移动。
    rebalancer.upsert_member(SquadMemberState {
        id: SquadMemberId(2),
        pos_x_mm: -1_500,
        pos_z_mm: 0,
        role_priority: 300,
    });
    rebalancer.rebalance(5_000, 3_000);
    assert_ne!(rebalancer.state_hash(), pre_pie_hash);

    // 退出 PIE 恢复快照，状态与哈希应与进入 PIE 前完全一致。
    rebalancer.restore_pie_snapshot();
    assert_eq!(rebalancer.state_hash(), pre_pie_hash);
    assert_eq!(rebalancer.current_assignments().len(), 1);

    // 重置 PIE 状态后应清空成员与分配，恢复至仅含阵型模板的基线哈希。
    rebalancer.reset_pie_state();
    assert_eq!(rebalancer.state_hash(), baseline_hash);
    assert!(rebalancer.current_assignments().is_empty());

    // 重置后模板依然可用，可正常接纳新成员并重排。
    rebalancer.upsert_member(SquadMemberState {
        id: SquadMemberId(99),
        pos_x_mm: 0,
        pos_z_mm: 2_000,
        role_priority: 100,
    });
    let after_reset = rebalancer.rebalance(0, 0);
    assert_eq!(after_reset.len(), 1);
    assert_eq!(after_reset[0].slot_id, FormationSlotId(1));
}

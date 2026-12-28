//! 确定性编队阵型动态补位与成员损毁重排器。
//!
//! 本模块基于纯整数毫米坐标（`i64`）、防溢出距离平方（`i128`/`u128`）与
//! 万分比/整型优先级权重（`u32`）维护编队槽位模板，在小队成员阵亡、增援
//! 或阵型锚点移动时确定性地重排槽位归属，避免全员交叉穿插与状态抖动。

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use unbound_engine_core::pie::PieParticipant;

/// 域隔离 BLAKE3 状态哈希前缀。
const STATE_HASH_DOMAIN_PREFIX: &[u8] = b"unbound.nav.nav_formation_slot_rebalancer.v1";

/// 小队成员唯一标识符。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SquadMemberId(pub u64);

/// 编队槽位唯一标识符。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FormationSlotId(pub u32);

/// 编队槽位规格定义（相对编队锚点的毫米偏移与槽位等级优先级）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FormationSlotSpec {
    /// 槽位唯一标识。
    pub id: FormationSlotId,
    /// 相对编队锚点的 X 轴偏移量（毫米）。
    pub offset_x_mm: i64,
    /// 相对编队锚点的 Z 轴偏移量（毫米）。
    pub offset_z_mm: i64,
    /// 槽位重要度优先级（数值越大越优先分配）。
    pub rank_priority: u32,
}

/// 小队成员当前空间位置与角色优先级状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SquadMemberState {
    /// 成员唯一标识。
    pub id: SquadMemberId,
    /// 当前世界 X 坐标（毫米）。
    pub pos_x_mm: i64,
    /// 当前世界 Z 坐标（毫米）。
    pub pos_z_mm: i64,
    /// 成员角色优先级（数值越大越优先占据高等级槽位）。
    pub role_priority: u32,
}

/// 槽位动态补位分配结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotAssignment {
    /// 被分配的槽位标识。
    pub slot_id: FormationSlotId,
    /// 归属该槽位的成员标识。
    pub member_id: SquadMemberId,
    /// 槽位在本次重排下的目标世界 X 坐标（毫米，饱和加法防溢出）。
    pub target_x_mm: i64,
    /// 槽位在本次重排下的目标世界 Z 坐标（毫米，饱和加法防溢出）。
    pub target_z_mm: i64,
    /// 成员当前位置到槽位目标点的距离平方（平方毫米，`u128` 饱和计算）。
    pub dist_sq_mm: u128,
}

/// 编队槽位重排器初始化错误类型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FormationRebalanceError {
    /// 传入的阵型槽位列表为空。
    EmptySlots,
    /// 阵型槽位列表中存在重复的槽位 ID。
    DuplicateSlotId(FormationSlotId),
}

impl fmt::Display for FormationRebalanceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptySlots => write!(f, "编队阵型槽位列表不能为空"),
            Self::DuplicateSlotId(slot_id) => {
                write!(f, "编队阵型槽位 ID 重复：{}", slot_id.0)
            }
        }
    }
}

impl std::error::Error for FormationRebalanceError {}

/// PIE 运行前捕获的运行时状态快照（保留阵型模板，仅快照动态成员与分配结果）。
#[derive(Debug, Clone)]
struct NavFormationSlotRebalancerPieSnapshot {
    members: BTreeMap<SquadMemberId, SquadMemberState>,
    assignments: Vec<SlotAssignment>,
}

/// 确定性编队阵型动态补位与成员损毁重排器。
#[derive(Debug, Clone)]
pub struct NavFormationSlotRebalancer {
    /// 已按确定性优先级规范化排序的槽位模板（`rank_priority` 降序，同级按 `FormationSlotId` 升序）。
    slots: Vec<FormationSlotSpec>,
    /// 当前存活的编队成员状态表（有序映射保证遍历确定性）。
    members: BTreeMap<SquadMemberId, SquadMemberState>,
    /// 最近一次重排产生的槽位分配结果（与槽位优先级顺序一致）。
    assignments: Vec<SlotAssignment>,
    /// PIE 会话回滚快照。
    pie_snapshot: Option<Box<NavFormationSlotRebalancerPieSnapshot>>,
}

impl NavFormationSlotRebalancer {
    /// 使用给定的阵型槽位模板创建重排器。
    ///
    /// 构造时会校验槽位非空且无重复 `FormationSlotId`，并按
    /// `rank_priority` 降序（同级按 `FormationSlotId` 升序）规范化存储，
    /// 确保输入槽位排列顺序不影响后续重排与哈希结果。
    pub fn new(mut slots: Vec<FormationSlotSpec>) -> Result<Self, FormationRebalanceError> {
        if slots.is_empty() {
            return Err(FormationRebalanceError::EmptySlots);
        }

        let mut seen = BTreeSet::new();
        for slot in &slots {
            if !seen.insert(slot.id) {
                return Err(FormationRebalanceError::DuplicateSlotId(slot.id));
            }
        }

        // 按槽位等级降序、同级按槽位 ID 升序固定顺序。
        slots.sort_by_key(|slot| (Reverse(slot.rank_priority), slot.id));

        Ok(Self {
            slots,
            members: BTreeMap::new(),
            assignments: Vec::new(),
            pie_snapshot: None,
        })
    }

    /// 新增或更新一名小队成员的位置与角色优先级状态。
    pub fn upsert_member(&mut self, member: SquadMemberState) {
        self.members.insert(member.id, member);
    }

    /// 移除指定小队成员（例如阵亡或离队），若该成员原本存在则返回 `true`。
    ///
    /// 若该成员在当前分配结果中占有槽位，会同步清理其失效分配，避免对外暴露悬空成员。
    pub fn remove_member(&mut self, id: SquadMemberId) -> bool {
        let removed = self.members.remove(&id).is_some();
        if removed {
            self.assignments
                .retain(|assignment| assignment.member_id != id);
        }
        removed
    }

    /// 以指定编队锚点坐标（毫米）执行一次确定性槽位动态重排，并返回最新分配列表。
    ///
    /// 分配规则：
    /// 1. 按 `rank_priority` 降序（同级按 `FormationSlotId` 升序）依次为每个槽位选人；
    /// 2. 在尚未分配的成员中，优先匹配 `role_priority` 最高且到该槽位目标点距离平方最小者；
    /// 3. 当候选成员角色优先级与距离平方完全持平时，若某成员上一轮已归属该槽位则优先保留以防抖；
    /// 4. 若仍平局，按 `SquadMemberId` 升序确定性打破平局；
    /// 5. 成员数多于槽位数时多余成员安全忽略，成员数少于槽位数时剩余槽位空置，成员为空时返回空列表。
    pub fn rebalance(&mut self, anchor_x_mm: i64, anchor_z_mm: i64) -> Vec<SlotAssignment> {
        if self.members.is_empty() {
            self.assignments.clear();
            return Vec::new();
        }

        // 记录上一轮每个槽位的原归属成员，用于代价持平时的防抖保位。
        let prev_slot_owner: BTreeMap<FormationSlotId, SquadMemberId> = self
            .assignments
            .iter()
            .map(|assignment| (assignment.slot_id, assignment.member_id))
            .collect();

        let mut available: BTreeSet<SquadMemberId> = self.members.keys().copied().collect();
        let mut next_assignments = Vec::with_capacity(self.slots.len().min(available.len()));

        for slot in &self.slots {
            if available.is_empty() {
                break;
            }

            let target_x_mm = anchor_x_mm.saturating_add(slot.offset_x_mm);
            let target_z_mm = anchor_z_mm.saturating_add(slot.offset_z_mm);
            let incumbent = prev_slot_owner.get(&slot.id).copied();

            let best_choice = available
                .iter()
                .copied()
                .map(|member_id| {
                    let member = &self.members[&member_id];
                    let dist_sq_mm =
                        distance_sq_mm(member.pos_x_mm, member.pos_z_mm, target_x_mm, target_z_mm);
                    let is_not_incumbent = incumbent != Some(member_id);
                    (
                        member_id,
                        dist_sq_mm,
                        Reverse(member.role_priority),
                        is_not_incumbent,
                    )
                })
                .min_by_key(|&(member_id, dist_sq_mm, rev_role, is_not_incumbent)| {
                    (rev_role, dist_sq_mm, is_not_incumbent, member_id)
                });

            if let Some((chosen_id, dist_sq_mm, _, _)) = best_choice {
                available.remove(&chosen_id);
                next_assignments.push(SlotAssignment {
                    slot_id: slot.id,
                    member_id: chosen_id,
                    target_x_mm,
                    target_z_mm,
                    dist_sq_mm,
                });
            }
        }

        self.assignments = next_assignments;
        self.assignments.clone()
    }

    /// 获取当前生效的槽位分配结果快照。
    #[must_use]
    pub fn current_assignments(&self) -> Vec<SlotAssignment> {
        self.assignments.clone()
    }

    /// 计算域隔离 BLAKE3 状态哈希，覆盖槽位规格、成员状态与当前分配结果。
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(STATE_HASH_DOMAIN_PREFIX);

        // 编码槽位规格模板。
        hasher.update(&(self.slots.len() as u64).to_le_bytes());
        for slot in &self.slots {
            hasher.update(&slot.id.0.to_le_bytes());
            hasher.update(&slot.offset_x_mm.to_le_bytes());
            hasher.update(&slot.offset_z_mm.to_le_bytes());
            hasher.update(&slot.rank_priority.to_le_bytes());
        }

        // 编码当前存活成员状态（BTreeMap 天然按 SquadMemberId 升序）。
        hasher.update(&(self.members.len() as u64).to_le_bytes());
        for member in self.members.values() {
            hasher.update(&member.id.0.to_le_bytes());
            hasher.update(&member.pos_x_mm.to_le_bytes());
            hasher.update(&member.pos_z_mm.to_le_bytes());
            hasher.update(&member.role_priority.to_le_bytes());
        }

        // 编码当前分配结果。
        hasher.update(&(self.assignments.len() as u64).to_le_bytes());
        for assignment in &self.assignments {
            hasher.update(&assignment.slot_id.0.to_le_bytes());
            hasher.update(&assignment.member_id.0.to_le_bytes());
            hasher.update(&assignment.target_x_mm.to_le_bytes());
            hasher.update(&assignment.target_z_mm.to_le_bytes());
            hasher.update(&assignment.dist_sq_mm.to_le_bytes());
        }

        *hasher.finalize().as_bytes()
    }

    /// 清空全部动态成员与分配映射，保留阵型槽位模板以实现 PIE 零残留复位。
    pub fn reset_for_pie(&mut self) {
        self.members.clear();
        self.assignments.clear();
    }
}

impl PieParticipant for NavFormationSlotRebalancer {
    fn participant_name(&self) -> &'static str {
        "unbound_engine_nav::nav_formation_slot_rebalancer"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(Box::new(NavFormationSlotRebalancerPieSnapshot {
            members: self.members.clone(),
            assignments: self.assignments.clone(),
        }));
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.members = snapshot.members;
            self.assignments = snapshot.assignments;
        } else {
            self.reset_for_pie();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

/// 计算二维毫米平面上两点之间的距离平方，全程使用 `i128`/`u128` 饱和算术避免极端坐标溢出。
#[inline]
fn distance_sq_mm(ax: i64, az: i64, bx: i64, bz: i64) -> u128 {
    let dx = i128::from(ax).saturating_sub(i128::from(bx)).unsigned_abs();
    let dz = i128::from(az).saturating_sub(i128::from(bz)).unsigned_abs();
    dx.saturating_mul(dx).saturating_add(dz.saturating_mul(dz))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_slots() -> Vec<FormationSlotSpec> {
        vec![
            FormationSlotSpec {
                id: FormationSlotId(1),
                offset_x_mm: 0,
                offset_z_mm: 1_000,
                rank_priority: 100,
            },
            FormationSlotSpec {
                id: FormationSlotId(2),
                offset_x_mm: -1_000,
                offset_z_mm: 0,
                rank_priority: 50,
            },
            FormationSlotSpec {
                id: FormationSlotId(3),
                offset_x_mm: 1_000,
                offset_z_mm: 0,
                rank_priority: 50,
            },
        ]
    }

    #[test]
    fn rejects_empty_and_duplicate_slots() {
        assert_eq!(
            NavFormationSlotRebalancer::new(Vec::new()).unwrap_err(),
            FormationRebalanceError::EmptySlots
        );

        let dup = vec![
            FormationSlotSpec {
                id: FormationSlotId(7),
                offset_x_mm: 0,
                offset_z_mm: 0,
                rank_priority: 10,
            },
            FormationSlotSpec {
                id: FormationSlotId(7),
                offset_x_mm: 500,
                offset_z_mm: 0,
                rank_priority: 20,
            },
        ];
        assert_eq!(
            NavFormationSlotRebalancer::new(dup).unwrap_err(),
            FormationRebalanceError::DuplicateSlotId(FormationSlotId(7))
        );
    }

    #[test]
    fn slot_input_order_does_not_affect_state_hash_or_rebalance() {
        let slots_a = sample_slots();
        let mut slots_b = sample_slots();
        slots_b.reverse();

        let mut rebalancer_a = NavFormationSlotRebalancer::new(slots_a).expect("有效槽位");
        let mut rebalancer_b = NavFormationSlotRebalancer::new(slots_b).expect("有效槽位");
        assert_eq!(rebalancer_a.state_hash(), rebalancer_b.state_hash());

        let m1 = SquadMemberState {
            id: SquadMemberId(10),
            pos_x_mm: -800,
            pos_z_mm: 100,
            role_priority: 20,
        };
        let m2 = SquadMemberState {
            id: SquadMemberId(20),
            pos_x_mm: 900,
            pos_z_mm: 50,
            role_priority: 80,
        };
        rebalancer_a.upsert_member(m1);
        rebalancer_a.upsert_member(m2);
        rebalancer_b.upsert_member(m2);
        rebalancer_b.upsert_member(m1);

        let assign_a = rebalancer_a.rebalance(0, 0);
        let assign_b = rebalancer_b.rebalance(0, 0);
        assert_eq!(assign_a, assign_b);
        assert_eq!(rebalancer_a.state_hash(), rebalancer_b.state_hash());
    }

    #[test]
    fn tie_break_preserves_incumbent_assignment_for_anti_jitter() {
        let slots = vec![
            FormationSlotSpec {
                id: FormationSlotId(1),
                offset_x_mm: 0,
                offset_z_mm: 0,
                rank_priority: 100,
            },
            FormationSlotSpec {
                id: FormationSlotId(2),
                offset_x_mm: 2_000,
                offset_z_mm: 0,
                rank_priority: 100,
            },
        ];
        let mut rebalancer = NavFormationSlotRebalancer::new(slots).expect("有效槽位");

        // 第一轮：成员 2 更靠近槽位 1，成员 1 更靠近槽位 2。
        rebalancer.upsert_member(SquadMemberState {
            id: SquadMemberId(1),
            pos_x_mm: 1_900,
            pos_z_mm: 0,
            role_priority: 50,
        });
        rebalancer.upsert_member(SquadMemberState {
            id: SquadMemberId(2),
            pos_x_mm: 100,
            pos_z_mm: 0,
            role_priority: 50,
        });
        let first = rebalancer.rebalance(0, 0);
        assert_eq!(first[0].slot_id, FormationSlotId(1));
        assert_eq!(first[0].member_id, SquadMemberId(2));
        assert_eq!(first[1].slot_id, FormationSlotId(2));
        assert_eq!(first[1].member_id, SquadMemberId(1));

        // 第二轮：将两名同角色优先级成员放到距槽位 1 完全等距的位置（x=1000）。
        // 若无防抖机制，ID 较小的成员 1 会抢占槽位 1；有防抖机制时原归属成员 2 保持不变。
        rebalancer.upsert_member(SquadMemberState {
            id: SquadMemberId(1),
            pos_x_mm: 1_000,
            pos_z_mm: 0,
            role_priority: 50,
        });
        rebalancer.upsert_member(SquadMemberState {
            id: SquadMemberId(2),
            pos_x_mm: 1_000,
            pos_z_mm: 0,
            role_priority: 50,
        });
        let second = rebalancer.rebalance(0, 0);
        assert_eq!(second[0].slot_id, FormationSlotId(1));
        assert_eq!(second[0].member_id, SquadMemberId(2));
        assert_eq!(second[1].slot_id, FormationSlotId(2));
        assert_eq!(second[1].member_id, SquadMemberId(1));
    }

    #[test]
    fn extreme_coordinates_do_not_overflow_or_panic() {
        let slots = vec![FormationSlotSpec {
            id: FormationSlotId(1),
            offset_x_mm: i64::MAX,
            offset_z_mm: i64::MIN,
            rank_priority: 10,
        }];
        let mut rebalancer = NavFormationSlotRebalancer::new(slots).expect("有效槽位");
        rebalancer.upsert_member(SquadMemberState {
            id: SquadMemberId(1),
            pos_x_mm: i64::MIN,
            pos_z_mm: i64::MAX,
            role_priority: 10,
        });

        let assignments = rebalancer.rebalance(i64::MAX, i64::MIN);
        assert_eq!(assignments.len(), 1);
        assert_eq!(assignments[0].target_x_mm, i64::MAX);
        assert_eq!(assignments[0].target_z_mm, i64::MIN);
        assert_eq!(assignments[0].dist_sq_mm, u128::MAX);
    }

    #[test]
    fn pie_snapshot_reset_and_restore_roundtrip() {
        let mut rebalancer = NavFormationSlotRebalancer::new(sample_slots()).expect("有效槽位");
        let empty_hash = rebalancer.state_hash();

        rebalancer.upsert_member(SquadMemberState {
            id: SquadMemberId(1),
            pos_x_mm: 0,
            pos_z_mm: 900,
            role_priority: 100,
        });
        rebalancer.rebalance(0, 0);
        let active_hash = rebalancer.state_hash();
        assert_ne!(active_hash, empty_hash);

        rebalancer.capture_pie_snapshot();
        rebalancer.upsert_member(SquadMemberState {
            id: SquadMemberId(2),
            pos_x_mm: 1_000,
            pos_z_mm: 0,
            role_priority: 40,
        });
        rebalancer.rebalance(500, 500);
        assert_ne!(rebalancer.state_hash(), active_hash);

        rebalancer.restore_pie_snapshot();
        assert_eq!(rebalancer.state_hash(), active_hash);
        assert_eq!(rebalancer.current_assignments().len(), 1);

        rebalancer.reset_pie_state();
        assert_eq!(rebalancer.state_hash(), empty_hash);
        assert!(rebalancer.current_assignments().is_empty());
    }
}

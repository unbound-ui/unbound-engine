//! 持久化实体稳定标识 `PersistentId` 及其确定性映射表。
//!
//! 用于将易变的运行时 `hecs::Entity` 与可跨版本持久化的 `SaveData` DTO 彻底解耦。

use std::collections::BTreeMap;
use std::fmt;
use std::num::NonZeroU64;

use serde::{Deserialize, Serialize};
use unbound_engine_core::Entity;

/// 跨会话稳定的持久化实体标识，独立于运行时 ECS `Entity` 槽位与代数。
///
/// 约定 `0` 保留为无效哨兵值，有效标识从 `1` 开始单调递增分配。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PersistentId(NonZeroU64);

impl PersistentId {
    /// 从原始 `u64` 构造持久化标识；输入为 `0` 时返回 `None`。
    #[must_use]
    pub const fn new(raw: u64) -> Option<Self> {
        match NonZeroU64::new(raw) {
            Some(nz) => Some(Self(nz)),
            None => None,
        }
    }

    /// 返回底层非零 `u64` 数值。
    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0.get()
    }
}

impl fmt::Display for PersistentId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "pid:{}", self.0)
    }
}

/// 确定性单调递增 `PersistentId` 分配器，无随机种子与墙钟依赖。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersistentIdGenerator {
    next: u64,
}

impl Default for PersistentIdGenerator {
    fn default() -> Self {
        Self::new()
    }
}

impl PersistentIdGenerator {
    /// 创建从 `1` 开始分配的新生成器。
    #[must_use]
    pub const fn new() -> Self {
        Self { next: 1 }
    }

    /// 从存档恢复生成器状态；若传入 `0` 则自动归一化为 `1`。
    #[must_use]
    pub const fn from_next(next: u64) -> Self {
        Self {
            next: if next == 0 { 1 } else { next },
        }
    }

    /// 分配下一个 `PersistentId`；当计数器溢出 `u64::MAX` 时返回 `None`。
    pub fn next_id(&mut self) -> Option<PersistentId> {
        let current = self.next;
        self.next = current.checked_add(1)?;
        PersistentId::new(current)
    }

    /// 查看下一次将被分配的原始序号，适合写入 `SaveData` 以便读档续接。
    #[must_use]
    pub const fn peek_next(&self) -> u64 {
        self.next
    }
}

/// `PersistentId` 与运行时 `Entity` 的确定性双向映射。
///
/// 内部全程使用 `BTreeMap`，确保存档导出遍历顺序 100% 确定，严禁引入 `HashMap`。
#[derive(Debug, Default, Clone)]
pub struct PersistentIdMap {
    by_persistent: BTreeMap<PersistentId, Entity>,
    by_entity: BTreeMap<Entity, PersistentId>,
}

impl PersistentIdMap {
    /// 创建空的双向映射表。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 建立 `PersistentId` 与运行时 `Entity` 的一一对应关系，自动清理旧绑定以保持双向一致。
    pub fn bind(&mut self, pid: PersistentId, entity: Entity) {
        if let Some(old_entity) = self.by_persistent.insert(pid, entity) {
            self.by_entity.remove(&old_entity);
        }
        if let Some(old_pid) = self.by_entity.insert(entity, pid)
            && old_pid != pid
        {
            self.by_persistent.remove(&old_pid);
        }
    }

    /// 按运行时 `Entity` 解绑，返回曾绑定的 `PersistentId`。
    pub fn unbind_entity(&mut self, entity: Entity) -> Option<PersistentId> {
        let pid = self.by_entity.remove(&entity)?;
        self.by_persistent.remove(&pid);
        Some(pid)
    }

    /// 按 `PersistentId` 解绑，返回曾绑定的运行时 `Entity`。
    pub fn unbind_persistent(&mut self, pid: PersistentId) -> Option<Entity> {
        let entity = self.by_persistent.remove(&pid)?;
        self.by_entity.remove(&entity);
        Some(entity)
    }

    /// 查询 `PersistentId` 对应的运行时 `Entity`。
    #[must_use]
    pub fn entity_of(&self, pid: PersistentId) -> Option<Entity> {
        self.by_persistent.get(&pid).copied()
    }

    /// 查询运行时 `Entity` 对应的 `PersistentId`。
    #[must_use]
    pub fn persistent_of(&self, entity: Entity) -> Option<PersistentId> {
        self.by_entity.get(&entity).copied()
    }

    /// 返回当前已绑定的实体数量。
    #[must_use]
    pub fn len(&self) -> usize {
        self.by_persistent.len()
    }

    /// 判断映射表是否为空。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_persistent.is_empty()
    }

    /// 按 `PersistentId` 升序返回确定性迭代器，用于无歧义序列化存档快照。
    pub fn iter_sorted(&self) -> impl Iterator<Item = (PersistentId, Entity)> + '_ {
        self.by_persistent
            .iter()
            .map(|(&pid, &entity)| (pid, entity))
    }
}

#[cfg(test)]
mod tests {
    use super::{PersistentId, PersistentIdGenerator, PersistentIdMap};
    use unbound_engine_core::World;

    #[test]
    fn generator_skips_zero_and_is_monotonic() {
        assert!(PersistentId::new(0).is_none());
        let mut generator = PersistentIdGenerator::from_next(0);
        assert_eq!(generator.peek_next(), 1);
        let first = generator.next_id();
        let second = generator.next_id();
        assert_eq!(first.map(PersistentId::raw), Some(1));
        assert_eq!(second.map(PersistentId::raw), Some(2));
        assert_eq!(generator.peek_next(), 3);
    }

    #[test]
    fn bidirectional_map_maintains_consistency_and_sorted_order() {
        let mut world = World::new();
        let entity_a = world.spawn((1_u32,));
        let entity_b = world.spawn((2_u32,));
        let pid_2 = PersistentId::new(2);
        let pid_1 = PersistentId::new(1);
        assert!(pid_1.is_some() && pid_2.is_some());

        let (Some(p1), Some(p2)) = (pid_1, pid_2) else {
            return;
        };

        let mut map = PersistentIdMap::new();
        map.bind(p2, entity_b);
        map.bind(p1, entity_a);

        let ordered: Vec<u64> = map.iter_sorted().map(|(pid, _)| pid.raw()).collect();
        assert_eq!(ordered, vec![1, 2]);
        assert_eq!(map.entity_of(p1), Some(entity_a));
        assert_eq!(map.persistent_of(entity_b), Some(p2));

        assert_eq!(map.unbind_entity(entity_a), Some(p1));
        assert!(map.entity_of(p1).is_none());
        assert_eq!(map.len(), 1);
    }
}

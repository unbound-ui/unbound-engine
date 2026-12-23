//! 轻量代际实体标识与世界容器骨架。

/// 带有槽位索引与代际号的实体句柄，防止悬垂引用误命中复用槽位。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EntityId {
    /// 槽位索引。
    pub index: u32,
    /// 代际计数，每次槽位回收复用时递增。
    pub generation: u32,
}

impl EntityId {
    /// 打包为单个 `u64`（高 32 位为代际，低 32 位为索引），便于放入跨 crate 快照。
    #[must_use]
    pub const fn to_u64(self) -> u64 {
        ((self.generation as u64) << 32) | (self.index as u64)
    }

    /// 从打包后的 `u64` 还原实体句柄。
    #[must_use]
    pub const fn from_u64(raw: u64) -> Self {
        Self {
            index: raw as u32,
            generation: (raw >> 32) as u32,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct EntitySlot {
    generation: u32,
    alive: bool,
}

/// 轻量实体生命周期管理世界。
///
/// 后续 Track A 可在此基础上挂接稠密组件存储（`Vec` / 稀疏集），
/// 保持纯 CPU、零反射、零不安全代码。
#[derive(Debug, Default)]
pub struct World {
    slots: Vec<EntitySlot>,
    free_list: Vec<u32>,
    alive_count: usize,
}

impl World {
    /// 创建空世界。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 分配一个新实体并标记为存活。
    pub fn spawn(&mut self) -> EntityId {
        if let Some(index) = self.free_list.pop() {
            let slot = &mut self.slots[index as usize];
            slot.alive = true;
            self.alive_count = self.alive_count.saturating_add(1);
            return EntityId {
                index,
                generation: slot.generation,
            };
        }

        let index = self.slots.len() as u32;
        self.slots.push(EntitySlot {
            generation: 0,
            alive: true,
        });
        self.alive_count = self.alive_count.saturating_add(1);
        EntityId {
            index,
            generation: 0,
        }
    }

    /// 回收指定实体；若句柄已失效则返回 `false`。
    pub fn despawn(&mut self, id: EntityId) -> bool {
        let Some(slot) = self.slots.get_mut(id.index as usize) else {
            return false;
        };
        if !slot.alive || slot.generation != id.generation {
            return false;
        }
        slot.alive = false;
        slot.generation = slot.generation.wrapping_add(1);
        self.free_list.push(id.index);
        self.alive_count = self.alive_count.saturating_sub(1);
        true
    }

    /// 判断实体句柄当前是否仍指向存活实体。
    #[must_use]
    pub fn is_alive(&self, id: EntityId) -> bool {
        self.slots
            .get(id.index as usize)
            .is_some_and(|slot| slot.alive && slot.generation == id.generation)
    }

    /// 返回当前存活实体总数。
    #[must_use]
    pub const fn alive_count(&self) -> usize {
        self.alive_count
    }

    /// 清空全部实体并重置槽位。
    pub fn clear(&mut self) {
        self.slots.clear();
        self.free_list.clear();
        self.alive_count = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::{EntityId, World};

    #[test]
    fn world_reuses_slots_with_incremented_generation() {
        let mut world = World::new();
        let e1 = world.spawn();
        assert!(world.is_alive(e1));
        assert_eq!(EntityId::from_u64(e1.to_u64()), e1);

        assert!(world.despawn(e1));
        assert!(!world.is_alive(e1));
        assert!(!world.despawn(e1));

        let e2 = world.spawn();
        assert_eq!(e2.index, e1.index);
        assert_ne!(e2.generation, e1.generation);
        assert!(world.is_alive(e2));
        assert!(!world.is_alive(e1));
        assert_eq!(world.alive_count(), 1);
    }
}

//! 轻量代际实体标识、稀疏集组件存储与世界容器。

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
/// 配合 [`ComponentStorage`] 组成纯 CPU、零反射、零 `unsafe` 的轻量 ECS 容器。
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

/// 基于稀疏索引 + 稠密数组的纯 CPU 组件存储。
///
/// 保证 O(1) 随机访问、O(1) 交换删除与连续内存迭代，适配同屏数百实体的高频仿真循环。
#[derive(Debug, Clone)]
pub struct ComponentStorage<T> {
    sparse: Vec<Option<usize>>,
    entities: Vec<EntityId>,
    values: Vec<T>,
}

impl<T> Default for ComponentStorage<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> ComponentStorage<T> {
    /// 创建空组件存储。
    #[must_use]
    pub const fn new() -> Self {
        Self {
            sparse: Vec::new(),
            entities: Vec::new(),
            values: Vec::new(),
        }
    }

    /// 为指定实体写入或替换组件，返回旧值（若有）。
    pub fn insert(&mut self, id: EntityId, component: T) -> Option<T> {
        let slot = id.index as usize;
        if slot >= self.sparse.len() {
            self.sparse.resize(slot + 1, None);
        }
        if let Some(dense_idx) = self.sparse[slot] {
            self.entities[dense_idx] = id;
            return Some(std::mem::replace(&mut self.values[dense_idx], component));
        }

        let dense_idx = self.values.len();
        self.sparse[slot] = Some(dense_idx);
        self.entities.push(id);
        self.values.push(component);
        None
    }

    /// 读取指定实体的组件只读引用；代际不匹配时返回 `None`。
    #[must_use]
    pub fn get(&self, id: EntityId) -> Option<&T> {
        let dense_idx = (*self.sparse.get(id.index as usize)?)?;
        if self.entities.get(dense_idx).copied() != Some(id) {
            return None;
        }
        self.values.get(dense_idx)
    }

    /// 读取指定实体的组件可变引用；代际不匹配时返回 `None`。
    #[must_use]
    pub fn get_mut(&mut self, id: EntityId) -> Option<&mut T> {
        let dense_idx = (*self.sparse.get(id.index as usize)?)?;
        if self.entities.get(dense_idx).copied() != Some(id) {
            return None;
        }
        self.values.get_mut(dense_idx)
    }

    /// 判断指定实体是否持有该组件。
    #[must_use]
    pub fn contains(&self, id: EntityId) -> bool {
        self.get(id).is_some()
    }

    /// 移除并返回指定实体的组件；若不存在或代际不匹配则返回 `None`。
    pub fn remove(&mut self, id: EntityId) -> Option<T> {
        let slot = id.index as usize;
        let dense_idx = (*self.sparse.get(slot)?)?;
        if self.entities.get(dense_idx).copied() != Some(id) {
            return None;
        }

        self.sparse[slot] = None;
        let last_idx = self.values.len() - 1;
        let removed = self.values.swap_remove(dense_idx);
        self.entities.swap_remove(dense_idx);

        if dense_idx < last_idx {
            let moved_entity = self.entities[dense_idx];
            self.sparse[moved_entity.index as usize] = Some(dense_idx);
        }
        Some(removed)
    }

    /// 返回当前已存储的组件数量。
    #[must_use]
    pub fn len(&self) -> usize {
        self.values.len()
    }

    /// 判断存储是否为空。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }

    /// 按稠密顺序迭代全部 `(EntityId, &T)`。
    pub fn iter(&self) -> impl Iterator<Item = (EntityId, &T)> {
        self.entities.iter().copied().zip(self.values.iter())
    }

    /// 按稠密顺序可变迭代全部 `(EntityId, &mut T)`。
    pub fn iter_mut(&mut self) -> impl Iterator<Item = (EntityId, &mut T)> {
        self.entities.iter().copied().zip(self.values.iter_mut())
    }

    /// 清理所有已不在 [`World`] 中存活的残留组件。
    pub fn retain_alive(&mut self, world: &World) {
        let mut idx = 0;
        while idx < self.entities.len() {
            let entity = self.entities[idx];
            if world.is_alive(entity) {
                idx += 1;
            } else {
                let _ = self.remove(entity);
            }
        }
    }

    /// 清空全部组件但保留内部分配容量。
    pub fn clear(&mut self) {
        for entity in self.entities.drain(..) {
            if let Some(entry) = self.sparse.get_mut(entity.index as usize) {
                *entry = None;
            }
        }
        self.values.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::{ComponentStorage, EntityId, World};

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

    #[test]
    fn component_storage_handles_swap_remove_and_generations() {
        let mut world = World::new();
        let mut storage = ComponentStorage::new();

        let e1 = world.spawn();
        let e2 = world.spawn();
        let e3 = world.spawn();

        storage.insert(e1, 10_u32);
        storage.insert(e2, 20_u32);
        storage.insert(e3, 30_u32);
        assert_eq!(storage.len(), 3);

        assert_eq!(storage.remove(e1), Some(10));
        assert_eq!(storage.get(e1), None);
        assert_eq!(storage.get(e2), Some(&20));
        assert_eq!(storage.get(e3), Some(&30));

        world.despawn(e2);
        let e2_reborn = world.spawn();
        assert_eq!(e2_reborn.index, e2.index);
        assert_eq!(storage.get(e2_reborn), None);

        storage.retain_alive(&world);
        assert_eq!(storage.len(), 1);
        assert_eq!(storage.get(e3), Some(&30));
    }
}

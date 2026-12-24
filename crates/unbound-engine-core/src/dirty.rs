//! 显式按域变更追踪集合（护栏 2：替代每帧全量遍历，供渲染增量同步与层级传播消费）。

use std::collections::{BTreeMap, BTreeSet};

use hecs::Entity;

/// 引擎内置及可扩展的变更追踪域标识。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DirtyDomain {
    /// 局部或全局变换变更。
    Transform,
    /// 父子层级关系变更。
    Hierarchy,
    /// 渲染实例或材质状态变更。
    Render,
    /// 物理刚体或碰撞体同步变更。
    Physics,
    /// 骨骼动画或状态机变更。
    Animation,
    /// 音频源空间或状态变更。
    Audio,
    /// 界面数据或投影挂点变更。
    Ui,
    /// 下游子系统或业务自定义扩展域。
    Custom(u16),
}

/// 基于有序 `BTreeMap` / `BTreeSet` 的确定性脏实体集合（零 `HashMap`）。
///
/// 按 [`DirtyDomain`] 隔离脏实体集合，所有读取与取出操作均按 `Entity` 升序返回，
/// 保证在任意平台与构建下拥有完全一致的增量同步顺序。
#[derive(Debug, Default, Clone)]
pub struct DirtySet {
    domains: BTreeMap<DirtyDomain, BTreeSet<Entity>>,
}

impl DirtySet {
    /// 创建空脏集合。
    #[must_use]
    pub const fn new() -> Self {
        Self {
            domains: BTreeMap::new(),
        }
    }

    /// 将指定实体标记为某域的脏实体；若此前未标记则返回 `true`。
    pub fn mark(&mut self, domain: DirtyDomain, entity: Entity) -> bool {
        self.domains.entry(domain).or_default().insert(entity)
    }

    /// 批量标记多个实体为指定域的脏实体。
    pub fn mark_many<I>(&mut self, domain: DirtyDomain, entities: I)
    where
        I: IntoIterator<Item = Entity>,
    {
        self.domains.entry(domain).or_default().extend(entities);
    }

    /// 取消单个实体的指定域脏标记。
    pub fn unmark(&mut self, domain: DirtyDomain, entity: Entity) -> bool {
        self.domains
            .get_mut(&domain)
            .is_some_and(|set| set.remove(&entity))
    }

    /// 从所有域中移除指定实体（常用于实体销毁时清理）。
    pub fn remove_entity_all(&mut self, entity: Entity) {
        for set in self.domains.values_mut() {
            set.remove(&entity);
        }
    }

    /// 查询指定实体在某域下是否处于脏状态。
    #[must_use]
    pub fn is_dirty(&self, domain: DirtyDomain, entity: Entity) -> bool {
        self.domains
            .get(&domain)
            .is_some_and(|set| set.contains(&entity))
    }

    /// 按确定性升序返回指定域内全部脏实体。
    #[must_use]
    pub fn entities(&self, domain: DirtyDomain) -> Vec<Entity> {
        self.domains
            .get(&domain)
            .map(|set| set.iter().copied().collect())
            .unwrap_or_default()
    }

    /// 按确定性升序取出并清空指定域内全部脏实体。
    pub fn take(&mut self, domain: DirtyDomain) -> Vec<Entity> {
        let Some(set) = self.domains.get_mut(&domain) else {
            return Vec::new();
        };
        let out: Vec<Entity> = set.iter().copied().collect();
        set.clear();
        out
    }

    /// 返回指定域内当前脏实体数量。
    #[must_use]
    pub fn len(&self, domain: DirtyDomain) -> usize {
        self.domains.get(&domain).map_or(0, BTreeSet::len)
    }

    /// 判断指定域是否没有脏实体。
    #[must_use]
    pub fn is_empty(&self, domain: DirtyDomain) -> bool {
        self.len(domain) == 0
    }

    /// 返回所有域累计的脏标记总数。
    #[must_use]
    pub fn total_len(&self) -> usize {
        self.domains.values().map(BTreeSet::len).sum()
    }

    /// 清空指定域的脏标记。
    pub fn clear_domain(&mut self, domain: DirtyDomain) {
        if let Some(set) = self.domains.get_mut(&domain) {
            set.clear();
        }
    }

    /// 清空全部域的脏标记。
    pub fn clear_all(&mut self) {
        for set in self.domains.values_mut() {
            set.clear();
        }
    }
}

#[cfg(test)]
mod tests {
    use hecs::World as HecsWorld;

    use super::{DirtyDomain, DirtySet};

    #[test]
    fn dirty_set_tracks_domains_deterministically() {
        let mut raw = HecsWorld::new();
        let e1 = raw.spawn(());
        let e2 = raw.spawn(());
        let e3 = raw.spawn(());

        let mut dirty = DirtySet::new();
        assert!(dirty.mark(DirtyDomain::Transform, e3));
        assert!(dirty.mark(DirtyDomain::Transform, e1));
        assert!(!dirty.mark(DirtyDomain::Transform, e1));
        dirty.mark(DirtyDomain::Render, e2);

        assert!(dirty.is_dirty(DirtyDomain::Transform, e1));
        assert_eq!(dirty.len(DirtyDomain::Transform), 2);
        assert_eq!(dirty.total_len(), 3);

        let taken = dirty.take(DirtyDomain::Transform);
        assert_eq!(taken, vec![e1, e3]);
        assert!(dirty.is_empty(DirtyDomain::Transform));
        assert_eq!(dirty.len(DirtyDomain::Render), 1);

        dirty.remove_entity_all(e2);
        assert_eq!(dirty.total_len(), 0);
    }
}

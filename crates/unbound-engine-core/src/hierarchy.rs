//! 统一父子层级关系与确定性全局变换传播（护栏 1）。

use std::collections::BTreeSet;
use std::fmt;

use hecs::Entity;

use crate::dirty::{DirtyDomain, DirtySet};
use crate::ecs::{EcsError, World};
use crate::math::{GlobalTransform, Transform};

/// 指向父实体的层级组件。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Parent(pub Entity);

impl Parent {
    /// 返回父实体句柄。
    #[must_use]
    pub const fn entity(self) -> Entity {
        self.0
    }
}

/// 持有有序子实体列表的层级组件。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Children {
    items: Vec<Entity>,
}

impl Children {
    /// 创建空子实体列表。
    #[must_use]
    pub const fn new() -> Self {
        Self { items: Vec::new() }
    }

    /// 以只读切片返回全部直接子实体。
    #[must_use]
    pub fn as_slice(&self) -> &[Entity] {
        &self.items
    }

    /// 返回直接子实体数量。
    #[must_use]
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// 判断是否没有子实体。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// 按确定性顺序迭代全部直接子实体。
    pub fn iter(&self) -> impl DoubleEndedIterator<Item = Entity> + ExactSizeIterator + '_ {
        self.items.iter().copied()
    }

    fn push_unique(&mut self, child: Entity) {
        if !self.items.contains(&child) {
            self.items.push(child);
        }
    }

    fn remove_child(&mut self, child: Entity) {
        self.items.retain(|&e| e != child);
    }
}

/// 父子层级维护错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HierarchyError {
    /// 目标实体不存在。
    NoSuchEntity(Entity),
    /// 禁止将实体设为自身的父节点。
    SelfParent(Entity),
    /// 绑定父节点会形成祖先环路。
    CycleDetected {
        /// 子实体。
        child: Entity,
        /// 企图绑定的父实体。
        parent: Entity,
    },
}

impl fmt::Display for HierarchyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoSuchEntity(entity) => write!(f, "entity {:?} does not exist", entity),
            Self::SelfParent(entity) => {
                write!(f, "entity {:?} cannot be parented to itself", entity)
            }
            Self::CycleDetected { child, parent } => {
                write!(
                    f,
                    "setting {:?} as parent of {:?} would create a hierarchy cycle",
                    parent, child
                )
            }
        }
    }
}

impl std::error::Error for HierarchyError {}

/// 将 `child` 挂载至 `parent` 之下，自动解除旧父关系并执行防环检测。
pub fn set_parent(
    world: &mut World,
    child: Entity,
    parent: Entity,
    dirty: Option<&mut DirtySet>,
) -> Result<(), HierarchyError> {
    if !world.is_alive(child) {
        return Err(HierarchyError::NoSuchEntity(child));
    }
    if !world.is_alive(parent) {
        return Err(HierarchyError::NoSuchEntity(parent));
    }
    if child == parent {
        return Err(HierarchyError::SelfParent(child));
    }

    // 沿祖先链向上检测，防止形成任何有向环路。
    let mut cursor = Some(parent);
    while let Some(current) = cursor {
        if current == child {
            return Err(HierarchyError::CycleDetected { child, parent });
        }
        cursor = world.get::<Parent>(current).ok().map(|p| p.0);
    }

    // 若已挂载同一父节点则幂等返回。
    let old_parent = world.get::<Parent>(child).ok().map(|p| p.0);
    if old_parent == Some(parent) {
        return Ok(());
    }

    // 从旧父节点的 Children 列表解除引用。
    if let Some(prev_parent) = old_parent
        && let Ok(mut prev_children) = world.get_mut::<Children>(prev_parent)
    {
        prev_children.remove_child(child);
    }

    // 写入新的 Parent 与 Children 关系。
    let _ = world.insert_one(child, Parent(parent));
    let has_children = world.get::<Children>(parent).is_ok();
    if has_children {
        if let Ok(mut children) = world.get_mut::<Children>(parent) {
            children.push_unique(child);
        }
    } else {
        let mut children = Children::new();
        children.push_unique(child);
        let _ = world.insert_one(parent, children);
    }

    if let Some(dirty_set) = dirty {
        dirty_set.mark(DirtyDomain::Hierarchy, child);
        dirty_set.mark(DirtyDomain::Transform, child);
    }
    Ok(())
}

/// 解除 `child` 与其当前父节点的层级关系。
pub fn remove_parent(
    world: &mut World,
    child: Entity,
    dirty: Option<&mut DirtySet>,
) -> Result<(), HierarchyError> {
    if !world.is_alive(child) {
        return Err(HierarchyError::NoSuchEntity(child));
    }
    let old_parent = world.get::<Parent>(child).ok().map(|p| p.0);
    if let Some(prev_parent) = old_parent {
        if let Ok(mut prev_children) = world.get_mut::<Children>(prev_parent) {
            prev_children.remove_child(child);
        }
        let _ = world.remove_one::<Parent>(child);
        if let Some(dirty_set) = dirty {
            dirty_set.mark(DirtyDomain::Hierarchy, child);
            dirty_set.mark(DirtyDomain::Transform, child);
        }
    }
    Ok(())
}

/// 确定性递归销毁实体及其全部后代，同时清理父节点引用与脏集合残留。
pub fn despawn_recursive(
    world: &mut World,
    root: Entity,
    mut dirty: Option<&mut DirtySet>,
) -> Result<Vec<Entity>, EcsError> {
    if !world.is_alive(root) {
        return Err(EcsError::NoSuchEntity(root));
    }

    // 先从父节点的 Children 列表中解除当前根节点。
    if let Ok(parent) = world.get::<Parent>(root).map(|p| p.0)
        && let Ok(mut siblings) = world.get_mut::<Children>(parent)
    {
        siblings.remove_child(root);
    }

    // 确定性前序深度优先收集全部待销毁实体（后代列表按 Children 顺序）。
    let mut to_despawn = Vec::new();
    let mut stack = vec![root];
    let mut visited = BTreeSet::new();
    while let Some(entity) = stack.pop() {
        if !visited.insert(entity) {
            continue;
        }
        to_despawn.push(entity);
        if let Ok(children) = world.get::<Children>(entity) {
            for child in children.iter().rev() {
                stack.push(child);
            }
        }
    }

    for &entity in &to_despawn {
        let _ = world.despawn(entity);
        if let Some(ref mut dirty_set) = dirty {
            dirty_set.remove_entity_all(entity);
        }
    }
    Ok(to_despawn)
}

/// 全量自顶向下确定性传播全局变换（从所有无 `Parent` 的根节点递归计算 `GlobalTransform`）。
///
/// 若传入 `dirty`，会自动将已更新的实体标脏至 [`DirtyDomain::Render`] 供渲染层增量同步消费，
/// 并清空已处理的 [`DirtyDomain::Transform`] 与 [`DirtyDomain::Hierarchy`]。
pub fn propagate_transforms(world: &mut World, mut dirty: Option<&mut DirtySet>) -> usize {
    let all_with_transform = world.query_entities_sorted::<&Transform>();
    let mut roots = Vec::new();
    for entity in all_with_transform {
        let has_live_parent = world
            .get::<Parent>(entity)
            .ok()
            .is_some_and(|p| world.is_alive(p.0));
        if !has_live_parent {
            roots.push(entity);
        }
    }

    let mut updated = 0_usize;
    let mut stack: Vec<(Entity, GlobalTransform)> = Vec::new();
    for root in roots.into_iter().rev() {
        stack.push((root, GlobalTransform::IDENTITY));
    }

    let mut visited = BTreeSet::new();
    while let Some((entity, parent_global)) = stack.pop() {
        if !visited.insert(entity) {
            continue;
        }
        let local = match world.get::<Transform>(entity) {
            Ok(t) => *t,
            Err(_) => continue,
        };
        let global = parent_global.mul_transform(local);
        let changed = world
            .get::<GlobalTransform>(entity)
            .map(|existing| *existing != global)
            .unwrap_or(true);
        if changed {
            let _ = world.insert_one(entity, global);
            updated = updated.saturating_add(1);
            if let Some(ref mut dirty_set) = dirty {
                dirty_set.mark(DirtyDomain::Render, entity);
            }
        }

        if let Ok(children) = world.get::<Children>(entity) {
            let child_list: Vec<Entity> = children.iter().collect();
            for child in child_list.into_iter().rev() {
                stack.push((child, global));
            }
        }
    }

    if let Some(dirty_set) = dirty {
        dirty_set.clear_domain(DirtyDomain::Transform);
        dirty_set.clear_domain(DirtyDomain::Hierarchy);
    }
    updated
}

#[cfg(test)]
mod tests {
    use super::{
        Children, HierarchyError, Parent, despawn_recursive, propagate_transforms, remove_parent,
        set_parent,
    };
    use crate::dirty::{DirtyDomain, DirtySet};
    use crate::ecs::World;
    use crate::math::{GlobalTransform, Transform, Vec3};

    #[test]
    fn hierarchy_propagates_global_transforms_and_rejects_cycles() {
        let mut world = World::new();
        let mut dirty = DirtySet::new();

        let root = world.spawn((Transform::from_xyz(10.0, 0.0, 0.0),));
        let mid = world.spawn((Transform::from_xyz(0.0, 5.0, 0.0),));
        let leaf = world.spawn((Transform::from_xyz(0.0, 0.0, 2.0),));

        set_parent(&mut world, mid, root, Some(&mut dirty)).expect("attach mid");
        set_parent(&mut world, leaf, mid, Some(&mut dirty)).expect("attach leaf");

        assert_eq!(
            set_parent(&mut world, root, root, None),
            Err(HierarchyError::SelfParent(root))
        );
        assert_eq!(
            set_parent(&mut world, root, leaf, None),
            Err(HierarchyError::CycleDetected {
                child: root,
                parent: leaf
            })
        );

        let updated = propagate_transforms(&mut world, Some(&mut dirty));
        assert_eq!(updated, 3);
        let leaf_global = *world
            .get::<GlobalTransform>(leaf)
            .expect("leaf global transform");
        assert_eq!(leaf_global.translation(), Vec3::new(10.0, 5.0, 2.0));
        assert!(dirty.is_dirty(DirtyDomain::Render, leaf));
        assert!(dirty.is_empty(DirtyDomain::Transform));

        remove_parent(&mut world, leaf, Some(&mut dirty)).expect("detach leaf");
        assert!(world.get::<Parent>(leaf).is_err());
        assert!(world.get::<Children>(mid).expect("mid children").is_empty());

        let removed = despawn_recursive(&mut world, root, Some(&mut dirty)).expect("despawn root");
        assert_eq!(removed, vec![root, mid]);
        assert!(!world.is_alive(root));
        assert!(!world.is_alive(mid));
        assert!(world.is_alive(leaf));
    }
}

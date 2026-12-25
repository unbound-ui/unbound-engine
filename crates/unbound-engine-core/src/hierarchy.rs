//! 统一父子层级关系、确定性防环守卫 [`EntityHierarchy`] 与全局变换传播（护栏 1）。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use hecs::Entity;

use crate::dirty::{DirtyDomain, DirtySet};
use crate::ecs::{EcsError, World};
use crate::hash::Blake3Hasher;
use crate::math::{GlobalTransform, Transform};
use crate::pie::PieParticipant;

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

/// 父节点销毁时对其子树的层级清理策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HierarchyCleanupPolicy {
    /// 孤儿化策略：仅解除与父节点的绑定，将直接子节点提升为根节点并保留各自子树。
    OrphanChildren,
    /// 级联清理策略：按确定性前序拓扑遍历连同父节点及其全部后代一并清理/销毁。
    CascadeDescendants,
}

#[derive(Debug, Clone)]
struct EntityHierarchySnapshot {
    parents: BTreeMap<Entity, Entity>,
    children: BTreeMap<Entity, BTreeSet<Entity>>,
}

/// 基于 `BTreeMap` / `BTreeSet` 的确定性实体父子层级索引与防环守卫（零 `HashMap`）。
///
/// 维护规范有序的双向父子索引：
/// - 严格拒绝自环与任意深度祖先环（纯迭代向上检测，零递归栈溢出风险）；
/// - 支持确定性拓扑遍历（父节点严格先于后代、同级兄弟按 `Entity` 升序排列）；
/// - 支持父节点销毁时的孤儿化（[`HierarchyCleanupPolicy::OrphanChildren`]）与级联清理
///   （[`HierarchyCleanupPolicy::CascadeDescendants`]）两种策略；
/// - 提供 `BLAKE3` 结构哈希与 [`PieParticipant`] 零残留快照/回滚。
#[derive(Debug, Default, Clone)]
pub struct EntityHierarchy {
    parents: BTreeMap<Entity, Entity>,
    children: BTreeMap<Entity, BTreeSet<Entity>>,
    pie_snapshot: Option<EntityHierarchySnapshot>,
}

impl EntityHierarchy {
    /// 创建空确定性实体层级索引。
    #[must_use]
    pub const fn new() -> Self {
        Self {
            parents: BTreeMap::new(),
            children: BTreeMap::new(),
            pie_snapshot: None,
        }
    }

    /// 绑定 `child -> parent` 父子关系，自动解除旧父关系并执行任意深度防环守卫。
    pub fn set_parent(&mut self, child: Entity, parent: Entity) -> Result<(), HierarchyError> {
        if child == parent {
            return Err(HierarchyError::SelfParent(child));
        }

        // 迭代向上遍历祖先链，严格拒绝任意深度祖先环路。
        let mut cursor = Some(parent);
        while let Some(current) = cursor {
            if current == child {
                return Err(HierarchyError::CycleDetected { child, parent });
            }
            cursor = self.parents.get(&current).copied();
        }

        if self.parents.get(&child).copied() == Some(parent) {
            return Ok(());
        }

        self.detach_from_parent_internal(child);
        self.parents.insert(child, parent);
        self.children.entry(parent).or_default().insert(child);
        Ok(())
    }

    /// 校验双方在 `world` 中均存活后再绑定 `child -> parent` 父子关系。
    pub fn set_parent_checked(
        &mut self,
        world: &World,
        child: Entity,
        parent: Entity,
    ) -> Result<(), HierarchyError> {
        if !world.is_alive(child) {
            return Err(HierarchyError::NoSuchEntity(child));
        }
        if !world.is_alive(parent) {
            return Err(HierarchyError::NoSuchEntity(parent));
        }
        self.set_parent(child, parent)
    }

    /// 解除 `child` 与其当前父节点的绑定，返回原父实体（若本无父节点则幂等返回 `None`）。
    pub fn remove_parent(&mut self, child: Entity) -> Option<Entity> {
        self.detach_from_parent_internal(child)
    }

    fn detach_from_parent_internal(&mut self, child: Entity) -> Option<Entity> {
        let prev_parent = self.parents.remove(&child)?;
        let should_prune = if let Some(siblings) = self.children.get_mut(&prev_parent) {
            siblings.remove(&child);
            siblings.is_empty()
        } else {
            false
        };
        if should_prune {
            self.children.remove(&prev_parent);
        }
        Some(prev_parent)
    }

    /// 查询指定实体的直接父节点。
    #[must_use]
    pub fn parent_of(&self, entity: Entity) -> Option<Entity> {
        self.parents.get(&entity).copied()
    }

    /// 按确定性 `Entity` 升序返回指定实体的全部直接子节点。
    #[must_use]
    pub fn children_of(&self, entity: Entity) -> Vec<Entity> {
        self.children
            .get(&entity)
            .map(|set| set.iter().copied().collect())
            .unwrap_or_default()
    }

    /// 返回指定实体的直接子节点数量。
    #[must_use]
    pub fn child_count(&self, entity: Entity) -> usize {
        self.children.get(&entity).map_or(0, BTreeSet::len)
    }

    /// 迭代向上返回 `entity` 的全部祖先列表（从直接父节点到最顶层根节点）。
    #[must_use]
    pub fn ancestors(&self, entity: Entity) -> Vec<Entity> {
        let mut out = Vec::new();
        let mut cursor = self.parents.get(&entity).copied();
        while let Some(parent) = cursor {
            out.push(parent);
            cursor = self.parents.get(&parent).copied();
        }
        out
    }

    /// 判断 `ancestor` 是否为 `descendant` 的严格祖先节点。
    #[must_use]
    pub fn is_ancestor_of(&self, ancestor: Entity, descendant: Entity) -> bool {
        let mut cursor = self.parents.get(&descendant).copied();
        while let Some(parent) = cursor {
            if parent == ancestor {
                return true;
            }
            cursor = self.parents.get(&parent).copied();
        }
        false
    }

    /// 返回指定实体在层级树中的深度（无父节点的根节点深度为 `0`）。
    #[must_use]
    pub fn depth_of(&self, entity: Entity) -> usize {
        let mut depth = 0_usize;
        let mut cursor = self.parents.get(&entity).copied();
        while let Some(parent) = cursor {
            depth = depth.saturating_add(1);
            cursor = self.parents.get(&parent).copied();
        }
        depth
    }

    /// 按确定性升序返回当前层级索引中的所有顶层根节点（拥有子节点但无父节点的实体）。
    #[must_use]
    pub fn roots(&self) -> Vec<Entity> {
        self.children
            .keys()
            .copied()
            .filter(|entity| !self.parents.contains_key(entity))
            .collect()
    }

    /// 以迭代前序深度优先返回以 `root` 为根的完整子树（含 `root` 本身，父严格先于子）。
    #[must_use]
    pub fn subtree_preorder(&self, root: Entity) -> Vec<Entity> {
        let mut out = Vec::new();
        let mut stack = vec![root];
        let mut visited = BTreeSet::new();
        while let Some(current) = stack.pop() {
            if !visited.insert(current) {
                continue;
            }
            out.push(current);
            if let Some(children) = self.children.get(&current) {
                for &child in children.iter().rev() {
                    stack.push(child);
                }
            }
        }
        out
    }

    /// 以迭代前序深度优先返回 `root` 的全部后代节点（不含 `root` 本身）。
    #[must_use]
    pub fn descendants_preorder(&self, root: Entity) -> Vec<Entity> {
        let mut out = self.subtree_preorder(root);
        if !out.is_empty() {
            out.remove(0);
        }
        out
    }

    /// 按确定性拓扑序返回层级索引中的全部实体（所有父节点严格先于其后代，同级按 `Entity` 升序）。
    #[must_use]
    pub fn topological_order(&self) -> Vec<Entity> {
        let mut order = Vec::with_capacity(self.node_count());
        let mut stack = Vec::new();
        let mut visited = BTreeSet::new();

        for root in self.roots().into_iter().rev() {
            stack.push(root);
        }

        while let Some(current) = stack.pop() {
            if !visited.insert(current) {
                continue;
            }
            order.push(current);
            if let Some(children) = self.children.get(&current) {
                for &child in children.iter().rev() {
                    stack.push(child);
                }
            }
        }
        order
    }

    /// 结合 `world` 返回全部存活实体的确定性拓扑序（包含尚未建立父子关系的孤立实体）。
    #[must_use]
    pub fn topological_order_with_world(&self, world: &World) -> Vec<Entity> {
        let alive = world.entities_sorted();
        let mut roots = Vec::new();
        for entity in alive {
            let has_live_parent = self.parent_of(entity).is_some_and(|p| world.is_alive(p));
            if !has_live_parent {
                roots.push(entity);
            }
        }

        let mut order = Vec::new();
        let mut stack = Vec::new();
        let mut visited = BTreeSet::new();
        for root in roots.into_iter().rev() {
            stack.push(root);
        }

        while let Some(current) = stack.pop() {
            if !world.is_alive(current) || !visited.insert(current) {
                continue;
            }
            order.push(current);
            if let Some(children) = self.children.get(&current) {
                for &child in children.iter().rev() {
                    stack.push(child);
                }
            }
        }
        order
    }

    /// 当 `entity` 即将销毁时，按 `policy` 清理层级索引并返回需要销毁的实体列表（确定性拓扑序）。
    ///
    /// - [`HierarchyCleanupPolicy::OrphanChildren`]：解除 `entity` 与父、子双侧关系，子节点保留为根，返回 `[entity]`；
    /// - [`HierarchyCleanupPolicy::CascadeDescendants`]：清理整棵子树，返回含 `entity` 及全部后代的前序列表。
    pub fn on_entity_despawned(
        &mut self,
        entity: Entity,
        policy: HierarchyCleanupPolicy,
    ) -> Vec<Entity> {
        self.detach_from_parent_internal(entity);
        match policy {
            HierarchyCleanupPolicy::OrphanChildren => {
                if let Some(children) = self.children.remove(&entity) {
                    for child in children {
                        self.parents.remove(&child);
                    }
                }
                vec![entity]
            }
            HierarchyCleanupPolicy::CascadeDescendants => {
                let subtree = self.subtree_preorder(entity);
                for &node in &subtree {
                    self.parents.remove(&node);
                    self.children.remove(&node);
                }
                subtree
            }
        }
    }

    /// 按指定清理策略在 `world`、`EntityHierarchy` 与可选 `dirty` 中幂等执行实体销毁，
    /// 返回本次实际从 `world` 销毁的实体列表（重复调用或对已销毁实体调用零 panic）。
    pub fn despawn_with_policy(
        &mut self,
        world: &mut World,
        entity: Entity,
        policy: HierarchyCleanupPolicy,
        mut dirty: Option<&mut DirtySet>,
    ) -> Vec<Entity> {
        let orphaned_children = if policy == HierarchyCleanupPolicy::OrphanChildren {
            self.children_of(entity)
        } else {
            Vec::new()
        };

        let targets = self.on_entity_despawned(entity, policy);
        let mut despawned = Vec::new();
        for target in targets {
            if world.is_alive(target) && world.despawn(target).is_ok() {
                despawned.push(target);
            }
            if let Some(ref mut dirty_set) = dirty {
                dirty_set.remove_entity_all(target);
            }
        }

        if let Some(ref mut dirty_set) = dirty {
            for child in orphaned_children {
                if world.is_alive(child) {
                    dirty_set.mark(DirtyDomain::Hierarchy, child);
                    dirty_set.mark(DirtyDomain::Transform, child);
                }
            }
        }
        despawned
    }

    /// 清洗层级索引中已不在 `world` 存活的悬空实体引用，返回被清理的实体集合（确定性升序）。
    pub fn prune_dead_entities(
        &mut self,
        world: &World,
        policy: HierarchyCleanupPolicy,
    ) -> Vec<Entity> {
        let mut dead: BTreeSet<Entity> = BTreeSet::new();
        for (&child, &parent) in &self.parents {
            if !world.is_alive(child) {
                dead.insert(child);
            }
            if !world.is_alive(parent) {
                dead.insert(parent);
            }
        }
        for (&parent, children) in &self.children {
            if !world.is_alive(parent) {
                dead.insert(parent);
            }
            for &child in children {
                if !world.is_alive(child) {
                    dead.insert(child);
                }
            }
        }

        let mut cleaned = BTreeSet::new();
        for entity in dead {
            for removed in self.on_entity_despawned(entity, policy) {
                cleaned.insert(removed);
            }
        }
        cleaned.into_iter().collect()
    }

    /// 基于当前 [`EntityHierarchy`] 的确定性拓扑序自顶向下传播 `GlobalTransform`。
    pub fn propagate_transforms(
        &self,
        world: &mut World,
        mut dirty: Option<&mut DirtySet>,
    ) -> usize {
        let order = self.topological_order_with_world(world);
        let mut updated = 0_usize;

        for entity in order {
            let Ok(local) = world.get::<Transform>(entity).map(|t| *t) else {
                continue;
            };
            let parent_global = self
                .parent_of(entity)
                .filter(|&p| world.is_alive(p))
                .and_then(|p| world.get::<GlobalTransform>(p).ok().map(|g| *g))
                .unwrap_or(GlobalTransform::IDENTITY);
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
        }

        if let Some(dirty_set) = dirty {
            dirty_set.clear_domain(DirtyDomain::Transform);
            dirty_set.clear_domain(DirtyDomain::Hierarchy);
        }
        updated
    }

    /// 返回当前维护的父子有向边数量。
    #[must_use]
    pub fn edge_count(&self) -> usize {
        self.parents.len()
    }

    /// 返回当前参与层级关系的唯一实体节点总数。
    #[must_use]
    pub fn node_count(&self) -> usize {
        let mut nodes = BTreeSet::new();
        for (&child, &parent) in &self.parents {
            nodes.insert(child);
            nodes.insert(parent);
        }
        nodes.len()
    }

    /// 判断层级索引是否为空（无任何父子边）。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.parents.is_empty() && self.children.is_empty()
    }

    /// 清空全部父子层级关系。
    pub fn clear(&mut self) {
        self.parents.clear();
        self.children.clear();
    }

    /// 计算层级结构的确定性 `BLAKE3` 哈希（严格按 `BTreeMap` / `BTreeSet` 规范序编码）。
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_u64(self.parents.len() as u64);
        for (&child, &parent) in &self.parents {
            hasher.write_u64(child.to_bits().get());
            hasher.write_u64(parent.to_bits().get());
        }

        let active_parents = self.children.values().filter(|set| !set.is_empty()).count() as u64;
        hasher.write_u64(active_parents);
        for (&parent, children) in &self.children {
            if children.is_empty() {
                continue;
            }
            hasher.write_u64(parent.to_bits().get());
            hasher.write_u64(children.len() as u64);
            for &child in children {
                hasher.write_u64(child.to_bits().get());
            }
        }
        hasher.finalize()
    }
}

impl PieParticipant for EntityHierarchy {
    fn participant_name(&self) -> &'static str {
        "core_entity_hierarchy"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(EntityHierarchySnapshot {
            parents: self.parents.clone(),
            children: self.children.clone(),
        });
    }

    fn reset_pie_state(&mut self) {
        self.clear();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.parents = snapshot.parents;
            self.children = snapshot.children;
        } else {
            self.clear();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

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
        Children, EntityHierarchy, HierarchyCleanupPolicy, HierarchyError, Parent,
        despawn_recursive, propagate_transforms, remove_parent, set_parent,
    };
    use crate::dirty::{DirtyDomain, DirtySet};
    use crate::ecs::World;
    use crate::math::{GlobalTransform, Transform, Vec3};
    use crate::pie::PieParticipant;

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

    #[test]
    fn entity_hierarchy_enforces_cycle_guards_cleanup_policies_and_pie_roundtrip() {
        let mut world = World::new();
        let a = world.spawn((Transform::from_xyz(1.0, 0.0, 0.0),));
        let b = world.spawn((Transform::from_xyz(2.0, 0.0, 0.0),));
        let c = world.spawn((Transform::from_xyz(3.0, 0.0, 0.0),));
        let d = world.spawn((Transform::from_xyz(4.0, 0.0, 0.0),));

        let mut hierarchy = EntityHierarchy::new();
        hierarchy.set_parent(b, a).expect("b -> a");
        hierarchy.set_parent(c, b).expect("c -> b");
        hierarchy.set_parent(d, c).expect("d -> c");

        assert_eq!(
            hierarchy.set_parent(a, a),
            Err(HierarchyError::SelfParent(a))
        );
        assert_eq!(
            hierarchy.set_parent(a, d),
            Err(HierarchyError::CycleDetected {
                child: a,
                parent: d
            })
        );
        assert_eq!(hierarchy.topological_order(), vec![a, b, c, d]);
        assert_eq!(hierarchy.depth_of(d), 3);
        assert_eq!(hierarchy.ancestors(d), vec![c, b, a]);

        let baseline = hierarchy.state_hash();
        hierarchy.capture_pie_snapshot();

        // PIE 期间测试孤儿化策略：销毁 b 后 c 提升为根，d 仍挂在 c 下。
        let mut dirty = DirtySet::new();
        let removed_orphan = hierarchy.despawn_with_policy(
            &mut world,
            b,
            HierarchyCleanupPolicy::OrphanChildren,
            Some(&mut dirty),
        );
        assert_eq!(removed_orphan, vec![b]);
        assert_eq!(hierarchy.parent_of(c), None);
        assert_eq!(hierarchy.parent_of(d), Some(c));
        assert_ne!(hierarchy.state_hash(), baseline);

        // 级联清理 c 应同时移除 c 与 d。
        let removed_cascade = hierarchy.despawn_with_policy(
            &mut world,
            c,
            HierarchyCleanupPolicy::CascadeDescendants,
            Some(&mut dirty),
        );
        assert_eq!(removed_cascade, vec![c, d]);
        assert!(hierarchy.is_empty());

        hierarchy.reset_pie_state();
        hierarchy.restore_pie_snapshot();
        assert_eq!(hierarchy.participant_name(), "core_entity_hierarchy");
        assert_eq!(hierarchy.state_hash(), baseline);
        assert_eq!(hierarchy.topological_order(), vec![a, b, c, d]);
    }
}

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use hecs::Entity;

use crate::dirty::{DirtyDomain, DirtySet};
use crate::ecs::{EcsError, World};
use crate::hash::Blake3Hasher;
use crate::math::{GlobalTransform, Transform};
use crate::pie::PieParticipant;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Parent(pub Entity);

impl Parent {
    #[must_use]
    pub const fn entity(self) -> Entity {
        self.0
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Children {
    items: Vec<Entity>,
}

impl Children {
    #[must_use]
    pub const fn new() -> Self {
        Self { items: Vec::new() }
    }

    #[must_use]
    pub fn as_slice(&self) -> &[Entity] {
        &self.items
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.items.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HierarchyError {
    NoSuchEntity(Entity),
    SelfParent(Entity),
    CycleDetected { child: Entity, parent: Entity },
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HierarchyCleanupPolicy {
    OrphanChildren,
    CascadeDescendants,
}

#[derive(Debug, Default, Clone)]
struct FlatEntitySet {
    keys: Vec<u64>,
    stamps: Vec<u32>,
    generation: u32,
    len: usize,
}

impl FlatEntitySet {
    const fn new() -> Self {
        Self {
            keys: Vec::new(),
            stamps: Vec::new(),
            generation: 0,
            len: 0,
        }
    }

    #[inline]
    fn hash_u64(v: u64) -> usize {
        let mut x = v.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        x ^= x >> 30;
        x = x.wrapping_mul(0xBF58_476D_1CE4_E5B9);
        x ^= x >> 27;
        x as usize
    }

    fn clear(&mut self) {
        self.len = 0;
        if self.generation == u32::MAX {
            self.stamps.fill(0);
            self.generation = 1;
        } else {
            self.generation = self.generation.wrapping_add(1);
        }
    }

    fn grow(&mut self) {
        let new_cap = if self.keys.is_empty() {
            64
        } else {
            self.keys.len() * 2
        };
        let mut new_keys = vec![0_u64; new_cap];
        let mut new_stamps = vec![0_u32; new_cap];
        let mask = new_cap - 1;
        let gen_id = self.generation;
        for (idx, &stamp) in self.stamps.iter().enumerate() {
            if stamp == gen_id {
                let key = self.keys[idx];
                let mut pos = Self::hash_u64(key) & mask;
                while new_stamps[pos] == gen_id {
                    pos = (pos + 1) & mask;
                }
                new_keys[pos] = key;
                new_stamps[pos] = gen_id;
            }
        }
        self.keys = new_keys;
        self.stamps = new_stamps;
    }

    #[inline]
    fn contains(&self, entity: Entity) -> bool {
        if self.len == 0 || self.keys.is_empty() {
            return false;
        }
        let key = entity.to_bits().get();
        let mask = self.keys.len() - 1;
        let gen_id = self.generation;
        let mut pos = Self::hash_u64(key) & mask;
        loop {
            if self.stamps[pos] != gen_id {
                return false;
            }
            if self.keys[pos] == key {
                return true;
            }
            pos = (pos + 1) & mask;
        }
    }

    fn insert(&mut self, entity: Entity) -> bool {
        if self.generation == 0 {
            self.generation = 1;
        }
        if self.keys.is_empty() || (self.len + 1) * 2 > self.keys.len() {
            self.grow();
        }
        let key = entity.to_bits().get();
        let mask = self.keys.len() - 1;
        let gen_id = self.generation;
        let mut pos = Self::hash_u64(key) & mask;
        loop {
            if self.stamps[pos] != gen_id {
                self.keys[pos] = key;
                self.stamps[pos] = gen_id;
                self.len += 1;
                return true;
            }
            if self.keys[pos] == key {
                return false;
            }
            pos = (pos + 1) & mask;
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct TransformScratch {
    roots: Vec<Entity>,
    order: Vec<Entity>,
    stack: Vec<Entity>,
    weighted_stack: Vec<(Entity, GlobalTransform)>,
    visited: FlatEntitySet,
    dirty_set: FlatEntitySet,
}

impl TransformScratch {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            roots: Vec::new(),
            order: Vec::new(),
            stack: Vec::new(),
            weighted_stack: Vec::new(),
            visited: FlatEntitySet::new(),
            dirty_set: FlatEntitySet::new(),
        }
    }

    pub fn clear(&mut self) {
        self.roots.clear();
        self.order.clear();
        self.stack.clear();
        self.weighted_stack.clear();
        self.visited.clear();
        self.dirty_set.clear();
    }
}

#[inline]
fn update_global_transform_in_place(
    world: &mut World,
    entity: Entity,
    global: GlobalTransform,
) -> bool {
    if let Ok(mut existing) = world.get_mut::<GlobalTransform>(entity) {
        if *existing != global {
            *existing = global;
            true
        } else {
            false
        }
    } else {
        let _ = world.insert_one(entity, global);
        true
    }
}

#[derive(Debug, Clone)]
struct EntityHierarchySnapshot {
    parents: BTreeMap<Entity, Entity>,
    children: BTreeMap<Entity, BTreeSet<Entity>>,
}

#[derive(Debug, Default, Clone)]
pub struct EntityHierarchy {
    parents: BTreeMap<Entity, Entity>,
    children: BTreeMap<Entity, BTreeSet<Entity>>,
    scratch: TransformScratch,
    pie_snapshot: Option<EntityHierarchySnapshot>,
}

impl EntityHierarchy {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            parents: BTreeMap::new(),
            children: BTreeMap::new(),
            scratch: TransformScratch::new(),
            pie_snapshot: None,
        }
    }

    pub fn set_parent(&mut self, child: Entity, parent: Entity) -> Result<(), HierarchyError> {
        if child == parent {
            return Err(HierarchyError::SelfParent(child));
        }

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

    #[must_use]
    pub fn parent_of(&self, entity: Entity) -> Option<Entity> {
        self.parents.get(&entity).copied()
    }

    #[must_use]
    pub fn children_of(&self, entity: Entity) -> Vec<Entity> {
        self.children
            .get(&entity)
            .map(|set| set.iter().copied().collect())
            .unwrap_or_default()
    }

    #[must_use]
    pub fn child_count(&self, entity: Entity) -> usize {
        self.children.get(&entity).map_or(0, BTreeSet::len)
    }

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

    #[must_use]
    pub fn roots(&self) -> Vec<Entity> {
        self.children
            .keys()
            .copied()
            .filter(|entity| !self.parents.contains_key(entity))
            .collect()
    }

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

    #[must_use]
    pub fn descendants_preorder(&self, root: Entity) -> Vec<Entity> {
        let mut out = self.subtree_preorder(root);
        if !out.is_empty() {
            out.remove(0);
        }
        out
    }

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

    fn fill_topological_order_with_world(&self, world: &World, scratch: &mut TransformScratch) {
        scratch.roots.clear();
        for entry in world.raw().iter() {
            let entity = entry.entity();
            let has_live_parent = self.parent_of(entity).is_some_and(|p| world.is_alive(p));
            if !has_live_parent {
                scratch.roots.push(entity);
            }
        }
        scratch.roots.sort_unstable_by_key(|e| e.to_bits().get());

        scratch.order.clear();
        scratch.stack.clear();
        scratch.visited.clear();
        for &root in scratch.roots.iter().rev() {
            scratch.stack.push(root);
        }

        while let Some(current) = scratch.stack.pop() {
            if !world.is_alive(current) || !scratch.visited.insert(current) {
                continue;
            }
            scratch.order.push(current);
            if let Some(children) = self.children.get(&current) {
                for &child in children.iter().rev() {
                    scratch.stack.push(child);
                }
            }
        }
    }

    pub fn propagate_transforms(&self, world: &mut World, dirty: Option<&mut DirtySet>) -> usize {
        let mut scratch = TransformScratch::new();
        self.propagate_transforms_with_scratch(world, dirty, &mut scratch)
    }

    pub fn propagate_transforms_cached(
        &mut self,
        world: &mut World,
        dirty: Option<&mut DirtySet>,
    ) -> usize {
        let mut scratch = std::mem::take(&mut self.scratch);
        let updated = self.propagate_transforms_with_scratch(world, dirty, &mut scratch);
        self.scratch = scratch;
        updated
    }

    pub fn propagate_transforms_with_scratch(
        &self,
        world: &mut World,
        mut dirty: Option<&mut DirtySet>,
        scratch: &mut TransformScratch,
    ) -> usize {
        self.fill_topological_order_with_world(world, scratch);
        let mut updated = 0_usize;

        for &entity in &scratch.order {
            let Ok(local) = world.get::<Transform>(entity).map(|t| *t) else {
                continue;
            };
            let parent_global = self
                .parent_of(entity)
                .filter(|&p| world.is_alive(p))
                .and_then(|p| world.get::<GlobalTransform>(p).ok().map(|g| *g))
                .unwrap_or(GlobalTransform::IDENTITY);
            let global = parent_global.mul_transform(local);
            if update_global_transform_in_place(world, entity, global) {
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

    pub fn propagate_dirty_transforms(&mut self, world: &mut World, dirty: &mut DirtySet) -> usize {
        if dirty.is_empty(DirtyDomain::Transform) && dirty.is_empty(DirtyDomain::Hierarchy) {
            return 0;
        }
        let mut scratch = std::mem::take(&mut self.scratch);
        let updated = self.propagate_dirty_transforms_with_scratch(world, dirty, &mut scratch);
        self.scratch = scratch;
        updated
    }

    pub fn propagate_dirty_transforms_with_scratch(
        &self,
        world: &mut World,
        dirty: &mut DirtySet,
        scratch: &mut TransformScratch,
    ) -> usize {
        if dirty.is_empty(DirtyDomain::Transform) && dirty.is_empty(DirtyDomain::Hierarchy) {
            return 0;
        }

        scratch.dirty_set.clear();
        scratch.order.clear();
        for entity in dirty.entities(DirtyDomain::Transform) {
            if world.is_alive(entity) && scratch.dirty_set.insert(entity) {
                scratch.order.push(entity);
            }
        }
        for entity in dirty.entities(DirtyDomain::Hierarchy) {
            if world.is_alive(entity) && scratch.dirty_set.insert(entity) {
                scratch.order.push(entity);
            }
        }

        scratch.roots.clear();
        for &entity in &scratch.order {
            let mut has_dirty_ancestor = false;
            let mut cursor = self.parent_of(entity);
            while let Some(parent) = cursor {
                if !world.is_alive(parent) {
                    break;
                }
                if scratch.dirty_set.contains(parent) {
                    has_dirty_ancestor = true;
                    break;
                }
                cursor = self.parent_of(parent);
            }
            if !has_dirty_ancestor {
                scratch.roots.push(entity);
            }
        }
        scratch.roots.sort_unstable_by_key(|e| e.to_bits().get());

        scratch.stack.clear();
        scratch.visited.clear();
        scratch.order.clear();
        for &root in scratch.roots.iter().rev() {
            scratch.stack.push(root);
        }
        while let Some(current) = scratch.stack.pop() {
            if !world.is_alive(current) || !scratch.visited.insert(current) {
                continue;
            }
            scratch.order.push(current);
            if let Some(children) = self.children.get(&current) {
                for &child in children.iter().rev() {
                    scratch.stack.push(child);
                }
            }
        }

        let mut updated = 0_usize;
        for &entity in &scratch.order {
            let Ok(local) = world.get::<Transform>(entity).map(|t| *t) else {
                continue;
            };
            let parent_global = self
                .parent_of(entity)
                .filter(|&p| world.is_alive(p))
                .and_then(|p| world.get::<GlobalTransform>(p).ok().map(|g| *g))
                .unwrap_or(GlobalTransform::IDENTITY);
            let global = parent_global.mul_transform(local);
            if update_global_transform_in_place(world, entity, global) {
                updated = updated.saturating_add(1);
                dirty.mark(DirtyDomain::Render, entity);
            }
        }

        dirty.clear_domain(DirtyDomain::Transform);
        dirty.clear_domain(DirtyDomain::Hierarchy);
        updated
    }

    #[must_use]
    pub fn edge_count(&self) -> usize {
        self.parents.len()
    }

    #[must_use]
    pub fn node_count(&self) -> usize {
        let mut nodes = BTreeSet::new();
        for (&child, &parent) in &self.parents {
            nodes.insert(child);
            nodes.insert(parent);
        }
        nodes.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.parents.is_empty() && self.children.is_empty()
    }

    pub fn clear(&mut self) {
        self.parents.clear();
        self.children.clear();
    }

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

    let mut cursor = Some(parent);
    while let Some(current) = cursor {
        if current == child {
            return Err(HierarchyError::CycleDetected { child, parent });
        }
        cursor = world.get::<Parent>(current).ok().map(|p| p.0);
    }

    let old_parent = world.get::<Parent>(child).ok().map(|p| p.0);
    if old_parent == Some(parent) {
        return Ok(());
    }

    if let Some(prev_parent) = old_parent
        && let Ok(mut prev_children) = world.get_mut::<Children>(prev_parent)
    {
        prev_children.remove_child(child);
    }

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

pub fn despawn_recursive(
    world: &mut World,
    root: Entity,
    mut dirty: Option<&mut DirtySet>,
) -> Result<Vec<Entity>, EcsError> {
    if !world.is_alive(root) {
        return Err(EcsError::NoSuchEntity(root));
    }

    if let Ok(parent) = world.get::<Parent>(root).map(|p| p.0)
        && let Ok(mut siblings) = world.get_mut::<Children>(parent)
    {
        siblings.remove_child(root);
    }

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

pub fn propagate_transforms(world: &mut World, dirty: Option<&mut DirtySet>) -> usize {
    let mut scratch = TransformScratch::new();
    propagate_transforms_with_scratch(world, dirty, &mut scratch)
}

pub fn propagate_transforms_with_scratch(
    world: &mut World,
    mut dirty: Option<&mut DirtySet>,
    scratch: &mut TransformScratch,
) -> usize {
    scratch.order.clear();
    scratch
        .order
        .extend_from_slice(world.query_entities_cached::<&Transform>());
    scratch.roots.clear();
    for &entity in &scratch.order {
        let has_live_parent = world
            .get::<Parent>(entity)
            .ok()
            .is_some_and(|p| world.is_alive(p.0));
        if !has_live_parent {
            scratch.roots.push(entity);
        }
    }

    let mut updated = 0_usize;
    scratch.weighted_stack.clear();
    for &root in scratch.roots.iter().rev() {
        scratch
            .weighted_stack
            .push((root, GlobalTransform::IDENTITY));
    }

    scratch.visited.clear();
    while let Some((entity, parent_global)) = scratch.weighted_stack.pop() {
        if !scratch.visited.insert(entity) {
            continue;
        }
        let local = match world.get::<Transform>(entity) {
            Ok(t) => *t,
            Err(_) => continue,
        };
        let global = parent_global.mul_transform(local);
        if update_global_transform_in_place(world, entity, global) {
            updated = updated.saturating_add(1);
            if let Some(ref mut dirty_set) = dirty {
                dirty_set.mark(DirtyDomain::Render, entity);
            }
        }

        if let Ok(children) = world.get::<Children>(entity) {
            for child in children.iter().rev() {
                scratch.weighted_stack.push((child, global));
            }
        }
    }

    if let Some(dirty_set) = dirty {
        dirty_set.clear_domain(DirtyDomain::Transform);
        dirty_set.clear_domain(DirtyDomain::Hierarchy);
    }
    updated
}

pub fn propagate_dirty_transforms(
    world: &mut World,
    dirty: &mut DirtySet,
    scratch: &mut TransformScratch,
) -> usize {
    if dirty.is_empty(DirtyDomain::Transform) && dirty.is_empty(DirtyDomain::Hierarchy) {
        return 0;
    }

    scratch.dirty_set.clear();
    scratch.order.clear();
    for entity in dirty.entities(DirtyDomain::Transform) {
        if world.is_alive(entity) && scratch.dirty_set.insert(entity) {
            scratch.order.push(entity);
        }
    }
    for entity in dirty.entities(DirtyDomain::Hierarchy) {
        if world.is_alive(entity) && scratch.dirty_set.insert(entity) {
            scratch.order.push(entity);
        }
    }

    scratch.roots.clear();
    for &entity in &scratch.order {
        let mut has_dirty_ancestor = false;
        let mut cursor = world.get::<Parent>(entity).ok().map(|p| p.0);
        while let Some(parent) = cursor {
            if !world.is_alive(parent) {
                break;
            }
            if scratch.dirty_set.contains(parent) {
                has_dirty_ancestor = true;
                break;
            }
            cursor = world.get::<Parent>(parent).ok().map(|p| p.0);
        }
        if !has_dirty_ancestor {
            scratch.roots.push(entity);
        }
    }
    scratch.roots.sort_unstable_by_key(|e| e.to_bits().get());

    scratch.weighted_stack.clear();
    for &root in scratch.roots.iter().rev() {
        let parent_global = world
            .get::<Parent>(root)
            .ok()
            .map(|p| p.0)
            .filter(|&p| world.is_alive(p))
            .and_then(|p| world.get::<GlobalTransform>(p).ok().map(|g| *g))
            .unwrap_or(GlobalTransform::IDENTITY);
        scratch.weighted_stack.push((root, parent_global));
    }

    let mut updated = 0_usize;
    scratch.visited.clear();
    while let Some((entity, parent_global)) = scratch.weighted_stack.pop() {
        if !scratch.visited.insert(entity) {
            continue;
        }
        let local = match world.get::<Transform>(entity) {
            Ok(t) => *t,
            Err(_) => continue,
        };
        let global = parent_global.mul_transform(local);
        if update_global_transform_in_place(world, entity, global) {
            updated = updated.saturating_add(1);
            dirty.mark(DirtyDomain::Render, entity);
        }

        if let Ok(children) = world.get::<Children>(entity) {
            for child in children.iter().rev() {
                scratch.weighted_stack.push((child, global));
            }
        }
    }

    dirty.clear_domain(DirtyDomain::Transform);
    dirty.clear_domain(DirtyDomain::Hierarchy);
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

    #[test]
    fn propagate_transforms_updates_in_place_without_invalidating_query_cache() {
        let mut world = World::new();
        let mut dirty = DirtySet::new();
        let mut scratch = super::TransformScratch::new();

        let root = world.spawn((Transform::from_xyz(1.0, 0.0, 0.0),));
        let mid = world.spawn((Transform::from_xyz(2.0, 0.0, 0.0),));
        let leaf = world.spawn((Transform::from_xyz(3.0, 0.0, 0.0),));
        set_parent(&mut world, mid, root, Some(&mut dirty)).expect("mid -> root");
        set_parent(&mut world, leaf, mid, Some(&mut dirty)).expect("leaf -> mid");

        let first =
            super::propagate_transforms_with_scratch(&mut world, Some(&mut dirty), &mut scratch);
        assert_eq!(first, 3);

        // Warm query cache and record structural epoch.
        let _ = world.query_entities_cached::<&Transform>();
        let epoch_after_init = world.structural_epoch();
        let misses_after_init = world.query_cache().stats().misses;

        if let Ok(mut tf) = world.get_mut::<Transform>(root) {
            tf.translation.x = 10.0;
        }
        let second =
            super::propagate_transforms_with_scratch(&mut world, Some(&mut dirty), &mut scratch);
        assert_eq!(second, 3);
        assert_eq!(world.structural_epoch(), epoch_after_init);
        assert_eq!(world.query_cache().stats().misses, misses_after_init);
        assert_eq!(
            world
                .get::<GlobalTransform>(leaf)
                .expect("leaf global")
                .translation(),
            Vec3::new(15.0, 0.0, 0.0)
        );
    }

    #[test]
    fn propagate_dirty_transforms_updates_only_dirty_subtrees_for_world_and_hierarchy() {
        let mut world = World::new();
        let mut dirty = DirtySet::new();
        let mut scratch = super::TransformScratch::new();

        let a_root = world.spawn((Transform::from_xyz(1.0, 0.0, 0.0),));
        let a_child = world.spawn((Transform::from_xyz(2.0, 0.0, 0.0),));
        let b_root = world.spawn((Transform::from_xyz(5.0, 0.0, 0.0),));
        let b_child = world.spawn((Transform::from_xyz(6.0, 0.0, 0.0),));
        set_parent(&mut world, a_child, a_root, Some(&mut dirty)).expect("a_child -> a_root");
        set_parent(&mut world, b_child, b_root, Some(&mut dirty)).expect("b_child -> b_root");

        let _ =
            super::propagate_transforms_with_scratch(&mut world, Some(&mut dirty), &mut scratch);
        dirty.clear_domain(DirtyDomain::Render);

        // No dirty transforms -> fast-path zero updates.
        assert_eq!(
            super::propagate_dirty_transforms(&mut world, &mut dirty, &mut scratch),
            0
        );

        if let Ok(mut tf) = world.get_mut::<Transform>(a_root) {
            tf.translation.x = 20.0;
        }
        dirty.mark(DirtyDomain::Transform, a_root);
        dirty.mark(DirtyDomain::Transform, a_child);

        let updated = super::propagate_dirty_transforms(&mut world, &mut dirty, &mut scratch);
        assert_eq!(updated, 2);
        assert_eq!(
            world
                .get::<GlobalTransform>(a_child)
                .expect("a_child")
                .translation(),
            Vec3::new(22.0, 0.0, 0.0)
        );
        assert!(dirty.is_dirty(DirtyDomain::Render, a_child));
        assert!(!dirty.is_dirty(DirtyDomain::Render, b_child));

        // Verify EntityHierarchy cached & dirty propagation.
        let mut hierarchy = EntityHierarchy::new();
        hierarchy.set_parent(a_child, a_root).expect("h a");
        hierarchy.set_parent(b_child, b_root).expect("h b");
        let _ = hierarchy.propagate_transforms_cached(&mut world, None);
        dirty.clear_all();

        if let Ok(mut tf) = world.get_mut::<Transform>(b_root) {
            tf.translation.y = 7.0;
        }
        dirty.mark(DirtyDomain::Transform, b_root);
        let h_updated = hierarchy.propagate_dirty_transforms(&mut world, &mut dirty);
        assert_eq!(h_updated, 2);
        assert_eq!(
            world
                .get::<GlobalTransform>(b_child)
                .expect("b_child")
                .translation(),
            Vec3::new(11.0, 7.0, 0.0)
        );
    }
}

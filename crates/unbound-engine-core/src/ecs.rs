use std::any::{TypeId, type_name};
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

pub use hecs::{
    Bundle, CommandBuffer, Component, ComponentError, DynamicBundle, Entity, NoSuchEntity, Query,
    QueryBorrow, QueryMut, QueryOne, QueryOneError, Ref, RefMut, With, Without,
};

use crate::hash::Blake3Hasher;
use crate::pie::PieParticipant;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EcsError {
    NoSuchEntity(Entity),
    MissingComponent { entity: Entity, component: String },
}

impl fmt::Display for EcsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoSuchEntity(entity) => {
                write!(f, "entity {:?} does not exist", entity)
            }
            Self::MissingComponent { entity, component } => {
                write!(f, "entity {:?} is missing component `{component}`", entity)
            }
        }
    }
}

impl std::error::Error for EcsError {}

impl EcsError {
    fn from_component_error(entity: Entity, err: ComponentError) -> Self {
        match err {
            ComponentError::NoSuchEntity => Self::NoSuchEntity(entity),
            ComponentError::MissingComponent(missing) => Self::MissingComponent {
                entity,
                component: missing.to_string(),
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LifecycleHookId(u64);

impl LifecycleHookId {
    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LifecycleEventKind {
    Spawned,
    Despawned,
    ComponentInserted,
    BundleInserted,
    ComponentRemoved,
    BundleRemoved,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LifecycleEvent {
    pub sequence: u64,
    pub entity: Entity,
    pub kind: LifecycleEventKind,
    pub component_type: Option<TypeId>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HookTarget {
    Spawn,
    Despawn,
    ComponentInsert(TypeId),
    ComponentRemove(TypeId),
}

struct RegisteredHook {
    target: HookTarget,
    callback: Box<dyn FnMut(Entity) + Send + Sync>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueryCacheKey {
    type_name: &'static str,
    type_id: TypeId,
}

impl PartialOrd for QueryCacheKey {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for QueryCacheKey {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.type_name
            .cmp(other.type_name)
            .then_with(|| self.type_id.cmp(&other.type_id))
    }
}

impl QueryCacheKey {
    #[must_use]
    pub fn of<Q: 'static>() -> Self {
        Self {
            type_name: type_name::<Q>(),
            type_id: TypeId::of::<Q>(),
        }
    }

    #[must_use]
    pub const fn type_name(self) -> &'static str {
        self.type_name
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct QueryCacheStats {
    pub hits: u64,
    pub misses: u64,
    pub invalidations: u64,
    pub entry_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CachedQueryEntry {
    epoch: u64,
    dirty: bool,
    entities: Vec<Entity>,
}

#[derive(Debug, Clone)]
struct QueryCacheSnapshot {
    entries: BTreeMap<QueryCacheKey, CachedQueryEntry>,
    stats: QueryCacheStats,
}

#[derive(Default)]
pub struct QueryCache {
    entries: BTreeMap<QueryCacheKey, CachedQueryEntry>,
    stats: QueryCacheStats,
    pie_snapshot: Option<QueryCacheSnapshot>,
}

impl fmt::Debug for QueryCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let dirty_count = self.entries.values().filter(|entry| entry.dirty).count();
        f.debug_struct("QueryCache")
            .field("entry_count", &self.entries.len())
            .field("dirty_count", &dirty_count)
            .field("stats", &self.stats)
            .finish()
    }
}

impl QueryCache {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            stats: QueryCacheStats {
                hits: 0,
                misses: 0,
                invalidations: 0,
                entry_count: 0,
            },
            pie_snapshot: None,
        }
    }

    pub fn query_entities_sorted<Q: Query + 'static>(&mut self, world: &World) -> &[Entity] {
        self.query_entities_sorted_raw::<Q>(&world.inner, world.structural_epoch)
    }

    fn query_entities_sorted_raw<Q: Query + 'static>(
        &mut self,
        raw: &hecs::World,
        structural_epoch: u64,
    ) -> &[Entity] {
        let key = QueryCacheKey::of::<Q>();
        match self.entries.entry(key) {
            Entry::Occupied(entry) => {
                let cached = entry.into_mut();
                if !cached.dirty && cached.epoch == structural_epoch {
                    self.stats.hits = self.stats.hits.saturating_add(1);
                } else {
                    self.stats.misses = self.stats.misses.saturating_add(1);
                    cached.dirty = false;
                    cached.epoch = structural_epoch;
                    cached.entities.clear();
                    cached
                        .entities
                        .extend(raw.query::<(Entity, Q)>().iter().map(|(e, _)| e));
                    cached.entities.sort_unstable_by_key(|e| e.to_bits().get());
                }
                cached.entities.as_slice()
            }
            Entry::Vacant(slot) => {
                self.stats.misses = self.stats.misses.saturating_add(1);
                let mut entities: Vec<Entity> =
                    raw.query::<(Entity, Q)>().iter().map(|(e, _)| e).collect();
                entities.sort_unstable_by_key(|e| e.to_bits().get());
                let cached = slot.insert(CachedQueryEntry {
                    epoch: structural_epoch,
                    dirty: false,
                    entities,
                });
                self.stats.entry_count = self.stats.entry_count.saturating_add(1);
                cached.entities.as_slice()
            }
        }
    }

    pub fn invalidate<Q: 'static>(&mut self) -> bool {
        let key = QueryCacheKey::of::<Q>();
        if let Some(entry) = self.entries.get_mut(&key) {
            if !entry.dirty {
                entry.dirty = true;
                self.stats.invalidations = self.stats.invalidations.saturating_add(1);
            }
            true
        } else {
            false
        }
    }

    pub fn invalidate_all(&mut self) {
        for entry in self.entries.values_mut() {
            if !entry.dirty {
                entry.dirty = true;
                self.stats.invalidations = self.stats.invalidations.saturating_add(1);
            }
        }
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        self.stats.entry_count = 0;
    }

    pub fn reset_stats(&mut self) {
        self.stats.hits = 0;
        self.stats.misses = 0;
        self.stats.invalidations = 0;
        self.stats.entry_count = self.entries.len();
    }

    #[must_use]
    pub const fn stats(&self) -> QueryCacheStats {
        self.stats
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_u64(self.stats.hits);
        hasher.write_u64(self.stats.misses);
        hasher.write_u64(self.stats.invalidations);
        hasher.write_u64(self.stats.entry_count as u64);

        let dirty_count = self.entries.values().filter(|entry| entry.dirty).count() as u64;
        hasher.write_u64(dirty_count);
        for (key, entry) in &self.entries {
            if entry.dirty {
                hasher.write_u64(key.type_name.len() as u64);
                hasher.write_bytes(key.type_name.as_bytes());
            }
        }

        hasher.write_u64(self.entries.len() as u64);
        for (key, entry) in &self.entries {
            hasher.write_u64(key.type_name.len() as u64);
            hasher.write_bytes(key.type_name.as_bytes());
            hasher.write_u64(entry.epoch);
            hasher.write_u64(entry.entities.len() as u64);
            for entity in &entry.entities {
                hasher.write_u64(entity.to_bits().get());
            }
        }
        hasher.finalize()
    }
}

impl PieParticipant for QueryCache {
    fn participant_name(&self) -> &'static str {
        "ecs_query_cache"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(QueryCacheSnapshot {
            entries: self.entries.clone(),
            stats: self.stats,
        });
    }

    fn reset_pie_state(&mut self) {
        self.entries.clear();
        self.stats = QueryCacheStats::default();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.entries = saved.entries;
            self.stats = saved.stats;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

#[derive(Default)]
pub struct World {
    inner: hecs::World,
    structural_epoch: u64,
    query_cache: QueryCache,
    hooks: BTreeMap<(i32, LifecycleHookId), RegisteredHook>,
    hook_index: BTreeMap<LifecycleHookId, i32>,
    next_hook_id: u64,
    lifecycle_log_enabled: bool,
    lifecycle_log: Vec<LifecycleEvent>,
    next_lifecycle_seq: u64,
}

impl fmt::Debug for World {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("World")
            .field("alive_count", &self.inner.len())
            .field("structural_epoch", &self.structural_epoch)
            .field("hook_count", &self.hooks.len())
            .field("cached_queries", &self.query_cache.len())
            .finish()
    }
}

impl World {
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: hecs::World::new(),
            structural_epoch: 0,
            query_cache: QueryCache::new(),
            hooks: BTreeMap::new(),
            hook_index: BTreeMap::new(),
            next_hook_id: 0,
            lifecycle_log_enabled: false,
            lifecycle_log: Vec::new(),
            next_lifecycle_seq: 0,
        }
    }

    #[inline]
    fn bump_structural_epoch(&mut self) {
        self.structural_epoch = self.structural_epoch.wrapping_add(1);
    }

    fn emit_lifecycle(
        &mut self,
        entity: Entity,
        kind: LifecycleEventKind,
        component_type: Option<TypeId>,
        hook_target: Option<HookTarget>,
    ) {
        if self.lifecycle_log_enabled {
            let sequence = self.next_lifecycle_seq;
            self.next_lifecycle_seq = self.next_lifecycle_seq.saturating_add(1);
            self.lifecycle_log.push(LifecycleEvent {
                sequence,
                entity,
                kind,
                component_type,
            });
        }
        if let Some(target) = hook_target
            && !self.hooks.is_empty()
        {
            for hook in self.hooks.values_mut() {
                if hook.target == target {
                    (hook.callback)(entity);
                }
            }
        }
    }

    fn register_hook_internal(
        &mut self,
        order: i32,
        target: HookTarget,
        callback: Box<dyn FnMut(Entity) + Send + Sync>,
    ) -> LifecycleHookId {
        let id = LifecycleHookId(self.next_hook_id);
        self.next_hook_id = self.next_hook_id.saturating_add(1);
        self.hooks
            .insert((order, id), RegisteredHook { target, callback });
        self.hook_index.insert(id, order);
        id
    }

    #[must_use]
    pub const fn structural_epoch(&self) -> u64 {
        self.structural_epoch
    }

    #[must_use]
    pub const fn query_cache(&self) -> &QueryCache {
        &self.query_cache
    }

    #[must_use]
    pub fn query_cache_mut(&mut self) -> &mut QueryCache {
        &mut self.query_cache
    }

    pub fn invalidate_query_cache(&mut self) {
        self.query_cache.invalidate_all();
    }

    pub fn register_on_spawn<F>(&mut self, order: i32, hook: F) -> LifecycleHookId
    where
        F: FnMut(Entity) + Send + Sync + 'static,
    {
        self.register_hook_internal(order, HookTarget::Spawn, Box::new(hook))
    }

    pub fn register_on_despawn<F>(&mut self, order: i32, hook: F) -> LifecycleHookId
    where
        F: FnMut(Entity) + Send + Sync + 'static,
    {
        self.register_hook_internal(order, HookTarget::Despawn, Box::new(hook))
    }

    pub fn register_on_component_insert<T, F>(&mut self, order: i32, hook: F) -> LifecycleHookId
    where
        T: Component,
        F: FnMut(Entity) + Send + Sync + 'static,
    {
        self.register_hook_internal(
            order,
            HookTarget::ComponentInsert(TypeId::of::<T>()),
            Box::new(hook),
        )
    }

    pub fn register_on_component_remove<T, F>(&mut self, order: i32, hook: F) -> LifecycleHookId
    where
        T: Component,
        F: FnMut(Entity) + Send + Sync + 'static,
    {
        self.register_hook_internal(
            order,
            HookTarget::ComponentRemove(TypeId::of::<T>()),
            Box::new(hook),
        )
    }

    pub fn unregister_hook(&mut self, id: LifecycleHookId) -> bool {
        if let Some(order) = self.hook_index.remove(&id) {
            self.hooks.remove(&(order, id)).is_some()
        } else {
            false
        }
    }

    pub fn clear_hooks(&mut self) {
        self.hooks.clear();
        self.hook_index.clear();
    }

    #[must_use]
    pub fn hook_count(&self) -> usize {
        self.hooks.len()
    }

    pub fn set_lifecycle_log_enabled(&mut self, enabled: bool) {
        self.lifecycle_log_enabled = enabled;
    }

    #[must_use]
    pub const fn is_lifecycle_log_enabled(&self) -> bool {
        self.lifecycle_log_enabled
    }

    #[must_use]
    pub fn lifecycle_events(&self) -> &[LifecycleEvent] {
        &self.lifecycle_log
    }

    pub fn drain_lifecycle_events(&mut self) -> Vec<LifecycleEvent> {
        std::mem::take(&mut self.lifecycle_log)
    }

    pub fn clear_lifecycle_events(&mut self) {
        self.lifecycle_log.clear();
        self.next_lifecycle_seq = 0;
    }

    pub fn reset_pie_transient_state(&mut self) {
        self.query_cache.reset_pie_state();
        self.clear_lifecycle_events();
    }

    #[must_use]
    pub const fn raw(&self) -> &hecs::World {
        &self.inner
    }

    #[must_use]
    pub fn raw_mut(&mut self) -> &mut hecs::World {
        self.bump_structural_epoch();
        &mut self.inner
    }

    pub fn spawn(&mut self, components: impl DynamicBundle) -> Entity {
        let entity = self.inner.spawn(components);
        self.bump_structural_epoch();
        self.emit_lifecycle(
            entity,
            LifecycleEventKind::Spawned,
            None,
            Some(HookTarget::Spawn),
        );
        entity
    }

    pub fn spawn_batch<I>(&mut self, iter: I) -> Vec<Entity>
    where
        I: IntoIterator,
        I::Item: Bundle + 'static,
    {
        let entities: Vec<Entity> = self.inner.spawn_batch(iter).collect();
        if !entities.is_empty() {
            self.bump_structural_epoch();
            if self.lifecycle_log_enabled || !self.hooks.is_empty() {
                let mut sorted = entities.clone();
                sorted.sort_unstable_by_key(|e| e.to_bits().get());
                for entity in sorted {
                    self.emit_lifecycle(
                        entity,
                        LifecycleEventKind::Spawned,
                        None,
                        Some(HookTarget::Spawn),
                    );
                }
            }
        }
        entities
    }

    pub fn spawn_empty(&mut self) -> Entity {
        let entity = self.inner.spawn(());
        self.bump_structural_epoch();
        self.emit_lifecycle(
            entity,
            LifecycleEventKind::Spawned,
            None,
            Some(HookTarget::Spawn),
        );
        entity
    }

    pub fn despawn(&mut self, entity: Entity) -> Result<(), EcsError> {
        self.inner
            .despawn(entity)
            .map_err(|_| EcsError::NoSuchEntity(entity))?;
        self.bump_structural_epoch();
        self.emit_lifecycle(
            entity,
            LifecycleEventKind::Despawned,
            None,
            Some(HookTarget::Despawn),
        );
        Ok(())
    }

    #[must_use]
    pub fn is_alive(&self, entity: Entity) -> bool {
        self.inner.contains(entity)
    }

    #[must_use]
    pub fn contains(&self, entity: Entity) -> bool {
        self.inner.contains(entity)
    }

    #[must_use]
    pub fn alive_count(&self) -> usize {
        self.inner.len() as usize
    }

    #[must_use]
    pub fn len(&self) -> u32 {
        self.inner.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    pub fn clear(&mut self) {
        let need_notify = self.lifecycle_log_enabled || !self.hooks.is_empty();
        let previous = if need_notify {
            self.entities_sorted()
        } else {
            Vec::new()
        };
        self.inner.clear();
        self.bump_structural_epoch();
        for entity in previous {
            self.emit_lifecycle(
                entity,
                LifecycleEventKind::Despawned,
                None,
                Some(HookTarget::Despawn),
            );
        }
    }

    pub fn insert(
        &mut self,
        entity: Entity,
        components: impl DynamicBundle,
    ) -> Result<(), EcsError> {
        self.inner
            .insert(entity, components)
            .map_err(|_| EcsError::NoSuchEntity(entity))?;
        self.bump_structural_epoch();
        self.emit_lifecycle(entity, LifecycleEventKind::BundleInserted, None, None);
        Ok(())
    }

    pub fn insert_one<T: Component>(
        &mut self,
        entity: Entity,
        component: T,
    ) -> Result<(), EcsError> {
        self.inner
            .insert_one(entity, component)
            .map_err(|_| EcsError::NoSuchEntity(entity))?;
        self.bump_structural_epoch();
        let ty = TypeId::of::<T>();
        self.emit_lifecycle(
            entity,
            LifecycleEventKind::ComponentInserted,
            Some(ty),
            Some(HookTarget::ComponentInsert(ty)),
        );
        Ok(())
    }

    pub fn remove<T: Bundle + 'static>(&mut self, entity: Entity) -> Result<T, EcsError> {
        let removed = self
            .inner
            .remove::<T>(entity)
            .map_err(|err| EcsError::from_component_error(entity, err))?;
        self.bump_structural_epoch();
        self.emit_lifecycle(entity, LifecycleEventKind::BundleRemoved, None, None);
        Ok(removed)
    }

    pub fn remove_one<T: Component>(&mut self, entity: Entity) -> Result<T, EcsError> {
        let removed = self
            .inner
            .remove_one::<T>(entity)
            .map_err(|err| EcsError::from_component_error(entity, err))?;
        self.bump_structural_epoch();
        let ty = TypeId::of::<T>();
        self.emit_lifecycle(
            entity,
            LifecycleEventKind::ComponentRemoved,
            Some(ty),
            Some(HookTarget::ComponentRemove(ty)),
        );
        Ok(removed)
    }

    pub fn get<T: Component>(&self, entity: Entity) -> Result<Ref<'_, T>, EcsError> {
        self.inner
            .get::<&T>(entity)
            .map_err(|err| EcsError::from_component_error(entity, err))
    }

    pub fn get_mut<T: Component>(&self, entity: Entity) -> Result<RefMut<'_, T>, EcsError> {
        self.inner
            .get::<&mut T>(entity)
            .map_err(|err| EcsError::from_component_error(entity, err))
    }

    #[must_use]
    pub fn query<Q: Query>(&self) -> QueryBorrow<'_, Q> {
        self.inner.query::<Q>()
    }

    #[must_use]
    pub fn query_mut<Q: Query>(&mut self) -> QueryMut<'_, Q> {
        self.inner.query_mut::<Q>()
    }

    #[must_use]
    pub fn query_one<Q: Query>(&self, entity: Entity) -> QueryOne<'_, Q> {
        self.inner.query_one::<Q>(entity)
    }

    pub fn query_one_mut<Q: Query>(
        &mut self,
        entity: Entity,
    ) -> Result<Q::Item<'_>, QueryOneError> {
        self.inner.query_one_mut::<Q>(entity)
    }

    pub fn apply_commands(&mut self, commands: &mut CommandBuffer) {
        let need_notify = self.lifecycle_log_enabled || !self.hooks.is_empty();
        if !need_notify {
            commands.run_on(&mut self.inner);
            self.bump_structural_epoch();
            return;
        }

        let before: BTreeSet<u64> = self
            .inner
            .iter()
            .map(|entry| entry.entity().to_bits().get())
            .collect();
        commands.run_on(&mut self.inner);
        self.bump_structural_epoch();
        let after: BTreeSet<u64> = self
            .inner
            .iter()
            .map(|entry| entry.entity().to_bits().get())
            .collect();

        for &bits in after.difference(&before) {
            if let Some(entity) = Entity::from_bits(bits) {
                self.emit_lifecycle(
                    entity,
                    LifecycleEventKind::Spawned,
                    None,
                    Some(HookTarget::Spawn),
                );
            }
        }
        for &bits in before.difference(&after) {
            if let Some(entity) = Entity::from_bits(bits) {
                self.emit_lifecycle(
                    entity,
                    LifecycleEventKind::Despawned,
                    None,
                    Some(HookTarget::Despawn),
                );
            }
        }
    }

    pub fn flush_command_queue(
        &mut self,
        queue: &mut crate::commands::WorldCommandQueue,
    ) -> crate::commands::CommandFlushReport {
        queue.flush(self)
    }

    #[must_use]
    pub fn entities_sorted(&self) -> Vec<Entity> {
        let mut list: Vec<Entity> = self.inner.iter().map(|entry| entry.entity()).collect();
        list.sort_unstable_by_key(|e| e.to_bits().get());
        list
    }

    #[must_use]
    pub fn query_entities_sorted<Q: Query>(&self) -> Vec<Entity> {
        let mut list: Vec<Entity> = self
            .inner
            .query::<(Entity, Q)>()
            .iter()
            .map(|(e, _)| e)
            .collect();
        list.sort_unstable_by_key(|e| e.to_bits().get());
        list
    }

    pub fn query_entities_cached<Q: Query + 'static>(&mut self) -> &[Entity] {
        self.query_cache
            .query_entities_sorted_raw::<Q>(&self.inner, self.structural_epoch)
    }

    pub fn for_each_deterministic<T: Component>(&self, mut f: impl FnMut(Entity, &T)) {
        let entities = self.query_entities_sorted::<&T>();
        for entity in entities {
            if let Ok(comp) = self.inner.get::<&T>(entity) {
                f(entity, &comp);
            }
        }
    }

    pub fn for_each_deterministic_mut<T: Component>(&mut self, mut f: impl FnMut(Entity, &mut T)) {
        let entities = self.query_entities_sorted::<&T>();
        for entity in entities {
            if let Ok(mut comp) = self.inner.get::<&mut T>(entity) {
                f(entity, &mut comp);
            }
        }
    }

    pub fn for_each_cached<T: Component>(&mut self, mut f: impl FnMut(Entity, &T)) {
        let entities = self
            .query_cache
            .query_entities_sorted_raw::<&T>(&self.inner, self.structural_epoch);
        for &entity in entities {
            if let Ok(comp) = self.inner.get::<&T>(entity) {
                f(entity, &comp);
            }
        }
    }

    pub fn for_each_cached_mut<T: Component>(&mut self, mut f: impl FnMut(Entity, &mut T)) {
        let entities = self
            .query_cache
            .query_entities_sorted_raw::<&T>(&self.inner, self.structural_epoch);
        for &entity in entities {
            if let Ok(mut comp) = self.inner.get::<&mut T>(entity) {
                f(entity, &mut comp);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::{CommandBuffer, LifecycleEventKind, QueryCache, World};
    use crate::pie::PieParticipant;

    #[test]
    fn world_supports_hecs_lifecycle_and_deterministic_iteration() {
        let mut world = World::new();
        let e1 = world.spawn((10_u32, "a"));
        let e2 = world.spawn((20_u32, "b"));
        let e3 = world.spawn((30_u32,));

        assert_eq!(world.alive_count(), 3);
        assert!(world.is_alive(e1));
        assert_eq!(*world.get::<u32>(e2).expect("e2 u32"), 20);

        let mut cmd = CommandBuffer::new();
        cmd.despawn(e2);
        cmd.insert_one(e3, "c");
        world.apply_commands(&mut cmd);

        assert!(!world.is_alive(e2));
        assert_eq!(world.alive_count(), 2);
        assert_eq!(*world.get::<&str>(e3).expect("e3 str"), "c");

        let mut visited = Vec::new();
        world.for_each_deterministic::<u32>(|entity, val| {
            visited.push((entity, *val));
        });
        assert_eq!(visited, vec![(e1, 10), (e3, 30)]);
    }

    #[test]
    fn lifecycle_hooks_fire_in_deterministic_order_and_log_records_events() {
        let mut world = World::new();
        world.set_lifecycle_log_enabled(true);

        let trace = Arc::new(Mutex::new(Vec::<(&'static str, u64)>::new()));
        let t1 = Arc::clone(&trace);
        let h_late = world.register_on_spawn(10, move |e| {
            t1.lock()
                .expect("lock")
                .push(("spawn_late", e.to_bits().get()));
        });
        let t2 = Arc::clone(&trace);
        let _h_early = world.register_on_spawn(-5, move |e| {
            t2.lock()
                .expect("lock")
                .push(("spawn_early", e.to_bits().get()));
        });
        let t3 = Arc::clone(&trace);
        let _h_ins = world.register_on_component_insert::<u32, _>(0, move |e| {
            t3.lock()
                .expect("lock")
                .push(("insert_u32", e.to_bits().get()));
        });
        let t4 = Arc::clone(&trace);
        let _h_rem = world.register_on_component_remove::<u32, _>(0, move |e| {
            t4.lock()
                .expect("lock")
                .push(("remove_u32", e.to_bits().get()));
        });
        let t5 = Arc::clone(&trace);
        let _h_despawn = world.register_on_despawn(0, move |e| {
            t5.lock()
                .expect("lock")
                .push(("despawn", e.to_bits().get()));
        });

        let e1 = world.spawn_empty();
        world.insert_one(e1, 42_u32).expect("insert u32");
        let removed = world.remove_one::<u32>(e1).expect("remove u32");
        assert_eq!(removed, 42);
        assert!(world.unregister_hook(h_late));
        world.despawn(e1).expect("despawn e1");

        let recorded = trace.lock().expect("lock").clone();
        let bits = e1.to_bits().get();
        assert_eq!(
            recorded,
            vec![
                ("spawn_early", bits),
                ("spawn_late", bits),
                ("insert_u32", bits),
                ("remove_u32", bits),
                ("despawn", bits),
            ]
        );

        let events = world.drain_lifecycle_events();
        assert_eq!(events.len(), 4);
        assert_eq!(events[0].kind, LifecycleEventKind::Spawned);
        assert_eq!(events[1].kind, LifecycleEventKind::ComponentInserted);
        assert_eq!(events[2].kind, LifecycleEventKind::ComponentRemoved);
        assert_eq!(events[3].kind, LifecycleEventKind::Despawned);
    }

    #[test]
    fn query_cache_tracks_hits_invalidations_and_pie_roundtrip() {
        let mut world = World::new();
        let e1 = world.spawn((1_u32,));
        let e2 = world.spawn((2_u32,));

        let mut cache = QueryCache::new();
        assert_eq!(cache.query_entities_sorted::<&u32>(&world), &[e1, e2]);
        assert_eq!(cache.stats().misses, 1);
        assert_eq!(cache.stats().hits, 0);

        assert_eq!(cache.query_entities_sorted::<&u32>(&world), &[e1, e2]);
        assert_eq!(cache.stats().hits, 1);

        let baseline = cache.state_hash();
        cache.capture_pie_snapshot();

        let e3 = world.spawn((3_u32,));
        assert_eq!(cache.query_entities_sorted::<&u32>(&world), &[e1, e2, e3]);
        assert_eq!(cache.stats().misses, 2);
        assert_ne!(cache.state_hash(), baseline);

        cache.reset_pie_state();
        assert!(cache.is_empty());
        cache.restore_pie_snapshot();
        assert_eq!(cache.state_hash(), baseline);
    }

    #[test]
    fn query_cache_reuses_entry_and_for_each_cached_matches_deterministic() {
        let mut world = World::new();
        let mut spawned = Vec::new();
        for i in 0..64_u32 {
            spawned.push(world.spawn((i,)));
        }

        let mut cache = QueryCache::new();
        assert_eq!(cache.query_entities_sorted::<&u32>(&world).len(), 64);
        assert!(cache.invalidate::<&u32>());
        // Repeated invalidation on already-dirty entry must be idempotent.
        assert!(cache.invalidate::<&u32>());
        assert_eq!(cache.stats().invalidations, 1);

        let extra = world.spawn((64_u32,));
        spawned.push(extra);
        assert_eq!(cache.query_entities_sorted::<&u32>(&world).len(), 65);
        assert_eq!(cache.stats().misses, 2);
        assert_eq!(cache.query_entities_sorted::<&u32>(&world).len(), 65);
        assert_eq!(cache.stats().hits, 1);

        let mut det = Vec::new();
        world.for_each_deterministic::<u32>(|e, &v| det.push((e, v)));
        let mut cached = Vec::new();
        world.for_each_cached::<u32>(|e, &v| cached.push((e, v)));
        assert_eq!(det, cached);
    }
}

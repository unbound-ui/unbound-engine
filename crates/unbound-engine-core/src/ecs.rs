//! 基于 `hecs 0.11.x` 的薄型确定性 ECS 运行时封装、生命周期钩子与确定性查询缓存。

use std::any::{TypeId, type_name};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

pub use hecs::{
    Bundle, CommandBuffer, Component, ComponentError, DynamicBundle, Entity, NoSuchEntity, Query,
    QueryBorrow, QueryMut, QueryOne, QueryOneError, Ref, RefMut, With, Without,
};

use crate::hash::Blake3Hasher;
use crate::pie::PieParticipant;

/// ECS 操作错误类型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EcsError {
    /// 目标实体不存在或已销毁。
    NoSuchEntity(Entity),
    /// 目标实体缺少所请求的组件。
    MissingComponent {
        /// 目标实体句柄。
        entity: Entity,
        /// 缺失组件的类型名称。
        component: String,
    },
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

/// 确定性 ECS 生命周期钩子注册句柄（按注册先后单调递增）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LifecycleHookId(u64);

impl LifecycleHookId {
    /// 返回底层单调递增序号。
    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

/// ECS 实体与组件生命周期事件类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LifecycleEventKind {
    /// 实体已生成。
    Spawned,
    /// 实体已销毁。
    Despawned,
    /// 实体写入单个组件（新增或覆写）。
    ComponentInserted,
    /// 实体批量写入组件束。
    BundleInserted,
    /// 实体移除单个组件。
    ComponentRemoved,
    /// 实体批量移除组件束。
    BundleRemoved,
}

/// 单条确定性 ECS 生命周期事件记录。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LifecycleEvent {
    /// 全局单调递增的事件序号（用于严格验证确定性因果顺序）。
    pub sequence: u64,
    /// 触发事件的实体句柄。
    pub entity: Entity,
    /// 生命周期事件类别。
    pub kind: LifecycleEventKind,
    /// 涉及的组件类型标识（仅单组件增删事件携带）。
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

/// 确定性查询缓存键（按规范类型名与 `TypeId` 双重排序，零哈希随机性）。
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
    /// 为查询类型 `Q` 生成确定性缓存键。
    #[must_use]
    pub fn of<Q: 'static>() -> Self {
        Self {
            type_name: type_name::<Q>(),
            type_id: TypeId::of::<Q>(),
        }
    }

    /// 返回查询类型的静态名称。
    #[must_use]
    pub const fn type_name(self) -> &'static str {
        self.type_name
    }
}

/// 确定性查询缓存命中与失效统计。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct QueryCacheStats {
    /// 缓存命中次数。
    pub hits: u64,
    /// 缓存未命中并重建排序列表的次数。
    pub misses: u64,
    /// 主动标记失效的缓存项累计次数。
    pub invalidations: u64,
    /// 当前驻留的缓存查询项数量。
    pub entry_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CachedQueryEntry {
    epoch: u64,
    entities: Vec<Entity>,
}

#[derive(Debug, Clone)]
struct QueryCacheSnapshot {
    entries: BTreeMap<QueryCacheKey, CachedQueryEntry>,
    dirty_keys: BTreeSet<QueryCacheKey>,
    stats: QueryCacheStats,
}

/// 基于 `BTreeMap` 与 `BTreeSet` 的确定性 ECS 查询缓存（零哈希表、支持 PIE 零残留复位）。
///
/// 结合 [`World::structural_epoch`] 自动检测结构变更：当实体生成、销毁或组件增删未发生时，
/// 重复查询直接返回已按 `Entity::to_bits()` 升序排列的只读切片，避免每帧重复收集与排序。
#[derive(Default)]
pub struct QueryCache {
    entries: BTreeMap<QueryCacheKey, CachedQueryEntry>,
    dirty_keys: BTreeSet<QueryCacheKey>,
    stats: QueryCacheStats,
    pie_snapshot: Option<QueryCacheSnapshot>,
}

impl fmt::Debug for QueryCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QueryCache")
            .field("entry_count", &self.entries.len())
            .field("dirty_count", &self.dirty_keys.len())
            .field("stats", &self.stats)
            .finish()
    }
}

impl QueryCache {
    /// 创建空确定性查询缓存。
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            dirty_keys: BTreeSet::new(),
            stats: QueryCacheStats {
                hits: 0,
                misses: 0,
                invalidations: 0,
                entry_count: 0,
            },
            pie_snapshot: None,
        }
    }

    /// 返回满足查询 `Q` 且按 `Entity::to_bits()` 升序排列的实体切片（结构纪元未变时零重算命中）。
    pub fn query_entities_sorted<Q: Query + 'static>(&mut self, world: &World) -> &[Entity] {
        self.query_entities_sorted_raw::<Q>(&world.inner, world.structural_epoch)
    }

    fn query_entities_sorted_raw<Q: Query + 'static>(
        &mut self,
        raw: &hecs::World,
        structural_epoch: u64,
    ) -> &[Entity] {
        let key = QueryCacheKey::of::<Q>();
        let is_hit = !self.dirty_keys.contains(&key)
            && self
                .entries
                .get(&key)
                .is_some_and(|entry| entry.epoch == structural_epoch);

        if is_hit {
            self.stats.hits = self.stats.hits.saturating_add(1);
        } else {
            self.stats.misses = self.stats.misses.saturating_add(1);
            self.dirty_keys.remove(&key);
            let mut list: Vec<Entity> = raw.query::<(Entity, Q)>().iter().map(|(e, _)| e).collect();
            list.sort_unstable_by_key(|e| e.to_bits().get());
            self.entries.insert(
                key,
                CachedQueryEntry {
                    epoch: structural_epoch,
                    entities: list,
                },
            );
            self.stats.entry_count = self.entries.len();
        }

        self.entries
            .get(&key)
            .map_or(&[], |entry| entry.entities.as_slice())
    }

    /// 主动将指定查询类型 `Q` 标记为失效，下次查询时将重新构建。
    pub fn invalidate<Q: 'static>(&mut self) -> bool {
        let key = QueryCacheKey::of::<Q>();
        if self.entries.contains_key(&key) {
            if self.dirty_keys.insert(key) {
                self.stats.invalidations = self.stats.invalidations.saturating_add(1);
            }
            true
        } else {
            false
        }
    }

    /// 将当前全部驻留缓存项标记为失效。
    pub fn invalidate_all(&mut self) {
        for &key in self.entries.keys() {
            if self.dirty_keys.insert(key) {
                self.stats.invalidations = self.stats.invalidations.saturating_add(1);
            }
        }
    }

    /// 清空全部缓存条目与失效标记（保留历史统计，重置 `entry_count = 0`）。
    pub fn clear(&mut self) {
        self.entries.clear();
        self.dirty_keys.clear();
        self.stats.entry_count = 0;
    }

    /// 重置命中、未命中与失效统计计数。
    pub fn reset_stats(&mut self) {
        self.stats.hits = 0;
        self.stats.misses = 0;
        self.stats.invalidations = 0;
        self.stats.entry_count = self.entries.len();
    }

    /// 返回当前缓存统计摘要。
    #[must_use]
    pub const fn stats(&self) -> QueryCacheStats {
        self.stats
    }

    /// 返回当前驻留的缓存查询项数量。
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// 判断缓存是否为空。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// 计算确定性缓存状态 `BLAKE3` 哈希（按 `BTreeMap`/`BTreeSet` 严格规范序汇总）。
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_u64(self.stats.hits);
        hasher.write_u64(self.stats.misses);
        hasher.write_u64(self.stats.invalidations);
        hasher.write_u64(self.stats.entry_count as u64);

        hasher.write_u64(self.dirty_keys.len() as u64);
        for key in &self.dirty_keys {
            hasher.write_u64(key.type_name.len() as u64);
            hasher.write_bytes(key.type_name.as_bytes());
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
            dirty_keys: self.dirty_keys.clone(),
            stats: self.stats,
        });
    }

    fn reset_pie_state(&mut self) {
        self.entries.clear();
        self.dirty_keys.clear();
        self.stats = QueryCacheStats::default();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.entries = saved.entries;
            self.dirty_keys = saved.dirty_keys;
            self.stats = saved.stats;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

/// 围绕 `hecs::World` 构建的薄型纯 Rust 确定性 ECS 世界。
///
/// 保持 `hecs` 零反射高性能存储的同时，提供按 `Entity::to_bits()` 升序排列的确定性遍历原语、
/// 确定性生命周期钩子（`BTreeMap` 有序派发）、内置 `QueryCache`、延迟命令提交以及统一错误处理，
/// 确保纯 CPU 无头仿真跨平台逐字节可复现。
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
    /// 创建空 ECS 世界。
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

    /// 返回当前结构变更纪元（任何实体生成、销毁或组件增删都会单调递增）。
    #[must_use]
    pub const fn structural_epoch(&self) -> u64 {
        self.structural_epoch
    }

    /// 返回内置确定性查询缓存的只读引用。
    #[must_use]
    pub const fn query_cache(&self) -> &QueryCache {
        &self.query_cache
    }

    /// 返回内置确定性查询缓存的可变引用。
    #[must_use]
    pub fn query_cache_mut(&mut self) -> &mut QueryCache {
        &mut self.query_cache
    }

    /// 主动将内置查询缓存的全部条目标记为失效。
    pub fn invalidate_query_cache(&mut self) {
        self.query_cache.invalidate_all();
    }

    /// 注册实体生成钩子（按 `(order, hook_id)` 升序确定性执行）。
    pub fn register_on_spawn<F>(&mut self, order: i32, hook: F) -> LifecycleHookId
    where
        F: FnMut(Entity) + Send + Sync + 'static,
    {
        self.register_hook_internal(order, HookTarget::Spawn, Box::new(hook))
    }

    /// 注册实体销毁钩子（按 `(order, hook_id)` 升序确定性执行）。
    pub fn register_on_despawn<F>(&mut self, order: i32, hook: F) -> LifecycleHookId
    where
        F: FnMut(Entity) + Send + Sync + 'static,
    {
        self.register_hook_internal(order, HookTarget::Despawn, Box::new(hook))
    }

    /// 注册指定组件 `T` 写入钩子（`insert_one::<T>` 触发，按 `(order, hook_id)` 升序执行）。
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

    /// 注册指定组件 `T` 移除钩子（`remove_one::<T>` 触发，按 `(order, hook_id)` 升序执行）。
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

    /// 注销指定生命周期钩子；若句柄存在则返回 `true`。
    pub fn unregister_hook(&mut self, id: LifecycleHookId) -> bool {
        if let Some(order) = self.hook_index.remove(&id) {
            self.hooks.remove(&(order, id)).is_some()
        } else {
            false
        }
    }

    /// 清空全部已注册生命周期钩子。
    pub fn clear_hooks(&mut self) {
        self.hooks.clear();
        self.hook_index.clear();
    }

    /// 返回当前已注册生命周期钩子总数。
    #[must_use]
    pub fn hook_count(&self) -> usize {
        self.hooks.len()
    }

    /// 启用或停用确定性生命周期事件日志采集（默认关闭以保持零额外开销）。
    pub fn set_lifecycle_log_enabled(&mut self, enabled: bool) {
        self.lifecycle_log_enabled = enabled;
    }

    /// 返回生命周期事件日志是否处于启用状态。
    #[must_use]
    pub const fn is_lifecycle_log_enabled(&self) -> bool {
        self.lifecycle_log_enabled
    }

    /// 查看当前已记录但尚未消费的生命周期事件切片。
    #[must_use]
    pub fn lifecycle_events(&self) -> &[LifecycleEvent] {
        &self.lifecycle_log
    }

    /// 消费并清空当前生命周期事件日志。
    pub fn drain_lifecycle_events(&mut self) -> Vec<LifecycleEvent> {
        std::mem::take(&mut self.lifecycle_log)
    }

    /// 清空生命周期事件日志并归零事件序号。
    pub fn clear_lifecycle_events(&mut self) {
        self.lifecycle_log.clear();
        self.next_lifecycle_seq = 0;
    }

    /// 复位世界中的瞬态查询缓存与生命周期日志（供 PIE 退出回滚零残留调用）。
    pub fn reset_pie_transient_state(&mut self) {
        self.query_cache.reset_pie_state();
        self.clear_lifecycle_events();
    }

    /// 返回底层 `hecs::World` 只读引用（便于高级查询互操作）。
    #[must_use]
    pub const fn raw(&self) -> &hecs::World {
        &self.inner
    }

    /// 返回底层 `hecs::World` 可变引用（保守递增结构变更纪元以防查询缓存陈旧）。
    #[must_use]
    pub fn raw_mut(&mut self) -> &mut hecs::World {
        self.bump_structural_epoch();
        &mut self.inner
    }

    /// 生成携带初始组件束的新实体。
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

    /// 批量生成携带同类组件束的实体，按确定性顺序触发生成钩子并返回实体列表。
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

    /// 生成不携带任何组件的空实体。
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

    /// 销毁指定实体及其全部组件。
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

    /// 判断实体当前是否仍存活。
    #[must_use]
    pub fn is_alive(&self, entity: Entity) -> bool {
        self.inner.contains(entity)
    }

    /// 判断实体当前是否存在于世界中（[`Self::is_alive`] 的语义别名）。
    #[must_use]
    pub fn contains(&self, entity: Entity) -> bool {
        self.inner.contains(entity)
    }

    /// 返回当前存活实体总数。
    #[must_use]
    pub fn alive_count(&self) -> usize {
        self.inner.len() as usize
    }

    /// 返回当前存活实体总数（`u32`）。
    #[must_use]
    pub fn len(&self) -> u32 {
        self.inner.len()
    }

    /// 判断世界是否为空。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// 清空全部实体与组件（若注册了销毁钩子或启用了日志，则按 `Entity::to_bits()` 升序确定性派发）。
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

    /// 为已存在实体批量写入组件束。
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

    /// 为已存在实体写入单个组件。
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

    /// 从实体移除并返回一个组件束。
    pub fn remove<T: Bundle + 'static>(&mut self, entity: Entity) -> Result<T, EcsError> {
        let removed = self
            .inner
            .remove::<T>(entity)
            .map_err(|err| EcsError::from_component_error(entity, err))?;
        self.bump_structural_epoch();
        self.emit_lifecycle(entity, LifecycleEventKind::BundleRemoved, None, None);
        Ok(removed)
    }

    /// 从实体移除并返回单个组件。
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

    /// 只读借用指定实体的单个组件。
    pub fn get<T: Component>(&self, entity: Entity) -> Result<Ref<'_, T>, EcsError> {
        self.inner
            .get::<&T>(entity)
            .map_err(|err| EcsError::from_component_error(entity, err))
    }

    /// 可变借用指定实体的单个组件。
    pub fn get_mut<T: Component>(&self, entity: Entity) -> Result<RefMut<'_, T>, EcsError> {
        self.inner
            .get::<&mut T>(entity)
            .map_err(|err| EcsError::from_component_error(entity, err))
    }

    /// 发起只读组件查询。
    #[must_use]
    pub fn query<Q: Query>(&self) -> QueryBorrow<'_, Q> {
        self.inner.query::<Q>()
    }

    /// 发起独占可变组件查询（免运行时借用检查）。
    #[must_use]
    pub fn query_mut<Q: Query>(&mut self) -> QueryMut<'_, Q> {
        self.inner.query_mut::<Q>()
    }

    /// 查询单个实体的组件组合。
    #[must_use]
    pub fn query_one<Q: Query>(&self, entity: Entity) -> QueryOne<'_, Q> {
        self.inner.query_one::<Q>(entity)
    }

    /// 独占可变查询单个实体的组件组合。
    pub fn query_one_mut<Q: Query>(
        &mut self,
        entity: Entity,
    ) -> Result<Q::Item<'_>, QueryOneError> {
        self.inner.query_one_mut::<Q>(entity)
    }

    /// 执行延迟命令缓冲区中的所有结构变更（生成/销毁/增删组件）。
    ///
    /// 若注册了生命周期钩子或启用了事件日志，将基于 `BTreeSet` 确定性差集按升序派发新增与销毁通知。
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

    /// 按提交序列号顺序执行确定性延迟命令队列 [`crate::commands::WorldCommandQueue`] 中的全部结构变更。
    pub fn flush_command_queue(
        &mut self,
        queue: &mut crate::commands::WorldCommandQueue,
    ) -> crate::commands::CommandFlushReport {
        queue.flush(self)
    }

    /// 按 `Entity::to_bits()` 升序返回全部存活实体，彻底消除 Archetype 存储顺序差异。
    #[must_use]
    pub fn entities_sorted(&self) -> Vec<Entity> {
        let mut list: Vec<Entity> = self.inner.iter().map(|entry| entry.entity()).collect();
        list.sort_unstable_by_key(|e| e.to_bits().get());
        list
    }

    /// 按 `Entity::to_bits()` 升序返回满足查询 `Q` 的全部实体列表。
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

    /// 通过内置确定性 [`QueryCache`] 返回按 `Entity::to_bits()` 升序排列的实体切片。
    ///
    /// 在结构纪元未变更期间重复调用可零分配直接命中缓存。
    pub fn query_entities_cached<Q: Query + 'static>(&mut self) -> &[Entity] {
        self.query_cache
            .query_entities_sorted_raw::<Q>(&self.inner, self.structural_epoch)
    }

    /// 按确定性实体升序只读遍历持有组件 `T` 的实体。
    pub fn for_each_deterministic<T: Component>(&self, mut f: impl FnMut(Entity, &T)) {
        let entities = self.query_entities_sorted::<&T>();
        for entity in entities {
            if let Ok(comp) = self.inner.get::<&T>(entity) {
                f(entity, &comp);
            }
        }
    }

    /// 按确定性实体升序可变遍历持有组件 `T` 的实体。
    pub fn for_each_deterministic_mut<T: Component>(&mut self, mut f: impl FnMut(Entity, &mut T)) {
        let entities = self.query_entities_sorted::<&T>();
        for entity in entities {
            if let Ok(mut comp) = self.inner.get::<&mut T>(entity) {
                f(entity, &mut comp);
            }
        }
    }

    /// 借助内置确定性 [`QueryCache`] 按实体升序可变遍历持有组件 `T` 的实体（稳态零重排序）。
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
}

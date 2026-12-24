//! 基于 `hecs 0.11.x` 的薄型确定性 ECS 运行时封装。

use std::fmt;

pub use hecs::{
    Bundle, CommandBuffer, Component, ComponentError, DynamicBundle, Entity, NoSuchEntity, Query,
    QueryBorrow, QueryMut, QueryOne, QueryOneError, Ref, RefMut, With, Without,
};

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

/// 围绕 `hecs::World` 构建的薄型纯 Rust 确定性 ECS 世界。
///
/// 保持 `hecs` 零反射高性能存储的同时，提供按 `Entity::to_bits()` 升序排列的确定性遍历原语、
/// 延迟命令提交以及统一错误处理，确保纯 CPU 无头仿真跨平台逐字节可复现。
#[derive(Default)]
pub struct World {
    inner: hecs::World,
}

impl fmt::Debug for World {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("World")
            .field("alive_count", &self.inner.len())
            .finish()
    }
}

impl World {
    /// 创建空 ECS 世界。
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: hecs::World::new(),
        }
    }

    /// 返回底层 `hecs::World` 只读引用（便于高级查询互操作）。
    #[must_use]
    pub const fn raw(&self) -> &hecs::World {
        &self.inner
    }

    /// 返回底层 `hecs::World` 可变引用。
    #[must_use]
    pub fn raw_mut(&mut self) -> &mut hecs::World {
        &mut self.inner
    }

    /// 生成携带初始组件束的新实体。
    pub fn spawn(&mut self, components: impl DynamicBundle) -> Entity {
        self.inner.spawn(components)
    }

    /// 生成不携带任何组件的空实体。
    pub fn spawn_empty(&mut self) -> Entity {
        self.inner.spawn(())
    }

    /// 销毁指定实体及其全部组件。
    pub fn despawn(&mut self, entity: Entity) -> Result<(), EcsError> {
        self.inner
            .despawn(entity)
            .map_err(|_| EcsError::NoSuchEntity(entity))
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

    /// 清空全部实体与组件。
    pub fn clear(&mut self) {
        self.inner.clear();
    }

    /// 为已存在实体批量写入组件束。
    pub fn insert(
        &mut self,
        entity: Entity,
        components: impl DynamicBundle,
    ) -> Result<(), EcsError> {
        self.inner
            .insert(entity, components)
            .map_err(|_| EcsError::NoSuchEntity(entity))
    }

    /// 为已存在实体写入单个组件。
    pub fn insert_one<T: Component>(
        &mut self,
        entity: Entity,
        component: T,
    ) -> Result<(), EcsError> {
        self.inner
            .insert_one(entity, component)
            .map_err(|_| EcsError::NoSuchEntity(entity))
    }

    /// 从实体移除并返回一个组件束。
    pub fn remove<T: Bundle + 'static>(&mut self, entity: Entity) -> Result<T, EcsError> {
        self.inner
            .remove::<T>(entity)
            .map_err(|err| EcsError::from_component_error(entity, err))
    }

    /// 从实体移除并返回单个组件。
    pub fn remove_one<T: Component>(&mut self, entity: Entity) -> Result<T, EcsError> {
        self.inner
            .remove_one::<T>(entity)
            .map_err(|err| EcsError::from_component_error(entity, err))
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
    pub fn apply_commands(&mut self, commands: &mut CommandBuffer) {
        commands.run_on(&mut self.inner);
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
}

#[cfg(test)]
mod tests {
    use super::{CommandBuffer, World};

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
}

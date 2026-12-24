//! 类型安全单线程/线程安全全局资源容器（零 `HashMap`，基于 `BTreeMap<TypeId, ...>`）。

use std::any::{Any, TypeId};
use std::collections::BTreeMap;

/// 按类型索引的引擎全局资源容器。
///
/// 内部使用 `BTreeMap<TypeId, Box<dyn Any + Send + Sync>>` 存储，确保零 `HashMap` 迭代，
/// 供 `EngineApp` 与各 L1 子系统存放单例配置、时钟、输入快照或只读索引。
#[derive(Default)]
pub struct Resources {
    entries: BTreeMap<TypeId, Box<dyn Any + Send + Sync>>,
}

impl std::fmt::Debug for Resources {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Resources")
            .field("count", &self.entries.len())
            .finish()
    }
}

impl Resources {
    /// 创建空资源容器。
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    /// 写入或替换指定类型的资源，返回被替换的旧资源（若有）。
    pub fn insert<T: Send + Sync + 'static>(&mut self, resource: T) -> Option<T> {
        let prev = self.entries.insert(TypeId::of::<T>(), Box::new(resource));
        prev.and_then(|boxed| boxed.downcast::<T>().ok().map(|b| *b))
    }

    /// 获取指定类型资源的只读引用。
    #[must_use]
    pub fn get<T: 'static>(&self) -> Option<&T> {
        self.entries
            .get(&TypeId::of::<T>())
            .and_then(|boxed| boxed.downcast_ref::<T>())
    }

    /// 获取指定类型资源的可变引用。
    #[must_use]
    pub fn get_mut<T: 'static>(&mut self) -> Option<&mut T> {
        self.entries
            .get_mut(&TypeId::of::<T>())
            .and_then(|boxed| boxed.downcast_mut::<T>())
    }

    /// 若资源已存在则返回可变引用，否则调用闭包构造并插入后返回可变引用。
    pub fn get_or_insert_with<T: Send + Sync + 'static>(
        &mut self,
        create: impl FnOnce() -> T,
    ) -> &mut T {
        let entry = self
            .entries
            .entry(TypeId::of::<T>())
            .or_insert_with(|| Box::new(create()));
        entry
            .downcast_mut::<T>()
            .unwrap_or_else(|| unreachable!("resource type mismatch for exact TypeId key"))
    }

    /// 若资源已存在则返回可变引用，否则插入其默认值。
    pub fn get_or_insert_default<T: Default + Send + Sync + 'static>(&mut self) -> &mut T {
        self.get_or_insert_with(T::default)
    }

    /// 移除并返回指定类型的资源。
    pub fn remove<T: 'static>(&mut self) -> Option<T> {
        self.entries
            .remove(&TypeId::of::<T>())
            .and_then(|boxed| boxed.downcast::<T>().ok().map(|b| *b))
    }

    /// 判断容器中是否包含指定类型的资源。
    #[must_use]
    pub fn contains<T: 'static>(&self) -> bool {
        self.entries.contains_key(&TypeId::of::<T>())
    }

    /// 返回当前已注册的资源数量。
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// 判断资源容器是否为空。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// 清空全部资源。
    pub fn clear(&mut self) {
        self.entries.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::Resources;

    #[derive(Debug, PartialEq, Eq)]
    struct Counter(u32);

    #[test]
    fn resources_insert_get_mutate_and_remove() {
        let mut res = Resources::new();
        assert!(res.is_empty());
        assert_eq!(res.insert(Counter(1)), None);
        assert!(res.contains::<Counter>());
        assert_eq!(res.get::<Counter>(), Some(&Counter(1)));

        if let Some(c) = res.get_mut::<Counter>() {
            c.0 += 4;
        }
        assert_eq!(res.get::<Counter>(), Some(&Counter(5)));
        assert_eq!(res.insert(Counter(9)), Some(Counter(5)));
        assert_eq!(res.remove::<Counter>(), Some(Counter(9)));
        assert!(res.is_empty());
    }
}

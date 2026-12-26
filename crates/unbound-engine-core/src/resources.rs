use std::any::{Any, TypeId};
use std::collections::BTreeMap;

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
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    pub fn insert<T: Send + Sync + 'static>(&mut self, resource: T) -> Option<T> {
        let prev = self.entries.insert(TypeId::of::<T>(), Box::new(resource));
        prev.and_then(|boxed| boxed.downcast::<T>().ok().map(|b| *b))
    }

    #[must_use]
    pub fn get<T: 'static>(&self) -> Option<&T> {
        self.entries
            .get(&TypeId::of::<T>())
            .and_then(|boxed| boxed.downcast_ref::<T>())
    }

    #[must_use]
    pub fn get_mut<T: 'static>(&mut self) -> Option<&mut T> {
        self.entries
            .get_mut(&TypeId::of::<T>())
            .and_then(|boxed| boxed.downcast_mut::<T>())
    }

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

    pub fn get_or_insert_default<T: Default + Send + Sync + 'static>(&mut self) -> &mut T {
        self.get_or_insert_with(T::default)
    }

    pub fn remove<T: 'static>(&mut self) -> Option<T> {
        self.entries
            .remove(&TypeId::of::<T>())
            .and_then(|boxed| boxed.downcast::<T>().ok().map(|b| *b))
    }

    #[must_use]
    pub fn contains<T: 'static>(&self) -> bool {
        self.entries.contains_key(&TypeId::of::<T>())
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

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

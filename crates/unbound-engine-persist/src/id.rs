use std::collections::BTreeMap;
use std::fmt;
use std::num::NonZeroU64;

use serde::{Deserialize, Serialize};
use unbound_engine_core::Entity;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PersistentId(NonZeroU64);

impl PersistentId {
    #[must_use]
    pub const fn new(raw: u64) -> Option<Self> {
        match NonZeroU64::new(raw) {
            Some(nz) => Some(Self(nz)),
            None => None,
        }
    }

    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0.get()
    }
}

impl fmt::Display for PersistentId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "pid:{}", self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersistentIdGenerator {
    next: u64,
}

impl Default for PersistentIdGenerator {
    fn default() -> Self {
        Self::new()
    }
}

impl PersistentIdGenerator {
    #[must_use]
    pub const fn new() -> Self {
        Self { next: 1 }
    }

    #[must_use]
    pub const fn from_next(next: u64) -> Self {
        Self {
            next: if next == 0 { 1 } else { next },
        }
    }

    pub fn next_id(&mut self) -> Option<PersistentId> {
        let current = self.next;
        self.next = current.checked_add(1)?;
        PersistentId::new(current)
    }

    #[must_use]
    pub const fn peek_next(&self) -> u64 {
        self.next
    }
}

#[derive(Debug, Default, Clone)]
pub struct PersistentIdMap {
    by_persistent: BTreeMap<PersistentId, Entity>,
    by_entity: BTreeMap<Entity, PersistentId>,
}

impl PersistentIdMap {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn bind(&mut self, pid: PersistentId, entity: Entity) {
        if let Some(old_entity) = self.by_persistent.insert(pid, entity) {
            self.by_entity.remove(&old_entity);
        }
        if let Some(old_pid) = self.by_entity.insert(entity, pid)
            && old_pid != pid
        {
            self.by_persistent.remove(&old_pid);
        }
    }

    pub fn unbind_entity(&mut self, entity: Entity) -> Option<PersistentId> {
        let pid = self.by_entity.remove(&entity)?;
        self.by_persistent.remove(&pid);
        Some(pid)
    }

    pub fn unbind_persistent(&mut self, pid: PersistentId) -> Option<Entity> {
        let entity = self.by_persistent.remove(&pid)?;
        self.by_entity.remove(&entity);
        Some(entity)
    }

    #[must_use]
    pub fn entity_of(&self, pid: PersistentId) -> Option<Entity> {
        self.by_persistent.get(&pid).copied()
    }

    #[must_use]
    pub fn persistent_of(&self, entity: Entity) -> Option<PersistentId> {
        self.by_entity.get(&entity).copied()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.by_persistent.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_persistent.is_empty()
    }

    pub fn iter_sorted(&self) -> impl Iterator<Item = (PersistentId, Entity)> + '_ {
        self.by_persistent
            .iter()
            .map(|(&pid, &entity)| (pid, entity))
    }
}

#[cfg(test)]
mod tests {
    use super::{PersistentId, PersistentIdGenerator, PersistentIdMap};
    use unbound_engine_core::World;

    #[test]
    fn generator_skips_zero_and_is_monotonic() {
        assert!(PersistentId::new(0).is_none());
        let mut generator = PersistentIdGenerator::from_next(0);
        assert_eq!(generator.peek_next(), 1);
        let first = generator.next_id();
        let second = generator.next_id();
        assert_eq!(first.map(PersistentId::raw), Some(1));
        assert_eq!(second.map(PersistentId::raw), Some(2));
        assert_eq!(generator.peek_next(), 3);
    }

    #[test]
    fn bidirectional_map_maintains_consistency_and_sorted_order() {
        let mut world = World::new();
        let entity_a = world.spawn((1_u32,));
        let entity_b = world.spawn((2_u32,));
        let pid_2 = PersistentId::new(2);
        let pid_1 = PersistentId::new(1);
        assert!(pid_1.is_some() && pid_2.is_some());

        let (Some(p1), Some(p2)) = (pid_1, pid_2) else {
            return;
        };

        let mut map = PersistentIdMap::new();
        map.bind(p2, entity_b);
        map.bind(p1, entity_a);

        let ordered: Vec<u64> = map.iter_sorted().map(|(pid, _)| pid.raw()).collect();
        assert_eq!(ordered, vec![1, 2]);
        assert_eq!(map.entity_of(p1), Some(entity_a));
        assert_eq!(map.persistent_of(entity_b), Some(p2));

        assert_eq!(map.unbind_entity(entity_a), Some(p1));
        assert!(map.entity_of(p1).is_none());
        assert_eq!(map.len(), 1);
    }
}

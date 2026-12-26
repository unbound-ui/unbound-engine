use std::collections::{BTreeMap, BTreeSet};

use hecs::Entity;

use crate::ecs::World;
use crate::hash::Blake3Hasher;
use crate::pie::PieParticipant;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DirtyDomain {
    Transform,
    Hierarchy,
    Render,
    Physics,
    Animation,
    Audio,
    Ui,
    Custom(u16),
}

impl DirtyDomain {
    #[must_use]
    pub const fn stable_code(self) -> (u8, u16) {
        match self {
            Self::Transform => (0, 0),
            Self::Hierarchy => (1, 0),
            Self::Render => (2, 0),
            Self::Physics => (3, 0),
            Self::Animation => (4, 0),
            Self::Audio => (5, 0),
            Self::Ui => (6, 0),
            Self::Custom(id) => (7, id),
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct DirtySet {
    domains: BTreeMap<DirtyDomain, BTreeSet<Entity>>,
    pie_snapshot: Option<BTreeMap<DirtyDomain, BTreeSet<Entity>>>,
}

impl DirtySet {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            domains: BTreeMap::new(),
            pie_snapshot: None,
        }
    }

    pub fn mark(&mut self, domain: DirtyDomain, entity: Entity) -> bool {
        self.domains.entry(domain).or_default().insert(entity)
    }

    pub fn mark_many<I>(&mut self, domain: DirtyDomain, entities: I)
    where
        I: IntoIterator<Item = Entity>,
    {
        let mut iter = entities.into_iter().peekable();
        if iter.peek().is_none() {
            return;
        }
        self.domains.entry(domain).or_default().extend(iter);
    }

    pub fn mark_domains<I>(&mut self, entity: Entity, domains: I) -> usize
    where
        I: IntoIterator<Item = DirtyDomain>,
    {
        let mut inserted = 0_usize;
        for domain in domains {
            if self.mark(domain, entity) {
                inserted += 1;
            }
        }
        inserted
    }

    pub fn merge(&mut self, other: &Self) -> usize {
        let mut inserted = 0_usize;
        for (&domain, entities) in &other.domains {
            if entities.is_empty() {
                continue;
            }
            let target = self.domains.entry(domain).or_default();
            let before = target.len();
            target.extend(entities.iter().copied());
            inserted += target.len().saturating_sub(before);
        }
        inserted
    }

    pub fn merge_take(&mut self, other: &mut Self) -> usize {
        let mut inserted = 0_usize;
        let drained = std::mem::take(&mut other.domains);
        for (domain, entities) in drained {
            if entities.is_empty() {
                continue;
            }
            let target = self.domains.entry(domain).or_default();
            let before = target.len();
            target.extend(entities);
            inserted += target.len().saturating_sub(before);
        }
        inserted
    }

    pub fn unmark(&mut self, domain: DirtyDomain, entity: Entity) -> bool {
        let removed = self
            .domains
            .get_mut(&domain)
            .is_some_and(|set| set.remove(&entity));
        if removed && self.domains.get(&domain).is_some_and(BTreeSet::is_empty) {
            self.domains.remove(&domain);
        }
        removed
    }

    pub fn remove_entity_all(&mut self, entity: Entity) {
        self.domains.retain(|_, set| {
            set.remove(&entity);
            !set.is_empty()
        });
    }

    pub fn remove_entities_all<I>(&mut self, entities: I) -> usize
    where
        I: IntoIterator<Item = Entity>,
    {
        let targets: BTreeSet<Entity> = entities.into_iter().collect();
        if targets.is_empty() {
            return 0;
        }
        let mut removed = 0_usize;
        self.domains.retain(|_, set| {
            let before = set.len();
            set.retain(|entity| !targets.contains(entity));
            removed += before.saturating_sub(set.len());
            !set.is_empty()
        });
        removed
    }

    pub fn retain_alive(&mut self, world: &World) -> usize {
        self.retain_entities(|_, entity| world.is_alive(entity))
    }

    pub fn retain_entities<F>(&mut self, mut predicate: F) -> usize
    where
        F: FnMut(DirtyDomain, Entity) -> bool,
    {
        let mut removed = 0_usize;
        self.domains.retain(|&domain, set| {
            let before = set.len();
            set.retain(|&entity| predicate(domain, entity));
            removed += before.saturating_sub(set.len());
            !set.is_empty()
        });
        removed
    }

    pub fn prune_empty_domains(&mut self) -> usize {
        let before = self.domains.len();
        self.domains.retain(|_, set| !set.is_empty());
        before.saturating_sub(self.domains.len())
    }

    #[must_use]
    pub fn is_dirty(&self, domain: DirtyDomain, entity: Entity) -> bool {
        self.domains
            .get(&domain)
            .is_some_and(|set| set.contains(&entity))
    }

    #[must_use]
    pub fn entities(&self, domain: DirtyDomain) -> Vec<Entity> {
        self.domains
            .get(&domain)
            .map(|set| set.iter().copied().collect())
            .unwrap_or_default()
    }

    pub fn take(&mut self, domain: DirtyDomain) -> Vec<Entity> {
        let Some(set) = self.domains.remove(&domain) else {
            return Vec::new();
        };
        set.into_iter().collect()
    }

    #[must_use]
    pub fn active_domains(&self) -> Vec<DirtyDomain> {
        self.domains
            .iter()
            .filter_map(|(&domain, set)| (!set.is_empty()).then_some(domain))
            .collect()
    }

    #[must_use]
    pub fn domain_count(&self) -> usize {
        self.domains.values().filter(|set| !set.is_empty()).count()
    }

    #[must_use]
    pub fn len(&self, domain: DirtyDomain) -> usize {
        self.domains.get(&domain).map_or(0, BTreeSet::len)
    }

    #[must_use]
    pub fn is_empty(&self, domain: DirtyDomain) -> bool {
        self.len(domain) == 0
    }

    #[must_use]
    pub fn is_all_empty(&self) -> bool {
        self.domains.values().all(BTreeSet::is_empty)
    }

    #[must_use]
    pub fn total_len(&self) -> usize {
        self.domains.values().map(BTreeSet::len).sum()
    }

    pub fn clear_domain(&mut self, domain: DirtyDomain) {
        self.domains.remove(&domain);
    }

    pub fn clear_all(&mut self) {
        self.domains.clear();
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        let active_count = self.domain_count() as u64;
        hasher.write_u64(active_count);
        for (&domain, set) in &self.domains {
            if set.is_empty() {
                continue;
            }
            let (tag, custom_id) = domain.stable_code();
            hasher.write_bytes(&[tag]);
            hasher.write_u32(u32::from(custom_id));
            hasher.write_u64(set.len() as u64);
            for &entity in set {
                hasher.write_u64(entity.to_bits().get());
            }
        }
        hasher.finalize()
    }
}

impl PieParticipant for DirtySet {
    fn participant_name(&self) -> &'static str {
        "core_dirty_set"
    }

    fn capture_pie_snapshot(&mut self) {
        self.prune_empty_domains();
        self.pie_snapshot = Some(self.domains.clone());
    }

    fn reset_pie_state(&mut self) {
        self.domains.clear();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.domains = snapshot;
        } else {
            self.domains.clear();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

#[cfg(test)]
mod tests {
    use hecs::World as HecsWorld;

    use super::{DirtyDomain, DirtySet};
    use crate::ecs::World;
    use crate::pie::PieParticipant;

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
        assert!(dirty.is_all_empty());
        assert_eq!(dirty.domain_count(), 0);
    }

    #[test]
    fn dirty_set_merge_and_retain_alive_sanitize_dead_entities_and_empty_domains() {
        let mut world = World::new();
        let e1 = world.spawn(());
        let e2 = world.spawn(());
        let e3 = world.spawn(());

        let mut primary = DirtySet::new();
        primary.mark(DirtyDomain::Transform, e1);
        primary.mark(DirtyDomain::Custom(7), e2);

        let mut worker = DirtySet::new();
        worker.mark_domains(e2, [DirtyDomain::Transform, DirtyDomain::Render]);
        worker.mark(DirtyDomain::Transform, e1);
        worker.mark(DirtyDomain::Physics, e3);

        let added = primary.merge_take(&mut worker);
        assert_eq!(added, 3);
        assert!(worker.is_all_empty());
        assert_eq!(primary.entities(DirtyDomain::Transform), vec![e1, e2]);
        assert_eq!(
            primary.active_domains(),
            vec![
                DirtyDomain::Transform,
                DirtyDomain::Render,
                DirtyDomain::Physics,
                DirtyDomain::Custom(7),
            ]
        );

        world.despawn(e2).expect("despawn e2");
        let pruned = primary.retain_alive(&world);
        assert_eq!(pruned, 3);
        assert!(!primary.is_dirty(DirtyDomain::Transform, e2));
        assert_eq!(
            primary.active_domains(),
            vec![DirtyDomain::Transform, DirtyDomain::Physics]
        );
    }

    #[test]
    fn dirty_set_pie_participant_restores_exact_baseline_hash() {
        let mut world = World::new();
        let e1 = world.spawn(());
        let e2 = world.spawn(());

        let mut dirty = DirtySet::new();
        dirty.mark(DirtyDomain::Transform, e1);
        let before_hash = dirty.state_hash();
        dirty.capture_pie_snapshot();

        dirty.mark(DirtyDomain::Render, e2);
        dirty.mark(DirtyDomain::Custom(99), e2);
        assert_ne!(dirty.state_hash(), before_hash);

        dirty.reset_pie_state();
        assert!(dirty.is_all_empty());
        dirty.restore_pie_snapshot();

        assert_eq!(dirty.participant_name(), "core_dirty_set");
        assert_eq!(dirty.state_hash(), before_hash);
        assert_eq!(dirty.entities(DirtyDomain::Transform), vec![e1]);
        assert!(dirty.is_empty(DirtyDomain::Custom(99)));
    }
}

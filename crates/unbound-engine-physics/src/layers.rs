use crate::types::{ActiveSensorOverlap, CollisionGroups, QueryFilterConfig};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::ops::{BitAnd, BitAndAssign, BitOr, BitOrAssign, Not};
use unbound_engine_core::Entity;

#[derive(
    Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub struct CollisionLayer(u32);

impl CollisionLayer {
    pub const NONE: Self = Self(0);
    pub const ALL: Self = Self(u32::MAX);

    pub const ENVIRONMENT: Self = Self(1 << 0);
    pub const PLAYER: Self = Self(1 << 1);
    pub const ENEMY: Self = Self(1 << 2);
    pub const PROJECTILE: Self = Self(1 << 3);
    pub const SENSOR: Self = Self(1 << 4);
    pub const DYNAMIC_PROP: Self = Self(1 << 5);
    pub const INTERACTABLE: Self = Self(1 << 6);

    pub const CUSTOM_0: Self = Self(1 << 16);
    pub const CUSTOM_1: Self = Self(1 << 17);
    pub const CUSTOM_2: Self = Self(1 << 18);
    pub const CUSTOM_3: Self = Self(1 << 19);
    pub const CUSTOM_4: Self = Self(1 << 20);
    pub const CUSTOM_5: Self = Self(1 << 21);
    pub const CUSTOM_6: Self = Self(1 << 22);
    pub const CUSTOM_7: Self = Self(1 << 23);

    #[must_use]
    pub const fn from_bits(bits: u32) -> Self {
        Self(bits)
    }

    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
    }

    #[must_use]
    pub const fn custom(bit_index: u8) -> Self {
        if bit_index < 32 {
            Self(1u32 << bit_index)
        } else {
            Self::NONE
        }
    }

    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    #[must_use]
    pub const fn intersects(self, other: Self) -> bool {
        (self.0 & other.0) != 0
    }

    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    #[must_use]
    pub const fn without(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }
}

impl BitOr for CollisionLayer {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for CollisionLayer {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl BitAnd for CollisionLayer {
    type Output = Self;

    fn bitand(self, rhs: Self) -> Self::Output {
        Self(self.0 & rhs.0)
    }
}

impl BitAndAssign for CollisionLayer {
    fn bitand_assign(&mut self, rhs: Self) {
        self.0 &= rhs.0;
    }
}

impl Not for CollisionLayer {
    type Output = Self;

    fn not(self) -> Self::Output {
        Self(!self.0)
    }
}

impl CollisionGroups {
    #[must_use]
    pub const fn from_layers(memberships: CollisionLayer, filters: CollisionLayer) -> Self {
        Self::new(memberships.bits(), filters.bits())
    }

    #[must_use]
    pub const fn environment() -> Self {
        Self::from_layers(CollisionLayer::ENVIRONMENT, CollisionLayer::ALL)
    }

    #[must_use]
    pub const fn player() -> Self {
        Self::from_layers(
            CollisionLayer::PLAYER,
            CollisionLayer::ENVIRONMENT
                .union(CollisionLayer::ENEMY)
                .union(CollisionLayer::PROJECTILE)
                .union(CollisionLayer::SENSOR)
                .union(CollisionLayer::DYNAMIC_PROP)
                .union(CollisionLayer::INTERACTABLE),
        )
    }

    #[must_use]
    pub const fn enemy() -> Self {
        Self::from_layers(
            CollisionLayer::ENEMY,
            CollisionLayer::ENVIRONMENT
                .union(CollisionLayer::PLAYER)
                .union(CollisionLayer::ENEMY)
                .union(CollisionLayer::PROJECTILE)
                .union(CollisionLayer::SENSOR)
                .union(CollisionLayer::DYNAMIC_PROP),
        )
    }

    #[must_use]
    pub const fn projectile(targets: CollisionLayer) -> Self {
        Self::from_layers(CollisionLayer::PROJECTILE, targets)
    }

    #[must_use]
    pub const fn sensor(detects: CollisionLayer) -> Self {
        Self::from_layers(CollisionLayer::SENSOR, detects)
    }

    #[must_use]
    pub const fn dynamic_prop() -> Self {
        Self::from_layers(
            CollisionLayer::DYNAMIC_PROP,
            CollisionLayer::ENVIRONMENT
                .union(CollisionLayer::PLAYER)
                .union(CollisionLayer::ENEMY)
                .union(CollisionLayer::DYNAMIC_PROP)
                .union(CollisionLayer::SENSOR),
        )
    }

    #[must_use]
    pub const fn interactable() -> Self {
        Self::from_layers(
            CollisionLayer::INTERACTABLE,
            CollisionLayer::PLAYER.union(CollisionLayer::SENSOR),
        )
    }

    #[must_use]
    pub const fn membership_layers(self) -> CollisionLayer {
        CollisionLayer::from_bits(self.memberships)
    }

    #[must_use]
    pub const fn filter_layers(self) -> CollisionLayer {
        CollisionLayer::from_bits(self.filters)
    }
}

impl QueryFilterConfig {
    #[must_use]
    pub const fn with_layers(self, layers: CollisionLayer) -> Self {
        self.with_layer_mask(layers.bits())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum TriggerPhase {
    Enter,
    Stay,
    Exit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TriggerEvent {
    pub trigger_entity: Entity,
    pub other_entity: Entity,
    pub phase: TriggerPhase,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TriggerVolumeTracker {
    active_pairs: BTreeSet<(u64, u64)>,
}

impl TriggerVolumeTracker {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            active_pairs: BTreeSet::new(),
        }
    }

    pub fn advance(&mut self, active_overlaps: &[ActiveSensorOverlap]) -> Vec<TriggerEvent> {
        let mut current_scratch = Vec::new();
        let mut enter_scratch = Vec::new();
        let mut exit_scratch = Vec::new();
        let mut events = Vec::new();
        self.advance_with_scratch(
            active_overlaps,
            &mut current_scratch,
            &mut enter_scratch,
            &mut exit_scratch,
            &mut events,
        );
        events
    }

    pub(crate) fn advance_with_scratch(
        &mut self,
        active_overlaps: &[ActiveSensorOverlap],
        current_scratch: &mut Vec<(u64, u64)>,
        enter_scratch: &mut Vec<(u64, u64)>,
        exit_scratch: &mut Vec<(u64, u64)>,
        out: &mut Vec<TriggerEvent>,
    ) {
        out.clear();
        current_scratch.clear();
        enter_scratch.clear();
        exit_scratch.clear();

        if active_overlaps.is_empty() && self.active_pairs.is_empty() {
            return;
        }

        for overlap in active_overlaps {
            let trigger_bits = overlap.sensor_entity.to_bits().get();
            let other_bits = overlap.other_entity.to_bits().get();
            if trigger_bits != other_bits {
                current_scratch.push((trigger_bits, other_bits));
            }
        }
        current_scratch.sort_unstable();
        current_scratch.dedup();

        let mut cur_idx = 0_usize;
        let mut active_iter = self.active_pairs.iter().copied();
        let mut active_next = active_iter.next();

        while cur_idx < current_scratch.len() || active_next.is_some() {
            match (current_scratch.get(cur_idx).copied(), active_next) {
                (Some(cur), Some(act)) => match cur.cmp(&act) {
                    std::cmp::Ordering::Equal => {
                        if let (Some(trigger_entity), Some(other_entity)) =
                            (Entity::from_bits(cur.0), Entity::from_bits(cur.1))
                        {
                            out.push(TriggerEvent {
                                trigger_entity,
                                other_entity,
                                phase: TriggerPhase::Stay,
                            });
                        }
                        cur_idx += 1;
                        active_next = active_iter.next();
                    }
                    std::cmp::Ordering::Less => {
                        if let (Some(trigger_entity), Some(other_entity)) =
                            (Entity::from_bits(cur.0), Entity::from_bits(cur.1))
                        {
                            out.push(TriggerEvent {
                                trigger_entity,
                                other_entity,
                                phase: TriggerPhase::Enter,
                            });
                        }
                        enter_scratch.push(cur);
                        cur_idx += 1;
                    }
                    std::cmp::Ordering::Greater => {
                        if let (Some(trigger_entity), Some(other_entity)) =
                            (Entity::from_bits(act.0), Entity::from_bits(act.1))
                        {
                            out.push(TriggerEvent {
                                trigger_entity,
                                other_entity,
                                phase: TriggerPhase::Exit,
                            });
                        }
                        exit_scratch.push(act);
                        active_next = active_iter.next();
                    }
                },
                (Some(cur), None) => {
                    if let (Some(trigger_entity), Some(other_entity)) =
                        (Entity::from_bits(cur.0), Entity::from_bits(cur.1))
                    {
                        out.push(TriggerEvent {
                            trigger_entity,
                            other_entity,
                            phase: TriggerPhase::Enter,
                        });
                    }
                    enter_scratch.push(cur);
                    cur_idx += 1;
                }
                (None, Some(act)) => {
                    if let (Some(trigger_entity), Some(other_entity)) =
                        (Entity::from_bits(act.0), Entity::from_bits(act.1))
                    {
                        out.push(TriggerEvent {
                            trigger_entity,
                            other_entity,
                            phase: TriggerPhase::Exit,
                        });
                    }
                    exit_scratch.push(act);
                    active_next = active_iter.next();
                }
                (None, None) => break,
            }
        }

        for pair in exit_scratch.drain(..) {
            self.active_pairs.remove(&pair);
        }
        for pair in enter_scratch.drain(..) {
            self.active_pairs.insert(pair);
        }

        out.sort_unstable();
    }

    #[must_use]
    pub fn active_overlaps(&self) -> Vec<ActiveSensorOverlap> {
        let mut overlaps = Vec::with_capacity(self.active_pairs.len());
        self.active_overlaps_into(&mut overlaps);
        overlaps
    }

    pub fn active_overlaps_into(&self, out: &mut Vec<ActiveSensorOverlap>) {
        out.clear();
        for &(trigger_bits, other_bits) in &self.active_pairs {
            if let (Some(sensor_entity), Some(other_entity)) = (
                Entity::from_bits(trigger_bits),
                Entity::from_bits(other_bits),
            ) {
                out.push(ActiveSensorOverlap {
                    sensor_entity,
                    other_entity,
                });
            }
        }
    }

    #[must_use]
    pub fn is_overlapping(&self, trigger: Entity, other: Entity) -> bool {
        let a = trigger.to_bits().get();
        let b = other.to_bits().get();
        self.active_pairs.contains(&(a, b)) || self.active_pairs.contains(&(b, a))
    }

    #[must_use]
    pub fn active_count(&self) -> usize {
        self.active_pairs.len()
    }

    pub fn clear(&mut self) {
        self.active_pairs.clear();
    }
}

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
        let mut current: BTreeSet<(u64, u64)> = BTreeSet::new();
        for overlap in active_overlaps {
            let trigger_bits = overlap.sensor_entity.to_bits().get();
            let other_bits = overlap.other_entity.to_bits().get();
            if trigger_bits != other_bits {
                current.insert((trigger_bits, other_bits));
            }
        }

        let mut events = Vec::with_capacity(current.len() + self.active_pairs.len());

        for &(trigger_bits, other_bits) in &current {
            let (Some(trigger_entity), Some(other_entity)) = (
                Entity::from_bits(trigger_bits),
                Entity::from_bits(other_bits),
            ) else {
                continue;
            };
            let phase = if self.active_pairs.contains(&(trigger_bits, other_bits)) {
                TriggerPhase::Stay
            } else {
                TriggerPhase::Enter
            };
            events.push(TriggerEvent {
                trigger_entity,
                other_entity,
                phase,
            });
        }

        for &(trigger_bits, other_bits) in &self.active_pairs {
            if !current.contains(&(trigger_bits, other_bits))
                && let (Some(trigger_entity), Some(other_entity)) = (
                    Entity::from_bits(trigger_bits),
                    Entity::from_bits(other_bits),
                )
            {
                events.push(TriggerEvent {
                    trigger_entity,
                    other_entity,
                    phase: TriggerPhase::Exit,
                });
            }
        }

        self.active_pairs = current;
        events.sort();
        events
    }

    #[must_use]
    pub fn active_overlaps(&self) -> Vec<ActiveSensorOverlap> {
        self.active_pairs
            .iter()
            .filter_map(|&(trigger_bits, other_bits)| {
                Some(ActiveSensorOverlap {
                    sensor_entity: Entity::from_bits(trigger_bits)?,
                    other_entity: Entity::from_bits(other_bits)?,
                })
            })
            .collect()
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

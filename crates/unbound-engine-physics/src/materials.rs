use crate::types::{Collider, PhysicsError};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(
    Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum CombineRule {
    #[default]
    Average,
    Min,
    Multiply,
    Max,
}

impl CombineRule {
    #[must_use]
    pub const fn priority(self) -> u8 {
        match self {
            Self::Average => 0,
            Self::Min => 1,
            Self::Multiply => 2,
            Self::Max => 3,
        }
    }

    #[must_use]
    pub const fn resolve_rule(self, other: Self) -> Self {
        if self.priority() >= other.priority() {
            self
        } else {
            other
        }
    }

    #[must_use]
    pub fn combine(self, a: f32, b: f32) -> f32 {
        let sa = if a.is_finite() && a >= 0.0 { a } else { 0.0 };
        let sb = if b.is_finite() && b >= 0.0 { b } else { 0.0 };
        match self {
            Self::Average => 0.5 * (sa + sb),
            Self::Min => sa.min(sb),
            Self::Multiply => sa * sb,
            Self::Max => sa.max(sb),
        }
    }
}

#[derive(
    Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub struct PhysicsMaterialId(pub u32);

impl PhysicsMaterialId {
    pub const DEFAULT: Self = Self(0);
    pub const ICE: Self = Self(1);
    pub const RUBBER: Self = Self(2);
    pub const METAL: Self = Self(3);
    pub const WOOD: Self = Self(4);
    pub const STONE: Self = Self(5);

    #[must_use]
    pub const fn new(id: u32) -> Self {
        Self(id)
    }

    #[must_use]
    pub const fn raw(self) -> u32 {
        self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct PhysicsMaterial {
    pub friction: f32,
    pub restitution: f32,
    pub density: f32,
    pub friction_combine_rule: CombineRule,
    pub restitution_combine_rule: CombineRule,
}

impl Default for PhysicsMaterial {
    fn default() -> Self {
        Self::default_material()
    }
}

impl PhysicsMaterial {
    #[must_use]
    pub const fn new(friction: f32, restitution: f32, density: f32) -> Self {
        Self {
            friction,
            restitution,
            density,
            friction_combine_rule: CombineRule::Average,
            restitution_combine_rule: CombineRule::Average,
        }
    }

    #[must_use]
    pub const fn default_material() -> Self {
        Self {
            friction: 0.5,
            restitution: 0.0,
            density: 1.0,
            friction_combine_rule: CombineRule::Average,
            restitution_combine_rule: CombineRule::Average,
        }
    }

    #[must_use]
    pub const fn ice() -> Self {
        Self {
            friction: 0.03,
            restitution: 0.05,
            density: 0.92,
            friction_combine_rule: CombineRule::Min,
            restitution_combine_rule: CombineRule::Average,
        }
    }

    #[must_use]
    pub const fn rubber() -> Self {
        Self {
            friction: 1.1,
            restitution: 0.85,
            density: 1.15,
            friction_combine_rule: CombineRule::Max,
            restitution_combine_rule: CombineRule::Max,
        }
    }

    #[must_use]
    pub const fn metal() -> Self {
        Self {
            friction: 0.35,
            restitution: 0.25,
            density: 7.8,
            friction_combine_rule: CombineRule::Average,
            restitution_combine_rule: CombineRule::Average,
        }
    }

    #[must_use]
    pub const fn wood() -> Self {
        Self {
            friction: 0.55,
            restitution: 0.15,
            density: 0.7,
            friction_combine_rule: CombineRule::Average,
            restitution_combine_rule: CombineRule::Average,
        }
    }

    #[must_use]
    pub const fn stone() -> Self {
        Self {
            friction: 0.75,
            restitution: 0.05,
            density: 2.5,
            friction_combine_rule: CombineRule::Average,
            restitution_combine_rule: CombineRule::Min,
        }
    }

    #[must_use]
    pub const fn with_friction(mut self, friction: f32) -> Self {
        self.friction = friction;
        self
    }

    #[must_use]
    pub const fn with_restitution(mut self, restitution: f32) -> Self {
        self.restitution = restitution;
        self
    }

    #[must_use]
    pub const fn with_density(mut self, density: f32) -> Self {
        self.density = density;
        self
    }

    #[must_use]
    pub const fn with_friction_combine_rule(mut self, rule: CombineRule) -> Self {
        self.friction_combine_rule = rule;
        self
    }

    #[must_use]
    pub const fn with_restitution_combine_rule(mut self, rule: CombineRule) -> Self {
        self.restitution_combine_rule = rule;
        self
    }

    #[must_use]
    pub fn combine_with(self, other: Self) -> (f32, f32) {
        let friction_rule = self
            .friction_combine_rule
            .resolve_rule(other.friction_combine_rule);
        let restitution_rule = self
            .restitution_combine_rule
            .resolve_rule(other.restitution_combine_rule);
        (
            friction_rule.combine(self.friction, other.friction),
            restitution_rule.combine(self.restitution, other.restitution),
        )
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PhysicsMaterialTable {
    entries: BTreeMap<PhysicsMaterialId, PhysicsMaterial>,
}

impl Default for PhysicsMaterialTable {
    fn default() -> Self {
        Self::with_defaults()
    }
}

impl PhysicsMaterialTable {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    #[must_use]
    pub fn with_defaults() -> Self {
        let mut table = Self::new();
        table.register(
            PhysicsMaterialId::DEFAULT,
            PhysicsMaterial::default_material(),
        );
        table.register(PhysicsMaterialId::ICE, PhysicsMaterial::ice());
        table.register(PhysicsMaterialId::RUBBER, PhysicsMaterial::rubber());
        table.register(PhysicsMaterialId::METAL, PhysicsMaterial::metal());
        table.register(PhysicsMaterialId::WOOD, PhysicsMaterial::wood());
        table.register(PhysicsMaterialId::STONE, PhysicsMaterial::stone());
        table
    }

    pub fn register(
        &mut self,
        id: PhysicsMaterialId,
        material: PhysicsMaterial,
    ) -> Option<PhysicsMaterial> {
        self.entries.insert(id, material)
    }

    #[must_use]
    pub fn get(&self, id: PhysicsMaterialId) -> Option<&PhysicsMaterial> {
        self.entries.get(&id)
    }

    pub fn remove(&mut self, id: PhysicsMaterialId) -> Option<PhysicsMaterial> {
        self.entries.remove(&id)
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
    pub fn ids(&self) -> Vec<PhysicsMaterialId> {
        self.entries.keys().copied().collect()
    }

    #[must_use]
    pub fn resolve_pair(&self, a: PhysicsMaterialId, b: PhysicsMaterialId) -> (f32, f32) {
        let mat_a = self.get(a).copied().unwrap_or_default();
        let mat_b = self.get(b).copied().unwrap_or_default();
        mat_a.combine_with(mat_b)
    }
}

impl Collider {
    pub fn apply_material(
        &mut self,
        table: &PhysicsMaterialTable,
        id: PhysicsMaterialId,
    ) -> Result<(), PhysicsError> {
        let mat = table
            .get(id)
            .ok_or(PhysicsError::MaterialNotFound(id.raw()))?;
        self.friction = mat.friction;
        self.restitution = mat.restitution;
        self.density = mat.density;
        Ok(())
    }

    pub fn with_material(
        mut self,
        table: &PhysicsMaterialTable,
        id: PhysicsMaterialId,
    ) -> Result<Self, PhysicsError> {
        self.apply_material(table, id)?;
        Ok(self)
    }
}

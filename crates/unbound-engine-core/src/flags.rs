use std::ops::{BitAnd, BitAndAssign, BitOr, BitOrAssign, BitXor, BitXorAssign};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EntityFlags(u64);

impl EntityFlags {
    pub const NONE: Self = Self(0);
    pub const ACTIVE: Self = Self(1 << 0);
    pub const VISIBLE: Self = Self(1 << 1);
    pub const STATIC: Self = Self(1 << 2);
    pub const PAUSED: Self = Self(1 << 3);
    pub const DISABLED: Self = Self(1 << 4);
    pub const KINEMATIC: Self = Self(1 << 5);
    pub const GROUNDED: Self = Self(1 << 6);
    pub const DEAD: Self = Self(1 << 7);
    pub const PENDING_DESPAWN: Self = Self(1 << 8);
    pub const DEFAULT_ALIVE: Self = Self((1 << 0) | (1 << 1));

    #[must_use]
    pub const fn from_bits(bits: u64) -> Self {
        Self(bits)
    }

    #[must_use]
    pub const fn user_bit(bit_index: u32) -> Self {
        if bit_index < 32 {
            Self(1_u64 << (32 + bit_index))
        } else {
            Self::NONE
        }
    }

    #[must_use]
    pub const fn bits(self) -> u64 {
        self.0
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

    pub fn insert(&mut self, other: Self) {
        self.0 |= other.0;
    }

    pub fn remove(&mut self, other: Self) {
        self.0 &= !other.0;
    }

    pub fn set(&mut self, other: Self, enabled: bool) {
        if enabled {
            self.insert(other);
        } else {
            self.remove(other);
        }
    }

    pub fn toggle(&mut self, other: Self) {
        self.0 ^= other.0;
    }
}

impl BitOr for EntityFlags {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for EntityFlags {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl BitAnd for EntityFlags {
    type Output = Self;

    fn bitand(self, rhs: Self) -> Self::Output {
        Self(self.0 & rhs.0)
    }
}

impl BitAndAssign for EntityFlags {
    fn bitand_assign(&mut self, rhs: Self) {
        self.0 &= rhs.0;
    }
}

impl BitXor for EntityFlags {
    type Output = Self;

    fn bitxor(self, rhs: Self) -> Self::Output {
        Self(self.0 ^ rhs.0)
    }
}

impl BitXorAssign for EntityFlags {
    fn bitxor_assign(&mut self, rhs: Self) {
        self.0 ^= rhs.0;
    }
}

#[cfg(test)]
mod tests {
    use super::EntityFlags;

    #[test]
    fn entity_flags_bit_operations_avoid_archetype_churn() {
        let mut flags = EntityFlags::DEFAULT_ALIVE;
        assert!(flags.contains(EntityFlags::ACTIVE));
        assert!(flags.contains(EntityFlags::VISIBLE));
        assert!(!flags.contains(EntityFlags::PAUSED));

        flags.insert(EntityFlags::PAUSED | EntityFlags::user_bit(3));
        assert!(flags.contains(EntityFlags::PAUSED));
        assert!(flags.contains(EntityFlags::user_bit(3)));

        flags.set(EntityFlags::VISIBLE, false);
        assert!(!flags.contains(EntityFlags::VISIBLE));

        flags.toggle(EntityFlags::DEAD);
        assert!(flags.contains(EntityFlags::DEAD));
        flags.remove(EntityFlags::DEAD);
        assert!(!flags.contains(EntityFlags::DEAD));
    }
}

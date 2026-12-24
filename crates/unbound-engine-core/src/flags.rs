//! 位标志状态组件（护栏 3：通过单组件位掩码替代频繁增删标签组件，避免 Archetype 抖动）。

use std::ops::{BitAnd, BitAndAssign, BitOr, BitOrAssign, BitXor, BitXorAssign};

/// 64 位实体状态位标志组件。
///
/// 高频切换的运行时状态（可见性、激活、暂停、静态、待销毁等）统一通过本组件原地修改，
/// 避免在 `hecs` 中反复 `insert`/`remove` 零大小标签组件触发 Archetype 迁移。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EntityFlags(u64);

impl EntityFlags {
    /// 空标志集。
    pub const NONE: Self = Self(0);
    /// 实体处于激活可更新状态。
    pub const ACTIVE: Self = Self(1 << 0);
    /// 实体参与渲染提取与可见性裁剪。
    pub const VISIBLE: Self = Self(1 << 1);
    /// 实体为静态对象（跳过高频物理/变换重算）。
    pub const STATIC: Self = Self(1 << 2);
    /// 实体当前处于暂停冻结状态。
    pub const PAUSED: Self = Self(1 << 3);
    /// 实体已禁用。
    pub const DISABLED: Self = Self(1 << 4);
    /// 实体由运动学逻辑驱动而非动态刚体。
    pub const KINEMATIC: Self = Self(1 << 5);
    /// 实体处于地面接触状态。
    pub const GROUNDED: Self = Self(1 << 6);
    /// 实体已标记死亡（尚未回收）。
    pub const DEAD: Self = Self(1 << 7);
    /// 实体待帧末延迟销毁。
    pub const PENDING_DESPAWN: Self = Self(1 << 8);
    /// 默认新生实体常用组合（激活且可见）。
    pub const DEFAULT_ALIVE: Self = Self((1 << 0) | (1 << 1));

    /// 从原始 `u64` 位掩码构造标志集。
    #[must_use]
    pub const fn from_bits(bits: u64) -> Self {
        Self(bits)
    }

    /// 构造高 32 位用户自定义标志位（`bit_index` 范围 `0..32` 对应第 `32..64` 位）。
    #[must_use]
    pub const fn user_bit(bit_index: u32) -> Self {
        if bit_index < 32 {
            Self(1_u64 << (32 + bit_index))
        } else {
            Self::NONE
        }
    }

    /// 返回底层 `u64` 位掩码。
    #[must_use]
    pub const fn bits(self) -> u64 {
        self.0
    }

    /// 判断是否未置位任何标志。
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// 判断是否完整包含 `other` 中的所有标志位。
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// 判断是否与 `other` 存在任意公共标志位。
    #[must_use]
    pub const fn intersects(self, other: Self) -> bool {
        (self.0 & other.0) != 0
    }

    /// 置位指定标志集合。
    pub fn insert(&mut self, other: Self) {
        self.0 |= other.0;
    }

    /// 清除指定标志集合。
    pub fn remove(&mut self, other: Self) {
        self.0 &= !other.0;
    }

    /// 按布尔条件设置或清除指定标志集合。
    pub fn set(&mut self, other: Self, enabled: bool) {
        if enabled {
            self.insert(other);
        } else {
            self.remove(other);
        }
    }

    /// 翻转指定标志集合。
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

use std::collections::BTreeSet;
use std::ops::{BitAnd, BitAndAssign, BitOr, BitOrAssign, BitXor, BitXorAssign};

use unbound_3d_core::RenderLayerMask;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RenderLayer(u32);

impl Default for RenderLayer {
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl RenderLayer {
    pub const NONE: Self = Self(0);
    pub const DEFAULT: Self = Self(1 << 0);
    pub const CHARACTERS: Self = Self(1 << 1);
    pub const EFFECTS: Self = Self(1 << 2);
    pub const DEBUG: Self = Self(1 << 3);
    pub const EDITOR: Self = Self(1 << 4);
    pub const ALL: Self = Self(u32::MAX);

    #[inline]
    #[must_use]
    pub const fn from_bits(bits: u32) -> Self {
        Self(bits)
    }

    #[inline]
    #[must_use]
    pub const fn layer(index: u32) -> Self {
        if index < 32 {
            Self(1_u32 << index)
        } else {
            Self::NONE
        }
    }

    #[inline]
    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
    }

    #[inline]
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    #[inline]
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    #[inline]
    #[must_use]
    pub const fn intersects(self, other: Self) -> bool {
        (self.0 & other.0) != 0
    }

    #[inline]
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    #[inline]
    #[must_use]
    pub const fn without(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }

    #[inline]
    #[must_use]
    pub const fn to_layer_mask(self) -> RenderLayerMask {
        RenderLayerMask::from_raw(self.0 as u64)
    }
}

impl From<RenderLayer> for RenderLayerMask {
    #[inline]
    fn from(layer: RenderLayer) -> Self {
        layer.to_layer_mask()
    }
}

impl BitOr for RenderLayer {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for RenderLayer {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl BitAnd for RenderLayer {
    type Output = Self;

    fn bitand(self, rhs: Self) -> Self::Output {
        Self(self.0 & rhs.0)
    }
}

impl BitAndAssign for RenderLayer {
    fn bitand_assign(&mut self, rhs: Self) {
        self.0 &= rhs.0;
    }
}

impl BitXor for RenderLayer {
    type Output = Self;

    fn bitxor(self, rhs: Self) -> Self::Output {
        Self(self.0 ^ rhs.0)
    }
}

impl BitXorAssign for RenderLayer {
    fn bitxor_assign(&mut self, rhs: Self) {
        self.0 ^= rhs.0;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RenderVisibility {
    pub visible: bool,
    pub layers: RenderLayer,
    pub group_id: Option<u32>,
    pub cast_shadow: bool,
}

impl Default for RenderVisibility {
    fn default() -> Self {
        Self::new()
    }
}

impl RenderVisibility {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            visible: true,
            layers: RenderLayer::DEFAULT,
            group_id: None,
            cast_shadow: true,
        }
    }

    #[must_use]
    pub const fn hidden() -> Self {
        Self {
            visible: false,
            ..Self::new()
        }
    }

    #[must_use]
    pub const fn with_layers(mut self, layers: RenderLayer) -> Self {
        self.layers = layers;
        self
    }

    #[must_use]
    pub const fn with_group(mut self, group_id: u32) -> Self {
        self.group_id = Some(group_id);
        self
    }

    #[must_use]
    pub const fn with_cast_shadow(mut self, cast_shadow: bool) -> Self {
        self.cast_shadow = cast_shadow;
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VisibilityPolicy {
    global_visible: bool,
    enabled_layers: RenderLayer,
    hidden_groups: BTreeSet<u32>,
    revision: u64,
}

impl Default for VisibilityPolicy {
    fn default() -> Self {
        Self::new()
    }
}

impl VisibilityPolicy {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            global_visible: true,
            enabled_layers: RenderLayer::ALL,
            hidden_groups: BTreeSet::new(),
            revision: 0,
        }
    }

    #[inline]
    #[must_use]
    pub const fn revision(&self) -> u64 {
        self.revision
    }

    #[inline]
    #[must_use]
    pub const fn global_visible(&self) -> bool {
        self.global_visible
    }

    pub fn set_global_visible(&mut self, visible: bool) {
        if self.global_visible != visible {
            self.global_visible = visible;
            self.revision = self.revision.wrapping_add(1);
        }
    }

    #[inline]
    #[must_use]
    pub const fn enabled_layers(&self) -> RenderLayer {
        self.enabled_layers
    }

    pub fn set_enabled_layers(&mut self, mask: RenderLayer) {
        if self.enabled_layers != mask {
            self.enabled_layers = mask;
            self.revision = self.revision.wrapping_add(1);
        }
    }

    pub fn set_layer_enabled(&mut self, layer: RenderLayer, enabled: bool) {
        let next = if enabled {
            self.enabled_layers.union(layer)
        } else {
            self.enabled_layers.without(layer)
        };
        self.set_enabled_layers(next);
    }

    pub fn hide_group(&mut self, group_id: u32) {
        if self.hidden_groups.insert(group_id) {
            self.revision = self.revision.wrapping_add(1);
        }
    }

    pub fn show_group(&mut self, group_id: u32) {
        if self.hidden_groups.remove(&group_id) {
            self.revision = self.revision.wrapping_add(1);
        }
    }

    pub fn set_group_visible(&mut self, group_id: u32, visible: bool) {
        if visible {
            self.show_group(group_id);
        } else {
            self.hide_group(group_id);
        }
    }

    #[must_use]
    pub fn is_group_hidden(&self, group_id: u32) -> bool {
        self.hidden_groups.contains(&group_id)
    }

    pub fn reset_for_pie(&mut self) {
        self.global_visible = true;
        self.enabled_layers = RenderLayer::ALL;
        self.hidden_groups.clear();
        self.revision = 0;
    }

    #[must_use]
    pub fn evaluate(
        &self,
        local_visible: bool,
        layers: RenderLayer,
        group_id: Option<u32>,
    ) -> bool {
        if !self.global_visible || !local_visible {
            return false;
        }
        if !self.enabled_layers.intersects(layers) {
            return false;
        }
        if let Some(gid) = group_id
            && self.hidden_groups.contains(&gid)
        {
            return false;
        }
        true
    }
}

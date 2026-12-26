//! 业务粗粒度显隐控制与 32 位渲染层掩码（`RenderLayer`）。
//!
//! 负责在 `RenderExtract` 阶段于 CPU 侧完成零 GPU 依赖的业务级显隐裁剪，
//! 几何级 BVH 与视锥剔除仍由上游 `unbound-3d` 统一承接。

use std::collections::BTreeSet;
use std::ops::{BitAnd, BitAndAssign, BitOr, BitOrAssign, BitXor, BitXorAssign};

use unbound_3d_core::RenderLayerMask;

/// 32 位渲染层位掩码，用于按语义分类控制实体与相机的可见性交集。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RenderLayer(u32);

impl Default for RenderLayer {
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl RenderLayer {
    /// 空层掩码（不命中任何层）。
    pub const NONE: Self = Self(0);
    /// 默认世界几何层（位 0）。
    pub const DEFAULT: Self = Self(1 << 0);
    /// 动态角色与单位层（位 1）。
    pub const CHARACTERS: Self = Self(1 << 1);
    /// 视觉特效与投射物层（位 2）。
    pub const EFFECTS: Self = Self(1 << 2);
    /// 调试线框与辅助标记层（位 3）。
    pub const DEBUG: Self = Self(1 << 3);
    /// 编辑器覆盖物与操纵杆层（位 4）。
    pub const EDITOR: Self = Self(1 << 4);
    /// 全层掩码（命中全部 32 层）。
    pub const ALL: Self = Self(u32::MAX);

    /// 从原始 `u32` 位掩码构造渲染层集合。
    #[inline]
    #[must_use]
    pub const fn from_bits(bits: u32) -> Self {
        Self(bits)
    }

    /// 按层编号 `index`（`0..32`）构造单层掩码；越界返回 [`Self::NONE`]。
    #[inline]
    #[must_use]
    pub const fn layer(index: u32) -> Self {
        if index < 32 {
            Self(1_u32 << index)
        } else {
            Self::NONE
        }
    }

    /// 返回底层 `u32` 位掩码。
    #[inline]
    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// 判断是否为空掩码。
    #[inline]
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// 判断当前掩码是否完整包含 `other` 的所有层位。
    #[inline]
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// 判断当前掩码与 `other` 是否存在任意交集层。
    #[inline]
    #[must_use]
    pub const fn intersects(self, other: Self) -> bool {
        (self.0 & other.0) != 0
    }

    /// 返回与 `other` 的并集。
    #[inline]
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// 返回移除 `other` 层位后的差集。
    #[inline]
    #[must_use]
    pub const fn without(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }

    /// 无损扩展为上游 64 位 [`RenderLayerMask`]。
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

/// 挂载在可渲染 ECS 实体上的粗粒度可见性与分层组件。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RenderVisibility {
    /// 实体自身显隐开关（`false` 时强制隐藏）。
    pub visible: bool,
    /// 实体所属渲染层掩码。
    pub layers: RenderLayer,
    /// 可选业务粗粒度显隐分组 ID（例如房间、区域或功能模块编号）。
    pub group_id: Option<u32>,
    /// 是否参与方向光阴影投射。
    pub cast_shadow: bool,
}

impl Default for RenderVisibility {
    fn default() -> Self {
        Self::new()
    }
}

impl RenderVisibility {
    /// 创建默认可见、属于 [`RenderLayer::DEFAULT`] 且投射阴影的组件。
    #[must_use]
    pub const fn new() -> Self {
        Self {
            visible: true,
            layers: RenderLayer::DEFAULT,
            group_id: None,
            cast_shadow: true,
        }
    }

    /// 创建默认隐藏的可见性组件。
    #[must_use]
    pub const fn hidden() -> Self {
        Self {
            visible: false,
            ..Self::new()
        }
    }

    /// 设置实体所属渲染层掩码。
    #[must_use]
    pub const fn with_layers(mut self, layers: RenderLayer) -> Self {
        self.layers = layers;
        self
    }

    /// 设置实体所属业务粗粒度显隐分组 ID。
    #[must_use]
    pub const fn with_group(mut self, group_id: u32) -> Self {
        self.group_id = Some(group_id);
        self
    }

    /// 设置是否向阴影贴图投射阴影。
    #[must_use]
    pub const fn with_cast_shadow(mut self, cast_shadow: bool) -> Self {
        self.cast_shadow = cast_shadow;
        self
    }
}

/// 全局业务粗粒度显隐策略资源（存放于 `unbound-engine-core::Resources`）。
///
/// 每次修改策略都会递增 `revision`，供 [`crate::RetainedRenderWorld`] 仅在策略变化时
/// 刷新保留式实例的显隐位，常规帧零全量遍历开销。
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
    /// 创建默认全可见、开启全部渲染层的策略。
    #[must_use]
    pub const fn new() -> Self {
        Self {
            global_visible: true,
            enabled_layers: RenderLayer::ALL,
            hidden_groups: BTreeSet::new(),
            revision: 0,
        }
    }

    /// 返回当前策略修订号。
    #[inline]
    #[must_use]
    pub const fn revision(&self) -> u64 {
        self.revision
    }

    /// 返回全局总显隐开关状态。
    #[inline]
    #[must_use]
    pub const fn global_visible(&self) -> bool {
        self.global_visible
    }

    /// 设置全局总显隐开关（状态变化时递增修订号）。
    pub fn set_global_visible(&mut self, visible: bool) {
        if self.global_visible != visible {
            self.global_visible = visible;
            self.revision = self.revision.wrapping_add(1);
        }
    }

    /// 返回当前启用的渲染层掩码。
    #[inline]
    #[must_use]
    pub const fn enabled_layers(&self) -> RenderLayer {
        self.enabled_layers
    }

    /// 直接替换启用的渲染层掩码。
    pub fn set_enabled_layers(&mut self, mask: RenderLayer) {
        if self.enabled_layers != mask {
            self.enabled_layers = mask;
            self.revision = self.revision.wrapping_add(1);
        }
    }

    /// 开启或关闭指定渲染层位。
    pub fn set_layer_enabled(&mut self, layer: RenderLayer, enabled: bool) {
        let next = if enabled {
            self.enabled_layers.union(layer)
        } else {
            self.enabled_layers.without(layer)
        };
        self.set_enabled_layers(next);
    }

    /// 隐藏指定业务分组 ID。
    pub fn hide_group(&mut self, group_id: u32) {
        if self.hidden_groups.insert(group_id) {
            self.revision = self.revision.wrapping_add(1);
        }
    }

    /// 显示指定业务分组 ID。
    pub fn show_group(&mut self, group_id: u32) {
        if self.hidden_groups.remove(&group_id) {
            self.revision = self.revision.wrapping_add(1);
        }
    }

    /// 按布尔值设置指定业务分组显隐状态。
    pub fn set_group_visible(&mut self, group_id: u32, visible: bool) {
        if visible {
            self.show_group(group_id);
        } else {
            self.hide_group(group_id);
        }
    }

    /// 判断指定业务分组当前是否被隐藏。
    #[must_use]
    pub fn is_group_hidden(&self, group_id: u32) -> bool {
        self.hidden_groups.contains(&group_id)
    }

    /// PIE 退出或场景重建时重置全部显隐策略至默认初态（零分组、层掩码与修订号残留）。
    pub fn reset_for_pie(&mut self) {
        self.global_visible = true;
        self.enabled_layers = RenderLayer::ALL;
        self.hidden_groups.clear();
        self.revision = 0;
    }

    /// 综合实体自身显隐、层掩码与分组策略，计算最终提交给 `unbound-3d` 的粗粒度可见性。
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

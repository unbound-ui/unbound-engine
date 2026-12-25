//! 调试线框提交接口（纯 CPU 无头可测，直接输出 `unbound-3d-render::LineVertex`）。

use std::f32::consts::{PI, TAU};

use unbound_3d_core::Aabb;
use unbound_3d_render::helpers::{
    GroundGridConfig, LineVertex, append_aabb_wireframe, append_ground_grid,
};
use unbound_engine_core::Vec3;

use crate::visibility::RenderLayer;

/// 帧内调试线框收集队列（作为资源存入 `unbound-engine-core::Resources`）。
///
/// 每条线段以成对的 [`LineVertex`] 存储，直接兼容 `unbound-3d-render` 辅助线框管线。
#[derive(Debug, Clone)]
pub struct DebugWireframeQueue {
    enabled: bool,
    enabled_layers: RenderLayer,
    vertices: Vec<LineVertex>,
}

impl Default for DebugWireframeQueue {
    fn default() -> Self {
        Self::new()
    }
}

impl DebugWireframeQueue {
    /// 创建默认启用的空调试线框队列。
    #[must_use]
    pub const fn new() -> Self {
        Self {
            enabled: true,
            enabled_layers: RenderLayer::ALL,
            vertices: Vec::new(),
        }
    }

    /// 返回当前调试线框总开关状态。
    #[inline]
    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// 设置调试线框总开关（关闭时忽略后续提交）。
    pub fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
    }

    /// 返回当前允许提交的调试层掩码。
    #[inline]
    #[must_use]
    pub const fn enabled_layers(&self) -> RenderLayer {
        self.enabled_layers
    }

    /// 设置允许提交的调试层掩码。
    pub fn set_enabled_layers(&mut self, layers: RenderLayer) {
        self.enabled_layers = layers;
    }

    /// 返回已提交的线框顶点切片（每 2 个顶点构成 1 条线段）。
    #[inline]
    #[must_use]
    pub fn vertices(&self) -> &[LineVertex] {
        &self.vertices
    }

    /// 返回已提交的线段数量。
    #[inline]
    #[must_use]
    pub fn line_count(&self) -> usize {
        self.vertices.len() / 2
    }

    /// 判断队列是否为空。
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.vertices.is_empty()
    }

    /// 清空当前帧已收集的线框顶点。
    pub fn clear(&mut self) {
        self.vertices.clear();
    }

    /// 取出全部已收集线框顶点并重置队列。
    pub fn take_vertices(&mut self) -> Vec<LineVertex> {
        std::mem::take(&mut self.vertices)
    }

    /// PIE 退出或场景重建时重置调试线框队列至默认初态（清空顶点并恢复开关与全层掩码）。
    pub fn reset_for_pie(&mut self) {
        self.enabled = true;
        self.enabled_layers = RenderLayer::ALL;
        self.vertices.clear();
    }

    /// 在默认调试层（[`RenderLayer::DEBUG`]）提交一条世界空间线段。
    pub fn line(&mut self, start: Vec3, end: Vec3, color: [f32; 4]) {
        self.line_on_layer(RenderLayer::DEBUG, start, end, color);
    }

    /// 在指定渲染层提交一条世界空间线段（自动过滤非有限坐标）。
    pub fn line_on_layer(&mut self, layer: RenderLayer, start: Vec3, end: Vec3, color: [f32; 4]) {
        if !self.accepts(layer) || !start.is_finite() || !end.is_finite() {
            return;
        }
        let safe_color = sanitize_rgba(color);
        self.vertices
            .push(LineVertex::new(start.to_array(), safe_color));
        self.vertices
            .push(LineVertex::new(end.to_array(), safe_color));
    }

    /// 在默认调试层提交 [`Aabb`] 包围盒的 12 条边框线段（复用 `unbound-3d-render` 实现）。
    pub fn aabb(&mut self, aabb: Aabb, color: [f32; 4]) {
        self.aabb_on_layer(RenderLayer::DEBUG, aabb, color);
    }

    /// 在指定渲染层提交 [`Aabb`] 包围盒线框。
    pub fn aabb_on_layer(&mut self, layer: RenderLayer, aabb: Aabb, color: [f32; 4]) {
        if !self.accepts(layer) {
            return;
        }
        append_aabb_wireframe(&mut self.vertices, aabb, sanitize_rgba(color));
    }

    /// 提交世界坐标三轴参考线（X 红、Y 绿、Z 蓝）。
    pub fn axes(&mut self, origin: Vec3, length: f32) {
        if !self.accepts(RenderLayer::DEBUG) || !origin.is_finite() {
            return;
        }
        let len = if length.is_finite() && length > 0.0 {
            length
        } else {
            1.0
        };
        self.line(origin, origin + Vec3::X * len, [1.0, 0.15, 0.15, 1.0]);
        self.line(origin, origin + Vec3::Y * len, [0.15, 1.0, 0.15, 1.0]);
        self.line(origin, origin + Vec3::Z * len, [0.15, 0.45, 1.0, 1.0]);
    }

    /// 提交由三条正交圆环组成的球体线框（用于碰撞体与探针可视化）。
    pub fn sphere_wireframe(
        &mut self,
        center: Vec3,
        radius: f32,
        segments: usize,
        color: [f32; 4],
    ) {
        if !self.accepts(RenderLayer::DEBUG) || !center.is_finite() {
            return;
        }
        if !radius.is_finite() || radius <= 1e-5 {
            return;
        }
        let segs = segments.clamp(8, 64);
        let safe_color = sanitize_rgba(color);
        let step = TAU / (segs as f32);

        for i in 0..segs {
            let a0 = (i as f32) * step;
            let a1 = ((i + 1) as f32) * step;
            let (s0, c0) = a0.sin_cos();
            let (s1, c1) = a1.sin_cos();

            // XZ 平面圆环
            self.push_segment(
                center + Vec3::new(c0 * radius, 0.0, s0 * radius),
                center + Vec3::new(c1 * radius, 0.0, s1 * radius),
                safe_color,
            );
            // XY 平面圆环
            self.push_segment(
                center + Vec3::new(c0 * radius, s0 * radius, 0.0),
                center + Vec3::new(c1 * radius, s1 * radius, 0.0),
                safe_color,
            );
            // YZ 平面圆环
            self.push_segment(
                center + Vec3::new(0.0, c0 * radius, s0 * radius),
                center + Vec3::new(0.0, c1 * radius, s1 * radius),
                safe_color,
            );
        }
    }

    /// Submits a Y-axis upright capsule wireframe on [`RenderLayer::DEBUG`] (for KCC visualization).
    pub fn capsule_wireframe(
        &mut self,
        center: Vec3,
        half_height: f32,
        radius: f32,
        color: [f32; 4],
    ) {
        if !self.accepts(RenderLayer::DEBUG) || !center.is_finite() {
            return;
        }
        if !half_height.is_finite() || half_height < 0.0 || !radius.is_finite() || radius <= 1e-5 {
            return;
        }

        let safe_color = sanitize_rgba(color);
        let top_center = center + Vec3::Y * half_height;
        let bottom_center = center - Vec3::Y * half_height;
        let segs = 16usize;
        let half_segs = segs / 2;
        let ring_step = TAU / (segs as f32);

        for i in 0..segs {
            let a0 = (i as f32) * ring_step;
            let a1 = ((i + 1) as f32) * ring_step;
            let (s0, c0) = a0.sin_cos();
            let (s1, c1) = a1.sin_cos();
            let off0 = Vec3::new(c0 * radius, 0.0, s0 * radius);
            let off1 = Vec3::new(c1 * radius, 0.0, s1 * radius);

            self.push_segment(top_center + off0, top_center + off1, safe_color);
            self.push_segment(bottom_center + off0, bottom_center + off1, safe_color);
        }

        if half_height > 1e-5 {
            for offset in [
                Vec3::new(radius, 0.0, 0.0),
                Vec3::new(-radius, 0.0, 0.0),
                Vec3::new(0.0, 0.0, radius),
                Vec3::new(0.0, 0.0, -radius),
            ] {
                self.push_segment(bottom_center + offset, top_center + offset, safe_color);
            }
        }

        let arc_step = PI / (half_segs as f32);
        for i in 0..half_segs {
            let a0 = (i as f32) * arc_step;
            let a1 = ((i + 1) as f32) * arc_step;
            let (s0, c0) = a0.sin_cos();
            let (s1, c1) = a1.sin_cos();

            // Top hemisphere arcs in XY and YZ planes.
            self.push_segment(
                top_center + Vec3::new(c0 * radius, s0 * radius, 0.0),
                top_center + Vec3::new(c1 * radius, s1 * radius, 0.0),
                safe_color,
            );
            self.push_segment(
                top_center + Vec3::new(0.0, s0 * radius, c0 * radius),
                top_center + Vec3::new(0.0, s1 * radius, c1 * radius),
                safe_color,
            );

            // Bottom hemisphere arcs in XY and YZ planes.
            self.push_segment(
                bottom_center + Vec3::new(c0 * radius, -s0 * radius, 0.0),
                bottom_center + Vec3::new(c1 * radius, -s1 * radius, 0.0),
                safe_color,
            );
            self.push_segment(
                bottom_center + Vec3::new(0.0, -s0 * radius, c0 * radius),
                bottom_center + Vec3::new(0.0, -s1 * radius, c1 * radius),
                safe_color,
            );
        }
    }

    /// Submits a 3D directional arrow wireframe on [`RenderLayer::DEBUG`] (for FlowField and normals).
    pub fn arrow(&mut self, start: Vec3, end: Vec3, head_len: f32, color: [f32; 4]) {
        if !self.accepts(RenderLayer::DEBUG)
            || !start.is_finite()
            || !end.is_finite()
            || !head_len.is_finite()
        {
            return;
        }
        let delta = end - start;
        let len = delta.length();
        if !len.is_finite() || len <= 1e-5 {
            return;
        }

        let safe_color = sanitize_rgba(color);
        self.push_segment(start, end, safe_color);

        let clamped_head = head_len.clamp(0.0, len * 0.5);
        if clamped_head <= 1e-5 {
            return;
        }

        let dir = delta / len;
        let ref_axis = if dir.y.abs() > 0.92 { Vec3::X } else { Vec3::Y };
        let side = dir.cross(ref_axis).normalize_or_zero();
        let up = side.cross(dir).normalize_or_zero();
        if !side.is_finite() || !up.is_finite() {
            return;
        }

        let base = end - dir * clamped_head;
        let wing = clamped_head * 0.45;
        self.push_segment(end, base + side * wing, safe_color);
        self.push_segment(end, base - side * wing, safe_color);
        self.push_segment(end, base + up * wing, safe_color);
        self.push_segment(end, base - up * wing, safe_color);
    }

    /// Submits a closed polygon boundary outline on [`RenderLayer::DEBUG`] (for NavMesh polygons).
    pub fn polygon_outline(&mut self, vertices: &[Vec3], color: [f32; 4]) {
        if !self.accepts(RenderLayer::DEBUG) || vertices.len() < 2 {
            return;
        }
        if !vertices.iter().all(|v| v.is_finite()) {
            return;
        }

        let safe_color = sanitize_rgba(color);
        for pair in vertices.windows(2) {
            self.push_segment(pair[0], pair[1], safe_color);
        }
        if vertices.len() >= 3 {
            self.push_segment(vertices[vertices.len() - 1], vertices[0], safe_color);
        }
    }

    /// 追加世界参考地面网格线框（直接复用 `unbound-3d-render::helpers::append_ground_grid`）。
    pub fn ground_grid(&mut self, config: &GroundGridConfig) {
        if !self.accepts(RenderLayer::DEBUG) {
            return;
        }
        append_ground_grid(&mut self.vertices, config);
    }

    fn accepts(&self, layer: RenderLayer) -> bool {
        self.enabled && self.enabled_layers.intersects(layer)
    }

    fn push_segment(&mut self, a: Vec3, b: Vec3, color: [f32; 4]) {
        self.vertices.push(LineVertex::new(a.to_array(), color));
        self.vertices.push(LineVertex::new(b.to_array(), color));
    }
}

fn sanitize_rgba(color: [f32; 4]) -> [f32; 4] {
    [
        if color[0].is_finite() {
            color[0].max(0.0)
        } else {
            1.0
        },
        if color[1].is_finite() {
            color[1].max(0.0)
        } else {
            1.0
        },
        if color[2].is_finite() {
            color[2].max(0.0)
        } else {
            1.0
        },
        if color[3].is_finite() {
            color[3].clamp(0.0, 1.0)
        } else {
            1.0
        },
    ]
}

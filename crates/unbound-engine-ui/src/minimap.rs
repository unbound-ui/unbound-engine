//! 确定性小地图 / 雷达投影器。
//!
//! 本模块实现世界 XZ 平面坐标到小地图局部矩形/圆形视口边界的纯 CPU 确定性投影、
//! 观察者朝向旋转（正北朝上 / 朝向朝上）、离屏边缘钳制与指向角计算、非有限输入
//! （`NaN` / `±Inf` / 退化视口 / 零缩放）零 panic 清洗，以及按稳定 ID 排序输出的
//! `BLAKE3` 状态哈希。

use core::f64::consts::{PI, TAU};

use unbound_engine_core::{Blake3Hasher, Vec2, Vec3, hash_to_hex};

/// 默认世界可见半径（世界单位）。
pub const DEFAULT_MINIMAP_WORLD_RADIUS: f32 = 100.0;

/// 允许的最小缩放倍率。
pub const MIN_MINIMAP_ZOOM: f32 = 1e-3;

/// 允许的最大缩放倍率。
pub const MAX_MINIMAP_ZOOM: f32 = 1e3;

/// 小地图/雷达边界几何形状。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum MinimapShape {
    /// 轴对齐矩形小地图。
    #[default]
    Rectangle,
    /// 内切圆形雷达。
    Circle,
}

impl MinimapShape {
    #[must_use]
    const fn hash_tag(self) -> u32 {
        match self {
            Self::Rectangle => 1,
            Self::Circle => 2,
        }
    }
}

/// 小地图朝向旋转模式。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum MinimapRotationMode {
    /// 固定正北朝上（不随观察者偏航角旋转）。
    #[default]
    NorthUp,
    /// 观察者朝向始终朝上（小地图内容按 `-yaw` 反向旋转）。
    HeadingUp,
}

impl MinimapRotationMode {
    #[must_use]
    const fn hash_tag(self) -> u32 {
        match self {
            Self::NorthUp => 1,
            Self::HeadingUp => 2,
        }
    }
}

/// 超出小地图可见范围时的边界处理策略。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum MinimapClampPolicy {
    /// 沿观察者到目标的射线方向钳制到小地图边缘，并保持可见以显示边缘指示器。
    #[default]
    ClampToEdge,
    /// 超出范围后隐藏标记（除非标记声明 `always_visible = true`）。
    HideOutOfBounds,
}

impl MinimapClampPolicy {
    #[must_use]
    const fn hash_tag(self) -> u32 {
        match self {
            Self::ClampToEdge => 1,
            Self::HideOutOfBounds => 2,
        }
    }
}

/// 小地图在逻辑 UI 画布上的视口区域定义。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MinimapViewport {
    /// 视口左上角逻辑坐标。
    pub origin: Vec2,
    /// 视口宽高（逻辑像素）。
    pub size: Vec2,
    /// 边缘钳制时的内缩留白（逻辑像素），防止边缘图标被外框裁切。
    pub edge_padding: f32,
}

impl Default for MinimapViewport {
    fn default() -> Self {
        Self {
            origin: Vec2::new(1640.0, 24.0),
            size: Vec2::new(256.0, 256.0),
            edge_padding: 12.0,
        }
    }
}

impl MinimapViewport {
    /// 构造经清洗的 [`MinimapViewport`]。
    #[must_use]
    pub fn new(origin: Vec2, size: Vec2) -> Self {
        Self {
            origin: sanitize_vec2(origin),
            size: Vec2::new(sanitize_non_neg(size.x), sanitize_non_neg(size.y)),
            edge_padding: 0.0,
        }
    }

    /// 由左上角与宽高标量构造 [`MinimapViewport`]。
    #[must_use]
    pub fn from_rect(x: f32, y: f32, width: f32, height: f32) -> Self {
        Self::new(Vec2::new(x, y), Vec2::new(width, height))
    }

    /// 设置边缘内缩留白（逻辑像素）。
    #[must_use]
    pub fn with_edge_padding(mut self, padding: f32) -> Self {
        self.edge_padding = sanitize_non_neg(padding);
        self
    }

    /// 返回清洗后的视口尺寸。
    #[must_use]
    pub fn sanitized_size(self) -> Vec2 {
        Vec2::new(sanitize_non_neg(self.size.x), sanitize_non_neg(self.size.y))
    }

    /// 返回视口局部中心点 `(width * 0.5, height * 0.5)`。
    #[must_use]
    pub fn local_center(self) -> Vec2 {
        let size = self.sanitized_size();
        Vec2::new(clean_zero(size.x * 0.5), clean_zero(size.y * 0.5))
    }

    /// 返回扣除 `edge_padding` 后的有效半宽高（严格非负有限）。
    #[must_use]
    pub fn inner_half_extents(self) -> Vec2 {
        let center = self.local_center();
        let pad = sanitize_non_neg(self.edge_padding);
        Vec2::new(
            clean_zero((center.x - pad).max(0.0)),
            clean_zero((center.y - pad).max(0.0)),
        )
    }

    /// 返回内切圆形雷达的有效半径（扣除 `edge_padding`，严格非负有限）。
    #[must_use]
    pub fn inner_radius(self) -> f32 {
        let half = self.inner_half_extents();
        clean_zero(half.x.min(half.y))
    }

    /// 视口有效投影区域是否退化（宽或高为 `0`）。
    #[must_use]
    pub fn is_degenerate(self) -> bool {
        let half = self.inner_half_extents();
        half.x <= 0.0 || half.y <= 0.0
    }
}

/// 确定性小地图投影配置。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MinimapConfig {
    /// 逻辑画布上的小地图视口。
    pub viewport: MinimapViewport,
    /// 小地图几何形状（矩形或圆形）。
    pub shape: MinimapShape,
    /// 朝向旋转模式（正北朝上或朝向朝上）。
    pub rotation_mode: MinimapRotationMode,
    /// 基准缩放（`zoom = 1.0`）下从中心到边缘对应的世界距离。
    pub world_radius: f32,
    /// 缩放倍率（越大越放大、视野越小；`<= 0` 或非有限值将自动清洗为 `1.0`）。
    pub zoom: f32,
    /// 是否将世界第二轴（常见 3D `+Z`）映射到小地图向下 `+Y`（默认 `true`）。
    pub invert_world_z: bool,
    /// 越界标记的钳制/隐藏策略。
    pub clamp_policy: MinimapClampPolicy,
}

impl Default for MinimapConfig {
    fn default() -> Self {
        Self {
            viewport: MinimapViewport::default(),
            shape: MinimapShape::Rectangle,
            rotation_mode: MinimapRotationMode::NorthUp,
            world_radius: DEFAULT_MINIMAP_WORLD_RADIUS,
            zoom: 1.0,
            invert_world_z: true,
            clamp_policy: MinimapClampPolicy::ClampToEdge,
        }
    }
}

impl MinimapConfig {
    /// 返回经安全清洗后的有效世界可见半径（严格正有限值，绝不除零）。
    #[must_use]
    pub fn effective_world_radius(self) -> f64 {
        let base_radius = if self.world_radius.is_finite() && self.world_radius > 1e-6 {
            f64::from(self.world_radius)
        } else {
            f64::from(DEFAULT_MINIMAP_WORLD_RADIUS)
        };
        let zoom = if self.zoom.is_finite() && self.zoom > 0.0 {
            f64::from(self.zoom.clamp(MIN_MINIMAP_ZOOM, MAX_MINIMAP_ZOOM))
        } else {
            1.0
        };
        let effective = base_radius / zoom;
        if effective.is_finite() && effective > 1e-6 {
            effective
        } else {
            f64::from(DEFAULT_MINIMAP_WORLD_RADIUS)
        }
    }
}

/// 小地图观察者（通常为玩家或主摄像机）状态。
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct MinimapObserver {
    /// 观察者在世界水平平面上的位置 `(x, z)`。
    pub world_position: Vec2,
    /// 观察者朝向偏航角（弧度，`0.0` 为正北 `-Z`，顺时针为正）。
    pub yaw_radians: f32,
}

impl MinimapObserver {
    /// 构造平面观察者状态。
    #[must_use]
    pub const fn new(world_position: Vec2, yaw_radians: f32) -> Self {
        Self {
            world_position,
            yaw_radians,
        }
    }

    /// 由 3D 世界坐标提取 `(x, z)` 水平位置构造观察者。
    #[must_use]
    pub const fn from_world_xz(world_position: Vec3, yaw_radians: f32) -> Self {
        Self {
            world_position: Vec2::new(world_position.x, world_position.z),
            yaw_radians,
        }
    }
}

/// 待投影的小地图单个世界标记输入。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MinimapMarkerInput {
    /// 稳定实体/标记 ID（批量投影最终按此字段严格升序输出）。
    pub id: u64,
    /// 标记渲染层/类别编号（调用方自定义）。
    pub layer: u16,
    /// 标记优先级。
    pub priority: i32,
    /// 标记在世界水平平面上的位置 `(x, z)`。
    pub world_position: Vec2,
    /// 可选标记朝向偏航角（弧度）。
    pub heading_radians: Option<f32>,
    /// 该标记越界时是否允许边缘钳制（与 `MinimapClampPolicy::ClampToEdge` 协同生效）。
    pub clamp_to_edge: bool,
    /// 即便超出边界且策略为隐藏，是否强制保留可见（如核心任务点）。
    pub always_visible: bool,
}

impl MinimapMarkerInput {
    /// 构造默认启用边缘钳制的 2D 水平面小地图标记。
    #[must_use]
    pub const fn new(id: u64, world_position: Vec2) -> Self {
        Self {
            id,
            layer: 0,
            priority: 0,
            world_position,
            heading_radians: None,
            clamp_to_edge: true,
            always_visible: false,
        }
    }

    /// 由 3D 世界坐标提取 `(x, z)` 构造小地图标记。
    #[must_use]
    pub const fn from_world_xz(id: u64, world_position: Vec3) -> Self {
        Self::new(id, Vec2::new(world_position.x, world_position.z))
    }

    /// 设置标记渲染层编号。
    #[must_use]
    pub const fn with_layer(mut self, layer: u16) -> Self {
        self.layer = layer;
        self
    }

    /// 设置标记优先级。
    #[must_use]
    pub const fn with_priority(mut self, priority: i32) -> Self {
        self.priority = priority;
        self
    }

    /// 设置标记自身世界朝向角（弧度）。
    #[must_use]
    pub const fn with_heading(mut self, heading_radians: f32) -> Self {
        self.heading_radians = Some(heading_radians);
        self
    }

    /// 设置该标记是否允许边缘钳制。
    #[must_use]
    pub const fn with_clamp_to_edge(mut self, clamp_to_edge: bool) -> Self {
        self.clamp_to_edge = clamp_to_edge;
        self
    }

    /// 设置是否强制保持可见。
    #[must_use]
    pub const fn with_always_visible(mut self, always_visible: bool) -> Self {
        self.always_visible = always_visible;
        self
    }
}

/// 单个标记投影到小地图空间后的确定性结果。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ProjectedMinimapMarker {
    /// 稳定实体/标记 ID。
    pub id: u64,
    /// 标记渲染层/类别编号。
    pub layer: u16,
    /// 标记优先级。
    pub priority: i32,
    /// 小地图局部像素坐标（原点在视口左上角，`[0..width, 0..height]`）。
    pub local_position: Vec2,
    /// 逻辑画布坐标（`viewport.origin + local_position`）。
    pub screen_position: Vec2,
    /// 相对小地图中心的归一化偏移（钳制后矩形落于 `[-1, 1]^2`，圆形落于单位圆内）。
    pub normalized_offset: Vec2,
    /// 标记到观察者的清洗后世界水平距离。
    pub distance_world: f32,
    /// 是否触发了小地图边界钳制。
    pub clamped: bool,
    /// 标记是否应参与绘制。
    pub visible: bool,
    /// 从小地图中心指向该标记的方向角（弧度，`atan2(dy, dx)`，用于边缘箭头朝向）。
    pub edge_indicator_angle: f32,
    /// 经小地图朝向旋转修正后的标记图标旋转角（弧度，归一化至 `[-PI, PI]`）。
    pub marker_rotation_radians: f32,
}

impl ProjectedMinimapMarker {
    /// 全部浮点字段是否严格有限。
    #[must_use]
    pub const fn is_finite(&self) -> bool {
        self.local_position.x.is_finite()
            && self.local_position.y.is_finite()
            && self.screen_position.x.is_finite()
            && self.screen_position.y.is_finite()
            && self.normalized_offset.x.is_finite()
            && self.normalized_offset.y.is_finite()
            && self.distance_world.is_finite()
            && self.edge_indicator_angle.is_finite()
            && self.marker_rotation_radians.is_finite()
    }
}

/// 确定性小地图 / 雷达投影器。
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct MinimapProjector {
    config: MinimapConfig,
}

impl MinimapProjector {
    /// 使用给定配置构造 [`MinimapProjector`]。
    #[must_use]
    pub const fn new(config: MinimapConfig) -> Self {
        Self { config }
    }

    /// 返回当前小地图配置。
    #[must_use]
    pub const fn config(&self) -> MinimapConfig {
        self.config
    }

    /// 更新小地图配置。
    pub fn set_config(&mut self, config: MinimapConfig) {
        self.config = config;
    }

    /// 投影单个世界标记到小地图局部与逻辑屏幕空间（极端/非有限输入零 panic）。
    #[must_use]
    pub fn project_marker(
        &self,
        observer: MinimapObserver,
        marker: MinimapMarkerInput,
    ) -> ProjectedMinimapMarker {
        let obs_pos = sanitize_vec2(observer.world_position);
        let mk_pos = sanitize_vec2(marker.world_position);
        let obs_yaw = normalize_angle_f64(sanitize_angle_f64(observer.yaw_radians));

        // 在 f64 中计算差值与距离，避免极端大坐标相减溢出为 Inf。
        let dx = f64::from(mk_pos.x) - f64::from(obs_pos.x);
        let dz = f64::from(mk_pos.y) - f64::from(obs_pos.y);
        let raw_dist = dx.hypot(dz);
        let distance_world = if raw_dist.is_finite() {
            clean_zero(raw_dist.min(f64::from(f32::MAX)) as f32)
        } else {
            f32::MAX
        };

        // 世界平面映射到小地图未旋转坐标系（+X 向右，+Y 向下）。
        let map_x = dx;
        let map_y = if self.config.invert_world_z { dz } else { -dz };

        let (rot_x, rot_y) = match self.config.rotation_mode {
            MinimapRotationMode::NorthUp => (map_x, map_y),
            MinimapRotationMode::HeadingUp => {
                let angle = -obs_yaw;
                let (sin_a, cos_a) = angle.sin_cos();
                (map_x * cos_a - map_y * sin_a, map_x * sin_a + map_y * cos_a)
            }
        };

        let edge_indicator_angle = if rot_x.abs() > 1e-12 || rot_y.abs() > 1e-12 {
            clean_zero(rot_y.atan2(rot_x) as f32)
        } else {
            0.0
        };

        let marker_rotation_radians = match marker.heading_radians {
            Some(heading) => {
                let h = sanitize_angle_f64(heading);
                let adjusted = match self.config.rotation_mode {
                    MinimapRotationMode::NorthUp => h,
                    MinimapRotationMode::HeadingUp => h - obs_yaw,
                };
                clean_zero(normalize_angle_f64(adjusted) as f32)
            }
            None => 0.0,
        };

        let effective_radius = self.config.effective_world_radius();
        let mut nx = rot_x / effective_radius;
        let mut ny = rot_y / effective_radius;
        if !nx.is_finite() {
            nx = 0.0;
        }
        if !ny.is_finite() {
            ny = 0.0;
        }

        let origin = sanitize_vec2(self.config.viewport.origin);
        let center = self.config.viewport.local_center();
        let half = self.config.viewport.inner_half_extents();

        // 退化视口保护：宽高为 0 时直接回落至视口中心，绝不产出 NaN。
        if half.x <= 0.0 || half.y <= 0.0 {
            let out_of_bounds = nx.hypot(ny) > 1e-9;
            let clamped = out_of_bounds;
            let visible = if !out_of_bounds {
                true
            } else {
                match self.config.clamp_policy {
                    MinimapClampPolicy::ClampToEdge => {
                        marker.clamp_to_edge || marker.always_visible
                    }
                    MinimapClampPolicy::HideOutOfBounds => marker.always_visible,
                }
            };
            let screen = Vec2::new(
                clean_zero(sanitize_f32(origin.x + center.x)),
                clean_zero(sanitize_f32(origin.y + center.y)),
            );
            return ProjectedMinimapMarker {
                id: marker.id,
                layer: marker.layer,
                priority: marker.priority,
                local_position: center,
                screen_position: screen,
                normalized_offset: Vec2::ZERO,
                distance_world,
                clamped,
                visible,
                edge_indicator_angle,
                marker_rotation_radians,
            };
        }

        let (clamped, norm_x, norm_y) = match self.config.shape {
            MinimapShape::Circle => {
                let r = nx.hypot(ny);
                if r > 1.0 && r.is_finite() {
                    (true, nx / r, ny / r)
                } else if !r.is_finite() {
                    let (sin_a, cos_a) = f64::from(edge_indicator_angle).sin_cos();
                    (true, cos_a, sin_a)
                } else {
                    (false, nx, ny)
                }
            }
            MinimapShape::Rectangle => {
                let max_axis = nx.abs().max(ny.abs());
                if max_axis > 1.0 && max_axis.is_finite() {
                    (true, nx / max_axis, ny / max_axis)
                } else if !max_axis.is_finite() {
                    let (sin_a, cos_a) = f64::from(edge_indicator_angle).sin_cos();
                    let m = cos_a.abs().max(sin_a.abs()).max(1e-9);
                    (true, cos_a / m, sin_a / m)
                } else {
                    (false, nx, ny)
                }
            }
        };

        let visible = if !clamped {
            true
        } else {
            match self.config.clamp_policy {
                MinimapClampPolicy::ClampToEdge => marker.clamp_to_edge || marker.always_visible,
                MinimapClampPolicy::HideOutOfBounds => marker.always_visible,
            }
        };

        let (local_x, local_y) = match self.config.shape {
            MinimapShape::Circle => {
                let radius_px = f64::from(self.config.viewport.inner_radius());
                (
                    f64::from(center.x) + norm_x * radius_px,
                    f64::from(center.y) + norm_y * radius_px,
                )
            }
            MinimapShape::Rectangle => (
                f64::from(center.x) + norm_x * f64::from(half.x),
                f64::from(center.y) + norm_y * f64::from(half.y),
            ),
        };

        let local_position = Vec2::new(
            clean_zero(sanitize_f32(local_x as f32)),
            clean_zero(sanitize_f32(local_y as f32)),
        );
        let screen_position = Vec2::new(
            clean_zero(sanitize_f32(origin.x + local_position.x)),
            clean_zero(sanitize_f32(origin.y + local_position.y)),
        );
        let normalized_offset = Vec2::new(
            clean_zero(sanitize_f32(norm_x as f32)),
            clean_zero(sanitize_f32(norm_y as f32)),
        );

        ProjectedMinimapMarker {
            id: marker.id,
            layer: marker.layer,
            priority: marker.priority,
            local_position,
            screen_position,
            normalized_offset,
            distance_world,
            clamped,
            visible,
            edge_indicator_angle,
            marker_rotation_radians,
        }
    }

    /// 批量投影小地图标记并按稳定 `id` 严格升序输出至复用缓冲区 `out`。
    ///
    /// 无论输入切片顺序如何打乱，输出结果与 `BLAKE3` 哈希均保持逐比特一致。
    pub fn project_batch(
        &self,
        observer: MinimapObserver,
        markers: &[MinimapMarkerInput],
        out: &mut Vec<ProjectedMinimapMarker>,
    ) {
        out.clear();
        if markers.is_empty() {
            return;
        }
        out.reserve(markers.len());
        for &marker in markers {
            out.push(self.project_marker(observer, marker));
        }
        out.sort_by_key(|entry| entry.id);
    }

    /// 批量投影小地图标记并直接返回结果的 32 字节标准 `BLAKE3` 哈希。
    pub fn project_batch_with_hash(
        &self,
        observer: MinimapObserver,
        markers: &[MinimapMarkerInput],
        out: &mut Vec<ProjectedMinimapMarker>,
    ) -> [u8; 32] {
        self.project_batch(observer, markers, out);
        minimap_projection_hash(out)
    }

    /// 计算当前小地图配置本身的确定性 `BLAKE3` 哈希。
    #[must_use]
    pub fn config_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_vec2(sanitize_vec2(self.config.viewport.origin));
        hasher.write_vec2(self.config.viewport.sanitized_size());
        hasher.write_f32(sanitize_non_neg(self.config.viewport.edge_padding));
        hasher.write_u32(self.config.shape.hash_tag());
        hasher.write_u32(self.config.rotation_mode.hash_tag());
        hasher.write_f64(self.config.effective_world_radius());
        hasher.write_bool(self.config.invert_world_z);
        hasher.write_u32(self.config.clamp_policy.hash_tag());
        hasher.finalize()
    }
}

/// 对小地图投影结果切片计算 32 字节标准 `BLAKE3` 确定性状态哈希。
#[must_use]
pub fn minimap_projection_hash(markers: &[ProjectedMinimapMarker]) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_u64(markers.len() as u64);
    for marker in markers {
        hasher.write_u64(marker.id);
        hasher.write_u32(u32::from(marker.layer));
        hasher.write_i32(marker.priority);
        hasher.write_vec2(marker.local_position);
        hasher.write_vec2(marker.screen_position);
        hasher.write_vec2(marker.normalized_offset);
        hasher.write_f32(marker.distance_world);
        hasher.write_bool(marker.clamped);
        hasher.write_bool(marker.visible);
        hasher.write_f32(marker.edge_indicator_angle);
        hasher.write_f32(marker.marker_rotation_radians);
    }
    hasher.finalize()
}

/// 对小地图投影结果切片计算 64 字符小写十六进制 `BLAKE3` 摘要。
#[must_use]
pub fn minimap_projection_hash_hex(markers: &[ProjectedMinimapMarker]) -> String {
    let digest = minimap_projection_hash(markers);
    hash_to_hex(&digest)
}

#[inline]
fn sanitize_f32(v: f32) -> f32 {
    if v.is_finite() { v } else { 0.0 }
}

#[inline]
fn sanitize_non_neg(v: f32) -> f32 {
    if v.is_finite() && v > 0.0 { v } else { 0.0 }
}

#[inline]
fn sanitize_vec2(v: Vec2) -> Vec2 {
    Vec2::new(clean_zero(sanitize_f32(v.x)), clean_zero(sanitize_f32(v.y)))
}

#[inline]
fn sanitize_angle_f64(angle: f32) -> f64 {
    if angle.is_finite() {
        f64::from(angle)
    } else {
        0.0
    }
}

#[inline]
fn normalize_angle_f64(angle: f64) -> f64 {
    if !angle.is_finite() {
        return 0.0;
    }
    let mut wrapped = (angle + PI).rem_euclid(TAU) - PI;
    if wrapped == -0.0 {
        wrapped = 0.0;
    }
    wrapped
}

#[inline]
fn clean_zero(v: f32) -> f32 {
    if v == 0.0 { 0.0 } else { v }
}

#[cfg(test)]
mod tests {
    use core::f32::consts::FRAC_PI_2;

    use super::*;

    #[test]
    fn rectangle_and_circle_clamping_preserve_bearing_and_bounds() {
        let viewport =
            MinimapViewport::from_rect(100.0, 50.0, 200.0, 200.0).with_edge_padding(10.0);
        let observer = MinimapObserver::new(Vec2::ZERO, 0.0);

        let rect_projector = MinimapProjector::new(MinimapConfig {
            viewport,
            shape: MinimapShape::Rectangle,
            world_radius: 100.0,
            ..MinimapConfig::default()
        });
        let far_diag = rect_projector.project_marker(
            observer,
            MinimapMarkerInput::new(1, Vec2::new(200.0, 100.0)),
        );
        assert!(far_diag.clamped);
        assert!(far_diag.visible);
        assert!((far_diag.normalized_offset.x - 1.0).abs() < 1e-5);
        assert!((far_diag.normalized_offset.y - 0.5).abs() < 1e-5);
        assert!((far_diag.local_position.x - 190.0).abs() < 1e-4);
        assert!((far_diag.local_position.y - 145.0).abs() < 1e-4);

        let circle_projector = MinimapProjector::new(MinimapConfig {
            viewport,
            shape: MinimapShape::Circle,
            world_radius: 100.0,
            ..MinimapConfig::default()
        });
        let far_circle = circle_projector.project_marker(
            observer,
            MinimapMarkerInput::new(2, Vec2::new(300.0, 400.0)),
        );
        assert!(far_circle.clamped);
        assert!(far_circle.visible);
        let r = far_circle.normalized_offset.length();
        assert!((r - 1.0).abs() < 1e-5);
        assert!((far_circle.normalized_offset.x - 0.6).abs() < 1e-5);
        assert!((far_circle.normalized_offset.y - 0.8).abs() < 1e-5);
    }

    #[test]
    fn heading_up_rotates_target_and_marker_heading() {
        let projector = MinimapProjector::new(MinimapConfig {
            viewport: MinimapViewport::from_rect(0.0, 0.0, 200.0, 200.0),
            shape: MinimapShape::Circle,
            rotation_mode: MinimapRotationMode::HeadingUp,
            world_radius: 100.0,
            ..MinimapConfig::default()
        });
        // 观察者朝东（+X，即 yaw = +PI/2），位于东侧 50 单位的目标旋转后应落于小地图正上方（-Y）。
        let observer = MinimapObserver::new(Vec2::ZERO, FRAC_PI_2);
        let target = MinimapMarkerInput::new(7, Vec2::new(50.0, 0.0)).with_heading(FRAC_PI_2);
        let res = projector.project_marker(observer, target);
        assert!(!res.clamped);
        assert!(res.normalized_offset.x.abs() < 1e-5);
        assert!((res.normalized_offset.y - (-0.5)).abs() < 1e-5);
        assert!(res.marker_rotation_radians.abs() < 1e-5);
    }

    #[test]
    fn degenerate_viewport_zero_zoom_and_non_finite_inputs_zero_panic() {
        let projector = MinimapProjector::new(MinimapConfig {
            viewport: MinimapViewport::from_rect(f32::NAN, f32::INFINITY, 0.0, -10.0)
                .with_edge_padding(f32::NAN),
            shape: MinimapShape::Circle,
            rotation_mode: MinimapRotationMode::HeadingUp,
            world_radius: 0.0,
            zoom: 0.0,
            invert_world_z: true,
            clamp_policy: MinimapClampPolicy::ClampToEdge,
        });
        let observer = MinimapObserver::new(Vec2::new(f32::NAN, f32::NEG_INFINITY), f32::INFINITY);
        let marker = MinimapMarkerInput::new(9, Vec2::new(f32::INFINITY, f32::NAN))
            .with_heading(f32::NEG_INFINITY);
        let projected = projector.project_marker(observer, marker);
        assert!(projected.is_finite());
    }
}

//! 3D NavMesh 离线烘焙（`rerecast 1.0.0` + `libm`）与运行时寻路（`landmass 0.9.3`）。
//!
//! 覆盖 `.navmesh` 紧凑二进制资产编解码、Y-up 到 `landmass` Z-up 坐标系桥接、
//! 多 Agent 寻路、`dodgy_2d` ORCA 局部避障、窄门确定性破死锁，以及 `AnimationLink`
//! 四态状态机与打断恢复。

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::fs;
use std::path::Path;
use std::sync::Arc;

use glam::{UVec3, Vec3A};
use landmass::{
    Agent, AgentId, AgentState, AnimationLink, AnimationLinkId, Archipelago, ArchipelagoOptions,
    CoordinateSystem, FromAgentRadius, HeightNavigationMesh, HeightPolygon, Island, IslandId,
    NavigationMesh, PathStep, PermittedAnimationLinks, PointSampleDistance3d,
    TargetReachedCondition, Transform as LandmassTransform, ValidNavigationMesh,
};
use rerecast::{
    AreaType, ConfigBuilder, DetailNavmesh, HeightfieldBuilder, PolygonNavmesh, TriMesh,
};
use unbound_engine_core::math::Vec3;

/// `.navmesh` 二进制资产魔数头部。
pub const NAVMESH_MAGIC: [u8; 4] = *b"UBNM";

/// `.navmesh` 二进制格式版本号。
pub const NAVMESH_FORMAT_VERSION: u32 = 1;

/// 窄门对称死锁判定的连续停滞 Tick 阈值（60 Hz 下约 `0.5s`）。
const STALL_TICK_THRESHOLD: u32 = 30;

/// 窄门停滞判定的净位移阈值（米）。
const STALL_DISTANCE_EPSILON: f32 = 0.05;

/// 引擎 Y-up 右手坐标系到 `landmass` Z-up 坐标系的零开销桥接类型。
///
/// 映射关系：`(x, y, z) -> (x, -z, y)`，保持右手系行列式为 `+1`。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct YUpCoordinateSystem;

impl CoordinateSystem for YUpCoordinateSystem {
    type Coordinate = Vec3;
    type SampleDistance = PointSampleDistance3d;

    const FLIP_POLYGONS: bool = false;

    #[inline]
    fn to_landmass(v: &Self::Coordinate) -> landmass::Vec3 {
        landmass::Vec3::new(v.x, -v.z, v.y)
    }

    #[inline]
    fn from_landmass(v: &landmass::Vec3) -> Self::Coordinate {
        Vec3::new(v.x, v.z, -v.y)
    }
}

/// 3D NavMesh 烘焙、编解码与运行时错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NavMeshError {
    /// 输入几何为空或缺少有效三角形。
    EmptyGeometry,
    /// 输入三角形索引越界。
    InvalidTriangleIndex {
        triangle: usize,
        vertex_count: usize,
    },
    /// 烘焙参数无效。
    InvalidBakeConfig(&'static str),
    /// `rerecast` 离线烘焙阶段失败。
    BakeFailed(String),
    /// 烘焙结果不包含任何可行走多边形。
    EmptyBakedMesh,
    /// `landmass` 网格校验失败。
    MeshValidationFailed(String),
    /// `.navmesh` 二进制资产解析失败。
    InvalidAssetFormat(&'static str),
    /// 文件读写失败。
    IoError(String),
    /// 查询的 Agent 句柄不存在。
    UnknownAgent(u64),
    /// 采样点不在任何合法 NavMesh 上或数据尚未刷新。
    SamplePointFailed(String),
    /// 无法在起终点之间找到可行走路径。
    PathNotFound(String),
    /// `AnimationLink` 状态转换非法。
    InvalidAnimationLinkState(&'static str),
}

impl fmt::Display for NavMeshError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyGeometry => write!(f, "input geometry has no triangles"),
            Self::InvalidTriangleIndex {
                triangle,
                vertex_count,
            } => write!(
                f,
                "triangle {triangle} references vertex out of bounds (vertex_count={vertex_count})"
            ),
            Self::InvalidBakeConfig(msg) => write!(f, "invalid navmesh bake config: {msg}"),
            Self::BakeFailed(msg) => write!(f, "rerecast navmesh bake failed: {msg}"),
            Self::EmptyBakedMesh => write!(f, "baked navmesh contains no walkable polygons"),
            Self::MeshValidationFailed(msg) => {
                write!(f, "landmass navmesh validation failed: {msg}")
            }
            Self::InvalidAssetFormat(msg) => write!(f, "invalid .navmesh binary asset: {msg}"),
            Self::IoError(msg) => write!(f, "navmesh io error: {msg}"),
            Self::UnknownAgent(handle) => write!(f, "unknown nav agent handle: {handle}"),
            Self::SamplePointFailed(msg) => write!(f, "navmesh point sample failed: {msg}"),
            Self::PathNotFound(msg) => write!(f, "navmesh pathfinding failed: {msg}"),
            Self::InvalidAnimationLinkState(msg) => {
                write!(f, "invalid animation link state: {msg}")
            }
        }
    }
}

impl std::error::Error for NavMeshError {}

/// 离线烘焙输入三角网格几何（Y-up 世界空间）。
#[derive(Debug, Clone, Default)]
pub struct NavMeshInputGeometry {
    /// 世界空间顶点列表。
    pub vertices: Vec<Vec3>,
    /// 三角形顶点索引列表。
    pub indices: Vec<[u32; 3]>,
}

impl NavMeshInputGeometry {
    /// 创建空几何容器。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 添加单个三角形（默认要求从 +Y 观察为逆时针绕序以获得向上法线）。
    pub fn add_triangle(&mut self, a: Vec3, b: Vec3, c: Vec3) {
        let base = self.vertices.len() as u32;
        self.vertices.extend_from_slice(&[a, b, c]);
        self.indices.push([base, base + 1, base + 2]);
    }

    /// 添加水平或倾斜四边形表面（按 `a -> b -> c -> d` 逆时针拆为两个三角形）。
    pub fn add_quad(&mut self, a: Vec3, b: Vec3, c: Vec3, d: Vec3) {
        let base = self.vertices.len() as u32;
        self.vertices.extend_from_slice(&[a, b, c, d]);
        self.indices.push([base, base + 1, base + 2]);
        self.indices.push([base, base + 2, base + 3]);
    }

    /// 添加与 XZ 平行的矩形可行走平台（位于高度 `y`）。
    pub fn add_horizontal_plate(&mut self, min_x: f32, max_x: f32, min_z: f32, max_z: f32, y: f32) {
        let a = Vec3::new(min_x, y, min_z);
        let b = Vec3::new(min_x, y, max_z);
        let c = Vec3::new(max_x, y, max_z);
        let d = Vec3::new(max_x, y, min_z);
        self.add_quad(a, b, c, d);
    }

    /// 添加轴对齐实心长方体障碍（完整 6 个面，供体素光栅化阻挡可行走空间）。
    pub fn add_box(&mut self, min: Vec3, max: Vec3) {
        let x0 = min.x.min(max.x);
        let x1 = min.x.max(max.x);
        let y0 = min.y.min(max.y);
        let y1 = min.y.max(max.y);
        let z0 = min.z.min(max.z);
        let z1 = min.z.max(max.z);

        // 顶面 (+Y)
        self.add_quad(
            Vec3::new(x0, y1, z0),
            Vec3::new(x0, y1, z1),
            Vec3::new(x1, y1, z1),
            Vec3::new(x1, y1, z0),
        );
        // 底面 (-Y)
        self.add_quad(
            Vec3::new(x0, y0, z0),
            Vec3::new(x1, y0, z0),
            Vec3::new(x1, y0, z1),
            Vec3::new(x0, y0, z1),
        );
        // 前面 (+Z)
        self.add_quad(
            Vec3::new(x0, y0, z1),
            Vec3::new(x1, y0, z1),
            Vec3::new(x1, y1, z1),
            Vec3::new(x0, y1, z1),
        );
        // 后面 (-Z)
        self.add_quad(
            Vec3::new(x1, y0, z0),
            Vec3::new(x0, y0, z0),
            Vec3::new(x0, y1, z0),
            Vec3::new(x1, y1, z0),
        );
        // 右面 (+X)
        self.add_quad(
            Vec3::new(x1, y0, z1),
            Vec3::new(x1, y0, z0),
            Vec3::new(x1, y1, z0),
            Vec3::new(x1, y1, z1),
        );
        // 左面 (-X)
        self.add_quad(
            Vec3::new(x0, y0, z0),
            Vec3::new(x0, y0, z1),
            Vec3::new(x0, y1, z1),
            Vec3::new(x0, y1, z0),
        );
    }
}

/// 离线 3D NavMesh 烘焙参数配置。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct NavMeshBakeConfig {
    /// 代理碰撞半径（米）。
    pub agent_radius: f32,
    /// 代理站立高度（米）。
    pub agent_height: f32,
    /// 最大可跨越台阶高度（米）。
    pub walkable_climb: f32,
    /// 最大可行走坡度角（弧度）。
    pub walkable_slope_angle_rad: f32,
    /// 水平体素细分系数（`cell_size = agent_radius / cell_size_fraction`）。
    pub cell_size_fraction: f32,
    /// 垂直体素细分系数（`cell_height = agent_radius / cell_height_fraction`）。
    pub cell_height_fraction: f32,
    /// 最小孤立区域边长（体素单位）。
    pub min_region_size: u16,
    /// 区域合并阈值边长（体素单位）。
    pub merge_region_size: u16,
    /// 单个凸多边形最大顶点数（至少为 `3`）。
    pub max_vertices_per_polygon: u16,
    /// 高度细节网格采样间距倍率。
    pub detail_sample_dist: f32,
    /// 高度细节网格最大误差倍率。
    pub detail_sample_max_error: f32,
}

impl Default for NavMeshBakeConfig {
    fn default() -> Self {
        Self {
            agent_radius: 0.4,
            agent_height: 1.8,
            walkable_climb: 0.4,
            walkable_slope_angle_rad: 45.0_f32.to_radians(),
            cell_size_fraction: 2.0,
            cell_height_fraction: 4.0,
            min_region_size: 4,
            merge_region_size: 16,
            max_vertices_per_polygon: 6,
            detail_sample_dist: 6.0,
            detail_sample_max_error: 1.0,
        }
    }
}

/// 高度细化子网格描述符（对应 `landmass::HeightPolygon`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NavMeshHeightPolygon {
    /// 顶点池起始偏移。
    pub base_vertex_index: u32,
    /// 子网格顶点数量。
    pub vertex_count: u32,
    /// 三角形池起始偏移。
    pub base_triangle_index: u32,
    /// 子网格三角形数量。
    pub triangle_count: u32,
}

/// 高度细化网格数据（对应 `rerecast::DetailNavmesh` -> `landmass::HeightNavigationMesh`）。
#[derive(Debug, Clone, PartialEq)]
pub struct NavMeshHeightAsset {
    /// 与主多边形一一对应的高度子网格描述。
    pub polygons: Vec<NavMeshHeightPolygon>,
    /// 世界空间细化顶点池。
    pub vertices: Vec<Vec3>,
    /// 局部索引三角形列表（相对各自子网格的 `base_vertex_index`）。
    pub triangles: Vec<[u8; 3]>,
}

/// 离线烘焙输出的 `.navmesh` 资产数据。
#[derive(Debug, Clone, PartialEq)]
pub struct NavMeshAsset {
    /// 烘焙时使用的代理半径（米）。
    pub agent_radius: f32,
    /// 烘焙时使用的代理高度（米）。
    pub agent_height: f32,
    /// 世界空间导航顶点列表（Y-up）。
    pub vertices: Vec<Vec3>,
    /// 凸多边形顶点索引列表（已规范化绕序）。
    pub polygons: Vec<Vec<u32>>,
    /// 每个多边形对应的区域类型索引。
    pub polygon_type_indices: Vec<u32>,
    /// 可选高度细化网格，提升高低起伏表面的 `sample_point` 精度。
    pub height_mesh: Option<NavMeshHeightAsset>,
}

impl NavMeshAsset {
    /// 返回多边形总数。
    #[must_use]
    pub fn polygon_count(&self) -> usize {
        self.polygons.len()
    }

    /// 转换为 `landmass` 运行时可直接挂载的已校验导航网格。
    pub fn to_landmass_mesh(
        &self,
    ) -> Result<Arc<ValidNavigationMesh<YUpCoordinateSystem>>, NavMeshError> {
        if self.polygons.is_empty() {
            return Err(NavMeshError::EmptyBakedMesh);
        }

        let polygons: Vec<Vec<usize>> = self
            .polygons
            .iter()
            .map(|poly| poly.iter().map(|&idx| idx as usize).collect())
            .collect();
        let polygon_type_indices: Vec<usize> = self
            .polygon_type_indices
            .iter()
            .map(|&idx| idx as usize)
            .collect();

        let height_mesh = self.height_mesh.as_ref().map(|hm| HeightNavigationMesh {
            polygons: hm
                .polygons
                .iter()
                .map(|p| HeightPolygon {
                    base_vertex_index: p.base_vertex_index,
                    vertex_count: p.vertex_count,
                    base_triangle_index: p.base_triangle_index,
                    triangle_count: p.triangle_count,
                })
                .collect(),
            vertices: hm.vertices.clone(),
            triangles: hm.triangles.clone(),
        });

        let nav_mesh = NavigationMesh::<YUpCoordinateSystem> {
            vertices: self.vertices.clone(),
            polygons,
            polygon_type_indices,
            height_mesh,
        };

        nav_mesh
            .validate()
            .map(Arc::new)
            .map_err(|err| NavMeshError::MeshValidationFailed(err.to_string()))
    }

    /// 序列化为紧凑、确定性的小端 `.navmesh` 二进制字节流。
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&NAVMESH_MAGIC);
        buf.extend_from_slice(&NAVMESH_FORMAT_VERSION.to_le_bytes());
        write_f32_le(&mut buf, self.agent_radius);
        write_f32_le(&mut buf, self.agent_height);

        write_u32_le(&mut buf, self.vertices.len() as u32);
        for v in &self.vertices {
            write_vec3_le(&mut buf, *v);
        }

        write_u32_le(&mut buf, self.polygons.len() as u32);
        for (poly, &type_idx) in self.polygons.iter().zip(self.polygon_type_indices.iter()) {
            write_u32_le(&mut buf, type_idx);
            write_u32_le(&mut buf, poly.len() as u32);
            for &vertex_idx in poly {
                write_u32_le(&mut buf, vertex_idx);
            }
        }

        match &self.height_mesh {
            None => buf.push(0),
            Some(hm) => {
                buf.push(1);
                write_u32_le(&mut buf, hm.polygons.len() as u32);
                for p in &hm.polygons {
                    write_u32_le(&mut buf, p.base_vertex_index);
                    write_u32_le(&mut buf, p.vertex_count);
                    write_u32_le(&mut buf, p.base_triangle_index);
                    write_u32_le(&mut buf, p.triangle_count);
                }
                write_u32_le(&mut buf, hm.vertices.len() as u32);
                for v in &hm.vertices {
                    write_vec3_le(&mut buf, *v);
                }
                write_u32_le(&mut buf, hm.triangles.len() as u32);
                for tri in &hm.triangles {
                    buf.extend_from_slice(tri);
                }
            }
        }

        buf
    }

    /// 从 `.navmesh` 二进制字节流反序列化导航网格资产（按剩余字节校验容量防 OOM）。
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, NavMeshError> {
        let mut cursor = BinaryCursor::new(bytes);
        let magic = cursor.read_exact::<4>()?;
        if magic != NAVMESH_MAGIC {
            return Err(NavMeshError::InvalidAssetFormat("magic header mismatch"));
        }
        let version = cursor.read_u32()?;
        if version != NAVMESH_FORMAT_VERSION {
            return Err(NavMeshError::InvalidAssetFormat(
                "unsupported navmesh format version",
            ));
        }

        let agent_radius = cursor.read_f32()?;
        let agent_height = cursor.read_f32()?;

        let vertex_count = cursor.read_checked_count(12)?;
        let mut vertices = Vec::with_capacity(vertex_count);
        for _ in 0..vertex_count {
            vertices.push(cursor.read_vec3()?);
        }

        // 每个多边形至少占用 8 字节头部（type_idx + len）。
        let poly_count = cursor.read_checked_count(8)?;
        let mut polygons = Vec::with_capacity(poly_count);
        let mut polygon_type_indices = Vec::with_capacity(poly_count);
        for _ in 0..poly_count {
            let type_idx = cursor.read_u32()?;
            let len = cursor.read_checked_count(4)?;
            let mut poly = Vec::with_capacity(len);
            for _ in 0..len {
                poly.push(cursor.read_u32()?);
            }
            polygon_type_indices.push(type_idx);
            polygons.push(poly);
        }

        let has_height = cursor.read_u8()?;
        let height_mesh = match has_height {
            0 => None,
            1 => {
                let hp_count = cursor.read_checked_count(16)?;
                let mut hm_polygons = Vec::with_capacity(hp_count);
                for _ in 0..hp_count {
                    hm_polygons.push(NavMeshHeightPolygon {
                        base_vertex_index: cursor.read_u32()?,
                        vertex_count: cursor.read_u32()?,
                        base_triangle_index: cursor.read_u32()?,
                        triangle_count: cursor.read_u32()?,
                    });
                }
                let hv_count = cursor.read_checked_count(12)?;
                let mut hm_vertices = Vec::with_capacity(hv_count);
                for _ in 0..hv_count {
                    hm_vertices.push(cursor.read_vec3()?);
                }
                let ht_count = cursor.read_checked_count(3)?;
                let mut hm_triangles = Vec::with_capacity(ht_count);
                for _ in 0..ht_count {
                    hm_triangles.push(cursor.read_exact::<3>()?);
                }
                Some(NavMeshHeightAsset {
                    polygons: hm_polygons,
                    vertices: hm_vertices,
                    triangles: hm_triangles,
                })
            }
            _ => {
                return Err(NavMeshError::InvalidAssetFormat(
                    "invalid height mesh flag byte",
                ));
            }
        };

        if !cursor.is_eof() {
            return Err(NavMeshError::InvalidAssetFormat(
                "unexpected trailing bytes in navmesh asset",
            ));
        }

        Ok(Self {
            agent_radius,
            agent_height,
            vertices,
            polygons,
            polygon_type_indices,
            height_mesh,
        })
    }

    /// 将资产写入磁盘 `.navmesh` 文件。
    pub fn save_to_file(&self, path: &Path) -> Result<(), NavMeshError> {
        let bytes = self.to_bytes();
        fs::write(path, bytes).map_err(|err| NavMeshError::IoError(err.to_string()))
    }

    /// 从磁盘 `.navmesh` 文件加载资产。
    pub fn load_from_file(path: &Path) -> Result<Self, NavMeshError> {
        let bytes = fs::read(path).map_err(|err| NavMeshError::IoError(err.to_string()))?;
        Self::from_bytes(&bytes)
    }

    /// 计算资产字节流的确定性 BLAKE3 哈希。
    #[must_use]
    pub fn deterministic_hash(&self) -> [u8; 32] {
        *blake3::hash(&self.to_bytes()).as_bytes()
    }
}

/// 使用 `rerecast 1.0.0`（`libm` 确定性数学）将 3D 三角网格离线烘焙为 `.navmesh` 资产。
pub fn bake_navmesh(
    geometry: &NavMeshInputGeometry,
    config: &NavMeshBakeConfig,
) -> Result<NavMeshAsset, NavMeshError> {
    if geometry.indices.is_empty() || geometry.vertices.is_empty() {
        return Err(NavMeshError::EmptyGeometry);
    }
    if !config.agent_radius.is_finite() || config.agent_radius <= 0.0 {
        return Err(NavMeshError::InvalidBakeConfig(
            "agent_radius must be positive and finite",
        ));
    }
    if !config.agent_height.is_finite() || config.agent_height <= 0.0 {
        return Err(NavMeshError::InvalidBakeConfig(
            "agent_height must be positive and finite",
        ));
    }
    if !config.cell_size_fraction.is_finite() || config.cell_size_fraction <= 0.0 {
        return Err(NavMeshError::InvalidBakeConfig(
            "cell_size_fraction must be positive and finite",
        ));
    }
    if !config.cell_height_fraction.is_finite() || config.cell_height_fraction <= 0.0 {
        return Err(NavMeshError::InvalidBakeConfig(
            "cell_height_fraction must be positive and finite",
        ));
    }
    if config.max_vertices_per_polygon < 3 {
        return Err(NavMeshError::InvalidBakeConfig(
            "max_vertices_per_polygon must be at least 3",
        ));
    }

    let vertex_count = geometry.vertices.len();
    for (tri_idx, tri) in geometry.indices.iter().enumerate() {
        if (tri[0] as usize) >= vertex_count
            || (tri[1] as usize) >= vertex_count
            || (tri[2] as usize) >= vertex_count
        {
            return Err(NavMeshError::InvalidTriangleIndex {
                triangle: tri_idx,
                vertex_count,
            });
        }
    }

    let mut trimesh = TriMesh {
        vertices: geometry
            .vertices
            .iter()
            .map(|v| Vec3A::new(v.x, v.y, v.z))
            .collect(),
        indices: geometry
            .indices
            .iter()
            .map(|tri| UVec3::new(tri[0], tri[1], tri[2]))
            .collect(),
        area_types: vec![AreaType::NOT_WALKABLE; geometry.indices.len()],
    };
    trimesh.mark_walkable_triangles(config.walkable_slope_angle_rad);

    let aabb = trimesh.compute_aabb().ok_or(NavMeshError::EmptyGeometry)?;

    let recast_config = ConfigBuilder {
        aabb,
        agent_radius: config.agent_radius,
        agent_height: config.agent_height,
        walkable_climb: config.walkable_climb,
        walkable_slope_angle: config.walkable_slope_angle_rad,
        cell_size_fraction: config.cell_size_fraction,
        cell_height_fraction: config.cell_height_fraction,
        min_region_size: config.min_region_size,
        merge_region_size: config.merge_region_size,
        max_vertices_per_polygon: config.max_vertices_per_polygon,
        detail_sample_dist: config.detail_sample_dist,
        detail_sample_max_error: config.detail_sample_max_error,
        ..ConfigBuilder::default()
    }
    .build();

    let mut heightfield = HeightfieldBuilder {
        aabb: recast_config.aabb,
        cell_size: recast_config.cell_size,
        cell_height: recast_config.cell_height,
    }
    .build()
    .map_err(|err| NavMeshError::BakeFailed(err.to_string()))?;

    heightfield
        .rasterize_triangles(&trimesh, recast_config.walkable_climb)
        .map_err(|err| NavMeshError::BakeFailed(err.to_string()))?;
    heightfield.filter_low_hanging_walkable_obstacles(recast_config.walkable_climb);
    heightfield.filter_ledge_spans(recast_config.walkable_height, recast_config.walkable_climb);
    heightfield.filter_walkable_low_height_spans(recast_config.walkable_height);

    let mut compact_heightfield = heightfield
        .into_compact(recast_config.walkable_height, recast_config.walkable_climb)
        .map_err(|err| NavMeshError::BakeFailed(err.to_string()))?;
    compact_heightfield.erode_walkable_area(recast_config.walkable_radius);
    compact_heightfield.build_distance_field();
    compact_heightfield
        .build_regions(
            recast_config.border_size,
            recast_config.min_region_area,
            recast_config.merge_region_area,
        )
        .map_err(|err| NavMeshError::BakeFailed(err.to_string()))?;

    let contours = compact_heightfield.build_contours(
        recast_config.max_simplification_error,
        recast_config.max_edge_len,
        recast_config.contour_flags,
    );
    let poly_mesh = contours
        .into_polygon_mesh(recast_config.max_vertices_per_polygon)
        .map_err(|err| NavMeshError::BakeFailed(err.to_string()))?;

    if poly_mesh.polygon_count() == 0 {
        return Err(NavMeshError::EmptyBakedMesh);
    }

    let detail_mesh = DetailNavmesh::new(
        &poly_mesh,
        &compact_heightfield,
        recast_config.detail_sample_dist,
        recast_config.detail_sample_max_error,
    )
    .map_err(|err| NavMeshError::BakeFailed(err.to_string()))?;

    convert_recast_to_asset(&poly_mesh, &detail_mesh, config)
}

/// 将 `rerecast` 的 `PolygonNavmesh` 与 `DetailNavmesh` 转换为引擎 `.navmesh` 资产。
fn convert_recast_to_asset(
    poly_mesh: &PolygonNavmesh,
    detail_mesh: &DetailNavmesh,
    config: &NavMeshBakeConfig,
) -> Result<NavMeshAsset, NavMeshError> {
    let orig = poly_mesh.aabb.min;
    let cs = poly_mesh.cell_size;
    let ch = poly_mesh.cell_height;

    let vertices: Vec<Vec3> = poly_mesh
        .vertices
        .iter()
        .map(|v| {
            Vec3::new(
                orig.x + f32::from(v.x) * cs,
                orig.y + f32::from(v.y) * ch,
                orig.z + f32::from(v.z) * cs,
            )
        })
        .collect();

    let nvp = poly_mesh.max_vertices_per_polygon as usize;
    let poly_count = poly_mesh.polygon_count();
    let mut polygons = Vec::with_capacity(poly_count);
    let mut polygon_type_indices = Vec::with_capacity(poly_count);
    let mut kept_poly_indices = Vec::with_capacity(poly_count);

    for poly_idx in 0..poly_count {
        let start = poly_idx * nvp;
        let end = start + nvp;
        let Some(slice) = poly_mesh.polygons.get(start..end) else {
            continue;
        };
        let mut indices: Vec<u32> = slice
            .iter()
            .copied()
            .take_while(|&v| v != PolygonNavmesh::NO_INDEX)
            .map(u32::from)
            .collect();
        if indices.len() < 3 {
            continue;
        }
        // 在 `landmass` XY 平面确保多边形为逆时针（CCW）绕序。
        if polygon_signed_area_landmass(&vertices, &indices) < 0.0 {
            indices.reverse();
        }
        let area = poly_mesh
            .areas
            .get(poly_idx)
            .copied()
            .unwrap_or(AreaType::DEFAULT_WALKABLE);
        let type_idx = if area == AreaType::DEFAULT_WALKABLE {
            0_u32
        } else {
            u32::from(area.0)
        };
        polygons.push(indices);
        polygon_type_indices.push(type_idx);
        kept_poly_indices.push(poly_idx);
    }

    if polygons.is_empty() {
        return Err(NavMeshError::EmptyBakedMesh);
    }

    let height_mesh = build_height_asset_if_compatible(detail_mesh, &kept_poly_indices);

    let asset = NavMeshAsset {
        agent_radius: config.agent_radius,
        agent_height: config.agent_height,
        vertices,
        polygons,
        polygon_type_indices,
        height_mesh,
    };

    // 烘焙输出前执行一次 `landmass` 校验，确保离线产物可直接安全挂载。
    let _ = asset.to_landmass_mesh()?;
    Ok(asset)
}

/// 将 `rerecast::DetailNavmesh` 按保留的多边形下标转换为 `NavMeshHeightAsset` 并统一三角形为 CCW 绕序。
fn build_height_asset_if_compatible(
    detail_mesh: &DetailNavmesh,
    kept_poly_indices: &[usize],
) -> Option<NavMeshHeightAsset> {
    let vertices: Vec<Vec3> = detail_mesh
        .vertices
        .iter()
        .map(|v| Vec3::new(v.x, v.y, v.z))
        .collect();
    let mut polygons = Vec::with_capacity(kept_poly_indices.len());
    let mut triangles = Vec::with_capacity(detail_mesh.triangles.len());

    for &poly_idx in kept_poly_indices {
        let sub = detail_mesh.meshes.get(poly_idx)?;
        let base_v = sub.base_vertex_index as usize;
        let count_v = sub.vertex_count as usize;
        let base_t = sub.base_triangle_index as usize;
        let count_t = sub.triangle_count as usize;
        let end_v = base_v.checked_add(count_v)?;
        let end_t = base_t.checked_add(count_t)?;
        if end_v > vertices.len() || end_t > detail_mesh.triangles.len() {
            return None;
        }

        let new_base_t = u32::try_from(triangles.len()).ok()?;
        let sub_tris = detail_mesh.triangles.get(base_t..end_t)?;
        for tri in sub_tris {
            let [a, b, c] = *tri;
            if usize::from(a) >= count_v || usize::from(b) >= count_v || usize::from(c) >= count_v {
                return None;
            }
            let va = YUpCoordinateSystem::to_landmass(vertices.get(base_v + usize::from(a))?);
            let vb = YUpCoordinateSystem::to_landmass(vertices.get(base_v + usize::from(b))?);
            let vc = YUpCoordinateSystem::to_landmass(vertices.get(base_v + usize::from(c))?);
            let cross = (vb.x - va.x) * (vc.y - va.y) - (vb.y - va.y) * (vc.x - va.x);
            if cross < 0.0 {
                triangles.push([a, c, b]);
            } else {
                triangles.push([a, b, c]);
            }
        }

        polygons.push(NavMeshHeightPolygon {
            base_vertex_index: sub.base_vertex_index,
            vertex_count: sub.vertex_count,
            base_triangle_index: new_base_t,
            triangle_count: sub.triangle_count,
        });
    }

    Some(NavMeshHeightAsset {
        polygons,
        vertices,
        triangles,
    })
}

/// 计算多边形在 `landmass` XY 投影面上的有符号面积（正值表示 CCW）。
fn polygon_signed_area_landmass(vertices: &[Vec3], indices: &[u32]) -> f32 {
    let mut area = 0.0_f32;
    let n = indices.len();
    for i in 0..n {
        let a = YUpCoordinateSystem::to_landmass(&vertices[indices[i] as usize]);
        let b = YUpCoordinateSystem::to_landmass(&vertices[indices[(i + 1) % n] as usize]);
        area += a.x * b.y - b.x * a.y;
    }
    area * 0.5
}

/// 路径查询步骤（引擎 Y-up 坐标）。
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum NavPathStep {
    /// 可直接步行的路径拐点。
    Waypoint(Vec3),
    /// 需要执行跨越/攀爬动作的 `AnimationLink` 段。
    AnimationLink {
        /// 链接起点世界坐标。
        start_point: Vec3,
        /// 链接终点世界坐标。
        end_point: Vec3,
        /// 关联的链接句柄。
        link_handle: Option<u64>,
    },
}

/// `AnimationLink` 四态穿越状态机（支持受击/死亡/PIE 退出时安全打断回落）。
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum AnimationLinkPhase {
    /// 未处于跨层链接流程。
    Idle,
    /// 已抵达链接入口，等待触发跨层动作。
    Approaching {
        /// 关联的 `AnimationLink` 句柄。
        link_handle: Option<u64>,
        /// 链接入口坐标。
        start_point: Vec3,
        /// 链接出口坐标。
        end_point: Vec3,
    },
    /// 正在跨层穿越中（暂停 `landmass` 常规速度驱动）。
    Traversing {
        /// 关联的 `AnimationLink` 句柄。
        link_handle: Option<u64>,
        /// 链接入口坐标。
        start_point: Vec3,
        /// 链接出口坐标。
        end_point: Vec3,
        /// 进入前的最近合法安全点，供中途打断回落。
        safe_entry_point: Vec3,
        /// 穿越进度 `[0.0, 1.0]`。
        progress: f32,
    },
    /// 穿越完成或被打断后的合法落点恢复态。
    Recovering {
        /// 恢复后的合法 NavMesh 坐标。
        target_point: Vec3,
    },
}

/// 运行时导航代理配置。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct NavAgentConfig {
    /// 代理避障半径（米）。
    pub radius: f32,
    /// 期望巡航速度（米/秒）。
    pub desired_speed: f32,
    /// 最大避障速度（米/秒）。
    pub max_speed: f32,
    /// 抵达目标的判定距离（米）；`None` 时默认使用 `radius`。
    pub target_reached_distance: Option<f32>,
}

impl Default for NavAgentConfig {
    fn default() -> Self {
        Self {
            radius: 0.4,
            desired_speed: 3.5,
            max_speed: 5.0,
            target_reached_distance: None,
        }
    }
}

/// 单个代理的内部运行时跟踪记录。
#[derive(Debug, Clone)]
struct NavAgentEntry {
    id: AgentId,
    link_phase: AnimationLinkPhase,
    last_anchor_pos: Vec3,
    stall_ticks: u32,
    desired_velocity_override: Option<Vec3>,
}

/// 基于 `landmass 0.9.3` 的 3D 导航运行时（含多 Agent、ORCA 避障与 `AnimationLink` 状态机）。
pub struct NavRuntime {
    archipelago: Archipelago<YUpCoordinateSystem>,
    next_handle: u64,
    islands: BTreeMap<u64, IslandId>,
    links: BTreeMap<u64, AnimationLinkId>,
    link_id_to_handle: BTreeMap<AnimationLinkId, u64>,
    agents: BTreeMap<u64, NavAgentEntry>,
}

impl NavRuntime {
    /// 按默认代理半径创建 3D 导航运行时。
    #[must_use]
    pub fn new(agent_radius: f32) -> Self {
        let safe_radius = if agent_radius.is_finite() && agent_radius > 0.0 {
            agent_radius
        } else {
            0.4
        };
        let mut options = ArchipelagoOptions::<YUpCoordinateSystem>::from_agent_radius(safe_radius);
        options.point_sample_distance.horizontal_distance = (safe_radius * 0.5).max(0.2);
        options.point_sample_distance.distance_above = safe_radius.max(0.5);
        options.point_sample_distance.distance_below = (safe_radius * 1.5).max(0.6);
        options
            .point_sample_distance
            .animation_link_max_vertical_distance = safe_radius.max(0.5);
        Self::with_options(options)
    }

    /// 使用自定义 `ArchipelagoOptions` 创建 3D 导航运行时。
    #[must_use]
    pub fn with_options(options: ArchipelagoOptions<YUpCoordinateSystem>) -> Self {
        Self {
            archipelago: Archipelago::new(options),
            next_handle: 1,
            islands: BTreeMap::new(),
            links: BTreeMap::new(),
            link_id_to_handle: BTreeMap::new(),
            agents: BTreeMap::new(),
        }
    }

    /// 分配单调递增的确定性句柄。
    fn alloc_handle(&mut self) -> u64 {
        let handle = self.next_handle;
        self.next_handle = self.next_handle.saturating_add(1);
        handle
    }

    /// 将 `.navmesh` 资产校验并挂载为运行时 `Island`。
    pub fn add_island(
        &mut self,
        asset: &NavMeshAsset,
        translation: Vec3,
        rotation: f32,
    ) -> Result<u64, NavMeshError> {
        let valid_mesh = asset.to_landmass_mesh()?;
        Ok(self.add_valid_island(valid_mesh, translation, rotation))
    }

    /// 挂载已校验的共享 `ValidNavigationMesh`（适合 PIE 共享只读 `.navmesh`）。
    pub fn add_valid_island(
        &mut self,
        mesh: Arc<ValidNavigationMesh<YUpCoordinateSystem>>,
        translation: Vec3,
        rotation: f32,
    ) -> u64 {
        let island_id = self.archipelago.add_island(Island::new(
            LandmassTransform {
                translation,
                rotation,
            },
            mesh,
        ));
        let handle = self.alloc_handle();
        self.islands.insert(handle, island_id);
        handle
    }

    /// 移除已挂载的 `Island`。
    pub fn remove_island(&mut self, island_handle: u64) -> bool {
        if let Some(island_id) = self.islands.remove(&island_handle) {
            self.archipelago.remove_island(island_id);
            true
        } else {
            false
        }
    }

    /// 注册跨越/攀爬 `AnimationLink`。
    pub fn add_animation_link(
        &mut self,
        start_edge: (Vec3, Vec3),
        end_edge: (Vec3, Vec3),
        kind: usize,
        cost: f32,
        bidirectional: bool,
    ) -> u64 {
        let link_id = self.archipelago.add_animation_link(AnimationLink {
            start_edge,
            end_edge,
            kind,
            cost,
            bidirectional,
        });
        let handle = self.alloc_handle();
        self.links.insert(handle, link_id);
        self.link_id_to_handle.insert(link_id, handle);
        handle
    }

    /// 移除已注册的 `AnimationLink`。
    pub fn remove_animation_link(&mut self, link_handle: u64) -> bool {
        if let Some(link_id) = self.links.remove(&link_handle) {
            self.link_id_to_handle.remove(&link_id);
            self.archipelago.remove_animation_link(link_id);
            true
        } else {
            false
        }
    }

    /// 添加导航代理并返回确定性句柄。
    pub fn add_agent(&mut self, position: Vec3, config: NavAgentConfig) -> u64 {
        let mut agent = Agent::create(
            position,
            Vec3::ZERO,
            config.radius,
            config.desired_speed,
            config.max_speed,
        );
        agent.target_reached_condition =
            TargetReachedCondition::Distance(config.target_reached_distance);
        let id = self.archipelago.add_agent(agent);
        let handle = self.alloc_handle();
        self.agents.insert(
            handle,
            NavAgentEntry {
                id,
                link_phase: AnimationLinkPhase::Idle,
                last_anchor_pos: position,
                stall_ticks: 0,
                desired_velocity_override: None,
            },
        );
        handle
    }

    /// 移除导航代理。
    pub fn remove_agent(&mut self, agent_handle: u64) -> bool {
        if let Some(entry) = self.agents.remove(&agent_handle) {
            self.archipelago.remove_agent(entry.id);
            true
        } else {
            false
        }
    }

    /// 设置或清空代理的目标坐标。
    pub fn set_agent_target(
        &mut self,
        agent_handle: u64,
        target: Option<Vec3>,
    ) -> Result<(), NavMeshError> {
        let entry = self
            .agents
            .get_mut(&agent_handle)
            .ok_or(NavMeshError::UnknownAgent(agent_handle))?;
        let agent = self
            .archipelago
            .get_agent_mut(entry.id)
            .ok_or(NavMeshError::UnknownAgent(agent_handle))?;
        agent.current_target = target;
        entry.stall_ticks = 0;
        Ok(())
    }

    /// 同步代理当前世界位置与速度（每帧在 `step` 之前由玩法或 KCC 回写）。
    pub fn sync_agent_state(
        &mut self,
        agent_handle: u64,
        position: Vec3,
        velocity: Vec3,
    ) -> Result<(), NavMeshError> {
        let entry = self
            .agents
            .get(&agent_handle)
            .ok_or(NavMeshError::UnknownAgent(agent_handle))?;
        let agent = self
            .archipelago
            .get_agent_mut(entry.id)
            .ok_or(NavMeshError::UnknownAgent(agent_handle))?;
        agent.position = position;
        agent.velocity = velocity;
        Ok(())
    }

    /// 在 NavMesh 上采样最近合法点。
    pub fn sample_point(&self, point: Vec3) -> Result<Vec3, NavMeshError> {
        let sampled = self
            .archipelago
            .sample_point(
                point,
                &self.archipelago.archipelago_options.point_sample_distance,
            )
            .map_err(|err| NavMeshError::SamplePointFailed(err.to_string()))?;
        Ok(sampled.point())
    }

    /// 执行一次性路径查询（支持跨越 `AnimationLink`）。
    pub fn find_path(&self, start: Vec3, end: Vec3) -> Result<Vec<NavPathStep>, NavMeshError> {
        let dist = &self.archipelago.archipelago_options.point_sample_distance;
        let start_sampled = self
            .archipelago
            .sample_point(start, dist)
            .map_err(|err| NavMeshError::SamplePointFailed(err.to_string()))?;
        let end_sampled = self
            .archipelago
            .sample_point(end, dist)
            .map_err(|err| NavMeshError::SamplePointFailed(err.to_string()))?;
        let empty_overrides = HashMap::new();
        let steps = self
            .archipelago
            .find_path(
                &start_sampled,
                &end_sampled,
                &empty_overrides,
                PermittedAnimationLinks::All,
            )
            .map_err(|err| NavMeshError::PathNotFound(err.to_string()))?;

        Ok(steps
            .into_iter()
            .map(|step| match step {
                PathStep::Waypoint(point) => NavPathStep::Waypoint(point),
                PathStep::AnimationLink {
                    start_point,
                    end_point,
                    link_id,
                } => NavPathStep::AnimationLink {
                    start_point,
                    end_point,
                    link_handle: self.link_id_to_handle.get(&link_id).copied(),
                },
            })
            .collect())
    }

    /// 推进一帧 `landmass` 寻路、ORCA 避障与 `AnimationLink` 状态同步。
    pub fn step(&mut self, delta_time: f32) {
        let dt = if delta_time.is_finite() && delta_time > 0.0 {
            delta_time
        } else {
            1.0 / 60.0
        };
        self.archipelago.update(dt);

        // 按 `BTreeMap` 有序遍历代理，同步链接态与窄门对称死锁偏置。
        for (&handle, entry) in &mut self.agents {
            entry.desired_velocity_override = None;
            let Some(agent) = self.archipelago.get_agent(entry.id) else {
                continue;
            };

            match entry.link_phase {
                AnimationLinkPhase::Traversing { .. } => {
                    entry.stall_ticks = 0;
                    continue;
                }
                AnimationLinkPhase::Recovering { .. } => {
                    entry.link_phase = AnimationLinkPhase::Idle;
                }
                AnimationLinkPhase::Idle | AnimationLinkPhase::Approaching { .. } => {}
            }

            if let Some(reached) = agent.reached_animation_link() {
                entry.link_phase = AnimationLinkPhase::Approaching {
                    link_handle: self.link_id_to_handle.get(&reached.link_id).copied(),
                    start_point: reached.start_point,
                    end_point: reached.end_point,
                };
            } else {
                entry.link_phase = AnimationLinkPhase::Idle;
            }

            if agent.state() == AgentState::Moving {
                let moved = agent.position.distance(entry.last_anchor_pos);
                if moved < STALL_DISTANCE_EPSILON {
                    entry.stall_ticks = entry.stall_ticks.saturating_add(1);
                } else {
                    entry.stall_ticks = 0;
                    entry.last_anchor_pos = agent.position;
                }

                // 连续停滞超过阈值时，按 `handle` 奇偶施加确定性切向微偏置打破窄门对称死锁。
                if entry.stall_ticks >= STALL_TICK_THRESHOLD {
                    let base = *agent.get_desired_velocity();
                    let forward = Vec3::new(base.x, 0.0, base.z);
                    let speed = forward.length().max(agent.desired_speed * 0.5);
                    let dir = if forward.length_squared() > 1e-6 {
                        forward.normalize()
                    } else if let Some(target) = agent.current_target {
                        let delta = Vec3::new(
                            target.x - agent.position.x,
                            0.0,
                            target.z - agent.position.z,
                        );
                        delta.normalize_or_zero()
                    } else {
                        Vec3::ZERO
                    };
                    if dir.length_squared() > 1e-6 {
                        let sign = if handle % 2 == 0 { 1.0_f32 } else { -1.0_f32 };
                        let tangent = Vec3::new(-dir.z * sign, 0.0, dir.x * sign);
                        let nudged = (dir * 0.8 + tangent * 0.6).normalize_or_zero() * speed;
                        entry.desired_velocity_override = Some(nudged);
                    }
                }
            } else {
                entry.stall_ticks = 0;
                entry.last_anchor_pos = agent.position;
            }
        }
    }

    /// 当代理抵达 `AnimationLink` 入口时，进入 `Traversing` 状态并暂停 `landmass` 速度驱动。
    pub fn begin_animation_link_traversal(
        &mut self,
        agent_handle: u64,
    ) -> Result<(), NavMeshError> {
        let entry = self
            .agents
            .get_mut(&agent_handle)
            .ok_or(NavMeshError::UnknownAgent(agent_handle))?;
        let AnimationLinkPhase::Approaching {
            link_handle,
            start_point,
            end_point,
        } = entry.link_phase
        else {
            return Err(NavMeshError::InvalidAnimationLinkState(
                "agent has not reached an animation link",
            ));
        };

        let safe_entry_point = self
            .archipelago
            .sample_point(
                start_point,
                &self.archipelago.archipelago_options.point_sample_distance,
            )
            .map_or(start_point, |p| p.point());

        let agent = self
            .archipelago
            .get_agent_mut(entry.id)
            .ok_or(NavMeshError::UnknownAgent(agent_handle))?;
        agent
            .start_animation_link()
            .map_err(|_| NavMeshError::InvalidAnimationLinkState("landmass link not reached"))?;

        entry.link_phase = AnimationLinkPhase::Traversing {
            link_handle,
            start_point,
            end_point,
            safe_entry_point,
            progress: 0.0,
        };
        Ok(())
    }

    /// 推进正在执行中的 `AnimationLink` 穿越进度，返回插值后的世界坐标；到达 `1.0` 自动收尾。
    pub fn advance_animation_link_traversal(
        &mut self,
        agent_handle: u64,
        delta_progress: f32,
    ) -> Result<Vec3, NavMeshError> {
        if !delta_progress.is_finite() || delta_progress < 0.0 {
            return Err(NavMeshError::InvalidAnimationLinkState(
                "delta_progress must be non-negative and finite",
            ));
        }
        let entry = self
            .agents
            .get_mut(&agent_handle)
            .ok_or(NavMeshError::UnknownAgent(agent_handle))?;
        let AnimationLinkPhase::Traversing {
            link_handle,
            start_point,
            end_point,
            safe_entry_point,
            progress,
        } = entry.link_phase
        else {
            return Err(NavMeshError::InvalidAnimationLinkState(
                "agent is not traversing an animation link",
            ));
        };

        let next_progress = (progress + delta_progress).clamp(0.0, 1.0);
        let pos = start_point.lerp(end_point, next_progress);

        let agent = self
            .archipelago
            .get_agent_mut(entry.id)
            .ok_or(NavMeshError::UnknownAgent(agent_handle))?;
        agent.position = pos;
        agent.velocity = Vec3::ZERO;

        if next_progress >= 1.0 {
            let _ = agent.end_animation_link();
            let landed = self
                .archipelago
                .sample_point(
                    end_point,
                    &self.archipelago.archipelago_options.point_sample_distance,
                )
                .map_or(end_point, |p| p.point());
            if let Some(agent_mut) = self.archipelago.get_agent_mut(entry.id) {
                agent_mut.position = landed;
            }
            entry.link_phase = AnimationLinkPhase::Recovering {
                target_point: landed,
            };
            entry.last_anchor_pos = landed;
            Ok(landed)
        } else {
            entry.link_phase = AnimationLinkPhase::Traversing {
                link_handle,
                start_point,
                end_point,
                safe_entry_point,
                progress: next_progress,
            };
            Ok(pos)
        }
    }

    /// 中途打断 `AnimationLink` 穿越（如受击/死亡/PIE 退出），按进度回落至最近合法 NavMesh 点。
    pub fn abort_animation_link_traversal(
        &mut self,
        agent_handle: u64,
    ) -> Result<Vec3, NavMeshError> {
        let entry = self
            .agents
            .get_mut(&agent_handle)
            .ok_or(NavMeshError::UnknownAgent(agent_handle))?;
        let AnimationLinkPhase::Traversing {
            start_point,
            end_point,
            safe_entry_point,
            progress,
            ..
        } = entry.link_phase
        else {
            return Err(NavMeshError::InvalidAnimationLinkState(
                "agent is not traversing an animation link",
            ));
        };

        let candidate = if progress >= 0.5 {
            end_point
        } else {
            start_point
        };
        let dist = &self.archipelago.archipelago_options.point_sample_distance;
        let recovered = self
            .archipelago
            .sample_point(candidate, dist)
            .or_else(|_| self.archipelago.sample_point(safe_entry_point, dist))
            .map_or(safe_entry_point, |p| p.point());

        let agent = self
            .archipelago
            .get_agent_mut(entry.id)
            .ok_or(NavMeshError::UnknownAgent(agent_handle))?;
        let _ = agent.end_animation_link();
        agent.position = recovered;
        agent.velocity = Vec3::ZERO;

        entry.link_phase = AnimationLinkPhase::Recovering {
            target_point: recovered,
        };
        entry.last_anchor_pos = recovered;
        entry.stall_ticks = 0;
        Ok(recovered)
    }

    /// 读取代理当前期望速度（含 ORCA 避障与窄门破死锁偏置）。
    #[must_use]
    pub fn desired_velocity(&self, agent_handle: u64) -> Option<Vec3> {
        let entry = self.agents.get(&agent_handle)?;
        if let Some(overridden) = entry.desired_velocity_override {
            return Some(overridden);
        }
        self.archipelago
            .get_agent(entry.id)
            .map(|agent| *agent.get_desired_velocity())
    }

    /// 读取代理当前世界位置。
    #[must_use]
    pub fn agent_position(&self, agent_handle: u64) -> Option<Vec3> {
        let entry = self.agents.get(&agent_handle)?;
        self.archipelago
            .get_agent(entry.id)
            .map(|agent| agent.position)
    }

    /// 读取代理当前 `landmass` 状态。
    #[must_use]
    pub fn agent_state(&self, agent_handle: u64) -> Option<AgentState> {
        let entry = self.agents.get(&agent_handle)?;
        self.archipelago.get_agent(entry.id).map(Agent::state)
    }

    /// 读取代理当前的 `AnimationLink` 四态状态机阶段。
    #[must_use]
    pub fn agent_link_phase(&self, agent_handle: u64) -> Option<AnimationLinkPhase> {
        self.agents.get(&agent_handle).map(|entry| entry.link_phase)
    }

    /// 返回当前活跃导航代理总数。
    #[must_use]
    pub fn agent_count(&self) -> usize {
        self.agents.len()
    }

    /// 计算当前导航运行时状态的确定性 BLAKE3 哈希（按代理句柄升序）。
    #[must_use]
    pub fn deterministic_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&(self.agents.len() as u64).to_le_bytes());
        for (&handle, entry) in &self.agents {
            hasher.update(&handle.to_le_bytes());
            if let Some(agent) = self.archipelago.get_agent(entry.id) {
                hash_vec3(&mut hasher, agent.position);
                let vel = entry
                    .desired_velocity_override
                    .unwrap_or_else(|| *agent.get_desired_velocity());
                hash_vec3(&mut hasher, vel);
                let state_tag: u8 = match agent.state() {
                    AgentState::Idle => 0,
                    AgentState::ReachedTarget => 1,
                    AgentState::ReachedAnimationLink => 2,
                    AgentState::UsingAnimationLink => 3,
                    AgentState::Moving => 4,
                    AgentState::AgentNotOnNavMesh => 5,
                    AgentState::TargetNotOnNavMesh => 6,
                    AgentState::NoPath => 7,
                    AgentState::Paused => 8,
                };
                hasher.update(&[state_tag]);
            }
        }
        *hasher.finalize().as_bytes()
    }
}

/// 规范化 `-0.0` 与 `NaN` 后按小端写入 `f32`。
#[inline]
fn normalize_f32_bits(value: f32) -> u32 {
    if value.is_nan() {
        0x7FC0_0000
    } else if value == 0.0 {
        0.0_f32.to_bits()
    } else {
        value.to_bits()
    }
}

#[inline]
fn write_u32_le(buf: &mut Vec<u8>, value: u32) {
    buf.extend_from_slice(&value.to_le_bytes());
}

#[inline]
fn write_f32_le(buf: &mut Vec<u8>, value: f32) {
    buf.extend_from_slice(&normalize_f32_bits(value).to_le_bytes());
}

#[inline]
fn write_vec3_le(buf: &mut Vec<u8>, v: Vec3) {
    write_f32_le(buf, v.x);
    write_f32_le(buf, v.y);
    write_f32_le(buf, v.z);
}

#[inline]
fn hash_vec3(hasher: &mut blake3::Hasher, v: Vec3) {
    hasher.update(&normalize_f32_bits(v.x).to_le_bytes());
    hasher.update(&normalize_f32_bits(v.y).to_le_bytes());
    hasher.update(&normalize_f32_bits(v.z).to_le_bytes());
}

/// 只读二进制解析游标，避免越界 panic 与损坏计数引发的 OOM。
struct BinaryCursor<'a> {
    data: &'a [u8],
    offset: usize,
}

impl<'a> BinaryCursor<'a> {
    const fn new(data: &'a [u8]) -> Self {
        Self { data, offset: 0 }
    }

    const fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.offset)
    }

    const fn is_eof(&self) -> bool {
        self.offset == self.data.len()
    }

    fn read_checked_count(&mut self, min_bytes_per_item: usize) -> Result<usize, NavMeshError> {
        let count = self.read_u32()? as usize;
        let required = count
            .checked_mul(min_bytes_per_item)
            .ok_or(NavMeshError::InvalidAssetFormat("element count overflow"))?;
        if required > self.remaining() {
            return Err(NavMeshError::InvalidAssetFormat(
                "element count exceeds remaining buffer bytes",
            ));
        }
        Ok(count)
    }

    fn read_exact<const N: usize>(&mut self) -> Result<[u8; N], NavMeshError> {
        let end = self
            .offset
            .checked_add(N)
            .ok_or(NavMeshError::InvalidAssetFormat("cursor overflow"))?;
        let slice = self
            .data
            .get(self.offset..end)
            .ok_or(NavMeshError::InvalidAssetFormat("unexpected end of buffer"))?;
        self.offset = end;
        let mut out = [0_u8; N];
        out.copy_from_slice(slice);
        Ok(out)
    }

    fn read_u8(&mut self) -> Result<u8, NavMeshError> {
        Ok(self.read_exact::<1>()?[0])
    }

    fn read_u32(&mut self) -> Result<u32, NavMeshError> {
        Ok(u32::from_le_bytes(self.read_exact::<4>()?))
    }

    fn read_f32(&mut self) -> Result<f32, NavMeshError> {
        let value = f32::from_le_bytes(self.read_exact::<4>()?);
        if !value.is_finite() {
            return Err(NavMeshError::InvalidAssetFormat(
                "non-finite float in navmesh asset",
            ));
        }
        Ok(value)
    }

    fn read_vec3(&mut self) -> Result<Vec3, NavMeshError> {
        Ok(Vec3::new(
            self.read_f32()?,
            self.read_f32()?,
            self.read_f32()?,
        ))
    }
}

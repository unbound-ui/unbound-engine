use std::collections::BTreeMap;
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
use unbound_engine_core::{HashLayer, PieParticipant, TimeMachineError, TimeMachineParticipant};

use crate::avoidance::{
    AvoidanceAgent, AvoidanceScratch, DeterministicLocalAvoidanceSolver, LocalAvoidanceConfig,
};

pub const NAVMESH_MAGIC: [u8; 4] = *b"UBNM";

pub const NAVMESH_FORMAT_VERSION: u32 = 2;

pub const NAVMESH_HEADER_SIZE: usize = 48;

pub const NAVMESH_CHECKSUM_LEN: usize = 32;

const NAVMESH_HEADER_FLAGS_NONE: u32 = 0;

const NAV_RUNTIME_SNAPSHOT_MAGIC: [u8; 4] = *b"UENR";

const NAV_RUNTIME_SNAPSHOT_VERSION: u32 = 1;

pub const DEADLOCK_STALL_TICKS: u32 = 30;

const STALL_DISTANCE_EPSILON: f32 = 0.05;

const DEADLOCK_YIELD_TICKS: u32 = 12;

const DEADLOCK_PROCEED_TICKS: u32 = 36;

const DEADLOCK_NUDGE_TICKS: u32 = 24;

const BOUNDARY_CLAMP_BISECT_STEPS: usize = 8;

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NavMeshError {
    EmptyGeometry,
    InvalidTriangleIndex {
        triangle: usize,
        vertex_count: usize,
    },
    InvalidBakeConfig(&'static str),
    BakeFailed(String),
    EmptyBakedMesh,
    MeshValidationFailed(String),
    InvalidAssetFormat(&'static str),
    InvalidMagic {
        found: [u8; 4],
        expected: [u8; 4],
        remediation: &'static str,
    },
    UnsupportedFormatVersion {
        found: u32,
        expected: u32,
        remediation: &'static str,
    },
    TruncatedAsset {
        actual_bytes: usize,
        expected_min_bytes: usize,
        stage: &'static str,
        remediation: &'static str,
    },
    ChecksumMismatch {
        expected: [u8; 32],
        actual: [u8; 32],
        remediation: &'static str,
    },
    CorruptedAsset {
        detail: String,
        remediation: &'static str,
    },
    IoError(String),
    UnknownAgent(u64),
    SamplePointFailed(String),
    PathNotFound(String),
    InvalidAnimationLinkState(&'static str),
}

impl NavMeshError {
    #[must_use]
    pub const fn remediation(&self) -> Option<&'static str> {
        match self {
            Self::InvalidMagic { remediation, .. }
            | Self::UnsupportedFormatVersion { remediation, .. }
            | Self::TruncatedAsset { remediation, .. }
            | Self::ChecksumMismatch { remediation, .. }
            | Self::CorruptedAsset { remediation, .. } => Some(remediation),
            Self::EmptyGeometry
            | Self::InvalidTriangleIndex { .. }
            | Self::InvalidBakeConfig(_)
            | Self::BakeFailed(_)
            | Self::EmptyBakedMesh
            | Self::MeshValidationFailed(_)
            | Self::InvalidAssetFormat(_)
            | Self::IoError(_)
            | Self::UnknownAgent(_)
            | Self::SamplePointFailed(_)
            | Self::PathNotFound(_)
            | Self::InvalidAnimationLinkState(_) => None,
        }
    }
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
            Self::InvalidMagic {
                found,
                expected,
                remediation,
            } => write!(
                f,
                "invalid UBNM magic header: expected {expected:?}, found {found:?}; remediation: {remediation}"
            ),
            Self::UnsupportedFormatVersion {
                found,
                expected,
                remediation,
            } => write!(
                f,
                "unsupported UBNM format version: expected v{expected}, found v{found}; remediation: {remediation}"
            ),
            Self::TruncatedAsset {
                actual_bytes,
                expected_min_bytes,
                stage,
                remediation,
            } => write!(
                f,
                "truncated UBNM navmesh asset while reading {stage}: got {actual_bytes} bytes, expected at least {expected_min_bytes} bytes; remediation: {remediation}"
            ),
            Self::ChecksumMismatch {
                expected,
                actual,
                remediation,
            } => write!(
                f,
                "UBNM navmesh BLAKE3 checksum mismatch (expected {:02x}{:02x}{:02x}{:02x}.., actual {:02x}{:02x}{:02x}{:02x}..); remediation: {remediation}",
                expected[0],
                expected[1],
                expected[2],
                expected[3],
                actual[0],
                actual[1],
                actual[2],
                actual[3],
            ),
            Self::CorruptedAsset {
                detail,
                remediation,
            } => write!(
                f,
                "corrupted UBNM navmesh asset: {detail}; remediation: {remediation}"
            ),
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

#[derive(Debug, Clone, Default)]
pub struct NavMeshInputGeometry {
    pub vertices: Vec<Vec3>,
    pub indices: Vec<[u32; 3]>,
}

impl NavMeshInputGeometry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_triangle(&mut self, a: Vec3, b: Vec3, c: Vec3) {
        let base = self.vertices.len() as u32;
        self.vertices.extend_from_slice(&[a, b, c]);
        self.indices.push([base, base + 1, base + 2]);
    }

    pub fn add_quad(&mut self, a: Vec3, b: Vec3, c: Vec3, d: Vec3) {
        let base = self.vertices.len() as u32;
        self.vertices.extend_from_slice(&[a, b, c, d]);
        self.indices.push([base, base + 1, base + 2]);
        self.indices.push([base, base + 2, base + 3]);
    }

    pub fn add_horizontal_plate(&mut self, min_x: f32, max_x: f32, min_z: f32, max_z: f32, y: f32) {
        let a = Vec3::new(min_x, y, min_z);
        let b = Vec3::new(min_x, y, max_z);
        let c = Vec3::new(max_x, y, max_z);
        let d = Vec3::new(max_x, y, min_z);
        self.add_quad(a, b, c, d);
    }

    pub fn add_box(&mut self, min: Vec3, max: Vec3) {
        let x0 = min.x.min(max.x);
        let x1 = min.x.max(max.x);
        let y0 = min.y.min(max.y);
        let y1 = min.y.max(max.y);
        let z0 = min.z.min(max.z);
        let z1 = min.z.max(max.z);

        self.add_quad(
            Vec3::new(x0, y1, z0),
            Vec3::new(x0, y1, z1),
            Vec3::new(x1, y1, z1),
            Vec3::new(x1, y1, z0),
        );
        self.add_quad(
            Vec3::new(x0, y0, z0),
            Vec3::new(x1, y0, z0),
            Vec3::new(x1, y0, z1),
            Vec3::new(x0, y0, z1),
        );
        self.add_quad(
            Vec3::new(x0, y0, z1),
            Vec3::new(x1, y0, z1),
            Vec3::new(x1, y1, z1),
            Vec3::new(x0, y1, z1),
        );
        self.add_quad(
            Vec3::new(x1, y0, z0),
            Vec3::new(x0, y0, z0),
            Vec3::new(x0, y1, z0),
            Vec3::new(x1, y1, z0),
        );
        self.add_quad(
            Vec3::new(x1, y0, z1),
            Vec3::new(x1, y0, z0),
            Vec3::new(x1, y1, z0),
            Vec3::new(x1, y1, z1),
        );
        self.add_quad(
            Vec3::new(x0, y0, z0),
            Vec3::new(x0, y0, z1),
            Vec3::new(x0, y1, z1),
            Vec3::new(x0, y1, z0),
        );
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct NavMeshBakeConfig {
    pub agent_radius: f32,
    pub agent_height: f32,
    pub walkable_climb: f32,
    pub walkable_slope_angle_rad: f32,
    pub cell_size_fraction: f32,
    pub cell_height_fraction: f32,
    pub min_region_size: u16,
    pub merge_region_size: u16,
    pub max_vertices_per_polygon: u16,
    pub detail_sample_dist: f32,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NavMeshHeightPolygon {
    pub base_vertex_index: u32,
    pub vertex_count: u32,
    pub base_triangle_index: u32,
    pub triangle_count: u32,
}

#[derive(Debug, Clone, PartialEq)]
pub struct NavMeshHeightAsset {
    pub polygons: Vec<NavMeshHeightPolygon>,
    pub vertices: Vec<Vec3>,
    pub triangles: Vec<[u8; 3]>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NavMeshAssetHeader {
    pub magic: [u8; 4],
    pub version: u32,
    pub payload_len: u32,
    pub flags: u32,
    pub checksum: [u8; NAVMESH_CHECKSUM_LEN],
}

#[derive(Debug, Clone, PartialEq)]
pub struct NavMeshAsset {
    pub agent_radius: f32,
    pub agent_height: f32,
    pub vertices: Vec<Vec3>,
    pub polygons: Vec<Vec<u32>>,
    pub polygon_type_indices: Vec<u32>,
    pub height_mesh: Option<NavMeshHeightAsset>,
}

impl NavMeshAsset {
    #[must_use]
    pub fn polygon_count(&self) -> usize {
        self.polygons.len()
    }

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

    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut payload = Vec::new();
        write_f32_le(&mut payload, self.agent_radius);
        write_f32_le(&mut payload, self.agent_height);

        write_u32_le(&mut payload, self.vertices.len() as u32);
        for v in &self.vertices {
            write_vec3_le(&mut payload, *v);
        }

        let poly_count = self.polygons.len().min(self.polygon_type_indices.len());
        write_u32_le(&mut payload, poly_count as u32);
        for (poly, &type_idx) in self.polygons.iter().zip(self.polygon_type_indices.iter()) {
            write_u32_le(&mut payload, type_idx);
            write_u32_le(&mut payload, poly.len() as u32);
            for &vertex_idx in poly {
                write_u32_le(&mut payload, vertex_idx);
            }
        }

        match &self.height_mesh {
            None => payload.push(0),
            Some(hm) => {
                payload.push(1);
                write_u32_le(&mut payload, hm.polygons.len() as u32);
                for p in &hm.polygons {
                    write_u32_le(&mut payload, p.base_vertex_index);
                    write_u32_le(&mut payload, p.vertex_count);
                    write_u32_le(&mut payload, p.base_triangle_index);
                    write_u32_le(&mut payload, p.triangle_count);
                }
                write_u32_le(&mut payload, hm.vertices.len() as u32);
                for v in &hm.vertices {
                    write_vec3_le(&mut payload, *v);
                }
                write_u32_le(&mut payload, hm.triangles.len() as u32);
                for tri in &hm.triangles {
                    payload.extend_from_slice(tri);
                }
            }
        }

        let payload_len = payload.len() as u32;
        let checksum = compute_ubnm_checksum(
            NAVMESH_MAGIC,
            NAVMESH_FORMAT_VERSION,
            payload_len,
            NAVMESH_HEADER_FLAGS_NONE,
            &payload,
        );

        let mut buf = Vec::with_capacity(NAVMESH_HEADER_SIZE + payload.len());
        buf.extend_from_slice(&NAVMESH_MAGIC);
        write_u32_le(&mut buf, NAVMESH_FORMAT_VERSION);
        write_u32_le(&mut buf, payload_len);
        write_u32_le(&mut buf, NAVMESH_HEADER_FLAGS_NONE);
        buf.extend_from_slice(&checksum);
        buf.extend_from_slice(&payload);
        buf
    }

    pub fn inspect_header(bytes: &[u8]) -> Result<NavMeshAssetHeader, NavMeshError> {
        if bytes.len() < 4 {
            return Err(NavMeshError::TruncatedAsset {
                actual_bytes: bytes.len(),
                expected_min_bytes: 4,
                stage: "magic header",
                remediation: "re-bake the navmesh asset; the file is empty or truncated before the UBNM magic header",
            });
        }
        let mut magic = [0_u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != NAVMESH_MAGIC {
            return Err(NavMeshError::InvalidMagic {
                found: magic,
                expected: NAVMESH_MAGIC,
                remediation: "verify the file path points to a .navmesh UBNM asset or re-bake from scene geometry",
            });
        }

        if bytes.len() < 8 {
            return Err(NavMeshError::TruncatedAsset {
                actual_bytes: bytes.len(),
                expected_min_bytes: 8,
                stage: "format version header",
                remediation: "re-bake the navmesh asset; the file is truncated before the version field",
            });
        }
        let mut version_bytes = [0_u8; 4];
        version_bytes.copy_from_slice(&bytes[4..8]);
        let version = u32::from_le_bytes(version_bytes);
        if version != NAVMESH_FORMAT_VERSION {
            let remediation = if version == 1 {
                "legacy UBNM v1 file lacks an embedded BLAKE3 checksum; re-bake the navmesh asset with the current engine version"
            } else if version < NAVMESH_FORMAT_VERSION {
                "outdated UBNM navmesh format; re-bake the navmesh asset with the current engine version"
            } else {
                "navmesh asset was baked by a newer engine version; upgrade unbound-engine-nav or re-bake with the current engine"
            };
            return Err(NavMeshError::UnsupportedFormatVersion {
                found: version,
                expected: NAVMESH_FORMAT_VERSION,
                remediation,
            });
        }

        if bytes.len() < NAVMESH_HEADER_SIZE {
            return Err(NavMeshError::TruncatedAsset {
                actual_bytes: bytes.len(),
                expected_min_bytes: NAVMESH_HEADER_SIZE,
                stage: "v2 integrity header",
                remediation: "re-bake the navmesh asset; the 48-byte UBNM v2 header is incomplete",
            });
        }

        let mut payload_len_bytes = [0_u8; 4];
        payload_len_bytes.copy_from_slice(&bytes[8..12]);
        let payload_len = u32::from_le_bytes(payload_len_bytes);

        let mut flags_bytes = [0_u8; 4];
        flags_bytes.copy_from_slice(&bytes[12..16]);
        let flags = u32::from_le_bytes(flags_bytes);
        if flags != NAVMESH_HEADER_FLAGS_NONE {
            return Err(NavMeshError::CorruptedAsset {
                detail: format!("unsupported non-zero UBNM header flags: 0x{flags:08x}"),
                remediation: "re-bake the navmesh asset with a compatible engine version or inspect for file corruption",
            });
        }

        let mut checksum = [0_u8; NAVMESH_CHECKSUM_LEN];
        checksum.copy_from_slice(&bytes[16..NAVMESH_HEADER_SIZE]);

        Ok(NavMeshAssetHeader {
            magic,
            version,
            payload_len,
            flags,
            checksum,
        })
    }

    pub fn verify_bytes(bytes: &[u8]) -> Result<NavMeshAssetHeader, NavMeshError> {
        let header = Self::inspect_header(bytes)?;
        let expected_total = NAVMESH_HEADER_SIZE
            .checked_add(header.payload_len as usize)
            .ok_or_else(|| NavMeshError::CorruptedAsset {
                detail: "payload length overflow in UBNM header".to_string(),
                remediation: "re-bake the navmesh asset; header payload length is corrupted",
            })?;

        if bytes.len() < expected_total {
            return Err(NavMeshError::TruncatedAsset {
                actual_bytes: bytes.len(),
                expected_min_bytes: expected_total,
                stage: "payload body",
                remediation: "re-bake or re-copy the navmesh asset; the binary payload is truncated",
            });
        }
        if bytes.len() > expected_total {
            return Err(NavMeshError::CorruptedAsset {
                detail: format!(
                    "unexpected trailing bytes: got {} bytes, header declares {} bytes",
                    bytes.len(),
                    expected_total
                ),
                remediation: "re-bake the navmesh asset; remove trailing garbage or partial overwrite",
            });
        }

        let payload = &bytes[NAVMESH_HEADER_SIZE..];
        let actual_checksum = compute_ubnm_checksum(
            header.magic,
            header.version,
            header.payload_len,
            header.flags,
            payload,
        );
        if actual_checksum != header.checksum {
            return Err(NavMeshError::ChecksumMismatch {
                expected: header.checksum,
                actual: actual_checksum,
                remediation: "navmesh binary failed BLAKE3 integrity verification; re-bake the navmesh asset from source geometry",
            });
        }

        Ok(header)
    }

    pub fn validate_integrity(&self) -> Result<(), NavMeshError> {
        if !self.agent_radius.is_finite() || self.agent_radius <= 0.0 {
            return Err(NavMeshError::CorruptedAsset {
                detail: format!(
                    "invalid agent_radius in navmesh asset: {}",
                    self.agent_radius
                ),
                remediation: "re-bake the navmesh asset with a positive finite agent_radius",
            });
        }
        if !self.agent_height.is_finite() || self.agent_height <= 0.0 {
            return Err(NavMeshError::CorruptedAsset {
                detail: format!(
                    "invalid agent_height in navmesh asset: {}",
                    self.agent_height
                ),
                remediation: "re-bake the navmesh asset with a positive finite agent_height",
            });
        }
        if self.polygons.is_empty() {
            return Err(NavMeshError::CorruptedAsset {
                detail: "navmesh asset contains zero polygons".to_string(),
                remediation: "re-bake the navmesh asset from walkable scene geometry",
            });
        }
        if self.polygons.len() != self.polygon_type_indices.len() {
            return Err(NavMeshError::CorruptedAsset {
                detail: format!(
                    "polygon count ({}) does not match polygon_type_indices count ({})",
                    self.polygons.len(),
                    self.polygon_type_indices.len()
                ),
                remediation: "re-bake the navmesh asset; polygon metadata table is inconsistent",
            });
        }
        if self.vertices.iter().any(|v| !v.is_finite()) {
            return Err(NavMeshError::CorruptedAsset {
                detail: "navmesh vertex table contains non-finite coordinates".to_string(),
                remediation: "re-bake the navmesh asset from valid finite geometry",
            });
        }
        let vertex_count = self.vertices.len();
        for (poly_idx, poly) in self.polygons.iter().enumerate() {
            if poly.len() < 3 {
                return Err(NavMeshError::CorruptedAsset {
                    detail: format!(
                        "polygon {poly_idx} has fewer than 3 vertices ({})",
                        poly.len()
                    ),
                    remediation: "re-bake the navmesh asset; degenerate polygon found",
                });
            }
            for &vid in poly {
                if (vid as usize) >= vertex_count {
                    return Err(NavMeshError::CorruptedAsset {
                        detail: format!(
                            "polygon {poly_idx} references out-of-bounds vertex {vid} (vertex_count={vertex_count})"
                        ),
                        remediation: "re-bake the navmesh asset; polygon vertex index is corrupted",
                    });
                }
            }
        }
        if let Some(hm) = &self.height_mesh {
            if hm.polygons.len() != self.polygons.len() {
                return Err(NavMeshError::CorruptedAsset {
                    detail: format!(
                        "height mesh polygon count ({}) does not match navmesh polygon count ({})",
                        hm.polygons.len(),
                        self.polygons.len()
                    ),
                    remediation: "re-bake the navmesh asset; height detail mesh is out of sync",
                });
            }
            if hm.vertices.iter().any(|v| !v.is_finite()) {
                return Err(NavMeshError::CorruptedAsset {
                    detail: "height mesh contains non-finite vertex coordinates".to_string(),
                    remediation: "re-bake the navmesh asset from valid finite geometry",
                });
            }
            for (poly_idx, hp) in hm.polygons.iter().enumerate() {
                let end_v = (hp.base_vertex_index as usize)
                    .checked_add(hp.vertex_count as usize)
                    .ok_or_else(|| NavMeshError::CorruptedAsset {
                        detail: format!("height polygon {poly_idx} vertex range overflow"),
                        remediation: "re-bake the navmesh asset; height detail table is corrupted",
                    })?;
                let end_t = (hp.base_triangle_index as usize)
                    .checked_add(hp.triangle_count as usize)
                    .ok_or_else(|| NavMeshError::CorruptedAsset {
                        detail: format!("height polygon {poly_idx} triangle range overflow"),
                        remediation: "re-bake the navmesh asset; height detail table is corrupted",
                    })?;
                if end_v > hm.vertices.len() || end_t > hm.triangles.len() {
                    return Err(NavMeshError::CorruptedAsset {
                        detail: format!(
                            "height polygon {poly_idx} references out-of-bounds detail data"
                        ),
                        remediation: "re-bake the navmesh asset; height detail indices are corrupted",
                    });
                }
                for tri in &hm.triangles[hp.base_triangle_index as usize..end_t] {
                    if u32::from(tri[0]) >= hp.vertex_count
                        || u32::from(tri[1]) >= hp.vertex_count
                        || u32::from(tri[2]) >= hp.vertex_count
                    {
                        return Err(NavMeshError::CorruptedAsset {
                            detail: format!(
                                "height polygon {poly_idx} triangle index out of bounds"
                            ),
                            remediation: "re-bake the navmesh asset; height detail triangle is corrupted",
                        });
                    }
                }
            }
        }
        let _ = self
            .to_landmass_mesh()
            .map_err(|err| NavMeshError::CorruptedAsset {
                detail: format!("deserialized navmesh failed topology validation: {err}"),
                remediation: "re-bake the navmesh asset from source geometry; topology is invalid",
            })?;
        Ok(())
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, NavMeshError> {
        let _header = Self::verify_bytes(bytes)?;
        let mut cursor = BinaryCursor::new(&bytes[NAVMESH_HEADER_SIZE..]);

        let agent_radius = cursor.read_f32()?;
        let agent_height = cursor.read_f32()?;

        let vertex_count = cursor.read_checked_count(12)?;
        let mut vertices = Vec::with_capacity(vertex_count);
        for _ in 0..vertex_count {
            vertices.push(cursor.read_vec3()?);
        }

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
            other => {
                return Err(NavMeshError::CorruptedAsset {
                    detail: format!("invalid height mesh flag byte: {other}"),
                    remediation: "re-bake the navmesh asset; binary payload is malformed",
                });
            }
        };

        if !cursor.is_eof() {
            return Err(NavMeshError::CorruptedAsset {
                detail: format!(
                    "unexpected trailing bytes inside payload: {} unread bytes",
                    cursor.remaining()
                ),
                remediation: "re-bake the navmesh asset; binary payload structure is malformed",
            });
        }

        let asset = Self {
            agent_radius,
            agent_height,
            vertices,
            polygons,
            polygon_type_indices,
            height_mesh,
        };
        asset.validate_integrity()?;
        Ok(asset)
    }

    pub fn save_to_file(&self, path: &Path) -> Result<(), NavMeshError> {
        let bytes = self.to_bytes();
        fs::write(path, bytes).map_err(|err| NavMeshError::IoError(err.to_string()))
    }

    pub fn load_from_file(path: &Path) -> Result<Self, NavMeshError> {
        let bytes = fs::read(path).map_err(|err| NavMeshError::IoError(err.to_string()))?;
        Self::from_bytes(&bytes)
    }

    #[must_use]
    pub fn deterministic_hash(&self) -> [u8; 32] {
        *blake3::hash(&self.to_bytes()).as_bytes()
    }

    #[must_use]
    pub(crate) fn bit_eq(&self, other: &Self) -> bool {
        if normalize_f32_bits(self.agent_radius) != normalize_f32_bits(other.agent_radius)
            || normalize_f32_bits(self.agent_height) != normalize_f32_bits(other.agent_height)
            || self.vertices.len() != other.vertices.len()
            || self.polygons != other.polygons
            || self.polygon_type_indices != other.polygon_type_indices
        {
            return false;
        }
        for (a, b) in self.vertices.iter().zip(other.vertices.iter()) {
            if normalize_f32_bits(a.x) != normalize_f32_bits(b.x)
                || normalize_f32_bits(a.y) != normalize_f32_bits(b.y)
                || normalize_f32_bits(a.z) != normalize_f32_bits(b.z)
            {
                return false;
            }
        }
        match (&self.height_mesh, &other.height_mesh) {
            (None, None) => true,
            (Some(a), Some(b)) => {
                if a.polygons != b.polygons
                    || a.triangles != b.triangles
                    || a.vertices.len() != b.vertices.len()
                {
                    return false;
                }
                a.vertices.iter().zip(b.vertices.iter()).all(|(va, vb)| {
                    normalize_f32_bits(va.x) == normalize_f32_bits(vb.x)
                        && normalize_f32_bits(va.y) == normalize_f32_bits(vb.y)
                        && normalize_f32_bits(va.z) == normalize_f32_bits(vb.z)
                })
            }
            _ => false,
        }
    }
}

pub(crate) fn validate_bake_inputs(
    geometry: &NavMeshInputGeometry,
    config: &NavMeshBakeConfig,
) -> Result<(), NavMeshError> {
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
    if !config.walkable_climb.is_finite() || config.walkable_climb < 0.0 {
        return Err(NavMeshError::InvalidBakeConfig(
            "walkable_climb must be non-negative and finite",
        ));
    }
    if !config.walkable_slope_angle_rad.is_finite()
        || config.walkable_slope_angle_rad <= 0.0
        || config.walkable_slope_angle_rad >= std::f32::consts::FRAC_PI_2
    {
        return Err(NavMeshError::InvalidBakeConfig(
            "walkable_slope_angle_rad must be finite and within (0, PI/2)",
        ));
    }
    if !config.detail_sample_dist.is_finite() || config.detail_sample_dist < 0.0 {
        return Err(NavMeshError::InvalidBakeConfig(
            "detail_sample_dist must be non-negative and finite",
        ));
    }
    if !config.detail_sample_max_error.is_finite() || config.detail_sample_max_error < 0.0 {
        return Err(NavMeshError::InvalidBakeConfig(
            "detail_sample_max_error must be non-negative and finite",
        ));
    }
    if config.max_vertices_per_polygon < 3 {
        return Err(NavMeshError::InvalidBakeConfig(
            "max_vertices_per_polygon must be at least 3",
        ));
    }

    if geometry.vertices.iter().any(|v| !v.is_finite()) {
        return Err(NavMeshError::InvalidBakeConfig(
            "input geometry contains non-finite vertex coordinates",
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

    Ok(())
}

pub fn bake_navmesh(
    geometry: &NavMeshInputGeometry,
    config: &NavMeshBakeConfig,
) -> Result<NavMeshAsset, NavMeshError> {
    validate_bake_inputs(geometry, config)?;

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

pub(crate) fn convert_recast_to_asset(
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

    let _ = asset.to_landmass_mesh()?;
    Ok(asset)
}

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

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum NavPathStep {
    Waypoint(Vec3),
    AnimationLink {
        start_point: Vec3,
        end_point: Vec3,
        link_handle: Option<u64>,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub enum NavPathFallbackResult {
    Complete(Vec<NavPathStep>),
    PartialFallback {
        steps: Vec<NavPathStep>,
        fallback_target: Vec3,
    },
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum AnimationLinkPhase {
    Idle,
    Approaching {
        link_handle: Option<u64>,
        start_point: Vec3,
        end_point: Vec3,
    },
    Traversing {
        link_handle: Option<u64>,
        start_point: Vec3,
        end_point: Vec3,
        safe_entry_point: Vec3,
        progress: f32,
    },
    Recovering {
        target_point: Vec3,
    },
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AnimationLinkArcSample {
    pub position: Vec3,
    pub tangent: Vec3,
}

#[must_use]
pub fn sample_link_arc(start: Vec3, end: Vec3, arc_height: f32, t: f32) -> AnimationLinkArcSample {
    let sanitize = |v: Vec3| -> Vec3 {
        Vec3::new(
            if v.x.is_finite() { v.x } else { 0.0 },
            if v.y.is_finite() { v.y } else { 0.0 },
            if v.z.is_finite() { v.z } else { 0.0 },
        )
    };

    let safe_start = sanitize(start);
    let safe_end = sanitize(end);
    let safe_height = if arc_height.is_finite() {
        arc_height.max(0.0)
    } else {
        0.0
    };
    let u = if t.is_nan() { 0.0 } else { t.clamp(0.0, 1.0) };

    let delta = safe_end - safe_start;
    let position = if u <= 0.0 {
        safe_start
    } else if u >= 1.0 {
        safe_end
    } else {
        let linear = safe_start + delta * u;
        let lift = 4.0 * safe_height * u * (1.0 - u);
        let candidate = Vec3::new(linear.x, linear.y + lift, linear.z);
        if candidate.is_finite() {
            candidate
        } else {
            safe_start
        }
    };

    let raw_tangent = delta + Vec3::new(0.0, 4.0 * safe_height * (1.0 - 2.0 * u), 0.0);
    let tangent = if raw_tangent.is_finite() {
        raw_tangent.normalize_or_zero()
    } else {
        Vec3::ZERO
    };

    AnimationLinkArcSample { position, tangent }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct NavAgentConfig {
    pub radius: f32,
    pub desired_speed: f32,
    pub max_speed: f32,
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

#[derive(Debug, Clone, Copy, PartialEq)]
enum DeadlockMode {
    None,
    Yielding {
        remaining_ticks: u32,
        other_handle: u64,
        retreat_dir: Vec3,
    },
    Proceeding {
        remaining_ticks: u32,
        other_handle: u64,
    },
    TangentialNudge {
        remaining_ticks: u32,
    },
}

#[derive(Debug, Clone)]
struct NavAgentEntry {
    id: AgentId,
    config: NavAgentConfig,
    link_phase: AnimationLinkPhase,
    last_anchor_pos: Vec3,
    stall_ticks: u32,
    deadlock_attempt: u32,
    deadlock_mode: DeadlockMode,
    desired_velocity_override: Option<Vec3>,
    path_waypoints: Vec<Vec3>,
    path_cursor: usize,
}

#[derive(Clone)]
struct IslandRecord {
    id: IslandId,
    mesh: Arc<ValidNavigationMesh<YUpCoordinateSystem>>,
    asset_bytes: Option<Arc<[u8]>>,
    translation: Vec3,
    rotation: f32,
}

#[derive(Debug, Clone, Copy)]
struct AnimationLinkRecord {
    id: AnimationLinkId,
    start_edge: (Vec3, Vec3),
    end_edge: (Vec3, Vec3),
    kind: usize,
    cost: f32,
    bidirectional: bool,
}

#[derive(Debug, Clone, Copy)]
struct AgentStepSnapshot {
    handle: u64,
    position: Vec3,
    desired_velocity: Vec3,
    target: Option<Vec3>,
    radius: f32,
    state: AgentState,
    is_traversing: bool,
}

#[derive(Debug, Clone)]
struct AgentPieSnapshot {
    handle: u64,
    position: Vec3,
    velocity: Vec3,
    target: Option<Vec3>,
    config: NavAgentConfig,
    link_phase: AnimationLinkPhase,
    last_anchor_pos: Vec3,
    stall_ticks: u32,
    deadlock_attempt: u32,
    deadlock_mode: DeadlockMode,
    desired_velocity_override: Option<Vec3>,
    path_waypoints: Vec<Vec3>,
    path_cursor: usize,
}

#[derive(Clone)]
struct IslandPieSnapshot {
    handle: u64,
    mesh: Arc<ValidNavigationMesh<YUpCoordinateSystem>>,
    asset_bytes: Option<Arc<[u8]>>,
    translation: Vec3,
    rotation: f32,
}

#[derive(Debug, Clone, Copy)]
struct LinkPieSnapshot {
    handle: u64,
    start_edge: (Vec3, Vec3),
    end_edge: (Vec3, Vec3),
    kind: usize,
    cost: f32,
    bidirectional: bool,
}

#[derive(Clone)]
struct NavRuntimePieSnapshot {
    next_handle: u64,
    deadlock_break_count: u64,
    islands: Vec<IslandPieSnapshot>,
    links: Vec<LinkPieSnapshot>,
    agents: Vec<AgentPieSnapshot>,
}

pub struct NavRuntime {
    archipelago: Archipelago<YUpCoordinateSystem>,
    next_handle: u64,
    deadlock_break_count: u64,
    islands: BTreeMap<u64, IslandRecord>,
    links: BTreeMap<u64, AnimationLinkRecord>,
    link_id_to_handle: BTreeMap<AnimationLinkId, u64>,
    agents: BTreeMap<u64, NavAgentEntry>,
    step_snapshots: Vec<AgentStepSnapshot>,
    cursor_updates_scratch: Vec<(AgentId, Vec3)>,
    avoidance_scratch: AvoidanceScratch,
    avoidance_output_scratch: Vec<(u64, Vec3)>,
    path_scratch: Vec<NavPathStep>,
    preferred_vel_scratch: Vec<(u64, Vec3)>,
    pie_snapshot: Option<NavRuntimePieSnapshot>,
}

impl NavRuntime {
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

    #[must_use]
    pub fn with_options(options: ArchipelagoOptions<YUpCoordinateSystem>) -> Self {
        Self {
            archipelago: Archipelago::new(options),
            next_handle: 1,
            deadlock_break_count: 0,
            islands: BTreeMap::new(),
            links: BTreeMap::new(),
            link_id_to_handle: BTreeMap::new(),
            agents: BTreeMap::new(),
            step_snapshots: Vec::new(),
            cursor_updates_scratch: Vec::new(),
            avoidance_scratch: AvoidanceScratch::new(),
            avoidance_output_scratch: Vec::new(),
            path_scratch: Vec::new(),
            preferred_vel_scratch: Vec::new(),
            pie_snapshot: None,
        }
    }

    fn alloc_handle(&mut self) -> u64 {
        let handle = self.next_handle;
        self.next_handle = self.next_handle.saturating_add(1);
        handle
    }

    pub fn add_island(
        &mut self,
        asset: &NavMeshAsset,
        translation: Vec3,
        rotation: f32,
    ) -> Result<u64, NavMeshError> {
        let valid_mesh = asset.to_landmass_mesh()?;
        let asset_bytes: Arc<[u8]> = Arc::from(asset.to_bytes());
        Ok(self.add_valid_island_internal(valid_mesh, Some(asset_bytes), translation, rotation))
    }

    pub fn add_valid_island(
        &mut self,
        mesh: Arc<ValidNavigationMesh<YUpCoordinateSystem>>,
        translation: Vec3,
        rotation: f32,
    ) -> u64 {
        self.add_valid_island_internal(mesh, None, translation, rotation)
    }

    fn add_valid_island_internal(
        &mut self,
        mesh: Arc<ValidNavigationMesh<YUpCoordinateSystem>>,
        asset_bytes: Option<Arc<[u8]>>,
        translation: Vec3,
        rotation: f32,
    ) -> u64 {
        let safe_translation = sanitize_vec3(translation);
        let safe_rotation = sanitize_f32(rotation, 0.0);
        let island_id = self.archipelago.add_island(Island::new(
            LandmassTransform {
                translation: safe_translation,
                rotation: safe_rotation,
            },
            Arc::clone(&mesh),
        ));
        let handle = self.alloc_handle();
        self.islands.insert(
            handle,
            IslandRecord {
                id: island_id,
                mesh,
                asset_bytes,
                translation: safe_translation,
                rotation: safe_rotation,
            },
        );
        handle
    }

    pub fn remove_island(&mut self, island_handle: u64) -> bool {
        if let Some(record) = self.islands.remove(&island_handle) {
            self.archipelago.remove_island(record.id);
            true
        } else {
            false
        }
    }

    pub fn add_animation_link(
        &mut self,
        start_edge: (Vec3, Vec3),
        end_edge: (Vec3, Vec3),
        kind: usize,
        cost: f32,
        bidirectional: bool,
    ) -> u64 {
        let safe_start = (sanitize_vec3(start_edge.0), sanitize_vec3(start_edge.1));
        let safe_end = (sanitize_vec3(end_edge.0), sanitize_vec3(end_edge.1));
        let safe_cost = sanitize_non_negative_cost(cost);
        let link_id = self.archipelago.add_animation_link(AnimationLink {
            start_edge: safe_start,
            end_edge: safe_end,
            kind,
            cost: safe_cost,
            bidirectional,
        });
        let handle = self.alloc_handle();
        self.links.insert(
            handle,
            AnimationLinkRecord {
                id: link_id,
                start_edge: safe_start,
                end_edge: safe_end,
                kind,
                cost: safe_cost,
                bidirectional,
            },
        );
        self.link_id_to_handle.insert(link_id, handle);
        handle
    }

    pub fn remove_animation_link(&mut self, link_handle: u64) -> bool {
        if let Some(record) = self.links.remove(&link_handle) {
            self.link_id_to_handle.remove(&record.id);
            self.archipelago.remove_animation_link(record.id);
            true
        } else {
            false
        }
    }

    pub fn add_agent(&mut self, position: Vec3, config: NavAgentConfig) -> u64 {
        let safe_position = sanitize_vec3(position);
        let safe_config = sanitize_agent_config(config);
        let mut agent = Agent::create(
            safe_position,
            Vec3::ZERO,
            safe_config.radius,
            safe_config.desired_speed,
            safe_config.max_speed,
        );
        agent.target_reached_condition =
            TargetReachedCondition::Distance(safe_config.target_reached_distance);
        let id = self.archipelago.add_agent(agent);
        let handle = self.alloc_handle();
        self.agents.insert(
            handle,
            NavAgentEntry {
                id,
                config: safe_config,
                link_phase: AnimationLinkPhase::Idle,
                last_anchor_pos: safe_position,
                stall_ticks: 0,
                deadlock_attempt: 0,
                deadlock_mode: DeadlockMode::None,
                desired_velocity_override: None,
                path_waypoints: Vec::new(),
                path_cursor: 0,
            },
        );
        handle
    }

    pub fn remove_agent(&mut self, agent_handle: u64) -> bool {
        if let Some(entry) = self.agents.remove(&agent_handle) {
            self.archipelago.remove_agent(entry.id);
            true
        } else {
            false
        }
    }

    pub fn set_agent_target(
        &mut self,
        agent_handle: u64,
        target: Option<Vec3>,
    ) -> Result<(), NavMeshError> {
        let safe_target = target.filter(|t| t.is_finite()).map(sanitize_vec3);
        let entry = self
            .agents
            .get_mut(&agent_handle)
            .ok_or(NavMeshError::UnknownAgent(agent_handle))?;
        let agent = self
            .archipelago
            .get_agent_mut(entry.id)
            .ok_or(NavMeshError::UnknownAgent(agent_handle))?;
        agent.current_target = safe_target;
        entry.stall_ticks = 0;
        entry.deadlock_attempt = 0;
        entry.deadlock_mode = DeadlockMode::None;
        entry.desired_velocity_override = None;
        entry.path_waypoints.clear();
        entry.path_cursor = 0;
        Ok(())
    }

    pub fn set_agent_path(
        &mut self,
        agent_handle: u64,
        mut waypoints: Vec<Vec3>,
    ) -> Result<(), NavMeshError> {
        waypoints.retain(|w| w.is_finite());
        for w in &mut waypoints {
            *w = sanitize_vec3(*w);
        }
        let entry = self
            .agents
            .get_mut(&agent_handle)
            .ok_or(NavMeshError::UnknownAgent(agent_handle))?;
        let agent = self
            .archipelago
            .get_agent_mut(entry.id)
            .ok_or(NavMeshError::UnknownAgent(agent_handle))?;
        agent.current_target = waypoints.first().copied();
        entry.path_waypoints = waypoints;
        entry.path_cursor = 0;
        entry.stall_ticks = 0;
        entry.deadlock_attempt = 0;
        entry.deadlock_mode = DeadlockMode::None;
        entry.desired_velocity_override = None;
        Ok(())
    }

    pub fn set_agent_path_slice(
        &mut self,
        agent_handle: u64,
        waypoints: &[Vec3],
    ) -> Result<(), NavMeshError> {
        let entry = self
            .agents
            .get_mut(&agent_handle)
            .ok_or(NavMeshError::UnknownAgent(agent_handle))?;
        let agent = self
            .archipelago
            .get_agent_mut(entry.id)
            .ok_or(NavMeshError::UnknownAgent(agent_handle))?;
        entry.path_waypoints.clear();
        for &w in waypoints {
            if w.is_finite() {
                entry.path_waypoints.push(sanitize_vec3(w));
            }
        }
        agent.current_target = entry.path_waypoints.first().copied();
        entry.path_cursor = 0;
        entry.stall_ticks = 0;
        entry.deadlock_attempt = 0;
        entry.deadlock_mode = DeadlockMode::None;
        entry.desired_velocity_override = None;
        Ok(())
    }

    pub fn compute_and_assign_agent_path(
        &mut self,
        agent_handle: u64,
        goal: Vec3,
    ) -> Result<Vec<Vec3>, NavMeshError> {
        let start = self
            .agent_position(agent_handle)
            .ok_or(NavMeshError::UnknownAgent(agent_handle))?;
        let steps = self.find_path(start, goal)?;
        let mut waypoints = Vec::with_capacity(steps.len());
        for step in steps {
            match step {
                NavPathStep::Waypoint(point) => waypoints.push(point),
                NavPathStep::AnimationLink {
                    start_point,
                    end_point,
                    ..
                } => {
                    waypoints.push(start_point);
                    waypoints.push(end_point);
                }
            }
        }
        self.set_agent_path_slice(agent_handle, &waypoints)?;
        Ok(waypoints)
    }

    pub fn advance_agent_path_cursor(
        &mut self,
        agent_handle: u64,
    ) -> Result<Option<Vec3>, NavMeshError> {
        let entry = self
            .agents
            .get_mut(&agent_handle)
            .ok_or(NavMeshError::UnknownAgent(agent_handle))?;
        let agent = self
            .archipelago
            .get_agent_mut(entry.id)
            .ok_or(NavMeshError::UnknownAgent(agent_handle))?;
        if entry.path_waypoints.is_empty() {
            return Ok(agent.current_target);
        }
        let next_cursor = entry.path_cursor.saturating_add(1);
        if let Some(&next_target) = entry.path_waypoints.get(next_cursor) {
            entry.path_cursor = next_cursor;
            agent.current_target = Some(next_target);
            Ok(Some(next_target))
        } else {
            Ok(entry.path_waypoints.get(entry.path_cursor).copied())
        }
    }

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
        if position.is_finite() {
            agent.position = sanitize_vec3(position);
        } else if !agent.position.is_finite() {
            agent.position = sanitize_vec3(entry.last_anchor_pos);
        }
        agent.velocity = sanitize_vec3(velocity);
        Ok(())
    }

    #[must_use]
    pub fn clamp_position_to_navmesh(&self, candidate: Vec3, fallback: Vec3) -> Vec3 {
        let dist = &self.archipelago.archipelago_options.point_sample_distance;
        let safe_fallback = sanitize_vec3(fallback);
        if !candidate.is_finite() {
            return self
                .archipelago
                .sample_point(safe_fallback, dist)
                .map_or(safe_fallback, |p| sanitize_vec3(p.point()));
        }

        if let Ok(sampled) = self.archipelago.sample_point(candidate, dist) {
            let snapped = sanitize_vec3(sampled.point());
            let midpoint = safe_fallback.lerp(snapped, 0.5);
            if midpoint.is_finite() && self.archipelago.sample_point(midpoint, dist).is_ok() {
                return snapped;
            }
        }

        let mut lo = 0.0_f32;
        let mut hi = 1.0_f32;
        let mut best = self
            .archipelago
            .sample_point(safe_fallback, dist)
            .map_or(safe_fallback, |p| sanitize_vec3(p.point()));
        for _ in 0..BOUNDARY_CLAMP_BISECT_STEPS {
            let mid_t = (lo + hi) * 0.5;
            let probe = safe_fallback.lerp(candidate, mid_t);
            if probe.is_finite()
                && let Ok(sampled) = self.archipelago.sample_point(probe, dist)
            {
                best = sanitize_vec3(sampled.point());
                lo = mid_t;
            } else {
                hi = mid_t;
            }
        }
        best
    }

    pub fn sync_agent_state_clamped(
        &mut self,
        agent_handle: u64,
        position: Vec3,
        velocity: Vec3,
    ) -> Result<Vec3, NavMeshError> {
        let (agent_id, prev_pos, is_traversing) = {
            let entry = self
                .agents
                .get(&agent_handle)
                .ok_or(NavMeshError::UnknownAgent(agent_handle))?;
            let prev = self
                .archipelago
                .get_agent(entry.id)
                .map_or(entry.last_anchor_pos, |a| a.position);
            (
                entry.id,
                sanitize_vec3(prev),
                matches!(entry.link_phase, AnimationLinkPhase::Traversing { .. }),
            )
        };

        let safe_position = if position.is_finite() {
            sanitize_vec3(position)
        } else {
            prev_pos
        };
        let safe_velocity = sanitize_vec3(velocity);

        let clamped = if is_traversing || self.islands.is_empty() {
            safe_position
        } else {
            self.clamp_position_to_navmesh(safe_position, prev_pos)
        };

        let agent = self
            .archipelago
            .get_agent_mut(agent_id)
            .ok_or(NavMeshError::UnknownAgent(agent_handle))?;
        agent.position = clamped;
        agent.velocity = safe_velocity;
        Ok(clamped)
    }

    pub fn integrate_agent_motion(
        &mut self,
        agent_handle: u64,
        delta_time: f32,
    ) -> Result<Vec3, NavMeshError> {
        let dt = if delta_time.is_finite() && delta_time > 0.0 {
            delta_time
        } else {
            1.0 / 60.0
        };
        let (agent_id, current_pos, desired_vel, is_traversing) = {
            let entry = self
                .agents
                .get(&agent_handle)
                .ok_or(NavMeshError::UnknownAgent(agent_handle))?;
            let agent = self
                .archipelago
                .get_agent(entry.id)
                .ok_or(NavMeshError::UnknownAgent(agent_handle))?;
            let vel = sanitize_vec3(
                entry
                    .desired_velocity_override
                    .unwrap_or_else(|| *agent.get_desired_velocity()),
            );
            (
                entry.id,
                sanitize_vec3(agent.position),
                vel,
                matches!(entry.link_phase, AnimationLinkPhase::Traversing { .. }),
            )
        };

        if is_traversing {
            return Ok(current_pos);
        }

        let candidate = sanitize_vec3(current_pos + desired_vel * dt);
        let clamped = if self.islands.is_empty() {
            candidate
        } else {
            self.clamp_position_to_navmesh(candidate, current_pos)
        };
        let effective_vel = sanitize_vec3((clamped - current_pos) / dt);

        let agent = self
            .archipelago
            .get_agent_mut(agent_id)
            .ok_or(NavMeshError::UnknownAgent(agent_handle))?;
        agent.position = clamped;
        agent.velocity = effective_vel;
        Ok(clamped)
    }

    pub fn cancel_agent_for_death(&mut self, agent_handle: u64) -> Result<Vec3, NavMeshError> {
        let is_traversing = matches!(
            self.agents.get(&agent_handle).map(|e| e.link_phase),
            Some(AnimationLinkPhase::Traversing { .. })
        );
        let recovered = if is_traversing {
            self.abort_animation_link_traversal(agent_handle)?
        } else {
            let (agent_id, pos) = {
                let entry = self
                    .agents
                    .get(&agent_handle)
                    .ok_or(NavMeshError::UnknownAgent(agent_handle))?;
                let agent = self
                    .archipelago
                    .get_agent(entry.id)
                    .ok_or(NavMeshError::UnknownAgent(agent_handle))?;
                (entry.id, agent.position)
            };
            let clamped = if self.islands.is_empty() {
                pos
            } else {
                self.clamp_position_to_navmesh(pos, pos)
            };
            if let Some(agent) = self.archipelago.get_agent_mut(agent_id) {
                agent.position = clamped;
            }
            clamped
        };

        let entry = self
            .agents
            .get_mut(&agent_handle)
            .ok_or(NavMeshError::UnknownAgent(agent_handle))?;
        entry.stall_ticks = 0;
        entry.deadlock_attempt = 0;
        entry.deadlock_mode = DeadlockMode::None;
        entry.desired_velocity_override = None;
        entry.path_waypoints.clear();
        entry.path_cursor = 0;
        entry.last_anchor_pos = recovered;
        if let Some(agent) = self.archipelago.get_agent_mut(entry.id) {
            agent.current_target = None;
            agent.velocity = Vec3::ZERO;
        }
        Ok(recovered)
    }

    pub fn sample_point(&self, point: Vec3) -> Result<Vec3, NavMeshError> {
        if !point.is_finite() {
            return Err(NavMeshError::SamplePointFailed(
                "non-finite sample point".to_string(),
            ));
        }
        let sampled = self
            .archipelago
            .sample_point(
                point,
                &self.archipelago.archipelago_options.point_sample_distance,
            )
            .map_err(|err| NavMeshError::SamplePointFailed(err.to_string()))?;
        Ok(sanitize_vec3(sampled.point()))
    }

    pub fn find_path(&self, start: Vec3, end: Vec3) -> Result<Vec<NavPathStep>, NavMeshError> {
        let mut out = Vec::new();
        self.find_path_into(start, end, &mut out)?;
        Ok(out)
    }

    pub fn find_path_into(
        &self,
        start: Vec3,
        end: Vec3,
        out: &mut Vec<NavPathStep>,
    ) -> Result<(), NavMeshError> {
        out.clear();
        if !start.is_finite() || !end.is_finite() {
            return Err(NavMeshError::SamplePointFailed(
                "non-finite path query coordinate".to_string(),
            ));
        }
        let dist = &self.archipelago.archipelago_options.point_sample_distance;
        let start_sampled = self
            .archipelago
            .sample_point(start, dist)
            .map_err(|err| NavMeshError::SamplePointFailed(err.to_string()))?;
        let end_sampled = self
            .archipelago
            .sample_point(end, dist)
            .map_err(|err| NavMeshError::SamplePointFailed(err.to_string()))?;
        let empty_overrides = std::collections::HashMap::new();
        let steps = self
            .archipelago
            .find_path(
                &start_sampled,
                &end_sampled,
                &empty_overrides,
                PermittedAnimationLinks::All,
            )
            .map_err(|err| NavMeshError::PathNotFound(err.to_string()))?;

        out.reserve(steps.len());
        for step in steps {
            out.push(match step {
                PathStep::Waypoint(point) => NavPathStep::Waypoint(sanitize_vec3(point)),
                PathStep::AnimationLink {
                    start_point,
                    end_point,
                    link_id,
                } => NavPathStep::AnimationLink {
                    start_point: sanitize_vec3(start_point),
                    end_point: sanitize_vec3(end_point),
                    link_handle: self.link_id_to_handle.get(&link_id).copied(),
                },
            });
        }
        Ok(())
    }

    pub fn find_path_with_fallback(
        &self,
        start: Vec3,
        end: Vec3,
    ) -> Result<NavPathFallbackResult, NavMeshError> {
        if !start.is_finite() || !end.is_finite() {
            return Err(NavMeshError::SamplePointFailed(
                "non-finite path query coordinate".to_string(),
            ));
        }
        if let Ok(steps) = self.find_path(start, end) {
            return Ok(NavPathFallbackResult::Complete(steps));
        }

        let start_point = self.sample_point(start)?;
        let delta = end - start_point;
        let horizontal = Vec3::new(delta.x, 0.0, delta.z);
        let horiz_len = horizontal.length();

        let mut best_dist_sq = start_point.distance_squared(end);
        let mut best_target = start_point;
        let mut best_steps = vec![NavPathStep::Waypoint(start_point)];
        let mut probe_steps = Vec::new();

        if horiz_len > 1e-4 {
            const RAY_ANGLES_RAD: [f32; 5] = [
                0.0,
                std::f32::consts::FRAC_PI_6,
                -std::f32::consts::FRAC_PI_6,
                std::f32::consts::FRAC_PI_3,
                -std::f32::consts::FRAC_PI_3,
            ];
            for angle in RAY_ANGLES_RAD {
                let (sin_a, cos_a) = angle.sin_cos();
                let rot_x = horizontal.x * cos_a - horizontal.z * sin_a;
                let rot_z = horizontal.x * sin_a + horizontal.z * cos_a;
                let ray_end =
                    Vec3::new(start_point.x + rot_x, start_point.y, start_point.z + rot_z);

                let mut lo = 0.0_f32;
                let mut hi = 1.0_f32;
                for step_idx in (1..=8_u32).rev() {
                    let t = step_idx as f32 / 8.0;
                    let probe = start_point.lerp(ray_end, t);
                    if let Ok(candidate) = self.sample_point(probe)
                        && self
                            .find_path_into(start_point, candidate, &mut probe_steps)
                            .is_ok()
                    {
                        lo = t;
                        hi = ((step_idx + 1) as f32 / 8.0).min(1.0);
                        let d_sq = candidate.distance_squared(end);
                        if d_sq + 1e-5 < best_dist_sq {
                            best_dist_sq = d_sq;
                            best_target = candidate;
                            std::mem::swap(&mut best_steps, &mut probe_steps);
                        }
                        break;
                    }
                }

                for _ in 0..8 {
                    let mid = (lo + hi) * 0.5;
                    let probe = start_point.lerp(ray_end, mid);
                    if let Ok(candidate) = self.sample_point(probe)
                        && self
                            .find_path_into(start_point, candidate, &mut probe_steps)
                            .is_ok()
                    {
                        lo = mid;
                        let d_sq = candidate.distance_squared(end);
                        if d_sq + 1e-5 < best_dist_sq {
                            best_dist_sq = d_sq;
                            best_target = candidate;
                            std::mem::swap(&mut best_steps, &mut probe_steps);
                        }
                    } else {
                        hi = mid;
                    }
                }
            }
        }

        Ok(NavPathFallbackResult::PartialFallback {
            steps: best_steps,
            fallback_target: best_target,
        })
    }

    fn avoidance_agents_iter(&self) -> impl Iterator<Item = AvoidanceAgent> + '_ {
        self.agents.iter().filter_map(|(&handle, entry)| {
            let agent = self.archipelago.get_agent(entry.id)?;
            if matches!(entry.link_phase, AnimationLinkPhase::Traversing { .. }) {
                return None;
            }
            let pref = if agent.state() == AgentState::Moving {
                sanitize_vec3(
                    entry
                        .desired_velocity_override
                        .unwrap_or_else(|| *agent.get_desired_velocity()),
                )
            } else {
                Vec3::ZERO
            };
            Some(AvoidanceAgent::new(
                handle,
                sanitize_vec3(agent.position),
                sanitize_vec3(agent.velocity),
                pref,
                entry.config.radius,
                entry.config.max_speed,
            ))
        })
    }

    pub fn compute_avoidance_velocities_into(
        &self,
        config: LocalAvoidanceConfig,
        scratch: &mut AvoidanceScratch,
        out: &mut Vec<(u64, Vec3)>,
    ) {
        let solver = DeterministicLocalAvoidanceSolver::new(config);
        solver.solve_iter_into(self.avoidance_agents_iter(), scratch, out);
    }

    #[must_use]
    pub fn compute_avoidance_velocities(
        &self,
        config: LocalAvoidanceConfig,
    ) -> BTreeMap<u64, Vec3> {
        let mut scratch = AvoidanceScratch::new();
        let mut out = Vec::with_capacity(self.agents.len());
        self.compute_avoidance_velocities_into(config, &mut scratch, &mut out);
        out.into_iter().collect()
    }

    fn compute_deterministic_preferred_velocity(
        &self,
        position: Vec3,
        target: Vec3,
        desired_speed: f32,
        path_scratch: &mut Vec<NavPathStep>,
    ) -> Vec3 {
        let safe_pos = sanitize_vec3(position);
        let safe_speed = sanitize_non_negative_cost(desired_speed);
        if safe_speed <= 0.0 {
            return Vec3::ZERO;
        }
        if self.find_path_into(safe_pos, target, path_scratch).is_ok() {
            let mut chosen_waypoint: Option<Vec3> = None;
            for &step in path_scratch.as_slice() {
                match step {
                    NavPathStep::Waypoint(point) => {
                        let delta = Vec3::new(point.x - safe_pos.x, 0.0, point.z - safe_pos.z);
                        chosen_waypoint = Some(point);
                        if delta.length_squared() > 1e-4 {
                            break;
                        }
                    }
                    NavPathStep::AnimationLink { start_point, .. } => {
                        chosen_waypoint = Some(start_point);
                        break;
                    }
                }
            }
            if let Some(wp) = chosen_waypoint {
                let dir = Vec3::new(wp.x - safe_pos.x, 0.0, wp.z - safe_pos.z).normalize_or_zero();
                if dir.length_squared() > 1e-6 {
                    return sanitize_vec3(dir * safe_speed);
                }
            }
        }
        let fallback_dir = horizontal_intent_dir(safe_pos, Vec3::ZERO, Some(target));
        sanitize_vec3(fallback_dir * safe_speed)
    }

    pub fn step_with_avoidance_into(
        &mut self,
        delta_time: f32,
        config: LocalAvoidanceConfig,
        out: &mut Vec<(u64, Vec3)>,
    ) {
        self.step(delta_time);

        // Bypass landmass's internal dodgy_2d avoidance velocity (whose VisibilitySet
        // iterates HashSet<u32> in random order and yields non-deterministic obstacle
        // constraints) by deriving pure straight-path preferred velocities before
        // running our deterministic ORCA/RVO solver.
        let mut path_scratch = std::mem::take(&mut self.path_scratch);
        let mut pref_updates = std::mem::take(&mut self.preferred_vel_scratch);
        pref_updates.clear();
        for (&handle, entry) in &self.agents {
            if entry.desired_velocity_override.is_some()
                || matches!(entry.link_phase, AnimationLinkPhase::Traversing { .. })
            {
                continue;
            }
            let Some(agent) = self.archipelago.get_agent(entry.id) else {
                continue;
            };
            let pref = if agent.state() == AgentState::Moving
                && let Some(target) = agent.current_target
            {
                self.compute_deterministic_preferred_velocity(
                    agent.position,
                    target,
                    agent.desired_speed,
                    &mut path_scratch,
                )
            } else {
                Vec3::ZERO
            };
            pref_updates.push((handle, pref));
        }
        self.path_scratch = path_scratch;

        let mut pref_idx = 0;
        for (&handle, entry) in &mut self.agents {
            while pref_idx < pref_updates.len() && pref_updates[pref_idx].0 < handle {
                pref_idx += 1;
            }
            if pref_idx < pref_updates.len() && pref_updates[pref_idx].0 == handle {
                entry.desired_velocity_override = Some(pref_updates[pref_idx].1);
                pref_idx += 1;
            }
        }
        self.preferred_vel_scratch = pref_updates;

        let solver = DeterministicLocalAvoidanceSolver::new(config);
        let mut scratch = std::mem::take(&mut self.avoidance_scratch);
        solver.solve_iter_into(self.avoidance_agents_iter(), &mut scratch, out);
        self.avoidance_scratch = scratch;

        let mut out_idx = 0;
        for (&handle, entry) in &mut self.agents {
            while out_idx < out.len() && out[out_idx].0 < handle {
                out_idx += 1;
            }
            if out_idx < out.len() && out[out_idx].0 == handle {
                let vel = out[out_idx].1;
                out_idx += 1;
                if !matches!(entry.link_phase, AnimationLinkPhase::Traversing { .. }) {
                    let is_moving = self
                        .archipelago
                        .get_agent(entry.id)
                        .is_some_and(|a| a.state() == AgentState::Moving);
                    entry.desired_velocity_override = Some(if is_moving {
                        sanitize_vec3(vel)
                    } else {
                        Vec3::ZERO
                    });
                }
            }
        }
    }

    pub fn step_with_avoidance(
        &mut self,
        delta_time: f32,
        config: LocalAvoidanceConfig,
    ) -> BTreeMap<u64, Vec3> {
        let mut out = std::mem::take(&mut self.avoidance_output_scratch);
        self.step_with_avoidance_into(delta_time, config, &mut out);
        let resolved: BTreeMap<u64, Vec3> = out.iter().copied().collect();
        self.avoidance_output_scratch = out;
        resolved
    }

    pub fn step(&mut self, delta_time: f32) {
        let dt = if delta_time.is_finite() && delta_time > 0.0 {
            delta_time
        } else {
            1.0 / 60.0
        };
        self.archipelago.update(dt);

        self.cursor_updates_scratch.clear();
        for entry in self.agents.values_mut() {
            let next_cursor = entry.path_cursor.saturating_add(1);
            let Some(&current_wp) = entry.path_waypoints.get(entry.path_cursor) else {
                continue;
            };
            let Some(&next_wp) = entry.path_waypoints.get(next_cursor) else {
                continue;
            };
            let Some(agent) = self.archipelago.get_agent(entry.id) else {
                continue;
            };
            let arrival_dist = entry
                .config
                .target_reached_distance
                .unwrap_or(entry.config.radius)
                .max(0.25);
            let horizontal_delta = Vec3::new(
                current_wp.x - agent.position.x,
                0.0,
                current_wp.z - agent.position.z,
            );
            if horizontal_delta.length_squared() <= arrival_dist * arrival_dist
                || agent.state() == AgentState::ReachedTarget
            {
                entry.path_cursor = next_cursor;
                self.cursor_updates_scratch.push((entry.id, next_wp));
            }
        }
        for &(agent_id, next_wp) in &self.cursor_updates_scratch {
            if let Some(agent) = self.archipelago.get_agent_mut(agent_id) {
                agent.current_target = Some(next_wp);
            }
        }

        self.step_snapshots.clear();
        for (&handle, entry) in &self.agents {
            if let Some(agent) = self.archipelago.get_agent(entry.id) {
                self.step_snapshots.push(AgentStepSnapshot {
                    handle,
                    position: agent.position,
                    desired_velocity: *agent.get_desired_velocity(),
                    target: agent.current_target,
                    radius: agent.radius,
                    state: agent.state(),
                    is_traversing: matches!(
                        entry.link_phase,
                        AnimationLinkPhase::Traversing { .. }
                    ),
                });
            }
        }

        for (&handle, entry) in &mut self.agents {
            entry.desired_velocity_override = None;
            let Some(agent) = self.archipelago.get_agent(entry.id) else {
                continue;
            };

            match entry.link_phase {
                AnimationLinkPhase::Traversing { .. } => {
                    entry.stall_ticks = 0;
                    entry.deadlock_mode = DeadlockMode::None;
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

            if agent.state() != AgentState::Moving {
                entry.stall_ticks = 0;
                entry.deadlock_attempt = 0;
                entry.deadlock_mode = DeadlockMode::None;
                entry.last_anchor_pos = sanitize_vec3(agent.position);
                continue;
            }

            let base = sanitize_vec3(*agent.get_desired_velocity());
            let agent_pos = sanitize_vec3(agent.position);
            let to_target = horizontal_intent_dir(agent_pos, base, agent.current_target);
            let active_mode = entry.deadlock_mode;
            let active_attempt = entry.deadlock_attempt.saturating_sub(1);
            let side_sign = if handle
                .wrapping_add(u64::from(active_attempt))
                .is_multiple_of(2)
            {
                1.0_f32
            } else {
                -1.0_f32
            };

            match active_mode {
                DeadlockMode::Yielding {
                    remaining_ticks,
                    other_handle,
                    retreat_dir,
                } => {
                    let cleared = self
                        .step_snapshots
                        .binary_search_by_key(&other_handle, |s| s.handle)
                        .ok()
                        .map(|idx| &self.step_snapshots[idx])
                        .is_none_or(|other| {
                            let sep = agent_pos.distance(other.position);
                            let safe_dist = (agent.radius + other.radius) * 3.5;
                            let delta = Vec3::new(
                                other.position.x - agent_pos.x,
                                0.0,
                                other.position.z - agent_pos.z,
                            );
                            let passed = other.state == AgentState::ReachedTarget
                                || (remaining_ticks <= DEADLOCK_YIELD_TICKS.saturating_sub(8)
                                    && to_target.length_squared() > 1e-6
                                    && delta.dot(to_target) < -0.1);
                            sep > safe_dist || passed
                        });

                    if cleared || remaining_ticks <= 1 {
                        entry.deadlock_mode = DeadlockMode::None;
                        entry.stall_ticks = 0;
                        entry.last_anchor_pos = agent_pos;
                    } else {
                        entry.deadlock_mode = DeadlockMode::Yielding {
                            remaining_ticks: remaining_ticks - 1,
                            other_handle,
                            retreat_dir,
                        };
                        entry.desired_velocity_override =
                            Some(sanitize_vec3(retreat_dir * (agent.desired_speed * 0.95)));
                    }
                    continue;
                }
                DeadlockMode::Proceeding {
                    remaining_ticks,
                    other_handle,
                } => {
                    if remaining_ticks <= 1 {
                        entry.deadlock_mode = DeadlockMode::None;
                        entry.stall_ticks = 0;
                        entry.last_anchor_pos = agent_pos;
                    } else {
                        entry.deadlock_mode = DeadlockMode::Proceeding {
                            remaining_ticks: remaining_ticks - 1,
                            other_handle,
                        };
                        if to_target.length_squared() > 1e-6 {
                            let side =
                                Vec3::new(-to_target.z * side_sign, 0.0, to_target.x * side_sign);
                            let drive = sanitize_vec3(
                                (to_target * 0.96 + side * 0.28).normalize_or_zero()
                                    * agent.desired_speed,
                            );
                            entry.desired_velocity_override = Some(drive);
                        }
                    }
                    continue;
                }
                DeadlockMode::TangentialNudge { remaining_ticks } => {
                    if remaining_ticks <= 1 {
                        entry.deadlock_mode = DeadlockMode::None;
                        entry.stall_ticks = 0;
                        entry.last_anchor_pos = agent_pos;
                    } else {
                        entry.deadlock_mode = DeadlockMode::TangentialNudge {
                            remaining_ticks: remaining_ticks - 1,
                        };
                        if to_target.length_squared() > 1e-6 {
                            let speed = Vec3::new(base.x, 0.0, base.z)
                                .length()
                                .max(agent.desired_speed * 0.6);
                            let tangent =
                                Vec3::new(-to_target.z * side_sign, 0.0, to_target.x * side_sign);
                            let nudged = sanitize_vec3(
                                (to_target * 0.8 + tangent * 0.6).normalize_or_zero() * speed,
                            );
                            entry.desired_velocity_override = Some(nudged);
                        }
                    }
                    continue;
                }
                DeadlockMode::None => {}
            }

            let opposing = find_opposing_blocker(
                &self.step_snapshots,
                handle,
                agent_pos,
                agent.radius,
                to_target,
            );
            let moved = agent_pos.distance(entry.last_anchor_pos);
            let effective_eps = if opposing.is_some() {
                STALL_DISTANCE_EPSILON * 2.5
            } else {
                STALL_DISTANCE_EPSILON
            };
            if moved < effective_eps {
                entry.stall_ticks = entry.stall_ticks.saturating_add(1);
            } else {
                entry.stall_ticks = 0;
                entry.deadlock_attempt = 0;
                entry.last_anchor_pos = agent_pos;
            }

            if entry.stall_ticks >= DEADLOCK_STALL_TICKS {
                self.deadlock_break_count = self.deadlock_break_count.saturating_add(1);
                let next_sign = if handle
                    .wrapping_add(u64::from(entry.deadlock_attempt))
                    .is_multiple_of(2)
                {
                    1.0_f32
                } else {
                    -1.0_f32
                };
                entry.deadlock_attempt = entry.deadlock_attempt.saturating_add(1);
                if let Some(other) = opposing {
                    if handle > other.handle {
                        let away = Vec3::new(
                            agent_pos.x - other.position.x,
                            0.0,
                            agent_pos.z - other.position.z,
                        )
                        .normalize_or_zero();
                        let back = if away.length_squared() > 1e-6 {
                            away
                        } else {
                            -to_target
                        };
                        let side = Vec3::new(-back.z * next_sign, 0.0, back.x * next_sign);
                        let retreat_dir =
                            sanitize_vec3((back * 0.85 + side * 0.52).normalize_or_zero());
                        entry.deadlock_mode = DeadlockMode::Yielding {
                            remaining_ticks: DEADLOCK_YIELD_TICKS,
                            other_handle: other.handle,
                            retreat_dir,
                        };
                        entry.desired_velocity_override =
                            Some(sanitize_vec3(retreat_dir * (agent.desired_speed * 0.95)));
                    } else {
                        entry.deadlock_mode = DeadlockMode::Proceeding {
                            remaining_ticks: DEADLOCK_PROCEED_TICKS,
                            other_handle: other.handle,
                        };
                        if to_target.length_squared() > 1e-6 {
                            let side =
                                Vec3::new(-to_target.z * next_sign, 0.0, to_target.x * next_sign);
                            let drive = sanitize_vec3(
                                (to_target * 0.96 + side * 0.28).normalize_or_zero()
                                    * agent.desired_speed,
                            );
                            entry.desired_velocity_override = Some(drive);
                        }
                    }
                } else if to_target.length_squared() > 1e-6 {
                    let speed = Vec3::new(base.x, 0.0, base.z)
                        .length()
                        .max(agent.desired_speed * 0.6);
                    let tangent = Vec3::new(-to_target.z * next_sign, 0.0, to_target.x * next_sign);
                    let nudged = sanitize_vec3(
                        (to_target * 0.8 + tangent * 0.6).normalize_or_zero() * speed,
                    );
                    entry.deadlock_mode = DeadlockMode::TangentialNudge {
                        remaining_ticks: DEADLOCK_NUDGE_TICKS,
                    };
                    entry.desired_velocity_override = Some(nudged);
                }
            }
        }
    }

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
        entry.stall_ticks = 0;
        entry.deadlock_attempt = 0;
        entry.deadlock_mode = DeadlockMode::None;
        entry.desired_velocity_override = None;
        Ok(())
    }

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
        entry.deadlock_attempt = 0;
        entry.deadlock_mode = DeadlockMode::None;
        entry.desired_velocity_override = None;
        Ok(recovered)
    }

    #[must_use]
    pub fn desired_velocity(&self, agent_handle: u64) -> Option<Vec3> {
        let entry = self.agents.get(&agent_handle)?;
        if let Some(overridden) = entry.desired_velocity_override {
            return Some(sanitize_vec3(overridden));
        }
        self.archipelago
            .get_agent(entry.id)
            .map(|agent| sanitize_vec3(*agent.get_desired_velocity()))
    }

    #[must_use]
    pub fn agent_position(&self, agent_handle: u64) -> Option<Vec3> {
        let entry = self.agents.get(&agent_handle)?;
        self.archipelago
            .get_agent(entry.id)
            .map(|agent| agent.position)
    }

    #[must_use]
    pub fn agent_velocity(&self, agent_handle: u64) -> Option<Vec3> {
        let entry = self.agents.get(&agent_handle)?;
        self.archipelago
            .get_agent(entry.id)
            .map(|agent| agent.velocity)
    }

    #[must_use]
    pub fn agent_target(&self, agent_handle: u64) -> Option<Vec3> {
        let entry = self.agents.get(&agent_handle)?;
        self.archipelago
            .get_agent(entry.id)
            .and_then(|agent| agent.current_target)
    }

    #[must_use]
    pub fn agent_path_waypoints(&self, agent_handle: u64) -> Option<&[Vec3]> {
        self.agents
            .get(&agent_handle)
            .map(|entry| entry.path_waypoints.as_slice())
    }

    #[must_use]
    pub fn agent_path_cursor(&self, agent_handle: u64) -> Option<usize> {
        self.agents
            .get(&agent_handle)
            .map(|entry| entry.path_cursor)
    }

    #[must_use]
    pub fn agent_state(&self, agent_handle: u64) -> Option<AgentState> {
        let entry = self.agents.get(&agent_handle)?;
        self.archipelago.get_agent(entry.id).map(Agent::state)
    }

    #[must_use]
    pub fn agent_link_phase(&self, agent_handle: u64) -> Option<AnimationLinkPhase> {
        self.agents.get(&agent_handle).map(|entry| entry.link_phase)
    }

    #[must_use]
    pub fn agent_stall_ticks(&self, agent_handle: u64) -> Option<u32> {
        self.agents
            .get(&agent_handle)
            .map(|entry| entry.stall_ticks)
    }

    #[must_use]
    pub fn agent_deadlock_active(&self, agent_handle: u64) -> Option<bool> {
        self.agents
            .get(&agent_handle)
            .map(|entry| !matches!(entry.deadlock_mode, DeadlockMode::None))
    }

    #[must_use]
    pub const fn deadlock_break_count(&self) -> u64 {
        self.deadlock_break_count
    }

    #[must_use]
    pub fn agent_count(&self) -> usize {
        self.agents.len()
    }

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

impl PieParticipant for NavRuntime {
    fn participant_name(&self) -> &'static str {
        "unbound_engine_nav::runtime"
    }

    fn capture_pie_snapshot(&mut self) {
        let islands = self
            .islands
            .iter()
            .map(|(&handle, rec)| IslandPieSnapshot {
                handle,
                mesh: Arc::clone(&rec.mesh),
                asset_bytes: rec.asset_bytes.clone(),
                translation: rec.translation,
                rotation: rec.rotation,
            })
            .collect();
        let links = self
            .links
            .iter()
            .map(|(&handle, rec)| LinkPieSnapshot {
                handle,
                start_edge: rec.start_edge,
                end_edge: rec.end_edge,
                kind: rec.kind,
                cost: rec.cost,
                bidirectional: rec.bidirectional,
            })
            .collect();
        let agents = self
            .agents
            .iter()
            .filter_map(|(&handle, entry)| {
                let agent = self.archipelago.get_agent(entry.id)?;
                Some(AgentPieSnapshot {
                    handle,
                    position: agent.position,
                    velocity: agent.velocity,
                    target: agent.current_target,
                    config: entry.config,
                    link_phase: entry.link_phase,
                    last_anchor_pos: entry.last_anchor_pos,
                    stall_ticks: entry.stall_ticks,
                    deadlock_attempt: entry.deadlock_attempt,
                    deadlock_mode: entry.deadlock_mode,
                    desired_velocity_override: entry.desired_velocity_override,
                    path_waypoints: entry.path_waypoints.clone(),
                    path_cursor: entry.path_cursor,
                })
            })
            .collect();

        self.pie_snapshot = Some(NavRuntimePieSnapshot {
            next_handle: self.next_handle,
            deadlock_break_count: self.deadlock_break_count,
            islands,
            links,
            agents,
        });
    }

    fn reset_pie_state(&mut self) {
        for (_, entry) in std::mem::take(&mut self.agents) {
            self.archipelago.remove_agent(entry.id);
        }
        for (_, link) in std::mem::take(&mut self.links) {
            self.archipelago.remove_animation_link(link.id);
        }
        self.link_id_to_handle.clear();
        for (_, island) in std::mem::take(&mut self.islands) {
            self.archipelago.remove_island(island.id);
        }
        self.next_handle = 1;
        self.deadlock_break_count = 0;
        self.step_snapshots.clear();
        self.cursor_updates_scratch.clear();
        self.avoidance_scratch.clear();
        self.avoidance_output_scratch.clear();
        self.path_scratch.clear();
        self.preferred_vel_scratch.clear();
        self.archipelago.update(1.0 / 60.0);
    }

    fn restore_pie_snapshot(&mut self) {
        let Some(saved) = self.pie_snapshot.take() else {
            return;
        };
        self.reset_pie_state();
        self.next_handle = saved.next_handle;
        self.deadlock_break_count = saved.deadlock_break_count;

        for snap in saved.islands {
            let id = self.archipelago.add_island(Island::new(
                LandmassTransform {
                    translation: snap.translation,
                    rotation: snap.rotation,
                },
                Arc::clone(&snap.mesh),
            ));
            self.islands.insert(
                snap.handle,
                IslandRecord {
                    id,
                    mesh: snap.mesh,
                    asset_bytes: snap.asset_bytes,
                    translation: snap.translation,
                    rotation: snap.rotation,
                },
            );
        }

        for snap in saved.links {
            let id = self.archipelago.add_animation_link(AnimationLink {
                start_edge: snap.start_edge,
                end_edge: snap.end_edge,
                kind: snap.kind,
                cost: snap.cost,
                bidirectional: snap.bidirectional,
            });
            self.links.insert(
                snap.handle,
                AnimationLinkRecord {
                    id,
                    start_edge: snap.start_edge,
                    end_edge: snap.end_edge,
                    kind: snap.kind,
                    cost: snap.cost,
                    bidirectional: snap.bidirectional,
                },
            );
            self.link_id_to_handle.insert(id, snap.handle);
        }

        for snap in saved.agents {
            let mut agent = Agent::create(
                snap.position,
                snap.velocity,
                snap.config.radius,
                snap.config.desired_speed,
                snap.config.max_speed,
            );
            agent.current_target = snap.target;
            agent.target_reached_condition =
                TargetReachedCondition::Distance(snap.config.target_reached_distance);
            let id = self.archipelago.add_agent(agent);
            self.agents.insert(
                snap.handle,
                NavAgentEntry {
                    id,
                    config: snap.config,
                    link_phase: snap.link_phase,
                    last_anchor_pos: snap.last_anchor_pos,
                    stall_ticks: snap.stall_ticks,
                    deadlock_attempt: snap.deadlock_attempt,
                    deadlock_mode: snap.deadlock_mode,
                    desired_velocity_override: snap.desired_velocity_override,
                    path_waypoints: snap.path_waypoints,
                    path_cursor: snap.path_cursor,
                },
            );
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&self.next_handle.to_le_bytes());
        hasher.update(&self.deadlock_break_count.to_le_bytes());

        hasher.update(&(self.islands.len() as u64).to_le_bytes());
        for (&handle, island) in &self.islands {
            hasher.update(&handle.to_le_bytes());
            hash_vec3(&mut hasher, island.translation);
            hasher.update(&normalize_f32_bits(island.rotation).to_le_bytes());
        }

        hasher.update(&(self.links.len() as u64).to_le_bytes());
        for (&handle, link) in &self.links {
            hasher.update(&handle.to_le_bytes());
            hash_vec3(&mut hasher, link.start_edge.0);
            hash_vec3(&mut hasher, link.start_edge.1);
            hash_vec3(&mut hasher, link.end_edge.0);
            hash_vec3(&mut hasher, link.end_edge.1);
            hasher.update(&(link.kind as u64).to_le_bytes());
            hasher.update(&normalize_f32_bits(link.cost).to_le_bytes());
            hasher.update(&[u8::from(link.bidirectional)]);
        }

        hasher.update(&(self.agents.len() as u64).to_le_bytes());
        for (&handle, entry) in &self.agents {
            hasher.update(&handle.to_le_bytes());
            if let Some(agent) = self.archipelago.get_agent(entry.id) {
                hash_vec3(&mut hasher, agent.position);
                hash_vec3(&mut hasher, agent.velocity);
                match agent.current_target {
                    Some(target) => {
                        hasher.update(&[1]);
                        hash_vec3(&mut hasher, target);
                    }
                    None => {
                        hasher.update(&[0]);
                    }
                }
            }
            hasher.update(&normalize_f32_bits(entry.config.radius).to_le_bytes());
            hasher.update(&normalize_f32_bits(entry.config.desired_speed).to_le_bytes());
            hasher.update(&normalize_f32_bits(entry.config.max_speed).to_le_bytes());
            hash_vec3(&mut hasher, entry.last_anchor_pos);
            hasher.update(&entry.stall_ticks.to_le_bytes());
            if entry.deadlock_attempt != 0 {
                hasher.update(&entry.deadlock_attempt.to_le_bytes());
            }
            hash_link_phase(&mut hasher, entry.link_phase);
            hash_deadlock_mode(&mut hasher, entry.deadlock_mode);
            match entry.desired_velocity_override {
                Some(vel) => {
                    hasher.update(&[1]);
                    hash_vec3(&mut hasher, vel);
                }
                None => {
                    hasher.update(&[0]);
                }
            }
            if !entry.path_waypoints.is_empty() || entry.path_cursor != 0 {
                hasher.update(&(entry.path_waypoints.len() as u64).to_le_bytes());
                for &wp in &entry.path_waypoints {
                    hash_vec3(&mut hasher, wp);
                }
                hasher.update(&(entry.path_cursor as u64).to_le_bytes());
            }
        }
        *hasher.finalize().as_bytes()
    }
}

impl TimeMachineParticipant for NavRuntime {
    fn hash_layer(&self) -> HashLayer {
        HashLayer::Nav
    }

    fn encode_snapshot_blob(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&NAV_RUNTIME_SNAPSHOT_MAGIC);
        write_u32_le(&mut buf, NAV_RUNTIME_SNAPSHOT_VERSION);
        write_u64_le(&mut buf, self.next_handle);
        write_u64_le(&mut buf, self.deadlock_break_count);

        write_u32_le(&mut buf, self.islands.len() as u32);
        for (&handle, island) in &self.islands {
            write_u64_le(&mut buf, handle);
            write_vec3_le(&mut buf, island.translation);
            write_f32_le(&mut buf, island.rotation);
            match &island.asset_bytes {
                Some(bytes) => {
                    buf.push(1);
                    write_u32_le(&mut buf, bytes.len() as u32);
                    buf.extend_from_slice(bytes);
                }
                None => {
                    buf.push(0);
                }
            }
        }

        write_u32_le(&mut buf, self.links.len() as u32);
        for (&handle, link) in &self.links {
            write_u64_le(&mut buf, handle);
            write_vec3_le(&mut buf, link.start_edge.0);
            write_vec3_le(&mut buf, link.start_edge.1);
            write_vec3_le(&mut buf, link.end_edge.0);
            write_vec3_le(&mut buf, link.end_edge.1);
            write_u64_le(&mut buf, link.kind as u64);
            write_f32_le(&mut buf, link.cost);
            buf.push(u8::from(link.bidirectional));
        }

        write_u32_le(&mut buf, self.agents.len() as u32);
        for (&handle, entry) in &self.agents {
            let (position, velocity, target) = self
                .archipelago
                .get_agent(entry.id)
                .map_or((entry.last_anchor_pos, Vec3::ZERO, None), |a| {
                    (a.position, a.velocity, a.current_target)
                });
            write_u64_le(&mut buf, handle);
            write_vec3_le(&mut buf, position);
            write_vec3_le(&mut buf, velocity);
            match target {
                Some(t) => {
                    buf.push(1);
                    write_vec3_le(&mut buf, t);
                }
                None => buf.push(0),
            }
            write_f32_le(&mut buf, entry.config.radius);
            write_f32_le(&mut buf, entry.config.desired_speed);
            write_f32_le(&mut buf, entry.config.max_speed);
            match entry.config.target_reached_distance {
                Some(dist) => {
                    buf.push(1);
                    write_f32_le(&mut buf, dist);
                }
                None => buf.push(0),
            }
            encode_link_phase(&mut buf, entry.link_phase);
            write_vec3_le(&mut buf, entry.last_anchor_pos);
            write_u32_le(&mut buf, entry.stall_ticks);
            write_u32_le(&mut buf, entry.deadlock_attempt);
            encode_deadlock_mode(&mut buf, entry.deadlock_mode);
            match entry.desired_velocity_override {
                Some(vel) => {
                    buf.push(1);
                    write_vec3_le(&mut buf, vel);
                }
                None => buf.push(0),
            }
            write_u32_le(&mut buf, entry.path_waypoints.len() as u32);
            for &wp in &entry.path_waypoints {
                write_vec3_le(&mut buf, wp);
            }
            write_u64_le(&mut buf, entry.path_cursor as u64);
        }

        buf
    }

    fn decode_snapshot_blob(&mut self, bytes: &[u8]) -> Result<(), TimeMachineError> {
        let participant_name = self.participant_name().to_owned();
        let map_err = |detail: String| TimeMachineError::ParticipantDecodeFailed {
            participant_name: participant_name.clone(),
            detail,
        };

        let mut cursor = BinaryCursor::new(bytes);
        let magic = cursor
            .read_exact::<4>()
            .map_err(|err| map_err(format!("invalid runtime snapshot magic: {err}")))?;
        if magic != NAV_RUNTIME_SNAPSHOT_MAGIC {
            return Err(map_err("unexpected NavRuntime snapshot magic".to_owned()));
        }
        let version = cursor
            .read_u32()
            .map_err(|err| map_err(format!("failed reading snapshot version: {err}")))?;
        if version != NAV_RUNTIME_SNAPSHOT_VERSION {
            return Err(map_err(format!(
                "unsupported NavRuntime snapshot version {version}"
            )));
        }

        let next_handle = cursor
            .read_u64()
            .map_err(|err| map_err(format!("failed reading next_handle: {err}")))?;
        let deadlock_break_count = cursor
            .read_u64()
            .map_err(|err| map_err(format!("failed reading deadlock_break_count: {err}")))?;

        let island_count = cursor
            .read_checked_count(25)
            .map_err(|err| map_err(format!("failed reading island count: {err}")))?;
        let mut decoded_islands = Vec::with_capacity(island_count);
        for _ in 0..island_count {
            let handle = cursor
                .read_u64()
                .map_err(|err| map_err(format!("failed reading island handle: {err}")))?;
            let translation = cursor
                .read_vec3()
                .map_err(|err| map_err(format!("failed reading island translation: {err}")))?;
            let rotation = cursor
                .read_f32()
                .map_err(|err| map_err(format!("failed reading island rotation: {err}")))?;
            let has_asset = cursor
                .read_u8()
                .map_err(|err| map_err(format!("failed reading island asset tag: {err}")))?;
            if has_asset != 1 {
                return Err(map_err(
                    "NavRuntime island snapshot lacks embedded UBNM asset bytes".to_owned(),
                ));
            }
            let asset_len = cursor
                .read_checked_count(1)
                .map_err(|err| map_err(format!("failed reading island asset len: {err}")))?;
            let raw_asset = cursor
                .read_slice(asset_len)
                .map_err(|err| map_err(format!("failed reading island asset bytes: {err}")))?;
            let asset = NavMeshAsset::from_bytes(raw_asset)
                .map_err(|err| map_err(format!("failed decoding island UBNM asset: {err}")))?;
            let mesh = asset
                .to_landmass_mesh()
                .map_err(|err| map_err(format!("failed validating island navmesh: {err}")))?;
            let asset_bytes: Arc<[u8]> = Arc::from(raw_asset.to_vec());
            decoded_islands.push((handle, mesh, asset_bytes, translation, rotation));
        }

        let link_count = cursor
            .read_checked_count(69)
            .map_err(|err| map_err(format!("failed reading link count: {err}")))?;
        let mut decoded_links = Vec::with_capacity(link_count);
        for _ in 0..link_count {
            let handle = cursor
                .read_u64()
                .map_err(|err| map_err(format!("failed reading link handle: {err}")))?;
            let s0 = cursor
                .read_vec3()
                .map_err(|err| map_err(format!("failed reading link start0: {err}")))?;
            let s1 = cursor
                .read_vec3()
                .map_err(|err| map_err(format!("failed reading link start1: {err}")))?;
            let e0 = cursor
                .read_vec3()
                .map_err(|err| map_err(format!("failed reading link end0: {err}")))?;
            let e1 = cursor
                .read_vec3()
                .map_err(|err| map_err(format!("failed reading link end1: {err}")))?;
            let kind_u64 = cursor
                .read_u64()
                .map_err(|err| map_err(format!("failed reading link kind: {err}")))?;
            let kind = usize::try_from(kind_u64)
                .map_err(|_| map_err("link kind overflows usize".to_owned()))?;
            let cost = cursor
                .read_f32()
                .map_err(|err| map_err(format!("failed reading link cost: {err}")))?;
            let bidir_flag = cursor
                .read_u8()
                .map_err(|err| map_err(format!("failed reading link bidirectional flag: {err}")))?;
            let bidirectional = match bidir_flag {
                0 => false,
                1 => true,
                other => {
                    return Err(map_err(format!(
                        "invalid link bidirectional flag byte: {other}"
                    )));
                }
            };
            decoded_links.push((handle, (s0, s1), (e0, e1), kind, cost, bidirectional));
        }

        let agent_count = cursor
            .read_checked_count(60)
            .map_err(|err| map_err(format!("failed reading agent count: {err}")))?;
        let mut decoded_agents = Vec::with_capacity(agent_count);
        for _ in 0..agent_count {
            let handle = cursor
                .read_u64()
                .map_err(|err| map_err(format!("failed reading agent handle: {err}")))?;
            let position = cursor
                .read_vec3()
                .map_err(|err| map_err(format!("failed reading agent position: {err}")))?;
            let velocity = cursor
                .read_vec3()
                .map_err(|err| map_err(format!("failed reading agent velocity: {err}")))?;
            let target = match cursor
                .read_u8()
                .map_err(|err| map_err(format!("failed reading target tag: {err}")))?
            {
                0 => None,
                1 => Some(
                    cursor
                        .read_vec3()
                        .map_err(|err| map_err(format!("failed reading target vec3: {err}")))?,
                ),
                other => return Err(map_err(format!("invalid target tag byte: {other}"))),
            };
            let radius = cursor
                .read_f32()
                .map_err(|err| map_err(format!("failed reading agent radius: {err}")))?;
            let desired_speed = cursor
                .read_f32()
                .map_err(|err| map_err(format!("failed reading agent desired_speed: {err}")))?;
            let max_speed = cursor
                .read_f32()
                .map_err(|err| map_err(format!("failed reading agent max_speed: {err}")))?;
            let target_reached_distance = match cursor
                .read_u8()
                .map_err(|err| map_err(format!("failed reading target_reached tag: {err}")))?
            {
                0 => None,
                1 => Some(cursor.read_f32().map_err(|err| {
                    map_err(format!("failed reading target_reached_distance: {err}"))
                })?),
                other => {
                    return Err(map_err(format!(
                        "invalid target_reached_distance tag byte: {other}"
                    )));
                }
            };
            let config = sanitize_agent_config(NavAgentConfig {
                radius,
                desired_speed,
                max_speed,
                target_reached_distance,
            });
            let link_phase = decode_link_phase(&mut cursor, &map_err)?;
            let last_anchor_pos = cursor
                .read_vec3()
                .map_err(|err| map_err(format!("failed reading last_anchor_pos: {err}")))?;
            let stall_ticks = cursor
                .read_u32()
                .map_err(|err| map_err(format!("failed reading stall_ticks: {err}")))?;
            let deadlock_attempt = cursor
                .read_u32()
                .map_err(|err| map_err(format!("failed reading deadlock_attempt: {err}")))?;
            let deadlock_mode = decode_deadlock_mode(&mut cursor, &map_err)?;
            let desired_velocity_override = match cursor
                .read_u8()
                .map_err(|err| map_err(format!("failed reading velocity override tag: {err}")))?
            {
                0 => None,
                1 => Some(cursor.read_vec3().map_err(|err| {
                    map_err(format!("failed reading velocity override vec3: {err}"))
                })?),
                other => {
                    return Err(map_err(format!(
                        "invalid velocity override tag byte: {other}"
                    )));
                }
            };
            let wp_count = cursor
                .read_checked_count(12)
                .map_err(|err| map_err(format!("failed reading waypoint count: {err}")))?;
            let mut path_waypoints = Vec::with_capacity(wp_count);
            for _ in 0..wp_count {
                path_waypoints.push(
                    cursor
                        .read_vec3()
                        .map_err(|err| map_err(format!("failed reading path waypoint: {err}")))?,
                );
            }
            let path_cursor_u64 = cursor
                .read_u64()
                .map_err(|err| map_err(format!("failed reading path_cursor: {err}")))?;
            let path_cursor = usize::try_from(path_cursor_u64)
                .map_err(|_| map_err("path_cursor overflows usize".to_owned()))?;
            if path_waypoints.is_empty() {
                if path_cursor != 0 {
                    return Err(map_err(format!(
                        "non-zero path_cursor ({path_cursor}) for empty waypoints"
                    )));
                }
            } else if path_cursor >= path_waypoints.len() {
                return Err(map_err(format!(
                    "path_cursor ({path_cursor}) out of bounds for {} waypoints",
                    path_waypoints.len()
                )));
            }
            decoded_agents.push(AgentPieSnapshot {
                handle,
                position,
                velocity,
                target,
                config,
                link_phase,
                last_anchor_pos,
                stall_ticks,
                deadlock_attempt,
                deadlock_mode,
                desired_velocity_override,
                path_waypoints,
                path_cursor,
            });
        }

        if !cursor.is_eof() {
            return Err(map_err(format!(
                "unexpected trailing bytes in NavRuntime snapshot: {}",
                cursor.remaining()
            )));
        }

        self.reset_pie_state();
        self.pie_snapshot = None;
        self.next_handle = next_handle;
        self.deadlock_break_count = deadlock_break_count;

        for (handle, mesh, asset_bytes, translation, rotation) in decoded_islands {
            let id = self.archipelago.add_island(Island::new(
                LandmassTransform {
                    translation,
                    rotation,
                },
                Arc::clone(&mesh),
            ));
            self.islands.insert(
                handle,
                IslandRecord {
                    id,
                    mesh,
                    asset_bytes: Some(asset_bytes),
                    translation,
                    rotation,
                },
            );
        }

        for (handle, start_edge, end_edge, kind, cost, bidirectional) in decoded_links {
            let id = self.archipelago.add_animation_link(AnimationLink {
                start_edge,
                end_edge,
                kind,
                cost,
                bidirectional,
            });
            self.links.insert(
                handle,
                AnimationLinkRecord {
                    id,
                    start_edge,
                    end_edge,
                    kind,
                    cost,
                    bidirectional,
                },
            );
            self.link_id_to_handle.insert(id, handle);
        }

        for snap in decoded_agents {
            let mut agent = Agent::create(
                snap.position,
                snap.velocity,
                snap.config.radius,
                snap.config.desired_speed,
                snap.config.max_speed,
            );
            agent.current_target = snap.target;
            agent.target_reached_condition =
                TargetReachedCondition::Distance(snap.config.target_reached_distance);
            let id = self.archipelago.add_agent(agent);
            self.agents.insert(
                snap.handle,
                NavAgentEntry {
                    id,
                    config: snap.config,
                    link_phase: snap.link_phase,
                    last_anchor_pos: snap.last_anchor_pos,
                    stall_ticks: snap.stall_ticks,
                    deadlock_attempt: snap.deadlock_attempt,
                    deadlock_mode: snap.deadlock_mode,
                    desired_velocity_override: snap.desired_velocity_override,
                    path_waypoints: snap.path_waypoints,
                    path_cursor: snap.path_cursor,
                },
            );
        }

        Ok(())
    }
}

#[inline]
fn sanitize_f32(value: f32, fallback: f32) -> f32 {
    if value.is_finite() {
        if value == 0.0 { 0.0 } else { value }
    } else {
        fallback
    }
}

#[inline]
fn sanitize_vec3(v: Vec3) -> Vec3 {
    Vec3::new(
        sanitize_f32(v.x, 0.0),
        sanitize_f32(v.y, 0.0),
        sanitize_f32(v.z, 0.0),
    )
}

#[inline]
fn sanitize_non_negative_cost(cost: f32) -> f32 {
    if cost.is_finite() && cost > 0.0 {
        cost
    } else {
        0.0
    }
}

fn sanitize_agent_config(config: NavAgentConfig) -> NavAgentConfig {
    let default = NavAgentConfig::default();
    let radius = if config.radius.is_finite() && config.radius > 0.0 {
        config.radius
    } else {
        default.radius
    };
    let desired_speed = if config.desired_speed.is_finite() && config.desired_speed >= 0.0 {
        config.desired_speed
    } else {
        0.0
    };
    let max_speed = if config.max_speed.is_finite() && config.max_speed >= desired_speed {
        config.max_speed
    } else {
        desired_speed
    };
    let target_reached_distance = config
        .target_reached_distance
        .filter(|d| d.is_finite() && *d >= 0.0);
    NavAgentConfig {
        radius,
        desired_speed,
        max_speed,
        target_reached_distance,
    }
}

fn horizontal_intent_dir(position: Vec3, desired_velocity: Vec3, target: Option<Vec3>) -> Vec3 {
    if let Some(target_pos) = target {
        let delta = Vec3::new(target_pos.x - position.x, 0.0, target_pos.z - position.z);
        if delta.length_squared() > 1e-6 {
            return delta.normalize();
        }
    }
    let forward = Vec3::new(desired_velocity.x, 0.0, desired_velocity.z);
    forward.normalize_or_zero()
}

fn find_opposing_blocker(
    snapshots: &[AgentStepSnapshot],
    self_handle: u64,
    self_pos: Vec3,
    self_radius: f32,
    self_dir: Vec3,
) -> Option<AgentStepSnapshot> {
    if self_dir.length_squared() <= 1e-6 {
        return None;
    }
    let mut best: Option<(f32, AgentStepSnapshot)> = None;
    for &other in snapshots {
        if other.handle == self_handle || other.is_traversing || other.state != AgentState::Moving {
            continue;
        }
        let max_dist = (self_radius + other.radius) * 3.5;
        let delta = Vec3::new(
            other.position.x - self_pos.x,
            0.0,
            other.position.z - self_pos.z,
        );
        let dist_sq = delta.length_squared();
        if dist_sq > max_dist * max_dist {
            continue;
        }
        let other_dir = horizontal_intent_dir(other.position, other.desired_velocity, other.target);
        if other_dir.length_squared() <= 1e-6 {
            continue;
        }
        let opposing_intent = self_dir.dot(other_dir) < -0.25;
        let ahead_or_touching = dist_sq <= 1e-4 || delta.normalize().dot(self_dir) > -0.15;
        if !opposing_intent || !ahead_or_touching {
            continue;
        }
        match best {
            None => best = Some((dist_sq, other)),
            Some((best_dist_sq, best_other)) => {
                if dist_sq < best_dist_sq - 1e-6
                    || ((dist_sq - best_dist_sq).abs() <= 1e-6 && other.handle < best_other.handle)
                {
                    best = Some((dist_sq, other));
                }
            }
        }
    }
    best.map(|(_, other)| other)
}

fn encode_link_phase(buf: &mut Vec<u8>, phase: AnimationLinkPhase) {
    match phase {
        AnimationLinkPhase::Idle => buf.push(0),
        AnimationLinkPhase::Approaching {
            link_handle,
            start_point,
            end_point,
        } => {
            buf.push(1);
            match link_handle {
                Some(h) => {
                    buf.push(1);
                    write_u64_le(buf, h);
                }
                None => buf.push(0),
            }
            write_vec3_le(buf, start_point);
            write_vec3_le(buf, end_point);
        }
        AnimationLinkPhase::Traversing {
            link_handle,
            start_point,
            end_point,
            safe_entry_point,
            progress,
        } => {
            buf.push(2);
            match link_handle {
                Some(h) => {
                    buf.push(1);
                    write_u64_le(buf, h);
                }
                None => buf.push(0),
            }
            write_vec3_le(buf, start_point);
            write_vec3_le(buf, end_point);
            write_vec3_le(buf, safe_entry_point);
            write_f32_le(buf, progress);
        }
        AnimationLinkPhase::Recovering { target_point } => {
            buf.push(3);
            write_vec3_le(buf, target_point);
        }
    }
}

fn decode_link_phase<F>(
    cursor: &mut BinaryCursor<'_>,
    map_err: &F,
) -> Result<AnimationLinkPhase, TimeMachineError>
where
    F: Fn(String) -> TimeMachineError,
{
    let tag = cursor
        .read_u8()
        .map_err(|err| map_err(format!("failed reading link_phase tag: {err}")))?;
    match tag {
        0 => Ok(AnimationLinkPhase::Idle),
        1 => {
            let link_handle = match cursor
                .read_u8()
                .map_err(|err| map_err(format!("failed reading link_handle tag: {err}")))?
            {
                0 => None,
                1 => Some(
                    cursor
                        .read_u64()
                        .map_err(|err| map_err(format!("failed reading link_handle: {err}")))?,
                ),
                other => return Err(map_err(format!("invalid link_handle tag byte: {other}"))),
            };
            let start_point = cursor
                .read_vec3()
                .map_err(|err| map_err(format!("failed reading approaching start_point: {err}")))?;
            let end_point = cursor
                .read_vec3()
                .map_err(|err| map_err(format!("failed reading approaching end_point: {err}")))?;
            Ok(AnimationLinkPhase::Approaching {
                link_handle,
                start_point,
                end_point,
            })
        }
        2 => {
            let link_handle = match cursor
                .read_u8()
                .map_err(|err| map_err(format!("failed reading link_handle tag: {err}")))?
            {
                0 => None,
                1 => Some(
                    cursor
                        .read_u64()
                        .map_err(|err| map_err(format!("failed reading link_handle: {err}")))?,
                ),
                other => return Err(map_err(format!("invalid link_handle tag byte: {other}"))),
            };
            let start_point = cursor
                .read_vec3()
                .map_err(|err| map_err(format!("failed reading traversing start_point: {err}")))?;
            let end_point = cursor
                .read_vec3()
                .map_err(|err| map_err(format!("failed reading traversing end_point: {err}")))?;
            let safe_entry_point = cursor.read_vec3().map_err(|err| {
                map_err(format!("failed reading traversing safe_entry_point: {err}"))
            })?;
            let progress = cursor
                .read_f32()
                .map_err(|err| map_err(format!("failed reading traversing progress: {err}")))?;
            Ok(AnimationLinkPhase::Traversing {
                link_handle,
                start_point,
                end_point,
                safe_entry_point,
                progress,
            })
        }
        3 => {
            let target_point = cursor
                .read_vec3()
                .map_err(|err| map_err(format!("failed reading recovering target_point: {err}")))?;
            Ok(AnimationLinkPhase::Recovering { target_point })
        }
        other => Err(map_err(format!("invalid link_phase tag byte: {other}"))),
    }
}

fn encode_deadlock_mode(buf: &mut Vec<u8>, mode: DeadlockMode) {
    match mode {
        DeadlockMode::None => buf.push(0),
        DeadlockMode::Yielding {
            remaining_ticks,
            other_handle,
            retreat_dir,
        } => {
            buf.push(1);
            write_u32_le(buf, remaining_ticks);
            write_u64_le(buf, other_handle);
            write_vec3_le(buf, retreat_dir);
        }
        DeadlockMode::Proceeding {
            remaining_ticks,
            other_handle,
        } => {
            buf.push(2);
            write_u32_le(buf, remaining_ticks);
            write_u64_le(buf, other_handle);
        }
        DeadlockMode::TangentialNudge { remaining_ticks } => {
            buf.push(3);
            write_u32_le(buf, remaining_ticks);
        }
    }
}

fn decode_deadlock_mode<F>(
    cursor: &mut BinaryCursor<'_>,
    map_err: &F,
) -> Result<DeadlockMode, TimeMachineError>
where
    F: Fn(String) -> TimeMachineError,
{
    let tag = cursor
        .read_u8()
        .map_err(|err| map_err(format!("failed reading deadlock_mode tag: {err}")))?;
    match tag {
        0 => Ok(DeadlockMode::None),
        1 => {
            let remaining_ticks = cursor
                .read_u32()
                .map_err(|err| map_err(format!("failed reading yielding ticks: {err}")))?;
            let other_handle = cursor
                .read_u64()
                .map_err(|err| map_err(format!("failed reading yielding other_handle: {err}")))?;
            let retreat_dir = cursor
                .read_vec3()
                .map_err(|err| map_err(format!("failed reading yielding retreat_dir: {err}")))?;
            Ok(DeadlockMode::Yielding {
                remaining_ticks,
                other_handle,
                retreat_dir,
            })
        }
        2 => {
            let remaining_ticks = cursor
                .read_u32()
                .map_err(|err| map_err(format!("failed reading proceeding ticks: {err}")))?;
            let other_handle = cursor
                .read_u64()
                .map_err(|err| map_err(format!("failed reading proceeding other_handle: {err}")))?;
            Ok(DeadlockMode::Proceeding {
                remaining_ticks,
                other_handle,
            })
        }
        3 => {
            let remaining_ticks = cursor
                .read_u32()
                .map_err(|err| map_err(format!("failed reading nudge ticks: {err}")))?;
            Ok(DeadlockMode::TangentialNudge { remaining_ticks })
        }
        other => Err(map_err(format!("invalid deadlock_mode tag byte: {other}"))),
    }
}

fn hash_link_phase(hasher: &mut blake3::Hasher, phase: AnimationLinkPhase) {
    match phase {
        AnimationLinkPhase::Idle => {
            hasher.update(&[0]);
        }
        AnimationLinkPhase::Approaching {
            link_handle,
            start_point,
            end_point,
        } => {
            hasher.update(&[1]);
            hasher.update(&link_handle.unwrap_or(0).to_le_bytes());
            hash_vec3(hasher, start_point);
            hash_vec3(hasher, end_point);
        }
        AnimationLinkPhase::Traversing {
            link_handle,
            start_point,
            end_point,
            safe_entry_point,
            progress,
        } => {
            hasher.update(&[2]);
            hasher.update(&link_handle.unwrap_or(0).to_le_bytes());
            hash_vec3(hasher, start_point);
            hash_vec3(hasher, end_point);
            hash_vec3(hasher, safe_entry_point);
            hasher.update(&normalize_f32_bits(progress).to_le_bytes());
        }
        AnimationLinkPhase::Recovering { target_point } => {
            hasher.update(&[3]);
            hash_vec3(hasher, target_point);
        }
    }
}

fn hash_deadlock_mode(hasher: &mut blake3::Hasher, mode: DeadlockMode) {
    match mode {
        DeadlockMode::None => {
            hasher.update(&[0]);
        }
        DeadlockMode::Yielding {
            remaining_ticks,
            other_handle,
            retreat_dir,
        } => {
            hasher.update(&[1]);
            hasher.update(&remaining_ticks.to_le_bytes());
            hasher.update(&other_handle.to_le_bytes());
            hash_vec3(hasher, retreat_dir);
        }
        DeadlockMode::Proceeding {
            remaining_ticks,
            other_handle,
        } => {
            hasher.update(&[2]);
            hasher.update(&remaining_ticks.to_le_bytes());
            hasher.update(&other_handle.to_le_bytes());
        }
        DeadlockMode::TangentialNudge { remaining_ticks } => {
            hasher.update(&[3]);
            hasher.update(&remaining_ticks.to_le_bytes());
        }
    }
}

fn compute_ubnm_checksum(
    magic: [u8; 4],
    version: u32,
    payload_len: u32,
    flags: u32,
    payload: &[u8],
) -> [u8; NAVMESH_CHECKSUM_LEN] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&magic);
    hasher.update(&version.to_le_bytes());
    hasher.update(&payload_len.to_le_bytes());
    hasher.update(&flags.to_le_bytes());
    hasher.update(payload);
    *hasher.finalize().as_bytes()
}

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
fn write_u64_le(buf: &mut Vec<u8>, value: u64) {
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
        let required =
            count
                .checked_mul(min_bytes_per_item)
                .ok_or_else(|| NavMeshError::CorruptedAsset {
                    detail: "element count overflow in UBNM payload".to_string(),
                    remediation: "re-bake the navmesh asset; binary table count is corrupted",
                })?;
        if required > self.remaining() {
            return Err(NavMeshError::TruncatedAsset {
                actual_bytes: self.data.len(),
                expected_min_bytes: self.offset.saturating_add(required),
                stage: "payload table",
                remediation: "re-bake the navmesh asset; binary table count exceeds remaining payload bytes",
            });
        }
        Ok(count)
    }

    fn read_slice(&mut self, len: usize) -> Result<&'a [u8], NavMeshError> {
        let end = self
            .offset
            .checked_add(len)
            .ok_or_else(|| NavMeshError::CorruptedAsset {
                detail: "slice offset overflow in binary payload".to_string(),
                remediation: "re-capture or re-bake the binary payload",
            })?;
        let slice = self
            .data
            .get(self.offset..end)
            .ok_or(NavMeshError::TruncatedAsset {
                actual_bytes: self.data.len(),
                expected_min_bytes: end,
                stage: "payload slice",
                remediation: "re-capture or re-bake the binary payload",
            })?;
        self.offset = end;
        Ok(slice)
    }

    fn read_exact<const N: usize>(&mut self) -> Result<[u8; N], NavMeshError> {
        let end = self
            .offset
            .checked_add(N)
            .ok_or_else(|| NavMeshError::CorruptedAsset {
                detail: "cursor offset overflow in UBNM payload".to_string(),
                remediation: "re-bake the navmesh asset; binary payload is malformed",
            })?;
        let slice = self
            .data
            .get(self.offset..end)
            .ok_or(NavMeshError::TruncatedAsset {
                actual_bytes: self.data.len(),
                expected_min_bytes: end,
                stage: "payload field",
                remediation: "re-bake the navmesh asset; unexpected end of payload buffer",
            })?;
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

    fn read_u64(&mut self) -> Result<u64, NavMeshError> {
        Ok(u64::from_le_bytes(self.read_exact::<8>()?))
    }

    fn read_f32(&mut self) -> Result<f32, NavMeshError> {
        let value = f32::from_le_bytes(self.read_exact::<4>()?);
        if !value.is_finite() {
            return Err(NavMeshError::CorruptedAsset {
                detail: "non-finite float in UBNM navmesh payload".to_string(),
                remediation: "re-bake the navmesh asset from valid finite geometry",
            });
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

#[cfg(test)]
mod stability_tests {
    use super::*;

    #[test]
    fn decode_snapshot_rejects_nonzero_path_cursor_with_empty_waypoints() {
        let mut runtime = NavRuntime::new(0.5);
        let _agent = runtime.add_agent(Vec3::ZERO, NavAgentConfig::default());
        let mut blob = runtime.encode_snapshot_blob();
        // The last 8 bytes of a single-agent snapshot with 0 waypoints are path_cursor (u64).
        let len = blob.len();
        assert!(len >= 8);
        blob[len - 8..len].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(runtime.decode_snapshot_blob(&blob).is_err());
    }
}

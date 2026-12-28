use std::collections::{BTreeMap, BTreeSet};
use std::f32::consts::PI;
use std::fmt;

use glam::{Quat, Vec3};
use unbound_engine_core::{Blake3Hasher, PieParticipant};

use crate::skeleton::normalize_quat_safe;

pub const SPRING_BONE_HASH_DOMAIN: &[u8] = b"unbound_engine_animation::spring_bone::v1";
pub const SPRING_BONE_SNAPSHOT_VERSION: u32 = 1;
pub const MIN_SEGMENT_LENGTH: f32 = 1e-4;

const EPSILON: f32 = 1e-6;
const EPSILON_SQ: f32 = 1e-12;

#[inline]
fn canonical_f32(value: f32) -> f32 {
    if value == 0.0 { 0.0 } else { value }
}

#[inline]
fn canonical_vec3(v: Vec3) -> Vec3 {
    Vec3::new(canonical_f32(v.x), canonical_f32(v.y), canonical_f32(v.z))
}

#[inline]
fn canonical_unit_quat(q: Quat) -> Quat {
    let n = normalize_quat_safe(q);
    let neg = n.w < 0.0
        || (n.w == 0.0 && (n.x < 0.0 || (n.x == 0.0 && (n.y < 0.0 || (n.y == 0.0 && n.z < 0.0)))));
    let signed = if neg { -n } else { n };
    Quat::from_xyzw(
        canonical_f32(signed.x),
        canonical_f32(signed.y),
        canonical_f32(signed.z),
        canonical_f32(signed.w),
    )
}

#[inline]
fn deterministic_orthogonal_unit(dir: Vec3) -> Vec3 {
    let ref_axis = if dir.x.abs() < 0.9 { Vec3::X } else { Vec3::Y };
    let ortho = dir.cross(ref_axis);
    let len_sq = ortho.length_squared();
    if len_sq > EPSILON_SQ {
        canonical_vec3(ortho / len_sq.sqrt())
    } else {
        Vec3::Z
    }
}

#[inline]
fn rotation_arc_safe(from: Vec3, to: Vec3) -> Quat {
    let from_len_sq = from.length_squared();
    let to_len_sq = to.length_squared();
    if from_len_sq <= EPSILON_SQ || to_len_sq <= EPSILON_SQ {
        return Quat::IDENTITY;
    }
    let f = from / from_len_sq.sqrt();
    let t = to / to_len_sq.sqrt();
    let dot = f.dot(t).clamp(-1.0, 1.0);
    if dot >= 1.0 - EPSILON {
        return Quat::IDENTITY;
    }
    if dot <= -1.0 + EPSILON {
        let axis = deterministic_orthogonal_unit(f);
        return canonical_unit_quat(Quat::from_axis_angle(axis, PI));
    }
    let axis = f.cross(t);
    canonical_unit_quat(Quat::from_xyzw(axis.x, axis.y, axis.z, 1.0 + dot))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpringBoneError {
    NonFiniteValue { field: &'static str },
    InvalidTimestep,
    InvalidStiffness,
    InvalidDamping,
    InvalidMaxConeAngle,
    InvalidHitRadius,
    InvalidColliderRadius,
    InvalidTeleportThreshold,
    InvalidConstraintIterations,
    EmptyChain { chain_id: u64 },
    DuplicateChainId { chain_id: u64 },
    UnknownChainId { chain_id: u64 },
    DuplicateColliderId { collider_id: u64 },
    UnknownColliderId { collider_id: u64 },
    DuplicateBoneId { chain_id: u64, bone_id: u64 },
    ZeroLengthSegment { chain_id: u64, node_index: usize },
    InvalidChainTopology { chain_id: u64, node_index: usize },
    InvalidAnchorRotation { chain_id: u64 },
    AnchorPoseMissing { chain_id: u64 },
    SnapshotVersionMismatch { expected: u32, actual: u32 },
}

impl fmt::Display for SpringBoneError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NonFiniteValue { field } => write!(f, "non-finite value in field `{field}`"),
            Self::InvalidTimestep => {
                write!(f, "timestep `dt` must be finite and strictly positive")
            }
            Self::InvalidStiffness => write!(f, "stiffness must be finite and >= 0.0"),
            Self::InvalidDamping => write!(f, "damping must be finite and within [0.0, 1.0]"),
            Self::InvalidMaxConeAngle => {
                write!(f, "max_cone_angle must be finite and within [0.0, PI]")
            }
            Self::InvalidHitRadius => write!(f, "hit_radius must be finite and >= 0.0"),
            Self::InvalidColliderRadius => {
                write!(f, "collider radius must be finite and strictly positive")
            }
            Self::InvalidTeleportThreshold => {
                write!(f, "teleport_distance_threshold must be finite and >= 0.0")
            }
            Self::InvalidConstraintIterations => {
                write!(f, "constraint_iterations must be at least 1")
            }
            Self::EmptyChain { chain_id } => {
                write!(f, "spring chain {chain_id} must contain at least 2 nodes")
            }
            Self::DuplicateChainId { chain_id } => {
                write!(f, "duplicate spring chain id {chain_id}")
            }
            Self::UnknownChainId { chain_id } => write!(f, "unknown spring chain id {chain_id}"),
            Self::DuplicateColliderId { collider_id } => {
                write!(f, "duplicate spring collider id {collider_id}")
            }
            Self::UnknownColliderId { collider_id } => {
                write!(f, "unknown spring collider id {collider_id}")
            }
            Self::DuplicateBoneId { chain_id, bone_id } => {
                write!(f, "duplicate bone id {bone_id} in spring chain {chain_id}")
            }
            Self::ZeroLengthSegment {
                chain_id,
                node_index,
            } => write!(
                f,
                "zero-length bone segment in spring chain {chain_id} at node {node_index}"
            ),
            Self::InvalidChainTopology {
                chain_id,
                node_index,
            } => write!(
                f,
                "invalid topology in spring chain {chain_id} at node {node_index}"
            ),
            Self::InvalidAnchorRotation { chain_id } => {
                write!(
                    f,
                    "invalid non-unit or non-finite anchor rotation for chain {chain_id}"
                )
            }
            Self::AnchorPoseMissing { chain_id } => {
                write!(f, "missing anchor pose for registered chain {chain_id}")
            }
            Self::SnapshotVersionMismatch { expected, actual } => write!(
                f,
                "spring bone snapshot version mismatch: expected {expected}, got {actual}"
            ),
        }
    }
}

impl std::error::Error for SpringBoneError {}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SpringBoneSolverConfig {
    pub gravity: Vec3,
    pub wind_force: Vec3,
    pub teleport_distance_threshold: f32,
    pub constraint_iterations: u32,
}

impl SpringBoneSolverConfig {
    pub fn new(
        gravity: Vec3,
        wind_force: Vec3,
        teleport_distance_threshold: f32,
        constraint_iterations: u32,
    ) -> Result<Self, SpringBoneError> {
        let cfg = Self {
            gravity,
            wind_force,
            teleport_distance_threshold,
            constraint_iterations,
        };
        cfg.validate()?;
        Ok(Self {
            gravity: canonical_vec3(cfg.gravity),
            wind_force: canonical_vec3(cfg.wind_force),
            teleport_distance_threshold: canonical_f32(cfg.teleport_distance_threshold),
            constraint_iterations: cfg.constraint_iterations,
        })
    }

    pub fn validate(&self) -> Result<(), SpringBoneError> {
        if !self.gravity.is_finite() {
            return Err(SpringBoneError::NonFiniteValue { field: "gravity" });
        }
        if !self.wind_force.is_finite() {
            return Err(SpringBoneError::NonFiniteValue {
                field: "wind_force",
            });
        }
        if !self.teleport_distance_threshold.is_finite() || self.teleport_distance_threshold < 0.0 {
            return Err(SpringBoneError::InvalidTeleportThreshold);
        }
        if self.constraint_iterations == 0 {
            return Err(SpringBoneError::InvalidConstraintIterations);
        }
        Ok(())
    }

    fn hash_into(&self, hasher: &mut Blake3Hasher) {
        hasher.write_vec3(canonical_vec3(self.gravity));
        hasher.write_vec3(canonical_vec3(self.wind_force));
        hasher.write_f32(canonical_f32(self.teleport_distance_threshold));
        hasher.write_u32(self.constraint_iterations);
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SpringBoneDynamics {
    pub stiffness: f32,
    pub damping: f32,
    pub gravity_scale: f32,
    pub wind_scale: f32,
    pub max_cone_angle: f32,
    pub hit_radius: f32,
}

impl SpringBoneDynamics {
    pub fn new(
        stiffness: f32,
        damping: f32,
        gravity_scale: f32,
        wind_scale: f32,
        max_cone_angle: f32,
        hit_radius: f32,
    ) -> Result<Self, SpringBoneError> {
        let dynamics = Self {
            stiffness,
            damping,
            gravity_scale,
            wind_scale,
            max_cone_angle,
            hit_radius,
        };
        dynamics.validate()?;
        Ok(Self {
            stiffness: canonical_f32(dynamics.stiffness),
            damping: canonical_f32(dynamics.damping),
            gravity_scale: canonical_f32(dynamics.gravity_scale),
            wind_scale: canonical_f32(dynamics.wind_scale),
            max_cone_angle: canonical_f32(dynamics.max_cone_angle),
            hit_radius: canonical_f32(dynamics.hit_radius),
        })
    }

    pub fn validate(&self) -> Result<(), SpringBoneError> {
        if !self.stiffness.is_finite() || self.stiffness < 0.0 {
            return Err(SpringBoneError::InvalidStiffness);
        }
        if !self.damping.is_finite() || !(0.0..=1.0).contains(&self.damping) {
            return Err(SpringBoneError::InvalidDamping);
        }
        if !self.gravity_scale.is_finite() {
            return Err(SpringBoneError::NonFiniteValue {
                field: "gravity_scale",
            });
        }
        if !self.wind_scale.is_finite() {
            return Err(SpringBoneError::NonFiniteValue {
                field: "wind_scale",
            });
        }
        if !self.max_cone_angle.is_finite() || !(0.0..=PI).contains(&self.max_cone_angle) {
            return Err(SpringBoneError::InvalidMaxConeAngle);
        }
        if !self.hit_radius.is_finite() || self.hit_radius < 0.0 {
            return Err(SpringBoneError::InvalidHitRadius);
        }
        Ok(())
    }

    fn hash_into(&self, hasher: &mut Blake3Hasher) {
        hasher.write_f32(canonical_f32(self.stiffness));
        hasher.write_f32(canonical_f32(self.damping));
        hasher.write_f32(canonical_f32(self.gravity_scale));
        hasher.write_f32(canonical_f32(self.wind_scale));
        hasher.write_f32(canonical_f32(self.max_cone_angle));
        hasher.write_f32(canonical_f32(self.hit_radius));
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SpringBoneNodeConfig {
    pub bone_id: u64,
    pub parent_index: Option<usize>,
    pub rest_local_offset: Vec3,
    pub dynamics: SpringBoneDynamics,
}

impl SpringBoneNodeConfig {
    pub fn root(bone_id: u64, hit_radius: f32) -> Result<Self, SpringBoneError> {
        let dynamics = SpringBoneDynamics::new(0.0, 0.0, 0.0, 0.0, 0.0, hit_radius)?;
        Ok(Self {
            bone_id,
            parent_index: None,
            rest_local_offset: Vec3::ZERO,
            dynamics,
        })
    }

    pub fn child(
        bone_id: u64,
        parent_index: usize,
        rest_local_offset: Vec3,
        dynamics: SpringBoneDynamics,
    ) -> Result<Self, SpringBoneError> {
        if !rest_local_offset.is_finite() {
            return Err(SpringBoneError::NonFiniteValue {
                field: "rest_local_offset",
            });
        }
        dynamics.validate()?;
        Ok(Self {
            bone_id,
            parent_index: Some(parent_index),
            rest_local_offset: canonical_vec3(rest_local_offset),
            dynamics,
        })
    }

    pub fn validate(&self, chain_id: u64, node_index: usize) -> Result<f32, SpringBoneError> {
        if !self.rest_local_offset.is_finite() {
            return Err(SpringBoneError::NonFiniteValue {
                field: "rest_local_offset",
            });
        }
        self.dynamics.validate()?;

        if node_index == 0 {
            if self.parent_index.is_some() {
                return Err(SpringBoneError::InvalidChainTopology {
                    chain_id,
                    node_index,
                });
            }
            return Ok(0.0);
        }

        let Some(parent_idx) = self.parent_index else {
            return Err(SpringBoneError::InvalidChainTopology {
                chain_id,
                node_index,
            });
        };
        if parent_idx >= node_index {
            return Err(SpringBoneError::InvalidChainTopology {
                chain_id,
                node_index,
            });
        }

        let rest_length = self.rest_local_offset.length();
        if !rest_length.is_finite() || rest_length < MIN_SEGMENT_LENGTH {
            return Err(SpringBoneError::ZeroLengthSegment {
                chain_id,
                node_index,
            });
        }
        Ok(canonical_f32(rest_length))
    }

    fn hash_into(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.bone_id);
        match self.parent_index {
            Some(parent_idx) => {
                hasher.write_bool(true);
                hasher.write_u64(parent_idx as u64);
            }
            None => {
                hasher.write_bool(false);
            }
        }
        hasher.write_vec3(canonical_vec3(self.rest_local_offset));
        self.dynamics.hash_into(hasher);
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct SpringBoneChainConfig {
    pub chain_id: u64,
    pub nodes: Vec<SpringBoneNodeConfig>,
}

impl SpringBoneChainConfig {
    pub fn new(chain_id: u64, nodes: Vec<SpringBoneNodeConfig>) -> Result<Self, SpringBoneError> {
        let cfg = Self { chain_id, nodes };
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), SpringBoneError> {
        if self.nodes.len() < 2 {
            return Err(SpringBoneError::EmptyChain {
                chain_id: self.chain_id,
            });
        }
        let mut seen_bones = BTreeSet::new();
        for (node_index, node) in self.nodes.iter().enumerate() {
            if !seen_bones.insert(node.bone_id) {
                return Err(SpringBoneError::DuplicateBoneId {
                    chain_id: self.chain_id,
                    bone_id: node.bone_id,
                });
            }
            node.validate(self.chain_id, node_index)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SpringSphereCollider {
    pub center: Vec3,
    pub radius: f32,
}

impl SpringSphereCollider {
    pub fn new(center: Vec3, radius: f32) -> Result<Self, SpringBoneError> {
        if !center.is_finite() {
            return Err(SpringBoneError::NonFiniteValue { field: "center" });
        }
        if !radius.is_finite() || radius <= 0.0 {
            return Err(SpringBoneError::InvalidColliderRadius);
        }
        Ok(Self {
            center: canonical_vec3(center),
            radius: canonical_f32(radius),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SpringCapsuleCollider {
    pub start: Vec3,
    pub end: Vec3,
    pub radius: f32,
}

impl SpringCapsuleCollider {
    pub fn new(start: Vec3, end: Vec3, radius: f32) -> Result<Self, SpringBoneError> {
        if !start.is_finite() {
            return Err(SpringBoneError::NonFiniteValue { field: "start" });
        }
        if !end.is_finite() {
            return Err(SpringBoneError::NonFiniteValue { field: "end" });
        }
        if !radius.is_finite() || radius <= 0.0 {
            return Err(SpringBoneError::InvalidColliderRadius);
        }
        Ok(Self {
            start: canonical_vec3(start),
            end: canonical_vec3(end),
            radius: canonical_f32(radius),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum SpringCollider {
    Sphere(SpringSphereCollider),
    Capsule(SpringCapsuleCollider),
}

impl SpringCollider {
    pub fn validate(&self) -> Result<(), SpringBoneError> {
        match self {
            Self::Sphere(s) => {
                SpringSphereCollider::new(s.center, s.radius)?;
                Ok(())
            }
            Self::Capsule(c) => {
                SpringCapsuleCollider::new(c.start, c.end, c.radius)?;
                Ok(())
            }
        }
    }

    fn project_out(self, pos: Vec3, hit_radius: f32, fallback_dir: Vec3) -> (Vec3, bool) {
        match self {
            Self::Sphere(sphere) => {
                let min_dist = sphere.radius + hit_radius;
                let delta = pos - sphere.center;
                let dist_sq = delta.length_squared();
                if dist_sq < min_dist * min_dist {
                    let push_dir = if dist_sq > EPSILON_SQ {
                        delta / dist_sq.sqrt()
                    } else if fallback_dir.length_squared() > EPSILON_SQ {
                        fallback_dir.normalize()
                    } else {
                        Vec3::Y
                    };
                    (canonical_vec3(sphere.center + push_dir * min_dist), true)
                } else {
                    (pos, false)
                }
            }
            Self::Capsule(capsule) => {
                let min_dist = capsule.radius + hit_radius;
                let ab = capsule.end - capsule.start;
                let ab_len_sq = ab.length_squared();
                let t = if ab_len_sq <= EPSILON_SQ {
                    0.0
                } else {
                    ((pos - capsule.start).dot(ab) / ab_len_sq).clamp(0.0, 1.0)
                };
                let closest = capsule.start + ab * t;
                let delta = pos - closest;
                let dist_sq = delta.length_squared();
                if dist_sq < min_dist * min_dist {
                    let push_dir = if dist_sq > EPSILON_SQ {
                        delta / dist_sq.sqrt()
                    } else if ab_len_sq > EPSILON_SQ {
                        deterministic_orthogonal_unit(ab / ab_len_sq.sqrt())
                    } else if fallback_dir.length_squared() > EPSILON_SQ {
                        fallback_dir.normalize()
                    } else {
                        Vec3::Y
                    };
                    (canonical_vec3(closest + push_dir * min_dist), true)
                } else {
                    (pos, false)
                }
            }
        }
    }

    fn hash_into(&self, hasher: &mut Blake3Hasher) {
        match self {
            Self::Sphere(s) => {
                hasher.write_u32(0);
                hasher.write_vec3(canonical_vec3(s.center));
                hasher.write_f32(canonical_f32(s.radius));
            }
            Self::Capsule(c) => {
                hasher.write_u32(1);
                hasher.write_vec3(canonical_vec3(c.start));
                hasher.write_vec3(canonical_vec3(c.end));
                hasher.write_f32(canonical_f32(c.radius));
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SpringChainAnchor {
    pub position: Vec3,
    pub rotation: Quat,
}

impl SpringChainAnchor {
    pub fn new(position: Vec3, rotation: Quat) -> Result<Self, SpringBoneError> {
        if !position.is_finite() {
            return Err(SpringBoneError::NonFiniteValue { field: "position" });
        }
        if !rotation.is_finite() || rotation.length_squared() <= EPSILON_SQ {
            return Err(SpringBoneError::NonFiniteValue { field: "rotation" });
        }
        Ok(Self {
            position: canonical_vec3(position),
            rotation: canonical_unit_quat(rotation),
        })
    }

    fn validate_for_chain(self, chain_id: u64) -> Result<Self, SpringBoneError> {
        if !self.position.is_finite() {
            return Err(SpringBoneError::NonFiniteValue { field: "position" });
        }
        if !self.rotation.is_finite() || self.rotation.length_squared() <= EPSILON_SQ {
            return Err(SpringBoneError::InvalidAnchorRotation { chain_id });
        }
        Ok(Self {
            position: canonical_vec3(self.position),
            rotation: canonical_unit_quat(self.rotation),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SpringBoneNodeState {
    pub bone_id: u64,
    pub parent_index: Option<usize>,
    pub rest_length: f32,
    pub current_position: Vec3,
    pub previous_position: Vec3,
    pub velocity: Vec3,
    pub world_rotation: Quat,
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct SpringNodeRuntime {
    config: SpringBoneNodeConfig,
    rest_length: f32,
    rest_local_dir: Vec3,
    current_position: Vec3,
    previous_position: Vec3,
    velocity: Vec3,
    world_rotation: Quat,
}

impl SpringNodeRuntime {
    fn to_public_state(self) -> SpringBoneNodeState {
        SpringBoneNodeState {
            bone_id: self.config.bone_id,
            parent_index: self.config.parent_index,
            rest_length: self.rest_length,
            current_position: self.current_position,
            previous_position: self.previous_position,
            velocity: self.velocity,
            world_rotation: self.world_rotation,
        }
    }

    fn hash_into(&self, node_index: usize, hasher: &mut Blake3Hasher) {
        hasher.write_u64(node_index as u64);
        self.config.hash_into(hasher);
        hasher.write_f32(canonical_f32(self.rest_length));
        hasher.write_vec3(canonical_vec3(self.rest_local_dir));
        hasher.write_vec3(canonical_vec3(self.current_position));
        hasher.write_vec3(canonical_vec3(self.previous_position));
        hasher.write_vec3(canonical_vec3(self.velocity));
        hasher.write_quat(canonical_unit_quat(self.world_rotation));
    }
}

#[derive(Debug, Clone, PartialEq)]
struct SpringChainRuntime {
    chain_id: u64,
    initialized: bool,
    last_root_position: Vec3,
    last_root_rotation: Quat,
    nodes: Vec<SpringNodeRuntime>,
}

impl SpringChainRuntime {
    fn from_config(config: SpringBoneChainConfig) -> Result<Self, SpringBoneError> {
        config.validate()?;
        let mut nodes = Vec::with_capacity(config.nodes.len());
        for (node_index, node_cfg) in config.nodes.into_iter().enumerate() {
            let rest_length = node_cfg.validate(config.chain_id, node_index)?;
            let rest_local_dir = if node_index == 0 {
                Vec3::ZERO
            } else {
                canonical_vec3(node_cfg.rest_local_offset / rest_length)
            };
            nodes.push(SpringNodeRuntime {
                config: node_cfg,
                rest_length,
                rest_local_dir,
                current_position: Vec3::ZERO,
                previous_position: Vec3::ZERO,
                velocity: Vec3::ZERO,
                world_rotation: Quat::IDENTITY,
            });
        }
        let mut chain = Self {
            chain_id: config.chain_id,
            initialized: false,
            last_root_position: Vec3::ZERO,
            last_root_rotation: Quat::IDENTITY,
            nodes,
        };
        chain.reset_to_origin_rest_pose();
        Ok(chain)
    }

    fn reset_to_origin_rest_pose(&mut self) {
        self.initialized = false;
        self.last_root_position = Vec3::ZERO;
        self.last_root_rotation = Quat::IDENTITY;
        self.snap_positions_to_anchor(Vec3::ZERO, Quat::IDENTITY);
    }

    fn snap_positions_to_anchor(&mut self, root_pos: Vec3, root_rot: Quat) {
        let clean_pos = canonical_vec3(root_pos);
        let clean_rot = canonical_unit_quat(root_rot);
        if let Some(root) = self.nodes.first_mut() {
            root.current_position = clean_pos;
            root.previous_position = clean_pos;
            root.velocity = Vec3::ZERO;
            root.world_rotation = clean_rot;
        }
        for idx in 1..self.nodes.len() {
            let Some(parent_idx) = self.nodes[idx].config.parent_index else {
                continue;
            };
            let parent_pos = self.nodes[parent_idx].current_position;
            let parent_rot = self.nodes[parent_idx].world_rotation;
            let world_offset = parent_rot * self.nodes[idx].config.rest_local_offset;
            let pos = canonical_vec3(parent_pos + world_offset);
            let node = &mut self.nodes[idx];
            node.current_position = pos;
            node.previous_position = pos;
            node.velocity = Vec3::ZERO;
            node.world_rotation = parent_rot;
        }
    }

    fn hash_into(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.chain_id);
        hasher.write_bool(self.initialized);
        hasher.write_vec3(canonical_vec3(self.last_root_position));
        hasher.write_quat(canonical_unit_quat(self.last_root_rotation));
        hasher.write_u64(self.nodes.len() as u64);
        for (idx, node) in self.nodes.iter().enumerate() {
            node.hash_into(idx, hasher);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpringBoneStepReport {
    pub tick_count: u64,
    pub chains_updated: usize,
    pub nodes_updated: usize,
    pub teleport_resets_this_step: u64,
    pub collider_projections_this_step: u64,
    pub state_hash: [u8; 32],
}

#[derive(Debug, Clone, PartialEq)]
pub struct SpringBoneSnapshot {
    version: u32,
    config: SpringBoneSolverConfig,
    chains: BTreeMap<u64, SpringChainRuntime>,
    colliders: BTreeMap<u64, SpringCollider>,
    tick_count: u64,
    teleport_reset_count: u64,
}

impl SpringBoneSnapshot {
    #[must_use]
    pub const fn version(&self) -> u32 {
        self.version
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        compute_solver_state_hash(
            self.version,
            &self.config,
            &self.chains,
            &self.colliders,
            self.tick_count,
            self.teleport_reset_count,
        )
    }
}

fn compute_solver_state_hash(
    version: u32,
    config: &SpringBoneSolverConfig,
    chains: &BTreeMap<u64, SpringChainRuntime>,
    colliders: &BTreeMap<u64, SpringCollider>,
    tick_count: u64,
    teleport_reset_count: u64,
) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(SPRING_BONE_HASH_DOMAIN);
    hasher.write_u32(version);
    config.hash_into(&mut hasher);
    hasher.write_u64(tick_count);
    hasher.write_u64(teleport_reset_count);
    hasher.write_u64(colliders.len() as u64);
    for (&collider_id, collider) in colliders {
        hasher.write_u64(collider_id);
        collider.hash_into(&mut hasher);
    }
    hasher.write_u64(chains.len() as u64);
    for (&chain_id, chain) in chains {
        hasher.write_u64(chain_id);
        chain.hash_into(&mut hasher);
    }
    hasher.finalize()
}

#[derive(Debug, Clone, PartialEq)]
pub struct SpringBoneSolver {
    config: SpringBoneSolverConfig,
    chains: BTreeMap<u64, SpringChainRuntime>,
    colliders: BTreeMap<u64, SpringCollider>,
    tick_count: u64,
    teleport_reset_count: u64,
    pie_snapshot: Option<SpringBoneSnapshot>,
}

impl SpringBoneSolver {
    pub fn new(config: SpringBoneSolverConfig) -> Result<Self, SpringBoneError> {
        let validated = SpringBoneSolverConfig::new(
            config.gravity,
            config.wind_force,
            config.teleport_distance_threshold,
            config.constraint_iterations,
        )?;
        Ok(Self {
            config: validated,
            chains: BTreeMap::new(),
            colliders: BTreeMap::new(),
            tick_count: 0,
            teleport_reset_count: 0,
            pie_snapshot: None,
        })
    }

    #[must_use]
    pub const fn config(&self) -> SpringBoneSolverConfig {
        self.config
    }

    pub fn set_config(&mut self, config: SpringBoneSolverConfig) -> Result<(), SpringBoneError> {
        self.config = SpringBoneSolverConfig::new(
            config.gravity,
            config.wind_force,
            config.teleport_distance_threshold,
            config.constraint_iterations,
        )?;
        Ok(())
    }

    pub fn set_gravity(&mut self, gravity: Vec3) -> Result<(), SpringBoneError> {
        if !gravity.is_finite() {
            return Err(SpringBoneError::NonFiniteValue { field: "gravity" });
        }
        self.config.gravity = canonical_vec3(gravity);
        Ok(())
    }

    pub fn set_wind_force(&mut self, wind_force: Vec3) -> Result<(), SpringBoneError> {
        if !wind_force.is_finite() {
            return Err(SpringBoneError::NonFiniteValue {
                field: "wind_force",
            });
        }
        self.config.wind_force = canonical_vec3(wind_force);
        Ok(())
    }

    pub fn register_chain(&mut self, chain: SpringBoneChainConfig) -> Result<(), SpringBoneError> {
        let chain_id = chain.chain_id;
        if self.chains.contains_key(&chain_id) {
            return Err(SpringBoneError::DuplicateChainId { chain_id });
        }
        let runtime = SpringChainRuntime::from_config(chain)?;
        self.chains.insert(chain_id, runtime);
        Ok(())
    }

    pub fn unregister_chain(&mut self, chain_id: u64) -> Result<(), SpringBoneError> {
        if self.chains.remove(&chain_id).is_none() {
            return Err(SpringBoneError::UnknownChainId { chain_id });
        }
        Ok(())
    }

    #[must_use]
    pub fn chain_count(&self) -> usize {
        self.chains.len()
    }

    #[must_use]
    pub fn chain_ids(&self) -> Vec<u64> {
        self.chains.keys().copied().collect()
    }

    pub fn register_collider(
        &mut self,
        collider_id: u64,
        collider: SpringCollider,
    ) -> Result<(), SpringBoneError> {
        if self.colliders.contains_key(&collider_id) {
            return Err(SpringBoneError::DuplicateColliderId { collider_id });
        }
        collider.validate()?;
        self.colliders.insert(collider_id, collider);
        Ok(())
    }

    pub fn update_collider(
        &mut self,
        collider_id: u64,
        collider: SpringCollider,
    ) -> Result<(), SpringBoneError> {
        if !self.colliders.contains_key(&collider_id) {
            return Err(SpringBoneError::UnknownColliderId { collider_id });
        }
        collider.validate()?;
        self.colliders.insert(collider_id, collider);
        Ok(())
    }

    pub fn unregister_collider(&mut self, collider_id: u64) -> Result<(), SpringBoneError> {
        if self.colliders.remove(&collider_id).is_none() {
            return Err(SpringBoneError::UnknownColliderId { collider_id });
        }
        Ok(())
    }

    #[must_use]
    pub fn collider_count(&self) -> usize {
        self.colliders.len()
    }

    pub fn snap_chain_to_anchor(
        &mut self,
        chain_id: u64,
        anchor: SpringChainAnchor,
    ) -> Result<(), SpringBoneError> {
        let valid_anchor = anchor.validate_for_chain(chain_id)?;
        let Some(chain) = self.chains.get_mut(&chain_id) else {
            return Err(SpringBoneError::UnknownChainId { chain_id });
        };
        chain.snap_positions_to_anchor(valid_anchor.position, valid_anchor.rotation);
        chain.last_root_position = valid_anchor.position;
        chain.last_root_rotation = valid_anchor.rotation;
        chain.initialized = true;
        Ok(())
    }

    pub fn step(
        &mut self,
        dt: f32,
        anchors: &BTreeMap<u64, SpringChainAnchor>,
    ) -> Result<SpringBoneStepReport, SpringBoneError> {
        if !dt.is_finite() || dt <= 0.0 {
            return Err(SpringBoneError::InvalidTimestep);
        }
        self.config.validate()?;

        let mut validated_anchors = BTreeMap::new();
        for &chain_id in self.chains.keys() {
            let Some(&raw_anchor) = anchors.get(&chain_id) else {
                return Err(SpringBoneError::AnchorPoseMissing { chain_id });
            };
            let clean_anchor = raw_anchor.validate_for_chain(chain_id)?;
            validated_anchors.insert(chain_id, clean_anchor);
        }

        let dt_sq = dt * dt;
        let inv_dt = 1.0 / dt;
        let gravity = self.config.gravity;
        let wind_force = self.config.wind_force;
        let teleport_threshold = self.config.teleport_distance_threshold;
        let constraint_iterations = self.config.constraint_iterations;

        let mut nodes_updated = 0usize;
        let mut teleport_resets_this_step = 0u64;
        let mut collider_projections_this_step = 0u64;

        for (&chain_id, chain) in &mut self.chains {
            let Some(&anchor) = validated_anchors.get(&chain_id) else {
                continue;
            };

            if !chain.initialized {
                chain.snap_positions_to_anchor(anchor.position, anchor.rotation);
                if !self.colliders.is_empty() {
                    let node_count = chain.nodes.len();
                    for _ in 0..constraint_iterations {
                        for idx in 1..node_count {
                            let Some(parent_idx) = chain.nodes[idx].config.parent_index else {
                                continue;
                            };
                            let parent_pos = chain.nodes[parent_idx].current_position;
                            let parent_rot = chain.nodes[parent_idx].world_rotation;
                            let rest_dir =
                                (parent_rot * chain.nodes[idx].rest_local_dir).normalize_or_zero();
                            let safe_rest_dir = if rest_dir.length_squared() > EPSILON_SQ {
                                canonical_vec3(rest_dir)
                            } else {
                                Vec3::NEG_Y
                            };
                            let rest_length = chain.nodes[idx].rest_length;
                            let hit_radius = chain.nodes[idx].config.dynamics.hit_radius;
                            let mut pos = chain.nodes[idx].current_position;
                            for collider in self.colliders.values() {
                                let (pushed, hit) =
                                    collider.project_out(pos, hit_radius, safe_rest_dir);
                                if hit {
                                    pos = pushed;
                                    collider_projections_this_step += 1;
                                }
                            }
                            let post_offset = pos - parent_pos;
                            let post_len = post_offset.length();
                            let final_dir = if post_len > EPSILON {
                                post_offset / post_len
                            } else {
                                safe_rest_dir
                            };
                            pos = parent_pos + final_dir * rest_length;
                            let clean_pos = if pos.is_finite() {
                                canonical_vec3(pos)
                            } else {
                                canonical_vec3(parent_pos + safe_rest_dir * rest_length)
                            };
                            chain.nodes[idx].current_position = clean_pos;
                            chain.nodes[idx].previous_position = clean_pos;
                        }
                    }
                    for idx in 1..node_count {
                        let Some(parent_idx) = chain.nodes[idx].config.parent_index else {
                            continue;
                        };
                        let parent_pos = chain.nodes[parent_idx].current_position;
                        let parent_rot = chain.nodes[parent_idx].world_rotation;
                        let rest_dir =
                            (parent_rot * chain.nodes[idx].rest_local_dir).normalize_or_zero();
                        let node = &mut chain.nodes[idx];
                        let actual_dir = (node.current_position - parent_pos).normalize_or_zero();
                        let delta_rot = rotation_arc_safe(rest_dir, actual_dir);
                        node.world_rotation = canonical_unit_quat(delta_rot * parent_rot);
                        node.velocity = Vec3::ZERO;
                    }
                }
                chain.last_root_position = anchor.position;
                chain.last_root_rotation = anchor.rotation;
                chain.initialized = true;
                nodes_updated += chain.nodes.len();
                continue;
            }

            let root_delta = (anchor.position - chain.last_root_position).length();
            if teleport_threshold > 0.0 && root_delta > teleport_threshold {
                chain.snap_positions_to_anchor(anchor.position, anchor.rotation);
                chain.last_root_position = anchor.position;
                chain.last_root_rotation = anchor.rotation;
                teleport_resets_this_step += 1;
                nodes_updated += chain.nodes.len();
                continue;
            }

            if let Some(root) = chain.nodes.first_mut() {
                let prev_root = root.current_position;
                root.previous_position = prev_root;
                root.current_position = anchor.position;
                root.world_rotation = anchor.rotation;
                root.velocity = canonical_vec3((anchor.position - prev_root) * inv_dt);
            }
            chain.last_root_position = anchor.position;
            chain.last_root_rotation = anchor.rotation;

            let node_count = chain.nodes.len();
            let mut rest_world_dirs = vec![Vec3::ZERO; node_count];
            for idx in 1..node_count {
                let Some(parent_idx) = chain.nodes[idx].config.parent_index else {
                    continue;
                };
                let parent_pos = chain.nodes[parent_idx].current_position;
                let parent_rot = chain.nodes[parent_idx].world_rotation;
                let rest_dir = (parent_rot * chain.nodes[idx].rest_local_dir).normalize_or_zero();
                let safe_rest_dir = if rest_dir.length_squared() > EPSILON_SQ {
                    canonical_vec3(rest_dir)
                } else {
                    Vec3::NEG_Y
                };
                rest_world_dirs[idx] = safe_rest_dir;

                let rest_world_pos = parent_pos + safe_rest_dir * chain.nodes[idx].rest_length;
                let node = &mut chain.nodes[idx];
                let cur_pos = node.current_position;
                let prev_pos = node.previous_position;
                let inertia = (cur_pos - prev_pos) * (1.0 - node.config.dynamics.damping);
                let ext_accel = gravity * node.config.dynamics.gravity_scale
                    + wind_force * node.config.dynamics.wind_scale;
                let spring_accel = (rest_world_pos - cur_pos) * node.config.dynamics.stiffness;
                let next_pos = cur_pos + inertia + (ext_accel + spring_accel) * dt_sq;

                node.previous_position = cur_pos;
                node.current_position = if next_pos.is_finite() {
                    canonical_vec3(next_pos)
                } else {
                    canonical_vec3(rest_world_pos)
                };
            }

            for _ in 0..constraint_iterations {
                for idx in 1..node_count {
                    let Some(parent_idx) = chain.nodes[idx].config.parent_index else {
                        continue;
                    };
                    let parent_pos = chain.nodes[parent_idx].current_position;
                    let rest_dir = rest_world_dirs[idx];
                    let rest_length = chain.nodes[idx].rest_length;
                    let max_cone = chain.nodes[idx].config.dynamics.max_cone_angle;
                    let hit_radius = chain.nodes[idx].config.dynamics.hit_radius;
                    let mut pos = chain.nodes[idx].current_position;

                    let offset = pos - parent_pos;
                    let offset_len = offset.length();
                    let cur_dir = if offset_len > EPSILON {
                        offset / offset_len
                    } else {
                        rest_dir
                    };
                    let cos_angle = cur_dir.dot(rest_dir).clamp(-1.0, 1.0);
                    let cos_limit = max_cone.cos();
                    if cos_angle < cos_limit {
                        let tangent = cur_dir - rest_dir * cos_angle;
                        let tangent_len = tangent.length();
                        let tangent_dir = if tangent_len > EPSILON {
                            tangent / tangent_len
                        } else {
                            deterministic_orthogonal_unit(rest_dir)
                        };
                        let clamped_dir = (rest_dir * cos_limit + tangent_dir * max_cone.sin())
                            .normalize_or_zero();
                        let safe_dir = if clamped_dir.length_squared() > EPSILON_SQ {
                            clamped_dir
                        } else {
                            rest_dir
                        };
                        pos = parent_pos + safe_dir * offset_len.max(rest_length);
                    }

                    for collider in self.colliders.values() {
                        let (pushed, hit) = collider.project_out(pos, hit_radius, rest_dir);
                        if hit {
                            pos = pushed;
                            collider_projections_this_step += 1;
                        }
                    }

                    let post_offset = pos - parent_pos;
                    let post_len = post_offset.length();
                    let final_dir = if post_len > EPSILON {
                        post_offset / post_len
                    } else {
                        rest_dir
                    };
                    pos = parent_pos + final_dir * rest_length;

                    chain.nodes[idx].current_position = if pos.is_finite() {
                        canonical_vec3(pos)
                    } else {
                        canonical_vec3(parent_pos + rest_dir * rest_length)
                    };
                }
            }

            for idx in 1..node_count {
                let Some(parent_idx) = chain.nodes[idx].config.parent_index else {
                    continue;
                };
                let parent_pos = chain.nodes[parent_idx].current_position;
                let parent_rot = chain.nodes[parent_idx].world_rotation;
                let rest_dir = (parent_rot * chain.nodes[idx].rest_local_dir).normalize_or_zero();
                let node = &mut chain.nodes[idx];
                let actual_dir = (node.current_position - parent_pos).normalize_or_zero();
                let delta_rot = rotation_arc_safe(rest_dir, actual_dir);
                node.world_rotation = canonical_unit_quat(delta_rot * parent_rot);
                node.velocity =
                    canonical_vec3((node.current_position - node.previous_position) * inv_dt);
            }

            nodes_updated += node_count;
        }

        self.tick_count = self.tick_count.saturating_add(1);
        self.teleport_reset_count = self
            .teleport_reset_count
            .saturating_add(teleport_resets_this_step);

        let state_hash = self.state_hash();
        Ok(SpringBoneStepReport {
            tick_count: self.tick_count,
            chains_updated: self.chains.len(),
            nodes_updated,
            teleport_resets_this_step,
            collider_projections_this_step,
            state_hash,
        })
    }

    #[must_use]
    pub fn chain_node_states(&self, chain_id: u64) -> Option<Vec<SpringBoneNodeState>> {
        self.chains.get(&chain_id).map(|chain| {
            chain
                .nodes
                .iter()
                .copied()
                .map(SpringNodeRuntime::to_public_state)
                .collect()
        })
    }

    #[must_use]
    pub fn node_state(&self, chain_id: u64, node_index: usize) -> Option<SpringBoneNodeState> {
        self.chains
            .get(&chain_id)
            .and_then(|chain| chain.nodes.get(node_index))
            .copied()
            .map(SpringNodeRuntime::to_public_state)
    }

    #[must_use]
    pub const fn tick_count(&self) -> u64 {
        self.tick_count
    }

    #[must_use]
    pub const fn teleport_reset_count(&self) -> u64 {
        self.teleport_reset_count
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        compute_solver_state_hash(
            SPRING_BONE_SNAPSHOT_VERSION,
            &self.config,
            &self.chains,
            &self.colliders,
            self.tick_count,
            self.teleport_reset_count,
        )
    }

    #[must_use]
    pub fn capture_snapshot(&self) -> SpringBoneSnapshot {
        SpringBoneSnapshot {
            version: SPRING_BONE_SNAPSHOT_VERSION,
            config: self.config,
            chains: self.chains.clone(),
            colliders: self.colliders.clone(),
            tick_count: self.tick_count,
            teleport_reset_count: self.teleport_reset_count,
        }
    }

    pub fn restore_snapshot(
        &mut self,
        snapshot: &SpringBoneSnapshot,
    ) -> Result<(), SpringBoneError> {
        if snapshot.version != SPRING_BONE_SNAPSHOT_VERSION {
            return Err(SpringBoneError::SnapshotVersionMismatch {
                expected: SPRING_BONE_SNAPSHOT_VERSION,
                actual: snapshot.version,
            });
        }
        snapshot.config.validate()?;
        for collider in snapshot.colliders.values() {
            collider.validate()?;
        }
        self.config = snapshot.config;
        self.chains = snapshot.chains.clone();
        self.colliders = snapshot.colliders.clone();
        self.tick_count = snapshot.tick_count;
        self.teleport_reset_count = snapshot.teleport_reset_count;
        Ok(())
    }
}

impl PieParticipant for SpringBoneSolver {
    fn participant_name(&self) -> &'static str {
        "spring_bone_solver"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(self.capture_snapshot());
    }

    fn reset_pie_state(&mut self) {
        self.tick_count = 0;
        self.teleport_reset_count = 0;
        for chain in self.chains.values_mut() {
            chain.reset_to_origin_rest_pose();
        }
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.config = snapshot.config;
            self.chains = snapshot.chains;
            self.colliders = snapshot.colliders;
            self.tick_count = snapshot.tick_count;
            self.teleport_reset_count = snapshot.teleport_reset_count;
        } else {
            self.reset_pie_state();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::f32::consts::{FRAC_PI_3, FRAC_PI_4, PI};

    use glam::{Quat, Vec3};
    use unbound_engine_core::PieParticipant;

    use super::{
        MIN_SEGMENT_LENGTH, SpringBoneChainConfig, SpringBoneDynamics, SpringBoneError,
        SpringBoneNodeConfig, SpringBoneSolver, SpringBoneSolverConfig, SpringCapsuleCollider,
        SpringChainAnchor, SpringCollider, SpringSphereCollider,
    };

    fn make_linear_chain(
        chain_id: u64,
        segment_count: usize,
        segment_len: f32,
        dynamics: SpringBoneDynamics,
    ) -> SpringBoneChainConfig {
        let mut nodes = Vec::with_capacity(segment_count + 1);
        nodes.push(SpringBoneNodeConfig::root(chain_id * 100, 0.02).expect("root"));
        for idx in 1..=segment_count {
            nodes.push(
                SpringBoneNodeConfig::child(
                    chain_id * 100 + idx as u64,
                    idx - 1,
                    Vec3::new(0.0, -segment_len, 0.0),
                    dynamics,
                )
                .expect("child"),
            );
        }
        SpringBoneChainConfig::new(chain_id, nodes).expect("valid chain")
    }

    #[test]
    fn rejects_non_finite_zero_length_and_invalid_topology() {
        assert_eq!(
            SpringBoneSolverConfig::new(Vec3::NAN, Vec3::ZERO, 2.0, 4),
            Err(SpringBoneError::NonFiniteValue { field: "gravity" })
        );
        assert_eq!(
            SpringBoneSolverConfig::new(Vec3::ZERO, Vec3::INFINITY, 2.0, 4),
            Err(SpringBoneError::NonFiniteValue {
                field: "wind_force"
            })
        );
        assert_eq!(
            SpringBoneSolverConfig::new(Vec3::ZERO, Vec3::ZERO, -0.5, 4),
            Err(SpringBoneError::InvalidTeleportThreshold)
        );
        assert_eq!(
            SpringBoneSolverConfig::new(Vec3::ZERO, Vec3::ZERO, 1.0, 0),
            Err(SpringBoneError::InvalidConstraintIterations)
        );

        assert_eq!(
            SpringBoneDynamics::new(f32::NAN, 0.2, 1.0, 1.0, FRAC_PI_4, 0.05),
            Err(SpringBoneError::InvalidStiffness)
        );
        assert_eq!(
            SpringBoneDynamics::new(10.0, 1.5, 1.0, 1.0, FRAC_PI_4, 0.05),
            Err(SpringBoneError::InvalidDamping)
        );
        assert_eq!(
            SpringBoneDynamics::new(10.0, 0.2, 1.0, 1.0, PI + 0.1, 0.05),
            Err(SpringBoneError::InvalidMaxConeAngle)
        );
        assert_eq!(
            SpringSphereCollider::new(Vec3::ZERO, 0.0),
            Err(SpringBoneError::InvalidColliderRadius)
        );
        assert_eq!(
            SpringCapsuleCollider::new(Vec3::ZERO, Vec3::NAN, 0.2),
            Err(SpringBoneError::NonFiniteValue { field: "end" })
        );

        let dyn_ok = SpringBoneDynamics::new(25.0, 0.15, 1.0, 1.0, FRAC_PI_3, 0.02).expect("dyn");
        let root = SpringBoneNodeConfig::root(1, 0.02).expect("root");
        assert_eq!(
            SpringBoneChainConfig::new(7, vec![root]),
            Err(SpringBoneError::EmptyChain { chain_id: 7 })
        );

        let zero_child = SpringBoneNodeConfig::child(
            2,
            0,
            Vec3::new(0.0, MIN_SEGMENT_LENGTH * 0.5, 0.0),
            dyn_ok,
        )
        .expect("child cfg");
        assert_eq!(
            SpringBoneChainConfig::new(7, vec![root, zero_child]),
            Err(SpringBoneError::ZeroLengthSegment {
                chain_id: 7,
                node_index: 1,
            })
        );

        let bad_parent =
            SpringBoneNodeConfig::child(2, 1, Vec3::new(0.0, -0.5, 0.0), dyn_ok).expect("child");
        assert_eq!(
            SpringBoneChainConfig::new(7, vec![root, bad_parent]),
            Err(SpringBoneError::InvalidChainTopology {
                chain_id: 7,
                node_index: 1,
            })
        );

        let dup_bone =
            SpringBoneNodeConfig::child(1, 0, Vec3::new(0.0, -0.5, 0.0), dyn_ok).expect("dup");
        assert_eq!(
            SpringBoneChainConfig::new(7, vec![root, dup_bone]),
            Err(SpringBoneError::DuplicateBoneId {
                chain_id: 7,
                bone_id: 1,
            })
        );

        let cfg = SpringBoneSolverConfig::new(Vec3::new(0.0, -9.81, 0.0), Vec3::ZERO, 2.0, 4)
            .expect("cfg");
        let mut solver = SpringBoneSolver::new(cfg).expect("solver");
        solver
            .register_chain(make_linear_chain(1, 2, 0.4, dyn_ok))
            .expect("register");
        assert_eq!(
            solver.step(0.0, &BTreeMap::new()),
            Err(SpringBoneError::InvalidTimestep)
        );
        assert_eq!(
            solver.step(f32::NAN, &BTreeMap::new()),
            Err(SpringBoneError::InvalidTimestep)
        );
        assert_eq!(
            solver.step(1.0 / 60.0, &BTreeMap::new()),
            Err(SpringBoneError::AnchorPoseMissing { chain_id: 1 })
        );
    }

    #[test]
    fn enforces_segment_length_cone_limit_and_sphere_capsule_colliders() {
        let dyn_cfg = SpringBoneDynamics::new(8.0, 0.1, 1.0, 1.0, FRAC_PI_4, 0.05).expect("dyn");
        let cfg = SpringBoneSolverConfig::new(
            Vec3::new(0.0, -9.81, 0.0),
            Vec3::new(35.0, 0.0, 0.0),
            5.0,
            6,
        )
        .expect("cfg");
        let mut solver = SpringBoneSolver::new(cfg).expect("solver");
        solver
            .register_chain(make_linear_chain(1, 3, 0.5, dyn_cfg))
            .expect("chain");

        let sphere = SpringSphereCollider::new(Vec3::new(0.25, 0.45, 0.0), 0.25).expect("sphere");
        let capsule = SpringCapsuleCollider::new(
            Vec3::new(0.35, -0.1, -0.2),
            Vec3::new(0.35, -0.1, 0.2),
            0.22,
        )
        .expect("capsule");
        solver
            .register_collider(10, SpringCollider::Sphere(sphere))
            .expect("reg sphere");
        solver
            .register_collider(20, SpringCollider::Capsule(capsule))
            .expect("reg capsule");

        let mut anchors = BTreeMap::new();
        anchors.insert(
            1,
            SpringChainAnchor::new(Vec3::new(0.0, 1.0, 0.0), Quat::IDENTITY).expect("anchor"),
        );

        let mut total_projections = 0u64;
        for _ in 0..120 {
            let report = solver.step(1.0 / 60.0, &anchors).expect("step");
            total_projections += report.collider_projections_this_step;
            let states = solver.chain_node_states(1).expect("states");
            for idx in 1..states.len() {
                let parent_pos = states[idx - 1].current_position;
                let cur_pos = states[idx].current_position;
                let seg_len = (cur_pos - parent_pos).length();
                assert!((seg_len - 0.5).abs() <= 1e-4, "segment {idx} len={seg_len}");

                let dist_sphere = (cur_pos - sphere.center).length();
                assert!(
                    dist_sphere >= sphere.radius + 0.05 - 2e-2,
                    "sphere penetration at node {idx}: dist={dist_sphere}"
                );

                let ab = capsule.end - capsule.start;
                let t = ((cur_pos - capsule.start).dot(ab) / ab.length_squared()).clamp(0.0, 1.0);
                let closest = capsule.start + ab * t;
                let dist_capsule = (cur_pos - closest).length();
                assert!(
                    dist_capsule >= capsule.radius + 0.05 - 2e-2,
                    "capsule penetration at node {idx}: dist={dist_capsule}"
                );
            }
        }
        assert!(total_projections > 0);
    }

    #[test]
    fn teleport_threshold_snaps_chain_without_stretch_explosion() {
        let dyn_cfg = SpringBoneDynamics::new(15.0, 0.1, 1.0, 1.0, FRAC_PI_3, 0.02).expect("dyn");
        let cfg = SpringBoneSolverConfig::new(
            Vec3::new(0.0, -9.81, 0.0),
            Vec3::new(4.0, 0.0, 0.0),
            1.5,
            4,
        )
        .expect("cfg");
        let mut solver = SpringBoneSolver::new(cfg).expect("solver");
        solver
            .register_chain(make_linear_chain(1, 3, 0.4, dyn_cfg))
            .expect("chain");

        let mut anchors = BTreeMap::new();
        anchors.insert(
            1,
            SpringChainAnchor::new(Vec3::new(0.0, 2.0, 0.0), Quat::IDENTITY).expect("anchor"),
        );
        for _ in 0..20 {
            solver.step(1.0 / 60.0, &anchors).expect("warmup");
        }
        assert_eq!(solver.teleport_reset_count(), 0);

        anchors.insert(
            1,
            SpringChainAnchor::new(Vec3::new(50.0, 2.0, -25.0), Quat::IDENTITY).expect("teleport"),
        );
        let report = solver.step(1.0 / 60.0, &anchors).expect("teleport step");
        assert_eq!(report.teleport_resets_this_step, 1);
        assert_eq!(solver.teleport_reset_count(), 1);

        let states = solver.chain_node_states(1).expect("states");
        assert_eq!(states[0].current_position, Vec3::new(50.0, 2.0, -25.0));
        for (idx, state) in states.iter().enumerate() {
            assert_eq!(state.velocity, Vec3::ZERO);
            assert_eq!(state.current_position, state.previous_position);
            let expected_y = 2.0 - (idx as f32) * 0.4;
            assert!((state.current_position - Vec3::new(50.0, expected_y, -25.0)).length() <= 1e-5);
        }
    }

    #[test]
    fn pie_participant_capture_reset_restore_leaves_zero_residue() {
        let dyn_cfg = SpringBoneDynamics::new(20.0, 0.12, 1.0, 1.0, FRAC_PI_3, 0.03).expect("dyn");
        let cfg = SpringBoneSolverConfig::new(
            Vec3::new(0.0, -9.81, 0.0),
            Vec3::new(6.0, 0.0, -2.0),
            3.0,
            4,
        )
        .expect("cfg");
        let mut solver = SpringBoneSolver::new(cfg).expect("solver");
        solver
            .register_chain(make_linear_chain(1, 3, 0.35, dyn_cfg))
            .expect("chain");

        let pre_pie_hash = PieParticipant::state_hash(&solver);
        solver.capture_pie_snapshot();

        let mut anchors = BTreeMap::new();
        for tick in 0..60u32 {
            let x = (tick as f32) * 0.05;
            anchors.insert(
                1,
                SpringChainAnchor::new(Vec3::new(x, 1.5, 0.0), Quat::from_rotation_y(x * 0.2))
                    .expect("anchor"),
            );
            solver.step(1.0 / 60.0, &anchors).expect("pie step");
        }
        assert_ne!(PieParticipant::state_hash(&solver), pre_pie_hash);
        assert_eq!(solver.tick_count(), 60);

        solver.restore_pie_snapshot();
        assert_eq!(PieParticipant::state_hash(&solver), pre_pie_hash);
        assert_eq!(solver.tick_count(), 0);
        for state in solver.chain_node_states(1).expect("states") {
            assert_eq!(state.velocity, Vec3::ZERO);
            assert_eq!(state.current_position, state.previous_position);
        }
    }
}

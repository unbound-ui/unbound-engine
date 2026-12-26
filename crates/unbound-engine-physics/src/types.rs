use glam::{Quat, Vec3};
use serde::{Deserialize, Serialize};
use std::fmt;
use unbound_engine_core::Entity;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PhysicsError {
    InvalidShape(&'static str),
    InvalidJoint(&'static str),
    MaterialNotFound(u32),
    SnapshotSerialize(String),
    SnapshotDeserialize(String),
    EntityNotRegistered(Entity),
}

impl fmt::Display for PhysicsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidShape(reason) => write!(f, "invalid collider shape: {reason}"),
            Self::InvalidJoint(reason) => write!(f, "invalid joint configuration: {reason}"),
            Self::MaterialNotFound(id) => write!(f, "physics material {id} not found"),
            Self::SnapshotSerialize(msg) => {
                write!(f, "failed to serialize physics snapshot: {msg}")
            }
            Self::SnapshotDeserialize(msg) => {
                write!(f, "failed to deserialize physics snapshot: {msg}")
            }
            Self::EntityNotRegistered(entity) => {
                write!(f, "entity {entity:?} is not registered in physics world")
            }
        }
    }
}

impl std::error::Error for PhysicsError {}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PhysicsConfig {
    pub gravity: Vec3,
    pub fixed_dt: f32,
    pub max_ccd_substeps: usize,
    pub num_solver_iterations: usize,
}

impl Default for PhysicsConfig {
    fn default() -> Self {
        Self {
            gravity: Vec3::new(0.0, -9.81, 0.0),
            fixed_dt: 1.0 / 60.0,
            max_ccd_substeps: 1,
            num_solver_iterations: 4,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RigidBodyType {
    Fixed,
    Dynamic,
    KinematicPositionBased,
    KinematicVelocityBased,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RigidBody {
    pub body_type: RigidBodyType,
    pub linear_damping: f32,
    pub angular_damping: f32,
    pub gravity_scale: f32,
    pub additional_mass: f32,
    pub lock_rotations: bool,
    pub lock_translations: bool,
    pub ccd_enabled: bool,
    pub can_sleep: bool,
    pub linear_velocity: Vec3,
    pub angular_velocity: Vec3,
}

impl RigidBody {
    #[must_use]
    pub fn dynamic() -> Self {
        Self {
            body_type: RigidBodyType::Dynamic,
            linear_damping: 0.0,
            angular_damping: 0.0,
            gravity_scale: 1.0,
            additional_mass: 0.0,
            lock_rotations: false,
            lock_translations: false,
            ccd_enabled: false,
            can_sleep: true,
            linear_velocity: Vec3::ZERO,
            angular_velocity: Vec3::ZERO,
        }
    }

    #[must_use]
    pub fn fixed() -> Self {
        Self {
            body_type: RigidBodyType::Fixed,
            ..Self::dynamic()
        }
    }

    #[must_use]
    pub fn kinematic_position() -> Self {
        Self {
            body_type: RigidBodyType::KinematicPositionBased,
            can_sleep: false,
            ..Self::dynamic()
        }
    }

    #[must_use]
    pub fn kinematic_velocity() -> Self {
        Self {
            body_type: RigidBodyType::KinematicVelocityBased,
            can_sleep: false,
            ..Self::dynamic()
        }
    }

    #[must_use]
    pub const fn with_additional_mass(mut self, mass: f32) -> Self {
        self.additional_mass = mass;
        self
    }

    #[must_use]
    pub const fn with_linear_velocity(mut self, velocity: Vec3) -> Self {
        self.linear_velocity = velocity;
        self
    }

    #[must_use]
    pub const fn with_angular_velocity(mut self, velocity: Vec3) -> Self {
        self.angular_velocity = velocity;
        self
    }

    #[must_use]
    pub const fn with_linear_damping(mut self, damping: f32) -> Self {
        self.linear_damping = damping;
        self
    }

    #[must_use]
    pub const fn with_gravity_scale(mut self, scale: f32) -> Self {
        self.gravity_scale = scale;
        self
    }

    #[must_use]
    pub const fn with_lock_rotations(mut self, lock: bool) -> Self {
        self.lock_rotations = lock;
        self
    }

    #[must_use]
    pub const fn with_ccd(mut self, enabled: bool) -> Self {
        self.ccd_enabled = enabled;
        self
    }

    #[must_use]
    pub const fn with_can_sleep(mut self, can_sleep: bool) -> Self {
        self.can_sleep = can_sleep;
        self
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ColliderShape {
    Ball {
        radius: f32,
    },
    Cuboid {
        half_extents: Vec3,
    },
    CapsuleY {
        half_height: f32,
        radius: f32,
    },
    CapsuleX {
        half_height: f32,
        radius: f32,
    },
    CapsuleZ {
        half_height: f32,
        radius: f32,
    },
    Cylinder {
        half_height: f32,
        radius: f32,
    },
    Cone {
        half_height: f32,
        radius: f32,
    },
    TriMesh {
        vertices: Vec<Vec3>,
        indices: Vec<[u32; 3]>,
    },
    ConvexHull {
        points: Vec<Vec3>,
    },
}

impl ColliderShape {
    #[must_use]
    pub fn horizontal_radius(&self) -> f32 {
        match self {
            Self::Ball { radius }
            | Self::CapsuleY { radius, .. }
            | Self::Cylinder { radius, .. }
            | Self::Cone { radius, .. } => *radius,
            Self::CapsuleX {
                half_height,
                radius,
            }
            | Self::CapsuleZ {
                half_height,
                radius,
            } => half_height + radius,
            Self::Cuboid { half_extents } => half_extents.x.min(half_extents.z),
            Self::TriMesh { .. } | Self::ConvexHull { .. } => 0.35,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CollisionGroups {
    pub memberships: u32,
    pub filters: u32,
}

impl CollisionGroups {
    pub const ALL: Self = Self {
        memberships: u32::MAX,
        filters: u32::MAX,
    };

    pub const NONE: Self = Self {
        memberships: 0,
        filters: 0,
    };

    #[must_use]
    pub const fn new(memberships: u32, filters: u32) -> Self {
        Self {
            memberships,
            filters,
        }
    }

    #[must_use]
    pub const fn interacts_with(self, other: Self) -> bool {
        (self.memberships & other.filters) != 0 && (other.memberships & self.filters) != 0
    }

    #[must_use]
    pub const fn ignores_all(self) -> bool {
        self.memberships == 0 || self.filters == 0
    }
}

impl Default for CollisionGroups {
    fn default() -> Self {
        Self::ALL
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Collider {
    pub shape: ColliderShape,
    pub local_offset: Vec3,
    pub local_rotation: Quat,
    pub density: f32,
    pub friction: f32,
    pub restitution: f32,
    pub is_sensor: bool,
    pub active_events: bool,
    pub collision_groups: CollisionGroups,
}

impl Collider {
    #[must_use]
    pub fn new(shape: ColliderShape) -> Self {
        Self {
            shape,
            local_offset: Vec3::ZERO,
            local_rotation: Quat::IDENTITY,
            density: 1.0,
            friction: 0.5,
            restitution: 0.0,
            is_sensor: false,
            active_events: true,
            collision_groups: CollisionGroups::ALL,
        }
    }

    #[must_use]
    pub fn ball(radius: f32) -> Self {
        Self::new(ColliderShape::Ball { radius })
    }

    #[must_use]
    pub fn cuboid(hx: f32, hy: f32, hz: f32) -> Self {
        Self::new(ColliderShape::Cuboid {
            half_extents: Vec3::new(hx, hy, hz),
        })
    }

    #[must_use]
    pub fn capsule_y(half_height: f32, radius: f32) -> Self {
        Self::new(ColliderShape::CapsuleY {
            half_height,
            radius,
        })
    }

    #[must_use]
    pub const fn with_sensor(mut self, is_sensor: bool) -> Self {
        self.is_sensor = is_sensor;
        self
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
    pub const fn with_active_events(mut self, active_events: bool) -> Self {
        self.active_events = active_events;
        self
    }

    #[must_use]
    pub const fn with_collision_groups(mut self, groups: CollisionGroups) -> Self {
        self.collision_groups = groups;
        self
    }

    #[must_use]
    pub const fn with_local_offset(mut self, offset: Vec3) -> Self {
        self.local_offset = offset;
        self
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ExternalForce {
    pub force: Vec3,
    pub torque: Vec3,
    pub impulse: Vec3,
    pub angular_impulse: Vec3,
}

impl ExternalForce {
    #[must_use]
    pub const fn from_force(force: Vec3) -> Self {
        Self {
            force,
            torque: Vec3::ZERO,
            impulse: Vec3::ZERO,
            angular_impulse: Vec3::ZERO,
        }
    }

    #[must_use]
    pub const fn from_impulse(impulse: Vec3) -> Self {
        Self {
            force: Vec3::ZERO,
            torque: Vec3::ZERO,
            impulse,
            angular_impulse: Vec3::ZERO,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum CollisionEventKind {
    Started,
    Stopped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CollisionEvent {
    pub entity_a: Entity,
    pub entity_b: Entity,
    pub kind: CollisionEventKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SensorEvent {
    pub sensor_entity: Entity,
    pub other_entity: Entity,
    pub kind: CollisionEventKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ActiveContact {
    pub entity_a: Entity,
    pub entity_b: Entity,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ActiveSensorOverlap {
    pub sensor_entity: Entity,
    pub other_entity: Entity,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct QueryFilterConfig {
    pub exclude_entity: Option<Entity>,
    pub exclude_dynamic: bool,
    pub exclude_fixed: bool,
    pub exclude_kinematic: bool,
    pub exclude_sensors: bool,
    pub collision_groups: Option<CollisionGroups>,
}

impl QueryFilterConfig {
    #[must_use]
    pub const fn exclude_entity(mut self, entity: Entity) -> Self {
        self.exclude_entity = Some(entity);
        self
    }

    #[must_use]
    pub const fn exclude_sensors(mut self) -> Self {
        self.exclude_sensors = true;
        self
    }

    #[must_use]
    pub const fn exclude_dynamic(mut self) -> Self {
        self.exclude_dynamic = true;
        self
    }

    #[must_use]
    pub const fn exclude_fixed(mut self) -> Self {
        self.exclude_fixed = true;
        self
    }

    #[must_use]
    pub const fn exclude_kinematic(mut self) -> Self {
        self.exclude_kinematic = true;
        self
    }

    #[must_use]
    pub const fn with_collision_groups(mut self, groups: CollisionGroups) -> Self {
        self.collision_groups = Some(groups);
        self
    }

    #[must_use]
    pub const fn with_layer_mask(mut self, layer_mask: u32) -> Self {
        self.collision_groups = Some(CollisionGroups::new(u32::MAX, layer_mask));
        self
    }

    #[must_use]
    pub const fn camera_obstacles(exclude_character: Option<Entity>) -> Self {
        Self {
            exclude_entity: exclude_character,
            exclude_dynamic: true,
            exclude_fixed: false,
            exclude_kinematic: false,
            exclude_sensors: true,
            collision_groups: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RaycastHit {
    pub entity: Entity,
    pub distance: f32,
    pub point: Vec3,
    pub normal: Vec3,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ShapecastHit {
    pub entity: Entity,
    pub distance: f32,
    pub witness_world: Vec3,
    pub witness_local: Vec3,
    pub normal: Vec3,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SphereCastQuery {
    pub origin: Vec3,
    pub direction: Vec3,
    pub max_distance: f32,
    pub radius: f32,
    pub filter: QueryFilterConfig,
}

impl SphereCastQuery {
    #[must_use]
    pub const fn new(origin: Vec3, direction: Vec3, max_distance: f32, radius: f32) -> Self {
        Self {
            origin,
            direction,
            max_distance,
            radius,
            filter: QueryFilterConfig {
                exclude_entity: None,
                exclude_dynamic: false,
                exclude_fixed: false,
                exclude_kinematic: false,
                exclude_sensors: true,
                collision_groups: None,
            },
        }
    }

    #[must_use]
    pub const fn for_camera(
        origin: Vec3,
        direction: Vec3,
        max_distance: f32,
        probe_radius: f32,
        exclude_character: Option<Entity>,
    ) -> Self {
        Self {
            origin,
            direction,
            max_distance,
            radius: probe_radius,
            filter: QueryFilterConfig::camera_obstacles(exclude_character),
        }
    }

    #[must_use]
    pub const fn with_filter(mut self, filter: QueryFilterConfig) -> Self {
        self.filter = filter;
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CapsuleCastQuery {
    pub origin: Vec3,
    pub rotation: Quat,
    pub half_height: f32,
    pub radius: f32,
    pub direction: Vec3,
    pub max_distance: f32,
    pub filter: QueryFilterConfig,
}

impl CapsuleCastQuery {
    #[must_use]
    pub const fn new(
        origin: Vec3,
        rotation: Quat,
        half_height: f32,
        radius: f32,
        direction: Vec3,
        max_distance: f32,
    ) -> Self {
        Self {
            origin,
            rotation,
            half_height,
            radius,
            direction,
            max_distance,
            filter: QueryFilterConfig {
                exclude_entity: None,
                exclude_dynamic: false,
                exclude_fixed: false,
                exclude_kinematic: false,
                exclude_sensors: true,
                collision_groups: None,
            },
        }
    }

    #[must_use]
    pub const fn with_filter(mut self, filter: QueryFilterConfig) -> Self {
        self.filter = filter;
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SphereCastHit {
    pub entity: Entity,
    pub distance: f32,
    pub point: Vec3,
    pub normal: Vec3,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct OverlapHit {
    pub entity: Entity,
    pub distance: f32,
    pub closest_point: Vec3,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SweepHit {
    pub entity: Entity,
    pub distance: f32,
    pub point: Vec3,
    pub normal: Vec3,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ContinuousSweepConfig {
    pub skin_width: f32,
    pub max_bounces: u8,
    pub restitution: f32,
}

impl Default for ContinuousSweepConfig {
    fn default() -> Self {
        Self {
            skin_width: 0.01,
            max_bounces: 0,
            restitution: 0.0,
        }
    }
}

impl ContinuousSweepConfig {
    #[must_use]
    pub const fn with_skin_width(mut self, skin_width: f32) -> Self {
        self.skin_width = skin_width;
        self
    }

    #[must_use]
    pub const fn with_max_bounces(mut self, max_bounces: u8) -> Self {
        self.max_bounces = max_bounces;
        self
    }

    #[must_use]
    pub const fn with_restitution(mut self, restitution: f32) -> Self {
        self.restitution = restitution;
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SweptMotionOutcome {
    pub final_position: Vec3,
    pub final_velocity: Vec3,
    pub first_hit: Option<SweepHit>,
    pub toi_fraction: f32,
    pub hit_count: u8,
    pub traveled_distance: f32,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SurfaceProbeHit {
    pub entity: Entity,
    pub distance: f32,
    pub point: Vec3,
    pub normal: Vec3,
    pub slope_angle_radians: f32,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BatchRaycastQuery {
    pub query_id: u64,
    pub origin: Vec3,
    pub direction: Vec3,
    pub max_distance: f32,
    pub solid: bool,
    pub filter: QueryFilterConfig,
}

impl BatchRaycastQuery {
    #[must_use]
    pub const fn new(query_id: u64, origin: Vec3, direction: Vec3, max_distance: f32) -> Self {
        Self {
            query_id,
            origin,
            direction,
            max_distance,
            solid: true,
            filter: QueryFilterConfig {
                exclude_entity: None,
                exclude_dynamic: false,
                exclude_fixed: false,
                exclude_kinematic: false,
                exclude_sensors: false,
                collision_groups: None,
            },
        }
    }

    #[must_use]
    pub const fn with_solid(mut self, solid: bool) -> Self {
        self.solid = solid;
        self
    }

    #[must_use]
    pub const fn with_filter(mut self, filter: QueryFilterConfig) -> Self {
        self.filter = filter;
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BatchRaycastResult {
    pub query_id: u64,
    pub hit: Option<RaycastHit>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BatchSphereSweepQuery {
    pub query_id: u64,
    pub origin: Vec3,
    pub radius: f32,
    pub direction: Vec3,
    pub max_distance: f32,
    pub filter: QueryFilterConfig,
}

impl BatchSphereSweepQuery {
    #[must_use]
    pub const fn new(
        query_id: u64,
        origin: Vec3,
        radius: f32,
        direction: Vec3,
        max_distance: f32,
    ) -> Self {
        Self {
            query_id,
            origin,
            radius,
            direction,
            max_distance,
            filter: QueryFilterConfig {
                exclude_entity: None,
                exclude_dynamic: false,
                exclude_fixed: false,
                exclude_kinematic: false,
                exclude_sensors: false,
                collision_groups: None,
            },
        }
    }

    #[must_use]
    pub const fn with_filter(mut self, filter: QueryFilterConfig) -> Self {
        self.filter = filter;
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BatchCapsuleSweepQuery {
    pub query_id: u64,
    pub origin: Vec3,
    pub rotation: Quat,
    pub half_height: f32,
    pub radius: f32,
    pub direction: Vec3,
    pub max_distance: f32,
    pub filter: QueryFilterConfig,
}

impl BatchCapsuleSweepQuery {
    #[must_use]
    pub const fn new(
        query_id: u64,
        origin: Vec3,
        rotation: Quat,
        half_height: f32,
        radius: f32,
        direction: Vec3,
        max_distance: f32,
    ) -> Self {
        Self {
            query_id,
            origin,
            rotation,
            half_height,
            radius,
            direction,
            max_distance,
            filter: QueryFilterConfig {
                exclude_entity: None,
                exclude_dynamic: false,
                exclude_fixed: false,
                exclude_kinematic: false,
                exclude_sensors: false,
                collision_groups: None,
            },
        }
    }

    #[must_use]
    pub const fn with_filter(mut self, filter: QueryFilterConfig) -> Self {
        self.filter = filter;
        self
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct BatchShapecastQuery {
    pub query_id: u64,
    pub shape: ColliderShape,
    pub origin: Vec3,
    pub rotation: Quat,
    pub direction: Vec3,
    pub max_distance: f32,
    pub filter: QueryFilterConfig,
}

impl BatchShapecastQuery {
    #[must_use]
    pub const fn new(
        query_id: u64,
        shape: ColliderShape,
        origin: Vec3,
        rotation: Quat,
        direction: Vec3,
        max_distance: f32,
    ) -> Self {
        Self {
            query_id,
            shape,
            origin,
            rotation,
            direction,
            max_distance,
            filter: QueryFilterConfig {
                exclude_entity: None,
                exclude_dynamic: false,
                exclude_fixed: false,
                exclude_kinematic: false,
                exclude_sensors: false,
                collision_groups: None,
            },
        }
    }

    #[must_use]
    pub const fn with_filter(mut self, filter: QueryFilterConfig) -> Self {
        self.filter = filter;
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BatchSweepResult {
    pub query_id: u64,
    pub hit: Option<SweepHit>,
}

use crate::determinism::{
    det_acos, det_cos, det_extract_twist_angle, det_quat_from_axis_angle, det_sqrt,
};
use crate::kcc::{
    CharacterMotorConfig, CharacterMotorInput, CharacterMotorState, KccCollision, KccConfig,
    KccMoveResult, KccState, KccSurfaceTelemetry,
};
use crate::layers::{TriggerEvent, TriggerVolumeTracker};
use crate::queries::SpatialQueryHelper;
use crate::types::{
    ActiveContact, ActiveSensorOverlap, BatchRaycastQuery, BatchRaycastResult, BatchShapecastQuery,
    BatchSphereSweepQuery, BatchSweepResult, Collider, ColliderShape, CollisionEvent,
    CollisionEventKind, CollisionGroups, ExternalForce, OverlapHit, PhysicsConfig, PhysicsError,
    QueryFilterConfig, RaycastHit, RigidBody, RigidBodyType, SensorEvent, ShapecastHit,
    SphereCastHit, SphereCastQuery, SurfaceProbeHit, SweepHit,
};
use glam::{Quat, Vec3};
use rapier3d::control::CharacterCollision;
use rapier3d::dynamics::{
    CCDSolver, ImpulseJointSet, IntegrationParameters, IslandManager, MultibodyJointSet,
    RigidBodyActivation, RigidBodyBuilder, RigidBodyHandle, RigidBodySet,
    RigidBodyType as RapierBodyType, SoftBodySet, SoftBodyTearEvent,
};
use rapier3d::geometry::{
    Ball, BroadPhaseBvh, Capsule, ColliderBuilder, ColliderHandle, ColliderSet,
    CollisionEvent as RapierCollisionEvent, CollisionEventFlags, Cone, ContactPair, Cuboid,
    Cylinder, Group, InteractionGroups, InteractionTestMode, NarrowPhase, Ray, Shape, SharedShape,
};
use rapier3d::math::{Pose, Rotation, Vector};
use rapier3d::parry::bounding_volume::BoundingVolume;
use rapier3d::parry::query::ShapeCastOptions;
use rapier3d::pipeline::{
    ActiveEvents, EventHandler, PhysicsPipeline, QueryFilter, QueryFilterFlags,
};
use rapier3d::prelude::ActiveCollisionTypes;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Mutex;
use unbound_engine_core::{
    DirtyDomain, DirtySet, Entity, EventRegistry, PieParticipant, Transform, World,
};

const MAX_LINEAR_SPEED: f32 = 1.0e4;
const MAX_ANGULAR_SPEED: f32 = 1.0e3;
const MAX_FORCE_MAGNITUDE: f32 = 1.0e9;
const MAX_IMPULSE_MAGNITUDE: f32 = 1.0e8;
const MIN_SAFE_MASS: f32 = 1.0e-4;
const MAX_SAFE_MASS: f32 = 1.0e6;
const MIN_SAFE_DENSITY: f32 = 1.0e-4;
const MAX_SAFE_DENSITY: f32 = 1.0e6;
const MAX_SAFE_DAMPING: f32 = 1.0e4;
const MAX_SAFE_GRAVITY_SCALE: f32 = 1.0e3;
const MAX_SAFE_FRICTION: f32 = 1.0e3;
const MAX_SAFE_RESTITUTION: f32 = 2.0;
const HIGH_SPEED_CCD_THRESHOLD: f32 = 50.0;
pub const MAX_PHYSICS_SNAPSHOT_BYTES: usize = 64 * 1024 * 1024;
const EXTREME_SPEED_CCD_THRESHOLD: f32 = 100.0;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct StepEvents {
    pub collisions: Vec<CollisionEvent>,
    pub sensors: Vec<SensorEvent>,
    pub triggers: Vec<TriggerEvent>,
}

impl StepEvents {
    #[must_use]
    pub fn with_capacity(collisions: usize, sensors: usize, triggers: usize) -> Self {
        Self {
            collisions: Vec::with_capacity(collisions),
            sensors: Vec::with_capacity(sensors),
            triggers: Vec::with_capacity(triggers),
        }
    }

    pub fn clear(&mut self) {
        self.collisions.clear();
        self.sensors.clear();
        self.triggers.clear();
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.collisions.is_empty() && self.sensors.is_empty() && self.triggers.is_empty()
    }
}

#[derive(Default)]
struct RawEventCollector {
    events: Mutex<Vec<RawCollisionRecord>>,
}

#[derive(Debug, Clone, Copy)]
struct RawCollisionRecord {
    h1: (u32, u32),
    h2: (u32, u32),
    started: bool,
    is_sensor: bool,
}

impl RawEventCollector {
    fn clear(&self) {
        match self.events.lock() {
            Ok(mut guard) => guard.clear(),
            Err(poisoned) => poisoned.into_inner().clear(),
        }
    }
}

#[derive(Default)]
struct PhysicsScratch {
    body_entities: Vec<Entity>,
    collider_entities: Vec<Entity>,
    force_entities: Vec<Entity>,
    stale_colliders: Vec<u64>,
    stale_bodies: Vec<u64>,
    neighbor_bodies: Vec<(u64, RigidBodyHandle)>,
    prev_dynamic_poses: Vec<(RigidBodyHandle, Pose)>,
    event_collector: RawEventCollector,
    active_overlaps: Vec<ActiveSensorOverlap>,
    trigger_current_pairs: Vec<(u64, u64)>,
    trigger_enter_pairs: Vec<(u64, u64)>,
    trigger_exit_pairs: Vec<(u64, u64)>,
    step_events: StepEvents,
    kcc_entities: Vec<Entity>,
    motor_entities: Vec<Entity>,
}

impl EventHandler for RawEventCollector {
    fn handle_collision_event(
        &self,
        _bodies: &RigidBodySet,
        _colliders: &ColliderSet,
        event: RapierCollisionEvent,
        _contact_pair: Option<&ContactPair>,
    ) {
        let (h1, h2, flags, started) = match event {
            RapierCollisionEvent::Started(a, b, flags) => (a, b, flags, true),
            RapierCollisionEvent::Stopped(a, b, flags) => (a, b, flags, false),
        };
        let record = RawCollisionRecord {
            h1: h1.into_raw_parts(),
            h2: h2.into_raw_parts(),
            started,
            is_sensor: flags.contains(CollisionEventFlags::SENSOR),
        };
        if let Ok(mut guard) = self.events.lock() {
            guard.push(record);
        }
    }

    fn handle_contact_force_event(
        &self,
        _dt: f32,
        _bodies: &RigidBodySet,
        _colliders: &ColliderSet,
        _contact_pair: &ContactPair,
        _total_force_magnitude: f32,
    ) {
    }

    fn handle_soft_body_tear_event(&self, _soft_bodies: &SoftBodySet, _event: &SoftBodyTearEvent) {}
}

#[derive(Serialize, Deserialize)]
struct PhysicsWorldState {
    gravity: Vector,
    integration_parameters: IntegrationParameters,
    islands: IslandManager,
    broad_phase: BroadPhaseBvh,
    narrow_phase: NarrowPhase,
    bodies: RigidBodySet,
    colliders: ColliderSet,
    impulse_joints: ImpulseJointSet,
    multibody_joints: MultibodyJointSet,
    soft_bodies: SoftBodySet,
    ccd_solver: CCDSolver,
    entity_to_body: BTreeMap<u64, RigidBodyHandle>,
    body_to_entity: BTreeMap<(u32, u32), u64>,
    entity_to_collider: BTreeMap<u64, ColliderHandle>,
    collider_to_entity: BTreeMap<(u32, u32), u64>,
    step_count: u64,
    #[serde(default)]
    trigger_tracker: TriggerVolumeTracker,
}

#[derive(Serialize)]
struct FullPhysicsSnapshotRef<'a> {
    world: &'a PhysicsWorldState,
    kcc_states: &'a BTreeMap<u64, KccState>,
}

#[derive(Deserialize)]
struct FullPhysicsSnapshot {
    world: PhysicsWorldState,
    kcc_states: BTreeMap<u64, KccState>,
}

impl PhysicsWorldState {
    fn from_config(config: &PhysicsConfig) -> Self {
        let mut integration_parameters = IntegrationParameters::default();
        if config.fixed_dt.is_finite() && config.fixed_dt > 0.0 {
            integration_parameters.dt = config.fixed_dt;
        }
        integration_parameters.max_ccd_substeps = config.max_ccd_substeps.max(1);
        integration_parameters.num_solver_iterations = config.num_solver_iterations.max(1);

        Self {
            gravity: to_rapier_vec(sanitize_finite_vec3(config.gravity)),
            integration_parameters,
            islands: IslandManager::new(),
            broad_phase: BroadPhaseBvh::new(),
            narrow_phase: NarrowPhase::new(),
            bodies: RigidBodySet::new(),
            colliders: ColliderSet::new(),
            impulse_joints: ImpulseJointSet::new(),
            multibody_joints: MultibodyJointSet::new(),
            soft_bodies: SoftBodySet::new(),
            ccd_solver: CCDSolver::new(),
            entity_to_body: BTreeMap::new(),
            body_to_entity: BTreeMap::new(),
            entity_to_collider: BTreeMap::new(),
            collider_to_entity: BTreeMap::new(),
            step_count: 0,
            trigger_tracker: TriggerVolumeTracker::new(),
        }
    }
}

pub struct PhysicsWorld {
    pipeline: PhysicsPipeline,
    state: PhysicsWorldState,
    initial_config: PhysicsConfig,
    pie_snapshot: Option<Vec<u8>>,
    collider_slot_to_entity: Vec<(u32, u64)>,
    body_slot_to_entity: Vec<(u32, u64)>,
    scratch: PhysicsScratch,
}

impl Default for PhysicsWorld {
    fn default() -> Self {
        Self::new(PhysicsConfig::default())
    }
}

impl PhysicsWorld {
    #[must_use]
    pub fn new(config: PhysicsConfig) -> Self {
        let state = PhysicsWorldState::from_config(&config);
        Self {
            pipeline: PhysicsPipeline::new(),
            state,
            initial_config: config,
            pie_snapshot: None,
            collider_slot_to_entity: Vec::new(),
            body_slot_to_entity: Vec::new(),
            scratch: PhysicsScratch::default(),
        }
    }

    pub(crate) fn take_kcc_entities_from(&mut self, entities: &[Entity]) -> Vec<Entity> {
        let mut buf = std::mem::take(&mut self.scratch.kcc_entities);
        buf.clear();
        buf.extend_from_slice(entities);
        buf
    }

    pub(crate) fn restore_kcc_entities(&mut self, mut buf: Vec<Entity>) {
        buf.clear();
        self.scratch.kcc_entities = buf;
    }

    pub(crate) fn take_motor_entities_from(&mut self, entities: &[Entity]) -> Vec<Entity> {
        let mut buf = std::mem::take(&mut self.scratch.motor_entities);
        buf.clear();
        buf.extend_from_slice(entities);
        buf
    }

    pub(crate) fn restore_motor_entities(&mut self, mut buf: Vec<Entity>) {
        buf.clear();
        self.scratch.motor_entities = buf;
    }

    #[must_use]
    pub fn gravity(&self) -> Vec3 {
        from_rapier_vec(self.state.gravity)
    }

    pub fn set_gravity(&mut self, gravity: Vec3) {
        self.state.gravity = to_rapier_vec(sanitize_finite_vec3(gravity));
    }

    #[must_use]
    pub const fn step_count(&self) -> u64 {
        self.state.step_count
    }

    #[must_use]
    pub fn body_count(&self) -> usize {
        self.state.entity_to_body.len()
    }

    #[must_use]
    pub fn collider_count(&self) -> usize {
        self.state.entity_to_collider.len()
    }

    #[must_use]
    pub fn body_transform(&self, entity: Entity) -> Option<Transform> {
        let bits = entity.to_bits().get();
        if let Some(&handle) = self.state.entity_to_body.get(&bits) {
            let body = self.state.bodies.get(handle)?;
            return Some(from_rapier_pose(body.position(), Vec3::ONE));
        }
        let col_handle = self.state.entity_to_collider.get(&bits)?;
        let collider = self.state.colliders.get(*col_handle)?;
        Some(from_rapier_pose(collider.position(), Vec3::ONE))
    }

    #[must_use]
    fn body_next_transform(&self, entity: Entity) -> Option<Transform> {
        let bits = entity.to_bits().get();
        if let Some(&handle) = self.state.entity_to_body.get(&bits) {
            let body = self.state.bodies.get(handle)?;
            let pose = if body.is_kinematic() {
                body.next_position()
            } else {
                body.position()
            };
            return Some(from_rapier_pose(pose, Vec3::ONE));
        }
        let col_handle = self.state.entity_to_collider.get(&bits)?;
        let collider = self.state.colliders.get(*col_handle)?;
        Some(from_rapier_pose(collider.position(), Vec3::ONE))
    }

    #[must_use]
    pub fn body_linear_velocity(&self, entity: Entity) -> Option<Vec3> {
        let bits = entity.to_bits().get();
        let handle = self.state.entity_to_body.get(&bits)?;
        let body = self.state.bodies.get(*handle)?;
        Some(from_rapier_vec(body.linvel()))
    }

    #[must_use]
    pub fn body_angular_velocity(&self, entity: Entity) -> Option<Vec3> {
        let bits = entity.to_bits().get();
        let handle = self.state.entity_to_body.get(&bits)?;
        let body = self.state.bodies.get(*handle)?;
        Some(from_rapier_vec(body.angvel()))
    }

    #[must_use]
    pub fn body_inv_mass(&self, entity: Entity) -> Option<f32> {
        let bits = entity.to_bits().get();
        let handle = self.state.entity_to_body.get(&bits)?;
        let body = self.state.bodies.get(*handle)?;
        let mass = body.mass();
        let inv_mass = if body.is_dynamic() && mass > 0.0 {
            1.0 / mass
        } else {
            0.0
        };
        Some(inv_mass)
    }

    #[must_use]
    pub fn is_body_sleeping(&self, entity: Entity) -> Option<bool> {
        let bits = entity.to_bits().get();
        let handle = self.state.entity_to_body.get(&bits)?;
        let body = self.state.bodies.get(*handle)?;
        Some(body.is_sleeping())
    }

    pub fn wake_up_body(&mut self, entity: Entity) -> Result<(), PhysicsError> {
        let bits = entity.to_bits().get();
        let handle = *self
            .state
            .entity_to_body
            .get(&bits)
            .ok_or(PhysicsError::EntityNotRegistered(entity))?;
        if self.state.bodies.get(handle).is_none() {
            return Err(PhysicsError::EntityNotRegistered(entity));
        }
        self.state
            .islands
            .wake_up(&mut self.state.bodies, handle, true);
        Ok(())
    }

    pub fn sleep_body(&mut self, entity: Entity) -> Result<(), PhysicsError> {
        let bits = entity.to_bits().get();
        let handle = *self
            .state
            .entity_to_body
            .get(&bits)
            .ok_or(PhysicsError::EntityNotRegistered(entity))?;
        let body = self
            .state
            .bodies
            .get_mut(handle)
            .ok_or(PhysicsError::EntityNotRegistered(entity))?;
        if body.is_dynamic() {
            body.sleep();
        }
        Ok(())
    }

    #[must_use]
    pub fn collision_groups(&self, entity: Entity) -> Option<CollisionGroups> {
        let bits = entity.to_bits().get();
        let handle = self.state.entity_to_collider.get(&bits)?;
        let collider = self.state.colliders.get(*handle)?;
        let groups = collider.collision_groups();
        Some(CollisionGroups::new(
            groups.memberships.bits(),
            groups.filter.bits(),
        ))
    }

    pub fn set_collision_groups(
        &mut self,
        entity: Entity,
        groups: CollisionGroups,
    ) -> Result<(), PhysicsError> {
        let bits = entity.to_bits().get();
        let handle = *self
            .state
            .entity_to_collider
            .get(&bits)
            .ok_or(PhysicsError::EntityNotRegistered(entity))?;
        let mut neighbors = std::mem::take(&mut self.scratch.neighbor_bodies);
        self.collect_neighbor_dynamic_bodies_into(handle, &mut neighbors);
        let parent = {
            let collider = self
                .state
                .colliders
                .get_mut(handle)
                .ok_or(PhysicsError::EntityNotRegistered(entity))?;
            collider.set_collision_groups(to_rapier_groups(groups));
            collider.parent()
        };
        self.wake_body_and_neighbor_pairs(parent, &neighbors);
        neighbors.clear();
        self.scratch.neighbor_bodies = neighbors;
        Ok(())
    }

    pub fn set_collider_sensor(
        &mut self,
        entity: Entity,
        is_sensor: bool,
    ) -> Result<(), PhysicsError> {
        let bits = entity.to_bits().get();
        let handle = *self
            .state
            .entity_to_collider
            .get(&bits)
            .ok_or(PhysicsError::EntityNotRegistered(entity))?;
        let mut neighbors = std::mem::take(&mut self.scratch.neighbor_bodies);
        self.collect_neighbor_dynamic_bodies_into(handle, &mut neighbors);
        let parent = {
            let collider = self
                .state
                .colliders
                .get_mut(handle)
                .ok_or(PhysicsError::EntityNotRegistered(entity))?;
            collider.set_sensor(is_sensor);
            collider.set_active_collision_types(sensor_active_collision_types(is_sensor));
            collider.parent()
        };
        self.wake_body_and_neighbor_pairs(parent, &neighbors);
        neighbors.clear();
        self.scratch.neighbor_bodies = neighbors;
        Ok(())
    }

    #[must_use]
    pub fn active_contacts(&self) -> Vec<ActiveContact> {
        let mut contacts = Vec::new();
        self.active_contacts_into(&mut contacts);
        contacts
    }

    pub fn active_contacts_into(&self, out: &mut Vec<ActiveContact>) {
        out.clear();
        for pair in self.state.narrow_phase.contact_pairs() {
            if !pair.has_any_active_contact() {
                continue;
            }
            let Some(entity_1) = self.entity_from_collider_parts(pair.collider1.into_raw_parts())
            else {
                continue;
            };
            let Some(entity_2) = self.entity_from_collider_parts(pair.collider2.into_raw_parts())
            else {
                continue;
            };
            if entity_1 == entity_2 {
                continue;
            }
            let (entity_a, entity_b) = canonicalize_entity_pair(entity_1, entity_2);
            out.push(ActiveContact { entity_a, entity_b });
        }
        out.sort_unstable();
        out.dedup();
    }

    #[must_use]
    pub fn active_sensor_overlaps(&self) -> Vec<ActiveSensorOverlap> {
        let mut overlaps = Vec::new();
        self.active_sensor_overlaps_into(&mut overlaps);
        overlaps
    }

    pub fn active_sensor_overlaps_into(&self, out: &mut Vec<ActiveSensorOverlap>) {
        collect_active_sensor_overlaps_into(
            &self.state.narrow_phase,
            &self.state.colliders,
            &self.collider_slot_to_entity,
            out,
        );
    }

    #[must_use]
    pub fn is_in_contact(&self, a: Entity, b: Entity) -> bool {
        if a == b {
            return false;
        }
        let (Some(&h1), Some(&h2)) = (
            self.state.entity_to_collider.get(&a.to_bits().get()),
            self.state.entity_to_collider.get(&b.to_bits().get()),
        ) else {
            return false;
        };
        self.state
            .narrow_phase
            .contact_pair(h1, h2)
            .is_some_and(ContactPair::has_any_active_contact)
    }

    #[must_use]
    pub fn is_sensor_overlapping(&self, sensor: Entity, other: Entity) -> bool {
        if sensor == other {
            return false;
        }
        let (Some(&h1), Some(&h2)) = (
            self.state.entity_to_collider.get(&sensor.to_bits().get()),
            self.state.entity_to_collider.get(&other.to_bits().get()),
        ) else {
            return false;
        };
        self.state.narrow_phase.intersection_pair(h1, h2) == Some(true)
    }

    pub fn set_linear_velocity(
        &mut self,
        entity: Entity,
        velocity: Vec3,
    ) -> Result<(), PhysicsError> {
        let bits = entity.to_bits().get();
        let handle = *self
            .state
            .entity_to_body
            .get(&bits)
            .ok_or(PhysicsError::EntityNotRegistered(entity))?;
        let safe_vel = sanitize_and_clamp_vec3(velocity, MAX_LINEAR_SPEED);
        let body = self
            .state
            .bodies
            .get_mut(handle)
            .ok_or(PhysicsError::EntityNotRegistered(entity))?;
        body.set_linvel(to_rapier_vec(safe_vel), true);
        if safe_vel != Vec3::ZERO {
            self.state
                .islands
                .wake_up(&mut self.state.bodies, handle, true);
        }
        Ok(())
    }

    pub fn set_angular_velocity(
        &mut self,
        entity: Entity,
        velocity: Vec3,
    ) -> Result<(), PhysicsError> {
        let bits = entity.to_bits().get();
        let handle = *self
            .state
            .entity_to_body
            .get(&bits)
            .ok_or(PhysicsError::EntityNotRegistered(entity))?;
        let safe_vel = sanitize_and_clamp_vec3(velocity, MAX_ANGULAR_SPEED);
        let body = self
            .state
            .bodies
            .get_mut(handle)
            .ok_or(PhysicsError::EntityNotRegistered(entity))?;
        body.set_angvel(to_rapier_vec(safe_vel), true);
        if safe_vel != Vec3::ZERO {
            self.state
                .islands
                .wake_up(&mut self.state.bodies, handle, true);
        }
        Ok(())
    }

    pub fn apply_impulse(&mut self, entity: Entity, impulse: Vec3) -> Result<(), PhysicsError> {
        let bits = entity.to_bits().get();
        let handle = *self
            .state
            .entity_to_body
            .get(&bits)
            .ok_or(PhysicsError::EntityNotRegistered(entity))?;
        let safe_impulse = sanitize_and_clamp_vec3(impulse, MAX_IMPULSE_MAGNITUDE);
        if safe_impulse == Vec3::ZERO {
            return Ok(());
        }
        let body = self
            .state
            .bodies
            .get_mut(handle)
            .ok_or(PhysicsError::EntityNotRegistered(entity))?;
        body.apply_impulse(to_rapier_vec(safe_impulse), true);
        clamp_body_velocities(body);
        self.state
            .islands
            .wake_up(&mut self.state.bodies, handle, true);
        Ok(())
    }

    pub fn apply_torque_impulse(
        &mut self,
        entity: Entity,
        impulse: Vec3,
    ) -> Result<(), PhysicsError> {
        let bits = entity.to_bits().get();
        let handle = *self
            .state
            .entity_to_body
            .get(&bits)
            .ok_or(PhysicsError::EntityNotRegistered(entity))?;
        let safe_impulse = sanitize_and_clamp_vec3(impulse, MAX_IMPULSE_MAGNITUDE);
        if safe_impulse == Vec3::ZERO {
            return Ok(());
        }
        let body = self
            .state
            .bodies
            .get_mut(handle)
            .ok_or(PhysicsError::EntityNotRegistered(entity))?;
        body.apply_torque_impulse(to_rapier_vec(safe_impulse), true);
        clamp_body_velocities(body);
        self.state
            .islands
            .wake_up(&mut self.state.bodies, handle, true);
        Ok(())
    }

    pub fn apply_force(&mut self, entity: Entity, force: Vec3) -> Result<(), PhysicsError> {
        let bits = entity.to_bits().get();
        let handle = *self
            .state
            .entity_to_body
            .get(&bits)
            .ok_or(PhysicsError::EntityNotRegistered(entity))?;
        let safe_force = sanitize_and_clamp_vec3(force, MAX_FORCE_MAGNITUDE);
        if safe_force == Vec3::ZERO {
            return Ok(());
        }
        let body = self
            .state
            .bodies
            .get_mut(handle)
            .ok_or(PhysicsError::EntityNotRegistered(entity))?;
        body.add_force(to_rapier_vec(safe_force), true);
        self.state
            .islands
            .wake_up(&mut self.state.bodies, handle, true);
        Ok(())
    }

    pub fn set_ccd_enabled(&mut self, entity: Entity, enabled: bool) -> Result<(), PhysicsError> {
        let bits = entity.to_bits().get();
        let handle = *self
            .state
            .entity_to_body
            .get(&bits)
            .ok_or(PhysicsError::EntityNotRegistered(entity))?;
        let body = self
            .state
            .bodies
            .get_mut(handle)
            .ok_or(PhysicsError::EntityNotRegistered(entity))?;
        body.enable_ccd(enabled);
        Ok(())
    }

    #[must_use]
    pub const fn max_ccd_substeps(&self) -> usize {
        self.state.integration_parameters.max_ccd_substeps
    }

    pub fn set_max_ccd_substeps(&mut self, substeps: usize) {
        self.state.integration_parameters.max_ccd_substeps = substeps.max(1);
    }

    pub fn sync_from_ecs(&mut self, world: &mut World, dirty: &mut DirtySet) {
        self.scratch.body_entities.clear();
        self.scratch
            .body_entities
            .extend_from_slice(world.query_entities_cached::<&RigidBody>());
        self.scratch.collider_entities.clear();
        self.scratch
            .collider_entities
            .extend_from_slice(world.query_entities_cached::<&Collider>());

        self.scratch.stale_colliders.clear();
        {
            let mut active_idx = 0_usize;
            let active = &self.scratch.collider_entities;
            for &bits in self.state.entity_to_collider.keys() {
                while active_idx < active.len() && active[active_idx].to_bits().get() < bits {
                    active_idx += 1;
                }
                if active_idx >= active.len() || active[active_idx].to_bits().get() != bits {
                    self.scratch.stale_colliders.push(bits);
                }
            }
        }
        if !self.scratch.stale_colliders.is_empty() {
            let mut stale = std::mem::take(&mut self.scratch.stale_colliders);
            for &bits in &stale {
                self.remove_collider_by_bits(bits);
            }
            stale.clear();
            self.scratch.stale_colliders = stale;
        }

        self.scratch.stale_bodies.clear();
        {
            let mut active_idx = 0_usize;
            let active = &self.scratch.body_entities;
            for &bits in self.state.entity_to_body.keys() {
                while active_idx < active.len() && active[active_idx].to_bits().get() < bits {
                    active_idx += 1;
                }
                if active_idx >= active.len() || active[active_idx].to_bits().get() != bits {
                    self.scratch.stale_bodies.push(bits);
                }
            }
        }
        if !self.scratch.stale_bodies.is_empty() {
            let mut stale = std::mem::take(&mut self.scratch.stale_bodies);
            for &bits in &stale {
                self.remove_body_by_bits(bits);
            }
            stale.clear();
            self.scratch.stale_bodies = stale;
        }

        let has_dirty_transform = !dirty.is_empty(DirtyDomain::Transform);
        let has_dirty_physics = !dirty.is_empty(DirtyDomain::Physics);

        if self.state.entity_to_body.len() < self.scratch.body_entities.len()
            || has_dirty_transform
            || has_dirty_physics
        {
            for idx in 0..self.scratch.body_entities.len() {
                let entity = self.scratch.body_entities[idx];
                let bits = entity.to_bits().get();
                if let Some(&handle) = self.state.entity_to_body.get(&bits) {
                    let is_transform_dirty =
                        has_dirty_transform && dirty.is_dirty(DirtyDomain::Transform, entity);
                    let is_physics_dirty =
                        has_dirty_physics && dirty.is_dirty(DirtyDomain::Physics, entity);
                    if !is_transform_dirty && !is_physics_dirty {
                        continue;
                    }
                    let Ok(body_comp) = world.get::<RigidBody>(entity) else {
                        continue;
                    };
                    if !is_physics_dirty && matches!(body_comp.body_type, RigidBodyType::Dynamic) {
                        continue;
                    }
                    let transform = world
                        .get::<Transform>(entity)
                        .map(|t| *t)
                        .unwrap_or(Transform::IDENTITY);
                    if let Some(body) = self.state.bodies.get_mut(handle) {
                        if is_transform_dirty {
                            let pose = to_rapier_pose(&transform);
                            match body_comp.body_type {
                                RigidBodyType::KinematicPositionBased => {
                                    body.set_next_kinematic_position(pose);
                                }
                                RigidBodyType::Fixed | RigidBodyType::KinematicVelocityBased => {
                                    body.set_position(pose, true);
                                }
                                RigidBodyType::Dynamic => {
                                    if is_physics_dirty {
                                        body.set_position(pose, true);
                                    }
                                }
                            }
                        }
                        if is_physics_dirty {
                            body.set_linear_damping(sanitize_damping(body_comp.linear_damping));
                            body.set_angular_damping(sanitize_damping(body_comp.angular_damping));
                            body.set_gravity_scale(
                                sanitize_gravity_scale(body_comp.gravity_scale),
                                true,
                            );
                            body.set_linvel(
                                to_rapier_vec(sanitize_and_clamp_vec3(
                                    body_comp.linear_velocity,
                                    MAX_LINEAR_SPEED,
                                )),
                                true,
                            );
                            body.set_angvel(
                                to_rapier_vec(sanitize_and_clamp_vec3(
                                    body_comp.angular_velocity,
                                    MAX_ANGULAR_SPEED,
                                )),
                                true,
                            );
                            body.enable_ccd(body_comp.ccd_enabled);
                            if !body_comp.can_sleep {
                                *body.activation_mut() = RigidBodyActivation::cannot_sleep();
                            } else if body.activation().normalized_linear_threshold < 0.0 {
                                *body.activation_mut() = RigidBodyActivation::active();
                            }
                        }
                    }
                    if is_physics_dirty && !body_comp.can_sleep {
                        self.state
                            .islands
                            .wake_up(&mut self.state.bodies, handle, true);
                    }
                } else {
                    let Ok(body_comp) = world.get::<RigidBody>(entity) else {
                        continue;
                    };
                    let transform = world
                        .get::<Transform>(entity)
                        .map(|t| *t)
                        .unwrap_or(Transform::IDENTITY);
                    let rb = build_rapier_body(&body_comp, &transform);
                    let handle = self.state.bodies.insert(rb);
                    self.register_body_mapping(bits, handle);
                }
            }
        }

        if self.state.entity_to_collider.len() < self.scratch.collider_entities.len()
            || has_dirty_transform
            || has_dirty_physics
        {
            for idx in 0..self.scratch.collider_entities.len() {
                let entity = self.scratch.collider_entities[idx];
                let bits = entity.to_bits().get();
                let parent_body = self.state.entity_to_body.get(&bits).copied();

                if let Some(&handle) = self.state.entity_to_collider.get(&bits) {
                    let is_transform_dirty = parent_body.is_none()
                        && has_dirty_transform
                        && dirty.is_dirty(DirtyDomain::Transform, entity);
                    let is_physics_dirty =
                        has_dirty_physics && dirty.is_dirty(DirtyDomain::Physics, entity);
                    if !is_transform_dirty && !is_physics_dirty {
                        continue;
                    }
                    let Ok(collider_comp) = world.get::<Collider>(entity) else {
                        continue;
                    };
                    if is_transform_dirty
                        && let Some(collider) = self.state.colliders.get_mut(handle)
                    {
                        let transform = world
                            .get::<Transform>(entity)
                            .map(|t| *t)
                            .unwrap_or(Transform::IDENTITY);
                        let safe_pos = sanitize_finite_vec3(transform.translation);
                        let safe_rot = det_normalize_quat(transform.rotation);
                        let safe_local_offset = sanitize_finite_vec3(collider_comp.local_offset);
                        let safe_local_rot = det_normalize_quat(collider_comp.local_rotation);
                        let world_pose = to_rapier_pose(&Transform {
                            translation: safe_pos + safe_rot * safe_local_offset,
                            rotation: safe_rot * safe_local_rot,
                            scale: Vec3::ONE,
                        });
                        collider.set_position(world_pose);
                    }
                    if is_physics_dirty {
                        let mut neighbors = std::mem::take(&mut self.scratch.neighbor_bodies);
                        self.collect_neighbor_dynamic_bodies_into(handle, &mut neighbors);
                        let parent = if let Some(collider) = self.state.colliders.get_mut(handle) {
                            collider.set_collision_groups(to_rapier_groups(
                                collider_comp.collision_groups,
                            ));
                            collider.set_sensor(collider_comp.is_sensor);
                            collider.set_active_collision_types(sensor_active_collision_types(
                                collider_comp.is_sensor,
                            ));
                            collider.set_active_events(if collider_comp.active_events {
                                ActiveEvents::COLLISION_EVENTS
                            } else {
                                ActiveEvents::empty()
                            });
                            collider.set_friction(sanitize_friction(collider_comp.friction));
                            collider
                                .set_restitution(sanitize_restitution(collider_comp.restitution));
                            collider.parent()
                        } else {
                            None
                        };
                        self.wake_body_and_neighbor_pairs(parent, &neighbors);
                        neighbors.clear();
                        self.scratch.neighbor_bodies = neighbors;
                    }
                } else {
                    let Ok(collider_comp) = world.get::<Collider>(entity) else {
                        continue;
                    };
                    let transform = world
                        .get::<Transform>(entity)
                        .map(|t| *t)
                        .unwrap_or(Transform::IDENTITY);
                    if let Ok(built) =
                        build_rapier_collider(&collider_comp, &transform, parent_body.is_some())
                    {
                        let handle = if let Some(body_handle) = parent_body {
                            self.state.colliders.insert_with_parent(
                                built,
                                body_handle,
                                &mut self.state.bodies,
                            )
                        } else {
                            self.state.colliders.insert(built)
                        };
                        self.register_collider_mapping(bits, handle);
                    }
                }
            }
        }

        if has_dirty_transform {
            dirty.clear_domain(DirtyDomain::Transform);
        }
        if has_dirty_physics {
            dirty.clear_domain(DirtyDomain::Physics);
        }

        for &handle in self.state.entity_to_body.values() {
            let needs_reset = self.state.bodies.get(handle).is_some_and(|body| {
                body.is_dynamic()
                    && (body.user_force() != Vector::ZERO || body.user_torque() != Vector::ZERO)
            });
            if needs_reset && let Some(body) = self.state.bodies.get_mut(handle) {
                body.reset_forces(false);
                body.reset_torques(false);
            }
        }

        let force_cached = world.query_entities_cached::<&ExternalForce>();
        if !force_cached.is_empty() {
            self.scratch.force_entities.clear();
            self.scratch.force_entities.extend_from_slice(force_cached);
            for idx in 0..self.scratch.force_entities.len() {
                let entity = self.scratch.force_entities[idx];
                let bits = entity.to_bits().get();
                let Some(&handle) = self.state.entity_to_body.get(&bits) else {
                    continue;
                };
                let Some(body) = self.state.bodies.get_mut(handle) else {
                    continue;
                };
                let Ok(mut ext) = world.get_mut::<ExternalForce>(entity) else {
                    continue;
                };
                let force = sanitize_and_clamp_vec3(ext.force, MAX_FORCE_MAGNITUDE);
                let torque = sanitize_and_clamp_vec3(ext.torque, MAX_FORCE_MAGNITUDE);
                let impulse = sanitize_and_clamp_vec3(ext.impulse, MAX_IMPULSE_MAGNITUDE);
                let angular_impulse =
                    sanitize_and_clamp_vec3(ext.angular_impulse, MAX_IMPULSE_MAGNITUDE);
                let mut should_wake = false;
                if force != Vec3::ZERO {
                    body.add_force(to_rapier_vec(force), true);
                    should_wake = true;
                }
                if torque != Vec3::ZERO {
                    body.add_torque(to_rapier_vec(torque), true);
                    should_wake = true;
                }
                if impulse != Vec3::ZERO || !ext.impulse.is_finite() {
                    if impulse != Vec3::ZERO {
                        body.apply_impulse(to_rapier_vec(impulse), true);
                        clamp_body_velocities(body);
                        should_wake = true;
                    }
                    ext.impulse = Vec3::ZERO;
                }
                if angular_impulse != Vec3::ZERO || !ext.angular_impulse.is_finite() {
                    if angular_impulse != Vec3::ZERO {
                        body.apply_torque_impulse(to_rapier_vec(angular_impulse), true);
                        clamp_body_velocities(body);
                        should_wake = true;
                    }
                    ext.angular_impulse = Vec3::ZERO;
                }
                if should_wake {
                    self.state
                        .islands
                        .wake_up(&mut self.state.bodies, handle, true);
                }
            }
        }
    }

    pub fn step(&mut self, dt: f32) -> StepEvents {
        let mut step_events = StepEvents::default();
        self.step_into(dt, &mut step_events);
        step_events
    }

    pub fn step_into(&mut self, dt: f32, out: &mut StepEvents) {
        out.clear();

        if dt.is_finite() && dt > 0.0 {
            self.state.integration_parameters.dt = dt.clamp(1.0e-5, 1.0);
        }

        self.scratch.prev_dynamic_poses.clear();
        let mut max_ccd_speed_sq = 0.0_f32;
        for &handle in self.state.entity_to_body.values() {
            if let Some(body) = self.state.bodies.get(handle)
                && body.is_dynamic()
            {
                self.scratch
                    .prev_dynamic_poses
                    .push((handle, *body.position()));
                if body.is_ccd_enabled() {
                    let v = from_rapier_vec(body.linvel());
                    if v.is_finite() {
                        let speed_sq = v.length_squared();
                        if speed_sq.is_finite() && speed_sq > max_ccd_speed_sq {
                            max_ccd_speed_sq = speed_sq;
                        }
                    }
                }
            }
        }

        let mut step_params = self.state.integration_parameters;
        if max_ccd_speed_sq > EXTREME_SPEED_CCD_THRESHOLD * EXTREME_SPEED_CCD_THRESHOLD {
            step_params.max_ccd_substeps = step_params.max_ccd_substeps.max(8);
        } else if max_ccd_speed_sq > HIGH_SPEED_CCD_THRESHOLD * HIGH_SPEED_CCD_THRESHOLD {
            step_params.max_ccd_substeps = step_params.max_ccd_substeps.max(4);
        }

        self.scratch.event_collector.clear();
        self.pipeline.step(
            self.state.gravity,
            &step_params,
            &mut self.state.islands,
            &mut self.state.broad_phase,
            &mut self.state.narrow_phase,
            &mut self.state.bodies,
            &mut self.state.colliders,
            &mut self.state.impulse_joints,
            &mut self.state.multibody_joints,
            &mut self.state.soft_bodies,
            &mut self.state.ccd_solver,
            &(),
            &self.scratch.event_collector,
        );
        sanitize_dynamic_bodies_post_step_with_bodies(
            &mut self.state.bodies,
            &self.scratch.prev_dynamic_poses,
        );
        self.state.step_count = self.state.step_count.saturating_add(1);

        {
            let mut raw_guard = match self.scratch.event_collector.events.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            for raw in raw_guard.drain(..) {
                let Some(entity_1) = entity_from_slot_index(&self.collider_slot_to_entity, raw.h1)
                else {
                    continue;
                };
                let Some(entity_2) = entity_from_slot_index(&self.collider_slot_to_entity, raw.h2)
                else {
                    continue;
                };
                if entity_1 == entity_2 {
                    continue;
                }
                let kind = if raw.started {
                    CollisionEventKind::Started
                } else {
                    CollisionEventKind::Stopped
                };

                if raw.is_sensor {
                    let c1_is_sensor = self
                        .state
                        .colliders
                        .get(ColliderHandle::from_raw_parts(raw.h1.0, raw.h1.1))
                        .is_some_and(rapier3d::geometry::Collider::is_sensor);
                    let c2_is_sensor = self
                        .state
                        .colliders
                        .get(ColliderHandle::from_raw_parts(raw.h2.0, raw.h2.1))
                        .is_some_and(rapier3d::geometry::Collider::is_sensor);
                    let (sensor_entity, other_entity) =
                        canonicalize_sensor_pair(entity_1, c1_is_sensor, entity_2, c2_is_sensor);
                    out.sensors.push(SensorEvent {
                        sensor_entity,
                        other_entity,
                        kind,
                    });
                } else {
                    let (entity_a, entity_b) = canonicalize_entity_pair(entity_1, entity_2);
                    out.collisions.push(CollisionEvent {
                        entity_a,
                        entity_b,
                        kind,
                    });
                }
            }
        }

        out.collisions.sort_unstable();
        out.collisions.dedup();
        out.sensors.sort_unstable();
        out.sensors.dedup();

        collect_active_sensor_overlaps_into(
            &self.state.narrow_phase,
            &self.state.colliders,
            &self.collider_slot_to_entity,
            &mut self.scratch.active_overlaps,
        );
        self.state.trigger_tracker.advance_with_scratch(
            &self.scratch.active_overlaps,
            &mut self.scratch.trigger_current_pairs,
            &mut self.scratch.trigger_enter_pairs,
            &mut self.scratch.trigger_exit_pairs,
            &mut out.triggers,
        );
    }

    pub fn step_and_dispatch(&mut self, dt: f32, registry: &mut EventRegistry) {
        let mut step_events = std::mem::take(&mut self.scratch.step_events);
        self.step_into(dt, &mut step_events);
        Self::dispatch_events_ref(&step_events, registry);
        self.scratch.step_events = step_events;
    }

    pub fn sync_to_ecs(&self, world: &mut World, dirty: &mut DirtySet) {
        for (&bits, &handle) in &self.state.entity_to_body {
            let Some(entity) = Entity::from_bits(bits) else {
                continue;
            };
            let Some(body) = self.state.bodies.get(handle) else {
                continue;
            };
            if !body.is_dynamic() && !body.is_kinematic() {
                continue;
            }
            let pose = body.position();
            if let Ok(mut transform) = world.get_mut::<Transform>(entity) {
                let new_pos = from_rapier_vec(pose.translation);
                let new_rot = from_rapier_rot(pose.rotation);
                if transform.translation != new_pos || transform.rotation != new_rot {
                    transform.translation = new_pos;
                    transform.rotation = new_rot;
                    dirty.mark(DirtyDomain::Transform, entity);
                }
            }
            if let Ok(mut rb) = world.get_mut::<RigidBody>(entity) {
                rb.linear_velocity = from_rapier_vec(body.linvel());
                rb.angular_velocity = from_rapier_vec(body.angvel());
            }
        }
    }

    pub fn dispatch_events(events: StepEvents, registry: &mut EventRegistry) {
        Self::dispatch_events_ref(&events, registry);
    }

    pub fn dispatch_events_ref(events: &StepEvents, registry: &mut EventRegistry) {
        for &event in &events.collisions {
            registry.send(event);
        }
        for &event in &events.sensors {
            registry.send(event);
        }
        for &event in &events.triggers {
            registry.send(event);
        }
    }

    #[must_use]
    pub const fn queries(&self) -> SpatialQueryHelper<'_> {
        SpatialQueryHelper::new(self)
    }

    pub fn step_character_motor(
        &mut self,
        entity: Entity,
        config: &CharacterMotorConfig,
        state: &mut CharacterMotorState,
        input: CharacterMotorInput,
        dt: f32,
    ) -> Result<KccMoveResult, PhysicsError> {
        let dt = sanitize_dt(dt, self.state.integration_parameters.dt);
        let up = det_normalize_vec3(config.kcc.up).unwrap_or(Vec3::Y);

        if !state.horizontal_velocity.is_finite() {
            state.horizontal_velocity = Vec3::ZERO;
        }
        state.horizontal_velocity -= up * state.horizontal_velocity.dot(up);
        if !state.kcc.vertical_velocity.is_finite() {
            state.kcc.vertical_velocity = 0.0;
        }

        let raw_move = sanitize_finite_vec3(input.move_direction);
        let planar_input = raw_move - up * raw_move.dot(up);
        let input_len_sq = planar_input.length_squared();
        let clamped_input = if input_len_sq > 1.0 {
            planar_input / det_sqrt(input_len_sq)
        } else {
            planar_input
        };
        let max_speed = if config.max_speed.is_finite() && config.max_speed > 0.0 {
            config.max_speed
        } else {
            0.0
        };
        let target_horiz = clamped_input * max_speed;

        let has_move_input = input_len_sq > 1.0e-8;
        let accel_rate = match (state.kcc.grounded, has_move_input) {
            (true, true) => config.ground_acceleration,
            (true, false) => config.ground_deceleration,
            (false, true) => config.air_acceleration,
            (false, false) => config.air_deceleration,
        };
        let safe_accel = if accel_rate.is_finite() && accel_rate > 0.0 {
            accel_rate
        } else {
            0.0
        };
        let delta_v = target_horiz - state.horizontal_velocity;
        let delta_len_sq = delta_v.length_squared();
        let max_step = safe_accel * dt;
        if delta_len_sq <= max_step * max_step || max_step <= 0.0 {
            if max_step > 0.0 {
                state.horizontal_velocity = target_horiz;
            }
        } else {
            let delta_len = det_sqrt(delta_len_sq);
            state.horizontal_velocity += delta_v * (max_step / delta_len);
        }

        let jump_speed = if config.jump_speed.is_finite() && config.jump_speed > 0.0 {
            config.jump_speed
        } else {
            0.0
        };
        let effective_coyote = if state.kcc.grounded {
            config.kcc.coyote_ticks
        } else {
            state.kcc.coyote_ticks_remaining
        };
        let effective_buffer = if input.jump_pressed {
            config.kcc.jump_buffer_ticks
        } else {
            state.kcc.jump_buffer_ticks_remaining
        };
        let will_jump_now = jump_speed > 0.0 && effective_coyote > 0 && effective_buffer > 0;

        if will_jump_now {
            state.kcc.vertical_velocity = jump_speed;
        } else {
            if !state.kcc.grounded && !input.jump_held && state.kcc.vertical_velocity > 0.0 {
                let cut = if config.jump_cut_multiplier.is_finite() {
                    config.jump_cut_multiplier.clamp(0.0, 1.0)
                } else {
                    1.0
                };
                state.kcc.vertical_velocity *= cut;
            }

            let gravity = if config.gravity.is_finite() && config.gravity > 0.0 {
                config.gravity
            } else {
                0.0
            };
            let fall_mult = if config.fall_gravity_multiplier.is_finite()
                && config.fall_gravity_multiplier >= 1.0
            {
                config.fall_gravity_multiplier
            } else {
                1.0
            };
            let max_fall = if config.max_fall_speed.is_finite() && config.max_fall_speed > 0.0 {
                config.max_fall_speed
            } else {
                32.0
            };

            if state.kcc.grounded && !state.kcc.is_sliding_down_slope {
                state.kcc.vertical_velocity = -0.5;
            } else {
                let g = if state.kcc.vertical_velocity < 0.0 {
                    gravity * fall_mult
                } else {
                    gravity
                };
                state.kcc.vertical_velocity = (state.kcc.vertical_velocity - g * dt).max(-max_fall);
            }
        }

        let desired_translation =
            (state.horizontal_velocity + up * state.kcc.vertical_velocity) * dt;
        let result = self.move_character(
            entity,
            &config.kcc,
            &mut state.kcc,
            desired_translation,
            input.jump_pressed,
            dt,
        )?;

        if result.jumped && !will_jump_now && jump_speed > 0.0 {
            state.kcc.vertical_velocity = jump_speed;
        } else if result.grounded && !result.jumped && state.kcc.vertical_velocity < 0.0 {
            state.kcc.vertical_velocity = 0.0;
        }

        Ok(result)
    }

    pub fn move_character(
        &mut self,
        entity: Entity,
        config: &KccConfig,
        state: &mut KccState,
        desired_translation: Vec3,
        jump_pressed: bool,
        dt: f32,
    ) -> Result<KccMoveResult, PhysicsError> {
        self.move_character_with_callback(
            entity,
            config,
            state,
            desired_translation,
            jump_pressed,
            dt,
            |_| {},
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "KCC movement entry requires explicit entity, config, state, input, dt, and push callback"
    )]
    pub fn move_character_with_callback(
        &mut self,
        entity: Entity,
        config: &KccConfig,
        state: &mut KccState,
        desired_translation: Vec3,
        jump_pressed: bool,
        dt: f32,
        mut on_push_dynamic: impl FnMut(&KccCollision),
    ) -> Result<KccMoveResult, PhysicsError> {
        let bits = entity.to_bits().get();
        let body_handle = *self
            .state
            .entity_to_body
            .get(&bits)
            .ok_or(PhysicsError::EntityNotRegistered(entity))?;
        let collider_handle = *self
            .state
            .entity_to_collider
            .get(&bits)
            .ok_or(PhysicsError::EntityNotRegistered(entity))?;

        let character_shape = self
            .state
            .colliders
            .get(collider_handle)
            .ok_or(PhysicsError::EntityNotRegistered(entity))?
            .shared_shape()
            .clone();

        let mut current_pose = *self
            .state
            .bodies
            .get(body_handle)
            .ok_or(PhysicsError::EntityNotRegistered(entity))?
            .position();

        let desired_translation = sanitize_finite_vec3(desired_translation);
        let dt = sanitize_dt(dt, self.state.integration_parameters.dt);
        if !state.vertical_velocity.is_finite() {
            state.vertical_velocity = 0.0;
        }
        if let Some((prev_pos, prev_rot)) = state.last_support_pose
            && (!prev_pos.is_finite() || !prev_rot.is_finite())
        {
            state.last_support_pose = None;
        }

        let local_extents = character_shape.compute_local_aabb().extents();
        let approx_radius = (local_extents.x.min(local_extents.z) * 0.5).max(0.1);
        let max_substeps = usize::from(config.max_horizontal_substeps.max(1));
        let up = det_normalize_vec3(config.up).unwrap_or(Vec3::Y);
        let offset_abs = config.offset.resolve(local_extents.y);
        let support_probe_dist = offset_abs + 0.06;
        let (max_slope_climb_angle, min_slope_slide_angle) = config.sanitized_slope_angles();
        let min_walkable_cos = det_cos(max_slope_climb_angle).max(0.5);
        let min_slide_cos = det_cos(min_slope_slide_angle).clamp(0.05, min_walkable_cos);

        let was_grounded = state.grounded;
        let had_jump_buffer_this_tick = state.jump_buffer_ticks_remaining > 0 || jump_pressed;
        let mut jumped = state.tick_jump_window(config, jump_pressed);

        let mut total_effective = Vec3::ZERO;
        let mut platform_delta = Vec3::ZERO;
        let mut platform_yaw_delta = 0.0_f32;
        let mut substeps_executed: u8 = 0;

        if state.grounded
            && !jumped
            && let (Some(support_ent), Some((prev_pos, prev_rot))) =
                (state.support_entity(), state.last_support_pose)
            && let Some(curr_support) = self.body_transform(support_ent)
            && (curr_support.translation != prev_pos || curr_support.rotation != prev_rot)
        {
            let char_pos = from_rapier_vec(current_pose.translation);
            let (raw_delta, raw_yaw) = compute_platform_carry(
                char_pos,
                prev_pos,
                prev_rot,
                curr_support.translation,
                curr_support.rotation,
                up,
            );
            let (applied_delta, carry_steps) = self.sweep_platform_carry(
                config,
                &character_shape,
                &mut current_pose,
                raw_delta,
                dt,
                up,
                approx_radius,
                max_substeps,
                body_handle,
                collider_handle,
                support_ent,
            );
            total_effective += applied_delta;
            platform_delta += applied_delta;
            platform_yaw_delta += raw_yaw;
            substeps_executed = substeps_executed.max(carry_steps);
        }

        let suppress_snap = jumped || state.should_suppress_snap(desired_translation, up);
        let suppress_autostep = state.is_sliding_down_slope && !was_grounded && !jumped;
        let controller = config.to_rapier_controller_with_options(suppress_snap, suppress_autostep);
        let substeps = compute_substeps(desired_translation, up, approx_radius, max_substeps);
        substeps_executed = substeps_executed.max(substeps as u8);

        let sub_dt = dt / (substeps as f32);
        let mut sub_desired = desired_translation / (substeps as f32);
        let filter = QueryFilter::default()
            .exclude_rigid_body(body_handle)
            .exclude_collider(collider_handle)
            .exclude_sensors();

        let mut saved_kinematic_vels: Vec<(RigidBodyHandle, Pose, Vector, Vector)> = Vec::new();
        for &handle in self.state.entity_to_body.values() {
            if handle == body_handle {
                continue;
            }
            if let Some(body) = self.state.bodies.get_mut(handle)
                && body.body_type() == RapierBodyType::KinematicPositionBased
            {
                let linvel = body.linvel();
                let angvel = body.angvel();
                if linvel != Vector::ZERO || angvel != Vector::ZERO {
                    let next_pos = *body.next_position();
                    saved_kinematic_vels.push((handle, next_pos, linvel, angvel));
                    body.set_body_type(RapierBodyType::KinematicVelocityBased, false);
                    body.set_linvel(Vector::ZERO, false);
                    body.set_angvel(Vector::ZERO, false);
                }
            }
        }

        const CEILING_NORMAL_DOT_THRESHOLD: f32 = -0.5;
        let mut grounded = false;
        let mut is_sliding_down_slope = false;
        let mut hit_ceiling = false;
        let mut accumulated_wall_normals: Vec<Vec3> = Vec::new();
        let mut raw_collisions: Vec<CharacterCollision> = Vec::new();
        let mut public_collisions: Vec<KccCollision> = Vec::new();

        for _ in 0..substeps {
            let mut step_raw_collisions: Vec<CharacterCollision> = Vec::new();
            let movement = {
                let query_pipeline = self.state.broad_phase.as_query_pipeline(
                    self.state.narrow_phase.query_dispatcher(),
                    &self.state.bodies,
                    &self.state.colliders,
                    filter,
                );
                controller.move_shape(
                    sub_dt,
                    &query_pipeline,
                    character_shape.as_ref(),
                    &current_pose,
                    to_rapier_vec(sub_desired),
                    |collision| step_raw_collisions.push(collision),
                )
            };

            let mut step_trans = sanitize_finite_vec3(from_rapier_vec(movement.translation));
            let mut step_grounded = movement.grounded;
            let mut step_sliding = movement.is_sliding_down_slope;

            let hit_steep_slope = step_raw_collisions.iter().any(|c| {
                let cos_up = sanitize_finite_vec3(from_rapier_vec(c.hit.normal1)).dot(up);
                cos_up > 0.05 && cos_up < min_slide_cos
            });
            if !jumped
                && !step_grounded
                && hit_steep_slope
                && (step_sliding || state.is_sliding_down_slope)
                && sub_desired.dot(up) <= 0.0
                && step_trans.dot(up) > 0.01
            {
                let slide_only = config.to_rapier_slide_only_controller();
                let mut retry_collisions: Vec<CharacterCollision> = Vec::new();
                let retry = {
                    let query_pipeline = self.state.broad_phase.as_query_pipeline(
                        self.state.narrow_phase.query_dispatcher(),
                        &self.state.bodies,
                        &self.state.colliders,
                        filter,
                    );
                    slide_only.move_shape(
                        sub_dt,
                        &query_pipeline,
                        character_shape.as_ref(),
                        &current_pose,
                        to_rapier_vec(sub_desired),
                        |collision| retry_collisions.push(collision),
                    )
                };
                step_trans = sanitize_finite_vec3(from_rapier_vec(retry.translation));
                step_grounded = retry.grounded;
                step_sliding = true;
                step_raw_collisions = retry_collisions;
            }

            let horiz_desired = sub_desired - up * sub_desired.dot(up);
            let horiz_applied = step_trans - up * step_trans.dot(up);
            let floor_only_hits = !step_raw_collisions.is_empty()
                && step_raw_collisions.iter().all(|c| {
                    sanitize_finite_vec3(from_rapier_vec(c.hit.normal1)).dot(up) >= min_walkable_cos
                });
            if step_grounded
                && floor_only_hits
                && horiz_desired.length_squared() > 1.0e-8
                && horiz_applied.length_squared() <= horiz_desired.length_squared() * 0.01
            {
                let lift = (offset_abs * 0.15).clamp(0.001, 0.005);
                let query_pipeline = self.state.broad_phase.as_query_pipeline(
                    self.state.narrow_phase.query_dispatcher(),
                    &self.state.bodies,
                    &self.state.colliders,
                    filter,
                );
                let ceiling_blocked = query_pipeline
                    .cast_shape(
                        &current_pose,
                        to_rapier_vec(up),
                        character_shape.as_ref(),
                        ShapeCastOptions {
                            max_time_of_impact: lift + 1.0e-4,
                            target_distance: 0.0,
                            stop_at_penetration: true,
                            compute_impact_geometry_on_penetration: true,
                        },
                    )
                    .is_some();
                if !ceiling_blocked {
                    let mut lifted_pose = current_pose;
                    lifted_pose.translation += to_rapier_vec(up * lift);
                    let mut retry_collisions: Vec<CharacterCollision> = Vec::new();
                    let retry = controller.move_shape(
                        sub_dt,
                        &query_pipeline,
                        character_shape.as_ref(),
                        &lifted_pose,
                        to_rapier_vec(sub_desired),
                        |collision| retry_collisions.push(collision),
                    );
                    let retry_trans = sanitize_finite_vec3(from_rapier_vec(retry.translation));
                    let retry_horiz = retry_trans - up * retry_trans.dot(up);
                    if retry_horiz.length_squared() > horiz_applied.length_squared() {
                        step_trans = up * lift + retry_trans;
                        step_grounded = retry.grounded;
                        step_sliding = retry.is_sliding_down_slope;
                        step_raw_collisions = retry_collisions;
                    }
                }
            }

            let desired_up = sub_desired.dot(up);
            if desired_up > 1.0e-5
                && step_raw_collisions.iter().any(|c| {
                    sanitize_finite_vec3(from_rapier_vec(c.hit.normal1)).dot(up)
                        <= CEILING_NORMAL_DOT_THRESHOLD
                })
            {
                hit_ceiling = true;
                if state.vertical_velocity > 0.0 {
                    state.vertical_velocity = 0.0;
                }
                state.suppress_snap_ticks = 0;
                sub_desired -= up * desired_up;
            }

            for collision in &step_raw_collisions {
                let normal = sanitize_finite_vec3(from_rapier_vec(collision.hit.normal1));
                if normal.dot(up).abs() < min_walkable_cos {
                    let horiz = normal - up * normal.dot(up);
                    if let Some(h_normal) = det_normalize_vec3(horiz)
                        && accumulated_wall_normals.len() < 4
                        && accumulated_wall_normals
                            .iter()
                            .all(|existing| existing.dot(h_normal) < 0.85)
                    {
                        accumulated_wall_normals.push(h_normal);
                    }
                }
            }

            current_pose.translation += to_rapier_vec(step_trans);
            total_effective += step_trans;
            grounded = step_grounded;
            is_sliding_down_slope = step_sliding || (is_sliding_down_slope && !step_grounded);

            if config.slide
                && (step_raw_collisions.len() >= 2 || accumulated_wall_normals.len() >= 2)
            {
                let corner_delta = self.resolve_narrow_corner_residual(
                    config,
                    &character_shape,
                    &mut current_pose,
                    sub_desired,
                    step_trans,
                    sub_dt,
                    up,
                    min_walkable_cos,
                    filter,
                    &step_raw_collisions,
                    &accumulated_wall_normals,
                );
                total_effective += corner_delta;
            }

            for c in &step_raw_collisions {
                if let Some(hit_entity) = self.entity_from_collider_parts(c.handle.into_raw_parts())
                {
                    let is_dynamic = self
                        .state
                        .colliders
                        .get(c.handle)
                        .and_then(rapier3d::geometry::Collider::parent)
                        .and_then(|p| self.state.bodies.get(p))
                        .is_some_and(rapier3d::dynamics::RigidBody::is_dynamic);

                    let info = KccCollision {
                        hit_entity,
                        point: sanitize_finite_vec3(from_rapier_vec(c.hit.witness1)),
                        normal: sanitize_finite_vec3(from_rapier_vec(c.hit.normal1)),
                        is_dynamic,
                    };
                    if is_dynamic {
                        on_push_dynamic(&info);
                    }
                    public_collisions.push(info);
                }
            }
            raw_collisions.extend(step_raw_collisions);
        }

        if !jumped && (!grounded || is_sliding_down_slope) && desired_translation.dot(up) <= 0.0 {
            let (slide_delta, slid) = self.apply_steep_slope_slide(
                config,
                &character_shape,
                &mut current_pose,
                desired_translation,
                total_effective,
                dt,
                up,
                min_slide_cos,
                filter,
                &public_collisions,
            );
            total_effective += slide_delta;
            if slid {
                is_sliding_down_slope = true;
            }
        }

        for (handle, next_pos, linvel, angvel) in saved_kinematic_vels {
            if let Some(body) = self.state.bodies.get_mut(handle) {
                body.set_linvel(linvel, false);
                body.set_angvel(angvel, false);
                body.set_body_type(RapierBodyType::KinematicPositionBased, false);
                body.set_next_kinematic_position(next_pos);
            }
        }

        let mut probed_support: Option<Entity> = None;
        let mut probed_ground_normal: Option<Vec3> = None;
        if was_grounded && !jumped && !suppress_snap && !grounded && !is_sliding_down_slope {
            if let Some(snap_dist) = config.step_down_snap_distance(local_extents.y)
                && let Some((ent, normal, toi)) = self.probe_support_below(
                    &character_shape,
                    &current_pose,
                    up,
                    snap_dist + offset_abs,
                    filter,
                )
                && normal.dot(up) >= min_walkable_cos
            {
                let drop = (toi - offset_abs).max(0.0);
                if drop.is_finite() && drop <= snap_dist {
                    let snap_delta = -up * drop;
                    current_pose.translation += to_rapier_vec(snap_delta);
                    total_effective += snap_delta;
                    grounded = true;
                    probed_support = Some(ent);
                    probed_ground_normal = det_normalize_vec3(normal);
                }
            } else if desired_translation.length_squared() <= 1.0e-12
                && let Some((ent, normal, _)) = self.probe_support_below(
                    &character_shape,
                    &current_pose,
                    up,
                    support_probe_dist,
                    filter,
                )
                && normal.dot(up) >= min_walkable_cos
            {
                grounded = true;
                probed_support = Some(ent);
                probed_ground_normal = det_normalize_vec3(normal);
            }
        }

        if !jumped && !was_grounded && grounded && had_jump_buffer_this_tick {
            state.trigger_buffered_landing_jump(config);
            jumped = true;
            grounded = false;
        }

        let final_grounded = if jumped || state.suppress_snap_ticks > 0 {
            false
        } else {
            grounded
        };

        let support = if final_grounded {
            self.resolve_ground_support(
                &character_shape,
                &current_pose,
                up,
                local_extents.y * 0.5 + support_probe_dist,
                support_probe_dist,
                min_walkable_cos,
                filter,
                &public_collisions,
                probed_support,
            )
        } else {
            None
        };

        if final_grounded
            && !jumped
            && let Some(support_ent) = support
            && let (Some(curr_support), Some(next_support)) = (
                self.body_transform(support_ent),
                self.body_next_transform(support_ent),
            )
            && (next_support.translation != curr_support.translation
                || next_support.rotation != curr_support.rotation)
        {
            let char_pos = from_rapier_vec(current_pose.translation);
            let (raw_delta, raw_yaw) = compute_platform_carry(
                char_pos,
                curr_support.translation,
                curr_support.rotation,
                next_support.translation,
                next_support.rotation,
                up,
            );
            let (applied_delta, carry_steps) = self.sweep_platform_carry(
                config,
                &character_shape,
                &mut current_pose,
                raw_delta,
                dt,
                up,
                approx_radius,
                max_substeps,
                body_handle,
                collider_handle,
                support_ent,
            );
            total_effective += applied_delta;
            platform_delta += applied_delta;
            platform_yaw_delta += raw_yaw;
            substeps_executed = substeps_executed.max(carry_steps);
        }

        if platform_yaw_delta.abs() > 1.0e-7 {
            let yaw_quat = det_quat_from_axis_angle(up, platform_yaw_delta);
            let next_rot = det_normalize_quat(yaw_quat * from_rapier_rot(current_pose.rotation));
            current_pose.rotation = to_rapier_rot(next_rot);
        }

        if config.apply_impulses_to_dynamic_bodies && !raw_collisions.is_empty() {
            let mut query_pipeline_mut = self.state.broad_phase.as_query_pipeline_mut(
                self.state.narrow_phase.query_dispatcher(),
                &mut self.state.bodies,
                &mut self.state.colliders,
                filter,
            );
            let safe_mass = if config.character_mass.is_finite() {
                config.character_mass.max(1.0)
            } else {
                70.0
            };
            controller.solve_character_collision_impulses(
                dt,
                &mut query_pipeline_mut,
                character_shape.as_ref(),
                safe_mass,
                &raw_collisions,
            );
        }

        if let Some(body) = self.state.bodies.get_mut(body_handle) {
            body.set_next_kinematic_position(current_pose);
        }

        let surface = {
            let ground_normal = if final_grounded {
                let mut best_ground: Option<(f32, u64, Vec3)> = None;
                for c in &public_collisions {
                    let Some(n) = det_normalize_vec3(c.normal) else {
                        continue;
                    };
                    let cos_up = n.dot(up);
                    if cos_up >= min_walkable_cos {
                        let bits = c.hit_entity.to_bits().get();
                        let replace = match best_ground {
                            None => true,
                            Some((best_cos, best_bits, _)) => {
                                cos_up > best_cos + 1.0e-6
                                    || ((cos_up - best_cos).abs() <= 1.0e-6 && bits < best_bits)
                            }
                        };
                        if replace {
                            best_ground = Some((cos_up, bits, n));
                        }
                    }
                }
                best_ground
                    .map(|(_, _, n)| n)
                    .or(probed_ground_normal)
                    .or_else(|| {
                        self.probe_support_below(
                            &character_shape,
                            &current_pose,
                            up,
                            support_probe_dist,
                            filter,
                        )
                        .and_then(|(_, n, _)| det_normalize_vec3(n))
                        .filter(|n| n.dot(up) >= min_walkable_cos)
                    })
                    .or(Some(up))
            } else {
                None
            };
            let ground_slope_radians = ground_normal.map_or(0.0, |n| det_acos(n.dot(up)));

            let mut best_wall: Option<(f32, u64, Vec3)> = None;
            for c in &public_collisions {
                let Some(n) = det_normalize_vec3(c.normal) else {
                    continue;
                };
                let cos_up = n.dot(up);
                if cos_up.abs() < min_walkable_cos && cos_up > CEILING_NORMAL_DOT_THRESHOLD {
                    let abs_cos = cos_up.abs();
                    let bits = c.hit_entity.to_bits().get();
                    let replace = match best_wall {
                        None => true,
                        Some((best_abs, best_bits, _)) => {
                            abs_cos + 1.0e-6 < best_abs
                                || ((abs_cos - best_abs).abs() <= 1.0e-6 && bits < best_bits)
                        }
                    };
                    if replace {
                        best_wall = Some((abs_cos, bits, n));
                    }
                }
            }

            KccSurfaceTelemetry {
                ground_normal,
                ground_slope_radians,
                wall_normal: best_wall.map(|(_, _, n)| n),
                wall_entity_bits: best_wall.map(|(_, bits, _)| bits),
            }
        };

        state.grounded = final_grounded;
        state.is_sliding_down_slope = is_sliding_down_slope;
        state.hit_ceiling = hit_ceiling;
        if hit_ceiling && state.vertical_velocity > 0.0 {
            state.vertical_velocity = 0.0;
        }
        state.surface = surface;
        state.last_effective_translation = total_effective;
        state.last_platform_delta = platform_delta;
        state.last_platform_yaw_delta = platform_yaw_delta;
        state.set_support_entity(support);
        state.last_support_pose = support
            .and_then(|ent| self.body_next_transform(ent))
            .map(|t| (t.translation, t.rotation));

        state.finish_tick();

        Ok(KccMoveResult {
            effective_translation: total_effective,
            platform_delta,
            platform_yaw_delta,
            substeps_executed: substeps_executed.max(1),
            grounded: state.grounded,
            is_sliding_down_slope,
            jumped,
            hit_ceiling,
            surface,
            collisions: public_collisions,
        })
    }

    #[must_use]
    pub fn raycast(
        &self,
        origin: Vec3,
        direction: Vec3,
        max_distance: f32,
        solid: bool,
        filter: &QueryFilterConfig,
    ) -> Option<RaycastHit> {
        self.raycast_closest_deterministic(origin, direction, max_distance, solid, filter)
    }

    #[must_use]
    pub fn raycast_all(
        &self,
        origin: Vec3,
        direction: Vec3,
        max_distance: f32,
        solid: bool,
        filter: &QueryFilterConfig,
    ) -> Vec<RaycastHit> {
        let mut hits = Vec::new();
        self.raycast_all_into(origin, direction, max_distance, solid, filter, &mut hits);
        hits
    }

    pub fn raycast_all_into(
        &self,
        origin: Vec3,
        direction: Vec3,
        max_distance: f32,
        solid: bool,
        filter: &QueryFilterConfig,
        out: &mut Vec<RaycastHit>,
    ) {
        out.clear();
        let Some(dir) = det_normalize_vec3(direction) else {
            return;
        };
        if !origin.is_finite() || !max_distance.is_finite() || max_distance <= 0.0 {
            return;
        }
        let ray = Ray::new(to_rapier_vec(origin), to_rapier_vec(dir));
        let query_pipeline = self.state.broad_phase.as_query_pipeline(
            self.state.narrow_phase.query_dispatcher(),
            &self.state.bodies,
            &self.state.colliders,
            self.build_query_filter(filter),
        );
        for (handle, _, intersection) in query_pipeline.intersect_ray(ray, max_distance, solid) {
            if let Some(entity) = self.entity_from_collider_parts(handle.into_raw_parts()) {
                let distance = canonical_distance(intersection.time_of_impact);
                out.push(RaycastHit {
                    entity,
                    distance,
                    point: sanitize_finite_vec3(from_rapier_vec(ray.point_at(distance))),
                    normal: sanitize_finite_vec3(from_rapier_vec(intersection.normal)),
                });
            }
        }
        out.sort_unstable_by_key(|hit| deterministic_hit_key(hit.distance, hit.entity));
    }

    #[must_use]
    pub fn shapecast(
        &self,
        shape: &ColliderShape,
        origin: Vec3,
        rotation: Quat,
        velocity: Vec3,
        max_toi: f32,
        filter: &QueryFilterConfig,
    ) -> Option<ShapecastHit> {
        if !origin.is_finite()
            || !rotation.is_finite()
            || !velocity.is_finite()
            || !max_toi.is_finite()
            || max_toi <= 0.0
        {
            return None;
        }
        let pose = to_rapier_pose(&Transform {
            translation: origin,
            rotation,
            scale: Vec3::ONE,
        });
        let options = ShapeCastOptions {
            max_time_of_impact: max_toi,
            target_distance: 0.0,
            stop_at_penetration: true,
            compute_impact_geometry_on_penetration: true,
        };
        let query_pipeline = self.state.broad_phase.as_query_pipeline(
            self.state.narrow_phase.query_dispatcher(),
            &self.state.bodies,
            &self.state.colliders,
            self.build_query_filter(filter),
        );
        let (handle, hit) = with_raw_shape(shape, |raw_shape| {
            query_pipeline.cast_shape(&pose, to_rapier_vec(velocity), raw_shape, options)
        })??;
        let entity = self.entity_from_collider_parts(handle.into_raw_parts())?;
        Some(ShapecastHit {
            entity,
            distance: canonical_distance(hit.time_of_impact.clamp(0.0, max_toi)),
            witness_world: sanitize_finite_vec3(from_rapier_vec(hit.witness1)),
            witness_local: sanitize_finite_vec3(from_rapier_vec(hit.witness2)),
            normal: sanitize_finite_vec3(from_rapier_vec(hit.normal1)),
        })
    }

    #[must_use]
    pub fn sphere_cast(
        &self,
        origin: Vec3,
        direction: Vec3,
        max_distance: f32,
        radius: f32,
        filter: &QueryFilterConfig,
    ) -> Option<SphereCastHit> {
        let dir = det_normalize_vec3(direction)?;
        if !origin.is_finite()
            || !max_distance.is_finite()
            || max_distance <= 0.0
            || !radius.is_finite()
            || radius <= 0.0
        {
            return None;
        }
        let ball = Ball::new(radius);
        let pose = to_rapier_pose(&Transform {
            translation: origin,
            rotation: Quat::IDENTITY,
            scale: Vec3::ONE,
        });
        let options = ShapeCastOptions {
            max_time_of_impact: max_distance,
            target_distance: 0.0,
            stop_at_penetration: true,
            compute_impact_geometry_on_penetration: true,
        };
        let query_pipeline = self.state.broad_phase.as_query_pipeline(
            self.state.narrow_phase.query_dispatcher(),
            &self.state.bodies,
            &self.state.colliders,
            self.build_query_filter(filter),
        );
        let (handle, hit) = query_pipeline.cast_shape(&pose, to_rapier_vec(dir), &ball, options)?;
        let entity = self.entity_from_collider_parts(handle.into_raw_parts())?;
        Some(SphereCastHit {
            entity,
            distance: canonical_distance(hit.time_of_impact.clamp(0.0, max_distance)),
            point: sanitize_finite_vec3(from_rapier_vec(hit.witness1)),
            normal: sanitize_finite_vec3(from_rapier_vec(hit.normal1)),
        })
    }

    #[must_use]
    pub fn sphere_cast_query(&self, query: &SphereCastQuery) -> Option<SphereCastHit> {
        self.sphere_cast(
            query.origin,
            query.direction,
            query.max_distance,
            query.radius,
            &query.filter,
        )
    }

    #[must_use]
    pub fn camera_sphere_cast_distance(
        &self,
        origin: Vec3,
        direction: Vec3,
        max_distance: f32,
        probe_radius: f32,
        filter: &QueryFilterConfig,
    ) -> Option<f32> {
        self.sphere_cast(origin, direction, max_distance, probe_radius, filter)
            .map(|hit| hit.distance)
    }

    #[must_use]
    pub fn intersect_shape(
        &self,
        shape: &ColliderShape,
        position: Vec3,
        rotation: Quat,
        filter: &QueryFilterConfig,
    ) -> Vec<Entity> {
        let mut entities = Vec::new();
        self.intersect_shape_into(shape, position, rotation, filter, &mut entities);
        entities
    }

    pub fn intersect_shape_into(
        &self,
        shape: &ColliderShape,
        position: Vec3,
        rotation: Quat,
        filter: &QueryFilterConfig,
        out: &mut Vec<Entity>,
    ) {
        out.clear();
        if !position.is_finite() || !rotation.is_finite() {
            return;
        }
        let pose = to_rapier_pose(&Transform {
            translation: position,
            rotation,
            scale: Vec3::ONE,
        });
        let query_pipeline = self.state.broad_phase.as_query_pipeline(
            self.state.narrow_phase.query_dispatcher(),
            &self.state.bodies,
            &self.state.colliders,
            self.build_query_filter(filter),
        );
        let _ = with_raw_shape(shape, |raw_shape| {
            for (handle, _) in query_pipeline.intersect_shape(pose, raw_shape) {
                if let Some(entity) = self.entity_from_collider_parts(handle.into_raw_parts()) {
                    out.push(entity);
                }
            }
        });
        out.sort_unstable();
        out.dedup();
    }

    #[must_use]
    pub fn intersect_point(&self, point: Vec3, filter: &QueryFilterConfig) -> Vec<Entity> {
        let mut entities = Vec::new();
        self.intersect_point_into(point, filter, &mut entities);
        entities
    }

    pub fn intersect_point_into(
        &self,
        point: Vec3,
        filter: &QueryFilterConfig,
        out: &mut Vec<Entity>,
    ) {
        out.clear();
        if !point.is_finite() {
            return;
        }
        let query_pipeline = self.state.broad_phase.as_query_pipeline(
            self.state.narrow_phase.query_dispatcher(),
            &self.state.bodies,
            &self.state.colliders,
            self.build_query_filter(filter),
        );
        for (handle, _) in query_pipeline.intersect_point(to_rapier_vec(point)) {
            if let Some(entity) = self.entity_from_collider_parts(handle.into_raw_parts()) {
                out.push(entity);
            }
        }
        out.sort_unstable();
        out.dedup();
    }

    fn overlap_raw_shape_into(
        &self,
        shape: &dyn Shape,
        position: Vec3,
        rotation: Quat,
        filter: &QueryFilterConfig,
        out: &mut Vec<OverlapHit>,
    ) {
        out.clear();
        if !position.is_finite() || !rotation.is_finite() {
            return;
        }
        let pose = to_rapier_pose(&Transform {
            translation: position,
            rotation,
            scale: Vec3::ONE,
        });
        let query_pipeline = self.state.broad_phase.as_query_pipeline(
            self.state.narrow_phase.query_dispatcher(),
            &self.state.bodies,
            &self.state.colliders,
            self.build_query_filter(filter),
        );
        let query_center = to_rapier_vec(position);

        for (handle, collider) in query_pipeline.intersect_shape(pose, shape) {
            let Some(entity) = self.entity_from_collider_parts(handle.into_raw_parts()) else {
                continue;
            };
            let projection =
                collider
                    .shape()
                    .project_point(collider.position(), query_center, true);
            let closest_point = sanitize_finite_vec3(from_rapier_vec(projection.point));
            let distance = if projection.is_inside {
                0.0
            } else {
                canonical_distance(det_sqrt((closest_point - position).length_squared()))
            };
            out.push(OverlapHit {
                entity,
                distance,
                closest_point,
            });
        }

        out.sort_unstable_by_key(|hit| {
            (
                hit.entity.to_bits().get(),
                deterministic_hit_key(hit.distance, hit.entity),
            )
        });
        out.dedup_by_key(|hit| hit.entity);
        out.sort_unstable_by_key(|hit| deterministic_hit_key(hit.distance, hit.entity));
    }

    #[must_use]
    pub fn overlap_shape(
        &self,
        shape: &ColliderShape,
        position: Vec3,
        rotation: Quat,
        filter: &QueryFilterConfig,
    ) -> Vec<OverlapHit> {
        let mut hits = Vec::new();
        self.overlap_shape_into(shape, position, rotation, filter, &mut hits);
        hits
    }

    pub fn overlap_shape_into(
        &self,
        shape: &ColliderShape,
        position: Vec3,
        rotation: Quat,
        filter: &QueryFilterConfig,
        out: &mut Vec<OverlapHit>,
    ) {
        out.clear();
        if !position.is_finite() || !rotation.is_finite() {
            return;
        }
        let _ = with_raw_shape(shape, |raw_shape| {
            self.overlap_raw_shape_into(raw_shape, position, rotation, filter, out);
        });
    }

    #[must_use]
    pub fn overlap_sphere(
        &self,
        center: Vec3,
        radius: f32,
        filter: &QueryFilterConfig,
    ) -> Vec<OverlapHit> {
        let mut hits = Vec::new();
        self.overlap_sphere_into(center, radius, filter, &mut hits);
        hits
    }

    pub fn overlap_sphere_into(
        &self,
        center: Vec3,
        radius: f32,
        filter: &QueryFilterConfig,
        out: &mut Vec<OverlapHit>,
    ) {
        out.clear();
        if !center.is_finite() || !radius.is_finite() || radius <= 0.0 {
            return;
        }
        let raw = Ball::new(radius);
        self.overlap_raw_shape_into(&raw, center, Quat::IDENTITY, filter, out);
    }

    #[must_use]
    pub fn nearest_in_sphere(
        &self,
        center: Vec3,
        radius: f32,
        filter: &QueryFilterConfig,
    ) -> Option<OverlapHit> {
        if !center.is_finite() || !radius.is_finite() || radius <= 0.0 {
            return None;
        }
        let raw = Ball::new(radius);
        let pose = to_rapier_pose(&Transform {
            translation: center,
            rotation: Quat::IDENTITY,
            scale: Vec3::ONE,
        });
        let query_pipeline = self.state.broad_phase.as_query_pipeline(
            self.state.narrow_phase.query_dispatcher(),
            &self.state.bodies,
            &self.state.colliders,
            self.build_query_filter(filter),
        );
        let query_center = to_rapier_vec(center);
        let mut best: Option<((u32, u64), OverlapHit)> = None;

        for (handle, collider) in query_pipeline.intersect_shape(pose, &raw) {
            let Some(entity) = self.entity_from_collider_parts(handle.into_raw_parts()) else {
                continue;
            };
            let projection =
                collider
                    .shape()
                    .project_point(collider.position(), query_center, true);
            let closest_point = sanitize_finite_vec3(from_rapier_vec(projection.point));
            let distance = if projection.is_inside {
                0.0
            } else {
                canonical_distance(det_sqrt((closest_point - center).length_squared()))
            };
            let key = deterministic_hit_key(distance, entity);
            if best.as_ref().is_none_or(|(best_key, _)| key < *best_key) {
                best = Some((
                    key,
                    OverlapHit {
                        entity,
                        distance,
                        closest_point,
                    },
                ));
            }
        }

        best.map(|(_, hit)| hit)
    }

    #[must_use]
    pub fn overlap_capsule(
        &self,
        center: Vec3,
        rotation: Quat,
        half_height: f32,
        radius: f32,
        filter: &QueryFilterConfig,
    ) -> Vec<OverlapHit> {
        let mut hits = Vec::new();
        self.overlap_capsule_into(center, rotation, half_height, radius, filter, &mut hits);
        hits
    }

    pub fn overlap_capsule_into(
        &self,
        center: Vec3,
        rotation: Quat,
        half_height: f32,
        radius: f32,
        filter: &QueryFilterConfig,
        out: &mut Vec<OverlapHit>,
    ) {
        out.clear();
        if !center.is_finite()
            || !rotation.is_finite()
            || !half_height.is_finite()
            || half_height < 0.0
            || !radius.is_finite()
            || radius <= 0.0
        {
            return;
        }
        let raw = Capsule::new_y(half_height, radius);
        self.overlap_raw_shape_into(&raw, center, rotation, filter, out);
    }

    #[must_use]
    pub fn overlap_aabb(
        &self,
        min: Vec3,
        max: Vec3,
        filter: &QueryFilterConfig,
    ) -> Vec<OverlapHit> {
        let mut hits = Vec::new();
        self.overlap_aabb_into(min, max, filter, &mut hits);
        hits
    }

    pub fn overlap_aabb_into(
        &self,
        min: Vec3,
        max: Vec3,
        filter: &QueryFilterConfig,
        out: &mut Vec<OverlapHit>,
    ) {
        out.clear();
        let Some((center, half_extents)) = aabb_center_and_half_extents(min, max) else {
            return;
        };
        let raw = Cuboid::new(to_rapier_vec(half_extents));
        self.overlap_raw_shape_into(&raw, center, Quat::IDENTITY, filter, out);
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "raw shape sweep-all requires shape, pose, direction, max_distance, filter, and output buffer"
    )]
    fn sweep_raw_shape_all_into(
        &self,
        shape: &dyn Shape,
        origin: Vec3,
        rotation: Quat,
        direction: Vec3,
        max_distance: f32,
        filter: &QueryFilterConfig,
        out: &mut Vec<SweepHit>,
    ) {
        out.clear();
        let Some(dir) = det_normalize_vec3(direction) else {
            return;
        };
        if !origin.is_finite()
            || !rotation.is_finite()
            || !max_distance.is_finite()
            || max_distance <= 0.0
        {
            return;
        }
        let end_translation = origin + dir * max_distance;
        if !end_translation.is_finite() {
            return;
        }

        let start_pose = to_rapier_pose(&Transform {
            translation: origin,
            rotation,
            scale: Vec3::ONE,
        });
        let end_pose = to_rapier_pose(&Transform {
            translation: end_translation,
            rotation,
            scale: Vec3::ONE,
        });
        let swept_aabb = shape
            .compute_aabb(&start_pose)
            .merged(&shape.compute_aabb(&end_pose));
        if !aabb_is_finite(&swept_aabb) {
            return;
        }

        let broad_pipeline = self.state.broad_phase.as_query_pipeline(
            self.state.narrow_phase.query_dispatcher(),
            &self.state.bodies,
            &self.state.colliders,
            self.build_query_filter(filter),
        );
        let options = ShapeCastOptions {
            max_time_of_impact: max_distance,
            target_distance: 0.0,
            stop_at_penetration: true,
            compute_impact_geometry_on_penetration: true,
        };

        for (target_handle, _) in broad_pipeline.intersect_aabb_conservative(swept_aabb) {
            let Some(entity) = self.entity_from_collider_parts(target_handle.into_raw_parts())
            else {
                continue;
            };
            let predicate =
                |handle: ColliderHandle, _: &rapier3d::geometry::Collider| handle == target_handle;
            let target_pipeline = self.state.broad_phase.as_query_pipeline(
                self.state.narrow_phase.query_dispatcher(),
                &self.state.bodies,
                &self.state.colliders,
                QueryFilter::default().predicate(&predicate),
            );
            if let Some((_, hit)) =
                target_pipeline.cast_shape(&start_pose, to_rapier_vec(dir), shape, options)
            {
                let distance = canonical_distance(hit.time_of_impact.clamp(0.0, max_distance));
                let point = sanitize_finite_vec3(from_rapier_vec(hit.witness1));
                let normal = det_normalize_vec3(from_rapier_vec(hit.normal1)).unwrap_or(Vec3::ZERO);
                out.push(SweepHit {
                    entity,
                    distance,
                    point,
                    normal,
                });
            }
        }

        out.sort_unstable_by_key(|hit| {
            (
                hit.entity.to_bits().get(),
                deterministic_hit_key(hit.distance, hit.entity),
            )
        });
        out.dedup_by_key(|hit| hit.entity);
        out.sort_unstable_by_key(|hit| deterministic_hit_key(hit.distance, hit.entity));
    }

    #[must_use]
    pub fn sweep_shape_all(
        &self,
        shape: &ColliderShape,
        origin: Vec3,
        rotation: Quat,
        direction: Vec3,
        max_distance: f32,
        filter: &QueryFilterConfig,
    ) -> Vec<SweepHit> {
        let mut hits = Vec::new();
        self.sweep_shape_all_into(
            shape,
            origin,
            rotation,
            direction,
            max_distance,
            filter,
            &mut hits,
        );
        hits
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "shape sweep-all requires explicit shape, pose, direction, max_distance, filter, and output buffer"
    )]
    pub fn sweep_shape_all_into(
        &self,
        shape: &ColliderShape,
        origin: Vec3,
        rotation: Quat,
        direction: Vec3,
        max_distance: f32,
        filter: &QueryFilterConfig,
        out: &mut Vec<SweepHit>,
    ) {
        out.clear();
        let _ = with_raw_shape(shape, |raw_shape| {
            self.sweep_raw_shape_all_into(
                raw_shape,
                origin,
                rotation,
                direction,
                max_distance,
                filter,
                out,
            );
        });
    }

    fn sweep_raw_shape_closest(
        &self,
        shape: &dyn Shape,
        origin: Vec3,
        rotation: Quat,
        direction: Vec3,
        max_distance: f32,
        filter: &QueryFilterConfig,
    ) -> Option<SweepHit> {
        let dir = det_normalize_vec3(direction)?;
        if !origin.is_finite()
            || !rotation.is_finite()
            || !max_distance.is_finite()
            || max_distance <= 0.0
        {
            return None;
        }
        let end_translation = origin + dir * max_distance;
        if !end_translation.is_finite() {
            return None;
        }

        let start_pose = to_rapier_pose(&Transform {
            translation: origin,
            rotation,
            scale: Vec3::ONE,
        });
        let end_pose = to_rapier_pose(&Transform {
            translation: end_translation,
            rotation,
            scale: Vec3::ONE,
        });
        let swept_aabb = shape
            .compute_aabb(&start_pose)
            .merged(&shape.compute_aabb(&end_pose));
        if !aabb_is_finite(&swept_aabb) {
            return None;
        }

        let broad_pipeline = self.state.broad_phase.as_query_pipeline(
            self.state.narrow_phase.query_dispatcher(),
            &self.state.bodies,
            &self.state.colliders,
            self.build_query_filter(filter),
        );
        let options = ShapeCastOptions {
            max_time_of_impact: max_distance,
            target_distance: 0.0,
            stop_at_penetration: true,
            compute_impact_geometry_on_penetration: true,
        };
        let mut best: Option<((u32, u64), SweepHit)> = None;

        for (target_handle, _) in broad_pipeline.intersect_aabb_conservative(swept_aabb) {
            let Some(entity) = self.entity_from_collider_parts(target_handle.into_raw_parts())
            else {
                continue;
            };
            let predicate =
                |handle: ColliderHandle, _: &rapier3d::geometry::Collider| handle == target_handle;
            let target_pipeline = self.state.broad_phase.as_query_pipeline(
                self.state.narrow_phase.query_dispatcher(),
                &self.state.bodies,
                &self.state.colliders,
                QueryFilter::default().predicate(&predicate),
            );
            if let Some((_, hit)) =
                target_pipeline.cast_shape(&start_pose, to_rapier_vec(dir), shape, options)
            {
                let distance = canonical_distance(hit.time_of_impact.clamp(0.0, max_distance));
                let key = deterministic_hit_key(distance, entity);
                if best.as_ref().is_none_or(|(best_key, _)| key < *best_key) {
                    let point = sanitize_finite_vec3(from_rapier_vec(hit.witness1));
                    let normal =
                        det_normalize_vec3(from_rapier_vec(hit.normal1)).unwrap_or(Vec3::ZERO);
                    best = Some((
                        key,
                        SweepHit {
                            entity,
                            distance,
                            point,
                            normal,
                        },
                    ));
                }
            }
        }

        best.map(|(_, hit)| hit)
    }

    pub(crate) fn raycast_closest_deterministic(
        &self,
        origin: Vec3,
        direction: Vec3,
        max_distance: f32,
        solid: bool,
        filter: &QueryFilterConfig,
    ) -> Option<RaycastHit> {
        let dir = det_normalize_vec3(direction)?;
        if !origin.is_finite() || !max_distance.is_finite() || max_distance <= 0.0 {
            return None;
        }
        let ray = Ray::new(to_rapier_vec(origin), to_rapier_vec(dir));
        let query_pipeline = self.state.broad_phase.as_query_pipeline(
            self.state.narrow_phase.query_dispatcher(),
            &self.state.bodies,
            &self.state.colliders,
            self.build_query_filter(filter),
        );
        let mut best: Option<((u32, u64), RaycastHit)> = None;
        for (handle, _, intersection) in query_pipeline.intersect_ray(ray, max_distance, solid) {
            let Some(entity) = self.entity_from_collider_parts(handle.into_raw_parts()) else {
                continue;
            };
            let distance = canonical_distance(intersection.time_of_impact);
            let key = deterministic_hit_key(distance, entity);
            if best.as_ref().is_none_or(|(best_key, _)| key < *best_key) {
                best = Some((
                    key,
                    RaycastHit {
                        entity,
                        distance,
                        point: sanitize_finite_vec3(from_rapier_vec(ray.point_at(distance))),
                        normal: sanitize_finite_vec3(from_rapier_vec(intersection.normal)),
                    },
                ));
            }
        }
        best.map(|(_, hit)| hit)
    }

    #[must_use]
    pub fn sweep_shape(
        &self,
        shape: &ColliderShape,
        origin: Vec3,
        rotation: Quat,
        direction: Vec3,
        max_distance: f32,
        filter: &QueryFilterConfig,
    ) -> Option<SweepHit> {
        with_raw_shape(shape, |raw| {
            self.sweep_raw_shape_closest(raw, origin, rotation, direction, max_distance, filter)
        })?
    }

    #[must_use]
    pub fn sweep_sphere_all(
        &self,
        origin: Vec3,
        radius: f32,
        direction: Vec3,
        max_distance: f32,
        filter: &QueryFilterConfig,
    ) -> Vec<SweepHit> {
        let mut hits = Vec::new();
        self.sweep_sphere_all_into(origin, radius, direction, max_distance, filter, &mut hits);
        hits
    }

    pub fn sweep_sphere_all_into(
        &self,
        origin: Vec3,
        radius: f32,
        direction: Vec3,
        max_distance: f32,
        filter: &QueryFilterConfig,
        out: &mut Vec<SweepHit>,
    ) {
        out.clear();
        if !radius.is_finite() || radius <= 0.0 {
            return;
        }
        let raw = Ball::new(radius);
        self.sweep_raw_shape_all_into(
            &raw,
            origin,
            Quat::IDENTITY,
            direction,
            max_distance,
            filter,
            out,
        );
    }

    #[must_use]
    pub fn sweep_sphere(
        &self,
        origin: Vec3,
        radius: f32,
        direction: Vec3,
        max_distance: f32,
        filter: &QueryFilterConfig,
    ) -> Option<SweepHit> {
        if !radius.is_finite() || radius <= 0.0 {
            return None;
        }
        let raw = Ball::new(radius);
        self.sweep_raw_shape_closest(
            &raw,
            origin,
            Quat::IDENTITY,
            direction,
            max_distance,
            filter,
        )
    }

    #[must_use]
    #[expect(
        clippy::too_many_arguments,
        reason = "capsule sweep requires explicit origin, orientation, dimensions, direction, distance, and filter"
    )]
    pub fn sweep_capsule_all(
        &self,
        origin: Vec3,
        rotation: Quat,
        half_height: f32,
        radius: f32,
        direction: Vec3,
        max_distance: f32,
        filter: &QueryFilterConfig,
    ) -> Vec<SweepHit> {
        let mut hits = Vec::new();
        self.sweep_capsule_all_into(
            origin,
            rotation,
            half_height,
            radius,
            direction,
            max_distance,
            filter,
            &mut hits,
        );
        hits
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "capsule sweep requires explicit origin, orientation, dimensions, direction, distance, filter, and output buffer"
    )]
    pub fn sweep_capsule_all_into(
        &self,
        origin: Vec3,
        rotation: Quat,
        half_height: f32,
        radius: f32,
        direction: Vec3,
        max_distance: f32,
        filter: &QueryFilterConfig,
        out: &mut Vec<SweepHit>,
    ) {
        out.clear();
        if !half_height.is_finite() || half_height < 0.0 || !radius.is_finite() || radius <= 0.0 {
            return;
        }
        let raw = Capsule::new_y(half_height, radius);
        self.sweep_raw_shape_all_into(&raw, origin, rotation, direction, max_distance, filter, out);
    }

    #[must_use]
    #[expect(
        clippy::too_many_arguments,
        reason = "capsule sweep requires explicit origin, orientation, dimensions, direction, distance, and filter"
    )]
    pub fn sweep_capsule(
        &self,
        origin: Vec3,
        rotation: Quat,
        half_height: f32,
        radius: f32,
        direction: Vec3,
        max_distance: f32,
        filter: &QueryFilterConfig,
    ) -> Option<SweepHit> {
        if !half_height.is_finite() || half_height < 0.0 || !radius.is_finite() || radius <= 0.0 {
            return None;
        }
        let raw = Capsule::new_y(half_height, radius);
        self.sweep_raw_shape_closest(&raw, origin, rotation, direction, max_distance, filter)
    }

    #[must_use]
    pub fn sweep_aabb_all(
        &self,
        min: Vec3,
        max: Vec3,
        direction: Vec3,
        max_distance: f32,
        filter: &QueryFilterConfig,
    ) -> Vec<SweepHit> {
        let mut hits = Vec::new();
        self.sweep_aabb_all_into(min, max, direction, max_distance, filter, &mut hits);
        hits
    }

    pub fn sweep_aabb_all_into(
        &self,
        min: Vec3,
        max: Vec3,
        direction: Vec3,
        max_distance: f32,
        filter: &QueryFilterConfig,
        out: &mut Vec<SweepHit>,
    ) {
        out.clear();
        let Some((center, half_extents)) = aabb_center_and_half_extents(min, max) else {
            return;
        };
        let raw = Cuboid::new(to_rapier_vec(half_extents));
        self.sweep_raw_shape_all_into(
            &raw,
            center,
            Quat::IDENTITY,
            direction,
            max_distance,
            filter,
            out,
        );
    }

    #[must_use]
    pub fn sweep_aabb(
        &self,
        min: Vec3,
        max: Vec3,
        direction: Vec3,
        max_distance: f32,
        filter: &QueryFilterConfig,
    ) -> Option<SweepHit> {
        let (center, half_extents) = aabb_center_and_half_extents(min, max)?;
        let raw = Cuboid::new(to_rapier_vec(half_extents));
        self.sweep_raw_shape_closest(
            &raw,
            center,
            Quat::IDENTITY,
            direction,
            max_distance,
            filter,
        )
    }

    #[must_use]
    pub fn raycast_batch(&self, queries: &[BatchRaycastQuery]) -> Vec<BatchRaycastResult> {
        let mut results = Vec::with_capacity(queries.len());
        self.raycast_batch_into(queries, &mut results);
        results
    }

    pub fn raycast_batch_into(
        &self,
        queries: &[BatchRaycastQuery],
        out: &mut Vec<BatchRaycastResult>,
    ) {
        out.clear();
        if queries.is_empty() {
            return;
        }
        let sort_key = |idx: usize| {
            let q = &queries[idx];
            (
                q.query_id,
                canonical_vec3_bits(q.origin),
                canonical_vec3_bits(q.direction),
                canonical_f32_bits(q.max_distance),
                q.solid,
                query_filter_sort_key(&q.filter),
                idx,
            )
        };
        let mut push_query = |idx: usize| {
            let q = &queries[idx];
            let hit = self.raycast_closest_deterministic(
                q.origin,
                q.direction,
                q.max_distance,
                q.solid,
                &q.filter,
            );
            out.push(BatchRaycastResult {
                query_id: q.query_id,
                hit,
            });
        };

        if queries.windows(2).all(|w| w[0].query_id < w[1].query_id) {
            for idx in 0..queries.len() {
                push_query(idx);
            }
            return;
        }
        if queries.len() <= 64 {
            let mut stack_order = [0_usize; 64];
            let order = &mut stack_order[..queries.len()];
            for (slot, idx) in order.iter_mut().enumerate() {
                *idx = slot;
            }
            order.sort_unstable_by_key(|&idx| sort_key(idx));
            for &idx in order.iter() {
                push_query(idx);
            }
            return;
        }
        let mut order: Vec<usize> = (0..queries.len()).collect();
        order.sort_unstable_by_key(|&idx| sort_key(idx));
        for idx in order {
            push_query(idx);
        }
    }

    #[must_use]
    pub fn sweep_sphere_batch(&self, queries: &[BatchSphereSweepQuery]) -> Vec<BatchSweepResult> {
        let mut results = Vec::with_capacity(queries.len());
        self.sweep_sphere_batch_into(queries, &mut results);
        results
    }

    pub fn sweep_sphere_batch_into(
        &self,
        queries: &[BatchSphereSweepQuery],
        out: &mut Vec<BatchSweepResult>,
    ) {
        out.clear();
        if queries.is_empty() {
            return;
        }
        let sort_key = |idx: usize| {
            let q = &queries[idx];
            (
                q.query_id,
                canonical_vec3_bits(q.origin),
                canonical_f32_bits(q.radius),
                canonical_vec3_bits(q.direction),
                canonical_f32_bits(q.max_distance),
                query_filter_sort_key(&q.filter),
                idx,
            )
        };
        let mut push_query = |idx: usize| {
            let q = &queries[idx];
            let hit = self.sweep_sphere(q.origin, q.radius, q.direction, q.max_distance, &q.filter);
            out.push(BatchSweepResult {
                query_id: q.query_id,
                hit,
            });
        };

        if queries.windows(2).all(|w| w[0].query_id < w[1].query_id) {
            for idx in 0..queries.len() {
                push_query(idx);
            }
            return;
        }
        if queries.len() <= 64 {
            let mut stack_order = [0_usize; 64];
            let order = &mut stack_order[..queries.len()];
            for (slot, idx) in order.iter_mut().enumerate() {
                *idx = slot;
            }
            order.sort_unstable_by_key(|&idx| sort_key(idx));
            for &idx in order.iter() {
                push_query(idx);
            }
            return;
        }
        let mut order: Vec<usize> = (0..queries.len()).collect();
        order.sort_unstable_by_key(|&idx| sort_key(idx));
        for idx in order {
            push_query(idx);
        }
    }

    #[must_use]
    pub fn shapecast_batch(&self, queries: &[BatchShapecastQuery]) -> Vec<BatchSweepResult> {
        let mut results = Vec::with_capacity(queries.len());
        self.shapecast_batch_into(queries, &mut results);
        results
    }

    pub fn shapecast_batch_into(
        &self,
        queries: &[BatchShapecastQuery],
        out: &mut Vec<BatchSweepResult>,
    ) {
        out.clear();
        if queries.is_empty() {
            return;
        }
        let sort_key = |idx: usize| {
            let q = &queries[idx];
            (
                q.query_id,
                canonical_vec3_bits(q.origin),
                canonical_quat_bits(q.rotation),
                canonical_vec3_bits(q.direction),
                canonical_f32_bits(q.max_distance),
                query_filter_sort_key(&q.filter),
                idx,
            )
        };
        let mut push_query = |idx: usize| {
            let q = &queries[idx];
            let hit = self.sweep_shape(
                &q.shape,
                q.origin,
                q.rotation,
                q.direction,
                q.max_distance,
                &q.filter,
            );
            out.push(BatchSweepResult {
                query_id: q.query_id,
                hit,
            });
        };

        if queries.windows(2).all(|w| w[0].query_id < w[1].query_id) {
            for idx in 0..queries.len() {
                push_query(idx);
            }
            return;
        }
        if queries.len() <= 64 {
            let mut stack_order = [0_usize; 64];
            let order = &mut stack_order[..queries.len()];
            for (slot, idx) in order.iter_mut().enumerate() {
                *idx = slot;
            }
            order.sort_unstable_by_key(|&idx| sort_key(idx));
            for &idx in order.iter() {
                push_query(idx);
            }
            return;
        }
        let mut order: Vec<usize> = (0..queries.len()).collect();
        order.sort_unstable_by_key(|&idx| sort_key(idx));
        for idx in order {
            push_query(idx);
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "streaming surface probe requires origin, direction, radius, distance, up axis, filter, and predicate"
    )]
    fn probe_surface_streaming(
        &self,
        origin: Vec3,
        unit_dir: Vec3,
        probe_radius: f32,
        max_distance: f32,
        unit_up: Vec3,
        filter: &QueryFilterConfig,
        mut matches_normal: impl FnMut(f32) -> bool,
    ) -> Option<SurfaceProbeHit> {
        let mut best: Option<((u32, u64), SurfaceProbeHit)> = None;

        if probe_radius > 0.0 {
            let end_translation = origin + unit_dir * max_distance;
            if !end_translation.is_finite() {
                return None;
            }
            let ball = Ball::new(probe_radius);
            let start_pose = to_rapier_pose(&Transform {
                translation: origin,
                rotation: Quat::IDENTITY,
                scale: Vec3::ONE,
            });
            let end_pose = to_rapier_pose(&Transform {
                translation: end_translation,
                rotation: Quat::IDENTITY,
                scale: Vec3::ONE,
            });
            let swept_aabb = ball
                .compute_aabb(&start_pose)
                .merged(&ball.compute_aabb(&end_pose));
            if !aabb_is_finite(&swept_aabb) {
                return None;
            }

            let broad_pipeline = self.state.broad_phase.as_query_pipeline(
                self.state.narrow_phase.query_dispatcher(),
                &self.state.bodies,
                &self.state.colliders,
                self.build_query_filter(filter),
            );
            let options = ShapeCastOptions {
                max_time_of_impact: max_distance,
                target_distance: 0.0,
                stop_at_penetration: true,
                compute_impact_geometry_on_penetration: true,
            };

            for (target_handle, _) in broad_pipeline.intersect_aabb_conservative(swept_aabb) {
                let Some(entity) = self.entity_from_collider_parts(target_handle.into_raw_parts())
                else {
                    continue;
                };
                let predicate = |handle: ColliderHandle, _: &rapier3d::geometry::Collider| {
                    handle == target_handle
                };
                let target_pipeline = self.state.broad_phase.as_query_pipeline(
                    self.state.narrow_phase.query_dispatcher(),
                    &self.state.bodies,
                    &self.state.colliders,
                    QueryFilter::default().predicate(&predicate),
                );
                if let Some((_, hit)) =
                    target_pipeline.cast_shape(&start_pose, to_rapier_vec(unit_dir), &ball, options)
                {
                    let Some(normal) = det_normalize_vec3(from_rapier_vec(hit.normal1)) else {
                        continue;
                    };
                    let cos_up = normal.dot(unit_up);
                    if !matches_normal(cos_up) {
                        continue;
                    }
                    let distance = canonical_distance(hit.time_of_impact.clamp(0.0, max_distance));
                    let key = deterministic_hit_key(distance, entity);
                    if best.as_ref().is_none_or(|(best_key, _)| key < *best_key) {
                        let point = sanitize_finite_vec3(from_rapier_vec(hit.witness1));
                        best = Some((
                            key,
                            SurfaceProbeHit {
                                entity,
                                distance,
                                point,
                                normal,
                                slope_angle_radians: det_acos(cos_up),
                            },
                        ));
                    }
                }
            }
        } else {
            let ray = Ray::new(to_rapier_vec(origin), to_rapier_vec(unit_dir));
            let query_pipeline = self.state.broad_phase.as_query_pipeline(
                self.state.narrow_phase.query_dispatcher(),
                &self.state.bodies,
                &self.state.colliders,
                self.build_query_filter(filter),
            );
            for (handle, _, intersection) in query_pipeline.intersect_ray(ray, max_distance, true) {
                let Some(entity) = self.entity_from_collider_parts(handle.into_raw_parts()) else {
                    continue;
                };
                let Some(normal) =
                    det_normalize_vec3(sanitize_finite_vec3(from_rapier_vec(intersection.normal)))
                else {
                    continue;
                };
                let cos_up = normal.dot(unit_up);
                if !matches_normal(cos_up) {
                    continue;
                }
                let distance = canonical_distance(intersection.time_of_impact);
                let key = deterministic_hit_key(distance, entity);
                if best.as_ref().is_none_or(|(best_key, _)| key < *best_key) {
                    let point = sanitize_finite_vec3(from_rapier_vec(ray.point_at(distance)));
                    best = Some((
                        key,
                        SurfaceProbeHit {
                            entity,
                            distance,
                            point,
                            normal,
                            slope_angle_radians: det_acos(cos_up),
                        },
                    ));
                }
            }
        }

        best.map(|(_, hit)| hit)
    }

    #[must_use]
    pub fn probe_ground(
        &self,
        origin: Vec3,
        probe_radius: f32,
        max_distance: f32,
        up: Vec3,
        max_slope_angle: f32,
        filter: &QueryFilterConfig,
    ) -> Option<SurfaceProbeHit> {
        let unit_up = det_normalize_vec3(up)?;
        if !origin.is_finite()
            || !probe_radius.is_finite()
            || probe_radius < 0.0
            || !max_distance.is_finite()
            || max_distance <= 0.0
            || !max_slope_angle.is_finite()
        {
            return None;
        }
        let min_ground_cos = det_cos(max_slope_angle.clamp(0.0, std::f32::consts::FRAC_PI_2));
        self.probe_surface_streaming(
            origin,
            -unit_up,
            probe_radius,
            max_distance,
            unit_up,
            filter,
            |cos_up| cos_up >= min_ground_cos,
        )
    }

    #[must_use]
    #[expect(
        clippy::too_many_arguments,
        reason = "wall probe requires explicit origin, direction, radius, distance, up axis, min wall angle, and filter"
    )]
    pub fn probe_wall(
        &self,
        origin: Vec3,
        direction: Vec3,
        probe_radius: f32,
        max_distance: f32,
        up: Vec3,
        min_wall_angle: f32,
        filter: &QueryFilterConfig,
    ) -> Option<SurfaceProbeHit> {
        let unit_dir = det_normalize_vec3(direction)?;
        let unit_up = det_normalize_vec3(up)?;
        if !origin.is_finite()
            || !probe_radius.is_finite()
            || probe_radius < 0.0
            || !max_distance.is_finite()
            || max_distance <= 0.0
            || !min_wall_angle.is_finite()
        {
            return None;
        }
        let max_wall_abs_cos = det_cos(min_wall_angle.clamp(0.0, std::f32::consts::FRAC_PI_2));
        self.probe_surface_streaming(
            origin,
            unit_dir,
            probe_radius,
            max_distance,
            unit_up,
            filter,
            |cos_up| cos_up.abs() <= max_wall_abs_cos,
        )
    }

    pub fn to_snapshot_bytes(&self) -> Result<Vec<u8>, PhysicsError> {
        let mut bytes = Vec::new();
        self.to_snapshot_bytes_into(&mut bytes)?;
        Ok(bytes)
    }

    pub fn to_snapshot_bytes_into(&self, out: &mut Vec<u8>) -> Result<(), PhysicsError> {
        out.clear();
        rmp_serde::encode::write(out, &self.state)
            .map_err(|err| PhysicsError::SnapshotSerialize(err.to_string()))
    }

    pub fn from_snapshot_bytes(bytes: &[u8]) -> Result<Self, PhysicsError> {
        if bytes.is_empty() {
            return Err(PhysicsError::SnapshotDeserialize(
                "empty physics snapshot blob".to_owned(),
            ));
        }
        if bytes.len() > MAX_PHYSICS_SNAPSHOT_BYTES {
            return Err(PhysicsError::SnapshotDeserialize(format!(
                "physics snapshot exceeds max size ({} > {MAX_PHYSICS_SNAPSHOT_BYTES} bytes)",
                bytes.len()
            )));
        }
        let state: PhysicsWorldState = rmp_serde::from_slice(bytes)
            .map_err(|err| PhysicsError::SnapshotDeserialize(err.to_string()))?;
        validate_state_integrity(&state)?;
        let initial_config = PhysicsConfig {
            gravity: from_rapier_vec(state.gravity),
            fixed_dt: state.integration_parameters.dt,
            max_ccd_substeps: state.integration_parameters.max_ccd_substeps,
            num_solver_iterations: state.integration_parameters.num_solver_iterations,
        };
        let collider_slot_to_entity = build_slot_index(&state.collider_to_entity);
        let body_slot_to_entity = build_slot_index(&state.body_to_entity);
        Ok(Self {
            pipeline: PhysicsPipeline::new(),
            state,
            initial_config,
            pie_snapshot: None,
            collider_slot_to_entity,
            body_slot_to_entity,
            scratch: PhysicsScratch::default(),
        })
    }

    pub fn restore_from_snapshot_bytes(&mut self, bytes: &[u8]) -> Result<(), PhysicsError> {
        let restored = Self::from_snapshot_bytes(bytes)?;
        self.pipeline = restored.pipeline;
        self.state = restored.state;
        self.collider_slot_to_entity = restored.collider_slot_to_entity;
        self.body_slot_to_entity = restored.body_slot_to_entity;
        Ok(())
    }

    pub fn to_snapshot_with_kcc_bytes(&self, world: &World) -> Result<Vec<u8>, PhysicsError> {
        let mut kcc_states = BTreeMap::new();
        for entity in world.query_entities_sorted::<&KccState>() {
            if let Ok(state) = world.get::<KccState>(entity) {
                kcc_states.insert(entity.to_bits().get(), (*state).clone());
            }
        }
        let payload = FullPhysicsSnapshotRef {
            world: &self.state,
            kcc_states: &kcc_states,
        };
        rmp_serde::to_vec(&payload).map_err(|err| PhysicsError::SnapshotSerialize(err.to_string()))
    }

    pub fn restore_snapshot_with_kcc_bytes(
        &mut self,
        world: &mut World,
        dirty: &mut DirtySet,
        bytes: &[u8],
    ) -> Result<(), PhysicsError> {
        if bytes.is_empty() {
            return Err(PhysicsError::SnapshotDeserialize(
                "empty physics snapshot blob".to_owned(),
            ));
        }
        if bytes.len() > MAX_PHYSICS_SNAPSHOT_BYTES {
            return Err(PhysicsError::SnapshotDeserialize(format!(
                "physics snapshot exceeds max size ({} > {MAX_PHYSICS_SNAPSHOT_BYTES} bytes)",
                bytes.len()
            )));
        }
        let snapshot: FullPhysicsSnapshot = rmp_serde::from_slice(bytes)
            .map_err(|err| PhysicsError::SnapshotDeserialize(err.to_string()))?;
        validate_state_integrity(&snapshot.world)?;

        self.pipeline = PhysicsPipeline::new();
        self.state = snapshot.world;
        self.rebuild_slot_indices();

        for (bits, kcc_state) in snapshot.kcc_states {
            if let Some(entity) = Entity::from_bits(bits)
                && let Ok(mut world_state) = world.get_mut::<KccState>(entity)
            {
                *world_state = kcc_state;
            }
        }
        self.sync_to_ecs(world, dirty);
        Ok(())
    }

    pub fn clone_for_pie(&self) -> Result<Self, PhysicsError> {
        let bytes = self.to_snapshot_bytes()?;
        Self::from_snapshot_bytes(&bytes)
    }

    pub fn state_hash(&self) -> Result<[u8; 32], PhysicsError> {
        let mut hasher = blake3::Hasher::new();
        rmp_serde::encode::write(&mut hasher, &self.state)
            .map_err(|err| PhysicsError::SnapshotSerialize(err.to_string()))?;
        Ok(*hasher.finalize().as_bytes())
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "platform carry sweep requires explicit character pose, shape, delta, and support exclusion handles"
    )]
    fn sweep_platform_carry(
        &self,
        config: &KccConfig,
        character_shape: &SharedShape,
        current_pose: &mut Pose,
        carry_delta: Vec3,
        dt: f32,
        up: Vec3,
        approx_radius: f32,
        max_substeps: usize,
        body_handle: RigidBodyHandle,
        collider_handle: ColliderHandle,
        support_entity: Entity,
    ) -> (Vec3, u8) {
        if carry_delta.length_squared() <= 1.0e-12 {
            return (Vec3::ZERO, 0);
        }

        let support_bits = support_entity.to_bits().get();
        let support_body = self.state.entity_to_body.get(&support_bits).copied();
        let support_collider = self.state.entity_to_collider.get(&support_bits).copied();
        let predicate = |handle: ColliderHandle, collider: &rapier3d::geometry::Collider| -> bool {
            if handle == collider_handle || Some(handle) == support_collider {
                return false;
            }
            if let Some(parent) = collider.parent()
                && (parent == body_handle || Some(parent) == support_body)
            {
                return false;
            }
            true
        };
        let carry_filter = QueryFilter::default()
            .exclude_sensors()
            .predicate(&predicate);
        let carry_controller = config.to_rapier_controller(true);

        let substeps = compute_substeps(carry_delta, up, approx_radius, max_substeps);
        let sub_dt = dt / (substeps as f32);
        let sub_delta = carry_delta / (substeps as f32);
        let mut applied = Vec3::ZERO;

        for _ in 0..substeps {
            let query_pipeline = self.state.broad_phase.as_query_pipeline(
                self.state.narrow_phase.query_dispatcher(),
                &self.state.bodies,
                &self.state.colliders,
                carry_filter,
            );
            let movement = carry_controller.move_shape(
                sub_dt,
                &query_pipeline,
                character_shape.as_ref(),
                current_pose,
                to_rapier_vec(sub_delta),
                |_| {},
            );
            let step_applied = sanitize_finite_vec3(from_rapier_vec(movement.translation));
            current_pose.translation += to_rapier_vec(step_applied);
            applied += step_applied;
        }

        (applied, substeps as u8)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "narrow corner resolution requires pose, displacement, and collision context"
    )]
    fn resolve_narrow_corner_residual(
        &self,
        config: &KccConfig,
        character_shape: &SharedShape,
        current_pose: &mut Pose,
        sub_desired: Vec3,
        step_trans: Vec3,
        sub_dt: f32,
        up: Vec3,
        min_walkable_cos: f32,
        filter: QueryFilter<'_>,
        step_collisions: &[CharacterCollision],
        accumulated_wall_normals: &[Vec3],
    ) -> Vec3 {
        let mut wall_pair: Option<(Vec3, Vec3)> = None;
        let mut first_wall: Option<Vec3> = None;

        for collision in step_collisions {
            let normal = sanitize_finite_vec3(from_rapier_vec(collision.hit.normal1));
            if normal.dot(up).abs() >= min_walkable_cos {
                continue;
            }
            let horiz = normal - up * normal.dot(up);
            let Some(h_normal) = det_normalize_vec3(horiz) else {
                continue;
            };
            if let Some(n1) = first_wall {
                if n1.dot(h_normal) < 0.85 {
                    wall_pair = Some((n1, h_normal));
                    break;
                }
            } else {
                first_wall = Some(h_normal);
            }
        }

        if wall_pair.is_none() {
            for &h_normal in accumulated_wall_normals {
                if let Some(n1) = first_wall {
                    if n1.dot(h_normal) < 0.85 {
                        wall_pair = Some((n1, h_normal));
                        break;
                    }
                } else {
                    first_wall = Some(h_normal);
                }
            }
        }

        let Some((n1, n2)) = wall_pair else {
            return Vec3::ZERO;
        };

        let desired_horiz = sub_desired - up * sub_desired.dot(up);
        let applied_horiz = step_trans - up * step_trans.dot(up);
        let remaining_horiz = desired_horiz - applied_horiz;
        if remaining_horiz.length_squared() <= 1.0e-8 {
            return Vec3::ZERO;
        }

        let slide_vec = compute_corner_slide_vector(remaining_horiz, n1, n2);
        if !slide_vec.is_finite() || slide_vec.length_squared() <= 1.0e-8 {
            return Vec3::ZERO;
        }

        let slide_controller = config.to_rapier_slide_only_controller();
        let query_pipeline = self.state.broad_phase.as_query_pipeline(
            self.state.narrow_phase.query_dispatcher(),
            &self.state.bodies,
            &self.state.colliders,
            filter,
        );
        let movement = slide_controller.move_shape(
            sub_dt,
            &query_pipeline,
            character_shape.as_ref(),
            current_pose,
            to_rapier_vec(slide_vec),
            |_| {},
        );
        let delta = sanitize_finite_vec3(from_rapier_vec(movement.translation));
        current_pose.translation += to_rapier_vec(delta);
        delta
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "steep slope slide pass requires character pose, displacement, and collisions"
    )]
    fn apply_steep_slope_slide(
        &self,
        config: &KccConfig,
        character_shape: &SharedShape,
        current_pose: &mut Pose,
        desired_translation: Vec3,
        total_effective: Vec3,
        dt: f32,
        up: Vec3,
        min_slide_cos: f32,
        filter: QueryFilter<'_>,
        collisions: &[KccCollision],
    ) -> (Vec3, bool) {
        let mut steepest_normal: Option<(Vec3, f32)> = None;
        for col in collisions {
            let cos_angle = col.normal.dot(up);
            if cos_angle > 0.05 && cos_angle < min_slide_cos {
                match steepest_normal {
                    Some((_, best_cos)) if cos_angle >= best_cos => {}
                    _ => steepest_normal = Some((col.normal, cos_angle)),
                }
            }
        }

        let Some((slope_normal, cos_angle)) = steepest_normal else {
            return (Vec3::ZERO, false);
        };

        let Some(down_tangent) = det_normalize_vec3(-up + slope_normal * cos_angle) else {
            return (Vec3::ZERO, false);
        };

        let desired_down = (-desired_translation.dot(up)).max(0.0);
        if desired_down <= 1.0e-5 {
            return (Vec3::ZERO, true);
        }

        let sin_angle = det_sqrt((1.0 - cos_angle * cos_angle).max(0.0));
        let expected_slide = desired_down * sin_angle;
        let actual_slide = total_effective.dot(down_tangent).max(0.0);
        if actual_slide >= expected_slide * 0.5 {
            return (Vec3::ZERO, true);
        }

        let extra_slide = down_tangent * (expected_slide - actual_slide);
        if !extra_slide.is_finite() || extra_slide.length_squared() <= 1.0e-8 {
            return (Vec3::ZERO, true);
        }

        let slide_controller = config.to_rapier_slide_only_controller();
        let query_pipeline = self.state.broad_phase.as_query_pipeline(
            self.state.narrow_phase.query_dispatcher(),
            &self.state.bodies,
            &self.state.colliders,
            filter,
        );
        let movement = slide_controller.move_shape(
            dt,
            &query_pipeline,
            character_shape.as_ref(),
            current_pose,
            to_rapier_vec(extra_slide),
            |_| {},
        );
        let delta = sanitize_finite_vec3(from_rapier_vec(movement.translation));
        current_pose.translation += to_rapier_vec(delta);
        (delta, true)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "authoritative support resolution requires pose, collisions, and probe fallback"
    )]
    fn resolve_ground_support(
        &self,
        character_shape: &SharedShape,
        current_pose: &Pose,
        up: Vec3,
        center_ray_dist: f32,
        support_probe_dist: f32,
        min_walkable_cos: f32,
        filter: QueryFilter<'_>,
        public_collisions: &[KccCollision],
        probed_support: Option<Entity>,
    ) -> Option<Entity> {
        let mut first_walkable: Option<Entity> = None;
        let mut last_walkable: Option<Entity> = None;
        let mut has_multiple_walkables = false;

        for col in public_collisions {
            if col.normal.dot(up) >= min_walkable_cos {
                if let Some(first) = first_walkable {
                    if first != col.hit_entity {
                        has_multiple_walkables = true;
                    }
                } else {
                    first_walkable = Some(col.hit_entity);
                }
                last_walkable = Some(col.hit_entity);
            }
        }

        if let Some((ent, normal)) =
            self.probe_center_ray_below(current_pose, up, center_ray_dist, filter)
            && normal.dot(up) >= min_walkable_cos
        {
            return Some(ent);
        }

        if let Some(single) = first_walkable
            && !has_multiple_walkables
        {
            return Some(single);
        }

        if let Some(ent) = probed_support {
            return Some(ent);
        }

        self.probe_support_below(
            character_shape,
            current_pose,
            up,
            support_probe_dist,
            filter,
        )
        .filter(|(_, normal, _)| normal.dot(up) >= min_walkable_cos)
        .map(|(ent, _, _)| ent)
        .or(last_walkable)
    }

    fn probe_center_ray_below(
        &self,
        current_pose: &Pose,
        up: Vec3,
        max_distance: f32,
        filter: QueryFilter<'_>,
    ) -> Option<(Entity, Vec3)> {
        if !max_distance.is_finite() || max_distance <= 0.0 {
            return None;
        }
        let ray = Ray::new(current_pose.translation, to_rapier_vec(-up));
        let query_pipeline = self.state.broad_phase.as_query_pipeline(
            self.state.narrow_phase.query_dispatcher(),
            &self.state.bodies,
            &self.state.colliders,
            filter,
        );
        let (handle, intersection) =
            query_pipeline.cast_ray_and_get_normal(&ray, max_distance, true)?;
        let entity = self.entity_from_collider_parts(handle.into_raw_parts())?;
        let normal = sanitize_finite_vec3(from_rapier_vec(intersection.normal));
        Some((entity, normal))
    }

    fn probe_support_below(
        &self,
        character_shape: &SharedShape,
        current_pose: &Pose,
        up: Vec3,
        probe_distance: f32,
        filter: QueryFilter<'_>,
    ) -> Option<(Entity, Vec3, f32)> {
        if !probe_distance.is_finite() || probe_distance <= 0.0 {
            return None;
        }
        let options = ShapeCastOptions {
            max_time_of_impact: probe_distance,
            target_distance: 0.0,
            stop_at_penetration: true,
            compute_impact_geometry_on_penetration: true,
        };
        let query_pipeline = self.state.broad_phase.as_query_pipeline(
            self.state.narrow_phase.query_dispatcher(),
            &self.state.bodies,
            &self.state.colliders,
            filter,
        );
        let (handle, hit) = query_pipeline.cast_shape(
            current_pose,
            to_rapier_vec(-up),
            character_shape.as_ref(),
            options,
        )?;
        let entity = self.entity_from_collider_parts(handle.into_raw_parts())?;
        let normal = sanitize_finite_vec3(from_rapier_vec(hit.normal1));
        Some((entity, normal, hit.time_of_impact))
    }

    fn register_body_mapping(&mut self, bits: u64, handle: RigidBodyHandle) {
        let parts = handle.into_raw_parts();
        self.state.entity_to_body.insert(bits, handle);
        self.state.body_to_entity.insert(parts, bits);
        set_slot_index(&mut self.body_slot_to_entity, parts, bits);
    }

    fn register_collider_mapping(&mut self, bits: u64, handle: ColliderHandle) {
        let parts = handle.into_raw_parts();
        self.state.entity_to_collider.insert(bits, handle);
        self.state.collider_to_entity.insert(parts, bits);
        set_slot_index(&mut self.collider_slot_to_entity, parts, bits);
    }

    fn rebuild_slot_indices(&mut self) {
        self.collider_slot_to_entity = build_slot_index(&self.state.collider_to_entity);
        self.body_slot_to_entity = build_slot_index(&self.state.body_to_entity);
    }

    fn collect_neighbor_dynamic_bodies_into(
        &self,
        target_collider: ColliderHandle,
        out: &mut Vec<(u64, RigidBodyHandle)>,
    ) {
        out.clear();
        for pair in self.state.narrow_phase.contact_pairs_with(target_collider) {
            let other_col = if pair.collider1 == target_collider {
                pair.collider2
            } else {
                pair.collider1
            };
            if let Some(other_collider) = self.state.colliders.get(other_col)
                && let Some(other_body_handle) = other_collider.parent()
                && let Some(other_body) = self.state.bodies.get(other_body_handle)
                && other_body.is_dynamic()
                && let Some(other_bits) = bits_from_slot_index(
                    &self.body_slot_to_entity,
                    other_body_handle.into_raw_parts(),
                )
            {
                out.push((other_bits, other_body_handle));
            }
        }
        out.sort_unstable_by_key(|&(bits, _)| bits);
        out.dedup_by_key(|&mut (bits, _)| bits);
    }

    fn wake_body_and_neighbor_pairs(
        &mut self,
        parent: Option<RigidBodyHandle>,
        neighbors: &[(u64, RigidBodyHandle)],
    ) {
        if let Some(parent_handle) = parent
            && self
                .state
                .bodies
                .get(parent_handle)
                .is_some_and(rapier3d::dynamics::RigidBody::is_dynamic)
        {
            self.state
                .islands
                .wake_up(&mut self.state.bodies, parent_handle, true);
        }
        for &(_, neighbor_handle) in neighbors {
            if self.state.bodies.get(neighbor_handle).is_some() {
                self.state
                    .islands
                    .wake_up(&mut self.state.bodies, neighbor_handle, true);
            }
        }
    }

    fn remove_body_by_bits(&mut self, bits: u64) {
        let mut neighbors = std::mem::take(&mut self.scratch.neighbor_bodies);
        neighbors.clear();
        if let Some(col) = self.state.entity_to_collider.get(&bits).copied() {
            self.collect_neighbor_dynamic_bodies_into(col, &mut neighbors);
        }

        if let Some(collider_handle) = self.state.entity_to_collider.remove(&bits) {
            let parts = collider_handle.into_raw_parts();
            self.state.collider_to_entity.remove(&parts);
            clear_slot_index(&mut self.collider_slot_to_entity, parts);
        }
        if let Some(handle) = self.state.entity_to_body.remove(&bits) {
            let parts = handle.into_raw_parts();
            self.state.body_to_entity.remove(&parts);
            clear_slot_index(&mut self.body_slot_to_entity, parts);
            self.state.bodies.remove(
                handle,
                &mut self.state.islands,
                &mut self.state.colliders,
                &mut self.state.impulse_joints,
                &mut self.state.multibody_joints,
                &mut self.state.soft_bodies,
                true,
            );
        }
        self.wake_body_and_neighbor_pairs(None, &neighbors);
        neighbors.clear();
        self.scratch.neighbor_bodies = neighbors;
    }

    fn remove_collider_by_bits(&mut self, bits: u64) {
        if let Some(handle) = self.state.entity_to_collider.remove(&bits) {
            let mut neighbors = std::mem::take(&mut self.scratch.neighbor_bodies);
            self.collect_neighbor_dynamic_bodies_into(handle, &mut neighbors);
            let parts = handle.into_raw_parts();
            self.state.collider_to_entity.remove(&parts);
            clear_slot_index(&mut self.collider_slot_to_entity, parts);
            self.state.colliders.remove(
                handle,
                &mut self.state.islands,
                &mut self.state.bodies,
                &mut self.state.soft_bodies,
                true,
            );
            self.wake_body_and_neighbor_pairs(None, &neighbors);
            neighbors.clear();
            self.scratch.neighbor_bodies = neighbors;
        }
    }

    #[inline]
    fn entity_from_collider_parts(&self, parts: (u32, u32)) -> Option<Entity> {
        entity_from_slot_index(&self.collider_slot_to_entity, parts)
    }

    fn build_query_filter(&self, cfg: &QueryFilterConfig) -> QueryFilter<'_> {
        let mut filter = QueryFilter::default();
        if cfg.exclude_dynamic {
            filter.flags |= QueryFilterFlags::EXCLUDE_DYNAMIC;
        }
        if cfg.exclude_fixed {
            filter.flags |= QueryFilterFlags::EXCLUDE_FIXED;
        }
        if cfg.exclude_kinematic {
            filter.flags |= QueryFilterFlags::EXCLUDE_KINEMATIC;
        }
        if cfg.exclude_sensors {
            filter.flags |= QueryFilterFlags::EXCLUDE_SENSORS;
        }
        if let Some(groups) = cfg.collision_groups {
            filter = filter.groups(to_rapier_groups(groups));
        }
        if let Some(entity) = cfg.exclude_entity {
            let bits = entity.to_bits().get();
            if let Some(&body_handle) = self.state.entity_to_body.get(&bits) {
                filter = filter.exclude_rigid_body(body_handle);
            }
            if let Some(&collider_handle) = self.state.entity_to_collider.get(&bits) {
                filter = filter.exclude_collider(collider_handle);
            }
        }
        filter
    }
}

impl PieParticipant for PhysicsWorld {
    fn participant_name(&self) -> &'static str {
        "physics"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = self.to_snapshot_bytes().ok();
    }

    fn reset_pie_state(&mut self) {
        self.pipeline = PhysicsPipeline::new();
        self.state = PhysicsWorldState::from_config(&self.initial_config);
        self.collider_slot_to_entity.clear();
        self.body_slot_to_entity.clear();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(bytes) = self.pie_snapshot.take() {
            let _ = self.restore_from_snapshot_bytes(&bytes);
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self).unwrap_or([0; 32])
    }
}

#[inline]
fn set_slot_index(slots: &mut Vec<(u32, u64)>, (index, generation): (u32, u32), bits: u64) {
    let idx = index as usize;
    if idx >= slots.len() {
        slots.resize(idx + 1, (u32::MAX, 0));
    }
    slots[idx] = (generation, bits);
}

#[inline]
fn clear_slot_index(slots: &mut [(u32, u64)], (index, generation): (u32, u32)) {
    if let Some(slot) = slots.get_mut(index as usize)
        && slot.0 == generation
    {
        *slot = (u32::MAX, 0);
    }
}

fn build_slot_index(map: &BTreeMap<(u32, u32), u64>) -> Vec<(u32, u64)> {
    let mut slots = Vec::new();
    for (&parts, &bits) in map {
        set_slot_index(&mut slots, parts, bits);
    }
    slots
}

#[inline]
fn bits_from_slot_index(slots: &[(u32, u64)], (index, generation): (u32, u32)) -> Option<u64> {
    let &(slot_gen, bits) = slots.get(index as usize)?;
    (slot_gen == generation && bits != 0).then_some(bits)
}

#[inline]
fn entity_from_slot_index(slots: &[(u32, u64)], parts: (u32, u32)) -> Option<Entity> {
    Entity::from_bits(bits_from_slot_index(slots, parts)?)
}

fn collect_active_sensor_overlaps_into(
    narrow_phase: &NarrowPhase,
    colliders: &ColliderSet,
    collider_slots: &[(u32, u64)],
    out: &mut Vec<ActiveSensorOverlap>,
) {
    out.clear();
    for (h1, h2, intersecting) in narrow_phase.intersection_pairs() {
        if !intersecting {
            continue;
        }
        let Some(entity_1) = entity_from_slot_index(collider_slots, h1.into_raw_parts()) else {
            continue;
        };
        let Some(entity_2) = entity_from_slot_index(collider_slots, h2.into_raw_parts()) else {
            continue;
        };
        if entity_1 == entity_2 {
            continue;
        }
        let c1_is_sensor = colliders
            .get(h1)
            .is_some_and(rapier3d::geometry::Collider::is_sensor);
        let c2_is_sensor = colliders
            .get(h2)
            .is_some_and(rapier3d::geometry::Collider::is_sensor);
        let (sensor_entity, other_entity) =
            canonicalize_sensor_pair(entity_1, c1_is_sensor, entity_2, c2_is_sensor);
        out.push(ActiveSensorOverlap {
            sensor_entity,
            other_entity,
        });
    }
    out.sort_unstable();
    out.dedup();
}

fn sanitize_dynamic_bodies_post_step_with_bodies(
    bodies: &mut RigidBodySet,
    prev_poses: &[(RigidBodyHandle, Pose)],
) {
    for &(handle, prev_pose) in prev_poses {
        let Some(body) = bodies.get_mut(handle) else {
            continue;
        };
        if !body.is_dynamic() {
            continue;
        }
        let pos = body.position();
        let trans = from_rapier_vec(pos.translation);
        let rot = from_rapier_rot(pos.rotation);
        if !trans.is_finite() || !rot.is_finite() {
            let fallback_trans = sanitize_finite_vec3(from_rapier_vec(prev_pose.translation));
            let fallback_rot = det_normalize_quat(from_rapier_rot(prev_pose.rotation));
            body.set_position(
                Pose::from_parts(to_rapier_vec(fallback_trans), to_rapier_rot(fallback_rot)),
                false,
            );
            body.set_linvel(Vector::ZERO, false);
            body.set_angvel(Vector::ZERO, false);
            continue;
        }
        clamp_body_velocities(body);
    }
}

fn validate_state_integrity(state: &PhysicsWorldState) -> Result<(), PhysicsError> {
    if !state.gravity.x.is_finite() || !state.gravity.y.is_finite() || !state.gravity.z.is_finite()
    {
        return Err(PhysicsError::SnapshotDeserialize(
            "non-finite gravity vector in physics snapshot".to_owned(),
        ));
    }
    if !state.integration_parameters.dt.is_finite() || state.integration_parameters.dt <= 0.0 {
        return Err(PhysicsError::SnapshotDeserialize(
            "invalid integration dt in physics snapshot".to_owned(),
        ));
    }
    if state.integration_parameters.max_ccd_substeps == 0
        || state.integration_parameters.num_solver_iterations == 0
    {
        return Err(PhysicsError::SnapshotDeserialize(
            "invalid solver parameters in physics snapshot".to_owned(),
        ));
    }
    if state.entity_to_body.len() != state.body_to_entity.len() {
        return Err(PhysicsError::SnapshotDeserialize(
            "mismatched entity_to_body and body_to_entity table sizes".to_owned(),
        ));
    }
    for (&bits, &handle) in &state.entity_to_body {
        if state.bodies.get(handle).is_none()
            || state.body_to_entity.get(&handle.into_raw_parts()) != Some(&bits)
        {
            return Err(PhysicsError::SnapshotDeserialize(
                "dangling or inconsistent rigid body handle in snapshot".to_owned(),
            ));
        }
    }
    if state.entity_to_collider.len() != state.collider_to_entity.len() {
        return Err(PhysicsError::SnapshotDeserialize(
            "mismatched entity_to_collider and collider_to_entity table sizes".to_owned(),
        ));
    }
    for (&bits, &handle) in &state.entity_to_collider {
        if state.colliders.get(handle).is_none()
            || state.collider_to_entity.get(&handle.into_raw_parts()) != Some(&bits)
        {
            return Err(PhysicsError::SnapshotDeserialize(
                "dangling or inconsistent collider handle in snapshot".to_owned(),
            ));
        }
    }
    Ok(())
}

#[inline]
fn canonical_distance(distance: f32) -> f32 {
    if !distance.is_finite() || distance <= 0.0 {
        0.0
    } else {
        distance
    }
}

#[inline]
fn deterministic_hit_key(distance: f32, entity: Entity) -> (u32, u64) {
    (
        canonical_distance(distance).to_bits(),
        entity.to_bits().get(),
    )
}

fn aabb_center_and_half_extents(min: Vec3, max: Vec3) -> Option<(Vec3, Vec3)> {
    if !min.is_finite() || !max.is_finite() {
        return None;
    }
    if min.x > max.x || min.y > max.y || min.z > max.z {
        return None;
    }
    let center = (min + max) * 0.5;
    let raw_half = (max - min) * 0.5;
    if !center.is_finite() || !raw_half.is_finite() {
        return None;
    }
    let half_extents = raw_half.max(Vec3::splat(1.0e-5));
    Some((center, half_extents))
}

#[inline]
fn canonical_f32_bits(v: f32) -> u32 {
    if v.is_nan() {
        u32::MAX
    } else if v == 0.0 {
        0.0_f32.to_bits()
    } else {
        v.to_bits()
    }
}

#[inline]
fn canonical_vec3_bits(v: Vec3) -> [u32; 3] {
    [
        canonical_f32_bits(v.x),
        canonical_f32_bits(v.y),
        canonical_f32_bits(v.z),
    ]
}

#[inline]
fn canonical_quat_bits(q: Quat) -> [u32; 4] {
    [
        canonical_f32_bits(q.x),
        canonical_f32_bits(q.y),
        canonical_f32_bits(q.z),
        canonical_f32_bits(q.w),
    ]
}

#[inline]
fn query_filter_sort_key(filter: &QueryFilterConfig) -> (u64, u8, u64) {
    let exclude_bits = filter.exclude_entity.map_or(0, |e| e.to_bits().get());
    let flags = u8::from(filter.exclude_dynamic)
        | (u8::from(filter.exclude_fixed) << 1)
        | (u8::from(filter.exclude_kinematic) << 2)
        | (u8::from(filter.exclude_sensors) << 3)
        | (u8::from(filter.collision_groups.is_some()) << 4);
    let groups_bits = filter.collision_groups.map_or(0, |g| {
        (u64::from(g.memberships) << 32) | u64::from(g.filters)
    });
    (exclude_bits, flags, groups_bits)
}

fn sanitize_finite_vec3(v: Vec3) -> Vec3 {
    if v.is_finite() { v } else { Vec3::ZERO }
}

fn sanitize_and_clamp_vec3(v: Vec3, max_magnitude: f32) -> Vec3 {
    if !v.is_finite() {
        return Vec3::ZERO;
    }
    let len_sq = v.length_squared();
    if !len_sq.is_finite() {
        let max_abs = v.x.abs().max(v.y.abs()).max(v.z.abs());
        if !max_abs.is_finite() || max_abs <= 0.0 {
            return Vec3::ZERO;
        }
        let scaled = v / max_abs;
        return det_normalize_vec3(scaled).map_or(Vec3::ZERO, |dir| dir * max_magnitude);
    }
    let limit_sq = max_magnitude * max_magnitude;
    if len_sq <= limit_sq {
        v
    } else {
        let len = det_sqrt(len_sq);
        if len > 0.0 && len.is_finite() {
            v * (max_magnitude / len)
        } else {
            Vec3::ZERO
        }
    }
}

fn clamp_body_velocities(body: &mut rapier3d::dynamics::RigidBody) {
    let linvel = from_rapier_vec(body.linvel());
    let lin_sq = linvel.length_squared();
    if !linvel.is_finite() || !lin_sq.is_finite() || lin_sq > MAX_LINEAR_SPEED * MAX_LINEAR_SPEED {
        let clamped = sanitize_and_clamp_vec3(linvel, MAX_LINEAR_SPEED);
        body.set_linvel(to_rapier_vec(clamped), false);
    }
    let angvel = from_rapier_vec(body.angvel());
    let ang_sq = angvel.length_squared();
    if !angvel.is_finite() || !ang_sq.is_finite() || ang_sq > MAX_ANGULAR_SPEED * MAX_ANGULAR_SPEED
    {
        let clamped = sanitize_and_clamp_vec3(angvel, MAX_ANGULAR_SPEED);
        body.set_angvel(to_rapier_vec(clamped), false);
    }
}

fn sanitize_finite_f32(v: f32, fallback: f32) -> f32 {
    if v.is_finite() { v } else { fallback }
}

fn sanitize_non_negative(v: f32) -> f32 {
    if v.is_finite() && v >= 0.0 { v } else { 0.0 }
}

fn sanitize_damping(v: f32) -> f32 {
    sanitize_non_negative(v).min(MAX_SAFE_DAMPING)
}

fn sanitize_gravity_scale(v: f32) -> f32 {
    sanitize_finite_f32(v, 1.0).clamp(-MAX_SAFE_GRAVITY_SCALE, MAX_SAFE_GRAVITY_SCALE)
}

fn sanitize_density(v: f32) -> f32 {
    if !v.is_finite() || v <= 0.0 {
        0.0
    } else {
        v.clamp(MIN_SAFE_DENSITY, MAX_SAFE_DENSITY)
    }
}

fn sanitize_friction(v: f32) -> f32 {
    sanitize_non_negative(v).min(MAX_SAFE_FRICTION)
}

fn sanitize_restitution(v: f32) -> f32 {
    sanitize_non_negative(v).min(MAX_SAFE_RESTITUTION)
}

fn sanitize_dt(dt: f32, fallback_dt: f32) -> f32 {
    if dt.is_finite() && dt > 0.0 {
        dt
    } else if fallback_dt.is_finite() && fallback_dt > 0.0 {
        fallback_dt
    } else {
        1.0 / 60.0
    }
}

fn compute_corner_slide_vector(remaining_horiz: Vec3, n1: Vec3, n2: Vec3) -> Vec3 {
    if !remaining_horiz.is_finite() || !n1.is_finite() || !n2.is_finite() {
        return Vec3::ZERO;
    }

    let max_len = det_sqrt(remaining_horiz.length_squared());
    if max_len <= 1.0e-6 {
        return Vec3::ZERO;
    }

    let clamp_to_remaining = |v: Vec3| -> Vec3 {
        let v = sanitize_finite_vec3(v);
        let len_sq = v.length_squared();
        if len_sq > max_len * max_len {
            let len = det_sqrt(len_sq);
            if len > 1.0e-6 {
                v * (max_len / len)
            } else {
                Vec3::ZERO
            }
        } else {
            v
        }
    };

    if n1.dot(n2) <= -0.995 {
        let parallel_slide = remaining_horiz - n1 * remaining_horiz.dot(n1);
        return clamp_to_remaining(parallel_slide);
    }

    let cand1 = remaining_horiz - n1 * remaining_horiz.dot(n1);
    let cand1_valid = cand1.dot(n2) >= -1.0e-4;

    let cand2 = remaining_horiz - n2 * remaining_horiz.dot(n2);
    let cand2_valid = cand2.dot(n1) >= -1.0e-4;

    match (cand1_valid, cand2_valid) {
        (true, true) => {
            if cand1.length_squared() >= cand2.length_squared() {
                clamp_to_remaining(cand1)
            } else {
                clamp_to_remaining(cand2)
            }
        }
        (true, false) => clamp_to_remaining(cand1),
        (false, true) => clamp_to_remaining(cand2),
        (false, false) => {
            if let Some(bisector) = det_normalize_vec3(n1 + n2) {
                let outward = remaining_horiz.dot(bisector);
                if outward > 1.0e-5 {
                    return clamp_to_remaining(bisector * outward);
                }
            }
            Vec3::ZERO
        }
    }
}

fn compute_substeps(
    displacement: Vec3,
    up: Vec3,
    approx_radius: f32,
    max_substeps: usize,
) -> usize {
    let horiz = displacement - up * displacement.dot(up);
    let horiz_dist = det_sqrt(horiz.length_squared());
    let threshold = 0.5 * approx_radius;
    if horiz_dist > threshold {
        let needed = (horiz_dist / threshold).ceil() as usize;
        needed.clamp(1, max_substeps.max(1))
    } else {
        1
    }
}

fn compute_platform_carry(
    char_pos: Vec3,
    prev_pos: Vec3,
    prev_rot: Quat,
    curr_pos: Vec3,
    curr_rot: Quat,
    up: Vec3,
) -> (Vec3, f32) {
    let rel = char_pos - prev_pos;
    let rot_delta = det_normalize_quat(curr_rot * prev_rot.inverse());
    let target_pos = curr_pos + rot_delta * rel;
    let delta = target_pos - char_pos;
    let yaw_delta = det_extract_twist_angle(rot_delta, up);
    (delta, yaw_delta)
}

fn det_normalize_vec3(v: Vec3) -> Option<Vec3> {
    if !v.is_finite() {
        return None;
    }
    let len_sq = v.length_squared();
    if !len_sq.is_finite() || len_sq <= 1.0e-12 {
        return None;
    }
    let inv = 1.0 / det_sqrt(len_sq);
    Some(v * inv)
}

fn det_normalize_quat(q: Quat) -> Quat {
    let len_sq = q.length_squared();
    if !len_sq.is_finite() || len_sq <= 1.0e-12 {
        Quat::IDENTITY
    } else {
        let inv = 1.0 / det_sqrt(len_sq);
        Quat::from_xyzw(q.x * inv, q.y * inv, q.z * inv, q.w * inv)
    }
}

fn to_rapier_vec(v: Vec3) -> Vector {
    Vector::new(v.x, v.y, v.z)
}

fn from_rapier_vec(v: Vector) -> Vec3 {
    Vec3::new(v.x, v.y, v.z)
}

fn to_rapier_rot(q: Quat) -> Rotation {
    let unit = det_normalize_quat(q);
    Rotation::from_xyzw(unit.x, unit.y, unit.z, unit.w)
}

fn from_rapier_rot(r: Rotation) -> Quat {
    Quat::from_xyzw(r.x, r.y, r.z, r.w)
}

fn to_rapier_pose(transform: &Transform) -> Pose {
    Pose::from_parts(
        to_rapier_vec(sanitize_finite_vec3(transform.translation)),
        to_rapier_rot(transform.rotation),
    )
}

fn from_rapier_pose(pose: &Pose, scale: Vec3) -> Transform {
    Transform {
        translation: from_rapier_vec(pose.translation),
        rotation: from_rapier_rot(pose.rotation),
        scale,
    }
}

#[inline]
fn canonicalize_entity_pair(a: Entity, b: Entity) -> (Entity, Entity) {
    if a <= b { (a, b) } else { (b, a) }
}

#[inline]
fn canonicalize_sensor_pair(
    entity_1: Entity,
    c1_is_sensor: bool,
    entity_2: Entity,
    c2_is_sensor: bool,
) -> (Entity, Entity) {
    match (c1_is_sensor, c2_is_sensor) {
        (true, false) => (entity_1, entity_2),
        (false, true) => (entity_2, entity_1),
        (true, true) | (false, false) => canonicalize_entity_pair(entity_1, entity_2),
    }
}

#[inline]
fn sensor_active_collision_types(is_sensor: bool) -> ActiveCollisionTypes {
    if is_sensor {
        ActiveCollisionTypes::default()
            | ActiveCollisionTypes::KINEMATIC_FIXED
            | ActiveCollisionTypes::KINEMATIC_KINEMATIC
    } else {
        ActiveCollisionTypes::default()
    }
}

fn to_rapier_groups(groups: CollisionGroups) -> InteractionGroups {
    InteractionGroups::new(
        Group::from_bits_truncate(groups.memberships),
        Group::from_bits_truncate(groups.filters),
        InteractionTestMode::And,
    )
}

fn build_rapier_body(comp: &RigidBody, transform: &Transform) -> rapier3d::dynamics::RigidBody {
    let mut builder = match comp.body_type {
        RigidBodyType::Fixed => RigidBodyBuilder::fixed(),
        RigidBodyType::Dynamic => RigidBodyBuilder::dynamic(),
        RigidBodyType::KinematicPositionBased => RigidBodyBuilder::kinematic_position_based(),
        RigidBodyType::KinematicVelocityBased => RigidBodyBuilder::kinematic_velocity_based(),
    };
    builder = builder
        .pose(to_rapier_pose(transform))
        .linear_damping(sanitize_damping(comp.linear_damping))
        .angular_damping(sanitize_damping(comp.angular_damping))
        .gravity_scale(sanitize_gravity_scale(comp.gravity_scale))
        .linvel(to_rapier_vec(sanitize_and_clamp_vec3(
            comp.linear_velocity,
            MAX_LINEAR_SPEED,
        )))
        .angvel(to_rapier_vec(sanitize_and_clamp_vec3(
            comp.angular_velocity,
            MAX_ANGULAR_SPEED,
        )))
        .ccd_enabled(comp.ccd_enabled)
        .can_sleep(comp.can_sleep);

    if comp.additional_mass.is_finite() && comp.additional_mass > 0.0 {
        builder = builder.additional_mass(comp.additional_mass.clamp(MIN_SAFE_MASS, MAX_SAFE_MASS));
    }
    if comp.lock_rotations {
        builder = builder.lock_rotations();
    }
    if comp.lock_translations {
        builder = builder.lock_translations();
    }
    builder.build()
}

#[inline]
fn aabb_is_finite(aabb: &rapier3d::parry::bounding_volume::Aabb) -> bool {
    aabb.mins.x.is_finite()
        && aabb.mins.y.is_finite()
        && aabb.mins.z.is_finite()
        && aabb.maxs.x.is_finite()
        && aabb.maxs.y.is_finite()
        && aabb.maxs.z.is_finite()
}

fn with_raw_shape<R>(shape: &ColliderShape, f: impl FnOnce(&dyn Shape) -> R) -> Option<R> {
    match shape {
        ColliderShape::Ball { radius } => {
            if !radius.is_finite() || *radius <= 0.0 {
                return None;
            }
            let raw = Ball::new(*radius);
            Some(f(&raw))
        }
        ColliderShape::Cuboid { half_extents } => {
            if !half_extents.is_finite()
                || half_extents.x <= 0.0
                || half_extents.y <= 0.0
                || half_extents.z <= 0.0
            {
                return None;
            }
            let raw = Cuboid::new(to_rapier_vec(*half_extents));
            Some(f(&raw))
        }
        ColliderShape::CapsuleY {
            half_height,
            radius,
        } => {
            if !half_height.is_finite()
                || *half_height < 0.0
                || !radius.is_finite()
                || *radius <= 0.0
            {
                return None;
            }
            let raw = Capsule::new_y(*half_height, *radius);
            Some(f(&raw))
        }
        ColliderShape::CapsuleX {
            half_height,
            radius,
        } => {
            if !half_height.is_finite()
                || *half_height < 0.0
                || !radius.is_finite()
                || *radius <= 0.0
            {
                return None;
            }
            let raw = Capsule::new_x(*half_height, *radius);
            Some(f(&raw))
        }
        ColliderShape::CapsuleZ {
            half_height,
            radius,
        } => {
            if !half_height.is_finite()
                || *half_height < 0.0
                || !radius.is_finite()
                || *radius <= 0.0
            {
                return None;
            }
            let raw = Capsule::new_z(*half_height, *radius);
            Some(f(&raw))
        }
        ColliderShape::Cylinder {
            half_height,
            radius,
        } => {
            if !half_height.is_finite()
                || *half_height <= 0.0
                || !radius.is_finite()
                || *radius <= 0.0
            {
                return None;
            }
            let raw = Cylinder::new(*half_height, *radius);
            Some(f(&raw))
        }
        ColliderShape::Cone {
            half_height,
            radius,
        } => {
            if !half_height.is_finite()
                || *half_height <= 0.0
                || !radius.is_finite()
                || *radius <= 0.0
            {
                return None;
            }
            let raw = Cone::new(*half_height, *radius);
            Some(f(&raw))
        }
        ColliderShape::TriMesh { .. } | ColliderShape::ConvexHull { .. } => {
            let shared = build_shared_shape(shape).ok()?;
            Some(f(shared.as_ref()))
        }
    }
}

fn build_shared_shape(shape: &ColliderShape) -> Result<SharedShape, PhysicsError> {
    match shape {
        ColliderShape::Ball { radius } => {
            if !radius.is_finite() || *radius <= 0.0 {
                return Err(PhysicsError::InvalidShape("ball radius must be positive"));
            }
            Ok(SharedShape::ball(*radius))
        }
        ColliderShape::Cuboid { half_extents } => {
            if !half_extents.is_finite()
                || half_extents.x <= 0.0
                || half_extents.y <= 0.0
                || half_extents.z <= 0.0
            {
                return Err(PhysicsError::InvalidShape(
                    "cuboid half_extents must be positive",
                ));
            }
            Ok(SharedShape::cuboid(
                half_extents.x,
                half_extents.y,
                half_extents.z,
            ))
        }
        ColliderShape::CapsuleY {
            half_height,
            radius,
        } => {
            if !half_height.is_finite()
                || *half_height < 0.0
                || !radius.is_finite()
                || *radius <= 0.0
            {
                return Err(PhysicsError::InvalidShape("capsule_y parameters invalid"));
            }
            Ok(SharedShape::capsule_y(*half_height, *radius))
        }
        ColliderShape::CapsuleX {
            half_height,
            radius,
        } => {
            if !half_height.is_finite()
                || *half_height < 0.0
                || !radius.is_finite()
                || *radius <= 0.0
            {
                return Err(PhysicsError::InvalidShape("capsule_x parameters invalid"));
            }
            Ok(SharedShape::capsule_x(*half_height, *radius))
        }
        ColliderShape::CapsuleZ {
            half_height,
            radius,
        } => {
            if !half_height.is_finite()
                || *half_height < 0.0
                || !radius.is_finite()
                || *radius <= 0.0
            {
                return Err(PhysicsError::InvalidShape("capsule_z parameters invalid"));
            }
            Ok(SharedShape::capsule_z(*half_height, *radius))
        }
        ColliderShape::Cylinder {
            half_height,
            radius,
        } => {
            if !half_height.is_finite()
                || *half_height <= 0.0
                || !radius.is_finite()
                || *radius <= 0.0
            {
                return Err(PhysicsError::InvalidShape("cylinder parameters invalid"));
            }
            Ok(SharedShape::cylinder(*half_height, *radius))
        }
        ColliderShape::Cone {
            half_height,
            radius,
        } => {
            if !half_height.is_finite()
                || *half_height <= 0.0
                || !radius.is_finite()
                || *radius <= 0.0
            {
                return Err(PhysicsError::InvalidShape("cone parameters invalid"));
            }
            Ok(SharedShape::cone(*half_height, *radius))
        }
        ColliderShape::TriMesh { vertices, indices } => {
            if vertices.iter().any(|v| !v.is_finite()) {
                return Err(PhysicsError::InvalidShape(
                    "trimesh vertices must be finite",
                ));
            }
            let rapier_verts: Vec<Vector> = vertices.iter().copied().map(to_rapier_vec).collect();
            SharedShape::trimesh(rapier_verts, indices.clone())
                .map_err(|_| PhysicsError::InvalidShape("trimesh construction failed"))
        }
        ColliderShape::ConvexHull { points } => {
            if points.iter().any(|p| !p.is_finite()) {
                return Err(PhysicsError::InvalidShape(
                    "convex_hull points must be finite",
                ));
            }
            let rapier_pts: Vec<Vector> = points.iter().copied().map(to_rapier_vec).collect();
            SharedShape::convex_hull(&rapier_pts).ok_or(PhysicsError::InvalidShape(
                "convex_hull requires valid points",
            ))
        }
    }
}

fn build_rapier_collider(
    comp: &Collider,
    transform: &Transform,
    has_parent: bool,
) -> Result<rapier3d::geometry::Collider, PhysicsError> {
    let shared = build_shared_shape(&comp.shape)?;
    let mut builder = ColliderBuilder::new(shared)
        .density(sanitize_density(comp.density))
        .friction(sanitize_friction(comp.friction))
        .restitution(sanitize_restitution(comp.restitution))
        .sensor(comp.is_sensor)
        .collision_groups(to_rapier_groups(comp.collision_groups));

    if comp.is_sensor {
        builder = builder.active_collision_types(sensor_active_collision_types(true));
    }
    if comp.active_events {
        builder = builder.active_events(ActiveEvents::COLLISION_EVENTS);
    }

    let safe_local_offset = sanitize_finite_vec3(comp.local_offset);
    let safe_local_rot = det_normalize_quat(comp.local_rotation);
    if has_parent {
        let local_pose = Pose::from_parts(
            to_rapier_vec(safe_local_offset),
            to_rapier_rot(safe_local_rot),
        );
        builder = builder.position(local_pose);
    } else {
        let safe_pos = sanitize_finite_vec3(transform.translation);
        let safe_rot = det_normalize_quat(transform.rotation);
        let world_pose = to_rapier_pose(&Transform {
            translation: safe_pos + safe_rot * safe_local_offset,
            rotation: safe_rot * safe_local_rot,
            scale: Vec3::ONE,
        });
        builder = builder.position(world_pose);
    }

    Ok(builder.build())
}

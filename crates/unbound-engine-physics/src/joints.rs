use crate::determinism::{det_extract_twist_angle, det_sqrt};
use crate::types::PhysicsError;
use crate::world::PhysicsWorld;
use glam::{Quat, Vec3};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use unbound_engine_core::Entity;

#[derive(
    Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub struct JointId(pub u64);

impl JointId {
    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct JointLimits {
    pub min: f32,
    pub max: f32,
}

impl JointLimits {
    #[must_use]
    pub const fn new(min: f32, max: f32) -> Self {
        Self { min, max }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct JointMotor {
    pub target_position: Option<f32>,
    pub target_velocity: f32,
    pub stiffness: f32,
    pub damping: f32,
    pub max_force: Option<f32>,
}

impl JointMotor {
    #[must_use]
    pub const fn velocity(target_velocity: f32, damping: f32) -> Self {
        Self {
            target_position: None,
            target_velocity,
            stiffness: 0.0,
            damping,
            max_force: None,
        }
    }

    #[must_use]
    pub const fn position(target_position: f32, stiffness: f32, damping: f32) -> Self {
        Self {
            target_position: Some(target_position),
            target_velocity: 0.0,
            stiffness,
            damping,
            max_force: None,
        }
    }

    #[must_use]
    pub const fn with_max_force(mut self, max_force: f32) -> Self {
        self.max_force = Some(max_force);
        self
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum JointConfig {
    Fixed {
        local_anchor1: Vec3,
        local_anchor2: Vec3,
        local_rotation1: Quat,
        local_rotation2: Quat,
        stiffness: f32,
        damping: f32,
    },
    Revolute {
        axis: Vec3,
        local_anchor1: Vec3,
        local_anchor2: Vec3,
        limits: Option<JointLimits>,
        motor: Option<JointMotor>,
        stiffness: f32,
        damping: f32,
    },
    Spring {
        local_anchor1: Vec3,
        local_anchor2: Vec3,
        rest_length: f32,
        stiffness: f32,
        damping: f32,
    },
}

impl JointConfig {
    #[must_use]
    pub const fn fixed(local_anchor1: Vec3, local_anchor2: Vec3) -> Self {
        Self::Fixed {
            local_anchor1,
            local_anchor2,
            local_rotation1: Quat::IDENTITY,
            local_rotation2: Quat::IDENTITY,
            stiffness: 250.0,
            damping: 25.0,
        }
    }

    #[must_use]
    pub const fn fixed_with_rotations(
        local_anchor1: Vec3,
        local_rotation1: Quat,
        local_anchor2: Vec3,
        local_rotation2: Quat,
    ) -> Self {
        Self::Fixed {
            local_anchor1,
            local_anchor2,
            local_rotation1,
            local_rotation2,
            stiffness: 250.0,
            damping: 25.0,
        }
    }

    #[must_use]
    pub const fn revolute(axis: Vec3, local_anchor1: Vec3, local_anchor2: Vec3) -> Self {
        Self::Revolute {
            axis,
            local_anchor1,
            local_anchor2,
            limits: None,
            motor: None,
            stiffness: 200.0,
            damping: 20.0,
        }
    }

    #[must_use]
    pub const fn revolute_hinge(
        axis: Vec3,
        local_anchor1: Vec3,
        local_anchor2: Vec3,
        min_angle: f32,
        max_angle: f32,
    ) -> Self {
        Self::Revolute {
            axis,
            local_anchor1,
            local_anchor2,
            limits: Some(JointLimits::new(min_angle, max_angle)),
            motor: None,
            stiffness: 200.0,
            damping: 20.0,
        }
    }

    #[must_use]
    pub const fn revolute_motor(
        axis: Vec3,
        local_anchor1: Vec3,
        local_anchor2: Vec3,
        target_velocity: f32,
        damping: f32,
    ) -> Self {
        Self::Revolute {
            axis,
            local_anchor1,
            local_anchor2,
            limits: None,
            motor: Some(JointMotor::velocity(target_velocity, damping)),
            stiffness: 200.0,
            damping: 20.0,
        }
    }

    #[must_use]
    pub const fn spring(
        local_anchor1: Vec3,
        local_anchor2: Vec3,
        rest_length: f32,
        stiffness: f32,
        damping: f32,
    ) -> Self {
        Self::Spring {
            local_anchor1,
            local_anchor2,
            rest_length,
            stiffness,
            damping,
        }
    }

    pub fn validate(&self) -> Result<(), PhysicsError> {
        match self {
            Self::Fixed {
                local_anchor1,
                local_anchor2,
                local_rotation1,
                local_rotation2,
                stiffness,
                damping,
            } => {
                if !local_anchor1.is_finite()
                    || !local_anchor2.is_finite()
                    || !local_rotation1.is_finite()
                    || !local_rotation2.is_finite()
                    || !stiffness.is_finite()
                    || *stiffness < 0.0
                    || !damping.is_finite()
                    || *damping < 0.0
                {
                    return Err(PhysicsError::InvalidJoint(
                        "fixed joint parameters must be finite and non-negative",
                    ));
                }
                Ok(())
            }
            Self::Revolute {
                axis,
                local_anchor1,
                local_anchor2,
                limits,
                motor,
                stiffness,
                damping,
            } => {
                if !local_anchor1.is_finite()
                    || !local_anchor2.is_finite()
                    || !stiffness.is_finite()
                    || *stiffness < 0.0
                    || !damping.is_finite()
                    || *damping < 0.0
                {
                    return Err(PhysicsError::InvalidJoint(
                        "revolute joint parameters must be finite and non-negative",
                    ));
                }
                if det_normalize_vec3(*axis).is_none() {
                    return Err(PhysicsError::InvalidJoint(
                        "revolute joint axis must be finite and non-zero",
                    ));
                }
                if let Some(lim) = limits
                    && (!lim.min.is_finite() || !lim.max.is_finite() || lim.min > lim.max)
                {
                    return Err(PhysicsError::InvalidJoint(
                        "revolute joint limits must be finite with min <= max",
                    ));
                }
                if let Some(mot) = motor {
                    if !mot.target_velocity.is_finite()
                        || !mot.stiffness.is_finite()
                        || !mot.damping.is_finite()
                        || mot.stiffness < 0.0
                        || mot.damping < 0.0
                    {
                        return Err(PhysicsError::InvalidJoint(
                            "revolute joint motor parameters must be finite and non-negative",
                        ));
                    }
                    if let Some(pos) = mot.target_position
                        && !pos.is_finite()
                    {
                        return Err(PhysicsError::InvalidJoint(
                            "revolute joint motor target_position must be finite",
                        ));
                    }
                    if let Some(max_f) = mot.max_force
                        && (!max_f.is_finite() || max_f < 0.0)
                    {
                        return Err(PhysicsError::InvalidJoint(
                            "revolute joint motor max_force must be finite and non-negative",
                        ));
                    }
                }
                Ok(())
            }
            Self::Spring {
                local_anchor1,
                local_anchor2,
                rest_length,
                stiffness,
                damping,
            } => {
                if !local_anchor1.is_finite()
                    || !local_anchor2.is_finite()
                    || !rest_length.is_finite()
                    || *rest_length < 0.0
                    || !stiffness.is_finite()
                    || *stiffness < 0.0
                    || !damping.is_finite()
                    || *damping < 0.0
                {
                    return Err(PhysicsError::InvalidJoint(
                        "spring joint parameters must be finite and non-negative",
                    ));
                }
                Ok(())
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JointConstraint {
    pub id: JointId,
    pub entity_a_bits: u64,
    pub entity_b_bits: u64,
    pub config: JointConfig,
}

impl JointConstraint {
    #[must_use]
    pub fn entity_a(&self) -> Option<Entity> {
        Entity::from_bits(self.entity_a_bits)
    }

    #[must_use]
    pub fn entity_b(&self) -> Option<Entity> {
        Entity::from_bits(self.entity_b_bits)
    }
}

#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
pub struct JointConstraintSet {
    next_id: u64,
    joints: BTreeMap<JointId, JointConstraint>,
}

impl JointConstraintSet {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            next_id: 1,
            joints: BTreeMap::new(),
        }
    }

    pub fn add(
        &mut self,
        entity_a: Entity,
        entity_b: Entity,
        config: JointConfig,
    ) -> Result<JointId, PhysicsError> {
        if entity_a == entity_b {
            return Err(PhysicsError::InvalidJoint(
                "joint must connect two distinct entities",
            ));
        }
        config.validate()?;
        let id = JointId(self.next_id);
        self.next_id = self.next_id.saturating_add(1);
        self.joints.insert(
            id,
            JointConstraint {
                id,
                entity_a_bits: entity_a.to_bits().get(),
                entity_b_bits: entity_b.to_bits().get(),
                config,
            },
        );
        Ok(id)
    }

    pub fn remove(&mut self, id: JointId) -> Option<JointConstraint> {
        self.joints.remove(&id)
    }

    pub fn remove_for_entity(&mut self, entity: Entity) -> usize {
        let bits = entity.to_bits().get();
        let to_remove: Vec<JointId> = self
            .joints
            .iter()
            .filter_map(|(&id, joint)| {
                (joint.entity_a_bits == bits || joint.entity_b_bits == bits).then_some(id)
            })
            .collect();
        let count = to_remove.len();
        for id in to_remove {
            self.joints.remove(&id);
        }
        count
    }

    #[must_use]
    pub fn get(&self, id: JointId) -> Option<&JointConstraint> {
        self.joints.get(&id)
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.joints.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.joints.is_empty()
    }

    #[must_use]
    pub fn joints_for_entity(&self, entity: Entity) -> Vec<JointId> {
        let bits = entity.to_bits().get();
        self.joints
            .iter()
            .filter_map(|(&id, joint)| {
                (joint.entity_a_bits == bits || joint.entity_b_bits == bits).then_some(id)
            })
            .collect()
    }

    pub fn clear(&mut self) {
        self.joints.clear();
        self.next_id = 1;
    }

    pub fn solve(&self, physics: &mut PhysicsWorld, dt: f32) {
        if !dt.is_finite() || dt <= 0.0 {
            return;
        }
        for joint in self.joints.values() {
            let (Some(entity_a), Some(entity_b)) = (joint.entity_a(), joint.entity_b()) else {
                continue;
            };
            let (Some(tf_a), Some(tf_b)) = (
                physics.body_transform(entity_a),
                physics.body_transform(entity_b),
            ) else {
                continue;
            };
            let inv_m_a = physics.body_inv_mass(entity_a).unwrap_or(0.0);
            let inv_m_b = physics.body_inv_mass(entity_b).unwrap_or(0.0);
            let total_inv_m = inv_m_a + inv_m_b;
            if !total_inv_m.is_finite() || total_inv_m <= 1.0e-12 {
                continue;
            }
            let m_eff = 1.0 / total_inv_m;
            let i_eff = (m_eff * 0.2).max(1.0e-4);

            let vel_a = physics.body_linear_velocity(entity_a).unwrap_or(Vec3::ZERO);
            let vel_b = physics.body_linear_velocity(entity_b).unwrap_or(Vec3::ZERO);
            let ang_a = physics
                .body_angular_velocity(entity_a)
                .unwrap_or(Vec3::ZERO);
            let ang_b = physics
                .body_angular_velocity(entity_b)
                .unwrap_or(Vec3::ZERO);

            match &joint.config {
                JointConfig::Fixed {
                    local_anchor1,
                    local_anchor2,
                    local_rotation1,
                    local_rotation2,
                    stiffness,
                    damping,
                } => {
                    let world_a = tf_a.translation + tf_a.rotation * *local_anchor1;
                    let world_b = tf_b.translation + tf_b.rotation * *local_anchor2;
                    let error = world_b - world_a;
                    let rel_vel = vel_b - vel_a;
                    let beta = stabilized_gain(*stiffness, dt, 0.45);
                    let damp = stabilized_gain(*damping, dt, 0.9);
                    let impulse = (error * (beta / dt) + rel_vel * damp) * m_eff;
                    let _ = physics.apply_impulse(entity_a, impulse);
                    let _ = physics.apply_impulse(entity_b, -impulse);

                    let target_rot_a = tf_a.rotation * *local_rotation1;
                    let target_rot_b = tf_b.rotation * *local_rotation2;
                    let mut rot_delta = target_rot_b * target_rot_a.inverse();
                    if rot_delta.w < 0.0 {
                        rot_delta = -rot_delta;
                    }
                    let rot_error = Vec3::new(rot_delta.x, rot_delta.y, rot_delta.z) * 2.0;
                    let rel_ang = ang_b - ang_a;
                    let rot_beta = stabilized_gain(*stiffness, dt, 0.35);
                    let rot_damp = stabilized_gain(*damping, dt, 0.85);
                    let ang_impulse = (rot_error * (rot_beta / dt) + rel_ang * rot_damp) * i_eff;
                    let _ = physics.apply_torque_impulse(entity_a, ang_impulse);
                    let _ = physics.apply_torque_impulse(entity_b, -ang_impulse);
                }
                JointConfig::Revolute {
                    axis,
                    local_anchor1,
                    local_anchor2,
                    limits,
                    motor,
                    stiffness,
                    damping,
                } => {
                    let Some(local_axis) = det_normalize_vec3(*axis) else {
                        continue;
                    };
                    let world_a = tf_a.translation + tf_a.rotation * *local_anchor1;
                    let world_b = tf_b.translation + tf_b.rotation * *local_anchor2;
                    let error = world_b - world_a;
                    let rel_vel = vel_b - vel_a;
                    let beta = stabilized_gain(*stiffness, dt, 0.45);
                    let damp = stabilized_gain(*damping, dt, 0.9);
                    let impulse = (error * (beta / dt) + rel_vel * damp) * m_eff;
                    let _ = physics.apply_impulse(entity_a, impulse);
                    let _ = physics.apply_impulse(entity_b, -impulse);

                    let world_axis =
                        det_normalize_vec3(tf_a.rotation * local_axis).unwrap_or(Vec3::Y);
                    let rel_ang = ang_b - ang_a;
                    let axial_ang = world_axis * rel_ang.dot(world_axis);
                    let perp_ang = rel_ang - axial_ang;
                    let perp_gain = stabilized_gain(*damping, dt, 0.85);
                    let perp_damp = perp_ang * (perp_gain * i_eff);
                    let _ = physics.apply_torque_impulse(entity_a, perp_damp);
                    let _ = physics.apply_torque_impulse(entity_b, -perp_damp);

                    let rel_rot = tf_b.rotation * tf_a.rotation.inverse();
                    let current_angle = det_extract_twist_angle(rel_rot, world_axis);
                    let current_ang_speed = rel_ang.dot(world_axis);

                    if let Some(lim) = limits {
                        let lim_beta = stabilized_gain(*stiffness, dt, 0.35);
                        let lim_damp = stabilized_gain(*damping, dt, 0.85);
                        if current_angle < lim.min {
                            let excess = lim.min - current_angle;
                            let corr = (excess * (lim_beta / dt)
                                - current_ang_speed.min(0.0) * lim_damp)
                                * i_eff;
                            let torque = world_axis * corr;
                            let _ = physics.apply_torque_impulse(entity_a, -torque);
                            let _ = physics.apply_torque_impulse(entity_b, torque);
                        } else if current_angle > lim.max {
                            let excess = current_angle - lim.max;
                            let corr = (excess * (lim_beta / dt)
                                + current_ang_speed.max(0.0) * lim_damp)
                                * i_eff;
                            let torque = world_axis * corr;
                            let _ = physics.apply_torque_impulse(entity_a, torque);
                            let _ = physics.apply_torque_impulse(entity_b, -torque);
                        }
                    }

                    if let Some(mot) = motor {
                        let raw_delta_w = if let Some(target_pos) = mot.target_position {
                            let pos_gain = stabilized_gain(mot.stiffness, dt, 0.35);
                            let vel_gain = stabilized_gain(mot.damping, dt, 0.85);
                            (target_pos - current_angle) * (pos_gain / dt)
                                - current_ang_speed * vel_gain
                        } else {
                            let vel_gain = stabilized_gain(mot.damping, dt, 0.85);
                            (mot.target_velocity - current_ang_speed) * vel_gain
                        };
                        let raw_impulse = raw_delta_w * i_eff;
                        let clamped_impulse = if let Some(max_f) = mot.max_force {
                            let max_imp = max_f * dt;
                            raw_impulse.clamp(-max_imp, max_imp)
                        } else {
                            raw_impulse
                        };
                        let motor_impulse = world_axis * clamped_impulse;
                        let _ = physics.apply_torque_impulse(entity_a, -motor_impulse);
                        let _ = physics.apply_torque_impulse(entity_b, motor_impulse);
                    }
                }
                JointConfig::Spring {
                    local_anchor1,
                    local_anchor2,
                    rest_length,
                    stiffness,
                    damping,
                } => {
                    let world_a = tf_a.translation + tf_a.rotation * *local_anchor1;
                    let world_b = tf_b.translation + tf_b.rotation * *local_anchor2;
                    let delta = world_b - world_a;
                    let dist_sq = delta.length_squared();
                    if !dist_sq.is_finite() || dist_sq <= 1.0e-12 {
                        continue;
                    }
                    let dist = det_sqrt(dist_sq);
                    let dir = delta / dist;
                    let stretch = dist - *rest_length;
                    let rel_speed = (vel_b - vel_a).dot(dir);
                    let max_spring_imp = m_eff * (stretch.abs() / dt) * 0.45;
                    let spring_imp =
                        (stretch * *stiffness * dt).clamp(-max_spring_imp, max_spring_imp);
                    let max_damp_imp = m_eff * rel_speed.abs() * 0.9;
                    let damp_imp = (rel_speed * *damping * dt).clamp(-max_damp_imp, max_damp_imp);
                    let impulse = dir * (spring_imp + damp_imp);
                    let _ = physics.apply_impulse(entity_a, impulse);
                    let _ = physics.apply_impulse(entity_b, -impulse);
                }
            }
        }
    }
}

fn stabilized_gain(coeff: f32, dt: f32, max_gain: f32) -> f32 {
    let raw = coeff * dt;
    if !raw.is_finite() || raw <= 0.0 {
        0.0
    } else {
        (raw / (1.0 + raw)).clamp(0.0, max_gain)
    }
}

fn det_normalize_vec3(v: Vec3) -> Option<Vec3> {
    if !v.is_finite() {
        return None;
    }
    let len_sq = v.length_squared();
    if !len_sq.is_finite() || len_sq <= 1.0e-12 {
        return None;
    }
    Some(v / det_sqrt(len_sq))
}

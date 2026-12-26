use crate::types::PhysicsError;
use glam::{Quat, Vec3};
use rapier3d::control::{
    CharacterAutostep as RapierCharacterAutostep, CharacterLength as RapierCharacterLength,
    KinematicCharacterController as RapierKcc,
};
use rapier3d::math::Vector;
use serde::{Deserialize, Serialize};
use unbound_engine_core::Entity;

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub enum CharacterLength {
    Relative(f32),
    Absolute(f32),
}

impl CharacterLength {
    #[must_use]
    pub(crate) fn to_rapier(self) -> RapierCharacterLength {
        let sanitize = |value: f32| {
            if value.is_finite() && value >= 0.0 {
                value
            } else {
                0.0
            }
        };
        match self {
            Self::Relative(value) => RapierCharacterLength::Relative(sanitize(value)),
            Self::Absolute(value) => RapierCharacterLength::Absolute(sanitize(value)),
        }
    }

    #[must_use]
    pub(crate) fn resolve(self, character_height: f32) -> f32 {
        let raw = match self {
            Self::Relative(ratio) => character_height * ratio,
            Self::Absolute(meters) => meters,
        };
        if raw.is_finite() && raw > 0.0 {
            raw
        } else {
            0.0
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct AutostepConfig {
    pub max_height: CharacterLength,
    pub min_width: CharacterLength,
    pub include_dynamic_bodies: bool,
}

impl Default for AutostepConfig {
    fn default() -> Self {
        Self {
            max_height: CharacterLength::Absolute(0.35),
            min_width: CharacterLength::Absolute(0.25),
            include_dynamic_bodies: false,
        }
    }
}

impl AutostepConfig {
    #[must_use]
    pub(crate) fn to_rapier(self) -> RapierCharacterAutostep {
        RapierCharacterAutostep {
            max_height: self.max_height.to_rapier(),
            min_width: self.min_width.to_rapier(),
            include_dynamic_bodies: self.include_dynamic_bodies,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KccConfig {
    pub up: Vec3,
    pub offset: CharacterLength,
    pub slide: bool,
    pub autostep: Option<AutostepConfig>,
    pub max_slope_climb_angle: f32,
    pub min_slope_slide_angle: f32,
    pub snap_to_ground: Option<CharacterLength>,
    pub normal_nudge_factor: f32,
    pub character_mass: f32,
    pub apply_impulses_to_dynamic_bodies: bool,
    pub coyote_ticks: u8,
    pub jump_buffer_ticks: u8,
    pub suppress_snap_on_jump_ticks: u8,
    pub max_horizontal_substeps: u8,
}

impl Default for KccConfig {
    fn default() -> Self {
        Self {
            up: Vec3::Y,
            offset: CharacterLength::Absolute(0.02),
            slide: true,
            autostep: Some(AutostepConfig::default()),
            max_slope_climb_angle: 45.0_f32.to_radians(),
            min_slope_slide_angle: 48.0_f32.to_radians(),
            snap_to_ground: Some(CharacterLength::Absolute(0.35)),
            normal_nudge_factor: 1.0e-4,
            character_mass: 70.0,
            apply_impulses_to_dynamic_bodies: true,
            coyote_ticks: 6,
            jump_buffer_ticks: 8,
            suppress_snap_on_jump_ticks: 2,
            max_horizontal_substeps: 4,
        }
    }
}

impl KccConfig {
    #[must_use]
    pub(crate) fn sanitized_slope_angles(&self) -> (f32, f32) {
        let max_climb = if self.max_slope_climb_angle.is_finite() {
            self.max_slope_climb_angle
                .clamp(0.0, std::f32::consts::FRAC_PI_2)
        } else {
            45.0_f32.to_radians()
        };
        let min_slide = if self.min_slope_slide_angle.is_finite() {
            self.min_slope_slide_angle
                .clamp(max_climb, std::f32::consts::FRAC_PI_2)
        } else {
            max_climb.max(48.0_f32.to_radians())
        };
        (max_climb, min_slide)
    }

    #[must_use]
    pub(crate) fn sanitized_normal_nudge(&self) -> f32 {
        if self.normal_nudge_factor.is_finite() && self.normal_nudge_factor >= 0.0 {
            self.normal_nudge_factor.min(0.1)
        } else {
            1.0e-4
        }
    }

    #[must_use]
    pub(crate) fn to_rapier_controller(&self, suppress_snap: bool) -> RapierKcc {
        self.to_rapier_controller_with_options(suppress_snap, false)
    }

    #[must_use]
    pub(crate) fn to_rapier_controller_with_options(
        &self,
        suppress_snap: bool,
        suppress_autostep: bool,
    ) -> RapierKcc {
        let up = if self.up.is_finite() {
            self.up.try_normalize().unwrap_or(Vec3::Y)
        } else {
            Vec3::Y
        };
        let (max_slope_climb_angle, min_slope_slide_angle) = self.sanitized_slope_angles();
        RapierKcc {
            up: Vector::new(up.x, up.y, up.z),
            offset: self.offset.to_rapier(),
            slide: self.slide,
            autostep: if suppress_autostep {
                None
            } else {
                self.autostep.map(AutostepConfig::to_rapier)
            },
            max_slope_climb_angle,
            min_slope_slide_angle,
            snap_to_ground: if suppress_snap {
                None
            } else {
                self.snap_to_ground.map(CharacterLength::to_rapier)
            },
            normal_nudge_factor: self.sanitized_normal_nudge(),
        }
    }

    #[must_use]
    pub fn step_down_snap_distance(&self, character_height: f32) -> Option<f32> {
        let distance = self.snap_to_ground?.resolve(character_height);
        (distance > 0.0).then_some(distance)
    }

    #[must_use]
    pub(crate) fn to_rapier_slide_only_controller(&self) -> RapierKcc {
        let up = if self.up.is_finite() {
            self.up.try_normalize().unwrap_or(Vec3::Y)
        } else {
            Vec3::Y
        };
        let (max_slope_climb_angle, min_slope_slide_angle) = self.sanitized_slope_angles();
        RapierKcc {
            up: Vector::new(up.x, up.y, up.z),
            offset: self.offset.to_rapier(),
            slide: true,
            autostep: None,
            max_slope_climb_angle,
            min_slope_slide_angle,
            snap_to_ground: None,
            normal_nudge_factor: self.sanitized_normal_nudge(),
        }
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct KccInput {
    pub desired_translation: Vec3,
    pub jump_pressed: bool,
    pub jump_velocity: f32,
}

impl KccInput {
    #[must_use]
    pub const fn from_translation(desired_translation: Vec3) -> Self {
        Self {
            desired_translation,
            jump_pressed: false,
            jump_velocity: 0.0,
        }
    }
}

#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
pub struct KccState {
    pub grounded: bool,
    pub is_sliding_down_slope: bool,
    pub coyote_ticks_remaining: u8,
    pub jump_buffer_ticks_remaining: u8,
    pub suppress_snap_ticks: u8,
    pub last_effective_translation: Vec3,
    pub support_entity_bits: Option<u64>,
    pub last_support_pose: Option<(Vec3, Quat)>,
    #[serde(default)]
    pub last_platform_delta: Vec3,
    #[serde(default)]
    pub last_platform_yaw_delta: f32,
    #[serde(default)]
    pub hit_ceiling: bool,
    #[serde(default)]
    pub vertical_velocity: f32,
}

impl KccState {
    #[must_use]
    pub fn support_entity(&self) -> Option<Entity> {
        self.support_entity_bits.and_then(Entity::from_bits)
    }

    pub fn set_support_entity(&mut self, entity: Option<Entity>) {
        self.support_entity_bits = entity.map(|e| e.to_bits().get());
    }

    #[must_use]
    pub const fn prev_support_iso(&self) -> Option<(Vec3, Quat)> {
        self.last_support_pose
    }

    pub const fn set_prev_support_iso(&mut self, iso: Option<(Vec3, Quat)>) {
        self.last_support_pose = iso;
    }

    pub fn tick_jump_window(&mut self, config: &KccConfig, jump_pressed: bool) -> bool {
        if self.grounded {
            self.coyote_ticks_remaining = config.coyote_ticks;
        }
        if jump_pressed {
            self.jump_buffer_ticks_remaining = config.jump_buffer_ticks;
        }

        if self.coyote_ticks_remaining > 0 && self.jump_buffer_ticks_remaining > 0 {
            self.coyote_ticks_remaining = 0;
            self.jump_buffer_ticks_remaining = 0;
            self.suppress_snap_ticks = config.suppress_snap_on_jump_ticks;
            self.grounded = false;
            return true;
        }

        if !self.grounded {
            self.coyote_ticks_remaining = self.coyote_ticks_remaining.saturating_sub(1);
        }
        self.jump_buffer_ticks_remaining = self.jump_buffer_ticks_remaining.saturating_sub(1);

        false
    }

    pub fn trigger_buffered_landing_jump(&mut self, config: &KccConfig) {
        self.coyote_ticks_remaining = 0;
        self.jump_buffer_ticks_remaining = 0;
        self.suppress_snap_ticks = config.suppress_snap_on_jump_ticks;
        self.grounded = false;
    }

    pub fn finish_tick(&mut self) {
        self.suppress_snap_ticks = self.suppress_snap_ticks.saturating_sub(1);
    }

    #[must_use]
    pub fn should_suppress_snap(&self, desired_translation: Vec3, up: Vec3) -> bool {
        let up_dot = if desired_translation.is_finite() && up.is_finite() {
            desired_translation.dot(up)
        } else {
            0.0
        };
        self.suppress_snap_ticks > 0 || up_dot > 0.0
    }

    pub fn to_snapshot_bytes(&self) -> Result<Vec<u8>, PhysicsError> {
        rmp_serde::to_vec(self).map_err(|err| PhysicsError::SnapshotSerialize(err.to_string()))
    }

    pub fn from_snapshot_bytes(bytes: &[u8]) -> Result<Self, PhysicsError> {
        rmp_serde::from_slice(bytes)
            .map_err(|err| PhysicsError::SnapshotDeserialize(err.to_string()))
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct KccCollision {
    pub hit_entity: Entity,
    pub point: Vec3,
    pub normal: Vec3,
    pub is_dynamic: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct KccMoveResult {
    pub effective_translation: Vec3,
    pub platform_delta: Vec3,
    pub platform_yaw_delta: f32,
    pub substeps_executed: u8,
    pub grounded: bool,
    pub is_sliding_down_slope: bool,
    pub jumped: bool,
    pub hit_ceiling: bool,
    pub collisions: Vec<KccCollision>,
}

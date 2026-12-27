use crate::joints::JointConstraintSet;
use crate::kcc::{
    CharacterMotorConfig, CharacterMotorInput, CharacterMotorState, KccConfig, KccMoveResult,
    KccState,
};
use crate::materials::PhysicsMaterialTable;
use crate::types::{PhysicsConfig, PhysicsError};
use crate::world::{MAX_PHYSICS_SNAPSHOT_BYTES, PhysicsWorld, StepEvents};
use glam::Vec3;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use unbound_engine_core::{
    DirtySet, Entity, HashLayer, PieParticipant, TimeMachineError, TimeMachineParticipant, World,
};

impl TimeMachineParticipant for PhysicsWorld {
    fn hash_layer(&self) -> HashLayer {
        HashLayer::Physics
    }

    fn encode_snapshot_blob(&self) -> Vec<u8> {
        self.to_snapshot_bytes().unwrap_or_default()
    }

    fn decode_snapshot_blob(&mut self, bytes: &[u8]) -> Result<(), TimeMachineError> {
        if bytes.is_empty() {
            return Err(TimeMachineError::ParticipantDecodeFailed {
                participant_name: self.participant_name().to_owned(),
                detail: "empty physics snapshot blob".to_owned(),
            });
        }
        self.restore_from_snapshot_bytes(bytes).map_err(|err| {
            TimeMachineError::ParticipantDecodeFailed {
                participant_name: self.participant_name().to_owned(),
                detail: err.to_string(),
            }
        })
    }
}

#[derive(Serialize)]
struct PhysicsRuntimeBlobRef<'a> {
    world_bytes: &'a [u8],
    kcc_states: &'a BTreeMap<u64, KccState>,
    motor_states: &'a BTreeMap<u64, CharacterMotorState>,
    materials: &'a PhysicsMaterialTable,
    joints: &'a JointConstraintSet,
}

#[derive(Deserialize)]
struct PhysicsRuntimeBlob {
    world_bytes: Vec<u8>,
    kcc_states: BTreeMap<u64, KccState>,
    motor_states: BTreeMap<u64, CharacterMotorState>,
    materials: PhysicsMaterialTable,
    joints: JointConstraintSet,
}

pub struct PhysicsTimeMachineRuntime {
    world: PhysicsWorld,
    initial_config: PhysicsConfig,
    kcc_states: BTreeMap<u64, KccState>,
    motor_states: BTreeMap<u64, CharacterMotorState>,
    materials: PhysicsMaterialTable,
    joints: JointConstraintSet,
    pie_snapshot: Option<Vec<u8>>,
}

impl Default for PhysicsTimeMachineRuntime {
    fn default() -> Self {
        Self::new(PhysicsConfig::default())
    }
}

impl PhysicsTimeMachineRuntime {
    #[must_use]
    pub fn new(config: PhysicsConfig) -> Self {
        Self {
            world: PhysicsWorld::new(config.clone()),
            initial_config: config,
            kcc_states: BTreeMap::new(),
            motor_states: BTreeMap::new(),
            materials: PhysicsMaterialTable::with_defaults(),
            joints: JointConstraintSet::new(),
            pie_snapshot: None,
        }
    }

    #[must_use]
    pub const fn world(&self) -> &PhysicsWorld {
        &self.world
    }

    pub const fn world_mut(&mut self) -> &mut PhysicsWorld {
        &mut self.world
    }

    #[must_use]
    pub const fn materials(&self) -> &PhysicsMaterialTable {
        &self.materials
    }

    pub const fn materials_mut(&mut self) -> &mut PhysicsMaterialTable {
        &mut self.materials
    }

    #[must_use]
    pub const fn joints(&self) -> &JointConstraintSet {
        &self.joints
    }

    pub const fn joints_mut(&mut self) -> &mut JointConstraintSet {
        &mut self.joints
    }

    #[must_use]
    pub fn kcc_state(&self, entity: Entity) -> Option<&KccState> {
        self.kcc_states.get(&entity.to_bits().get())
    }

    pub fn set_kcc_state(&mut self, entity: Entity, state: KccState) {
        self.kcc_states.insert(entity.to_bits().get(), state);
    }

    #[must_use]
    pub fn motor_state(&self, entity: Entity) -> Option<&CharacterMotorState> {
        self.motor_states.get(&entity.to_bits().get())
    }

    pub fn set_motor_state(&mut self, entity: Entity, state: CharacterMotorState) {
        self.motor_states.insert(entity.to_bits().get(), state);
    }

    pub fn sync_from_ecs(&mut self, ecs: &mut World, dirty: &mut DirtySet) {
        self.world.sync_from_ecs(ecs, dirty);
        self.kcc_states
            .retain(|&bits, _| Entity::from_bits(bits).is_some_and(|e| ecs.is_alive(e)));
        self.motor_states
            .retain(|&bits, _| Entity::from_bits(bits).is_some_and(|e| ecs.is_alive(e)));
        for entity in ecs.query_entities_sorted::<&KccState>() {
            if let Ok(state) = ecs.get::<KccState>(entity) {
                self.kcc_states
                    .insert(entity.to_bits().get(), (*state).clone());
            }
        }
        for entity in ecs.query_entities_sorted::<&CharacterMotorState>() {
            if let Ok(state) = ecs.get::<CharacterMotorState>(entity) {
                self.motor_states
                    .insert(entity.to_bits().get(), (*state).clone());
            }
        }
    }

    pub fn sync_to_ecs(&self, ecs: &mut World, dirty: &mut DirtySet) {
        self.world.sync_to_ecs(ecs, dirty);
        for (&bits, state) in &self.kcc_states {
            if let Some(entity) = Entity::from_bits(bits)
                && let Ok(mut world_state) = ecs.get_mut::<KccState>(entity)
            {
                *world_state = state.clone();
            }
        }
        for (&bits, state) in &self.motor_states {
            if let Some(entity) = Entity::from_bits(bits)
                && let Ok(mut world_state) = ecs.get_mut::<CharacterMotorState>(entity)
            {
                *world_state = state.clone();
            }
        }
    }

    pub fn move_character(
        &mut self,
        entity: Entity,
        config: &KccConfig,
        desired_translation: Vec3,
        jump_pressed: bool,
        dt: f32,
    ) -> Result<KccMoveResult, PhysicsError> {
        let bits = entity.to_bits().get();
        let mut state = self.kcc_states.get(&bits).cloned().unwrap_or_default();
        let result = self.world.move_character(
            entity,
            config,
            &mut state,
            desired_translation,
            jump_pressed,
            dt,
        )?;
        self.kcc_states.insert(bits, state);
        Ok(result)
    }

    pub fn step_character_motor(
        &mut self,
        entity: Entity,
        config: &CharacterMotorConfig,
        input: CharacterMotorInput,
        dt: f32,
    ) -> Result<KccMoveResult, PhysicsError> {
        let bits = entity.to_bits().get();
        let mut state = self.motor_states.get(&bits).cloned().unwrap_or_default();
        let result = self
            .world
            .step_character_motor(entity, config, &mut state, input, dt)?;
        self.motor_states.insert(bits, state);
        Ok(result)
    }

    pub fn step(&mut self, dt: f32) -> StepEvents {
        let mut events = StepEvents::default();
        self.step_into(dt, &mut events);
        events
    }

    pub fn step_into(&mut self, dt: f32, out: &mut StepEvents) {
        self.joints.solve(&mut self.world, dt);
        self.world.step_into(dt, out);
    }

    pub fn to_snapshot_bytes(&self) -> Result<Vec<u8>, PhysicsError> {
        let world_bytes = self.world.to_snapshot_bytes()?;
        let payload = PhysicsRuntimeBlobRef {
            world_bytes: &world_bytes,
            kcc_states: &self.kcc_states,
            motor_states: &self.motor_states,
            materials: &self.materials,
            joints: &self.joints,
        };
        rmp_serde::to_vec(&payload).map_err(|err| PhysicsError::SnapshotSerialize(err.to_string()))
    }

    pub fn restore_from_snapshot_bytes(&mut self, bytes: &[u8]) -> Result<(), PhysicsError> {
        if bytes.is_empty() {
            return Err(PhysicsError::SnapshotDeserialize(
                "empty physics runtime snapshot blob".to_owned(),
            ));
        }
        if bytes.len() > MAX_PHYSICS_SNAPSHOT_BYTES {
            return Err(PhysicsError::SnapshotDeserialize(format!(
                "physics runtime snapshot exceeds {MAX_PHYSICS_SNAPSHOT_BYTES} bytes (got {})",
                bytes.len()
            )));
        }
        let decoded: PhysicsRuntimeBlob = rmp_serde::from_slice(bytes)
            .map_err(|err| PhysicsError::SnapshotDeserialize(err.to_string()))?;
        self.world
            .restore_from_snapshot_bytes(&decoded.world_bytes)?;
        self.kcc_states = decoded.kcc_states;
        self.motor_states = decoded.motor_states;
        self.materials = decoded.materials;
        self.joints = decoded.joints;
        Ok(())
    }

    pub fn compute_state_hash(&self) -> Result<[u8; 32], PhysicsError> {
        let bytes = self.to_snapshot_bytes()?;
        Ok(*blake3::hash(&bytes).as_bytes())
    }
}

impl PieParticipant for PhysicsTimeMachineRuntime {
    fn participant_name(&self) -> &'static str {
        "physics"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = self.to_snapshot_bytes().ok();
    }

    fn reset_pie_state(&mut self) {
        self.world = PhysicsWorld::new(self.initial_config.clone());
        self.kcc_states.clear();
        self.motor_states.clear();
        self.materials = PhysicsMaterialTable::with_defaults();
        self.joints.clear();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(bytes) = self.pie_snapshot.take() {
            let _ = self.restore_from_snapshot_bytes(&bytes);
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        self.compute_state_hash().unwrap_or([0; 32])
    }
}

impl TimeMachineParticipant for PhysicsTimeMachineRuntime {
    fn hash_layer(&self) -> HashLayer {
        HashLayer::Physics
    }

    fn encode_snapshot_blob(&self) -> Vec<u8> {
        self.to_snapshot_bytes().unwrap_or_default()
    }

    fn decode_snapshot_blob(&mut self, bytes: &[u8]) -> Result<(), TimeMachineError> {
        self.restore_from_snapshot_bytes(bytes).map_err(|err| {
            TimeMachineError::ParticipantDecodeFailed {
                participant_name: self.participant_name().to_owned(),
                detail: err.to_string(),
            }
        })
    }
}

#[cfg(test)]
mod stability_tests {
    use super::*;

    #[test]
    fn sync_from_ecs_prunes_despawned_kcc_and_motor_states() {
        let mut ecs = World::new();
        let mut dirty = DirtySet::default();
        let mut runtime = PhysicsTimeMachineRuntime::default();

        let alive = ecs.spawn((KccState::default(), CharacterMotorState::default()));
        let transient = ecs.spawn((KccState::default(), CharacterMotorState::default()));

        runtime.sync_from_ecs(&mut ecs, &mut dirty);
        assert!(runtime.kcc_state(alive).is_some());
        assert!(runtime.kcc_state(transient).is_some());
        assert!(runtime.motor_state(alive).is_some());
        assert!(runtime.motor_state(transient).is_some());

        let _ = ecs.despawn(transient);
        runtime.sync_from_ecs(&mut ecs, &mut dirty);
        assert!(runtime.kcc_state(alive).is_some());
        assert!(runtime.kcc_state(transient).is_none());
        assert!(runtime.motor_state(alive).is_some());
        assert!(runtime.motor_state(transient).is_none());
    }

    #[test]
    fn snapshot_restore_rejects_empty_blobs() {
        let mut runtime = PhysicsTimeMachineRuntime::default();
        assert!(runtime.restore_from_snapshot_bytes(&[]).is_err());
        assert!(PhysicsWorld::from_snapshot_bytes(&[]).is_err());
    }
}

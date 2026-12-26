use crate::kcc::{
    CharacterMotorConfig, CharacterMotorInput, CharacterMotorState, KccConfig, KccInput, KccState,
};
use crate::layers::TriggerEvent;
use crate::types::{CollisionEvent, PhysicsConfig, SensorEvent};
use crate::world::PhysicsWorld;
use unbound_engine_core::{EngineApp, EventOverflowPolicy, Plugin, Stage, SystemContext};

pub const DEFAULT_PHYSICS_EVENT_CAPACITY: usize = 4_096;

#[derive(Debug, Default, Clone)]
pub struct PhysicsPlugin {
    pub config: PhysicsConfig,
}

impl PhysicsPlugin {
    #[must_use]
    pub const fn new(config: PhysicsConfig) -> Self {
        Self { config }
    }
}

impl Plugin for PhysicsPlugin {
    fn name(&self) -> &'static str {
        "unbound_engine_physics"
    }

    fn build(&self, app: &mut EngineApp) {
        app.insert_resource(PhysicsWorld::new(self.config.clone()));
        app.register_event_with_policy::<CollisionEvent>(
            Some(DEFAULT_PHYSICS_EVENT_CAPACITY),
            EventOverflowPolicy::DropOldest,
        );
        app.register_event_with_policy::<SensorEvent>(
            Some(DEFAULT_PHYSICS_EVENT_CAPACITY),
            EventOverflowPolicy::DropOldest,
        );
        app.register_event_with_policy::<TriggerEvent>(
            Some(DEFAULT_PHYSICS_EVENT_CAPACITY),
            EventOverflowPolicy::DropOldest,
        );
        app.add_system_with_order(
            Stage::FixedUpdate,
            0,
            "physics_fixed_step",
            physics_fixed_step,
        );
    }
}

pub fn physics_fixed_step(ctx: &mut SystemContext<'_>) {
    let dt = ctx.time.fixed_dt;
    let Some(physics) = ctx.resources.get_mut::<PhysicsWorld>() else {
        return;
    };

    physics.sync_from_ecs(ctx.world, ctx.dirty);

    let kcc_cached = ctx
        .world
        .query_entities_cached::<(&KccConfig, &KccInput, &KccState)>();
    if !kcc_cached.is_empty() {
        let kcc_entities = physics.take_kcc_entities_from(kcc_cached);
        for &entity in &kcc_entities {
            let config = match ctx.world.get::<KccConfig>(entity) {
                Ok(c) => (*c).clone(),
                Err(_) => continue,
            };
            let input = match ctx.world.get::<KccInput>(entity) {
                Ok(i) => *i,
                Err(_) => continue,
            };
            let mut state = match ctx.world.get::<KccState>(entity) {
                Ok(s) => (*s).clone(),
                Err(_) => continue,
            };

            if physics
                .move_character(
                    entity,
                    &config,
                    &mut state,
                    input.desired_translation,
                    input.jump_pressed,
                    dt,
                )
                .is_ok()
            {
                if let Ok(mut world_state) = ctx.world.get_mut::<KccState>(entity) {
                    *world_state = state;
                }
                if let Ok(mut world_input) = ctx.world.get_mut::<KccInput>(entity) {
                    world_input.jump_pressed = false;
                }
            }
        }
        physics.restore_kcc_entities(kcc_entities);
    }

    let motor_cached = ctx.world.query_entities_cached::<(
        &CharacterMotorConfig,
        &CharacterMotorInput,
        &CharacterMotorState,
    )>();
    if !motor_cached.is_empty() {
        let motor_entities = physics.take_motor_entities_from(motor_cached);
        for &entity in &motor_entities {
            let config = match ctx.world.get::<CharacterMotorConfig>(entity) {
                Ok(c) => (*c).clone(),
                Err(_) => continue,
            };
            let input = match ctx.world.get::<CharacterMotorInput>(entity) {
                Ok(i) => *i,
                Err(_) => continue,
            };
            let mut state = match ctx.world.get::<CharacterMotorState>(entity) {
                Ok(s) => (*s).clone(),
                Err(_) => continue,
            };

            if physics
                .step_character_motor(entity, &config, &mut state, input, dt)
                .is_ok()
            {
                if let Ok(mut world_state) = ctx.world.get_mut::<CharacterMotorState>(entity) {
                    *world_state = state;
                }
                if let Ok(mut world_input) = ctx.world.get_mut::<CharacterMotorInput>(entity) {
                    world_input.jump_pressed = false;
                }
            }
        }
        physics.restore_motor_entities(motor_entities);
    }

    physics.step_and_dispatch(dt, ctx.events);
    physics.sync_to_ecs(ctx.world, ctx.dirty);
}

#[cfg(test)]
mod stability_tests {
    use super::*;

    #[test]
    fn physics_plugin_registers_bounded_event_buses() {
        let mut app = EngineApp::new();
        app.add_plugin(PhysicsPlugin::default());

        let collision_cap = app
            .events()
            .bus::<CollisionEvent>()
            .and_then(unbound_engine_core::EventBus::max_capacity);
        let sensor_cap = app
            .events()
            .bus::<SensorEvent>()
            .and_then(unbound_engine_core::EventBus::max_capacity);
        let trigger_cap = app
            .events()
            .bus::<TriggerEvent>()
            .and_then(unbound_engine_core::EventBus::max_capacity);

        assert_eq!(collision_cap, Some(DEFAULT_PHYSICS_EVENT_CAPACITY));
        assert_eq!(sensor_cap, Some(DEFAULT_PHYSICS_EVENT_CAPACITY));
        assert_eq!(trigger_cap, Some(DEFAULT_PHYSICS_EVENT_CAPACITY));
    }
}

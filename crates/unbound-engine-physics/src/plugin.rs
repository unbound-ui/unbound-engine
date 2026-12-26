use crate::kcc::{
    CharacterMotorConfig, CharacterMotorInput, CharacterMotorState, KccConfig, KccInput, KccState,
};
use crate::layers::TriggerEvent;
use crate::types::{CollisionEvent, PhysicsConfig, SensorEvent};
use crate::world::PhysicsWorld;
use unbound_engine_core::{EngineApp, Plugin, Stage, SystemContext};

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
        app.register_event::<CollisionEvent>();
        app.register_event::<SensorEvent>();
        app.register_event::<TriggerEvent>();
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

    let kcc_entities = ctx
        .world
        .query_entities_sorted::<(&KccConfig, &KccInput, &KccState)>();
    for entity in kcc_entities {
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

    let motor_entities = ctx.world.query_entities_sorted::<(
        &CharacterMotorConfig,
        &CharacterMotorInput,
        &CharacterMotorState,
    )>();
    for entity in motor_entities {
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

    let events = physics.step(dt);

    physics.sync_to_ecs(ctx.world, ctx.dirty);
    PhysicsWorld::dispatch_events(events, ctx.events);
}

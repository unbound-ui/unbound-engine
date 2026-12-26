use unbound_engine_animation::{AnimationPlugin, animation_runtime_state_hash};
use unbound_engine_assets::AssetsPlugin;
use unbound_engine_audio::{AudioPlugin, AudioServiceConfig};
use unbound_engine_core::{
    Blake3Hasher, Children, DeterministicRng, EngineApp, EntityFlags, FixedTimestepClock,
    GlobalTransform, LayeredWorldHash, Parent, PieParticipant, Plugin, PreviousTransform,
    SceneLifecycleEvent, Stage, Transform, hash_rng_clock,
};
use unbound_engine_input::{InputPlugin, InputRuntime};
use unbound_engine_nav::{FlowFieldGrid, NavPlugin, NavRuntime, StaggeredScheduler};
use unbound_engine_persist::SceneScopedPersistentRegistry;
use unbound_engine_physics::{KccState, PhysicsConfig, PhysicsPlugin, PhysicsWorld};
use unbound_engine_render::{
    MaterialHandle, RenderExtractPlugin, RenderLayerMask, RetainedR4RenderState,
    RetainedRenderWorld,
};
use unbound_engine_ui::UiPlugin;

use crate::bridge::{
    ANIM_EVENT_BRIDGE_SYSTEM_ORDER, ActivePromptGlyphState, AnimEventBridgeState,
    AnimEventBridgeTable, INPUT_UI_SYNC_BRIDGE_SYSTEM_ORDER, dispatch_animation_events_system,
    sync_input_device_to_ui_system,
};
use crate::scene_manager::{NavEntityAgentRegistry, SceneManager};

pub const DEFAULT_ENGINE_RNG_SEED: u64 = 0x5EED_CAFE_1234_5678;
pub const FIXED_UPDATE_ANIMATION_SYSTEM_NAME: &str = "animation_fixed_step";
pub const FIXED_UPDATE_BRIDGE_ANIM_EVENT_SYSTEM_NAME: &str = "bridge_dispatch_animation_events";
pub const FIXED_UPDATE_PHYSICS_SYSTEM_NAME: &str = "physics_fixed_step";
pub const FIXED_UPDATE_CORE_ORDER_CONTRACT: [&str; 3] = [
    FIXED_UPDATE_ANIMATION_SYSTEM_NAME,
    FIXED_UPDATE_BRIDGE_ANIM_EVENT_SYSTEM_NAME,
    FIXED_UPDATE_PHYSICS_SYSTEM_NAME,
];

#[derive(Debug, Clone)]
pub struct StandardEngineConfig {
    pub fixed_dt: f32,
    pub max_frame_dt: f32,
    pub rng_seed: u64,
    pub physics: PhysicsConfig,
    pub nav_agent_radius: f32,
    pub audio: AudioServiceConfig,
    pub include_render: bool,
    pub include_ui: bool,
    pub include_assets: bool,
}

impl Default for StandardEngineConfig {
    fn default() -> Self {
        let clock = FixedTimestepClock::default();
        Self {
            fixed_dt: clock.fixed_dt(),
            max_frame_dt: clock.max_frame_dt(),
            rng_seed: DEFAULT_ENGINE_RNG_SEED,
            physics: PhysicsConfig::default(),
            nav_agent_radius: 0.4,
            audio: AudioServiceConfig::default(),
            include_render: true,
            include_ui: true,
            include_assets: true,
        }
    }
}

impl StandardEngineConfig {
    #[must_use]
    pub fn headless(rng_seed: u64) -> Self {
        Self {
            rng_seed,
            audio: AudioServiceConfig::headless(),
            ..Self::default()
        }
    }
}

#[derive(Debug, Clone)]
pub struct StandardEnginePlugins {
    config: StandardEngineConfig,
}

impl Default for StandardEnginePlugins {
    fn default() -> Self {
        Self::new(StandardEngineConfig::default())
    }
}

impl StandardEnginePlugins {
    #[must_use]
    pub const fn new(config: StandardEngineConfig) -> Self {
        Self { config }
    }

    #[must_use]
    pub fn headless(rng_seed: u64) -> Self {
        Self::new(StandardEngineConfig::headless(rng_seed))
    }

    #[must_use]
    pub const fn config(&self) -> &StandardEngineConfig {
        &self.config
    }
}

impl Plugin for StandardEnginePlugins {
    fn name(&self) -> &'static str {
        "unbound_engine_standard_plugins"
    }

    fn build(&self, app: &mut EngineApp) {
        app.insert_resource(DeterministicRng::new(self.config.rng_seed));

        if self.config.include_assets {
            app.add_plugin(AssetsPlugin);
        }
        app.add_plugin(InputPlugin::new());
        app.insert_resource(AnimEventBridgeTable::default());
        app.insert_resource(AnimEventBridgeState::default());
        app.insert_resource(ActivePromptGlyphState::default());
        app.add_plugin(AnimationPlugin);
        app.add_system_with_order(
            Stage::FixedUpdate,
            ANIM_EVENT_BRIDGE_SYSTEM_ORDER,
            FIXED_UPDATE_BRIDGE_ANIM_EVENT_SYSTEM_NAME,
            dispatch_animation_events_system,
        );
        app.add_plugin(PhysicsPlugin::new(self.config.physics.clone()));
        app.add_plugin(NavPlugin {
            default_agent_radius: self.config.nav_agent_radius,
        });
        app.add_plugin(AudioPlugin::new(self.config.audio.clone()));
        if self.config.include_ui {
            app.add_plugin(UiPlugin::new());
        }
        if self.config.include_render {
            app.add_plugin(RenderExtractPlugin);
        }
        app.register_event::<SceneLifecycleEvent>();
        app.insert_resource(SceneManager::with_default_cleanup_hooks());
        app.insert_resource(SceneScopedPersistentRegistry::default());
        app.insert_resource(NavEntityAgentRegistry::default());
        app.add_system_with_order(
            Stage::FixedUpdate,
            INPUT_UI_SYNC_BRIDGE_SYSTEM_ORDER,
            "bridge_sync_input_device_to_ui",
            sync_input_device_to_ui_system,
        );
    }
}

#[must_use]
pub fn verify_fixed_update_order_contract(app: &EngineApp) -> bool {
    let names = app.stage_system_names(Stage::FixedUpdate);
    let anim_pos = names
        .iter()
        .position(|&name| name == FIXED_UPDATE_ANIMATION_SYSTEM_NAME);
    let bridge_pos = names
        .iter()
        .position(|&name| name == FIXED_UPDATE_BRIDGE_ANIM_EVENT_SYSTEM_NAME);
    let physics_pos = names
        .iter()
        .position(|&name| name == FIXED_UPDATE_PHYSICS_SYSTEM_NAME);
    matches!(
        (anim_pos, bridge_pos, physics_pos),
        (Some(a), Some(b), Some(p)) if a < b && b < p
    )
}

#[must_use]
pub fn assemble_standard_app(config: StandardEngineConfig) -> EngineApp {
    let clock = FixedTimestepClock::new(config.fixed_dt, config.max_frame_dt);
    let mut app = EngineApp::with_clock(clock);
    app.add_plugin(StandardEnginePlugins::new(config));
    app
}

#[must_use]
pub fn assemble_headless_app(rng_seed: u64) -> EngineApp {
    assemble_standard_app(StandardEngineConfig::headless(rng_seed))
}

#[must_use]
pub fn extract_r4_render_state(app: &EngineApp) -> RetainedR4RenderState {
    app.resources().get::<RetainedRenderWorld>().map_or_else(
        RetainedR4RenderState::default,
        RetainedRenderWorld::r4_render_state,
    )
}

#[must_use]
pub fn has_active_r4_render_state(app: &EngineApp) -> bool {
    app.resources()
        .get::<RetainedRenderWorld>()
        .is_some_and(|retained| !retained.is_r4_empty())
}

#[must_use]
pub fn compute_ecs_layer_hash(app: &EngineApp) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_u64(app.tick());
    hasher.write_u64(app.frame_count());

    let world = app.world();
    let entities = world.entities_sorted();
    hasher.write_u64(entities.len() as u64);

    for &entity in &entities {
        hasher.write_u64(entity.to_bits().get());

        if let Ok(transform) = world.get::<Transform>(entity) {
            hasher.write_bool(true);
            hasher.write_transform(&transform);
        } else {
            hasher.write_bool(false);
        }

        if let Ok(prev) = world.get::<PreviousTransform>(entity) {
            hasher.write_bool(true);
            hasher.write_transform(&prev.0);
        } else {
            hasher.write_bool(false);
        }

        if let Ok(global) = world.get::<GlobalTransform>(entity) {
            hasher.write_bool(true);
            for value in global.matrix().to_cols_array() {
                hasher.write_f32(value);
            }
        } else {
            hasher.write_bool(false);
        }

        if let Ok(flags) = world.get::<EntityFlags>(entity) {
            hasher.write_bool(true);
            hasher.write_u64(flags.bits());
        } else {
            hasher.write_bool(false);
        }

        if let Ok(parent) = world.get::<Parent>(entity) {
            hasher.write_bool(true);
            hasher.write_u64(parent.entity().to_bits().get());
        } else {
            hasher.write_bool(false);
        }

        if let Ok(children) = world.get::<Children>(entity) {
            hasher.write_bool(true);
            hasher.write_u64(children.as_slice().len() as u64);
            for child in children.as_slice() {
                hasher.write_u64(child.to_bits().get());
            }
        } else {
            hasher.write_bool(false);
        }

        if let Ok(kcc) = world.get::<KccState>(entity) {
            hasher.write_bool(true);
            hasher.write_bool(kcc.grounded);
            hasher.write_bool(kcc.is_sliding_down_slope);
            hasher.write_vec3(kcc.last_effective_translation);
            hasher.write_vec3(kcc.last_platform_delta);
            hasher.write_f32(kcc.last_platform_yaw_delta);
            hasher.write_u32(u32::from(kcc.coyote_ticks_remaining));
            hasher.write_u32(u32::from(kcc.jump_buffer_ticks_remaining));
            hasher.write_u32(u32::from(kcc.suppress_snap_ticks));
        } else {
            hasher.write_bool(false);
        }
    }

    let retained_state = app
        .resources()
        .get::<RetainedRenderWorld>()
        .filter(|retained| !retained.is_empty() || !retained.is_r4_empty())
        .map(RetainedRenderWorld::state_hash);
    let has_render_metadata = retained_state.is_some()
        || entities.iter().any(|&entity| {
            world.get::<RenderLayerMask>(entity).is_ok()
                || world.get::<MaterialHandle>(entity).is_ok()
        });

    if has_render_metadata {
        hasher.write_bytes(b"unbound-engine:render-layer-material:v1");
        for &entity in &entities {
            let layer_mask = world.get::<RenderLayerMask>(entity).ok();
            let material_handle = world.get::<MaterialHandle>(entity).ok();
            if layer_mask.is_none() && material_handle.is_none() {
                continue;
            }
            hasher.write_u64(entity.to_bits().get());
            if let Some(mask) = layer_mask {
                hasher.write_bool(true);
                hasher.write_u64(mask.raw());
            } else {
                hasher.write_bool(false);
            }
            if let Some(material) = material_handle {
                hasher.write_bool(true);
                hasher.write_u32(material.raw());
            } else {
                hasher.write_bool(false);
            }
        }
        if let Some(state_hash) = retained_state {
            hasher.write_bool(true);
            hasher.write_bytes(&state_hash);
        } else {
            hasher.write_bool(false);
        }
    }

    if let Some(scene_manager) = app
        .resources()
        .get::<SceneManager>()
        .filter(|manager| !manager.is_empty())
    {
        hasher.write_bytes(b"unbound-engine:scene-manager:v1");
        hasher.write_bytes(&scene_manager.compute_scene_layer_hash());
        if let Some(scene_registry) = app.resources().get::<SceneScopedPersistentRegistry>() {
            hasher.write_bool(true);
            hasher.write_bytes(&scene_registry.state_hash());
        } else {
            hasher.write_bool(false);
        }
    }

    hasher.finalize()
}

#[must_use]
pub fn compute_physics_layer_hash(app: &EngineApp) -> [u8; 32] {
    app.resources()
        .get::<PhysicsWorld>()
        .and_then(|physics| physics.state_hash().ok())
        .unwrap_or([0; 32])
}

#[must_use]
pub fn compute_nav_layer_hash(app: &EngineApp) -> [u8; 32] {
    let nav = app.resources().get::<NavRuntime>();
    let flow = app.resources().get::<FlowFieldGrid>();
    let sched = app.resources().get::<StaggeredScheduler>();

    if nav.is_none() && flow.is_none() && sched.is_none() {
        return [0; 32];
    }

    let mut hasher = Blake3Hasher::new();
    match nav {
        Some(runtime) => {
            hasher.write_bool(true);
            hasher.write_bytes(&runtime.state_hash());
        }
        None => hasher.write_bool(false),
    }
    match flow {
        Some(grid) => {
            hasher.write_bool(true);
            hasher.write_bytes(&grid.state_hash());
        }
        None => hasher.write_bool(false),
    }
    match sched {
        Some(scheduler) => {
            hasher.write_bool(true);
            hasher.write_bytes(&scheduler.state_hash());
        }
        None => hasher.write_bool(false),
    }
    hasher.finalize()
}

#[must_use]
pub fn compute_input_layer_hash(app: &EngineApp) -> [u8; 32] {
    app.resources()
        .get::<InputRuntime>()
        .map_or([0; 32], InputRuntime::input_layer_hash)
}

#[must_use]
pub fn compute_rng_clock_layer_hash(app: &EngineApp) -> [u8; 32] {
    let fallback_rng = DeterministicRng::new(0);
    let rng = app
        .resources()
        .get::<DeterministicRng>()
        .unwrap_or(&fallback_rng);
    hash_rng_clock(rng, app.clock())
}

#[must_use]
pub fn compute_animation_layer_hash(app: &EngineApp) -> [u8; 32] {
    let raw_u64 = animation_runtime_state_hash(app.world());
    let mut hasher = Blake3Hasher::new();
    hasher.write_u64(raw_u64);
    hasher.finalize()
}

#[must_use]
pub fn compute_layered_world_hash_with_ecs(
    app: &EngineApp,
    ecs_hash: [u8; 32],
) -> LayeredWorldHash {
    LayeredWorldHash::from_layers(
        ecs_hash,
        compute_physics_layer_hash(app),
        compute_nav_layer_hash(app),
        compute_input_layer_hash(app),
        compute_rng_clock_layer_hash(app),
        compute_animation_layer_hash(app),
    )
}

#[must_use]
pub fn compute_layered_world_hash(app: &EngineApp) -> LayeredWorldHash {
    let ecs_hash = compute_ecs_layer_hash(app);
    compute_layered_world_hash_with_ecs(app, ecs_hash)
}

#[cfg(any(feature = "debug-overlay", feature = "editor"))]
#[must_use]
pub fn collect_inspector_subsystem_hashes(
    app: &EngineApp,
) -> unbound_engine_inspector::SubsystemHashes {
    unbound_engine_inspector::SubsystemHashes {
        physics_hash: compute_physics_layer_hash(app),
        nav_hash: compute_nav_layer_hash(app),
        input_hash: compute_input_layer_hash(app),
        animation_hash: compute_animation_layer_hash(app),
    }
}

#[cfg(any(feature = "debug-overlay", feature = "editor"))]
#[must_use]
pub fn compute_inspector_layered_world_hash(
    app: &EngineApp,
    registry: &unbound_engine_inspector::InspectorComponentRegistry,
) -> LayeredWorldHash {
    let subsystems = collect_inspector_subsystem_hashes(app);
    unbound_engine_inspector::compute_app_layered_world_hash(app, registry, &subsystems)
}

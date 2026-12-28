use std::sync::Arc;

use unbound_engine_animation::{AnimationPlugin, animation_runtime_state_hash};
use unbound_engine_assets::AssetsPlugin;
use unbound_engine_audio::{AudioPlugin, AudioServiceConfig};
use unbound_engine_core::{
    Blake3Hasher, Children, DeterministicRng, DirtyDomain, EngineApp, EntityFlags,
    FixedTimestepClock, GlobalTransform, LayeredWorldHash, Parent, PieParticipant, Plugin,
    PreviousTransform, Resources, SceneLifecycleEvent, Stage, SystemContext, Transform, World,
    hash_rng_clock,
};
use unbound_engine_input::{InputPlugin, InputRuntime};
use unbound_engine_nav::{FlowFieldGrid, NavPlugin, NavRuntime, StaggeredScheduler};
use unbound_engine_persist::SceneScopedPersistentRegistry;
use unbound_engine_physics::{KccState, PhysicsConfig, PhysicsPlugin, PhysicsWorld};
use unbound_engine_render::{
    ComputeVfxSettingsComponent, DecalClusterSettingsComponent, DiffuseGiSettingsComponent,
    HiZOcclusionCullSettingsComponent, MaterialHandle, RenderExtractPlugin, RenderLayerMask,
    RetainedR4RenderState, RetainedR5RenderState, RetainedRenderWorld, SsgiSettingsComponent,
    VolumetricCloudSettingsComponent, VolumetricFogSettingsComponent,
};
use unbound_engine_ui::UiPlugin;

use crate::bridge::{
    ANIM_EVENT_BRIDGE_SYSTEM_ORDER, ActivePromptGlyphState, AnimEventBridgeState,
    AnimEventBridgeTable, INPUT_UI_SYNC_BRIDGE_SYSTEM_ORDER, dispatch_animation_events_system,
    sync_input_device_to_ui_system,
};
use crate::crash_blackbox::{
    CrashBlackboxRecorder, DEFAULT_CRASH_BLACKBOX_CHECKPOINT_INTERVAL, summarize_input_devices,
};
use crate::scene_manager::{NavEntityAgentRegistry, SceneManager};

pub const DEFAULT_ENGINE_RNG_SEED: u64 = 0x5EED_CAFE_1234_5678;
pub const FIXED_UPDATE_ANIMATION_SYSTEM_NAME: &str = "animation_fixed_step";
pub const FIXED_UPDATE_BRIDGE_ANIM_EVENT_SYSTEM_NAME: &str = "bridge_dispatch_animation_events";
pub const FIXED_UPDATE_PHYSICS_SYSTEM_NAME: &str = "physics_fixed_step";
pub const FIXED_UPDATE_CRASH_BLACKBOX_SYSTEM_ORDER: i32 = 2000;
pub const FIXED_UPDATE_CRASH_BLACKBOX_SYSTEM_NAME: &str = "crash_blackbox_record_tick_boundary";
pub const FIXED_UPDATE_CORE_ORDER_CONTRACT: [&str; 3] = [
    FIXED_UPDATE_ANIMATION_SYSTEM_NAME,
    FIXED_UPDATE_BRIDGE_ANIM_EVENT_SYSTEM_NAME,
    FIXED_UPDATE_PHYSICS_SYSTEM_NAME,
];

#[derive(Debug, Clone)]
pub struct CrashBlackboxHook {
    recorder: Option<Arc<CrashBlackboxRecorder>>,
    checkpoint_interval: u64,
    active_scene_fallback: String,
    recorded_ticks: u64,
}

impl Default for CrashBlackboxHook {
    fn default() -> Self {
        Self::disabled()
    }
}

impl CrashBlackboxHook {
    #[must_use]
    pub const fn disabled() -> Self {
        Self {
            recorder: None,
            checkpoint_interval: DEFAULT_CRASH_BLACKBOX_CHECKPOINT_INTERVAL,
            active_scene_fallback: String::new(),
            recorded_ticks: 0,
        }
    }

    #[must_use]
    pub const fn new(recorder: Arc<CrashBlackboxRecorder>) -> Self {
        Self {
            recorder: Some(recorder),
            checkpoint_interval: DEFAULT_CRASH_BLACKBOX_CHECKPOINT_INTERVAL,
            active_scene_fallback: String::new(),
            recorded_ticks: 0,
        }
    }

    #[must_use]
    pub fn with_checkpoint_interval(mut self, interval: u64) -> Self {
        self.checkpoint_interval = interval.max(1);
        self
    }

    #[must_use]
    pub fn with_active_scene_fallback(mut self, scene: impl Into<String>) -> Self {
        self.active_scene_fallback = scene.into();
        self
    }

    pub fn set_recorder(&mut self, recorder: Option<Arc<CrashBlackboxRecorder>>) {
        self.recorder = recorder;
    }

    #[must_use]
    pub fn recorder(&self) -> Option<&Arc<CrashBlackboxRecorder>> {
        self.recorder.as_ref()
    }

    #[must_use]
    pub fn is_enabled(&self) -> bool {
        self.recorder
            .as_ref()
            .is_some_and(|rec| rec.config().enabled)
    }

    #[must_use]
    pub const fn checkpoint_interval(&self) -> u64 {
        self.checkpoint_interval
    }

    #[must_use]
    pub const fn recorded_ticks(&self) -> u64 {
        self.recorded_ticks
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct R5DefaultSwitches {
    pub hiz_cull: bool,
    pub decal_cluster: bool,
    pub ddgi: bool,
    pub ssgi: bool,
    pub volumetric_fog: bool,
    pub volumetric_cloud: bool,
    pub compute_vfx: bool,
}

impl R5DefaultSwitches {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            hiz_cull: false,
            decal_cluster: false,
            ddgi: false,
            ssgi: false,
            volumetric_fog: false,
            volumetric_cloud: false,
            compute_vfx: false,
        }
    }

    #[must_use]
    pub const fn all_enabled() -> Self {
        Self {
            hiz_cull: true,
            decal_cluster: true,
            ddgi: true,
            ssgi: true,
            volumetric_fog: true,
            volumetric_cloud: true,
            compute_vfx: true,
        }
    }

    #[must_use]
    pub const fn any_enabled(&self) -> bool {
        self.hiz_cull
            || self.decal_cluster
            || self.ddgi
            || self.ssgi
            || self.volumetric_fog
            || self.volumetric_cloud
            || self.compute_vfx
    }

    #[must_use]
    pub const fn with_hiz_cull(mut self, enabled: bool) -> Self {
        self.hiz_cull = enabled;
        self
    }

    #[must_use]
    pub const fn with_decal_cluster(mut self, enabled: bool) -> Self {
        self.decal_cluster = enabled;
        self
    }

    #[must_use]
    pub const fn with_ddgi(mut self, enabled: bool) -> Self {
        self.ddgi = enabled;
        self
    }

    #[must_use]
    pub const fn with_ssgi(mut self, enabled: bool) -> Self {
        self.ssgi = enabled;
        self
    }

    #[must_use]
    pub const fn with_volumetric_fog(mut self, enabled: bool) -> Self {
        self.volumetric_fog = enabled;
        self
    }

    #[must_use]
    pub const fn with_volumetric_cloud(mut self, enabled: bool) -> Self {
        self.volumetric_cloud = enabled;
        self
    }

    #[must_use]
    pub const fn with_compute_vfx(mut self, enabled: bool) -> Self {
        self.compute_vfx = enabled;
        self
    }
}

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
    pub r5_defaults: R5DefaultSwitches,
    pub crash_blackbox: Option<Arc<CrashBlackboxRecorder>>,
    pub crash_blackbox_checkpoint_interval: u64,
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
            r5_defaults: R5DefaultSwitches::default(),
            crash_blackbox: None,
            crash_blackbox_checkpoint_interval: DEFAULT_CRASH_BLACKBOX_CHECKPOINT_INTERVAL,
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

    #[must_use]
    pub const fn with_r5_defaults(mut self, r5_defaults: R5DefaultSwitches) -> Self {
        self.r5_defaults = r5_defaults;
        self
    }

    #[must_use]
    pub fn with_crash_blackbox(mut self, recorder: Arc<CrashBlackboxRecorder>) -> Self {
        self.crash_blackbox = Some(recorder);
        self
    }

    #[must_use]
    pub fn with_crash_blackbox_checkpoint_interval(mut self, interval: u64) -> Self {
        self.crash_blackbox_checkpoint_interval = interval.max(1);
        self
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
            if self.config.r5_defaults.any_enabled() {
                spawn_r5_default_settings_entity(app, self.config.r5_defaults);
            }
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

        let blackbox_hook = match &self.config.crash_blackbox {
            Some(recorder) => CrashBlackboxHook::new(Arc::clone(recorder))
                .with_checkpoint_interval(self.config.crash_blackbox_checkpoint_interval),
            None => CrashBlackboxHook::disabled()
                .with_checkpoint_interval(self.config.crash_blackbox_checkpoint_interval),
        };
        app.insert_resource(blackbox_hook);
        app.add_system_with_order(
            Stage::FixedUpdate,
            FIXED_UPDATE_CRASH_BLACKBOX_SYSTEM_ORDER,
            FIXED_UPDATE_CRASH_BLACKBOX_SYSTEM_NAME,
            crash_blackbox_record_tick_boundary_system,
        );
    }
}

pub fn crash_blackbox_record_tick_boundary_system(ctx: &mut SystemContext<'_>) {
    let (recorder, checkpoint_interval, active_scene_fallback) = {
        let Some(hook) = ctx.resources.get::<CrashBlackboxHook>() else {
            return;
        };
        let Some(rec) = hook.recorder() else {
            return;
        };
        if !rec.config().enabled {
            return;
        }
        (
            Arc::clone(rec),
            hook.checkpoint_interval().max(1),
            hook.active_scene_fallback.clone(),
        )
    };

    let tick = ctx.time.tick;
    let ecs_hash = compute_ecs_layer_hash_from_parts(ctx.world, ctx.resources, tick, tick);
    let physics_hash = compute_physics_layer_hash_from_resources(ctx.resources);
    let nav_hash = compute_nav_layer_hash_from_resources(ctx.resources);
    let input_hash = compute_input_layer_hash_from_resources(ctx.resources);
    let rng_clock_hash = {
        let fallback_rng = DeterministicRng::new(0);
        let rng = ctx
            .resources
            .get::<DeterministicRng>()
            .unwrap_or(&fallback_rng);
        let mut hasher = Blake3Hasher::new();
        hasher.write_u64(rng.state());
        hasher.write_u64(tick);
        hasher.write_f32(ctx.time.fixed_dt);
        hasher.finalize()
    };
    let animation_hash = compute_animation_layer_hash_from_world(ctx.world);
    let layered = LayeredWorldHash::from_layers(
        ecs_hash,
        physics_hash,
        nav_hash,
        input_hash,
        rng_clock_hash,
        animation_hash,
    );

    let active_scene = ctx
        .resources
        .get::<SceneManager>()
        .and_then(|manager| {
            manager
                .stack()
                .active_scenes()
                .last()
                .map(|entry| entry.scene_id.clone())
        })
        .filter(|scene| !scene.is_empty())
        .unwrap_or(active_scene_fallback);

    let (mut input_snapshot, input_devices) = match ctx.resources.get::<InputRuntime>() {
        Some(input) => (
            input.current_snapshot.clone(),
            summarize_input_devices(&input.device_tracker),
        ),
        None => (Default::default(), Vec::new()),
    };
    input_snapshot.tick = tick;

    let record_checkpoint = tick.is_multiple_of(checkpoint_interval);
    if recorder
        .record_tick_boundary(
            tick,
            layered,
            active_scene,
            &input_snapshot,
            input_devices,
            record_checkpoint,
        )
        .is_ok()
        && let Some(hook) = ctx.resources.get_mut::<CrashBlackboxHook>()
    {
        hook.recorded_ticks = hook.recorded_ticks.saturating_add(1);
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

fn spawn_r5_default_settings_entity(app: &mut EngineApp, switches: R5DefaultSwitches) {
    let entity = app.world_mut().spawn(());
    if switches.hiz_cull {
        let _ = app
            .world_mut()
            .insert_one(entity, HiZOcclusionCullSettingsComponent::enabled());
    }
    if switches.decal_cluster {
        let _ = app
            .world_mut()
            .insert_one(entity, DecalClusterSettingsComponent::enabled());
    }
    if switches.ddgi {
        let _ = app
            .world_mut()
            .insert_one(entity, DiffuseGiSettingsComponent::enabled());
    }
    if switches.ssgi {
        let _ = app
            .world_mut()
            .insert_one(entity, SsgiSettingsComponent::enabled());
    }
    if switches.volumetric_fog {
        let _ = app
            .world_mut()
            .insert_one(entity, VolumetricFogSettingsComponent::enabled());
    }
    if switches.volumetric_cloud {
        let _ = app
            .world_mut()
            .insert_one(entity, VolumetricCloudSettingsComponent::enabled());
    }
    if switches.compute_vfx {
        let _ = app
            .world_mut()
            .insert_one(entity, ComputeVfxSettingsComponent::enabled());
    }
    app.dirty_mut().mark(DirtyDomain::Render, entity);
}

#[must_use]
pub fn extract_r5_render_state(app: &EngineApp) -> RetainedR5RenderState {
    app.resources().get::<RetainedRenderWorld>().map_or_else(
        RetainedR5RenderState::default,
        RetainedRenderWorld::r5_render_state,
    )
}

#[must_use]
pub fn has_active_r5_render_state(app: &EngineApp) -> bool {
    app.resources()
        .get::<RetainedRenderWorld>()
        .is_some_and(|retained| !retained.is_r5_empty())
}

fn compute_ecs_layer_hash_from_parts(
    world: &World,
    resources: &Resources,
    tick: u64,
    frame_count: u64,
) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_u64(tick);
    hasher.write_u64(frame_count);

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

    let retained_state = resources
        .get::<RetainedRenderWorld>()
        .filter(|retained| {
            !retained.is_empty() || !retained.is_r4_empty() || !retained.is_r5_empty()
        })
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

    if let Some(scene_manager) = resources
        .get::<SceneManager>()
        .filter(|manager| !manager.is_empty())
    {
        hasher.write_bytes(b"unbound-engine:scene-manager:v1");
        hasher.write_bytes(&scene_manager.compute_scene_layer_hash());
        if let Some(scene_registry) = resources.get::<SceneScopedPersistentRegistry>() {
            hasher.write_bool(true);
            hasher.write_bytes(&scene_registry.state_hash());
        } else {
            hasher.write_bool(false);
        }
    }

    hasher.finalize()
}

fn compute_physics_layer_hash_from_resources(resources: &Resources) -> [u8; 32] {
    resources
        .get::<PhysicsWorld>()
        .and_then(|physics| physics.state_hash().ok())
        .unwrap_or([0; 32])
}

fn compute_nav_layer_hash_from_resources(resources: &Resources) -> [u8; 32] {
    let nav = resources.get::<NavRuntime>();
    let flow = resources.get::<FlowFieldGrid>();
    let sched = resources.get::<StaggeredScheduler>();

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

fn compute_input_layer_hash_from_resources(resources: &Resources) -> [u8; 32] {
    resources
        .get::<InputRuntime>()
        .map_or([0; 32], InputRuntime::input_layer_hash)
}

fn compute_animation_layer_hash_from_world(world: &World) -> [u8; 32] {
    let raw_u64 = animation_runtime_state_hash(world);
    let mut hasher = Blake3Hasher::new();
    hasher.write_u64(raw_u64);
    hasher.finalize()
}

#[must_use]
pub fn compute_ecs_layer_hash(app: &EngineApp) -> [u8; 32] {
    compute_ecs_layer_hash_from_parts(app.world(), app.resources(), app.tick(), app.frame_count())
}

#[must_use]
pub fn compute_physics_layer_hash(app: &EngineApp) -> [u8; 32] {
    compute_physics_layer_hash_from_resources(app.resources())
}

#[must_use]
pub fn compute_nav_layer_hash(app: &EngineApp) -> [u8; 32] {
    compute_nav_layer_hash_from_resources(app.resources())
}

#[must_use]
pub fn compute_input_layer_hash(app: &EngineApp) -> [u8; 32] {
    compute_input_layer_hash_from_resources(app.resources())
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
    compute_animation_layer_hash_from_world(app.world())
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

#[cfg(any(feature = "debug-overlay", feature = "editor", feature = "live-ctl"))]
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

#[cfg(any(feature = "debug-overlay", feature = "editor", feature = "live-ctl"))]
#[must_use]
pub fn compute_inspector_layered_world_hash(
    app: &EngineApp,
    registry: &unbound_engine_inspector::InspectorComponentRegistry,
) -> LayeredWorldHash {
    let subsystems = collect_inspector_subsystem_hashes(app);
    unbound_engine_inspector::compute_app_layered_world_hash(app, registry, &subsystems)
}

#[cfg(any(feature = "debug-overlay", feature = "editor", feature = "live-ctl"))]
pub fn sync_live_ctl_subsystems(
    app: &EngineApp,
    dispatcher: &mut unbound_engine_inspector::LiveCtlDispatcher,
) {
    dispatcher.set_subsystems(collect_inspector_subsystem_hashes(app));
}

#[cfg(any(feature = "debug-overlay", feature = "editor", feature = "live-ctl"))]
#[must_use]
pub fn create_live_ctl_dispatcher(
    app: &EngineApp,
    inspector: unbound_engine_inspector::HeadlessInspector,
    config: unbound_engine_inspector::LiveCtlConfig,
) -> unbound_engine_inspector::LiveCtlDispatcher {
    let mut dispatcher =
        unbound_engine_inspector::LiveCtlDispatcher::with_config(inspector, config);
    sync_live_ctl_subsystems(app, &mut dispatcher);
    dispatcher
}

//! L3 `EngineApp` 标准装配器与 [`LayeredWorldHash`] 6 子层实时聚合计算辅助函数。
//!
//! 本模块统一装配核心与全部 L1 子系统插件，并提供开箱即用的 6 子层确定性世界状态哈希
//! 聚合函数（`ecs` / `physics` / `nav` / `input` / `rng_clock` / `animation`），
//! 供 `.replay` 检查点、PIE 退出零泄漏断言与 `inspector` 二分定位直接消费。

use unbound_engine_animation::{AnimationPlugin, animation_runtime_state_hash};
use unbound_engine_assets::AssetsPlugin;
use unbound_engine_audio::{AudioPlugin, AudioServiceConfig};
use unbound_engine_core::{
    Blake3Hasher, Children, DeterministicRng, EngineApp, EntityFlags, FixedTimestepClock,
    GlobalTransform, LayeredWorldHash, Parent, PieParticipant, Plugin, PreviousTransform,
    Transform, hash_rng_clock,
};
use unbound_engine_input::{InputPlugin, InputRuntime};
use unbound_engine_nav::{FlowFieldGrid, NavPlugin, NavRuntime, StaggeredScheduler};
use unbound_engine_physics::{KccState, PhysicsConfig, PhysicsPlugin, PhysicsWorld};
use unbound_engine_render::{
    MaterialHandle, RenderExtractPlugin, RenderLayerMask, RetainedRenderWorld,
};
use unbound_engine_ui::UiPlugin;

/// 默认固定步长时钟种子（用于未显式指定随机种子的标准装配）。
pub const DEFAULT_ENGINE_RNG_SEED: u64 = 0x5EED_CAFE_1234_5678;

/// 标准 [`EngineApp`] 装配配置（支持无头 CI 与常规桌面两种默认档位）。
#[derive(Debug, Clone)]
pub struct StandardEngineConfig {
    /// 固定仿真步长（秒，默认 `1/60`）。
    pub fixed_dt: f32,
    /// 单帧最大允许步长上限（秒，默认 `0.1`）。
    pub max_frame_dt: f32,
    /// 核心确定性伪随机数种子。
    pub rng_seed: u64,
    /// 物理子系统配置。
    pub physics: PhysicsConfig,
    /// 导航默认代理半径（米）。
    pub nav_agent_radius: f32,
    /// 音频服务配置（无头模式强制 `NullAudioBackend`）。
    pub audio: AudioServiceConfig,
    /// 是否安装 `RenderExtractPlugin`。
    pub include_render: bool,
    /// 是否安装 `UiPlugin`。
    pub include_ui: bool,
    /// 是否安装 `AssetsPlugin`。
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
    /// 构造 100% 纯 CPU 无头确定性装配配置（音频强制使用 `NullAudioBackend`）。
    #[must_use]
    pub fn headless(rng_seed: u64) -> Self {
        Self {
            rng_seed,
            audio: AudioServiceConfig::headless(),
            ..Self::default()
        }
    }
}

/// 标准引擎插件集合：按确定性顺序向 [`EngineApp`] 装配核心与全部 L1 子系统。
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
    /// 以指定配置构造标准插件集合。
    #[must_use]
    pub const fn new(config: StandardEngineConfig) -> Self {
        Self { config }
    }

    /// 构造纯 CPU 无头测试与 CI 专用插件集合。
    #[must_use]
    pub fn headless(rng_seed: u64) -> Self {
        Self::new(StandardEngineConfig::headless(rng_seed))
    }

    /// 返回当前生效的装配配置。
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
        app.add_plugin(PhysicsPlugin::new(self.config.physics.clone()));
        app.add_plugin(AnimationPlugin);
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
    }
}

/// 按给定 [`StandardEngineConfig`] 一站式创建并装配标准 [`EngineApp`]。
#[must_use]
pub fn assemble_standard_app(config: StandardEngineConfig) -> EngineApp {
    let clock = FixedTimestepClock::new(config.fixed_dt, config.max_frame_dt);
    let mut app = EngineApp::with_clock(clock);
    app.add_plugin(StandardEnginePlugins::new(config));
    app
}

/// 一站式创建纯 CPU 无头确定性 [`EngineApp`]（含全部 L1 子系统与 `NullAudioBackend`）。
#[must_use]
pub fn assemble_headless_app(rng_seed: u64) -> EngineApp {
    assemble_standard_app(StandardEngineConfig::headless(rng_seed))
}

/// 计算 [`EngineApp`] 中核心 ECS 实体与基础组件的 32 字节确定性 `BLAKE3` 哈希（`ecs_hash`）。
///
/// 严格按实体 ID 升序遍历，规范化 `-0.0` 与 `NaN`，覆盖实体数量、核心位姿、层级关系、
/// 实体状态位标志、渲染层掩码与通用材质句柄、运动学角色控制器运行态以及保留式渲染世界状态。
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

    // 稀疏尾部扩展：仅当存在渲染分层/材质句柄或保留式渲染世界非空时写入域分离段，
    // 既保证新状态完整纳入确定性哈希，又与既有无渲染组件 `.replay` 黄金样本逐字节兼容。
    let retained_state = app
        .resources()
        .get::<RetainedRenderWorld>()
        .filter(|retained| !retained.is_empty())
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

    hasher.finalize()
}

/// 计算 [`EngineApp`] 中物理子层的 32 字节确定性 `BLAKE3` 哈希（`physics_hash`）。
#[must_use]
pub fn compute_physics_layer_hash(app: &EngineApp) -> [u8; 32] {
    app.resources()
        .get::<PhysicsWorld>()
        .and_then(|physics| physics.state_hash().ok())
        .unwrap_or([0; 32])
}

/// 计算 [`EngineApp`] 中导航子层的 32 字节确定性 `BLAKE3` 哈希（`nav_hash`）。
///
/// 自动汇总 `NavRuntime` 以及可选注册的 `FlowFieldGrid` 与 `StaggeredScheduler`。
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

/// 计算 [`EngineApp`] 中输入子层的 32 字节确定性 `BLAKE3` 哈希（`input_hash`）。
#[must_use]
pub fn compute_input_layer_hash(app: &EngineApp) -> [u8; 32] {
    app.resources()
        .get::<InputRuntime>()
        .map_or([0; 32], InputRuntime::input_layer_hash)
}

/// 计算 [`EngineApp`] 中 RNG 与固定步长时钟子层的 32 字节确定性 `BLAKE3` 哈希（`rng_clock_hash`）。
#[must_use]
pub fn compute_rng_clock_layer_hash(app: &EngineApp) -> [u8; 32] {
    let fallback_rng = DeterministicRng::new(0);
    let rng = app
        .resources()
        .get::<DeterministicRng>()
        .unwrap_or(&fallback_rng);
    hash_rng_clock(rng, app.clock())
}

/// 计算 [`EngineApp`] 中骨骼动画与补间子层的 32 字节确定性 `BLAKE3` 哈希（`animation_hash`）。
#[must_use]
pub fn compute_animation_layer_hash(app: &EngineApp) -> [u8; 32] {
    let raw_u64 = animation_runtime_state_hash(app.world());
    let mut hasher = Blake3Hasher::new();
    hasher.write_u64(raw_u64);
    hasher.finalize()
}

/// 使用外部提供的 `ecs_hash` 与 [`EngineApp`] 中其余 5 个子层实时聚合计算 [`LayeredWorldHash`]。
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

/// 实时汇总 [`EngineApp`] 全部 6 个子层（ECS/Physics/Nav/Input/RngClock/Animation）
/// 计算完整确定性 [`LayeredWorldHash`]，供 `.replay` 检查点与失步二分诊断开箱即用。
#[must_use]
pub fn compute_layered_world_hash(app: &EngineApp) -> LayeredWorldHash {
    let ecs_hash = compute_ecs_layer_hash(app);
    compute_layered_world_hash_with_ecs(app, ecs_hash)
}

/// 从 [`EngineApp`] 采集供 `unbound-engine-inspector` 消费的 4 项 L1 子系统哈希。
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

/// 结合 [`unbound_engine_inspector::InspectorComponentRegistry`] 与 L1 子系统哈希计算完整 [`LayeredWorldHash`]。
#[cfg(any(feature = "debug-overlay", feature = "editor"))]
#[must_use]
pub fn compute_inspector_layered_world_hash(
    app: &EngineApp,
    registry: &unbound_engine_inspector::InspectorComponentRegistry,
) -> LayeredWorldHash {
    let subsystems = collect_inspector_subsystem_hashes(app);
    unbound_engine_inspector::compute_app_layered_world_hash(app, registry, &subsystems)
}

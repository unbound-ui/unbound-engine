//! 全 9 类隐式状态 PIE（Play-In-Editor）零泄漏适配器与统一装配容器。
//!
//! 严格对齐架构规范 9 类易泄漏隐式状态矩阵：
//! 1. Core 运行态（`DeterministicRng` / `FixedTimestepClock` / `SpatialHashGrid` / `SpatialHashGrid3D` / `DirtySet`）
//! 2. Physics（`PhysicsWorld` 刚体/碰撞体/句柄表/求解管线）
//! 3. Nav（`NavRuntime` + 可选 `FlowFieldGrid` + `StaggeredScheduler`）
//! 4. Animation（`AnimatedSkeleton` + `TweenPlayer` 播放槽位/姿态/挂点/Root Motion）
//! 5. Audio（`AudioService` 活跃声部/冷却表/幂等去重表/混音与听众状态）
//! 6. Assets ReloadQueue（`ReloadDebounceQueue` 防抖与退避重试队列）
//! 7. Input（`InputRuntime` 直接实现 `PieParticipant`）
//! 8. UI（`UiRuntime` 界面栈/焦点陷阱/输入穿透仲裁/锁定键/HUD 池/投影挂点）
//! 9. Render/Camera（保留式渲染世界/骨骼池/相机提取/调试线框/显隐策略/诊断/跟随与弹簧臂/锁定相机）

use unbound_engine_animation::{AnimatedSkeleton, TweenPlayer};
use unbound_engine_assets::ReloadDebounceQueue;
use unbound_engine_audio::{AudioBus, AudioPieSnapshot, AudioService, AudioServiceConfig};
use unbound_engine_core::{
    Blake3Hasher, DeterministicRng, DirtyDomain, DirtySet, EngineApp, FixedTimestepClock,
    LayeredWorldHash, PieParticipant, SpatialHashGrid, SpatialHashGrid3D, hash_rng_clock,
};
use unbound_engine_input::InputRuntime;
use unbound_engine_nav::{FlowFieldGrid, NavRuntime, StaggeredScheduler};
use unbound_engine_physics::{PhysicsConfig, PhysicsWorld};
use unbound_engine_render::{
    DebugWireframeQueue, ExtractedCameras, FollowCameraRig, RenderDiagnosticsResource,
    RetainedRenderWorld, SkinMatrixPalette, SpringArmState, TargetLockCameraRig, VisibilityPolicy,
};
use unbound_engine_ui::{UiRuntime, UiRuntimePieSnapshot};

use crate::assembly::compute_ecs_layer_hash;

const ALL_DIRTY_DOMAINS: [DirtyDomain; 7] = [
    DirtyDomain::Transform,
    DirtyDomain::Hierarchy,
    DirtyDomain::Render,
    DirtyDomain::Physics,
    DirtyDomain::Animation,
    DirtyDomain::Audio,
    DirtyDomain::Ui,
];

// ============================================================================
// 1. Core 运行态（RNG / Clock / SpatialHashGrid / DirtySet）
// ============================================================================

#[derive(Debug, Clone)]
struct CoreRuntimePieSnapshot {
    rng_state: u64,
    clock: FixedTimestepClock,
    spatial_2d_cell_size: f32,
    spatial_3d_cell_size: f32,
}

/// 第 1 类 PIE 参与者：封装核心确定性 RNG、固定步长时钟、2D/3D 空间网格与 `DirtySet`。
#[derive(Debug)]
pub struct CoreRuntimePieParticipant {
    rng: DeterministicRng,
    clock: FixedTimestepClock,
    spatial_2d: SpatialHashGrid,
    spatial_3d: SpatialHashGrid3D,
    dirty: DirtySet,
    snapshot: Option<CoreRuntimePieSnapshot>,
}

impl CoreRuntimePieParticipant {
    /// 以指定随机种子与默认固定步长时钟构造核心运行态 PIE 参与者。
    #[must_use]
    pub fn new(rng_seed: u64) -> Self {
        Self::with_clock(rng_seed, FixedTimestepClock::default())
    }

    /// 以指定随机种子与固定步长时钟构造核心运行态 PIE 参与者。
    #[must_use]
    pub fn with_clock(rng_seed: u64, clock: FixedTimestepClock) -> Self {
        Self {
            rng: DeterministicRng::new(rng_seed),
            clock,
            spatial_2d: SpatialHashGrid::new(2.0),
            spatial_3d: SpatialHashGrid3D::new(2.0),
            dirty: DirtySet::new(),
            snapshot: None,
        }
    }

    /// 返回受控随机数生成器只读引用。
    #[must_use]
    pub const fn rng(&self) -> &DeterministicRng {
        &self.rng
    }

    /// 返回受控随机数生成器可变引用。
    pub fn rng_mut(&mut self) -> &mut DeterministicRng {
        &mut self.rng
    }

    /// 返回固定步长时钟只读引用。
    #[must_use]
    pub const fn clock(&self) -> &FixedTimestepClock {
        &self.clock
    }

    /// 返回固定步长时钟可变引用。
    pub fn clock_mut(&mut self) -> &mut FixedTimestepClock {
        &mut self.clock
    }

    /// 返回 2D 空间网格只读引用。
    #[must_use]
    pub const fn spatial_2d(&self) -> &SpatialHashGrid {
        &self.spatial_2d
    }

    /// 返回 2D 空间网格可变引用。
    pub fn spatial_2d_mut(&mut self) -> &mut SpatialHashGrid {
        &mut self.spatial_2d
    }

    /// 返回 3D 空间网格只读引用。
    #[must_use]
    pub const fn spatial_3d(&self) -> &SpatialHashGrid3D {
        &self.spatial_3d
    }

    /// 返回 3D 空间网格可变引用。
    pub fn spatial_3d_mut(&mut self) -> &mut SpatialHashGrid3D {
        &mut self.spatial_3d
    }

    /// 返回脏实体集合只读引用。
    #[must_use]
    pub const fn dirty(&self) -> &DirtySet {
        &self.dirty
    }

    /// 返回脏实体集合可变引用。
    pub fn dirty_mut(&mut self) -> &mut DirtySet {
        &mut self.dirty
    }

    /// 计算 `HashLayer::RngClock` 对应的 32 字节标准摘要。
    #[must_use]
    pub fn rng_clock_layer_hash(&self) -> [u8; 32] {
        hash_rng_clock(&self.rng, &self.clock)
    }
}

impl PieParticipant for CoreRuntimePieParticipant {
    fn participant_name(&self) -> &'static str {
        "core_runtime"
    }

    fn capture_pie_snapshot(&mut self) {
        self.snapshot = Some(CoreRuntimePieSnapshot {
            rng_state: self.rng.state(),
            clock: self.clock,
            spatial_2d_cell_size: self.spatial_2d.cell_size(),
            spatial_3d_cell_size: self.spatial_3d.cell_size(),
        });
    }

    fn reset_pie_state(&mut self) {
        self.spatial_2d.clear();
        self.spatial_2d.prune_empty_buckets();
        self.spatial_3d.clear();
        self.spatial_3d.prune_empty_buckets();
        self.dirty.clear_all();
        self.clock.reset();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.snapshot.take() {
            self.rng = DeterministicRng::new(saved.rng_state);
            self.clock = saved.clock;
            self.spatial_2d = SpatialHashGrid::new(saved.spatial_2d_cell_size);
            self.spatial_3d = SpatialHashGrid3D::new(saved.spatial_3d_cell_size);
            self.dirty.clear_all();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(&self.rng_clock_layer_hash());
        hasher.write_f32(self.spatial_2d.cell_size());
        hasher.write_u64(self.spatial_2d.bucket_count() as u64);
        hasher.write_f32(self.spatial_3d.cell_size());
        hasher.write_u64(self.spatial_3d.bucket_count() as u64);
        hasher.write_u64(self.dirty.total_len() as u64);
        for domain in ALL_DIRTY_DOMAINS {
            let entities = self.dirty.entities(domain);
            hasher.write_u64(entities.len() as u64);
            for entity in entities {
                hasher.write_u64(entity.to_bits().get());
            }
        }
        hasher.finalize()
    }
}

// ============================================================================
// 2. Physics（rapier3d 物理世界与快照回滚）
// ============================================================================

/// 第 2 类 PIE 参与者：封装 [`PhysicsWorld`] 并通过二进制快照实现零残留回滚。
pub struct PhysicsPieParticipant {
    config: PhysicsConfig,
    world: PhysicsWorld,
    snapshot_bytes: Option<Vec<u8>>,
}

impl Default for PhysicsPieParticipant {
    fn default() -> Self {
        Self::new(PhysicsConfig::default())
    }
}

impl PhysicsPieParticipant {
    /// 以指定物理配置构造物理 PIE 参与者。
    #[must_use]
    pub fn new(config: PhysicsConfig) -> Self {
        let world = PhysicsWorld::new(config.clone());
        Self {
            config,
            world,
            snapshot_bytes: None,
        }
    }

    /// 包装已有 [`PhysicsWorld`] 实例。
    #[must_use]
    pub fn from_world(config: PhysicsConfig, world: PhysicsWorld) -> Self {
        Self {
            config,
            world,
            snapshot_bytes: None,
        }
    }

    /// 返回底层 [`PhysicsWorld`] 只读引用。
    #[must_use]
    pub const fn world(&self) -> &PhysicsWorld {
        &self.world
    }

    /// 返回底层 [`PhysicsWorld`] 可变引用。
    pub fn world_mut(&mut self) -> &mut PhysicsWorld {
        &mut self.world
    }
}

impl PieParticipant for PhysicsPieParticipant {
    fn participant_name(&self) -> &'static str {
        "physics"
    }

    fn capture_pie_snapshot(&mut self) {
        self.snapshot_bytes = self.world.to_snapshot_bytes().ok();
    }

    fn reset_pie_state(&mut self) {
        self.world = PhysicsWorld::new(self.config.clone());
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(bytes) = self.snapshot_bytes.take() {
            let _ = self.world.restore_from_snapshot_bytes(&bytes);
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        self.world.state_hash().unwrap_or([0; 32])
    }
}

// ============================================================================
// 3. Nav（NavRuntime + 可选 FlowFieldGrid + StaggeredScheduler）
// ============================================================================

/// 第 3 类 PIE 参与者：聚合 3D [`NavRuntime`]、可选 2D [`FlowFieldGrid`] 与分帧 [`StaggeredScheduler`]。
pub struct NavPieParticipant {
    runtime: NavRuntime,
    flow_field: Option<FlowFieldGrid>,
    scheduler: StaggeredScheduler,
}

impl Default for NavPieParticipant {
    fn default() -> Self {
        Self::new(0.4)
    }
}

impl NavPieParticipant {
    /// 以指定默认代理半径构造导航 PIE 参与者。
    #[must_use]
    pub fn new(default_agent_radius: f32) -> Self {
        Self {
            runtime: NavRuntime::new(default_agent_radius),
            flow_field: None,
            scheduler: StaggeredScheduler::new(1).expect("staggered scheduler stride 1 is valid"),
        }
    }

    /// 挂载全整数二维流场网格。
    #[must_use]
    pub fn with_flow_field(mut self, grid: FlowFieldGrid) -> Self {
        self.flow_field = Some(grid);
        self
    }

    /// 返回 3D [`NavRuntime`] 只读引用。
    #[must_use]
    pub const fn runtime(&self) -> &NavRuntime {
        &self.runtime
    }

    /// 返回 3D [`NavRuntime`] 可变引用。
    pub fn runtime_mut(&mut self) -> &mut NavRuntime {
        &mut self.runtime
    }

    /// 返回可选 2D [`FlowFieldGrid`] 只读引用。
    #[must_use]
    pub const fn flow_field(&self) -> Option<&FlowFieldGrid> {
        self.flow_field.as_ref()
    }

    /// 返回可选 2D [`FlowFieldGrid`] 可变引用。
    pub fn flow_field_mut(&mut self) -> Option<&mut FlowFieldGrid> {
        self.flow_field.as_mut()
    }

    /// 返回分帧调度器只读引用。
    #[must_use]
    pub const fn scheduler(&self) -> &StaggeredScheduler {
        &self.scheduler
    }

    /// 返回分帧调度器可变引用。
    pub fn scheduler_mut(&mut self) -> &mut StaggeredScheduler {
        &mut self.scheduler
    }
}

impl PieParticipant for NavPieParticipant {
    fn participant_name(&self) -> &'static str {
        "nav"
    }

    fn capture_pie_snapshot(&mut self) {
        self.runtime.capture_pie_snapshot();
        if let Some(grid) = &mut self.flow_field {
            grid.capture_pie_snapshot();
        }
        self.scheduler.capture_pie_snapshot();
    }

    fn reset_pie_state(&mut self) {
        self.runtime.reset_pie_state();
        if let Some(grid) = &mut self.flow_field {
            grid.reset_pie_state();
        }
        self.scheduler.reset_pie_state();
    }

    fn restore_pie_snapshot(&mut self) {
        self.runtime.restore_pie_snapshot();
        if let Some(grid) = &mut self.flow_field {
            grid.restore_pie_snapshot();
        }
        self.scheduler.restore_pie_snapshot();
    }

    fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(&self.runtime.state_hash());
        match &self.flow_field {
            Some(grid) => {
                hasher.write_bool(true);
                hasher.write_bytes(&grid.state_hash());
            }
            None => hasher.write_bool(false),
        }
        hasher.write_bytes(&self.scheduler.state_hash());
        hasher.finalize()
    }
}

// ============================================================================
// 4. Animation（骨骼播放器 / 姿态 / 挂点 / Root Motion / 补间）
// ============================================================================

#[derive(Debug, Clone)]
struct AnimationPieSnapshot {
    skeletons: Vec<AnimatedSkeleton>,
    tweens: Vec<TweenPlayer>,
}

/// 第 4 类 PIE 参与者：封装场景骨骼动画与补间播放器运行态，支持完整快照与零残留复位。
#[derive(Debug, Default, Clone)]
pub struct AnimationPieParticipant {
    skeletons: Vec<AnimatedSkeleton>,
    tweens: Vec<TweenPlayer>,
    snapshot: Option<AnimationPieSnapshot>,
}

impl AnimationPieParticipant {
    /// 构造空动画 PIE 参与者。
    #[must_use]
    pub const fn new() -> Self {
        Self {
            skeletons: Vec::new(),
            tweens: Vec::new(),
            snapshot: None,
        }
    }

    /// 注册受管理的骨骼动画组件副本。
    pub fn push_skeleton(&mut self, skeleton: AnimatedSkeleton) -> usize {
        let idx = self.skeletons.len();
        self.skeletons.push(skeleton);
        idx
    }

    /// 注册受管理的补间播放器。
    pub fn push_tween_player(&mut self, player: TweenPlayer) -> usize {
        let idx = self.tweens.len();
        self.tweens.push(player);
        idx
    }

    /// 返回全部骨骼动画切片。
    #[must_use]
    pub fn skeletons(&self) -> &[AnimatedSkeleton] {
        &self.skeletons
    }

    /// 返回全部骨骼动画可变切片。
    pub fn skeletons_mut(&mut self) -> &mut [AnimatedSkeleton] {
        &mut self.skeletons
    }

    /// 返回全部补间播放器切片。
    #[must_use]
    pub fn tweens(&self) -> &[TweenPlayer] {
        &self.tweens
    }

    /// 返回全部补间播放器可变切片。
    pub fn tweens_mut(&mut self) -> &mut [TweenPlayer] {
        &mut self.tweens
    }
}

impl PieParticipant for AnimationPieParticipant {
    fn participant_name(&self) -> &'static str {
        "animation"
    }

    fn capture_pie_snapshot(&mut self) {
        self.snapshot = Some(AnimationPieSnapshot {
            skeletons: self.skeletons.clone(),
            tweens: self.tweens.clone(),
        });
    }

    fn reset_pie_state(&mut self) {
        for anim in &mut self.skeletons {
            anim.reset_pie_state();
        }
        for tween in &mut self.tweens {
            tween.reset_all();
        }
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.snapshot.take() {
            self.skeletons = saved.skeletons;
            self.tweens = saved.tweens;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_u64(self.skeletons.len() as u64);
        for anim in &self.skeletons {
            hasher.write_u64(anim.pose.state_hash());
            hasher.write_u64(anim.player.layers().len() as u64);
            for layer in anim.player.layers() {
                hasher.write_f32(layer.weight);
                hasher.write_u64(layer.slots().len() as u64);
                for slot in layer.slots() {
                    hasher.write_u64(slot.clip_index as u64);
                    hasher.write_f32(slot.time);
                    hasher.write_f32(slot.weight);
                    hasher.write_bool(slot.is_fading_out());
                }
            }
            hasher.write_vec3(anim.last_root_motion.delta_translation);
            hasher.write_f32(anim.last_root_motion.delta_yaw);
            hasher.write_u64(anim.sockets.len() as u64);
            for (name, socket) in anim.sockets.sockets() {
                hasher.write_str(name);
                for val in socket.world_matrix().to_cols_array() {
                    hasher.write_f32(val);
                }
            }
        }

        hasher.write_u64(self.tweens.len() as u64);
        for tween_player in &self.tweens {
            hasher.write_u64(tween_player.tweens().len() as u64);
            for tween in tween_player.tweens() {
                hasher.write_f32(tween.progress());
                hasher.write_bool(tween.is_finished());
            }
        }
        hasher.finalize()
    }
}

// ============================================================================
// 5. Audio（AudioService 声部 / 冷却表 / 幂等键 / 混音与听众）
// ============================================================================

/// 第 5 类 PIE 参与者：封装 [`AudioService`]，退出 PIE 时强制 `stop_all` 并还原编辑态混音快照。
pub struct AudioPieParticipant {
    service: AudioService,
    snapshot: Option<AudioPieSnapshot>,
}

impl Default for AudioPieParticipant {
    fn default() -> Self {
        Self::headless()
    }
}

impl AudioPieParticipant {
    /// 构造无头 `NullAudioBackend` 音频 PIE 参与者。
    #[must_use]
    pub fn headless() -> Self {
        Self {
            service: AudioService::headless(),
            snapshot: None,
        }
    }

    /// 以自定义音频配置构造 PIE 参与者。
    #[must_use]
    pub fn new(config: AudioServiceConfig) -> Self {
        Self {
            service: AudioService::new(config),
            snapshot: None,
        }
    }

    /// 返回底层 [`AudioService`] 只读引用。
    #[must_use]
    pub const fn service(&self) -> &AudioService {
        &self.service
    }

    /// 返回底层 [`AudioService`] 可变引用。
    pub fn service_mut(&mut self) -> &mut AudioService {
        &mut self.service
    }
}

impl PieParticipant for AudioPieParticipant {
    fn participant_name(&self) -> &'static str {
        "audio"
    }

    fn capture_pie_snapshot(&mut self) {
        self.snapshot = Some(self.service.capture_pie_snapshot());
    }

    fn reset_pie_state(&mut self) {
        self.service.reset_pie_runtime();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.snapshot.take() {
            self.service.restore_pie_snapshot(&saved);
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        let mixer = self.service.mixer();
        hasher.write_f32(mixer.master_volume);
        hasher.write_f32(mixer.sfx_volume);
        hasher.write_bool(mixer.muted);

        let listener = self.service.listener();
        hasher.write_vec3(listener.position);
        hasher.write_vec3(listener.forward);
        hasher.write_vec3(listener.up);

        hasher.write_u64(self.service.active_voices() as u64);
        hasher.write_u64(self.service.cooldown_entry_count() as u64);
        hasher.write_u64(self.service.processed_event_key_count() as u64);
        hasher.write_u64(self.service.played_records().len() as u64);

        for bus in AudioBus::ALL {
            let policy = self.service.bus_policy(bus);
            hasher.write_u64(policy.max_polyphony as u64);
            hasher.write_u32(policy.cooldown_ms);
            hasher.write_u64(policy.max_same_cue as u64);
            hasher.write_u32(policy.fade_out_ms);
            hasher.write_f32(policy.pitch_jitter_ratio);
            hasher.write_f32(policy.volume);
        }
        hasher.finalize()
    }
}

// ============================================================================
// 6. Assets ReloadQueue（热重载防抖与半写退避重试队列）
// ============================================================================

#[derive(Debug, Clone)]
struct AssetsReloadPieSnapshot {
    queue: ReloadDebounceQueue,
}

/// 第 6 类 PIE 参与者：封装 [`ReloadDebounceQueue`]，确保试玩期间热重载队列不污染编辑态。
#[derive(Debug, Default, Clone)]
pub struct AssetsReloadPieParticipant {
    queue: ReloadDebounceQueue,
    snapshot: Option<AssetsReloadPieSnapshot>,
}

impl AssetsReloadPieParticipant {
    /// 构造默认防抖窗口的资产热重载队列 PIE 参与者。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 包装已有 [`ReloadDebounceQueue`]。
    #[must_use]
    pub const fn from_queue(queue: ReloadDebounceQueue) -> Self {
        Self {
            queue,
            snapshot: None,
        }
    }

    /// 返回底层 [`ReloadDebounceQueue`] 只读引用。
    #[must_use]
    pub const fn queue(&self) -> &ReloadDebounceQueue {
        &self.queue
    }

    /// 返回底层 [`ReloadDebounceQueue`] 可变引用。
    pub fn queue_mut(&mut self) -> &mut ReloadDebounceQueue {
        &mut self.queue
    }
}

impl PieParticipant for AssetsReloadPieParticipant {
    fn participant_name(&self) -> &'static str {
        "assets_reload_queue"
    }

    fn capture_pie_snapshot(&mut self) {
        self.snapshot = Some(AssetsReloadPieSnapshot {
            queue: self.queue.clone(),
        });
    }

    fn reset_pie_state(&mut self) {
        self.queue.clear();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.snapshot.take() {
            self.queue = saved.queue;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_u64(self.queue.debounce_ms());
        hasher.write_u64(self.queue.retry_backoff_ms().len() as u64);
        for &ms in self.queue.retry_backoff_ms() {
            hasher.write_u64(ms);
        }
        hasher.write_u64(self.queue.pending_len() as u64);
        hasher.write_u64(self.queue.pending_retry_len() as u64);
        hasher.finalize()
    }
}

// ============================================================================
// 8. UI（UiRuntime 界面栈 / 焦点陷阱 / 锁定键 / HUD 池 / 3D 挂点）
// ============================================================================

/// 第 8 类 PIE 参与者：封装 [`UiRuntime`] 并复用其完整 PIE 快照与零残留回滚契约。
#[derive(Debug, Default)]
pub struct UiPieParticipant {
    runtime: UiRuntime,
    snapshot: Option<UiRuntimePieSnapshot>,
}

impl UiPieParticipant {
    /// 构造默认 [`UiRuntime`] PIE 参与者。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 包装已有 [`UiRuntime`]。
    #[must_use]
    pub const fn from_runtime(runtime: UiRuntime) -> Self {
        Self {
            runtime,
            snapshot: None,
        }
    }

    /// 返回底层 [`UiRuntime`] 只读引用。
    #[must_use]
    pub const fn runtime(&self) -> &UiRuntime {
        &self.runtime
    }

    /// 返回底层 [`UiRuntime`] 可变引用。
    pub fn runtime_mut(&mut self) -> &mut UiRuntime {
        &mut self.runtime
    }
}

impl PieParticipant for UiPieParticipant {
    fn participant_name(&self) -> &'static str {
        "ui"
    }

    fn capture_pie_snapshot(&mut self) {
        self.snapshot = Some(self.runtime.capture_pie_snapshot());
    }

    fn reset_pie_state(&mut self) {
        self.runtime.reset_pie_state();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.snapshot.take() {
            self.runtime.restore_pie_snapshot(&saved);
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_u64(self.runtime.state_hash());
        hasher.finalize()
    }
}

// ============================================================================
// 9. Render / Camera（保留式渲染世界 / 骨骼池 / 调试线框 / 跟随与弹簧臂相机）
// ============================================================================

#[derive(Debug, Clone)]
struct RenderCameraPieSnapshot {
    retained: RetainedRenderWorld,
    skin_palette: SkinMatrixPalette,
    cameras: ExtractedCameras,
    debug_queue: DebugWireframeQueue,
    visibility_policy: VisibilityPolicy,
    diagnostics: RenderDiagnosticsResource,
    follow_rig: FollowCameraRig,
    spring_arm: SpringArmState,
    lock_rig: TargetLockCameraRig,
}

/// 第 9 类 PIE 参与者：封装渲染桥接资源与 3D 相机/弹簧臂运行态，确保 PIE 退出零残留。
#[derive(Debug, Default, Clone)]
pub struct RenderCameraPieParticipant {
    /// 保留式增量渲染影子世界。
    pub retained: RetainedRenderWorld,
    /// 全局蒙皮矩阵调色板。
    pub skin_palette: SkinMatrixPalette,
    /// 当前提取出的主/辅相机快照集合。
    pub cameras: ExtractedCameras,
    /// 调试线框提交队列。
    pub debug_queue: DebugWireframeQueue,
    /// 业务显隐与层级策略。
    pub visibility_policy: VisibilityPolicy,
    /// 渲染诊断快照资源。
    pub diagnostics: RenderDiagnosticsResource,
    /// 跟随平滑相机控制器。
    pub follow_rig: FollowCameraRig,
    /// 非对称阻尼防穿模弹簧臂。
    pub spring_arm: SpringArmState,
    /// 第三人称目标锁定越肩相机控制器。
    pub lock_rig: TargetLockCameraRig,
    snapshot: Option<RenderCameraPieSnapshot>,
}

impl RenderCameraPieParticipant {
    /// 构造默认渲染与相机 PIE 参与者。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl PieParticipant for RenderCameraPieParticipant {
    fn participant_name(&self) -> &'static str {
        "render_camera"
    }

    fn capture_pie_snapshot(&mut self) {
        self.snapshot = Some(RenderCameraPieSnapshot {
            retained: self.retained.clone(),
            skin_palette: self.skin_palette.clone(),
            cameras: self.cameras.clone(),
            debug_queue: self.debug_queue.clone(),
            visibility_policy: self.visibility_policy.clone(),
            diagnostics: self.diagnostics.clone(),
            follow_rig: self.follow_rig,
            spring_arm: self.spring_arm,
            lock_rig: self.lock_rig,
        });
    }

    fn reset_pie_state(&mut self) {
        self.retained.reset_for_pie();
        self.skin_palette.reset_for_pie();
        self.cameras.reset_for_pie();
        self.debug_queue.reset_for_pie();
        self.visibility_policy.reset_for_pie();
        self.diagnostics.reset_for_pie();
        self.follow_rig.reset_for_pie();
        self.spring_arm.reset_for_pie();
        self.lock_rig.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.snapshot.take() {
            self.retained = saved.retained;
            self.skin_palette = saved.skin_palette;
            self.cameras = saved.cameras;
            self.debug_queue = saved.debug_queue;
            self.visibility_policy = saved.visibility_policy;
            self.diagnostics = saved.diagnostics;
            self.follow_rig = saved.follow_rig;
            self.spring_arm = saved.spring_arm;
            self.lock_rig = saved.lock_rig;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(&self.retained.state_hash());
        hasher.write_u64(self.skin_palette.len() as u64);
        hasher.write_u64(self.cameras.total_count() as u64);
        hasher.write_u64(self.debug_queue.line_count() as u64);

        let cam_state = self.follow_rig.camera_state();
        for v in cam_state.position {
            hasher.write_f32(v);
        }
        for v in cam_state.target {
            hasher.write_f32(v);
        }
        hasher.write_f32(self.follow_rig.shake_intensity());
        hasher.write_f32(self.spring_arm.current_arm_len());
        hasher.write_vec3(self.lock_rig.focus());
        hasher.write_f32(self.lock_rig.yaw_rad());
        hasher.write_f32(self.lock_rig.pitch_rad());
        hasher.write_f32(self.lock_rig.shake_intensity());
        hasher.write_f32(self.lock_rig.spring_arm().current_arm_len());
        match self.lock_rig.locked_target() {
            Some(target) => {
                hasher.write_bool(true);
                hasher.write_vec3(target);
            }
            None => hasher.write_bool(false),
        }
        hasher.finalize()
    }
}

// ============================================================================
// 统一 9 类 PIE 零泄漏装配容器
// ============================================================================

/// 统一承载全部 9 类隐式状态 [`PieParticipant`] 的 L3 装配容器。
///
/// 配合 `unbound-engine-inspector::PieSession` 使用时，通过 [`Self::participants_mut`]
/// 一次性传入全部 9 个参与者，并通过 [`Self::layered_world_hash`] 校验退出 PIE 前后
/// 6 子层 [`LayeredWorldHash`] 逐比特完全一致。
pub struct EnginePieParticipants {
    /// 1. 核心 RNG / 时钟 / 空间网格 / DirtySet。
    pub core_runtime: CoreRuntimePieParticipant,
    /// 2. 3D 物理世界。
    pub physics: PhysicsPieParticipant,
    /// 3. 3D 导航 / 流场 / 分帧调度器。
    pub nav: NavPieParticipant,
    /// 4. 骨骼动画与补间播放器。
    pub animation: AnimationPieParticipant,
    /// 5. 音频服务（声部 / 冷却表 / 幂等键 / 混音）。
    pub audio: AudioPieParticipant,
    /// 6. 资产热重载防抖与重试队列。
    pub assets_reload: AssetsReloadPieParticipant,
    /// 7. 输入运行时（直接实现 `PieParticipant`）。
    pub input: InputRuntime,
    /// 8. 游戏 UI 运行时（界面栈 / 焦点 / 锁定键 / HUD 池 / 3D 挂点）。
    pub ui: UiPieParticipant,
    /// 9. 渲染桥接与 3D 相机 / 弹簧臂。
    pub render_camera: RenderCameraPieParticipant,
}

impl EnginePieParticipants {
    /// 以指定随机种子构造 100% 纯 CPU 无头 9 类 PIE 参与者装配容器。
    #[must_use]
    pub fn new_headless(rng_seed: u64) -> Self {
        Self {
            core_runtime: CoreRuntimePieParticipant::new(rng_seed),
            physics: PhysicsPieParticipant::default(),
            nav: NavPieParticipant::default(),
            animation: AnimationPieParticipant::new(),
            audio: AudioPieParticipant::headless(),
            assets_reload: AssetsReloadPieParticipant::new(),
            input: InputRuntime::default(),
            ui: UiPieParticipant::new(),
            render_camera: RenderCameraPieParticipant::new(),
        }
    }

    /// 返回固定顺序的全部 9 类 [`PieParticipant`] 可变切片数组，可直接传入 `PieSession::enter` / `exit`。
    pub fn participants_mut(&mut self) -> [&mut dyn PieParticipant; 9] {
        [
            &mut self.core_runtime,
            &mut self.physics,
            &mut self.nav,
            &mut self.animation,
            &mut self.audio,
            &mut self.assets_reload,
            &mut self.input,
            &mut self.ui,
            &mut self.render_camera,
        ]
    }

    /// 结合外部提供的 `ecs_hash` 计算当前 9 类参与者对应的 6 子层 [`LayeredWorldHash`]。
    #[must_use]
    pub fn layered_world_hash_with_ecs(&self, ecs_hash: [u8; 32]) -> LayeredWorldHash {
        LayeredWorldHash::from_layers(
            ecs_hash,
            self.physics.state_hash(),
            self.nav.state_hash(),
            self.input.state_hash(),
            self.core_runtime.rng_clock_layer_hash(),
            self.animation.state_hash(),
        )
    }

    /// 结合 [`EngineApp`] 的 ECS 层哈希与当前 9 类参与者状态计算完整 6 子层 [`LayeredWorldHash`]。
    #[must_use]
    pub fn layered_world_hash(&self, app: &EngineApp) -> LayeredWorldHash {
        let ecs_hash = compute_ecs_layer_hash(app);
        self.layered_world_hash_with_ecs(ecs_hash)
    }

    /// 检查瞬态运行队列是否全部处于零残留洁净态（音频声部/冷却表、输入队列、热重载队列、脏集）。
    #[must_use]
    pub fn all_transient_states_clean(&self) -> bool {
        self.audio.service().is_pie_clean()
            && self.input.pending_queue_len() == 0
            && self.assets_reload.queue().pending_len() == 0
            && self.core_runtime.dirty().total_len() == 0
    }
}

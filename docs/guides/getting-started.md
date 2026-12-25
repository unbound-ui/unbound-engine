# unbound-engine 开发者实战上手指南

本指南面向首次接入或参与开发 `unbound-engine` 的工程师，基于工作区真实源码 API 串联起 **4 层 14 Crate 拓扑**、**纯 CPU 无头确定性主循环装配**、**场景/存档与资产校验打包（`unbound-engine-hub`）**、**`.replay` 6 子层哈希与 `O(log N)` 失步二分定位**、**`EditorController` + 9 类 PIE 零泄漏开发流** 以及 **双品类垂直切片（`swarm_slice` / `diorama_slice`）** 运行方式。

> 核心架构定调与跨仓契约请参阅 [`docs/architecture-spec.md`](../architecture-spec.md)，领域术语与不变量定义请参阅 [`GLOSSARY.md`](../../GLOSSARY.md)。

---

## 1. 4 层 14 Crate 分层拓扑与架构红线

`unbound-engine` 工作区严格采用 **4 层无环 14 Crate** 拓扑（由 `crates/unbound-engine/src/lib.rs` 静态集成测试强制守护）：

```text
L3 聚合门面与开发者 CLI 工具（2）
├── unbound-engine                # 统一 Facade（prelude / 装配器 / 跨子系统桥接 / 9 类 PIE 容器）
└── unbound-engine-hub            # CLI-first 工具（validate / cook / replay-inspect / examples）
        │
        ▼
L2 调试与轻量编辑层（1，按 Feature 零残留裁剪）
└── unbound-engine-inspector      # 默认无头协议 + debug-overlay + editor（发布构建默认不编入）
        │
        ▼
L1 平级独立子系统层（9，严禁 L1 间相互依赖或向上依赖）
├── unbound-engine-assets         # .meta 边车 / Handle<T> / Dev 热重载 / Ship .ubpk VFS / Scene&Prefab RON
├── unbound-engine-render         # 保留式增量渲染桥接 / FollowCameraRig / SpringArm / ViewportBridge
├── unbound-engine-physics        # rapier3d 0.36 单轨封装（enhanced-determinism + serde-serialize）与 KCC
├── unbound-engine-animation      # glTF 采样 / 分层混合 / BoneSocket / Root Motion / 强类型 Tween
├── unbound-engine-audio          # AudioService 门面 + kira 0.12.5 + 4 总线冷却限幅 + NullAudioBackend
├── unbound-engine-input          # Action Map / 可选 gilrs / PendingInputQueue / 稀疏 .replay 录制与回放
├── unbound-engine-ui             # Screen/Popup/Modal 界面栈 / 穿透仲裁 / HudFastPath / 3D 挂点投影
├── unbound-engine-nav            # 全整数 FlowField 大群流场 + rerecast/landmass 3D NavMesh 与 AnimationLink
└── unbound-engine-persist        # 严格 RON 数值表 + SaveCodec 二进制信封（RON/MsgPack + BLAKE3/CRC32）原子存档
        │
        ▼
L0 纯 CPU 基础层（2）
├── unbound-engine-core           # hecs ECS 运行时 / 四阶段主循环 / FixedTimestepClock / DeterministicRng / LayeredWorldHash
└── unbound-engine-macros         # #[derive(Inspectable)] 编译期静态反射元数据宏
```

### 必须遵守的架构红线

1. **零 L1 互依红线**：9 个 L1 子系统之间严禁互相依赖，也严禁向上依赖 L2/L3。任何跨子系统协作（例如弹簧臂物理防穿墙 `resolve_spring_arm_with_physics`、相机投影同步到 UI `sync_camera_state_to_ui`）统一收敛在 L3 `unbound-engine::bridge` 或应用层。
2. **纯 CPU 无头可测与确定性铁律**：玩法仿真逻辑仅在 `Stage::FixedUpdate` 推进；禁止遍历 `std::collections::HashMap` 或依赖墙钟时间；所有随机数必须来自 `DeterministicRng`；核心仿真层对窗口、GPU、声卡与真实手柄零硬依赖。
3. **单一 `glam 0.33` 与物理确定性锁死**：工作区成员统一锁定 `glam 0.33`，`rapier3d 0.36` 开启 `enhanced-determinism` 与 `serde-serialize` 且严禁启用 `simd8`；禁止引入 `rkyv 0.7.x`。
4. **发布期编辑器零残留**：`unbound-engine` 默认 `default = []`，不引入 `unbound-engine-inspector`；仅在显式开启 `--features debug-overlay` 或 `--features editor` 时编入调试覆盖层或编辑器外壳。
5. **零玩法耦合**：引擎仓内绝不保留具体游戏的玩法符号或硬编码规则，所有玩法状态均归属独立示例或外部游戏项目。

---

## 2. 快速组装纯 CPU 确定性仿真循环

应用层只需依赖 L3 门面 crate `unbound-engine`，即可通过 `assemble_headless_app`（纯 CPU 无头测试与 CI）或 `assemble_standard_app`（自定义配置 / 桌面端）一站式装配核心运行时与全部 L1 子系统插件。

### 2.1 一键无头装配（`assemble_headless_app`）

`assemble_headless_app(rng_seed)` 等价于 `assemble_standard_app(StandardEngineConfig::headless(rng_seed))`，会自动安装 `DeterministicRng`、`AssetsPlugin`、`InputPlugin`、`PhysicsPlugin`、`AnimationPlugin`、`NavPlugin`、`AudioPlugin`（强制 `AudioServiceConfig::headless()` -> `NullAudioBackend`）、`UiPlugin` 与 `RenderExtractPlugin`。

```rust
use unbound_engine::core::{Stage, Transform, Vec3};
use unbound_engine::{assemble_headless_app, compute_layered_world_hash};

fn run_minimal_headless_sim() {
    // 1. 以固定种子装配纯 CPU 无头 EngineApp（60Hz 固定步长 + 全 L1 插件）
    let mut app = assemble_headless_app(0x5EED_CAFE_1234_5678);

    // 2. 向 ECS 生成初始实体
    let hero = app.world_mut().spawn((Transform::from_translation(Vec3::ZERO),));

    // 3. 在 Stage::FixedUpdate 注册确定性玩法系统（严禁在 Update 中推进玩法状态）
    app.add_system(Stage::FixedUpdate, "move_hero_forward", move |ctx| {
        if let Ok(mut tf) = ctx.world.get_mut::<Transform>(hero) {
            tf.translation.z += 3.0 * ctx.dt;
        }
    });

    // 4. 初始化并推进确定性仿真
    app.initialize();

    // 方式 A：在无头回归/单元测试中直接步进固定 Tick 数
    app.step_fixed_ticks(60);

    // 方式 B：在桌面帧循环中传入帧耗时，由 FixedTimestepClock 自动拆分 FixedUpdate 与插值 alpha
    let report = app.step_frame(1.0 / 60.0);
    assert_eq!(report.fixed_steps, 1);

    // 5. 计算 6 子层确定性世界状态哈希
    let layered_hash = compute_layered_world_hash(&app);
    assert_ne!(layered_hash.world_hash, [0u8; 32]);
}
```

### 2.2 自定义装配配置（`assemble_standard_app`）

若需要调整固定步长、物理参数、导航代理半径或裁剪不需要的插件（如纯服务端仿真关闭渲染与 UI），直接构造 `StandardEngineConfig`：

```rust
use unbound_engine::audio::AudioServiceConfig;
use unbound_engine::physics::PhysicsConfig;
use unbound_engine::{StandardEngineConfig, assemble_standard_app};

let config = StandardEngineConfig {
    fixed_dt: 1.0 / 60.0,
    max_frame_dt: 0.1,
    rng_seed: 0x2026_0001,
    physics: PhysicsConfig::default(),
    nav_agent_radius: 0.45,
    audio: AudioServiceConfig::headless(),
    include_render: false,
    include_ui: false,
    include_assets: true,
};
let mut app = assemble_standard_app(config);
app.initialize();
```

四阶段主循环按固定顺序执行：`Stage::Init` -> `Stage::FixedUpdate` -> `Stage::Update` -> `Stage::RenderExtract`。其中 `RenderExtract` 严格使用插值后的相机与实体姿态，保证高刷新率屏幕下的画面平滑与 3D-to-2D 挂点无抖动。

---

## 3. 场景、存档与资产管线（`SceneAsset` / `SaveCodec` / `unbound-engine-hub`）

### 3.1 `SceneAsset` RON 场景序列化

`unbound-engine-assets` 使用基于 `LocalId` 与稀疏字段表的 `.scene.ron` / `.prefab.ron` 格式，结合 `#[derive(Inspectable)]` 与 `ComponentRegistry` 完成确定性序列化往返：

```rust
use std::collections::BTreeMap;
use unbound_engine::assets::{
    ComponentData, EntityBlueprint, LocalId, SceneAsset, SerializedFieldValue,
};

let mut scene = SceneAsset::new("courtyard_stage");
let mut components = BTreeMap::new();
components.insert(
    "DioramaPropMarker".to_owned(),
    ComponentData::new()
        .with_field("position", SerializedFieldValue::Vec3([0.0, 1.0, 6.0]))
        .with_field("activated", SerializedFieldValue::Bool(true)),
);
scene.entities.push(EntityBlueprint {
    local_id: LocalId(1),
    name: "courtyard_gate".to_owned(),
    parent: None,
    components,
});

// 序列化为可读 RON 文本并往返校验
let ron_text = scene.to_ron_pretty()?;
let decoded = SceneAsset::from_ron_str("scenes/courtyard_stage.scene.ron", &ron_text)?;
assert_eq!(scene, decoded);
```

### 3.2 `SaveCodec` + `BLAKE3` 版本化原子存档

`unbound-engine-persist` 将存档与易变 ECS `Entity` 解耦，通过 `PersistentIdGenerator` 分配稳定 ID，再以 `SaveCodec<T>` 封装固定二进制信封头（魔数 `UBND` + 版本号 + 编码标志 + 槽位预览 + 完整性校验）：

- **编码双模**：开发期推荐 `PayloadEncoding::Ron`（人类可读、便于排查），发行期推荐 `PayloadEncoding::MsgPackNamed`（基于 `rmp-serde` 自描述二进制，紧凑且支持字段演化）。
- **校验和双模**：支持 `ChecksumKind::Blake3`（256 位密码学摘要，推荐默认）与 `ChecksumKind::Crc32`。
- **原子落盘与备份**：搭配 `SaveSlotStore` 可在目标目录同卷原子写入并维护 `.bak` 校验晋升滚动备份；若 Schema 升级，可通过 `codec.migrations_mut()` 注册顺序迁移链。

```rust
use std::collections::BTreeMap;
use unbound_engine::persist::{
    ChecksumKind, PayloadEncoding, PersistentIdGenerator, SaveCodec, SaveData, SlotPreview,
};

let mut id_gen = PersistentIdGenerator::new();
let gate_pid = id_gen.next_id()?;

let mut payload = BTreeMap::new();
payload.insert("gate_id".to_owned(), gate_pid.raw().to_string());
payload.insert("gate_opened".to_owned(), "true".to_owned());
let save_data = SaveData::new(1, &id_gen, payload);

let mut tags = BTreeMap::new();
tags.insert("scene".to_owned(), "courtyard_stage".to_owned());
let preview = SlotPreview {
    label: "Courtyard Checkpoint".to_owned(),
    playtime_ticks: 360,
    saved_epoch_secs: 0,
    tags,
};

let codec = SaveCodec::<SaveData<BTreeMap<String, String>>>::new(
    1,
    PayloadEncoding::Ron,
    ChecksumKind::Blake3,
);
let envelope_bytes = codec.encode(&save_data, &preview)?;
let loaded = codec.decode(&envelope_bytes)?;
assert_eq!(loaded.data, save_data);
assert_eq!(loaded.migrated_from, None);
```

### 3.3 `unbound-engine-hub` 4 个 CLI 子命令

`crates/unbound-engine-hub` 提供零 GUI 依赖的 CLI 开发者工具，覆盖资产校验、确定性离线打包、回放检查与示例索引：

```bash
# 1. 开发期资产目录诊断扫描（输出 warning / error，默认 dev 模式）
cargo run -p unbound-engine-hub -- validate <asset_dir> --mode dev

# 2. 发行前严格校验（任意缺失 .meta / 断链 / 违规资产直接失败）
cargo run -p unbound-engine-hub -- validate <asset_dir> --mode ship-cook

# 3. 确定性离线打包为只读 .ubpk 归档并输出资产数量、总字节数与 BLAKE3 摘要
cargo run -p unbound-engine-hub -- cook <asset_dir> <out.ubpk>

# 4. 校验 .replay 文件完整性，打印头部元数据、检查点数量与 6 子层终态哈希
cargo run -p unbound-engine-hub -- replay-inspect <file.replay>

# 5. 查看全部内置无头垂直切片与验收命令索引
cargo run -p unbound-engine-hub -- examples
```

---

## 4. `.replay` 确定性回放、6 子层哈希与失步二分定位

### 4.1 6 子层 `LayeredWorldHash`

传统单一世界哈希在出现失步时无法判断根因。`unbound-engine` 定义了 6 子层正交摘要 [`LayeredWorldHash`]（每层 32 字节 `BLAKE3`），并聚合生成顶层 `world_hash`：

| 子层字段 | 对应枚举 `HashLayer` | 覆盖状态 |
| :--- | :--- | :--- |
| `ecs_hash` | `HashLayer::Ecs` | 实体按 ID 升序遍历的 `Transform` / `PreviousTransform` / `GlobalTransform` / `EntityFlags` / `Parent` / `Children` / `KccState` |
| `physics_hash` | `HashLayer::Physics` | `PhysicsWorld` 刚体、碰撞体与求解器确定性状态 |
| `nav_hash` | `HashLayer::Nav` | `NavRuntime`、`FlowFieldGrid` 与 `StaggeredScheduler` |
| `input_hash` | `HashLayer::Input` | `InputRuntime` 动作快照、上下文栈与缓冲区状态 |
| `rng_clock_hash` | `HashLayer::RngClock` | `DeterministicRng` 内部种子状态与 `FixedTimestepClock` |
| `animation_hash` | `HashLayer::Animation` | `AnimatedSkeleton` 播放槽位、姿态与 `TweenPlayer` |

在运行时调用 `compute_layered_world_hash(&app)` 即可一次性计算完整 6 子层哈希。

### 4.2 稀疏 `.replay` 录制与回放校验

`unbound-engine-input` 以稀疏增量帧（仅记录动作状态发生变化的 Tick）配合周期性 `LayeredWorldHash` 检查点生成紧凑的 v2 `.replay` 二进制文件：

```rust
use unbound_engine::input::{
    InputSource, ReplayFile, ReplayHeader, ReplayPlayer, ReplayRecorder,
};
use unbound_engine::compute_layered_world_hash;

// 录制阶段：在 FixedUpdate 循环中记录输入快照与周期性检查点
let initial_layered = compute_layered_world_hash(&app);
let header = ReplayHeader::new_layered("v0.1.0", "courtyard", seed, 60, 60, initial_layered);
let mut recorder = ReplayRecorder::new(header);

// 每个固定 Tick：
// recorder.record_tick(&action_snapshot);
// if tick % 60 == 0 {
//     recorder.record_layered_checkpoint(tick, compute_layered_world_hash(&app));
// }

let replay_file = recorder.finish_layered(total_ticks, final_layered)?;
let raw_bytes = replay_file.to_bytes();

// 回放阶段：二进制解码并逐检查点断言零失步
let decoded = ReplayFile::from_bytes(&raw_bytes)?;
let mut player = ReplayPlayer::new(decoded);
for tick in 1..=total_ticks {
    let _snapshot = player.sample_tick(tick);
    if tick % 60 == 0 {
        player.verify_layered_checkpoint(tick, &actual_layered_hash)?;
    }
}
player.verify_final_layered(&actual_final_hash)?;
```

### 4.3 `ReplayBisector` + `slice_repro_window` 失步二分定位

当 CI 或跨平台回归出现哈希分歧时，可结合 `unbound-engine-inspector::ReplayBisector` 与 `ReplayFile::slice_repro_window` 在 **`O(log N)`** 次重放探针内锁定精确失步 Tick `T*` 与首个失步子层，并自动切出最小可复现 `.replay` 窗口：

```rust
use unbound_engine::input::{
    DEFAULT_REPRO_POST_TICKS, DEFAULT_REPRO_PRE_TICKS, ReplayFile,
};
use unbound_engine_inspector::{ReplayBisector, ReplayCheckpoint};

// 1. 粗定位：针对检查点序列执行 O(log N) 二分，锁定首个分歧检查点区间
if let Some(report) = ReplayBisector::bisect_against_checkpoints(&checkpoints, |tick| {
    run_simulation_to_tick(&replay_file, tick)
})? {
    // 2. 精定位：在闭区间 [start_tick, end_tick] 内双回调二分，精确锁定首帧失步 T*
    let exact = ReplayBisector::bisect_tick_range(
        prev_clean_tick,
        report.divergent_tick,
        |tick| run_baseline_to_tick(&replay_file, tick),
        |tick| run_simulation_to_tick(&replay_file, tick),
    )?;

    if let Some(exact_report) = exact {
        // exact_report.diverged_layers 精确指出最先漂移的子层（如 HashLayer::Physics）
        // 3. 切片最小可复现 .replay 窗口 [T* - pre_ticks, T* + post_ticks]
        let mini_repro: ReplayFile = replay_file.slice_repro_window(
            exact_report.divergent_tick,
            DEFAULT_REPRO_PRE_TICKS,
            DEFAULT_REPRO_POST_TICKS,
        )?;
        std::fs::write("repro_window.replay", mini_repro.to_bytes())?;
    }
}
```

随后运行 `cargo run -p unbound-engine-hub -- replay-inspect repro_window.replay` 即可直接查看该最小复现窗口的头部种子、增量帧数与 6 子层终态摘要。

---

## 5. `EditorController` + 9 类 PIE 零泄漏开发流

编辑器（需启用 `--features editor`）采用**同进程双 `World` 快照 PIE** 模型：编辑态玩法停机；进入 PIE 时捕获 `.scene.ron` 自动快照并克隆隔离的 `play_app`；试玩步进包裹在 `catch_unwind` 保护中；退出时销毁 `play_app`、恢复全部隐式运行态，并校验退出前后世界哈希完全一致。

### 5.1 全 9 类易泄漏隐式状态矩阵（`EnginePieParticipants`）

`unbound-engine::EnginePieParticipants` 将引擎全部 9 类易在 PIE 退出后残留的隐式状态封装为统一参与者容器，所有成员均实现 L0 `PieParticipant` trait（`capture_pie_snapshot` / `reset_pie_state` / `restore_pie_snapshot` / `state_hash`）：

| 序号 | 字段名 | 参与者类型 | 覆盖的隐式状态 |
| :---: | :--- | :--- | :--- |
| 1 | `core_runtime` | `CoreRuntimePieParticipant` | `DeterministicRng`、`FixedTimestepClock`、`SpatialHashGrid` / `SpatialHashGrid3D`、`DirtySet` |
| 2 | `physics` | `PhysicsPieParticipant` | `PhysicsWorld` 刚体、碰撞体、句柄表与求解管线 |
| 3 | `nav` | `NavPieParticipant` | `NavRuntime`、可选 `FlowFieldGrid` 与 `StaggeredScheduler` |
| 4 | `animation` | `AnimationPieParticipant` | `AnimatedSkeleton` 播放槽位、姿态、`BoneSocket`、Root Motion 与 `TweenPlayer` |
| 5 | `audio` | `AudioPieParticipant` | `AudioService` 活跃声部、冷却去重表、幂等键、混音总线与听众状态（退出强制 `stop_all`） |
| 6 | `assets_reload` | `AssetsReloadPieParticipant` | `ReloadDebounceQueue` 热重载防抖与退避重试队列 |
| 7 | `input` | `InputRuntime` | `PendingInputQueue`、`ActionBuffer`、临时输入上下文栈与 `swallowed` 键状态 |
| 8 | `ui` | `UiPieParticipant` | `UiRuntime` 界面栈、焦点陷阱、输入穿透仲裁、高频 HUD 池与 3D 挂点投影 |
| 9 | `render_camera` | `RenderCameraPieParticipant` | `RetainedRenderWorld`、`SkinMatrixPalette`、相机提取、调试线框与跟随/弹簧臂/锁定相机 |

### 5.2 `EditorController` 完整 PIE 闭环示例

```rust
use unbound_engine::assets::ComponentRegistry;
use unbound_engine::core::EngineApp;
use unbound_engine::EnginePieParticipants;
use unbound_engine::inspector::{
    EditorController, EditorHealth, InspectorComponentRegistry, PlayStepGateOutcome,
};

let mut controller = EditorController::new("courtyard_scene");
let mut editing_app = EngineApp::new();
let inspector_reg = InspectorComponentRegistry::new();
let asset_reg = ComponentRegistry::new();
let mut pie_parts = EnginePieParticipants::new_headless(0xD10A_2026_0012);

// 1. 绑定只读运行态观察视口（PIE 期间只读检查实体属性与包围盒，不污染编辑态 Undo 栈）
controller.bind_observer_viewport(1, "Inspector3D");

// 2. 进入 PIE：自动捕获 .scene.ron 快照并快照全部 9 类参与者
let mut play_app = {
    let mut participants = pie_parts.participants_mut();
    controller.enter_pie(&editing_app, &inspector_reg, &asset_reg, &mut participants)?
};

// 3. 在 catch_unwind 保护下推进试玩步进，并采集只读视口观测
let outcome = controller.step_play_guarded(&mut play_app, |app| {
    app.step_fixed_ticks(1);
})?;
if matches!(outcome, PlayStepGateOutcome::Stepped) {
    let _obs = controller.observe_play_viewport(1, &play_app, &inspector_reg)?;
}

// 4. 退出 PIE：自动校验零泄漏；若发生泄漏或 panic，自动标记 EditorHealth::Tainted 并强制从 .scene.ron 快照回滚
let summary = {
    let mut participants = pie_parts.participants_mut();
    controller.exit_pie(
        &mut editing_app,
        play_app,
        &inspector_reg,
        &asset_reg,
        &mut participants,
    )?
};
assert!(summary.report.is_zero_leak());
assert_eq!(summary.health, EditorHealth::Healthy);
assert!(pie_parts.all_transient_states_clean());
```

---

## 6. 运行双品类纯 CPU 无头垂直切片

`crates/unbound-engine/examples/` 内置了两个完全无头、零玩法耦合的垂直切片，用于同时验证引擎在**大群割草（品类 A）**与**3D 箱庭动作解谜（品类 B）**两类截然不同场景下的端到端确定性与跨子系统协作。

### 6.1 品类 A：`swarm_slice`（大群割草垂直切片）

验证内容：`FixedUpdate` 60Hz 确定性主循环、全整数 `FlowFieldGrid` + `SpatialHashGrid` + `CrowdFlowScratch` 零分配百级群集驱动、`AudioService` 4 语义总线冷却去重与限幅、高频 `HudFastPath` 飘字池与 `FollowCameraRig` 同源 3D-to-2D 投影、稀疏 `.replay` 录制往返与双跑 `LayeredWorldHash` 逐比特一致。

```bash
# 默认运行 360 Tick（支持通过 --ticks 指定 >= 300 的步数）
cargo run -p unbound-engine --example swarm_slice -- --headless --ticks 360
```

### 6.2 品类 B：`diorama_slice`（3D 箱庭动作/解谜垂直切片）

验证内容：`rapier3d` 3D 物理 `KCC`（动态平台携带、整数 Tick 土狼时间与跳跃缓冲）、`PhysicsCameraObstacleAdapter` 球体扫掠弹簧臂防穿模、骨骼 `Root Motion` + `BoneSocket` 实时挂点同步、3D `NavMesh` 离线烘焙 + `AnimationLink` 跨层穿越、`SceneAsset` RON 与 `SaveCodec`（RON + BLAKE3）存档往返、`UiScreenStack` 界面栈、全 9 类 `EnginePieParticipants` + `PieSession` 零泄漏校验，以及双跑 `.replay` 逐比特一致。

```bash
# 默认运行 360 Tick（支持通过 --ticks 指定 >= 300 的步数）
cargo run -p unbound-engine --example diorama_slice -- --headless --ticks 360
```

---

## 7. 推荐开发与提交流程

```bash
# 1. 运行全仓无头测试（推荐 cargo-nextest）
cargo nextest run --workspace
# 或使用标准 cargo test
cargo test --workspace

# 2. 校验可选 Feature 编译矩阵（含 debug-overlay / editor / gamepad）
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p unbound-engine --features editor --all-targets -- -D warnings

# 3. 代码格式与仓库门禁自检
cargo fmt --all -- --check
just gate-check
```

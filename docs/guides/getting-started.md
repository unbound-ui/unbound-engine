# unbound-engine 开发者实战上手指南

本指南面向首次接入或参与开发 `unbound-engine` 的工程师，基于 `main` 分支真实落地的 **4 层 14 Crate** 源码与公开 API，串联起工作区架构地图、纯 CPU 无头主循环装配、`unbound-engine-hub` 开发者 CLI 常用命令，以及双品类垂直切片（`swarm_slice` / `diorama_slice`）的无头与窗口运行方式。

> **延伸阅读与专题指南**：
> - [确定性仿真、分层哈希与黄金回放指南](./determinism-and-golden-replays.md)（固定步长铁律、`LayeredWorldHash` 诊断、`PieParticipant` 零残留与黄金回放验收流）
> - [资产管线、依赖图与增量 ShipCook 指南](./assets-and-ship-cook.md)（双模 VFS、`AssetDependencyGraph`、增量 `.ubpk` 打包与热重载保旧策略）
> - [持久化、规范化 RON 与 Schema 迁移指南](./persistence-and-schema-migration.md)（`SaveCodec`、`SchemaMigrator` 多跳迁移与 `dry_run`、`canonical_ron` 与畸形数据拦截）
> - 核心架构定调与跨仓契约请参阅 [`docs/architecture-spec.md`](../architecture-spec.md)，领域术语与不变量定义请参阅 [`GLOSSARY.md`](../../GLOSSARY.md)。

---

## 1. 工作区结构与 14 Crate 职责速查

`unbound-engine` 工作区采用严格单向无环的 **4 层 14 Crate** 拓扑（Rust Edition 2024，由 `crates/unbound-engine/src/lib.rs` 集成测试静态守护）：

```text
L3 聚合门面与开发者 CLI 工具（2）
├── unbound-engine                # 统一 Facade（prelude / 装配器 / 跨子系统桥接 / 9 类 PIE 容器）
└── unbound-engine-hub            # CLI-first 工具（validate / cook / replay-inspect / examples / doctor / preflight / scaffold）
        │
        ▼
L2 调试与轻量编辑层（1，按 Feature 零残留裁剪）
└── unbound-engine-inspector      # 默认无头观测协议 + debug-overlay + editor（发布构建默认不编入）
        │
        ▼
L1 平级独立子系统层（9，严禁 L1 间相互依赖或向上依赖）
├── unbound-engine-assets         # .meta 边车 / AssetDependencyGraph / Dev 热重载 / 增量 ShipCook .ubpk VFS
├── unbound-engine-render         # 保留式增量渲染桥接 / FollowCameraRig / SpringArmState / ViewportBridge
├── unbound-engine-physics        # rapier3d 0.36 单轨封装（enhanced-determinism + serde-serialize）与 3D KCC
├── unbound-engine-animation      # glTF 1.4.1 采样 / 分层混合 / BoneSocket / Root Motion / 强类型 TweenPlayer
├── unbound-engine-audio          # AudioService 门面 + kira =0.12.5 + 4 语义总线限幅 + NullAudioBackend
├── unbound-engine-input          # Action Map / 可选 gilrs / PendingInputQueue / 稀疏 v2 .replay 录制与回放
├── unbound-engine-ui             # Screen/Popup/Modal 界面栈 / 穿透仲裁 / HudFastPath / 3D-to-2D 挂点投影
├── unbound-engine-nav            # 全整数 FlowFieldGrid 大群流场 + rerecast/landmass 3D NavMesh 与 AnimationLink
└── unbound-engine-persist        # 规范化 RON / SaveCodec 二进制信封 / SchemaMigrator 多跳迁移 / SaveSlotStore 原子存档
        │
        ▼
L0 纯 CPU 基础层（2）
├── unbound-engine-core           # hecs 0.11 ECS / 四阶段主循环 / FixedTimestepClock / DeterministicRng / LayeredWorldHash / PieParticipant
└── unbound-engine-macros         # #[derive(Inspectable)] 编译期静态反射元数据宏
```

### 1.1 14 Crate 职责速查表

| 层级 | Crate | 核心职责与代表性公开符号 |
| :---: | :--- | :--- |
| **L0** | `unbound-engine-macros` | 编译期静态反射宏 `#[derive(Inspectable)]`，服务场景序列化、无头观测与编辑器属性面板。 |
| **L0** | `unbound-engine-core` | `EngineApp`、`Stage`、`FixedTimestepClock`、`DeterministicRng`、`DirtySet`、`EventBus`、`SpatialHashGrid` / `SpatialHashGrid3D`、`LayeredWorldHash`、`WorldHashDiagnostic`、`PieParticipant`、`SimPerfRecorder`。 |
| **L1** | `unbound-engine-assets` | `AssetServer`、`AssetIndex`、`AssetDependencyGraph`、`DevFsSource`、`ShipVfsSource`、`ReloadDebounceQueue`、`cook_directory_incremental`、`SceneAsset` / `PrefabAsset`。 |
| **L1** | `unbound-engine-render` | `RetainedRenderWorld`、`SceneRenderer`、`FollowCameraRig`、`SpringArmState`、`TargetLockCameraRig`、`ViewportBridge`。 |
| **L1** | `unbound-engine-physics` | `PhysicsWorld`、`PhysicsConfig`、3D `KCC`（动态平台携带、整数 Tick 土狼时间与跳跃缓冲）；基于 `rapier3d 0.36`（启用 `enhanced-determinism` + `serde-serialize`，严禁 `simd8`）。 |
| **L1** | `unbound-engine-animation` | `AnimatedSkeleton`、`SkeletonPose`、`BoneSocket`、Root Motion 提取与强类型 `TweenPlayer`。 |
| **L1** | `unbound-engine-audio` | `AudioService`、`AudioServiceConfig`、`NullAudioBackend`、4 语义总线冷却去重与复音限幅（底层锁定 `kira =0.12.5`）。 |
| **L1** | `unbound-engine-input` | `InputRuntime`、`PendingInputQueue`、`ActionBuffer`、`InputSource`、`ReplayRecorder` / `ReplayPlayer` / `ReplayFile`（稀疏 v2 `.replay`）。 |
| **L1** | `unbound-engine-ui` | `UiRuntime`、`UiScreenStack`、`HudFastPath`、`InputMapper`、`LocalePreference`、3D-to-2D `RenderTransform` 投影。 |
| **L1** | `unbound-engine-nav` | `FlowFieldGrid`、`StaggeredScheduler`、`NavRuntime`、`AnimationLink`（大群全整数流场 + `rerecast`/`landmass` 3D 导航双轨）。 |
| **L1** | `unbound-engine-persist` | `SaveCodec`、`SaveData`、`SchemaMigrator`、`MigrationRegistry`、`SaveSlotStore`、`canonical_ron`、`DenseTable`。 |
| **L2** | `unbound-engine-inspector` | 默认无头协议、`ReplayBisector`、`PieSession`、`SceneUndoManager`；按 `debug-overlay` 与 `editor` Feature 裁剪（含 `EditorController`）。 |
| **L3** | `unbound-engine` | 统一聚合门面（`prelude`）、`assemble_headless_app` / `assemble_standard_app`、`compute_layered_world_hash`、跨子系统桥接与 `EnginePieParticipants`。 |
| **L3** | `unbound-engine-hub` | 零 GUI 依赖开发者 CLI，提供 `new`（别名 `scaffold`/`init`）、`doctor`、`preflight`、`validate`、`cook`、`replay-inspect`、`replay-diff`、`examples` 等子命令。 |

### 1.2 关键架构红线

1. **零 L1 互依**：9 个 L1 子系统严禁互相依赖或向上依赖 L2/L3；跨子系统协作（如 `resolve_spring_arm_with_physics`、`sync_camera_state_to_ui`）统一收敛在 L3 `unbound-engine::bridge` 或应用层。
2. **纯 CPU 无头可测与确定性**：玩法逻辑仅在 `Stage::FixedUpdate` 推进；禁止遍历 `HashMap`/`HashSet` 或依赖墙钟时间；随机源统一走 `DeterministicRng`；核心仿真对窗口、GPU、声卡零硬依赖。
3. **依赖版本锁死**：工作区统一锁定单一 `glam 0.33` 与 `kira =0.12.5`；`rapier3d 0.36` 禁用 `simd8`；严禁引入 `rkyv 0.7.x`。
4. **发布期编辑器零残留**：`unbound-engine` 默认 `default = []`，不编入 `unbound-engine-inspector`；仅在显式开启 `--features debug-overlay` 或 `--features editor` 时编入。
5. **零玩法耦合**：引擎仓内严禁残留具体游戏的玩法符号，玩法逻辑全部隔离在 `examples/` 或外部游戏项目中。

---

## 2. 快速装配纯 CPU 无头主循环

应用层只需依赖 L3 门面 crate `unbound-engine`，即可通过 `assemble_headless_app`（纯 CPU 无头测试与 CI）或 `assemble_standard_app`（自定义配置 / 桌面端）一站式装配核心运行时与全部 L1 子系统插件。

```rust
use unbound_engine::core::{Stage, Transform, Vec3};
use unbound_engine::{
    StandardEngineConfig, assemble_headless_app, assemble_standard_app, compute_layered_world_hash,
};

fn run_minimal_headless_sim() {
    // 1. 一键装配 60Hz 固定步长无头 EngineApp（自动挂载全 L1 插件与 NullAudioBackend）
    let mut app = assemble_headless_app(0x5EED_CAFE_1234_5678);

    // 2. 向 ECS 生成初始实体
    let hero = app.world_mut().spawn((Transform::from_translation(Vec3::ZERO),));

    // 3. 在 Stage::FixedUpdate 注册确定性玩法系统（严禁在 Update 中推进玩法状态）
    app.add_system(Stage::FixedUpdate, "move_hero_forward", move |ctx| {
        if let Ok(mut tf) = ctx.world.get_mut::<Transform>(hero) {
            tf.translation.z += 3.0 * ctx.dt;
        }
    });

    // 4. 初始化并按固定 Tick 推进（或通过 step_frame(delta_seconds) 接入实时帧循环）
    app.initialize();
    app.step_fixed_ticks(60);

    // 5. 计算 6 子层确定性世界状态哈希
    let layered_hash = compute_layered_world_hash(&app);
    assert!(layered_hash.verify_world_hash());
    assert_ne!(layered_hash.world_hash, [0u8; 32]);
}

fn assemble_server_only_app() {
    // 需要裁剪渲染/UI 插件或自定义物理参数时，使用 StandardEngineConfig
    let mut config = StandardEngineConfig::headless(0x2026_0001);
    config.include_render = false;
    config.include_ui = false;
    let mut app = assemble_standard_app(config);
    app.initialize();
}
```

四阶段主循环按固定顺序执行：`Stage::Init` → `Stage::FixedUpdate` → `Stage::Update` → `Stage::RenderExtract`。其中 `RenderExtract` 统一消费插值后的相机与实体姿态，保证高刷新率屏幕下的画面平滑与 3D-to-2D 挂点无抖动。

---

## 3. `unbound-engine-hub` CLI 常用命令

`crates/unbound-engine-hub` 提供纯 CPU、零 GUI 依赖的开发者命令行工具，核心子命令均支持 `--json` 输出确定性机器可读 JSON 报告，便于 CI 与自动化脚本直接消费。

> **环境前置（Linux / Rust 工具链）**：工作区根目录与 `hub new` 生成项目均自带 [`rust-toolchain.toml`](../../rust-toolchain.toml)（锁定 `nightly` 与 `rustfmt`/`clippy`）。在 Linux 上编译包含音频后端的目标前，请先安装 `libasound2-dev`（例如 `sudo apt-get install -y libasound2-dev`）；无声卡环境可通过 `UNBOUND_AUDIO_DRIVER=null` 运行无头校验。

### 3.1 核心子命令速查表

| 子命令 | 用法 | 核心用途 |
| :--- | :--- | :--- |
| `new` / `scaffold` / `init` | `new <target_dir> [--name <project_name>] [--template minimal\|diorama\|swarm] [--engine-path <path>] [--dry-run] [--json]` | 在空目标目录生成规范游戏项目脚手架（`Cargo.toml`、`rust-toolchain.toml`、`unbound-project.toml`、带最小 HUD 与 `GameWindowConfig::with_debug_overlay_from_env()` 的 `src/main.rs`、`assets/` 及确定性冒烟 `.replay` 夹具），并自动运行生成后自检校验；传入 `--engine-path` 可指向本地引擎路径以便离线构建。 |
| `doctor` | `doctor [<root>] [--project\|--workspace] [--assets <dir>] [--mode dev\|ship-cook] [--json]` | 只读工程与实机前置体检：自动识别引擎工作区或独立游戏项目，检查音频/图形环境变量（如 `UNBOUND_AUDIO_DRIVER`、`WGPU_BACKEND`）、工程清单与资产健康，输出结构化 `DoctorReport`（含修复提示）。 |
| `preflight` | `preflight [<project_root>] [--assets <dir>] [--mode dev\|ship-cook] [--json]` | 等价于 `doctor --project`，面向独立游戏项目执行发布前清单（`unbound-project.toml`）、入口场景与资产校验。 |
| `validate` | `validate <asset_dir> [--mode dev\|ship-cook] [--json]` | 扫描源资产目录：校验 `.meta` 完整性、唯一 `AssetUid`、载荷解码、Scene/Prefab 引用与依赖环。 |
| `cook` | `cook <asset_dir> <out.ubpk> [--json]` | 执行确定性离线 `ShipCook` 打包，生成只读 `.ubpk` 归档并输出资产数量、总字节数与 `BLAKE3` 摘要。 |
| `replay-inspect` | `replay-inspect <file.replay> [--json]` | 校验 `.replay` 二进制完整性，输出头部元数据、种子、增量帧数、检查点数量与 6 子层终态哈希。 |
| `examples` | `examples [--json]` | 列出内置垂直切片与标准验收命令索引。 |

### 3.2 常用命令示例

```bash
# 1. 工作区与实机环境健康体检（文本 / 机器可读 JSON）
cargo run -p unbound-engine-hub -- doctor .
cargo run -p unbound-engine-hub -- doctor . --json

# 2. 创建新游戏项目脚手架（支持 --engine-path 指向本地引擎仓进行离线端到端构建）
cargo run -p unbound-engine-hub -- new ./my_game --name my_game --template diorama
cargo run -p unbound-engine-hub -- new ./my_local_game --engine-path ./crates/unbound-engine
cargo run -p unbound-engine-hub -- preflight ./my_game --mode ship-cook --json

# 3. 资产目录校验（dev 诊断扫描 / ship-cook 发行严格门禁）
cargo run -p unbound-engine-hub -- validate ./my_game/assets --mode dev
cargo run -p unbound-engine-hub -- validate ./my_game/assets --mode ship-cook --json

# 4. 离线确定性打包为 .ubpk 只读归档
cargo run -p unbound-engine-hub -- cook ./my_game/assets ./dist/game.ubpk --json

# 5. 检查 .replay 黄金回放文件完整性与 6 子层终态哈希
cargo run -p unbound-engine-hub -- replay-inspect crates/unbound-engine/fixtures/swarm_golden.replay
cargo run -p unbound-engine-hub -- replay-inspect crates/unbound-engine/fixtures/diorama_golden.replay --json

# 6. 查看全部内置切片与验收命令索引
cargo run -p unbound-engine-hub -- examples
```

### 3.3 标准化退出码契约

`unbound-engine-hub` 对不同失败域返回稳定的非零退出码（定义于 `crates/unbound-engine-hub/src/lib.rs`），便于 CI 精确分类拦截：

| 常量名 | 退出码 | 触发场景 |
| :--- | :---: | :--- |
| `EXIT_OK` | `0` | 命令执行且所有校验通过 |
| `EXIT_INVALID_ARGS` | `2` | 缺失子命令、未知参数或互斥选项冲突 |
| `EXIT_IO` | `3` | 文件系统读写 I/O 错误 |
| `EXIT_VALIDATION_FAILED` | `4` | `validate` / `cook` 资产校验或打包失败 |
| `EXIT_DOCTOR_FAILED` | `5` | `doctor` / `preflight` 工程体检存在缺失文件或 `error` 级诊断 |
| `EXIT_SCAFFOLD_FAILED` | `6` | `scaffold` / `init` 目标非空、路径非法或生成后自检未通过 |
| `EXIT_REPLAY_FAILED` | `7` | `replay-inspect` 解码或完整性校验失败 |

---

## 4. 运行 `swarm_slice` 与 `diorama_slice`（无头与窗口模式）

`crates/unbound-engine/examples/` 内置了两个零玩法耦合的垂直切片，覆盖两类典型 3D/2.5D 引擎负载：

- **`swarm_slice`（品类 A：大群割草动作）**：验证 60Hz `FixedUpdate`、1,024 单位全整数 `FlowFieldGrid` + `SpatialHashGrid` 零分配群集避障、4 总线音频冷却限幅、`HudFastPath` 飘字池、`FollowCameraRig` 3D-to-2D 投影、`.ubpk` VFS 加载、双跑 `LayeredWorldHash` 逐比特一致与离屏软件参考关键帧。
- **`diorama_slice`（品类 B：3D 箱庭动作解谜）**：验证 `rapier3d` 3D `KCC`（动态平台携带、整数 Tick 土狼时间与跳跃缓冲、爬楼梯与推箱）、`PhysicsCameraObstacleAdapter` 球体扫掠弹簧臂防穿模、骨骼 `Root Motion` + `BoneSocket` 实时挂点、3D `NavMesh` + `AnimationLink` 跨层穿越、`SceneAsset` RON 与 `SaveCodec`（RON + BLAKE3）存档往返、`UiScreenStack`、全 9 类 `EnginePieParticipants` 零泄漏与双跑 `.replay` 逐比特一致。

### 4.1 纯 CPU 无头模式（默认，无需 GPU / 窗口 / 声卡）

两个示例默认即为纯 CPU 无头运行入口，支持以下标准验收参数（完整黄金回放与性能门禁工作流请参阅[确定性仿真、分层哈希与黄金回放指南](./determinism-and-golden-replays.md)）：

```bash
# 运行 swarm_slice 无头验证（默认 360 Tick，--ticks 需 >= 300）
cargo run -p unbound-engine --example swarm_slice -- --headless --ticks 360

# 运行 swarm_slice 完整门禁：黄金回放校验 + P95 性能基线 + 离屏软件关键帧比对
cargo run -p unbound-engine --example swarm_slice -- --headless --verify-golden --perf-check --keyframe-check

# 运行 diorama_slice 无头验证（默认 360 Tick）
cargo run -p unbound-engine --example diorama_slice -- --headless --ticks 360

# 运行 diorama_slice 完整门禁（叠加 --features editor 可额外验证 EditorController PIE 闭环）
cargo run -p unbound-engine --features editor --example diorama_slice -- --headless --verify-golden --perf-check --keyframe-check
```

### 4.2 窗口模式与 `window_smoke`（`game_host::run_game` 接入方式）

> **重要说明**：`swarm_slice.rs` 与 `diorama_slice.rs` 定位为**纯 CPU 无头确定性回归切片**；真实桌面窗口与调试叠层的最小验证入口为内置黄金范例 `window_smoke`（`crates/unbound-engine/examples/window_smoke.rs`）。桌面运行需支持 Vulkan 1.3 驱动（或 Mesa Lavapipe），Linux 平台需预先安装 `libasound2-dev`。

```bash
# 1. 无头窗口冒烟验证（CI 友好，无需显示器）
cargo run -p unbound-engine --example window_smoke -- --headless

# 2. 实机桌面窗口运行并在 60 帧后优雅退出
cargo run -p unbound-engine --example window_smoke -- --smoke-frames 60

# 3. 显式控制调试叠层与性能监视器开关（UNBOUND_DEBUG_OVERLAY=0 或 1）
UNBOUND_DEBUG_OVERLAY=0 cargo run -p unbound-engine --example window_smoke -- --smoke-frames 60
UNBOUND_DEBUG_OVERLAY=1 cargo run -p unbound-engine --example window_smoke -- --smoke-frames 60
```

在独立游戏或桌面应用中接入统一窗口宿主时，应直接通过 `unbound_engine::game_host::run_game`（亦由 `unbound_engine::prelude::run_game` 重导出）与 `GameWindowConfig::with_debug_overlay_from_env()` 启动（自动接入默认崩溃黑匣子、`BareSurface` 宿主形态与 `UNBOUND_DEBUG_OVERLAY=0/1` 开关）：

```rust
use std::process::ExitCode;

use unbound_engine::game_host::{GameWindowConfig, run_game};
use unbound_engine::prelude::{
    AppContext, AppEvent, Application, DirtyFlags, EventOutcome, ViewBuilder,
};

struct MinimalDesktopApp {
    debug_overlay: bool,
    ticks: u64,
}

impl Application for MinimalDesktopApp {
    type State = u64;

    fn init(&mut self, ctx: &mut AppContext) -> Self::State {
        if self.debug_overlay {
            ctx.set_performance_monitor_visible(true);
        }
        0
    }

    fn reduce(
        &mut self,
        state: &mut Self::State,
        event: AppEvent,
        _ctx: &mut AppContext,
    ) -> EventOutcome {
        if matches!(event, AppEvent::Tick { .. }) {
            *state = state.saturating_add(1);
            self.ticks = *state;
            return EventOutcome::new(DirtyFlags::LAYOUT | DirtyFlags::PAINT);
        }
        EventOutcome::new(DirtyFlags::NONE)
    }

    fn view(&mut self, _state: &Self::State, _view: &mut ViewBuilder<'_>) {}
}

fn main() -> ExitCode {
    let config = match GameWindowConfig::new("Unbound Engine Game")
        .with_size(1280, 720)
        .with_debug_overlay_from_env()
    {
        Ok(config) => config,
        Err(err) => {
            eprintln!("invalid UNBOUND_DEBUG_OVERLAY: {err}");
            return ExitCode::FAILURE;
        }
    };
    let app = MinimalDesktopApp {
        debug_overlay: config.debug_tools,
        ticks: 0,
    };
    match run_game(app, config) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("window execution failed: {err}");
            ExitCode::FAILURE
        }
    }
}
```

### 4.3 主仓黄金范例准入与三层仓库边界

为兼顾主仓 CI 轻量化与 AI Agent / 开发者参考范例的长期可编译性，本仓库对示例、完整 Demo 与二进制美术资产实行三层边界治理：

| 层次 | 归属位置 | 准入与维护约定 |
| :--- | :--- | :--- |
| **主仓黄金范例** | `crates/unbound-engine/examples/` | 严格控制在 **5–8 个极轻量范例（硬上限 8 个）**，仅使用程序化几何体或极轻占位数据（单文件 `<= 256 KiB`），**零重型二进制美术资产**；必须接入 CI 全量示例编译（`cargo check --workspace --examples`）与 `--headless` 无头冒烟门禁。 |
| **独立 Demo 仓库** | 一项目一独立仓库（如 `unbound-ui/unbound-engine-demo-*`） | 所有持续打磨演进的玩法 Demo、风格化渲染 Showcase 或完整桌面游戏原型一律独立建仓，独立演进提交历史、Issue 与引擎 `rev` 升级节奏。 |
| **独立共享资源仓库** | 独立共享资源仓（Git LFS / Releases） | 大体积 3D 模型、贴图、HDRI 与音频等二进制测试资产不进入代码仓，统一归口独立资源仓按需拉取缓存。 |

新增或调整主仓范例时，必须通过静态准入门禁校验：

```bash
python3 scripts/check_examples_gate.py --json
```

---

## 5. 日常开发与提交流程速查

```bash
# 1. 全仓零告警静态检查（含 editor Feature 矩阵与全量示例编译）
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p unbound-engine --features editor --all-targets -- -D warnings
cargo check --workspace --examples

# 2. 全仓无头测试（推荐 cargo-nextest）
cargo nextest run --workspace

# 3. 黄金范例准入、代码格式与仓库门禁自检
python3 scripts/check_examples_gate.py --json
cargo fmt --all -- --check
just gate-check
```

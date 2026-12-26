# unbound-engine

[简体中文](README.md) | [English](README.en.md)

基于纯 Rust（Edition 2024）构建的 **AI-First、纯 CPU 无头确定性可测** 现代 3D（兼顾 2D/2.5D）通用游戏引擎工作区，严格单向依赖 [`unbound-3d`](https://github.com/unbound-ui/unbound-3d)（原生 Vulkan 1.3 PBR 渲染）与 [`unbound-ui`](https://github.com/unbound-ui/unbound-ui)（声明式桌面宿主与 UI 覆层框架）。

> **项目现状**：工作区已完成 **4 层 14 Crate** 架构落地与全子系统无头确定性闭环，内置双品类纯 CPU 无头垂直切片（`swarm_slice` / `diorama_slice`）与 `unbound-engine-hub` 开发者 CLI；独立可玩桌面演示与二进制 Release 仍维护于外部示例仓库。
>
> - **开发者上手指南**：[`docs/guides/getting-started.md`](docs/guides/getting-started.md)（14 Crate 地图、主循环装配、`.replay` 二分定位、9 类 PIE 零泄漏与实战示例）
> - **架构总纲 Spec**：[`docs/architecture-spec.md`](docs/architecture-spec.md)（M0 定调架构边界、三仓跨仓契约与子系统设计）
> - **核心术语表**：[`GLOSSARY.md`](GLOSSARY.md)（引擎领域术语与不变量定义）
> - **独立示例仓库**：[`unbound-ui/unbound-engine-demo-vampire-survivor`](https://github.com/unbound-ui/unbound-engine-demo-vampire-survivor) · [`unbound-ui/unbound-engine-hub`](https://github.com/unbound-ui/unbound-engine-hub)

## 4 层 14 Crate 架构地图

工作区采用严格单向无环的 **4 层 14 Crate** 拓扑（由集成测试强制守护），核心仿真层对窗口、GPU、声卡与真实手柄零硬依赖：

| 层级 | Crate | 职责与核心能力 |
| :---: | :--- | :--- |
| **L0** | **`unbound-engine-macros`** | 编译期静态反射元数据宏 `#[derive(Inspectable)]`，服务场景序列化、无头观测与编辑器属性面板。 |
| **L0** | **`unbound-engine-core`** | `hecs 0.11` 确定性 ECS 运行时、四阶段主循环（`Init -> FixedUpdate -> Update -> RenderExtract`）、`FixedTimestepClock`、`DeterministicRng`、`DirtySet`、2D/3D 空间哈希网格、`EventBus`、`PieParticipant` 与 6 子层 `LayeredWorldHash`。 |
| **L1** | **`unbound-engine-assets`** | 分散式 `.meta` 边车与 `AssetUid`、代际 `Handle<T>`、Dev 直读热重载、Ship 离线 `.ubpk` Cook/VFS，以及 `.scene.ron` / `.prefab.ron` 稀疏覆写模型。 |
| **L1** | **`unbound-engine-render`** | 保留式增量渲染桥接（`RetainedRenderWorld` / `SceneRenderer`）、程序化几何原语、`FollowCameraRig` / `SpringArmState` / `TargetLockCameraRig` 与 `ViewportBridge`。 |
| **L1** | **`unbound-engine-physics`** | `rapier3d 0.36` 单轨封装（`enhanced-determinism` + `serde-serialize`，严禁 `simd8`）、3D 运动学角色控制器 `KCC`（动态平台携带、整数 Tick 土狼时间与跳跃缓冲）。 |
| **L1** | **`unbound-engine-animation`** | `gltf 1.4.1` 采样、分层 Crossfade + Bone Mask 播放器、紧凑 `SkeletonPose`、`BoneSocket` 命名挂点、Root Motion 提取与强类型 `TweenPlayer`。 |
| **L1** | **`unbound-engine-audio`** | `AudioService` 门面 + `kira 0.12.5`、4 语义总线（冷却去重/最大复音抢占/限幅）、`synth` 占位波形合成器与无头 `NullAudioBackend`。 |
| **L1** | **`unbound-engine-input`** | Action Map、可选 `gilrs 0.11.2` 手柄后端、帧率无关 `PendingInputQueue`、整数 Tick `ActionBuffer`、统一 `InputSource` 与稀疏 v2 `.replay` 录制/回放/切片。 |
| **L1** | **`unbound-engine-ui`** | Screen/Popup/Modal 界面栈、输入穿透仲裁与 `swallowed` 防漏键、高频 `HudFastPath` 池、`RenderTransform` 3D-to-2D 挂点投影与 `LocalePreference`。 |
| **L1** | **`unbound-engine-nav`** | 双轨导航：大群全整数 `FlowFieldGrid` + 分离力避障；3D 多层场景离线 `rerecast 1.0` 烘焙 + `landmass 0.9.3` 运行时与 `AnimationLink` 跨层穿越。 |
| **L1** | **`unbound-engine-persist`** | 严格 RON 数值配置表校验与稠密 `DenseTable` 查表；`SaveCodec` + `SaveData` 版本化二进制信封（Dev `RON` / Ship `MsgPackNamed` + `BLAKE3`/`CRC32`）、原子落盘与 `.bak` 滚动备份。 |
| **L2** | **`unbound-engine-inspector`** | AI-First 三层同心圆可观测与轻量编辑器：默认无头协议/`ReplayBisector`/`PieSession`/`SceneUndoManager`，按 `debug-overlay` 与 `editor` Feature 零残留裁剪（含 `EditorController`）。 |
| **L3** | **`unbound-engine`** | 统一聚合门面（`prelude`）、`assemble_headless_app` / `assemble_standard_app` 装配器、6 子层 `LayeredWorldHash` 实时聚合、跨子系统桥接与全 9 类 `EnginePieParticipants` 容器。 |
| **L3** | **`unbound-engine-hub`** | CLI-first 开发者工具，提供 `new`（`scaffold`/`init`）、`doctor`、`preflight`、`validate`、`cook`、`replay-inspect`、`replay-diff`、`examples` 等子命令。 |

## 核心架构红线

1. **零 L1 互依**：9 个 L1 子系统严禁互相依赖或向上依赖 L2/L3，跨子系统组合统一由 L3 `unbound-engine` 或应用层编排。
2. **纯 CPU 无头确定性**：玩法仿真仅在 `Stage::FixedUpdate` 推进；禁止遍历 `HashMap` 与依赖墙钟时间；随机源统一走 `DeterministicRng`，确保双跑与 `.replay` 回放的 6 子层 `LayeredWorldHash` 逐比特一致。
3. **单一数学版本与确定性依赖锁**：工作区统一锁定 `glam 0.33` 与 `kira =0.12.5`，`rapier3d 0.36` 启用 `enhanced-determinism` 并禁止同时开启 `simd8`，禁用存在安全风险的 `rkyv 0.7.x`。
4. **发布期编辑器零残留**：`unbound-engine` 默认 Feature 为空（`default = []`），不编入 `unbound-engine-inspector`；按需通过 `--features debug-overlay` 或 `--features editor` 启用。
5. **引擎零玩法耦合**：本仓库严禁残留具体游戏玩法符号，所有玩法逻辑均隔离在示例文件或外部游戏仓库中。

## 快速开始与常用命令

### 环境要求

- **Rust 工具链**：见根目录 [`rust-toolchain.toml`](rust-toolchain.toml)（锁定 `nightly` 通道及 `rustfmt`/`clippy` 组件，Rust Edition 2024）；通过 `unbound-engine-hub new` 创建的新项目也会自动生成同款 `rust-toolchain.toml`。
- **Linux 系统前置依赖**：`unbound-engine-audio` 在 Linux 上通过 `kira` + `cpal` 链接 ALSA 音频后端，编译前需安装 `libasound2-dev`（Debian/Ubuntu：`sudo apt-get install -y libasound2-dev`）。
- **无头 CI / 纯 CPU 回归**：无需 GPU、窗口或声卡即可运行全部单元测试、双品类垂直切片、`window_smoke -- --headless` 与 Hub CLI（无声卡环境可设 `UNBOUND_AUDIO_DRIVER=null`）。
- **桌面图形运行与调试叠层**：真实 Vulkan 窗口运行需支持 Vulkan 1.3 的显卡驱动（或 Mesa Lavapipe）；通过 `game_host::run_game` 与 `GameWindowConfig::with_debug_overlay_from_env()` 接入的窗口应用支持 `UNBOUND_DEBUG_OVERLAY=0/1` 显式开关调试叠层与性能监视器。

### 运行双品类无头垂直切片与窗口冒烟范例

```bash
# 品类 A：大群割草无头垂直切片（FlowField + 空间哈希 + 音频限幅 + HUD 投影 + .replay 双跑校验）
cargo run -p unbound-engine --example swarm_slice -- --headless --ticks 360

# 品类 B：3D 箱庭动作/解谜无头垂直切片（KCC + 防穿墙相机 + 骨骼挂点 + NavMesh + 场景/存档 + 9 类 PIE 零泄漏）
cargo run -p unbound-engine --example diorama_slice -- --headless --ticks 360

# 窗口冒烟范例：无头自检 / 实机 60 帧窗口退出 / 开启调试叠层对比
cargo run -p unbound-engine --example window_smoke -- --headless
cargo run -p unbound-engine --example window_smoke -- --smoke-frames 60
UNBOUND_DEBUG_OVERLAY=1 cargo run -p unbound-engine --example window_smoke -- --smoke-frames 60
```

### 使用 `unbound-engine-hub` 开发者 CLI

```bash
# 一键创建带最小 HUD、`game_host::run_game`、`rust-toolchain.toml` 与确定性回放测试的新项目
cargo run -p unbound-engine-hub -- new ./my_game --template minimal
# 本地/离线端到端验证时指定本地引擎路径依赖
cargo run -p unbound-engine-hub -- new ./my_game --engine-path ./crates/unbound-engine

# 工作区与实机环境健康体检（检查音频/图形环境变量、项目清单与资产完整性）
cargo run -p unbound-engine-hub -- doctor .
cargo run -p unbound-engine-hub -- doctor ./my_game --json

# 查看内置垂直切片与验收命令索引
cargo run -p unbound-engine-hub -- examples

# 资产目录校验（dev 诊断扫描 / ship-cook 发行严格模式）
cargo run -p unbound-engine-hub -- validate <asset_dir> --mode dev
cargo run -p unbound-engine-hub -- validate <asset_dir> --mode ship-cook

# 确定性离线打包为 .ubpk 归档（输出资产计数与 BLAKE3 摘要）
cargo run -p unbound-engine-hub -- cook <asset_dir> <out.ubpk>

# 校验 .replay 完整性并查看元数据、检查点与 6 子层终态哈希
cargo run -p unbound-engine-hub -- replay-inspect <file.replay>
```

### 测试、静态检查与门禁自检

```bash
# 1. 全仓零告警静态检查（含 editor Feature）
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p unbound-engine --features editor --all-targets -- -D warnings

# 2. 运行全仓无头测试（推荐 cargo-nextest，或标准 cargo test）
cargo nextest run --workspace
# 若未安装 cargo-nextest：
cargo test --workspace

# 3. 格式与仓库门禁自检（需安装 pengj-templates-cli / just）
cargo fmt --all -- --check
just gate-check
```

## 文档导航

- **[开发者实战上手指南 (`docs/guides/getting-started.md`)](docs/guides/getting-started.md)**：从 14 Crate 拓扑、`assemble_headless_app` / `assemble_standard_app` 主循环装配、`SceneAsset` + `SaveCodec` 存档、`.replay` 6 子层哈希与 `ReplayBisector` 二分定位，到 `EditorController` + 9 类 PIE 零泄漏开发流的全链路代码实战。
- **[架构总纲 Spec (`docs/architecture-spec.md`)](docs/architecture-spec.md)**：M0 拍板的跨仓边界（`unbound-3d` / `unbound-ui` / `unbound-engine`）、子系统选型铁律与并行轨道规划。
- **[核心术语表 (`GLOSSARY.md`)](GLOSSARY.md)**：引擎核心概念、不变量与模块命名约定。
- **[贡献指南 (`CONTRIBUTING.md`)](CONTRIBUTING.md)**：提交规范、门禁要求与协作约定。

## 已知限制

1. **音频硬件输出**：`unbound-engine-audio` 基于 `kira 0.12.5` + `cpal` 提供跨平台实时硬件音频输出；Linux 平台编译需预先安装 ALSA 开发库 `libasound2-dev`。在无声卡或无头 CI 环境下可通过 `NullAudioBackend` 或设置 `UNBOUND_AUDIO_DRIVER=null` 运行确定性无头仿真。
2. **无头环境像素渲染**：本仓 CI 无头回归覆盖纯 CPU 确定性基础设施、物理/导航/动画/输入/存档/PIE 零泄漏与 `.replay` 逐比特一致性；真实 Vulkan 帧像素输出依赖支持 Vulkan 1.3 的桌面或软光栅（Mesa Lavapipe）环境。
3. **当前阶段 Out of Scope**：脚本语言/蓝图集成、多人联机同步、超大开放世界流式分区及移动端/WASM 适配暂不在当前阶段范围内（详见 [`docs/architecture-spec.md`](docs/architecture-spec.md)）。

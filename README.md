# unbound-engine

[简体中文](README.md) | [English](README.en.md)

基于纯 Rust（Edition 2024）构建的轻量级 3D 动作游戏引擎框架，严格单向依赖 [`unbound-3d`](https://github.com/unbound-ui/unbound-3d)（原生 Vulkan 1.3 PBR 渲染）与 [`unbound-ui`](https://github.com/unbound-ui/unbound-ui)（声明式桌面宿主与 UI 覆层框架）。

> **本仓库专注于引擎核心能力研发，不再包含示例应用源码，也不再发布演示程序的二进制 Release。**
>
> 如需查看、运行或下载可玩示例与 Release 安装包，请前往独立示例仓库：
> - **示例仓库**：[`unbound-ui/unbound-engine-demo-vampire-survivor`](https://github.com/unbound-ui/unbound-engine-demo-vampire-survivor)（完整 3D 吸血鬼幸存者示例、操作说明及桌面端 Release 发布）
> - **统一启动器**：[`unbound-ui/unbound-engine-hub`](https://github.com/unbound-ui/unbound-engine-hub)（Unbound Engine 生态演示库管理与在线更新中心）

## 示例与生态导航

| 仓库 | 定位与职责 |
| :--- | :--- |
| **`unbound-ui/unbound-engine`**（本仓） | 引擎核心工作区（`core` / `render` / `ui` / `audio` 与统一 `prelude` 门面），仅维护引擎库与基础设施。 |
| [`unbound-ui/unbound-engine-demo-vampire-survivor`](https://github.com/unbound-ui/unbound-engine-demo-vampire-survivor) | 独立可玩示例项目，包含游戏应用入口、玩法展示、键位说明与自动化 Release 打包发布。 |
| [`unbound-ui/unbound-engine-hub`](https://github.com/unbound-ui/unbound-engine-hub) | 引擎生态桌面端统一启动器，支持浏览、下载与增量更新各演示项目。 |

## 架构分层与单向依赖

工作区采用严格单向无环依赖设计，核心仿真层零 GPU/窗口/音频硬依赖，支持无头 Linux CI 极速确定性回归：

```text
crates/unbound-engine               # 统一 Facade 聚合导出（prelude）
   ├── crates/unbound-engine-render ──► unbound-3d-core, unbound-3d-host, unbound-gpu
   ├── crates/unbound-engine-ui     ──► unbound-app, unbound-ui, unbound-widgets, unbound-3d-ui
   └── crates/unbound-engine-audio  ──► 跨平台实时声部混音（Windows WASAPI / macOS CoreAudio，无头自动静默降级）
        │
        ▼
crates/unbound-engine-core          # 纯 CPU 确定性仿真、ECS、空间网格与冻结跨 Crate 契约
```

核心架构决策详见 [ADR 0001](docs/adr/0001-engine-architecture-and-survivor-contracts.md) 与 [术语表](GLOSSARY.md)。

## 核心引擎能力清单

| 模块 | 职责与核心能力 |
| :--- | :--- |
| **`unbound-engine-core`** | 固定时间步时钟（`FixedTimestepClock`，60Hz 子步 + 插值 `alpha`）、可复现随机源（`DeterministicRng`）、轻量槽位 ECS、均匀空间哈希网格（`SpatialHashGrid`）、内存事件总线（`EventBus`）及纯 CPU 确定性仿真内核与冻结跨 Crate 契约。 |
| **`unbound-engine-render`** | 面向单 `MeshData` + 多 `Submesh` 渲染架构的 CPU 跨帧复桶合批器（`ProceduralSceneBatcher`）、11 槽位语义高对比 PBR 材质板（`MaterialPalette` / sRGB 线性转换 / 独立受击闪白与猩红预警槽）、平滑斜俯视跟随与多频谐波震屏相机（`FollowCameraRig`），以及 `unbound-3d-host` 视口桥接（`ViewportBridge`）。 |
| **`unbound-engine-ui`** | 基于 `unbound-ui` / `unbound-app` 的声明式界面覆层与状态机控制器、键鼠输入映射与冷却追踪器（`InputMapper`），以及 `HudSnapshot` 驱动的纯 CPU 视图模型与无头 UI 回归支持。 |
| **`unbound-engine-audio`** | 冻结契约 `AudioEvent` 到 5 声道程序化合成配方路由器（`AudioEventRouter`）、纯 CPU 波形合成器（正弦/方波/三角/锯齿/噪声 + ADSR 包络）、多声部软件混音与 `tanh` 软削波（`AudioMixEngine`），在 Windows / macOS 桌面环境通过 `cpal` 实时播放，无头 CI 与无声卡环境自动静默降级。 |

## 构建与测试

### 环境要求

- Rust 工具链：见 [`rust-toolchain.toml`](rust-toolchain.toml)（Rust Edition 2024）。
- 桌面图形运行时：运行依赖渲染桥接的桌面程序需支持 Vulkan 1.3 的显卡驱动（本仓无头测试与纯 CPU 回归无需 GPU）。

### 常用命令

```bash
# 1. 全仓零告警静态检查
cargo clippy --workspace --all-targets -- -D warnings

# 2. 运行全仓单元测试与无头回归测试（推荐 nextest，或标准 cargo test）
cargo nextest run --workspace
# 若未安装 cargo-nextest，可使用：
cargo test --workspace

# 3. 格式与仓库门禁自检（需安装 pengj-templates-cli / just）
cargo fmt --all -- --check
just gate-check
```

## 已知限制

1. **CPU 动态合批上限**：受上游 `unbound-3d-render` 当前单 `MeshData` + 多 `Submesh` 模型约束，动态场景采用 CPU 端分桶重建合批。千级实体内裕量充足；若未来扩展至万级同屏单位，建议向上游 `unbound-3d` 演进 GPU Instancing。
2. **音频硬件输出**：`unbound-engine-audio` 在 Windows（WASAPI）与 macOS（CoreAudio）默认通过 `cpal` 启用实时多声部混音输出，无声卡或无头 Linux CI 自动静默降级以保持零系统 C 库依赖。
3. **无头环境像素渲染**：本仓 CI 无头回归覆盖纯 CPU 确定性仿真、全网格顶点/材质/相机断言与 `HeadlessTestHarness` UI 覆层栈不变量；真实 Vulkan 帧像素显示依赖支持 Vulkan 1.3 的桌面或软光栅（Mesa Lavapipe）环境。

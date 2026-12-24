# unbound-engine

[简体中文](README.md) | [English](README.en.md)

基于纯 Rust（Edition 2024）构建的轻量级 3D 动作游戏引擎框架，严格单向依赖 [`unbound-3d`](https://github.com/unbound-ui/unbound-3d)（原生 Vulkan 1.3 PBR 渲染）与 [`unbound-ui`](https://github.com/unbound-ui/unbound-ui)（声明式桌面宿主与 UI 覆层框架）。

> **演示游戏与统一启动器**：
> - 3D 吸血鬼幸存者演示项目已独立迁移至 [`unbound-ui/unbound-engine-demo-vampire-survivor`](https://github.com/unbound-ui/unbound-engine-demo-vampire-survivor)
> - 引擎生态统一启动器与演示库中心见 [`unbound-ui/unbound-engine-hub`](https://github.com/unbound-ui/unbound-engine-hub)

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
| **`unbound-engine-core`** | 固定时间步时钟（`FixedTimestepClock`，60Hz 子步 + 插值 `alpha`）、可复现随机源（`DeterministicRng`）、轻量槽位 ECS、均匀空间哈希网格（`SpatialHashGrid`）、内存事件总线（`EventBus`），以及完整的 5 分钟幸存者玩法仿真内核（`SurvivorSimulation`）。 |
| **`unbound-engine-render`** | 面向单 `MeshData` + 多 `Submesh` 渲染架构的 CPU 跨帧复桶合批器（`ProceduralSceneBatcher`）、11 槽位语义高对比 PBR 材质板（`MaterialPalette` / sRGB 线性转换 / 独立受击闪白与猩红预警槽）、平滑斜俯视跟随与多频谐波震屏相机（`FollowCameraRig`），以及 `unbound-3d-host` 视口桥接（`ViewportBridge`）。 |
| **`unbound-engine-ui`** | 基于 `unbound-ui` / `unbound-app` 的声明式 5 大界面覆层（标题主菜单、局内实时 HUD、升级三选一弹卡、暂停菜单、胜负结算页）、`InputMapper` 键鼠输入与冲刺冷却追踪器、以及 `HudSnapshot` 驱动的纯 CPU 视图模型与界面状态机（`SurvivorUiController`）。 |
| **`unbound-engine-audio`** | 冻结契约 `AudioEvent` 到 5 声道程序化合成配方路由器（`AudioEventRouter`）、纯 CPU 波形合成器（正弦/方波/三角/锯齿/噪声 + ADSR 包络）、多声部软件混音与 `tanh` 软削波（`AudioMixEngine`），在 Windows / macOS 桌面环境通过 `cpal` 实时播放，无头 CI 与无声卡环境自动静默降级。 |

## `survivor-demo` 玩法亮点

- **5 分钟紧凑 6 波次节奏**：固定 300 秒单局生存目标，随时间平滑演进 6 个波次；于 `75s` / `145s` / `205s` 定时刷新周期精英怪（强化体型、护甲饰件与高血量，击杀必掉回复宝箱与全图磁铁吸引效果），并在 `240s` 召唤拥有专属顶部血条与地面红圈蓄力预警的终局 Boss。
- **4 类常规敌种 + 精英 + Boss**：
  - `Swarmer`（群聚近战怪）：高频成群压迫，适合初期清怪爽感。
  - `Sprinter`（高速冲锋怪）：前倾尖锥造型，高移速切入包抄。
  - `Brute`（重甲肉盾）：金属肩甲高血量，检验单点爆发与击退。
  - `Spitter`（远程施法怪）：头顶猩红法球，发射高对比敌方弹幕。
  - `Boss`（终局首领）：超大体型与多阶段猩红地面预警圈，击败或撑满 5 分钟即可获胜。
- **5 种自动攻击武器 + 6 种被动增益 + 3 组满级超武进化**：
  - **武器**：`ArcBolt`（电弧弹）、`OrbitBlade`（环绕飞刃）、`PulseNova`（脉冲新星）、`PiercingLance`（穿透长枪）、`MeteorOrb`（陨石法球）。
  - **被动**：`Haste`（急速冷却）、`Might`（力量增伤与范围）、`Magnet`（拾取磁铁）、`Swiftness`（移速与冲刺冷却）、`Vitality`（最大生命与回复）、`Armor`（固定与百分比减伤）。
  - **超武进化**（基础武器满 5 级 + 持有对应被动即可在升级三选一中进化至 6 级形态）：
    - `ArcBolt` + `Haste` → **Storm Tempest**
    - `OrbitBlade` + `Swiftness` → **Phantom Sawstorm**
    - `MeteorOrb` + `Might` → **Cataclysm Barrage**
- **手感与局内外闭环**：升级自动冻结物理与震屏并弹出三选一卡片（支持鼠标与 `1/2/3` 快捷键）、失焦与最小化自动暂停防掉血、结算页一键零残留重开。

## 一键构建、运行与测试

### 环境要求

- Rust 工具链：见 [`rust-toolchain.toml`](rust-toolchain.toml)（Rust Edition 2024）。
- 桌面图形运行时：支持 Vulkan 1.3 的显卡驱动（无头测试与纯 CPU 回归无需 GPU）。

### 常用命令

```bash
# 1. 发布模式一键运行 3D 幸存者 Demo
cargo run -p survivor-demo --release

# 2. 全仓零告警静态检查
cargo clippy --workspace --all-targets -- -D warnings

# 3. 运行全仓单元测试与端到端无头集成测试（推荐 nextest，或标准 cargo test）
cargo nextest run --workspace
# 若未安装 cargo-nextest，可使用：
cargo test --workspace

# 4. 单独运行 Wave 4 确定性回放、渲染可读性与 200+ 实体性能基线套件（Release）
cargo test -p survivor-demo --test integration qa_wave4 --release -- --nocapture

# 5. 格式与仓库门禁自检（需安装 pengj-templates-cli / just）
cargo fmt --all -- --check
just gate-check
```

## 键位与机制说明

| 按键 / 交互 | 生效阶段 | 功能说明 |
| :--- | :--- | :--- |
| `W A S D` / 方向键 | 局内战斗 | 360° 平面移动（与斜俯视 3D 相机方向严格一致，斜向自动归一化） |
| 鼠标移动 | 局内战斗 | 控制角色与指向性武器瞄准方向 |
| `Space` | 局内战斗 / 标题与结算 | 局内触发带冷却与短暂无敌帧的冲刺；标题页与结算页作为确认/开始快捷键 |
| `Enter` | 标题页 / 结算页 | 快速开始对局或一键重开 |
| `1` / `2` / `3` 或鼠标点击 | 升级三选一 | 选择对应编号的升级/超武进化卡片并立即恢复战斗 |
| `Esc` | 局内战斗 / 暂停菜单 | 暂停或恢复游戏（暂停期物理、计时与震屏完全冻结） |
| 窗口失焦 / 最小化 | 局内战斗 | 自动切入暂停菜单并清空持续按键，防止切窗期间角色漂移或掉血 |

## 性能基线与已知限制

### 200+ 同屏实体性能基线（Release 实测）

通过 `qa_wave4_200_plus_entities_batching_and_simulation_perf_baseline` 在 Linux x86_64 沙箱（`--release` 优化构建，240+ 同屏四类敌种/精英 + 5 满级/超武武器连续运行 120 帧）测得：

| 指标 | 实测结果 | 目标 / 预算 |
| :--- | :--- | :--- |
| 峰值同屏实体数 | **260**（含 240+ 敌人/精英、玩家、宝石与场景柱） | ≥ 200 |
| 峰值活跃投射物 | **25**（5 武器并发弹幕） | 稳定无抖动 |
| 合并后网格规模 | **22,792 顶点 / 27,714 索引** | 零 `NaN`/越界 |
| Submesh DrawCall 数 | **11**（按 11 个语义材质槽合并） | ≤ 11 |
| 核心仿真平均耗时（`sim.tick`） | **0.053 ms / 帧** | < 2.0 ms |
| CPU 合批平均耗时（`build_mesh_into`） | **0.485 ms / 帧**（稳态零扩容复用） | < 4.0 ms |
| 合计 CPU 帧耗时 | **0.538 ms / 帧**（约占 60 FPS `16.67 ms` 预算的 3.2%） | < 16.67 ms |

### 已知限制

1. **CPU 动态合批上限**：受上游 `unbound-3d-render` 当前单 `MeshData` + 多 `Submesh` 模型约束，动态场景采用 CPU 端分桶重建合批。千级实体内裕量充足；若未来扩展至万级同屏单位，建议向上游 `unbound-3d` 演进 GPU Instancing。
2. **音频硬件输出**：`unbound-engine-audio` 在 Windows（WASAPI）与 macOS（CoreAudio）默认通过 `cpal` 启用实时多声部混音输出，无声卡或无头 Linux CI 自动静默降级以保持零系统 C 库依赖。
3. **无头环境像素渲染**：本仓 CI 无头回归覆盖纯 CPU 确定性仿真、全网格顶点/材质/相机断言与 `HeadlessTestHarness` UI 覆层栈不变量；真实 Vulkan 帧像素显示依赖支持 Vulkan 1.3 的桌面或软光栅（Mesa Lavapipe）环境。

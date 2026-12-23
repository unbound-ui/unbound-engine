# ADR 0001: 引擎分层架构与 Survivor-like 跨 Crate 契约

- **状态**：已采纳（Wave 1 冻结）
- **日期**：2026-12-23
- **决策范围**：`unbound-engine` 工作区拓扑、上游依赖版本锚点、渲染桥接方案、核心数据流与 Wave 2 并行边界

## 1. 背景与上游实证结论

在冻结 `unbound-engine` 架构前，已对上游两个核心仓库进行只读源码核验（零猜测）：

1. **`unbound-3d`（`origin/main` = `932105439c8a9f2d3b9e380355fe5eb5c5ce2d2f`）**
   - 纯 Rust（`edition = "2024"`, `resolver = "3"`）+ 原生 Vulkan 1.3（`ash 0.38`，Dynamic Rendering + Synchronization2）+ Slang/SPIR-V 着色器。
   - **未使用 `wgpu`、`winit` 或 `glam`**；数学层采用轻量数组（`[f32; 3]` / `[[f32; 4]; 4]`）与 `unbound-math`。
   - Crate 拓扑：
     - `unbound-3d-core`：纯 CPU、零 Vulkan 依赖，导出 `PbrVertex`（64 字节 Pod）、`MeshData`、`Submesh`、`Aabb`、`PbrMaterial`、`CameraState`、`OrbitCamera`、`LightingConfig`、`RenderQualityTier`、`FrameVertexUpdate` 等。
     - `unbound-3d-render`：Vulkan 1.3 PBR 渲染内核，导出 `DeviceContext`、`PbrRenderer`、`RenderPassInput`、`HeadlessRenderer`、`TextureRgba8`。
     - `unbound-3d-host`：`unbound-ui` `CustomViewportPass` v2 桥接层，导出线程安全 `Viewport3DHostController`（别名 `Scene3DHandle`，维护 CPU 影子状态并支持 `DeviceLost` 自动重放）与 `Unbound3DViewportPass`。
     - `unbound-3d-ui`（可选 feature `host-bridge`）：零直接 Vulkan 3D 控件与状态机，导出 `Viewport3DState`、`Viewport3DController`、`mount_viewport_3d_with_overlay` 等。
   - **关键限制**：无内置 GPU 实例化或多对象场景图 API；当前为**单 `MeshData` + 多 `Submesh`**（静态/合并网格模型，支持 `FrameVertexUpdate` 轮转 `vbo_ring` 热更新）。

2. **`unbound-ui`（锁钉 `rev = "52fc9837ffea8fc23481a60defee6e8dbae3cfe1"`）**
   - 该 commit 与 `unbound-3d`（`93210543`）锁定的 `unbound-ui` rev **严格一致**（已完成纯 Slang 着色器迁移，无 `glslc` 双轨）。
   - 提供两套宿主入口：`unbound_ui::desktop::UnboundApp`（仅按键按下无松手）与 `unbound_app::prelude::Application`（完整 `AppKey` 按下/抬起、`AppEvent::Tick`、`AnimationDemand` 连续帧推进与 `register_viewport_pass_factory`）。
   - **决策**：本引擎面向实时动作游戏（需按住移动键与固定时间步推进），统一选用 **`unbound_app::prelude::Application`** 作为窗口宿主入口。

### 统一依赖版本锚点

为避免 Cargo 解析出两份冲突的 `unbound-gpu` / `unbound-app` / `unbound-ui`，根 `Cargo.toml` 的 `[workspace.dependencies]` 统一锁定：

- `unbound-3d` 系列：`git = "https://github.com/unbound-ui/unbound-3d.git", rev = "932105439c8a9f2d3b9e380355fe5eb5c5ce2d2f"`
- `unbound-ui` 系列：`git = "https://github.com/unbound-ui/unbound-ui.git", rev = "52fc9837ffea8fc23481a60defee6e8dbae3cfe1"`（其中 `unbound-widgets` 设置 `default-features = false`）
- `bytemuck = { version = "1.25", features = ["derive"] }`（与 `unbound-3d` 完全一致）

> 未来若需升级 `unbound-ui` 至更高 commit，必须同步更新 `unbound-3d` 或通过 `[patch."https://github.com/unbound-ui/unbound-ui.git"]` 统一重定向，严禁在普通功能 PR 中出现版本分叉。

## 2. 严格单向无环依赖分层

工作区采用 `resolver = "3"`、`edition = "2024"`、`members = ["crates/*", "apps/*"]`，依赖严格单向无环：

```text
apps/survivor-demo (Wave 3 集成应用)
        │
        ▼
crates/unbound-engine (Facade 聚合库)
   ├── crates/unbound-engine-render  ──► unbound-3d-core, unbound-3d-host, unbound-gpu
   ├── crates/unbound-engine-ui      ──► unbound-app, unbound-ui, unbound-widgets, unbound-3d-ui
   └── crates/unbound-engine-audio   ──► (无系统音频库硬依赖，默认静默后端)
        │
        ▼
crates/unbound-engine-core (纯 CPU、零 GPU/窗口/音频依赖)
```

### 硬约束
- `unbound-engine-core` 禁止依赖任何 GPU、Vulkan、窗口、UI 或音频 crate，保证所有玩法逻辑与仿真内核可在无头 Linux CI 极速运行与确定性单测。
- `unbound-engine-render` 单向消费 `unbound-3d-*`，严禁反向修改或耦合 `unbound-3d` 内部实现。
- `unbound-engine-ui` 单向消费 `unbound-app`/`unbound-ui`/`unbound-widgets`/`unbound-3d-ui`，通过 `HudSnapshot` / `UiAction` 与 `core` 解耦。
- `unbound-engine-audio` 不引入强绑定 ALSA/PulseAudio/CoreAudio 的硬依赖，保证无头 CI 编译与测试 100% 绿灯；未来桌面后端通过可选 feature 接入。

## 3. 渲染桥接方案（CPU 批次合并适配层）

鉴于 `unbound-3d-render` 为单 `MeshData` + 多 `Submesh` 架构且无内置 GPU 实例化，本引擎在 `unbound-engine-render` 内构建最小适配层：

1. **`ProceduralSceneBatcher`**：每帧消费 `&RenderSceneSnapshot`，将竞技场地面、玩家角色、敌人群体、投射物、经验宝石、粒子与预警圈合并为单个 `unbound_3d_core::MeshData`（64 字节对齐 `PbrVertex` + 按材质分类的 `Submesh` + `PbrMaterial`，支持受击闪白乘子与自发光预警）。
2. **`FollowCameraRig`**：消费 `CameraTarget`（含位置与震屏强度），维护平滑第三人称斜俯视跟随相机并输出 `unbound_3d_core::CameraState`。
3. **`ViewportBridgeConfig`**：封装 `unbound_gpu::ViewportId`、清屏色、画质档位（`RenderQualityTier`）与阴影开关，按需构造 `unbound_3d_host::Viewport3DHostController`，对接 `Unbound3DViewportPass` 实现 `DeviceLost` 自动重放。
4. **`SceneRenderer` trait**：冻结 `prepare_frame`、`build_mesh_data`、`camera_state`、`lighting_config` 统一接口，使无头单测可直接校验网格与相机输出而无需真实 GPU。

## 4. Survivor-like 核心数据流与冻结契约

单帧驱动数据流如下：

```text
键鼠/UI 事件 ──► unbound-engine-ui (InputMapper / SurvivorUiController)
                       │  产出 InputState / Vec<UiAction>
                       ▼
              unbound-engine-core (FixedTimestepClock + GameSimulation)
                       │  输出 SimulationStepOutput（含插值 alpha）
          ┌────────────┼────────────┐
          ▼            ▼            ▼
 RenderSceneSnapshot  HudSnapshot  Vec<AudioEvent>
          │            │            │
          ▼            ▼            ▼
 unbound-engine-render unbound-engine-ui unbound-engine-audio
```

`crates/unbound-engine-core/src/contracts.rs` 冻结的关键契约：
- **状态与枚举**：`GamePhase`（`Title` / `Playing` / `LevelUp` / `Paused` / `Victory` / `Defeat`）、`WeaponKind`、`PassiveKind`、`EnemyKind`、`RenderEntityKind`、`AudioEvent`。
- **升级系统**：`UpgradeCard`、`UpgradeChoice`。
- **输入与动作**：`InputState`（含移动轴、瞄准方向、暂停与数字快捷键）、`UiAction`（开始、重开、选卡、暂停/恢复、音量/静音、退出）。
- **渲染快照**：`CameraTarget`、`RenderEntitySnapshot`、`ProjectileSnapshot`、`ParticleSnapshot`、`TelegraphRingSnapshot`、`RenderSceneSnapshot`。
- **HUD 快照**：`WeaponSlotHud`、`PassiveSlotHud`、`HudSnapshot`。
- **仿真接口**：`SimulationStepOutput`、`GameSimulation` trait。

## 5. Wave 2 三路并行独占边界

| 并行轨道 | 独占 Crate / 目录 | 职责 |
| :--- | :--- | :--- |
| **Track A（玩法与仿真）** | `crates/unbound-engine-core` | 完整 Survivor-like 循环、武器/被动/敌人/波次/Boss/升级池与确定性仿真测试 |
| **Track B（3D 渲染与表现）** | `crates/unbound-engine-render` | 程序化 PBR 角色/敌人/道具几何、受击闪白、粒子、地面预警圈、阴影与光照氛围 |
| **Track C（UI 与音频）** | `crates/unbound-engine-ui`、`crates/unbound-engine-audio` | `unbound-ui` 声明式标题/HUD/升级三选一/暂停/结算界面、按键映射与音频混音后端 |
| **Wave 3（集成验收）** | `apps/survivor-demo` | 装配 Track A/B/C，接入 `unbound_app::prelude::run_windowed` 与离屏/实机验证 |

各轨道严禁跨越独占边界修改其他 crate 的公开契约；确需变更 `contracts.rs` 时须先经集成协调确认。

## 6. 风险与后续演进

- **动态合并网格吞吐量**：首期以千级实体规模为目标，在 CPU 端重建合并 `MeshData`；若后续实体数突破数万或顶点数成为瓶颈，再评估向 `unbound-3d-render` 提上游 PR 增加 GPU instancing（不在本仓库私自 fork）。
- **无头 CI 兼容性**：`core`、`audio` 与 `render` 的纯 CPU 测试可在无 Vulkan 设备环境执行；真实 Vulkan 帧回归通过离屏或热机环境按需触发。

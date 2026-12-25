# 工作区 Crate 拓扑、Cargo Feature 开关与依赖边界红线

> 本文档为 `unbound-engine` 工作区（Edition 2024，Resolver 3）的权威参考手册，100% 核对自根目录 `Cargo.toml`、`Cargo.lock`、`crates/*/Cargo.toml`、`scripts/check_crate_boundaries.py`、`crates/unbound-engine/src/lib.rs` 与 `crates/unbound-engine-physics/build.rs`。
> 架构背景请参阅 [架构总纲 Spec](../architecture-spec.md)，确定性分层哈希请参阅 [确定性与分层哈希规范](../architecture/determinism-and-hash-layers.md)。

---

## 1. 工作区 4 层 14 Crate 拓扑全景

`unbound-engine` 严格执行 **4 层无环有向拓扑（L0 → L1 → L2 → L3）**。依赖方向只允许高层指向低层，同层（尤其是 L1 子系统之间）严禁横向依赖。

| 分层 | Crate 名称 | 路径 | 核心职责与关键模块 | 直接工作区依赖 |
| --- | --- | --- | --- | --- |
| **L0** | `unbound-engine-macros` | `crates/unbound-engine-macros` | `proc-macro` 静态元数据派生宏 `#[derive(Inspectable)]`，支持容器级 `#[inspect(crate = "...")]` 与字段级 `min`/`max`/`step`/`read_only`/`skip` | 无（仅 `syn 2` / `quote 1` / `proc-macro2 1`） |
| **L0** | `unbound-engine-core` | `crates/unbound-engine-core` | 纯 CPU、零 GPU/窗口依赖的引擎底座：`hecs 0.11` 确定性 ECS、四阶段固定步长主循环（`Init -> FixedUpdate -> Update -> RenderExtract`）、层级变换、`DirtySet`、位标志、双缓冲 `EventBus`、`DeterministicRng`、`SpatialHashGrid`/`SpatialHashGrid3D`、`PieParticipant` 契约、6 子层 `LayeredWorldHash`（BLAKE3）、`Inspectable` 运行时契约 | `unbound-engine-macros` |
| **L1** | `unbound-engine-assets` | `crates/unbound-engine-assets` | 纯 CPU 资产与场景子系统：分散式 `.meta` 边车与 `AssetIndex`、强类型代际句柄 `Handle<T>`、依赖图 `AssetDependencyGraph`、Dev 直读防抖热重载、Ship 离线 Cook（`.ubpk` + CRC32/BLAKE3）与只读 VFS、基于 RON 0.12.3 的 `.scene.ron`/`.prefab.ron` 稀疏覆写序列化 | `unbound-engine-core` |
| **L1** | `unbound-engine-render` | `crates/unbound-engine-render` | 保留式增量渲染桥接与业务粗粒度显隐：基于 `DirtySet` 的纯 CPU 同步桥接、相机提取与 SpringArm/震屏、批次排序与 Instancing/LOD、阴影级联、调试线框与诊断快照（通用 3D 渲染与 Render Graph 下沉至上游 `unbound-3d`） | `unbound-engine-core` |
| **L1** | `unbound-engine-physics` | `crates/unbound-engine-physics` | 基于 `rapier3d 0.36` 的单轨 3D 确定性物理子系统：刚体/碰撞体/触发器（Sensor）、射线/形状/球体扫掠查询、3D 运动学角色控制器（KCC）、快照序列化与确定性数学封装 | `unbound-engine-core` |
| **L1** | `unbound-engine-animation` | `crates/unbound-engine-animation` | 基于 `gltf 1.4.1` 的纯 Rust CPU 骨骼采样、分层混合（Crossfade + Bone Mask）、Root Motion、两骨 IK、`BoneSocket`、强类型封闭 `Tween` 与可选 `unbound-3d` GPU 蒙皮桥接（48B `Mat3x4` SSBO 与三态 `BoundsMode`） | `unbound-engine-core` |
| **L1** | `unbound-engine-audio` | `crates/unbound-engine-audio` | 统一 `AudioService` 门面：封装 `kira =0.12.5`、语义总线与大群防爆音护栏（冷却去重、多声部抢占、动态压缩/硬限幅）、3D 空间衰减与遮挡混响、无头 `NullAudioBackend` 遥测与 `synth.rs` 占位波形合成器 | `unbound-engine-core` |
| **L1** | `unbound-engine-input` | `crates/unbound-engine-input` | Action Map（上下文优先级栈、差量 RON/TOML 改键）、可选 `gilrs 0.11.2` 与无头 `NullGamepadBackend`、无障碍摇杆响应曲线、帧率无关 `PendingInputQueue`、整数 Tick `ActionBuffer`、`ChordComboRecognizer` 与携带 6 层哈希检查点的稀疏 `.replay` 编解码 | `unbound-engine-core` |
| **L1** | `unbound-engine-ui` | `crates/unbound-engine-ui` | 基于 `unbound-ui` 的游戏 UI 框架：Screen/Popup/Modal 界面栈、输入穿透仲裁与按键吞噬、池化高频 HUD Fast-Path、3D-to-2D 挂点投影、2D 空间焦点导航桥接、屏幕适配与多语言偏好持久化 | `unbound-engine-core` |
| **L1** | `unbound-engine-nav` | `crates/unbound-engine-nav` | 双轨确定性导航与 AI 分帧原语：全整数二维 Flow Field（多目标积分场、不可达代理格回退、与 `core::spatial` 协同）、`rerecast 1.0.0`（`libm`）离线 `.navmesh` 烘焙 + `landmass 0.9.3` 多 Agent 寻路/ORCA/破死锁/`AnimationLink`、确定性分帧调度器 `StaggeredScheduler` | `unbound-engine-core` |
| **L1** | `unbound-engine-persist` | `crates/unbound-engine-persist` | 双阶段校验数值配置表（`RON 0.12.3` + `#[serde(deny_unknown_fields)]` + `DenseTable` 稠密 `u32` ID）、规范化 RON 往返校验、版本化 `SaveData` DTO 与固定二进制信封（`Magic("UBND")` + CRC32/BLAKE3）、顺序 Schema 迁移链、`tempfile` 同目录原子落盘与 `.bak` 校验晋升回退 | `unbound-engine-core` |
| **L2** | `unbound-engine-inspector` | `crates/unbound-engine-inspector` | AI-First 三层同心圆可观测与轻量编辑层：默认零 UI/GPU 无头协议（`HeadlessInspector`、`SceneUndoManager`、双 `World` 快照 `PieSession`、`ReplayBisector`）、`debug-overlay` 诊断浮层、`editor` 一体化轻量场景微调器（`EditorShell`） | `unbound-engine-core`、`unbound-engine-assets` |
| **L3** | `unbound-engine` | `crates/unbound-engine` | 统一聚合门面 crate：重导出 L0/L1/上游宿主与可选 L2（`inspector`）、提供 `assembly` 标准/无头装配器与 6 子层哈希聚合、`bridge` 跨子系统桥接、`debug_viz` 调试线框桥接、`pie` 全 9 类隐式状态零泄漏容器及双品类无头切片示例（`swarm_slice`、`diorama_slice`） | 全部 L0 + 全部 9 个 L1 + 可选 `unbound-engine-inspector` |
| **L3** | `unbound-engine-hub` | `crates/unbound-engine-hub` | CLI-first 开发者工具链与验收入口：资产校验、确定性离线 `.ubpk` Cook、`.replay` 检视与分叉比对、工作区/项目静态体检（`doctor`/`preflight`）与确定性项目脚手架（`scaffold`/`init`） | `unbound-engine-core`、`unbound-engine-assets`、`unbound-engine-input` |

### 1.1 L0 内部有向边约束

在 L0 内部，仅允许单向依赖边：

- `unbound-engine-core -> unbound-engine-macros`（允许）
- `unbound-engine-macros -> unbound-engine-core`（**禁止**，由 `check_crate_boundaries.py` 的 `L0_ALLOWED_DEPS` 规则拦截）

---

## 2. Cargo Feature 开关矩阵

下表汇总工作区全部 14 个 Crate 中声明的 Cargo Feature（未列出的 Crate 未定义额外 Feature）。

| Crate | `default` | Feature 名称 | 启用的依赖 / 能力 | 发布与无头 CI 注意事项 |
| --- | --- | --- | --- | --- |
| `unbound-engine` | `[]` | `debug-overlay` | `dep:unbound-engine-inspector` + `unbound-engine-inspector/debug-overlay`；重导出 `inspector` 模块与检视器哈希聚合助手 | 默认关闭，保证发布构建零编辑器/调试器残留 |
| `unbound-engine` | `[]` | `editor` | 启用 `debug-overlay` + `unbound-engine-inspector/editor` | 仅开发/编辑态按需开启；单测 `inspector_feature_gating_prevents_default_release_leakage` 强制锁死 `default = []` |
| `unbound-engine-inspector` | `[]` | `debug-overlay` | 启用 `overlay` 模块（`DebugOverlayState` FPS/DrawCall/剔除统计与只读检视面板） | 默认仅编译零 UI/GPU 的无头观测、Undo、PIE 与二分诊断核心 |
| `unbound-engine-inspector` | `[]` | `editor` | 启用 `debug-overlay` + `controller`/`editor` 模块（`EditorShell`、`PropertyGrid`、`DockTree`、`ShortcutScope`） | 依赖 `unbound-ui`（非 Windows 自动启用 `unbound-text/backend-swash`） |
| `unbound-engine-core` | `[]` | `parallel` | `dep:rayon`（`1.10`），解锁可证明无数据竞争的热点局部并行入口 | 默认关闭，保障纯单线程确定性基线 |
| `unbound-engine-audio` | `["audio-output"]` | `audio-output` | `dep:kira`（默认关闭 `kira` 默认特性，仅开 `ogg`/`vorbis`/`wav`/`pcm`；仅在 `windows`/`macos` 目标附加 `cpal` 硬件输出） | Linux 无头 CI 即使开启 `audio-output` 也不拉入 `cpal` 硬件设备；也可 `--no-default-features` 或 `--audio-driver=null` 强制走 `NullAudioBackend` |
| `unbound-engine-input` | `[]` | `gamepad` | `dep:gilrs`（`0.11.2`），启用真实手柄硬件采集 `GilrsBackend` | **默认关闭**，无头 CI 与默认构建零 `gilrs`/HID 依赖，统一回退 `NullGamepadBackend` |
| `unbound-engine-animation` | `["gpu-skinning"]` | `gpu-skinning` | `dep:unbound-3d-core` + `dep:bytemuck`，解锁 `gpu_bridge`（`Mat3x4` SSBO 打包与 `Unbound3dBoundsMode`） | 可通过 `--no-default-features` 运行纯 CPU 骨骼采样与混合 |
| `unbound-engine-physics` | `["enhanced-determinism"]` | `enhanced-determinism` | `rapier3d/enhanced-determinism`，保障跨平台物理求解确定性 | **严禁**与 `simd8` 同时开启（触发 `build.rs` + `compile_error!` 编译阻断） |

---

## 3. 依赖边界红线与锁定清单

### 3.1 架构与依赖红线汇总

| 红线编号 | 红线规则 | 工程目的 | 强制校验落点 |
| --- | --- | --- | --- |
| **R1** | **`glam 0.33` 单一版本锁定** | 根 `Cargo.toml` 锁定 `glam = { version = "0.33", features = ["bytemuck", "serde"] }`；所有 `unbound-engine*` 与 `unbound-3d*` 成员必须通过 `glam = { workspace = true }` 继承，严禁硬编码版本或通过别名绕过。根 `Cargo.toml` 同时锁死 `kira = "=0.12.5"` 防止 `0.12.6` 拉入 `glam 0.34`。 | `scripts/check_crate_boundaries.py`、`crates/unbound-engine/src/lib.rs` 单测、`unbound-engine-hub doctor` |
| **R2** | **L1 平级子系统零互依 & 零逆向分层依赖** | 9 个 L1 子系统仅允许依赖 L0 `unbound-engine-core`，严禁彼此横向依赖或逆向依赖 L2/L3；L0 仅允许 `core -> macros`。 | `scripts/check_crate_boundaries.py`、`crates/unbound-engine/src/lib.rs::l1_subsystems_have_no_cross_or_upward_dependencies` |
| **R3** | **引擎库零玩法耦合** | 引擎库 Crate 不得依赖匹配 `(demo|survivor|diorama|gameplay|vampire)` 的玩法包，且核心/UI/门面源码严禁残留具体玩法符号（如 `select_card_hotkey`、`DashCooldownHud`、`pending_dash` 等）。 | `scripts/check_crate_boundaries.py`、`crates/unbound-engine/src/lib.rs::workspace_contains_no_residual_gameplay_coupling_symbols`、`unbound-engine-hub doctor` |
| **R4** | **默认构建无 `gilrs` / 全仓无 `wgpu` 与 `naga`** | ① `unbound-engine-input` 默认 `default = []`，仅 `gamepad` Feature 可选引入 `gilrs 0.11.2`，`unbound-engine-ui` 严禁依赖 `gilrs`；② 渲染与 UI Shader 严格走纯 Vulkan 1.3 SPIR-V（基于上游 `unbound-gpu`/`ash`），`Cargo.lock` 全仓**零 `wgpu`、零 `naga`**。 | `crates/unbound-engine/src/lib.rs`、`crates/unbound-engine-input/Cargo.toml`、`Cargo.lock` |
| **R5** | **物理确定性互斥护栏（禁 `simd8`）** | `rapier3d 0.36` 必须开启 `enhanced-determinism` 与 `serde-serialize`，严禁与 `simd8` 同时启用。 | `crates/unbound-engine-physics/build.rs`、`crates/unbound-engine-physics/src/determinism.rs`（`compile_error!`）、`crates/unbound-engine/src/lib.rs` |
| **R6** | **禁用 `rkyv 0.7.x`（`RUSTSEC-2026-0235`）** | 持久化子系统与工作区 `Cargo.lock` 禁止出现 `rkyv 0.7.x`；Ship 存档采用自描述 `rmp-serde 1.3`（named）+ 二进制信封。 | `crates/unbound-engine/src/lib.rs::workspace_locks_glam_and_m0_dependencies_with_guardrails` |
| **R7** | **发布期编辑器零残留** | `unbound-engine` 与 `unbound-engine-inspector` 必须保持 `default = []`，`unbound-engine-inspector` 在门面中为 `optional = true`。 | `crates/unbound-engine/src/lib.rs::inspector_feature_gating_prevents_default_release_leakage` |
| **R8** | **上游 Git 仓单一 `rev` 对齐** | 根 `Cargo.toml` 中全部 `unbound-3d` 依赖（4 个）须锁同一 `rev`，全部 `unbound-ui` 依赖（6 个）须锁同一 `rev`，防止 Cargo 依赖分裂。 | `crates/unbound-engine/src/lib.rs::workspace_upstream_git_revs_are_consistent_per_repository` |

### 3.2 根 `Cargo.toml` 锁定第三方与上游关键依赖

- **上游 `unbound-3d`**（`unbound-3d-core` / `unbound-3d-render` / `unbound-3d-host` / `unbound-3d-ui`）：统一锁死同一 Git `rev`。
- **上游 `unbound-ui`**（`unbound-app` / `unbound-gpu` / `unbound-ui` / `unbound-widgets` / `unbound-text` / `unbound-i18n`）：统一锁死同一 Git `rev`（其中 `unbound-widgets` 关闭默认特性）。
- **核心第三方锁定版本**：`glam 0.33`、`hecs 0.11`、`rapier3d 0.36`、`gltf 1.4.1`、`kira =0.12.5`、`gilrs 0.11.2`、`rerecast 1.0.0`、`landmass 0.9.3`、`ron 0.12.3`、`rmp-serde 1.3`、`tempfile 3.27.0`、`directories 6.0.0`、`crc32fast 1.5`、`blake3 1.8`、`bytemuck 1.25`、`serde 1`。

---

## 4. 边界与门禁校验脚本说明

| 校验工具 / 测试 | 路径 | 用法示例 | 退出码与校验范围 |
| --- | --- | --- | --- |
| **Crate 分层与 `glam` 静态边界检查** | `scripts/check_crate_boundaries.py` | `python3 scripts/check_crate_boundaries.py --json`（支持 `--repo-root <dir>`、`--output <file>`） | `0` 通过、`1` 发现违例、`2` 参数或 I/O/TOML 错误。校验规则码：`glam_workspace_pin_missing`、`unclassified_crate`、`gameplay_dependency`、`glam_version_mismatch`、`glam_not_workspace_inherited`、`reverse_layer_dependency`、`l1_cross_dependency`、`l2_cross_dependency`、`l0_internal_dependency`。 |
| **CI 诊断脚本自测套件** | `scripts/test_ci_diagnostics.py` | `python3 -m unittest scripts/test_ci_diagnostics.py` | 对 `check_crate_boundaries.py`、`affected_crates.py` 与 `bench_diff.py` 进行合成夹具回归测试（含 `glam` 别名绕过、L1 互依、玩法包依赖拦截用例）。 |
| **PR 受影响 Crate 增量规划** | `scripts/affected_crates.py` | `python3 scripts/affected_crates.py --base <sha> --head <sha> --github-output <file>` | 供 `.github/workflows/ci.yml` 的 `pr-plan` 作业调用，根据改动路径输出 `mode`（`none` / `incremental` / `full`）与受影响包集合；纯文档 PR 判定为 `none` 并快速跳过编译测试。 |
| **门面工作区不变式单元测试** | `crates/unbound-engine/src/lib.rs` | `cargo nextest run -p unbound-engine`（CI 执行） | 验证 4 层 14 Crate 精确目录清单、L1 零互依、`unbound-engine-ui` 零 `gilrs`、M0 锁定版本、`Cargo.lock` 单一 `glam 0.33.x` 与零 `rkyv 0.7.x`、上游单 `rev`、零玩法耦合符号、`inspector` 默认关闭。 |
| **物理编译期护栏** | `crates/unbound-engine-physics/build.rs` + `src/determinism.rs` | 编译 `unbound-engine-physics` 时自动触发 | 扫描 `CARGO_FEATURE_SIMD8` 与根 `Cargo.toml` 中 `rapier3d` 是否包含 `"simd8"`；若与 `enhanced-determinism` 共存则注入 `cfg(rapier_simd8_enabled)` 并触发 `compile_error!`。 |
| **Hub 工作区体检** | `crates/unbound-engine-hub/src/doctor.rs` | `cargo run -p unbound-engine-hub -- doctor --workspace --json` | 只读检查工作区目录、14 Crate 拓扑、`glam` 单版本与零玩法耦合不变式（详见 [Hub CLI 参考手册](./hub-cli-reference.md)）。 |

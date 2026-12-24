# unbound-engine 下一代通用游戏引擎架构总纲 Spec（M0 定调版）

> **状态**：已拍板（M0 迷雾 12/12 全部清零，基准日期 2026-12-24）
> **寻路主地图**：[unbound-engine#36](https://github.com/unbound-ui/unbound-engine/issues/36)
> **目标定位**：纯 Rust、AI-First、面向中轻量独立/动作/箱庭/策略类 3D（兼顾 2D/2.5D）桌面端游戏与无头 Linux CI 的现代通用游戏引擎。

---

## 1. 核心工程与选型铁律

1. **收益驱动自造**：核心竞争力与上层编排自主掌控；无差异化收益的底层苦活（物理求解、音频混音解码、手柄 HID、3D NavMesh 烘焙/寻路）直接复用成熟、框架无关的纯 Rust 库，严禁无意义造轮子或拉入 C/C++ FFI。
2. **AI-First 工程导向**：优先增量编译快、API 长期稳定、零隐式黑盒、报错直白、100% 无头确定性可复现（支持 AI Agent 通过无头仿真与语义输入/观测直接回归测试）。
3. **严格单向无环依赖 & 纯 CPU 无头可测红线**：核心仿真逻辑绝不依赖窗口、GPU 或真实音频/手柄硬件；引擎仓库内严禁残留具体游戏玩法耦合代码。

---

## 2. Workspace 4 层无环 Crate 拓扑（4 层 14 Crate）

源自 [拍板玩法解耦边界与并行开发 Crate 拓扑](https://github.com/unbound-ui/unbound-engine/issues/44)（自 #44 的 9 Crate 基线扩展并入 #50/#51/#52 毕业的 5 个 L1 子系统）：

- **L0 基础层（2）**：`unbound-engine-macros`（静态元数据宏 `#[derive(Inspectable)]`）、`unbound-engine-core`（ECS 运行时、四阶段主循环、时间/RNG、空间哈希索引、事件总线、确定性原语）。
- **L1 平级独立子系统层（9）**（互不依赖，支持多 Agent 零冲突并行开发）：
  - `unbound-engine-assets`（资产管线、`.meta`、Cook/VFS、Scene/Prefab 序列化）
  - `unbound-engine-render`（保留式增量渲染桥接与业务显隐）
  - `unbound-engine-physics`（`rapier3d` 单轨封装与 KCC）
  - `unbound-engine-animation`（glTF 采样、分层混合、BoneSocket、轻量 Tween）
  - `unbound-engine-audio`（`AudioService` 门面 + `kira` + 占位合成器）
  - `unbound-engine-input`（Action Map、可选 `gilrs`、固定步长输入与 `.replay`）
  - `unbound-engine-ui`（基于 `unbound-ui` 的游戏界面栈、穿透仲裁、高频 HUD 与 3D 挂点）
  - `unbound-engine-nav`（大群整数 Flow Field + 3D NavMesh 运行时）
  - `unbound-engine-persist`（数值配置表校验加载 + 版本化原子存档）
- **L2 调试与编辑层（1）**：`unbound-engine-inspector`（按 `debug-overlay` / `editor` Cargo Feature 裁剪，发布期零残留）。
- **L3 门面与独立工具（2）**：`unbound-engine`（聚合门面）、`unbound-engine-hub`（CLI 为核 + 轻量 GUI 薄壳的模板/示例/文档入口）。

---

## 3. 世界模型、ECS 与确定性主循环

源自 [拍板世界模型、ECS 与确定性并行调度架构](https://github.com/unbound-ui/unbound-engine/issues/41)：

- **ECS 底座**：采用 `hecs`（`0.11.x`）作纯存储 + 薄型纯 Rust 确定性上层运行时，配 4 条护栏：统一父子层级、显式 `DirtySet` 变更追踪、位标志组件防 Archetype 抖动、仅在可证明无数据竞争的热点使用局部 `rayon`。
- **四阶段固定步长主循环**：`Init -> FixedUpdate -> Update -> RenderExtract`。
  - 确定性 3 条铁规：玩法仿真仅在 `FixedUpdate` 推进；严禁遍历 `std::collections::HashMap` 或依赖墙钟时间；所有随机数必须来自受控 `DeterministicRng`。
- **极简外壳**：`EngineApp` / `Plugin` / `Resources` / `EventBus`。
- **数学底座分治**：2D UI 保留 `unbound-math`；3D 仿真、物理、动画、导航与渲染统一使用 `glam`，并在根 `Cargo.toml` 锁死单一 `glam` 次版本对齐 `rapier3d` / `rerecast` / `landmass`（避免依赖分裂）。

---

## 4. 三仓跨仓硬边界（`unbound-3d` / `unbound-ui` / `unbound-engine`）

源自 [拍板跨仓渲染架构与 unbound-3d 职责边界](https://github.com/unbound-ui/unbound-engine/issues/43)、[拍板编辑器架构定位与 unbound-ui 能力边界](https://github.com/unbound-ui/unbound-engine/issues/45)、[拍板物理与碰撞及动画蒙皮架构](https://github.com/unbound-ui/unbound-engine/issues/50)、[拍板音频引擎演进与通用输入/游戏 UI 框架](https://github.com/unbound-ui/unbound-engine/issues/51) 与 [拍板导航/AI、持久化存档与第二品类验证 Demo](https://github.com/unbound-ui/unbound-engine/issues/52)：

### 4.1 `unbound-3d` 上游契约
- 承接全部通用 3D 渲染能力：多物体/Instancing、共享显存池、Per-View/Per-Shadow 几何视锥剔除与精细 BVH、多光源/阴影、调试线框、3D 拾取、`glam` 接口、通用 3D 工具 UI（Gizmo / Render Graph 可视化面板）。
- 落地轻量单线程 **Render Graph** 并导出纯数据诊断快照，统一驱动主视口、编辑器多视口与无头 Lavapipe 回归。
- **GPU 蒙皮契约**：拆分静态与蒙皮顶点流、全局 SSBO 48B `Mat3x4` 骨骼矩阵池、VS LBS + 大群共享动画矩阵池，以及 `BoundsMode` 三态（`ConservativeStatic` 大群离线保守最大 AABB + padding / `PerJointUnion` 主角与视口按每骨骼局部 AABB 每帧求并集 / `Disabled` 逃生舱）防蒙皮动作误剔。

### 4.2 `unbound-ui` 上游契约
- 保持 `unbound-input` **100% 纯 Rust、零硬件/C 库依赖**（绝不内嵌 `gilrs`），在既有 `NavTopology`/`NavAction` 上补齐纯语义手柄导航：`Cancel`、`TabPrev`/`TabNext`、`ScrollAxis`、`InputSourceKind`（键鼠/手柄切换焦点框、光标与图标提示）、2D 空间焦点寻路（几何评分 + 显式邻居覆写）、`FocusTrap` 与焦点记忆恢复。
- M0 必补游戏级渲染与布局契约：纯视觉 `RenderTransform`（位移/缩放/旋转/透明度）与 Flexbox 布局解耦、3 级脏标记（`Paint` / `Layout` / `Child`）+ `Volatile` 标记、非缩放动画时钟（暂停 `time_scale=0` 时菜单照常播动画）+ `unbound-headless` 模拟时钟、9-slice / 图集 / 自定义 UI Shader 钩子（运行时为纯 Vulkan 1.3 SPIR-V 契约，基于 `ash 0.38` 且不引入 `wgpu`/`naga`；如需 WGSL 则由资产管线离线编译为 SPIR-V）。
- 编辑器侧补齐可写多轴 PropertyGrid、视口穿透仲裁、`ShortcutScope` 快捷键分层仲裁、`DockTree` 布局序列化/恢复协议，以及 `TreeView` 多选与行尾图标列（隐藏/锁定）。

### 4.3 `unbound-engine` 引擎层职责
- 专注 ECS、业务粗粒度显隐与 `DirtySet` 保留式增量同步、资产/Prefab、物理/动画/音频/输入/导航/存档、游戏 UI 编排层，以及 ECS/Inspectable/Prefab 编辑器面板。

### 4.4 M1 并行轨道与跨仓前置依赖

| 轨道分类 | 涉及 Crate / 模块 | 跨仓前置依赖 |
|---|---|---|
| **零阻塞直开轨** | `core`、`macros`、`assets`、`physics`、`audio`、`input`、`nav`、`persist` | 无；可在 `unbound-engine` 直接并行施工与无头 CI 回归 |
| **先 CPU 后渲染轨** | `unbound-engine-animation` | CPU 采样/混合/`BoneSocket`/Tween 零阻塞先行；GPU 蒙皮对接等待 `unbound-3d` 契约 |
| **`unbound-3d` 解锁轨** | `unbound-engine-render`、GPU 蒙皮与编辑器多视口 | 依赖 `unbound-3d` 落地 Render Graph / GPU 蒙皮 / `BoundsMode` 并 bump 根 `Cargo.toml` rev |
| **`unbound-ui` 解锁轨** | `unbound-engine-ui`、`unbound-engine-inspector` | 依赖 `unbound-ui` 补齐手柄导航语义 / `RenderTransform` / 非缩放时钟 / 编辑器控件并 bump rev |

---

## 5. 各子系统拍板明细

### 5.1 统一资产管线、反射与 Scene/Prefab（[#42](https://github.com/unbound-ui/unbound-engine/issues/42)）
- **资产标识**：分散式 `.meta` 文本边车（`AssetUid` + 导入参数 + 原路径兜底）+ 启动期内存索引 + 轻量 `Handle<T>`。
- **双模管线**：Dev 期直读热重载（glTF 2.0 / PNG / WAV / OGG / RON）；Ship 期离线 Cook/VFS 打包。
- **反射与场景模型**：`serde` 序列化 + 极简静态元数据宏 `#[derive(Inspectable)]`；基于 `LocalId` 与稀疏 Override 表的 RON（`.scene.ron` / `.prefab.ron`）嵌套 Prefab 模型。

### 5.2 编辑器与 AI-First 同心圆架构（[#45](https://github.com/unbound-ui/unbound-engine/issues/45)）
- **三层同心圆**：游戏本体内置零 UI 的 AI 直通观测/无头控制层 → `debug-overlay`（F12 调试层）→ `editor`（一体化轻量场景微调器），发布期按 Feature 零残留裁剪。
- **同进程双 `World` 快照 PIE**：编辑态玩法停机；试玩态支持多视口观察运行态包围盒与属性；`catch_unwind` + 自动快照兜底；按场景隔离 Undo/Redo 与 Gizmo 拖拽合并。

### 5.3 物理碰撞与动画蒙皮（[#50](https://github.com/unbound-ui/unbound-engine/issues/50)）
- **大群空间索引 vs 3D 物理**：`core::spatial` 保留 `SpatialHashGrid`/`SpatialHashGrid3D` 服务大群；`unbound-engine-physics` 单轨封装 **`rapier3d`（`0.36.x` + `enhanced-determinism` + `serde-serialize`）**，不做泛型后端 Trait，配 4 条同步/确定性/PIE/KCC 护栏，并在 CI 中加静态断言**禁止 `enhanced-determinism` 与 `simd8` 同时开启**（`box3d-rust` 列远期观察）。
- **动画与 Tween**：`unbound-engine-animation` 复用 `gltf 1.4.1`（启用 `extras` + `names` Feature）并纯 Rust 自研采样与分层 Crossfade + Bone Mask 播放器（Animancer 思路），加载层必须封死 5 个经典坑（不重复乘 bind pose 与 IBM、四元数 `dot < 0` 最短弧归一化、`CUBICSPLINE` 切线乘 `dt`、缺失通道回退节点默认 TRS、非均匀缩放法线逆转置）；骨骼收口于 `SkeletonPose` 紧凑数组并按需暴露命名 `BoneSocket`；`FixedUpdate` 推进确定性事件/Root Motion 与 `Update` 高刷插值分离；轻量 Tween 采用封闭强类型 `TweenTarget` 枚举。

### 5.4 音频、输入与通用游戏 UI（[#51](https://github.com/unbound-ui/unbound-engine/issues/51)）
- **音频（`unbound-engine-audio`）**：`AudioService` 门面 + **`kira`（`0.12.x`）**（`firewheel` 列观察）+ 4 条护栏：① `<5s` 音效 `StaticSoundData` / `>10s` BGM `StreamingSoundData`，循环素材仅限 OGG/WAV；② 大群防削波三件套（`30–60ms` 冷却去重 + 分组 `max_polyphony` 淡出抢占 + 音高抖动/压缩器/硬限幅）；③ `FixedUpdate` 发 `sim_tick` 幂等事件、`Update` 消费，PIE 退出强制 `stop_all`；④ Feature `audio-output` 隔离 + `--audio-driver=null` 无头 `NullAudioBackend`（附带逻辑状态遥测探针）+ 保留 `synth.rs` 占位合成器。
- **输入（`unbound-engine-input`）**：可选 Feature `gamepad = ["dep:gilrs"]` 封装 **`gilrs 0.11.2`** + `NullGamepadBackend`（独占手柄采集，关闭默认过滤器 `with_default_filters(false)`，每帧必须抽干 `next_event()` 并持活 `ff::Effect` 震动句柄，Windows 无头切 `xinput`）；最小 Action Map（`Digital`/`Axis1D`/`Axis2D` 径向死区+斜向归一化、上下文优先级栈、差量 RON/TOML 改键）；`PendingInputQueue` 首 Tick 消费防丢键/连跳 + 整数 Tick `ActionBuffer`；统一 `InputSource::sample_tick(tick: u64) -> ActionSnapshot`（真机/回放/AI 注入）与稀疏逻辑 `.replay`（头部记录 `seed`、版本号、地图、`tick_hz`、初始世界哈希，配定期世界哈希校验定位失步）。
- **游戏 UI（`unbound-engine-ui`）**：Screen/Popup/Modal 界面栈（节点声明 `InputConfig` 与 `desired_focus_target()`，栈空强制回退 `Game` 防软锁）；透明 HUD `HitTest::Ignore` 放行点击 + `swallowed_until_released` 防关菜单按键同帧漏进玩法；池化高频 HUD Fast-Path；`RenderExtract` 阶段插值相机 3D-to-2D 投影（显式处理 `w <= 0`）；UI Pass 严格后置于 3D 后处理/Tonemapping，支持参考分辨率（`1920×1080` + Safe Area + `expand`/`integer` 缩放模式）。

### 5.5 导航/AI、配置表/存档与双品类验证（[#52](https://github.com/unbound-ui/unbound-engine/issues/52)）
- **导航双轨（`unbound-engine-nav`）**：大群怪用 ~300 行纯 Rust 全整数 **Flow Field** + `core::spatial` 确定性分离力；3D 箱庭/动作关卡用 **`rerecast 1.0.0`**（`libm` 确定性，离线 Cook `.navmesh`）+ **`landmass 0.9.3`**（3D 运行时 + `AnimationLink` + `dodgy_2d` ORCA）。
- **游戏 AI 积木**：M0 不内置重型 BT/GOAP/可视化编辑器，仅提供确定性 Tick/Seed 与分帧降频原语 `(tick + entity_slot) % stride == 0`（配平票优先级兜底），推荐玩法层用 Rust `enum` FSM + `hecs` 组件（M1/M2 按需补极简无黑板 `GoalStack`）。
- **配置表与原子存档（`unbound-engine-persist`）**：
  - 数值配置表主力用 **`RON 0.12.3`**（`TOML` 仅存用户偏好、`CSV` 仅作可选导入），`#[serde(deny_unknown_fields)]` + 独立 `validate_db` 一次性收集全部外键/范围错误，加载期 `BTreeMap -> Vec<Def>` 分配稠密 `u32` ID 实现 `O(1)` 确定性查表。
  - 存档采用与 ECS 解耦的版本化 **`SaveData` DTO + `PersistentId`**、固定二进制信封头（`Magic("UBND")` + `envelope_ver` + 编码/压缩标志 + `schema_version` + `payload_len` + 预览元数据 + `CRC32`/`BLAKE3`）、Dev `RON` / Ship 自描述 `rmp-serde`（named）或严格顺序迁移链（若选用 `postcard` 须注意其不支持 `#[serde(default)]`；禁用存在 `RUSTSEC-2026-0235` 风险的 `rkyv 0.7.x`）+ CI 历史/损坏夹具测试、以及 `tempfile 3.27.0` + `directories 6.0.0` 同目录原子落盘（含 Windows 杀软退避重试）与 `.bak` 校验晋升滚动备份。
- **双品类整体验收标杆**：
  1. `unbound-engine-demo-vampire-survivor`（迁回通用 API）：验证 1,000+ 大群怪、空间哈希/Flow Field、Instancing 与高频 HUD；
  2. `unbound-engine-demo-diorama`（单庭院白盒 3D 箱庭动作冒险微切片）：验证 `rapier3d` KCC 爬坡跳台/推箱、glTF 骨骼混合/`BoneSocket`、`rerecast+landmass` 跨层巡逻、第三人称防穿墙相机与 `kira` 3D 空间音、手柄/UI 界面栈/3D 挂点、原子存读档、编辑器 PIE 与无头 `.replay` 通关回归。

---

## 6. 明确 Out of Scope（非当前阶段范围）

- `ChahuProject/cha-script` 及任何脚本语言 / 蓝图系统集成（推迟至后续独立里程碑）。
- 网络联机与多人同步框架。
- 3A 级超大开放世界流式分区、虚拟几何与影视级离线光照。
- 移动端（iOS/Android）与 WebAssembly 运行时适配。

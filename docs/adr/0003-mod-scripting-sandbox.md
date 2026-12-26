# ADR-0003：Mod 扩展生态与可选确定性脚本沙箱（cha-script / 扩展端口）

- **状态**：已采纳（Accepted）
- **日期**：2026-12-27
- **承接**：[ADR-0001](./0001-next-gen-architecture-baseline.md)、[ADR-0002](./0002-render-strategy-decoupling-and-demo-boundaries.md)
- **关联总账**：[unbound-engine#228](https://github.com/unbound-ui/unbound-engine/issues/228)（Milestone #12 · E5 可扩展生态与远期演进）
- **落地规格**：[unbound-engine#293](https://github.com/unbound-ui/unbound-engine/issues/293)

## 背景与现有底座盘点

`unbound-engine` 在 M0 与 E1–E5 前序里程碑中已经建立起一套纯 Rust、无头 100% 确定性可测的底层基础设施：

1. **多层虚拟文件系统与热重载防抖（`unbound-engine-assets`）**：
   - `VirtualMountStack`（`crates/unbound-engine-assets/src/virtual_mounts.rs`）已实现基于 `BTreeMap<(i32, String), MountedLayer>` 的确定性覆盖栈，内置三级标准优先级常量 `MOUNT_PRIORITY_BASE = 0`、`MOUNT_PRIORITY_MOD = 100`、`MOUNT_PRIORITY_PATCH = 200`，支持 `MemoryMount`、`DirectoryMount`、`ShipVfsMount`（`.ubpk`），并提供严格路径规范化 `normalize_virtual_path` 与全量确定性指纹 `snapshot_blake3()`。
   - `ReloadDebounceQueue`（`crates/unbound-engine-assets/src/reload.rs`）提供纯逻辑时钟驱动（零墙钟）的 150ms 防抖与 `[50, 100, 200]` ms 退避重试队列。
2. **严格 RON 配置与版本化持久化（`unbound-engine-persist`）**：
   - 具备 `canonical_ron` 确定性往返、`#[serde(deny_unknown_fields)]` + `ValidatableDb` 双阶段全量错误收集、`ScenePatch` / `apply_ron_patch` 增量补丁、`RonHotReloader` 原子校验切换（失败保持上一有效版本），以及 `Magic("UBND")` 二进制信封头与版本迁移链。
3. **确定性仿真、时光机与发行门禁（`unbound-engine-core` & `unbound-engine-hub`）**：
   - 核心主循环遵循 `Init -> FixedUpdate -> Update -> RenderExtract`，配备 `DeterministicRng`、6 子层 `LayeredWorldHash`、`WorldCommandQueue`、`TimeMachineParticipant`、`PieParticipant`。
   - `hub package` / `hub package-verify`（#244）确立了确定性发行目录与退出码规范（既有退出码 `0..=14`）。
   - CI 静态门禁（`scripts/check_determinism_lints.py`、`scripts/check_crate_boundaries.py`）强制执行 4 层无环架构（**严禁 L1 互依**）、`default = []` 零可选重型依赖泄漏，以及生产源码零 `HashMap`/`HashSet`/`Instant::now`/`SystemTime::now`/`rand::thread_rng`。
4. **脚本语言上游实情（`ChahuProject/cha-script`）**：
   - 团队自研的 `cha-script`（`.cha`）具备清晰分层的 `ast` / `parser` / `analysis` / `execution` 与 VS Code LSP 工具链，但其根 `Cargo.toml` 当前 `default = ["llvm"]`（依赖 `llvm-sys 221.x` / `inkwell 0.9.0` 与 C/C++ 工具链）。若直接无隔离引入 `unbound-engine` 默认依赖，将破坏纯 Rust 零 C/C++ FFI、极速增量编译与无头 Linux CI 绿灯。

因此，需要在 E5 阶段确立 Mod 扩展清单、VFS 覆盖协议与可选确定性脚本沙箱的统一架构契约，确保在开放生态扩展能力的同时，对既有架构红线保持零妥协。

## 决策

### 1. 4 层无环拓扑归属（零 L1 互依 & `default = []` 隔离）

严格遵循 `check_crate_boundaries.py` 的单向无环层级，将 Mod 数据层、脚本沙箱层与运行时编排层拆分为三处清晰落点：

| 层级 | Crate / 模块 | 职责边界 | 依赖约束 |
| :--- | :--- | :--- | :--- |
| **L1** | `unbound-engine-assets`（新增 `mod_manifest` / `mod_stack`） | `mod.ron` 解析与校验、SHA-256 完整性校验、确定性依赖拓扑排序、保留命名空间守卫与 `VirtualMountStack` 编排装载 | 直接复用同 crate `VirtualMountStack` 与 `normalize_virtual_path`，**不新增 L1 互依** |
| **L1** | `unbound-engine-script`（新建独立 L1 Crate） | 后端无关 `ScriptBackend` / `ScriptSandbox` / `ScriptBudget` / `ScriptCommandBuffer` / `ScriptHotReloadController` / `NullScriptBackend`；具体引擎后端置于 opt-in Feature | 仅依赖 L0 `unbound-engine-core` + `serde`/`ron`/`blake3`；`default = []` 零外部脚本引擎依赖；须在 `check_crate_boundaries.py` 的 `CRATE_LAYERS` 登记为 `L1` |
| **L3** | `unbound-engine`（新增 `mod_runtime`，受 opt-in Feature `scripting` 门控） | 聚合 `assets` Mod 栈 + `persist` 配置/场景补丁叠加 + `script` 沙箱，对接 `FixedUpdate`、`LayeredWorldHash`、`TimeMachineParticipant` 与 `PieParticipant` | 保持 `default = []`，未启用时零脚本代码与依赖残留 |
| **L3** | `unbound-engine-hub`（新增 `mod_cli`） | `hub mod-validate` / `hub mod-pack` / `hub mod-verify` 离线打包与完整性校验 CLI | 退出码顺延为 `15` / `16`，物理避让既有的 `0..=14` |

### 2. Mod 清单格式（`mod.ron` Schema v1）

每个 Mod 根目录（无论散目录 Dev 态还是 `.ubpk` / 归档 Ship 态）必须包含规范化的 `mod.ron`。解析器强制启用 `#[serde(deny_unknown_fields)]`、嵌套深度上限与显式必填字段（拒绝隐式默认值），所有映射/集合字段一律使用 `BTreeMap` / `BTreeSet`：

```ron
ModManifest(
    schema_version: 1,
    id: "community.hardcore_balance",
    name: "Hardcore Balance Overhaul",
    version: (1, 2, 0, None),
    engine_compat: ">=0.1.0, <0.2.0",
    game_compat: Some((
        game_id: "unbound.diorama",
        version_req: ">=0.1.0, <0.2.0",
    )),
    dependencies: {
        "community.core_lib": (
            version_req: ">=1.0.0, <2.0.0",
            optional: false,
            order: LoadAfter,
        ),
    },
    conflicts: {
        "community.casual_mode",
    },
    capabilities: {
        AssetsOverlay,
        ConfigPatch,
        ScriptCha,
    },
    entry_scripts: [
        (
            path: "scripts/balance_rules.cha",
            backend: ChaScript,
            stages: [FixedUpdate],
            max_ops_per_tick: Some(25000),
        ),
    ],
    integrity: (
        algorithm: Sha256,
        files: {
            "patches/enemies.patch.ron": (
                bytes: 1420,
                sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ),
            "scripts/balance_rules.cha": (
                bytes: 3088,
                sha256: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
            ),
        },
        bundle_sha256: None,
    ),
)
```

关键契约约束：

- **标识与命名**：`id: ModId` 仅允许小写 ASCII `[a-z0-9][a-z0-9._-]{1,63}`，全局唯一，挂载至 `VirtualMountStack` 时固定映射为 `mount_id = "mod:<id>"`。
- **SHA-256 校验与内部 BLAKE3 分工**：
  - 对外 Mod 清单与文件完整性采用标准 **SHA-256**（64 位小写 hex），便于跨生态工具（`sha256sum` / 发布站 / CI）直接核验；可在 `unbound-engine-assets` 内以零外部依赖的纯 Rust FIPS 180-4 实现落地（或经统一 workspace 依赖引入纯 Rust `sha2`）。
  - `integrity.files` 必须覆盖除 `mod.ron` 自身外的全部受控文件（严禁在 `files` 中自引用 `mod.ron`）。校验时缺漏已登记文件、混入未登记文件、字节数或 SHA-256 不一致，一律 Fail-Fast 拒绝装载。
  - 引擎内部运行态聚合指纹仍复用既有的 `VirtualMountStack::snapshot_blake3()` 与 `.ubpk` 内部 `blake3` 校验，二者各司其职、互不冲突。
- **最小权限声明（Capabilities）**：未在 `capabilities` 中显式声明 `ScriptCha` / `ScriptWasm` / `NativePlugin` 时，清单包含 `entry_scripts` 或目录内出现脚本入口直接校验报错；纯资产/数值 Mod 无需任何脚本权限。
- **确定性依赖拓扑解析**：采用 Kahn 算法结合 `BTreeSet<ModId>` 字典序打破平票，保证同一 Mod 集合在任意目录扫描顺序下产出逐字节一致的加载序；环依赖、缺失硬依赖、版本区间不匹配、互斥冲突与超限槽位一次性收集为结构化诊断报告（对齐 `ValidationReport`），严禁静默跳过。

### 3. 与 VFS 多层覆盖栈的对接协议

严格锚定 `unbound-engine-assets::VirtualMountStack` 既有优先级常量：

- **`priority = 0`（`MOUNT_PRIORITY_BASE`）**：游戏本体 `base` 层（`ShipVfsMount` 或 `DirectoryMount`）。
- **`priority = 100..=199`（Mod 覆盖带）**：按拓扑排序结果顺次分配 `priority = MOUNT_PRIORITY_MOD + (rank as i32)`（后加载的 Mod 覆盖先加载的 Mod）。为确保在既有常量体系下绝对不与 `MOUNT_PRIORITY_PATCH = 200` 发生优先级重叠，显式设置硬上限 **`MAX_ACTIVE_MODS = 99`**（超出直接 Fail-Fast 报错；若未来需突破 99 个并发 Mod，须通过新 ADR 同步提升 `MOUNT_PRIORITY_PATCH` 基址）。
- **`priority = 200`（`MOUNT_PRIORITY_PATCH`）**：官方热修补丁或开发者本地调试覆盖层，始终高于普通 Mod。
- **路径隔离与保留命名空间**：
  - Mod 暴露的所有虚拟路径必须通过 `normalize_virtual_path` 校验，物理封死 `..`、绝对路径、UNC、Windows 盘符与控制字符。
  - 禁止 Mod 覆写引擎保留前缀：`engine/internal/*`、`meta/package-manifest.json`、`crash-bundle/*`。装载期扫描触发即 Fail-Fast 拒绝。
- **全文件覆盖 vs 字段级补丁**：
  - 资产（纹理、模型、音频、整张场景）直接走 `VirtualMountStack` 全文件覆盖；
  - 数值配置表与场景微调支持按 Mod 拓扑顺序依次叠加 `unbound-engine-persist` 的 `ScenePatch` / `apply_ron_patch`，叠加后统一过 `ValidatableDb` 全量外键与范围校验，杜绝“两个 Mod 改同一张表互相抹平”的生态痛点。
- **存档与 `.replay` 指纹绑定**：
  - 存档 `SlotPreview` 元数据与 `.replay` 头部记录生效的 `active_mods: Vec<(ModId, SemVer, manifest_sha256)>` 以及 `vfs_snapshot_blake3: [u8; 32]`。
  - 读档或重放 `.replay` 时若 Mod 集合或 VFS 指纹不匹配，显式返回结构化不匹配诊断（重放默认硬拒绝，读档交由宿主显式决定阻断或迁移），拒绝静默错乱。

### 4. 可选脚本层与多后端扩展口

通过 L1 `unbound-engine-script` 定义后端无关的 `ScriptBackend` / `ScriptInstance` Trait，按三级分层演进，默认构建（`default = []`）仅包含零成本 `NullScriptBackend`：

1. **Tier 1 首选：`cha-script`（Feature `script-chascript`）**：
   - 对接 `ChahuProject/cha-script`，**强制要求 `default-features = false`**（关闭 `llvm` 特性），仅使用纯 Rust 确定性 AST/字节码解释器与静态类型分析器，在每条指令/AST 节点步进时扣减确定性步数计数器。
   - 严禁在引擎沙箱默认路径拉入 `llvm-sys`/`inkwell` C++ FFI；未来若引入 `cha-script` AOT/JIT 加速，必须独立置于额外 Feature 并明确其平台与沙箱边界。
2. **Tier 2 标准跨语言扩展口：WASM（Feature `script-wasm`，远期预留）**：
   - 复用同一 `ScriptBackend` Trait 接入 `wasmtime`（启用 Fuel 确定性指令计量、禁用全部非受控 WASI 宿主能力、限制线性内存页数与浮点 canonical NaN），支撑社区用 Rust/C#/AssemblyScript 编写高性能 Mod。
3. **Tier 3 受限逃生舱：原生插件（Feature `script-native`，远期预留）**：
   - 仅面向受信任桌面环境与显式授权的 `extern "C"` ABI 插件，强制标记为 `TrustTier::UnsandboxedNative`。
   - 默认禁用；启用后自动取消确定性 `.replay` 认证标记与沙箱安全承诺，无头 CI 与安全模式硬拒绝加载。

### 5. 确定性沙箱 6 条硬红线

所有声明为确定性沙箱的脚本后端（`cha-script` 与 `WASM`）必须同时满足以下 6 条不可妥协红线：

1. **零墙钟时间**：宿主绑定严禁暴露 `Instant::now`、`SystemTime::now` 或本地时区/日历；脚本仅可读取只读 `SimTimeView { tick: u64, fixed_dt_ns: u64, elapsed_sim_ns: u64 }`。
2. **零非确定性随机**：严禁暴露系统熵源、`rand::thread_rng` 或共享未隔离 RNG；引擎为每个 Mod 按 `blake3(world_seed || mod_id || tick)` 派生独立的确定性 `ScriptRngStream`，避免无关 Mod 的调用次数相互扰动。
3. **零直触文件系统、网络、环境变量与子进程**：沙箱内物理裁除 `std::fs`、`std::net`、`std::process`、`std::env` 与原生 FFI；脚本读取数据只能通过引擎提供的只读 `VfsReadView` 访问当前已挂载虚拟路径，且受允许扩展名白名单与单次读取字节上限约束。
4. **零非确定性集合迭代与浮点漂移**：脚本内置 Map/Set 必须保证确定性遍历顺序（键序或插入序）；禁用依赖宿主 CPU 指令集的非确定性快速数学/FMA 变体；统一规范化 NaN，并将每个脚本实例的可序列化状态摘要纳入 `LayeredWorldHash`（扩展或挂入专属脚本确定性哈希位）。
5. **确定性 Tick 预算配额与内存上限（严禁墙钟超时）**：
   - **绝对禁止使用墙钟毫秒数作为脚本中止条件**——不同机器性能差异会导致同一 Tick 在不同指令处被掐断，直接摧毁 `.replay` 跨机确定性。
   - 统一采用确定性三元配额 `ScriptBudget`：`max_ops_per_tick: u64`（例如默认 `50_000` ops/tick）、`max_call_depth: u32`（例如 `64`）、`max_heap_bytes: usize`（例如 `4 MiB`/Mod）。
   - 超限时立即确定性中止本次回调，**原子丢弃该脚本在本 Tick 写入的 `ScriptCommandBuffer`**（确保 ECS World 零半成品污染），产出 `ScriptFault::BudgetExceeded { mod_id, tick, ops_used, limit }`，并按显式配置的 `FaultPolicy`（`DisableMod` / `SkipTick` / `FailFast`）处理。
6. **延迟写回与单向命令边界**：脚本在 `FixedUpdate` 中严禁直接持有 `&mut hecs::World`；所有实体生成/销毁/组件修改/事件发送必须写入有界 `ScriptCommandBuffer`（受单 Tick 最大命令数上限保护），由 L3 引擎在 `FixedUpdate` 固定同步点按 Mod 拓扑序校验并批量提交至 `WorldCommandQueue`。脚本实例须实现 `TimeMachineParticipant` 与 `PieParticipant`，确保时光机任意回溯与 PIE 退出可 100% 还原脚本内部状态。

### 6. 热重载安全点与回滚语义（Dev 期）

Dev 期脚本热重载必须保证“帧内零撕裂、失败零污染、PIE 零泄漏”：

- **安全点（Safepoint）**：严禁在 `FixedUpdate` 执行中途或固定步长多子步（substep）之间替换脚本；热重载仅允许在**帧边界（`RenderExtract` 之后、下一帧 `FixedUpdate` 之前）**且无活跃脚本栈帧时执行。
- **四步原子事务协议**：
  1. **防抖收拢**：变更路径经 `ReloadDebounceQueue`（150ms 防抖）合并，并在 `drain_ready_partitioned` 中将 `.cha` / `.wasm` 脚本路径与普通资产/Shader 路径分流；
  2. **离栈编译与静态沙箱校验**：在活动实例外解析新脚本源码、执行类型/禁用符号/权限静态检查；
  3. **影子迁移与预演验证**：对当前活动实例调用 `snapshot_state() -> CanonicalScriptState`（规范 RON 或 `rmp-serde` 字节流），在新构造的影子实例上执行 `restore_state` 与可选 `on_hot_reload_validate` 钩子（受独立确定性步数预算保护，并包在 `catch_unwind` 内）；
  4. **安全点原子提交或全量回滚**：四步全部成功方在安全点交换活动实例指针、递增 `script_generation: u64` 并发送 `ScriptReloaded` 事件；**任意一步失败（语法错、状态不兼容、超配额、panic）立即丢弃影子实例，100% 保持旧版本实例继续运行，并输出结构化 `ScriptReloadFailed` 诊断（对齐 `AssetReloadFailed` / `RonHotReloadError`）**。
- **PIE 隔离语义**：进入 PIE 时克隆活动脚本的 `CanonicalScriptState`；退出 PIE 时强制清空待处理脚本热重载队列并恢复进入 PIE 前的脚本快照，确保试玩态修改与异常绝不污染编辑态。

### 7. Hub CLI 离线门禁契约

在 `crates/unbound-engine-hub` 新增离线 Mod 校验与打包子命令：

- `hub mod-validate <mod_dir> [--engine-version <semver>] [--json]`：校验 `mod.ron` 语法/未知字段/版本区间/保留路径/能力声明。
- `hub mod-verify <mod_dir> [--json]`：全量扫描目录并与 `integrity.files` 逐文件比对字节数与 SHA-256，校验零缺漏、零未登记文件。
- **退出码物理避让**：新增 `EXIT_MOD_INVALID: u8 = 15`（清单或拓扑/路径/权限违约）与 `EXIT_MOD_TAMPERED: u8 = 16`（文件缺漏、多出或 SHA-256 篡改），与既有 `0..=10`、#236（`11`/`12`）及 #244（`13`/`14`）完全错开。

## 备选方案与否决理由

- **将 Mod 栈放入独立 L1 `unbound-engine-mod` 并依赖 `unbound-engine-assets`**：直接违反“严禁 L1 互依”的 4 层无环硬边界（`check_crate_boundaries.py` 报错）；将 Mod 清单与挂载逻辑直接内聚于 `unbound-engine-assets`、脚本沙箱独立为 L1 `unbound-engine-script`，由 L3 `unbound-engine` 聚合编排，既保持零 L1 互依又最小化抽象冗余。
- **使用墙钟毫秒数（如每 Tick 2ms）限制脚本执行超时**：不同宿主机 CPU 负载与主频差异会导致脚本在不同位置中断，彻底破坏双品类 `.replay` 跨机确定性与时光机失步 Diff；采用确定性指令/步数配额（Gas/Fuel）是维持逐比特确定性的唯一可靠路径。
- **默认开启 `cha-script` 的 LLVM 后端（`default = ["llvm"]`）**：会在 `unbound-engine` 默认构建中引入 LLVM 22.1 动态链接库与 C/C++ 工具链依赖，破坏纯 Rust 零 FFI 与无头 Linux CI 极速构建红线；必须以 `default-features = false` 纯 Rust 解释器沙箱作为首选接入方式。
- **跳过 `mod.ron` 清单直接按文件夹名称挂载 Mod**：缺少依赖偏序、互斥检测、引擎版本兼容校验与 SHA-256 完整性防篡改能力，无法支撑社区分发与 `.replay`/存档一致性校验。

## 影响与约束

- **分阶段施工拆单**：落地细节与硬性文件围栏已定稿于 [unbound-engine#293](https://github.com/unbound-ui/unbound-engine/issues/293)，按 **Phase 1（E5-3A：Mod 清单 + SHA-256 + VFS 栈 + Hub CLI）→ Phase 2（E5-3B：L1 `unbound-engine-script` 确定性沙箱底座与热重载事务机）→ Phase 3（E5-3C：`cha-script` 纯 Rust 后端接入与 L3 运行时编排）** 顺序推进。
- **上游协同前提（Phase 3）**：在启动 Phase 3 之前，需确认 `ChahuProject/cha-script` 已暴露可在 `default-features = false` 下编译运行的纯 Rust 解释/求值入口与每步确定性指令计数钩子（`step_budget`）。
- **零回归门禁**：`default = []` 构建必须保持零 `chascript`/`llvm-sys`/`wasmtime`/`libloading` 依赖泄漏，且既有无头测试、`check_determinism_lints.py`、`check_crate_boundaries.py` 与双品类黄金 `.replay` 保持 100% 绿灯。

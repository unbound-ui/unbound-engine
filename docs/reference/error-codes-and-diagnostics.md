# 结构化错误类型、降级容灾策略与诊断定位指南

> 本文档 100% 核对自 `persist`、`assets`、`input`、`inspector`、`nav`、`audio`、`physics` 七个核心子系统的真实源码，汇总各子系统的结构化错误枚举、运行期降级/容灾机制与故障定位方法。
> 通用设计原则：**库代码零 `panic!` 暴露、纯 CPU 无头可测、畸形输入确定性清洗、可恢复故障显式上报而不破坏既有有效状态**。

---

## 1. 跨子系统容灾与降级策略总览

| 子系统 | 核心错误类型 | 关键降级 / 容灾机制 | 遥测 / 诊断出口 |
| --- | --- | --- | --- |
| `persist` | `PersistError`、`ValidationError` | 同目录 `tempfile` 原子落盘 + `.bak` 校验晋升滚动备份 + `load_with_backup_fallback` 自动回退；二阶段配置校验一次性收集全部错误；拒绝 `NaN`/`inf` 与超深嵌套/超长载荷 | `LoadRecoveryOutcome`（`RecoveryStatus::PrimaryHealthy` / `RecoveredFromBackup`）、`ValidationReport` |
| `assets` | `AssetError`、`ValidationIssue` | Dev 热重载按 `BLAKE3` 去重，解析/读取失败时按逻辑时钟阶梯退避（默认 `50/100/200ms`）重试，**重试期间与重试耗尽均保留旧有效资产且不递增版本号**；`ValidationMode::Dev` 宽容降级 + `FallbackAsset` 占位兜底 | `ReloadReport`、`AssetReloaded`、`AssetReloadFailed`、`ValidationIssue` |
| `input` | `InputError` | 无头/无硬件或 `GilrsBackend` 初始化失败时自动降级 `NullGamepadBackend`；`RumbleSpec` 与摇杆轴向对非有限浮点零 panic 清洗；`PendingInputQueue` 首 Tick 消费防丢键；`.replay` 6 子层哈希与单调 Tick 强校验 | `InputError::LayeredCheckpointMismatch`、`unbound-engine-hub replay-inspect/diff` |
| `inspector` | `InspectorError` | `PieSession` 采用同进程双 `World` 快照隔离 + `std::panic::catch_unwind` 拦截试玩期 panic 并转入 `PieState::Aborted` 安全回滚；`ReplayBisector` 提供 `O(log N)` 失步二分定界 | `PieStepOutcome`、`PieExitReport`、`ReplayBisector` |
| `nav` | `FlowFieldError`、`NavMeshError`、`SchedulerError` | Flow Field 不可达目标自动 BFS 代理格回退；3D NavMesh 集成 `dodgy_2d` ORCA 边界回拉与 `DEADLOCK_STALL_TICKS`（30-tick）窄门破死锁；分帧调度平票按 `entity_slot` 升序确定性兜底 | `NavPathFallbackResult`、`AgentState` |
| `audio` | `AudioError` | 无头 CI、关闭 `audio-output` 或 `--audio-driver=null` 自动降级 `NullAudioBackend`；全入口对非有限音量/音高/空间坐标/PCM 采样零 panic 清洗；大群防爆音三件套（`30–60ms` 冷却去重 + `max_polyphony` 淡出抢占 + 压缩器/硬限幅）；同 `sim_tick` 幂等去重 | `AudioPlayOutcome::Skipped(AudioRejectionReason)`、遥测计数 `record_sanitized_input` / `record_sanitized_pcm_samples` |
| `physics` | `PhysicsError`、`DeterminismGuardError` | 编译期 `build.rs` + `compile_error!` 阻断 `enhanced-determinism` 与 `simd8` 共存；PIE 退出完整快照回滚；确定性数学函数（`det_sin`/`det_cos`/`det_sqrt` 等）消除跨平台浮点漂移 | `DeterminismGuardError`、`verify_feature_combination` |

---

## 2. `unbound-engine-persist`（配置表与原子存档）

源码位置：`crates/unbound-engine-persist/src/{error.rs,config.rs,storage.rs,envelope.rs,canonical_ron.rs}`。

### 2.1 `PersistError` 变体分类

| 类别 | 变体 | 触发原因与定位要点 |
| --- | --- | --- |
| **编解码与格式** | `RonDecode { context, source }`、`RonEncode`、`TomlDecode`、`TomlEncode`、`MsgPackDecode`、`MsgPackEncode`、`InvalidUtf8 { context, valid_up_to, message }` | RON 语法错误或触发 `#[serde(deny_unknown_fields)]`；检查 `source` 行列号或 `valid_up_to` 字节偏移 |
| **规范化与浮点护栏** | `NonFiniteFloat { context, field, literal, line, col }`、`NonCanonicalOutput { context, first_digest, second_digest }` | RON 输入/输出出现 `NaN`/`inf`/`-inf` 或往返规范化 BLAKE3 摘要漂移；定位到具体 `field` 与 `line:col` |
| **配置表语义校验** | `ValidationFailed(Vec<ValidationError>)`、`TableCapacityExceeded { len }` | `validate_db` 一次性汇总全部 `ValidationErrorKind`（`DanglingReference`、`OutOfRange`、`EmptyValue`、`Custom`）；稠密表超 `u32::MAX` |
| **信封完整性与安全上限** | `TruncatedEnvelope`、`InvalidMagic`、`UnsupportedEnvelopeVersion`、`InvalidEncodingFlag`、`InvalidCompressionFlag`、`InvalidChecksumKind`、`NonZeroReservedByte`、`PreviewTooLarge`、`PreviewDecodeFailed`、`PayloadLengthMismatch`、`PayloadTooLarge`、`NestingDepthExceeded`、`MalformedPayload`、`ChecksumMismatch { kind, expected, actual }` | 存档文件截断、魔数非 `UBND`、载荷超默认上限或嵌套超深（防畸形输入 OOM/栈溢出）、CRC32/BLAKE3 校验失败 |
| **Schema 迁移链** | `VersionTooNew { found, current }`、`MissingMigration { from, to }`、`DuplicateMigration { from }`、`MigrationCycle { version }`、`MigrationDowngrade { from, to }`、`MigrationFailed { from, to, message }` | 拒绝向下降级读取新版存档；检查迁移注册表中是否存在断链、重复源版本、环或降级边 |
| **快照与槽位存储** | `SnapshotDiffConflict { key, reason }`、`InvalidSlotName`、`InvalidAutosaveQuota { max_slots }`、`AppDirUnavailable`、`BackupFallbackFailed { primary, backup }`、`Io { operation, path, source }` | 槽位名含路径穿越字符、自动存档配额 `< 1`、主存档与 `.bak` 双双损坏或操作系统 I/O 失败 |

### 2.2 原子落盘与 `.bak` 回退策略

1. **写入阶段（`SaveSlotStore::write_atomic`）**：先在同目录通过 `tempfile` 写入完整信封并刷盘，再校验晋升旧主档为 `.bak` 滚动备份，最后原子替换主档（含 Windows 杀软占用退避重试）。
2. **读取阶段（`load_with_backup_fallback` / `SaveSlotStore::read_with_fallback`）**：
   - 主存档完整性与 Schema 迁移全部通过 → 返回 `RecoveryStatus::PrimaryHealthy`。
   - 主存档缺失、截断、校验和不匹配或解码失败 → 自动回退读取 `.bak`；若 `.bak` 有效，返回 `RecoveryStatus::RecoveredFromBackup` 并附带主档失败上下文。
   - 主档与 `.bak` 均不可恢复 → 返回 `PersistError::BackupFallbackFailed { primary, backup }`，保留双方原始错误链供排查。

---

## 3. `unbound-engine-assets`（资产管线、热重载与 Cook/VFS）

源码位置：`crates/unbound-engine-assets/src/{error.rs,reload.rs,server.rs}`。

### 3.1 `AssetError` 核心变体

| 类别 | 变体 | 定位指南 |
| --- | --- | --- |
| **索引与 `.meta`** | `NotFound { reference }`、`InvalidMeta { path, message }`、`DuplicateUid { uid, first_path, second_path }`、`InvalidPath { path, message }` | 排查孤儿/损坏 `.meta`、复制文件导致的 `AssetUid` 冲突或非法 `..` 路径穿越；用 `unbound-engine-hub validate <dir> --mode ship-cook` 批量定位 |
| **加载器与类型** | `TypeMismatch { uid, expected, actual }`、`MissingLoader { type_name }`、`Deserialize { path, message }`、`Serialize { message }`、`UnsupportedSchemaVersion { kind, expected, found }` | 检查是否向 `AssetServer` 注册了对应 `AssetLoader`，或 `.scene.ron`/`.prefab.ron` 的 `schema_version` 是否过期 |
| **依赖图与 Prefab** | `PrefabCycle { chain }`、`DependencyCycle { chain }`、`UnknownOverrideTarget { local_id, component }`、`Inspect { field, message }` | 沿 `chain` 打破循环引用；`UnknownOverrideTarget` 在 `Dev` 模式降级为 `ValidationSeverity::Warning`，在 `ShipCook` 模式阻断 |
| **Ship Cook 与 VFS** | `InvalidCookArchive { message }`、`ChecksumMismatch { path, expected, actual }`、`ValidationFailed { issues }`、`Io { path, message }` | `.ubpk` 包头越界或条目 CRC32 校验失败时，重新执行 `unbound-engine-hub cook` 并核对 `blake3` 归档摘要 |

### 3.2 热重载保旧与防抖退避策略

`AssetServer::process_reloads(now_ms, events)` 仅在 `PipelineMode::Dev` 生效，遵循四条容灾不变量：

1. **内容哈希去重**：重读字节后计算 `BLAKE3`，若与当前版本一致则直接跳过，不递增句柄版本号。
2. **阶梯退避重试**：外部编辑器写入半截文件导致读取或反序列化失败时，按逻辑时钟阶梯退避（默认 `50 / 100 / 200ms`）重新入队，**重试期间始终保留旧有效资产**。
3. **原子切换**：新字节解析成功才原子替换槽位内容、递增版本号并发出 `AssetReloaded`。
4. **耗尽保旧**：重试耗尽仍失败时**不替换旧资产、不递增版本号**，发出 `AssetReloadFailed` 供日志或编辑器面板展示。

---

## 4. `unbound-engine-input`（输入映射、手柄与 `.replay`）

源码位置：`crates/unbound-engine-input/src/{error.rs,gamepad.rs,queue.rs,accessibility.rs}`。

### 4.1 `InputError` 核心变体

| 类别 | 变体 | 定位指南 |
| --- | --- | --- |
| **`.replay` 编解码与完整性** | `InvalidReplayHeader(&'static str)`、`UnsupportedReplayVersion { found, expected }`、`UnexpectedEof`、`InvalidUtf8`、`ChecksumMismatch { expected, actual }`、`NonMonotonicTick { previous, current }` | 用 `unbound-engine-hub replay-inspect <file.replay>` 验证文件头与版本号；若出现 `NonMonotonicTick`，排查录制端是否跨帧乱序提交 |
| **6 层哈希失步** | `InvalidLayeredWorldHash { tick }`、`LayeredCheckpointMismatch { tick, expected, actual, divergent_layers }` | `divergent_layers` 直接给出失步子系统列表；配合 `unbound-engine-hub replay-diff` 或 `ReplayBisector` 定位首个分叉 Tick |
| **配置与改键** | `InvalidBindingPatch { line, reason }`、`InvalidRonConfig { line, reason }`、`ContextNotFound(InputContextId)`、`BindingConflict { conflicts }` | 按 `line` 与 `conflicts` 修复差量改键补丁或解决同一上下文内的物理键冲突 |
| **手柄硬件后端** | `BackendInit(String)`、`RumbleFailed(String)` | 仅在开启 `gamepad` Feature 且使用真实硬件时触发；无头环境应使用 `NullGamepadBackend` |

### 4.2 降级与畸形输入清洗策略

- **硬件自动降级**：`GilrsBackend` 初始化失败时回退为 `Box<NullGamepadBackend>`，确保无头 CI 或无 HID 权限机器零崩溃运行。
- **零 panic 数值清洗**：`RumbleSpec` 对非有限浮点（`NaN`/`±inf`）自动归零并钳制到 `[0.0, 1.0]`；摇杆径向死区、斜向归一化与响应曲线（`StickResponseConfig`）拒绝非有限值污染输入快照。
- **确定性消费**：`PendingInputQueue` 保证边沿触发事件在首个 `FixedUpdate` Tick 被消费，避免高帧率丢键或低帧率连跳。

---

## 5. `unbound-engine-inspector`（无头观测、PIE 与二分诊断）

源码位置：`crates/unbound-engine-inspector/src/{error.rs,pie.rs,bisect.rs}`。

### 5.1 `InspectorError` 核心变体

| 变体 | 触发原因与排查方式 |
| --- | --- |
| `EntityNotFound { entity_bits }` | 实体已销毁或 `entity_bits` 来自过期的旧 `World` 快照 |
| `UnregisteredComponent { component }` | 组件未通过 `InspectorComponentRegistry` 注册反射元信息 |
| `MissingComponent { entity_bits, component }` | 目标实体未挂载请求的组件 |
| `Inspect(InspectError)` | 底层 `#[derive(Inspectable)]` 读写越界、类型不匹配或试图写入 `read_only` 字段 |
| `Asset(String)` / `Serialization { format, message }` | 场景/Prefab 展开或 JSON/RON 快照序列化失败 |
| `InvalidPieState { expected, actual }` | 非法驱动 `PieSession` 状态机（如在 `Editing` 态直接调用 `step` 或在 `Playing` 态重复进入 PIE） |
| `LayoutValidation { message }` | `DockTree` 编辑器布局序列化/恢复校验失败 |
| `BisectValidation { message }` | `ReplayBisector` 输入时间线为空、Tick 非单调或分层哈希自检失败 |

### 5.2 PIE 崩溃隔离与回滚策略

- `PieSession` 在进入试玩前深拷贝双 `World` 快照并通知所有 `PieParticipant` 保存编辑态快照。
- 单步执行使用 `std::panic::catch_unwind(AssertUnwindSafe(...))` 包裹：一旦试玩玩法逻辑发生 panic，不会拖垮编辑器宿主进程，而是返回 `PieStepOutcome` 异常态、将状态机切至 `PieState::Aborted`，并在退出 PIE 时统一执行全子系统零泄漏回滚，输出 `PieExitReport`。

---

## 6. `unbound-engine-nav`（Flow Field、3D NavMesh 与分帧调度）

源码位置：`crates/unbound-engine-nav/src/{flow_field.rs,navmesh.rs,scheduler.rs}`。

### 6.1 错误枚举清单

- **`FlowFieldError`**：`InvalidDimensions { width, height }`（宽高为 0）、`InvalidCellSize(f32)`（非有限或 `<= 0`）、`InvalidOrigin(Vec2)`（非有限坐标）、`GridTooLarge { width, height }`（超安全单元上限）。
- **`NavMeshError`**：
  - 离线烘焙：`EmptyGeometry`、`InvalidTriangleIndex { triangle, vertex_count }`、`InvalidBakeConfig(&'static str)`、`BakeFailed(String)`、`EmptyBakedMesh`、`MeshValidationFailed(String)`。
  - 资产与 I/O：`InvalidAssetFormat(&'static str)`、`IoError(String)`。
  - 运行时查询：`UnknownAgent(u64)`、`SamplePointFailed(String)`、`PathNotFound(String)`、`InvalidAnimationLinkState(&'static str)`。
- **`SchedulerError`**：`ZeroStride`（分帧步频 `stride == 0`）。

### 6.2 导航降级与防卡死机制

1. **Flow Field 不可达目标回退**：目标落在阻挡格或孤岛区域时，通过确定性 BFS 搜索最近可达代理格（`resolved_goals`），保证大群流向场不崩溃且方向连续。
2. **3D NavMesh 边界回拉与破死锁**：`NavRuntime` 集成 `landmass 0.9.3` 与 `dodgy_2d` ORCA 避障，对偏离网格的 Agent 执行边界采样回拉；连续停滞达到 `DEADLOCK_STALL_TICKS`（30 ticks）触发窄门确定性破死锁策略。
3. **分帧调度确定性平票**：同帧多个实体到期且 `priority` 相同时，按 `entity_slot` 升序稳定排序，彻底消除无序容器导致的跨平台分叉。

---

## 7. `unbound-engine-audio`（音频门面与防爆音护栏）

源码位置：`crates/unbound-engine-audio/src/{backend.rs,service.rs,telemetry.rs,bus.rs}`。

### 7.1 `AudioError` 与 `AudioRejectionReason`

- **`AudioError`**（不可恢复或非法请求错误）：
  - `UnsupportedLoopFormat { format }`：无缝循环仅支持 `ogg` / `wav`，拒绝其他格式。
  - `BackendInitFailed { reason }`：底层 `kira` 音频设备初始化失败。
  - `PlaybackFailed { reason }`：底层声部启动或解码失败。
  - `InvalidSource { reason }`：空路径、空采样或非法采样率。
- **`AudioPlayOutcome::Skipped(AudioRejectionReason)`**（正常护栏拦截，不视为错误）：
  - `Muted`：全局静音或总线音量为 0。
  - `InvalidGain`：请求音量/音高或合成增益非有限或 `<= 0.0`。
  - `Cooldown`：命中 `30–60ms` 同类音效确定性冷却去重。
  - `CulledByDistance`：超出 3D 空间 `max_distance` 触发早剔除。
  - `DuplicateSimTick`：命中同 `sim_tick` 幂等事件去重。
  - `UnsupportedLoopFormat`：循环请求格式不满足 OGG/WAV 要求。

### 7.2 降级与畸形输入零 panic 清洗

- **无头自动降级**：关闭 `audio-output` Feature、传入 `AudioDriver::Null`（对应 `--audio-driver=null`）或在 `AudioDriver::Auto` 下缺少音频硬件时，无缝切换至 `NullAudioBackend`，逻辑总线与遥测探针照常工作。
- **全入口数值清洗**：`AudioService` 对音量、音高、听者位姿/速度、空间参数、遮挡与混响参数、固定步长 `fixed_dt_secs` 及 PCM 采样缓冲区中的 `NaN`/`±inf` 自动执行 `.sanitized()` 清洗并累计遥测计数（`record_sanitized_input` / `record_sanitized_pcm_samples`），杜绝音频管线爆音或 NaN 污染混音器。

---

## 8. `unbound-engine-physics`（3D 确定性物理与 KCC）

源码位置：`crates/unbound-engine-physics/src/{types.rs,determinism.rs,world.rs,kcc.rs}`。

### 8.1 错误类型清单

- **`PhysicsError`**：
  - `InvalidShape(&'static str)`：碰撞体参数非法（如半径/半尺寸非正、非有限值或三角网格无效）。
  - `SnapshotSerialize(String)` / `SnapshotDeserialize(String)`：物理世界快照（`rmp-serde`）编解码失败，通常发生在 PIE 快照保存/恢复或版本不兼容时。
  - `EntityNotRegistered(Entity)`：对尚未注册进 `PhysicsWorld` 的 ECS 实体发起查询或操控。
- **`DeterminismGuardError`**：
  - `ConflictingSimd8AndDeterminism`：同时启用了互斥的 `enhanced-determinism` 与 `simd8`。
  - `MissingEnhancedDeterminism`：未启用必选的 `enhanced-determinism`。

### 8.2 编译期与运行期容灾

- **编译期硬拦截**：`build.rs` 静态扫描特性标志与根 `Cargo.toml`，若 `rapier3d` 启用 `simd8` 且与 `enhanced-determinism` 共存，直接通过 `compile_error!` 阻断构建，防止静默引入跨 CPU 指令集物理分叉。
- **PIE 零泄漏回滚**：`PhysicsWorld` 实现 `PieParticipant`，退出 PIE 时通过完整二进制快照恢复刚体、碰撞体与求解器内部状态，避免残余冲量或接触缓存污染编辑态。

---

## 9. 典型故障快速定位流程

1. **CI 出现确定性分叉（`replay-diff` 返回退出码 `8`）**：
   - 查看 `replay_diff.json` 的 `first_divergent_tick` 与 `layered_diff.first_divergent_layer`。
   - 若落在 `physics`：检查是否误改 `PhysicsConfig`、混用非确定性标准库三角函数（应改用 `det_sin`/`det_cos`/`det_atan2`）或引入无序 `HashMap` 遍历。
   - 若落在 `ecs` / `nav` / `input` / `rng_clock` / `animation`：使用 `ReplayBisector` 在无头测试中缩小至精确单 Tick 定位写入源。
2. **存档加载触发 `RecoveryStatus::RecoveredFromBackup` 或 `BackupFallbackFailed`**：
   - 检查日志中 `primary` 错误变体：若为 `ChecksumMismatch` 或 `TruncatedEnvelope`，说明磁盘落盘中断或外部篡改；若为 `VersionTooNew` 或 `MissingMigration`，核对 `schema_version` 与迁移链注册顺序。
3. **Dev 热重载未生效或资产停留在旧版本**：
   - 检查 `ReloadReport` 与 `AssetReloadFailed` 事件：若为 `Deserialize` / `InvalidMeta`，修正 RON/TOML 语法后保存，等待防抖周期结束即可自动恢复。
4. **音频无声或高频音效丢失**：
   - 核查 `AudioService` 遥测：确认当前 `AudioBackendKind` 是否降级为 `Null`，并检查 `AudioPlayOutcome::Skipped` 计数是否命中 `Cooldown`、`CulledByDistance` 或 `DuplicateSimTick`。

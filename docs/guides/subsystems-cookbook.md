# 核心子系统实战速查手册（Subsystems Cookbook）

本文面向基于 `unbound-engine` 开发项目的游戏程序员与 AI Agent，提供 **4 层 14 Crate 架构边界**、**ECS / PIE / 6 层哈希**、**物理 KCC 与触发器**、**导航网格 `UBNM`**、**动画状态机与 `NotifyState`**、**音频混音快照与闪避**、以及 **RON 场景 / Prefab Diff & Patch** 的高密度实战速查与常见避坑指南。所有类型、方法与常量均与当前 `main` 主干源码严格对齐。

> 相关延伸阅读：[架构总纲 Spec](../architecture-spec.md) · [Crate 地图与 Feature 矩阵](../reference/crate-map-and-features.md) · [开发者实战上手指南](./getting-started.md) · [AI-First 研发工作流指南](./ai-first-workflows.md)

---

## 1. 4 层 14 Crate 架构边界与零 L1 互依原则

`unbound-engine` 采用严格的四层单向依赖拓扑（由 `scripts/check_crate_boundaries.py` 与根 crate 集成测试双重门禁守护）：

| 层级 | Crate 成员 | 职责边界 | 依赖规则 |
| :--- | :--- | :--- | :--- |
| **L0 基础层** | `unbound-engine-macros`、`unbound-engine-core` | 固定时间步、ECS (`hecs`)、双缓冲事件总线、6 层 BLAKE3 哈希、`PieParticipant`、时光机核心 (`SnapshotTimeline`) | 不依赖任何上层引擎 crate |
| **L1 独立子系统层（9 个）** | `assets`、`render`、`physics`、`animation`、`audio`、`input`、`ui`、`nav`、`persist` | 各自封装单一领域能力，支持纯 CPU 无头独立测试 | **只能依赖 L0，严禁任意两个 L1 crate 相互依赖**，严禁反向依赖 L2/L3 |
| **L2 调试与编辑层** | `unbound-engine-inspector` | 调试面板、编辑器命令栈、Live Control、场景差异与二分 UI | 按 Cargo Feature（`debug-overlay` / `editor` / `live-ctl`）可选接入，默认发布构建零残留裁剪 |
| **L3 装配与工具层** | `unbound-engine`（根门面）、`unbound-engine-hub`（CLI） | L3 跨子系统桥接（`bridge.rs`）、全量装配（`assembly.rs`）、全量 PIE 协调（`pie.rs`）、场景生命周期（`scene_manager.rs`）、崩溃黑匣子与工程 CLI | 唯一允许横向串联多个 L1 子系统的装配层 |

### 零 L1 互依实战原则

- **跨子系统协作统一上移到 L3 `bridge` 或应用层**：例如动画事件驱动音效/震动、物理射线驱动弹簧臂相机防穿模、输入设备切换同步 UI 提示图标，均不得在 `animation`/`render`/`ui` 内部互相引用，而是通过 `unbound_engine::bridge` 提供的标准桥接实现：
  - `AnimEventBridgeTable` + `dispatch_animation_events_system`（将动画事件映射为 `BridgeAction`，如音效或 `BridgeAction::TriggerHaptic`）
  - `PhysicsCameraObstacleAdapter` + `resolve_spring_arm_with_physics`（物理障碍物查询适配器注入相机弹簧臂）
  - `sync_input_device_to_ui_system` + `sync_camera_state_to_ui`（输入设备与相机投影矩阵同步给 UI）
- **根 crate 门面防护**：`unbound_engine::prelude` 刻意只暴露 `GameWindowConfig` / `GameWindowMode` / `run_game`（基于 `HostProfile::BareSurface`），不重新导出桌面应用的 `WindowConfig` / `run_windowed*`，避免游戏窗口意外继承通用桌面窗口壳层。
- **Feature 零泄漏**：`crates/unbound-engine/Cargo.toml` 保持 `default = []`，`unbound-engine-inspector` 设为 `optional = true`，确保 Ship 发布包不包含编辑器与调试叠加层代码。

---

## 2. ECS、固定步装配、PIE 隔离与 6 层哈希

### 2.1 标准装配与 `FixedUpdate` 核心顺序契约

L3 提供 `assemble_headless_app`（纯 CPU 无头仿真/CI）与 `assemble_standard_app`（含可选渲染/UI/资产），并通过 `StandardEngineConfig` 显式配置固定时间步、随机种子与子系统参数。

核心固定步系统的注册顺序受 `FIXED_UPDATE_CORE_ORDER_CONTRACT` 强制约束，可通过 `verify_fixed_update_order_contract(&app)` 校验：

1. `FIXED_UPDATE_ANIMATION_SYSTEM_NAME`（动画推进与事件产生）
2. `FIXED_UPDATE_BRIDGE_ANIM_EVENT_SYSTEM_NAME`（L3 动画事件桥接消费）
3. `FIXED_UPDATE_PHYSICS_SYSTEM_NAME`（物理与 KCC 推进）

常用 L0 核心原语（均在 `unbound_engine_core`）：
- **ECS 与命令缓冲**：`World`、`Entity`、`CommandBuffer`、`WorldCommandQueue`（延迟安全结构变更）、`QueryCache`
- **双缓冲事件**：`EventBus`、`EventQueue`、`EventReaderCursor`（多消费者独立游标，支持 `EventOverflowPolicy`）
- **确定性时间与随机**：`FixedTimestepClock`（默认 `DEFAULT_FIXED_DT`）、`FixedStepAccumulator`、`SubstepConfig`、`DeterministicRng`、`LayeredTimeScale`（顿帧/分组变速 `HitstopRequest`）、`TimerPool`、`CooldownPool`
- **层级与空间**：`Parent` / `Children`、`propagate_transforms`、`despawn_recursive`、`SpatialHashGrid2D` / `SpatialHashGrid3D`

### 2.2 全子系统 PIE 隔离（`EnginePieParticipants`）

`EnginePieParticipants` 统一托管所有需要进入/退出 PIE（Play-In-Editor）零残留回滚的参与者：
- `core_runtime: CoreRuntimePieParticipant`
- `physics: PhysicsPieParticipant`
- `nav: NavPieParticipant`
- `animation: AnimationPieParticipant`
- `audio: AudioPieParticipant`
- `assets_reload: AssetsReloadPieParticipant`
- `input: InputRuntime`
- `ui: UiPieParticipant`
- `render_camera: RenderCameraPieParticipant`
- `scene_manager: SceneManager`、`scene_registry: SceneScopedPersistentRegistry`、`anim_event_bridge: AnimEventBridgeState`、`prompt_glyph_state: ActivePromptGlyphState`

进入/退出 PIE 时（`enter_pie_session_with_bundle` / `exit_pie_session_with_bundle`），必须保证退出后的状态哈希与进入前完全一致，避免编辑器态被试玩态污染。自定义子系统接入方式详见 [自定义 `PieParticipant` 接入实战](../cookbook/custom-pie-participant.md)。

### 2.3 6 层确定性世界哈希（`LayeredWorldHash`）

`HashLayer::ALL` 定义了全引擎固定的 6 个状态哈希子层（基于 BLAKE3 与浮点规范化 `canonical_f32_bits` / `canonical_f64_bits`）：

| 顺序 | 枚举值 | 字符串标签 | 覆盖状态 |
| :---: | :--- | :--- | :--- |
| 1 | `HashLayer::Ecs` | `"ecs"` | ECS 实体、组件、层级与核心运行时状态 |
| 2 | `HashLayer::Physics` | `"physics"` | `PhysicsWorld` 刚体、碰撞体与 KCC 状态 |
| 3 | `HashLayer::Nav` | `"nav"` | `NavRuntime` 导航岛屿、代理与流场状态 |
| 4 | `HashLayer::Input` | `"input"` | 输入队列、Action 状态与设备状态 |
| 5 | `HashLayer::RngClock` | `"rng_clock"` | `DeterministicRng` 与 `FixedTimestepClock` |
| 6 | `HashLayer::Animation` | `"animation"` | 骨骼姿态、状态机与事件游标状态 |

使用 `compute_layered_world_hash`（或带自定义 ECS 哈希的 `compute_layered_world_hash_with_ecs`）生成 `LayeredWorldHash`。每个子层独立聚合后再计算顶层 `world_hash`，因此发生失步时可直接通过 `WorldHashDiagnostic` 精准定位首个分叉的子层，而无需人工逐模块排查。

**避坑清单**：
- 严禁在仿真逻辑中使用 `std::collections::HashMap` / `HashSet` 遍历顺序驱动逻辑，一律改用 `BTreeMap` / `BTreeSet`。
- 严禁将 `std::time::Instant` / `SystemTime` 或 `rand::thread_rng` 混入 `FixedUpdate`，统一使用 `ctx.time.fixed_dt` 与 `DeterministicRng`。
- 浮点写入哈希前必须经由 `canonical_f32_bits` / `canonical_f64_bits` 规范化 `-0.0` 与 `NaN`。

---

## 3. 物理角色控制器（KCC）与触发器（`unbound-engine-physics`）

### 3.1 确定性物理基线

`unbound-engine-physics` 单轨封装 `rapier3d`（启用 `enhanced-determinism` 与 `serde-serialize`，**严禁同时开启 `simd8`**）。运行时可通过 `is_enhanced_determinism_enabled()` 与 `verify_feature_combination(...)` 守卫编译特性组合；三角/反三角函数优先使用 `det_sin`、`det_cos`、`det_atan2`、`det_acos`、`det_sqrt` 与 `det_quat_from_axis_angle`。

### 3.2 运动学角色控制器（KCC）与马达

核心类型：`KccConfig`、`KccState`、`KccInput`、`KccMoveResult`、`CharacterMotorConfig`、`CharacterMotorInput`、`CharacterMotorState`。

- **坡度与台阶**：通过 `KccConfig::max_slope_climb_angle`（默认 45°）、`min_slope_slide_angle`（默认 48°）、`autostep: Option<AutostepConfig>` 与 `snap_to_ground: Option<CharacterLength>` 控制爬坡、上台阶与贴地吸附。
- **整数 Tick 窗口（土狼时间 & 跳跃缓冲）**：`KccConfig::coyote_ticks`、`jump_buffer_ticks` 与 `suppress_snap_on_jump_ticks` 均以整数 tick 计数，通过 `KccState::tick_jump_window(&config, jump_pressed)` 判定起跳，避免浮点累计误差导致手感漂移。
- **单步驱动**：
  - 高层马达：`PhysicsWorld::step_character_motor(...)`
  - 底层位移解算：`PhysicsWorld::move_character(...)` / `move_character_with_callback(...)`
- **快照往返**：PIE 与时光机必须使用 `PhysicsWorld::to_snapshot_with_kcc_bytes(&world)` 与 `restore_snapshot_with_kcc_bytes(...)`，避免只恢复刚体而丢失 KCC 状态。

### 3.3 传感器与触发器（`TriggerVolumeTracker`）

Rapier 传感器重叠通过 `PhysicsWorld::set_collider_sensor(...)` 开启，每 tick 通过 `PhysicsWorld::active_sensor_overlaps()` 获取当前 `Vec<ActiveSensorOverlap>`，再交给 `TriggerVolumeTracker::advance(&active_overlaps)` 生成按 `(trigger_entity, other_entity)` 确定性排序的 `Vec<TriggerEvent>`（含 `TriggerPhase`：进入 / 停留 / 离开）。

```rust
let overlaps = physics_world.active_sensor_overlaps();
let trigger_events = trigger_tracker.advance(&overlaps);
for event in trigger_events {
    match event.phase {
        TriggerPhase::Enter => { /* 触发进入逻辑 */ }
        TriggerPhase::Stay => { /* 持续处于区域内 */ }
        TriggerPhase::Exit => { /* 触发离开逻辑 */ }
    }
}
```

**避坑清单**：
- 不要直接遍历无序集合处理碰撞/触发事件，`TriggerVolumeTracker` 内部以 `BTreeSet<(u64, u64)>` 维护活跃对，确保事件序列跨平台一致。
- 快速移动刚体需显式配置 `PhysicsWorld::set_max_ccd_substeps(...)`，不要依赖默认离散步长防隧穿。
- 物理与渲染空间查询可结合 `SpatialQueryHelper`（含 `LineOfSightResult`、`BatchRaycastQuery`、`BatchShapecastQuery`、`BatchSphereSweepQuery`）。

---

## 4. 导航网格 `UBNM` 与寻路（`unbound-engine-nav`）

### 4.1 `UBNM` 二进制资产格式与烘焙

`unbound-engine-nav` 结合 `rerecast`（烘焙）与 `landmass`（运行时群聚寻路），定义自研二进制导航网格格式 **`UBNM`**：

- **文件头常量**：`NAVMESH_MAGIC = *b"UBNM"`、`NAVMESH_FORMAT_VERSION = 2`、`NAVMESH_HEADER_SIZE = 48`、`NAVMESH_CHECKSUM_LEN = 32`（BLAKE3 校验和）。
- **代码侧烘焙与校验**：
  1. 构建 `NavMeshInputGeometry`（`add_triangle` / `add_quad` / `add_horizontal_plate` / `add_box`）。
  2. 调用 `bake_navmesh(&geometry, &NavMeshBakeConfig::default())` 生成 `NavMeshAsset`。
  3. 使用 `NavMeshAsset::to_bytes()` / `save_to_file()` 落盘；加载前可用 `NavMeshAsset::inspect_header` 或 `verify_bytes` 做快速头校验与完整度校验，再用 `from_bytes` / `load_from_file` 载入。
  4. 大场景支持分块增量烘焙：`TiledNavMesh` + `TiledNavMeshConfig` + `TileRebakeReport`；命令行侧对应 `unbound-engine-hub nav-bake` 与 `unbound-engine-hub nav-verify`。

### 4.2 运行时寻路、动画连接与死锁脱困

- **`NavRuntime`**：通过 `NavPlugin` 自动注册并在 `Stage::FixedUpdate` 中按 `ctx.time.fixed_dt` 步进。
- **岛屿与代理管理**：`add_valid_island` / `remove_island`、`add_agent(pos, NavAgentConfig)`、`set_agent_target`、`find_path` / `find_path_with_fallback`、`clamp_position_to_navmesh`、`sync_agent_state_clamped`、`integrate_agent_motion`。
- **跳跃/攀爬连接（Animation Link）**：通过 `add_animation_link` 注册 Off-Mesh Link，使用 `begin_animation_link_traversal` / `advance_animation_link_traversal` / `abort_animation_link_traversal` 与 `sample_link_arc` 驱动抛物线轨迹；状态通过 `agent_link_phase` 查询。
- **死锁保护**：内置 `DEADLOCK_STALL_TICKS = 30` 卡死检测，可通过 `agent_stall_ticks` 与 `agent_deadlock_active` 观测并触发避让或重规划。
- **大群流场与编队**：千级单位优先使用全整数 `FlowFieldGrid` + `StaggeredScheduler` 分帧更新 + `FormationPlanner` 编队槽位分配，详见 [导航网格与大群流场指南](./nav-and-flow-fields.md)。

**避坑清单**：
- 角色死亡或被强制移除时，务必调用 `NavRuntime::cancel_agent_for_death` 或 `remove_agent`（或在场景卸载时挂载 `NavSceneCleanupHook`），防止幽灵代理残留阻挡其他单位。
- 加载外部 `.navmesh` 资产时，永远先经由 `NavMeshAsset::verify_bytes` 或 `validate_integrity`，切勿跳过 `UBNM` 版本与 BLAKE3 校验。

---

## 5. 动画状态机与 `NotifyState`（`unbound-engine-animation`）

### 5.1 确定性状态机与混合树

核心类型：`AnimStateMachine`、`AnimStateNode`、`AnimStateId`、`AnimTransitionRule`、`TransitionCondition`、`AnimParamValue`、`CrossFadeTransition`、`BlendTree1D` / `BlendTree2D`。

```rust
let mut sm = AnimStateMachine::default().with_min_transition_interval(0.08);
sm.add_state(AnimStateNode::new("idle", 0))
  .add_state(AnimStateNode::new("run", 1).with_speed(1.1))
  .add_rule(
      AnimTransitionRule::new("idle", "run")
          .with_crossfade(0.15)
          .with_condition(TransitionCondition::float_compare("speed", CompareOp::GreaterThan, 0.2)),
  );
sm.set_initial_state("idle")?;
sm.set_float("speed", 1.0);
let transition = sm.step(fixed_dt);
let weights = sm.evaluate_clip_weights();
```

- 参数表底层采用 `BTreeMap<String, AnimParamValue>`，所有 `f32` 参数在写入时自动经 `sanitized()` 清洗非有限值。
- 支持 `AnimTransitionRule::from_any(...)` 全局任意态跳转、`.with_exit_time(...)` 归一化退出时间门控，以及 `with_min_transition_interval` 防止高频抖动反复切换。

### 5.2 持续窗口事件 `AnimationNotifyState`

除了瞬时标记 `AnimationEventMarker`（`AnimNotifyPhase::Instant`），引擎原生提供区间型 `AnimationNotifyState`（如攻击判定窗、无敌帧、蓄力窗口）：

- **定义方式**：在 `AnimationClip` 上注册 `AnimationNotifyState::new(notify_id, start_time, end_time, "attack_hitbox").with_payload(...)`。
- **生命周期阶段（`AnimNotifyPhase`）**：
  - `Begin { notify_id }`：播放头进入 `[start_time, end_time]` 区间
  - `Tick { notify_id, elapsed, duration, alpha }`：区间内每固定步持续触发（`alpha` 归一化进度）
  - `End { notify_id, reason: NotifyEndReason }`：退出区间时**必定配对触发**，明确给出结束原因：
    - `Completed`（自然播完）
    - `Cancelled`（播放取消）
    - `Seeked`（时间轴跳转）
    - `StateExited`（状态机切换/打断）
    - `LoopWrapped`（循环回绕）
- **跨子系统消费**：在 L3 使用 `AnimEventBridgeTable` 与 `AnimEventPhaseFilter` 将 `Begin`/`Tick`/`End` 映射到音效、粒子或手柄震动（`BridgeAction`），无需在 `unbound-engine-animation` 中引入音频或物理依赖。
- **根运动与骨骼挂点**：需要动画驱动位移时，使用 `extract_clip_root_motion` / `strip_root_motion_from_pose` 配合 `RootMotionKccHandoff` 交由物理 KCC 执行碰撞移动；武器/特效挂点使用 `BoneSocketSet`，双骨 IK 使用 `solve_two_bone_ik`。

**避坑清单**：
- 处理攻击判定窗或 Buff 时，务必同时监听 `AnimNotifyPhase::End { reason, .. }`（特别是 `StateExited` / `Cancelled`），否则角色被打断时会残留未关闭的判定盒或特效。
- PIE 恢复必须走 `capture_animation_pie_snapshot` / `restore_animation_pie_snapshot` 或 `reset_animation_pie_state_with_events`，避免未消费的 `EntityAnimationEvent` 泄漏到下一次运行。

---

## 6. 音频混音快照与总线闪避（`unbound-engine-audio`）

`unbound-engine-audio` 采用无头优先设计：在 CI 或无显示服务器环境（`is_headless_ci_environment()` 为真）下自动回退到哑后端，同时保持全套语音预算、空间衰减、混音快照与闪避状态机 100% 确定性可哈希。

### 6.1 混音快照（`MixerSnapshot` / `AudioSnapshotBlender`）

混音快照用于在不同游戏情境下平滑过渡各 `AudioBus` 的增益与低通滤波参数，内置 4 套标准预设（`MixerSnapshotPreset::ALL`）：
- `MixerSnapshotPreset::Gameplay`（`"gameplay"`）
- `MixerSnapshotPreset::Pause`（`"pause"`）
- `MixerSnapshotPreset::Cutscene`（`"cutscene"`）
- `MixerSnapshotPreset::Underwater`（`"underwater"`）

核心操作（通过 `AudioService`）：
- 注册/移除：`register_bus_snapshot(AudioBusSnapshot)` / `remove_bus_snapshot(name)`
- 激活/退出平滑过渡：`activate_bus_snapshot(name, transition_secs)` / `deactivate_bus_snapshot(name, transition_secs)` / `clear_bus_snapshots(transition_secs)`（过渡时长上限受 `MAX_SNAPSHOT_TRANSITION_SECS` 约束）
- 查询与哈希：`active_bus_snapshot_name()`、`bus_snapshot_state(bus)`、`snapshot_state_hash()`

### 6.2 总线闪避（`BusDuckingRule` / `BusDuckingController`）

当语音对白、爆炸或关键提示音响起时，自动压低背景音乐等目标总线增益，内置 3 套标准预设（`BusDuckingPreset::ALL`）：
- `BusDuckingPreset::VoiceOverBgm`（`"voice_over_bgm"`）
- `BusDuckingPreset::ExplosionOverBgm`（`"explosion_over_bgm"`）
- `BusDuckingPreset::CriticalCueOverBgm`（`"critical_cue_over_bgm"`）

核心操作（通过 `AudioService`）：
- 批量注册预设：`register_standard_ducking_presets()` 或单条注册 `register_ducking_preset(preset)` / `register_ducking_rule(rule)`
- 触发闪避：`trigger_bus_ducking(BusDuckingPreset::VoiceOverBgm.name(), Some(0.5))`（支持显式指定保持时长，上限受 `MAX_DUCKING_TIME_SECS` 约束）
- 查询与哈希：`bus_ducking_state(bus)`、`ducking_state_hash()`

**避坑清单**：
- 音频状态同样参与时光机与 PIE：`AudioPieParticipant` 提供 `export_time_machine_bytes()` / `import_time_machine_bytes()` 以及 `AudioService::capture_pie_snapshot()` / `restore_pie_snapshot()`，回溯到历史帧时快照与闪避包络会自动还原。
- 生产环境启用空间音频时，注意 `AudioBusPolicy` 的并发语音预算（`MAX_CONCURRENT_VOICES`）与 `MasterDynamicsProcessor` 限幅天花板（`HARD_LIMITER_CEILING_DBFS`），避免瞬态叠加爆音。

---

## 7. RON 场景、Prefab 继承与 Diff/Patch（`unbound-engine-persist`）

### 7.1 规范化 RON 与严格解析

`unbound-engine-persist` 将场景与配置表统一落盘为**规范化 RON**（`CanonicalRonDocument`、`to_canonical_ron`、`verify_ron_roundtrip_stability`），确保相同语义的对象永远产出字节一致的文本，彻底消除 Git 无效 Diff：
- 解析配置与场景必须使用 `parse_ron_strict` / `SceneDocument::from_ron_str`（内置递归深度限制 `DEFAULT_MAX_NESTING_DEPTH`、NaN/Inf 拦截与位置精确诊断 `RonDiagnosticReport`）。
- 场景图通过 `SceneDocument::topological_order` 校验无环父子层级。

### 7.2 Prefab 模板继承与三态覆写

核心类型：`PrefabLibrary`、`PrefabTemplate`、`PrefabInstance`、`ComponentOverride`、`FieldOverride`、`NodeOverride`、`ResolvedScene`。

- 继承深度受 `MAX_PREFAB_INHERITANCE_DEPTH` 保护，防止循环引用。
- 实例覆写支持精确三态（`ComponentOverride`）：
  - `Replace(ComponentData)`：整体替换或新增组件
  - `Patch(BTreeMap<String, FieldOverride>)`：仅对指定字段做增量修改/删除，其余字段继续跟随母版演化
  - `Remove`：显式移除继承自母版的组件
- 展开场景：`scene.resolve_with_prefabs(&prefab_library, "levels/stage_01")` 输出确定性 `ResolvedScene`。

### 7.3 结构化 `ScenePatch` 与 Prefab 变更传播

- **场景结构化 Diff / Patch / 逆向补丁**：
  - 计算差异：`let patch = ScenePatch::diff(&base_scene, &target_scene);`
  - 应用补丁：`let next_scene = patch.apply(&base_scene)?;`（严格前置校验，防错位应用）
  - 组合与撤销：`ScenePatch::compose(&p1, &p2, &base)` 与 `patch.invert()`（天然支持编辑器 Undo/Redo 与增量热同步）
  - 摘要与校验：`patch.summary()`（`ScenePatchSummary`）、`patch.content_digest()`（BLAKE3）
- **Prefab 母版更新传播**：当修改 `PrefabLibrary` 中的母版时，调用 `propagate_prefab_library_update(...)` 可精确计算所有受影响实例的 `PrefabPropagationResult`（含 `ResolvedNodeChange`），并保留实例层已有的合法 `Patch` 覆写；反向提取实例覆写可使用 `extract_prefab_instance_overrides(...)`。
- **文本级 RON Diff/Patch**：通用 RON 配置还可使用 `diff_ron_str` / `diff_ron_bytes` 与 `apply_ron_patch`。
- **运行时异步加载与清理**：L3 `SceneManager` 提供分帧预算加载（`SceneStepBudget`、`SceneStagingPhase::ExpandingPrefabs`）与卸载清理钩子（`PhysicsSceneCleanupHook`、`NavSceneCleanupHook`），并与 `SceneScopedPersistentRegistry` 协同管理跨场景持久实体（`PersistenceScope`）。

**避坑清单**：
- 不要手写字符串替换修改 `.ron` 场景文件，一律通过 `SceneDocument` / `ScenePatch` + `to_canonical_ron()` 写出，否则容易破坏键序与 round-trip 稳定性。
- 热重载场景或配置时优先使用 `RonHotReloader` / `SceneHotReloader` 与 `atomic_write_ron_file`，避免读到半写文件。
- 存档二进制信封（`ENVELOPE_MAGIC`）必须经由 `SaveSlotManager` 与 `atomic_write_with_backup` / `load_with_backup_fallback` 写入与读取，确保断电可自动回退 `.bak`。

---

## 8. 常用子系统避坑速查表

| 子系统 | 高频踩坑点 | 正确做法（Pit of Success） |
| :--- | :--- | :--- |
| **架构边界** | 在 L1 子系统 `Cargo.toml` 中直接引用另一个 L1 crate | 将跨子系统协作逻辑下沉到 L3 `unbound_engine::bridge` 或应用层系统 |
| **ECS / 核心** | 用 `HashMap` 遍历生成实体或发事件导致双跑哈希分叉 | 一律使用 `BTreeMap` / `BTreeSet` 并开启 `check_determinism_lints.py` 检查 |
| **物理** | 开启 `rapier3d/simd8` 或在 KCC 中用浮点累加计算土狼时间 | 保持 `enhanced-determinism` 禁用 `simd8`；使用 `KccConfig::coyote_ticks` 整数 tick 窗口 |
| **导航** | 实体死亡后未移除 `NavRuntime` 代理，或跳过 `UBNM` 校验 | 调用 `cancel_agent_for_death` / `NavSceneCleanupHook`；加载前执行 `NavMeshAsset::verify_bytes` |
| **动画** | 只监听 `AnimNotifyPhase::Begin` 忽略被打断的 `End` | 始终处理 `AnimNotifyPhase::End { reason: NotifyEndReason::StateExited \| Cancelled, .. }` |
| **音频** | 无头 CI 环境下强依赖声卡初始化失败 | 使用 `AudioService` 默认无头回退与 `AudioPieParticipant::headless()` |
| **持久化** | 用 `ComponentOverride::Replace` 覆盖整个组件导致母版更新失效 | 局部调参优先使用 `ComponentOverride::Patch`，并通过 `propagate_prefab_library_update` 验证传播 |

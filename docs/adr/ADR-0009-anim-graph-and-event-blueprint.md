# ADR-0009：确定性动画状态机图与数据驱动事件蓝图规范

- **状态**：已提议（Proposed）
- **日期**：2026-12-27
- **代码基线**：`main @ c3c092d`
- **承接**：[ADR-0001](./0001-next-gen-architecture-baseline.md)、[ADR-0002](./0002-render-strategy-decoupling-and-demo-boundaries.md)、[ADR-0008](./0008-asset-cooking-bundle-and-hotreload-v2.md)
- **关联总账**：[unbound-engine#228](https://github.com/unbound-ui/unbound-engine/issues/228)（Milestone #9 · E2 可视化内容生产流与编辑器 / E3 子系统联动 / E4 时光机调试）
- **拆单 Spec**：[unbound-engine#337](https://github.com/unbound-ui/unbound-engine/issues/337)

## 1. 背景与现有底座盘点

经过 E1–E4 前序螺旋落地，`unbound-engine` 已在 4 层 14 Crate 架构上建成可无头确定性运行的动画、行为树/黑板、跨子系统事件桥接与非 3D 编辑器基础设施。以下基于 `main @ c3c092d` 的源码事实盘点现有底座与结构性缺口：

### 1.1 `unbound-engine-animation`（L1）现状与缺口

1. **状态机与混合树（`state_machine.rs` / `blend_tree.rs` / `mixer.rs`）**：
   - `AnimStateMachine` 已具备 `BTreeMap<AnimStateId, AnimStateNode>`、`BTreeMap<String, AnimParamValue>`（`Bool`/`Int(i64)`/`Float(f32)`）、按 `(priority DESC, registration_order ASC)` 排序的 `AnimTransitionRule`、`CrossFadeTransition`（含精确双权重归一化 `weights()`）以及 `min_transition_interval` 防抖。
   - `BlendSpace1D` / `BlendTree1D` / `BlendTree2D` 与 `blend_clips_weighted`、`blend_poses_masked`、`blend_poses_additive`、`solve_two_bone_ik` 均已具备纯 CPU 确定性实现；`BlendSpace1D::sanitize_and_normalize_weights` 已采用 `f64` 归一化与精确单位和补偿。
   - **缺口**：
     - `plugin.rs::resolve_state_node_playback` 当前将 `AnimStateNode.blend_space` 折叠为单一最高权重 `clip_index`，尚未对多采样点执行真正的多 Clip 姿态混合，也未接入 `BlendTree2D`、分层 `BoneMask` 叠加与 `TwoBoneIk` 节点。
     - `TransitionCondition` 仅支持扁平 `BoolEquals` / `IntCompare` / `FloatCompare` 的隐式与（AND），缺少复合布尔 AST（`And`/`Or`/`Not`）、固定步长自消费 `Trigger` 参数、嵌套子状态机（`SubStateMachine`）与纯数据 RON Schema 序列化。
     - `AnimatedSkeleton` 当前仅挂载单个 `state_machine: Option<AnimStateMachine>` 与 `state_machine_layer: usize`，无法表达上/下半身独立状态机叠加、骨骼遮罩分层融合图（Layered Pose Graph）及状态图热重载重锚定。
2. **事件轨与时光机快照（`event_track.rs` / `snapshot.rs`）**：
   - `AnimationEventTrack` / `EventTriggerCursor` 已支持按 `(timestamp_bits, registration_order)` 确定性触发的瞬时事件与区间状态通知（`AnimationNotifyState` + `AnimNotifyPhase::{Instant, Begin, Tick, End}` + `NotifyEndReason::{Completed, Cancelled, Seeked, StateExited, LoopWrapped}`），负载 `AnimEventPayload` 已采用规范化 IEEE-754 位表示（`FloatBits`/`Vec3Bits`）与排序 `Pairs`。
   - `AnimationTimeMachineParticipant` 已实现 `TimeMachineParticipant`（`HashLayer::Animation`），采用小端固定魔数二进制编码（`SNAPSHOT_VERSION = 1`、`MAGIC_STATE_MACHINE = b"ANSM"`、`MAGIC_WORLD = b"ANWD"` 等）。
   - **缺口**：尚无面向融合图（Pose DAG）运行时状态的紧凑二进制快照协议与图结构哈希一致性校验（防止跨版本热重载后误加载旧快照）。

### 1.2 `unbound-engine-core`（L0：行为树、黑板与确定性底座）现状与缺口

- `Blackboard`（`blackboard.rs`）基于 `BTreeMap<String, BlackboardValue>` 支持 8 种强类型值（`Bool` / `I64` / `U64` / `F64` / `Vec2` / `Vec3` / `Text` / `Tag(GameplayTag)`），使用 `canonical_f64_bits` / `canonical_f32_bits` 消除 `-0.0`/NaN 歧义，并已实现 `PieParticipant` 与 `TimeMachineParticipant`（`MAGIC = b"UBBB"`）。
- `BehaviorTree`（`behavior_tree.rs`）基于稠密 `BtNodeId(u32)` 与 `BtStatus::{Success, Failure, Running}`，已实现 `UBBT`/`UBBR` 快照与 `BLAKE3` 结构/运行态分离哈希。
- 6 子层 `LayeredWorldHash`（`hash.rs`：`HashLayer::{Ecs, Physics, Nav, Input, RngClock, Animation}`）已锁定为全仓确定性真相源。
- **缺口**：`BehaviorTree` 动作与守卫绑定编译期 Rust 函数指针（`BtActionFn<C>` / `BtGuardFn<C>`），尚无面向工作室设计师的数据驱动事件蓝图协议来双向桥接 `Blackboard` / `GameplayTag` / `BehaviorTree` 信号与动画状态机参数/事件。

### 1.3 `unbound-engine`（L3 `bridge.rs`）与 `unbound-engine-inspector`（L2）现状与缺口

- `crates/unbound-engine/src/bridge.rs` 已建成 `AnimEventBridgeTable`、`AnimEventBridgeState` 与 `AnimEventPhaseFilter`，支持将 `EntityAnimationEvent` 路由至 `BridgeAction::{PlayAudio, TriggerHaptic, ApplyImpulse, RecordTelemetry}` 并实现 `PieParticipant`。
  - **缺口**：路由表纯 Rust 硬编码，缺乏可校验、可热重载的 `.eventbp.ron` 资产格式，缺乏基于 `Blackboard`/`GameplayTag`/事件负载的条件守卫、动作组合与防级联死循环的有界执行预算。
- `crates/unbound-engine-inspector`（L2，feature-gated `editor`）已建成 `EditorShell`、`EditorDockLayout`（`DOCK_CONTENT_*`）、`SceneEditSession`（SSOT 撤销/重做 + `SceneMergeKey`）、`TimelinePanel` 以及 JSON-RPC 2.0 `live_ctl`（`LIVE_CTL_SUPPORTED_METHODS` + `time_machine.*`），且非 3D 面板与 3D 调试叠层 `overlay.rs` 物理隔离。
  - **缺口**：尚无动画状态机融合图与事件蓝图的非 3D 节点图编辑面板、时光机历史 Tick 图状态联动高亮，以及面向 AI Agent 的 `live_ctl` 动画图/事件蓝图检视与受控参数调试方法。

---

## 2. 架构红线与 4 层无环归属

严格遵循 `scripts/check_crate_boundaries.py` 4 层架构约束与 `#228` 硬边界：

1. **零 L1 互依**：`unbound-engine-animation` 仅依赖 L0 `unbound-engine-core`（以及现有 `glam`/`gltf` 与可选 `gpu-skinning`），**严禁**依赖 `unbound-engine-assets`、`unbound-engine-persist`、`unbound-engine-audio`、`unbound-engine-physics` 或任何其他 L1 Crate。动画图 RON 解析与校验在 `unbound-engine-animation` 内采用可选或纯 `serde` + `ron` 数据结构实现（与 L1 `unbound-engine-persist` 零耦合），由 L3 负责文件 I/O 与热重载编排。
2. **渲染轨与 3D 叠层零触碰**：**严禁触碰** `crates/unbound-engine-render/**`、上游 `unbound-3d` git rev 锁定、以及 `crates/unbound-engine-inspector/src/overlay.rs`。
3. **Publish 零编辑器残留**：所有编辑器面板与 `live_ctl` 扩展严格隔离于 `unbound-engine-inspector`（`default = []` / `#[cfg(feature = "editor")]`），确保发布构建零编辑器依赖泄漏。
4. **6 子层哈希锁定**：不新增第 7 个 `HashLayer`；动画融合图运行态归入 `HashLayer::Animation`，事件蓝图运行态与延迟命令归入 `HashLayer::Ecs` / 确定性桥接参与者，保持既有双品类黄金 `.replay` 逐比特兼容。

| 层级 | Crate / 目标模块 | 职责边界 | 严禁越界 |
| :--- | :--- | :--- | :--- |
| **L0** | `unbound-engine-core`（只读复用） | 复用 `Blackboard`、`GameplayTag`、`BehaviorTree`、`Blake3Hasher`、`canonical_f32_bits`、`HashLayer`、`TimeMachineParticipant`、`PieParticipant` | 不破坏既有 `fsm.rs`、`blackboard.rs`、`hash.rs` 公开契约 |
| **L1** | `unbound-engine-animation`（新增 `graph_schema.rs`、`graph_compiler.rs`、`graph_runtime.rs`、`graph_validator.rs`） | `.animgraph.ron` 严格 Schema、Pose DAG 编译器、复合状态机/子状态机、静态校验器、零墙钟确定性 `AnimGraphRuntime`、`ANGP` 时光机快照与热重载重锚定 | 零 L1 互依；严禁 `HashMap`/`HashSet`/墙钟 |
| **L2** | `unbound-engine-inspector`（新增 `#[cfg(feature = "editor")]` 下的 `anim_graph_panel.rs`、`event_bp_panel.rs` 及 `live_ctl` 只读/受控方法） | 非 3D 节点图编辑器面板、SSOT `GraphEditSession` 撤销/重做、与 `TimelinePanel` 时光机游标联动高亮、AI-First `live_ctl` 检视 | **严禁触碰 `overlay.rs`**；保持 `default = []` |
| **L3** | `unbound-engine`（新增 `event_blueprint.rs`，演进 `bridge.rs`）与 `unbound-engine-hub`（新增 `anim_cli.rs`） | `.eventbp.ron` 蓝图 Schema、有界求值器与 `BlueprintCommandBuffer`、Blackboard/BT/Audio/Physics/Input 桥接、帧边界热重载事务提交、`hub anim-check` 静态体检 | 不在引擎内硬编码具体玩法符号；不触碰 `unbound-engine-render` |

---

## 3. 确定性动画状态机融合图（AnimGraph）数据模型

### 3.1 严格 RON Schema（`.animgraph.ron`）

所有动画图资产遵循 `#[serde(deny_unknown_fields)]`、显式 `schema_version: 1`、全 `BTreeMap`/`BTreeSet` 存储与零隐式默认值原则。**所有节点、状态、规则均使用稳定字符串 ID 持久化**，编译阶段再展平为稠密 `u32` 索引，实现“热重载/存档稳定 + 热路径 O(1) 无哈希查找”双赢。

```ron
AnimGraphAssetDef(
    schema_version: 1,
    graph_id: "hero_locomotion_v1",
    skeleton_ref: "skeletons/humanoid_base.skel.ron",
    clips: {
        "idle": "clips/hero_idle.gltf#0",
        "walk": "clips/hero_walk.gltf#0",
        "run": "clips/hero_run.gltf#0",
        "attack_slash": "clips/hero_slash.gltf#0",
        "aim_additive": "clips/hero_aim_offset.gltf#0",
    },
    bone_masks: {
        "upper_body": BoneMaskDef(
            include_bones: ["spine_01", "spine_02", "clavicle_l", "clavicle_r", "head"],
            exclude_bones: [],
            default_weight: 0.0,
        ),
    },
    parameters: {
        "speed": AnimParamDef(kind: Float, default: Float(0.0)),
        "move_dir": AnimParamDef(kind: Vec2, default: Vec2(0.0, 1.0)),
        "is_grounded": AnimParamDef(kind: Bool, default: Bool(true)),
        "combo_index": AnimParamDef(kind: Int, default: Int(0)),
        "attack_trigger": AnimParamDef(kind: Trigger, default: Trigger(false)),
    },
    blackboard_bindings: [
        BlackboardParamBindingDef(
            blackboard_key: "locomotion.speed",
            target_param: "speed",
            conversion: F64ToF32Clamp(min: 0.0, max: 20.0),
        ),
        BlackboardParamBindingDef(
            blackboard_key: "combat.is_grounded",
            target_param: "is_grounded",
            conversion: ExactBool,
        ),
    ],
    root_node: "final_out",
    nodes: {
        "locomotion_sm": StateMachine(StateMachineDef(
            entry_state: "grounded_move",
            min_transition_interval_sec: 0.05,
            states: {
                "grounded_move": AnimGraphStateDef(
                    pose_node: "locomotion_blend_1d",
                    looping: true,
                    speed: 1.0,
                    enter_events: [],
                    exit_events: [],
                ),
                "attack_state": AnimGraphStateDef(
                    pose_node: "attack_clip",
                    looping: false,
                    speed: 1.0,
                    enter_events: [
                        StateEventEmitDef(event_id: "combat.swing_start", payload: Tag("melee")),
                    ],
                    exit_events: [
                        StateEventEmitDef(event_id: "combat.swing_end", payload: None),
                    ],
                ),
            },
            transitions: [
                GraphTransitionDef(
                    rule_id: "to_attack",
                    from: Some("grounded_move"),
                    to: "attack_state",
                    priority: 100,
                    crossfade_sec: 0.08,
                    exit_time: None,
                    interruptible: false,
                    allow_self_transition: false,
                    condition: And([
                        TriggerFired("attack_trigger"),
                        ParamCmp(param: "is_grounded", op: Equal, rhs: Bool(true)),
                    ]),
                ),
                GraphTransitionDef(
                    rule_id: "attack_recover",
                    from: Some("attack_state"),
                    to: "grounded_move",
                    priority: 10,
                    crossfade_sec: 0.12,
                    exit_time: Some(0.9),
                    interruptible: true,
                    allow_self_transition: false,
                    condition: Always,
                ),
            ],
        )),
        "locomotion_blend_1d": Blend1D(
            param: "speed",
            samples: [
                Blend1DSampleDef(clip_key: "idle", threshold: 0.0, speed: 1.0),
                Blend1DSampleDef(clip_key: "walk", threshold: 2.5, speed: 1.0),
                Blend1DSampleDef(clip_key: "run", threshold: 6.0, speed: 1.15),
            ],
        ),
        "attack_clip": ClipPlayer(clip_key: "attack_slash", looping: false, speed: 1.0),
        "upper_aim": ClipPlayer(clip_key: "aim_additive", looping: true, speed: 1.0),
        "layered_pose": LayeredBlendPerBone(
            base: "locomotion_sm",
            overlay: "upper_aim",
            mask_key: "upper_body",
            blend_mode: Additive,
            weight_param: None,
            weight_literal: 1.0,
        ),
        "final_out": OutputPose(source: "layered_pose"),
    },
    editor_layout: None,
)
```

> **视图与语义分离原则**：`editor_layout: Option<BTreeMap<String, [f32; 2]>>` 仅存储节点画布坐标，**严禁参与 `graph_structure_hash` 计算**。调整节点排版坐标不会引起热重载失效、缓存重烘或回放哈希漂移。

### 3.2 参数系统与 `Blackboard` 确定性投影

| `AnimParamKind` | 底层确定性表示 | `BlackboardValueKind` 合法映射 | 确定性规整规则 |
| :--- | :--- | :--- | :--- |
| `Bool` | `bool` | `Bool` | 直接映射 |
| `Int` | `i64` | `I64` | 直接映射 |
| `Float` | `f32`（`canonical_f32_bits`） | `F64`（显式 `F64ToF32Clamp`） | 非有限值拒收或夹紧至 `[min, max]`，`-0.0 -> +0.0` |
| `Vec2` | `[f32; 2]` | `Vec2` | 逐分量 `sanitize_signed_f32` |
| `Trigger` | `bool`（单 Tick 锁存） | 无（仅由蓝图/代码显式 `fire_trigger`） | 一旦被任意状态转移消费，**在当前 `FixedUpdate` 末尾统一复位为 `false`**，保证同一 Tick 内多并行状态机可见性一致 |

### 3.3 Pose DAG 节点集与确定性求值语义

`PoseNodeDef` 构成严格无环有向图（DAG），编译期经 Kahn 拓扑排序展平为 `Vec<CompiledPoseNode>`（保证子节点索引严格小于父节点索引，热路径单次线性前向扫描即可完成全部姿态求值，零递归、零栈溢出风险）：

1. **`ClipPlayer`**：采样单个 `AnimationClip`，驱动独立 `EventTriggerCursor` 发射 `AnimationEvent` 与 `AnimationNotifyState`。
2. **`Blend1D` / `Blend2D`**：直接复用 `BlendSpace1D` 与 `BlendTree2D` 的确定性权重求值器与 `blend_clips_weighted`，彻底修复当前 `resolve_state_node_playback` 仅取单 Clip 的限制。同步组（`sync_mode: NormalizedPhase | Independent`）默认按归一化相位推进，事件发射支持 `DominantClipOnly`（仅权重最高且按 `clip_index` 决胜的采样点发事件）或 `AllActiveAboveThreshold(f32)`。
3. **`StateMachine` / `SubStateMachine`**：
   - 每个状态机实例维护独立运行态（`active_state: u32`、`state_time_sec: f32`、`time_since_last_transition_sec: f32`、`active_crossfade: Option<CrossFadeRuntime>`、`transition_count: u64`）。
   - **确定性跳转顺序**：每个 `FixedUpdate` 固定步长最多允许 `MAX_TRANSITIONS_PER_TICK = 4` 次级联跳转（防零耗时瞬间转移死循环）；候选规则按 `(priority DESC, rule_id ASC)` 严格全序求值。
   - **子状态机嵌套深度上限**：`MAX_SUB_STATE_MACHINE_DEPTH = 8`，静态校验器强制检查。
4. **`LayeredBlendPerBone` / `AdditiveBlend`**：复用 `mixer.rs` 的 `BoneMask`、`blend_poses_masked` 与 `blend_poses_additive`，支持骨骼遮罩权重夹紧至 `[0.0, 1.0]`。
5. **`TwoBoneIkNode`**：复用 `ik.rs::solve_two_bone_ik`，IK 目标位置与极向量通过参数或 `Blackboard` 注入，在局部姿态合成后、全局骨骼矩阵提交前确定性求解。
6. **`PoseCache`**：允许多个下游节点复用同一中间姿态（DAG 共享节点），避免重复采样。
7. **`OutputPose`**：图唯一汇点，输出 `SkeletonPose` 与合并后的 `RootMotionDelta`。

### 3.4 复合过渡条件 AST（`TransitionConditionExpr`）

```rust
pub enum TransitionConditionExpr {
    Always,
    ParamCmp { param: String, op: CompareOp, rhs: AnimParamLiteral },
    TriggerFired(String),
    NormalizedTimeReached(f32),          // 当前状态归一化进度 >= threshold
    NotifyActive { notify_name: String }, // 当前状态存在指定活跃 NotifyState
    Not(Box<TransitionConditionExpr>),
    And(Vec<TransitionConditionExpr>),
    Or(Vec<TransitionConditionExpr>),
}
```

- 最大表达式深度：`MAX_COND_EXPR_DEPTH = 16`。
- `Float` 比较采用 `sanitize_signed_f32` 与确定性误差带（沿用 `state_machine.rs::compare_f32` 的 `1e-6` 相等语义）。

---

## 4. 数据驱动事件蓝图（EventBlueprint）数据模型与有界求值

现有 `crates/unbound-engine/src/bridge.rs` 的 `AnimEventBridgeTable` 仅支持 Rust 硬编码路由。本规范在 L3 引入 `.eventbp.ron` 数据驱动事件蓝图，向上兼容并超集化 `AnimEventBridgeTable`，同时将 `Animation`、`Blackboard`、`BehaviorTree`、`Audio`、`Physics`、`Input` 统一纳入有界、可回放、可热重载的声明式联动管道。

### 4.1 严格 RON Schema（`.eventbp.ron`）

```ron
EventBlueprintAssetDef(
    schema_version: 1,
    blueprint_id: "hero_combat_feel_v1",
    rules: [
        EventBlueprintRuleDef(
            rule_id: "slash_hit_feedback",
            priority: 100,
            trigger: OnAnimEvent(
                event_id: "combat.swing_hit",
                phase_filter: InstantOrBegin,
            ),
            guard: And([
                HasGameplayTag("state.combat.armed"),
                BlackboardCmp(key: "combat.stamina", op: GreaterOrEqual, rhs: F64(10.0)),
            ]),
            cooldown_ticks: 3,
            actions: [
                PlayAudio(
                    cue_id: "sfx/sword_whoosh",
                    bus: Sfx,
                    spatial_from_entity: true,
                    volume_scale: 1.0,
                    pitch: 1.0,
                ),
                TriggerHaptic(low_frequency: 0.4, high_frequency: 0.8, duration_ticks: 6),
                ApplyImpulse(impulse: (0.0, 0.0, 4.5), use_entity_forward: true),
                WriteBlackboard(key: "combat.last_swing_tick", value: CurrentSimTick),
                EmitBtSignal(signal_id: "bt.attack_committed"),
            ],
        ),
        EventBlueprintRuleDef(
            rule_id: "stamina_exhausted_anim",
            priority: 50,
            trigger: OnBlackboardChanged(key: "combat.stamina"),
            guard: BlackboardCmp(key: "combat.stamina", op: LessOrEqual, rhs: F64(0.0)),
            cooldown_ticks: 0,
            actions: [
                SetAnimParam(param: "exhausted", value: Bool(true)),
                FireAnimTrigger(param: "stagger_trigger"),
                ModifyGameplayTag(op: Add, tag: "state.exhausted"),
            ],
        ),
    ],
)
```

### 4.2 触发源、条件守卫与动作集合

- **触发源（`EventTriggerDef`）**：
  - `OnAnimEvent { event_id, phase_filter: AnimEventPhaseFilter }`
  - `OnAnimStateEnter { machine_id, state_id }` / `OnAnimStateExit { machine_id, state_id }`
  - `OnBlackboardChanged { key }`（仅在当前 Tick 值发生规范化位变化时触发）
  - `OnBtSignal { signal_id }`（由行为树动作写入黑板/信号队列触发）
  - `OnGameplayTagChanged { tag, change: Added | Removed }`
- **纯数据条件守卫（`BpConditionExpr`）**：
  - `Always`、`HasGameplayTag(GameplayTag)`、`BlackboardCmp { key, op, rhs }`、`AnimParamCmp { param, op, rhs }`、`PayloadTagEquals(String)`、`PayloadIntCmp { op, rhs }`、`And` / `Or` / `Not`。
- **延迟动作命令（`BpActionExpr` -> `BlueprintCommand`）**：
  - `PlayAudio`、`TriggerHaptic`（**时长以固定 `duration_ticks: u32` 计量，禁止墙钟毫秒漂移**）、`ApplyImpulse`、`RecordTelemetry`
  - `SetAnimParam`、`FireAnimTrigger`
  - `WriteBlackboard`（含常量值或 `CurrentSimTick`；经 `Blackboard::set` 类型检查，类型不匹配记录结构化错误而不 panic）
  - `ModifyGameplayTag { op: Add | Remove, tag }`
  - `EmitBtSignal { signal_id }`（写入实体确定性信号槽，供下一轮 `BehaviorTree::tick` 消费）

### 4.3 零死循环硬预算与 `Stage::FixedUpdate` 确定性调度序

为彻底杜绝“动画事件 → 改黑板 → 触发蓝图 → 再发动画 Trigger → 再触发事件”的无限级联或帧内执行顺序依赖，L3 强制执行**单 Tick 固定四阶段管道**与**硬性有界预算**：

```text
Stage::FixedUpdate (固定步长 dt_fixed，零墙钟):
  [Phase 1] Blackboard -> AnimGraph 参数投影（按 Entity::to_bits() 升序）
  [Phase 2] AnimGraph 固定步长步进：
            - 推进 Pose DAG、状态机（单 Tick 跳转 <= MAX_TRANSITIONS_PER_TICK = 4）
            - 发射 EntityAnimationEvent（含 StateEnter/StateExit/Instant/NotifyState）
            - 统一复位本 Tick 已消费的 Trigger 参数
  [Phase 3] EventBlueprint 有界求值：
            - 消费 Phase 2 动画事件 + 本 Tick 黑板/Tag/BT 变更摘要
            - 按 (entity_bits ASC, rule.priority DESC, rule_id ASC) 求值
            - 规则冷却按 sim_tick 整数差判定（cooldown_ticks: u32）
            - 生成 BlueprintCommandBuffer（不直接原地修改外部子系统）
  [Phase 4] BlueprintCommandBuffer 确定性分派：
            - Audio / Haptic / Physics Impulse / Telemetry 立即提交给对应 L1 队列
            - WriteBlackboard / ModifyGameplayTag / EmitBtSignal 写入下一消费阶段
            - SetAnimParam / FireAnimTrigger 锁存至下一 FixedUpdate（或受 MAX_CASCADE_DEPTH 约束）
```

**硬性预算常量（不可在运行时绕过）**：
- `MAX_EXPR_DEPTH = 16`（条件 AST 最大嵌套深度）
- `MAX_ACTIONS_PER_RULE = 32`（单规则最大动作数）
- `MAX_RULES_FIRED_PER_ENTITY_PER_TICK = 32`
- `MAX_COMMANDS_PER_ENTITY_PER_TICK = 64`
- `MAX_CASCADE_DEPTH = 4`（跨蓝图级联最大轮次；超限则确定性截断、递增 `truncated_cascade_count` 遥测并输出 `W_BP_CASCADE_BUDGET_EXCEEDED` 诊断）

---

## 5. 静态与编译期校验契约（Validator & Diagnostics）

校验器在**资产加载期、热重载 Stage 1、`hub anim-check` 离线 CLI、以及编辑器保存前**复用同一套纯函数引擎，输出按 `(severity DESC, code ASC, asset_id ASC, location ASC)` 确定性排序的 `Vec<GraphDiagnostic>`。

| 诊断码 | 级别 | 触发条件 | 阻断语义 |
| :--- | :--- | :--- | :--- |
| `E_AG_SCHEMA_VERSION` | Error | `schema_version != 1` 或存在未知 RON 字段 | 阻断编译与热重载 |
| `E_AG_DANGLING_REF` | Error | 引用不存在的 `clip_key`、`bone_mask`、`node_id`、`state_id` 或 `param` | 阻断编译与热重载 |
| `E_AG_POSE_DAG_CYCLE` | Error | `PoseNodeDef` 拓扑存在有向环（Kahn 算法检测） | 阻断编译与热重载 |
| `E_AG_ZERO_TIME_TRANSITION_CYCLE` | Error | 状态机存在仅由 `Always` / 零 `crossfade_sec` / 无 `exit_time` 构成的强连通环（Tarjan SCC 检测） | 阻断编译与热重载 |
| `E_AG_PARAM_TYPE_MISMATCH` | Error | 条件比较、Blend1D/2D 绑定或 `BlackboardParamBindingDef` 类型不匹配 | 阻断编译与热重载 |
| `E_AG_NON_FINITE_FLOAT` | Error | 阈值、速度、权重、交叉淡化时长包含 `NaN` / `±Inf` 或非法负时长 | 阻断编译与热重载 |
| `E_AG_DEPTH_OR_BUDGET_EXCEEDED` | Error | 子状态机嵌套 > 8 或条件表达式深度 > 16 | 阻断编译与热重载 |
| `W_AG_UNREACHABLE_STATE` | Warning | 从 `entry_state` 经 BFS 不可达的孤立状态节点 | 允许运行，CI 严格模式可升级 Error |
| `W_AG_AMBIGUOUS_PRIORITY` | Warning | 同一源状态存在两条同 `priority` 且条件均无互斥保障的过渡规则 | 允许运行（按 `rule_id` 字典序决胜并提示） |
| `E_BP_INVALID_ACTION_TARGET` | Error | 蓝图引用的 `param` / `event_id` / `GameplayTag` 语法非法或类型不兼容 | 阻断蓝图加载与热重载 |
| `E_BP_STATIC_FEEDBACK_LOOP` | Error | 静态分析发现无冷却（`cooldown_ticks == 0`）的确定性自激闭环（如 `OnBlackboardChanged(k)` 无条件写回 `k`） | 阻断蓝图加载与热重载 |
| `W_BP_CASCADE_BUDGET_EXCEEDED` | Warning | 运行时单实体单 Tick 级联达到 `MAX_CASCADE_DEPTH` 被确定性截断 | 运行期遥测告警 |

---

## 6. 逐比特确定性、时光机（TimeMachine）回溯与热重载契约

### 6.1 零墙钟与浮点规范化铁律

1. **零墙钟**：`unbound-engine-animation` 与 `event_blueprint.rs` 严禁引用 `std::time::{Instant, SystemTime}`。所有状态时间、CrossFade 进度、防抖间隔、蓝图冷却全部由 `FixedTimestepClock` 的固定 `dt_fixed` 与 `sim_tick: u64` 驱动。
2. **零非确定性集合**：全链路禁止 `std::collections::{HashMap, HashSet}`，统一采用 `BTreeMap` / `BTreeSet` 与编译期稠密 `Vec`（按稳定字典序编号）。
3. **浮点位规范化**：所有参与哈希、快照、权重计算的 `f32`/`f64` 统一经 `canonical_f32_bits` / `canonical_f64_bits` 与 `sanitize_signed_f32` 处理，消除 `-0.0` 与非规范 NaN 位型。

### 6.2 时光机（`TimeMachineParticipant`）二进制快照契约

为保证任意 Tick 的 Seek / Branch / Diff 逐比特一致，扩充现有 `crates/unbound-engine-animation/src/snapshot.rs`（保留 `SNAPSHOT_VERSION = 1` 向后兼容）并在 L3 为蓝图运行态实现对应快照：

- **新增魔数**：
  - `MAGIC_ANIM_GRAPH: [u8; 4] = *b"ANGP"`（归属 `HashLayer::Animation`）
  - `MAGIC_EVENT_BP: [u8; 4] = *b"ANBP"`（归属 `HashLayer::Ecs` / L3 桥接参与者）
- **`ANGP` 快照载荷内容（仅最小运行态，不重复打包静态图定义）**：
  1. `graph_structure_hash: [u8; 32]`（BLAKE3 域前缀 `"unbound.animgraph.structure.v1:"`，不含 `editor_layout`）
  2. `params: BTreeMap<String, AnimParamValue>`（含 `Trigger` 锁存位）
  3. 每个 `StateMachine` 实例运行态：`active_state_id`、`state_time_bits: u32`、`time_since_last_transition_bits: u32`、`active_crossfade: Option<CrossFadeRuntime>`、`transition_count: u64`、`interrupt_count: u64`
  4. 每个 `ClipPlayer` 节点的播放时间与 `EventTriggerCursorRawParts`（含 `active_notifies: BTreeSet<u64>`）
  5. 融合后输出 `SkeletonPose` 与 `RootMotionDelta`
- **恢复一致性校验**：`restore_snapshot` 必须核验 `blob.graph_structure_hash == runtime.compiled_graph.structure_hash()`；若热重载已改变图结构而尝试恢复旧拓扑快照，返回 `TimeMachineError::ParticipantDecodeFailed`，绝不静默错位恢复。
- **跨 Tick 哈希不变量**：对任意回放序列，执行 `step(0..N)` 的 `LayeredWorldHash` 必须与 `step(0..N) -> seek(K) -> step(K..N)`（任意 `0 <= K <= N`）逐比特 100% 相等。

### 6.3 帧边界安全点热重载（对齐 ADR-0008）

沿用 [ADR-0008](./0008-asset-cooking-bundle-and-hotreload-v2.md) 的两阶段热重载事务契约：

1. **Stage 1（准备与全量校验，零副作用）**：
   - 文件变更经 `ReloadDebounceQueue` 防抖后，离线解析 `.animgraph.ron` / `.eventbp.ron`，执行全量 `GraphValidator` 静态校验与 `CompiledAnimGraph` 编译。
   - 若存在任意 `Error` 级诊断：**直接中止提交**，100% 保留旧版本图运行态，并向编辑器与 `AssetReloadFailed` 通道发送完整 `Vec<GraphDiagnostic>`。
2. **Stage 2（帧边界安全点原子提交与状态重锚定）**：
   - 仅在 `RenderExtract` 之后、下一 `Stage::FixedUpdate` 之前的安全点执行切换。
   - **状态重锚定规则（Re-anchoring）**：
     - **参数保留**：同名且同类型的 `AnimParamValue` 保留当前运行值；新增参数取新 Schema 默认值；已删除或改类型的参数丢弃并记录 `Info` 诊断。
     - **状态机重锚定**：若新图仍包含旧 `active_state_id`，保留该状态与 `state_time`（夹紧至新状态 Clip 时长）；若当前处于 `CrossFadeTransition` 且 `from`/`to` 任一状态被删，立即结束淡化并落入合法目标状态。
     - **孤儿状态策略（`GraphHotReloadOrphanPolicy`）**：当旧 `active_state_id` 在新图中被删除时，按显式策略处置：
       - `ResetToEntryState`（默认）：重置至新 `entry_state`（`state_time = 0.0`），对所有丢失的活跃 `NotifyState` 发射 `NotifyEndReason::Cancelled` 防止音效/受击框悬挂。
       - `AbortWithDiagnostic`：拒绝本次热重载并保留旧图（适用于严格生产调试场景）。
   - **`.replay` 与 `TimeMachine` 硬隔离**：当 `ReplayRecorder` / `ReplayPlayer` 或 `TimeMachine` 处于录制/回放/历史回溯锁定时，冻结 Stage 2 提交（排队或拒绝并提示），确保黄金回放与失步二分零污染。

---

## 7. 工作室编辑器集成与 `live_ctl` 协议（`unbound-engine-inspector`）

本节所有实现严格位于 `crates/unbound-engine-inspector`（`#[cfg(feature = "editor")]`），**零触碰 `overlay.rs` 与 `crates/unbound-engine-render/**`**。

### 7.1 非 3D 编辑器 Dock 面板与 SSOT 撤销/重做

1. **新增 Dock 面板常量（`editor.rs`）**：
   - `DOCK_CONTENT_ANIM_GRAPH = "anim_graph"`：动画状态机与 Pose DAG 节点编辑器（支持节点增删、过渡连线、条件表达式编辑、Blend1D/2D 采样点拖拽、参数默认值表）。
   - `DOCK_CONTENT_EVENT_BLUEPRINT = "event_blueprint"`：事件蓝图规则编辑器（触发器、守卫 AST、动作列表、冷却 Tick 与静态诊断红波浪线定位）。
2. **SSOT 编辑会话（`GraphEditSession`）**：
   - 复刻 `SceneEditSession`（`scene_edit.rs`）的单源撤销/重做架构：全部画布编辑收敛为确定性 `GraphEditCommand`（支持连续拖拽合并键 `GraphMergeKey`），保存时经 `GraphValidator` 校验并原子写出规范化 RON（键按 `BTreeMap` 字典序稳定排版，Git Diff 极简）。
3. **PIE 与 `TimelinePanel` 时光机双向联动**：
   - PIE 运行时，面板实时渲染只读运行态覆盖层：高亮当前活动状态节点、CrossFade 权重进度条、BlendSpace 当前参数采样十字线，以及本 Tick 触发的 EventBlueprint 规则脉冲计数。
   - 当用户在 `TimelinePanel` 暂停并拖动历史 Tick 游标时，面板自动从该 Tick 的 `ANGP`/`ANBP` 快照还原对应时刻的活动状态、参数值与触发事件列表，实现“动画跳变/事件漏触发”的逐帧回溯定位。

### 7.2 AI-First `live_ctl` JSON-RPC 2.0 扩展

在 `crates/unbound-engine-inspector/src/live_ctl/protocol.rs` 中以向后兼容方式追加以下方法（遵守既有 `MutationDisabled` 只读保护门禁）：

| `live_ctl` 方法名 | 读写属性 | 用途与返回载荷 |
| :--- | :--- | :--- |
| `anim_graph.inspect` | Read-Only | 按 `entity_bits` 返回当前 `graph_id`、`structure_hash`、全部参数值、各状态机活动状态/CrossFade 进度、活跃 `NotifyState` 与最近 16 条触发事件 |
| `anim_graph.set_param` | Mutation（受门禁） | 注入指定实体的 `AnimParamValue` 或触发 `Trigger`，用于 AI Agent 自动化冒烟验证过渡链路 |
| `anim_graph.validate` | Read-Only | 对指定 `.animgraph.ron` / `.eventbp.ron` 执行全量静态校验并返回确定性 `Vec<GraphDiagnostic>` |
| `event_bp.trace_tick` | Read-Only | 查询指定 `sim_tick` 与 `entity_bits` 的蓝图规则命中记录、守卫求值结果、产出 `BlueprintCommand` 列表及是否触发预算截断 |

---

## 8. T1–T4 渐进式曳光弹施工拆单

本架构提案可拆分为 4 张顺序清晰的曳光弹工单（严禁触碰 `crates/unbound-engine-render/**`、`unbound-3d` 指针、`overlay.rs` 与 `.github/workflows/**`）：

| 工单 | 所属层级与 Crate | 核心交付物 | 允许改动文件围栏 | 关键验收门禁 |
| :--- | :--- | :--- | :--- | :--- |
| **T1** | L1 `unbound-engine-animation` | `.animgraph.ron` 严格 Schema（`graph_schema.rs`）、Pose DAG 编译器（`graph_compiler.rs`）、复合条件 AST、嵌套子状态机与全量静态校验器（`graph_validator.rs`：Kahn 环检测、Tarjan SCC 零耗时环检测、类型/引用/可达性检查） | `crates/unbound-engine-animation/src/{lib.rs,graph_schema.rs,graph_compiler.rs,graph_validator.rs}`、`crates/unbound-engine-animation/Cargo.toml`（仅增量 `serde`/`ron` 若未启用）、对应集成测试 | `cargo test -p unbound-engine-animation --no-default-features`；覆盖 10+ 种非法图诊断码单测与 RON 规范化往返测试；`check_crate_boundaries.py` 0 违规 |
| **T2** | L1 `unbound-engine-animation` | `AnimGraphRuntime`（`graph_runtime.rs`：真多 Clip `Blend1D`/`Blend2D`、`LayeredBlendPerBone`、`TwoBoneIkNode`、单 Tick `MAX_TRANSITIONS_PER_TICK=4`、Trigger 自消费）、`ANGP` 时光机快照与 `HashLayer::Animation` 集成、帧边界热重载重锚定（`GraphHotReloadOrphanPolicy` + `NotifyEndReason::Cancelled`） | `crates/unbound-engine-animation/src/{lib.rs,graph_runtime.rs,plugin.rs,snapshot.rs}` 与集成测试 | 时光机 `step(0..N) == seek(K)+step(K..N)` 逐比特 BLAKE3 等价测试；热重载增删状态/改参数/孤儿策略与坏图回滚测试；既有 `diorama`/`swarm` 黄金 `.replay` 零漂移 |
| **T3** | L3 `unbound-engine` | `.eventbp.ron` Schema、有界条件/动作求值器、`BlueprintCommandBuffer`、L3 `Stage::FixedUpdate` 四阶段管道（`Blackboard -> AnimGraph -> EventBlueprint -> Audio/Physics/Input/BT/Tag`）、`ANBP` 时光机快照与 `.replay` 锁定隔离 | `crates/unbound-engine/src/{lib.rs,event_blueprint.rs,bridge.rs}` 与独立集成测试分片 `crates/unbound-engine/tests/integration_anim_blueprint/main.rs` | 动画事件→音频/物理冲量/震动/黑板/BT 信号全链路确定性测试；级联死循环预算截断测试；PIE 进入/退出零残留与 `.replay` 逐比特复现测试 |
| **T4** | L2 `unbound-engine-inspector` + L3 `unbound-engine-hub` | 非 3D 编辑器面板 `DOCK_CONTENT_ANIM_GRAPH` / `DOCK_CONTENT_EVENT_BLUEPRINT`、`GraphEditSession` SSOT Undo/Redo、与 `TimelinePanel` 时光机联动高亮、`live_ctl` 4 个新方法、`hub anim-check` 离线静态体检 CLI | `crates/unbound-engine-inspector/src/{lib.rs,editor.rs,anim_graph_panel.rs,event_bp_panel.rs,live_ctl/**}`、`crates/unbound-engine-hub/src/{lib.rs,main.rs,anim_cli.rs}`（退出码避让既有区段） | `cargo test -p unbound-engine-inspector --features editor` & `--no-default-features`（零泄漏）；`live_ctl` 集成测试；`hub anim-check` 确定性 JSON 输出测试；**零触碰 `overlay.rs`** |

---

## 9. 备选方案权衡与风险缓解

1. **为何事件蓝图采用纯数据有界 AST，而非直接嵌入图灵完备脚本？**
   - 通用脚本（如可选 Mod 层的 `cha-script`）适合复杂玩法扩展，但在核心动画/手感联动路径上会引入图灵停机不可判定性、高昂的跨 FFI/VM 快照开销以及编辑器可视化连线的双向往返困难。纯数据有界 AST 既能 100% 静态分析出零冷却自激闭环与类型错误，又能以亚微秒开销参与 `TimeMachine` 任意 Tick 回溯，同时保留通过 `EmitBtSignal` / `WriteBlackboard` 与上层 Rust/脚本协作的扩展口。
2. **为何不将 `AnimGraph` 放进 L0 `unbound-engine-core`？**
   - `unbound-engine-core` 的 `StateMachine<S, E, C>` 服务于编译期零开销通用逻辑；将骨骼、混合空间、NotifyState 与动画图塞入 L0 会导致核心层膨胀并破坏 4 层关注点分离。将 `AnimGraph` 留在 L1 `unbound-engine-animation` 并在 L3 桥接 `Blackboard`/`BehaviorTree` 完美守住“零 L1 互依”红线。
3. **跨热重载与时光机历史帧的兼容性风险**：
   - 若开发者在 PIE 录制中热重载修改了图拓扑，旧快照的节点索引可能失配。本规范通过两道防线彻底消除该风险：（a）录制/回放锁定期间冻结热重载提交；（b）`ANGP` 快照强制校验 `graph_structure_hash`，拓扑变化时显式截断旧时间线或返回结构化错误，绝不静默错位还原。

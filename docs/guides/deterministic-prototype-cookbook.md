# 从零构建确定性游戏原型 Cookbook（Deterministic Prototype Cookbook）

本文面向基于 `unbound-engine` 从零搭建可复现游戏原型的工作室工程师与 AI Agent，以一条端到端的主线串联 **世界组装 → 输入重映射与连招 → 物理材质与关节 → 行为树 AI → 音频总线 → UI 本地化 → 存档槽位与迁移 → 时光机回放排障** 八大核心环节。文中全部类型、方法、常量与 CLI 子命令均与 `main` 主干真实公开 API 严格对齐，可直接照抄落地。

> 延伸阅读：[架构总纲 Spec](../architecture-spec.md) · [Crate 地图与 Feature 矩阵](../reference/crate-map-and-features.md) · [开发者实战上手指南](./getting-started.md) · [核心子系统实战速查手册](./subsystems-cookbook.md) · [确定性与黄金回放指南](./determinism-and-golden-replays.md) · [CI 与确定性排障指南](./troubleshooting-ci-and-determinism.md)

---

## 0. 端到端架构与确定性铁律

在动手写原型代码之前，先把四个不可违背的工程基线钉死在项目脚手架里：

1. **四层单向依赖与零 L1 互依**：应用代码通过 L3 门面 crate `unbound-engine`（或 `unbound_engine::prelude::*`）串联各子系统；任何两个 L1 子系统（如 `physics`、`audio`、`ui`、`input`）之间都不存在直接耦合，跨子系统联动统一放在 L3 `unbound_engine::bridge` 或你的游戏层 `FixedUpdate` 系统中完成。
2. **默认发布零调试残留**：`unbound-engine` 的 `default = []`，`unbound-engine-inspector` 仅在开启 `debug-overlay` / `editor` / `live-ctl` Feature 时参与编译，确保 Ship 构建零编辑器与调试叠加层泄漏。
3. **固定时间步 + 确定性随机源**：所有影响玩法状态的逻辑必须跑在 `Stage::FixedUpdate` 中，使用 `FixedTimestepClock` 的固定步长与 `DeterministicRng`，严禁在仿真逻辑内调用 `std::time::Instant::now()`、系统随机数或遍历非有序 `HashMap`。
4. **6 层 BLAKE3 哈希闭环**：每一帧（或检查点 Tick）通过 `compute_layered_world_hash(&app)` 产出 `LayeredWorldHash`（覆盖 ECS、Physics、Nav、Input、RngClock、Animation 6 个子层），任何一次非确定性回归都能精确落到具体 Tick 与首个失步子层。

### 推荐的原型最小依赖（`Cargo.toml`）

```toml
[dependencies]
unbound-engine = { path = "../unbound-engine/crates/unbound-engine" }
glam = "0.33"
serde = { version = "1", features = ["derive"] }

[features]
default = []
dev-tools = ["unbound-engine/debug-overlay", "unbound-engine/editor"]
```

---

## 1. 世界组装：标准装配与固定步顺序契约

无头测试/CI 仿真直接使用 `assemble_headless_app(seed)`；需要自定义物理、音频、渲染或崩溃黑匣子时，使用 `StandardEngineConfig` 搭配 `assemble_standard_app(config)`。

装配完成后，**第一时间调用 `verify_fixed_update_order_contract(&app)`** 校验 `FIXED_UPDATE_CORE_ORDER_CONTRACT`（强制顺序：`animation_fixed_step` → `bridge_dispatch_animation_events` → `physics_fixed_step`），避免自定义系统插入顺序破坏动画事件桥接与物理步进的因果关系。

```rust
use unbound_engine::prelude::*;
use unbound_engine::audio::{AudioBus, AudioServiceConfig};
use unbound_engine::core::{EngineApp, Stage, SystemContext};
use unbound_engine::physics::PhysicsConfig;

pub const PROTOTYPE_SEED: u64 = 0x2026_CAFE_0001_0042;

pub fn build_prototype_app(headless: bool) -> EngineApp {
    let mut config = if headless {
        StandardEngineConfig::headless(PROTOTYPE_SEED)
    } else {
        StandardEngineConfig {
            rng_seed: PROTOTYPE_SEED,
            physics: PhysicsConfig::default(),
            audio: AudioServiceConfig::default(),
            ..StandardEngineConfig::default()
        }
    };

    // 按需微调物理步长与音频默认策略（详见第 5 节）
    config.physics.fixed_dt = 1.0 / 60.0;
    config.audio = config
        .audio
        .with_rng_seed(PROTOTYPE_SEED)
        .with_bus_policy(AudioBus::WorldSfx, AudioBus::WorldSfx.default_policy());

    let mut app = assemble_standard_app(config);

    // 注册游戏层自定义 FixedUpdate 系统
    app.add_system_with_order(
        Stage::FixedUpdate,
        500,
        "prototype_gameplay_tick",
        prototype_gameplay_system,
    );

    // 强校验引擎核心 FixedUpdate 顺序契约
    assert!(
        verify_fixed_update_order_contract(&app),
        "FixedUpdate 核心系统顺序契约被破坏"
    );

    app
}

fn prototype_gameplay_system(_ctx: &mut SystemContext<'_>) {
    // 后续章节中的输入连招、关节求解、行为树推进在此按固定顺序执行
}
```

> **快速检查点**：任意 Tick 结束后调用 `let hash = compute_layered_world_hash(&app);`，即可得到可写入 `.replay` 与时光机时间线的 6 层确定性世界指纹。

---

## 2. 输入重映射、上下文栈与连招识别

输入系统（`unbound_engine::input`）把「物理按键绑定」「玩家自定义改键」与「多帧连招/组合键识别」彻底解耦为三层：

| 层次 | 核心类型 | 职责 |
| :--- | :--- | :--- |
| 逻辑映射层 | `ActionMap`、`InputContext`、`ActionBinding`、`InputContextStack` | 按场景优先级组织绑定（如战斗上下文 vs 暂停菜单上下文），支持按键吞噬 |
| 玩家改键层 | `RemapProfile`、`BindingPatch`、`BindingConflict` | 维护默认键位与增量覆写补丁，提供冲突检测、一键交换、RON 持久化与安全回退 |
| 连招与缓冲层 | `ChordComboRecognizer`、`ComboSequenceMatcher`、`ComboMatcherRule` | 在固定 Tick 窗口内识别同时按键（Chord）与顺序连招（Combo），支持输入消耗与冷却 |

### 2.1 定义默认键位与支持冲突交换的 `RemapProfile`

```rust
use unbound_engine::input::{
    ActionBinding, ActionId, ActionKind, ActionMap, BindingSource, DigitalBinding,
    GamepadButton, InputContext, InputContextId, InputRuntime, KeyCode, RemapProfile,
};

pub const CTX_COMBAT: InputContextId = InputContextId(1);
pub const ACT_LIGHT_ATTACK: ActionId = ActionId(10);
pub const ACT_HEAVY_ATTACK: ActionId = ActionId(11);
pub const ACT_DODGE: ActionId = ActionId(12);
pub const ACT_PARRY: ActionId = ActionId(13);

pub fn build_default_action_map() -> ActionMap {
    let mut map = ActionMap::new();
    let mut combat = InputContext::new(CTX_COMBAT, "combat", 10, false);
    combat
        .add_binding(ActionBinding::key(ACT_LIGHT_ATTACK, KeyCode::KeyJ))
        .add_binding(ActionBinding::gamepad_button(
            ACT_LIGHT_ATTACK,
            GamepadButton::West,
        ))
        .add_binding(ActionBinding::key(ACT_HEAVY_ATTACK, KeyCode::KeyK))
        .add_binding(ActionBinding::key(ACT_DODGE, KeyCode::Space))
        .add_binding(ActionBinding::key(ACT_PARRY, KeyCode::KeyL));
    map.insert_context(combat);
    map
}

pub fn configure_remap_profile(
    runtime: &mut InputRuntime,
    saved_ron: Option<&str>,
) -> Result<RemapProfile, unbound_engine::input::InputError> {
    let defaults = build_default_action_map();

    // 若本地改键文件损坏或存在同上下文冲突，自动安全回退到默认键位并返回诊断错误
    let mut profile = match saved_ron {
        Some(ron_text) => {
            let (loaded, _warning) =
                RemapProfile::from_ron_checked_or_default(defaults, "player_custom", ron_text)?;
            loaded
        }
        None => RemapProfile::new("player_custom", defaults)?,
    };

    // 玩家将轻攻击 0 号槽位改绑到 KeyK：使用 rebind_swap 自动与重攻击互换，避免冲突静默覆盖
    let new_source = BindingSource::Digital(DigitalBinding::Key(KeyCode::KeyK));
    let _swapped = profile.rebind_swap(
        CTX_COMBAT,
        ACT_LIGHT_ATTACK,
        ActionKind::Digital,
        0,
        new_source,
    )?;

    // 立即同步到 InputRuntime，并可导出增量 RON 落盘
    profile.apply_to_runtime(runtime);
    let _serialized_ron: String = profile.to_ron();
    Ok(profile)
}
```

### 2.2 组合键（Chord）与多段连招（Combo）识别

对于需要**同时按下组合键（如轻+重触发破防技）**且兼顾输入缓冲窗口的场景，使用 `ChordComboRecognizer`；对于需要**每段独立间隔、允许有限穿插按键、并向 UI 暴露连招进度**的场景，使用 `ComboSequenceMatcher`：

```rust
use unbound_engine::input::{
    ActionSnapshot, ChordComboRecognizer, ChordDefinition, ComboId, ComboMatcherRule,
    ComboSequenceMatcher, ComboStep,
};

pub fn build_combat_recognizers() -> (ChordComboRecognizer, ComboSequenceMatcher) {
    // 1. 组合键 + 输入缓冲（缓冲窗口 8 Tick）
    let mut chord_recognizer = ChordComboRecognizer::with_buffer_window(8);
    chord_recognizer.set_chord_holdback(true);
    chord_recognizer.register_chord(
        ChordDefinition::new(
            ComboId::from_name("guard_break"),
            vec![ACT_LIGHT_ATTACK, ACT_HEAVY_ATTACK],
            4,   // 4 Tick 内同按判定为组合键
            100, // 高优先级，优先于单键派发
        )
        .with_consume_inputs(true),
    );

    // 2. 多段连招匹配器：轻 → 轻 → 重（允许穿插 1 次闪避，触发后 15 Tick 冷却）
    let mut seq_matcher = ComboSequenceMatcher::new();
    let triple_slash = ComboMatcherRule::new(
        ComboId::from_name("triple_slash"),
        vec![
            ComboStep::new(ACT_LIGHT_ATTACK, 0),
            ComboStep::new(ACT_LIGHT_ATTACK, 18),
            ComboStep::new(ACT_HEAVY_ATTACK, 24),
        ],
        80,
    )
    .with_max_total_ticks(45)
    .with_max_intervening_actions(1)
    .with_cooldown_ticks(15)
    .with_consume_inputs(true);

    seq_matcher.register_rule(triple_slash);
    (chord_recognizer, seq_matcher)
}

pub fn step_combat_combos(
    snapshot: &ActionSnapshot,
    chord_recognizer: &mut ChordComboRecognizer,
    seq_matcher: &mut ComboSequenceMatcher,
) {
    let dispatch = chord_recognizer.feed_snapshot(snapshot);
    let seq_matches = seq_matcher.feed_snapshot(snapshot);

    for chord in &dispatch.chords {
        let _ = (chord.combo_id, chord.triggered_tick);
    }
    for combo in &seq_matches {
        let _ = (combo.combo_id, combo.start_tick, combo.triggered_tick);
    }

    // 查询某连招当前进度（用于 HUD 连招提示条）
    let _progress = seq_matcher.progress(ComboId::from_name("triple_slash"), snapshot.tick);
}
```

> **PIE 与确定性提示**：`ChordComboRecognizer` 已实现 `PieParticipant`，退出 PIE 时调用 `reset_for_pie()` 清空历史按键缓冲，避免上一次试玩的残留按键污染下一次运行。

---

## 3. 物理材质表与关节约束

`unbound_engine::physics` 内置基于 `BTreeMap` 的确定性材质表（`PhysicsMaterialTable`）与软件约束求解器（`JointConstraintSet`），可直接与 ECS 的 `RigidBody` / `Collider` 协作。

### 3.1 物理材质表与组合规则（`CombineRule`）

`PhysicsMaterialTable::with_defaults()` 预置了 6 种常用材质（`DEFAULT`、`ICE`、`RUBBER`、`METAL`、`WOOD`、`STONE`）。当两个碰撞体接触时，摩擦与弹性的合成按 `CombineRule` 优先级（`Max > Multiply > Min > Average`）自动裁决。

```rust
use glam::Vec3;
use unbound_engine::core::{Transform, World};
use unbound_engine::physics::{
    Collider, CombineRule, PhysicsError, PhysicsMaterial, PhysicsMaterialId, PhysicsMaterialTable,
    RigidBody,
};

pub const MAT_FORGE_ANVIL: PhysicsMaterialId = PhysicsMaterialId::new(100);

pub fn setup_material_table() -> PhysicsMaterialTable {
    let mut table = PhysicsMaterialTable::with_defaults();
    // 自定义高密度锻造铁砧材质：低弹性 + 高摩擦
    let anvil = PhysicsMaterial::new(0.85, 0.08, 7.9)
        .with_friction_combine_rule(CombineRule::Max)
        .with_restitution_combine_rule(CombineRule::Min);
    table.register(MAT_FORGE_ANVIL, anvil);
    table
}

pub fn spawn_physics_props(
    world: &mut World,
    materials: &PhysicsMaterialTable,
) -> Result<(unbound_engine::core::Entity, unbound_engine::core::Entity), PhysicsError> {
    // 1. 静态门框锚点（使用预置 STONE 材质）
    let frame_collider = Collider::cuboid(0.25, 1.5, 0.25)
        .with_material(materials, PhysicsMaterialId::STONE)?;
    let frame = world.spawn((
        Transform::from_translation(Vec3::new(0.0, 1.5, 0.0)),
        RigidBody::fixed(),
        frame_collider,
    ));

    // 2. 动态铁门叶（使用自定义 MAT_FORGE_ANVIL 材质）
    let door_collider = Collider::cuboid(0.8, 1.4, 0.1)
        .with_material(materials, MAT_FORGE_ANVIL)?;
    let door = world.spawn((
        Transform::from_translation(Vec3::new(0.85, 1.5, 0.0)),
        RigidBody::dynamic().with_additional_mass(12.0),
        door_collider,
    ));

    Ok((frame, door))
}
```

### 3.2 关节约束：限位铰链、马达与弹簧

`JointConstraintSet` 支持 `Fixed`、`Revolute`（含 `JointLimits` 与 `JointMotor`）与 `Spring` 三类约束，内部按 `JointId` 升序确定性求解。

```rust
use glam::Vec3;
use unbound_engine::core::{DirtySet, Entity, World};
use unbound_engine::physics::{
    JointConfig, JointConstraintSet, JointId, PhysicsError, PhysicsWorld,
};

pub fn attach_gate_hinge(
    joints: &mut JointConstraintSet,
    frame: Entity,
    door: Entity,
) -> Result<JointId, PhysicsError> {
    // 绕 Y 轴在 [-0.1 rad, +1.57 rad] 范围内开合的限位铰链
    let hinge = JointConfig::revolute_hinge(
        Vec3::Y,
        Vec3::new(0.25, 0.0, 0.0),
        Vec3::new(-0.80, 0.0, 0.0),
        -0.1,
        std::f32::consts::FRAC_PI_2,
    );
    joints.add(frame, door, hinge)
}

pub fn attach_suspension_spring(
    joints: &mut JointConstraintSet,
    anchor: Entity,
    platform: Entity,
) -> Result<JointId, PhysicsError> {
    let spring = JointConfig::spring(Vec3::ZERO, Vec3::new(0.0, 0.5, 0.0), 1.5, 180.0, 18.0);
    joints.add(anchor, platform, spring)
}

pub fn step_physics_and_joints(
    world: &mut World,
    dirty: &mut DirtySet,
    physics: &mut PhysicsWorld,
    joints: &JointConstraintSet,
    fixed_dt: f32,
) {
    physics.sync_from_ecs(world, dirty);
    joints.solve(physics, fixed_dt);
    let _events = physics.step(fixed_dt);
    physics.sync_to_ecs(world, dirty);
}
```

> **实体销毁清理**：每当销毁绑定了关节的实体时，务必同步调用 `joints.remove_for_entity(entity)`，避免悬挂约束占用求解预算。

---

## 4. 行为树 AI 与类型安全黑板

`unbound_engine::core` 提供纯确定性、支持 PIE 与时光机快照的 `Blackboard` + `BehaviorTreeBuilder<C>` + `BehaviorTreeRunner<C>`。

- **类型安全键（`BlackboardKey<T>`）**：编译期约束值类型（支持 `bool`、`i64`、`u64`、`f64`、`Vec2`、`Vec3`、`String`、`GameplayTag`），写入非有限浮点（`NaN`/`Inf`）会被显式拒绝，并在内部规整 `-0.0` → `+0.0`。
- **结构静态校验**：`BehaviorTreeBuilder::build(root)` 会在构建阶段拦截空子节点、环路（`CycleDetected`）、多父节点共享（`SharedNodeDetected`）与非法冷却时间。
- **可中断动作（`action_with_abort`）**：当高优先级 `Selector` 分支抢占或 `Guard` 条件失效时，正在 `Running` 的叶子节点会自动回调 `on_abort` 清理状态。

```rust
use unbound_engine::core::{
    BehaviorTreeBuilder, BehaviorTreeRunner, Blackboard, BlackboardKey, BtError, BtGuardContext,
    BtStatus, BtTickContext,
};

#[derive(Default)]
pub struct GuardAgentContext {
    pub dist_to_player: f64,
    pub attack_events_emitted: u32,
    pub patrol_steps: u32,
}

fn target_in_attack_range(ctx: &BtGuardContext<'_, GuardAgentContext>) -> bool {
    let range_key = BlackboardKey::<f64>::new("attack_range").expect("valid key");
    let range = ctx.blackboard.get(&range_key).ok().flatten().unwrap_or(2.5);
    ctx.user.dist_to_player <= range
}

fn act_melee_strike(ctx: &mut BtTickContext<'_, GuardAgentContext>) -> BtStatus {
    ctx.user.attack_events_emitted += 1;
    BtStatus::Success
}

fn act_patrol(ctx: &mut BtTickContext<'_, GuardAgentContext>) -> BtStatus {
    ctx.user.patrol_steps += 1;
    BtStatus::Running
}

fn abort_patrol(ctx: &mut BtTickContext<'_, GuardAgentContext>) {
    let key = BlackboardKey::<bool>::new("patrol_interrupted").expect("valid key");
    let _ = ctx.blackboard.set(&key, true);
}

pub fn build_guard_ai() -> Result<BehaviorTreeRunner<GuardAgentContext>, BtError> {
    let mut builder = BehaviorTreeBuilder::<GuardAgentContext>::new();

    // 分支 1：进入攻击范围则触发近战（带 1.2s 冷却）
    let in_range = builder.condition("in_attack_range", target_in_attack_range);
    let strike = builder.action("melee_strike", act_melee_strike);
    let strike_cd = builder.cooldown("strike_cooldown", strike, 1.2, false);
    let attack_seq = builder.sequence("attack_sequence", vec![in_range, strike_cd], false);

    // 分支 2：默认巡逻（被高优分支抢占时触发 abort_patrol）
    let patrol = builder.action_with_abort("patrol", act_patrol, abort_patrol);

    // 根节点：优先级选择器（memory = false 确保每 Tick 重新评估高优分支）
    let root = builder.selector("root_selector", vec![attack_seq, patrol], false);
    let tree = builder.build(root)?;

    let mut bb = Blackboard::new();
    let range_key = BlackboardKey::<f64>::new("attack_range").expect("valid key");
    bb.set(&range_key, 2.5).expect("finite f64");

    Ok(BehaviorTreeRunner::new(tree, bb))
}
```

每 Tick 调用 `runner.tick(fixed_dt as f64, &mut agent_ctx)?;` 即可推进 AI；其 `runner.state_hash()` 与 `tree.encode_snapshot_bytes()` / `bb.encode_snapshot_bytes()` 可直接纳入时光机关键帧。

---

## 5. 音频总线策略、混音快照与动态闪避

`unbound_engine::audio` 将声音划分为 4 条按优先级排序的总线（`AudioBus::Ui` > `PlayerCritical` > `WorldSfx` > `BgmAmbience`），内置复音上限、同 Cue 冷却、主总线压限（`-1.0 dBFS` 硬限幅）与纯 CPU 无头测试后端（`AudioService::headless()`）。

- **混音快照（`MixerSnapshotPreset` / `AudioBusSnapshot`）**：用于暂停菜单、战斗爆发、低血量耳鸣等全局混音平滑过渡。
- **动态闪避（`BusDuckingRule` / `BusDuckingPreset`）**：例如当 `PlayerCritical` 播放受击/弹反音效时，自动压低 `BgmAmbience` 与 `WorldSfx` 增益并在释放阶段平滑恢复。
- **零资产依赖原型发声**：使用 `AudioPlayRequest::procedural(cue_id, bus, SfxPatch::...)` 可在没有 `.wav`/`.ogg` 文件时直接用程序化合成器驱动原型音效。

```rust
use unbound_engine::audio::{
    AudioBus, AudioBusPolicy, AudioPlayRequest, AudioService, AudioServiceConfig,
    BusDuckingRule, Envelope, MixerSnapshotPreset, SfxPatch, SfxVoiceSpec, Waveform,
};

pub fn setup_audio_service(headless: bool) -> AudioService {
    let mut cfg = if headless {
        AudioServiceConfig::headless()
    } else {
        AudioServiceConfig::default()
    };

    // 收紧 WorldSfx 总线策略：最多 12 复音、同 Cue 40ms 冷却、轻微音高抖动避免机枪效应
    cfg = cfg.with_bus_policy(
        AudioBus::WorldSfx,
        AudioBusPolicy {
            max_polyphony: 12,
            cooldown_ms: 40,
            max_same_cue: 3,
            fade_out_ms: 15,
            pitch_jitter_ratio: 0.05,
            volume: 0.9,
        },
    );

    let mut audio = AudioService::new(cfg);

    // 注册标准混音快照预设与闪避预设
    audio.register_standard_mixer_presets();
    audio.register_standard_ducking_presets();

    // 自定义规则：弹反成功（cue 前缀 "parry."）时，将 BGM 压低至 0.35 并加低通滤波
    let parry_duck = BusDuckingRule::new(
        "parry_duck_bgm",
        AudioBus::PlayerCritical,
        AudioBus::BgmAmbience,
        0.35,
        0.02, // attack_secs
        0.18, // hold_secs
        0.35, // release_secs
    )
    .with_cue_prefix("parry.")
    .with_lowpass_hz(1_800.0);
    audio.register_ducking_rule(parry_duck);

    audio
}

pub fn trigger_parry_feedback(audio: &mut AudioService, sim_tick: u64) {
    let clang_patch = SfxPatch {
        name: "parry_perfect_clang",
        voices: vec![SfxVoiceSpec {
            waveform: Waveform::Triangle,
            start_freq_hz: 1_120.0,
            end_freq_hz: 840.0,
            delay_secs: 0.0,
            duration_secs: 0.16,
            gain: 0.75,
            envelope: Envelope::chime(0.005, 0.12),
        }],
    };
    let req = AudioPlayRequest::procedural(
        "parry.perfect_clang",
        AudioBus::PlayerCritical,
        clang_patch,
    );
    let _outcome = audio.play(req, sim_tick);
    audio.advance_sim_tick(sim_tick);
}

pub fn toggle_pause_mix(audio: &mut AudioService, paused: bool) {
    if paused {
        audio.activate_mixer_preset(MixerSnapshotPreset::Pause, 0.25);
    } else {
        audio.deactivate_mixer_preset(MixerSnapshotPreset::Pause, 0.20);
    }
}
```

> **无头与确定性说明**：`AudioService` 同样实现了 `PieParticipant` 与 `TimeMachineParticipant`，调用 `export_time_machine_bytes()` / `import_time_machine_bytes()` 可在时光机回溯时还原混音快照、闪避包络与冷却计数。

---

## 6. UI 本地化与语言偏好持久化

`unbound_engine::ui` 提供 `LocalizationTable` 与 `LocalePreference`（基于 `unbound_engine::i18n::Locale`），把缺失键、回退语言与缺失占位符全部转化为结构化诊断（`LocalizedResolution`），绝不静默输出空白或 Panic。

```rust
use std::path::Path;
use unbound_engine::i18n::Locale;
use unbound_engine::ui::{
    LocalePreference, LocalizationTable, load_locale_preference_from_path,
    save_locale_preference_to_path,
};

pub fn build_localization_table() -> LocalizationTable {
    let mut table = LocalizationTable::with_fallback_locale(Locale::EnUs);

    table.insert_batch(
        Locale::EnUs,
        [
            ("hud.combo_ready", "Combo Ready: {name} ({hits} hits)"),
            ("menu.save_slot", "Slot {slot} — {scene}"),
            ("menu.resume", "Resume Trial"),
        ],
    );

    table.insert_batch(
        Locale::ZhCn,
        [
            ("hud.combo_ready", "连招就绪：{name}（{hits} 段）"),
            ("menu.save_slot", "存档槽 {slot} — {scene}"),
            ("menu.resume", "继续试炼"),
        ],
    );

    // 启动期自检：列出中文表中相对英文基准缺失的词条，便于 CI 门禁拦截
    let missing_zh = table.missing_keys_for_locale(Locale::ZhCn);
    assert!(missing_zh.is_empty(), "中文词条缺失: {missing_zh:?}");

    table
}

pub fn render_combo_banner(
    table: &LocalizationTable,
    pref: LocalePreference,
    combo_name: &str,
    hits: usize,
) -> String {
    let hits_text = hits.to_string();
    let res = table.format_for_preference(
        pref,
        "hud.combo_ready",
        &[("name", combo_name), ("hits", hits_text.as_str())],
    );

    if let Some(diag) = res.diagnostic_summary() {
        eprintln!("[i18n-diagnostic] {diag}");
    }
    res.text
}

pub fn persist_user_locale(pref_path: &Path, pref: LocalePreference) -> std::io::Result<LocalePreference> {
    save_locale_preference_to_path(pref_path, pref)?;
    Ok(load_locale_preference_from_path(pref_path))
}
```

- 缺失键时返回 `LocalizationStatus::MissingKey` 与可见占位文本 `[[missing:<key>]]`，在测试阶段一眼暴露；
- 运行时切换语言可调用 `pref.next()` 循环切换或 `pref.apply_global()` 同步全局默认语言环境。

---

## 7. 存档槽位管理、自动存档轮转与坏档自愈

`unbound_engine::persist` 提供端到端的版本化存档工具链：

- **信封与校验（`SaveCodec<T>`）**：使用 `UBND` 固定头封装 `PayloadEncoding::Ron`（可读易 Diff）或 `PayloadEncoding::MsgPackNamed`（紧凑），并附带 `ChecksumKind::Blake3` 完整性摘要。
- **有向迁移链（`MigrationRegistry`）**：通过 `register_typed` 注册 `v1 → v2` 类型安全迁移函数，启动期用 `validate_migrations(1)` 确认 `1..=current` 连续无断链。
- **原子写入、双备份与自动轮转（`SaveSlotManager` + `AutosaveRing`）**：写入时先落临时文件并校验，再原子替换并维护主/备文件；遇到主档损坏时自动回退备份，并支持调用 `heal_slot_from_backup` 将坏档隔离进 `quarantine/` 目录、将健康备份晋升为主档。

```rust
use std::collections::BTreeMap;
use std::path::Path;
use serde::{Deserialize, Serialize};
use unbound_engine::persist::{
    AutosaveRing, ChecksumKind, PayloadEncoding, PersistResult, SaveCodec, SaveSlotManager,
    SlotPreview,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrototypeSaveV1 {
    pub scene_name: String,
    pub player_hp: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrototypeSaveV2 {
    pub scene_name: String,
    pub player_hp: i32,
    pub unlocked_combos: Vec<String>,
}

pub fn build_save_codec() -> PersistResult<SaveCodec<PrototypeSaveV2>> {
    let mut codec = SaveCodec::<PrototypeSaveV2>::new(
        2,
        PayloadEncoding::Ron,
        ChecksumKind::Blake3,
    );
    codec
        .migrations_mut()
        .register_typed::<PrototypeSaveV1, PrototypeSaveV2, _>(1, |v1| {
            Ok(PrototypeSaveV2 {
                scene_name: v1.scene_name,
                player_hp: v1.player_hp,
                unlocked_combos: vec!["triple_slash".to_owned()],
            })
        });
    codec.validate_migrations(1)?;
    Ok(codec)
}

pub fn save_and_rotate_demo(
    save_root: &Path,
    codec: &SaveCodec<PrototypeSaveV2>,
    state: &PrototypeSaveV2,
    playtime_ticks: u64,
) -> PersistResult<()> {
    let mut manager = SaveSlotManager::new(save_root)?;
    let _cleaned_temps = manager.cleanup_stale_temp_files()?;

    let mut tags = BTreeMap::new();
    tags.insert("scene".to_owned(), state.scene_name.clone());

    let preview = SlotPreview {
        label: "Forge Courtyard".to_owned(),
        playtime_ticks,
        saved_epoch_secs: 1_760_000_000,
        tags,
    };

    // 1. 手动槽位原子保存（写入 slot_01.ubnd 并维护备份）
    let _write_report = manager.save_slot("slot_01", codec, state, &preview)?;

    // 2. 自动存档环形轮转（最多保留 3 份 autosave_0001..0003）
    let mut ring = AutosaveRing::with_default_prefix(3)?;
    ring.sync_from_manager(&manager)?;
    let _rotation = ring.record_autosave(&mut manager, codec, state, &preview)?;

    // 3. 启动期全槽位体检 + 坏档自愈 + 事务性原地迁移
    let summary = manager.verify_all_slots()?;
    if !summary.all_primary_healthy() {
        for entry in &summary.entries {
            if matches!(entry.health, unbound_engine::persist::SlotHealth::RecoveredViaBackup { .. }) {
                let _heal = manager.heal_slot_from_backup(&entry.slot_name)?;
            }
        }
    }
    let _migration_report = manager.migrate_slot_transactional("slot_01", codec)?;

    // 4. 读取槽位（自动校验 BLAKE3 并在必要时回退备份）
    let _loaded = manager.load_slot("slot_01", codec)?;
    Ok(())
}
```

---

## 8. 时光机回溯接管与回放失步排障

当原型在某台机器或某个 PR 后出现「第 N 帧画面/物理位置不一致」时，按 **录制黄金回放 → 时光机回溯接管 → 二分失步定位 → 导出最小复现切片 → CLI 回归对比** 五步闭环排障。

### 8.1 录制与校验 6 层哈希 `.replay`

```rust
use unbound_engine::assembly::compute_layered_world_hash;
use unbound_engine::core::EngineApp;
use unbound_engine::input::{
    ActionSnapshot, InputError, ReplayFile, ReplayHeader, ReplayPlayer, ReplayRecorder,
};

pub fn record_golden_replay(
    app: &mut EngineApp,
    seed: u64,
    snapshots: &[ActionSnapshot],
    checkpoint_interval: u64,
) -> Result<ReplayFile, InputError> {
    let initial_hash = compute_layered_world_hash(app);
    let header = ReplayHeader::new_layered(seed, 1.0 / 60.0, initial_hash);
    let mut recorder = ReplayRecorder::new(header);

    let mut last_tick = 0;
    for snap in snapshots {
        recorder.record_tick(snap)?;
        app.step_fixed_ticks(1);
        last_tick = snap.tick;
        if snap.tick % checkpoint_interval == 0 {
            let layered = compute_layered_world_hash(app);
            recorder.record_layered_checkpoint(snap.tick, layered)?;
        }
    }

    let final_hash = compute_layered_world_hash(app);
    Ok(recorder.finish_layered(last_tick, final_hash))
}

pub fn verify_replay_determinism(
    replay: ReplayFile,
    actual_final: &unbound_engine::core::LayeredWorldHash,
) -> Result<(), InputError> {
    let player = ReplayPlayer::new(replay);
    player.verify_final_layered(actual_final)
}
```

### 8.2 时光机（`SnapshotTimeline`）：任意 Tick 跳转与分支接管试玩

`SnapshotTimeline` 在内存中按 `TimelineConfig` 管理关键帧、每 Tick 哈希和输入磁带，支持：
- `seek_to_tick(&mut driver, target_tick)`：定位 `target_tick` 之前最近的关键帧并快进重演到目标 Tick，同时逐帧核对 `LayeredWorldHash`；
- `branch_takeover(&mut driver, target_tick, new_branch_id)`：在指定 Tick 分叉出新时间线分支，让开发者或 AI Agent 接管输入探索“如果提前 2 帧弹反会怎样”；
- `diff_snapshot_timelines(&expected, &actual, DesyncSearchStrategy::Binary)`：二分比对两条时间线，直接输出结构化 `DesyncDiff`（支持 `format_human_report()` 与 `format_ai_structured_report()`）。

```rust
use unbound_engine::core::{
    DesyncSearchStrategy, EvictionPolicy, SnapshotTimeline, TimeMachineDriver, TimeMachineError,
    TimelineConfig, diff_snapshot_timelines,
};

pub fn create_prototype_timeline() -> Result<SnapshotTimeline, TimeMachineError> {
    let config = TimelineConfig::new(
        30,                    // 每 30 Tick 采样 1 次关键帧
        120,                   // 最多保留 120 个关键帧
        64 * 1024 * 1024,      // 内存上限 64 MiB
        EvictionPolicy::SparseMinGap {
            min_protected_recent: 16,
        },
        true,                  // 固定最早关键帧，保证从头重演可用
    );
    SnapshotTimeline::new(0, config)
}

pub fn seek_and_fork<D: TimeMachineDriver>(
    timeline: &SnapshotTimeline,
    driver: &mut D,
    target_tick: u64,
) -> Result<SnapshotTimeline, TimeMachineError> {
    let seek = timeline.seek_to_tick(driver, target_tick)?;
    assert_eq!(seek.target_tick, target_tick);

    // 从 target_tick 分叉出 branch_id = 1 的新时间线供接管试玩
    let takeover = timeline.branch_takeover(driver, target_tick, 1)?;
    Ok(takeover.branched_timeline)
}

pub fn compare_two_timelines(expected: &SnapshotTimeline, actual: &SnapshotTimeline) -> String {
    let diff = diff_snapshot_timelines(expected, actual, DesyncSearchStrategy::Binary);
    diff.format_human_report()
}
```

### 8.3 失步二分与最小复现切片（需启用 `dev-tools` / `editor` / `debug-overlay`）

当检测到两个运行结果在某检查点发生分叉，使用 `unbound_engine::inspector::ReplayBisector` 在 $O(\log N)$ 次重演内锁定首个失步 Tick，并导出可提交到 Issue/CI 的 `MinimalReproSlice`（默认包含失步前 60 Tick + 后 10 Tick）：

```rust
#[cfg(any(feature = "debug-overlay", feature = "editor"))]
pub fn bisect_and_export_repro(
    checkpoints: &[unbound_engine::inspector::ReplayCheckpoint],
    mut actual_at_tick: impl FnMut(u64) -> unbound_engine::core::LayeredWorldHash,
) -> Result<Option<String>, unbound_engine::inspector::InspectorError> {
    use unbound_engine::inspector::ReplayBisector;

    let report = ReplayBisector::bisect_against_checkpoints(checkpoints, &mut actual_at_tick)?;
    Ok(report.map(|r| r.to_markdown()))
}
```

### 8.4 `unbound-engine-hub` CLI 日常排障闭环命令

在终端或 CI 中无需编写额外 Rust 代码，直接使用 `unbound-engine-hub` 完成体检、回放检查与失步二分：

```bash
# 1. 工作区/工程启动前体检（检查工具链、资产规范与确定性配置）
cargo run -p unbound-engine-hub -- doctor --workspace --json

# 2. 检查单个 .replay 文件的头信息、检查点数量与 6 层哈希摘要
cargo run -p unbound-engine-hub -- replay-inspect crates/unbound-engine/fixtures/diorama_golden.replay --json

# 3. 二分比对基线回放与当前回放（精确定位首个失步 Tick 与首个失步子层）
cargo run -p unbound-engine-hub -- replay-diff expected.replay actual.replay --strategy binary --json

# 4. 实时操控运行中的引擎实例（需启用 live-ctl）
cargo run -p unbound-engine-hub -- ctl --addr 127.0.0.1:19876 --method status --json
```

---

## 9. 发版前自检清单（Prototype Readiness Checklist）

在把原型合入主干或打包发版前，依次跑完以下 4 项检查：

1. **确定性红线扫描**：确认仿真代码内零 `HashMap` / `HashSet` 非排序遍历、零 `std::time::Instant`、零 `rand::thread_rng()`；浮点输入已过滤 `NaN`/`Inf`。
2. **双运行逐比特校验**：以相同种子执行两次无头仿真，验证最终 `compute_layered_world_hash(&app)` 6 层 BLAKE3 逐比特一致。
3. **发布期 Feature 零泄漏**：执行 `cargo check --no-default-features`，确保默认发布构建不依赖 `unbound-engine-inspector`。
4. **文档与黄金回放门禁**：

```bash
python3 scripts/check_docs_links.py
python3 scripts/check_golden_replays.py --strict
```

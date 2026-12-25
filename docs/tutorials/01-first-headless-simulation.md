# 教程 01：从零构建纯 CPU 无头确定性仿真应用

本教程带你从零搭建一个不依赖窗口、GPU 与声卡的纯 CPU 无头仿真应用，完整走通 `EngineApp` 四阶段主循环、`FixedTimestepClock` 固定时间步、`World` 确定性 ECS、`LayeredWorldHash` 6 子层状态哈希，以及 `.replay` v2 录制与双跑逐比特一致校验。

> **教程导航与前置阅读**
> - 上一篇：无（本篇为系列第 1 篇；工作区总览请参阅 [开发者实战上手指南](../guides/getting-started.md)）
> - 下一篇：[教程 02：物理、导航与大群 AI 避障及 PIE 零残留回滚](./02-physics-nav-and-ai-crowd.md)
> - 规范与专题：[确定性与分层哈希规范](../architecture/determinism-and-hash-layers.md) · [确定性仿真、分层哈希与黄金回放指南](../guides/determinism-and-golden-replays.md) · [无头回放录制与分叉二分排查](../cookbook/headless-replay-bisect.md)

---

## 1. 学习目标与依赖准备

完成本教程后，你将掌握：

1. 使用 `EngineApp`、`FixedTimestepClock`（含 `SubstepConfig` 与 `TimeScale`）和 `Stage` 搭建严格确定性的四阶段主循环。
2. 在 `World` 中生成实体、以确定性实体顺序（`entities_sorted` / `QueryCache`）推进玩法状态，并通过 `DeterministicRng` 派生隔离随机流。
3. 使用 `compute_layered_world_hash` 与 `LayeredWorldHash` 对 6 个子系统层（`ecs`、`physics`、`nav`、`input`、`rng_clock`、`animation`）做实时摘要与差异归因。
4. 录制 `.replay` v2 文件，并通过双跑（Dual-Run）与 `ReplayPlayer` / `ReplayDivergenceTracker` 验证跨次运行逐比特一致。

在你的应用或测试 `Cargo.toml` 中，只需依赖 L3 聚合门面 `unbound-engine`（默认 `default = []`，不会编入调试/编辑器代码）：

```toml
[dependencies]
unbound-engine = { path = "../crates/unbound-engine" }
```

---

## 2. 理解 `FixedTimestepClock` 与 `EngineApp` 四阶段主循环

`unbound-engine-core` 将主循环严格划分为四个有序阶段（`Stage`）：

1. **`Stage::Init`**：首次推进前仅执行一次，适合初始化实体、索引或只读配置。
2. **`Stage::FixedUpdate`**：固定步长仿真阶段；**所有确定性玩法、物理、导航与随机推进必须落在此阶段**。
3. **`Stage::Update`**：每帧表现阶段，可消费未缩放时间 `ctx.time.unscaled_dt` 驱动暂停态 UI 或表现层插值。
4. **`Stage::RenderExtract`**：渲染提取阶段，消费归一化插值因子 `ctx.time.alpha` 输出只读渲染快照。

在底层，`EngineApp` 持有 `FixedTimestepClock`（内部委托 `FixedStepAccumulator`）：

- 默认步长 `DEFAULT_FIXED_DT = 1.0 / 60.0`（60 Hz），单帧最大未缩放钳制间隔 `DEFAULT_MAX_FRAME_DT = 0.1` 秒，单帧最大固定子步数 `DEFAULT_MAX_SUBSTEPS = 8`（防死亡螺旋）。
- 实时帧循环调用 `app.step_frame(delta_seconds)`，返回 `FrameReport { fixed_steps, alpha, tick, frame_count }`。
- 纯 CPU 无头测试与 CI 回放调用 `app.step_fixed_ticks(ticks)`，完全绕过墙钟波动，每步精确推进一次 `FixedUpdate -> Update -> RenderExtract` 并翻转双缓冲事件队列。

```rust
use unbound_engine::core::{FixedTimestepClock, SubstepConfig, TimeScale};

pub fn build_custom_clock() -> FixedTimestepClock {
    // 60Hz 固定步长，单帧最大钳制 0.1s，最多允许 6 个子步防止死亡螺旋
    let config = SubstepConfig::new(1.0 / 60.0, 0.1, 6).with_discard_excess(true);
    let mut clock = FixedTimestepClock::with_substep_config(config);

    // 默认 TimeScale::NORMAL (1.0)；支持慢动作或快进，NaN/负值会被清洗为 0.0
    clock.set_time_scale_typed(TimeScale::NORMAL);
    clock
}
```

---

## 3. 装配无头 `EngineApp` 并编写确定性 `World` 系统

应用层无需手动逐个挂载 9 个 L1 插件：直接调用 `assemble_headless_app(seed)`（或使用 `StandardEngineConfig::headless(seed)` 搭配 `assemble_standard_app` 按需裁剪 `include_render` / `include_ui` / `include_assets`），即可一次性挂载全套 L1 插件与纯内存 `NullAudioBackend`。

在 `Stage::FixedUpdate` 中操作 `World` 时，请遵守三条核心确定性纪律：

1. **禁止依赖未排序迭代**：使用 `ctx.world.entities_sorted()` 或内置 `QueryCache`（按 `Entity::to_bits()` 升序），严禁在仿真热路径遍历 `HashMap`/`HashSet`。
2. **统一从 `ctx.time.fixed_dt` 读取步长**：不要使用墙钟 `Instant::now()` 或裸 `frame_dt`。
3. **统一从 `DeterministicRng` 取随机数**：需要为不同子系统隔离随机流时调用 `rng.fork_stream(domain_tag)`。

```rust
use unbound_engine::core::{DeterministicRng, Stage, Transform, Vec3};
use unbound_engine::{
    DEFAULT_ENGINE_RNG_SEED, StandardEngineConfig, assemble_headless_app, assemble_standard_app,
};

/// 业务自定义组件：水平速度与巡逻半径。
#[derive(Debug, Clone, Copy)]
struct PatrolAgent {
    velocity: Vec3,
    bound: f32,
}

pub fn build_patrol_sim(seed: u64) -> unbound_engine::core::EngineApp {
    // 方式 A：一键无头装配（默认 60Hz、含全 L1 插件与 NullAudioBackend）
    let mut app = assemble_headless_app(seed);

    // 使用派生子流初始化 8 个巡逻实体，不污染主随机流
    let mut spawn_rng = app
        .resources()
        .get::<DeterministicRng>()
        .expect("headless app registers DeterministicRng")
        .fork_stream(0x0001_5041_5452_4F4C);

    for i in 0..8 {
        let angle = (i as f32) * std::f32::consts::FRAC_PI_4;
        let speed = spawn_rng.range_f32(1.5, 3.0);
        let start = Vec3::new(angle.cos() * 2.0, 0.0, angle.sin() * 2.0);
        let velocity = Vec3::new(-angle.sin() * speed, 0.0, angle.cos() * speed);
        app.world_mut()
            .spawn((Transform::from_translation(start), PatrolAgent { velocity, bound: 6.0 }));
    }

    // 注册固定步长确定性系统：按 order 升序执行
    app.add_system_with_order(Stage::FixedUpdate, 0, "patrol_step", |ctx| {
        let dt = ctx.time.fixed_dt;
        // 严格按 Entity::to_bits() 升序遍历，确保跨平台零顺序漂移
        let entities = ctx.world.entities_sorted();
        for entity in entities {
            let Ok(mut agent) = ctx.world.get_mut::<PatrolAgent>(entity) else {
                continue;
            };
            let Ok(mut tf) = ctx.world.get_mut::<Transform>(entity) else {
                continue;
            };
            tf.translation += agent.velocity * dt;
            if tf.translation.x.abs() > agent.bound {
                agent.velocity.x = -agent.velocity.x;
            }
            if tf.translation.z.abs() > agent.bound {
                agent.velocity.z = -agent.velocity.z;
            }
        }
    });

    app.initialize();
    app
}

pub fn build_server_trimmed_sim() -> unbound_engine::core::EngineApp {
    // 方式 B：纯服务端无头裁剪（关闭渲染与 UI 插件）
    let mut config = StandardEngineConfig::headless(DEFAULT_ENGINE_RNG_SEED);
    config.include_render = false;
    config.include_ui = false;
    let mut app = assemble_standard_app(config);
    app.initialize();
    app
}
```

---

## 4. 使用 `LayeredWorldHash` 校验 6 子层状态一致性

`unbound-engine` 不使用单一黑盒哈希，而是通过 `compute_layered_world_hash(&app)` 实时计算 6 个固定子层的 32 字节 `BLAKE3` 摘要，并按固定顺序汇总为 `world_hash`：

| 子层枚举 (`HashLayer`) | 字段名 | 涵盖状态 |
| :--- | :--- | :--- |
| `HashLayer::Ecs` | `ecs_hash` | 实体 ID、`Transform`、`PreviousTransform`、`GlobalTransform`、`EntityFlags`、层级 `Parent`/`Children`、`KccState` |
| `HashLayer::Physics` | `physics_hash` | `PhysicsWorld::state_hash()`（刚体、碰撞体与求解状态） |
| `HashLayer::Nav` | `nav_hash` | `NavRuntime`、`FlowFieldGrid`、`StaggeredScheduler` |
| `HashLayer::Input` | `input_hash` | `InputRuntime::input_layer_hash()` |
| `HashLayer::RngClock` | `rng_clock_hash` | `DeterministicRng` 与 `FixedTimestepClock` 全量状态 |
| `HashLayer::Animation` | `animation_hash` | 骨骼动画与补间状态摘要 |

若两份快照失配，可直接调用 `expected.diagnose(&actual)`（或 `expected.diff_layers(&actual)`）获得 `WorldHashDiagnostic`，在第一跳定位首个漂移子层 `first_divergent` 与 6-bit 掩码 `divergent_mask`：

```rust
use unbound_engine::compute_layered_world_hash;

pub fn assert_layered_hash_integrity(seed: u64, ticks: u32) {
    let mut app_a = build_patrol_sim(seed);
    let mut app_b = build_patrol_sim(seed);

    app_a.step_fixed_ticks(ticks);
    app_b.step_fixed_ticks(ticks);

    let hash_a = compute_layered_world_hash(&app_a);
    let hash_b = compute_layered_world_hash(&app_b);

    // 校验 world_hash 自身与 6 子层一致（防止未重算或篡改）
    assert!(hash_a.verify_world_hash());
    assert!(hash_b.verify_world_hash());

    // 逐层比对：完全一致时 diff_layers 为空
    let diffs = hash_a.diff_layers(&hash_b);
    assert!(diffs.is_empty(), "检测到子层失步: {diffs:?}");
    assert_eq!(hash_a.world_hash, hash_b.world_hash);
}
```

> 若你的业务拥有额外自定义组件（如上例的 `PatrolAgent`），可以通过 `Blake3Hasher` 自行将其纳入 `ecs_hash`，再调用 `compute_layered_world_hash_with_ecs(&app, custom_ecs_hash)`，保证业务组件与引擎 5 个子层一并受保护。

---

## 5. 录制 `.replay` v2 与双跑逐比特一致校验

将上述无头仿真接入 `unbound-engine-input` 的稀疏 v2 `.replay` 录制与回放链路，只需四个步骤：

1. 使用 `ReplayHeader::new_layered` 构造带初始 6 层哈希的 v2 头信息（魔数 `UBRPLY01`，版本 `REPLAY_FORMAT_VERSION_V2 = 2`）。
2. 每 tick 推进 `app.step_fixed_ticks(1)` 后，从 `InputRuntime` 读取 `current_snapshot` 写入 `ReplayRecorder::record_tick`，并每隔 `checkpoint_interval` tick 写入 `record_layered_checkpoint`。
3. 调用 `recorder.finish_layered(total_ticks, final_hash)` 得到 `ReplayFile`，再通过 `replay.to_bytes()` 序列化为字节流。
4. 在第二轮独立无头实例中用 `ReplayFile::from_bytes` 解码，结合 `ReplayPlayer::divergence_tracker()` 流式校验每个检查点，并在末 tick 调用 `player.verify_final_layered(&final_hash)` 完成端到端逐比特闭环。

```rust
use unbound_engine::input::replay::{
    DivergenceBracket, ReplayFile, ReplayHeader, ReplayPlayer, ReplayRecorder,
};
use unbound_engine::input::{ActionSnapshot, InputRuntime, InputSourceKind};
use unbound_engine::{DEFAULT_ENGINE_RNG_SEED, compute_layered_world_hash};

/// 第一跑：无头录制携带 6 层哈希检查点的 .replay v2 字节流。
pub fn record_patrol_replay(total_ticks: u64, checkpoint_interval: u64) -> Vec<u8> {
    let mut app = build_patrol_sim(DEFAULT_ENGINE_RNG_SEED);
    let initial_hash = compute_layered_world_hash(&app);

    let header = ReplayHeader::new_layered(
        DEFAULT_ENGINE_RNG_SEED,
        env!("CARGO_PKG_VERSION"),
        "tutorial_01_patrol",
        60,
        initial_hash,
        checkpoint_interval,
    );
    let mut recorder = ReplayRecorder::new(header);

    for tick in 1..=total_ticks {
        app.step_fixed_ticks(1);

        let snapshot = app
            .resources()
            .get::<InputRuntime>()
            .map(|rt| rt.current_snapshot.clone())
            .unwrap_or_else(|| ActionSnapshot::new(tick, InputSourceKind::KeyboardMouse));
        recorder
            .record_tick(&snapshot)
            .expect("tick must be strictly monotonic");

        if checkpoint_interval > 0 && tick % checkpoint_interval == 0 {
            let layered = compute_layered_world_hash(&app);
            recorder
                .record_layered_checkpoint(tick, layered)
                .expect("valid layered hash");
        }
    }

    let final_hash = compute_layered_world_hash(&app);
    let replay = recorder
        .finish_layered(total_ticks, final_hash)
        .expect("finish v2 replay");
    replay.to_bytes()
}

/// 第二跑：从字节流重建独立无头实例，逐检查点 + 末帧验证逐比特一致。
pub fn verify_patrol_replay(replay_bytes: &[u8]) -> Result<(), DivergenceBracket> {
    let replay = ReplayFile::from_bytes(replay_bytes).expect("valid .replay v2 bytes");
    let seed = replay.header.seed;
    let final_tick = replay.final_tick;

    let player = ReplayPlayer::new(replay);
    let mut tracker = player.divergence_tracker().expect("valid checkpoints");

    let mut app = build_patrol_sim(seed);
    for tick in 1..=final_tick {
        app.step_fixed_ticks(1);

        let actual = compute_layered_world_hash(&app);
        if let Some(bracket) = tracker
            .observe_layered(tick, actual)
            .expect("valid layered hash")
        {
            return Err(bracket.clone());
        }
    }

    let final_hash = compute_layered_world_hash(&app);
    player
        .verify_final_layered(&final_hash)
        .expect("final 6-layer hash must match bit-for-bit");
    Ok(())
}
```

---

## 6. 使用 `unbound-engine-hub` 离线检查与对比 `.replay`

落盘后的 `.replay` 文件可直接交由开发者 CLI `unbound-engine-hub` 离线检视或做双文件分叉比对（详见 [Hub CLI 参考](../reference/hub-cli-reference.md)）：

```bash
# 查看 .replay 文件头、帧数、检查点列表与最终 6 层哈希（支持 --json 供 CI 解析）
unbound-engine-hub replay-inspect target/patrol_golden.replay --json

# 对比两份 .replay 文件或哈希日志，若发生分叉将以退出码 8 输出首个失步 Tick 与子层差异
unbound-engine-hub replay-diff target/patrol_golden.replay target/patrol_actual.replay --json
```

---

## 7. 常见排查与下一步

| 现象 | 常见根因 | 排查方向 |
| :--- | :--- | :--- |
| 双跑 `rng_clock_hash` 一致，但 `ecs_hash` 失步 | 在 `FixedUpdate` 中遍历了 `HashMap`/`HashSet`，或依赖了未排序的 `hecs` 裸迭代 | 改用 `ctx.world.entities_sorted()`、`BTreeMap` 或内置 `QueryCache` |
| `record_layered_checkpoint` 返回 `InvalidLayeredWorldHash` | 手动修改了 `LayeredWorldHash` 的某个子层字段却未重算 `world_hash` | 始终通过 `LayeredWorldHash::from_layers` 或 `compute_layered_world_hash` 构造 |
| `step_frame` 在高延迟帧出现仿真卡顿 | 未合理限制 `max_frame_dt` 或 `max_substeps` | 使用 `SubstepConfig::new(1.0 / 60.0, 0.1, 8).with_discard_excess(true)` |

完成基础无头确定性闭环后，继续前往 [教程 02：物理、导航与大群 AI 避障及 PIE 零残留回滚](./02-physics-nav-and-ai-crowd.md)，将 3D 物理角色控制、全整数流场大群寻路与同进程 PIE 安全回滚接入同一套无头主循环。

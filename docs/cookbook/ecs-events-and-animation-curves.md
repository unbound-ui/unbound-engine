# Cookbook：ECS 双缓冲事件总线、调度诊断与确定性动画曲线实战

> 本手册基于仓库当前源码（`crates/unbound-engine-core/src/{events,app}.rs`、`crates/unbound-engine-animation/src/{event_track,curve}.rs`），演示如何在纯 CPU 确定性仿真中组合使用 **双缓冲 `EventQueue` / `EventReaderCursor` 多消费者游标与背压策略**、**`EngineApp` 调度图诊断**、**`AnimationEventTrack` 跨循环事件触发**、**`AnimationCurve` 标量/向量采样** 以及 **`PieParticipant` 编辑态快照回滚**。
>
> 相关底层契约请参阅 [PIE 生命周期与四阶段确定性调度规范](../architecture/pie-lifecycle-and-tick-order.md)、[自定义 `PieParticipant` 接入实战](./custom-pie-participant.md) 与 [音频总线与骨骼动画指南](../guides/audio-and-animation.md)。

---

## 1. 双缓冲 `EventQueue` / `EventReaderCursor` 多消费者与背压模式

`unbound_engine_core::events` 提供零 `HashMap` 的双缓冲类型化事件队列 `EventBus<T>`（语义别名 `EventQueue<T>`）与统一注册表 `EventRegistry`：

- **写入与翻转**：生产者通过 `push` / `send` / `extend` 写入 `current` 缓冲区；每帧末由 `EngineApp::step_frame` / `step_fixed_ticks` 自动调用 `EventRegistry::swap_all()`（单通道手动调用 `swap_buffers()` 或别名 `update()`），清空旧 `previous` 并将 `current` 翻转为新的 `previous`。
- **单调确定性序列号**：每条被接受的事件按写入顺序获得严格递增的 `u64` 序列号（`next_sequence()`），不同阶段的消费者（例如 `FixedUpdate` 中的伤害结算与 `RenderExtract` 中的浮字/音效提取）可各自持有独立的 `EventReaderCursor<T>`，互不干扰且零分配迭代（`EventCursorIter` / `EventCursorSeqIter`）。
- **三种溢出策略（`EventOverflowPolicy`）**：

| 策略 | 构造快捷方法 | 满载行为 | 适用场景 |
| :--- | :--- | :--- | :--- |
| `EventOverflowPolicy::Unbounded` | `EventQueue::new()` | 不截断丢弃（`with_capacity_limit` 仅作有界预分配提示，上限 `1024`） | 关键业务事件（关卡结算、任务状态变更） |
| `EventOverflowPolicy::DropOldest` | `EventQueue::with_ring_capacity(cap)` | 摊还 `O(1)` 环形头指针推进，丢弃当前缓冲区最旧条目并保留最新 `cap` 条 | 高频瞬态流（弹道命中、脚步粒子、调试遥测） |
| `EventOverflowPolicy::DropNewest` | `EventQueue::with_backpressure_capacity(cap)` | 拒绝新写入，保留最早到达的 `cap` 条并计入丢弃遥测 | 严格限流通道（每帧最多处理固定配额的 AI 寻路请求） |

### 1.1 多消费者独立游标与漏读追踪

```rust
use unbound_engine::core::{
    EventOverflowPolicy, EventQueue, EventReaderCursor, EventRegistry,
};

#[derive(Debug, Clone, PartialEq, Eq)]
struct DamageEvent {
    target_id: u64,
    amount: u32,
}

pub fn multi_consumer_and_backpressure_demo() {
    // 1. 环形有界队列：单帧最多保留最新 3 条，超出部分计入 dropped_current / dropped_total
    let mut queue: EventQueue<DamageEvent> = EventQueue::with_ring_capacity(3);
    let mut combat_cursor = queue.cursor();            // 从序列号 0 开始追赶
    let mut late_cursor = EventReaderCursor::new();    // 模拟晚一帧/多帧读取的慢消费者

    queue.extend([
        DamageEvent { target_id: 1, amount: 10 },
        DamageEvent { target_id: 2, amount: 20 },
        DamageEvent { target_id: 3, amount: 30 },
        DamageEvent { target_id: 4, amount: 40 },
    ]);

    // 环形缓冲保留最新 3 条（target 2, 3, 4），遥测精确记录丢弃 1 条
    let telemetry = queue.telemetry();
    assert_eq!(telemetry.pushed_total, 4);
    assert_eq!(telemetry.accepted_total, 4);
    assert_eq!(telemetry.dropped_current, 1);
    assert_eq!(telemetry.peak_buffered, 3);
    assert_eq!(telemetry.policy, EventOverflowPolicy::DropOldest);

    // 实时消费者带序列号读取：序列号 0 已被环形淘汰，missed_count() 自动记为 1
    let seq_items: Vec<(u64, u64)> = combat_cursor
        .read_with_sequence(&queue)
        .map(|(seq, ev)| (seq, ev.target_id))
        .collect();
    assert_eq!(seq_items, vec![(1, 2), (2, 3), (3, 4)]);
    assert_eq!(combat_cursor.missed_count(), 1);
    assert_eq!(combat_cursor.read_total(), 3);
    assert!(combat_cursor.is_empty(&queue));

    // 帧切换翻转：current -> previous，dropped_current 滚动至 dropped_previous
    queue.swap_buffers();
    assert_eq!(queue.telemetry().dropped_current, 0);
    assert_eq!(queue.telemetry().dropped_previous, 1);

    // 新加入的监听者可使用 cursor_at_tail() 仅订阅后续新事件
    let mut tail_cursor = queue.cursor_at_tail();
    queue.send(DamageEvent { target_id: 5, amount: 50 });
    assert_eq!(tail_cursor.len(&queue), 1);

    // 晚一帧的消费者仍能完整跨区读取 previous + current（共 4 条）
    let late_ids: Vec<u64> = late_cursor.read(&queue).map(|e| e.target_id).collect();
    assert_eq!(late_ids, vec![2, 3, 4, 5]);
    assert_eq!(late_cursor.missed_count(), 1);

    // 2. 通过 EventRegistry 按类型托管通道与动态策略
    let mut registry = EventRegistry::new();
    registry.register_with_policy::<DamageEvent>(Some(64), EventOverflowPolicy::DropNewest);
    registry.send(DamageEvent { target_id: 9, amount: 99 });

    let mut reg_cursor = EventReaderCursor::<DamageEvent>::new();
    let drained: Vec<u32> = reg_cursor
        .read_from_registry(&registry)
        .map(|ev| ev.amount)
        .collect();
    assert_eq!(drained, vec![99]);
}
```

> **工程建议**：
> - 若需在 `FixedUpdate` 内动态收紧通道容量，可调用 `EventBus::set_overflow_policy(max_capacity, policy)`；超额条目会按策略立即确定性裁剪并计入 `dropped_current` / `dropped_total`。
> - 确定性回放或双跑校验需要对比事件通道全量载荷时，使用 `EventBus::state_hash_with(|hasher, item| ...)` 或 `EventRegistry::state_hash_of::<T, _>(...)`；仅需比对元数据与背压计数时，使用 `telemetry_hash()`。

---

## 2. `EngineApp` 调度图诊断与 Panic 安全回写

`EngineApp` 在 `Stage::ALL`（`Init` → `FixedUpdate` → `Update` → `RenderExtract`）四阶段内，按 `(order, sequence)` 严格升序执行系统（同优先级按注册先后确定性打破平局）。为防止插件装配阶段出现漏注阶段、重复注册同名系统或运行期拓扑漂移，`EngineApp` 提供只读诊断快照 `ScheduleDiagnostics` 与调度指纹 `schedule_hash()`：

- `schedule_diagnostics()` 返回 `ScheduleDiagnostics`：
  - `total_systems: usize`：全部四阶段已注册系统总数；
  - `empty_stages: Vec<Stage>`：未注册任何系统的阶段列表（可用 `is_stage_empty(stage)` 判定）；
  - `duplicate_names_in_stage: Vec<DuplicateSystemDiagnostic>`：同阶段出现 `count >= 2` 的重复系统名明细（可用 `has_duplicates()` 快速断言）；
  - `systems_by_stage: BTreeMap<Stage, Vec<SystemDescriptor>>`：按实际执行顺序排列的 `(stage, order, sequence, name)` 元数据表（可通过 `stage_system_names(stage)` 提取名称序列）。
- `schedule_hash() -> [u8; 32]`：对四阶段名称、系统数量与每项 `(order, sequence, name)` 计算 `BLAKE3` 指纹，适合在集成测试中锁定插件装配顺序回归。
- **mid-PIE Panic 调度表保护**：`EngineApp::run_stage` 内部通过 RAII `StageRestoreGuard` 托管当前阶段的 `Vec<RegisteredSystem>`，即便某系统在 `FixedUpdate` 内发生 `panic!`，栈展开时也会把阶段系统原样归还至调度表，避免系统丢失。

```rust
use unbound_engine::core::{EngineApp, EventOverflowPolicy, Stage};

#[derive(Debug, Clone)]
struct HitEvent(u32);

pub fn verify_app_schedule_and_event_policies() {
    let mut app = EngineApp::new();
    app.register_event_with_policy::<HitEvent>(Some(128), EventOverflowPolicy::DropOldest)
        .add_system_with_order(Stage::Init, -10, "boot_scene", |_ctx| {})
        .add_system_with_order(Stage::FixedUpdate, -100, "input_ingest", |_ctx| {})
        .add_system_with_order(Stage::FixedUpdate, 0, "combat_sim", |ctx| {
            ctx.events.send(HitEvent(ctx.time.tick as u32));
        })
        .add_system_with_order(Stage::Update, 0, "vfx_extract", |_ctx| {})
        .add_system_with_order(Stage::RenderExtract, 100, "submit_frame", |_ctx| {});

    let diag = app.schedule_diagnostics();
    assert_eq!(diag.total_systems, 5);
    assert!(diag.empty_stages.is_empty(), "存在空调度阶段: {:?}", diag.empty_stages);
    assert!(
        !diag.has_duplicates(),
        "检测到同阶段重复系统名: {:?}",
        diag.duplicate_names_in_stage
    );
    assert_eq!(
        diag.stage_system_names(Stage::FixedUpdate),
        vec!["input_ingest", "combat_sim"]
    );

    // 调度拓扑指纹可用于双跑或插件装配回归断言
    let topo_hash = app.schedule_hash();
    assert_ne!(topo_hash, [0_u8; 32]);

    // 无头推进 3 个固定步，每步末自动执行 events.swap_all()
    app.step_fixed_ticks(3);
    assert_eq!(app.tick(), 3);
}
```

---

## 3. `AnimationEventTrack` 跨循环事件触发与 `AnimationCurve` 采样

`unbound_engine_animation` 提供两套零外部非确定性依赖、全链路清洗 `NaN`/`±Inf`/`-0.0`（零 panic）的确定性动画原语：

### 3.1 `AnimationEventTrack` 与 `EventTriggerCursor`

- **全序规范化**：`AnimationEventTrack::add_event` / `push` / `extend_events` 会将时间戳清洗为非负有限 `f32`（`duration > 0.0` 时钳制至 `[0.0, duration]`），同时间戳桶内按插入顺序递增分配 `registration_order`，并按 `(timestamp_bits, registration_order)` 全序排序。乱序注册不同时间戳事件会产生逐比特一致的 `blake3_hash()`。
- **跨循环与正反向触发**：`EventTriggerCursor::advance(&track, delta_seconds)` 支持正向（`delta > 0.0`）、反向（`delta < 0.0`）与零步长/非有限输入安全空返：
  - 循环模式（`EventTriggerCursor::new(true)` 或 `set_looping(true)`）下，单步跨越多个周期时会按 `f64` 累加精确计算回绕圈数（单步安全上限 `10_000` 圈），每圈按全闭区间 `[0.0, duration]` 顺序触发，并累计 `wrap_count()` 与 `total_triggered_count()`；
  - 恰好落在新周期起点 `0.0` 时不会提前误触发下一圈的 `t == 0.0` 事件，而是通过内部 `start_boundary_pending` 留待下一步进入新圈时精确触发；
  - `seek(&track, target_time)` 随机跳转且不触发途经事件，清空 `last_fired()` 缓冲并同步更新起/终点边界标记。

```rust
use unbound_engine::animation::{AnimationEvent, AnimationEventTrack, EventTriggerCursor};

pub fn animation_event_track_loop_demo() {
    let mut track = AnimationEventTrack::new(1.0);
    // 即使乱序注册不同时间戳事件，内部也会按 (timestamp_bits, registration_order) 全序排序
    track
        .add_event(AnimationEvent::new(0.75, "footstep_r").with_payload("stone"))
        .push(0.0, "cycle_start")
        .push(0.25, "footstep_l")
        .push(0.25, "dust_puff"); // 同时间戳按 registration_order 保持先后顺序

    let mut cursor = EventTriggerCursor::new(true);

    // 单步正向跨越 2.3 圈：第 1 圈完整 + 第 2 圈完整 + 第 3 圈 [0.0, 0.3]
    let fired = cursor.advance(&track, 2.3);
    assert_eq!(cursor.wrap_count(), 2);
    assert_eq!(cursor.total_triggered_count(), fired.len() as u64);
    assert!((cursor.current_time() - 0.3).abs() < 1e-5);
    assert_eq!(fired[0].name, "cycle_start");
    assert_eq!(fired[1].name, "footstep_l");
    assert_eq!(fired[2].name, "dust_puff");

    // 反向播放 0.4 秒：从 0.3 倒退穿过 0.0 折返至 0.9，按时间戳降序触发
    let rev_fired = cursor.advance(&track, -0.4);
    assert_eq!(cursor.wrap_count(), 3);
    assert!(!rev_fired.is_empty());

    // 随机 seek 不触发途经事件，并清空 last_fired()
    cursor.seek(&track, 0.5);
    assert!(cursor.last_fired().is_empty());
}
```

### 3.2 `AnimationCurve<T>` 标量/向量采样

`AnimationCurve<T: CurveValue>` 原生支持 `f32`（`ScalarCurve`）、`Vec2`（`Vec2Curve`）、`Vec3`（`Vec3Curve`）与 `Vec4`（`Vec4Curve`）：

- **插入与去重**：`from_keyframes` / `insert_keyframe` / `extend_keyframes` 按 `f32::total_cmp` 维护严格升序；重时间戳插入执行稳定覆盖去重（后插入覆盖先插入）。
- **插值模式（`CurveInterpolation`）**：`Step`（区段保持左关键帧值）、`Linear`（线性插值）、`CubicHermite`（三次埃尔米特样条，入/出切线严格乘以区段时长 `dt`）。
- **前后独立外推（`CurveExtrapolation`）**：通过 `with_pre_extrapolation`、`with_post_extrapolation` 或 `with_extrapolation(pre, post)` 分别配置 `Clamp`、`Loop` 或 `PingPong`。
- **异常防御与哈希**：空曲线 `sample()` 返回 `T::zero()`；非有限时间/值/切线与 `-0.0` 全部清洗为 `+0.0`；`state_hash()` 返回确定性 32 字节 `BLAKE3` 摘要。

```rust
use unbound_engine::animation::{
    AnimationCurve, CurveExtrapolation, CurveInterpolation, Keyframe, ScalarCurve, Vec3Curve,
};
use unbound_engine::core::Vec3;

pub fn animation_curve_sampling_demo() {
    // 1. 标量曲线：混合 CubicHermite 与 Linear，支持前后独立外推
    let recoil_curve: ScalarCurve = AnimationCurve::from_keyframes([
        Keyframe::cubic_hermite(0.0, 0.0, 0.0, 4.0),
        Keyframe::linear(0.5, 1.0),
        Keyframe::step(1.0, 0.0),
    ])
    .with_extrapolation(CurveExtrapolation::Clamp, CurveExtrapolation::PingPong);

    assert_eq!(recoil_curve.time_range(), Some((0.0, 1.0)));
    assert_eq!(recoil_curve.duration(), 1.0);
    let peak = recoil_curve.sample(0.5);
    let mirrored = recoil_curve.sample(1.5); // PingPong 映射回 0.5
    assert!((peak - 1.0).abs() < 1e-5);
    assert!((mirrored - 1.0).abs() < 1e-5);
    assert!(recoil_curve.sample(f32::NAN).is_finite());

    // 2. 向量曲线：乱序插入与重时间戳覆盖
    let mut camera_offset = Vec3Curve::new()
        .with_pre_extrapolation(CurveExtrapolation::Clamp)
        .with_post_extrapolation(CurveExtrapolation::Loop);
    camera_offset
        .insert_keyframe(Keyframe::linear(1.0, Vec3::new(0.0, 2.0, 0.0)))
        .insert_keyframe(Keyframe::linear(0.0, Vec3::ZERO))
        // 同时间戳 1.0 稳定覆盖为新值与新插值模式
        .insert_keyframe(
            Keyframe::new(1.0, Vec3::new(0.0, 4.0, 0.0))
                .with_interpolation(CurveInterpolation::Linear),
        );

    let mid = camera_offset.sample(0.5);
    assert!((mid - Vec3::new(0.0, 2.0, 0.0)).length() < 1e-5);
    assert_ne!(camera_offset.state_hash(), [0_u8; 32]);
}
```

---

## 4. `PieParticipant` 编辑态快照与回滚实战

上述四大运行态载体均已原生实现 `unbound_engine_core::PieParticipant`，退出 PIE 后必须保证 `state_hash()` 与进 PIE 前逐字节一致：

| 类型 | `participant_name()` | `capture_pie_snapshot()` 捕获项 | `reset_pie_state()` + `restore_pie_snapshot()` 保证 |
| :--- | :--- | :--- | :--- |
| `EventBus<T>` / `EventQueue<T>` | `"core_event_bus"` | `max_capacity`、`policy`、`next_sequence`、`swap_count` 与全部遥测计数 | 清空双缓冲与遥测，恢复编辑态容量策略与序列基线 |
| `EventRegistry` | `"core_events"` | 已注册 `TypeId` 通道集合及其策略/遥测快照 | 裁剪试玩期临时注册的新通道，恢复既有通道策略与零缓冲态 |
| `AnimationEventTrack` | `"animation_event_track"` | `duration_bits` 与规范化 `events` 列表 | 清理试玩期临时注入的动画事件并还原原始轨道 |
| `EventTriggerCursor` | `"animation_event_trigger_cursor"` | `current_time_bits`、`looping`、边界标记、`total_triggered_count`、`wrap_count`、`last_fired` | 清零瞬态触发缓冲与计数，精确还原进 PIE 前的游标相位 |

> **关键细节**：`EventReaderCursor<T>` 是轻量 `Copy` 游标结构体（未实现 `PieParticipant`），在 PIE 退出或回放重启时，务必同步调用 `cursor.reset()`；若事件通道托管在 `EngineApp` 内，退出 PIE 时还应调用 `app.reset_pie_transient_state()` 一并清零 `EventRegistry`、`DirtySet` 与 ECS 查询缓存/生命周期日志。

```rust
use unbound_engine::animation::{AnimationEventTrack, EventTriggerCursor};
use unbound_engine::core::{EventOverflowPolicy, EventReaderCursor, EventRegistry, PieParticipant};

pub fn pie_roundtrip_events_and_animation_demo() {
    let mut events = EventRegistry::new();
    events.register_with_policy::<u32>(Some(4), EventOverflowPolicy::DropOldest);
    let mut consumer_cursor = EventReaderCursor::<u32>::new();

    let mut track = AnimationEventTrack::new(1.0);
    track.push(0.25, "swing_start").push(0.75, "hit_frame");
    let mut anim_cursor = EventTriggerCursor::new(true);
    anim_cursor.seek(&track, 0.25);

    // 1. 进入 PIE 前记录基线哈希并捕获快照
    let pre_hashes = (events.state_hash(), track.state_hash(), anim_cursor.state_hash());
    let mut participants: [&mut dyn PieParticipant; 3] =
        [&mut events, &mut track, &mut anim_cursor];
    for p in &mut participants {
        p.capture_pie_snapshot();
    }

    // 2. 模拟试玩期写入：触发背压、临时新增通道、修改轨道并跨圈推进游标
    events.bus_mut::<u32>().extend(0..12);
    events.swap_all();
    let _ = consumer_cursor.read_from_registry(&events).count();
    events.send("transient_debug_event");
    track.push(0.5, "transient_event");
    let _ = anim_cursor.advance(&track, 2.5);

    // 3. 退出 PIE：按 reset -> restore 顺序回滚，并复位轻量 EventReaderCursor
    let mut participants: [&mut dyn PieParticipant; 3] =
        [&mut events, &mut track, &mut anim_cursor];
    for p in &mut participants {
        p.reset_pie_state();
        p.restore_pie_snapshot();
    }
    consumer_cursor.reset();

    // 4. 零残留验证：所有参与者哈希逐字节回归编辑态基线，临时通道被裁剪
    assert_eq!(
        (events.state_hash(), track.state_hash(), anim_cursor.state_hash()),
        pre_hashes
    );
    assert!(events.bus::<&str>().is_none());
    assert_eq!(consumer_cursor.next_sequence(), 0);
    assert_eq!(consumer_cursor.missed_count(), 0);
}
```

若在 CI 或本地测试中遇到 `PieExitReport.leaked_participants` 报错或哈希漂移，请继续参阅 [CI、确定性审计与故障排查指南](../guides/troubleshooting-ci-and-determinism.md)。

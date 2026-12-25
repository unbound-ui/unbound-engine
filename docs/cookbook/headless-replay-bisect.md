# Cookbook：无头回放录制与 `O(log N)` 分叉二分排查

> 本手册给出完整的端到端工作流：使用纯 CPU 无头引擎录制 `.replay` v2 黄金文件，通过 `ReplayDivergenceTracker` 在重演中捕获分叉，并利用 `ReplayBisector` 在 `O(log N)` 次探针内锁定首个失步精确 tick（`T*`）与根因子系统，最终导出带输入窗口和 Top-5 实体差异的结构化 `DivergenceReport`。
> 规范背景请参阅 [确定性与分层哈希规范](../architecture/determinism-and-hash-layers.md)。

---

## 第 1 步：无头录制携带 6 层哈希的 `.replay` v2 黄金文件

通过 `assemble_headless_app` 启动纯 CPU 引擎，每 tick 从 `InputRuntime` 取得 `ActionSnapshot` 传入 `ReplayRecorder::record_tick`，并周期性写入 6 层 `LayeredWorldHash` 检查点：

```rust
use unbound_engine::input::replay::{ReplayFile, ReplayHeader, ReplayRecorder};
use unbound_engine::input::{ActionSnapshot, InputRuntime};
use unbound_engine::{
    DEFAULT_ENGINE_RNG_SEED, assemble_headless_app, compute_layered_world_hash,
};

pub fn record_golden_replay(total_ticks: u64, checkpoint_interval: u64) -> Vec<u8> {
    let mut app = assemble_headless_app(DEFAULT_ENGINE_RNG_SEED);
    let initial_hash = compute_layered_world_hash(&app);

    let header = ReplayHeader::new_layered(
        DEFAULT_ENGINE_RNG_SEED,
        env!("CARGO_PKG_VERSION"),
        "arena_01",
        60,
        checkpoint_interval,
        initial_hash,
    );
    let mut recorder = ReplayRecorder::new(header);

    for tick in 1..=total_ticks {
        // 1. 推进 1 个固定步长（纯确定性，无墙钟波动）
        app.step_fixed_ticks(1);

        // 2. 记录本 tick 的增量输入快照（ActionSnapshot）
        let snapshot: ActionSnapshot = app
            .resources()
            .get::<InputRuntime>()
            .map(|rt| rt.last_snapshot().clone())
            .unwrap_or_else(|| ActionSnapshot::empty(tick));
        recorder
            .record_tick(&snapshot)
            .expect("tick must be strictly monotonic");

        // 3. 周期性写入 6 层 LayeredWorldHash 检查点
        if tick % checkpoint_interval == 0 {
            let layered = compute_layered_world_hash(&app);
            recorder
                .record_layered_checkpoint(tick, layered)
                .expect("valid layered hash");
        }
    }

    let final_hash = compute_layered_world_hash(&app);
    let replay: ReplayFile = recorder
        .finish_layered(total_ticks, final_hash)
        .expect("finish v2 replay");
    replay.to_bytes().expect("replay v2 serialization should succeed")
}
```

---

## 第 2 步：加载回放并使用 `ReplayDivergenceTracker` 流式校验

在 CI 回归测试中，先反序列化 `.replay` 文件（内置魔数 `UBRPLY01` 与 FNV-1a 完整性校验），构造 `ReplayPlayer::new(replay)` 与 `player.divergence_tracker()`，逐 tick 重演并调用 `observe_layered(tick, actual)`：

```rust
use unbound_engine::input::replay::{DivergenceBracket, ReplayFile, ReplayPlayer};
use unbound_engine::{assemble_headless_app, compute_layered_world_hash};

pub fn verify_replay_streaming(replay_bytes: &[u8]) -> Result<(), DivergenceBracket> {
    let replay = ReplayFile::from_bytes(replay_bytes).expect("decode replay");
    let seed = replay.header.seed;
    let final_tick = replay.final_tick;

    let player = ReplayPlayer::new(replay);
    let mut tracker = player.divergence_tracker().expect("valid checkpoints");

    let mut app = assemble_headless_app(seed);
    for tick in 1..=final_tick {
        app.step_fixed_ticks(1);

        let actual = compute_layered_world_hash(&app);
        if let Some(bracket) = tracker
            .observe_layered(tick, actual)
            .expect("valid layered hash")
        {
            // 一旦检查点失配，立刻锁定 [last_matched_tick, first_divergent_tick] 区间
            return Err(bracket.clone());
        }
    }
    Ok(())
}
```

> 若只需在单个检查点上做即时断言，也可以直接调用 `player.verify_layered_checkpoint(tick, &actual)`，失配时返回 `InputError::LayeredCheckpointMismatch`（包含 `divergent_layers`）。

---

## 第 3 步：`O(log N)` 二分定位精确失步 Tick（`T*`）

当检查点间隔较大（例如每 600 tick 记录 1 次检查点，总长 10 万 tick）且检测到失步时，无需线性逐帧对比，直接使用 `unbound_engine::inspector::ReplayBisector`（需启用 `debug-overlay` 或 `editor` 特性）：

1. **`bisect_against_checkpoints`**：在检查点序列上执行至多 `1 + ceil(log2(K))` 次重放探针，锁定首个失步检查点；
2. **`bisect_tick_range`**：在 `[lo, hi]` 区间内执行 `O(log N)` 次二分，精确收敛至首个失步 tick `T*`。

```rust
use unbound_engine::core::LayeredWorldHash;
use unbound_engine::input::replay::ReplayFile;
use unbound_engine::inspector::{
    DivergenceReport, ReplayBisector, compute_top_entity_diffs, format_input_window,
};

/// 给定目标 tick，从 seed=replay.header.seed 确定性重演并返回该 tick 的 6 层哈希。
fn simulate_to_tick(replay: &ReplayFile, target_tick: u64) -> LayeredWorldHash {
    let mut app = unbound_engine::assemble_headless_app(replay.header.seed);
    if target_tick > 0 {
        app.step_fixed_ticks(target_tick);
    }
    unbound_engine::compute_layered_world_hash(&app)
}

pub fn bisect_and_export_report(
    replay: &ReplayFile,
    baseline_at_tick: impl Fn(u64) -> LayeredWorldHash,
) -> Option<DivergenceReport> {
    // 1. 检查点级 O(log K) 二分，先确认是否存在失步
    let ckpt_report = ReplayBisector::bisect_against_checkpoints(&replay.checkpoints, |tick| {
        simulate_to_tick(replay, tick)
    })
    .expect("checkpoints should be strictly ascending")?;

    // 2. 找到失步检查点之前的最后一个匹配检查点，收缩精确搜索窗口 [lo, hi]
    let hi = ckpt_report.first_divergent_tick;
    let lo = replay
        .checkpoints
        .iter()
        .rev()
        .find(|cp| cp.tick < hi)
        .map_or(0, |cp| cp.tick);

    // 3. 在 [lo, hi] 内执行 O(log N) 精确 tick 二分，锁定 T*
    let mut exact_report = ReplayBisector::bisect_tick_range(
        lo,
        hi,
        |tick| baseline_at_tick(tick),
        |tick| simulate_to_tick(replay, tick),
    )
    .expect("valid tick range")?;

    // 4. 附加 [T*-5, T*] 确定性输入窗口与最多 MAX_TOP_ENTITY_DIFFS (5) 条实体组件差异
    let t_star = exact_report.first_divergent_tick;
    let input_window = format_input_window(t_star, |tick| {
        format!("seed={:#x} frame_checked", replay.header.seed)
    });
    // 若已采集 baseline/actual 的 &[EntitySnapshot]，直接调用 compute_top_entity_diffs(&exp, &act)
    let entity_diffs = compute_top_entity_diffs(&[], &[]);

    exact_report = exact_report
        .with_input_window(input_window)
        .with_top_entity_diffs(entity_diffs);

    // 5. 导出 JSON / RON 供 CI 归档
    let _json = exact_report.to_json().expect("serialize json");
    let _ron = exact_report.to_ron().expect("serialize ron");

    Some(exact_report)
}
```

---

## 诊断报告字段解读与排障路径

拿到 `DivergenceReport` 后，按 `first_divergent_subsystem`（按 `HashLayer::ALL` 规范顺序归因）直接定位根因：

| `first_divergent_subsystem` | 最常见根因 | 优先检查项 |
| --- | --- | --- |
| `"ecs"` | 实体遍历顺序依赖 `HashMap` 或遗漏排序 | 检查 `Stage::FixedUpdate` 内所有集合遍历是否改用 `BTreeMap` / 按 `Entity` 排序 |
| `"physics"` | 启用了不兼容的 SIMD 特性或非确定性三角函数 | 用 `verify_feature_combination` 检查 `enhanced-determinism` 与 `simd8` 互斥；改用 `det_sin` / `det_atan2` 等封装 |
| `"nav"` | `StaggeredScheduler` 分帧预算或流场更新顺序受帧率影响 | 确认导航更新仅运行在 `Stage::FixedUpdate` 且不读取墙钟 |
| `"input"` | 回放帧未在 `INPUT_SYSTEM_ORDER (-1000)` 前注入或 `ChordComboRecognizer` 状态残留 | 检查输入注入时机与 PIE / 重演前的 `reset_pie_state` |
| `"rng_clock"` | 某系统在非确定性分支多消费了 `DeterministicRng` | 检查 `input_window` 中 `[T*-5, T*]` 触发的条件分支 |
| `"animation"` | 将渲染插值逻辑误写入 `Stage::FixedUpdate` 或使用了未规范化浮点 | 确认插值仅在 `Stage::Update` 只读运行 |

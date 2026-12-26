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

---

## 第 4 步：使用 `hub qa-farm` 本地运行分片压测与归并

当需要在本地或 CI 中批量覆盖多场景 × 多种子矩阵时，可先编写一份 `QaFarmManifest`（支持 JSON 或 RON，`schema_version = 1`），再通过 `unbound-engine-hub qa-farm` 按分片执行并归并：

```bash
# 1. 准备最小矩阵清单（未配置 runner_cmd 时默认使用内置 SyntheticCoreRunner）
cat > /tmp/qa-farm-manifest.json << 'JSON'
{
  "schema_version": 1,
  "farm_id": "local-smoke-matrix",
  "default_tick_hz": 60,
  "default_checkpoint_interval": 60,
  "per_seed_timeout_secs": 120,
  "max_repro_artifacts_per_scenario": 16,
  "scenarios": [
    {
      "name": "synthetic_core",
      "seed_range": [0, 8],
      "ticks": 300,
      "entities": 64,
      "verify_determinism": true
    }
  ]
}
JSON

# 2. 按 2 分片并行或依次执行无头回放压测
cargo run -p unbound-engine-hub -- qa-farm run \
  --manifest /tmp/qa-farm-manifest.json \
  --shard 0/2 \
  --out-dir /tmp/qa-farm-out/shard-0 \
  --omit-wall-clock \
  --json

cargo run -p unbound-engine-hub -- qa-farm run \
  --manifest /tmp/qa-farm-manifest.json \
  --shard 1/2 \
  --out-dir /tmp/qa-farm-out/shard-1 \
  --omit-wall-clock \
  --json

# 3. 归并全部分片，重新计算全局 farm_matrix_hash 并触发失步二分
cargo run -p unbound-engine-hub -- qa-farm merge \
  --inputs /tmp/qa-farm-out/shard-0 /tmp/qa-farm-out/shard-1 \
  --out /tmp/qa-farm-out/farm-report.json \
  --bisect-out-dir /tmp/qa-farm-out/bisect \
  --omit-wall-clock \
  --json
```

> 退出码约定：`0` 表示全部通过；`20` 表示矩阵存在崩溃、超时、断言或失步样本（报告仍会完整落盘）；`21` 表示二分驱动或切片自检失败；`22` 表示清单或分片参数非法。

---

## 第 5 步：离线 `qa-farm bisect` 最小复现切片定位

拿到基线回放 `expected.replay` 与失步回放 `actual.replay` 后，可直接调用 `qa-farm bisect` 完成 `O(log K) + O(log N)` 自动二分、最小复现切片导出（默认 `[T*-60, T*+10]`）以及 `verify_integrity()` + `verify_replay()` 双重自检：

```bash
cargo run -p unbound-engine-hub -- qa-farm bisect \
  --expected /path/to/expected.replay \
  --actual /path/to/actual.replay \
  --out-dir /tmp/qa-bisect-out \
  --scenario combat_wave \
  --seed 42 \
  --json
```

执行完成后，`/tmp/qa-bisect-out` 会产出三类文件：

- `bisect-report.json`：机读报告，包含 `DivergenceReport`（首失步帧 `T*`、根因子系统、`[T*-5, T*]` 输入窗口）、Top-5 实体差异与复现自检状态；
- `bisect-report.md`：人读诊断摘要，可直接贴入排查记录或 Issue；
- `minimal-repro-slice.json`：携带 BLAKE3 `slice_digest` 的最小复现切片。

若待排查场景为外部游戏可执行文件，可附加 `--bisect-cmd <bin>` 透传外部 Runner Contract v2 回调。

---

## 第 6 步：夜间云端工作流与 `qa_farm_triage.py --dry-run` 演练

仓库已配置每日夜间无人值守工作流 [nightly-qa-replay-farm.yml](../../.github/workflows/nightly-qa-replay-farm.yml) 与确定性指纹去重脚本 [qa_farm_triage.py](../../scripts/qa_farm_triage.py)（架构决策详见 [ADR-cloud-qa-replay-farm.md](../adr/ADR-cloud-qa-replay-farm.md)）：

1. **防空转与预算护栏**：夜间定时触发前会先比对 `main` HEAD 与绿灯水位线（`NIGHTLY_QA_FARM_GREEN_SHA` / `nightly-qa-farm-green-<sha>` 缓存），无新提交时直接零开销跳过；分片矩阵采用 `fail-fast: false` 与 45 分钟单分片超时，产物统一保留 14 天；无新增失步或崩溃时自动静默退出 `0`。
2. **指纹去重与限流**：机器人优先读取产物中的 `fingerprint` 字段，缺失时回退为确定性规范化哈希，并通过 Issue 正文隐藏标记 `<!-- qa-farm-fingerprint: <fp> -->` 检索已有开放 Issue——命中则追加最新复现记录评论，未命中则在单晚新建上限（默认 `3` 个）内新建 Issue 并附最小 `.replay` 复现命令与符号化指引。
3. **本地 `--dry-run` 零副作用演练**：

```bash
# 对本地归并报告执行零副作用分诊演练（不创建或评论任何 GitHub Issue）
python3 scripts/qa_farm_triage.py \
  --summary-json /tmp/qa-farm-out/farm-report.json \
  --output-json /tmp/qa-farm-out/triage-dry-run.json \
  --repo unbound-ui/unbound-engine \
  --max-new-issues 3 \
  --dry-run

# 运行分诊机器人单元测试
python3 -m unittest scripts/test_qa_farm_triage.py -v
```

若需在 GitHub Actions 上手动演练全链路，可在 Actions 页面触发「夜间 QA 回放农场」的 `workflow_dispatch`，勾选 `dry_run: true` 并按需调整 `shard_count` 与 `max_issues`。

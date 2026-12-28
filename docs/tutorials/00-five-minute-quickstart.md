# 教程 00：首日 5 分钟无头快速上手教程

本教程是 `unbound-engine` 渐进教程系列的**零门槛首日入口**。无需显示器、GPU 或声卡，只需 5 分钟即可按 **安装检查 → 运行首个无头仿真 → 校验确定性双跑哈希 → 使用 `HeadlessInspector` 抓帧** 四步闭环，亲手跑通纯 CPU 确定性仿真与无头快照观测。

> **教程导航与前置阅读**
> - 上一篇：无（本篇为系列第 0 篇，面向首日快速跑通闭环）
> - 下一篇：[教程 01：从零构建纯 CPU 无头确定性仿真应用](./01-first-headless-simulation.md)
> - 延伸阅读：[开发者实战上手指南](../guides/getting-started.md) · [确定性与分层哈希规范](../architecture/determinism-and-hash-layers.md) · [Hub CLI 参考手册](../reference/hub-cli-reference.md) · [Crate 地图与 Feature 矩阵](../reference/crate-map-and-features.md)

---

## 0. 依赖与特性最小配置

如果你的项目或集成测试需要同时运行无头仿真与 `HeadlessInspector` 抓帧，在 `Cargo.toml` 中引入 L3 聚合门面 `unbound-engine` 并启用轻量 `live-ctl` Feature 即可（默认 `default = []` 不编入调试代码，确保发布构建零残留）：

```toml
[dependencies]
unbound-engine = { path = "../crates/unbound-engine", features = ["live-ctl"] }
```

> 若仅用于测试期抓帧，可将 `unbound-engine-inspector` 放进 `[dev-dependencies]`，保持生产依赖 `unbound-engine` 处于零特性默认态。

---

## 第 1 步：安装检查（约 1 分钟）

在动手写代码前，先核对工具链、系统库与工作区门禁状态：

1. **Rust 工具链**：仓库根目录 [`rust-toolchain.toml`](../../rust-toolchain.toml) 锁定 `nightly` 通道及 `rustfmt`、`clippy` 组件（`profile = "minimal"`），进入仓库后 `rustup` 会自动切换。
2. **Linux 系统依赖（仅 Linux）**：音频子系统编译需要 ALSA 头文件；无声卡的 CI / 容器环境可通过 `UNBOUND_AUDIO_DRIVER=null` 走纯内存哑后端：
   ```bash
   sudo apt-get install -y libasound2-dev
   ```
3. **工作区与工程体检**：执行 [`justfile`](../../justfile) 托管配方与 `unbound-engine-hub` 只读体检命令，确认环境全绿：
   ```bash
   # 查看仓库全部可用 just 配方（由 .pengj-templates/just/*.just 托管）
   just --list

   # 检查工具链、Git 钩子与工作区链接状态
   just doctor

   # 使用开发者 CLI 执行只读工程与环境体检（支持 --json 供脚本解析）
   cargo run -p unbound-engine-hub -- doctor .
   ```
4. **首日 30 秒无头冒烟（可选）**：直接运行内置纯 CPU 无头垂直切片，验证编译缓存与默认无头链路畅通：
   ```bash
   UNBOUND_AUDIO_DRIVER=null cargo run -p unbound-engine --example swarm_slice -- --headless --ticks 360
   ```

### 常用 `just` 日常配方速查

| 命令 | 底层动作与用途 |
| :--- | :--- |
| `just doctor` | 执行 `pengj-templates-cli doctor --dir .`，校验工具链与提交钩子 |
| `just fmt-check` | 执行 `cargo fmt --check`，只读校验格式 |
| `just clippy-affected` | 仅对当前改动反向依赖闭包执行 `clippy --no-deps` |
| `just test-pr` | 运行受影响 crate 的 `[profile.pr]` 快测门禁 |
| `just list-partitions` / `just test-part <NAME>` | 查看并执行单个声明式测试分区 |
| `just gate-check` | 运行提交门禁全量检查与语言轴校验 |
| `just ci` | 串联 `fmt-check` → `check`（全仓 `clippy -D warnings`）→ `test`（`cargo nextest`） |

---

## 第 2 步：运行首个无头仿真（约 1.5 分钟）

`unbound-engine` 的最小无头主循环由三个 L0 核心原语驱动：

- **`EngineApp`**：持有 `World`（ECS）、`Resources`、`EventRegistry`、`DirtySet` 与时钟，按 `Stage::Init → Stage::FixedUpdate → Stage::Update → Stage::RenderExtract` 严格顺序推进；无头测试调用 `app.step_fixed_ticks(ticks)` 绕过墙钟抖动。
- **`FixedTimestepClock`**：底层委托 `FixedStepAccumulator`，默认 `DEFAULT_FIXED_DT = 1.0 / 60.0`（60 Hz）、`DEFAULT_MAX_FRAME_DT = 0.1`、`DEFAULT_MAX_SUBSTEPS = 8`；支持通过 `SubstepConfig` 与 `TimeScale` 定制步长、上限与倍速。
- **`DeterministicRng`**：基于确定性 Xorshift64\* 与 `BLAKE3` 域隔离的随机源，提供 `fork_stream(domain_tag)`、`range_f32(min, max)`、`unit_circle_dir()` 等方法；零种子会被安全映射为非零状态。

下面使用 `assemble_headless_app(seed)` 一键挂载全部 L1 插件与纯内存 `NullAudioBackend`，生成 4 个带 `#[derive(Inspectable)]` 组件的实体并推进 60 个固定 Tick（模拟 1 秒）：

```rust
use unbound_engine::core::{
    DeterministicRng, EngineApp, FixedTimestepClock, Inspectable, Stage, SubstepConfig, TimeScale,
    Transform, Vec3,
};
use unbound_engine::inspector::EntityName;
use unbound_engine::{DEFAULT_ENGINE_RNG_SEED, assemble_headless_app};

#[derive(Debug, Default, Clone, PartialEq, Inspectable)]
pub struct MoverState {
    pub position: Vec3,
    #[inspect(min = 0.0, max = 50.0, step = 0.5)]
    pub speed: f32,
    #[inspect(read_only)]
    pub step_count: u64,
}

/// 构造一个纯 CPU 60Hz 无头仿真实例。
pub fn build_quickstart_sim(seed: u64) -> EngineApp {
    let mut app = assemble_headless_app(seed);

    // 可选：显式微调 FixedTimestepClock（默认即 60Hz / 0.1s / 8 子步 / TimeScale::NORMAL）
    let substep = SubstepConfig::new(1.0 / 60.0, 0.1, 8).with_discard_excess(true);
    let mut clock = FixedTimestepClock::with_substep_config(substep);
    clock.set_time_scale_typed(TimeScale::NORMAL);
    *app.clock_mut() = clock;

    // 使用 fork_stream 派生独立生成子流，避免污染主随机流
    let mut spawn_rng = app
        .resources()
        .get::<DeterministicRng>()
        .expect("assemble_headless_app registers DeterministicRng")
        .fork_stream(0x5155_4943_4B53_5441);

    for idx in 0..4 {
        let dir = spawn_rng.unit_circle_dir();
        let speed = spawn_rng.range_f32(2.0, 4.0);
        let start = Vec3::new(dir.x * 2.0, 0.0, dir.y * 2.0);
        app.world_mut().spawn((
            EntityName::new(format!("scout_{idx}")),
            Transform::from_translation(start),
            MoverState {
                position: start,
                speed,
                step_count: 0,
            },
        ));
    }

    // 所有确定性玩法推进一律落在 Stage::FixedUpdate，并按 Entity 排序遍历
    app.add_system_with_order(Stage::FixedUpdate, 0, "quickstart_move", |ctx| {
        let dt = ctx.time.fixed_dt;
        for entity in ctx.world.entities_sorted() {
            let Ok(mut mover) = ctx.world.get_mut::<MoverState>(entity) else {
                continue;
            };
            mover.position.x += mover.speed * dt;
            mover.step_count = mover.step_count.saturating_add(1);
            if let Ok(mut tf) = ctx.world.get_mut::<Transform>(entity) {
                tf.translation = mover.position;
            }
        }
    });

    app.initialize();
    app
}

pub fn run_first_second() -> EngineApp {
    let mut app = build_quickstart_sim(DEFAULT_ENGINE_RNG_SEED);
    app.step_fixed_ticks(60);
    assert_eq!(app.tick(), 60);
    assert_eq!(app.frame_count(), 60);
    app
}
```

> **核心纪律**：在 `Stage::FixedUpdate` 中只从 `ctx.time.fixed_dt` 取步长、只通过 `ctx.world.entities_sorted()`（或 `for_each_deterministic_mut`）遍历实体、只向 `DeterministicRng` 请求随机数，禁止使用墙钟或遍历 `HashMap`/`HashSet`。

---

## 第 3 步：校验确定性双跑哈希（约 1 分钟）

确认仿真可跑通后，立刻用“同种子双跑（Dual-Run）”验证逐比特确定性。`compute_layered_world_hash(&app)` 会汇总 `ecs`、`physics`、`nav`、`input`、`rng_clock`、`animation` 6 个子层的 32 字节 `BLAKE3` 摘要为 `LayeredWorldHash`：

```rust
use unbound_engine::{DEFAULT_ENGINE_RNG_SEED, compute_layered_world_hash};

pub fn verify_dual_run_determinism(ticks: u32) {
    let mut run_a = build_quickstart_sim(DEFAULT_ENGINE_RNG_SEED);
    let mut run_b = build_quickstart_sim(DEFAULT_ENGINE_RNG_SEED);

    run_a.step_fixed_ticks(ticks);
    run_b.step_fixed_ticks(ticks);

    let hash_a = compute_layered_world_hash(&run_a);
    let hash_b = compute_layered_world_hash(&run_b);

    // 1. 自检 6 子层摘要与总 world_hash 一致
    assert!(hash_a.verify_world_hash());
    assert!(hash_b.verify_world_hash());

    // 2. 双跑比对：若失配，通过 diagnose() 立即定位首个漂移子层
    let diffs = hash_a.diff_layers(&hash_b);
    if !diffs.is_empty() {
        let diag = hash_a.diagnose(&hash_b);
        panic!(
            "双跑失步: first_divergent={:?}, mask=0b{:06b}, diffs={diffs:?}",
            diag.first_divergent, diag.divergent_mask
        );
    }

    assert_eq!(hash_a.world_hash, hash_b.world_hash);
    println!("tick={} world_hash={}", run_a.tick(), hash_a.world_hash_hex());
}
```

若需要对比黄金 `.replay` 基准文件或排查复杂分叉，可使用 `unbound-engine-hub replay-inspect` / `replay-diff`（详见 [无头回放录制与分叉二分排查](../cookbook/headless-replay-bisect.md) 与 [确定性仿真、分层哈希与黄金回放指南](../guides/determinism-and-golden-replays.md)）。

---

## 第 4 步：使用 `HeadlessInspector` 抓帧（约 1.5 分钟）

在无窗口、无 GPU 环境下，`HeadlessInspector` 允许你按 Tick 推进仿真、抓取结构化 `WorldSummary`、导出确定性 JSON/RON 快照，并在需要时与全部 L1 子系统哈希对齐：

```rust
use unbound_engine::collect_inspector_subsystem_hashes;
use unbound_engine::inspector::{
    EntityFilterQuery, EntityQuery, HeadlessCommand, HeadlessInspector, HeadlessResponse,
    InspectorComponentRegistry, SnapshotFormat,
};

pub fn capture_headless_frame() -> String {
    let mut app = build_quickstart_sim(unbound_engine::DEFAULT_ENGINE_RNG_SEED);

    // 1. 注册希望被观测的 #[derive(Inspectable)] 组件
    let mut registry = InspectorComponentRegistry::new();
    registry.register::<MoverState>();
    let inspector = HeadlessInspector::with_registry(registry);

    // 2. 通过 HeadlessCommand 推进 30 个固定 Tick，并获取步进报告
    let response = inspector
        .execute(&mut app, HeadlessCommand::StepFixedTicks { ticks: 30 })
        .expect("step fixed ticks via HeadlessInspector");
    if let HeadlessResponse::Stepped(report) = response {
        assert_eq!(report.tick, 30);
        assert_eq!(report.fixed_steps, 30);
    }

    // 3. 抓取带完整 6 子层哈希的 WorldSummary
    let subsystems = collect_inspector_subsystem_hashes(&app);
    let summary =
        inspector.snapshot_world_with_subsystems(&app, &EntityQuery::default(), &subsystems);
    assert_eq!(summary.tick, 30);
    assert_eq!(summary.matched_entity_count, 4);

    // 4. 导出确定性 JSON 快照（也可改为 SnapshotFormat::Ron）
    let snapshot_json = inspector
        .export_world_snapshot(&app, &EntityQuery::default(), SnapshotFormat::Json)
        .expect("export deterministic JSON snapshot");

    // 5. 按组件过滤并分页抓取（适合大世界按游标拉取）
    let page = inspector
        .query_world(
            &app,
            &EntityFilterQuery::new()
                .with_required_component("MoverState")
                .with_limit(2),
        )
        .expect("filtered paginated capture");
    assert_eq!(page.page_size, 2);
    assert!(page.has_more);
    assert!(page.next_cursor.is_some());

    snapshot_json
}
```

> 同一 `HeadlessInspector` 实例在相同 Tick 多次调用 `export_world_snapshot` 输出的 JSON / RON 字节完全一致，可直接落盘为回归基线，或通过 `unbound_engine::create_live_ctl_dispatcher` 暴露为 NDJSON Live `ctl` 调试端点。

---

## 首日排查速查与下一步

| 现象 | 常见原因 | 解决方法 |
| :--- | :--- | :--- |
| Linux 编译提示缺少 `alsa` / `asound` | 未安装 ALSA 开发头 | 执行 `sudo apt-get install -y libasound2-dev`，无声卡运行加 `UNBOUND_AUDIO_DRIVER=null` |
| `unbound_engine::inspector` 路径未找到 | 未开启 inspector 相关 Feature | 在 `Cargo.toml` 为 `unbound-engine` 启用 `features = ["live-ctl"]`（或 `debug-overlay` / `editor`） |
| `snapshot_world` 中实体存在但组件列表为空 | 未向 `InspectorComponentRegistry` 注册组件 | 为组件派生 `#[derive(Inspectable)]` 并调用 `registry.register::<YourComponent>()` |
| 双跑 `world_hash` 不一致 | `FixedUpdate` 内使用了墙钟或无序集合遍历 | 改用 `ctx.time.fixed_dt`、`ctx.world.entities_sorted()` 与 `DeterministicRng`，并参阅 [CI 与确定性故障排查指南](../guides/troubleshooting-ci-and-determinism.md) |

完成首日 5 分钟闭环后，推荐继续按顺序推进：

1. [教程 01：从零构建纯 CPU 无头确定性仿真应用](./01-first-headless-simulation.md) — 深入四阶段调度、`.replay` v2 录制与 `ReplayDivergenceTracker` 逐帧校验。
2. [教程 02：物理、导航与大群 AI 避障及 PIE 零残留回滚](./02-physics-nav-and-ai-crowd.md) — 接入 `rapier3d` 物理 KCC、全整数流场与 PIE 会话回滚。
3. [教程 03：资产打包与版本化存档槽位](./03-asset-bundles-and-save-slots.md) — 打通 `.ubpk` 离线打包与 `SaveCodec` 版本化存档迁移。

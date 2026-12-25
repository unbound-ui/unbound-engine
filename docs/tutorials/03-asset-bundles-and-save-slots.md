# 教程 03：资产打包校验、流式预算、原子存档槽位与 Hub 诊断

本教程串联 `unbound-engine-assets`（增量 `.ubpk` 打包、离线完整性校验、清单 diff、虚拟挂载与 `AssetStreamingScheduler` 预算控制）、`unbound-engine-persist`（`SaveSlotManager` 原子落盘、`.bak` 自动回退与 `AutosaveRing` 配额轮转），以及 `unbound-engine-hub` 开发者 CLI 诊断工作流，形成面向发布与 CI 的端到端工程闭环。

> **教程导航与前置阅读**
> - 上一篇：[教程 02：物理、导航与大群 AI 避障及 PIE 零残留回滚](./02-physics-nav-and-ai-crowd.md)
> - 专题指南与参考：[资产管线、依赖图与增量 ShipCook 指南](../guides/assets-and-ship-cook.md) · [持久化、规范化 RON 与 Schema 迁移指南](../guides/persistence-and-schema-migration.md) · [Schema 多跳迁移实战](../cookbook/schema-migration-upgrade.md) · [Hub CLI 参考](../reference/hub-cli-reference.md) · [错误码与诊断参考](../reference/error-codes-and-diagnostics.md)

---

## 1. 增量 `.ubpk` 打包、离线校验与清单 Diff

在开发期，资产直接来自磁盘目录（`DevFsSource`）；面向发布时，通过 `cook_directory_incremental` 将资产目录离线烘焙为逐字节确定性的单一 `.ubpk` 包（魔数 `UBPK`，版本 `COOK_PACK_VERSION = 1`）。

完整发布验收链路包含三个核心原语：

1. **增量打包（`cook_directory_incremental`）**：传入上一次产物路径 `previous_pak`，未变更条目直接复用，产出 `CookReport`（含 `cooked_count`、`skipped_unchanged_count`、`removed_count`）。
2. **离线校验（`verify_ubpk_bundle_file` / `verify_ubpk_bundle`）**：校验包头、清单与全部条目载荷的 `BLAKE3` 摘要，产出 `UbpkVerificationReport`。
3. **版本间清单差异（`diff_ubpk_bytes` / `ShipVfsSource::diff`）**：计算两个 `.ubpk` 包之间的 `added`、`removed`、`modified`、`unchanged` 条目及增量补丁字节数 `patch_payload_bytes`。

```rust
use std::path::Path;

use unbound_engine::assets::{
    CookOptions, ShipVfsSource, cook_directory_incremental, diff_ship_vfs, verify_ubpk_bundle_file,
};

pub fn cook_verify_and_diff(asset_dir: &Path, prev_pak: &Path, next_pak: &Path) {
    // 1. 增量打包为确定性 .ubpk（strict 模式要求所有资产携带合法 .meta 边车）
    let options = CookOptions::default();
    let cook_report = cook_directory_incremental(
        asset_dir,
        next_pak,
        prev_pak.exists().then_some(prev_pak),
        options,
    )
    .expect("incremental ship cook should succeed");
    let _ron_summary = cook_report
        .to_deterministic_ron()
        .expect("serialize cook report");

    // 2. 离线全量校验 .ubpk 完整性与 BLAKE3 摘要
    let verify_report =
        verify_ubpk_bundle_file(next_pak).expect("ubpk bundle integrity check failed");
    assert!(verify_report.asset_count > 0);
    assert!(verify_report.total_bytes >= verify_report.manifest_bytes + verify_report.payload_bytes);

    // 3. 挂载两个版本的 ShipVfsSource 并计算增量补丁清单 Diff
    if prev_pak.exists() {
        let old_vfs = ShipVfsSource::from_file(prev_pak).expect("mount previous ubpk");
        let new_vfs = ShipVfsSource::from_file(next_pak).expect("mount new ubpk");
        let diff = diff_ship_vfs(&old_vfs, &new_vfs);
        let _patch_bytes = diff.patch_payload_bytes;
        let _changed = diff.changed_count();
    }
}
```

> **提示**：上述 `verify_report.total_bytes` 包含头部固定开销；若只需判断包体是否被篡改，直接检查 `verify_ubpk_bundle_file(next_pak).is_ok()` 并核对 `verify_report.archive_blake3` 即可。

---

## 2. 虚拟挂载与 `AssetStreamingScheduler` 确定性流式预算

运行时通过 `AssetServer::from_ship_pack_file`（发布态）或 `AssetServer::from_dev_dir`（开发态）统一屏蔽底层存储差异；同时，`AssetServer` 内置纯 CPU 确定性流式调度器 `AssetStreamingScheduler`，支持：

- 5 级优先级队列（`Critical` > `High` > `Normal` > `Low` > `Background`），按 `(priority, logical_tick, uid)` 确定性出队；
- 字节预算硬上限（`max_resident_bytes`、`max_bytes_per_step`、`max_loads_per_step`）；
- 引用计数 `pin` / `unpin` 保护关键常驻资产，超出预算时按严格确定性 LRU 顺序淘汰未钉住（unpinned）资产；
- `reset_for_pie()` 一键清空流式瞬态队列与统计，配合 PIE 零泄漏门禁。

```rust
use std::path::Path;

use unbound_engine::assets::{
    AssetServer, AssetUid, StreamingBudgetConfig, StreamingPriority,
};

pub fn mount_and_stream_with_budget(pak_path: &Path, hero_uid: AssetUid, props_uid: AssetUid) {
    // 1. 从 .ubpk 虚拟挂载只读资产服务器（零散文件 I/O）
    let mut server = AssetServer::from_ship_pack_file(pak_path).expect("mount ship pack");

    // 2. 配置流式内存预算：总常驻上限 32 MiB，单步最多加载 4 MiB、最多 8 个资产
    let budget = StreamingBudgetConfig::new(32 * 1024 * 1024, 4 * 1024 * 1024, 8);
    let evicted_on_resize = server.streaming_scheduler_mut().set_config(budget);
    let _ = evicted_on_resize;

    // 3. 钉住主角关键资产防止被 LRU 淘汰，并将两个资产按优先级入队
    let scheduler = server.streaming_scheduler_mut();
    scheduler.pin(hero_uid);
    scheduler.enqueue(hero_uid, StreamingPriority::Critical, 1, 2 * 1024 * 1024);
    scheduler.enqueue(props_uid, StreamingPriority::Low, 1, 1 * 1024 * 1024);

    // 4. 在固定步长逻辑中按逻辑 tick 推进流式准入与淘汰
    let step_report = scheduler.step(1);
    assert!(step_report.loaded.contains(&hero_uid));
    assert!(scheduler.is_resident(hero_uid));
    assert!(scheduler.is_pinned(hero_uid));

    // 5. 导出流式调度器 32 字节确定性摘要，可用于回归校验
    let _digest = scheduler.state_digest();
}
```

---

## 3. `SaveSlotManager` 原子落盘、`.bak` 自动回退与 `AutosaveRing`

`unbound-engine-persist` 通过二进制信封（`PayloadEncoding::Ron` 开发态 / `PayloadEncoding::MsgPackNamed` 发布态 + `ChecksumKind::Blake3` 或 `ChecksumKind::Crc32`）保护存档完整性，并由 `SaveSlotManager` 与 `AutosaveRing` 提供生产级抗掉电槽位管理：

- **路径穿越防护**：所有槽位名经 `validate_slot_name` 校验，拒绝 `..`、`/`、`\` 与非法字符。
- **原子落盘 + `.bak` 滚动晋升**：先写临时文件并回读校验 `BLAKE3` 摘要，再将旧健康主档（`<slot>.ubnd`）晋升为 `<slot>.ubnd.bak` 后原子替换主档。
- **自动回退恢复**：`load_slot` 在主档缺失、半写截断或校验失败时自动回退读取 `.bak`，并通过 `LoadRecoveryOutcome::status`（`RecoveryStatus::PrimaryHealthy` / `RecoveryStatus::RecoveredFromBackup`）明确告知上层。
- **自动存档环（`AutosaveRing`）**：仅管理匹配前缀（默认 `"autosave"`）的自动槽位，超出 `max_slots` 时按 `(logical_version 升序, slot_name 字典序升序)` 确定性淘汰最旧档，绝不触碰任何手动存档槽位。

```rust
use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};
use unbound_engine::persist::{
    AutosaveRing, ChecksumKind, PayloadEncoding, RecoveryStatus, SaveCodec, SaveSlotManager,
    SlotPreview,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CampaignSaveV1 {
    chapter: u32,
    gold: u64,
    checkpoint_id: String,
}

pub fn run_atomic_save_and_autosave_ring(save_root: &Path) {
    // 1. 构造发布态 SaveCodec（Schema v1 + MessagePack named + BLAKE3 校验）
    let codec = SaveCodec::<CampaignSaveV1>::new(
        1,
        PayloadEncoding::MsgPackNamed,
        ChecksumKind::Blake3,
    );

    // 2. 初始化槽位管理器（自动从已有健康槽位恢复单调逻辑版本号，零系统时钟依赖）
    let mut manager = SaveSlotManager::new(save_root).expect("init SaveSlotManager");

    let preview = SlotPreview {
        label: String::from("Chapter 1 - Camp"),
        playtime_ticks: 3600,
        saved_epoch_secs: 0,
        tags: BTreeMap::new(),
    };
    let save_v1 = CampaignSaveV1 {
        chapter: 1,
        gold: 250,
        checkpoint_id: String::from("camp_north"),
    };

    // 3. 写入手动存档槽位（二次覆写同一槽位时自动把旧主档晋升为 .ubnd.bak）
    let write_report = manager
        .save_slot("slot_01", &codec, &save_v1, &preview)
        .expect("atomic save manual slot");
    assert!(write_report.bytes_written > 0);

    // 4. 读取手动槽位（若主档损坏会自动回退至 .bak，并在 outcome.status 中标记）
    let outcome = manager
        .load_slot("slot_01", &codec)
        .expect("load manual slot");
    assert_eq!(outcome.status, RecoveryStatus::PrimaryHealthy);
    assert_eq!(outcome.loaded.data, save_v1);

    // 5. 配置容量为 3 的自动存档环，连续写入 4 次自动淘汰最旧的 autosave 槽位
    let mut ring = AutosaveRing::with_default_prefix(3).expect("valid ring size");
    for step in 1..=4_u64 {
        let state = CampaignSaveV1 {
            chapter: 1,
            gold: 250 + step * 50,
            checkpoint_id: format!("auto_{step}"),
        };
        let rotation = ring
            .record_autosave(&mut manager, &codec, &state, &preview)
            .expect("record autosave");
        assert!(rotation.retained_slots.len() <= 3);
    }

    // 6. 全目录槽位健康巡检（验证所有手动与自动槽位无彻底损坏）
    let summary = manager.verify_all_slots().expect("verify all slots");
    assert!(summary.all_valid(), "存在损坏存档槽位: {summary:?}");
    // 手动槽位 slot_01 绝不会被 AutosaveRing 清理
    assert!(manager.list_slot_names().expect("list").contains(&String::from("slot_01")));
}
```

> 当业务存档结构需要从 `v1` 升级至 `v2` 时，可通过 `codec.migrations_mut()` 注册顺序迁移函数并用 `codec.dry_run_decode(&bytes)` 预先校验。完整范例请参阅 [Schema 多跳迁移实战](../cookbook/schema-migration-upgrade.md)。

---

## 4. `unbound-engine-hub` 开发者诊断与 CI 预检工作流

`unbound-engine-hub` 是零 GUI 依赖的 CLI 工具，适合在本地提审前与 CI 流水线中串联资产校验、离线打包、回放检视与项目体检。所有子命令均支持 `--json` 机器可读输出与标准化退出码（详见 [Hub CLI 参考](../reference/hub-cli-reference.md)）。

### 4.1 典型发布前预检流水线

```bash
# 1. 初始化新项目脚手架（可选模板：minimal / diorama / swarm）
unbound-engine-hub scaffold ./my-game --name my-game --template swarm --json

# 2. 项目级体检（校验 unbound-project.toml、资产清单与依赖规范）
unbound-engine-hub preflight ./my-game --assets ./my-game/assets --mode ship-cook --json

# 3. 单独以严格 ship-cook 模式校验资产目录（缺失 .meta 或损坏资产将返回退出码 4）
unbound-engine-hub validate ./my-game/assets --mode ship-cook --json

# 4. 离线烘焙确定性 .ubpk 发布包
unbound-engine-hub cook ./my-game/assets ./dist/game.ubpk --json

# 5. 检查黄金回放并对比两次无头跑测结果（发生分叉返回退出码 8）
unbound-engine-hub replay-inspect ./replays/golden.replay --json
unbound-engine-hub replay-diff ./replays/golden.replay ./replays/actual.replay --json
```

### 4.2 工作区体检与标准化退出码速查

在引擎仓根目录执行工作区不变量检查：

```bash
unbound-engine-hub doctor . --workspace --json
```

CI 脚本可直接依据进程退出码判定失败类别，无需解析自然语言日志：

| 退出码 | 常量名 | 含义 |
| :---: | :--- | :--- |
| `0` | `EXIT_OK` | 命令执行成功 |
| `2` | `EXIT_INVALID_ARGS` | 参数缺失、未知子命令或非法标志 |
| `3` | `EXIT_IO` | 文件系统读写失败 |
| `4` | `EXIT_VALIDATION_FAILED` | 资产校验或严格 `cook` 失败 |
| `5` | `EXIT_DOCTOR_FAILED` | `doctor` 或 `preflight` 体检未通过 |
| `6` | `EXIT_SCAFFOLD_FAILED` | `scaffold` / `init` 前置条件或自检失败 |
| `7` | `EXIT_REPLAY_FAILED` | `.replay` 解码或完整性校验失败 |
| `8` | `EXIT_REPLAY_DIVERGED` | `replay-diff` 检测到哈希或时间线分叉 |

---

## 5. 全系列回顾与延伸阅读

你已完成 `unbound-engine` 三篇核心开发者实战教程：

1. [教程 01：从零构建纯 CPU 无头确定性仿真应用](./01-first-headless-simulation.md) — 掌握 `EngineApp`、`FixedTimestepClock`、`World`、`LayeredWorldHash` 与 `.replay` 双跑校验。
2. [教程 02：物理、导航与大群 AI 避障及 PIE 零残留回滚](./02-physics-nav-and-ai-crowd.md) — 掌握 `PhysicsWorld` + KCC、`FlowFieldGrid` + `NavRuntime` 避障与 `PieSession` 零泄漏闭环。
3. **教程 03（本篇）** — 掌握 `.ubpk` 增量打包校验、流式预算、`SaveSlotManager` / `AutosaveRing` 原子存档与 `unbound-engine-hub` 诊断工作流。

如需深入底层设计或排查特定错误码，建议继续查阅 [Crate 地图与 Feature 参考](../reference/crate-map-and-features.md) 与 [领域术语表 (`GLOSSARY.md`)](../../GLOSSARY.md)。

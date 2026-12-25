# 资产管线、依赖图与增量 ShipCook 指南

`unbound-engine-assets` 是 L1 纯 CPU、零 GPU/窗口依赖的资产与场景子系统。它通过统一的 `AssetSource` / `AssetServer` / `Handle<T>` 抽象平滑衔接 **开发态直读热重载（Dev）** 与 **发行态只读打包（Ship `.ubpk`）**，并在 Wave-4 引入了确定性资产依赖图 `AssetDependencyGraph` 与增量 `ShipCook` 管线。

---

## 1. 双模 VFS 与 `.meta` 稳定标识架构

### 1.1 `AssetUid` 与分散式 `.meta` 边车

- 每个源资产文件旁维护一份同路径 `.meta` 文本边车，记录稳定 `AssetUid`、逻辑类型 `AssetKind`、原始 `source_path` 与 `import_settings`。
- 运行时统一通过 `AssetUid` 或 `AssetRef`（`AssetUid` 优先、路径兜底）寻址，彻底消除运行期源路径硬编码。
- 资产句柄 `Handle<T>` 携带 `(AssetUid, generation)` 代际校验；资产被 `AssetServer::unload` 卸载后代际递增，旧句柄自动失效。

### 1.2 `AssetSource` 双模对照表

| 维度 | Dev 模式（`DevFsSource`） | Ship 模式（`ShipVfsSource`） |
| :--- | :--- | :--- |
| `PipelineMode` | `PipelineMode::Dev` | `PipelineMode::Ship` |
| 构造入口 | `AssetServer::from_dev_dir(root, scan_options)` | `AssetServer::from_ship_pack_file(path)` / `from_ship_pack_bytes(bytes)` |
| 底层介质 | 源资产目录 + `.meta` 边车直读 | 离线 Cook 产出的只读 `.ubpk` 归档（魔数 `COOK_PACK_MAGIC = b"UBPK"`，版本 `COOK_PACK_VERSION = 1`） |
| 完整性校验 | 扫描时计算每个资产的 `BLAKE3` 内容哈希 | Manifest `CRC32` + 单条目载荷 `CRC32` + 归档级 `BLAKE3` |
| 变更与热重载 | `poll_dev_changes` 基于 `BLAKE3` 精确跳过空保存 | 只读，`refresh_changed_paths()` 恒返回空列表 |
| 默认校验严格度 | `ValidationMode::Dev`（收集告警与错误，不阻塞开发态） | `ValidationMode::ShipCook`（任一缺失 `.meta`、断链、重复 UID 或依赖环直接报错） |

---

## 2. `AssetDependencyGraph` 环检测与反向失效

`crates/unbound-engine-assets/src/dep_graph.rs` 提供 100% 纯 CPU 确定性依赖图（内部仅使用 `BTreeSet` 与 `BTreeMap`，无 `HashMap`/`HashSet` 或墙钟依赖），确保在任意边插入顺序下都产出完全一致的拓扑序列与失效集合。

### 2.1 边方向语义与核心 API 契约

- **边方向**：`add_dependency(dependent, dependency)` 表示 **`dependent` 依赖 `dependency`**（例如场景 `scene` 依赖预制体 `prefab`，或父预制体依赖子预制体）。
- **反向索引**：同步维护 `dependency -> {dependents}` 反向邻接表，当底层资产变更时快速传播失效。

| 方法 | 复杂度 / 算法 | 行为与返回契约 |
| :--- | :--- | :--- |
| `AssetDependencyGraph::from_directory(root, index)` | 扫描 `Scene` / `Prefab` | 自动抽取 `Scene -> Prefab` 与 `Prefab -> Prefab` 依赖边；`AssetServer::rebuild_dependency_graph()` 可直接基于已打开的 `AssetSource` 构建 |
| `detect_cycle(&self)` | 迭代三色 DFS，`O(V + E)` | 无栈溢出风险；若存在环路（含自环 `[A, A]`），返回闭合 `Vec<AssetUid>` 环链（首尾相等，如 `[A, B, C, A]`） |
| `validate_acyclic(&self)` | 基于 `detect_cycle` | 存在环路时返回 `Err(AssetError::DependencyCycle { chain })` |
| `topological_order(&self)` | Kahn 拓扑排序（`BTreeSet` 最小字典序弹出） | 返回全图拓扑序（**被依赖方在前，依赖方在后**）；有环时返回 `DependencyCycle` |
| `affected_dependents(&self, changed)` / `affected_dependents_batch(&self, changed)` | 反向 BFS + 子集环检测 + 拓扑排序 | 返回受 `changed` 传递影响的全部下游依赖者（不含 `changed` 自身），**自动对菱形依赖去重**并保证拓扑序 |
| `invalidation_order(&self, changed)` | 反向闭包拓扑排序 | 返回包含 `changed` 根资产本身及其全部下游依赖者的完整失效重煮/重载顺序 |

### 2.2 菱形依赖反向失效与环检测示例

```rust
use unbound_engine::assets::{AssetDependencyGraph, AssetError, AssetUid};

fn inspect_dependency_graph() -> Result<(), AssetError> {
    let leaf = AssetUid::from_u128(1);
    let mid_a = AssetUid::from_u128(2);
    let mid_b = AssetUid::from_u128(3);
    let scene = AssetUid::from_u128(4);

    let mut graph = AssetDependencyGraph::new();
    // 菱形拓扑：scene -> {mid_a, mid_b, leaf}，mid_a -> leaf，mid_b -> leaf
    graph.add_dependency(scene, mid_a);
    graph.add_dependency(scene, mid_b);
    graph.add_dependency(scene, leaf);
    graph.add_dependency(mid_a, leaf);
    graph.add_dependency(mid_b, leaf);

    // 1. O(V + E) 环检测
    graph.validate_acyclic()?;

    // 2. 反向失效：leaf 变更时，下游按依赖拓扑序去重输出 [mid_a, mid_b, scene]
    let affected = graph.affected_dependents(leaf)?;
    assert_eq!(affected, vec![mid_a, mid_b, scene]);

    // 3. 含根资产的完整失效重煮顺序：[leaf, mid_a, mid_b, scene]
    let order = graph.invalidation_order(&[leaf])?;
    assert_eq!(order, vec![leaf, mid_a, mid_b, scene]);

    // 4. 引入环路时立即返回闭合环链
    graph.add_dependency(leaf, scene);
    assert!(matches!(
        graph.validate_acyclic(),
        Err(AssetError::DependencyCycle { .. })
    ));
    Ok(())
}
```

---

## 3. 增量 `ShipCook`（`.ubpk` 打包与 `CookReport`）

全量 `cook_directory` 每次都会重新校验并读取全部源资产。增量 `ShipCook` 结合基线 `.ubpk` 归档、资产 `BLAKE3` 摘要与 `AssetDependencyGraph` 反向失效，跳过未变动且无上游失效的资产并直接复用基线载荷与 `CRC32`，同时保证 **增量产出的 `.ubpk` 字节流与全量 `cook_directory_to_bytes` 逐字节完全一致**。

### 3.1 `CookEntryStatus` 决策分类

| 状态枚举 | 判定条件 | 增量执行行为 |
| :--- | :--- | :--- |
| `CookEntryStatus::Added` | 基线 `.ubpk` 中不存在该 `AssetUid` | 执行完整 `ShipCook` 校验、读取载荷并写入新归档 |
| `CookEntryStatus::Rebuilt` | 资产内容 `BLAKE3`、`kind`、`path`、`source_path` 或 `import_settings` 任一项变化 | 执行完整 `ShipCook` 校验并重新打包 |
| `CookEntryStatus::DependencyInvalidated` | 自身字节与元数据未变，但位于直接变更资产的反向依赖闭包中 | 重新执行 `ShipCook` 校验（如场景/Prefab 展开）并打包 |
| `CookEntryStatus::SkippedUnchanged` | 内容 `BLAKE3` 与全部元数据匹配且无上游失效 | **跳过重复校验与磁盘重读**，直接复用基线 `.ubpk` 已验证载荷与 `CRC32` |

### 3.2 确定性规划、执行与归档差异对比

- **规划阶段**：`plan_incremental_ship_cook(source_root, previous_ubpk, options)` 返回 `IncrementalCookPlan`（含 `to_cook`、`skipped_unchanged`、`removed` 与 `is_noop()`）。
- **执行阶段**：`cook_directory_incremental(source_root, output_pak, previous_pak, options)` 或内存版 `cook_directory_incremental_to_bytes(...)` 返回确定性 `CookReport`。
- **零墙钟抖动**：`CookReport` 与 `IncrementalCookPlan` 均不含墙钟耗时字段，并内置 `to_deterministic_ron()` 输出逐字节稳定的 RON 报告，适合提交到 CI 审计或构建缓存。
- **跨版本归档对比**：`diff_ubpk_bytes(old_bytes, new_bytes)` / `diff_ship_vfs(&old_vfs, &new_vfs)` / `old_vfs.diff(&new_vfs)` 返回 `UbpkManifestDiff`，支持查询 `is_empty()`、`changed_count()` 与 `payload_byte_delta()`。

```rust
use std::path::Path;
use unbound_engine::assets::{
    CookEntryStatus, CookOptions, cook_directory_incremental, diff_ubpk_bytes,
    plan_incremental_ship_cook,
};

fn run_incremental_ship_cook(
    assets_dir: &Path,
    prev_pak: &Path,
    next_pak: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    let options = CookOptions::default(); // 默认 allow_missing_meta = false（严格 ShipCook 模式）

    // 1. 先规划增量计划（可用于 CI 干跑或判断是否无变更）
    let prev_bytes = if prev_pak.exists() {
        Some(std::fs::read(prev_pak)?)
    } else {
        None
    };
    let plan = plan_incremental_ship_cook(assets_dir, prev_bytes.as_deref(), options)?;
    if plan.is_noop() {
        println!("资产无变更，无需重新 Cook");
    }

    // 2. 执行增量 Cook 并写出 .ubpk
    let report = cook_directory_incremental(
        assets_dir,
        next_pak,
        prev_pak.exists().then_some(prev_pak),
        options,
    )?;
    println!(
        "cooked={} skipped={} removed={} total_bytes={}",
        report.cooked_count,
        report.skipped_unchanged_count,
        report.removed_count,
        report.total_bytes,
    );

    // 3. 导出零墙钟抖动的确定性 RON 报告
    let _report_ron = report.to_deterministic_ron()?;

    // 4. 若存在旧包，计算两个 .ubpk 归档的清单差异
    if let Some(old_raw) = prev_bytes {
        let new_raw = std::fs::read(next_pak)?;
        let diff = diff_ubpk_bytes(&old_raw, &new_raw)?;
        println!(
            "ubpk diff: changed={} byte_delta={}",
            diff.changed_count(),
            diff.payload_byte_delta()
        );
    }

    // 检查是否包含因依赖触发的重煮条目
    let dep_invalidated_count = report
        .entries
        .iter()
        .filter(|entry| entry.status == CookEntryStatus::DependencyInvalidated)
        .count();
    println!("dependency_invalidated={dep_invalidated_count}");
    Ok(())
}
```

---

## 4. 热重载原子保旧回退策略

开发期编辑场景、配置或外部美术资源时，常遇到编辑器连续多次保存（抖动）或文件写入尚未落盘完成（半写损坏）的场景。`AssetServer` 结合 `ReloadDebounceQueue` 提供**纯逻辑时钟驱动、零崩溃、原子保旧**的热重载闭环。

### 4.1 关键机制与默认参数

| 机制 | 默认值 / 符号 | 行为保证 |
| :--- | :--- | :--- |
| **防抖合并窗口** | `DEFAULT_RELOAD_DEBOUNCE_MS = 150`（可由 `set_reload_debounce_ms` 调整） | 同一路径在窗口内多次触发 `notify_path_changed` / `poll_dev_changes` 仅保留最新到期时间戳 |
| **空保存跳过** | `BLAKE3` 内容哈希比对 | 字节内容未变化时直接计入 `ReloadReport::skipped_unchanged`，**不递增资产版本号**，不触发事件 |
| **半写阶梯退避重试** | `DEFAULT_RELOAD_RETRY_BACKOFF_MS = [50, 100, 200]`（可由 `set_reload_retry_backoff_ms` 调整） | 首次读取或解码失败时不立即报错，按 `50ms → 100ms → 200ms` 最多重试 3 次，期间始终保持旧有效资产可用 |
| **原子替换与保旧回退** | `AssetReloaded` / `AssetReloadFailed` | 新载荷解码成功后才原子替换槽位并递增版本号；若 3 次重试全部耗尽，**保留上一份有效数据且版本号不变（`kept_version`）**，向 `EventRegistry` 广播 `AssetReloadFailed` |
| **开发态占位降级** | `AssetServer::load_or_fallback::<T>` | 首次加载坏资产时不 panic，返回实现 `FallbackAsset` 的内置占位资产有效句柄及 `Option<AssetError>`，待文件修复保存后可无缝热重载恢复 |
| **PIE 退出零泄漏** | `AssetServer::clear_pending_reloads()` / `AssetsReloadPieParticipant` | 退出 PIE 时清空全部待防抖与待重试队列，防止试玩态残留热重载任务污染编辑态 |

### 4.2 确定性热重载驱动示例

```rust
use unbound_engine::assets::{AssetReloadFailed, AssetReloaded, AssetServer, ScanOptions, TextAsset};
use unbound_engine::core::EventRegistry;

fn drive_deterministic_hot_reload(
    server: &mut AssetServer,
    events: &mut EventRegistry,
    now_ms: u64,
) -> Result<(), Box<dyn std::error::Error>> {
    // 1. 扫描 Dev 目录变更（基于 BLAKE3 跳过空保存）并入队防抖
    let _changed_paths = server.poll_dev_changes(now_ms)?;

    // 2. 在逻辑时钟推进到到期时刻后执行原子热重载
    let report = server.process_reloads(now_ms + 150, Some(events));

    for ev in &report.reloaded {
        println!("热重载成功: {} -> v{}", ev.path, ev.new_version);
    }
    if report.retries_scheduled > 0 {
        println!(
            "检测到 {} 个半写/临时解析失败路径，已排入 50/100/200ms 退避重试（当前旧资产继续生效）",
            report.retries_scheduled
        );
    }
    for fail in &report.failed {
        println!(
            "热重载重试耗尽，已触发原子保旧: {} 保留 v{}，原因: {}",
            fail.path, fail.kept_version, fail.error
        );
    }

    // 3. 若已安装 AssetsPlugin，也可从 EventRegistry 读取 AssetReloaded / AssetReloadFailed 广播
    let _reloaded_events: &[AssetReloaded] = events.read::<AssetReloaded>();
    let _failed_events: &[AssetReloadFailed] = events.read::<AssetReloadFailed>();
    Ok(())
}

fn open_dev_server_example(root: &std::path::Path) -> Result<AssetServer, Box<dyn std::error::Error>> {
    let mut server = AssetServer::from_dev_dir(root, ScanOptions::default())?;
    let handle = server.load_by_path::<TextAsset>("config/rules.ron")?;
    let _initial_version = server.asset_version(handle);
    Ok(server)
}
```

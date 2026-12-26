# Modding、VFS 三层覆盖栈与确定性流式预算指南

本文面向需要构建 **DLC / Mod / 热修补丁分层覆盖加载** 与 **确定性内存/带宽流式预算** 的 `unbound-engine` 工作室研发团队。所有类型名、常量、方法签名、冲突分类、CLI 命令与退出码均基于当前 `main` 主干源码核验（`crates/unbound-engine-assets` 与 `crates/unbound-engine-hub`）。

> 相关延伸阅读：[资产管线、依赖图与增量 ShipCook 指南](./assets-and-ship-cook.md) · [性能剖析、预算配置与优化指南](./performance-profiling-and-budgets.md) · [`unbound-engine-hub` CLI 参考手册](../reference/hub-cli-reference.md)

---

## 1. 架构定位：为什么把 VFS 覆盖栈与流式预算解耦

`unbound-engine-assets` 在保持 **100% 纯 CPU、零 GPU/窗口依赖、零非确定性哈希表遍历** 的前提下，将运行时资产访问拆分为两套正交且可组合的机制：

1. **虚拟挂载覆盖栈（`VirtualMountStack`）**：统一屏蔽散文件目录（`DirectoryMount`）、只读发布包（`ShipVfsMount`）与内存补丁（`MemoryMount`）的存储差异，以确定性分层优先级决定“某逻辑路径最终命中哪一层”，并输出结构化冲突审计报告（`MountConflictReport`）。
2. **确定性流式预算（`AssetStreamingScheduler` / `MemoryBudgetManager` / `PriorityStreamingQueue`）**：独立于后台线程抖动与墙钟时间，按逻辑 tick、优先级与字节上限严格控制常驻内存（`max_resident_bytes`）、单步加载字节（`max_bytes_per_step`）与单步加载数（`max_loads_per_step`），并通过 `state_digest()` 纳入确定性校验。

---

## 2. VFS 分层覆盖栈与优先级模型

`crates/unbound-engine-assets/src/virtual_mounts.rs` 定义了完整的分层覆盖语义：在经典 **Base → DLC → Mod** 三层内容栈之上，还预留了最高优先级的 **Patch** 热修层，确保官方紧急修复可以无条件覆盖低层内容。

### 2.1 `MountLayerTier` 与内置优先级基线

| 枚举变体 | 默认基准常量 | 有效优先级计算 `effective_priority()` | 排序主秩（越高越优先） | 典型使用场景 |
| :--- | :--- | :--- | :---: | :--- |
| `MountLayerTier::Base` | `MOUNT_PRIORITY_BASE = 0` | `0` | `0` | 本体基础资产（通常挂载自只读 `ShipVfsMount`） |
| `MountLayerTier::Dlc(offset)` | `MOUNT_PRIORITY_DLC = 50` | `50.saturating_add(offset)` | `1` | 官方扩展包 / 赛季内容包 |
| `MountLayerTier::Mod(offset)` | `MOUNT_PRIORITY_MOD = 100` | `100.saturating_add(offset)` | `2` | 社区 Mod / 创意工坊覆盖包 |
| `MountLayerTier::Patch(offset)` | `MOUNT_PRIORITY_PATCH = 200` | `200.saturating_add(offset)` | `3` | 官方热修 / 紧急数据覆写层 |

### 2.2 确定性解析与同优先级决胜规则

`VirtualMountStack` 内部使用 `BTreeMap<(u8, i32, String), MountedLayer>` 存储挂载点，按 `(tier_rank, tier_priority, mount_id)` 升序排列，读取时**逆序遍历**（从最高优先级向最低优先级查找）：

- **跨层覆盖**：`Patch > Mod > Dlc > Base`；即使 `Dlc(1000)` 的数值偏大，其主秩 `1` 仍低于 `Mod(0)` 的主秩 `2`，杜绝数值溢出越层。
- **同层不同优先级**：同属 `Mod(offset)` 时，`offset` 较大者胜出（例如 `Mod(20)` 覆盖 `Mod(10)`）。
- **同层同优先级决胜**：当两个挂载点拥有完全相同的 `(tier_rank, tier_priority)` 时，**字典序较大的 `mount_id` 胜出**（因为 `BTreeMap::values().rev()` 逆序遍历），同时在冲突报告中被显式标记为 `SamePriorityModConflict` 或 `SamePriorityLayerConflict`。
- **兼容原始整数挂载**：使用 `mount(mount_id, priority, backend)` 时，引擎通过 `MountLayerTier::from_raw_priority(priority)` 自动归类（`>= 200` 为 `Patch`，`>= 100` 为 `Mod`，`>= 50` 为 `Dlc`，其余为 `Base`）；推荐使用 `mount_tier` / `mount_memory_tier` 显式声明层级。
- **幂等重挂与卸载**：重复挂载同名 `mount_id` 会先卸载旧层并返回 `Option<MountDescriptor>`；调用 `unmount(mount_id)` 可在运行期热卸指定 Mod 层。

---

## 3. 虚拟路径安全契约与三种挂载后端

### 3.1 路径规范化与防目录穿越校验

所有挂载读写均强制经过 `normalize_virtual_path`（文件路径）或 `normalize_virtual_dir_path`（目录路径）校验，违规即返回 `Err(AssetError::InvalidPath { path, message })`：

- 自动将反斜杠 `\` 规范化为 `/`，折叠多余斜杠与 `.` 段。
- **拒绝路径穿越**：禁止任何 `..` 路径段、前导 `/` 或 `\`（绝对路径 / UNC 路径）以及 Windows 盘符前缀（如 `C:\...`）。
- **拒绝危险字符与畸形段**：禁止 NUL 字节与控制字符、禁止 `: * ? " < > |`、禁止路径段首尾空白或尾部句点（`.` 自身除外），且文件路径不能以 `/` 结尾。
- **长度上限**：虚拟路径最大 `4096` 字节；`mount_id` 不能为空/纯空白、不能含控制字符，且最大 `256` 字节。

### 3.2 `VirtualMountBackend` 三种内置实现

| 后端类型 | 构造方式 | 适用场景 | 确定性保障 |
| :--- | :--- | :--- | :--- |
| `ShipVfsMount` | `ShipVfsMount::from_ship_vfs(ship_vfs)` | 本体与官方 DLC 的离线 `.ubpk` 只读归档 | 基于 `ShipVfsSource` 的 `AssetIndex` 构建有序 `BTreeSet<String>`，读取时经过 CRC32 校验 |
| `DirectoryMount` | `DirectoryMount::open(dir_path)` | 开发态目录覆盖、玩家本地散文件 Mod 目录 | 递归扫描时对目录项执行 `entries.sort()` 并存入 `BTreeSet<String>`，拒绝非 UTF-8 相对路径 |
| `MemoryMount` | `MemoryMount::new()` + `insert(path, bytes)` | 无头单元测试、运行期内存热修、A/B 数值覆写 | 内部采用 `BTreeMap<String, Vec<u8>>`，零磁盘 I/O |

### 3.3 实战示例：组装 Base + DLC + Mod + Patch 覆盖栈

```rust
use unbound_engine::assets::{
    AssetError, DirectoryMount, MemoryMount, MountLayerTier, ShipVfsMount, ShipVfsSource,
    VirtualMountStack,
};

fn build_modded_vfs(
    base_ubpk_bytes: Vec<u8>,
    dlc_ubpk_bytes: Vec<u8>,
    user_mod_dir: &std::path::Path,
) -> Result<VirtualMountStack, AssetError> {
    let mut stack = VirtualMountStack::new();

    // 1. Base 层：只读本体 .ubpk
    let base_src = ShipVfsSource::from_bytes(base_ubpk_bytes)?;
    stack.mount_tier(
        "base-core",
        MountLayerTier::Base,
        Box::new(ShipVfsMount::from_ship_vfs(base_src)?),
    )?;

    // 2. DLC 层：官方扩展包 .ubpk
    let dlc_src = ShipVfsSource::from_bytes(dlc_ubpk_bytes)?;
    stack.mount_tier(
        "dlc-winter",
        MountLayerTier::Dlc(10),
        Box::new(ShipVfsMount::from_ship_vfs(dlc_src)?),
    )?;

    // 3. Mod 层：本地目录 Mod（高优先级）
    let mod_mount = DirectoryMount::open(user_mod_dir)?;
    stack.mount_tier("mod-balance-overhaul", MountLayerTier::Mod(10), Box::new(mod_mount))?;

    // 4. Patch 层：内存紧急热修（最高优先级，覆盖所有下层）
    let mut hotfix = MemoryMount::new();
    hotfix.insert("tables/weapons.ron", b"(damage_scale: 1.0)".to_vec())?;
    stack.mount_memory_tier("hotfix-2026-12", MountLayerTier::Patch(0), hotfix)?;

    // 解析命中元数据与实际载荷
    let resolved = stack.read_resolved("tables/weapons.ron")?;
    assert_eq!(resolved.mount_id, "hotfix-2026-12");

    // 按优先级从高到低追踪该路径的完整覆盖链
    let chain = stack.resolve_layer_chain("tables/weapons.ron")?;
    assert_eq!(chain[0].mount_id, "hotfix-2026-12");

    // 合并后的虚拟目录浏览（按名称与是否目录排序）
    let _entries = stack.list_directory("tables")?;
    Ok(stack)
}
```

---

## 4. Mod 冲突检测与确定性审计报告

加载多个社区 Mod 时，静默覆盖是最常见的玩法崩溃与数值失衡根源。`VirtualMountStack` 提供零墙钟、全确定性的冲突审计能力：

- `detect_conflicts() -> MountConflictReport`：扫描全部挂载层，对每一个被 2 个及以上挂载点提供的虚拟路径生成 `AssetConflictRecord`。
- `detect_mod_conflicts() -> MountConflictReport`：仅保留胜出层或被遮蔽层涉及 `MountLayerTier::Mod(_)` 的冲突记录，便于 Mod 管理器直接向玩家展示风险。
- 便捷查询与导出：`report.has_same_priority_conflicts()`、`report.conflicts_for_path(path)`、`report.conflicts_involving_mount(mount_id)`、`report.mod_conflicts()` 以及 `report.to_deterministic_ron()`。

### 4.1 `AssetConflictKind` 全量分类表

| 枚举变体 | 触发条件 | 工作室建议处理策略 |
| :--- | :--- | :--- |
| `DlcOverridesBase` | DLC 覆盖 Base | 预期行为，记录审计日志 |
| `DlcOverridesDlc` | 高优先级 DLC 覆盖低优先级 DLC | 核对 DLC 发布顺序与依赖清单 |
| `ModOverridesBase` | Mod 覆盖 Base | 常规 Mod 生效，信息级展示 |
| `ModOverridesDlc` | Mod 覆盖 DLC | 提示 Mod 依赖对应 DLC 版本 |
| `ModOverridesMod` | 高优先级 Mod 覆盖低优先级 Mod | 在 Mod 加载器中标黄提示覆盖关系 |
| `SamePriorityModConflict` | 多个同优先级 Mod 争抢同一路径 | **高危告警**：`same_priority_contenders` 列出全部竞争者，要求用户调整加载顺序 |
| `PatchOverridesLayer` | Patch 热修层覆盖任意下层 | 官方热修生效，保留审计记录 |
| `SamePriorityLayerConflict` | 非 Mod 层出现同优先级路径竞争 | **配置错误**：CI 或启动预检应阻断 |
| `LayerOverride` | 其他合法跨层覆盖兜底分类 | 常规审计记录 |

```rust
use unbound_engine::assets::{AssetConflictKind, MemoryMount, MountLayerTier, VirtualMountStack};

fn audit_mod_load_order() {
    let mut stack = VirtualMountStack::new();

    let mut mod_a = MemoryMount::new();
    mod_a.insert("configs/loot.ron", b"(drop_rate: 0.2)".to_vec()).unwrap();
    let mut mod_b = MemoryMount::new();
    mod_b.insert("configs/loot.ron", b"(drop_rate: 0.8)".to_vec()).unwrap();

    // 两个 Mod 使用相同 Mod(0) 优先级 -> 触发 SamePriorityModConflict
    stack.mount_memory_tier("mod-a", MountLayerTier::Mod(0), mod_a).unwrap();
    stack.mount_memory_tier("mod-b", MountLayerTier::Mod(0), mod_b).unwrap();

    let report = stack.detect_mod_conflicts();
    assert!(report.has_same_priority_conflicts());
    assert_eq!(report.mod_vs_mod_conflict_count, 1);

    let record = report.conflicts_for_path("configs/loot.ron").unwrap();
    assert_eq!(record.kind, AssetConflictKind::SamePriorityModConflict);
    // 字典序较大者胜出："mod-b" > "mod-a"
    assert_eq!(record.winner.mount_id, "mod-b");
    assert_eq!(record.same_priority_contenders, vec!["mod-b", "mod-a"]);
}
```

---

## 5. 确定性流式预算与内存常驻管理

`crates/unbound-engine-assets/src/streaming.rs` 提供了一套完全确定性的资产流式调度与内存预算组件，避免“异步加载完成时机漂移导致回放失步或帧时间毛刺”。

### 5.1 核心配置常量与五档优先级

| 常量 / 枚举 | 默认值 / 序值 | 语义说明 |
| :--- | :--- | :--- |
| `DEFAULT_MAX_RESIDENT_BYTES` | `64 * 1024 * 1024`（64 MiB） | 常驻资产总字节上限 |
| `DEFAULT_MAX_BYTES_PER_STEP` | `4 * 1024 * 1024`（4 MiB） | 单次 `step()` 允许加载的字节预算（`0` 表示不限制单步字节） |
| `DEFAULT_MAX_LOADS_PER_STEP` | `16` | 单次 `step()` 允许加载的最大资产数量（`0` 表示不限制单步数量） |
| `StreamingPriority::Critical` | `0` | 最高优先级（当前关卡必备资源、玩家主角色） |
| `StreamingPriority::High` | `1` | 即将进入视野的高优资产 |
| `StreamingPriority::Normal` | `2`（`#[default]`） | 常规场景流式加载 |
| `StreamingPriority::Low` | `3` | 远景 / 次要装饰预取 |
| `StreamingPriority::Background` | `4` | 最低优先级后台预热 |

### 5.2 调度顺序、去重提权与 LRU 淘汰规则

`AssetStreamingScheduler`（以及可独立复用的底层组件 `PriorityStreamingQueue` 与 `MemoryBudgetManager`）遵循以下严格确定性契约：

1. **三元组排序键**：待加载队列按 `(priority, logical_tick, uid)` 升序出队——优先级越高越先加载；同优先级按请求入队的 `logical_tick` 先进先出；同 tick 按 `AssetUid` 升序决胜。
2. **命中缓存与去重提权**：
   - 若请求的 `uid` 已常驻，`enqueue()` 直接调用 `touch(uid, logical_tick)` 刷新其 LRU 时间戳并递增 `telemetry.cache_hits`。
   - 若 `uid` 已在等待队列中，`enqueue()` 会更新 `byte_len` 并递增 `telemetry.deduped_requests`；若新请求优先级更高（或同优先级 tick 更早），自动提权（在 `PriorityStreamingQueue::enqueue` 中返回 `EnqueueOutcome::DedupedUpgraded`，否则 `DedupedKept`）。
3. **单步预算与单资产超限**：
   - 若单个资产 `byte_len > max_resident_bytes`，直接在 `step()` 中拒绝并记入 `report.rejected_oversized`（在 `MemoryBudgetManager::try_admit` 中返回 `BudgetAdmitOutcome::Oversized`）。
   - 单步已加载至少 1 个资产后，若继续加载下一个资产会超过 `max_bytes_per_step`，则本步停止并留待下一 tick（保证单步至少推进一个小于常驻上限的资产，避免永久饥饿）。
4. **Pin 保护与确定性 LRU 淘汰**：
   - `pin(uid)` / `unpin(uid)` 维护引用计数；`pin_count > 0` 的常驻资产会从 `lru_unpinned` 集合移除，**绝对不会被淘汰**。
   - 空间不足时，按 `(last_used_tick, uid)` 升序弹出未 Pin 资产；若 `evictable_bytes() < needed`，则本次准入被阻塞：在 `AssetStreamingScheduler::step()` 中记入 `report.deferred_budget_exhausted` 与 `telemetry.eviction_blocked_by_pins`（在 `MemoryBudgetManager::try_admit` 中返回 `BudgetAdmitOutcome::BlockedByPins`）。
5. **PIE 零残留与哈希摘要**：
   - `AssetStreamingScheduler::reset_for_pie()` 一键清空队列、常驻表、Pin 计数与遥测；`state_digest() -> [u8; 32]` 对配置、常驻表、等待队列、Pin 表与全部遥测计数器计算 BLAKE3 摘要。

### 5.3 实战示例：每帧预算推进与遥测检查

```rust
use unbound_engine::assets::{
    AssetStreamingScheduler, AssetUid, StreamingBudgetConfig, StreamingPriority,
};

fn drive_streaming_budget() {
    let config = StreamingBudgetConfig::new(
        16 * 1024 * 1024, // 常驻上限 16 MiB
        2 * 1024 * 1024,  // 单步上限 2 MiB
        8,                // 单步最多 8 个资产
    );
    let mut scheduler = AssetStreamingScheduler::new(config);

    let hero_uid = AssetUid::from_u128(101);
    let prop_uid = AssetUid::from_u128(202);

    // 锁定主角核心资产，防止在场景切换时被 LRU 误淘汰
    scheduler.pin(hero_uid);
    scheduler.enqueue(hero_uid, StreamingPriority::Critical, 1, 1024 * 1024);
    scheduler.enqueue(prop_uid, StreamingPriority::Normal, 1, 512 * 1024);

    // 在固定步进 tick 驱动流式预算
    let report = scheduler.step(1);
    assert_eq!(report.loaded, vec![hero_uid, prop_uid]);
    assert!(report.deferred_budget_exhausted.is_empty());

    // 查询常驻遥测快照（utilization_bps 以万分比为单位，如 5000 = 50.00%）
    let snap = scheduler.residency_snapshot();
    assert_eq!(snap.pinned_count, 1);
    assert_eq!(snap.unpinned_count, 1);
    assert_eq!(snap.resident_bytes, 1536 * 1024);

    // 确定性状态摘要，可用于跨进程/双跑一致性校验
    let _digest: [u8; 32] = scheduler.state_digest();
}
```

### 5.4 与 `AssetServer` 及独立 `MemoryBudgetManager` 的协同

- `AssetServer` 内置了默认配置的 `AssetStreamingScheduler`，可通过 `server.streaming_scheduler()` 与 `server.streaming_scheduler_mut()` 直接调整预算、Pin 关键资产或在固定步进系统中调用 `step(tick)`。
- 若自定义子系统（例如外部流式音频块或地形瓦片缓存）只需纯常驻预算追踪而不需要优先级队列，可直接使用轻量级的 `MemoryBudgetManager`（提供 `try_admit`、`can_accommodate`、`set_max_resident_bytes`、`evict_to_budget`、`snapshot` 与 `state_digest`）。

---

## 6. Mod / DLC 发布打包与 `unbound-engine-hub` 校验闭环

在将本体、DLC 或社区 Mod 打包为 `.ubpk` 并接入 `ShipVfsMount` 前，统一通过 `unbound-engine-hub` 执行离线校验与差量审计：

```bash
# 1. 以严格 ShipCook 模式校验 Mod/DLC 源资产目录（检查 .meta、断链、重复 UID 与依赖环）
unbound-engine-hub validate ./mods/winter-pack --mode ship-cook --json

# 2. 离线烘焙确定性 .ubpk 归档（可供 ShipVfsSource / ShipVfsMount 直接挂载）
unbound-engine-hub cook ./mods/winter-pack ./dist/winter-pack.ubpk --json

# 3. 校验 .ubpk 归档魔数（UBPK v1）、Manifest CRC32、载荷 CRC32 与归档 BLAKE3
unbound-engine-hub bundle-verify ./dist/winter-pack.ubpk --json

# 4. 对比新旧版本 .ubpk 差异（CI 门禁可加 --fail-on-changes 在发生变更时返回退出码 10）
unbound-engine-hub bundle-diff ./dist/winter-pack-v1.ubpk ./dist/winter-pack.ubpk --json
```

### 相关 CLI 退出码速查

| 退出码 | 常量名 | 触发场景与处置动作 |
| :---: | :--- | :--- |
| `0` | `EXIT_OK` | 校验、烘焙或对比通过 |
| `2` | `EXIT_INVALID_ARGS` | CLI 参数非法或非 UTF-8 |
| `3` | `EXIT_IO` | 源目录或 `.ubpk` 文件读写失败 |
| `4` | `EXIT_VALIDATION_FAILED` | `validate` 发现错误级资产诊断，按 JSON `issues` 修复 |
| `9` | `EXIT_BUNDLE_FAILED` | `bundle-verify` 校验失败（损坏、CRC32/BLAKE3 不匹配或魔数非法） |
| `10` | `EXIT_BUNDLE_CHANGED` | `bundle-diff --fail-on-changes` 检测到预期外归档变更 |

---

## 7. 常见陷阱与排障清单

| 现象 / 错误 | 根因定位 | 解决方式 |
| :--- | :--- | :--- |
| `AssetError::InvalidPath`（含 `..` 或盘符报错） | Mod 清单中混入绝对路径、Windows 盘符或上级目录穿越 | 统一使用相对资产根路径（如 `tables/weapons.ron`），并在入库前调用 `normalize_virtual_path` 校验 |
| 两个 Mod 同时生效但结果随机不符合预期 | 两个 Mod 均挂载在相同 `MountLayerTier::Mod(0)`，按 `mount_id` 字典序隐式决胜 | 启动后立即调用 `stack.detect_mod_conflicts()`，当 `has_same_priority_conflicts()` 为真时按用户加载顺序赋予递增 `Mod(idx)` |
| `StreamingStepReport::deferred_budget_exhausted` 持续增长 | 常驻预算几乎全部被 `pin()` 锁定，`evictable_bytes()` 不足以容纳新资产 | 检查 `residency_snapshot().pinned_bytes` 与 `pinned_count`，确保切场景时成对调用 `unpin(uid)` 或放宽 `max_resident_bytes` |
| 某大纹理始终无法加载并出现在 `rejected_oversized` | 单资产 `byte_len > config.max_resident_bytes` | 拆分/压缩资产尺寸，或调高 `StreamingBudgetConfig::max_resident_bytes` |
| 退出 PIE 后流式遥测或常驻表残留 | 未在 PIE 退出回调中清理调度器状态 | 在 PIE 退出链路调用 `scheduler.reset_for_pie()`（或 `MemoryBudgetManager::reset()`） |

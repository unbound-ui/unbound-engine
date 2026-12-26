# ADR：SaveGame 存档槽位、跨版本 Schema 迁移与坏档自愈规范

- **状态**：已采纳（Accepted）
- **日期**：2026-12-27
- **承接**：[ADR-0001](./0001-next-gen-architecture-baseline.md)（[#52](https://github.com/unbound-ui/unbound-engine/issues/52) 存档基线）、[#228](https://github.com/unbound-ui/unbound-engine/issues/228)（Milestone #12 · E5 可扩展生态与远期演进）
- **关联施工规格**：[#296](https://github.com/unbound-ui/unbound-engine/issues/296)（`[Spec][E5-4]`）

---

## 1. 背景与现状基线核查

面向商业级单机与中轻量 3D/2.5D 游戏发行，存档子系统是玩家资产安全的最后一道防线：任何一次断电写坏、版本升级断链、降级误覆盖或跨设备云同步覆盖，都会直接造成不可逆的进度损失。

对 `crates/unbound-engine-persist` 现状源码（`main`）只读核查后，既有能力与商业级缺口如下：

### 1.1 已有真实实现基线

| 能力域 | 现状模块 | 已落地关键实现 |
| :--- | :--- | :--- |
| **规范化 RON 与场景/Prefab 序列化** | `canonical_ron.rs`、`scene.rs`、`id.rs` | `canonical_pretty_config()`（4 空格、`LF` 换行、`struct_names(false)`）、`verify_ron_roundtrip_stability`（`encode -> decode -> re-encode -> re-decode` 逐字节与 BLAKE3 校验）、`validate_ron_text_safety`（UTF-8、嵌套深度上限 `DEFAULT_MAX_NESTING_DEPTH = 64`、拒绝 `NaN`/`±Inf` 非有限浮点并精准报行列与字段）；`SceneDocument`（`SCENE_SCHEMA_VERSION = 1`）与 `PrefabTemplate`（`PREFAB_SCHEMA_VERSION = 1`）全量采用 `BTreeMap`/`BTreeSet` 与 `#[serde(deny_unknown_fields)]`，经 `SceneNode.persistent_id: Option<PersistentId>` 与 `SaveData` 绑定，并提供 `extract_ron_schema_version` 与 `RonDocumentMigrator`。 |
| **BLAKE3 校验信封** | `envelope.rs` | 24 字节定长头（`ENVELOPE_FIXED_HEADER_LEN = 24`）：`ENVELOPE_MAGIC = b"UBND"`、`ENVELOPE_VERSION = 1`、`PayloadEncoding::{Ron = 1, MsgPackNamed = 2}`、`CompressionKind::None = 0`、`ChecksumKind::{Crc32 = 1, Blake3 = 2}`、`reserved = 0`、`preview_len: u16`、`schema_version: u32`、`payload_len: u64`（默认上限 `DEFAULT_MAX_PAYLOAD_BYTES = 64 MiB`），紧随 MessagePack 编码 `SlotPreview { label, playtime_ticks, saved_epoch_secs, tags }`、`payload_bytes` 及覆盖 `[0..payload_end]` 的尾部校验摘要；解码前置结构安全校验（防 RON/MessagePack 畸形容器 OOM 与超深嵌套）。 |
| **单备份原子写入与槽位管理** | `storage.rs`、`slot_manager.rs` | `AppStoragePaths`（`data/saves/`、`config/preferences.toml`）；`validate_slot_name`（1–64 ASCII 字符，屏蔽 Windows 保留设备名及路径穿越）；`atomic_write_with_backup`（预验入参完整性 → 若现有主档健康则先原子写入单份 `.ubnd.bak` → 再将新信封写入 `.ubnd-*.tmp` → `flush` + `sync_all` → 重读回验 `verify_content_digest` → 5 次退避 `persist` + Unix `sync_dir_best_effort`）；`load_with_backup_fallback` 回退单份 `.ubnd.bak`；`SaveSlotManager`（借 `SlotPreview.tags` 记录 `unbound.logical_version` / `unbound.slot_kind`）与 `AutosaveRing`（`<prefix>_<seq:06>` 滚动淘汰）。 |
| **链式迁移钩子与审计诊断** | `save.rs`、`audit.rs`、`diagnostics.rs` | `SaveData<T> { schema_version, next_persistent_id, payload }`；`MigrationRegistry`（`BTreeMap<u32, MigrationStep>`）支持 `register_typed`/`try_register_typed_named`/`register_raw`/`register_jump_raw`，静态检测 `DuplicateMigration` / `MigrationCycle` / `MigrationDowngrade` / `VersionTooNew` / `MissingMigration`；`SchemaMigrator` + `SaveCodec<T>` 支持 `dry_run_envelope_as::<T>`、`migrate_envelope` 与逐跳 BLAKE3 摘要报告；`audit_slot_directory_with_codec` 输出确定性 `BatchMigrationAuditReport`；`load_slot_with_diagnostics` 输出 `RonDiagnosticReport`。 |

### 1.2 面向商业级发行的 5 项核心缺口

1. **缺乏轻量多槽位元数据索引**：当前 `peek_header` 底层调用 `verify_and_split_envelope`，列举存档槽位时必须读取每个 `.ubnd` 全部字节并计算全量载荷校验和；槽位数增多或单档达数十 MB 时，存档菜单首屏 I/O 延迟不可控。
2. **仅单层 `.ubnd.bak` 备份且无目录写锁**：单备份无法抵御“首次写坏或逻辑污染后玩家未察觉再次覆盖保存，直接顶掉唯一健康备份”的二连事故；同时缺少目录级进程锁，存在双开或外部同步工具并发写撕裂风险。
3. **迁移停留在内存解码期，缺少事务化落盘与分域隔离**：缺乏迁移前旧版只读归档（`pre-migrate`）与 Copy-on-Migrate 原子写回契约；`MigrationRegistry` 为单一全局版本号，尚未预留与 Mod 生态（ADR-0003）衔接的子域独立 Schema 隔离口。
4. **坏档缺少隔离留证（Quarantine）、显式自愈晋升与 `VersionTooNew` 硬隔离**：当前 `load_with_backup_fallback` 仅只读回退 `.bak`，未留存坏档证据、无主档自愈修复协议；更关键的是，若主档因客户端降级触发 `PersistError::VersionTooNew`，现有回退逻辑存在误回退到旧版本 `.bak` 导致进度倒退的隐患。
5. **缺少云同步冲突解决契约**：面对 Steam Cloud / Epic / 跨设备网盘同步，缺乏基于因果血缘（设备 ID + Lamport 逻辑时钟 + 祖先摘要环）的分叉检测与玩家裁决协议，易受墙钟偏移影响导致静默丢档。

---

## 2. 架构决策

在严守 `unbound-engine` 4 层无环架构（`unbound-engine-persist` 属 L1，零 L1 互依、零网络/云 SDK 依赖、零 `HashMap`/`HashSet`、100% 纯 CPU 无头确定性可测）的前提下，确立以下 5 项核心规范。

### 2.1 多槽位元数据索引与物理目录布局

#### 物理目录布局

`<saves_root>`（即 `AppStoragePaths::saves_dir()`）统一收敛为显式子目录布局，所有路径均经 `validate_slot_name` 与单段路径组件校验：

```text
<saves_root>/
├── .save.lock                                       # 跨平台目录级独占写锁（防双开与并发撕裂）
├── index.ron                                        # 多槽位元数据加速索引（Canonical RON + BLAKE3）
├── index.ron.bak1                                   # 索引单层原子备份
├── slots/
│   ├── <slot>.ubnd                                  # 主档（单一事实源）
│   ├── <slot>.ubnd.bak1                             # 一级备份（最近一次健康旧主档）
│   └── <slot>.ubnd.bak2                             # 二级备份（次近一次健康旧主档）
├── migrations/
│   └── <slot>.v<from>.<digest8>.pre-migrate.ubnd    # 迁移前旧版本只读安全归档（按配额滚动）
├── quarantine/
│   ├── <slot>.<stage>.<digest8>.corrupt             # 损坏文件隔离留证（绝不静默删除）
│   └── <slot>.<stage>.<digest8>.diag.ron            # 对应结构化诊断摘要
└── conflicts/
    └── <slot>.conflict.<device>.<clock>.ubnd        # 云同步真实分叉远端只读副本
```

> **向后兼容策略**：若 `<saves_root>/` 根目录存在历史版本的 `<slot>.ubnd` / `<slot>.ubnd.bak`，读路径与重建索引路径按只读兼容模式识别；下次该槽位成功写入时自动迁移至 `slots/` 双备份布局，并安全清理旧位置冗余副本。

#### 索引定位原则（可重建缓存，非唯一事实源）

- **`.ubnd` 信封永远是单一事实源**；`index.ron` 仅作为存档菜单 O(1) 展示、快速排序与漂移检测的加速缓存。
- `SaveIndexDocument` 强制 `#[serde(deny_unknown_fields)]` 与 `schema_version: 1`，采用 Canonical RON 编码并附带外层/字段级 `index_digest_hex`（BLAKE3）：
  - `schema_version: u32`
  - `next_logical_version: u64`
  - `device_id: String`（本地匿名稳定标识，16 位小写 hex，不含任何个人敏感信息）
  - `slots: BTreeMap<String, SaveSlotIndexEntry>`，每条记录缓存：
    - `slot_name: String`、`kind: SaveSlotKind`（扩展支持 `Manual` / `Autosave` / `Quicksave`）
    - `logical_version: u64`、`schema_version: u32`、`envelope_digest_hex: String`、`byte_len: usize`
    - `backup_generations: u8`（`0..=2`）、`health: SlotHealth`、`conflict_pending: bool`
    - `lineage: SaveLineage`、`active_mods_digest: Option<String>`（与 ADR-0003 `VirtualMountStack::snapshot_blake3()` 对齐）
    - `preview: SlotPreview`
- **一致性自检与自动重建**：启动或打开存档列表时校验 `index.ron` 完整性并比对 `slots/` 目录文件集合与文件长度；若 `index.ron` 缺失、解析失败、摘要失配或检测到外部（如云同步）新增/变更文件，立即触发确定性 `rebuild_index_from_disk()` 全盘扫描重建并原子写回 `index.ron`，绝不因索引损坏隐藏玩家存档。

---

### 2.2 原子写入 + 双备份轮转（`.ubnd` → `.ubnd.bak1` → `.ubnd.bak2`）

任何槽位写盘（手动存档、自动存档、事务迁移写回、自愈晋升）均走统一 7 步原子事务：

1. **前置内存校验**：对新生成的信封字节执行 `verify_envelope_integrity`，校验不通过直接 Fail-Fast，零触碰磁盘。
2. **获取目录写锁**：获取 `.save.lock`（非阻塞尝试 + 有界退避重试，超时返回显式 `PersistError::DirectoryLockBusy`，严禁无锁覆盖或无限阻塞）。
3. **现存主档健康判定**：若 `slots/<slot>.ubnd` 存在，读取并执行完整 `verify_envelope_integrity`。
   - **关键不变量**：若现有主档已损坏，**跳过步骤 4–5**，严禁将坏主档轮转进 `.bak1`/`.bak2` 污染健康历史链（坏主档将在步骤 6 前先原子移入 `quarantine/` 留证）。
4. **一级备份晋升二级备份**：若 `slots/<slot>.ubnd.bak1` 存在且通过完整性校验，经 `write_file_atomic_verified_in_dir`（同目录 `.ubnd-*.tmp` → `write_all` → `flush` → `sync_all` → 重读校验 BLAKE3 → 5 次退避 `persist`）原子写入 `slots/<slot>.ubnd.bak2`，并 `sync_dir_best_effort`。
5. **健康旧主档写入一级备份**：将步骤 3 验证通过的旧主档字节经同等原子校验流程写入 `slots/<slot>.ubnd.bak1`，并 `sync_dir_best_effort`。
6. **新信封写入主档**：将新信封字节经 `write_file_atomic_verified_in_dir` 原子写入 `slots/<slot>.ubnd`，清理同槽位残留 `.tmp`，并 `sync_dir_best_effort`。
7. **刷新索引并释放锁**：原子更新 `index.ron`（同步维护 `index.ron.bak1`），释放 `.save.lock`。

#### 崩溃点安全矩阵（Crash-Safety Matrix）

| 断电/强杀发生时机 | 磁盘残留状态 | 下次启动恢复保证 |
| :--- | :--- | :--- |
| 步骤 4 中途（写 `.bak2.tmp`） | `.ubnd`(vN)、`.bak1`(vN-1) 均完整，`.bak2` 为旧值或不存在 | L0 直接读取健康主档 vN；启动自动清理 `.tmp`。 |
| 步骤 5 中途（写 `.bak1.tmp`） | `.ubnd`(vN)、`.bak2`(vN-1) 均完整，`.bak1` 仍为 vN-1 | L0 直接读取健康主档 vN；备份链无损。 |
| 步骤 6 中途（写 `.ubnd.tmp` 或 `persist` 前） | `.ubnd`(vN) 或残缺 `.tmp`，`.bak1`(vN) 与 `.bak2`(vN-1) 完整 | `.ubnd` 仍健康或通过 L1 `.bak1` 100% 恢复 vN。 |
| 步骤 6 刚完成但步骤 7（更新 `index.ron`）中途 | `.ubnd`(vN+1)、`.bak1`(vN)、`.bak2`(vN-1) 全部完整落盘 | 索引漂移自检触发 `rebuild_index_from_disk()`，无损恢复 vN+1。 |

---

### 2.3 确定性链式 Schema 版本迁移（`v1 -> v2 -> ... -> vN`）

复用并强化现有 `MigrationRegistry` 与 `SchemaMigrator`，确立商业级长生命周期存档兼容契约：

1. **编译/启动期全链静态门禁**：
   - 应用启动及 CI 回归必须执行 `codec.validate_migrations(MIN_SUPPORTED_SCHEMA_VERSION)`（底层 `validate_contiguous_range`），在加载任何玩家存档前静态拒绝：
     - 重复源版本（`DuplicateMigration`）
     - 迁移环路（`MigrationCycle`）
     - 版本降级边（`MigrationDowngrade`）
     - 中间版本断层（`MissingMigration`）
2. **迁移钩子确定性纯函数红线**：
   - 注册至 `MigrationRegistry` 的所有步进函数 `v_k -> v_{k+1}` 必须是**纯确定性映射**：禁止读取系统墙钟、随机数生成器、环境变量、文件路径或遍历 `HashMap`/`HashSet`。
   - 同一输入信封在 Windows/Linux/macOS 上运行任意次 `dry_run` 或实际迁移，每跳 `MigrationStepReport` 的 `output_digest` 与最终 `final_digest` 必须逐比特一致。
3. **Copy-on-Migrate 事务升级协议（`TransactionalSaveMigrator`）**：
   - **Step 1（只读预演与解码校验）**：在内存中执行 `v_from -> ... -> v_target` 全链转换，完成目标结构体 `T` 反序列化（`#[serde(deny_unknown_fields)]`）；若编码为 `PayloadEncoding::Ron`，额外通过 `verify_ron_roundtrip_stability` 验证规范化往返稳定性。
   - **Step 2（失败零污染）**：上述任一步骤失败（包括 `VersionTooNew`、`MissingMigration`、`MigrationFailed`、目标反序列化失败）立即中止并返回 `RonDiagnosticReport`，**原磁盘槽位、备份与索引 0 字节变动**。
   - **Step 3（迁移前只读归档）**：验证通过后，先将原始旧版本信封原子复制到 `migrations/<slot>.v<from>.<digest8>.pre-migrate.ubnd`（默认每槽位保留最近 4 份历史迁移归档，超限按最旧 FIFO 淘汰），为玩家降级回退或官方排查回归保留完整现场。
   - **Step 4（原子写回）**：按 2.2 节双备份轮转协议将升级后的 `v_target` 信封写回 `slots/<slot>.ubnd`，并在 `SlotPreview.tags` 与 `index.ron` 记录 `unbound.migrated_from = "<from>"` 与 `unbound.migration_path = "v1->v2->v3"`。
4. **分域子 Schema 扩展口（与 Mod 生态解耦）**：
   - 为支持 ADR-0003 Mod 扩展，在顶层 `SaveData<T>` 旁定义可选分域载体契约 `VersionedSubPayload { namespace: String, schema_version: u32, encoding: PayloadEncoding, payload_bytes: Vec<u8>, blake3_hex: String }`，以 `BTreeMap<String, VersionedSubPayload>` 挂载。
   - 核心游戏主 Schema 与各 `mod:<mod_id>` 子域各自独立演进版本；当某 Mod 被卸载或版本不兼容时，按显式策略（`FailFast` 或 `PreserveOpaque` 原样透传保留）处理，避免单个 Mod 变更导致整份存档无法反序列化。

---

### 2.4 校验和损坏分级降级恢复与坏档自愈

#### 四级确定性恢复梯队

读取指定槽位时按固定优先级逐级验证（每级均验证 `UBND` 魔数、长度边界、BLAKE3 校验和、结构深度与载荷解码）：

| 恢复层级 | 读取目标 | 触发条件 | 返回状态与行为 |
| :--- | :--- | :--- | :--- |
| **L0** | `slots/<slot>.ubnd` | 主档完整且解码/迁移成功 | `RecoveryStatus::PrimaryHealthy`，正常加载。 |
| **L1** | `slots/<slot>.ubnd.bak1`（兼容 `.ubnd.bak`） | 主档缺失或校验/结构损坏 | `RecoveryStatus::RecoveredFromBackup { generation: 1 }` + `Warning` 诊断，**不自动覆盖主档**。 |
| **L2** | `slots/<slot>.ubnd.bak2` | 主档与 `.bak1` 均不可用 | `RecoveryStatus::RecoveredFromBackup { generation: 2 }` + `Warning` 诊断，**不自动覆盖主档**。 |
| **L3** | 同 `<saves_root>` 健康 `AutosaveRing` | 主档 + 双备全部损坏 | 返回 `Err` + `SlotRecoveryAdvice`（列出按 `logical_version` 降序排列的可用健康自动存档/其他槽位摘要），**绝不自动清空或删除槽位**，交由 UI 引导玩家显式选择。 |

#### 关键防倒退红线：`VersionTooNew` 绝不回退

- 若主档 `.ubnd` **通过了 BLAKE3 校验和完整性验证**，但 `header.schema_version > codec.current_version()`：
  - **严禁**将其归类为坏档，**严禁**回退到 `.bak1`/`.bak2`，**严禁**移入 `quarantine/`。
  - 必须立即返回 `PersistError::VersionTooNew { found, current }`，防止玩家在旧版本客户端误打开新版本存档时被静默回滚成旧备份。

#### 坏档隔离留证（Quarantine）与显式自愈（Self-Heal）

- **读路径幂等**：`load_slot` 触发 L1/L2 降级恢复时保持读操作只读幂等，防止故障排查前或玩家尚未确认前提前销毁坏主档现场。
- **显式自愈晋升 API（`heal_slot_from_backup`）**：当玩家确认使用恢复进度继续游玩（或启动自检策略显式批准自愈）时：
  1. 持 `.save.lock`；
  2. 将损坏的主档（及损坏的 `.bak1`，若适用）原子移入 `quarantine/<slot>.<stage>.<digest8>.corrupt`，并伴随写出人类可读的 `quarantine/<slot>.<stage>.<digest8>.diag.ron`（`quarantine/` 目录强制配额上限 `MAX_QUARANTINE_FILES = 16`，超限按最旧淘汰防止磁盘无限增长）；
  3. 将已通过 BLAKE3 校验的健康备份字节原子写回 `slots/<slot>.ubnd` 并刷新 `index.ron`。

---

### 2.5 云同步冲突解决契约（Cloud Sync Conflict Resolution）

为保持 L1 `unbound-engine-persist` 纯 Rust、零网络依赖、100% 离线确定性可测，云同步能力采用**逻辑裁决与传输解耦**架构：

- **传输层隔离**：`unbound-engine-persist` 仅暴露平台无关 trait `CloudSyncAdapter`（拉取远端槽位摘要/信封字节、上传本地信封字节、列出远端槽位），具体 Steam Cloud / Epic Online Services / 自建存储实现放在上层宿主或平台适配器中。
- **因果血缘元数据（`SaveLineage`）**：写入 `SlotPreview.tags` 与 `index.ron`：
  - `device_id: String`（16 位匿名 hex）
  - `lamport_clock: u64`（本地每次写盘严格 `+1`；合入远端或裁决冲突后取 `max(local_clock, remote_clock) + 1`）
  - `parent_digest_hex: Option<String>`（本次写盘基于的上一健康主档 BLAKE3 摘要）
  - `ancestors: Vec<String>`（有界最近 `MAX_LINEAGE_ANCESTORS = 8` 代祖先 BLAKE3 摘要环，含直接父摘要）
- **确定性冲突判定矩阵（`evaluate_cloud_sync(local, remote) -> CloudSyncDecision`）**：
  1. `local.content_digest == remote.content_digest` → `AlreadySynced`（零操作）。
  2. `local.content_digest ∈ remote.lineage.ancestors` → `FastForwardRemote`（远端严格演进自本地：将本地旧档经双备份轮转存入 `.bak1`，原子落盘远端信封并推进 `lamport_clock`）。
  3. `remote.content_digest ∈ local.lineage.ancestors` → `FastForwardLocal`（本地严格演进自远端：安全上传本地信封至云端）。
  4. 互不为祖先（双端离线分别推进产生真实分叉）→ `TrueConflict`：
     - **核心红线**：**严禁以文件系统 `mtime` 或 `saved_epoch_secs` 作为静默覆盖依据**（离线时钟漂移、时区错误或设备睡眠均会导致新进度被旧档覆盖）。
     - 自动将远端分叉信封完整校验后以只读方式落盘至 `conflicts/<slot>.conflict.<remote_device>.<remote_clock>.ubnd`，并在 `index.ron` 标记 `conflict_pending = true`。
     - 向 UI 输出确定性 `ConflictComparison`（含双方 `label`、`playtime_ticks`、`logical_version`、`lamport_clock`、`saved_epoch_secs`、`schema_version`、`playtime_delta_ticks` 与只读 `recommended_choice` 提示，遵循 UI 文案防泄露红线不暴露内部路径与哈希黑话）。
     - 提供显式三选一裁决入口 `resolve_cloud_conflict(slot, resolution)`：
       - `ConflictResolution::KeepLocal`：保留本地主档，递增 `lamport_clock = max(L, R) + 1` 并将远端摘要记录为已归并分支，清理 `conflicts/` 暂存，标记待上传。
       - `ConflictResolution::AcceptRemote`：先将本地主档经双备份轮转保护至 `.bak1`，再将远端信封原子落盘为主档，推进 `lamport_clock`，清理冲突态。
       - `ConflictResolution::KeepBothForkNewSlot { new_slot_name }`：保留本地主档不动，同时将远端信封经 `validate_slot_name` 校验后原子落盘为全新独立槽位 `new_slot_name`，双份进度 100% 保留并清理冲突态。

---

## 3. 备选方案与否决理由

| 备选方案 | 否决理由 |
| :--- | :--- |
| **使用 SQLite 单库统一存储所有槽位与索引** | 引入 C 依赖（`rusqlite`/`libsqlite3-sys`）违背引擎 `default = []` 纯 Rust 零 C/C++ FFI 红线；WAL/SHM 多文件在 Steam Cloud 等文件级同步平台极易产生整库损坏，且单库损坏会牵连全部槽位。 |
| **维持单备份 `.ubnd.bak` 不做双备份轮转** | 玩家在主档发生逻辑异常或半损坏但尚未察觉时触发一次自动保存，单备份会被立刻覆盖，失去唯一回退点；双备份轮转仅增加常量级磁盘空间，却能彻底消除二连写盘事故。 |
| **云同步冲突按最新 `mtime` / `saved_epoch_secs` 自动覆盖（Last-Write-Wins）** | 离线设备系统时间不准、跨平台文件同步改写 `mtime` 是商业游戏丢档头号元凶；采用因果血缘环 + `TrueConflict` 显式三选一裁决可实现 0 静默丢档。 |
| **在 `load_slot` 读路径自动静默覆盖坏主档** | 违背读操作幂等原则，且在 `VersionTooNew` 或磁盘介质持续出错时会销毁现场证据；拆分为“只读分级恢复 + 显式 `heal_slot_from_backup` 隔离晋升”更安全且易于无头测试验证。 |

---

## 4. 影响、约束与分阶段实施路径

### 工程约束

- **零新重型依赖与零 L1 互依**：全部新增能力落在 `crates/unbound-engine-persist` 内，仅复用既有 `blake3`、`ron`、`rmp-serde`、`serde`、`tempfile` 与标准库，不触碰 `Cargo.toml`/`Cargo.lock` 及其他 L1 crate。
- **确定性与代码规范**：全程使用 `BTreeMap`/`BTreeSet`（0 `HashMap`/`HashSet`），全量 `#[serde(deny_unknown_fields)]`，生产源码 0 解释性注释（通过 `comment_guard` 与 `check_determinism_lints.py`）。
- **向后兼容**：保留对既有单备份 `.ubnd.bak` 与根目录 `<slot>.ubnd` 的只读兼容加载，既有 `SaveSlotStore` / `SaveSlotManager` 公共 API 保持平滑演进。

### 分阶段施工路线（见 Spec Issue [#296](https://github.com/unbound-ui/unbound-engine/issues/296)）

1. **Phase 1（E5-4A）**：双备份轮转（`.bak1`/`.bak2` + 兼容 `.bak`）、`SaveDirLock` 目录写锁、`quarantine/` 坏档隔离与 `heal_slot_from_backup` 自愈晋升、`VersionTooNew` 禁止回退守卫。
2. **Phase 2（E5-4B）**：`SaveIndexDocument`（`index.ron` + 自动全盘重建）、`TransactionalSaveMigrator`（Copy-on-Migrate + `migrations/` 只读归档）与 `VersionedSubPayload` 分域扩展契约。
3. **Phase 3（E5-4C）**：`SaveLineage` 因果血缘、`evaluate_cloud_sync` 确定性判定状态机、`conflicts/` 留存与 `resolve_cloud_conflict` 三选一裁决 API + `CloudSyncAdapter` trait。

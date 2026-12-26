# ADR-0008：资产烘焙管线 v2、内容寻址增量补丁包与零停机热重载契约

- **状态**：已提议（Proposed）
- **日期**：2026-12-27
- **承接**：[ADR-0001](./0001-next-gen-architecture-baseline.md)、[ADR-0002](./0002-render-strategy-decoupling-and-demo-boundaries.md)、[ADR-0003](./0003-mod-scripting-sandbox.md)
- **关联总账**：[unbound-engine#228](https://github.com/unbound-ui/unbound-engine/issues/228)（Milestone #12 · E5 可扩展生态与远期演进）

## 背景与现有底座盘点

经过 E1–E5 前序迭代，`crates/unbound-engine-assets` 与 `crates/unbound-engine-hub` 已建成一套纯 Rust、无头 100% 确定性可测的 v1 资产校验、烘焙、虚拟挂载与开发期热重载基础设施：

1. **元数据索引与依赖图（`meta.rs` / `dep_graph.rs` / `diagnostics.rs`）**：
   - `AssetIndex::scan_directory` 为每个资产计算原始字节 `BLAKE3`（`AssetRecord.content_hash`）并加载 `.meta` 边车（`META_SCHEMA_VERSION = 1`、`AssetMeta` 含 `uid`/`kind`/`source_path`/`import_settings: BTreeMap<String, String>`）。
   - `AssetDependencyGraph` 基于 `BTreeMap`/`BTreeSet` 维护前向/反向依赖，提供 `validate_acyclic()`、`detect_all_cycles_bounded()` 与 `affected_dependents_batch()`（产出有序 `ImpactClosure`）。
   - `AssetBundleValidator`（`diagnostics.rs`）已接入 `hub validate` / `hub cook` / `hub doctor`（PR #288），执行 Schema、缺失引用、依赖环与孤立资产的结构化诊断。
2. **`.ubpk` v1 烘焙与差异对比（`vfs.rs` / `hub/src/bundle.rs` / `hub/src/package.rs`）**：
   - 现有 `UBPK` v1 二进制容器（`COOK_PACK_MAGIC = b"UBPK"`、`COOK_PACK_VERSION = 1`、20 字节小端头：`magic[4] + version:u32 + manifest_len:u64 + manifest_crc32:u32`）包含 `CookManifest`（RON）与连续 Payload Blob。
   - `cook_directory_incremental_to_bytes` 与 `plan_incremental_ship_cook` 支持基于上一版 `.ubpk` 复用 `CookEntryStatus::SkippedUnchanged` 资产字节，但**每次仍必须输出完整 `.ubpk`**，且仅按单资产原始字节 + `AssetMeta` 字段做相等判定。
   - `diff_ubpk_manifests` / `hub bundle-diff` 已可计算 `added` / `removed` / `modified` / `unchanged` 与 `patch_payload_bytes`，但尚未定义可独立分发、可挂载、可离线合并回基线的**增量热补丁包二进制格式**。
   - `hub package` / `hub package-verify`（`package.rs`）将 `assets/game.ubpk` 及其 `archive_blake3` 锚定在 `package-manifest.json` 中，并由 `crates/unbound-engine-hub/src/lib.rs` 维护确定性退出码表（当前已占用 `0..=19`）。
3. **开发期热重载与句柄槽位（`handle.rs` / `reload.rs` / `server.rs`）**：
   - `AssetStorage<T>` 通过 `Handle<T> { uid, generation }` 保持句柄稳定，重载成功时单调递增 `AssetSlot::version`，解码失败时调用 `record_failure` 保留旧版本（`kept_version`）并发送 `AssetReloadFailed`。
   - `ReloadDebounceQueue` 以纯逻辑时钟提供 `DEFAULT_RELOAD_DEBOUNCE_MS = 150` 防抖与 `DEFAULT_RELOAD_RETRY_BACKOFF_MS = [50, 100, 200]` 退避重试，并通过 `drain_ready_partitioned` / `route_ready_slang_paths` 将 `.slang` 着色器路径独立分流，避免污染通用资产管线。
   - `AssetServer::reset_for_pie()` 负责退出 PIE 时清空待重载队列与流式调度状态。
4. **多层 VFS 覆盖栈（`virtual_mounts.rs` 与 E5 演进）**：
   - `VirtualMountStack` 基于 `BTreeMap<(i32, String), MountedLayer>` 实现确定性覆盖，内置 `MOUNT_PRIORITY_BASE = 0`、`MOUNT_PRIORITY_MOD = 100`、`MOUNT_PRIORITY_PATCH = 200`，支持 `MemoryMount`、`DirectoryMount`、`ShipVfsMount`，并提供 `normalize_virtual_path` 与全量指纹 `snapshot_blake3()`。
   - E5 演进（ADR-0003 与在途 E5 VFS Mod 栈）进一步确立了 `Base < Dlc < Mod < Patch` 分层模型、`MAX_ACTIVE_MODS = 99`、保留路径守卫与同优先级 Mod 冲突诊断（`MountConflictReport`）。

### v1 架构缺口（为何需要 v2）

随着项目资产规模增长、DLC/Mod 生态开放与线上增量热修需求浮现，v1 管线暴露出五类结构性瓶颈：

1. **指纹粒度不足导致误命中或过度重烘**：v1 的 `AssetRecord.content_hash` 仅哈希源文件原始字节，未将**烘焙器版本、目标平台配置（Target Profile）、规范化 `import_settings` 与传递依赖指纹**纳入复合内容寻址键；也未对输出 Payload 做内容去重，导致多路径相同资源在 `.ubpk` 中重复存储、跨机/CI 无法共享持久化 Cook Cache。
2. **缺少独立增量热补丁格式**：每次热修需重新分发完整 `game.ubpk`，无法表达“显式删除（Tombstone）”、大二进制块级增量，也无法直接作为只读补丁层挂载到 `VirtualMountStack`。
3. **热重载缺少跨资产事务与运行时状态保留契约**：v1 `AssetServer::process_reloads` 逐文件独立重载，未按 `AssetDependencyGraph::affected_dependents_batch` 级联重解 `Prefab -> Scene`，也未定义多文件联动失败时的批次全量回滚、ECS 实例字段覆盖保留、以及与 `TimeMachine` / `.replay` 的硬隔离规则。
4. **热重载与 E5 VFS 覆盖栈尚未协同**：Dev 期监听文件变更时，未核验修改文件所在层是否为 `VirtualMountStack` 中的当前胜出层（Winning Mount），可能出现“修改了被高优先级 Mod/Patch 遮蔽的底层文件却触发错误重载”的静默漂移；同时缺乏补丁 Tombstone 与 Mod 覆盖层的冲突语义。
5. **可复现构建缺少端到端机械门禁**：虽已禁止源码级 `HashMap` 与墙钟，但尚缺面向“全量烘焙 == 增量烘焙 == 基线+补丁合并”三路逐比特等价的 `hub` CLI 自动化复现校验门禁。

## 决策

### 1. 4 层无环拓扑归属（严守零 L1 互依与渲染轨边界）

严格遵循 `scripts/check_crate_boundaries.py` 4 层架构红线与 `#228` 硬边界（**严禁触碰 `crates/unbound-engine-render/`**）：

| 层级 | Crate / 模块 | 职责边界 | 依赖约束 |
| :--- | :--- | :--- | :--- |
| **L1** | `unbound-engine-assets`（新增 `cas` / `delta_patch` / `hot_reload_tx` 模块，平滑演进 `vfs` / `virtual_mounts` / `server`） | 内容寻址复合指纹（`CookRecipeHash` / `CookedDigest`）、本地 CAS 缓存读写、`.ubdp` 增量补丁包编解码与 `DeltaPatchMount`（含 Tombstone）、两阶段事务热重载与 `VirtualMountStack` 胜出层协同 | 仅依赖 L0 `unbound-engine-core` + 既有纯 Rust 依赖（`blake3`/`crc32fast`/`serde`/`ron`）；**严禁新增 L1 互依**；不引入 C/C++ FFI |
| **L3** | `unbound-engine`（运行时桥接层） | 在帧边界安全点驱动两阶段热重载提交，执行 `Prefab -> ECS` 三方状态保留合并，并在 `.replay` 录制/回放期间锁定热重载提交 | 保持 `default = []`，Publish 构建物理剥离 Dev 热重载与文件监听代码 |
| **L3** | `unbound-engine-hub`（扩展 `bundle.rs` / `lib.rs`） | 新增 `hub cook --incremental --cas-dir`、`hub patch-build`、`hub patch-verify`、`hub patch-apply`、`hub cook-repro-check` 子命令与结构化 JSON 诊断 | 退出码顺延避让既有 `0..=19` 与 ADR-0003 规划区段 |

---

### 2. 内容寻址资产指纹体系（Content-Addressed Hash v2）

v2 将资产指纹显式拆分为**输入配方指纹（`CookRecipeHash`）**与**输出产物指纹（`CookedPayloadHash`）**两级，全部采用带显式域隔离前缀（Domain Separation）的 `BLAKE3`（32 字节 / 64 位小写 hex），彻底消除不同语义域哈希碰撞与隐式依赖漏算。

#### 2.1 输入配方指纹：`CookRecipeHash`

每个资产节点 $A$ 在给定构建配置下的确定性配方哈希定义为：

```text
CookRecipeHash(A) = BLAKE3(
    b"unbound-asset-recipe-v2:"
    || len_le64(source_blake3)       || source_blake3[32]
    || u32_le(meta.version)
    || u16_le(kind_discriminant)
    || canonical_import_settings_bytes   // BTreeMap<String, String> 按键字典序逐项 length-prefixed 编码
    || len_le64(cooker_id)           || cooker_id_utf8          // 如 "unbound.tex.cooker"
    || u32_le(cooker_schema_version)
    || len_le64(target_profile)      || target_profile_utf8     // 如 "generic-v2" / "desktop-bc7"
    || u8(ENDIAN_LE = 1)
    || deps_merkle_blake3[32]            // 前向依赖子树 Merkle 根
)
```

其中前向依赖 Merkle 根按 `AssetDependencyGraph::dependencies_of(A)` 拓扑序自底向上计算：

```text
deps_merkle_blake3(A) = BLAKE3(
    b"unbound-asset-deps-merkle-v2:"
    || u64_le(deps.len())
    || for dep_uid in sorted(dependencies_of(A)):
           dep_uid.as_bytes()[16] || CookedPayloadHash(dep_uid)[32]
)
```

关键不变量：
- **路径无关与时间无关**：`CookRecipeHash` **刻意不包含**宿主机绝对路径、文件 `mtime`/`ctime`/权限位，且不包含虚拟路径 `path`（除非加载器明确将逻辑名称写入 `import_settings`），使得重命名目录或跨机检出不会引发无意义的雪崩重烘。
- **配置与工具链显式敏感**：修改任意 `import_settings` 键值、升级某类资产烘焙器 `cooker_schema_version` 或切换 `target_profile`，均自动产生新的 `CookRecipeHash`，杜绝“旧缓存毒化新引擎”。
- **传递失效闭环**：若 `Prefab B` 被 `Scene A` 引用，当 `B` 产出新的 `CookedPayloadHash` 时，`A` 的 `deps_merkle_blake3` 自动变化，从而确定性触发 `A` 的 `CookEntryStatus::DependencyInvalidated`；若 `B` 源码注释改动但烘焙产物字节未变（`CookedPayloadHash` 不变），则 `A` **自动实现早停（Early-Cutoff）免重烘**。

#### 2.2 输出产物指纹与 `.ubpk` v2 内容去重

每个烘焙完成的二进制负载计算输出内容指纹：

```text
CookedPayloadHash = BLAKE3(b"unbound-cooked-payload-v2:" || cooked_payload_bytes)
```

- **`.ubpk` v2（`COOK_PACK_VERSION = 2`）兼容演进**：
  - 保留 `COOK_PACK_MAGIC = b"UBPK"` 与 20 字节固定头，解码器同时支持 `version == 1`（只读向后兼容现有测试与发布包）与 `version == 2`。
  - v2 `CookEntry` 新增 `recipe_blake3: [u8; 32]`、`cooked_blake3: [u8; 32]` 与 `blob_index: u32`，将物理字节存储抽离为按 `cooked_blake3` 去重并字典序排列的 `blobs: Vec<CookBlobSpan { cooked_blake3, offset, length, crc32 }>` 表：两个不同路径/UID 若产出完全相同的烘焙字节，在 `.ubpk` v2 中**零拷贝共享同一份物理 Blob 区间**。
- **本地/CI 内容寻址缓存（CAS Store）**：
  - 缓存目录采用两级扇出布局：`<cas_dir>/v2/recipes/<r[0..2]>/<r[2..4]>/<recipe_hex>.ron`（记录 `cooked_blake3`、输出字节数与校验信息）与 `<cas_dir>/v2/blobs/<c[0..2]>/<c[2..4]>/<cooked_hex>.blob`。
  - 命中缓存读取 `.blob` 时必须重算 `CookedPayloadHash` 与文件名比对（防磁盘静默位翻转）；校验失败按缓存损坏处理并回退重烘，绝不静默采纳损坏缓存。

---

### 3. 增量热补丁包（Delta Patch Bundle：`.ubdp`）格式

为解决大体积 `.ubpk` 无法轻量热修、且无法表达资产删除（Tombstone）的缺口，定义纯 Rust、确定性、支持**直接 VFS 挂载**与**离线合并回 `.ubpk`**双模式的增量热补丁容器 `.ubdp`（Unbound Delta Patch）。

#### 3.1 二进制容器布局（`DELTA_PACK_MAGIC = b"UBDP"`）

```text
+-------------------------------------------------------------------+
| Fixed Header (24 bytes, Little-Endian)                            |
|   [0..4]   magic: [u8; 4] = b"UBDP"                               |
|   [4..8]   version: u32 = 1                                       |
|   [8..12]  flags: u32 (bit0: HAS_CHUNK_DELTAS, bit1: HAS_TOMBSTONE)|
|   [12..20] manifest_len: u64                                      |
|   [20..24] manifest_crc32: u32                                    |
+-------------------------------------------------------------------+
| Canonical RON Manifest (manifest_len bytes, UTF-8)                |
|   DeltaPatchManifest (#[serde(deny_unknown_fields)])              |
+-------------------------------------------------------------------+
| Deduplicated Payload Blob Section (concatenated, 0-padding free)  |
|   按 cooked_blake3 / delta_blake3 字典序紧密排列                   |
+-------------------------------------------------------------------+
```

#### 3.2 `DeltaPatchManifest` Schema v1

```ron
DeltaPatchManifest(
    version: 1,
    patch_id: "hotfix-2026-12-27-balance",
    patch_sequence: 1,
    engine_compat: ">=0.1.0, <0.2.0",
    base_archive_blake3: "0123...abcd",
    target_archive_blake3: "89ef...4567",
    base_ubpk_version: 2,
    target_ubpk_version: 2,
    tombstone_scope: OfficialBelow,
    operations: [
        PutFull(
            uid: AssetUid("..."),
            kind: RonData,
            path: "config/weapons.ron",
            source_path: "config/weapons.ron",
            recipe_blake3: "...",
            cooked_blake3: "...",
            blob_offset: 0,
            blob_length: 4096,
            crc32: 0x1a2b3c4d,
            import_settings: {},
        ),
        ApplyChunkDelta(
            uid: AssetUid("..."),
            kind: Texture,
            path: "textures/world_atlas.png",
            source_path: "textures/world_atlas.png",
            base_cooked_blake3: "...",
            target_recipe_blake3: "...",
            target_cooked_blake3: "...",
            chunk_size_bytes: 65536,
            recipe_ops: [
                CopyBaseChunk(base_offset: 0, length: 65536),
                InsertPatchBytes(blob_offset: 4096, length: 12288, crc32: 0x55aa1122),
            ],
            target_length: 77824,
            target_crc32: 0x99887766,
        ),
        Tombstone(
            uid: AssetUid("..."),
            path: "scenes/deprecated_arena.scene.ron",
            expected_base_cooked_blake3: "...",
        ),
    ],
)
```

核心设计约束：
1. **严格链式锚定（Chain Verification）**：
   - `base_archive_blake3` 与 `target_archive_blake3` 构成不可篡改的密码学状态转移证明。应用或挂载补丁时，若基线 `.ubpk` 的 `archive_blake3` 不匹配，直接 Fail-Fast 返回 `AssetError::PatchBaseMismatch`（拒绝错位强打补丁）。
   - 多补丁串联（`P1: B0 -> B1`，`P2: B1 -> B2`）按 `patch_sequence` 严格单调递增校验：`P_{k}.base_archive_blake3 == P_{k-1}.target_archive_blake3`。
2. **纯 Rust 确定性块级增量（`ApplyChunkDelta`）**：
   - 对大于阈值（默认 `64 KiB`）的修改资产，采用确定性固定/内容分块（64 KiB 块窗口 + `BLAKE3` 块索引）生成 `CopyBaseChunk` / `InsertPatchBytes` 指令序列；**零 C/C++ FFI（不引入 `libbsdiff`/`zstd-sys`）**；若增量体积 $\ge 75\%$ 目标体积，自动退化为 `PutFull` 以减少运行时拼接开销。
   - 重建完成后强制断言 `CookedPayloadHash(rebuilt) == target_cooked_blake3` 与 `crc32fast::hash(rebuilt) == target_crc32`。
3. **双消费模式**：
   - **在线零重打包挂载（`DeltaPatchMount`）**：实现 `VirtualMountBackend`（扩展返回 `VirtualReadOutcome::Found(Vec<u8>) | Tombstoned | NotPresent`），直接挂载于 `ShipVfsMount` 之上，免去客户端重打包大文件的 I/O 停顿。
   - **离线确定性合入（`hub patch-apply`）**：将 `base.ubpk + patch.ubdp` 离线物化为新的完整 `target.ubpk`，并强制校验输出文件 `blake3 == target_archive_blake3` 逐比特一致。

---

### 4. 开发期零停机资产热重载状态保留契约

在现有 `ReloadDebounceQueue`（150ms 防抖、`[50, 100, 200]` ms 退避重试）与 `AssetStorage<T>`（句柄稳定、版本递增、失败保留 `kept_version`）之上，v2 将热重载升级为**依赖感知、两阶段原子提交、状态保留可验证**的工程契约。

#### 4.1 帧边界安全点（Frame-Boundary Safepoint）

- **唯一提交窗口**：资产热重载**严禁**在 `FixedUpdate` 步进中途或固定步长多子步之间执行；所有提交动作仅允许发生在**帧边界安全点（`RenderExtract` 完成之后、下一帧 `FixedUpdate` 开始之前）**。
- **`.slang` 着色器分流保留**：继续强制通过 `ReloadDebounceQueue::drain_ready_partitioned` / `route_ready_slang_paths` 将 `.slang` 路径路由至渲染管线（`unbound-3d`），不污染非渲染资产事务；若着色器重编失败，渲染管线保留旧有效 PSO/Shader，与资产层保持一致的“失败不黑屏、不崩溃”策略。

#### 4.2 两阶段依赖事务协议（Two-Phase Dependency-Aware Commit）

1. **阶段 0 — 胜出层过滤与防抖收拢**：
   - 文件变更事件经 `ReloadDebounceQueue` 合并后，先查询 `VirtualMountStack::resolve_metadata(path)`；若变更来源层被更高优先级挂载层遮蔽，跳过加载并记录 `DiagnosticCategory::HotReload` 下的 `HotReloadShadowed` 信息诊断，避免误覆盖高优先级层。
2. **阶段 1 — 离槽预演与传递闭包构建（Off-Slot Staging）**：
   - 基于 `AssetDependencyGraph::affected_dependents_batch(&changed_uids)` 计算有序 `ImpactClosure`（叶子依赖在前、父级 `Prefab` / `Scene` 在后）。
   - 对闭包内所有资产在临时 `HotReloadStagingTable`（`BTreeMap<AssetUid, StagedReloadEntry>`）中读取、计算 `CookedPayloadHash`（未变则早停 `SkippedUnchanged`）、解码并运行关联校验（`resolve_scene` / `AssetBundleValidator` / `ValidatableDb`）。
   - 若任一文件处于编辑器半写入锁态（I/O 错误或截断解析失败），对整组关联事务按 `[50, 100, 200]` ms 退避重排；重试耗尽后仍失败，则**整组事务原子中止**。
3. **阶段 2 — 安全点原子交换或全量回滚（Atomic Commit / Rollback）**：
   - **全部成功**：在安全点按拓扑序依次将 `StagedReloadEntry` 写入 `AssetStorage<T>`：
     - **`Handle<T>`（`(AssetUid, generation)`）严格保持不变**，ECS 中所有组件持有的句柄零失效；
     - `AssetSlot::version` 单调递增（`v -> v + 1`）；
     - 发送单条有序 `AssetReloadBatchCommitted { batch_id, committed: Vec<AssetReloaded>, skipped_unchanged }` 及兼容的逐项 `AssetReloaded` 事件。
   - **任意失败**：丢弃整个 `HotReloadStagingTable`，所有槽位 100% 保持 `kept_version` 与旧内容，不产生“子 Prefab 已更新但父 Scene 停留在旧版”的半提交撕裂，并输出结构化 `AssetReloadFailed`（终端 + JSON 诊断）。

#### 4.3 运行时状态保留矩阵（State Preservation Contract）

热重载提交后，各子系统必须严格遵守下表契约：

| 运行时状态类别 | 保留策略 | 确定性合并 / 降级规则 |
| :--- | :--- | :--- |
| **`Handle<T>` 身份与代际** | **100% 保留** | `uid` 与 `generation` 不可变更，仅递增 `AssetSlot::version`；调用方通过比对缓存版本号感知刷新 |
| **ECS 实体身份（`EntityId`）与运行时态组件** | **100% 保留** | 重载 `PrefabAsset` / `SceneAsset` **禁止销毁重建活跃实体**；运行期动态改写的 Transform、速度、生命值、FSM 当前状态与计时器必须原样保留 |
| **Prefab 实例字段覆盖（`FieldOverride`）** | **三方合并保留** | 以 `(old_prefab_default, new_prefab_default, live_component_value)` 执行确定性字段级三方合并：仅更新 `live == old_default` 的未改写字段；实例已显式 `FieldOverride` 或运行期已偏移的字段保持现值 |
| **数值配置表（`RonData` / `ValidatableDb`）** | **原子整表切换** | 通过新表全量外键/范围校验后原子替换只读表引用；已持有的实体 ID 引用在下一 Tick `FixedUpdate` 读取新数值；若新表删除了某条正被引用的键值，在阶段 1 校验拦截并保持旧表 |
| **音频 / 动画播放游标** | **安全钳位保留** | 替换音源或动画片段资产后，保留当前播放相位/游标并按 `min(cursor, new_duration)` 确定性钳位；若采样率或骨骼轨道集合不兼容，安全回绕至 `0` 并发出告警诊断 |
| **PIE（Play-In-Editor）会话** | **进入快照、退出隔离** | 进入 PIE 时记录 `AssetVersionWatermark`；退出 PIE 时调用 `AssetServer::reset_for_pie()` 清空待处理重载与退避队列，并将编辑态场景按进入前快照还原，杜绝试玩期异常污染编辑态 |
| **`TimeMachine` 与 `.replay` 回放/录制** | **强确定性隔离** | 处于 `.replay` 录制或确定性回放模式时，**硬冻结热重载提交**（进入挂起队列并输出 `HotReloadDeferredDuringReplay` 诊断）；回放退出后再按安全点统一应用，确保 6 子层 `LayeredWorldHash` 绝不因外部磁盘编辑失步 |

---

### 5. 与 E5 VFS Mod 覆盖栈的优先级协同

在 `VirtualMountStack`（`virtual_mounts.rs`）与 ADR-0003 / E5 `MountLayerTier` 既有契约基础上，统一定义全链路 5 级确定性优先级带宽（高优先级数值覆盖低优先级，同优先级按 `mount_id` 字典序确定性决胜）：

| 分层（`MountLayerTier`） | 优先级区间 | 标准常量 / 挂载 ID 规范 | 典型后端 | Ship 态允许 |
| :--- | :--- | :--- | :--- | :--- |
| **Base（本体基线）** | `0` | `MOUNT_PRIORITY_BASE = 0`（`base`） | `ShipVfsMount`（`game.ubpk`） | 是 |
| **DLC（官方扩展包）** | `50..=99` | `MOUNT_PRIORITY_DLC = 50`（`dlc:<id>`，最多 50 个） | `ShipVfsMount` / `DeltaPatchMount` | 是 |
| **Mod（社区扩展）** | `100..=199` | `MOUNT_PRIORITY_MOD = 100`（`mod:<id>`，`MAX_ACTIVE_MODS = 99`，按 Kahn 拓扑序分配 `100 + rank`） | `ShipVfsMount` / `DirectoryMount` | 是 |
| **OfficialPatch（官方增量热修）** | `200..=249` | `MOUNT_PRIORITY_PATCH = 200`（`patch:<seq>:<id>`，按 `patch_sequence` 递增） | `DeltaPatchMount`（`.ubdp`） | 是 |
| **DevOverlay（开发期热重载覆盖）** | `250..=299` | `MOUNT_PRIORITY_DEV_OVERLAY = 250`（`dev:workspace`） | `DirectoryMount` / `MemoryMount` | **否（Ship 态硬禁止）** |

协同细则：
1. **Tombstone 穿透与冲突诊断**：
   - `VirtualMountBackend` 新增显式三态查询语义（或兼容默认实现）：`Found(bytes)`、`Tombstoned(TombstoneScope)`、`NotPresent`。
   - 默认 `TombstoneScope::OfficialBelow`：官方补丁（`200..=249`）中的 `Tombstone` 仅屏蔽其下方的 `Base (0)` 与 `DLC (50..=99)`，**不静默抹除社区 `Mod (100..=199)` 新增或覆写的同名资产**；若该路径同时存在 Mod 覆写，在 `VirtualMountStack::detect_conflicts()` 中产出结构化 `AssetConflictKind::ModOverridesTombstonedBase` 告警，交由宿主/玩家可见。
   - 若官方安全热修必须强制封禁某路径（含旧版不兼容 Mod），需显式声明 `TombstoneScope::AllLowerLayers`，向下阻断全部低优先级层并在 `MountConflictReport` 标记 `AssetConflictKind::PatchTombstoneMasksMod`。
   - 对于普通文件覆写（非 Tombstone），`OfficialPatch (200..=249)` 始终高于 `Mod (100..=199)`，确保官方崩溃修复不会被旧 Mod 覆盖；若 Mod 对同一配置表使用 `ScenePatch` / `apply_ron_patch` 字段级补丁，则按 `Base -> DLC -> OfficialPatch -> Mod(topological)` 顺序合成后再过 `ValidatableDb` 全量校验（对齐 ADR-0003 §3）。
2. **保留命名空间与 Ship 态硬隔离**：
   - 沿用 ADR-0003 保留前缀守卫：`engine/internal/*`、`meta/package-manifest.json`、`crash-bundle/*` 禁止 `Mod` 与非签名 `DeltaPatch` 覆写。
   - 当 `PipelineMode::Ship` 时，尝试挂载 `MOUNT_PRIORITY_DEV_OVERLAY`（`250..=299`）直接返回 `AssetError::InvalidMountTierInShipMode`，防止开发态热重载层泄漏至发行版。
3. **VFS 聚合指纹 v2**：
   - `VirtualMountStack::snapshot_blake3()` 在挂载栈包含 `.ubdp` / Tombstone 或多层 Tier 时，以确定性路径序把 `(path, winning_mount_id, priority, cooked_blake3 | tombstone_marker)` 纳入哈希摘要，继续无缝绑定至 `.replay` 头部与存档 `SlotPreview`。

---

### 6. 确定性构建可复现门禁（Deterministic & Reproducible Build Gates）

为确保任意 Linux / Windows / macOS 机器、任意目录位置、全量或增量路径产出**逐比特完全一致**的 `.ubpk` 与 `.ubdp`，确立 7 条硬门禁：

1. **零非确定性元数据**：`.ubpk` / `.ubdp` / `CookReport` / `PackageManifest` 严禁写入墙钟时间戳、文件 `mtime`/`ctime`、UID/GID、OS 路径分隔符（统一 `/`）或宿主机绝对路径；所有数值头强制小端序（`to_le_bytes()`），所有 RON 序列化强制确定性排序（`BTreeMap`/`BTreeSet` + `(path, uid)` 复合排序）。
2. **三路等价不变量（Tri-Path Bitwise Equivalence）**：
   对于任意合法资产目录 $S_0 \to S_1$，强制满足：
   $$\text{BLAKE3}(\text{cook\_full}(S_1)) \equiv \text{BLAKE3}(\text{cook\_incremental}(S_1, \text{pack}_0)) \equiv \text{BLAKE3}(\text{patch\_apply}(\text{pack}_0, \text{patch\_build}(\text{pack}_0, \text{pack}_1)))$$
3. **跨平台纯净性守卫**：复用 `scripts/check_determinism_lints.py`，禁止资产烘焙与补丁路径引入 `HashMap`/`HashSet`/`Instant::now`/`SystemTime::now`/`rand::thread_rng`，并禁止依赖宿主 locale 或浮点非确定性排序。
4. **`unbound-engine-hub` 新增 CLI 门禁**：
   - `hub cook <asset_dir> <out.ubpk> [--incremental <prev.ubpk>] [--cas-dir <dir>] [--profile <target>] [--json]`
   - `hub patch-build <old.ubpk> <new.ubpk> <out.ubdp> [--json]`：基于两个已校验 `.ubpk` 生成确定性 `.ubdp`，输出新增/修改/块增量/Tombstone 统计与 `patch_archive_blake3`。
   - `hub patch-verify <patch.ubdp> [--base <old.ubpk>] [--json]`：校验 `.ubdp` 头/CRC32/Manifest/Payload `BLAKE3`，可选核验与基线 `.ubpk` 的链式锚定。
   - `hub patch-apply <old.ubpk> <patch.ubdp> <out.ubpk> [--json]`：离线物化目标 `.ubpk` 并断言 `archive_blake3 == target_archive_blake3`。
   - `hub cook-repro-check <asset_dir> [--runs <n=2>] [--prev <old.ubpk>] [--json]`：在同一资产目录上自动执行双次纯净全量烘焙、增量烘焙（若提供 `--prev`）与 `.ubdp` 往返合入，逐比特比对 `archive_blake3`，任意一比特偏差即 Fail-Fast。
5. **Hub 退出码物理避让**：
   现有 `crates/unbound-engine-hub/src/lib.rs` 已占用 `0..=19`（含 `EXIT_BUNDLE_FAILED = 9`、`EXIT_BUNDLE_CHANGED = 10`、`EXIT_PACKAGE_TAMPERED = 14`、`EXIT_CRASH_INSPECT_MISMATCH = 19`）。本 ADR 新增退出码从 **`20`** 顺延分配（并与未来 Mod CLI 退出码协调避免冲突）：
   - `EXIT_PATCH_FAILED: u8 = 20`（`.ubdp` 构造/校验/合入失败或基线指纹不匹配）
   - `EXIT_COOK_REPRO_MISMATCH: u8 = 21`（`hub cook-repro-check` 检测到非确定性构建漂移）
6. **CI 门禁接入**：在工作区无头 CI 中对示例资产目录执行 `hub cook-repro-check --runs 2 --json` 与 `patch-build -> patch-verify -> patch-apply` 闭环测试；`hub package-verify` 保持对 `assets/game.ubpk` 的强完整性校验。
7. **无头与零渲染耦合验收**：全部新增单元测试与集成测试必须并入既有测试分片（`crates/unbound-engine-assets/tests/integration/main.rs` 与 `crates/unbound-engine-hub/tests/integration/main.rs`），在无 GPU 环境下 100% 确定性通过。

---

## 备选方案与否决理由

1. **采用文件修改时间（`mtime` + 文件大小）作为增量烘焙缓存键**：
   - **否决理由**：`git checkout`、CI 检出、容器构建层与跨时区文件系统会频繁改写 `mtime`，既会导致 CI 缓存完全失效，又会在同秒内二次修改时引发静默漏编；内容寻址 `CookRecipeHash`（`BLAKE3`）是唯一可跨机、可复现、防静默漏编的方案。
2. **引入 C/C++ 外部二进制差分库（如 `bsdiff` / `xdelta3` / `zstd-sys`）生成补丁**：
   - **否决理由**：违背引擎“纯 Rust、零 C/C++ FFI、极速增量编译与跨平台无头确定性”的核心工程铁律；采用纯 Rust 确定性 64 KiB 分块增量 + `BLAKE3` 块索引既能覆盖大型二进制资产的绝大多数增量收益，又保证 100% 可审计与逐比特确定性。
3. **热重载直接销毁并重建受影响的 ECS 实体**：
   - **否决理由**：在编辑期实时调参或微调 Prefab 时清空实体运行状态（位置、血量、FSM 状态、物理速度）会严重破坏“零停机实时迭代”体验；保持 `Handle<T>` 稳定与三方字段合并才能实现真正的所见即所得热重载。
4. **允许 `OfficialPatch` 的 `Tombstone` 无条件覆盖并静默删除 Mod 同名资产**：
   - **否决理由**：会导致社区 Mod 资产在一次小版本热修后无征兆“消失”且难以排查；采用显式 `TombstoneScope`（默认 `OfficialBelow`）配合 `MountConflictReport` 冲突诊断，兼顾官方安全热修可控性与 Mod 生态可调试性。

## 影响与分阶段落地路线

本决策不改变现有 `.ubpk` v1 读取兼容性与 4 层架构边界，建议按三个无冲突增量阶段拆单落地：

- **Phase 1（CAS 指纹与 `.ubpk` v2 底座）**：在 `unbound-engine-assets` 实现 `CookRecipeHash`、`CookedPayloadHash`、`.ubpk` v2 去重编码与本地 CAS 缓存目录；接入 `hub cook --incremental --cas-dir` 与 `hub cook-repro-check`。
- **Phase 2（`.ubdp` 增量热补丁与 VFS 协同）**：在 `unbound-engine-assets` 实现 `.ubdp` 编解码、纯 Rust 块级增量、`DeltaPatchMount`（含 `TombstoneScope`）与 `VirtualMountStack` 5 级优先级/冲突诊断协同；接入 `hub patch-build` / `patch-verify` / `patch-apply`。
- **Phase 3（两阶段零停机热重载事务与状态保留）**：在 `unbound-engine-assets` 与 L3 `unbound-engine` 落地帧边界安全点、两阶段依赖事务回滚、胜出层过滤、`Prefab -> ECS` 三方字段合并与 `.replay` 热重载隔离冻结。

### 风险与缓解

- **CAS 缓存膨胀**：本地/CI CAS 目录随提交增长可能占用磁盘；在 Phase 1 配套提供显式 `hub cas-gc --keep-manifest <ubpk>`（按可达 `CookedPayloadHash` 确定性清理孤立对象，不依赖访问时间 `atime`）。
- **块级增量在压缩格式上的收益边界**：已高度压缩的 PNG/OGG 文件小改动可能引起整体字节雪崩；`ApplyChunkDelta` 在增量体积 $\ge 75\%$ 目标体积时自动回退 `PutFull`，避免负优化与额外重建耗时。
- **与并行 E5 VFS PR 的接口对齐**：Phase 2 落地前需直接复用已合入的 `MountLayerTier` 与 `MountConflictReport` 类型，严禁重复造两套冲突报告结构。

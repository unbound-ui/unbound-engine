# Cookbook：版本化存档与多跳 Schema 迁移实战

> 本手册演示如何基于 `unbound_engine::persist`（`unbound-engine-persist`）构建版本化存档 DTO（`SaveData<T>` + `PersistentIdGenerator`），注册 `v1 -> v2 -> v3` 多跳类型安全迁移链，执行**发布前完整性校验与无副作用 Dry-Run 预演**，并通过 `SaveSlotStore` 完成原子写入与 `.ubnd.bak` 自动容灾回退。
> 通用概念请参阅 [持久化与 Schema 迁移指南](../guides/persistence-and-schema-migration.md)。

---

## 第 1 步：定义版本化存档 DTO（`v1 -> v2 -> v3`）

所有存档载荷与运行期 ECS 布局解耦，外层统一包裹 `SaveData<T>`（携带 `schema_version` 与 `next_persistent_id`），并建议标注 `#[serde(deny_unknown_fields)]` 捕获字段漂移：

```rust
use serde::{Deserialize, Serialize};
use unbound_engine::persist::{PersistentId, SaveData};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CampaignV1 {
    pub hero_id: PersistentId,
    pub gold: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CampaignV2 {
    pub hero_id: PersistentId,
    pub gold: u64,              // v1 -> v2: 扩容防溢出
    pub difficulty: String,     // v1 -> v2: 新增难度字段
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CampaignV3 {
    pub hero_id: PersistentId,
    pub gold: u64,
    pub difficulty: String,
    pub unlocked_chapters: Vec<String>, // v2 -> v3: 新增章节解锁清单
}
```

> **持久 ID 契约**：创建存档时使用 `SaveData::new(3, &id_generator, payload)` 自动捕获 `next_persistent_id`；读档后调用 `outcome.loaded.data.restore_id_generator()` 恢复 `PersistentIdGenerator`，避免新生成实体与历史持久 ID 碰撞。

---

## 第 2 步：构建 `SaveCodec` 并注册 `v1 -> v2 -> v3` 迁移链

使用 `MigrationRegistry::try_register_typed_named` 注册带可读标签的单跳类型安全迁移（重复注册相同 `(from, to)` 边会显式返回错误），并在启动期调用 `SaveCodec::validate_migrations(1)` 校验 `[1..=3]` 区间连续无断链：

```rust
use unbound_engine::persist::{MigrationRegistry, PersistResult, SaveCodec, SaveData};

pub fn build_campaign_codec() -> PersistResult<SaveCodec<SaveData<CampaignV3>>> {
    let mut registry = MigrationRegistry::new();

    // v1 -> v2
    registry.try_register_typed_named::<SaveData<CampaignV1>, SaveData<CampaignV2>, _>(
        1,
        2,
        "widen_gold_and_add_difficulty",
        |v1| {
            Ok(SaveData {
                schema_version: 2,
                next_persistent_id: v1.next_persistent_id,
                payload: CampaignV2 {
                    hero_id: v1.payload.hero_id,
                    gold: u64::from(v1.payload.gold),
                    difficulty: "normal".to_owned(),
                },
            })
        },
    )?;

    // v2 -> v3
    registry.try_register_typed_named::<SaveData<CampaignV2>, SaveData<CampaignV3>, _>(
        2,
        3,
        "add_unlocked_chapters",
        |v2| {
            Ok(SaveData {
                schema_version: 3,
                next_persistent_id: v2.next_persistent_id,
                payload: CampaignV3 {
                    hero_id: v2.payload.hero_id,
                    gold: v2.payload.gold,
                    difficulty: v2.payload.difficulty,
                    unlocked_chapters: vec!["prologue".to_owned()],
                },
            })
        },
    )?;

    let mut codec = SaveCodec::<SaveData<CampaignV3>>::new(3);
    *codec.migrations_mut() = registry;

    // 校验历史版本 1..=3 均存在完整可达的迁移链
    codec.validate_migrations(1)?;
    Ok(codec)
}
```

---

## 第 3 步：无副作用 Dry-Run 预演与升级写回

在真正覆盖玩家磁盘槽位之前，先通过 `SchemaMigrator::dry_run_envelope_as::<SaveData<CampaignV3>>` 预演完整迁移路径，拿到 `MigrationReport`（含 `version_path`、`steps`、每步字节数与 `BLAKE3` 摘要）后再决定是否执行 `migrate_envelope` 或落盘：

```rust
use unbound_engine::persist::{PersistResult, SaveCodec, SaveData};

pub fn dry_run_and_upgrade_envelope(
    codec: &SaveCodec<SaveData<CampaignV3>>,
    legacy_v1_envelope: &[u8],
) -> PersistResult<Vec<u8>> {
    let migrator = codec.migrator();

    // 1. 静态路径规划 + 无副作用预演（同时反序列化校验目标类型 CampaignV3）
    let (dry_report, preview_data) =
        migrator.dry_run_envelope_as::<SaveData<CampaignV3>>(legacy_v1_envelope)?;

    assert!(dry_report.dry_run);
    assert_eq!(dry_report.version_path, vec![1, 2, 3]);
    assert_eq!(dry_report.steps.len(), 2);
    assert_eq!(preview_data.payload.difficulty, "normal");
    assert_eq!(preview_data.payload.unlocked_chapters, vec!["prologue"]);

    // 2. 确认预演通过后，正式将旧信封迁移并重封为 v3 信封（自动重算校验和）
    let (upgraded_envelope, exec_report) = migrator.migrate_envelope(legacy_v1_envelope)?;
    assert!(!exec_report.dry_run);
    assert_eq!(exec_report.final_digest, dry_report.final_digest);

    Ok(upgraded_envelope)
}
```

---

## 第 4 步：原子写槽、`SlotPreview` 轻量预览与 `.ubnd.bak` 自动容灾

`SaveSlotStore` 为每个槽位维护 `<slot>.ubnd`（主档）与 `<slot>.ubnd.bak`（上一版已通过信封与校验和验证的滚动备份）：

- `write_save` / `write_atomic`：先验证旧主档完整性并原子晋升为 `.ubnd.bak`，再通过临时文件 + `fsync` + 原子重命名写入新主档，避免掉电半写损坏。
- `peek_slot_header`：返回 `SlotPeekOutcome`（含 `header: EnvelopeHeader`、`source: ReadSource` 与 `primary_error`），仅解析 24 字节 LE 信封头与 `SlotPreview` 元数据，**无需反序列化业务载荷**即可渲染读档列表。
- `read_with_fallback`：返回 `SlotReadOutcome<T>`；若主档损坏、截断或校验和失配，自动回退读取 `.ubnd.bak`，并通过 `outcome.source` 告知调用方是否发生了回退（`ReadSource::Primary` / `ReadSource::BackupFallback`）。

```rust
use std::collections::BTreeMap;
use std::path::Path;
use unbound_engine::persist::{
    PersistResult, PersistentIdGenerator, ReadSource, SaveCodec, SaveData, SaveSlotStore,
    SlotPreview,
};

pub fn save_and_load_slot_with_fallback(
    save_dir: &Path,
    codec: &SaveCodec<SaveData<CampaignV3>>,
) -> PersistResult<()> {
    let store = SaveSlotStore::new(save_dir);
    let mut id_gen = PersistentIdGenerator::new();
    let hero_id = id_gen.next_id().expect("persistent id space not exhausted");

    let save = SaveData::new(
        3,
        &id_gen,
        CampaignV3 {
            hero_id,
            gold: 1_250,
            difficulty: "hard".to_owned(),
            unlocked_chapters: vec!["prologue".to_owned(), "act1".to_owned()],
        },
    );

    let mut tags = BTreeMap::new();
    tags.insert("chapter".to_owned(), "act1".to_owned());
    let preview = SlotPreview {
        label: "主线存档 1".to_owned(),
        playtime_ticks: 36_000,
        saved_epoch_secs: 0, // 无头确定性测试可固定为 0
        tags,
    };

    // 1. 原子编码并写入槽位（同时自动维护 .ubnd.bak 滚动备份）
    store.write_save("slot_01", codec, &save, &preview)?;

    // 2. 轻量预览：不反序列化 CampaignV3 即可展示存档列表
    let peek = store.peek_slot_header("slot_01")?;
    assert_eq!(peek.header.schema_version, 3);
    assert_eq!(peek.header.preview.label, "主线存档 1");

    // 3. 带容灾回退的读档（若 slot_01.ubnd 损坏，将自动无缝回退到 slot_01.ubnd.bak）
    let outcome = store.read_with_fallback("slot_01", codec)?;
    match outcome.source {
        ReadSource::Primary => {}
        ReadSource::BackupFallback => {
            // 可在此提示玩家已自动从备份恢复，并记录 outcome.primary_error
        }
    }

    // 4. 恢复持久 ID 生成器，保证后续新实体 ID 严格递增不冲突
    let mut restored_id_gen = outcome.loaded.data.restore_id_generator();
    let next_id = restored_id_gen
        .next_id()
        .expect("persistent id space not exhausted");
    assert_ne!(next_id, hero_id);
    Ok(())
}
```

---

## 生产上线自检清单

1. **禁止跳过校验**：在游戏初始化或单元测试中必须执行 `codec.validate_migrations(earliest_supported_version)`，确保任意历史存档都能连续升级到当前版本。
2. **明确内存与嵌套上限**：反序列化外部或玩家导入存档时，使用 `SaveCodec::decode_with_limit` / `SchemaMigrator::dry_run_envelope_with_limit`（默认上限 `DEFAULT_MAX_PAYLOAD_BYTES = 64 MiB`、`DEFAULT_MAX_NESTING_DEPTH = 64`）。
3. **开发与发布编码切换**：Dev 调试可用 `PayloadEncoding::Ron` 便于人工 diff，Ship 发布构建切换至 `PayloadEncoding::MsgPackNamed` 配合 `ChecksumKind::Blake3` 兼顾体积与防篡改能力。

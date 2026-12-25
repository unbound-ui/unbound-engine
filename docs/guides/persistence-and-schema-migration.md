# 持久化、规范化 RON 与 Schema 迁移指南

`unbound-engine-persist` 是 L1 持久化与配置表子系统，提供 **双模二进制信封存档（`SaveCodec`）**、**确定性多跳 Schema 迁移与 `dry_run` 预演（`SchemaMigrator`）**、**跨平台原子落盘与 `.bak` 滚动备份（`SaveSlotStore`）**，以及 **跨平台逐字节稳定的规范化 RON（`canonical_ron`）与畸形数据防线**。

---

## 1. `SaveCodec` 与二进制信封契约

### 1.1 DTO 解耦与稳定 `PersistentId`

存档数据严禁直接序列化易变的 `hecs::Entity` 句柄或瞬态物理/渲染缓存，应封装为显式版本化 DTO `SaveData<T>`：

- 使用 `PersistentIdGenerator` 为需要跨存档引用的业务对象分配单调递增的稳定 `PersistentId`。
- `SaveData::new(schema_version, &id_gen, payload)` 自动记录 `next_persistent_id`；读档后通过 `save_data.restore_id_generator()` 恢复生成器，杜绝新旧实体 ID 冲突。

### 1.2 24 字节固定二进制信封布局

`crates/unbound-engine-persist/src/envelope.rs` 定义了全 Little-Endian 固定信封头（`ENVELOPE_FIXED_HEADER_LEN = 24`）：

| 字节偏移 | 字段 | 类型 / 约束 | 说明 |
| :---: | :--- | :--- | :--- |
| `[0..4]` | `magic` | `[u8; 4]` | 固定魔数 `ENVELOPE_MAGIC = b"UBND"` |
| `[4..6]` | `envelope_ver` | `u16` | 信封协议版本 `ENVELOPE_VERSION = 1` |
| `[6]` | `encoding` | `u8` | `1 = PayloadEncoding::Ron`（Dev 可读），`2 = PayloadEncoding::MsgPackNamed`（Ship 紧凑自描述） |
| `[7]` | `compression` | `u8` | `0 = CompressionKind::None`（保留扩展位） |
| `[8]` | `checksum_kind` | `u8` | `1 = ChecksumKind::Crc32`（4 字节），`2 = ChecksumKind::Blake3`（32 字节，推荐默认） |
| `[9]` | `reserved` | `u8` | 必须为 `0`，非零触发 `PersistError::NonZeroReservedByte` |
| `[10..12]` | `preview_len` | `u16` | 紧随头部的 `SlotPreview`（`rmp-serde` named）字节长度，支持不解包正文快速渲染存档列表（`peek_header`） |
| `[12..16]` | `schema_version` | `u32` | 业务存档 Schema 版本号 |
| `[16..24]` | `payload_len` | `u64` | 业务载荷字节长度（默认上限 `DEFAULT_MAX_PAYLOAD_BYTES = 64 MiB`，防止 OOM 预分配） |

紧随 24 字节头之后依次为 `preview_bytes`、`payload_bytes` 与尾部 `checksum_bytes`（校验范围覆盖从字节 `0` 到 `payload_bytes` 末尾的全部字节）。

### 1.3 `SaveSlotStore` 原子落盘与 `.ubnd.bak` 自动回退

`SaveSlotStore` 将每个槽位映射为 `<slot>.ubnd`（主档）与 `<slot>.ubnd.bak`（滚动备份）：

1. 写入时在**同目录**创建临时文件并 `fsync` 落盘，随后原子替换目标文件（Windows 杀软短时锁句柄场景内置 5 次有界退避重试），并将上一份通过校验的主档晋升为 `.ubnd.bak`。
2. 读取时调用 `read_with_fallback`（或 `peek_slot_header`）：若主档损坏、被篡改、被截断或校验失败，自动回退读取 `.ubnd.bak`，并通过 `SlotReadOutcome { loaded, source: ReadSource::BackupFallback, primary_error }` 保留主档原始错误供日志上报。

---

## 2. `SchemaMigrator` 多跳迁移与 `dry_run` 预演

当业务存档从 `v1` 演进到 `v2`、`v3`……时，`MigrationRegistry`（基于 `BTreeMap`，无 `HashMap`）与 `SchemaMigrator` 提供**静态路径规划、环路/回退/重复注册拦截、无副作用 `dry_run` 预演与结构化 `MigrationReport`**。

### 2.1 注册与执行 API 速查表

| 类型 / 方法 | 用途与安全守卫 |
| :--- | :--- |
| `MigrationRegistry::register_typed` / `register_typed_named` | 注册强类型单步迁移 `v -> v + 1`（自动适配 Dev RON 与 Ship MsgPackNamed） |
| `MigrationRegistry::try_register_typed_named::<From, To, _>(from, to, label, f)` | 注册带标签的强类型单步或跳版本迁移边，**注册阶段即刻拒绝** `DuplicateMigration`、自环 `MigrationCycle` 与降级边 `MigrationDowngrade` |
| `MigrationRegistry::try_register_raw_named` / `register_jump_raw` | 注册原始字节级迁移边（适合大版本结构重组或跨版本直跳） |
| `SchemaMigrator::plan(from_version)` | 静态规划从 `from_version` 到 `target_version` 的无环路径，返回 `MigrationPlan`（含 `version_path`、`step_labels`、`hop_count()`、`is_noop()`） |
| `SchemaMigrator::validate_range(min_version)` / `SaveCodec::validate_migrations(min)` | 启动自检或 CI 测试中一次性验证 `[min_version, target_version)` 区间内所有历史版本均存在完整、无环、无重复的迁移链 |
| `SchemaMigrator::dry_run_payload` / `dry_run_envelope` / `dry_run_envelope_as::<T>` | 在**不修改原始输入、不覆写磁盘槽位**的前提下完整预演多跳迁移，校验结构安全并可选验证最终可严格反序列化为 `T`，返回 `dry_run = true` 的 `MigrationReport` |
| `SaveCodec::dry_run_decode(&bytes)` | `SaveCodec` 便捷入口，等价于 `self.migrator().dry_run_envelope_as::<T>(bytes)` |
| `SchemaMigrator::migrate_envelope(&bytes, checksum_kind)` | 将历史信封就地升级并重新封装为 `target_version` 新信封，保留原 `SlotPreview` 与 `PayloadEncoding` |
| `SaveCodec::decode_with_report(&bytes)` | 完成校验、多跳迁移与解码，同时返回 `(LoadedSave<T>, MigrationReport)`（每步记录 `input_bytes`、`output_bytes`、`input_digest`、`output_digest`） |

### 2.2 多跳迁移注册、`dry_run` 预演与落盘示例

```rust
use std::collections::BTreeMap;
use serde::{Deserialize, Serialize};
use unbound_engine::persist::{
    ChecksumKind, PayloadEncoding, PersistResult, SaveCodec, SaveSlotStore, SlotPreview,
};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileV1 {
    gold: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileV2 {
    gold: u64,
    difficulty: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileV3 {
    gold: u64,
    difficulty: String,
    unlocked_regions: Vec<String>,
}

fn build_v3_codec() -> PersistResult<SaveCodec<ProfileV3>> {
    let mut codec = SaveCodec::<ProfileV3>::new(
        3,
        PayloadEncoding::MsgPackNamed,
        ChecksumKind::Blake3,
    );

    // 注册 v1 -> v2 -> v3 多跳迁移链（使用 try_register_typed_named 提前拦截重复/回退/自环）
    codec.migrations_mut().try_register_typed_named::<ProfileV1, ProfileV2, _>(
        1,
        2,
        "widen_gold_and_add_difficulty",
        |v1| {
            Ok(ProfileV2 {
                gold: u64::from(v1.gold),
                difficulty: String::from("normal"),
            })
        },
    )?;

    codec.migrations_mut().try_register_typed_named::<ProfileV2, ProfileV3, _>(
        2,
        3,
        "init_unlocked_regions",
        |v2| {
            Ok(ProfileV3 {
                gold: v2.gold,
                difficulty: v2.difficulty,
                unlocked_regions: vec![String::from("courtyard")],
            })
        },
    )?;

    // 启动/CI 阶段验证 [1, 3) 区间所有历史版本均可达 v3
    codec.validate_migrations(1)?;
    Ok(codec)
}

fn upgrade_legacy_save_safely(
    legacy_bytes: &[u8],
    store: &SaveSlotStore,
    slot: &str,
) -> PersistResult<ProfileV3> {
    let codec = build_v3_codec()?;

    // 1. 先执行 dry_run 预演，确认多跳路径与目标类型 T 反序列化 100% 通过
    let dry_report = codec.dry_run_decode(legacy_bytes)?;
    assert!(dry_report.dry_run);
    assert_eq!(dry_report.version_path, vec![1, 2, 3]);
    assert_eq!(dry_report.step_count(), 2);

    // 2. 正式解包、多跳迁移并获取审计报告
    let (loaded, report) = codec.decode_with_report(legacy_bytes)?;
    assert_eq!(loaded.migrated_from, Some(1));
    assert_eq!(report.final_digest_hex(), dry_report.final_digest_hex());

    // 3. 如需持久化升级后的 v3 存档，使用 SaveSlotStore 原子落盘（自动维护 .ubnd.bak）
    let preview = SlotPreview {
        label: loaded.header.preview.label.clone(),
        playtime_ticks: loaded.header.preview.playtime_ticks,
        saved_epoch_secs: loaded.header.preview.saved_epoch_secs,
        tags: BTreeMap::new(),
    };
    store.write_save(slot, &codec, &loaded.data, &preview)?;
    Ok(loaded.data)
}
```

---

## 3. 规范化 RON（`canonical_ron`）跨平台逐字节稳定

在 Linux、macOS 与 Windows 协作开发中，换行符（CRLF vs LF）、缩进差异、注释或字典键顺序会导致 `.scene.ron`、`.prefab.ron`、配置表与 Dev 存档出现无意义的 Git diff 与 `BLAKE3` 哈希漂移。

`crates/unbound-engine-persist/src/canonical_ron.rs` 强制锁定以下规范化参数：

- **统一换行符**：`CANONICAL_RON_NEWLINE = "\n"`（恒定 LF，根除 Windows CRLF 漂移）。
- **统一缩进**：`CANONICAL_RON_INDENT = "    "`（4 空格）。
- **统一 PrettyConfig**：`canonical_pretty_config()` 固定 `separate_tuple_members(true)`、`enumerate_arrays(false)`、`struct_names(false)`；业务映射字段一律使用 `BTreeMap` / `BTreeSet` 保证键序稳定。
- **确定性产物**：`to_canonical_ron(&value)` 返回 `CanonicalRonDocument { text, digest, digest_hex }`，附带 32 字节及十六进制 `BLAKE3` 摘要。

```rust
use std::collections::{BTreeMap, BTreeSet};
use serde::{Deserialize, Serialize};
use unbound_engine::persist::{
    PersistResult, canonicalize_ron_typed, parse_ron_strict_bytes, verify_ron_roundtrip_stability,
};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BiomeConfig {
    id: String,
    gravity_scale: f32,
    tags: BTreeSet<String>,
    weights: BTreeMap<String, u32>,
}

fn normalize_and_verify(messy_input: &str) -> PersistResult<String> {
    // 1. 将带 CRLF、注释、乱序键的 RON 输入归一为跨平台逐字节一致的规范化文档
    let doc = canonicalize_ron_typed::<BiomeConfig>(messy_input, "config/biome.ron")?;
    assert!(!doc.text.contains("\r\n"));

    // 2. 严格字节反序列化（自动执行 UTF-8 / 嵌套深度 / 非有限浮点预检）
    let parsed: BiomeConfig = parse_ron_strict_bytes(doc.as_bytes(), "config/biome.ron")?;

    // 3. 验证 encode -> decode -> re-encode -> re-decode 往返文本与 BLAKE3 摘要完全一致
    let verified = verify_ron_roundtrip_stability(&parsed, "config/biome.ron")?;
    assert_eq!(verified.digest, doc.digest);
    Ok(verified.text)
}
```

---

## 4. 畸形数据拦截防线

面向外部存档文件、玩家自制配置或对抗性模糊测试输入，`unbound-engine-persist` 在反序列化前设置了多层纯 CPU 无递归守卫，**保证零 panic 且全部返回结构化 `PersistError`**：

| 攻击/畸形类别 | 守卫机制与阈值 | 返回的结构化错误变体 |
| :--- | :--- | :--- |
| **非法 UTF-8 字节流** | `parse_ron_strict_bytes` 前置 `std::str::from_utf8` 校验 | `PersistError::InvalidUtf8 { context, valid_up_to, message }` |
| **超深嵌套（栈溢出攻击）** | 无递归单遍扫描器统计 `()` / `[]` / `{}` 嵌套深度（默认上限 `DEFAULT_MAX_NESTING_DEPTH = 64`，支持 `_with_depth` 自定义） | `PersistError::NestingDepthExceeded { depth, max_depth }` |
| **非有限浮点字面量（`NaN` / `±inf` / `±infinity`）** | 编码与解码双向单遍扫描，严格跳过 `//` 注释、`/* ... */` 嵌套块注释、普通/原始字符串与字符字面量，并追踪最近字段名与行列号 | `PersistError::NonFiniteFloat { context, field, literal, line, col }` |
| **超大载荷声明（OOM 攻击）** | 解析信封头时校验 `payload_len`（默认上限 `DEFAULT_MAX_PAYLOAD_BYTES = 64 MiB`，支持 `_with_limit` 自定义） | `PersistError::PayloadTooLarge { declared, max_allowed }` |
| **截断 / 错魔数 / 非法标志 / 保留位非零** | 24 字节固定头与载荷长度严格核对 | `TruncatedEnvelope`、`InvalidMagic`、`UnsupportedEnvelopeVersion`、`InvalidEncodingFlag`、`InvalidCompressionFlag`、`InvalidChecksumKind`、`NonZeroReservedByte`、`PayloadLengthMismatch` |
| **位翻转 / 数据篡改** | 尾部 `CRC32` 或 `BLAKE3` 覆盖整个信封头、预览与载荷 | `PersistError::ChecksumMismatch { kind, expected, actual }` |
| **未知字段静默丢弃** | 所有配置与存档 DTO 强制标注 `#[serde(deny_unknown_fields)]` | `PersistError::RonDecode` / `MsgPackDecode` |
| **未来版本 / 迁移断层 / 环路 / 回退 / 重复边** | `SchemaMigrator::plan` 与 `try_register_*` 静态校验 | `VersionTooNew`、`MissingMigration`、`MigrationCycle`、`MigrationDowngrade`、`DuplicateMigration` |
| **槽位名路径穿越** | `SaveSlotStore` 校验槽位名（拒绝 `/`、`\`、`..` 等非法字符） | `PersistError::InvalidSlotName` |

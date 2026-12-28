# 本地化资产管线、复数规则热切与叙事同步开发指南

> **适用读者**：负责多语言文案、CLDR 复数规则、术语一致性、字幕/配音时间轴同步、Mod 本地化覆盖层以及 PIE 运行时预览与 CI 门禁的引擎与玩法开发者。  
> **涵盖模块**：`unbound-engine-ui`（静态本地化表、CLDR 复数与 BiDi 排版、伪本地化 QA）、`unbound-engine-assets`（增量热补丁、资产变体、字体回退、Mod i18n 覆盖层、叙事媒体与字幕/配音时间轴）、`unbound-engine-persist`（`.loc.ron` 资产包、术语表与各类增量补丁持久化存储）、`unbound-engine`（运行时安全点热切与 PIE 隔离桥接器）、`unbound-engine-inspector`（i18n 与叙事补丁巡检面板）、`unbound-engine-hub`（离线审计、补丁差分与存储校验 CLI）。  
> **相关文档**：[ADR-dialogue-quest-i18n](../adr/ADR-dialogue-quest-i18n.md) · [确定性与 PIE 隔离](../architecture/determinism-and-pie-isolation.md) · [确定性哈希分层](../architecture/determinism-and-hash-layers.md) · [资产管线与 Ship Cook](./assets-and-ship-cook.md) · [Mod 沙箱与热重载](./mod-sandbox-and-hot-reload.md) · [持久化与 Schema 迁移](./persistence-and-schema-migration.md) · [Hub CLI 参考](../reference/hub-cli-reference.md)

---

## 1. 架构总览与确定性数据流

`unbound-engine` 的本地化与叙事资产管线采用**五层严格单向依赖**设计，确保语言包、复数规则、术语表、字幕/配音时间轴与运行时多语言切换全链路满足字节级确定性（无 `HashMap` 迭代顺序漂移、所有哈希采用域分离 BLAKE3、所有时间与比率使用整数毫秒或万分比 `bps` / 千分比 `permille` 表示）。

```mermaid
flowchart LR
    A["1. 文本与排版层\nunbound-engine-ui\nLocalizationTable / PluralMessageSet / I18nQaReport"] --> B["2. 资产与增量补丁层\nunbound-engine-assets\nLocaleCatalogDeltaPatch / I18nPluralRuleDeltaPatch\nI18nSubtitleTimingDeltaPatch / NarrativeMediaBundleManifest"]
    B --> C["3. 持久化存储层\nunbound-engine-persist\nLocRonBundle / I18nGlossaryTermStore\nI18nPluralRuleDeltaPatchStore / I18nSubtitleTimingDeltaPatchStore"]
    C --> D["4. 运行时与 PIE 隔离层\nunbound-engine\nI18nRuntimeBridge / I18nHotReloadBridge\nI18nPluralRuleDeltaPatchRuntimeBridge / NarrativeRuntimeBridge"]
    D --> E["5. 巡检与门禁层\nunbound-engine-inspector & unbound-engine-hub\nI18nQaPanel / I18nPluralRuleDeltaPatchPanel / Hub CLI"]
```

### 1.1 各 Crate 核心职责与模块映射

| 层级 | Crate | 核心源码模块 | 关键类型与职责 |
| --- | --- | --- | --- |
| **文本、复数与 QA** | `unbound-engine-ui` | `localization.rs`、`i18n.rs`、`i18n_plural_bidi.rs`、`i18n_qa.rs` | `LocalizationTable`、`LocaleBundleDef`、`LocalePreference`、`TableMissingKeyPolicy`、`PluralCategory` / `PluralRuleFamily` / `PluralMessageSet`、BiDi 隔离字符（`BIDI_LRI` / `BIDI_RLI` / `BIDI_FSI` / `BIDI_PDI`）、`PseudoLocaleConfig` 与 `audit_i18n_qa` |
| **资产清单与增量补丁** | `unbound-engine-assets` | `i18n_locale_catalog_delta_patch.rs`、`i18n_plural_rule_delta_patch.rs`、`i18n_glossary_term_delta_patch.rs`、`i18n_subtitle_timing_delta_patch.rs`、`i18n_voiceover_dubbing_delta_patch.rs`、`i18n_asset_variant.rs`、`i18n_font_fallback.rs`、`mod_i18n_overlay.rs`、`narrative_media_bundle.rs`、`narrative_media_delta_patch.rs` | 各类增量补丁的 `plan_*` / `preflight_*` / `verify_*` / `apply_*` / `rollback`、双 BLAKE3 摘要校验、Mod 覆盖层合并（`BaseI18nCatalog` + `ModI18nOverlay`）、字体回退链与叙事媒体/口型/字幕时间轴规范 |
| **持久化与审计链存储** | `unbound-engine-persist` | `i18n_ron_bundle.rs`、`i18n_delta_patch.rs`、`i18n_glossary_term_store.rs`、`i18n_subtitle_timing_delta_patch_store.rs`、`i18n_plural_rule_delta_patch_store.rs`、`i18n_locale_catalog_delta_patch_store.rs`、`i18n_locale_pref_store.rs` | `.loc.ron` / `.loc.patch.ron` / `.loc.rollback.ron` 规范序列化；原子写盘（`.tmp` / `.bak` / `history/` / `quarantine/`）；`load_active_safe`、`recover`、`verify_audit_chain` 与按序号/补丁 ID 回滚 |
| **运行时安全点与 PIE 桥接** | `unbound-engine` | `i18n_bridge.rs`、`i18n_hot_reload_bridge.rs`、`i18n_plural_rule_delta_patch_runtime_bridge.rs`、`i18n_locale_catalog_delta_patch_runtime_bridge.rs`、`i18n_glossary_term_runtime_bridge.rs`、`narrative_runtime_bridge.rs`、`narrative_media_delta_patch_runtime_bridge.rs` | 实现 `PieParticipant`（`I18nRuntimeBridge` 亦实现 `TimeMachineParticipant`），在安全点提交热更新、管理回滚栈、在 PIE 会话期间阻断持久化落盘并维护域分离 BLAKE3 状态哈希 |
| **只读巡检面板** | `unbound-engine-inspector` | `i18n_qa_panel.rs`、`i18n_plural_rule_delta_patch_panel.rs`、`i18n_locale_catalog_delta_patch_panel.rs`、`i18n_glossary_term_panel.rs`、`i18n_asset_variant_panel.rs`、`i18n_font_fallback_panel.rs`、`narrative_media_bundle_panel.rs`、`narrative_media_delta_patch_panel.rs` | 零副作用只读快照（`*PanelSnapshot`）、跨版本差分（`diff_*`）、健康度与告警分级、规范 RON/JSON 导出 |
| **离线工具与 CI 门禁** | `unbound-engine-hub` | `i18n_cli.rs`、`i18n_delta_patch_cli.rs`、`i18n_font_audit_cli.rs`、`i18n_variant_audit_cli.rs`、`mod_i18n_cli.rs`、`narrative_media_audit_cli.rs` 及各 `*_store_cli.rs` | 面向本地开发与 CI 流水线的无头检查、差异比对、伪本地化生成、存储校验与回滚，提供稳定专属退出码 |

### 1.2 确定性不变量

1. **有序集合与规范编码**：所有映射与集合均使用 `BTreeMap` / `BTreeSet`，序列化输出为 LF 行尾的规范 RON 或确定性 JSON（`to_canonical_ron` / `to_deterministic_json`），杜绝跨平台换行符与键序差异。
2. **域分离 BLAKE3 摘要**：每类资产与补丁均声明独立的摘要域常量（例如 `LOC_RON_DIGEST_DOMAIN`、`I18N_LOCALE_CATALOG_DELTA_PATCH_DIGEST_DOMAIN`、`I18N_PLURAL_RULE_DELTA_PATCH_DIGEST_DOMAIN`、`I18N_SUBTITLE_TIMING_DELTA_PATCH_DIGEST_DOMAIN`、`NARRATIVE_MEDIA_DELTA_PATCH_DIGEST_DOMAIN`），防止不同结构体的字节流发生哈希碰撞。
3. **整数化时间与比率**：字幕阅读速率使用万分比 `bps`（如 `DEFAULT_SUBTITLE_MAX_CPS_BPS = 2000` 表示 20.00 字符/秒）、最小字幕间隔使用毫秒（`DEFAULT_SUBTITLE_MIN_GAP_MS = 40`）、口型权重使用千分比（`MAX_LIP_SYNC_WEIGHT_PERMILLE = 1000`）、配音时长膨胀/压缩预算使用 `VOICEOVER_BPS_DENOMINATOR = 10_000`（默认膨胀与压缩上限均为 `1_500` bps 即 15%，口型容差 `DEFAULT_VOICEOVER_LIP_SYNC_TOLERANCE_MS = 120` ms）。

---

## 2. 资产打包与热补丁落地

### 2.1 静态本地化表、CLDR 复数规则与回退链

- **基础语言表与包格式**：
  - 内存态使用 `unbound_engine_ui::localization::LocalizationTable`，支持按 `active_locale -> fallback_locale -> base_locale` 三级链式解析（通过 `LocalizationTable::with_locale_chain` 配置）。
  - 磁盘态支持两种规范格式：UI 层的 `LocaleBundleDef`（`parse_ron_strict` / `to_ron_canonical`，`LOCALE_BUNDLE_SCHEMA_VERSION = 1`）与持久化层的 `.loc.ron` 资产包 `LocRonBundle`（`LOC_RON_FILE_EXTENSION = ".loc.ron"`，`parse_loc_ron_str` / `compute_digest_hex`），内建 BCP-47 标签校验（`validate_bcp47_locale`）。
- **缺失键回退策略（`TableMissingKeyPolicy`）**：

| 策略变体 | 行为说明 | 适用场景 |
| --- | --- | --- |
| `TableMissingKeyPolicy::Marker`（默认） | 返回带缺失标记的可见占位串并记录 `LocalizationDiagnosticKind::MissingKey` | 开发期与 QA 巡检，便于一眼识别漏翻键 |
| `TableMissingKeyPolicy::Placeholder` | 使用受控占位符替代，避免原始键名直接泄露到玩家界面 | 灰度联调与可回退 UI 预览 |
| `TableMissingKeyPolicy::ReturnKey` | 直接返回键名本身（会触发 `RawKeyLeak` 诊断检查） | 兼容早期调试或键位核对 |
| `TableMissingKeyPolicy::StrictError` | 拒绝静默回退，返回错误态 | CI 门禁与发布前严格校验 |

- **CLDR 复数规则与双向排版（BiDi）**：
  - `unbound-engine-ui::i18n_plural_bidi` 内置六大 `PluralRuleFamily`：`Invariant`（`zh`/`ja`/`ko`）、`Germanic`（`en`/`de`/`es`/`it`）、`French`（`fr`）、`EastSlavic`（`ru`/`uk`/`be`）、`Polish`（`pl`）与 `Arabic`（`ar` 六分类：`Zero`/`One`/`Two`/`Few`/`Many`/`Other`）。
  - 通过 `classify_cldr_plural_int(locale_tag, count)` 映射至 `PluralCategory`，并在 `PluralMessageSet::render_with_bidi_into` 中结合 `BidiIsolateMode` 与 Unicode 隔离控制符（`BIDI_LRI` / `BIDI_RLI` / `BIDI_FSI` / `BIDI_PDI`）防止阿拉伯语/希伯来语混排数字与占位符倒序。
  - 若目标复数分支缺失，确定性回退至 `Other` 并上报 `PluralFallbackReason::MissingRequestedCategory`；若连 `Other` 也缺失，则上报 `PluralFallbackReason::MissingOtherTemplate`。
  - 对于需要动态扩展或覆写特定语系整数模运算规则的项目，`unbound-engine-assets::i18n_plural_rule_delta_patch` 提供数据驱动的 `LocalePluralRuleSet`（由 `PluralRuleBranch`、`PluralPredicateClause`、`PluralModuloCondition`、`PluralIntRange` 组成，且强制校验 `has_other_fallback()`）。
- **Mod 本地化覆盖层（`mod_i18n_overlay.rs`）**：
  - 基础包 `BaseI18nCatalog` 与多个 `ModI18nOverlay` 通过 `merge_mod_i18n_overlays` 或 `merge_mod_i18n_overlays_for_active_mods` 按优先级合并生成 `ModI18nOverlaySnapshot`，自动执行 `normalize_locale_tag`、`build_locale_fallback_chain` 与 `extract_named_placeholders` 占位符一致性校验，并将同优先级冲突记录在 `I18nOverrideConflict`。

### 2.2 构造确定性增量补丁与双哈希校验

资产层对文本目录、复数规则、术语表、字幕时间轴、配音时间轴与叙事媒体均采用统一的**五步确定性补丁闭环**：

1. **Plan（规划差分）**：比较 `base` 与 `target` 规范快照，生成自包含 `base_digest`、`target_digest` 与 `patch_digest` 的补丁对象，并可同步产出可逆回滚计划（`RollbackPlan`）。
2. **Preflight（预检门禁）**：在触碰目标状态前校验受保护字段（如锁定条目、受保护 `base_locale`、受保护场景 ID / 锁定语系、受保护占位符契约）及审批令牌（`approval_token`）。
3. **Verify（哈希与完整性校验）**：校验 `verify_self_digest()`、基线摘要匹配与负载边界（单补丁上限 `16 MiB`），阻断基线漂移或中间篡改。
4. **Apply（确定性应用）**：生成新快照并二次比对 `target_digest`，确保“原状态 + 补丁”与目标快照字节等价。
5. **Rollback（可逆回滚）**：通过 `apply_*_rollback` 恢复至精确基线摘要，不残留脏字段。

以下以**复数规则增量补丁**（`unbound-engine-assets::i18n_plural_rule_delta_patch`）与 **`.loc.ron` 文本增量补丁**（`unbound-engine-persist::i18n_delta_patch`）为例展示标准调用链路：

```rust
use unbound_engine_assets::{
    apply_i18n_plural_rule_delta_cloned,
    plan_i18n_plural_rule_delta_with_rollback,
    preflight_i18n_plural_rule_delta,
    verify_i18n_plural_rule_delta,
};
use unbound_engine_persist::{
    apply_loc_delta_patch,
    compute_loc_delta_patch,
    validate_loc_delta_patch_against_base,
    LocRonBundle,
};

// 1) .loc.ron 文本包增量补丁（.loc.patch.ron）
let delta = compute_loc_delta_patch(&base_bundle, &target_bundle)?;
validate_loc_delta_patch_against_base(&base_bundle, &delta)?;
let patched: LocRonBundle = apply_loc_delta_patch(&base_bundle, &delta)?;
assert_eq!(patched.compute_digest_hex()?, target_bundle.compute_digest_hex()?);

// 2) CLDR 复数规则与占位符契约增量补丁（带可逆回滚计划）
let (patch, rollback_plan) =
    plan_i18n_plural_rule_delta_with_rollback(&base_plural_snap, &target_plural_snap, "patch-ru-001")?;
let preflight = preflight_i18n_plural_rule_delta(&base_plural_snap, &patch)?;
let verify = verify_i18n_plural_rule_delta(&base_plural_snap, &patch)?;
assert!(!preflight.has_errors() && verify.is_valid);
let next_plural_snap = apply_i18n_plural_rule_delta_cloned(&base_plural_snap, &patch)?;
```

同构 API 亦覆盖以下资产域：

- **本地化目录补丁**（`i18n_locale_catalog_delta_patch.rs`）：`plan_i18n_locale_catalog_delta` / `verify_i18n_locale_catalog_delta` / `apply_i18n_locale_catalog_delta_cloned` / `apply_i18n_locale_catalog_delta_rollback_cloned`（支持 `LocaleCatalogDeltaPreflightOptions::with_approved_locked_messages` 与 `with_approved_placeholder_drifts`）。
- **字幕时间轴补丁**（`i18n_subtitle_timing_delta_patch.rs`）：`I18nSubtitleTimingSnapshot::from_narrative_media_bundle`、`plan_i18n_subtitle_timing_delta_with_rollback`、`preflight_i18n_subtitle_timing_delta`、`verify_i18n_subtitle_timing_delta`、`apply_i18n_subtitle_timing_delta_cloned`，自动校验单行最大字幕行数（默认 `2`，上限 `8`）、阅读速率 `reading_speed_cps_bps()`（默认上限 `2000` bps）、相邻字幕最小间隔（默认 `40` ms）及锁定语系/受保护场景约束。
- **配音与口型时间轴补丁**（`i18n_voiceover_dubbing_delta_patch.rs`）：`VoiceoverDubbingBudgetPolicy`（`allowed_duration_bounds_ms` / `allowed_compression_ratio_bounds_bps`）、`plan_i18n_voiceover_dubbing_delta_with_rollback`、`preflight_i18n_voiceover_dubbing_delta`、`verify_i18n_voiceover_dubbing_delta`，确保多语种配音时长与口型 viseme 同步容差（默认 `120` ms）不越界。
- **叙事媒体包与增量补丁**（`narrative_media_bundle.rs`、`narrative_media_delta_patch.rs`）：`NarrativeMediaBundleManifest` 统一管理台词（`NarrativeLineSpec`）、字幕点（`SubtitleCue`）、口型点（`LipSyncCue` / `LipSyncViseme`）与音频路径绑定，通过 `NarrativeMediaDeltaPatch` 增量下发。

### 2.3 术语表、字幕时间轴与补丁持久化存储

`unbound-engine-persist` 为所有 i18n 与叙事补丁提供统一的防撕裂目录布局与审计链存储：

```text
<store_root>/
├── active_*.ron          # 当前生效快照（经 .tmp 写入 + 原子替换，旧版本轮转至 .bak）
├── history/              # 按单调序号归档的历史快照，支持精确回滚与重放
└── quarantine/           # 校验失败/截断/被篡改文件自动隔离目录（.quarantine 或 .corrupt）
```

| 存储类型 | 目录名常量 | 核心安全与恢复方法 |
| --- | --- | --- |
| `I18nGlossaryTermStore` | `i18n_glossary_terms` | `save_snapshot`、`load_active_safe`、`recover`、`rollback_to_sequence`、`rollback_to_glossary_id`、`list_quarantined_files` |
| `I18nSubtitleTimingDeltaPatchStore` | `i18n_subtitle_timing_delta_patches` | `save_snapshot_with_options`、`load_active_safe`、`recover_from_backup_strict`、`recover`、`verify_audit_chain`、`rollback_to_sequence`、`rollback_to_patch_id` |
| `I18nPluralRuleDeltaPatchStore` | `i18n_plural_rule_delta_patches` | `save_snapshot_with_options`、`load_active_safe`、`recover_from_backup_strict`、`recover`、`verify_audit_chain`、`rollback_to_sequence`、`rollback_to_patch_id` |
| `I18nLocaleCatalogDeltaPatchStore` | `i18n_locale_catalog_delta_patches` | `save_snapshot`、`load_active_safe`、`recover_from_backup_strict`、`recover`、`rollback_to_sequence`、`rollback_to_patch_id` |
| `LocalePrefStore` | 单文件 `locale_preferences.ron` + `.rollback.ron` | `load_or_default`、`save_atomic`、`recover_from_journal`（校验字体缩放 `50%~300%`、行高 `100%~250%` 与自定义回退链长度上限 `16`） |

> **故障注入与零损恢复**：上述 Store 均提供 `*_with_fault` 测试入口，配合 `load_active_safe` 与 `recover` 可在写盘中断、摘要被篡改或截断场景下自动隔离坏文件并回退至 `.bak` 或最近合法历史快照，保证生产环境永不因坏补丁崩溃。

---

## 3. 运行时热切换与 PIE 隔离

### 3.1 安全点热切换与事务回滚

运行时严禁在固定步长仿真 tick 中途直接改写本地化表或复数规则。`unbound-engine` 提供两类互补的运行时桥接器：

1. **轻量文本与 CSV 热重载桥接器（`I18nRuntimeBridge`、`I18nHotReloadBridge`）**：
   - `I18nRuntimeBridge`（`I18N_BRIDGE_PARTICIPANT_NAME = "i18n_runtime_bridge"`）通过 `set_locale_preference` / `set_locale_chain` 切换语言，通过 `preview_pending_reloads` / `preview_csv_batch` 预检，并在安全点调用 `commit_pending_at_safepoint` 原子提交，提交后发出带 BLAKE3 摘要的 `LocaleSwitchEvent` 与 `I18nHotReloadAuditEvent`；支持 `restore_checkpoint(&I18nRuntimeCheckpoint)` 一键回退。
   - `I18nHotReloadBridge` 面向 Base + Mod 覆盖层架构，通过 `switch_locale` 与 `apply_hot_reload(I18nHotReloadTxRequest)` 按 `I18nHotReloadPolicy`（冲突策略 `I18nOverrideConflictPolicy`、审计错误拒绝开关）执行事务化切换与自动回滚。
2. **领域增量补丁运行时桥接器**：
   - `I18nPluralRuleDeltaPatchRuntimeBridge`（`preview_asset_patch` / `apply_asset_patch` / `hot_swap_to_target_snapshot` / `load_from_store` / `rollback_last_transaction` / `rollback_to_store_sequence` / `rollback_to_store_patch_id`）
   - `I18nLocaleCatalogDeltaPatchRuntimeBridge`（`apply_delta_patch` / `apply_target_manifest` / `apply_store_snapshot` / `rollback_last_transaction`）
   - `I18nGlossaryTermRuntimeBridge`（`apply_glossary_patch` / `apply_target_manifest` / `apply_store_snapshot` / `rollback_last_transaction`）
   - `NarrativeRuntimeBridge`（`switch_locale` 联动对话树节点文本与叙事资产槽位解析）与 `NarrativeMediaDeltaPatchRuntimeBridge`（`apply_delta_patch` / `apply_store_snapshot` / `rollback_last_transaction`）

### 3.2 PIE 隔离机制与主世界确定性哈希保护

所有上述运行时桥接器均实现了 `PieParticipant` trait，核心隔离机制如下（以 `I18nRuntimeBridge` 与 `I18nPluralRuleDeltaPatchRuntimeBridge` 为例）：

| `PieParticipant` 阶段 | 隔离动作 | 确定性保障 |
| --- | --- | --- |
| **进入 PIE**（`capture_pie_snapshot`） | 深拷贝当前生效快照、策略、逻辑 tick、事务/事件计数器、回滚栈、历史与审计链至 `pie_baseline`（或 `pie_snapshot`） | 建立与编辑态主世界字节等价的基线锚点 |
| **PIE 预览运行期** | 允许自由调用 `switch_locale`、`preview_*`、`apply_*`、`hot_swap_to_target_snapshot` 与 `rollback_last_transaction`；同时默认开启 `reject_store_writes_during_pie = true` | 在 PIE 中预览多语言切换、复数规则热切或字幕补丁时，任何落盘持久化请求均被拦截并返回 `PiePersistenceBlocked`，杜绝脏写磁盘 |
| **重置 PIE**（`reset_pie_state`） | 清空临时待提交队列（`pending_reloads`）、回滚栈、临时诊断与事件缓冲 | 防止跨 PIE 轮次残留中间状态 |
| **退出 PIE**（`restore_pie_snapshot`） | 从 `pie_baseline` 完整恢复主世界状态与全部计数器 | 退出 PIE 后 `state_hash()` 与进入前**逐字节一致** |

此外，`I18nRuntimeBridge` 同时实现了 `TimeMachineParticipant`，且 `hash_layer()` 明确归属 `HashLayer::Input`（见 [确定性哈希分层](../architecture/determinism-and-hash-layers.md)），并采用魔数 `UBI8`（`I18N_BRIDGE_SNAPSHOT_MAGIC`）编码确定性二进制快照，确保时间旅行回放与联机失步取证时语言表状态完全可复现。

```rust
use unbound_engine::{
    I18nPluralRuleDeltaPatchRuntimeBridge,
    I18nPluralRuleDeltaRuntimePolicy,
    PieParticipant,
};

// 进入 PIE 前记录主世界状态哈希
let hash_before_pie = bridge.state_hash();
bridge.capture_pie_snapshot();

// 在 PIE 会话中热切复数规则补丁并预览（持久化落盘会被策略自动阻断）
let preview = bridge.preview_asset_patch(&plural_patch, None)?;
assert!(preview.can_apply);
let outcome = bridge.apply_asset_patch(&plural_patch, None, None)?;
assert!(outcome.committed);

// 可在 PIE 内验证回滚，或直接退出 PIE 恢复主世界
bridge.rollback_last_transaction("pie-preview-check")?;
bridge.restore_pie_snapshot();

// 退出 PIE 后主世界确定性哈希零漂移
assert_eq!(bridge.state_hash(), hash_before_pie);
```

### 3.3 Inspector 只读巡检视图

`unbound-engine-inspector` 为编辑器与无头 CI 提供零副作用的巡检面板，所有面板均支持确定性筛选、跨版本差异比对（`diff_*`）以及规范 RON/JSON 导出：

- `I18nQaPanel`（`I18nQaPanelSnapshot`、`diff_i18n_qa_panels`）：聚合各语种翻译覆盖率（`compute_coverage_permille`）、伪本地化状态（`PseudoLocalizationState`）、告警列表（`I18nQaAlert`）与热重载历史（`I18nHotReloadRecord`）。
- `I18nPluralRuleDeltaPatchPanel`（`I18nPluralRuleDeltaPatchPanelSnapshot`、`diff_i18n_plural_rule_delta_patch_snapshots`）：巡检复数规则增量补丁健康度、审批门禁状态、隔离文件与故障恢复来源。
- `I18nLocaleCatalogDeltaPatchPanel`（`I18nLocaleCatalogDeltaPatchPanelSnapshot`、`diff_i18n_locale_catalog_delta_patch_snapshots`）：展示文本目录补丁的锁定键保护策略、占位符漂移告警与审批状态。
- `I18nGlossaryTermPanel`（`I18nGlossaryTermPanelSnapshot`、`diff_i18n_glossary_term_panel_snapshots`）：巡检锁定术语合规裁决（`I18nGlossaryComplianceVerdictView`）与阻断级术语冲突。
- `NarrativeMediaDeltaPatchPanel`（`NarrativeMediaDeltaPatchPanelSnapshot`、`diff_narrative_media_delta_patch_snapshots`）：巡检叙事媒体补丁的字幕/配音/变体轨道覆盖率变化与风险跃迁。

---

## 4. 排障与 CI 门禁核对清单

### 4.1 常见本地化与叙事同步故障排查矩阵

| 现象 / 错误码 | 根因定位 | 排查与修复动作 |
| --- | --- | --- |
| 界面出现原始键名或 `E_I18N_MISSING_KEY` / `RawKeyLeak` | 目标语种缺失键、回退链未配置 `base_locale`，或误用 `TableMissingKeyPolicy::ReturnKey` | 运行 `unbound-engine-hub i18n-audit` 定位缺失键；检查 `LocalizationTable::with_locale_chain` 与 `ModI18nOverlaySnapshot::fallback_chain_for`；开发期切回 `TableMissingKeyPolicy::Marker`，CI 启用 `StrictError` |
| `E_I18N_PLACEHOLDER_MISMATCH` / `E_I18N_MALFORMED_PLACEHOLDER` / `MalformedBraces` | 译文遗漏、拼错或未闭合命名占位符（如 `{count}` 写为 `{cnt`），或触发受保护占位符契约漂移 | 用 `unbound-engine-hub i18n-audit` 或 `mod-i18n-audit` 定位键名；若属于合法契约升级，在 `LocaleCatalogDeltaPreflightOptions::with_approved_placeholder_drifts` 中显式审批并更新下游复数契约 |
| `MissingPluralBranch` / `MissingRequestedCategory` / `MissingOtherTemplate` | 东斯拉夫/波兰/阿拉伯语等语系缺少 CLDR 必需复数分支（如 `Few`、`Many`）或未提供 `Other` 兜底分支 | 调用 `required_plural_categories(locale_tag)` 核对目标语系必需分类；确保 `LocalePluralRuleSet::has_other_fallback()` 为真；在 `I18nPluralRuleDeltaPatchPanel` 中检查缺失分支告警 |
| `DoubleBlake3DigestMismatch` / `EXIT_I18N_DELTA_BASE_DRIFT` (48) | 补丁基线摘要与当前生效快照不一致，或补丁文件在传输/手工编辑后未重算规范摘要 | 严禁手工修改 `.loc.patch.ron` 或 Store 内 `active_*.ron`；使用 `unbound-engine-hub i18n-delta-diff` 基于最新基线重新生成补丁，或用 `verify` 子命令定位篡改文件 |
| `ProtectedBaseLocaleMutationBlocked` / `ProtectedPrefixMutationBlocked` / `ApprovalTokenRequiredOrInvalid` | 补丁试图修改受保护的 `base_locale`、锁定术语、受保护键前缀或锁定语系，但未携带合规审批令牌（长度 `8..=128`） | 在 `I18nPluralRuleDeltaPersistRequest::with_approval_token` 或对应 Store 审批选项中注入审计审批令牌；若非预期变更，修正差分输入并重新预检 |
| `PiePersistenceBlocked` | 在 PIE 会话处于激活态（`pie_baseline.is_some()`）时调用了落盘持久化接口 | PIE 会话仅用于无副作用内存态预览，请退出 PIE（`restore_pie_snapshot`）后再执行 Store 写入 |
| 字幕闪烁、阅读超速或口型/配音不同步 | 字幕行超长导致 `reading_speed_cps_bps()` 超过 `2000` bps、相邻字幕间隔小于 `40` ms，或配音时长超出 `VoiceoverDubbingBudgetPolicy` 15% 膨胀/压缩预算 / `120` ms 口型容差 | 运行 `unbound-engine-hub narrative-media-audit` 与 `i18n-subtitle-timing-delta-patch-store audit`；拆分过长字幕 cue、补齐间隔并校对 `LipSyncCue` 权重（`<= 1000` permille） |
| 译文撑爆 UI 布局或出现缺字豆腐块（Tofu） | 德语/俄语等文本膨胀超出 `DEFAULT_MAX_EXPANSION_RATIO_PERMILLE`（`2000` 即 2.0x），或字体回退链未覆盖目标 `FontScript` 码位 | 先用 `unbound-engine-hub i18n-pseudo`（默认 `35%` 膨胀）做伪本地化压测，再运行 `unbound-engine-hub i18n-font-audit` 核对 `UnicodeRangeSet` 缺字清单 |
| Store 启动报错或出现隔离文件（`.quarantine` / `.corrupt`） | 上次写盘被异常中断或磁盘位翻转 | 使用对应 Store 的 `load_active_safe` / `recover` 或 Hub CLI `recover` / `rollback` 命令从 `.bak` 或 `history/` 恢复，并执行 `verify_audit_chain` 确认审计链连续 |

### 4.2 `unbound-engine-hub` 离线门禁与退出码速查

```bash
# 1) 基础 CSV 本地化审计、差分与伪本地化压测（默认 35% 膨胀）
cargo run -p unbound-engine-hub -- i18n-audit --base assets/i18n/en.csv --target assets/i18n/zh-CN.csv --format json
cargo run -p unbound-engine-hub -- i18n-diff --old assets/i18n/v1.csv --new assets/i18n/v2.csv --format json
cargo run -p unbound-engine-hub -- i18n-pseudo --base assets/i18n/en.csv --out target/pseudo.csv --expansion-percent 35

# 2) Mod 本地化覆盖层冲突与占位符门禁
cargo run -p unbound-engine-hub -- mod-i18n-audit --base assets/i18n/base_catalog.json --mod mods/example/i18n.json

# 3) .loc.ron 确定性增量补丁生成、应用与故障日志恢复
cargo run -p unbound-engine-hub -- i18n-delta-diff --base base.loc.ron --target next.loc.ron --out patch.loc.patch.ron
cargo run -p unbound-engine-hub -- i18n-delta-apply --target base.loc.ron --patch patch.loc.patch.ron
cargo run -p unbound-engine-hub -- i18n-delta-recover --journal base.loc.rollback.ron

# 4) 字体回退、资产变体与叙事媒体/字幕/配音审计
cargo run -p unbound-engine-hub -- i18n-font-audit audit --registry assets/i18n/font_fallback.ron --input assets/i18n/
cargo run -p unbound-engine-hub -- i18n-variant-audit audit --catalog assets/i18n/variants.ron
cargo run -p unbound-engine-hub -- narrative-media-audit audit --manifest assets/narrative/media_bundle.ron

# 5) 持久化 Store 离线校验、审计链核查与回滚（术语表 / 目录 / 复数规则 / 字幕时间轴）
cargo run -p unbound-engine-hub -- i18n-glossary-term-store verify --store <store_dir>
cargo run -p unbound-engine-hub -- i18n-locale-catalog-delta-patch-store verify --store <store_dir>
cargo run -p unbound-engine-hub -- i18n-plural-rule-delta-patch-store verify --store <store_dir>
cargo run -p unbound-engine-hub -- i18n-plural-rule-delta-patch-store audit --store <store_dir>
cargo run -p unbound-engine-hub -- i18n-subtitle-timing-delta-patch-store verify --store <store_dir>
cargo run -p unbound-engine-hub -- i18n-subtitle-timing-delta-patch-store audit --store <store_dir>
```

关键非零退出码速查（完整表见 [Hub CLI 参考](../reference/hub-cli-reference.md) 与 [错误码与诊断参考](../reference/error-codes-and-diagnostics.md)）：

| 命令分组 | 退出码常量与数值 | 含义 |
| --- | --- | --- |
| `i18n-audit` / `i18n-diff` / `i18n-pseudo` | `EXIT_I18N_AUDIT_FAILED` (`33`)、`EXIT_I18N_FAILED` (`34`) | 本地化审计未通过或输入解析失败 |
| `mod-i18n-audit` | `EXIT_MOD_I18N_CONFLICT` (`44`)、`EXIT_MOD_I18N_PLACEHOLDER_MISMATCH` (`45`)、`EXIT_MOD_I18N_MISSING` (`46`)、`EXIT_MOD_I18N_FAILED` (`47`) | Mod 覆盖层冲突、占位符失配或缺失必需键 |
| `i18n-delta-*` | `EXIT_I18N_DELTA_BASE_DRIFT` (`48`)、`EXIT_I18N_DELTA_CONFLICT` (`49`)、`EXIT_I18N_DELTA_ROLLED_BACK` (`50`)、`EXIT_I18N_DELTA_RECOVERY_FAILED` (`51`)、`EXIT_I18N_DELTA_FAILED` (`52`) | 补丁基线漂移、冲突、触发回滚或恢复失败 |
| `i18n-font-audit` / `i18n-variant-audit` | `60`~`62`（字体严重缺字/告警/失败）、`66`~`68`（变体冲突/覆盖率/失败） | 字体覆盖或资产变体门禁失败 |
| `narrative-media-audit` | `EXIT_NARRATIVE_MEDIA_AUDIT_REJECTED` (`72`)、`EXIT_NARRATIVE_MEDIA_RESOLVE_MISSING` (`73`)、`EXIT_NARRATIVE_MEDIA_AUDIT_FAILED` (`74`) | 叙事媒体包审计拒绝或解析缺失 |
| `i18n-glossary-term-store` | `99`（损坏）、`100`（缺失）、`101`（失败） | 术语表存储完整性或查询异常 |
| `i18n-locale-catalog-delta-patch-store` | `117`（校验失败）、`118`（审计违规）、`119`（IO/格式错误） | 本地化目录补丁存储门禁失败 |
| `i18n-plural-rule-delta-patch-store` | `153`（校验失败）、`154`（审计违规）、`155`（IO/格式错误） | 复数规则补丁存储校验或审计链违规 |
| `i18n-subtitle-timing-delta-patch-store` | `159`（校验失败）、`160`（审计违规）、`161`（IO/格式错误） | 字幕时间轴补丁存储校验或审计违规 |

### 4.3 提交前无头测试与仓库静态门禁清单

在提交任何本地化、复数规则、叙事媒体或热重载相关改动前，应在本地或 CI 热机执行以下核对命令：

```bash
# 1) 资产层增量补丁与叙事媒体集成测试
cargo test -p unbound-engine-assets --test integration e5_i18n_locale_catalog_delta_patch
cargo test -p unbound-engine-assets --test integration i18n_plural_rule_delta_patch
cargo test -p unbound-engine-assets --test integration i18n_subtitle_timing_delta_patch
cargo test -p unbound-engine-assets --test integration i18n_voiceover_dubbing_delta_patch
cargo test -p unbound-engine-assets --test integration e5_narrative_media_bundle

# 2) 持久化层术语表与增量补丁 Store 集成测试
cargo test -p unbound-engine-persist --test integration i18n_delta_patch
cargo test -p unbound-engine-persist --test integration i18n_glossary_term_store
cargo test -p unbound-engine-persist --test integration i18n_locale_catalog_delta_patch_store

# 3) 运行时热切换与 PIE 隔离桥接器集成测试
cargo test -p unbound-engine --test integration i18n_runtime_bridge
cargo test -p unbound-engine --test integration e5_i18n_hot_reload_bridge
cargo test -p unbound-engine --test integration i18n_plural_rule_delta_patch_runtime_bridge
cargo test -p unbound-engine --test integration i18n_locale_catalog_delta_patch_runtime_bridge
cargo test -p unbound-engine --test integration e5_narrative_runtime_bridge

# 4) Inspector 巡检面板与 Hub CLI 门禁测试
cargo test -p unbound-engine-inspector --test integration i18n_qa_panel
cargo test -p unbound-engine-inspector --test integration i18n_plural_rule_delta_patch_panel
cargo test -p unbound-engine-hub --test integration i18n_plural_rule_delta_patch_store_cli
cargo test -p unbound-engine-hub --test integration i18n_subtitle_timing_delta_patch_store_cli

# 5) 仓库级文档链接、PIE 参与者覆盖率与确定性静态门禁
python3 scripts/check_docs_links.py
python3 scripts/check_pie_participant_coverage.py
python3 scripts/check_determinism_lints.py
python3 scripts/check_crate_boundaries.py
```

---

## 延伸阅读

- [ADR-dialogue-quest-i18n](../adr/ADR-dialogue-quest-i18n.md) — 对话树、任务状态机与本地化管线架构决策记录
- [确定性与 PIE 隔离](../architecture/determinism-and-pie-isolation.md) — `PieParticipant` 生命周期与零漂移契约
- [PIE 生命周期与 Tick 顺序](../architecture/pie-lifecycle-and-tick-order.md) — 安全点提交与状态恢复时序
- [确定性回放与失步排障](./deterministic-replay-and-desync-debugging.md) — 时间旅行快照与失步定位流程
- [故障排查、CI 门禁与确定性](./troubleshooting-ci-and-determinism.md) — 全仓 CI 门禁与确定性排障总览

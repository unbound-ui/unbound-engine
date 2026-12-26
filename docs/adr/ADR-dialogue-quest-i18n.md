# ADR：数据驱动对话/任务图与本地化管线规范

- **状态**：已提议（Proposed · 定稿待施工）
- **日期**：2026-12-27
- **关联里程碑**：Milestone `#12`（E5: 可扩展生态与远期演进）
- **关联总账与 Spec**：[#228](https://github.com/unbound-ui/unbound-engine/issues/228)、[#297](https://github.com/unbound-ui/unbound-engine/issues/297)
- **代码核查基线**：`main @ 5aaa960`
- **相关基线 ADR**：[ADR-0001](./0001-next-gen-architecture-baseline.md)

---

## 1. 背景与问题陈述

`unbound-engine` 已经围绕 4 层无环 Crate 拓扑建立了确定性仿真底座（6 子层 `LayeredWorldHash`、时光机与 PIE）、严格 RON 配置表管线以及 UI 偏好与多语言基础能力。但在面向 RPG、箱庭动作冒险与叙事驱动品类演进时，引擎当前存在三项明确空白：

1. **缺少纯数据驱动的对话树与任务状态机图**：现有 `unbound-engine-core::fsm::StateMachine<S, E, C>` 为编译期强类型枚举 + Rust 函数指针，适用于角色动作/AI 底层固定状态机，无法直接承载策划编写、热重载与存档迁移所需的 RON 叙事图。
2. **缺少动态可热重载的 `LocalizationTable`**：现有 `unbound-engine-ui::i18n` 仅持久化 `LocalePreference`，上游 `unbound-i18n` 的 `I18nCatalog` 为编译期静态 trait，缺少面向游戏内容资产（对话台词、选项、任务描述）的运行时键值表、Locale 回退链与具名占位符校验。
3. **缺少面向翻译与 QA 的静态体检及导出管线**：缺乏在离线构建或 CI 阶段一次性拦截悬空节点、死分支、无退出环路、矛盾条件守卫、跨语言缺键与占位符失配的确定性工具。

本 ADR 确立一套**纯数据驱动、可热重载、确定性可回放、严守零 L1 互依红线**的对话/任务图与本地化管线架构规范。

---

## 2. 现有架构边界只读核查（`main @ 5aaa960`）

| Crate / 模块 | 所属层 | 核查到的真实能力 | 与本规范的边界关系 |
| --- | --- | --- | --- |
| [`unbound-engine-core/src/modifier.rs`](../../crates/unbound-engine-core/src/modifier.rs) | L0 | `GameplayTag`（点分非空校验、`matches_prefix`）、`GameplayTagSet`（`BTreeSet`、`has_tag_or_child`/`has_all`/`has_any`、`state_hash()`、`PieParticipant`）、`StatId`、`StatSet` | **直接复用**：叙事条件与动作原语直接绑定 `GameplayTag` 与 `StatId`，不重造标签或属性体系 |
| [`unbound-engine-core/src/fsm.rs`](../../crates/unbound-engine-core/src/fsm.rs) | L0 | `StateMachine<S: FsmState, E: FsmEvent, C>`（编译期枚举、`GuardFn`/`StateHookFn`/`TransitionHookFn`、`trace()`、`PieParticipant`） | **职责分治**：保留用于硬编码确定性子系统；数据驱动对话/任务图独立建模，不强行塞入泛型 `StateMachine` |
| [`unbound-engine-persist/src/config.rs`](../../crates/unbound-engine-persist/src/config.rs) | L1 | `DefId<T>`、`DenseTable<T>`（`BTreeMap` 确定性展平）、`ValidatableDb`（两阶段 `parse_ron_strict -> validate_db -> compile`）、`ValidationReport` | **模式对齐但零 L1 互依**：新 Crate 复用相同设计范式，但不直接依赖 `unbound-engine-persist` |
| [`unbound-engine-persist/src/hot_reload.rs`](../../crates/unbound-engine-persist/src/hot_reload.rs) | L1 | `RonHotReloader<T>`、`HotReloadPolicy`（防半写双读 `require_stable_read`、括号完整性预检）、`HotReloadOutcome::{Unchanged, Reloaded, Rejected}` | **由 L3 桥接**：L3 `unbound-engine` 使用 `RonHotReloader` 驱动叙事/本地化 RON 的帧边界安全点热重载 |
| [`unbound-engine-ui/src/i18n.rs`](../../crates/unbound-engine-ui/src/i18n.rs) | L1 | `LocalePreference`（`Auto \| Fixed(Locale)`）、`preferences.toml` 读写；依赖 `unbound-i18n`（`Locale`、`MissingKeyPolicy`、`StrictMissingKeyGuard`、`looks_like_raw_i18n_key`） | **职责分治**：`unbound-engine-ui` 保持 UI 栈/焦点/排版与 `LocalePreference`；动态 `LocalizationTable` 置于新 L1 Crate，由 L3 桥接 `LocalePreference` 与防泄露守卫 |
| [`scripts/check_crate_boundaries.py`](../../scripts/check_crate_boundaries.py) | 门禁 | 强制 L0 → L1 → L2 → L3 无环拓扑，**严禁任意平级 L1 互依** | 新增 L1 Crate 必须在 `CRATE_LAYERS` 登记为 `"L1"` 且零其他 L1 依赖 |
| [`crates/unbound-engine-hub/src/lib.rs`](../../crates/unbound-engine-hub/src/lib.rs) | L3 | 已占用退出码 `0` 与 `2..=19`（最新为 `EXIT_CRASH_INSPECT_MISMATCH = 19`） | 新增 CLI 子命令退出码须从 `20` 起物理错开 |

---

## 3. 架构决策

### 3.1 Crate 归属与 4 层无环边界

- **新建独立 L1 Crate `unbound-engine-narrative`**（`crates/unbound-engine-narrative`，`edition = "2024"`）：
  - **允许依赖**：仅 `unbound-engine-core`（L0）、`serde`、`ron`、`blake3` 与标准库；默认 `default = []`，零异步运行时、零 OS 文件监视线程、零 `HashMap`/`HashSet`、零墙钟。
  - **严禁依赖**：`unbound-engine-persist`、`unbound-engine-ui`、`unbound-engine-assets`、`unbound-engine-render` 或任何其他 L1/L2/L3 Crate。
  - **核心职责**：`.dialogue.ron` / `.quest.ron` / `.loc.ron` Schema 与两阶段编译展平、有界确定性条件/动作求值器、`LocalizationTable`、`NarrativeRuntime`（含 `PieParticipant` / `TimeMachineParticipant` / `state_hash()`）、有界延迟命令队列 `NarrativeCommandBuffer`，以及纯内存静态体检与 CSV/JSON 导出器。
- **L3 门面桥接（`crates/unbound-engine/src/narrative_bridge.rs`）**：
  - 将 `unbound-engine-persist::RonHotReloader`、`unbound-engine-narrative::NarrativeRuntime` / `LocalizationTable`、`unbound-engine-ui::LocalePreference`、`unbound-engine-core::{GameplayTagSet, StatSet, EventBus, TimeMachineDriver}` 与 `.replay` 确定性输入装配为完整闭环。
- **L3 离线工具（`crates/unbound-engine-hub/src/narrative_cli.rs`）**：
  - 提供 `hub narrative-check`、`hub i18n-check` 与 `hub i18n-export` 子命令，退出码物理避让现有 `0..=19`：
    - `EXIT_NARRATIVE_INVALID: u8 = 20`（对话/任务图结构错误、悬空引用或无退出环路）
    - `EXIT_I18N_MISSING_KEYS: u8 = 21`（跨语言缺键、占位符失配或裸键泄露）

---

### 3.2 纯数据驱动 RON Schema 规范

所有资产 Schema 严格遵守：
- 强制 `#[serde(deny_unknown_fields)]` 与显式 `schema_version: 1`；
- 拒绝隐式默认值，所有必填语义字段显式声明；
- 全部映射/集合使用 `BTreeMap` / `BTreeSet` 保证遍历与哈希确定性；
- **零内联自然语言文案红线**：`.dialogue.ron` 与 `.quest.ron` 中所有面向玩家的文本字段必须为强类型 `LocKey`，严禁直接写入自然语言字符串。

#### 3.2.1 稳定标识符与热路径稠密索引双轨

- **磁盘与存档使用稳定字符串 ID**：`DialogueId`、`NodeId`、`QuestId`、`StageId`、`ObjectiveId`、`SpeakerId`、`LocKey`（正则契约：`[a-z][a-z0-9_]*(\.[a-z][a-z0-9_-]*)+`，禁止空白与空段）。
- **运行时热路径编译展平为稠密 `u32` 索引**：参照 `unbound-engine-persist::DenseTable` 模式，在两阶段校验通过后按 `BTreeMap` 字典序分配确定性 `u32` 索引（`DialogueNodeIdx(u32)` / `QuestStageIdx(u32)` / `LocKeyIdx(u32)`），热路径 O(1) 跳转，存档 DTO 与热重载重锚定始终回写稳定字符串 ID。

#### 3.2.2 对话图 `.dialogue.ron`（Schema v1）

```ron
(
    schema_version: 1,
    dialogue_id: "dlg.blacksmith.intro",
    entry_node: "n_greet",
    nodes: {
        "n_greet": Line(
            speaker_id: "npc.blacksmith",
            speaker_name_key: "npc.blacksmith.name",
            text_key: "dlg.blacksmith.intro.greet",
            voice_cue: Some("vo/blacksmith/intro_01"),
            actions: [],
            next: "n_choice",
        ),
        "n_choice": Choice(
            speaker_id: "npc.blacksmith",
            speaker_name_key: "npc.blacksmith.name",
            prompt_key: "dlg.blacksmith.intro.prompt",
            options: [
                (
                    option_id: "opt_accept",
                    label_key: "dlg.blacksmith.intro.opt_accept",
                    condition: Some(Not(HasTag("quest.forge.started"))),
                    actions: [
                        AddTag("quest.forge.started"),
                        StartQuest("quest.forge_blade"),
                    ],
                    next: "n_end_accept",
                ),
                (
                    option_id: "opt_leave",
                    label_key: "dlg.blacksmith.intro.opt_leave",
                    condition: None,
                    actions: [],
                    next: "n_end_leave",
                ),
            ],
        ),
        "n_end_accept": End(reason: Completed),
        "n_end_leave": End(reason: Cancelled),
    },
)
```

支持的 6 类确定性节点原语：
1. `Line`：单句台词（`speaker_id`、`speaker_name_key`、`text_key`、`voice_cue`、`actions`、`next`）。
2. `Choice`：玩家分支选择（有序 `Vec<ChoiceOptionDef>`，每个选项具备唯一 `option_id`、`label_key`、可选 `condition`、`actions` 与 `next`；隐藏策略显式声明为 `ChoiceLockPolicy::{Hide, DisableWithReason(LocKey)}`）。
3. `Branch`：有序条件路由表 `Vec<(ConditionExpr, NodeId)>` + 必填 `default_next: NodeId`（拒绝无兜底分支导致隐式卡死）。
4. `RandomBranch`：确定性加权分支 `Vec<(u32, NodeId)>`（权重须 `> 0` 且总和 `> 0`），随机源仅允许从 `(world_seed, dialogue_id_hash, node_id_hash, visit_count)` 派生的独立 `DeterministicRng` 抽取。
5. `Jump`：跨对话图跳转 `{ target_dialogue: DialogueId, target_node: NodeId, actions }`（静态体检校验跨图目标存在性与环路）。
6. `End`：显式终态（`reason: Completed | Cancelled | Aborted` + 可选收尾 `actions`）。

#### 3.2.3 任务状态机图 `.quest.ron`（Schema v1）

```ron
(
    schema_version: 1,
    quest_id: "quest.forge_blade",
    title_key: "quest.forge_blade.title",
    summary_key: "quest.forge_blade.summary",
    entry_stage: "s_collect_ore",
    stages: {
        "s_collect_ore": (
            title_key: "quest.forge_blade.s_collect_ore.title",
            kind: Active,
            objectives: [
                (
                    objective_id: "obj_iron_ore",
                    desc_key: "quest.forge_blade.obj_iron_ore",
                    required_count: 3,
                    optional: false,
                ),
            ],
            on_enter: [],
            transitions: [
                (
                    condition: ObjectiveCompleted("obj_iron_ore"),
                    actions: [],
                    next_stage: "s_return_npc",
                ),
            ],
        ),
        "s_return_npc": (
            title_key: "quest.forge_blade.s_return_npc.title",
            kind: Active,
            objectives: [],
            on_enter: [AddTag("quest.forge.ready_turnin")],
            transitions: [
                (
                    condition: HasTag("quest.forge.turned_in"),
                    actions: [GrantItem(item_id: "item.iron_sword", count: 1)],
                    next_stage: "s_completed",
                ),
            ],
        ),
        "s_completed": (
            title_key: "quest.forge_blade.s_completed.title",
            kind: Terminal(Completed),
            objectives: [],
            on_enter: [RemoveTag("quest.forge.ready_turnin")],
            transitions: [],
        ),
    },
)
```

- 任务顶层生命周期：`QuestStatus::{Inactive, Active, Completed, Failed, Abandoned}`。
- 阶段迁移遵循**显式优先级顺序**（`transitions` 列表按顺序求值首个命中项，单 Tick 单任务最多迁移 `MAX_QUEST_TRANSITIONS_PER_TICK = 8` 次，防止运行期死循环）。

---

### 3.3 确定性条件与动作表达式（`ConditionExpr` / `ActionExpr`）

为保证 100% 无头确定性、零图灵完备停机风险与静态可分析性，表达式采用**纯数据有界 AST**（严禁内嵌任意脚本代码）：

- **硬性上限**：AST 递归深度 `MAX_EXPR_DEPTH = 16`；单步动作上限 `MAX_ACTIONS_PER_STEP = 64`；所有数值比较采用 `i64` 或千分比定点整数 `Permille(i64)`，杜绝浮点平台差异与 NaN。
- **`ConditionExpr` 原语**：
  - 标签查询：`HasTag(GameplayTag)`、`HasTagPrefix(GameplayTag)`（直接映射 `GameplayTagSet::contains` 与 `has_tag_or_child`）；
  - 任务状态：`QuestStatusIs { quest_id, status }`、`QuestInStage { quest_id, stage_id }`、`ObjectiveCompleted(ObjectiveId)`、`ObjectiveCountCmp { quest_id, objective_id, op, rhs: u32 }`；
  - 黑板变量与属性：`VarCmp { key: VarKey, op: CmpOp, rhs: NarrativeValue }`（`Bool` / `I64` / `Permille(i64)`）、`StatCmp { stat: StatId, op: CmpOp, rhs_permille: i64 }`；
  - 访问历史：`VisitedNode { dialogue_id, node_id }`；
  - 布尔组合：`All(Vec<ConditionExpr>)`、`Any(Vec<ConditionExpr>)`、`Not(Box<ConditionExpr>)`。
- **`ActionExpr` 原语（延迟命令化）**：
  - `AddTag(GameplayTag)` / `RemoveTag(GameplayTag)`；
  - `SetVar { key, value }` / `AddVar { key, delta: i64 }`；
  - `StartQuest(QuestId)` / `AdvanceQuestStage { quest_id, stage_id }` / `IncrementObjective { quest_id, objective_id, delta: u32 }` / `FinishQuest { quest_id, outcome: Completed | Failed | Abandoned }`；
  - `GrantItem { item_id, count: u32 }` / `ConsumeItem { item_id, count: u32 }`；
  - `EmitEvent { topic: String, payload: BTreeMap<String, NarrativeValue> }`。
- **有界延迟写回**：所有 `ActionExpr` 不直接修改 ECS 或外部子系统，而是写入有界 `NarrativeCommandBuffer`（默认容量 `256`，超限 Fail-Fast 返回 `NarrativeError::CommandBufferOverflow`），由 L3 在 `Stage::FixedUpdate` 固定阶段边界按确定性顺序批量消费并应用到 `GameplayTagSet`、`EventBus` 与玩法层处理器。

---

### 3.4 `LocalizationTable` 与本地化管线规范

#### 3.4.1 `.loc.ron` 文件 Schema（Schema v1）

```ron
(
    schema_version: 1,
    locale: "zh-CN",
    fallback_locale: Some("en-US"),
    entries: {
        "dlg.blacksmith.intro.greet": (
            text: "欢迎来到铁匠铺，{player_name}。",
            placeholders: {
                "player_name": Text,
            },
            plural: None,
            context_hint: "铁匠初次见到玩家时的开场白",
        ),
        "quest.forge_blade.obj_iron_ore": (
            text: "收集铁矿石（{current}/{required}）",
            placeholders: {
                "current": Int,
                "required": Int,
            },
            plural: None,
            context_hint: "任务追踪栏目标文案",
        ),
    },
)
```

- **强类型占位符声明**：`PlaceholderType::{Text, Int, Fixed1, Fixed2}`。解析期严格校验 `text` 中出现的每个 `{name}` 与 `placeholders` 声明 100% 双向匹配（多声明或未声明均在加载期 Fail-Fast）。
- **复数支持**：`PluralForms { zero: Option<String>, one: String, other: String }`（基于整数计数选择，零浮点），满足 `en-US`/`zh-CN`/`ja-JP` 等全部 `unbound_i18n::Locale::ALL` 语种需求。

#### 3.4.2 运行时回退链与 UI 防泄露红线

- **确定性回退链**：`active_locale` → `fallback_locale`（可多级，加载期检测回退环路 Fail-Fast）→ `base_locale`（由项目显式配置，通常为 `en-US`）。
- **缺键策略对接**：
  - 开发态/运行态允许按显式 `LocMissingPolicy`（对齐 `unbound_i18n::MissingKeyPolicy`）处置；
  - CI 与 QA 回归默认启用严格模式（对接 `unbound_i18n::StrictMissingKeyGuard`）；
  - 结合 `unbound_i18n::looks_like_raw_i18n_key` 与 `AGENTS.md` UI 文案防泄露红线，静态体检与无头测试严禁将裸 `LocKey`、ADR/Issue 编号或内部路径渲染至玩家可见界面。

---

### 3.5 热重载、确定性回放、PIE 与时光机契约

1. **帧边界安全点事务热重载**：
   - 仅在帧边界（`Stage::RenderExtract` 之后、下一帧 `Stage::FixedUpdate` 之前）触发重载；
   - L3 通过 `unbound-engine-persist::RonHotReloader` 读取 `.dialogue.ron` / `.quest.ron` / `.loc.ron`，任何半写、语法错、悬空引用、占位符失配或无退出环路均返回 `Rejected` 并保留完整 `RonDiagnosticReport`，**100% 不覆盖内存中当前有效表**。
2. **活动状态重锚定协议（`HotReloadOrphanPolicy`）**：
   - 热重载成功后，运行时按稳定字符串 ID（`DialogueId` / `NodeId` / `QuestId` / `StageId`）将当前活动指针重锚定到新编译表；
   - 若正在进行的 `NodeId` 或 `StageId` 在新表中被删除，严禁静默跳至 `0` 号索引，必须按显式 `HotReloadOrphanPolicy` 处置：`FallbackToEntry`（回退至该图 `entry_node` 并记录诊断）或 `AbortWithDiagnostic`（安全终止当前对话并向开发者工具输出结构化诊断）。
3. **确定性回放（`.replay`）、PIE 与时光机**：
   - `NarrativeRuntime` 实现 `unbound_engine_core::PieParticipant` 与 `TimeMachineParticipant`，内部状态（`active_dialogue`、`visited_nodes: BTreeSet`、`quests: BTreeMap<QuestId, QuestRuntimeState>`、`vars: BTreeMap<VarKey, NarrativeValue>`）全部纳入 `BLAKE3` 确定性 `state_hash()`；
   - 玩家对话选项与推进操作不通过 UI 异步回调直接改状态，而是编码为确定性输入事件 `DialogueInputEvent::{Advance, SelectChoice { choice_index: u16 }, Cancel}`，在 `Stage::FixedUpdate` 固定步长中消费并随 `.replay` 录制回放；
   - 存档持久化（`SaveData` DTO）仅序列化稳定字符串 ID 与黑板值，不序列化易变的稠密 `u32` 索引，支持随 `SchemaMigrator` 平滑升级。

---

### 3.6 静态体检与翻译/QA 导出管线

在 `unbound-engine-narrative::lint` 实现纯内存确定性静态分析器，并通过 `unbound-engine-hub` 暴露三条 CLI：

1. **`hub narrative-check <content_dir> [--base-locale <tag>] [--json]`**（违规退出码 `EXIT_NARRATIVE_INVALID = 20`）：
   - **引用完整性**：`E_DANGLING_NODE`、`E_DANGLING_DIALOGUE`、`E_DANGLING_STAGE`、`E_DANGLING_QUEST`、`E_INVALID_TAG_FORMAT`。
   - **可达性与死分支（BFS/DFS）**：从 `entry_node` / `entry_stage` 遍历，检出 `W_UNREACHABLE_NODE`、`W_UNREACHABLE_STAGE`、`E_DEAD_END_NON_TERMINAL`（非 `End`/`Terminal` 节点无有效出边）。
   - **无退出环路（Tarjan SCC）**：计算强连通分量，任何从入口可达但无法到达任一 `End` 或 `Terminal` 节点的 SCC 报 `E_INFINITE_LOOP_SCC`（显式允许带可退出分支的循环，如重复询问 NPC 菜单）。
   - **矛盾条件守卫静态预检**：同一 `All` 合取中同时出现 `P` 与 `Not(P)`，或 `VarCmp` 出现不可满足区间（如 `x > 5 && x < 3`）报 `W_CONTRADICTORY_GUARD`。
2. **`hub i18n-check <content_dir> --base-locale <tag> [--locales <l1,l2,...>] [--strict-unused] [--json]`**（违规退出码 `EXIT_I18N_MISSING_KEYS = 21`）：
   - 扫描全部 `.dialogue.ron` / `.quest.ron` 引用的 `LocKey` 集合与各语种 `.loc.ron` 交叉比对：
     - `E_LOC_MISSING_KEY`（基准语言或目标语言缺键）；
     - `E_LOC_PLACEHOLDER_MISMATCH`（目标语言占位符名称或类型与基准语言不一致）；
     - `E_LOC_EMPTY_TRANSLATION`（空串或纯空白译文）；
     - `E_LOC_RAW_KEY_LEAK`（译文命中 `looks_like_raw_i18n_key`）；
     - `W_LOC_UNUSED_KEY`（`.loc.ron` 存在但未被任何图或白名单引用的孤键）。
3. **`hub i18n-export <content_dir> --base-locale <tag> --out <dir> [--format csv|json]`**：
   - 按 `LocKey` 字典序确定性生成：
     - `i18n-template.csv`（面向翻译团队：`key,source_file,owner_node,speaker_id,placeholders,context_hint,base_text`）；
     - `i18n-diff-<locale>.csv`（按语种仅列出 `missing` / `placeholder_mismatch` / `stale` 条目，供增量外包翻译与 QA 回归）；
     - `narrative-audit.json`（确定性键序：图统计、覆盖率百分比、死分支清单、SCC 环路、缺键矩阵）。

---

## 4. 备选方案与权衡

| 维度 | 备选方案 | 拒绝原因 | 本 ADR 拍板 |
| --- | --- | --- | --- |
| 模块归属 | 直接并入 `unbound-engine-persist` 或 `unbound-engine-ui` | 会造成 `persist` 混入玩法状态机或触发 L1 跨 Crate 互依违约 | 新建独立 L1 Crate `unbound-engine-narrative`，L3 桥接装配 |
| 表达式层 | 直接引入外部脚本语言（Lua / Rhai / `cha-script`）写对话条件 | 破坏纯数据静态可分析性（无法做矛盾守卫/死分支静态体检），引入停机与热重载复杂性 | 采用有界纯数据 `ConditionExpr`/`ActionExpr` AST；复杂玩法逻辑通过 `EmitEvent` 解耦至游戏层或未来 E5 脚本沙箱 |
| 文本存储 | 在 `.dialogue.ron` 内联默认文案 + 可选 key | 极易导致策划忘填 key、翻译导出遗漏及 UI 裸键泄露 | 强制全部可见文案走 `LocKey` 强绑定 `LocalizationTable` |
| 外部格式 | 引入 Yarn Spinner / Ink 解析器依赖 | 破坏引擎统一 RON 生态、`RonHotReloader` 复用与 `default = []` 零重依赖红线 | 原生 RON Schema v1（未来可由外部离线转换器导入导出） |

---

## 5. 影响、约束与可拆单施工路径

- **零破坏性影响**：不修改既有 `unbound-engine-core`、`unbound-engine-persist`、`unbound-engine-ui`、`unbound-engine-render` 的公开 API 与双品类黄金 `.replay` 确定性语义。
- **可拆单施工规划**（详见定稿 Spec Issue [#297](https://github.com/unbound-ui/unbound-engine/issues/297)）：
  1. **Ticket-1（L1 核心运行时与本地化表）**：新建 `crates/unbound-engine-narrative`，落地 Schema、有界求值器、`LocalizationTable`、`NarrativeRuntime`（`PieParticipant` + `TimeMachineParticipant`）并登记 `check_crate_boundaries.py`。
  2. **Ticket-2（静态体检与 Hub CLI）**：落地 BFS/Tarjan SCC/矛盾守卫/本地化交叉体检与 `hub narrative-check` / `hub i18n-check` / `hub i18n-export`（退出码 `20` / `21`）。
  3. **Ticket-3（L3 桥接、热重载事务与回放集成）**：落地 `crates/unbound-engine/src/narrative_bridge.rs` 与集成测试分片 `tests/integration_e5_narrative/main.rs`，打通 `RonHotReloader`、`LocalePreference`、`GameplayTagSet`、`TimeMachineDriver` 与 `.replay`。

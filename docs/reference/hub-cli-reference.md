# `unbound-engine-hub` CLI 参考手册

> 本文档 100% 基于 `crates/unbound-engine-hub/src/{main.rs,lib.rs,doctor.rs,replay_diff.rs,scaffold.rs,json.rs}` 真实源码整理，涵盖全部子命令、参数选项、确定性 `--json` 输出结构、退出码契约与典型 CI 用法。

---

## 1. 概述与执行约定

`unbound-engine-hub` 是面向开发者与 CI 流水线的纯 CPU 无头 CLI 工具，封装资产校验、确定性离线 `.ubpk` 打包、`.replay` 检视与分叉比对、工作区/项目体检（`doctor`/`preflight`）及项目脚手架生成（`scaffold`/`init`）。

- **调用方式**：源码工作区中使用 `cargo run -p unbound-engine-hub -- <subcommand> [args...]`，或直接执行编译产物 `unbound-engine-hub <subcommand> [args...]`。
- **确定性 JSON 序列化**：所有 `--json` 输出由内置 `json.rs` 渲染，对象键按字典序稳定排序，便于跨平台快照比对与机器解析。
- **stdout / stderr 分流契约（`main.rs`）**：
  - 成功（退出码 `0`）：报告文本或 JSON 输出至 `stdout`。
  - 结构化失败（`DoctorFailed`、`ValidationFailed`、`ScaffoldFailed`、`ReplayDiverged`）且启用 `--json`（报告以 `{` 开头）：**结构化 JSON 报告输出至 `stdout`**，同时进程返回对应的非零退出码，方便 CI 直接管道交给 `jq` 解析。
  - 其他错误（参数错误、I/O 错误、损坏 `.replay` 等或纯文本模式下的失败）：输出 `error: <message>` 至 `stderr` 并返回非零退出码。

---

## 2. 退出码契约（Exit Codes）

所有退出码在 `crates/unbound-engine-hub/src/lib.rs` 中定义为稳定公开常量：

| 退出码 | 常量名 | 对应 `HubError` 变体 | 语义说明 |
| --- | --- | --- | --- |
| `0` | `EXIT_OK` | `Ok(_)` | 命令执行成功（所有校验通过、回放完全一致或脚手架自检通过） |
| `2` | `EXIT_INVALID_ARGS` | `HubError::InvalidArguments` | 缺少子命令、未知子命令、未知标志、互斥标志冲突或参数值非法 |
| `3` | `EXIT_IO` | `HubError::Io` | 目标路径文件读写失败（如 `.replay` 文件不存在或无权限） |
| `4` | `EXIT_VALIDATION_FAILED` | `HubError::ValidationFailed` / `HubError::Asset` | 资产目录校验未通过（如 `ship-cook` 模式下存在阻断问题）或离线 Cook 管线报错 |
| `5` | `EXIT_DOCTOR_FAILED` | `HubError::DoctorFailed` | `doctor` / `preflight` 体检发现缺失路径、配置错误、孤儿 `.meta`、`glam` 版本冲突或玩法耦合违例 |
| `6` | `EXIT_SCAFFOLD_FAILED` | `HubError::ScaffoldFailed` | `scaffold` / `init` 前置护栏拦截（如目标目录非空、项目名非法）或生成后强制自检失败 |
| `7` | `EXIT_REPLAY_FAILED` | `HubError::Replay` / `HubError::ReplayLogInvalid` | `.replay` 二进制解码失败、魔数/版本不匹配、校验和错误，或哈希日志格式非法 |
| `8` | `EXIT_REPLAY_DIVERGED` | `HubError::ReplayDiverged` | `replay-diff` 检测到两份合法回放或哈希日志存在世界哈希、Tick 序列或元数据分叉 |
| `20` | `EXIT_CTL_FAILED` | `HubError::CtlFailed` | `ctl` 本地控制平面连接或传输失败 |
| `21` | `EXIT_CTL_RPC_ERROR` | `HubError::CtlRpcError` | `ctl` 远端 RPC 返回结构化错误 |
| `22` | `EXIT_MOD_INVALID` | `HubError::ModInvalid` | `mod-validate` / `mod-verify` 检测到 Mod 清单非法或依赖不满足 |
| `23` | `EXIT_MOD_TAMPERED` | `HubError::ModTampered` | `mod-verify` 检测到 Mod 产物被篡改或哈希校验不匹配 |
| `24` | `EXIT_QA_FARM_MATRIX_FAILED` | `HubError::QaFarmMatrixFailed` | `qa-farm run/merge` 执行完成，但矩阵存在崩溃、超时、断言失败、失步或基线违例样本 |
| `25` | `EXIT_QA_FARM_BISECT_FAILED` | `HubError::QaFarmBisectFailed` | QA 农场自动二分执行或最小复现切片完整性自检失败 |
| `26` | `EXIT_QA_FARM_CONFIG_INVALID` | `HubError::QaFarmConfigInvalid` | `QaFarmManifest` 清单、分片参数 `<k/n>`、缺失基线或分片归并集合不完整（Fail-Fast） |

---

## 3. 子命令全量参考

### 3.1 `validate` — 资产目录校验

```bash
unbound-engine-hub validate <asset_dir> [--mode dev|ship-cook] [--json]
```

| 参数 / 选项 | 必填 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `<asset_dir>` | 是 | — | 待校验的资产根目录路径 |
| `--mode <dev\|ship-cook>` / `--mode=<val>` | 否 | `dev` | 校验严格度；同时兼容 `ship_cook` 别名。`dev` 记录告警并宽容兜底，`ship-cook` 任何阻断项返回退出码 `4` |
| `--json` | 否 | `false` | 输出确定性 JSON 诊断报告（失败时同样输出至 `stdout`） |

**`--json` 输出结构**：

```json
{
  "command": "validate",
  "dir": "assets",
  "error_count": 0,
  "issue_count": 0,
  "issues": [
    {
      "message": "...",
      "path": "scenes/main.scene.ron",
      "severity": "warning",
      "uid": "0123456789abcdef0123456789abcdef"
    }
  ],
  "mode": "ship-cook",
  "status": "ok",
  "warning_count": 0
}
```

- `status`：`"ok"`（退出码 `0`）或 `"failed"`（退出码 `4`）。
- `issues`：按 `(path, severity_rank[error=0, warning=1], uid, message)` 确定性排序；`uid` 不可解析时为 `null`。

---

### 3.2 `cook` — 离线确定性打包（`.ubpk`）

```bash
unbound-engine-hub cook <asset_dir> <out.ubpk> [--json]
```

| 参数 / 选项 | 必填 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `<asset_dir>` | 是 | — | 源资产目录 |
| `<out.ubpk>` | 是 | — | 输出的只读 Ship Cook 归档文件路径 |
| `--json` | 否 | `false` | 输出确定性 JSON 打包摘要 |

**`--json` 输出结构**：

```json
{
  "asset_count": 12,
  "blake3": "64位小写十六进制归档摘要",
  "command": "cook",
  "output": "dist/game.ubpk",
  "status": "ok",
  "total_bytes": 48120
}
```

> 失败时返回 `EXIT_VALIDATION_FAILED`（`4`）。

---

### 3.3 `replay-inspect` — `.replay` 回放元数据与分层哈希检视

```bash
unbound-engine-hub replay-inspect <file.replay> [--json]
```

| 参数 / 选项 | 必填 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `<file.replay>` | 是 | — | 待检视的二进制 `.replay` 文件路径 |
| `--json` | 否 | `false` | 输出结构化 JSON 报告 |

**`--json` 输出结构**：

```json
{
  "checkpoint_interval_ticks": 60,
  "checkpoints": 10,
  "command": "replay-inspect",
  "delta_frames": 42,
  "engine_version": "0.1.0",
  "file": "golden.replay",
  "final_layered_hash": {
    "animation": "<64-hex>",
    "ecs": "<64-hex>",
    "input": "<64-hex>",
    "nav": "<64-hex>",
    "physics": "<64-hex>",
    "rng_clock": "<64-hex>",
    "world_hash": "<64-hex>"
  },
  "final_tick": 599,
  "final_world_hash": "0x0123456789abcdef",
  "format_version": 2,
  "initial_world_hash": "0xfedcba9876543210",
  "map_id": "diorama_courtyard",
  "seed": "0x000000000000002a",
  "status": "ok",
  "tick_hz": 60,
  "total_ticks": 600
}
```

- `final_layered_hash`：当 `.replay` 包含 6 子层 `LayeredWorldHash` 时为上述对象，否则为 `null`。
- 文件读取失败返回 `EXIT_IO`（`3`），解码/校验失败返回 `EXIT_REPLAY_FAILED`（`7`）。

---

### 3.4 `replay-diff` — 回放与哈希日志分叉比对

```bash
unbound-engine-hub replay-diff <expected> <actual> [--json]
```

支持直接比对两份二进制 `.replay` 文件，或比对文本格式确定性哈希日志（及混合比对），自动定位首个分叉 Tick 与 6 子层归因。

| 参数 / 选项 | 必填 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `<expected>` | 是 | — | 基准（Golden）`.replay` 或哈希日志路径 |
| `<actual>` | 是 | — | 待测（Candidate）`.replay` 或哈希日志路径 |
| `--json` | 否 | `false` | 输出 `schema_version = 1` 的 JSON 差异报告（分叉时输出至 `stdout` 且退出码为 `8`） |

**`--json` 输出结构（`REPLAY_DIFF_JSON_SCHEMA_VERSION = 1`）**：

```json
{
  "actual_file": "candidate.replay",
  "actual_format": "binary_replay",
  "actual_tick_count": 10,
  "actual_world_hash": "0xaaaaaaaaaaaaaaaa",
  "command": "replay-diff",
  "compared_ticks": 4,
  "detail": "...",
  "divergence_kind": "hash_mismatch",
  "exit_code": 8,
  "expected_file": "golden.replay",
  "expected_format": "binary_replay",
  "expected_tick_count": 10,
  "expected_world_hash": "0xbbbbbbbbbbbbbbbb",
  "first_divergent_tick": 180,
  "last_matched_tick": 120,
  "layered_diff": {
    "actual_valid": true,
    "actual_world_hash": "<64-hex>",
    "divergent_layers": [
      { "actual": "<64-hex>", "expected": "<64-hex>", "layer": "physics" }
    ],
    "divergent_mask": "0x02",
    "divergent_mask_bits": 2,
    "expected_valid": true,
    "expected_world_hash": "<64-hex>",
    "first_divergent_layer": "physics",
    "matching_layers": ["ecs", "nav", "input", "rng_clock", "animation"],
    "world_hash_matches": false
  },
  "matched": false,
  "metadata_mismatches": [],
  "schema_version": 1,
  "status": "diverged"
}
```

- `divergence_kind` 合法枚举值：`none`、`initial_hash_mismatch`、`hash_mismatch`、`missing_tick_in_actual`、`missing_tick_in_expected`、`metadata_mismatch`。
- `status`：完全一致为 `"ok"`（退出码 `0`），存在分叉为 `"diverged"`（退出码 `8`）。

---

### 3.5 `examples` — 双品类无头切片与验收命令索引

```bash
unbound-engine-hub examples [--json]
```

列出引擎内置双品类无头垂直切片（`diorama_slice`、`swarm_slice`）以及常用 `unbound-engine-hub` 验收命令。

**`--json` 输出结构**：

```json
{
  "acceptance_commands": [
    { "command": "cargo run -p unbound-engine-hub -- cook <asset_dir> <out.ubpk>", "id": "cook", "label": "Deterministic offline Ship Cook packaging" }
  ],
  "command": "examples",
  "slices": [
    { "command": "cargo run -p unbound-engine --example diorama_slice", "description": "...", "id": "diorama_slice" },
    { "command": "cargo run -p unbound-engine --example swarm_slice", "description": "...", "id": "swarm_slice" }
  ],
  "status": "ok"
}
```

---

### 3.6 `doctor` 与 `preflight` — 工作区/项目只读体检

```bash
unbound-engine-hub doctor [<root>] [--project|--workspace] [--root <dir>] [--assets <dir>] [--mode dev|ship-cook] [--json]
unbound-engine-hub preflight [<project_root>] [--root <dir>] [--assets <dir>] [--mode dev|ship-cook] [--json]
```

- `preflight` 等价于强制锁定 `--project` 模式的 `doctor`（禁止再传 `--workspace`）。
- 未显式指定 `--project` / `--workspace` 时，`doctor` 根据 `<root>` 下是否存在 `unbound-project.toml` 或引擎工作区结构自动识别作用域。

| 参数 / 选项 | 必填 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `[<root>]` 或 `--root <dir>` / `--root=<dir>` | 否 | `.` | 待体检根目录（位置参数与 `--root` 不可重复提供） |
| `--project` / `--workspace` | 否 | 自动识别 | 强制按游戏项目或引擎工作区模式执行（两者互斥，冲突返回退出码 `2`） |
| `--assets <dir>` / `--assets=<dir>` | 否 | 清单配置 | 覆盖项目资产目录路径 |
| `--mode <dev\|ship-cook>` / `--mode=<val>` | 否 | `ship-cook` | 项目资产目录校验模式 |
| `--json` | 否 | `false` | 输出 `schema_version = 1` 的完整体检报告（失败时输出至 `stdout` 且退出码为 `5`） |

**`--json` 输出结构（`DOCTOR_JSON_SCHEMA_VERSION = 1`）**：

```json
{
  "checks": [
    { "detail": "...", "id": "...", "kind": "...", "ok": true, "path": "..." }
  ],
  "command": "doctor",
  "diagnostics": [
    {
      "category": "...",
      "code": "ORPHAN_META",
      "message": "...",
      "path": "assets/foo.png.meta",
      "severity": "error",
      "uid": null
    }
  ],
  "discovered_crates": ["unbound-engine", "..."],
  "discovered_examples": ["diorama_slice", "swarm_slice"],
  "error_count": 0,
  "exit_code": 0,
  "failed_count": 0,
  "healthy": true,
  "invariants": {
    "glam_single_version_ok": true,
    "scanned_engine_crates": ["..."],
    "scanned_source_files": 120,
    "workspace_glam_lock_versions": ["0.33.x"],
    "workspace_glam_manifest_version": "0.33",
    "zero_gameplay_coupling_ok": true
  },
  "inventory": {
    "assets": [],
    "assets_dir": "assets",
    "configs": [],
    "meta_files": [],
    "orphan_meta_files": [],
    "prefabs": [],
    "scenes": []
  },
  "missing_paths": [],
  "passed_count": 10,
  "root": ".",
  "schema_version": 1,
  "scope": "workspace",
  "status": "ok",
  "total_checks": 10,
  "warning_count": 0
}
```

**常见 `diagnostics[].code` 诊断码**：

| 诊断码 | 适用作用域 | 触发原因 |
| --- | --- | --- |
| `INVALID_MANIFEST` | Project | `unbound-project.toml` 缺失、语法损坏或 `schema_version` 不受支持 |
| `INVALID_PROJECT_CONFIG` | Project | 项目名称、模板、入口场景或资产目录等配置字段非法 |
| `INVALID_REFERENCE` | Project | 场景/预制体中的资产引用无效或悬空 |
| `MISSING_ENTRY_SCENE` | Project | 清单声明的入口 `.scene.ron` 文件不存在 |
| `ASSET_DIR_MISSING` | Project | 声明的 `assets` 目录不存在 |
| `ORPHAN_META` | Project | 存在失去对应源文件的孤儿 `.meta` 边车文件 |
| `ASSET_SCAN_ERROR` | Project | 资产目录扫描或 `validate_asset_directory` 失败 |
| `GLAM_VERSION_CONFLICT` | Workspace | 工作区成员或 `Cargo.lock` 出现多个 `glam` 版本冲突 |
| `GLAM_VERSION_MISMATCH` | Workspace | 成员 `glam` 声明偏离根 `Cargo.toml` 锁定的 `0.33` |
| `GAMEPLAY_COUPLING_VIOLATION` | Workspace | 引擎库 Crate 检测到具体玩法依赖或禁用玩法符号 |

---

### 3.7 `scaffold`（别名 `init`）— 确定性项目脚手架生成

```bash
unbound-engine-hub scaffold <target_dir> [--name <project_name>] [--template minimal|diorama|swarm] [--json]
unbound-engine-hub init <target_dir> [--name <project_name>] [--template minimal|diorama|swarm] [--json]
```

生成包含 `unbound-project.toml`、初始场景/预制体、配置、占位纹理与音频的完整项目骨架，并在生成后**强制执行** `run_project_doctor(..., ShipCook)` 与 `validate_asset_directory(..., ShipCook)` 自检。具备非破坏性护栏：若前置条件不满足，**不创建也不修改任何文件系统条目**。

| 参数 / 选项 | 必填 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `<target_dir>` | 是 | — | 目标目录路径（须不存在或为空目录） |
| `--name <project_name>` / `--name=<val>` | 否 | 推导自目录名 | 显式覆盖写入 `unbound-project.toml` 的项目名称 |
| `--template <minimal\|diorama\|swarm>` / `--template=<val>` | 否 | `minimal` | 骨架模板：`minimal`（单场景最小骨架）、`diorama`（3D 箱庭骨架）、`swarm`（大群割草骨架） |
| `--json` | 否 | `false` | 输出确定性 JSON 报告（成功退出码 `0`，失败输出至 `stdout` 且退出码 `6`） |

**成功时 `--json` 输出结构**：

```json
{
  "command": "scaffold",
  "created_files": ["assets/...", "unbound-project.toml"],
  "exit_code": 0,
  "file_count": 9,
  "project_name": "my-game",
  "root": "my-game",
  "schema_version": 1,
  "self_check": {
    "asset_count": 4,
    "passed": true,
    "prefab_count": 1,
    "scene_count": 1
  },
  "status": "ok",
  "template": "minimal"
}
```

**失败时 `--json` 输出结构（退出码 `6`）**：

```json
{
  "code": "TARGET_NOT_EMPTY",
  "command": "scaffold",
  "exit_code": 6,
  "message": "...",
  "schema_version": 1,
  "status": "failed",
  "target": "existing-dir"
}
```

- **稳定 `code` 枚举**：`INVALID_TARGET_PATH`、`INVALID_PROJECT_NAME`、`TARGET_IS_FILE`、`TARGET_NOT_EMPTY`、`IO_ERROR`、`SELF_CHECK_FAILED`。

---

### 3.8 `qa-farm` — 多场景 QA 回放农场分片执行与确定性归并

```bash
unbound-engine-hub qa-farm run --manifest <path> [--shard <k/n>] --out-dir <dir> [--workers <n>] [--symbols-dir <dir>] [--omit-wall-clock] [--json]
unbound-engine-hub qa-farm merge --inputs <dir_or_file>... [--out <report.json>] [--symbols-dir <dir>] [--omit-wall-clock] [--json]
```

- **清单格式**：支持 `.ron`（`QaFarmManifest(schema_version: 1, ...)`）与 `.json`，启动前 Fail-Fast 校验空场景、重复场景名、单场景超限种子数（`> 4096`）、非法分片 `<k/n>`（要求 `0 <= k < n`）与缺失基线文件，违例立即返回退出码 `26`（`EXIT_QA_FARM_CONFIG_INVALID`）。
- **确定性分片与归并**：所有 `(scenario, seed)` 任务按字典序展开并按 `index % n == k` 分配；`qa-farm merge` 校验全部 `0..n` 分片完整且 `manifest_blake3` 一致，重新计算各场景 `matrix_hash` 与全局 `farm_matrix_hash`（单分片 `0/1` 与 `0/3 + 1/3 + 2/3` 归并结果字节级一致）。
- **自动分诊串联**：崩溃样本自动调用 `crash-inspect`（透传 `--symbols-dir`）；失步样本自动调用 `replay-diff --window-overlap` 输出首失步帧与分层归因；存在任意失败样本时先完整落盘报告再返回退出码 `24`（`EXIT_QA_FARM_MATRIX_FAILED`）。

---

### 3.9 `help` / `--help` / `-h`

打印 CLI 简要用法说明至 `stdout` 并返回退出码 `0`。

---

## 4. 典型 CI 流水线用法

### 4.1 资产与项目发布前门禁（严格模式）

```bash
# 1. 项目结构、清单、入口场景与资产全量 ShipCook 预检
unbound-engine-hub preflight . --mode ship-cook --json > preflight.json

# 2. 独立资产目录严格校验并离线打包为只读 .ubpk
unbound-engine-hub validate ./assets --mode ship-cook --json > validate.json
unbound-engine-hub cook ./assets ./dist/game.ubpk --json > cook.json
```

### 4.2 黄金回放确定性回归与分叉定位

```bash
# 1. 校验 Golden 回放文件完整性与 6 层哈希头
unbound-engine-hub replay-inspect ./tests/fixtures/diorama_golden.replay --json > golden_meta.json

# 2. 比对 Golden 与本次 CI 产出的 Candidate 回放（分叉时自动返回退出码 8）
unbound-engine-hub replay-diff \
  ./tests/fixtures/diorama_golden.replay \
  ./target/ci/diorama_candidate.replay \
  --json > replay_diff.json
```

当 `replay-diff` 返回退出码 `8` 时，可直接从 `replay_diff.json` 提取 `first_divergent_tick` 与 `layered_diff.first_divergent_layer`，快速锁定首个分叉子系统（`ecs` / `physics` / `nav` / `input` / `rng_clock` / `animation`）。

### 4.3 工作区静态健康检查

```bash
# 校验 14 Crate 拓扑、glam 0.33 单版本与零玩法耦合
unbound-engine-hub doctor --workspace --json > workspace_doctor.json
```

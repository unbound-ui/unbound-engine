# Mod 沙箱安全接入、权限审计与热重载开发指南

> 本文档面向 `unbound-engine` 引擎与应用开发者，提供从 **Mod 包结构与加载管线**、**沙箱权限与离线/持久化安全审计**、**安全点热重载与 PIE 隔离观测**到**存档兼容补丁与回放指纹校验**的端到端工程手册。文中全部类型名、常量、方法签名、CLI 参数与退出码均核对自当前 `main` 源码：
> `crates/unbound-engine-assets/src/{mod_manifest.rs,mod_stack.rs,mod_bundle.rs,mod_delta_bundle.rs,mod_resolver.rs,mod_overlay_diff.rs,mod_load_order_delta_patch.rs,mod_capability_policy_patch.rs,mod_sandbox_quota.rs,mod_sandbox_attestation.rs,mod_hot_reload_plan.rs,mod_save_compat_delta_patch.rs}`、`crates/unbound-engine-persist/src/{mod_sandbox_audit_store.rs,mod_save_policy.rs,mod_fingerprint.rs}`、`crates/unbound-engine-input/src/replay_mod_fingerprint.rs`、`crates/unbound-engine/src/{mod_bridge.rs,mod_hot_reload.rs,mod_sandbox_runtime_bridge.rs}`、`crates/unbound-engine-inspector/src/{mod_hot_reload_panel.rs,mod_sandbox_quota_panel.rs,mod_sandbox_attestation_panel.rs,mod_capability_policy_panel.rs,mod_save_quarantine_panel.rs,mod_stack_panel.rs}` 与 `crates/unbound-engine-hub/src/{lib.rs,mod_audit.rs,mod_sandbox_audit_cli.rs,mod_sandbox_audit_store_cli.rs,mod_sandbox_attestation_cli.rs,mod_save_policy_cli.rs,replay_mod_audit.rs}`。
>
> - 配套指南：[Modding、VFS 三层覆盖栈与确定性流式预算指南](./modding-and-vfs-overlay.md) · [持久化、原子存档与 Schema 迁移指南](./persistence-and-schema-migration.md) · [无头回放、Time Machine 倒带与确定性联机失步排障指南](./deterministic-replay-and-desync-debugging.md)
> - 架构与决策：[ADR-0003：Mod 脚本沙箱](../adr/0003-mod-scripting-sandbox.md) · [ADR-0008：资产烘焙、归档与热重载 v2](../adr/0008-asset-cooking-bundle-and-hotreload-v2.md) · [确定性仿真与 PIE 隔离架构深度解析](../architecture/determinism-and-pie-isolation.md) · [PIE 生命周期与四阶段确定性调度规范](../architecture/pie-lifecycle-and-tick-order.md)
> - 命令与诊断参考：[Hub CLI 权威参考](../reference/hub-cli-reference.md) · [错误码与诊断指南](../reference/error-codes-and-diagnostics.md)

---

## 1. Mod 包结构与加载管线

源码位置：`crates/unbound-engine-assets/src/{mod_manifest.rs,mod_stack.rs,mod_bundle.rs,mod_delta_bundle.rs,mod_resolver.rs,mod_overlay_diff.rs,mod_load_order_delta_patch.rs}`。

基础 VFS 三层覆盖栈与 `.ubpk` 烘焙流程见 [Modding、VFS 三层覆盖栈与确定性流式预算指南](./modding-and-vfs-overlay.md)；本节聚焦 Mod 清单契约、归档与增量补丁、确定性依赖排序以及遮蔽冲突审计。

### 1.1 `mod.ron` 清单契约与硬性边界

每个 Mod 目录根目录必须包含 `mod.ron`（`MOD_MANIFEST_FILE_NAME`），由 `ModManifest`（`#[serde(deny_unknown_fields)]`）解析并经 `validate_mod_manifest` 与 `verify_mod_directory` 校验：

| 约束常量 / 字段 | 源码定义值 / 类型 | 说明 |
| :--- | :--- | :--- |
| `MOD_MANIFEST_FILE_NAME` | `"mod.ron"` | 清单文件名；不得在 `integrity.files` 中自引用（否则报 `MOD_SELF_REFERENCING_MANIFEST`） |
| `MOD_MANIFEST_SCHEMA_VERSION` | `1` | 清单 Schema 版本 |
| `MAX_MOD_MANIFEST_BYTES` | `4 * 1024 * 1024`（4 MiB） | 单个 `mod.ron` 最大字节数 |
| `MAX_ACTIVE_MODS` | `99` | 单次会话允许同时激活的 Mod 数量上限 |
| `MIN_MOD_ID_LEN` / `MAX_MOD_ID_LEN` | `2` / `64` | `ModId::parse` 长度与合法字符约束；挂载 ID 由 `ModId::mount_id()` 确定性生成 |
| `RESERVED_MOD_PREFIXES` | `&["engine/internal/", "crash-bundle/"]` | 保留命名空间前缀，越界触发 `MOD_RESERVED_NAMESPACE_VIOLATION` |

`ModManifest` 核心字段与能力声明：

- **身份与兼容**：`id: ModId`、`name: String`、`version: ModSemVer`、`engine_compat: String`（由 `ModVersionReq::parse` 校验）、`game_compat: Option<ModGameCompat>`。
- **拓扑与互斥**：`dependencies: BTreeMap<ModId, ModDependency>`（含 `version_req`、`optional`、`order: ModLoadOrder::{LoadAfter, LoadBefore}`）、`conflicts: BTreeSet<ModId>`。
- **能力声明（`ModCapability`）**：
  - `AssetsOverlay`：资产目录覆盖。
  - `ConfigPatch`：声明式配置补丁。
  - `ScriptCha`：ChaScript 脚本后端（对应 `ScriptBackendKind::ChaScript`）。
  - `ScriptWasm`：WASM 脚本后端（对应 `ScriptBackendKind::Wasm`）。
  - `NativePlugin`：原生插件后端（对应 `ScriptBackendKind::Native`）。
- **脚本入口（`ScriptEntrySpec`）**：指定 `path`、`backend: ScriptBackendKind`、`stages: Vec<ScriptStage>`（`Init` / `FixedUpdate` / `Update` / `RenderExtract`）与可选 `max_ops_per_tick`。任何脚本入口或脚本文件若缺少 `backend.required_capability()` 声明，校验阶段会立即返回 `MOD_MISSING_SCRIPT_CAPABILITY` 或 `MOD_SCRIPT_FILE_WITHOUT_CAPABILITY`。
- **完整性清单（`ModIntegrityManifest`）**：记录 `algorithm: ModIntegrityAlgorithm::Sha256`、`files: BTreeMap<String, ModFileDigest>`（包含 `bytes`、`sha256`、可选 `blake3`）与可选 `bundle_sha256`。可通过 `build_mod_integrity_manifest(mod_dir)` 自动生成，并由 `verify_mod_directory` 执行防篡改校验（任何 `ModDiagnosticCode::is_tamper_code()` 命中都会被 `ModStackError::has_tamper_error()` 拦截）。

### 1.2 全量归档（`ModBundle`）与增量补丁（`ModDeltaPlan`）

分发与更新 Mod 时，引擎提供两套带 BLAKE3 / SHA-256 双向摘要的确定性格式：

1. **全量归档（`mod_bundle.rs`）**：二进制魔数为 `UBMB`（`MOD_BUNDLE_MAGIC`）、版本 `MOD_BUNDLE_VERSION = 1`，头部 32 字节 + 尾部 32 字节，索引上限 `MAX_MOD_BUNDLE_INDEX_BYTES = 16 MiB` / `MAX_MOD_BUNDLE_ENTRIES = 65_536`。使用 `pack_mod_bundle_from_dir` 打包、`inspect_mod_bundle` / `verify_mod_bundle` 校验、`unpack_mod_bundle_to_dir` 解包（对应 Hub CLI `mod-pack` / `mod-bundle-verify` / `mod-unpack`）。
2. **增量补丁（`mod_delta_bundle.rs`）**：基于 `ModDeltaManifest`（`files: BTreeMap<String, ModDeltaFileDigest>`）通过 `plan_mod_delta` 计算 `ModDeltaPlan`（包含 `ModDeltaEntry` 的 `Add` / `Modify` / `Remove` 操作与 `ModDeltaStats`），升级前先调 `verify_mod_delta` 生成 `ModDeltaVerificationReport`，校验通过后再调用 `apply_mod_delta` 或 `apply_mod_delta_cloned` 原子应用（对应 Hub CLI `mod-delta-bundle <plan|verify|apply>`）。

### 1.3 确定性依赖解析、优先级挂载与遮蔽 Diff

多 Mod 组合加载按四步确定性管线推进：

```text
ModResolveInput (manifest + priority + hard/soft order constraints + conflicts)
  ──▶ resolve_mod_plan(&inputs, &options) ──▶ ModResolveReport { plan: Option<ModLoadPlan>, cycles, diagnostics }
  ──▶ ModStackController::mount_mods(...) ──▶ ModStackSnapshot { active_mods, vfs_snapshot_blake3 }
  ──▶ audit_mod_overlay_stack(...)        ──▶ ModOverlaySnapshot (conflicts + per-mod stats + audit_digest_blake3)
  ──▶ diff_mod_stacks(&before, &after)    ──▶ ModOverlayDiffReport (owner_flips + newly_introduced_conflicts)
```

- **软硬约束分级**：`ModLoadOrderConstraint` 支持 `hard_before` / `hard_after`（冲突或成环直接报错并输出 `cycles`）与 `soft_before` / `soft_after`（成环时按确定性规则降级丢弃并计入 `ModLoadPlan::dropped_soft_edges`）。
- **加载顺序增量补丁**：需要长期演进或受控审批加载顺序时，使用 `mod_load_order_delta_patch.rs` 中的 `ModLoadOrderManifest` 与 `ModLoadOrderDeltaPatch`。通过 `ModLoadOrderPinPolicy` 保护核心基础 Mod，利用 `plan_mod_load_order_delta` → `diagnose_mod_load_order_delta_with_options` → `apply_mod_load_order_delta_with_options` 生成带逆向补丁 `ModLoadOrderDeltaRollbackPlan` 的可回滚变更。
- **遮蔽与归属翻转审计**：`audit_mod_overlay_stack` 返回 `ModOverlaySnapshot`，将每个虚拟路径归类为 `AssetShadowKind` 并统计 `mod_vs_mod_conflict_count`、`same_priority_mod_conflict_count` 与 `patch_overrides_mod_count`；`diff_mod_stacks` 对比新旧快照，精确列出 `owner_flips`（归属权翻转）与 `newly_introduced_conflicts`。

---

## 2. Mod 沙箱权限模型与安全审计

源码位置：`crates/unbound-engine-assets/src/{mod_capability_policy_patch.rs,mod_sandbox_quota.rs,mod_sandbox_attestation.rs}`、`crates/unbound-engine-persist/src/mod_sandbox_audit_store.rs`、`crates/unbound-engine/src/mod_sandbox_runtime_bridge.rs`、`crates/unbound-engine-hub/src/{mod_sandbox_audit_cli.rs,mod_sandbox_audit_store_cli.rs,mod_sandbox_attestation_cli.rs,mod_capability_policy_store_cli.rs,mod_audit.rs}`。

`unbound-engine` 的 Mod 安全模型采用**三层纵深防御**：主机 API 能力策略（细粒度白名单与脚本算力预算）+ 资产包配额与路径安全边界（静态阻断）+ 离线可验证证明与持久化审计账本（防篡改与可追溯）。

### 2.1 主机 API 能力白名单与脚本算力预算

`ModCapabilityPolicyManifest` 以 `ModId` 为键维护每个 Mod 的 `ModCapabilityPolicyEntry`，包含五维边界：

1. **文件系统作用域**：`fs_read_scopes` 与 `fs_write_scopes`，经 `validate_policy_fs_scope` 严格拒绝目录穿越（`PathEscapeViolation`）与通配符提权（`WildcardPrivilegeEscalation`）。
2. **网络域名白名单**：`network_domain_allowlist`，经 `validate_policy_network_domain` 校验合法域名。
3. **脚本算力预算（`ModScriptBudgetPolicy`）**：
   - `DEFAULT_MAX_SCRIPT_OPS_PER_TICK = 100_000`
   - `DEFAULT_MAX_SCRIPT_HEAP_BYTES = 16 * 1024 * 1024`（16 MiB）
   - `DEFAULT_MAX_SCRIPT_FRAME_BUDGET_US = 4_000`（4 ms）
   - `DEFAULT_MAX_SCRIPT_CALL_DEPTH = 64`
4. **主机 API 能力集（`ModHostApiCapability`）**：共 14 项能力，其中 6 项标记为高危（`is_dangerous() == true`）：

| 分类 | `ModHostApiCapability` 变体 | 预检审批要求 |
| :--- | :--- | :--- |
| 常规能力（8 项） | `ReadVfsAssets`、`ReadConfigOverlay`、`EmitGameplayEvents`、`QueryDeterministicTime`、`QueryWorldSnapshot`、`PersistModSaveData`、`DispatchAudioCue`、`RegisterUiWidget` | 在预算与作用域合法前提下常规放行 |
| 高危能力（6 项，`is_dangerous()`） | `WriteVfsWorkspace`、`OutboundNetworkHttp`、`LoadWasmModule`、`LoadNativePlugin`、`CrossModIpc`、`InspectEngineTelemetry` | 必须在 `ModCapabilityPolicyPreflightOptions::approved_dangerous_grants` 中显式按 `ModId` 审批，否则预检报 `UnapprovedDangerousCapabilityElevation` 并拒绝应用 |

任何策略调整均通过 `plan_mod_capability_policy_patch` 生成 `ModCapabilityPolicyPatch`，经 `preflight_mod_capability_policy_patch_with_options` 产出 `ModCapabilityPolicyPreflightReport`，再经 `apply_mod_capability_policy_patch_with_options` 应用并同时签发 `ModCapabilityPolicyRollbackPlan`（支持 `apply_mod_capability_policy_rollback` 一键回退）。

### 2.2 沙箱配额预设与静态违例分类

`ModSandboxQuotaPolicy` 内置三档开箱即用的预设（`ModSandboxQuotaPreset::{Strict, Standard, Permissive, Custom}`），比例字段均采用万分比基点（`MOD_SANDBOX_BASIS_POINTS_SCALE = 10_000`）：

| 配额维度 | `Strict`（严苛生产） | `Standard`（默认标准） | `Permissive`（开发宽容） |
| :--- | :--- | :--- | :--- |
| `max_file_count` | `512` | `4_096` | `32_768` |
| `max_total_bytes` | `64 MiB` | `256 MiB` | `1 GiB` |
| `max_single_file_bytes` | `8 MiB` | `32 MiB` | `128 MiB` |
| `max_path_depth` | `6` | `10` | `16` |
| `max_override_ratio_bps` | `2_500`（25%） | `5_000`（50%） | `10_000`（100%） |
| `warning_threshold_bps` | `8_000`（80%） | `8_500`（85%） | `9_000`（90%） |
| `require_content_digest` | `true` | `false` | `false` |
| 扩展名策略 | 白名单 15 种数据/媒体扩展名；禁用 `.cha`/`.slang`/`.wasm` 及全部可执行脚本/动态库 | 白名单含 `.cha`/`.slang` + 15 种数据/媒体扩展名；禁用 `.exe`/`.dll`/`.so`/`.sh`/`.ps1` 等 | 不限白名单；仅禁用 `.exe`/`.dll`/`.so`/`.sh`/`.ps1` 等可执行扩展名 |
| 挂载前缀与域限制 | 仅允许 `assets/`、`audio/`、`config/`、`data/`、`i18n/`、`meshes/`、`narrative/`、`prefabs/`、`scenes/`、`textures/`、`ui/` 与 `mod`/`mod_patch` 域 | 禁用 `crash-bundle/`、`engine/internal/`、`meta/`、`system/` 与 `engine_internal`/`host`/`system` 域 | 禁用 `crash-bundle/`、`engine/internal/` 与 `engine_internal` 域 |

`audit_mod_sandbox_quota` 对 `ModAuditPackageInput`（`FullBundle` 或 `DeltaPatch`）执行静态扫描，产出带自校验 BLAKE3 摘要的 `ModSandboxAuditReport`，裁决结果 `ModSandboxAuditVerdict` 为 `Pass`、`Warn` 或 `Block`，覆盖 11 种 `ModSandboxViolationKind`：`FileCountQuotaExceeded`、`TotalBytesQuotaExceeded`、`OverrideRatioQuotaExceeded`、`SingleFileSizeExceeded`、`PathDepthExceeded`、`DisallowedExtension`、`ForbiddenMountPrefix`、`PathTraversalOrReserved`、`DuplicateCanonicalPath`、`InvalidContentDigest`、`QuotaWarningThresholdReached`。

### 2.3 离线证明（Attestation）、吊销清单与运行时准入桥接

- **离线证明签发与核验（`mod_sandbox_attestation.rs`）**：CI 审计通过后，可调用 `issue_mod_sandbox_attestation`（或 `issue_mod_sandbox_attestation_for_bundle` / `issue_mod_sandbox_attestation_for_delta_plan`）签发 `ModSandboxAttestationBundle`，绑定 `issuer_id`、有效纪元窗口 `[issued_epoch, valid_until_epoch]`、`policy_digest_blake3`、`package_digest_blake3` 与 `audit_report_digest_blake3`。分发端通过 `verify_mod_sandbox_attestation` 传入 `ModSandboxAttestationVerifyOptions`（含 `current_epoch`、`expected_policy`、`expected_package_digest_blake3` 与 `ModSandboxRevocationList`）完成离线验签，返回 `Allow`、`AllowWithWarnings` 或 `Deny`。吊销清单支持按 `AttestationDigest`、`PackageDigest`、`ModId`、`IssuerId` 四类粒度精准熔断。
- **运行时准入与隔离（`ModSandboxRuntimeBridge`）**：在引擎运行时使用 `ModSandboxRuntimeBridge::new(policy)`（或 `with_tier(ModSandboxPolicyTier::{Strict, Standard, Development, Custom})`）管理活跃 Mod 配额账本 `ModSandboxQuotaLedger` 与隔离区 `quarantined_mods`：
  - `admit_package(tick, &input)` / `apply_delta_patch(tick, &input)` 返回 `ModSandboxAdmissionOutcome`（决策为 `Admitted` / `AdmittedWithWarnings` / `Quarantined`），并按 `ModSandboxWarningAdmissionMode::{AllowWithWarning, QuarantineOnWarning}` 决定告警是否直接隔离。
  - `switch_policy_tier` / `switch_policy` 可在运行时重算所有已挂载 Mod 的准入状态（返回 `ModSandboxRecomputeOutcome`），`release_quarantined_mod` 用于解除隔离。

### 2.4 持久化审计存储（`ModSandboxAuditStore`）与崩溃恢复

`crates/unbound-engine-persist/src/mod_sandbox_audit_store.rs` 提供带原子替换、历史回滚与损坏隔离的审计快照存储：

- **磁盘布局**：默认目录 `mod_sandbox_audit_snapshots/` 下包含活跃快照 `active_sandbox_audit_snapshot.ron`、备份 `.bak`、临时写入 `.tmp`、历史归档目录 `history/`（默认保留 `MOD_SANDBOX_AUDIT_DEFAULT_MAX_HISTORY = 16`，上限 `256`）与损坏隔离目录 `quarantine/`（默认保留 `32`，上限 `256`）。
- **核心操作**：`save_snapshot` 强制单调递增 `snapshot_seq` 并校验 `policy_blake3_hex`、`ledger_blake3_hex`、`content_blake3_hex` 三重摘要；`diff_sequences` 生成 `ModSandboxAuditDiff`（精确标识 `newly_blocked_mods`、`unblocked_mods`、`policy_diff` 与聚合配额变化）；`rollback_to_sequence` 原子回退历史版本。
- **自愈恢复**：`load_active_safe()` 与 `recover()` 按固定优先级链自动修复半写崩溃或损坏文件：`PrimaryIntact` → `BackupFile` → `LatestValidHistory` → `DegradedToEmpty`，并将受损文件移入 `quarantine/` 目录且返回 `ModSandboxAuditRecoveryReport`。

### 2.5 `unbound-engine-hub` 安全审计 CLI 用法与输出结构

仓库内所有 Mod 沙箱与策略审计命令均由 `unbound-engine-hub` 统一提供，支持 `--format text|json|ron`（简写 `--json` / `--ron`）与 `--out <path>`，适合直接接入 CI 门禁：

```bash
# 1. 基础清单校验、目录防篡改检查与配置冲突审计（可导出回放指纹基线）
cargo run -p unbound-engine-hub -- mod-validate <mod_dir> --engine-version 0.1.0 --json
cargo run -p unbound-engine-hub -- mod-verify <mod_dir> --engine-version 0.1.0 --json
cargo run -p unbound-engine-hub -- mod-audit --base <base_dir> --mod <mod_dir> --strict \
  --export-fingerprint out/mod_baseline.json --json

# 2. 沙箱配额静态审计（--fail-on-warn 在 Warn 时同样返回非零退出码）
cargo run -p unbound-engine-hub -- mod-sandbox-audit audit \
  --manifest <package_manifest.ron|json> --preset strict --fail-on-warn --json
cargo run -p unbound-engine-hub -- mod-sandbox-audit show-policy --preset strict --json

# 3. 离线证明校验、检视、回归 Diff 与批量吊销检查
cargo run -p unbound-engine-hub -- mod-sandbox-attestation verify \
  --bundle <attestation.json|ron> --epoch 100 --preset strict \
  --revocations <revocations.json|ron> --fail-on-warn --json
cargo run -p unbound-engine-hub -- mod-sandbox-attestation diff \
  --before <before.json> --after <after.json> --fail-on-regression --json
cargo run -p unbound-engine-hub -- mod-sandbox-attestation check-revocation \
  --revocations <revocations.json> --dir <attestations_dir> --json

# 4. 持久化沙箱审计存储巡检、门禁、Diff、回滚与崩溃恢复
cargo run -p unbound-engine-hub -- mod-sandbox-audit-store inspect <store_dir> --json
cargo run -p unbound-engine-hub -- mod-sandbox-audit-store verify <store_dir> --strict --json
cargo run -p unbound-engine-hub -- mod-sandbox-audit-store diff <store_dir> \
  --from-seq 1 --to-seq 2 --fail-on-newly-blocked --json
cargo run -p unbound-engine-hub -- mod-sandbox-audit-store audit <store_dir> \
  --max-blocked-mods 0 --require-preset Strict --require-content-digest --json
cargo run -p unbound-engine-hub -- mod-sandbox-audit-store rollback <store_dir> --to-seq 1 --dry-run --json
cargo run -p unbound-engine-hub -- mod-sandbox-audit-store recover <store_dir> --dry-run --json

# 5. 主机 API 能力策略补丁存储审计（拦截未审批的高危权限授予）
cargo run -p unbound-engine-hub -- mod-capability-policy-store audit <store_dir> \
  --require-approved --fail-on-dangerous-grant --max-risk elevated --json
```

**`mod-sandbox-audit --json` 核心输出结构**（`ModSandboxAuditCliReport`，`schema_version: 1`）：
- 顶层包含 `schema_version`、`fail_on_warn`、`cli_report_digest_blake3` 与 `audit_report`（`ModSandboxAuditReport`）。
- `audit_report` 包含 `mod_id`、`package_kind`、`policy_preset`、`policy_digest_blake3`、`verdict`（`Pass` / `Warn` / `Block`）、`utilization`（文件数、总字节、最大单文件、路径深度、覆盖率基点及各自占比）、`warning_count`、`block_count`、`violation_counts`、`violations` 列表与 `report_digest_blake3`。

**常用 Mod 安全审计退出码速查**：

| 子命令 | 成功 | 门禁 / 违例 / 阻断退出码 | 参数 / IO / 格式错误 |
| :--- | :--- | :--- | :--- |
| `mod-validate` / `mod-verify` | `0` | `22`（`EXIT_MOD_INVALID`）、`23`（`EXIT_MOD_TAMPERED`） | — |
| `mod-audit` | `0` | `32`（`EXIT_MOD_AUDIT_CONFLICT`） | `22` / `23` |
| `mod-sandbox-audit` | `0` | `75`（`EXIT_MOD_SANDBOX_AUDIT_BLOCKED`）、`76`（`EXIT_MOD_SANDBOX_AUDIT_WARN`） | `77`（`EXIT_MOD_SANDBOX_AUDIT_FAILED`） |
| `mod-sandbox-attestation` | `0` | `87`（`EXIT_MOD_SANDBOX_ATTESTATION_DENIED`）、`88`（`NOT_FOUND`） | `89`（`FAILED`） |
| `mod-capability-policy-store` | `0` | `102`（`CORRUPTED`）、`103`（`NOT_FOUND`） | `104`（`FAILED`） |
| `mod-sandbox-audit-store` | `0` | `162`（`VERIFY_FAILED`）、`163`（`AUDIT_VIOLATION`） | `164`（`IO_OR_FORMAT_ERROR`） |

---

## 3. 热重载补丁与状态安全点

源码位置：`crates/unbound-engine-assets/src/mod_hot_reload_plan.rs`、`crates/unbound-engine/src/mod_hot_reload.rs`、`crates/unbound-engine-inspector/src/{mod_hot_reload_panel.rs,mod_sandbox_quota_panel.rs,mod_sandbox_attestation_panel.rs,mod_capability_policy_panel.rs,mod_save_quarantine_panel.rs,mod_stack_panel.rs}`。

### 3.1 变更影响面规划与策略判定

资产文件或配置补丁在磁盘发生变更时，先通过 `plan_mod_hot_reload`（或 `plan_mod_hot_reload_with_options`）把一批 `ModChangeEvent`（`AssetFileChanged` / `ConfigPatchChanged` / `ManifestTopologyChanged`）规划为确定性的 `ModHotReloadPlan`：

- **三档热重载策略（`ModHotReloadStrategy`）**：
  - `HotSwap`：仅涉及单 Mod 叶子资产或局部配置，可直接原地热替换。
  - `CascadeReload`：上游 Mod 变更波及下游依赖 Mod（`ModImpactKind::TransitiveDependent`），需按拓扑顺序级联失效 `InvalidationAssetEntry`。
  - `ColdRestartRequired`：涉及 `ManifestTopologyChanged` 或不可热切的结构变化，记录 `ColdRestartReason` 并阻止热应用。
- **被遮蔽变更自动过滤**：若低优先级 Mod 的变更路径已被更高优先级层覆盖，规划器会将其记录在 `ShadowedModChangeEvent` 中，避免触发无效重载。
- **回滚基线摘要**：每个可热重载计划都会产出 `RollbackCheckpointSummary`（含 `baseline_load_plan_digest_blake3`、`baseline_overlay_digest_blake3`、`asset_baselines`、`newly_added_paths` 与 `checkpoint_digest_blake3`），供事务失败时按基线恢复。

### 3.2 `ModHotReloadCoordinator` 状态安全点与原子回滚

为保证固定时间步仿真不被半途污染，`ModHotReloadCoordinator` 严格区分两个阶段（`ModSafepointPhase`）：

- `ModSafepointPhase::AtSafepoint { last_tick }`：允许提交暂存候选补丁或恢复检查点。
- `ModSafepointPhase::InStep { tick }`：位于 `begin_step(tick)` 与 `end_step(tick)` 之间；此时调用提交接口会立即返回 `ModHotReloadError::NotAtSafepoint { active_tick }`。

标准安全点提交流程与回滚闭环：

```rust
use unbound_engine::mod_hot_reload::{
    ModConfigConflictPolicy, ModHotReloadCandidate, ModHotReloadCoordinator,
};

// 1. 任意时机（含步进中）均可暂存候选更新，不触碰活跃态
let candidate = ModHotReloadCandidate::new(next_stack_snapshot, config_patches)
    .with_expected_fingerprint(expected_fp)
    .with_conflict_policy(ModConfigConflictPolicy::Strict);
coordinator.stage_candidate(candidate);

// 2. 在固定时间步边界（AtSafepoint）捕获回滚点并原子提交
let checkpoint = coordinator.capture_checkpoint();
match coordinator.commit_staged_at_safepoint(current_tick) {
    Ok(audit_event) => {
        // 提交成功：生成带 event_digest_blake3 的 ModHotReloadAuditEvent，
        // 并通过 combined_world_hash(&world_hash) 将 Mod 状态摘要绑定进确定性世界哈希
        let _bound_hash = coordinator.combined_world_hash(&world_hash);
        assert_eq!(audit_event.applied_at_tick, current_tick);
    }
    Err(_err) => {
        // 校验/指纹/严格冲突失败时不会破坏当前活跃态；必要时显式恢复检查点
        coordinator.restore_checkpoint(&checkpoint)?;
    }
}
```

### 3.3 PIE 隔离边界

`ModHotReloadCoordinator` 与 `ModSandboxRuntimeBridge` 均实现了 `PieParticipant` trait：

- **进入 PIE（Play-In-Editor）**：引擎通过 `PieParticipant` 生命周期（或 `ModSandboxRuntimeBridge::enter_pie_session()`）保存编辑态基线快照与状态摘要。
- **PIE 运行期间**：玩家在 PIE 会话中尝试切换沙箱策略档位、应用增量热重载补丁、触发隔离或产生诊断事件，所有状态变化仅作用于 PIE 实例。
- **退出 PIE**：调用 `exit_pie_session()` / PIE 终止清理后，活跃 Mod 栈、配置合并结果、沙箱配额账本、隔离列表与 `runtime_generation` 逐比特恢复到进入 PIE 前的编辑态基线，杜绝编辑态污染。

### 3.4 Inspector 观测面板模型

`unbound-engine-inspector` 为 Mod 生态提供了六套纯数据、可确定性排序/过滤/Diff 的面板视图模型（均支持 `.filtered(...)`、跨版本 `diff_*` 与 BLAKE3 自摘要校验）：

| Inspector 面板类型 | 源码文件 | 核心观测内容与诊断能力 |
| :--- | :--- | :--- |
| `ModHotReloadPanelSnapshot` | `mod_hot_reload_panel.rs` | 展示当前 `ModHotReloadPlan`、事务流水（`Committed` / `RolledBack` / `Blocked`）、11 种 `ModHotReloadReasonCode`（含 `ColdRestartRequired`、`DeferredDuringReplay`、`SafepointRejected`、`AllChangesShadowed` 等）与 `diff_mod_hot_reload_panels` |
| `ModSandboxQuotaPanel` / `ModSandboxQuotaPanelSnapshot` | `mod_sandbox_quota_panel.rs` | 展示配额利用率健康度（`Healthy` / `Warning` / `Exceeded`）、五类违例归类（`QuotaLimit` / `QuotaWarning` / `PathSecurity` / `ExtensionPolicy` / `ContentIntegrity`）与防篡改告警 |
| `ModSandboxAttestationPanel` / `ModSandboxAttestationPanelSnapshot` | `mod_sandbox_attestation_panel.rs` | 展示证明有效纪元状态（`Active` / `NotYetValid` / `Expired` / `InvertedWindow`）、四类吊销命中、`diff_mod_sandbox_attestation_panels` 与 `export_text_summary()` |
| `ModCapabilityPolicyPanel` / `ModCapabilityPolicyPanelSnapshot` | `mod_capability_policy_panel.rs` | 展示 14 项 `ModCapabilityHostApiView`、风险等级（`Low` / `Elevated` / `High` / `Blocked`）、审批状态（`Approved` / `ApprovedWithDangerousGrant` / `PendingReview` / `Rejected`）与策略健康度 |
| `ModSaveQuarantinePanelSnapshot` | `mod_save_quarantine_panel.rs` | 并列预览同一存档槽在 `StrictBlock` / `SoftDegradeMissing` / `QuarantineReadOnly` 三种策略下的打开决策、风险等级与隔离原因 |
| `ModStackPanelView` | `mod_stack_panel.rs` | 展示完整 VFS 挂载层栈、单层胜出/被遮蔽资产统计、`AssetShadowChainEntry` 冲突链与配置补丁覆写来源 |

---

## 4. 存档兼容补丁与回放指纹校验

源码位置：`crates/unbound-engine/src/mod_bridge.rs`、`crates/unbound-engine-persist/src/{mod_fingerprint.rs,mod_save_policy.rs}`、`crates/unbound-engine-assets/src/mod_save_compat_delta_patch.rs`、`crates/unbound-engine-input/src/replay_mod_fingerprint.rs`、`crates/unbound-engine-hub/src/{mod_save_policy_cli.rs,replay_mod_audit.rs}`。

### 4.1 跨子系统指纹桥接（`EngineModFingerprintPair`）

资产层（`unbound-engine-assets`）、持久化层（`unbound-engine-persist`）与输入回放层（`unbound-engine-input`）通过 `crates/unbound-engine/src/mod_bridge.rs` 统一派生指纹，避免各子系统口径漂移：

- 从活跃 `ModStackSnapshot` 调用 `EngineModFingerprintPair::from_assets_snapshot(&snapshot)`（或 `derive_mod_fingerprints_from_snapshot`），一次派生出：
  - **存档侧**：`unbound_engine_persist::ModStackFingerprint`，经 `stamp_into_preview(&mut preview)` 写入 `SlotPreview` 的 `SLOT_MOD_FINGERPRINT_TAG`（`"unbound.mod_fingerprint"`）。
  - **回放侧**：`unbound_engine_input::ReplayModStackFingerprint`，经 `attach_to_replay_header(header)` 写入 `ReplayHeader`。
- 调用 `pair.verify_equivalence()` 可断言两侧指纹语义等价；加载存档并关联回放时，调用 `check_save_preview_and_replay_mod_compatibility` 即可产出 `CrossSubsystemModReport` 并按 `EngineModMismatchPolicy::{Strict, Warn}` 执行统一拦截。

### 4.2 存档打开策略与隔离清单（`mod_save_policy.rs`）

当存档记录的 `ModStackFingerprint` 与当前激活 Mod 栈不一致时，`ModSavePolicyConfig` 提供三种策略模式：

| `ModSavePolicyMode` | 典型打开决策（`ModSaveOpenDecision`） | 行为说明 |
| :--- | :--- | :--- |
| `StrictBlock`（默认） | `AllowReadWrite` / `BlockAndQuarantine` | 任意 Mod 缺失、版本降级、清单哈希漂移或 VFS 哈希漂移均阻断写入并登记隔离清单 |
| `SoftDegradeMissing` | `AllowSoftDegraded` / `BlockAndQuarantine` | 允许在 `max_soft_degrade_missing_mods` 上限内软降级缺失的非受保护 Mod（命中 `protected_mod_ids` 仍触发 `MOD_POLICY_PROTECTED_MOD_MISSING` 强制阻断），并可独立开关 `allow_extra_mods_in_soft_degrade`、`allow_version_upgrade_in_soft_degrade` 与 `strict_vfs_hash_on_soft_degrade` |
| `QuarantineReadOnly` | `OpenQuarantineReadOnly` | 允许玩家以只读隔离模式检视或导出旧存档，禁止回写覆盖原槽位 |

使用 `unbound-engine-hub mod-save-policy` 可对单槽位、整个存档目录或审计报告执行离线评估并生成/校验隔离清单（退出码：`0` 正常、`150` `EXIT_MOD_SAVE_POLICY_BLOCKED`、`151` `EXIT_MOD_SAVE_POLICY_DEGRADED_OR_INVALID`、`152` `EXIT_MOD_SAVE_POLICY_IO_OR_FORMAT_ERROR`）：

```bash
# 评估整个存档目录并导出隔离清单（strict 模式）
cargo run -p unbound-engine-hub -- mod-save-policy evaluate-dir <slots_dir> \
  --target <current_fingerprint.ron|json> --policy strict \
  --protected-mod core_gameplay --quarantine-out out/quarantine_manifest.json --json

# 校验已生成的隔离清单完整性
cargo run -p unbound-engine-hub -- mod-save-policy quarantine-verify \
  --manifest out/quarantine_manifest.json --json
```

### 4.3 存档兼容增量补丁（`mod_save_compat_delta_patch.rs`）

当 Mod 升级引入存档 Schema 演进或命名空间迁移规则时，通过 `ModSaveCompatSnapshot` 维护各 Mod 的 `ModSaveCompatRuleEntry`：

- 每条规则声明 `schema_range: SaveSchemaVersionRange`、`missing_mod_strategy: MissingModStrategy::{BlockLoad, WarnAndStrip, MigrateToFallback}`、可选 `fallback_mod_id`、`owned_save_namespaces` 与 `migration_hooks: BTreeMap<String, MigrationHookRule>`（含 `from_schema_version`、`to_schema_version`、`handler_symbol`、`estimated_data_loss_bps`、`preserve_unknown_fields`）。
- 顶层 `ModSaveCompatBudgetPolicy` 限制单 Hook 数据丢失上限（`max_single_hook_data_loss_bps`）、单 Mod 累计数据丢失上限（`max_cumulative_mod_data_loss_bps`）、最大迁移跳数（`max_migration_hops_per_mod`）及核心命名空间是否允许有损回退（`allow_lossy_fallback_on_core_namespace`）。
- 变更按 `plan_mod_save_compat_delta_with_rollback` → `preflight_mod_save_compat_delta_with_options` → `apply_mod_save_compat_delta_with_options` 推进；并发提交多个兼容补丁时，可先调用 `detect_mod_save_compat_patch_conflicts` 检测命名空间或锁定核心 Mod 冲突，失败时通过 `apply_mod_save_compat_delta_rollback` 恢复基线。

### 4.4 回放 Mod 栈指纹校验（`ReplayModStackFingerprint`）

`crates/unbound-engine-input/src/replay_mod_fingerprint.rs` 中的 `ReplayModStackFingerprint` 记录 `schema_version`、`active_mods: Vec<ReplayModEntryFingerprint>`（含 `mod_id`、`version`、`manifest_sha256`）与 `vfs_snapshot_blake3`，并保留严格的加载顺序语义：

- **6 种失配类型（`ReplayModMismatchKind`）**：`MissingMod`、`ExtraMod`、`VersionMismatch`、`ManifestDigestMismatch`、`LoadOrderMismatch`（回放对挂载顺序敏感，同集不同序也会判定失配）与 `VfsSnapshotHashMismatch`。
- **双档执法策略（`ReplayModMismatchPolicy`）**：`Strict` 模式下任意失配即返回错误（CLI 退出码 `31` `EXIT_REPLAY_MOD_MISMATCH`）；`Warn` 模式输出完整 `ReplayModMismatchReport` 但放行调试。
- **离线回放校验命令**：配合 `mod-audit --export-fingerprint` 导出的基线 JSON 或另一份 `.replay` 文件，直接校验单份回放或双回放 Diff：

```bash
# 检查单份回放的 Mod 栈指纹是否与基线一致（strict 模式失配返回退出码 31）
cargo run -p unbound-engine-hub -- replay-inspect <run.replay> \
  --mod-baseline out/mod_baseline.json --mod-policy strict --json

# 双回放 Diff 时同时审计 Mod 栈一致性（避免把 Mod 环境差异误判为引擎仿真失步）
cargo run -p unbound-engine-hub -- replay-diff <expected.replay> <actual.replay> \
  --mod-baseline out/mod_baseline.json --mod-policy strict --json
```

---

## 5. 常见问题排障清单与无头验证命令

### 5.1 高频故障排障矩阵

| 现象 / 报错 | 常见根因与诊断码 | 排查与修复步骤 |
| :--- | :--- | :--- |
| `mod-validate` / `mod-verify` 失败（退出码 `22` / `23`） | 脚本文件缺少 `ScriptCha`/`ScriptWasm`/`NativePlugin` 声明（`MOD_SCRIPT_FILE_WITHOUT_CAPABILITY`），或打包后改动了文件未重算 `integrity`（`MOD_FILE_SHA256_MISMATCH`） | 检查 `mod.ron` 中 `capabilities` 与 `entry_scripts` 对齐关系；用 `build_mod_integrity_manifest` 刷新摘要后重跑 `mod-verify` |
| `mod-sandbox-audit` 返回退出码 `75`（Blocked）或 `76`（Warn） | 触发 `Strict` 预设下的扩展名禁止（如 `.cha`/`.wasm`）、路径深度超过 `6`、覆盖率超过 `25%`（`2_500 bps`）或缺少内容摘要 | 运行 `mod-sandbox-audit show-policy --preset strict --json` 对照阈值；确认目标环境应使用 `strict` 还是 `standard`，并清理越界或冗余覆盖文件 |
| 主机能力策略补丁预检被拒 | 新增了 6 项 `is_dangerous()` 高危能力之一但未加入审批表（`UnapprovedDangerousCapabilityElevation`），或 `fs_read_scopes`/`fs_write_scopes` 含 `..`/通配符（`PathEscapeViolation` / `WildcardPrivilegeEscalation`） | 缩小读写作用域至显式前缀；确需高危能力时在 `ModCapabilityPolicyPreflightOptions::approve_dangerous_capability` 中按 `ModId` 显式授权 |
| `mod-sandbox-attestation verify` 返回退出码 `87`（Denied） | 超过 `valid_until_epoch`（`ExpiredEpoch`）、策略预设漂移（`PolicyDrift`）或命中 `ModSandboxRevocationList`（`RevocationHit`） | 运行 `mod-sandbox-attestation inspect` 核对 `issued_epoch` / `valid_until_epoch` 与 `policy_digest_blake3`，再运行 `check-revocation` 定位命中的吊销类别 |
| 热重载提交返回 `ModHotReloadError::NotAtSafepoint` | 在 `begin_step(tick)` 与 `end_step(tick)` 之间直接调用了 `commit_staged_at_safepoint` | 步进期间仅调用 `stage_candidate`，把提交动作推迟到 `end_step(tick)` 之后的固定步边界 |
| 热重载未生效但无报错 | 变更路径被更高优先级层遮蔽（`ShadowedModChangeEvent` / `AllChangesShadowed`）或触发 `ColdRestartRequired` | 在 `ModHotReloadPanelSnapshot` 查看 `shadowed_events` 与 `cold_restart_reasons`，或用 `mod-overlay-audit` 确认实际胜出层 |
| `replay-inspect` / `replay-diff` 返回退出码 `31` | 回放录制的 `ReplayModStackFingerprint` 与当前基线存在 `LoadOrderMismatch`、`ManifestDigestMismatch` 或 `VfsSnapshotHashMismatch` | 用 `--json` 查看 `mod_audit.mismatches` 定位具体 `mod_id` 与 `expected_rank` / `actual_rank`，恢复完全一致的 Mod 列表与加载顺序后再做确定性比对 |
| `mod-sandbox-audit-store verify --strict` 返回退出码 `162` | 半写崩溃残留 `.tmp` 或活跃快照损坏 | 先运行 `mod-sandbox-audit-store recover <store_dir> --dry-run --json` 预览恢复来源（`BackupFile` / `LatestValidHistory`），确认无误后去掉 `--dry-run` 执行自愈 |

### 5.2 仓库无头验证命令清单

以下命令均可在纯 CPU 无头环境直接运行，覆盖本文涉及的全部核心子系统与 CLI 契约：

```bash
# 1. 文档静态链接与锚点零告警检查
python3 scripts/check_docs_links.py

# 2. 资产层：Mod 清单/栈、解析器、增量补丁、能力策略、沙箱配额/证明、热重载规划与存档兼容补丁
cargo test -p unbound-engine-assets --test integration e5_mod_manifest_and_stack
cargo test -p unbound-engine-assets --test integration e5_mod_resolver
cargo test -p unbound-engine-assets --test integration e5_mod_capability_policy_patch
cargo test -p unbound-engine-assets --test integration e5_mod_sandbox_quota
cargo test -p unbound-engine-assets --test integration e5_mod_sandbox_attestation
cargo test -p unbound-engine-assets --test integration e5_mod_hot_reload_plan
cargo test -p unbound-engine-assets --test integration mod_save_compat_delta_patch

# 3. 持久化与输入层：沙箱审计存储、存档策略、Mod 栈指纹与回放指纹
cargo test -p unbound-engine-persist --test integration mod_sandbox_audit_store
cargo test -p unbound-engine-persist --test integration mod_save_policy
cargo test -p unbound-engine-persist --test integration mod_stack_fingerprint
cargo test -p unbound-engine-input --test integration replay_mod_fingerprint

# 4. 引擎运行时与 Inspector 面板：热重载事务安全点、沙箱准入/PIE 隔离、跨子系统指纹与观测面板
cargo test -p unbound-engine --test integration mod_hot_reload_tx
cargo test -p unbound-engine --test integration e5_mod_sandbox_runtime_bridge
cargo test -p unbound-engine --test integration mod_stack_cross_subsystem
cargo test -p unbound-engine-inspector --test integration mod_hot_reload_panel
cargo test -p unbound-engine-inspector --test integration mod_sandbox_quota_panel
cargo test -p unbound-engine-inspector --test integration mod_sandbox_attestation_panel
cargo test -p unbound-engine-inspector --test integration mod_save_quarantine_panel

# 5. Hub CLI 端到端集成测试：沙箱审计、证明验签、审计存储、策略存储、存档策略与回放指纹门禁
cargo test -p unbound-engine-hub --test integration mod_sandbox_audit_cli
cargo test -p unbound-engine-hub --test integration mod_sandbox_audit_store_cli
cargo test -p unbound-engine-hub --test integration mod_sandbox_attestation_cli
cargo test -p unbound-engine-hub --test integration mod_capability_policy_store_cli
cargo test -p unbound-engine-hub --test integration mod_save_policy_cli
cargo test -p unbound-engine-hub --test integration replay_mod_fingerprint_cli
```

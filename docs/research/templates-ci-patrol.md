# 调研报告：pengj-templates 发布/视觉模板及 dunting / unbound-ui / ci-patrol CI 实践

- **关联工单**：`#17`（Wayfinder Map `#15`）
- **调研范围**：`unbound-ui/unbound-engine` 现状、`pengjiaxusz/pengj-templates`（`auto-release`、`visual-delivery`、`delta-release`）、`DuntingProject/dunting`（`ci-worker.toml`、`delta-release.toml`、`visual-capture.yml`）、`unbound-ui/unbound-installer`（`release.yml`、`visual-capture.yml`）、`pengjiaxusz/ci-patrol`（`config/patrol.yaml`）与 `pengjiaxusz/pengj-cloud-agent`（`config/repos.yaml`）

## 1. `unbound-engine` 当前模板层与工作流基线
- `.pengj-templates/manifest.json`（模板版本 `0.99.2`）：
  - **已启用层**：`common`、`just`、`gate`、`ci`、`agent`、`rust-workspace`、`rust-ci`、`vscode`。
  - **未启用但模板已内置的层**：`auto-release`、`visual-delivery`（以及 `delta-release` 配置骨架）。
- **已有工作流**：`adhoc.yml`、`cache-cleanup.yml`、`cache-warmer.yml`、`ci.yml`、`gate.yml`、`live-desktop.yml`、`scheduled-full-sweep.yml`。
- **关键区别**：`unbound-engine` 是**公开仓库**（`unbound-ui/unbound-engine`），不需要像私有仓 `DuntingProject/dunting` 那样借道 `ci-worker` 公开代理仓；可直接在本仓原生运行 `release.yml`、`scheduled-auto-release.yml` 与 `visual-capture.yml`。

## 2. 自动发布与增量发布能力（`auto-release` + `delta-release`）

### 2.1 `pengj-templates` 的 `auto-release` 模板层
- 提供 `.pengj-templates/auto-release.toml`（列入 `update_ignore` + 顶部受管说明块）与 `.github/workflows/scheduled-auto-release.yml`。
- 每 30 分钟按阈值/静默/冷却策略自动检查未发布提交，**统一兼容公开仓直跑与私有仓代理发版**。
- 可配置策略参数（参考 `dunting` 实践）：`gate`（`"head"` 或 `"full_sweep"` 跟随 `CI_FULL_GREEN_SHA`）、`min_commits`、`max_wait_minutes`、`quiet_minutes`、`cooldown_minutes`、`prerelease`、`ignore_paths`（如 `docs/**`、`*.md`、`.agents/**`、`.github/**`）。

### 2.2 增量发布实践（参考 `DuntingProject/dunting/.pengj-templates/delta-release.toml`）
- 通过 `unbound-updater-cli pack-manifest` 生成静态 `update-manifest-<platform>.json`（Schema v1）与单跳滑动窗口差分补丁（默认 `window = 3`、`patch_threshold = 0.70`、`compression = "lz"`）。
- `immutable_components` 支持重型不变资产（如音频/贴图/运行时资源目录）跨版本复用历史 Release URL，零重复上传/下载。
- 支持可选 Ed25519 签名（通过 Actions Secret `RELEASE_ED25519_PRIVATE_KEY_HEX` 自动推导公钥并签名清单）。
- **缓存优化经验（来自 `dunting` `ci-worker.toml`）**：
  - 发版构建若用 `RELEASE_VERSION` 环境变量注入版本号而非改写根 `Cargo.toml`，可避免击穿依赖缓存；
  - 发版 Job 使用 `Swatinem/rust-cache` 并关闭 `sccache` 可避免大对象 miss 上传开销；
  - 预编译 `unbound-installer-cli.exe` / `unbound-launcher.exe` 可做独立 `extra_cache` 或直接按固定版本号从 `unbound-ui/unbound-installer` Releases 下载并校验 `SHA256SUMS.txt`。

## 3. 免编译实况视觉交付（`visual-delivery`）
- `pengj-templates/templates/visual-delivery` 提供 `.github/visual-manifest.toml` v2 契约、可复用工作流 `pengjiaxusz/pengj-templates/.github/workflows/visual-capture-reusable.yml@main`、服务端防漏门禁以及 `qa-accept` / `visual-boards` 技能。
- **标杆范例对比**：
  - `unbound-installer/.github/workflows/visual-capture.yml`（公开仓三轨触发）：
    1. `workflow_run`：监听发版工作流成功完成后自动采图上墙；
    2. `workflow_dispatch`：支持按 `target_boards` / `platforms` / `release_tag` 手动重采；
    3. `schedule`：低频每日水位线兜底，无新发版零开销早退。
  - `install_mode = "archive"` + `enable_lavapipe: true` + `enable_vdd: true`：直接从 Release 下载预编译包免编译运行，在 Windows Runner 上通过软件渲染/虚拟显示完成截图并同步画廊与 `[Visual Regression]` 告警 Issue。
  - 对 `unbound-engine`（3D 渲染引擎 + `survivor-demo`）特别合适：可在发版后自动捕获主菜单、局内战斗、升级选卡、暂停/结算等核心状态截图（或结合无头/软件光栅化模式）。

## 4. `ci-patrol` 自动巡检与中枢注册（`repos.yaml`）

### 4.1 `pengjiaxusz/ci-patrol/config/patrol.yaml`
- **已自动覆盖 `unbound-ui` 组织**：`owners` 列表已包含 `unbound-ui`，只要仓库处于活跃状态（180 天内有推送/更新）且不在 `exclude_repos` 中，`ci-patrol` **自动扫描**其所有非忽略工作流（仅忽略 `live-desktop.yml`、`adhoc.yml`、`mcp-runner.yml`）。
- **发版识别规则**：工作流名或路径包含 `release` / `publish` / `deploy` / `build` / `dist` / `package` / `installer` / `nightly` 关键字即被识别为发版流水线并纳入巡检。
- **结论**：`unbound-engine` 无需修改 `ci-patrol/config/patrol.yaml` 即可被自动巡检；只需确保工作流命名命中上述关键字（如 `release.yml`、`scheduled-auto-release.yml`）且失败时按规范产出红灯状态/Issue 即可。

### 4.2 `pengjiaxusz/pengj-cloud-agent/config/repos.yaml`
- **当前缺口**：`unbound-ui/unbound-engine` **尚未**注册到 `active_repos`、`aliases` 和 `repo_hints` 中。
- 补齐注册后，所有云端 Agent 会话、跨仓拓扑扫描与别名路由（如 `engine` / `unbound-engine`）即可零 API 探测直接识别该仓库。

## 5. 移交后续决策工单的收敛输入
- **给 `#20`（`unbound-engine` 自动发布、视觉交付与巡检方案）**：
  1. 确认发版模式：公开仓直跑 `release.yml`（同时产出 `setup.exe`、游戏便携包与 `update-manifest-windows-x64.json` + 差分补丁），配合 `auto-release` 模板层的 `scheduled-auto-release.yml` 定时自动发版（确认 `gate` 选 `head` 还是 `full_sweep`、`cooldown_minutes`、`ignore_paths`）。
  2. 确认 `visual-delivery` 首批采集范围：哪些场景上墙（如 `survivor-demo` 标题/战斗/选卡/结算 + 启动器界面是否在 `unbound-installer` 侧采图）。
  3. 确认是否顺手将 `unbound-ui/unbound-engine` 补录进 `pengj-cloud-agent/config/repos.yaml`。

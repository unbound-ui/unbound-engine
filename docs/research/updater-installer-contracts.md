# 调研报告：unbound-updater 与 unbound-installer 现有契约

- **关联工单**：`#16`（Wayfinder Map `#15`）
- **调研范围**：`unbound-ui/unbound-updater`（`manifest.rs`、`external_updater.rs`、`unbound-updater-cli`）与 `unbound-ui/unbound-installer`（`manifest.rs`、`receipt.rs`、`unbound-installer-ui`、`release.yml`）

## 1. `unbound-updater` 核心契约（Schema v1）

### 1.1 `UpdateManifest`（`crates/unbound-updater-core/src/manifest.rs`）
- **顶层字段**：`schema_version`（固定 `1`）、`version`（SemVer）、`channel`（如 `stable`）、`platform`（如 `windows-x64`）、`published_at`（RFC 3339）、`full_package`（可选兜底全量包）、`components`（`{id, immutable}`）、`files`（`ManifestFile[]`）、`deltas`（`DeltaPatch[]`）、`removed_files`（`String[]`）、`signature_ed25519_hex`（可选 128 位十六进制签名）。
- **关键缺口（待决策 `#18`）**：当前 `UpdateManifest` v1 **尚无** `min_launcher_version` 字段。需决定：
  - 方案 A：向 `UpdateManifest` 扩展可选字段（如 `min_launcher_version: Option<String>` 或通用 `metadata`），保持 v1 向后兼容（旧版解析器忽略未知字段或升级可选解析）；
  - 方案 B：在游戏 Release 侧附带独立兼容声明（或由 `launcher.toml` + 游戏清单旁路字段承载）。
- **逐文件增量与回退机制（已就绪）**：
  - `plan_update(app_dir, manifest, current_version)` 按本地文件 SHA-256 生成 `Skip` / `ApplyDelta` / `DownloadFull` / `Remove` 四类动作。
  - 当用户版本过旧、不在 `deltas` 滑动窗口内（或本地文件被修改/损坏）时，**自动按文件回退到 `DownloadFull`**（仅下载变更文件的单文件归档，未变文件仍 `Skip` 免下载）。
  - `apply_manifest_update` 内置单文件差分失败自动回退完整归档 + 全量 SHA-256 校验 + 原子事务替换。
- **`unbound-updater-cli` 子命令**：已提供 `pack-manifest`、`verify-manifest`、`generate-delta`、`apply-delta`、`decompress`，可直接被 CI 流水线调用。

### 1.2 外部延迟更新器（`crates/unbound-updater-core/src/external_updater.rs`）
- **零第三方依赖**：支持 `--wait-pid`（Windows `OpenProcess`/`GetExitCodeProcess` 轮询）、`--manifest`（多文件暂存事务 `StagedTransactionManifest` v1）或 `--package`（单包兜底）、`--target-dir`、`--target-version`、`--backup-dir`、`--relaunch`、`--lock-retry-count/interval-ms`。
- **关键发现 —— 收据与 ARP 自动同步**：
  - `sync_installer_metadata` 在事务提交后，会自动更新 `--target-dir` 下的 `.unbound-installer-receipt.json`（同步 `version` 与 `installed_files` 增删），并更新 Windows ARP 注册表 `DisplayVersion`！
  - **对双轨布局的关键启示（影响 `#18`）**：
    - 如果启动器位于根目录 `<install_dir>/unbound-launcher.exe`，游戏位于子目录 `<install_dir>/game/`：
      - 游戏更新时若由启动器原地调用 `apply_manifest_update(app_dir = "<install_dir>/game")`，启动器自身不退出、无需外置更新器接力；此时需注意把游戏新增/删除的文件路径与 `InstallReceipt.installed_files` 对齐（或在 `installer.toml` 中通过 `install_dir_cleanup_globs` / 收据同步机制保证卸载干净，不留游戏残留文件）。
      - 启动器自更新时因自身 `.exe` 被 Windows 文件锁占用，必须走 `external_updater` 延迟重启替换 `<install_dir>/unbound-launcher.exe`，此时 `--target-dir` 指向 `<install_dir>`，会自动同步 `.unbound-installer-receipt.json` 与 ARP 版本。**需在 `#18` 明确 ARP `DisplayVersion` 究竟反映游戏版本还是启动器版本**（避免启动器自更新把 ARP 版本覆写成启动器版本，或反向覆盖）。

## 2. `unbound-installer` 现有契约与复用基线

### 2.1 `InstallerManifest` v2（`crates/unbound-installer-core/src/manifest.rs`）
- 支持多 `[[components]]`（含 `required`、`default_selected`、`depends_on`、`payload_prefix`）、强类型 `storage_paths`（区分 `user_data` / `config` 与可再生 `cache` / `logs` / `updates`）、`shortcuts`（`Desktop` / `StartMenu` / `StartMenuProgramFolder`，支持 `target` 指向启动器）、`running_processes`（卸载/升级前检测进程，可同时列出 `unbound-launcher.exe` 与 `survivor-demo.exe`）、`install_dir_cleanup_globs`（卸载时清理残留文件）。
- `AppMetadata.executable` 指向主入口（可设为 `unbound-launcher.exe`），安装完成后向导的“立即启动”直接拉起启动器。

### 2.2 `InstallReceipt` v2（`crates/unbound-installer-core/src/receipt.rs`）
- 持久化于 `<install_dir>/.unbound-installer-receipt.json`，记录 `installed_files`、`owns_install_dir`、`storage_paths`、`manifest_snapshot`（含 `running_processes`、`install_dir_cleanup_globs` 等）。
- **卸载干净度保障**：当 `owns_install_dir == true` 且安装目录由安装器新建时，卸载会清理已知 `installed_files` 与匹配的 `install_dir_cleanup_globs`；若游戏更新期在 `<install_dir>/game/` 新增了文件，需在 `#18`/`#19` 明确是由启动器同步更新 `.unbound-installer-receipt.json` 还是通过目录清理策略回收。

### 2.3 `unbound-installer-ui` 与现有发版流水线
- `unbound-installer-ui` 基于 `unbound-ui` 实现 Win11 Fluent/Editorial 风格（`editorial_theme.rs`、`i18n.rs`、`visual_scene.rs`），新 crate `crates/unbound-launcher` 可直接复用同仓的 `unbound-ui` 依赖与视觉风格体系。
- `unbound-installer/.github/workflows/release.yml` 已在 `windows-2025`（`x86_64-pc-windows-msvc`）通过 `workflow_dispatch` 构建并发布 `unbound-installer-cli.exe`、`unbound-installer.exe`、`unbound-installer-windows-x64.zip`、`SHA256SUMS.txt`；新增 `unbound-launcher.exe` 产物可自然并入同一发布流水线。

## 3. 移交后续决策工单的收敛输入
- **给 `#18`（双轨更新协议、目录布局与兼容防线）**：
  1. `min_launcher_version` 的承载位置（扩展 `UpdateManifest` v1 可选字段 vs. 独立兼容文件）。
  2. `<install_dir>` 目录布局（根目录启动器 + `game/` 子目录）、`.unbound-installer-receipt.json` 与 ARP `DisplayVersion` 的版本归属权。
  3. 离线兜底与冷门老版本回退策略（基于 `plan_update` 自动单文件 `DownloadFull` + `full_package` 兜底）。
- **给 `#19`（`unbound-launcher` 产品形态、`launcher.toml` 与 `setup.exe` 打包链路）**：
  1. `launcher.toml` 声明字段（游戏名、可执行路径、工作目录、双轨更新源 URL、主题/品牌配置、可选外部更新器路径）。
  2. 启动器自更新接力方式（复用 `unbound-updater-core::external_updater`）。
  3. `unbound-engine` 如何在 CI 中拉取预编译 `unbound-launcher.exe` 与 `unbound-installer-cli.exe` 组装 `setup.exe`。

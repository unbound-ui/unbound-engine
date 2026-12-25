# 调研报告：`unbound-ui` 全部默认桌面宿主行为与跨层注入点盘点

> 关联工单：[盘点 unbound-ui 全部默认桌面宿主行为与跨层注入点](https://github.com/unbound-ui/unbound-engine/issues/193)  
> 关联寻路地图：[unbound-ui 桌面框架与 unbound-engine 游戏宿主边界解耦寻路地图](https://github.com/unbound-ui/unbound-engine/issues/192)  
> 查证基线：`unbound-ui/unbound-ui@main` 与 `unbound-ui/unbound-engine@main`（当前 `unbound-engine/Cargo.toml` 锁定 `unbound-ui` rev `cd9f05c6e2863bc6357e4e5c84a6d048eed24a8b`）

---

## 一、总览：桌面默认行为跨三层散落现状

当前造成桌面行为漏入游戏窗口的根因并非单一开关，而是默认桌面假设横跨三个层级：

1. **平台层（`unbound-platform`）**：定义 `WindowConfig`（`crates/unbound-platform/src/window.rs:401`），承接窗口装饰、帧节拍、材质后景、以及 Win32 OLE Drop 与 AccessKit A11y 挂载时机（`defer_post_present_integrations`）。该层不依赖 `unbound-app`。
2. **启动入口层（`unbound-app::window_runner`）**：`run_windowed` 系列入口函数（`window_runner.rs:5771-5875`）硬编码覆写桌面壳前提（如 `config.decorations = false`、框架默认图标、`startup_warmup`）并自动分流 `headless`。
3. **运行时与输入层（`unbound-app::runtime` / `unbound-input` / `unbound-devtools`）**：各子系统默认启用完整桌面交互策略，开关分散在 `AppContext`、`AppRuntime` 甚至缺失开关，无统一 Profile 收口。

---

## 二、默认桌面宿主行为全量清单

| # | 行为类别 | 所在 Crate 与精确位置 | 当前默认值 | 现有开关 / 策略 API | 运行时动态切换 | 对 `headless` / `ctl` 影响 |
|---|---|---|---|---|---|---|
| 1 | **UI DevTools（F12 / Ctrl+Shift+I / Ctrl+Shift+C / Shift+右键 / 右键「检查元素」/ 空白区右键兜底）** | `unbound-devtools/src/lib.rs:517-558`；`unbound-app/src/keyboard_dispatch/mod.rs:654-667`；`unbound-app/src/devtools_host.rs:174-179` | `DevToolsPolicy::Enabled`（全开） | `AppRuntime::set_devtools_policy` / `AppContext::set_devtools_policy`（`context/window.rs:1295`），支持 `Enabled` / `HotkeyOnly` / `Disabled` | 支持 | `control_plane` 另有 `DevToolsNavigate` 协议，但 `ctl` 截图/状态查询不依赖人类热键 |
| 2 | **右键菜单「复制截图」注入** | `unbound-app/src/clipboard_screenshot.rs:27-48, 705`；`unbound-app/src/runtime/overlay.rs:1600-1606` | `ContextMenuScreenshotPolicy::FollowDevTools`（随 `DevToolsPolicy::Enabled` 开启） | `AppRuntime::set_context_menu_screenshot_policy` / `AppContext::set_context_menu_screenshot_policy`（`context/window.rs:1301`） | 支持 | 仅影响右键菜单注入，不影响 `ctl` 离屏截图 |
| 3 | **右键内置文本复制兜底（`builtin.copy_text`）** | `unbound-app/src/runtime/overlay.rs:1616-1665`；`unbound-app/src/text_copy_fallback.rs` | **无条件开启**（即使 `DevToolsPolicy::Disabled` 且关闭复制截图，优先级 1–3 仍命中可选控件与文本 Arena 弹出复制菜单） | **无全局禁用开关**（仅支持节点级 `copy_blocked` 标记） | 不支持全局关闭 | 无影响 |
| 4 | **F9 托管性能监测浮层 & F6 地标焦点切入** | `unbound-app/src/performance.rs:466-493`；`unbound-app/src/keyboard_dispatch/mod.rs:668-685, 1574-1575` | 默认绑定 `F9` 热键（初始隐藏，按下即唤起）；同时参与 `F6`/`Shift+F6` 地标焦点切入 | `AppContext::set_performance_monitor_hotkey(Option<AppKey>)`（`context/window.rs:1290`） | 支持 | 采集器通过位掩码解耦 `F9_HUD` / `DEVTOOLS_PERF` / `CONTROL_PLANE`（`performance.rs:114-122`），关 `F9` 不影响 `CONTROL_PLANE` 遥测 |
| 5 | **层叠爆炸视图（Exploded View）** | `unbound-app/src/exploded_host.rs:120`；`unbound-app/src/keyboard_dispatch/mod.rs:686-698` | 跟随 `!devtools_policy.is_disabled()` 开启 | 仅 `AppRuntime::set_exploded_view_enabled`（未暴露至 `AppContext`） | 支持（需持有 `AppRuntime`） | 无影响 |
| 6 | **界面缩放浮层（`ScaleOsd`）与 `Ctrl+滚轮` 全局缩放** | `unbound-app/src/scale_osd.rs:34-81`；`unbound-app/src/window_runner.rs:4459-4465` | `ScaleOsdConfig::default()`：`enabled: true`，`ctrl_wheel_zoom: true` | `AppContext::set_scale_osd_enabled` / `set_scale_osd_config`（`context/window.rs:1677-1689`）。**隐患：`ScaleOsdConfig::disabled()`（`scale_osd.rs:76-80`）仅把 `enabled` 置 `false`，`ctrl_wheel_zoom` 仍保持 `true`！** | 支持 | 无影响 |
| 7 | **内置桌面默认命令与快捷键表（40+ 条）** | `unbound-input/src/commands.rs:324-785`；`unbound-app/src/runtime/mod.rs:2737` | `register_builtin_defaults()` 全量注册（含 Text、Nav、Tabs、Tree、Media、AddressBar、Find、InlineRename `F2`、PasswordReveal `Alt+F8`、Dropdown、Reorder、`VIEW_ZOOM_*`、DevTools `F12`/`Ctrl+Shift+I/C`、Perf `F9`、ExplodedView、CommandPalette、ShortcutManager） | 仅有增量覆盖表 `KeymapOverrides`，无按宿主 Profile 过滤内置命令集的机制 | 仅支持覆盖，无 Profile 级切换 | 无影响 |
| 8 | **外部文件拖拽探测与托管拖拽 HUD + Win32 OLE Drop** | `unbound-app/src/runtime/mod.rs:2419-2429, 5896, 6128-6387`；`unbound-platform/src/window.rs:470-473` | `managed_external_drag_hud_enabled` 默认开启；平台层默认注册 Win32 OLE Drop | 仅 `AppRuntime::set_managed_external_drag_hud_enabled`（未暴露至 `AppContext`）；平台层仅有 `defer_post_present_integrations`（延迟而非禁用） | HUD 支持；OLE Drop 注册不支持禁用 | 无影响 |
| 9 | **跨窗停靠与 `WorkspaceShell` / `WorkspaceDragCoordinator`** | `unbound-app/src/workspace_shell.rs`；`unbound-app/src/workspace_drag.rs`；`unbound-app/src/multi_window.rs:3848` | 单窗下按需挂载，多窗运行时默认装配拖拽协调器与工作区右键菜单 | 无统一禁用开关 | 取决于应用是否使用 `WorkspaceShell` | 无影响 |
| 10 | **强制无边框 CSD 标题栏覆写** | `unbound-app/src/window_runner.rs:5783, 5802, 5820, 5838, 5875` | `run_windowed*` 系列函数**无条件执行 `config.decorations = false`**，假设宿主自绘桌面标题栏并安装自定义边框子类 | **无开关**（即使调用方在 `WindowConfig` 设 `decorations = true` 也会被覆写） | 建窗期不可逆 | 无头路径跳过建窗 |
| 11 | **框架默认图标与桌面 `startup_warmup`** | `unbound-app/src/window_runner.rs:5763-5788` | `run_windowed` 自动注入 `AppIcon::framework_default()` 与 `"Unbound App"` 预热流程 | 若调用方未填 `window_icon` 则覆盖；`startup_warmup` 写死在 `prepare_windowed_startup` | 建窗期不可逆 | 无头路径跳过 |
| 12 | **AccessKit A11y 树挂载** | `unbound-platform/src/window.rs:470-473` | 平台建窗默认挂载（可随 `defer_post_present_integrations` 延至首帧后） | 无禁用开关（仅有延迟开关） | 建窗期挂载 | 无影响 |
| 13 | **崩溃预设（`CrashPreset`）** | `unbound-app/src/crash.rs:2331-2375` | `CrashRuntimeBuilder` 默认 `CrashPreset::DesktopApp`（原生崩溃弹窗 + 剪贴板复制 + 硬件崩溃守卫 + 10s 看门狗） | 仅提供 `DesktopApp` / `SilentTool` / `DebuggerHost` 三档，无面向游戏的专用档位 | 启动期一次性安装 | `is_headless_or_ci_env()` 会影响交互弹窗 |
| 14 | **Headless 自动分流与 `control_plane`（`ctl`）** | `unbound-app/src/window_runner.rs:5775-5778, 5882-5904`；`unbound-app/src/control_plane/mod.rs:113-130, 217-335` | `ControlPlaneConfig::default()` 为 `ControlPlanePolicy::Auto`（`LocalIpc`）；检测 `launch.is_headless()` 或 `launch.ctl` 时自动升为 `Enabled`；支持 `UNBOUND_CONTROL_PLANE=off` 熔断 | `WindowedRunner::with_control_plane_config` / `ControlPlanePolicy::{Auto, Enabled, Disabled}` | 启动期生效 | **直接承载无头自动化与渲染验收** |

---

## 三、`unbound-engine` 当前对 `unbound-app` 的耦合边界

1. **门面直接透传（`crates/unbound-engine/src/lib.rs:12-13, 75-79`）**：
   - 顶层直接 `pub use unbound_app as app;`、`pub use unbound_app::crash;`；
   - `prelude` 直接重导出 `WindowConfig`、`run_windowed`、`CrashPreset`、`CrashRuntime`、`CrashRuntimeBuilder` 以及 `Application`、`AppContext`、`AppEvent`、`AppKey`、`Modifiers`、`ViewBuilder`、`RawNodeDesc`、`Dim`、`DirtyFlags`、`EventOutcome`。
   - 单元测试 `lib.rs:133` 自身即使用 `prelude::CrashPreset::DesktopApp`。
2. **引擎调试层（`crates/unbound-engine-inspector`）**：
   - 采用 Cargo feature 编译期零残留裁剪：`default = []`、`debug-overlay`、`editor = ["debug-overlay"]`（`crates/unbound-engine-inspector/Cargo.toml`）。
   - 第二层 `debug-overlay`（`src/overlay.rs:1, 178, 224`）设计默认以 **F12** 切换，与 `unbound-app` 的 `DEVTOOLS_TOGGLE`（`F12`）直接冲突。
   - 第三层 `editor`（`src/editor.rs`）依赖 `unbound-ui` 的 `TreeView`、`PropertyGrid`、`DockTree`、`ShortcutScopeStack`、`ViewportInputArbiter`，形成「桌面停靠外壳 + 内嵌 3D 视口 + Snapshot PIE」的混合宿主形态。
3. **引擎 UI 层（`crates/unbound-engine-ui`）**：
   - `src/arbiter.rs`、`src/input.rs`、`src/stack.rs`、`src/nav_bridge.rs` 依赖 `unbound_app` 的输入与焦点原语（`AppKey`、`Modifiers`、`PointerButton`、`FocusId`、`ScopeId`、`FocusCause`、`FocusTrapLevel`、`FocusVisualPolicy`、`NavAction`）。

---

## 四、给下游决策工单的关键事实提示

- 供「宿主能力模型与跨层归属」关注：`decorations = false` 强覆写位于 `window_runner.rs` 而非 `WindowConfig`；OLE Drop 与 AccessKit 位于 `unbound-platform`；`ScaleOsdConfig::disabled()` 存在 `ctrl_wheel_zoom` 未同步关闭的隐性缺陷。
- 供「输入、右键与快捷键仲裁」关注：`try_open_builtin_text_context_menu` 独立于 `DevToolsPolicy`，且 `CommandRegistry::register_builtin_defaults()` 无 Profile 过滤机制。
- 供「开发期调试工具边界」关注：`unbound-app` DevTools 覆盖 2D UI 树/布局/爆炸视图，`unbound-engine-inspector` 覆盖 3D 世界/ECS/物理/寻路/回放，二者能力互补但 `F12` 热键与性能浮层存在直接冲突。
- 供「Headless 与自动化控制面边界」关注：`performance` 的 `CONTROL_PLANE` 消费者已与 `F9_HUD` 位掩码解耦，`ControlPlanePolicy` 已支持 `Auto / Enabled / Disabled` 与环境变量熔断。

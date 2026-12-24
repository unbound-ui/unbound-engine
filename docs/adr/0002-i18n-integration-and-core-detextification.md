# ADR 0002：接入 `unbound-i18n` 国际化底座与核心仿真层去文案化

- 状态：已采纳
- 关联 Spec：[#27](https://github.com/unbound-ui/unbound-engine/issues/27)

## 背景

`unbound-engine` 此前在 `unbound-engine-core`、`unbound-engine-ui` 与 `survivor-demo` 中直接硬编码英文 UI 文案与升级卡片描述，存在两类架构问题：

1. **多语言能力缺失**：游戏界面无法默认跟随用户操作系统语言，也无法在运行期切换语种。
2. **领域分层污染**：纯 CPU 确定性仿真内核 `unbound-engine-core` 的冻结契约 `UpgradeCard` 携带了自然语言字段 `title` 与 `description`，导致仿真逻辑与表现层文案耦合。

上游 `unbound-ui` 仓库已提供零必选外部依赖的独立 `unbound-i18n` crate（纯 `std`、内置 7 语种、支持环境变量与操作系统级语言探测及全局语种原子状态）以及纯构建期依赖 `unbound-i18n-codegen`（TOML 词典编译期强类型代码生成与 7 项完备性校验）。

## 决策

1. **独立引入 `unbound-i18n` 与 `unbound-i18n-codegen`**：
   - 在工作区根 `Cargo.toml` 中按与现有 `unbound-app` / `unbound-gpu` 相同的上游修订锁定引入 `unbound-i18n` 与 `unbound-i18n-codegen`，不引入任何额外 UI 重型依赖。
   - 在门面 crate `unbound-engine` 中以 `unbound_engine::i18n` 及 `prelude` 统一重导出核心国际化类型。
2. **`unbound-engine-core` 保持零外部依赖与纯语义契约**：
   - 从 `UpgradeCard` 移除 `title` 与 `description` 字符串字段，改为纯语义结构体 `{ choice, next_level, is_evolution }`（派生 `Copy`）。
   - 移除 `WeaponEvolutionKind::title()` / `description()` 等自然语言方法，使仿真层彻底与展示文案解耦。
3. **编译期 7 语种词典 + 运行期自动跟随系统语言与切换**：
   - 在 `crates/unbound-engine-ui/locales/` 下维护完整的 7 语种 TOML 词典（`en-US`、`zh-CN`、`zh-TW`、`ja-JP`、`ko-KR`、`de-DE`、`fr-FR`），由 `build.rs` 调用 `unbound-i18n-codegen` 生成零分配强类型 `SurvivorStrings`。
   - 引入 `LocalePreference`（默认 `Auto`，通过 `Locale::resolve_tag_or_system("auto")` 自动跟随系统语言并在未知语种时回退至 `en-US`），启动与切换时同步更新 `unbound_i18n::set_global_locale()`。
   - 在标题主菜单与暂停菜单提供实时语言切换按钮，并将偏好通过纯 `std` 轻量配置文件持久化至平台标准用户配置目录；无头测试模式显式禁用磁盘写入。

## 影响与权衡

- **收益**：`unbound-engine-core` 继续保持零外部依赖且无自然语言耦合；新增或漏翻词典键会在编译期直接报错；所有 Rust 源码保持纯英文标识与字面量，天然满足代码语言守卫。
- **代价**：外置 Mod 热重载词典与语音本地化暂未纳入本期范围，后续如需扩展可在应用层叠加动态覆盖层而不改动核心仿真契约。

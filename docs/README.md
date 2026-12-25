# `unbound-engine` 文档导航中心

欢迎来到 `unbound-engine` 技术文档索引。本目录按 **架构规范 → 开发指南 → 实战手册 → 渐进教程 → 参考手册 → 协作约定** 分层组织，所有 API 签名、配置项与脚本路径均与仓库最新源码保持一致。

## 架构与设计规范（Architecture & ADR）

- **[架构总纲 Spec](./architecture-spec.md)**：4 层 14 Crate 边界、跨仓契约（`unbound-3d` / `unbound-ui` / `unbound-engine`）与子系统选型基线。
- **[确定性仿真与 PIE 隔离架构深度解析](./architecture/determinism-and-pie-isolation.md)**：100% 纯 CPU 无头确定性架构、禁止原语与静态审计、固定时间步与子步进、`state_hash()` 哈希链、`UBRPLY01` 双跑校验，以及全子系统 `PieSession` / `PieParticipant` 异常回滚零残留契约与踩坑清单。
- **[确定性与分层哈希规范（`LayeredWorldHash`）](./architecture/determinism-and-hash-layers.md)**：6 子层 `HashLayer` 顺序与位掩码、零依赖 BLAKE3 浮点规范化与黄金回放 v2 校验闭环。
- **[PIE 生命周期与四阶段确定性调度规范](./architecture/pie-lifecycle-and-tick-order.md)**：`Stage` 四阶段调度模型、内建系统 `order` 清单、`PieState` 状态机与 9 类 `EnginePieParticipants` 契约。
- **[ADR-0001：次世代架构基线](./adr/0001-next-gen-architecture-baseline.md)**：核心架构演进决策记录。
- **[ADR-0002：渲染策略解耦、RenderGraph 单一事实源与示例/Demo/资源仓边界](./adr/0002-render-strategy-decoupling-and-demo-boundaries.md)**：画风中立渲染契约、`RenderStrategy`/`RenderLayerMask`/`MaterialHandle` 术语收敛与三层仓库边界。

## 子系统开发与调优指南（Guides）

- **[开发者实战上手指南](./guides/getting-started.md)**：从 14 Crate 拓扑、主循环装配、场景/存档、`.replay` 二分定位到编辑器 PIE 开发流的全链路指南。
- **[性能剖析、预算配置与优化指南](./guides/performance-profiling-and-budgets.md)**：`SimPerfRecorder` / `PerfBudgetBaseline` / `AllocBudgetReport` 性能预算契约、渲染提取/剔除/合批/CSM、物理宽相/CCD、音频语音预算、流式资源预算、无头压测命令与帧时间/内存优化排查清单。
- **[确定性与黄金回放指南](./guides/determinism-and-golden-replays.md)**：黄金回放基准维护、回归校验与分叉排查流程。
- **[CI、确定性静态审计与故障排查指南](./guides/troubleshooting-ci-and-determinism.md)**：确定性静态审计 6 类规则修复清单、黄金回放（`diorama_golden.replay` / `swarm_golden.replay`）哈希漂移定位、PIE 退出残留排查与 `adhoc.yml` 常用诊断命令。
- **[物理引擎与运动学角色控制器指南](./guides/physics-and-kcc.md)**：`rapier3d` 确定性封装、碰撞过滤、空间查询与 3D KCC 配置。
- **[导航网格与大群流场指南](./guides/nav-and-flow-fields.md)**：大群全整数 `FlowFieldGrid`、分帧调度 `StaggeredScheduler` 与 3D NavMesh 寻路。
- **[音频总线与骨骼动画指南](./guides/audio-and-animation.md)**：4 语义音频总线策略、无头哑后端、骨骼动画状态机与 `TweenPlayer`。
- **[输入系统与 UI 栈指南](./guides/input-and-ui-stack.md)**：Action Map、组合键、输入回放、UI 界面栈与高频 `HudFastPath`。
- **[资产管线与 Ship Cook 打包指南](./guides/assets-and-ship-cook.md)**：`.meta` 边车、Dev 热重载、流式预算与 Ship 离线 `.ubpk` 打包。
- **[持久化与 Schema 迁移指南](./guides/persistence-and-schema-migration.md)**：严格 RON 配置表、版本化二进制存档信封与原子落盘恢复。

## 实战手册（Cookbook）

- **[ECS 双缓冲事件总线、调度诊断与确定性动画曲线实战](./cookbook/ecs-events-and-animation-curves.md)**：双缓冲 `EventQueue`/`EventReaderCursor` 多消费者游标与背压模式、`EngineApp` 调度诊断、`AnimationEventTrack` 跨循环事件触发、`AnimationCurve` 采样与 `PieParticipant` 回滚实战。
- **[自定义 `PieParticipant` 接入实战](./cookbook/custom-pie-participant.md)**：为自定义子系统实现零泄漏 PIE 生命周期接入与哈希校验。
- **[无头回放录制与 `O(log N)` 分叉二分排查](./cookbook/headless-replay-bisect.md)**：端到端录制 `.replay` 并使用 `ReplayBisector` 精准定位首个分叉 tick。
- **[存档 Schema 迁移升级实战](./cookbook/schema-migration-upgrade.md)**：编写跨版本 `SchemaMigrator` 与批量迁移干跑审计。

## 渐进教程（Tutorials）

- **[01 — 构建首个无头确定性仿真](./tutorials/01-first-headless-simulation.md)**
- **[02 — 物理、导航与大群 AI 实战](./tutorials/02-physics-nav-and-ai-crowd.md)**
- **[03 — 资产打包与版本化存档槽位](./tutorials/03-asset-bundles-and-save-slots.md)**

## 参考手册（Reference）

- **[Crate 地图与 Feature 矩阵](./reference/crate-map-and-features.md)**：14 个 Crate 的职责分层、依赖边界与可选 Feature 说明。
- **[`unbound-engine-hub` CLI 参考手册](./reference/hub-cli-reference.md)**：`validate`、`cook`、`replay-inspect`、`replay-diff`、`examples`、`doctor` 与 `scaffold` 子命令与退出码契约。
- **[错误码与诊断参考](./reference/error-codes-and-diagnostics.md)**：全仓核心错误类型与排查指引。

## 仓库协作与领域文档

- **[项目主页 (`README.md`)](../README.md)** · **[核心术语表 (`GLOSSARY.md`)](../GLOSSARY.md)** · **[贡献指南 (`CONTRIBUTING.md`)](../CONTRIBUTING.md)**
- **[领域文档布局 (`docs/agents/domain.md`)](./agents/domain.md)** · **[Issue 追踪规范 (`docs/agents/issue-tracker.md`)](./agents/issue-tracker.md)** · **[分诊标签说明 (`docs/agents/triage-labels.md`)](./agents/triage-labels.md)**

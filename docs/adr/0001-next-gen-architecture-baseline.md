# ADR-0001：unbound-engine 下一代通用游戏引擎架构基线

- **状态**：已采纳（Accepted）
- **日期**：2026-12-24
- **关联主地图**：[unbound-engine#36](https://github.com/unbound-ui/unbound-engine/issues/36)

## 背景

`unbound-engine` 完成了对早期幸存者 Demo 玩法耦合的彻底剥离，需要面向中轻量 3D/2.5D 独立、动作、箱庭与策略游戏确立一套长期稳定、AI-First、纯 CPU 无头确定性可测且与上游 `unbound-3d` / `unbound-ui` 职责清晰的通用架构基线，支撑后续多 Agent 并行分轨施工。

## 决策索引

全部架构决策均经过多路深度调研与 GitHub Issue 留痕，汇总落地于 [`docs/architecture-spec.md`](../architecture-spec.md)，各专项决议原始记录如下：

1. **世界模型、ECS 与确定性主循环**（[#41](https://github.com/unbound-ui/unbound-engine/issues/41)）：`hecs 0.11.x` + 薄型确定性运行时、`Init -> FixedUpdate -> Update -> RenderExtract` 四阶段循环、2D `unbound-math` / 3D `glam` 数学分治。
2. **统一资产管线、反射与 Scene/Prefab**（[#42](https://github.com/unbound-ui/unbound-engine/issues/42)）：分散式 `.meta` 边车 + Dev 热重载 / Ship Cook VFS、`#[derive(Inspectable)]` 静态元数据、基于 `LocalId` 与稀疏 Override 表的 RON 嵌套 Prefab。
3. **跨仓渲染架构与 `unbound-3d` 边界**（[#43](https://github.com/unbound-ui/unbound-engine/issues/43)）：通用 3D 渲染与轻量单线程 Render Graph 全沉入 `unbound-3d`，`unbound-engine-render` 仅保留粗粒度业务显隐与 `DirtySet` 增量同步。
4. **玩法解耦与 4 层无环 Crate 拓扑**（[#44](https://github.com/unbound-ui/unbound-engine/issues/44)）：L0 `macros`/`core` → L1 平级独立子系统 → L2 Feature 可裁剪 `inspector` → L3 门面与 `hub`。
5. **编辑器定位与 `unbound-ui` 边界**（[#45](https://github.com/unbound-ui/unbound-engine/issues/45)）：AI-First 单程序三层同心圆（无头观测 → F12 调试 → 轻量场景微调器）+ 同进程双 `World` 快照 PIE。
6. **物理碰撞与动画蒙皮**（[#50](https://github.com/unbound-ui/unbound-engine/issues/50)）：`core::spatial` 大群空间索引 + `rapier3d 0.36.x` 单轨物理；`gltf 1.4.1` + 纯 Rust 分层混合/`SkeletonPose`/`BoneSocket` + `unbound-3d` 全局 SSBO `Mat3x4` GPU 蒙皮与 `BoundsMode`。
7. **音频、输入与通用游戏 UI**（[#51](https://github.com/unbound-ui/unbound-engine/issues/51)）：`AudioService` + `kira 0.12.x` 与 4 条护栏；`unbound-engine-input` 独占可选 `gilrs 0.11.2` + `PendingInputQueue` + 稀疏 `.replay`；`unbound-ui` 纯语义手柄导航与 `RenderTransform` 解耦 + `unbound-engine-ui` 界面栈/穿透/高频 HUD/3D 挂点编排。
8. **导航/AI、配置表/存档与第二品类验证 Demo**（[#52](https://github.com/unbound-ui/unbound-engine/issues/52)）：整数 Flow Field + `rerecast 1.0.0`/`landmass 0.9.3` 双轨导航；M0 不内置重型 BT/GOAP；`RON 0.12.3` 配置表双阶段校验；`SaveData` DTO + 信封头 + 跨平台原子落盘与 `.bak` 滚动备份；单庭院白盒 3D 箱庭动作冒险微切片（`unbound-engine-demo-diorama`）作第二品类通用性验收标杆。

## 影响与约束

- 后续所有 `/to-tickets` 拆单与 `/go` 施工必须严格遵守本基线与 `docs/architecture-spec.md` 中的跨仓硬边界、依赖方向及无头确定性红线。
- 若未来出现需要推翻某项基线决策的新证据（例如远期观察清单中的 `box3d-rust`、`firewheel`、`navmesh-rs` 成熟），需新增编号 ADR 明确记录变更原因与迁移路径。

# ADR-0002：渲染策略解耦、RenderGraph 单一事实源与示例/Demo/资源仓边界

- **状态**：已采纳（Accepted）
- **日期**：2026-12-25
- **承接**：[ADR-0001](./0001-next-gen-architecture-baseline.md)
- **跨仓联动**：`unbound-3d` ADR-0003（无上限渲染底座与 `5+1` 平权管线拓扑）

## 背景

[ADR-0001](./0001-next-gen-architecture-baseline.md) 确立了“通用 3D 渲染与轻量单线程 Render Graph 沉入 `unbound-3d`”的大方向，但当前存在两项架构摩擦：

1. `unbound-engine-render` 内部仍存在一套纯 CPU 建模的 `HeadlessFrameGraph`，与上游 `unbound-3d-render` 的 `RenderGraph` 形成双源重叠；同时引擎桥接层缺少画风中立的物体分层筛选、自定义材质透传与整帧 `RenderStrategy` 替换入口，难以支撑未来大规模风格化渲染（如混合延迟/前向、卡通着色、自定义描边与专属后处理）。
2. 随着风格化渲染实验与完整玩法 Demo 数量增长，需要在主仓轻量化 CI、Agent 参考范例保鲜、Demo 独立提交历史以及大体积美术资源分发之间划清仓库边界。

## 决策

### 1. `unbound-engine` 保持画风中立，通过统一契约挂载 `RenderStrategy`

- `unbound-engine-render` 不绑定死任何特定画风或 PBR 假设，专注 ECS 增量同步（`RetainedRenderWorld` + `DirtySet`）、相机系统与视口生命周期桥接。
- 跨仓统一消费 `unbound-3d-core` 的 **`RenderLayerMask(u64)`**（64 位场景/物体分组掩码，与 GPU 8 位 Stencil 缓冲无关）与 **`MaterialHandle(u32)`**（通用材质 SSBO 载荷句柄），透传自定义材质参数与分组标签。
- 每个视口默认挂载 `unbound-3d-pipelines` 提供的 `DefaultPbrStrategy`，并允许游戏或编辑器按视口一键替换为自定义 `RenderStrategy`；同一进程内多视口共享全局资产显存池，出口统一遵守 `SrgbEncodedUnorm8` 契约。

### 2. 收敛 `RenderGraph` 单一事实源，退场重复帧图抽象

- 确立 **`RenderGraph`** 唯一归属上游 `unbound-3d`（同时承担纯 CPU 确定性构图校验与 GPU 执行）。
- `unbound-engine-render` 逐步收敛退场平行的 `HeadlessFrameGraph`，避免双套帧图概念漂移；已有的纯 CPU 规划模块（如 `light_culling`、`shadow_cascades`）按需与 `unbound-3d-pipelines` 的通用零件库对齐接通。

### 3. 示例、独立 Demo 与共享资源的三层仓库边界

- **`unbound-engine/examples/`（严格克制，5–8 个黄金范例）**：仅保留覆盖核心能力的极轻量官方范例（默认 PBR 最小场景、最小自定义风格化 `RenderStrategy` 范例、ECS/物理/动画综合范例），使用程序化几何体或极轻占位数据，受主仓 CI 强门禁保护，确保 API 零漂移并作为 Agent 永远可编译的标准参考。
- **独立 Demo 仓库（一项目一仓）**：凡需持续打磨完善的玩法 Demo、风格化渲染 Showcase 或完整游戏原型，一律建立独立仓库，保持独立的提交历史、Issue 与引擎版本（`rev`）升级节奏，避免污染主仓 CI 与上下文。
- **独立共享资源仓库（按需拉取）**：大体积模型、贴图、HDRI 与音频等二进制资产不直接提交至代码仓，统一归口独立资源仓（配合 Git LFS 或 GitHub Releases 按需拉取缓存），保障主仓、Demo 仓与云端 CI 热机秒级克隆。

## 备选方案与否决理由

- **在 `unbound-engine` 内维护一套独立于 `unbound-3d` 的高层渲染管线**：会造成双套图模型与双重维护成本，且容易把游戏引擎锁死在单一画风。
- **把所有风格化实验与完善 Demo 全塞入 `unbound-engine` 主仓**：会导致 Rust 增量编译与 CI 负担持续膨胀、提交记录混杂，并增加 Agent 检索代码时的噪音。
- **另建第 4 个外部仓库单独放默认 PBR 与零件库**：会引入跨仓 `rev` 同步摩擦；通过 `unbound-3d` 内部新增 `unbound-3d-pipelines` crate 即可由编译器物理保证平权隔离。

## 影响与约束

- `unbound-engine` 后续升级上游 `unbound-3d` 指针后，需优先在 `ViewportBridge` 暴露 `RenderLayerMask(u64)`、`MaterialHandle(u32)` 与 `RenderStrategy` 挂载口，并清理冗余 `HeadlessFrameGraph`。
- 新增主仓 `examples/` 须遵循“轻量、零重资产、覆盖核心范式”准入标准；重型或持续打磨的 Demo 统一走独立仓库。

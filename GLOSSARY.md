# unbound-engine 术语表

记录本仓库核心领域术语与不变量定义。

- **Facade Crate（聚合门面）**：`crates/unbound-engine`，统一重导出各 L1/L2 子 crate，作为应用层唯一直接引擎依赖入口。
- **Four-Stage Loop（四阶段主循环）**：`Init -> FixedUpdate -> Update -> RenderExtract`。玩法仿真与确定性逻辑仅在 `FixedUpdate` 推进；表现插值与 UI 更新在 `Update` 执行；渲染提取与 3D-to-2D 投影在 `RenderExtract` 使用插值后状态完成。
- **Fixed Timestep（固定时间步）**：由 `FixedTimestepClock` 按固定 `fixed_dt`（默认 `1/60s`）累加推进仿真步，并输出插值因子 `alpha`（`[0.0, 1.0]`）供渲染层平滑插值；单帧传入 `delta_seconds` 会被钳制至 `max_frame_dt` 防止螺旋追赶。
- **DeterministicRng（确定性伪随机数生成器）**：基于 XorShift64* 的无全局状态 PRNG，保证相同种子在任意平台产出完全一致的随机序列。
- **DirtySet（脏集合）**：ECS 运行时维护的增量变更集合，供 `unbound-engine-render` 保留式增量同步与层级变换更新消费，避免每帧全量遍历。
- **SpatialHashGrid（空间哈希网格）**：`unbound-engine-core::spatial` 提供的 2D/3D 均匀网格空间索引，用于大群实体低开销近邻查询、圆碰撞分离与确定性分离力避障。
- **EventBus（内存事件总线）**：`unbound-engine-core` 提供的无锁单线程帧内事件队列，支持按类型发布、读取与帧末清空。
- **AssetUid & Meta Sidecar（资产唯一标识与边车）**：分散式 `.meta` 文本边车记录的稳定 `AssetUid`、导入参数与原路径兜底，解耦资产引用与物理文件路径。
- **Inspectable（静态反射元数据）**：由 `#[derive(Inspectable)]` 生成的轻量编译期静态字段元数据，服务编辑器 PropertyGrid 与 AI 无头状态观测，避免重型运行时反射宏膨胀。
- **LocalId & Sparse Override（Prefab 局部标识与稀疏覆写）**：嵌套 `.prefab.ron` / `.scene.ron` 中用于稳定定位子实体的 `LocalId` 及其增量覆写表。
- **Snapshot PIE（同进程双 World 快照试玩）**：编辑器进入 Play-In-Editor 时克隆/快照编辑态 `World` 供试玩运行，退出时销毁试玩态并恢复原编辑态，附带 `catch_unwind` 与自动快照兜底。
- **SceneRenderer（场景渲染器抽象）**：`unbound-engine-render` 定义的渲染桥接契约，将 ECS 增量状态提交至上游 `unbound-3d` 驱动主视口、编辑器多视口与无头 Lavapipe 回归。
- **RenderStrategy（渲染策略）**：定义整帧多 Pass 渲染流程的可替换方案（默认挂载上游 `DefaultPbrStrategy`，游戏可按视口替换为自定义风格化方案）。_避免使用_：裸称 `Pipeline`
- **ShaderPipeline（着色器管线对象）**：单个 GPU Pass 对应的编译态 Graphics 或 Compute PSO。_避免使用_：与整帧方案 `RenderStrategy` 混称 `Pipeline`
- **RenderGraph（渲染图）**：唯一归属上游 `unbound-3d` 的声明式帧图系统（统一承担纯 CPU 校验与 GPU 执行），`unbound-engine-render` 不再维护平行的 `HeadlessFrameGraph`。_避免使用_：`HeadlessFrameGraph`
- **RenderLayerMask（渲染层掩码）**：实例级 64 位（`u64`）场景分组位掩码，由游戏自定义各比特语义供不同渲染 Pass 过滤绘制对象，与显卡 8 位硬件 Stencil 模板缓冲无关。_避免使用_：`RenderMask`、`StencilMask`
- **MaterialHandle（材质句柄）**：指向全局材质 SSBO 中通用 `#[repr(C)]` 载荷与 Bindless 贴图编号的 `u32` 句柄，支持 PBR 与任意自定义风格化材质平权接入。
- **Viewport3DHostController（3D 视口宿主控制器）**：上游 `unbound-3d-host` 提供的线程安全桥接句柄，维护 CPU 影子状态并支持 `DeviceLost` 后自动重放。
- **SkeletonPose & BoneSocket（骨骼姿态与命名挂点）**：`unbound-engine-animation` 产出的紧凑骨骼矩阵数组及按需暴露的命名骨骼挂点，避免将整棵骨骼树展开为海量 ECS 实体。
- **BoundsMode（包围盒剔除模式）**：`unbound-3d` 渲染对象的三态剔除契约（`ConservativeStatic` 离线保守最大 AABB、`PerJointUnion` 每骨骼局部 AABB 每帧求并集、`Disabled` 逃生舱），防止骨骼大幅位移触发误剔除。
- **AudioService（音频服务门面）**：`unbound-engine-audio` 对外暴露的统一音频门面（底层封装 `kira`，严禁泄漏底层类型），配合 `audio-output` Feature 与无头 `NullAudioBackend` 保障跨平台与 CI 确定性。
- **PendingInputQueue & InputSource（待消费输入队列与统一输入源）**：OS/`Update` 侧向 `PendingInputQueue` 只追加不覆盖、由本帧首个 `FixedUpdate` Tick 消费清零边沿，根治固定步长丢键/连跳；玩法层统一通过 `InputSource` trait 接入真机、稀疏 `.replay` 回放或 AI 脚本注入。
- **RenderTransform（视觉变换）**：`unbound-ui` 与 Flexbox 布局解耦的纯视觉平移/缩放/旋转/透明度变换，供高频 HUD 动画与 3D 挂点使用而不触发整树重排。
- **LocalePreference（语言偏好）**：`unbound-engine-ui` 定义的用户语言策略枚举（默认 `Auto` 自动跟随操作系统区域设置并同步 `unbound-i18n` 全局语种，或显式锁定为具体语种），桌面运行时支持持久化至本地偏好文件。
- **Flow Field & NavMesh（流场与导航网格）**：`unbound-engine-nav` 的双轨寻路方案——全整数 Flow Field 服务 1,000+ 大群怪共享目标追击；离线 `rerecast` 烘焙 `.navmesh` + `landmass` 运行时服务 3D 多层斜坡/楼梯/独立目标寻路。
- **SaveData DTO & PersistentId（版本化存档快照与稳定持久标识）**：与 `hecs::World` 瞬态组件和易变 `Entity` ID 解耦的显式版本化存档结构，配合固定二进制信封头（预览元数据 + 校验和）、跨平台原子落盘与 `.bak` 滚动备份防止存档损坏。

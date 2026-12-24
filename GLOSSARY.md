# unbound-engine 术语表

记录本仓库核心领域术语与不变量定义。

- **Facade Crate（聚合门面）**：`crates/unbound-engine`，统一重导出 `core`、`render`、`audio`、`ui` 四个子 crate，作为应用层唯一直接引擎依赖入口。
- **Fixed Timestep（固定时间步）**：由 `FixedTimestepClock` 按固定 `fixed_dt`（默认 `1/60s`）累加推进仿真步，并输出插值因子 `alpha`（`[0.0, 1.0]`）供渲染层平滑插值；单帧传入 `delta_seconds` 会被钳制至 `max_frame_dt` 防止螺旋追赶。
- **DeterministicRng（确定性伪随机数生成器）**：基于 XorShift64* 的无全局状态 PRNG，保证相同种子在任意平台产出完全一致的随机序列。
- **SpatialHashGrid（空间哈希网格）**：将 2D 空间坐标划分为固定边长 `cell_size` 的均匀网格，用于低开销近邻查询与圆碰撞分离计算。
- **EventBus（内存事件总线）**：`unbound-engine-core` 提供的无锁单线程帧内事件队列，支持按类型发布、读取与帧末清空。
- **SceneRenderer（场景渲染器抽象）**：`unbound-engine-render` 定义的泛型渲染特征 `SceneRenderer<S>`，将应用层自定义场景类型 `S` 转换为 `unbound_3d_core::MeshData`、相机状态与光照配置，通过 `ViewportBridge` 提交至 3D 视口。
- **Viewport3DHostController（3D 视口宿主控制器）**：上游 `unbound-3d-host` 提供的线程安全桥接句柄，维护 CPU 影子状态并支持 `DeviceLost` 后自动重放。
- **LocalePreference（语言偏好）**：`unbound-engine-ui` 定义的用户语言策略枚举（默认 `Auto` 自动跟随操作系统区域设置并同步 `unbound-i18n` 全局语种，或显式锁定为具体语种），桌面运行时支持持久化至本地偏好文件。
- **AudioBackend（音频后端抽象）**：`unbound-engine-audio` 定义的泛型事件音频后端接口 `AudioBackend<E>` 与多声部软件混音引擎 `AudioMixEngine`；无头 CI 下默认使用静默 `NullAudioBackend<E>`。

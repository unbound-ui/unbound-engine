# unbound-engine 术语表

记录本仓库核心领域术语与不变量定义。

- **Facade Crate（聚合门面）**：`crates/unbound-engine`，统一重导出 `core`、`render`、`audio`、`ui` 四个子 crate，作为应用层唯一直接引擎依赖入口。
- **Fixed Timestep（固定时间步）**：由 `FixedTimestepClock` 按固定 `fixed_dt`（默认 `1/60s`）累加推进仿真步，并输出插值因子 `alpha`（`[0.0, 1.0]`）供渲染层平滑插值；单帧传入 `delta_seconds` 会被钳制至 `max_frame_dt` 防止螺旋追赶。
- **DeterministicRng（确定性伪随机数生成器）**：基于 XorShift64* 的无全局状态 PRNG，保证相同种子在任意平台产出完全一致的刷怪、掉落与升级选项序列。
- **SpatialHashGrid（空间哈希网格）**：将 2D 竞技场坐标划分为固定边长 `cell_size` 的均匀网格，用于低开销近邻查询与圆碰撞分离计算。
- **RenderSceneSnapshot（渲染场景快照）**：由 `unbound-engine-core` 每步产出的纯 CPU 帧快照，包含相机目标、实体、投射物、粒子、地面预警圈与插值因子；渲染层仅消费此只读快照，不反向持有仿真世界。
- **HudSnapshot（HUD 快照）**：面向 UI 层的只读状态摘要，包含游戏阶段、计时、血量、等级、经验、击杀数、波次、武器/被动槽位及纯语义升级三选一候选卡（`UpgradeCard` 不携带自然语言文案，由 UI 层按当前语种翻译）。
- **LocalePreference（语言偏好）**：`unbound-engine-ui` 定义的用户语言策略枚举（默认 `Auto` 自动跟随操作系统区域设置并同步 `unbound-i18n` 全局语种，或显式锁定为 7 语种之一），桌面运行时持久化至本地偏好文件。
- **UiAction（UI 动作）**：UI 层向仿真层发送的意图枚举（如开始、重开、暂停、恢复、选择升级卡、调节音量或退出）。
- **AudioEvent（音频事件）**：仿真层产出的离散音效/提示事件，由 `unbound-engine-audio` 的 `AudioBackend` 消费；无头 CI 下默认使用静默 `NullAudioBackend`。
- **ProceduralSceneBatcher（程序化场景合批器）**：`unbound-engine-render` 内部适配层，因上游 `unbound-3d-render` 为单 `MeshData` + 多 `Submesh` 架构，负责将场景快照合并为单个 `unbound_3d_core::MeshData`。
- **Viewport3DHostController（3D 视口宿主控制器）**：上游 `unbound-3d-host` 提供的线程安全桥接句柄，维护 CPU 影子状态并支持 `DeviceLost` 后自动重放。
- **Track A / B / C（Wave 2 并行轨道）**：按 crate 边界切分的独占开发域——Track A（`core` 玩法与仿真）、Track B（`render` 3D 渲染与表现）、Track C（`ui` + `audio` 交互与音频）。

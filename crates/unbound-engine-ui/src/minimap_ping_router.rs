//! 确定性小地图战术标记（Ping）生命周期路由与屏幕边缘指示投影器。
//!
//! 本模块为 `unbound-engine-ui` 域内小地图战术标记的唯一事实源（SSOT），与 [`crate::minimap`]
//! 职责互补，在无头纯 Rust 环境下提供跨平台逐比特一致、零 Panic、完整兼容
//! `--no-default-features` 的标记路由与边缘指示计算：
//! - **速率限制与防刷屏**：基于 [`BTreeMap<PingOwnerId, u64>`] 维护发起者冷却窗口，在冷却期内
//!   显式拒绝过频请求（[`PingRouterError::CooldownActive`]）。
//! - **同源合并**：冷却通过后，若同一发起者在合并半径内存在同类型活跃标记，则就地合并更新
//!   坐标、优先级、到期时间并递增 `merge_count`，避免地图图标堆叠。
//! - **确定性容量淘汰与到期清理**：使用 [`BTreeMap<PingId, ActivePing>`] 保证顺序确定；满容量时
//!   按 `(priority, expires_at_tick, id)` 升序淘汰最低优先级或最早过期项（`PingId` 升序决胜）。
//! - **视口外边缘投影与零除防护**：将视口外标记确定性钳制到矩形边缘并输出稳定指向角与距视口
//!   中心距离；对零尺寸视口、视口中心零向量、`NaN`/`Inf` 坐标、零容量配置与 tick 回退全部安全
//!   处理，绝不 Panic。
//! - **域隔离 BLAKE3 哈希与 PIE 零残留**：使用域前缀 [`MINIMAP_PING_ROUTER_STATE_HASH_DOMAIN`]
//!   计算 [`MinimapPingRouter::state_hash`]，并完整实现 [`PieParticipant`] 快照捕获、零残留复位与
//!   退出恢复。

use std::collections::BTreeMap;
use std::fmt;

use unbound_engine_core::{Blake3Hasher, PieParticipant, Vec2, Vec3, hash_to_hex};

/// [`MinimapPingRouter::state_hash`] 使用的域隔离 BLAKE3 前缀。
pub const MINIMAP_PING_ROUTER_STATE_HASH_DOMAIN: &str = "unbound.ui.minimap_ping_router.v1";

/// [`edge_indicators_hash`] 使用的域隔离 BLAKE3 前缀。
pub const MINIMAP_PING_INDICATORS_HASH_DOMAIN: &str = "unbound.ui.minimap_ping_indicators.v1";

/// [`PieParticipant::participant_name`] 规范标识。
pub const MINIMAP_PING_ROUTER_PIE_PARTICIPANT_NAME: &str = "ui_minimap_ping_router";

/// 默认最大同时活跃标记数量。
pub const DEFAULT_MAX_ACTIVE_PINGS: usize = 16;

/// 默认标记生存时长（单位：tick）。
pub const DEFAULT_PING_LIFETIME_TICKS: u64 = 180;

/// 默认同一发起者两次标记之间的最小冷却间隔（单位：tick）。
pub const DEFAULT_PING_COOLDOWN_TICKS: u64 = 30;

/// 默认同源同类型标记合并半径（世界平面单位）。
pub const DEFAULT_PING_MERGE_RADIUS: f32 = 8.0;

/// 标记唯一标识符（单调递增，决定确定性排序与淘汰决胜）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PingId(pub u64);

impl PingId {
    /// 构造一个新的标记标识符。
    #[must_use]
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    /// 返回底层 `u64` 数值。
    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

/// 标记发起者唯一标识符（如玩家 ID、队伍成员 ID 或系统信标源 ID）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PingOwnerId(pub u64);

impl PingOwnerId {
    /// 构造一个新的发起者标识符。
    #[must_use]
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    /// 返回底层 `u64` 数值。
    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

/// 小地图战术标记语义分类。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PingKind {
    /// 常规信息提示。
    #[default]
    Info,
    /// 移动/集结点标记。
    Move,
    /// 请求支援标记。
    Assist,
    /// 战略目标/任务点标记。
    Objective,
    /// 高危/敌情警报标记。
    Danger,
    /// 扩展自定义标记类型码。
    Custom(u16),
}

impl PingKind {
    /// 返回该标记类型的默认淘汰优先级（数值越大越不易被淘汰）。
    #[must_use]
    pub const fn default_priority(self) -> u8 {
        match self {
            Self::Info => 1,
            Self::Move | Self::Custom(_) => 2,
            Self::Assist => 3,
            Self::Objective => 4,
            Self::Danger => 5,
        }
    }

    #[inline]
    const fn hash_discriminant(self) -> (u32, u32) {
        match self {
            Self::Info => (1, 0),
            Self::Move => (2, 0),
            Self::Assist => (3, 0),
            Self::Objective => (4, 0),
            Self::Danger => (5, 0),
            Self::Custom(code) => (6, code as u32),
        }
    }
}

/// 一次战术标记提交请求。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PingRequest {
    /// 世界平面坐标（如 `(x, z)`）。
    pub world_pos: Vec2,
    /// 标记语义类型。
    pub kind: PingKind,
    /// 标记发起者标识。
    pub owner: PingOwnerId,
    /// 提交请求时的当前仿真 tick。
    pub tick: u64,
    /// 可选自定义优先级（为 `None` 时使用 [`PingKind::default_priority`]）。
    pub priority_override: Option<u8>,
    /// 可选自定义生存时长（为 `None` 时使用 [`PingRouterConfig::lifetime_ticks`]）。
    pub lifetime_override: Option<u64>,
}

impl PingRequest {
    /// 构造一个基础战术标记请求。
    #[must_use]
    pub const fn new(world_pos: Vec2, kind: PingKind, owner: PingOwnerId, tick: u64) -> Self {
        Self {
            world_pos,
            kind,
            owner,
            tick,
            priority_override: None,
            lifetime_override: None,
        }
    }

    /// 使用三维世界坐标的 `(x, z)` 平面分量构造标记请求。
    #[must_use]
    pub const fn from_world_xz(
        world_pos: Vec3,
        kind: PingKind,
        owner: PingOwnerId,
        tick: u64,
    ) -> Self {
        Self::new(Vec2::new(world_pos.x, world_pos.z), kind, owner, tick)
    }

    /// 覆写该标记的淘汰优先级。
    #[must_use]
    pub const fn with_priority(mut self, priority: u8) -> Self {
        self.priority_override = Some(priority);
        self
    }

    /// 覆写该标记的生存 tick 时长。
    #[must_use]
    pub const fn with_lifetime_ticks(mut self, lifetime_ticks: u64) -> Self {
        self.lifetime_override = Some(lifetime_ticks);
        self
    }
}

/// 路由器当前维护的一条活跃战术标记。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ActivePing {
    /// 唯一标记标识。
    pub id: PingId,
    /// 发起者标识。
    pub owner: PingOwnerId,
    /// 标记语义类型。
    pub kind: PingKind,
    /// 规范化后的世界平面坐标。
    pub world_pos: Vec2,
    /// 生效淘汰优先级。
    pub priority: u8,
    /// 首次创建时的 tick。
    pub created_tick: u64,
    /// 最近一次创建或同源合并时的 tick。
    pub updated_tick: u64,
    /// 到期自动清理的 tick（`current_tick >= expires_at_tick` 时过期）。
    pub expires_at_tick: u64,
    /// 同源合并累计次数（新建时为 `1`，每次同源合并递增 `1`）。
    pub merge_count: u32,
}

/// 小地图或 HUD 视口的世界平面投影矩形。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PingViewportRect {
    /// 视口中心在世界平面上的坐标。
    pub center_world: Vec2,
    /// 视口在世界平面上的半宽与半高（`<= 0` 或非有限值视为退化零尺寸视口）。
    pub half_extents_world: Vec2,
    /// 归一化边缘内缩留白（钳制在 `[0.0, 0.99]`，`0.0` 表示紧贴 `[-1, 1]` 边缘）。
    pub edge_margin_norm: f32,
}

impl Default for PingViewportRect {
    fn default() -> Self {
        Self {
            center_world: Vec2::ZERO,
            half_extents_world: Vec2::new(100.0, 100.0),
            edge_margin_norm: 0.0,
        }
    }
}

impl PingViewportRect {
    /// 构造一个给定中心与世界半尺寸的视口矩形。
    #[must_use]
    pub const fn new(center_world: Vec2, half_extents_world: Vec2) -> Self {
        Self {
            center_world,
            half_extents_world,
            edge_margin_norm: 0.0,
        }
    }

    /// 设置归一化边缘内缩留白。
    #[must_use]
    pub const fn with_edge_margin_norm(mut self, edge_margin_norm: f32) -> Self {
        self.edge_margin_norm = edge_margin_norm;
        self
    }

    /// 返回视口是否处于零尺寸退化状态。
    #[must_use]
    pub fn is_degenerate(self) -> bool {
        sanitize_pos_f64(self.half_extents_world.x) <= 0.0
            || sanitize_pos_f64(self.half_extents_world.y) <= 0.0
    }
}

/// 单条活跃标记投影至小地图/HUD 矩形视口后的边缘指示输出。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct EdgeIndicator {
    /// 关联活跃标记 ID。
    pub ping_id: PingId,
    /// 关联发起者 ID。
    pub owner: PingOwnerId,
    /// 标记语义类型。
    pub kind: PingKind,
    /// 生效优先级。
    pub priority: u8,
    /// 归一化坐标（位于 `[-1.0, 1.0]` 内；视口外标记被确定性钳制到矩形边缘）。
    pub normalized_pos: Vec2,
    /// 从视口中心指向标记的弧度角（`atan2(dy, dx)`；位于视口中心零向量时恒为 `0.0`）。
    pub angle_rad: f32,
    /// 标记在世界平面上距视口中心的欧氏距离。
    pub distance_from_center: f32,
    /// 是否被钳制至视口边缘（`true` 表示标记处于视口边界之外）。
    pub clamped: bool,
    /// 同源合并累计次数。
    pub merge_count: u32,
    /// 距离过期剩余的 tick 数。
    pub remaining_ticks: u64,
}

impl EdgeIndicator {
    /// 检查所有浮点输出是否均为有限值。
    #[must_use]
    pub const fn is_finite(&self) -> bool {
        self.normalized_pos.x.is_finite()
            && self.normalized_pos.y.is_finite()
            && self.angle_rad.is_finite()
            && self.distance_from_center.is_finite()
    }
}

/// 小地图战术标记路由器配置。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PingRouterConfig {
    /// 允许同时存在的最大活跃标记数量。
    pub max_active_pings: usize,
    /// 默认标记生存时长（单位：tick）。
    pub lifetime_ticks: u64,
    /// 同一发起者两次标记之间的冷却间隔（单位：tick）。
    pub cooldown_ticks: u64,
    /// 同源同类型标记合并半径（世界平面单位，`0.0` 表示仅完全同点合并）。
    pub merge_radius: f32,
}

impl Default for PingRouterConfig {
    fn default() -> Self {
        Self {
            max_active_pings: DEFAULT_MAX_ACTIVE_PINGS,
            lifetime_ticks: DEFAULT_PING_LIFETIME_TICKS,
            cooldown_ticks: DEFAULT_PING_COOLDOWN_TICKS,
            merge_radius: DEFAULT_PING_MERGE_RADIUS,
        }
    }
}

impl PingRouterConfig {
    /// 严格校验配置字段合法性。
    pub fn validate(&self) -> Result<(), PingRouterError> {
        if self.max_active_pings == 0 {
            return Err(PingRouterError::ZeroCapacity);
        }
        if self.lifetime_ticks == 0 {
            return Err(PingRouterError::ZeroLifetime);
        }
        if !self.merge_radius.is_finite() || self.merge_radius < 0.0 {
            return Err(PingRouterError::InvalidMergeRadius);
        }
        Ok(())
    }

    /// 对浮点字段执行安全归一化（非法或负 `merge_radius` 归零，消除 `-0.0`），永不 Panic。
    #[must_use]
    pub fn sanitized(&self) -> Self {
        let merge_radius = if self.merge_radius.is_finite() && self.merge_radius > 0.0 {
            canonical_f32(self.merge_radius)
        } else {
            0.0
        };
        Self {
            max_active_pings: self.max_active_pings,
            lifetime_ticks: self.lifetime_ticks,
            cooldown_ticks: self.cooldown_ticks,
            merge_radius,
        }
    }
}

/// 标记路由操作的结果分类。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PingRouteOutcome {
    /// 创建了新活跃标记（若触发满容量淘汰，则附带被淘汰的标记 ID）。
    Created {
        /// 新创建的标记 ID。
        id: PingId,
        /// 满容量时被确定性淘汰的旧标记 ID（未淘汰时为 `None`）。
        evicted: Option<PingId>,
    },
    /// 命中合并半径，就地合并至同一发起者的现有同类型活跃标记。
    Merged {
        /// 被合并更新的现有标记 ID。
        id: PingId,
        /// 合并后的累计次数。
        merge_count: u32,
    },
}

/// 小地图战术标记路由器错误类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PingRouterError {
    /// 请求的世界坐标包含 `NaN` 或 `Inf`。
    InvalidWorldPosition,
    /// 配置的 `merge_radius` 为 `NaN`、`Inf` 或负值。
    InvalidMergeRadius,
    /// 配置的 `max_active_pings` 为 `0`，无法容纳新标记。
    ZeroCapacity,
    /// 标记生存时长 `lifetime_ticks` 为 `0`。
    ZeroLifetime,
    /// 输入 tick 小于路由器当前单调时钟 `current_tick`。
    TickRegression {
        /// 路由器当前已推进到的 tick。
        current_tick: u64,
        /// 请求中提供的回退 tick。
        requested_tick: u64,
    },
    /// 发起者尚处于冷却窗口内，被速率限制拒绝。
    CooldownActive {
        /// 被限流的发起者 ID。
        owner: PingOwnerId,
        /// 下一次允许提交标记的最早 tick。
        next_allowed_tick: u64,
    },
}

impl fmt::Display for PingRouterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidWorldPosition => {
                f.write_str("ping world position must contain finite coordinates")
            }
            Self::InvalidMergeRadius => {
                f.write_str("ping merge_radius must be finite and non-negative")
            }
            Self::ZeroCapacity => {
                f.write_str("ping router max_active_pings must be greater than 0")
            }
            Self::ZeroLifetime => f.write_str("ping lifetime_ticks must be greater than 0"),
            Self::TickRegression {
                current_tick,
                requested_tick,
            } => write!(
                f,
                "ping tick regression: requested {requested_tick} < current {current_tick}"
            ),
            Self::CooldownActive {
                owner,
                next_allowed_tick,
            } => write!(
                f,
                "ping owner {} is on cooldown until tick {next_allowed_tick}",
                owner.0
            ),
        }
    }
}

impl std::error::Error for PingRouterError {}

#[derive(Debug, Clone)]
struct MinimapPingRouterPieSnapshot {
    config: PingRouterConfig,
    active_pings: BTreeMap<PingId, ActivePing>,
    owner_last_ping_tick: BTreeMap<PingOwnerId, u64>,
    next_ping_id: u64,
    current_tick: u64,
}

/// 确定性小地图战术标记生命周期与屏幕边缘指示路由器。
#[derive(Debug, Clone)]
pub struct MinimapPingRouter {
    config: PingRouterConfig,
    active_pings: BTreeMap<PingId, ActivePing>,
    owner_last_ping_tick: BTreeMap<PingOwnerId, u64>,
    next_ping_id: u64,
    current_tick: u64,
    pie_snapshot: Option<MinimapPingRouterPieSnapshot>,
}

impl Default for MinimapPingRouter {
    fn default() -> Self {
        Self::new(PingRouterConfig::default())
    }
}

impl MinimapPingRouter {
    /// 构造路由器（自动对非法浮点配置做安全归一化，永不 Panic）。
    #[must_use]
    pub fn new(config: PingRouterConfig) -> Self {
        Self {
            config: config.sanitized(),
            active_pings: BTreeMap::new(),
            owner_last_ping_tick: BTreeMap::new(),
            next_ping_id: 1,
            current_tick: 0,
            pie_snapshot: None,
        }
    }

    /// 严格校验配置后构造路由器。
    pub fn try_new(config: PingRouterConfig) -> Result<Self, PingRouterError> {
        config.validate()?;
        Ok(Self::new(config))
    }

    /// 返回当前生效的规范化配置。
    #[must_use]
    pub const fn config(&self) -> PingRouterConfig {
        self.config
    }

    /// 更新配置（自动归一化；若新容量小于当前活跃数，按确定性淘汰规则裁减至新容量）。
    pub fn set_config(&mut self, config: PingRouterConfig) {
        self.config = config.sanitized();
        self.enforce_capacity_limit();
    }

    /// 严格校验并更新配置。
    pub fn try_set_config(&mut self, config: PingRouterConfig) -> Result<(), PingRouterError> {
        config.validate()?;
        self.set_config(config);
        Ok(())
    }

    /// 返回路由器当前已推进到的单调 tick。
    #[must_use]
    pub const fn current_tick(&self) -> u64 {
        self.current_tick
    }

    /// 返回下一个待分配的标记 ID 计数器值。
    #[must_use]
    pub const fn next_ping_id(&self) -> u64 {
        self.next_ping_id
    }

    /// 返回当前活跃标记数量。
    #[must_use]
    pub fn active_count(&self) -> usize {
        self.active_pings.len()
    }

    /// 返回当前是否无任何活跃标记。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.active_pings.is_empty()
    }

    /// 按 [`PingId`] 查询活跃标记。
    #[must_use]
    pub fn get(&self, id: PingId) -> Option<&ActivePing> {
        self.active_pings.get(&id)
    }

    /// 返回按 [`PingId`] 升序排列的活跃标记迭代器。
    pub fn active_pings(&self) -> impl Iterator<Item = &ActivePing> {
        self.active_pings.values()
    }

    /// 查询发起者最近一次成功提交标记的 tick。
    #[must_use]
    pub fn owner_last_ping_tick(&self, owner: PingOwnerId) -> Option<u64> {
        self.owner_last_ping_tick.get(&owner).copied()
    }

    /// 查询发起者在指定 `tick` 时刻距离冷却结束还需等待的 tick 数（`0` 表示已可提交）。
    #[must_use]
    pub fn owner_cooldown_remaining(&self, owner: PingOwnerId, tick: u64) -> u64 {
        let Some(&last_tick) = self.owner_last_ping_tick.get(&owner) else {
            return 0;
        };
        let next_allowed = last_tick.saturating_add(self.config.cooldown_ticks);
        next_allowed.saturating_sub(tick)
    }

    /// 手动移除一条指定 ID 的活跃标记。
    pub fn remove_ping(&mut self, id: PingId) -> Option<ActivePing> {
        self.active_pings.remove(&id)
    }

    /// 推进单调时钟至 `tick` 并清理所有到期标记（`expires_at_tick <= tick`）。
    ///
    /// 若 `tick < self.current_tick`，返回 [`PingRouterError::TickRegression`] 且不修改任何状态。
    pub fn advance_to(&mut self, tick: u64) -> Result<usize, PingRouterError> {
        if tick < self.current_tick {
            return Err(PingRouterError::TickRegression {
                current_tick: self.current_tick,
                requested_tick: tick,
            });
        }
        self.current_tick = tick;
        Ok(self.prune_expired(tick))
    }

    /// 提交一条战术标记请求。
    ///
    /// 执行顺序：
    /// 1. 校验世界坐标有限性（拒绝 `NaN`/`Inf`）与 tick 单调性（拒绝回退）；
    /// 2. 推进内部时钟并清理已到期标记；
    /// 3. 校验生存时长非零与发起者冷却窗口；
    /// 4. 优先尝试同源同类型半径内合并（`PingId` 升序决胜）；
    /// 5. 若未合并则检查容量并按 `(priority, expires_at_tick, id)` 升序淘汰，创建新标记。
    pub fn submit(&mut self, request: PingRequest) -> Result<PingRouteOutcome, PingRouterError> {
        if !request.world_pos.x.is_finite() || !request.world_pos.y.is_finite() {
            return Err(PingRouterError::InvalidWorldPosition);
        }
        if request.tick < self.current_tick {
            return Err(PingRouterError::TickRegression {
                current_tick: self.current_tick,
                requested_tick: request.tick,
            });
        }

        // 先推进时钟并清理过期标记，避免过期项占用容量或参与同源合并。
        self.current_tick = request.tick;
        let _ = self.prune_expired(request.tick);

        let lifetime = request
            .lifetime_override
            .unwrap_or(self.config.lifetime_ticks);
        if lifetime == 0 {
            return Err(PingRouterError::ZeroLifetime);
        }

        if let Some(&last_tick) = self.owner_last_ping_tick.get(&request.owner) {
            let next_allowed_tick = last_tick.saturating_add(self.config.cooldown_ticks);
            if request.tick < next_allowed_tick {
                return Err(PingRouterError::CooldownActive {
                    owner: request.owner,
                    next_allowed_tick,
                });
            }
        }

        let clean_pos = Vec2::new(
            canonical_f32(request.world_pos.x),
            canonical_f32(request.world_pos.y),
        );
        let priority = request
            .priority_override
            .unwrap_or_else(|| request.kind.default_priority());
        let expires_at_tick = request.tick.saturating_add(lifetime);

        // 同源同类型合并检索：距离最近优先，同距按 PingId 升序决胜。
        if let Some(merge_target_id) =
            self.find_merge_target(request.owner, request.kind, clean_pos)
            && let Some(existing) = self.active_pings.get_mut(&merge_target_id)
        {
            existing.world_pos = clean_pos;
            existing.priority = existing.priority.max(priority);
            existing.updated_tick = request.tick;
            existing.expires_at_tick = expires_at_tick;
            existing.merge_count = existing.merge_count.saturating_add(1);
            let merge_count = existing.merge_count;
            self.owner_last_ping_tick
                .insert(request.owner, request.tick);
            return Ok(PingRouteOutcome::Merged {
                id: merge_target_id,
                merge_count,
            });
        }

        if self.config.max_active_pings == 0 {
            return Err(PingRouterError::ZeroCapacity);
        }

        let evicted = if self.active_pings.len() >= self.config.max_active_pings {
            let victim = self.select_eviction_victim();
            if let Some(victim_id) = victim {
                let _ = self.active_pings.remove(&victim_id);
            }
            victim
        } else {
            None
        };

        let id = PingId(self.next_ping_id);
        self.next_ping_id = self.next_ping_id.saturating_add(1);

        let active = ActivePing {
            id,
            owner: request.owner,
            kind: request.kind,
            world_pos: clean_pos,
            priority,
            created_tick: request.tick,
            updated_tick: request.tick,
            expires_at_tick,
            merge_count: 1,
        };
        self.active_pings.insert(id, active);
        self.owner_last_ping_tick
            .insert(request.owner, request.tick);

        Ok(PingRouteOutcome::Created { id, evicted })
    }

    /// 将当前所有活跃标记确定性投影至矩形视口/边缘指示列表（按 [`PingId`] 升序）。
    #[must_use]
    pub fn project_indicators(&self, viewport: PingViewportRect) -> Vec<EdgeIndicator> {
        let mut out = Vec::with_capacity(self.active_pings.len());
        self.project_indicators_into(viewport, &mut out);
        out
    }

    /// 将当前所有活跃标记投影写入复用缓冲 `out`（适合热路径零额外分配）。
    pub fn project_indicators_into(
        &self,
        viewport: PingViewportRect,
        out: &mut Vec<EdgeIndicator>,
    ) {
        out.clear();
        if self.active_pings.is_empty() {
            return;
        }
        out.reserve(self.active_pings.len());
        for ping in self.active_pings.values() {
            out.push(project_ping_to_viewport(ping, viewport, self.current_tick));
        }
    }

    /// 计算域隔离 BLAKE3 状态哈希（域前缀 [`MINIMAP_PING_ROUTER_STATE_HASH_DOMAIN`]）。
    ///
    /// 覆盖规范化配置、单调时钟、`next_ping_id`、所有活跃标记与所有发起者冷却记录；
    /// 忽略 `pie_snapshot` 内部元数据。
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_str(MINIMAP_PING_ROUTER_STATE_HASH_DOMAIN);

        // 规范化配置
        hasher.write_u64(self.config.max_active_pings as u64);
        hasher.write_u64(self.config.lifetime_ticks);
        hasher.write_u64(self.config.cooldown_ticks);
        hasher.write_u32(canonical_f32(self.config.merge_radius).to_bits());

        // 时钟与 ID 计数器
        hasher.write_u64(self.current_tick);
        hasher.write_u64(self.next_ping_id);

        // 活跃标记（BTreeMap 保证按 PingId 升序）
        hasher.write_u64(self.active_pings.len() as u64);
        for ping in self.active_pings.values() {
            hasher.write_u64(ping.id.0);
            hasher.write_u64(ping.owner.0);
            let (kind_tag, kind_extra) = ping.kind.hash_discriminant();
            hasher.write_u32(kind_tag);
            hasher.write_u32(kind_extra);
            hasher.write_u32(canonical_f32(ping.world_pos.x).to_bits());
            hasher.write_u32(canonical_f32(ping.world_pos.y).to_bits());
            hasher.write_u32(u32::from(ping.priority));
            hasher.write_u64(ping.created_tick);
            hasher.write_u64(ping.updated_tick);
            hasher.write_u64(ping.expires_at_tick);
            hasher.write_u32(ping.merge_count);
        }

        // 发起者冷却记录（BTreeMap 保证按 PingOwnerId 升序）
        hasher.write_u64(self.owner_last_ping_tick.len() as u64);
        for (&owner, &last_tick) in &self.owner_last_ping_tick {
            hasher.write_u64(owner.0);
            hasher.write_u64(last_tick);
        }

        hasher.finalize()
    }

    /// 返回十六进制编码的 [`Self::state_hash`]。
    #[must_use]
    pub fn state_hash_hex(&self) -> String {
        hash_to_hex(&self.state_hash())
    }

    /// 清空全部运行时状态（保留当前配置与 PIE 快照槽位）。
    pub fn clear_runtime_state(&mut self) {
        self.active_pings.clear();
        self.owner_last_ping_tick.clear();
        self.next_ping_id = 1;
        self.current_tick = 0;
    }

    fn prune_expired(&mut self, tick: u64) -> usize {
        let before = self.active_pings.len();
        self.active_pings
            .retain(|_, ping| ping.expires_at_tick > tick);
        before.saturating_sub(self.active_pings.len())
    }

    fn enforce_capacity_limit(&mut self) {
        while self.active_pings.len() > self.config.max_active_pings {
            if let Some(victim_id) = self.select_eviction_victim() {
                let _ = self.active_pings.remove(&victim_id);
            } else {
                break;
            }
        }
    }

    fn select_eviction_victim(&self) -> Option<PingId> {
        self.active_pings
            .values()
            .min_by_key(|ping| (ping.priority, ping.expires_at_tick, ping.id))
            .map(|ping| ping.id)
    }

    fn find_merge_target(
        &self,
        owner: PingOwnerId,
        kind: PingKind,
        world_pos: Vec2,
    ) -> Option<PingId> {
        let merge_radius = f64::from(self.config.merge_radius);
        let mut best: Option<(f64, PingId)> = None;
        for ping in self.active_pings.values() {
            if ping.owner != owner || ping.kind != kind {
                continue;
            }
            let dx = f64::from(world_pos.x) - f64::from(ping.world_pos.x);
            let dy = f64::from(world_pos.y) - f64::from(ping.world_pos.y);
            let dist = dx.hypot(dy);
            if !dist.is_finite() || dist > merge_radius {
                continue;
            }
            match best {
                None => best = Some((dist, ping.id)),
                Some((best_dist, best_id)) => {
                    if dist < best_dist || (dist == best_dist && ping.id < best_id) {
                        best = Some((dist, ping.id));
                    }
                }
            }
        }
        best.map(|(_, id)| id)
    }
}

impl PieParticipant for MinimapPingRouter {
    fn participant_name(&self) -> &'static str {
        MINIMAP_PING_ROUTER_PIE_PARTICIPANT_NAME
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(MinimapPingRouterPieSnapshot {
            config: self.config,
            active_pings: self.active_pings.clone(),
            owner_last_ping_tick: self.owner_last_ping_tick.clone(),
            next_ping_id: self.next_ping_id,
            current_tick: self.current_tick,
        });
    }

    fn reset_pie_state(&mut self) {
        self.clear_runtime_state();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.config = snapshot.config;
            self.active_pings = snapshot.active_pings;
            self.owner_last_ping_tick = snapshot.owner_last_ping_tick;
            self.next_ping_id = snapshot.next_ping_id;
            self.current_tick = snapshot.current_tick;
        } else {
            self.clear_runtime_state();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        MinimapPingRouter::state_hash(self)
    }
}

/// 将单条 [`ActivePing`] 确定性投影至矩形视口，计算归一化边缘坐标、指向角与距中心距离。
#[must_use]
pub fn project_ping_to_viewport(
    ping: &ActivePing,
    viewport: PingViewportRect,
    current_tick: u64,
) -> EdgeIndicator {
    let center_x = sanitize_f64(viewport.center_world.x);
    let center_y = sanitize_f64(viewport.center_world.y);
    let ping_x = sanitize_f64(ping.world_pos.x);
    let ping_y = sanitize_f64(ping.world_pos.y);

    let dx = ping_x - center_x;
    let dy = ping_y - center_y;

    let raw_dist = dx.hypot(dy);
    let distance_from_center = if raw_dist.is_finite() {
        canonical_f32(raw_dist.min(f64::from(f32::MAX)) as f32)
    } else {
        f32::MAX
    };

    let has_direction = dx.abs() > 1e-12 || dy.abs() > 1e-12;
    let angle_f64 = if has_direction { dy.atan2(dx) } else { 0.0 };
    let angle_rad = canonical_f32(if angle_f64.is_finite() {
        angle_f64 as f32
    } else {
        0.0
    });

    let margin = sanitize_margin_f64(viewport.edge_margin_norm);
    let bound = (1.0 - margin).clamp(0.0, 1.0);

    let hx = sanitize_pos_f64(viewport.half_extents_world.x);
    let hy = sanitize_pos_f64(viewport.half_extents_world.y);

    let (clamped, norm_x, norm_y) = if !has_direction {
        (false, 0.0, 0.0)
    } else if hx <= 0.0 || hy <= 0.0 {
        let (ex, ey) = project_direction_to_rect_edge(dx, dy, angle_f64, bound);
        (true, ex, ey)
    } else {
        let nx = dx / hx;
        let ny = dy / hy;
        if !nx.is_finite() || !ny.is_finite() {
            let (ex, ey) = project_direction_to_rect_edge(dx, dy, angle_f64, bound);
            (true, ex, ey)
        } else {
            let max_axis = nx.abs().max(ny.abs());
            if bound <= 0.0 {
                (max_axis > 1e-12, 0.0, 0.0)
            } else if max_axis > bound {
                let scale = bound / max_axis;
                (true, nx * scale, ny * scale)
            } else {
                (false, nx, ny)
            }
        }
    };

    let normalized_pos = Vec2::new(
        canonical_f32(sanitize_f32(norm_x as f32)),
        canonical_f32(sanitize_f32(norm_y as f32)),
    );

    EdgeIndicator {
        ping_id: ping.id,
        owner: ping.owner,
        kind: ping.kind,
        priority: ping.priority,
        normalized_pos,
        angle_rad,
        distance_from_center,
        clamped,
        merge_count: ping.merge_count,
        remaining_ticks: ping.expires_at_tick.saturating_sub(current_tick),
    }
}

/// 计算边缘指示投影列表的域隔离 BLAKE3 哈希。
#[must_use]
pub fn edge_indicators_hash(indicators: &[EdgeIndicator]) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_str(MINIMAP_PING_INDICATORS_HASH_DOMAIN);
    hasher.write_u64(indicators.len() as u64);
    for ind in indicators {
        hasher.write_u64(ind.ping_id.0);
        hasher.write_u64(ind.owner.0);
        let (kind_tag, kind_extra) = ind.kind.hash_discriminant();
        hasher.write_u32(kind_tag);
        hasher.write_u32(kind_extra);
        hasher.write_u32(u32::from(ind.priority));
        hasher.write_u32(canonical_f32(ind.normalized_pos.x).to_bits());
        hasher.write_u32(canonical_f32(ind.normalized_pos.y).to_bits());
        hasher.write_u32(canonical_f32(ind.angle_rad).to_bits());
        hasher.write_u32(canonical_f32(ind.distance_from_center).to_bits());
        hasher.write_bool(ind.clamped);
        hasher.write_u32(ind.merge_count);
        hasher.write_u64(ind.remaining_ticks);
    }
    hasher.finalize()
}

/// 返回十六进制编码的 [`edge_indicators_hash`]。
#[must_use]
pub fn edge_indicators_hash_hex(indicators: &[EdgeIndicator]) -> String {
    hash_to_hex(&edge_indicators_hash(indicators))
}

#[inline]
fn project_direction_to_rect_edge(dx: f64, dy: f64, angle_f64: f64, bound: f64) -> (f64, f64) {
    if bound <= 0.0 {
        return (0.0, 0.0);
    }
    let max_axis = dx.abs().max(dy.abs());
    if max_axis.is_finite() && max_axis > 1e-12 {
        return ((dx / max_axis) * bound, (dy / max_axis) * bound);
    }
    let (sin_a, cos_a) = angle_f64.sin_cos();
    let trig_max = cos_a.abs().max(sin_a.abs());
    if trig_max.is_finite() && trig_max > 1e-12 {
        ((cos_a / trig_max) * bound, (sin_a / trig_max) * bound)
    } else {
        (bound, 0.0)
    }
}

#[inline]
fn canonical_f32(v: f32) -> f32 {
    if v == 0.0 { 0.0 } else { v }
}

#[inline]
fn sanitize_f32(v: f32) -> f32 {
    if v.is_finite() { v } else { 0.0 }
}

#[inline]
fn sanitize_f64(v: f32) -> f64 {
    if v.is_finite() { f64::from(v) } else { 0.0 }
}

#[inline]
fn sanitize_pos_f64(v: f32) -> f64 {
    if v.is_finite() && v > 0.0 {
        f64::from(v)
    } else {
        0.0
    }
}

#[inline]
fn sanitize_margin_f64(v: f32) -> f64 {
    if v.is_finite() {
        f64::from(v).clamp(0.0, 0.99)
    } else {
        0.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_helpers_eliminate_negative_zero_and_non_finite() {
        assert_eq!(canonical_f32(-0.0).to_bits(), 0.0f32.to_bits());
        assert_eq!(sanitize_f32(f32::NAN), 0.0);
        assert_eq!(sanitize_f32(f32::INFINITY), 0.0);
        assert_eq!(sanitize_pos_f64(-5.0), 0.0);
        assert_eq!(sanitize_margin_f64(2.5), 0.99);
        assert_eq!(sanitize_margin_f64(f32::NAN), 0.0);
    }

    #[test]
    fn config_validation_rejects_invalid_values() {
        assert_eq!(
            PingRouterConfig {
                max_active_pings: 0,
                ..PingRouterConfig::default()
            }
            .validate(),
            Err(PingRouterError::ZeroCapacity)
        );
        assert_eq!(
            PingRouterConfig {
                lifetime_ticks: 0,
                ..PingRouterConfig::default()
            }
            .validate(),
            Err(PingRouterError::ZeroLifetime)
        );
        assert_eq!(
            PingRouterConfig {
                merge_radius: -1.0,
                ..PingRouterConfig::default()
            }
            .validate(),
            Err(PingRouterError::InvalidMergeRadius)
        );
        assert_eq!(
            PingRouterConfig {
                merge_radius: f32::NAN,
                ..PingRouterConfig::default()
            }
            .validate(),
            Err(PingRouterError::InvalidMergeRadius)
        );
    }
}

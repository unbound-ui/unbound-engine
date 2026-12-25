//! 确定性战斗飘字 / 伤害数字池队列。
//!
//! 本模块严格使用 `BTreeMap` 保持确定性遍历顺序（零 `HashMap` / `HashSet` / 系统时钟），
//! 实现固定容量上限背压、确定性同帧合批、近邻偏移避让、双时钟生命周期衰减推进、
//! 标准 `BLAKE3` 状态哈希与 [`PieParticipant`] 零残留快照回滚。

use core::cmp::Reverse;
use std::collections::BTreeMap;

use unbound_engine_core::{Blake3Hasher, PieParticipant, Vec2, hash_to_hex};

use crate::hud::{HudAnimClockKind, HudTimeDelta};

/// 默认战斗飘字池容量上限。
pub const DEFAULT_FLOATING_TEXT_CAPACITY: usize = 256;

/// 默认飘字生命周期（秒），用于清洗非法非正/非有限输入。
pub const DEFAULT_FLOATING_TEXT_LIFETIME_SECS: f32 = 0.8;

/// 容量达到上限时的确定性背压策略。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum FloatingTextBackpressurePolicy {
    /// 淘汰剩余生命周期最短的活跃飘字（平手按最旧 `id` 升序稳定决胜）。
    #[default]
    EvictOldest,
    /// 直接丢弃新入队的飘字请求，并累加丢弃遥测计数。
    DropNewest,
    /// 仅当新请求优先级高于（或同优先级且剩余寿命更短）最低优先级活跃项时执行淘汰，否则丢弃新请求。
    DropLowestPriority,
}

impl FloatingTextBackpressurePolicy {
    #[must_use]
    const fn hash_tag(self) -> u32 {
        match self {
            Self::EvictOldest => 1,
            Self::DropNewest => 2,
            Self::DropLowestPriority => 3,
        }
    }
}

/// 战斗飘字/伤害数字语义类别。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FloatingTextKind {
    /// 普通伤害数字。
    #[default]
    Damage,
    /// 暴击伤害数字。
    Critical,
    /// 治疗/恢复数字。
    Heal,
    /// 状态/减益提示。
    Status,
    /// 自定义业务类别编码。
    Custom(u16),
}

impl FloatingTextKind {
    #[must_use]
    const fn sort_key(self) -> (u8, u16) {
        match self {
            Self::Damage => (1, 0),
            Self::Critical => (2, 0),
            Self::Heal => (3, 0),
            Self::Status => (4, 0),
            Self::Custom(code) => (5, code),
        }
    }

    #[must_use]
    fn initial_pop_scale(self) -> f32 {
        match self {
            Self::Critical => 1.35,
            Self::Damage | Self::Heal | Self::Status | Self::Custom(_) => 1.12,
        }
    }

    #[must_use]
    fn format_amount(self, amount: i64) -> String {
        match self {
            Self::Damage => format!("-{}", amount.unsigned_abs()),
            Self::Critical => format!("CRIT -{}", amount.unsigned_abs()),
            Self::Heal => format!("+{}", amount.unsigned_abs()),
            Self::Status => {
                if amount == 0 {
                    String::from("STATUS")
                } else {
                    format!("{amount}")
                }
            }
            Self::Custom(code) => format!("#{code}:{amount}"),
        }
    }
}

/// 确定性战斗飘字池队列配置。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FloatingTextQueueConfig {
    /// 活跃飘字槽位容量上限。
    pub capacity: usize,
    /// 容量满载时的背压淘汰/丢弃策略。
    pub backpressure: FloatingTextBackpressurePolicy,
    /// 是否启用同帧同 `(source_key, kind)` 近邻合批累加。
    pub merge_same_frame: bool,
    /// 同帧合批的最大空间距离（逻辑像素）。
    pub merge_radius: f32,
    /// 同帧偏移避让的步进向量（逻辑像素）。
    pub avoidance_step: Vec2,
    /// 触发近邻偏移避让的距离阈值（逻辑像素）。
    pub avoidance_radius: f32,
    /// 单个飘字的最大确定性偏移避让环数。
    pub max_avoidance_rings: u32,
    /// 生命周期推进时施加的逻辑像素加速度（例如轻重力下落）。
    pub gravity: Vec2,
    /// 开始线性淡出的生命周期进度起点（`[0.0, 1.0]`）。
    pub fade_out_start_ratio: f32,
    /// 非法生命周期输入的回退默认值（秒）。
    pub default_lifetime_secs: f32,
}

impl Default for FloatingTextQueueConfig {
    fn default() -> Self {
        Self {
            capacity: DEFAULT_FLOATING_TEXT_CAPACITY,
            backpressure: FloatingTextBackpressurePolicy::EvictOldest,
            merge_same_frame: true,
            merge_radius: 24.0,
            avoidance_step: Vec2::new(14.0, -22.0),
            avoidance_radius: 18.0,
            max_avoidance_rings: 8,
            gravity: Vec2::new(0.0, 20.0),
            fade_out_start_ratio: 0.5,
            default_lifetime_secs: DEFAULT_FLOATING_TEXT_LIFETIME_SECS,
        }
    }
}

impl FloatingTextQueueConfig {
    /// 构造指定容量的默认配置。
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            capacity,
            ..Self::default()
        }
    }

    #[must_use]
    fn sanitized(self) -> Self {
        let default_life = if self.default_lifetime_secs.is_finite()
            && self.default_lifetime_secs > 1e-4
        {
            self.default_lifetime_secs
        } else {
            DEFAULT_FLOATING_TEXT_LIFETIME_SECS
        };
        let fade_start = if self.fade_out_start_ratio.is_finite() {
            self.fade_out_start_ratio.clamp(0.0, 1.0)
        } else {
            0.5
        };
        Self {
            capacity: self.capacity,
            backpressure: self.backpressure,
            merge_same_frame: self.merge_same_frame,
            merge_radius: sanitize_non_neg(self.merge_radius),
            avoidance_step: sanitize_vec2(self.avoidance_step),
            avoidance_radius: sanitize_non_neg(self.avoidance_radius),
            max_avoidance_rings: self.max_avoidance_rings,
            gravity: sanitize_vec2(self.gravity),
            fade_out_start_ratio: clean_zero(fade_start),
            default_lifetime_secs: clean_zero(default_life),
        }
    }
}

/// 单条战斗飘字入队请求。
#[derive(Debug, Clone, PartialEq)]
pub struct FloatingTextSpawnRequest {
    /// 来源/目标实体稳定键（同帧合批分组依据）。
    pub source_key: u64,
    /// 飘字语义类别。
    pub kind: FloatingTextKind,
    /// 整型数值载荷（同帧合批采用 `saturating_add`，杜绝浮点累加漂移）。
    pub amount: i64,
    /// 自定义展示文本；若为空则在提交时依据 `kind` 与 `amount` 自动格式化。
    pub label: String,
    /// 初始逻辑屏幕位置。
    pub origin: Vec2,
    /// 初始漂移速度（逻辑像素/秒）。
    pub velocity: Vec2,
    /// 生命周期时长（秒）。
    pub lifetime_secs: f32,
    /// 展示与背压优先级（数值越大越优先保留与占据原位）。
    pub priority: i32,
    /// 驱动时钟通道（`Scaled` 或 `Unscaled`）。
    pub clock: HudAnimClockKind,
    /// 是否允许与同帧同 `(source_key, kind)` 的近邻请求合批。
    pub allow_merge: bool,
}

impl FloatingTextSpawnRequest {
    /// 构造一条战斗伤害/治疗数字飘字请求。
    #[must_use]
    pub fn numeric(source_key: u64, kind: FloatingTextKind, amount: i64, origin: Vec2) -> Self {
        Self {
            source_key,
            kind,
            amount,
            label: String::new(),
            origin,
            velocity: Vec2::new(0.0, -48.0),
            lifetime_secs: DEFAULT_FLOATING_TEXT_LIFETIME_SECS,
            priority: match kind {
                FloatingTextKind::Critical => 10,
                FloatingTextKind::Damage | FloatingTextKind::Heal => 0,
                FloatingTextKind::Status | FloatingTextKind::Custom(_) => -1,
            },
            clock: HudAnimClockKind::Scaled,
            allow_merge: true,
        }
    }

    /// 设置自定义文本标签。
    #[must_use]
    pub fn with_label(mut self, label: impl Into<String>) -> Self {
        self.label = label.into();
        self
    }

    /// 设置初始漂移速度。
    #[must_use]
    pub const fn with_velocity(mut self, velocity: Vec2) -> Self {
        self.velocity = velocity;
        self
    }

    /// 设置生命周期（秒）。
    #[must_use]
    pub const fn with_lifetime(mut self, lifetime_secs: f32) -> Self {
        self.lifetime_secs = lifetime_secs;
        self
    }

    /// 设置背压与避让优先级。
    #[must_use]
    pub const fn with_priority(mut self, priority: i32) -> Self {
        self.priority = priority;
        self
    }

    /// 设置驱动时钟通道。
    #[must_use]
    pub const fn with_clock(mut self, clock: HudAnimClockKind) -> Self {
        self.clock = clock;
        self
    }

    /// 设置是否允许同帧合批。
    #[must_use]
    pub const fn with_allow_merge(mut self, allow_merge: bool) -> Self {
        self.allow_merge = allow_merge;
        self
    }
}

/// 活跃中的确定性战斗飘字实例。
#[derive(Debug, Clone, PartialEq)]
pub struct FloatingTextInstance {
    /// 严格单调递增的确定性实例 ID。
    pub id: u64,
    /// 来源/目标实体稳定键。
    pub source_key: u64,
    /// 飘字语义类别。
    pub kind: FloatingTextKind,
    /// 合批后的最终整型数值。
    pub amount: i64,
    /// 同帧合批次数（未合批为 `1`）。
    pub merge_count: u32,
    /// 最终渲染文本。
    pub label: String,
    /// 经避让求解后的初始位置。
    pub origin: Vec2,
    /// 当前逻辑屏幕位置。
    pub position: Vec2,
    /// 当前速度（受加速度推进）。
    pub velocity: Vec2,
    /// 已存活时长（秒）。
    pub elapsed_secs: f32,
    /// 总生命周期（秒）。
    pub lifetime_secs: f32,
    /// 当前不透明度（`[0.0, 1.0]`）。
    pub opacity: f32,
    /// 当前视觉缩放系数。
    pub scale: f32,
    /// 优先级。
    pub priority: i32,
    /// 驱动时钟通道。
    pub clock: HudAnimClockKind,
    /// 本飘字在提交时是否触发了同帧偏移避让。
    pub displaced: bool,
}

impl FloatingTextInstance {
    /// 返回剩余存活时长（秒，非负）。
    #[must_use]
    pub fn remaining_secs(&self) -> f32 {
        clean_zero((self.lifetime_secs - self.elapsed_secs).max(0.0))
    }

    /// 全部浮点字段是否严格有限。
    #[must_use]
    pub const fn is_finite(&self) -> bool {
        self.origin.x.is_finite()
            && self.origin.y.is_finite()
            && self.position.x.is_finite()
            && self.position.y.is_finite()
            && self.velocity.x.is_finite()
            && self.velocity.y.is_finite()
            && self.elapsed_secs.is_finite()
            && self.lifetime_secs.is_finite()
            && self.opacity.is_finite()
            && self.scale.is_finite()
    }
}

/// 战斗飘字队列累计遥测统计。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FloatingTextQueueTelemetry {
    /// 累计入队请求数。
    pub total_enqueued: u64,
    /// 累计同帧合批吸收的请求数。
    pub total_merged: u64,
    /// 累计成功激活的飘字实例数。
    pub total_spawned: u64,
    /// 累计因容量背压被淘汰的活跃实例数。
    pub total_evicted: u64,
    /// 累计因容量背压被直接丢弃的新请求数。
    pub total_dropped: u64,
    /// 累计自然生命周期到期回收的实例数。
    pub total_expired: u64,
    /// 历史同时活跃实例峰值。
    pub peak_active: usize,
}

/// 单帧 `flush_frame` 提交报告。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FloatingTextFlushReport {
    /// 本帧同帧合批吸收的请求数。
    pub merged_count: usize,
    /// 本帧新激活的飘字实例数。
    pub spawned_count: usize,
    /// 本帧因背压淘汰的活跃实例数。
    pub evicted_count: usize,
    /// 本帧因背压丢弃的请求数。
    pub dropped_count: usize,
    /// 提交完成后的当前活跃实例总数。
    pub active_count: usize,
}

#[derive(Debug, Clone)]
struct FloatingTextQueuePieSnapshot {
    config: FloatingTextQueueConfig,
    pending: Vec<FloatingTextSpawnRequest>,
    active: BTreeMap<u64, FloatingTextInstance>,
    next_id: u64,
    frame_index: u64,
    telemetry: FloatingTextQueueTelemetry,
}

/// 确定性战斗飘字 / 伤害数字池队列。
///
/// 实现 [`PieParticipant`] 契约：进入 PIE 前捕获完整编辑态快照，退出 PIE（含 panic 回滚）时
/// 彻底清空瞬态待提交/活跃队列并逐比特还原编辑态状态与 `BLAKE3` 哈希。
#[derive(Debug, Clone)]
pub struct FloatingTextQueue {
    config: FloatingTextQueueConfig,
    pending: Vec<FloatingTextSpawnRequest>,
    active: BTreeMap<u64, FloatingTextInstance>,
    next_id: u64,
    frame_index: u64,
    telemetry: FloatingTextQueueTelemetry,
    pie_snapshot: Option<FloatingTextQueuePieSnapshot>,
}

impl Default for FloatingTextQueue {
    fn default() -> Self {
        Self::new(FloatingTextQueueConfig::default())
    }
}

impl FloatingTextQueue {
    /// 使用给定配置构造 [`FloatingTextQueue`]。
    #[must_use]
    pub fn new(config: FloatingTextQueueConfig) -> Self {
        Self {
            config: config.sanitized(),
            pending: Vec::new(),
            active: BTreeMap::new(),
            next_id: 1,
            frame_index: 0,
            telemetry: FloatingTextQueueTelemetry::default(),
            pie_snapshot: None,
        }
    }

    /// 使用默认策略与指定容量上限构造 [`FloatingTextQueue`]。
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self::new(FloatingTextQueueConfig::with_capacity(capacity))
    }

    /// 返回当前清洗后的队列配置。
    #[must_use]
    pub const fn config(&self) -> FloatingTextQueueConfig {
        self.config
    }

    /// 返回容量上限。
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.config.capacity
    }

    /// 返回当前活跃飘字数量。
    #[must_use]
    pub fn active_count(&self) -> usize {
        self.active.len()
    }

    /// 返回当前帧待提交的队列长度。
    #[must_use]
    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    /// 活跃与待提交队列是否均为空。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.active.is_empty() && self.pending.is_empty()
    }

    /// 返回累计遥测统计。
    #[must_use]
    pub const fn telemetry(&self) -> FloatingTextQueueTelemetry {
        self.telemetry
    }

    /// 返回已提交帧序号。
    #[must_use]
    pub const fn frame_index(&self) -> u64 {
        self.frame_index
    }

    /// 将一条飘字请求经非有限输入清洗后压入当前帧待提交队列。
    pub fn enqueue(&mut self, mut request: FloatingTextSpawnRequest) {
        request.origin = sanitize_vec2(request.origin);
        request.velocity = sanitize_vec2(request.velocity);
        request.lifetime_secs = if request.lifetime_secs.is_finite() && request.lifetime_secs > 1e-4
        {
            clean_zero(request.lifetime_secs)
        } else {
            self.config.default_lifetime_secs
        };
        self.pending.push(request);
        self.telemetry.total_enqueued = self.telemetry.total_enqueued.saturating_add(1);
    }

    /// 清空待提交与活跃飘字并重置计数器（不破坏已捕获的 PIE 快照）。
    pub fn clear(&mut self) {
        self.pending.clear();
        self.active.clear();
        self.next_id = 1;
        self.frame_index = 0;
        self.telemetry = FloatingTextQueueTelemetry::default();
    }

    /// 执行当前帧的确定性同帧合批、容量上限背压与近邻偏移避让，生成活跃飘字实例。
    pub fn flush_frame(&mut self) -> FloatingTextFlushReport {
        if self.pending.is_empty() {
            return FloatingTextFlushReport {
                active_count: self.active.len(),
                ..FloatingTextFlushReport::default()
            };
        }

        let pending = core::mem::take(&mut self.pending);
        let mut report = FloatingTextFlushReport::default();

        // 1. 确定性同帧合批：先按稳定键分组，确保输入顺序打乱也不改变合批结果。
        struct PendingBatch {
            source_key: u64,
            kind: FloatingTextKind,
            amount: i64,
            merge_count: u32,
            custom_label: Option<String>,
            origin: Vec2,
            velocity: Vec2,
            lifetime_secs: f32,
            priority: i32,
            clock: HudAnimClockKind,
            seq: usize,
        }

        let mut indexed: Vec<(usize, FloatingTextSpawnRequest)> =
            pending.into_iter().enumerate().collect();
        indexed.sort_by_key(|(seq, req)| {
            (
                Reverse(req.priority),
                req.source_key,
                req.kind.sort_key(),
                *seq,
            )
        });

        let merge_radius_sq =
            f64::from(self.config.merge_radius) * f64::from(self.config.merge_radius);
        let mut batches: Vec<PendingBatch> = Vec::with_capacity(indexed.len());
        let mut merge_groups: BTreeMap<(u64, (u8, u16)), Vec<usize>> = BTreeMap::new();

        for (seq, req) in indexed {
            let mut merged_into = None;
            if self.config.merge_same_frame && req.allow_merge {
                let key = (req.source_key, req.kind.sort_key());
                if let Some(indices) = merge_groups.get(&key) {
                    for &batch_idx in indices {
                        let existing = &batches[batch_idx];
                        if existing.clock == req.clock
                            && dist_sq_f64(existing.origin, req.origin) <= merge_radius_sq + 1e-9
                        {
                            merged_into = Some(batch_idx);
                            break;
                        }
                    }
                }
            }

            if let Some(batch_idx) = merged_into {
                let batch = &mut batches[batch_idx];
                batch.amount = batch.amount.saturating_add(req.amount);
                batch.merge_count = batch.merge_count.saturating_add(1);
                batch.priority = batch.priority.max(req.priority);
                batch.lifetime_secs = batch.lifetime_secs.max(req.lifetime_secs);
                if !req.label.is_empty() && batch.custom_label.is_none() {
                    batch.custom_label = Some(req.label);
                }
                report.merged_count += 1;
                self.telemetry.total_merged = self.telemetry.total_merged.saturating_add(1);
            } else {
                let batch_idx = batches.len();
                let custom_label = if req.label.is_empty() {
                    None
                } else {
                    Some(req.label)
                };
                let allow_merge = req.allow_merge;
                let group_key = (req.source_key, req.kind.sort_key());
                batches.push(PendingBatch {
                    source_key: req.source_key,
                    kind: req.kind,
                    amount: req.amount,
                    merge_count: 1,
                    custom_label,
                    origin: req.origin,
                    velocity: req.velocity,
                    lifetime_secs: req.lifetime_secs,
                    priority: req.priority,
                    clock: req.clock,
                    seq,
                });
                if self.config.merge_same_frame && allow_merge {
                    merge_groups.entry(group_key).or_default().push(batch_idx);
                }
            }
        }

        // 按 (priority 降序, source_key 升序, kind 升序, seq 升序) 稳定落位。
        batches.sort_by_key(|b| {
            (
                Reverse(b.priority),
                b.source_key,
                b.kind.sort_key(),
                b.seq,
            )
        });

        // 2. 容量上限背压 + 3. 确定性偏移避让。
        for batch in batches {
            if self.config.capacity == 0 {
                report.dropped_count += 1;
                self.telemetry.total_dropped = self.telemetry.total_dropped.saturating_add(1);
                continue;
            }

            if self.active.len() >= self.config.capacity {
                match self.config.backpressure {
                    FloatingTextBackpressurePolicy::DropNewest => {
                        report.dropped_count += 1;
                        self.telemetry.total_dropped =
                            self.telemetry.total_dropped.saturating_add(1);
                        continue;
                    }
                    FloatingTextBackpressurePolicy::EvictOldest => {
                        if let Some(victim_id) = self.find_oldest_victim_id() {
                            self.active.remove(&victim_id);
                            report.evicted_count += 1;
                            self.telemetry.total_evicted =
                                self.telemetry.total_evicted.saturating_add(1);
                        }
                    }
                    FloatingTextBackpressurePolicy::DropLowestPriority => {
                        if let Some((victim_id, victim_priority, victim_remaining)) =
                            self.find_lowest_priority_victim()
                        {
                            let can_replace = batch.priority > victim_priority
                                || (batch.priority == victim_priority
                                    && victim_remaining < batch.lifetime_secs);
                            if can_replace {
                                self.active.remove(&victim_id);
                                report.evicted_count += 1;
                                self.telemetry.total_evicted =
                                    self.telemetry.total_evicted.saturating_add(1);
                            } else {
                                report.dropped_count += 1;
                                self.telemetry.total_dropped =
                                    self.telemetry.total_dropped.saturating_add(1);
                                continue;
                            }
                        }
                    }
                }
            }

            let (resolved_origin, displaced) = self.resolve_avoidance_origin(batch.origin);
            let id = self.next_id;
            self.next_id = self.next_id.saturating_add(1);

            let label = match batch.custom_label {
                Some(custom) if batch.merge_count == 1 => custom,
                Some(custom) => format!("{custom} x{}", batch.merge_count),
                None => batch.kind.format_amount(batch.amount),
            };

            let instance = FloatingTextInstance {
                id,
                source_key: batch.source_key,
                kind: batch.kind,
                amount: batch.amount,
                merge_count: batch.merge_count,
                label,
                origin: resolved_origin,
                position: resolved_origin,
                velocity: batch.velocity,
                elapsed_secs: 0.0,
                lifetime_secs: batch.lifetime_secs,
                opacity: 1.0,
                scale: batch.kind.initial_pop_scale(),
                priority: batch.priority,
                clock: batch.clock,
                displaced,
            };

            self.active.insert(id, instance);
            report.spawned_count += 1;
            self.telemetry.total_spawned = self.telemetry.total_spawned.saturating_add(1);
            if self.active.len() > self.telemetry.peak_active {
                self.telemetry.peak_active = self.active.len();
            }
        }

        self.frame_index = self.frame_index.saturating_add(1);
        report.active_count = self.active.len();
        report
    }

    /// 按双时钟 [`HudTimeDelta`] 推进全部活跃飘字的位姿、不透明度与缩放衰减，并回收过期实例。
    ///
    /// 返回推进后剩余的活跃飘字数量。
    pub fn step(&mut self, delta: HudTimeDelta) -> usize {
        let gravity = self.config.gravity;
        let fade_start = self.config.fade_out_start_ratio;
        let mut expired_ids = Vec::new();

        for (&id, item) in &mut self.active {
            let dt = delta.dt_for(item.clock);
            if !dt.is_finite() || dt <= 0.0 {
                continue;
            }
            let next_elapsed = item.elapsed_secs + dt;
            item.elapsed_secs = if next_elapsed.is_finite() {
                clean_zero(next_elapsed)
            } else {
                item.lifetime_secs
            };

            let vx = item.velocity.x + gravity.x * dt;
            let vy = item.velocity.y + gravity.y * dt;
            item.velocity = sanitize_vec2(Vec2::new(vx, vy));

            let px = item.position.x + item.velocity.x * dt;
            let py = item.position.y + item.velocity.y * dt;
            item.position = sanitize_vec2(Vec2::new(px, py));

            let progress = (item.elapsed_secs / item.lifetime_secs).clamp(0.0, 1.0);
            item.opacity = if progress <= fade_start {
                1.0
            } else {
                let fade_span = (1.0 - fade_start).max(1e-5);
                clean_zero((1.0 - (progress - fade_start) / fade_span).clamp(0.0, 1.0))
            };

            let pop_peak = item.kind.initial_pop_scale();
            item.scale = if progress < 0.15 {
                let t = progress / 0.15;
                clean_zero(pop_peak + (1.0 - pop_peak) * t)
            } else {
                1.0
            };

            if item.elapsed_secs >= item.lifetime_secs {
                expired_ids.push(id);
            }
        }

        for id in expired_ids {
            if self.active.remove(&id).is_some() {
                self.telemetry.total_expired = self.telemetry.total_expired.saturating_add(1);
            }
        }

        self.active.len()
    }

    /// 单步执行「同帧合批提交 + 生命周期推进」。
    pub fn step_frame(&mut self, delta: HudTimeDelta) -> FloatingTextFlushReport {
        let mut report = self.flush_frame();
        report.active_count = self.step(delta);
        report
    }

    /// 按确定性 `id` 升序迭代当前所有活跃飘字实例。
    pub fn active_instances(&self) -> impl Iterator<Item = &FloatingTextInstance> {
        self.active.values()
    }

    /// 将当前全部活跃飘字按确定性 `id` 升序收集到复用缓冲区 `out`。
    pub fn active_instances_sorted(&self, out: &mut Vec<FloatingTextInstance>) {
        out.clear();
        out.reserve(self.active.len());
        for instance in self.active.values() {
            out.push(instance.clone());
        }
    }

    /// 按稳定 `id` 查询活跃飘字实例。
    #[must_use]
    pub fn get(&self, id: u64) -> Option<&FloatingTextInstance> {
        self.active.get(&id)
    }

    /// 计算完整队列状态的标准 32 字节 `BLAKE3` 哈希。
    #[must_use]
    pub fn blake3_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_u64(self.config.capacity as u64);
        hasher.write_u32(self.config.backpressure.hash_tag());
        hasher.write_bool(self.config.merge_same_frame);
        hasher.write_f32(self.config.merge_radius);
        hasher.write_vec2(self.config.avoidance_step);
        hasher.write_f32(self.config.avoidance_radius);
        hasher.write_u32(self.config.max_avoidance_rings);
        hasher.write_vec2(self.config.gravity);
        hasher.write_f32(self.config.fade_out_start_ratio);
        hasher.write_f32(self.config.default_lifetime_secs);

        hasher.write_u64(self.next_id);
        hasher.write_u64(self.frame_index);
        hasher.write_u64(self.telemetry.total_enqueued);
        hasher.write_u64(self.telemetry.total_merged);
        hasher.write_u64(self.telemetry.total_spawned);
        hasher.write_u64(self.telemetry.total_evicted);
        hasher.write_u64(self.telemetry.total_dropped);
        hasher.write_u64(self.telemetry.total_expired);
        hasher.write_u64(self.telemetry.peak_active as u64);

        hasher.write_u64(self.pending.len() as u64);
        for req in &self.pending {
            hasher.write_u64(req.source_key);
            let (tag, code) = req.kind.sort_key();
            hasher.write_u32(u32::from(tag));
            hasher.write_u32(u32::from(code));
            hasher.write_i64(req.amount);
            hasher.write_str(&req.label);
            hasher.write_vec2(req.origin);
            hasher.write_vec2(req.velocity);
            hasher.write_f32(req.lifetime_secs);
            hasher.write_i32(req.priority);
            hasher.write_u32(clock_tag(req.clock));
            hasher.write_bool(req.allow_merge);
        }

        hasher.write_u64(self.active.len() as u64);
        for instance in self.active.values() {
            hasher.write_u64(instance.id);
            hasher.write_u64(instance.source_key);
            let (tag, code) = instance.kind.sort_key();
            hasher.write_u32(u32::from(tag));
            hasher.write_u32(u32::from(code));
            hasher.write_i64(instance.amount);
            hasher.write_u32(instance.merge_count);
            hasher.write_str(&instance.label);
            hasher.write_vec2(instance.origin);
            hasher.write_vec2(instance.position);
            hasher.write_vec2(instance.velocity);
            hasher.write_f32(instance.elapsed_secs);
            hasher.write_f32(instance.lifetime_secs);
            hasher.write_f32(instance.opacity);
            hasher.write_f32(instance.scale);
            hasher.write_i32(instance.priority);
            hasher.write_u32(clock_tag(instance.clock));
            hasher.write_bool(instance.displaced);
        }

        hasher.finalize()
    }

    /// 计算完整队列状态的 64 字符小写十六进制 `BLAKE3` 摘要。
    #[must_use]
    pub fn blake3_hash_hex(&self) -> String {
        let digest = self.blake3_hash();
        hash_to_hex(&digest)
    }

    fn find_oldest_victim_id(&self) -> Option<u64> {
        self.active
            .values()
            .min_by(|a, b| {
                a.remaining_secs()
                    .total_cmp(&b.remaining_secs())
                    .then_with(|| a.id.cmp(&b.id))
            })
            .map(|item| item.id)
    }

    fn find_lowest_priority_victim(&self) -> Option<(u64, i32, f32)> {
        self.active
            .values()
            .min_by(|a, b| {
                a.priority
                    .cmp(&b.priority)
                    .then_with(|| a.remaining_secs().total_cmp(&b.remaining_secs()))
                    .then_with(|| a.id.cmp(&b.id))
            })
            .map(|item| (item.id, item.priority, item.remaining_secs()))
    }

    fn resolve_avoidance_origin(&self, base_origin: Vec2) -> (Vec2, bool) {
        let radius = self.config.avoidance_radius;
        if radius <= 0.0 || self.config.max_avoidance_rings == 0 || self.active.is_empty() {
            return (base_origin, false);
        }

        let radius_sq = f64::from(radius) * f64::from(radius);
        if !self.collides_with_active(base_origin, radius_sq) {
            return (base_origin, false);
        }

        let step_x = if self.config.avoidance_step.x.abs() > 1e-4 {
            self.config.avoidance_step.x.abs()
        } else {
            radius
        };
        let step_y = if self.config.avoidance_step.y.abs() > 1e-4 {
            self.config.avoidance_step.y.abs()
        } else {
            radius
        };
        let y_sign = if self.config.avoidance_step.y < 0.0 {
            -1.0_f32
        } else {
            1.0_f32
        };

        const DIRS: [(f32, f32); 8] = [
            (0.0, 1.0),
            (1.0, 1.0),
            (-1.0, 1.0),
            (1.0, 0.0),
            (-1.0, 0.0),
            (1.0, -1.0),
            (-1.0, -1.0),
            (0.0, -1.0),
        ];

        for ring in 1..=self.config.max_avoidance_rings {
            let rf = ring as f32;
            for (dx, dy) in DIRS {
                let candidate = sanitize_vec2(Vec2::new(
                    base_origin.x + dx * step_x * rf,
                    base_origin.y + dy * y_sign * step_y * rf,
                ));
                if !self.collides_with_active(candidate, radius_sq) {
                    return (candidate, true);
                }
            }
        }

        // 所有避让环均拥挤时，按确定性外环顶偏移落位，确保零重叠震荡与有限坐标。
        let fallback = sanitize_vec2(Vec2::new(
            base_origin.x,
            base_origin.y + y_sign * step_y * (self.config.max_avoidance_rings as f32),
        ));
        (fallback, true)
    }

    fn collides_with_active(&self, candidate: Vec2, radius_sq: f64) -> bool {
        self.active
            .values()
            .any(|item| dist_sq_f64(candidate, item.position) < radius_sq - 1e-9)
    }
}

impl PieParticipant for FloatingTextQueue {
    fn participant_name(&self) -> &'static str {
        "ui_floating_text_queue"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(FloatingTextQueuePieSnapshot {
            config: self.config,
            pending: self.pending.clone(),
            active: self.active.clone(),
            next_id: self.next_id,
            frame_index: self.frame_index,
            telemetry: self.telemetry,
        });
    }

    fn reset_pie_state(&mut self) {
        self.clear();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.config = snapshot.config;
            self.pending = snapshot.pending;
            self.active = snapshot.active;
            self.next_id = snapshot.next_id;
            self.frame_index = snapshot.frame_index;
            self.telemetry = snapshot.telemetry;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        self.blake3_hash()
    }
}

#[inline]
const fn clock_tag(clock: HudAnimClockKind) -> u32 {
    match clock {
        HudAnimClockKind::Scaled => 1,
        HudAnimClockKind::Unscaled => 2,
    }
}

#[inline]
fn dist_sq_f64(a: Vec2, b: Vec2) -> f64 {
    let dx = f64::from(a.x) - f64::from(b.x);
    let dy = f64::from(a.y) - f64::from(b.y);
    let sq = dx * dx + dy * dy;
    if sq.is_finite() { sq } else { f64::MAX }
}

#[inline]
fn sanitize_f32(v: f32) -> f32 {
    if v.is_finite() { v } else { 0.0 }
}

#[inline]
fn sanitize_non_neg(v: f32) -> f32 {
    if v.is_finite() && v > 0.0 { v } else { 0.0 }
}

#[inline]
fn sanitize_vec2(v: Vec2) -> Vec2 {
    Vec2::new(clean_zero(sanitize_f32(v.x)), clean_zero(sanitize_f32(v.y)))
}

#[inline]
fn clean_zero(v: f32) -> f32 {
    if v == 0.0 { 0.0 } else { v }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_frame_merge_and_avoidance_are_deterministic() {
        let mut queue = FloatingTextQueue::with_capacity(16);
        // 两条同目标普通伤害近邻入队 -> 合批为 1 条 -75。
        queue.enqueue(FloatingTextSpawnRequest::numeric(
            101,
            FloatingTextKind::Damage,
            30,
            Vec2::new(400.0, 300.0),
        ));
        queue.enqueue(FloatingTextSpawnRequest::numeric(
            101,
            FloatingTextKind::Damage,
            45,
            Vec2::new(405.0, 302.0),
        ));
        // 同位置暴击伤害（不同 kind）不合并，且优先级更高占据原位，普通伤害触发偏移避让。
        queue.enqueue(FloatingTextSpawnRequest::numeric(
            101,
            FloatingTextKind::Critical,
            120,
            Vec2::new(400.0, 300.0),
        ));

        let report = queue.flush_frame();
        assert_eq!(report.merged_count, 1);
        assert_eq!(report.spawned_count, 2);
        assert_eq!(report.active_count, 2);

        let items: Vec<_> = queue.active_instances().collect();
        assert_eq!(items[0].kind, FloatingTextKind::Critical);
        assert_eq!(items[0].amount, 120);
        assert!(!items[0].displaced);
        assert_eq!(items[1].kind, FloatingTextKind::Damage);
        assert_eq!(items[1].amount, 75);
        assert_eq!(items[1].merge_count, 2);
        assert!(items[1].displaced);
        assert_ne!(items[0].origin, items[1].origin);
    }

    #[test]
    fn backpressure_policies_and_pie_participant_roundtrip() {
        let mut queue = FloatingTextQueue::new(FloatingTextQueueConfig {
            capacity: 2,
            backpressure: FloatingTextBackpressurePolicy::DropLowestPriority,
            merge_same_frame: false,
            ..FloatingTextQueueConfig::default()
        });
        queue.enqueue(
            FloatingTextSpawnRequest::numeric(1, FloatingTextKind::Damage, 10, Vec2::ZERO)
                .with_priority(1),
        );
        let _ = queue.flush_frame();

        let before_hash = PieParticipant::state_hash(&queue);
        queue.capture_pie_snapshot();
        queue.reset_pie_state();
        assert!(queue.is_empty());

        for i in 0..4u64 {
            queue.enqueue(
                FloatingTextSpawnRequest::numeric(
                    i + 10,
                    FloatingTextKind::Damage,
                    50,
                    Vec2::new(i as f32 * 40.0, 0.0),
                )
                .with_priority(i as i32),
            );
        }
        let report = queue.flush_frame();
        assert_eq!(report.active_count, 2);
        assert_eq!(report.dropped_count + report.evicted_count, 2);

        queue.reset_pie_state();
        queue.restore_pie_snapshot();
        assert_eq!(PieParticipant::state_hash(&queue), before_hash);
        assert_eq!(queue.active_count(), 1);
    }
}

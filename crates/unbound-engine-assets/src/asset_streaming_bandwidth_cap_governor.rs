//! 确定性资产流式加载带宽上限与令牌桶治理器。
//!
//! 本模块采用纯整数算术与 `BTreeMap` 有序集合，提供零浮点、跨平台完全一致的
//! 资产流式加载带宽配额调度：
//! - 每 tick 向令牌桶注入固定字节令牌，并受峰值突发桶上限钳制；
//! - 为高优先级紧急加载请求保留独立预留配额，低优请求严禁挤占预留桶；
//! - 排队请求按 `(priority 降序, distance_weight 降序, asset_id 升序)` 确定性分配配额；
//! - 支持动态切换带宽档位（正常巡航、过场突增、后台限速）并输出饱和度万分比指标；
//! - 提供域分离 BLAKE3 状态哈希与完整 5 方法 `PieParticipant` 实现。

use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;

use serde::{Deserialize, Serialize};
use unbound_engine_core::pie::PieParticipant;

/// 资产流式加载带宽上限治理器的 BLAKE3 状态哈希域前缀。
pub const ASSET_STREAMING_BANDWIDTH_CAP_GOVERNOR_STATE_HASH_DOMAIN: &[u8] =
    b"unbound.assets.asset_streaming_bandwidth_cap_governor.v1";

/// 万分比分母常量（`10_000 == 100.00%`）。
pub const BANDWIDTH_BPS_DENOMINATOR: u64 = 10_000;

/// 默认高优紧急预留优先级阈值。
pub const DEFAULT_EMERGENCY_PRIORITY_THRESHOLD: u16 = 800;

/// 默认最大排队资产请求数上限。
pub const DEFAULT_MAX_PENDING_REQUESTS: usize = 4_096;

/// 常用优先级常量：后台预取。
pub const PRIORITY_BACKGROUND: u16 = 100;

/// 常用优先级常量：常规流式加载。
pub const PRIORITY_NORMAL: u16 = 500;

/// 常用优先级常量：高优加载。
pub const PRIORITY_HIGH: u16 = 800;

/// 常用优先级常量：紧急阻断级加载。
pub const PRIORITY_EMERGENCY: u16 = 1_000;

/// 资产流式加载带宽运行档位。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum BandwidthProfile {
    /// 正常巡航档位。
    NormalCruise,
    /// 过场/场景切换突增档位。
    CutsceneBurst,
    /// 后台限速档位（如战斗高负载或低功耗阶段）。
    BackgroundThrottle,
}

impl BandwidthProfile {
    #[must_use]
    const fn tag(self) -> u8 {
        match self {
            Self::NormalCruise => 1,
            Self::CutsceneBurst => 2,
            Self::BackgroundThrottle => 3,
        }
    }
}

/// 单个带宽档位的令牌桶规格参数。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct BandwidthTierSpec {
    /// 每 tick 注入令牌桶的字节数（必须大于 0）。
    pub bytes_per_tick: u64,
    /// 令牌桶峰值突发容量上限（必须 `>= bytes_per_tick`）。
    pub burst_cap_bytes: u64,
    /// 为高优紧急请求保留的突发桶配额比例（万分比，`0..=10_000`）。
    pub emergency_reserve_bps: u16,
}

impl BandwidthTierSpec {
    /// 计算该档位受保护的紧急高优预留字节数（纯整数 `u128` 中间运算防溢出）。
    #[must_use]
    pub fn emergency_reserve_bytes(&self) -> u64 {
        let reserve = u128::from(self.burst_cap_bytes)
            .saturating_mul(u128::from(self.emergency_reserve_bps))
            / u128::from(BANDWIDTH_BPS_DENOMINATOR);
        u64::try_from(reserve)
            .unwrap_or(self.burst_cap_bytes)
            .min(self.burst_cap_bytes)
    }

    /// 校验单档位参数合法性。
    pub fn validate(&self, profile: BandwidthProfile) -> Result<(), BandwidthCapError> {
        if self.bytes_per_tick == 0 {
            return Err(BandwidthCapError::ZeroBytesPerTick(profile));
        }
        if self.burst_cap_bytes < self.bytes_per_tick {
            return Err(BandwidthCapError::BurstCapBelowTickRate {
                profile,
                bytes_per_tick: self.bytes_per_tick,
                burst_cap_bytes: self.burst_cap_bytes,
            });
        }
        if u64::from(self.emergency_reserve_bps) > BANDWIDTH_BPS_DENOMINATOR {
            return Err(BandwidthCapError::ReserveBpsOutOfRange {
                profile,
                reserve_bps: self.emergency_reserve_bps,
            });
        }
        Ok(())
    }
}

/// 带宽上限治理器配置。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BandwidthCapConfig {
    /// 正常巡航档位规格。
    pub normal_cruise: BandwidthTierSpec,
    /// 过场突增档位规格。
    pub cutscene_burst: BandwidthTierSpec,
    /// 后台限速档位规格。
    pub background_throttle: BandwidthTierSpec,
    /// 初始生效档位（PIE 重置时亦恢复为此档位）。
    pub initial_profile: BandwidthProfile,
    /// 享有紧急预留配额的最低优先级阈值（`priority >= threshold`）。
    pub emergency_priority_threshold: u16,
    /// 允许同时排队的最大资产请求数（必须大于 0）。
    pub max_pending_requests: usize,
}

impl Default for BandwidthCapConfig {
    fn default() -> Self {
        Self {
            normal_cruise: BandwidthTierSpec {
                bytes_per_tick: 2 * 1024 * 1024,
                burst_cap_bytes: 8 * 1024 * 1024,
                emergency_reserve_bps: 2_000,
            },
            cutscene_burst: BandwidthTierSpec {
                bytes_per_tick: 8 * 1024 * 1024,
                burst_cap_bytes: 24 * 1024 * 1024,
                emergency_reserve_bps: 2_500,
            },
            background_throttle: BandwidthTierSpec {
                bytes_per_tick: 512 * 1024,
                burst_cap_bytes: 2 * 1024 * 1024,
                emergency_reserve_bps: 3_000,
            },
            initial_profile: BandwidthProfile::NormalCruise,
            emergency_priority_threshold: DEFAULT_EMERGENCY_PRIORITY_THRESHOLD,
            max_pending_requests: DEFAULT_MAX_PENDING_REQUESTS,
        }
    }
}

impl BandwidthCapConfig {
    /// 校验整体治理器配置。
    pub fn validate(&self) -> Result<(), BandwidthCapError> {
        self.normal_cruise
            .validate(BandwidthProfile::NormalCruise)?;
        self.cutscene_burst
            .validate(BandwidthProfile::CutsceneBurst)?;
        self.background_throttle
            .validate(BandwidthProfile::BackgroundThrottle)?;
        if self.max_pending_requests == 0 {
            return Err(BandwidthCapError::ZeroMaxPendingRequests);
        }
        Ok(())
    }

    /// 获取指定档位对应的令牌桶规格。
    #[must_use]
    pub const fn spec_for(&self, profile: BandwidthProfile) -> BandwidthTierSpec {
        match profile {
            BandwidthProfile::NormalCruise => self.normal_cruise,
            BandwidthProfile::CutsceneBurst => self.cutscene_burst,
            BandwidthProfile::BackgroundThrottle => self.background_throttle,
        }
    }

    fn set_spec(&mut self, profile: BandwidthProfile, spec: BandwidthTierSpec) {
        match profile {
            BandwidthProfile::NormalCruise => self.normal_cruise = spec,
            BandwidthProfile::CutsceneBurst => self.cutscene_burst = spec,
            BandwidthProfile::BackgroundThrottle => self.background_throttle = spec,
        }
    }
}

/// 资产流式加载请求输入。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct BandwidthLoadRequest {
    /// 唯一资产标识。
    pub asset_id: u64,
    /// 请求总字节数（必须大于 0）。
    pub total_bytes: u64,
    /// 调度优先级（数值越大越优先）。
    pub priority: u16,
    /// 距离权重（数值越大代表距离越近/视觉贡献越高，越优先）。
    pub distance_weight: u32,
}

/// 队列中尚未完成配额分配的资产流式请求状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PendingStreamingRequest {
    /// 唯一资产标识。
    pub asset_id: u64,
    /// 请求总字节数。
    pub total_bytes: u64,
    /// 剩余待分配字节数。
    pub remaining_bytes: u64,
    /// 累计已获批字节数。
    pub allocated_bytes: u64,
    /// 调度优先级。
    pub priority: u16,
    /// 距离权重。
    pub distance_weight: u32,
    /// 入队时所在 tick。
    pub enqueued_tick: u64,
}

/// 单 tick 内对某个资产批准的流式加载字节配额条目。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ApprovedAssetGrant {
    /// 获批资产标识。
    pub asset_id: u64,
    /// 分配时的优先级。
    pub priority: u16,
    /// 分配时的距离权重。
    pub distance_weight: u32,
    /// 本 tick 批准的字节数。
    pub granted_bytes: u64,
    /// 批准后该资产剩余待加载字节数。
    pub remaining_bytes: u64,
    /// 本 tick 批准后是否已完成全部字节配额。
    pub completed: bool,
    /// 本次分配是否动用了高优紧急预留桶余额。
    pub used_emergency_reserve: bool,
}

/// 单 tick 令牌桶推进与配额调度报告。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BandwidthTickReport {
    /// 本次推进后的 tick 编号。
    pub tick: u64,
    /// 本 tick 生效的带宽档位。
    pub active_profile: BandwidthProfile,
    /// 本 tick 实际净注入令牌字节数（扣除溢出突发上限部分）。
    pub injected_bytes: u64,
    /// 本 tick 注入完成后可供分配的令牌总量。
    pub effective_budget_bytes: u64,
    /// 本 tick 批准的总字节数。
    pub total_granted_bytes: u64,
    /// 本 tick 分配给紧急高优请求的总字节数。
    pub emergency_granted_bytes: u64,
    /// 本 tick 分配给普通/低优请求的总字节数。
    pub normal_granted_bytes: u64,
    /// 本 tick 分配结束后桶内剩余令牌字节数。
    pub remaining_tokens_bytes: u64,
    /// 本 tick 生效档位的紧急高优预留保护线字节数。
    pub emergency_reserve_bytes: u64,
    /// 本 tick 结束后仍滞留队列中的请求数。
    pub pending_request_count: usize,
    /// 本 tick 结束后队列中剩余待分配的总字节数。
    pub pending_bytes: u64,
    /// 本 tick 内完成全部字节分配的请求数。
    pub completed_count: u32,
    /// 本 tick 内因配额不足或受预留保护线限制而未获批字节的请求数。
    pub deferred_count: u32,
    /// 本 tick 带宽饱和度万分比（`total_granted_bytes / effective_budget_bytes * 10_000`）。
    pub bandwidth_saturation_bps: u16,
    /// 本 tick 结束后令牌桶充盈率万分比（`remaining_tokens_bytes / burst_cap_bytes * 10_000`）。
    pub bucket_fill_bps: u16,
    /// 按确定性调度顺序排列的本 tick 已批准加载清单。
    pub approved_loads: Vec<ApprovedAssetGrant>,
}

/// 带宽上限治理器错误类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum BandwidthCapError {
    /// 档位的每 tick 注入字节数为 0。
    ZeroBytesPerTick(BandwidthProfile),
    /// 档位的峰值突发上限小于每 tick 注入速率。
    BurstCapBelowTickRate {
        profile: BandwidthProfile,
        bytes_per_tick: u64,
        burst_cap_bytes: u64,
    },
    /// 紧急预留比例超出 `0..=10_000` 万分比范围。
    ReserveBpsOutOfRange {
        profile: BandwidthProfile,
        reserve_bps: u16,
    },
    /// 最大排队请求数上限为 0。
    ZeroMaxPendingRequests,
    /// 资产加载请求字节数为 0。
    ZeroRequestBytes { asset_id: u64 },
    /// 队列中已存在相同 `asset_id` 的挂起请求。
    DuplicateAssetRequest { asset_id: u64 },
    /// 挂起请求数已达配置上限。
    QueueCapacityExceeded { max_pending_requests: usize },
    /// 未在队列中找到指定 `asset_id`。
    AssetRequestNotFound { asset_id: u64 },
}

impl fmt::Display for BandwidthCapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroBytesPerTick(profile) => {
                write!(
                    f,
                    "bytes_per_tick must be greater than zero for {profile:?}"
                )
            }
            Self::BurstCapBelowTickRate {
                profile,
                bytes_per_tick,
                burst_cap_bytes,
            } => write!(
                f,
                "burst_cap_bytes ({burst_cap_bytes}) must be >= bytes_per_tick ({bytes_per_tick}) for {profile:?}"
            ),
            Self::ReserveBpsOutOfRange {
                profile,
                reserve_bps,
            } => write!(
                f,
                "emergency_reserve_bps ({reserve_bps}) exceeds {BANDWIDTH_BPS_DENOMINATOR} for {profile:?}"
            ),
            Self::ZeroMaxPendingRequests => {
                write!(f, "max_pending_requests must be greater than zero")
            }
            Self::ZeroRequestBytes { asset_id } => {
                write!(
                    f,
                    "streaming request total_bytes must be > 0 for asset {asset_id}"
                )
            }
            Self::DuplicateAssetRequest { asset_id } => {
                write!(
                    f,
                    "duplicate pending streaming request for asset {asset_id}"
                )
            }
            Self::QueueCapacityExceeded {
                max_pending_requests,
            } => write!(
                f,
                "pending streaming queue capacity exceeded (max {max_pending_requests})"
            ),
            Self::AssetRequestNotFound { asset_id } => {
                write!(
                    f,
                    "pending streaming request not found for asset {asset_id}"
                )
            }
        }
    }
}

impl Error for BandwidthCapError {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct GovernorPieSnapshot {
    config: BandwidthCapConfig,
    active_profile: BandwidthProfile,
    current_tick: u64,
    available_tokens_bytes: u64,
    total_granted_bytes: u64,
    total_completed_requests: u64,
    pending_requests: BTreeMap<u64, PendingStreamingRequest>,
}

/// 确定性资产流式加载带宽上限与令牌桶治理器。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetStreamingBandwidthCapGovernor {
    config: BandwidthCapConfig,
    active_profile: BandwidthProfile,
    current_tick: u64,
    available_tokens_bytes: u64,
    total_granted_bytes: u64,
    total_completed_requests: u64,
    pending_requests: BTreeMap<u64, PendingStreamingRequest>,
    pie_snapshot: Option<GovernorPieSnapshot>,
}

impl AssetStreamingBandwidthCapGovernor {
    /// 使用给定配置构造带宽上限治理器。
    pub fn new(config: BandwidthCapConfig) -> Result<Self, BandwidthCapError> {
        config.validate()?;
        Ok(Self {
            active_profile: config.initial_profile,
            config,
            current_tick: 0,
            available_tokens_bytes: 0,
            total_granted_bytes: 0,
            total_completed_requests: 0,
            pending_requests: BTreeMap::new(),
            pie_snapshot: None,
        })
    }

    /// 返回当前治理器配置。
    #[must_use]
    pub const fn config(&self) -> &BandwidthCapConfig {
        &self.config
    }

    /// 返回当前生效的带宽档位。
    #[must_use]
    pub const fn active_profile(&self) -> BandwidthProfile {
        self.active_profile
    }

    /// 返回当前生效档位的令牌桶规格。
    #[must_use]
    pub const fn active_tier_spec(&self) -> BandwidthTierSpec {
        self.config.spec_for(self.active_profile)
    }

    /// 返回当前推进的 tick 编号。
    #[must_use]
    pub const fn current_tick(&self) -> u64 {
        self.current_tick
    }

    /// 返回桶内当前可用令牌字节数。
    #[must_use]
    pub const fn available_tokens_bytes(&self) -> u64 {
        self.available_tokens_bytes
    }

    /// 返回当前生效档位的紧急高优预留保护线字节数。
    #[must_use]
    pub fn emergency_reserve_bytes(&self) -> u64 {
        self.active_tier_spec().emergency_reserve_bytes()
    }

    /// 返回累计已批准的总字节数。
    #[must_use]
    pub const fn total_granted_bytes(&self) -> u64 {
        self.total_granted_bytes
    }

    /// 返回累计已完成全部配额分配的资产请求数。
    #[must_use]
    pub const fn total_completed_requests(&self) -> u64 {
        self.total_completed_requests
    }

    /// 返回当前队列中挂起的请求数量。
    #[must_use]
    pub fn pending_count(&self) -> usize {
        self.pending_requests.len()
    }

    /// 返回当前队列中剩余待分配的总字节数（饱和累加）。
    #[must_use]
    pub fn pending_bytes(&self) -> u64 {
        self.pending_requests
            .values()
            .fold(0_u64, |acc, req| acc.saturating_add(req.remaining_bytes))
    }

    /// 按 `asset_id` 查询挂起请求状态。
    #[must_use]
    pub fn pending_request(&self, asset_id: u64) -> Option<&PendingStreamingRequest> {
        self.pending_requests.get(&asset_id)
    }

    /// 动态切换当前带宽档位。
    ///
    /// 若新档位的峰值突发容量低于当前桶内令牌余额，则立即钳制余额至新上限。
    pub fn set_profile(&mut self, profile: BandwidthProfile) {
        self.active_profile = profile;
        let burst_cap = self.active_tier_spec().burst_cap_bytes;
        if self.available_tokens_bytes > burst_cap {
            self.available_tokens_bytes = burst_cap;
        }
    }

    /// 动态更新指定档位的令牌桶规格（校验通过后原子生效）。
    pub fn update_tier_spec(
        &mut self,
        profile: BandwidthProfile,
        spec: BandwidthTierSpec,
    ) -> Result<(), BandwidthCapError> {
        spec.validate(profile)?;
        self.config.set_spec(profile, spec);
        if self.active_profile == profile && self.available_tokens_bytes > spec.burst_cap_bytes {
            self.available_tokens_bytes = spec.burst_cap_bytes;
        }
        Ok(())
    }

    /// 将资产流式加载请求加入队列。
    pub fn enqueue_request(
        &mut self,
        request: BandwidthLoadRequest,
    ) -> Result<(), BandwidthCapError> {
        if request.total_bytes == 0 {
            return Err(BandwidthCapError::ZeroRequestBytes {
                asset_id: request.asset_id,
            });
        }
        if self.pending_requests.contains_key(&request.asset_id) {
            return Err(BandwidthCapError::DuplicateAssetRequest {
                asset_id: request.asset_id,
            });
        }
        if self.pending_requests.len() >= self.config.max_pending_requests {
            return Err(BandwidthCapError::QueueCapacityExceeded {
                max_pending_requests: self.config.max_pending_requests,
            });
        }

        let entry = PendingStreamingRequest {
            asset_id: request.asset_id,
            total_bytes: request.total_bytes,
            remaining_bytes: request.total_bytes,
            allocated_bytes: 0,
            priority: request.priority,
            distance_weight: request.distance_weight,
            enqueued_tick: self.current_tick,
        };
        self.pending_requests.insert(request.asset_id, entry);
        Ok(())
    }

    /// 动态调整队列中挂起请求的优先级与距离权重。
    pub fn update_request_priority(
        &mut self,
        asset_id: u64,
        priority: u16,
        distance_weight: u32,
    ) -> Result<(), BandwidthCapError> {
        let Some(entry) = self.pending_requests.get_mut(&asset_id) else {
            return Err(BandwidthCapError::AssetRequestNotFound { asset_id });
        };
        entry.priority = priority;
        entry.distance_weight = distance_weight;
        Ok(())
    }

    /// 取消队列中尚未完成的挂起请求。
    pub fn cancel_request(
        &mut self,
        asset_id: u64,
    ) -> Result<PendingStreamingRequest, BandwidthCapError> {
        self.pending_requests
            .remove(&asset_id)
            .ok_or(BandwidthCapError::AssetRequestNotFound { asset_id })
    }

    /// 推进 1 个确定性 tick：注入字节令牌、按确定性次序分配配额并返回调度报告。
    pub fn advance_tick(&mut self) -> BandwidthTickReport {
        self.current_tick = self.current_tick.saturating_add(1);
        let spec = self.active_tier_spec();
        let emergency_reserve_bytes = spec.emergency_reserve_bytes();

        let tokens_before = self.available_tokens_bytes;
        let tokens_after_refill = tokens_before
            .saturating_add(spec.bytes_per_tick)
            .min(spec.burst_cap_bytes);
        let injected_bytes = tokens_after_refill.saturating_sub(tokens_before);
        self.available_tokens_bytes = tokens_after_refill;
        let effective_budget_bytes = self.available_tokens_bytes;

        let mut schedule: Vec<(Reverse<u16>, Reverse<u32>, u64)> = self
            .pending_requests
            .values()
            .map(|req| {
                (
                    Reverse(req.priority),
                    Reverse(req.distance_weight),
                    req.asset_id,
                )
            })
            .collect();
        schedule.sort_unstable();

        let mut approved_loads = Vec::new();
        let mut completed_ids = Vec::new();
        let mut tick_total_granted = 0_u64;
        let mut emergency_granted_bytes = 0_u64;
        let mut normal_granted_bytes = 0_u64;
        let mut completed_count = 0_u32;
        let mut deferred_count = 0_u32;

        for (_, _, asset_id) in schedule {
            let Some(req) = self.pending_requests.get_mut(&asset_id) else {
                continue;
            };
            let is_emergency = req.priority >= self.config.emergency_priority_threshold;
            let usable_bytes = if is_emergency {
                self.available_tokens_bytes
            } else {
                self.available_tokens_bytes
                    .saturating_sub(emergency_reserve_bytes)
            };

            if usable_bytes == 0 {
                deferred_count = deferred_count.saturating_add(1);
                continue;
            }

            let grant = req.remaining_bytes.min(usable_bytes);
            if grant == 0 {
                deferred_count = deferred_count.saturating_add(1);
                continue;
            }

            self.available_tokens_bytes = self.available_tokens_bytes.saturating_sub(grant);
            req.remaining_bytes = req.remaining_bytes.saturating_sub(grant);
            req.allocated_bytes = req.allocated_bytes.saturating_add(grant);
            let completed = req.remaining_bytes == 0;
            let used_emergency_reserve =
                is_emergency && self.available_tokens_bytes < emergency_reserve_bytes;

            tick_total_granted = tick_total_granted.saturating_add(grant);
            self.total_granted_bytes = self.total_granted_bytes.saturating_add(grant);
            if is_emergency {
                emergency_granted_bytes = emergency_granted_bytes.saturating_add(grant);
            } else {
                normal_granted_bytes = normal_granted_bytes.saturating_add(grant);
            }

            if completed {
                completed_ids.push(asset_id);
                completed_count = completed_count.saturating_add(1);
                self.total_completed_requests = self.total_completed_requests.saturating_add(1);
            }

            approved_loads.push(ApprovedAssetGrant {
                asset_id: req.asset_id,
                priority: req.priority,
                distance_weight: req.distance_weight,
                granted_bytes: grant,
                remaining_bytes: req.remaining_bytes,
                completed,
                used_emergency_reserve,
            });
        }

        for asset_id in completed_ids {
            self.pending_requests.remove(&asset_id);
        }

        let bandwidth_saturation_bps = ratio_to_bps(tick_total_granted, effective_budget_bytes);
        let bucket_fill_bps = ratio_to_bps(self.available_tokens_bytes, spec.burst_cap_bytes);

        BandwidthTickReport {
            tick: self.current_tick,
            active_profile: self.active_profile,
            injected_bytes,
            effective_budget_bytes,
            total_granted_bytes: tick_total_granted,
            emergency_granted_bytes,
            normal_granted_bytes,
            remaining_tokens_bytes: self.available_tokens_bytes,
            emergency_reserve_bytes,
            pending_request_count: self.pending_requests.len(),
            pending_bytes: self.pending_bytes(),
            completed_count,
            deferred_count,
            bandwidth_saturation_bps,
            bucket_fill_bps,
            approved_loads,
        }
    }

    /// 计算域分离 BLAKE3 确定性状态哈希（不包含瞬态 `pie_snapshot`）。
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(ASSET_STREAMING_BANDWIDTH_CAP_GOVERNOR_STATE_HASH_DOMAIN);
        hash_tier_spec(&mut hasher, &self.config.normal_cruise);
        hash_tier_spec(&mut hasher, &self.config.cutscene_burst);
        hash_tier_spec(&mut hasher, &self.config.background_throttle);
        hasher.update(&[self.config.initial_profile.tag()]);
        hasher.update(&self.config.emergency_priority_threshold.to_le_bytes());
        hasher.update(&(self.config.max_pending_requests as u64).to_le_bytes());

        hasher.update(&[self.active_profile.tag()]);
        hasher.update(&self.current_tick.to_le_bytes());
        hasher.update(&self.available_tokens_bytes.to_le_bytes());
        hasher.update(&self.total_granted_bytes.to_le_bytes());
        hasher.update(&self.total_completed_requests.to_le_bytes());

        hasher.update(&(self.pending_requests.len() as u64).to_le_bytes());
        for req in self.pending_requests.values() {
            hasher.update(&req.asset_id.to_le_bytes());
            hasher.update(&req.total_bytes.to_le_bytes());
            hasher.update(&req.remaining_bytes.to_le_bytes());
            hasher.update(&req.allocated_bytes.to_le_bytes());
            hasher.update(&req.priority.to_le_bytes());
            hasher.update(&req.distance_weight.to_le_bytes());
            hasher.update(&req.enqueued_tick.to_le_bytes());
        }

        *hasher.finalize().as_bytes()
    }

    /// 返回小写十六进制编码的 BLAKE3 状态哈希字符串（64 字符）。
    #[must_use]
    pub fn state_hash_hex(&self) -> String {
        blake3::Hash::from_bytes(self.state_hash())
            .to_hex()
            .to_string()
    }

    /// 清空全部运行时状态以实现 PIE 零残留重置（保留初始配置）。
    pub fn reset_for_pie(&mut self) {
        self.active_profile = self.config.initial_profile;
        self.current_tick = 0;
        self.available_tokens_bytes = 0;
        self.total_granted_bytes = 0;
        self.total_completed_requests = 0;
        self.pending_requests.clear();
    }
}

impl PieParticipant for AssetStreamingBandwidthCapGovernor {
    fn participant_name(&self) -> &'static str {
        "assets.asset_streaming_bandwidth_cap_governor"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(GovernorPieSnapshot {
            config: self.config,
            active_profile: self.active_profile,
            current_tick: self.current_tick,
            available_tokens_bytes: self.available_tokens_bytes,
            total_granted_bytes: self.total_granted_bytes,
            total_completed_requests: self.total_completed_requests,
            pending_requests: self.pending_requests.clone(),
        });
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.config = snapshot.config;
            self.active_profile = snapshot.active_profile;
            self.current_tick = snapshot.current_tick;
            self.available_tokens_bytes = snapshot.available_tokens_bytes;
            self.total_granted_bytes = snapshot.total_granted_bytes;
            self.total_completed_requests = snapshot.total_completed_requests;
            self.pending_requests = snapshot.pending_requests;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

fn hash_tier_spec(hasher: &mut blake3::Hasher, spec: &BandwidthTierSpec) {
    hasher.update(&spec.bytes_per_tick.to_le_bytes());
    hasher.update(&spec.burst_cap_bytes.to_le_bytes());
    hasher.update(&spec.emergency_reserve_bps.to_le_bytes());
}

fn ratio_to_bps(numerator: u64, denominator: u64) -> u16 {
    if denominator == 0 {
        return 0;
    }
    let bps = u128::from(numerator).saturating_mul(u128::from(BANDWIDTH_BPS_DENOMINATOR))
        / u128::from(denominator);
    u16::try_from(bps.min(u128::from(BANDWIDTH_BPS_DENOMINATOR))).unwrap_or(10_000)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_config() -> BandwidthCapConfig {
        BandwidthCapConfig {
            normal_cruise: BandwidthTierSpec {
                bytes_per_tick: 1_000,
                burst_cap_bytes: 3_000,
                emergency_reserve_bps: 2_500, // 750 bytes reserved
            },
            cutscene_burst: BandwidthTierSpec {
                bytes_per_tick: 4_000,
                burst_cap_bytes: 8_000,
                emergency_reserve_bps: 2_500, // 2_000 bytes reserved
            },
            background_throttle: BandwidthTierSpec {
                bytes_per_tick: 400,
                burst_cap_bytes: 1_000,
                emergency_reserve_bps: 3_000, // 300 bytes reserved
            },
            initial_profile: BandwidthProfile::NormalCruise,
            emergency_priority_threshold: PRIORITY_HIGH,
            max_pending_requests: 64,
        }
    }

    #[test]
    fn token_bucket_refill_burst_cap_and_drain() {
        let mut gov = AssetStreamingBandwidthCapGovernor::new(test_config()).expect("valid config");

        // 连续空跑 4 tick，令牌应受 burst_cap_bytes = 3000 钳制
        let r1 = gov.advance_tick();
        assert_eq!(r1.injected_bytes, 1_000);
        assert_eq!(r1.remaining_tokens_bytes, 1_000);
        assert_eq!(r1.bandwidth_saturation_bps, 0);

        let _ = gov.advance_tick();
        let r3 = gov.advance_tick();
        assert_eq!(r3.remaining_tokens_bytes, 3_000);
        assert_eq!(r3.bucket_fill_bps, 10_000);

        let r4 = gov.advance_tick();
        assert_eq!(r4.injected_bytes, 0);
        assert_eq!(r4.remaining_tokens_bytes, 3_000);

        // 入队 1 个紧急请求 2500B，应一次性耗尽 2500B 并完成
        gov.enqueue_request(BandwidthLoadRequest {
            asset_id: 101,
            total_bytes: 2_500,
            priority: PRIORITY_EMERGENCY,
            distance_weight: 500,
        })
        .expect("enqueue");

        let r5 = gov.advance_tick();
        assert_eq!(r5.effective_budget_bytes, 3_000);
        assert_eq!(r5.total_granted_bytes, 2_500);
        assert_eq!(r5.remaining_tokens_bytes, 500);
        assert_eq!(r5.completed_count, 1);
        assert_eq!(r5.approved_loads.len(), 1);
        assert!(r5.approved_loads[0].completed);
        assert!(r5.approved_loads[0].used_emergency_reserve);
        assert_eq!(r5.bandwidth_saturation_bps, 8_333);
    }

    #[test]
    fn emergency_reserve_is_protected_from_low_priority_traffic() {
        let mut gov = AssetStreamingBandwidthCapGovernor::new(test_config()).expect("valid config");

        // 正常巡航：bytes_per_tick=1000, burst_cap=3000, reserve=750
        gov.enqueue_request(BandwidthLoadRequest {
            asset_id: 1,
            total_bytes: 5_000,
            priority: PRIORITY_BACKGROUND,
            distance_weight: 100,
        })
        .expect("enqueue low");

        // 第 1 tick 注入 1000B，预留 750B 受保护，低优最多仅获批 250B
        let r1 = gov.advance_tick();
        assert_eq!(r1.normal_granted_bytes, 250);
        assert_eq!(r1.emergency_granted_bytes, 0);
        assert_eq!(r1.remaining_tokens_bytes, 750);
        assert_eq!(r1.approved_loads.len(), 1);
        assert!(!r1.approved_loads[0].used_emergency_reserve);

        // 在第 2 tick 前注入一个高优紧急请求 1_500B
        // 第 2 tick 注入 1000B 后总令牌 1750B：高优直接拿满 1500B（剩余 250B < 750B 预留线），低优被完全延后
        gov.enqueue_request(BandwidthLoadRequest {
            asset_id: 2,
            total_bytes: 1_500,
            priority: PRIORITY_EMERGENCY,
            distance_weight: 10,
        })
        .expect("enqueue emergency");

        let r2 = gov.advance_tick();
        assert_eq!(r2.emergency_granted_bytes, 1_500);
        assert_eq!(r2.normal_granted_bytes, 0);
        assert_eq!(r2.remaining_tokens_bytes, 250);
        assert_eq!(r2.completed_count, 1);
        assert_eq!(r2.deferred_count, 1);
        assert_eq!(r2.approved_loads[0].asset_id, 2);
        assert!(r2.approved_loads[0].used_emergency_reserve);
    }

    #[test]
    fn dynamic_profile_switching_clamps_burst_and_changes_rate() {
        let mut gov = AssetStreamingBandwidthCapGovernor::new(test_config()).expect("valid config");

        // 切到过场突增并蓄满 8000B
        gov.set_profile(BandwidthProfile::CutsceneBurst);
        let _ = gov.advance_tick();
        let r2 = gov.advance_tick();
        assert_eq!(r2.active_profile, BandwidthProfile::CutsceneBurst);
        assert_eq!(r2.remaining_tokens_bytes, 8_000);

        // 切回后台限速（burst_cap = 1000），余额应立即钳制到 1000B
        gov.set_profile(BandwidthProfile::BackgroundThrottle);
        assert_eq!(gov.available_tokens_bytes(), 1_000);
        assert_eq!(gov.emergency_reserve_bytes(), 300);

        gov.enqueue_request(BandwidthLoadRequest {
            asset_id: 77,
            total_bytes: 900,
            priority: PRIORITY_NORMAL,
            distance_weight: 50,
        })
        .expect("enqueue");

        // 后台限速下桶满 1000B，预留 300B，普通请求获批 700B，剩余 200B 待下一 tick
        let r3 = gov.advance_tick();
        assert_eq!(r3.active_profile, BandwidthProfile::BackgroundThrottle);
        assert_eq!(r3.total_granted_bytes, 700);
        assert_eq!(r3.remaining_tokens_bytes, 300);
        assert_eq!(r3.pending_bytes, 200);
    }

    #[test]
    fn deterministic_ordering_and_state_hash_invariant_under_insertion_order() {
        let cfg = test_config();
        let mut gov_a = AssetStreamingBandwidthCapGovernor::new(cfg).expect("gov a");
        let mut gov_b = AssetStreamingBandwidthCapGovernor::new(cfg).expect("gov b");

        let requests = [
            BandwidthLoadRequest {
                asset_id: 30,
                total_bytes: 300,
                priority: PRIORITY_NORMAL,
                distance_weight: 200,
            },
            BandwidthLoadRequest {
                asset_id: 10,
                total_bytes: 300,
                priority: PRIORITY_NORMAL,
                distance_weight: 200,
            },
            BandwidthLoadRequest {
                asset_id: 20,
                total_bytes: 300,
                priority: PRIORITY_NORMAL,
                distance_weight: 500,
            },
            BandwidthLoadRequest {
                asset_id: 40,
                total_bytes: 300,
                priority: PRIORITY_HIGH,
                distance_weight: 10,
            },
        ];

        for req in requests {
            gov_a.enqueue_request(req).expect("enqueue a");
        }
        for req in requests.into_iter().rev() {
            gov_b.enqueue_request(req).expect("enqueue b");
        }

        assert_eq!(gov_a.state_hash(), gov_b.state_hash());
        assert_eq!(gov_a.state_hash_hex(), gov_b.state_hash_hex());
        assert_eq!(gov_a.state_hash_hex().len(), 64);

        // Tick 1 注入 1000B：资产 40（高优）获批 300B，剩余 700B < 750B 预留线，普通请求延后
        let rep1_a = gov_a.advance_tick();
        let rep1_b = gov_b.advance_tick();
        assert_eq!(rep1_a, rep1_b);
        assert_eq!(gov_a.state_hash(), gov_b.state_hash());
        let tick1_ids: Vec<u64> = rep1_a.approved_loads.iter().map(|g| g.asset_id).collect();
        assert_eq!(tick1_ids, vec![40]);

        // Tick 2 再注入 1000B（总量 1700B，非紧急可用 950B）：
        // 顺序应严格为：20(同优高距离权重) -> 10(同优同权重小 asset_id) -> 30(同优同权重大 asset_id)
        let rep2_a = gov_a.advance_tick();
        let rep2_b = gov_b.advance_tick();
        assert_eq!(rep2_a, rep2_b);
        assert_eq!(gov_a.state_hash(), gov_b.state_hash());
        let tick2_ids: Vec<u64> = rep2_a.approved_loads.iter().map(|g| g.asset_id).collect();
        assert_eq!(tick2_ids, vec![20, 10, 30]);
    }

    #[test]
    fn pie_snapshot_reset_and_restore_zero_residue() {
        let mut gov = AssetStreamingBandwidthCapGovernor::new(test_config()).expect("gov");
        gov.enqueue_request(BandwidthLoadRequest {
            asset_id: 500,
            total_bytes: 1_200,
            priority: PRIORITY_HIGH,
            distance_weight: 80,
        })
        .expect("enqueue");
        let _ = gov.advance_tick();
        let before_hash = PieParticipant::state_hash(&gov);

        gov.capture_pie_snapshot();
        // 捕获快照本身不污染状态哈希
        assert_eq!(PieParticipant::state_hash(&gov), before_hash);
        assert_eq!(
            gov.participant_name(),
            "assets.asset_streaming_bandwidth_cap_governor"
        );

        // 模拟 PIE 运行期间的档位切换、新请求与推进
        gov.set_profile(BandwidthProfile::CutsceneBurst);
        gov.enqueue_request(BandwidthLoadRequest {
            asset_id: 999,
            total_bytes: 2_000,
            priority: PRIORITY_BACKGROUND,
            distance_weight: 5,
        })
        .expect("enqueue pie");
        let _ = gov.advance_tick();
        assert_ne!(PieParticipant::state_hash(&gov), before_hash);

        // 重置应完全清空运行时状态并恢复初始档位
        gov.reset_pie_state();
        assert_eq!(gov.current_tick(), 0);
        assert_eq!(gov.available_tokens_bytes(), 0);
        assert_eq!(gov.pending_count(), 0);
        assert_eq!(gov.total_granted_bytes(), 0);
        assert_eq!(gov.total_completed_requests(), 0);
        assert_eq!(gov.active_profile(), BandwidthProfile::NormalCruise);

        // 恢复快照后必须与进入 PIE 前完全一致
        gov.restore_pie_snapshot();
        assert_eq!(PieParticipant::state_hash(&gov), before_hash);
        assert_eq!(gov.pending_count(), 1);
        assert!(gov.pending_request(500).is_some());
        assert!(gov.pending_request(999).is_none());
    }

    #[test]
    fn config_and_request_validation_and_saturation_guards() {
        let mut bad_cfg = test_config();
        bad_cfg.normal_cruise.bytes_per_tick = 0;
        assert_eq!(
            AssetStreamingBandwidthCapGovernor::new(bad_cfg).unwrap_err(),
            BandwidthCapError::ZeroBytesPerTick(BandwidthProfile::NormalCruise)
        );

        let mut bad_burst = test_config();
        bad_burst.cutscene_burst.burst_cap_bytes = 100;
        assert!(matches!(
            AssetStreamingBandwidthCapGovernor::new(bad_burst),
            Err(BandwidthCapError::BurstCapBelowTickRate {
                profile: BandwidthProfile::CutsceneBurst,
                ..
            })
        ));

        let mut bad_bps = test_config();
        bad_bps.background_throttle.emergency_reserve_bps = 10_001;
        assert_eq!(
            AssetStreamingBandwidthCapGovernor::new(bad_bps).unwrap_err(),
            BandwidthCapError::ReserveBpsOutOfRange {
                profile: BandwidthProfile::BackgroundThrottle,
                reserve_bps: 10_001,
            }
        );

        let mut zero_cap = test_config();
        zero_cap.max_pending_requests = 0;
        assert_eq!(
            AssetStreamingBandwidthCapGovernor::new(zero_cap).unwrap_err(),
            BandwidthCapError::ZeroMaxPendingRequests
        );

        // 极端大数不溢出校验
        let extreme_cfg = BandwidthCapConfig {
            normal_cruise: BandwidthTierSpec {
                bytes_per_tick: u64::MAX / 2,
                burst_cap_bytes: u64::MAX,
                emergency_reserve_bps: 5_000,
            },
            cutscene_burst: BandwidthTierSpec {
                bytes_per_tick: u64::MAX,
                burst_cap_bytes: u64::MAX,
                emergency_reserve_bps: 10_000,
            },
            background_throttle: BandwidthTierSpec {
                bytes_per_tick: 1,
                burst_cap_bytes: 1,
                emergency_reserve_bps: 0,
            },
            initial_profile: BandwidthProfile::NormalCruise,
            emergency_priority_threshold: PRIORITY_HIGH,
            max_pending_requests: 2,
        };
        let mut gov = AssetStreamingBandwidthCapGovernor::new(extreme_cfg).expect("extreme");
        assert_eq!(
            gov.enqueue_request(BandwidthLoadRequest {
                asset_id: 1,
                total_bytes: 0,
                priority: PRIORITY_NORMAL,
                distance_weight: 1,
            }),
            Err(BandwidthCapError::ZeroRequestBytes { asset_id: 1 })
        );
        gov.enqueue_request(BandwidthLoadRequest {
            asset_id: 1,
            total_bytes: u64::MAX,
            priority: PRIORITY_EMERGENCY,
            distance_weight: u32::MAX,
        })
        .expect("enqueue max");
        assert_eq!(
            gov.enqueue_request(BandwidthLoadRequest {
                asset_id: 1,
                total_bytes: 10,
                priority: PRIORITY_NORMAL,
                distance_weight: 1,
            }),
            Err(BandwidthCapError::DuplicateAssetRequest { asset_id: 1 })
        );
        let report = gov.advance_tick();
        assert_eq!(report.total_granted_bytes, u64::MAX / 2);
        assert_eq!(report.bandwidth_saturation_bps, 10_000);
    }
}

use std::fmt;

use unbound_engine_core::{Blake3Hasher, PieParticipant};

/// [`RagdollBlendRecoveryGovernor::state_hash`] 专属 BLAKE3 域隔离前缀。
pub const RAGDOLL_BLEND_RECOVERY_HASH_DOMAIN: &[u8] =
    b"unbound.animation.ragdoll_blend_recovery_governor.v1";

/// 物理混合权重的万分比满量程（`10_000` bps 对应 100% 物理布娃娃权重）。
pub const RAGDOLL_WEIGHT_BPS_SCALE: u16 = 10_000;

/// 布娃娃混合与起身恢复调度器所处的生命周期阶段。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RagdollPhase {
    /// 纯关键帧动画驱动阶段（物理权重为 `0`）。
    Animated,
    /// 受击倒地物理布娃娃驱动阶段（物理权重向 `10_000` bps 过渡并等待静止）。
    Ragdoll,
    /// 起身姿态恢复阶段（锁存起身朝向并将物理权重淡出回 `0`）。
    Recovering,
}

impl RagdollPhase {
    #[inline]
    const fn discriminant(self) -> u32 {
        match self {
            Self::Animated => 0,
            Self::Ragdoll => 1,
            Self::Recovering => 2,
        }
    }
}

/// 角色从布娃娃切入恢复阶段时锁存的起身姿态朝向。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GetUpPose {
    /// 骨盆朝上，采用仰卧起身动画。
    FaceUp,
    /// 骨盆朝下，采用俯卧起身动画。
    FaceDown,
}

impl GetUpPose {
    #[inline]
    const fn discriminant(self) -> u32 {
        match self {
            Self::FaceUp => 1,
            Self::FaceDown => 2,
        }
    }
}

/// [`RagdollBlendRecoveryGovernor`] 的纯整数确定性配置参数。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RagdollRecoveryConfig {
    /// 进入布娃娃阶段后的最短倒地保持时长（毫秒），未达此时长前禁止切入起身。
    pub min_ragdoll_ms: u32,
    /// 判定骨盆已趋于静止的线速度上限阈值（毫米/秒）。
    pub settle_speed_mm_per_sec: u32,
    /// 骨盆线速度需连续满足静止阈值的持续窗口时长（毫秒）。
    pub settle_hold_ms: u32,
    /// 触发布娃娃后物理权重混入至 `10_000` bps 的过渡时长（毫秒）；为 `0` 时触发即达满权重。
    pub blend_in_ms: u32,
    /// 切入恢复阶段后物理权重淡出回 `0` 的过渡时长（毫秒），必须大于 `0`。
    pub recovery_blend_out_ms: u32,
}

impl Default for RagdollRecoveryConfig {
    fn default() -> Self {
        Self {
            min_ragdoll_ms: 500,
            settle_speed_mm_per_sec: 150,
            settle_hold_ms: 300,
            blend_in_ms: 120,
            recovery_blend_out_ms: 400,
        }
    }
}

/// 每步推进后输出给动画混合器与角色状态机的只读结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RagdollStepOutput {
    /// 当前布娃娃生命周期阶段。
    pub phase: RagdollPhase,
    /// 当前物理驱动权重（万分比 `0..=10_000` bps）。
    pub physics_weight_bps: u16,
    /// 当前锁存的起身姿态；仅在 [`RagdollPhase::Recovering`] 阶段为 `Some`。
    pub get_up_pose: Option<GetUpPose>,
}

/// [`RagdollBlendRecoveryGovernor`] 构造或配置校验失败时返回的错误类型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RagdollGovernorError {
    /// 配置参数违反不变量，附带静态中文说明。
    InvalidConfig(&'static str),
}

impl fmt::Display for RagdollGovernorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(reason) => {
                write!(f, "布娃娃混合恢复调度器配置非法: {reason}")
            }
        }
    }
}

impl std::error::Error for RagdollGovernorError {}

/// 运行时内部状态快照，用于 PIE 零残留复位与快照恢复。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RagdollRuntimeState {
    /// 当前生命周期阶段。
    phase: RagdollPhase,
    /// 当前物理权重（`0..=10_000` bps）。
    physics_weight_bps: u16,
    /// 当前阶段开始混合时的起始权重（bps），保证二次受击或恢复切换无跳变。
    transition_start_weight_bps: u16,
    /// 当前阶段内混合过渡已累计时间（毫秒）。
    transition_elapsed_ms: u32,
    /// 布娃娃阶段累计倒地时长（毫秒）。
    ragdoll_elapsed_ms: u32,
    /// 骨盆速度连续满足静止阈值的累计时长（毫秒）。
    settle_elapsed_ms: u32,
    /// 恢复阶段锁存的起身姿态。
    get_up_pose: Option<GetUpPose>,
}

impl RagdollRuntimeState {
    #[inline]
    const fn initial() -> Self {
        Self {
            phase: RagdollPhase::Animated,
            physics_weight_bps: 0,
            transition_start_weight_bps: 0,
            transition_elapsed_ms: 0,
            ragdoll_elapsed_ms: 0,
            settle_elapsed_ms: 0,
            get_up_pose: None,
        }
    }
}

/// 纯整数确定性布娃娃受击混合与起身姿态恢复调度器。
///
/// 通过万分比整数权重（`0..=10_000` bps）与毫秒级计时器驱动
/// `Animated -> Ragdoll -> Recovering -> Animated` 状态机，支持静止窗口防误起身、
/// 仰卧/俯卧起身姿态锁存、恢复期二次受击无跳变打断、域隔离 BLAKE3 哈希及 PIE 零残留复位。
#[derive(Debug, Clone)]
pub struct RagdollBlendRecoveryGovernor {
    config: RagdollRecoveryConfig,
    state: RagdollRuntimeState,
    pie_snapshot: Option<RagdollRuntimeState>,
}

impl RagdollBlendRecoveryGovernor {
    /// 校验配置并创建新的布娃娃混合恢复调度器实例。
    ///
    /// 当 `config.recovery_blend_out_ms == 0` 时返回 [`RagdollGovernorError::InvalidConfig`]。
    pub fn new(config: RagdollRecoveryConfig) -> Result<Self, RagdollGovernorError> {
        validate_config(&config)?;
        Ok(Self {
            config,
            state: RagdollRuntimeState::initial(),
            pie_snapshot: None,
        })
    }

    /// 返回当前调度器的只读配置引用。
    #[must_use]
    pub fn config(&self) -> &RagdollRecoveryConfig {
        &self.config
    }

    /// 触发角色进入布娃娃受击状态。
    ///
    /// - 若 `blend_in_ms == 0`，物理权重立即跃迁至 `10_000` bps；
    /// - 若当前处于 [`RagdollPhase::Recovering`]（或 [`RagdollPhase::Ragdoll`]），
    ///   立即从当前 `physics_weight_bps` 无跳变地重新向 `10_000` bps 过渡，清空已锁存的 `get_up_pose`
    ///   并重置倒地与静止计时器。
    pub fn trigger_ragdoll(&mut self) {
        self.state.phase = RagdollPhase::Ragdoll;
        self.state.get_up_pose = None;
        self.state.ragdoll_elapsed_ms = 0;
        self.state.settle_elapsed_ms = 0;
        self.state.transition_elapsed_ms = 0;

        if self.config.blend_in_ms == 0 {
            self.state.physics_weight_bps = RAGDOLL_WEIGHT_BPS_SCALE;
            self.state.transition_start_weight_bps = RAGDOLL_WEIGHT_BPS_SCALE;
        } else {
            self.state.transition_start_weight_bps = self.state.physics_weight_bps;
        }
    }

    /// 按固定时间步 `dt_ms` 推进调度器状态机并返回最新混合输出。
    ///
    /// - `dt_ms`：本步时间增量（毫秒）；
    /// - `pelvis_speed_mm_per_sec`：骨盆当前线速度大小（毫米/秒）；
    /// - `pelvis_facing_up`：骨盆正面是否朝上（`true` 对应 [`GetUpPose::FaceUp`]，`false` 对应 [`GetUpPose::FaceDown`]）。
    pub fn step(
        &mut self,
        dt_ms: u32,
        pelvis_speed_mm_per_sec: u32,
        pelvis_facing_up: bool,
    ) -> RagdollStepOutput {
        match self.state.phase {
            RagdollPhase::Animated => {}
            RagdollPhase::Ragdoll => {
                self.step_ragdoll(dt_ms, pelvis_speed_mm_per_sec, pelvis_facing_up);
            }
            RagdollPhase::Recovering => {
                self.step_recovering(dt_ms);
            }
        }
        self.current_output()
    }

    /// 返回当前调度器的只读状态快照输出。
    #[must_use]
    pub fn current_output(&self) -> RagdollStepOutput {
        RagdollStepOutput {
            phase: self.state.phase,
            physics_weight_bps: self.state.physics_weight_bps,
            get_up_pose: self.state.get_up_pose,
        }
    }

    /// 计算包含专属域前缀、配置与完整内部状态机字段的 BLAKE3 确定性哈希。
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(RAGDOLL_BLEND_RECOVERY_HASH_DOMAIN);
        hasher.write_u32(self.config.min_ragdoll_ms);
        hasher.write_u32(self.config.settle_speed_mm_per_sec);
        hasher.write_u32(self.config.settle_hold_ms);
        hasher.write_u32(self.config.blend_in_ms);
        hasher.write_u32(self.config.recovery_blend_out_ms);
        hasher.write_u32(self.state.phase.discriminant());
        hasher.write_u32(u32::from(self.state.physics_weight_bps));
        hasher.write_u32(u32::from(self.state.transition_start_weight_bps));
        hasher.write_u32(self.state.transition_elapsed_ms);
        hasher.write_u32(self.state.ragdoll_elapsed_ms);
        hasher.write_u32(self.state.settle_elapsed_ms);
        let pose_tag = self
            .state
            .get_up_pose
            .map_or(0_u32, GetUpPose::discriminant);
        hasher.write_u32(pose_tag);
        hasher.finalize()
    }

    /// 复位运行时状态至初始 `Animated` 零权重态，保留不可变配置以实现 PIE 零残留。
    pub fn reset_for_pie(&mut self) {
        self.state = RagdollRuntimeState::initial();
    }

    /// 推进布娃娃阶段：线性混入物理权重、累计倒地与静止窗口时长，满足条件时锁存起身姿态并切入恢复阶段。
    fn step_ragdoll(&mut self, dt_ms: u32, pelvis_speed_mm_per_sec: u32, pelvis_facing_up: bool) {
        if self.config.blend_in_ms == 0 {
            self.state.physics_weight_bps = RAGDOLL_WEIGHT_BPS_SCALE;
        } else {
            let elapsed = self
                .state
                .transition_elapsed_ms
                .saturating_add(dt_ms)
                .min(self.config.blend_in_ms);
            self.state.transition_elapsed_ms = elapsed;
            let start = u64::from(self.state.transition_start_weight_bps);
            let delta = u64::from(
                RAGDOLL_WEIGHT_BPS_SCALE.saturating_sub(self.state.transition_start_weight_bps),
            );
            let duration = u64::from(self.config.blend_in_ms);
            let interpolated = start + (delta * u64::from(elapsed)) / duration;
            self.state.physics_weight_bps =
                interpolated.min(u64::from(RAGDOLL_WEIGHT_BPS_SCALE)) as u16;
        }

        self.state.ragdoll_elapsed_ms = self.state.ragdoll_elapsed_ms.saturating_add(dt_ms);

        let is_settled_speed = pelvis_speed_mm_per_sec <= self.config.settle_speed_mm_per_sec;
        if is_settled_speed {
            self.state.settle_elapsed_ms = self.state.settle_elapsed_ms.saturating_add(dt_ms);
        } else {
            self.state.settle_elapsed_ms = 0;
        }

        if is_settled_speed
            && self.state.ragdoll_elapsed_ms >= self.config.min_ragdoll_ms
            && self.state.settle_elapsed_ms >= self.config.settle_hold_ms
        {
            self.state.phase = RagdollPhase::Recovering;
            self.state.get_up_pose = Some(if pelvis_facing_up {
                GetUpPose::FaceUp
            } else {
                GetUpPose::FaceDown
            });
            self.state.transition_start_weight_bps = self.state.physics_weight_bps;
            self.state.transition_elapsed_ms = 0;
            self.state.ragdoll_elapsed_ms = 0;
            self.state.settle_elapsed_ms = 0;
        }
    }

    /// 推进恢复阶段：将物理权重从切入时的起始权重线性淡出至 `0`，结束后回到 `Animated` 阶段。
    fn step_recovering(&mut self, dt_ms: u32) {
        let duration_ms = self.config.recovery_blend_out_ms;
        let elapsed = self
            .state
            .transition_elapsed_ms
            .saturating_add(dt_ms)
            .min(duration_ms);
        self.state.transition_elapsed_ms = elapsed;

        if elapsed >= duration_ms {
            self.state = RagdollRuntimeState::initial();
            return;
        }

        let start = u64::from(self.state.transition_start_weight_bps);
        let duration = u64::from(duration_ms);
        let remaining = duration.saturating_sub(u64::from(elapsed));
        let interpolated = (start * remaining) / duration;
        self.state.physics_weight_bps =
            interpolated.min(u64::from(RAGDOLL_WEIGHT_BPS_SCALE)) as u16;
    }
}

impl PieParticipant for RagdollBlendRecoveryGovernor {
    fn participant_name(&self) -> &'static str {
        "ragdoll_blend_recovery_governor"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(self.state);
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.state = snapshot;
        } else {
            self.reset_for_pie();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

fn validate_config(config: &RagdollRecoveryConfig) -> Result<(), RagdollGovernorError> {
    if config.recovery_blend_out_ms == 0 {
        return Err(RagdollGovernorError::InvalidConfig(
            "recovery_blend_out_ms 必须大于 0",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn 配置校验拒绝零恢复淡出时长并允许零混入时长() {
        let invalid = RagdollRecoveryConfig {
            recovery_blend_out_ms: 0,
            ..RagdollRecoveryConfig::default()
        };
        let err = RagdollBlendRecoveryGovernor::new(invalid).unwrap_err();
        assert!(matches!(err, RagdollGovernorError::InvalidConfig(_)));
        assert!(!err.to_string().is_empty());

        let instant_in = RagdollRecoveryConfig {
            blend_in_ms: 0,
            ..RagdollRecoveryConfig::default()
        };
        let mut gov = RagdollBlendRecoveryGovernor::new(instant_in).unwrap();
        assert_eq!(
            gov.current_output(),
            RagdollStepOutput {
                phase: RagdollPhase::Animated,
                physics_weight_bps: 0,
                get_up_pose: None,
            }
        );
        gov.trigger_ragdoll();
        assert_eq!(
            gov.current_output(),
            RagdollStepOutput {
                phase: RagdollPhase::Ragdoll,
                physics_weight_bps: RAGDOLL_WEIGHT_BPS_SCALE,
                get_up_pose: None,
            }
        );
    }

    #[test]
    fn 静止窗口速度超阈时清零计时防止误起身() {
        let cfg = RagdollRecoveryConfig {
            min_ragdoll_ms: 200,
            settle_speed_mm_per_sec: 100,
            settle_hold_ms: 150,
            blend_in_ms: 100,
            recovery_blend_out_ms: 200,
        };
        let mut gov = RagdollBlendRecoveryGovernor::new(cfg).unwrap();
        gov.trigger_ragdoll();

        // 累计 100ms 静止但未达 min_ragdoll_ms 与 settle_hold_ms。
        let out = gov.step(100, 50, true);
        assert_eq!(out.phase, RagdollPhase::Ragdoll);
        assert_eq!(out.physics_weight_bps, 10_000);
        assert_eq!(out.get_up_pose, None);

        // 速度突然超阈（101 > 100），静止计时清零，即便倒地已满 200ms 也不得起身。
        let out = gov.step(100, 101, true);
        assert_eq!(out.phase, RagdollPhase::Ragdoll);
        assert_eq!(out.get_up_pose, None);

        // 需重新连续静止 150ms：前 100ms 仍停留在 Ragdoll。
        let out = gov.step(100, 100, false);
        assert_eq!(out.phase, RagdollPhase::Ragdoll);

        // 再经过 50ms 恰好达到 settle_hold_ms，锁存俯卧姿态并切入 Recovering。
        let out = gov.step(50, 80, false);
        assert_eq!(out.phase, RagdollPhase::Recovering);
        assert_eq!(out.physics_weight_bps, 10_000);
        assert_eq!(out.get_up_pose, Some(GetUpPose::FaceDown));
    }

    #[test]
    fn 恢复期二次受击从当前权重无跳变重新混入并清空起身姿态() {
        let cfg = RagdollRecoveryConfig {
            min_ragdoll_ms: 100,
            settle_speed_mm_per_sec: 100,
            settle_hold_ms: 100,
            blend_in_ms: 200,
            recovery_blend_out_ms: 400,
        };
        let mut gov = RagdollBlendRecoveryGovernor::new(cfg).unwrap();
        gov.trigger_ragdoll();
        gov.step(200, 0, true);
        assert_eq!(gov.current_output().phase, RagdollPhase::Recovering);
        assert_eq!(gov.current_output().get_up_pose, Some(GetUpPose::FaceUp));

        // 恢复进行到一半：400ms 中的 200ms，权重淡出至 5_000 bps。
        let mid = gov.step(200, 0, false);
        assert_eq!(mid.phase, RagdollPhase::Recovering);
        assert_eq!(mid.physics_weight_bps, 5_000);
        assert_eq!(mid.get_up_pose, Some(GetUpPose::FaceUp));

        // 二次受击打断：权重保持 5_000 无跳变，清空 get_up_pose。
        gov.trigger_ragdoll();
        assert_eq!(
            gov.current_output(),
            RagdollStepOutput {
                phase: RagdollPhase::Ragdoll,
                physics_weight_bps: 5_000,
                get_up_pose: None,
            }
        );

        // 经过 100ms（blend_in_ms 的一半），权重平滑升至 7_500 bps。
        let reblend = gov.step(100, 500, true);
        assert_eq!(reblend.phase, RagdollPhase::Ragdoll);
        assert_eq!(reblend.physics_weight_bps, 7_500);
        assert_eq!(reblend.get_up_pose, None);

        // 再经过 100ms 达到满权重 10_000 bps。
        let full = gov.step(100, 500, true);
        assert_eq!(full.phase, RagdollPhase::Ragdoll);
        assert_eq!(full.physics_weight_bps, 10_000);
    }

    #[test]
    fn 极大时间步与零时间步不溢出且不触发异常() {
        let cfg = RagdollRecoveryConfig {
            min_ragdoll_ms: u32::MAX,
            settle_speed_mm_per_sec: u32::MAX,
            settle_hold_ms: u32::MAX,
            blend_in_ms: u32::MAX,
            recovery_blend_out_ms: u32::MAX,
        };
        let mut gov = RagdollBlendRecoveryGovernor::new(cfg).unwrap();
        gov.trigger_ragdoll();

        let z = gov.step(0, 0, true);
        assert_eq!(z.phase, RagdollPhase::Ragdoll);
        assert_eq!(z.physics_weight_bps, 0);

        let enter_rec = gov.step(u32::MAX, 0, true);
        assert_eq!(enter_rec.phase, RagdollPhase::Recovering);
        assert_eq!(enter_rec.physics_weight_bps, RAGDOLL_WEIGHT_BPS_SCALE);
        assert_eq!(enter_rec.get_up_pose, Some(GetUpPose::FaceUp));

        let done = gov.step(u32::MAX, 0, false);
        assert_eq!(done.phase, RagdollPhase::Animated);
        assert_eq!(done.physics_weight_bps, 0);
        assert_eq!(done.get_up_pose, None);
    }

    #[test]
    fn pie_快照与复位零残留且状态哈希一致() {
        let cfg = RagdollRecoveryConfig::default();
        let fresh_hash = RagdollBlendRecoveryGovernor::new(cfg).unwrap().state_hash();

        let mut gov = RagdollBlendRecoveryGovernor::new(cfg).unwrap();
        gov.trigger_ragdoll();
        gov.step(60, 200, true);
        let mid_hash = PieParticipant::state_hash(&gov);
        assert_ne!(mid_hash, fresh_hash);

        gov.capture_pie_snapshot();
        gov.step(600, 0, false);
        assert_ne!(gov.state_hash(), mid_hash);

        gov.reset_pie_state();
        assert_eq!(gov.state_hash(), fresh_hash);
        assert_eq!(gov.current_output().phase, RagdollPhase::Animated);
        assert_eq!(gov.current_output().physics_weight_bps, 0);

        gov.restore_pie_snapshot();
        assert_eq!(gov.participant_name(), "ragdoll_blend_recovery_governor");
        assert_eq!(gov.state_hash(), mid_hash);
    }
}

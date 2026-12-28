use std::collections::BTreeMap;
use std::fmt;

use unbound_engine_core::Blake3Hasher;
use unbound_engine_core::pie::PieParticipant;

/// 域隔离 BLAKE3 哈希前缀（固定字节序列，禁止变更语义）。
pub const ADAPTIVE_TRIGGER_RESISTANCE_CURVE_HASH_DOMAIN: &[u8] =
    b"unbound.input.adaptive_trigger_resistance_curve.v1";

/// 万分比满量程（100.00% = 10_000 bps）。
pub const TRIGGER_BPS_SCALE: u16 = 10_000;

/// 手柄扳机侧别（左/右）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TriggerSide {
    Left,
    Right,
}

impl TriggerSide {
    const fn tag(self) -> u32 {
        match self {
            Self::Left => 1,
            Self::Right => 2,
        }
    }
}

/// 扳机通道唯一键（玩家槽位 + 左/右扳机）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TriggerChannelKey {
    pub player_id: u32,
    pub side: TriggerSide,
}

/// 分段线性阻力曲线控制节点（纯整数万分比 `0..=10_000`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResistanceControlPoint {
    pub travel_bps: u16,
    pub force_bps: u16,
}

/// 单个扳机通道的阻力曲线与击发墙脉冲配置。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TriggerProfile {
    pub points: Vec<ResistanceControlPoint>,
    pub break_wall_travel_bps: u16,
    pub reset_travel_bps: u16,
    pub break_pulse_force_bps: u16,
    pub break_pulse_ticks: u16,
}

impl TriggerProfile {
    /// 校验曲线节点单调性、端点覆盖、万分比范围与滞回击发墙阈值。
    pub fn validate(&self) -> Result<(), AdaptiveTriggerError> {
        if self.points.len() < 2 {
            return Err(AdaptiveTriggerError::InvalidProfile(
                "points must contain at least 2 control points",
            ));
        }
        if self.points[0].travel_bps != 0 {
            return Err(AdaptiveTriggerError::InvalidProfile(
                "first control point travel_bps must be 0",
            ));
        }
        if self.points[self.points.len() - 1].travel_bps != TRIGGER_BPS_SCALE {
            return Err(AdaptiveTriggerError::InvalidProfile(
                "last control point travel_bps must be 10_000",
            ));
        }

        let mut prev_travel: Option<u16> = None;
        for point in &self.points {
            if point.travel_bps > TRIGGER_BPS_SCALE {
                return Err(AdaptiveTriggerError::InvalidProfile(
                    "control point travel_bps must not exceed 10_000",
                ));
            }
            if point.force_bps > TRIGGER_BPS_SCALE {
                return Err(AdaptiveTriggerError::InvalidProfile(
                    "control point force_bps must not exceed 10_000",
                ));
            }
            if let Some(prev) = prev_travel
                && point.travel_bps <= prev
            {
                return Err(AdaptiveTriggerError::InvalidProfile(
                    "control point travel_bps must be strictly increasing",
                ));
            }
            prev_travel = Some(point.travel_bps);
        }

        if self.break_wall_travel_bps > TRIGGER_BPS_SCALE {
            return Err(AdaptiveTriggerError::InvalidProfile(
                "break_wall_travel_bps must not exceed 10_000",
            ));
        }
        if self.reset_travel_bps >= self.break_wall_travel_bps {
            return Err(AdaptiveTriggerError::InvalidProfile(
                "reset_travel_bps must be strictly less than break_wall_travel_bps",
            ));
        }
        if self.break_pulse_force_bps > TRIGGER_BPS_SCALE {
            return Err(AdaptiveTriggerError::InvalidProfile(
                "break_pulse_force_bps must not exceed 10_000",
            ));
        }

        Ok(())
    }

    fn evaluate_base_force_bps(&self, clamped_travel_bps: u16) -> u16 {
        let idx = self
            .points
            .partition_point(|p| p.travel_bps < clamped_travel_bps);
        if idx == 0 {
            return self.points[0].force_bps;
        }
        if idx >= self.points.len() {
            return self.points[self.points.len() - 1].force_bps;
        }
        let p0 = self.points[idx - 1];
        let p1 = self.points[idx];
        if clamped_travel_bps == p1.travel_bps || p1.travel_bps <= p0.travel_bps {
            return p1.force_bps;
        }

        let x = i128::from(clamped_travel_bps);
        let x0 = i128::from(p0.travel_bps);
        let x1 = i128::from(p1.travel_bps);
        let f0 = i128::from(p0.force_bps);
        let f1 = i128::from(p1.force_bps);
        let interp = f0 + (f1 - f0) * (x - x0) / (x1 - x0);
        interp.clamp(0, i128::from(TRIGGER_BPS_SCALE)) as u16
    }

    fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.points.len() as u64);
        for point in &self.points {
            hasher.write_u32(u32::from(point.travel_bps));
            hasher.write_u32(u32::from(point.force_bps));
        }
        hasher.write_u32(u32::from(self.break_wall_travel_bps));
        hasher.write_u32(u32::from(self.reset_travel_bps));
        hasher.write_u32(u32::from(self.break_pulse_force_bps));
        hasher.write_u32(u32::from(self.break_pulse_ticks));
    }
}

/// 供底层手柄驱动消费的自适应扳机反馈指令。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TriggerFeedbackCommand {
    pub channel: TriggerChannelKey,
    pub base_force_bps: u16,
    pub pulse_force_bps: u16,
    pub total_force_bps: u16,
    pub wall_broken: bool,
    pub just_broke_wall: bool,
}

/// 自适应扳机阻力曲线求值器错误类型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdaptiveTriggerError {
    InvalidProfile(&'static str),
    CapacityExceeded,
    ChannelNotConfigured(TriggerChannelKey),
}

impl fmt::Display for AdaptiveTriggerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidProfile(reason) => write!(f, "invalid adaptive trigger profile: {reason}"),
            Self::CapacityExceeded => f.write_str("adaptive trigger channel capacity exceeded"),
            Self::ChannelNotConfigured(key) => write!(
                f,
                "adaptive trigger channel not configured: player={} side={:?}",
                key.player_id, key.side
            ),
        }
    }
}

impl std::error::Error for AdaptiveTriggerError {}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ChannelSlot {
    profile: TriggerProfile,
    wall_broken: bool,
    remaining_pulse_ticks: u32,
}

impl ChannelSlot {
    fn new(profile: TriggerProfile) -> Self {
        Self {
            profile,
            wall_broken: false,
            remaining_pulse_ticks: 0,
        }
    }

    fn reset_runtime(&mut self) {
        self.wall_broken = false;
        self.remaining_pulse_ticks = 0;
    }

    fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        self.profile.write_blake3(hasher);
        hasher.write_bool(self.wall_broken);
        hasher.write_u32(self.remaining_pulse_ticks);
    }
}

#[derive(Debug, Clone)]
struct CurvePieSnapshot {
    profiles: BTreeMap<TriggerChannelKey, TriggerProfile>,
}

/// 确定性自适应扳机阻力曲线与行程触觉求值器。
#[derive(Debug, Clone)]
pub struct AdaptiveTriggerResistanceCurve {
    max_channels: usize,
    channels: BTreeMap<TriggerChannelKey, ChannelSlot>,
    pie_snapshot: Option<CurvePieSnapshot>,
}

impl AdaptiveTriggerResistanceCurve {
    /// 创建具备通道容量上限的求值器实例。
    pub fn new(max_channels: usize) -> Result<Self, AdaptiveTriggerError> {
        if max_channels == 0 {
            return Err(AdaptiveTriggerError::InvalidProfile(
                "max_channels must be greater than 0",
            ));
        }
        Ok(Self {
            max_channels,
            channels: BTreeMap::new(),
            pie_snapshot: None,
        })
    }

    /// 配置或更新指定通道的阻力曲线（更新时重置该通道运行时状态）。
    pub fn set_profile(
        &mut self,
        channel: TriggerChannelKey,
        profile: TriggerProfile,
    ) -> Result<(), AdaptiveTriggerError> {
        profile.validate()?;
        if !self.channels.contains_key(&channel) && self.channels.len() >= self.max_channels {
            return Err(AdaptiveTriggerError::CapacityExceeded);
        }
        self.channels.insert(channel, ChannelSlot::new(profile));
        Ok(())
    }

    /// 采样单次固定步长行程并生成确定性硬件反馈指令。
    pub fn sample(
        &mut self,
        channel: TriggerChannelKey,
        raw_travel_bps: u16,
    ) -> Result<TriggerFeedbackCommand, AdaptiveTriggerError> {
        let slot = self
            .channels
            .get_mut(&channel)
            .ok_or(AdaptiveTriggerError::ChannelNotConfigured(channel))?;

        let travel = raw_travel_bps.min(TRIGGER_BPS_SCALE);
        let base_force_bps = slot.profile.evaluate_base_force_bps(travel);

        let mut just_broke_wall = false;
        if !slot.wall_broken {
            if travel >= slot.profile.break_wall_travel_bps {
                slot.wall_broken = true;
                just_broke_wall = true;
                slot.remaining_pulse_ticks = u32::from(slot.profile.break_pulse_ticks);
            }
        } else if travel <= slot.profile.reset_travel_bps {
            slot.wall_broken = false;
        }

        let pulse_force_bps = if slot.remaining_pulse_ticks > 0 {
            slot.remaining_pulse_ticks -= 1;
            slot.profile.break_pulse_force_bps
        } else {
            0
        };

        let total_force_bps = (u32::from(base_force_bps) + u32::from(pulse_force_bps))
            .min(u32::from(TRIGGER_BPS_SCALE)) as u16;

        Ok(TriggerFeedbackCommand {
            channel,
            base_force_bps,
            pulse_force_bps,
            total_force_bps,
            wall_broken: slot.wall_broken,
            just_broke_wall,
        })
    }

    /// 将完整配置与通道运行时状态按 `BTreeMap` 确定性键序写入 BLAKE3 哈希器。
    pub fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_bytes(ADAPTIVE_TRIGGER_RESISTANCE_CURVE_HASH_DOMAIN);
        hasher.write_u64(self.max_channels as u64);
        hasher.write_u64(self.channels.len() as u64);
        for (key, slot) in &self.channels {
            hasher.write_u32(key.player_id);
            hasher.write_u32(key.side.tag());
            slot.write_blake3(hasher);
        }
    }

    /// 计算域隔离 BLAKE3 状态指纹。
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        self.write_blake3(&mut hasher);
        hasher.finalize()
    }

    /// 清空所有通道的击发墙与未完成脉冲运行时状态，保证 PIE 重启零残留。
    pub fn reset_for_pie(&mut self) {
        for slot in self.channels.values_mut() {
            slot.reset_runtime();
        }
    }
}

impl PieParticipant for AdaptiveTriggerResistanceCurve {
    fn participant_name(&self) -> &'static str {
        "adaptive_trigger_resistance_curve"
    }

    fn capture_pie_snapshot(&mut self) {
        let profiles = self
            .channels
            .iter()
            .map(|(&key, slot)| (key, slot.profile.clone()))
            .collect();
        self.pie_snapshot = Some(CurvePieSnapshot { profiles });
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.channels = snapshot
                .profiles
                .into_iter()
                .map(|(key, profile)| (key, ChannelSlot::new(profile)))
                .collect();
        }
        self.reset_for_pie();
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_two_stage_profile() -> TriggerProfile {
        TriggerProfile {
            points: vec![
                ResistanceControlPoint {
                    travel_bps: 0,
                    force_bps: 1_000,
                },
                ResistanceControlPoint {
                    travel_bps: 6_000,
                    force_bps: 7_000,
                },
                ResistanceControlPoint {
                    travel_bps: 10_000,
                    force_bps: 3_000,
                },
            ],
            break_wall_travel_bps: 7_500,
            reset_travel_bps: 4_000,
            break_pulse_force_bps: 4_500,
            break_pulse_ticks: 2,
        }
    }

    #[test]
    fn rejects_zero_capacity_and_invalid_profiles() {
        assert!(matches!(
            AdaptiveTriggerResistanceCurve::new(0),
            Err(AdaptiveTriggerError::InvalidProfile(_))
        ));

        let mut curve = AdaptiveTriggerResistanceCurve::new(2).unwrap_or_else(|_| unreachable!());
        let ch = TriggerChannelKey {
            player_id: 0,
            side: TriggerSide::Right,
        };

        // 少于 2 个节点
        let mut p = sample_two_stage_profile();
        p.points.truncate(1);
        assert!(matches!(
            curve.set_profile(ch, p),
            Err(AdaptiveTriggerError::InvalidProfile(_))
        ));

        // 首节点不为 0
        let mut p = sample_two_stage_profile();
        p.points[0].travel_bps = 100;
        assert!(matches!(
            curve.set_profile(ch, p),
            Err(AdaptiveTriggerError::InvalidProfile(_))
        ));

        // 末节点不为 10_000
        let mut p = sample_two_stage_profile();
        p.points[2].travel_bps = 9_999;
        assert!(matches!(
            curve.set_profile(ch, p),
            Err(AdaptiveTriggerError::InvalidProfile(_))
        ));

        // 非严格递增
        let mut p = sample_two_stage_profile();
        p.points[1].travel_bps = 0;
        assert!(matches!(
            curve.set_profile(ch, p),
            Err(AdaptiveTriggerError::InvalidProfile(_))
        ));

        // 阻力超 10_000
        let mut p = sample_two_stage_profile();
        p.points[1].force_bps = 10_001;
        assert!(matches!(
            curve.set_profile(ch, p),
            Err(AdaptiveTriggerError::InvalidProfile(_))
        ));

        // reset >= break_wall
        let mut p = sample_two_stage_profile();
        p.reset_travel_bps = p.break_wall_travel_bps;
        assert!(matches!(
            curve.set_profile(ch, p),
            Err(AdaptiveTriggerError::InvalidProfile(_))
        ));

        // break_wall > 10_000
        let mut p = sample_two_stage_profile();
        p.break_wall_travel_bps = 10_001;
        assert!(matches!(
            curve.set_profile(ch, p),
            Err(AdaptiveTriggerError::InvalidProfile(_))
        ));

        // break_pulse_force > 10_000
        let mut p = sample_two_stage_profile();
        p.break_pulse_force_bps = 10_001;
        assert!(matches!(
            curve.set_profile(ch, p),
            Err(AdaptiveTriggerError::InvalidProfile(_))
        ));
    }

    #[test]
    fn piecewise_linear_interpolation_and_input_clamping() {
        let mut curve = AdaptiveTriggerResistanceCurve::new(2).unwrap_or_else(|_| unreachable!());
        let ch = TriggerChannelKey {
            player_id: 1,
            side: TriggerSide::Left,
        };
        assert!(curve.set_profile(ch, sample_two_stage_profile()).is_ok());

        // 0 -> 1_000
        let c0 = curve.sample(ch, 0).unwrap_or_else(|_| unreachable!());
        assert_eq!(c0.base_force_bps, 1_000);
        assert_eq!(c0.total_force_bps, 1_000);
        assert!(!c0.wall_broken);

        // 3_000 位于 [0..6_000] 中点 -> (1_000 + 7_000) / 2 = 4_000
        let c_mid = curve.sample(ch, 3_000).unwrap_or_else(|_| unreachable!());
        assert_eq!(c_mid.base_force_bps, 4_000);

        // 超限输入 65_535 钳位至 10_000 -> base_force_bps = 3_000，并触发击发墙脉冲 4_500
        let c_over = curve
            .sample(ch, u16::MAX)
            .unwrap_or_else(|_| unreachable!());
        assert_eq!(c_over.base_force_bps, 3_000);
        assert_eq!(c_over.pulse_force_bps, 4_500);
        assert_eq!(c_over.total_force_bps, 7_500);
        assert!(c_over.wall_broken);
        assert!(c_over.just_broke_wall);
    }

    #[test]
    fn hysteresis_break_wall_pulse_and_total_force_clamping() {
        let mut curve = AdaptiveTriggerResistanceCurve::new(1).unwrap_or_else(|_| unreachable!());
        let ch = TriggerChannelKey {
            player_id: 0,
            side: TriggerSide::Right,
        };
        let profile = TriggerProfile {
            points: vec![
                ResistanceControlPoint {
                    travel_bps: 0,
                    force_bps: 2_000,
                },
                ResistanceControlPoint {
                    travel_bps: 10_000,
                    force_bps: 8_000,
                },
            ],
            break_wall_travel_bps: 8_000,
            reset_travel_bps: 5_000,
            break_pulse_force_bps: 6_000,
            break_pulse_ticks: 2,
        };
        assert!(curve.set_profile(ch, profile).is_ok());

        // 击破墙：base = 2000 + 6000*0.8 = 6800, pulse = 6000 -> total 钳位到 10_000
        let s1 = curve.sample(ch, 8_000).unwrap_or_else(|_| unreachable!());
        assert_eq!(s1.base_force_bps, 6_800);
        assert_eq!(s1.pulse_force_bps, 6_000);
        assert_eq!(s1.total_force_bps, 10_000);
        assert!(s1.wall_broken);
        assert!(s1.just_broke_wall);

        // 在滞回带内抖动（6_000 > 5_000）：保持 wall_broken = true，不重复触发 just_broke_wall，消耗第 2 tick 脉冲
        let s2 = curve.sample(ch, 6_000).unwrap_or_else(|_| unreachable!());
        assert!(s2.wall_broken);
        assert!(!s2.just_broke_wall);
        assert_eq!(s2.pulse_force_bps, 6_000);

        // 第 3 tick：脉冲耗尽归零，仍在滞回带内
        let s3 = curve.sample(ch, 8_500).unwrap_or_else(|_| unreachable!());
        assert!(s3.wall_broken);
        assert!(!s3.just_broke_wall);
        assert_eq!(s3.pulse_force_bps, 0);

        // 回落至 reset_travel_bps 以下复位
        let s4 = curve.sample(ch, 5_000).unwrap_or_else(|_| unreachable!());
        assert!(!s4.wall_broken);
        assert!(!s4.just_broke_wall);

        // 再次突破墙应重新触发
        let s5 = curve.sample(ch, 8_000).unwrap_or_else(|_| unreachable!());
        assert!(s5.wall_broken);
        assert!(s5.just_broke_wall);
        assert_eq!(s5.pulse_force_bps, 6_000);
    }

    #[test]
    fn reset_for_pie_and_pie_participant_zero_residual() {
        let mut curve = AdaptiveTriggerResistanceCurve::new(2).unwrap_or_else(|_| unreachable!());
        let ch = TriggerChannelKey {
            player_id: 0,
            side: TriggerSide::Left,
        };
        assert!(curve.set_profile(ch, sample_two_stage_profile()).is_ok());

        let baseline_hash = curve.state_hash();
        curve.capture_pie_snapshot();

        let _ = curve.sample(ch, 9_000);
        assert_ne!(curve.state_hash(), baseline_hash);

        curve.reset_for_pie();
        assert_eq!(curve.state_hash(), baseline_hash);

        let extra = TriggerChannelKey {
            player_id: 1,
            side: TriggerSide::Right,
        };
        assert!(curve.set_profile(extra, sample_two_stage_profile()).is_ok());
        let _ = curve.sample(extra, 9_500);
        assert_ne!(curve.state_hash(), baseline_hash);

        curve.reset_pie_state();
        curve.restore_pie_snapshot();
        assert_eq!(curve.state_hash(), baseline_hash);
        assert_eq!(
            curve.sample(extra, 0),
            Err(AdaptiveTriggerError::ChannelNotConfigured(extra))
        );
    }
}

use std::collections::BTreeMap;

use unbound_engine_core::DeterministicRng;

use crate::protocol::NetPacket;
use crate::types::{NetError, PPM_SCALE, PlayerHandle};

const NEAR_SCHEDULE_SLOTS: usize = 64;
const MAX_FREE_FAR_BATCHES: usize = 64;

pub trait NetTransport {
    fn send(&mut self, from: PlayerHandle, to: PlayerHandle, packet: NetPacket);

    fn poll_recv(&mut self, receiver: PlayerHandle) -> Vec<(PlayerHandle, NetPacket)>;

    fn poll_recv_into(&mut self, receiver: PlayerHandle, out: &mut Vec<(PlayerHandle, NetPacket)>) {
        out.clear();
        out.extend(self.poll_recv(receiver));
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetLinkProfile {
    pub base_latency_ticks: u32,
    pub jitter_ticks: u32,
    pub loss_rate_ppm: u32,
    pub reorder_rate_ppm: u32,
    pub duplicate_rate_ppm: u32,
    pub burst_loss_len: u32,
    pub blackout_windows: Vec<(u64, u64)>,
}

impl NetLinkProfile {
    #[must_use]
    pub fn ideal() -> Self {
        Self {
            base_latency_ticks: 0,
            jitter_ticks: 0,
            loss_rate_ppm: 0,
            reorder_rate_ppm: 0,
            duplicate_rate_ppm: 0,
            burst_loss_len: 0,
            blackout_windows: Vec::new(),
        }
    }

    pub fn validate(&self) -> Result<(), NetError> {
        if self.loss_rate_ppm > PPM_SCALE {
            return Err(NetError::InvalidLinkProfile {
                field: "loss_rate_ppm",
                reason: format!("must be <= {PPM_SCALE}, got {}", self.loss_rate_ppm),
            });
        }
        if self.reorder_rate_ppm > PPM_SCALE {
            return Err(NetError::InvalidLinkProfile {
                field: "reorder_rate_ppm",
                reason: format!("must be <= {PPM_SCALE}, got {}", self.reorder_rate_ppm),
            });
        }
        if self.duplicate_rate_ppm > PPM_SCALE {
            return Err(NetError::InvalidLinkProfile {
                field: "duplicate_rate_ppm",
                reason: format!("must be <= {PPM_SCALE}, got {}", self.duplicate_rate_ppm),
            });
        }
        for &(start, end) in &self.blackout_windows {
            if start > end {
                return Err(NetError::InvalidLinkProfile {
                    field: "blackout_windows",
                    reason: format!("window start {start} exceeds end {end}"),
                });
            }
        }
        Ok(())
    }

    #[must_use]
    pub fn is_in_blackout(&self, tick: u64) -> bool {
        self.blackout_windows
            .iter()
            .any(|&(start, end)| (start..=end).contains(&tick))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NetSimStats {
    pub sent_packets: u64,
    pub delivered_packets: u64,
    pub dropped_loss_packets: u64,
    pub dropped_burst_packets: u64,
    pub dropped_blackout_packets: u64,
    pub reordered_packets: u64,
    pub duplicated_packets: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ScheduledPacket {
    seq: u64,
    from: PlayerHandle,
    to: PlayerHandle,
    packet: NetPacket,
}

#[derive(Debug, Clone)]
pub struct InMemoryNetSim {
    rng: DeterministicRng,
    current_tick: u64,
    next_deliver_tick: u64,
    next_seq: u64,
    default_profile: NetLinkProfile,
    link_profiles: BTreeMap<(PlayerHandle, PlayerHandle), NetLinkProfile>,
    burst_remaining: BTreeMap<(PlayerHandle, PlayerHandle), u32>,
    near_slots: Vec<Vec<ScheduledPacket>>,
    far_scheduled: BTreeMap<u64, Vec<ScheduledPacket>>,
    free_far_batches: Vec<Vec<ScheduledPacket>>,
    inboxes: BTreeMap<PlayerHandle, Vec<(PlayerHandle, NetPacket)>>,
    stats: NetSimStats,
}

impl InMemoryNetSim {
    pub fn new(seed: u64, default_profile: NetLinkProfile) -> Result<Self, NetError> {
        default_profile.validate()?;
        Ok(Self {
            rng: DeterministicRng::new(seed),
            current_tick: 0,
            next_deliver_tick: 0,
            next_seq: 0,
            default_profile,
            link_profiles: BTreeMap::new(),
            burst_remaining: BTreeMap::new(),
            near_slots: (0..NEAR_SCHEDULE_SLOTS).map(|_| Vec::new()).collect(),
            far_scheduled: BTreeMap::new(),
            free_far_batches: Vec::new(),
            inboxes: BTreeMap::new(),
            stats: NetSimStats::default(),
        })
    }

    pub fn set_link_profile(
        &mut self,
        from: PlayerHandle,
        to: PlayerHandle,
        profile: NetLinkProfile,
    ) -> Result<(), NetError> {
        profile.validate()?;
        self.link_profiles.insert((from, to), profile);
        Ok(())
    }

    pub fn set_bidirectional_link_profile(
        &mut self,
        a: PlayerHandle,
        b: PlayerHandle,
        profile: NetLinkProfile,
    ) -> Result<(), NetError> {
        profile.validate()?;
        self.link_profiles.insert((a, b), profile.clone());
        self.link_profiles.insert((b, a), profile);
        Ok(())
    }

    pub fn clear_link_profile(&mut self, from: PlayerHandle, to: PlayerHandle) {
        self.link_profiles.remove(&(from, to));
    }

    #[must_use]
    pub fn link_profile(&self, from: PlayerHandle, to: PlayerHandle) -> &NetLinkProfile {
        self.link_profiles
            .get(&(from, to))
            .unwrap_or(&self.default_profile)
    }

    #[must_use]
    pub const fn current_tick(&self) -> u64 {
        self.current_tick
    }

    #[must_use]
    pub const fn stats(&self) -> &NetSimStats {
        &self.stats
    }

    #[must_use]
    pub fn pending_packet_count(&self) -> usize {
        let near: usize = self.near_slots.iter().map(Vec::len).sum();
        let far: usize = self.far_scheduled.values().map(Vec::len).sum();
        near + far
    }

    pub fn flush_current_tick(&mut self) {
        self.deliver_due_packets();
    }

    pub fn advance_tick(&mut self) {
        self.current_tick = self.current_tick.saturating_add(1);
        self.deliver_due_packets();
    }

    pub fn advance_ticks(&mut self, ticks: u64) {
        for _ in 0..ticks {
            self.advance_tick();
        }
    }

    fn push_scheduled(&mut self, delivery_tick: u64, item: ScheduledPacket) {
        if delivery_tick.saturating_sub(self.current_tick) < NEAR_SCHEDULE_SLOTS as u64 {
            let slot = (delivery_tick % (NEAR_SCHEDULE_SLOTS as u64)) as usize;
            self.near_slots[slot].push(item);
        } else {
            let free_batches = &mut self.free_far_batches;
            self.far_scheduled
                .entry(delivery_tick)
                .or_insert_with(|| free_batches.pop().unwrap_or_default())
                .push(item);
        }
    }

    fn deliver_due_packets(&mut self) {
        for tick in self.next_deliver_tick..=self.current_tick {
            let slot = (tick % (NEAR_SCHEDULE_SLOTS as u64)) as usize;
            if let Some(mut far_batch) = self.far_scheduled.remove(&tick) {
                self.near_slots[slot].extend(far_batch.drain(..));
                if self.free_far_batches.len() < MAX_FREE_FAR_BATCHES {
                    self.free_far_batches.push(far_batch);
                }
            }

            let batch = &mut self.near_slots[slot];
            if batch.is_empty() {
                continue;
            }
            // `seq` is strictly unique per packet, so unstable sort is bit-identical and zero-alloc.
            batch.sort_unstable_by_key(|item| item.seq);
            for item in batch.drain(..) {
                self.inboxes
                    .entry(item.to)
                    .or_default()
                    .push((item.from, item.packet));
                self.stats.delivered_packets = self.stats.delivered_packets.saturating_add(1);
            }
        }
        self.next_deliver_tick = self.current_tick;
    }

    fn roll_ppm(&mut self, ppm: u32) -> bool {
        if ppm == 0 {
            return false;
        }
        if ppm >= PPM_SCALE {
            return true;
        }
        (self.rng.next_u64() % u64::from(PPM_SCALE)) < u64::from(ppm)
    }

    fn alloc_seq(&mut self) -> u64 {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        seq
    }
}

impl NetTransport for InMemoryNetSim {
    fn send(&mut self, from: PlayerHandle, to: PlayerHandle, packet: NetPacket) {
        self.stats.sent_packets = self.stats.sent_packets.saturating_add(1);

        let (
            in_blackout,
            loss_rate_ppm,
            burst_loss_len,
            base_latency_ticks,
            jitter_ticks,
            reorder_rate_ppm,
            duplicate_rate_ppm,
        ) = {
            let profile = self
                .link_profiles
                .get(&(from, to))
                .unwrap_or(&self.default_profile);
            (
                profile.is_in_blackout(self.current_tick),
                profile.loss_rate_ppm,
                profile.burst_loss_len,
                profile.base_latency_ticks,
                profile.jitter_ticks,
                profile.reorder_rate_ppm,
                profile.duplicate_rate_ppm,
            )
        };

        if in_blackout {
            self.stats.dropped_blackout_packets =
                self.stats.dropped_blackout_packets.saturating_add(1);
            return;
        }

        if let Some(rem) = self.burst_remaining.get_mut(&(from, to))
            && *rem > 0
        {
            *rem -= 1;
            self.stats.dropped_burst_packets = self.stats.dropped_burst_packets.saturating_add(1);
            return;
        }

        if self.roll_ppm(loss_rate_ppm) {
            self.stats.dropped_loss_packets = self.stats.dropped_loss_packets.saturating_add(1);
            if burst_loss_len > 1 {
                self.burst_remaining.insert((from, to), burst_loss_len - 1);
            }
            return;
        }

        let mut delay = u64::from(base_latency_ticks);
        if jitter_ticks > 0 {
            let jitter = i64::from(jitter_ticks);
            let span = (jitter * 2 + 1) as u64;
            let offset = (self.rng.next_u64() % span) as i64 - jitter;
            delay = (i64::from(base_latency_ticks) + offset).max(0) as u64;
        }

        if self.roll_ppm(reorder_rate_ppm) {
            let extra_span = u64::from(jitter_ticks.max(1)) + 2;
            let extra_delay = 1 + (self.rng.next_u64() % extra_span);
            delay = delay.saturating_add(extra_delay);
            self.stats.reordered_packets = self.stats.reordered_packets.saturating_add(1);
        }

        let delivery_tick = self.current_tick.saturating_add(delay);
        let seq = self.alloc_seq();

        if self.roll_ppm(duplicate_rate_ppm) {
            let dup_extra = self.rng.next_u64() % 3;
            let dup_tick = delivery_tick.saturating_add(dup_extra);
            let dup_seq = self.alloc_seq();
            let dup_packet = packet.clone();
            self.push_scheduled(
                delivery_tick,
                ScheduledPacket {
                    seq,
                    from,
                    to,
                    packet,
                },
            );
            self.push_scheduled(
                dup_tick,
                ScheduledPacket {
                    seq: dup_seq,
                    from,
                    to,
                    packet: dup_packet,
                },
            );
            self.stats.duplicated_packets = self.stats.duplicated_packets.saturating_add(1);
        } else {
            self.push_scheduled(
                delivery_tick,
                ScheduledPacket {
                    seq,
                    from,
                    to,
                    packet,
                },
            );
        }
    }

    fn poll_recv(&mut self, receiver: PlayerHandle) -> Vec<(PlayerHandle, NetPacket)> {
        self.deliver_due_packets();
        match self.inboxes.get_mut(&receiver) {
            Some(inbox) if !inbox.is_empty() => std::mem::take(inbox),
            _ => Vec::new(),
        }
    }

    fn poll_recv_into(&mut self, receiver: PlayerHandle, out: &mut Vec<(PlayerHandle, NetPacket)>) {
        out.clear();
        self.deliver_due_packets();
        if let Some(inbox) = self.inboxes.get_mut(&receiver) {
            out.extend(inbox.drain(..));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{InMemoryNetSim, NetLinkProfile, NetTransport};
    use crate::protocol::NetPacket;
    use crate::types::{NetError, PlayerHandle};

    #[test]
    fn link_profile_rejects_invalid_ppm_and_blackout() {
        let mut bad_loss = NetLinkProfile::ideal();
        bad_loss.loss_rate_ppm = 1_000_001;
        assert!(matches!(
            bad_loss.validate(),
            Err(NetError::InvalidLinkProfile {
                field: "loss_rate_ppm",
                ..
            })
        ));

        let mut bad_window = NetLinkProfile::ideal();
        bad_window.blackout_windows.push((20, 10));
        assert!(matches!(
            bad_window.validate(),
            Err(NetError::InvalidLinkProfile {
                field: "blackout_windows",
                ..
            })
        ));
    }

    #[test]
    fn in_memory_net_sim_is_bit_deterministic_across_same_seed() {
        let profile = NetLinkProfile {
            base_latency_ticks: 3,
            jitter_ticks: 2,
            loss_rate_ppm: 120_000,
            reorder_rate_ppm: 200_000,
            duplicate_rate_ppm: 100_000,
            burst_loss_len: 3,
            blackout_windows: vec![(40, 45)],
        };

        let run_trace = |seed: u64| -> (Vec<(u64, Vec<u64>)>, super::NetSimStats) {
            let mut sim = InMemoryNetSim::new(seed, profile.clone()).unwrap();
            let mut trace = Vec::new();
            for tick in 0..120_u64 {
                sim.send(
                    PlayerHandle(0),
                    PlayerHandle(1),
                    NetPacket::DesyncProbeRequest { tick },
                );
                let received: Vec<u64> = sim
                    .poll_recv(PlayerHandle(1))
                    .into_iter()
                    .map(|(_, pkt)| match pkt {
                        NetPacket::DesyncProbeRequest { tick } => tick,
                        _ => unreachable!(),
                    })
                    .collect();
                trace.push((tick, received));
                sim.advance_tick();
            }
            (trace, *sim.stats())
        };

        let (trace_a, stats_a) = run_trace(0xC0DE_2026);
        let (trace_b, stats_b) = run_trace(0xC0DE_2026);
        assert_eq!(trace_a, trace_b);
        assert_eq!(stats_a, stats_b);
        assert!(stats_a.dropped_loss_packets > 0);
        assert!(stats_a.dropped_burst_packets > 0);
        assert!(stats_a.dropped_blackout_packets > 0);
        assert!(stats_a.reordered_packets > 0);
        assert!(stats_a.duplicated_packets > 0);
    }

    #[test]
    fn reorder_and_jitter_deliver_packets_out_of_order() {
        let profile = NetLinkProfile {
            base_latency_ticks: 2,
            jitter_ticks: 3,
            loss_rate_ppm: 0,
            reorder_rate_ppm: 500_000,
            duplicate_rate_ppm: 0,
            burst_loss_len: 0,
            blackout_windows: Vec::new(),
        };
        let mut sim = InMemoryNetSim::new(77, profile).unwrap();
        let mut received_ticks = Vec::new();
        for tick in 0..80_u64 {
            sim.send(
                PlayerHandle(0),
                PlayerHandle(1),
                NetPacket::DesyncProbeRequest { tick },
            );
            for (_, pkt) in sim.poll_recv(PlayerHandle(1)) {
                if let NetPacket::DesyncProbeRequest { tick: t } = pkt {
                    received_ticks.push(t);
                }
            }
            sim.advance_tick();
        }
        for _ in 0..20 {
            for (_, pkt) in sim.poll_recv(PlayerHandle(1)) {
                if let NetPacket::DesyncProbeRequest { tick: t } = pkt {
                    received_ticks.push(t);
                }
            }
            sim.advance_tick();
        }
        assert_eq!(received_ticks.len(), 80);
        let has_inversion = received_ticks.windows(2).any(|w| w[0] > w[1]);
        assert!(has_inversion);
    }
}

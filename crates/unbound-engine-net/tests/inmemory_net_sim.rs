use std::collections::BTreeMap;

use unbound_engine_core::{
    Blake3Hasher, DeterministicRng, HashLayer, KeyframeSnapshot, LayerSnapshotBlob,
    LayeredWorldHash,
};
use unbound_engine_net::{
    FrameInputSet, InMemoryNetSim, MAX_PLAYER_INPUT_BYTES, NetError, NetEvent, NetInputBytes,
    NetLinkProfile, NetPacket, NetSimStats, NetTransport, PPM_SCALE, PlayerHandle, RollbackConfig,
    RollbackRequest, RollbackSession, RollbackSnapshotRing, SessionStats, StallReason,
};

#[derive(Debug, Clone, PartialEq, Eq)]
struct SixLayerWorld {
    tick_counter: u64,
    positions: Vec<i64>,
    velocities: Vec<i64>,
    nav_waypoints: Vec<i64>,
    input_digest: u64,
    rng_seed_state: u64,
    anim_phases: Vec<u32>,
    tamper_layer_at_tick: Option<(u64, HashLayer)>,
}

impl SixLayerWorld {
    fn new(player_count: usize, rng_seed: u64) -> Self {
        Self {
            tick_counter: 0,
            positions: vec![0; player_count],
            velocities: vec![0; player_count],
            nav_waypoints: vec![100; player_count],
            input_digest: 0,
            rng_seed_state: rng_seed,
            anim_phases: vec![0; player_count],
            tamper_layer_at_tick: None,
        }
    }

    fn step(&mut self, tick: u64, inputs: &FrameInputSet) {
        self.tick_counter = tick + 1;
        let seed = self.rng_seed_state ^ tick.wrapping_mul(0x9E37_79B9);
        let mut step_rng = DeterministicRng::new(seed);
        let mut frame_digest = self.input_digest.rotate_left(7) ^ tick;

        for idx in 0..self.positions.len() {
            let raw = inputs
                .get(PlayerHandle(idx as u8))
                .map(NetInputBytes::as_slice)
                .unwrap_or(&[]);
            let accel = i64::from(raw.first().copied().map_or(0, u8::cast_signed));
            let boost = i64::from(raw.get(1).copied().unwrap_or(0));
            let action = u32::from(raw.get(2).copied().unwrap_or(0));

            for &byte in raw {
                frame_digest = frame_digest
                    .wrapping_mul(1_099_511_628_211)
                    .wrapping_add(u64::from(byte) + idx as u64);
            }

            self.velocities[idx] = (self.velocities[idx] + accel).clamp(-24, 24);
            self.positions[idx] += self.velocities[idx] + boost * 2;

            let nav_step = (step_rng.next_u64() % 9) as i64 - 4;
            self.nav_waypoints[idx] += nav_step;

            let anim_step = 1 + action + self.velocities[idx].unsigned_abs() as u32 % 5;
            self.anim_phases[idx] = (self.anim_phases[idx] + anim_step) % 3600;
        }

        self.input_digest = frame_digest;
        self.rng_seed_state = step_rng.next_u64();

        if let Some((tamper_tick, layer)) = self.tamper_layer_at_tick
            && tamper_tick == tick
        {
            match layer {
                HashLayer::Ecs => self.positions[0] ^= 1,
                HashLayer::Physics => self.velocities[0] ^= 1,
                HashLayer::Nav => self.nav_waypoints[0] ^= 1,
                HashLayer::Input => self.input_digest ^= 1,
                HashLayer::RngClock => self.rng_seed_state ^= 1,
                HashLayer::Animation => self.anim_phases[0] ^= 1,
            }
        }
    }

    fn layered_hash(&self) -> LayeredWorldHash {
        let mut ecs = Blake3Hasher::new();
        ecs.write_u64(self.tick_counter);
        for &p in &self.positions {
            ecs.write_i64(p);
        }

        let mut physics = Blake3Hasher::new();
        for &v in &self.velocities {
            physics.write_i64(v);
        }

        let mut nav = Blake3Hasher::new();
        for &w in &self.nav_waypoints {
            nav.write_i64(w);
        }

        let mut input = Blake3Hasher::new();
        input.write_u64(self.input_digest);

        let mut rng_clock = Blake3Hasher::new();
        rng_clock.write_u64(self.rng_seed_state);
        rng_clock.write_u64(self.tick_counter);

        let mut animation = Blake3Hasher::new();
        for &phase in &self.anim_phases {
            animation.write_u32(phase);
        }

        LayeredWorldHash::from_layers(
            ecs.finalize(),
            physics.finalize(),
            nav.finalize(),
            input.finalize(),
            rng_clock.finalize(),
            animation.finalize(),
        )
    }

    fn capture_keyframe(&self, tick: u64) -> KeyframeSnapshot {
        let mut payload = Vec::new();
        payload.extend_from_slice(&self.tick_counter.to_le_bytes());
        payload.extend_from_slice(&(self.positions.len() as u64).to_le_bytes());
        payload.extend_from_slice(&self.input_digest.to_le_bytes());
        payload.extend_from_slice(&self.rng_seed_state.to_le_bytes());
        for &p in &self.positions {
            payload.extend_from_slice(&p.to_le_bytes());
        }
        for &v in &self.velocities {
            payload.extend_from_slice(&v.to_le_bytes());
        }
        for &w in &self.nav_waypoints {
            payload.extend_from_slice(&w.to_le_bytes());
        }
        for &phase in &self.anim_phases {
            payload.extend_from_slice(&phase.to_le_bytes());
        }

        let layered = self.layered_hash();
        let mut layers = BTreeMap::new();
        layers.insert(
            HashLayer::Ecs,
            LayerSnapshotBlob::with_explicit_hash(
                HashLayer::Ecs,
                "six_layer_world",
                payload,
                layered.ecs_hash,
            ),
        );
        KeyframeSnapshot::new(tick, layered, layers, BTreeMap::new())
    }

    fn restore_keyframe(&mut self, snapshot: &KeyframeSnapshot) {
        let blob = snapshot.layer_blob(HashLayer::Ecs).unwrap();
        let data = &blob.payload;
        self.tick_counter = u64::from_le_bytes(data[0..8].try_into().unwrap());
        let count = u64::from_le_bytes(data[8..16].try_into().unwrap()) as usize;
        self.input_digest = u64::from_le_bytes(data[16..24].try_into().unwrap());
        self.rng_seed_state = u64::from_le_bytes(data[24..32].try_into().unwrap());
        let mut offset = 32;

        self.positions.clear();
        for _ in 0..count {
            self.positions.push(i64::from_le_bytes(
                data[offset..offset + 8].try_into().unwrap(),
            ));
            offset += 8;
        }
        self.velocities.clear();
        for _ in 0..count {
            self.velocities.push(i64::from_le_bytes(
                data[offset..offset + 8].try_into().unwrap(),
            ));
            offset += 8;
        }
        self.nav_waypoints.clear();
        for _ in 0..count {
            self.nav_waypoints.push(i64::from_le_bytes(
                data[offset..offset + 8].try_into().unwrap(),
            ));
            offset += 8;
        }
        self.anim_phases.clear();
        for _ in 0..count {
            self.anim_phases.push(u32::from_le_bytes(
                data[offset..offset + 4].try_into().unwrap(),
            ));
            offset += 4;
        }
    }
}

fn deterministic_input(player: u8, tick: u64) -> NetInputBytes {
    let phase = (tick.wrapping_mul(5).wrapping_add(u64::from(player) * 13)) % 7;
    let accel: i8 = match phase {
        0 => 2,
        1 => -2,
        2 => 1,
        3 => 0,
        4 => -1,
        5 => 3,
        _ => -3,
    };
    let boost = u8::from(tick.is_multiple_of(9 + u64::from(player) * 2));
    let action = ((tick / 4 + u64::from(player)) % 4) as u8;
    NetInputBytes::from_slice(&[accel.cast_unsigned(), boost, action]).unwrap()
}

struct PeerNode {
    session: RollbackSession,
    world: SixLayerWorld,
    ring: RollbackSnapshotRing,
    hashes_by_tick: BTreeMap<u64, LayeredWorldHash>,
    events: Vec<NetEvent>,
    input_cursor: u64,
}

impl PeerNode {
    fn new(config: RollbackConfig) -> Self {
        let player_count = usize::from(config.player_count);
        let ring = RollbackSnapshotRing::new(config.max_rollback_frames).unwrap();
        let session = RollbackSession::new(config).unwrap();
        Self {
            session,
            world: SixLayerWorld::new(player_count, 0x2940_2026),
            ring,
            hashes_by_tick: BTreeMap::new(),
            events: Vec::new(),
            input_cursor: 0,
        }
    }

    fn step<T: NetTransport>(&mut self, transport: &mut T) -> Vec<RollbackRequest> {
        self.session.poll_transport(transport).unwrap();
        let local_id = self.session.config().local_player.0;
        let input = deterministic_input(local_id, self.input_cursor);
        let requests = self.session.advance_frame(input).unwrap();
        let mut stalled = false;

        for req in &requests {
            match req {
                RollbackRequest::SaveGameState { tick, .. } => {
                    let snap = self.world.capture_keyframe(*tick);
                    self.ring.store(snap);
                }
                RollbackRequest::LoadGameState { tick, .. } => {
                    let snap = self
                        .ring
                        .get(*tick)
                        .unwrap_or_else(|| panic!("missing snapshot for tick {tick}"))
                        .clone();
                    self.world.restore_keyframe(&snap);
                }
                RollbackRequest::AdvanceFrame { tick, inputs, .. } => {
                    self.world.step(*tick, inputs);
                    let layered = self.world.layered_hash();
                    assert!(layered.verify_world_hash());
                    self.session.record_confirmed_world_hash(*tick, layered);
                    self.hashes_by_tick.insert(*tick, layered);
                }
                RollbackRequest::StallFrame { .. } => {
                    stalled = true;
                }
            }
        }

        if !stalled {
            self.input_cursor += 1;
        }
        self.session.flush_outbound(transport);
        self.events.extend(self.session.drain_events());
        requests
    }
}

fn default_config(player_count: u8, local_player: u8) -> RollbackConfig {
    RollbackConfig {
        player_count,
        local_player: PlayerHandle(local_player),
        max_rollback_frames: 16,
        input_delay: 2,
        max_prediction_frames: 12,
        checksum_interval_ticks: 15,
        disconnect_timeout_ticks: 120,
        frame_advantage_limit: 8,
        redundant_input_window: 16,
    }
}

#[test]
fn zero_loss_baseline_two_peer_2000_ticks_bit_identical_six_layers() {
    let mut sim = InMemoryNetSim::new(101, NetLinkProfile::ideal()).unwrap();
    let mut p0 = PeerNode::new(default_config(2, 0));
    let mut p1 = PeerNode::new(default_config(2, 1));

    for _ in 0..2000_u64 {
        p0.step(&mut sim);
        p1.step(&mut sim);
        sim.advance_tick();
    }
    p0.session.poll_transport(&mut sim).unwrap();
    p1.session.poll_transport(&mut sim).unwrap();

    assert_eq!(p0.session.stats().rollback_count, 0);
    assert_eq!(p1.session.stats().rollback_count, 0);
    assert_eq!(p0.session.stats().stall_count, 0);
    assert_eq!(p1.session.stats().stall_count, 0);
    assert_eq!(p0.session.stats().desync_count, 0);
    assert_eq!(p1.session.stats().desync_count, 0);
    assert!(p0.session.stats().checksums_verified > 100);
    assert!(p1.session.stats().checksums_verified > 100);
    assert_eq!(sim.stats().dropped_loss_packets, 0);
    assert_eq!(sim.stats().dropped_blackout_packets, 0);

    let common_confirmed = p0
        .session
        .confirmed_tick()
        .unwrap()
        .min(p1.session.confirmed_tick().unwrap())
        .min(p0.session.current_tick() - 1)
        .min(p1.session.current_tick() - 1);
    assert!(common_confirmed >= 1995);

    for tick in 0..=common_confirmed {
        let h0 = p0.hashes_by_tick[&tick];
        let h1 = p1.hashes_by_tick[&tick];
        assert_eq!(h0, h1, "6-layer hash mismatch at tick {tick}");
        assert!(h0.diagnose_against(&h1).is_consistent());
    }
}

#[test]
fn zero_loss_baseline_four_peer_bit_identical_convergence() {
    let mut sim = InMemoryNetSim::new(202, NetLinkProfile::ideal()).unwrap();
    let mut peers: Vec<PeerNode> = (0..4)
        .map(|id| PeerNode::new(default_config(4, id)))
        .collect();

    for _ in 0..400_u64 {
        for peer in &mut peers {
            peer.step(&mut sim);
        }
        sim.advance_tick();
    }

    let common_confirmed = peers
        .iter()
        .map(|p| {
            p.session
                .confirmed_tick()
                .unwrap()
                .min(p.session.current_tick() - 1)
        })
        .min()
        .unwrap();
    assert!(common_confirmed >= 395);

    for peer in &peers {
        assert_eq!(peer.session.stats().rollback_count, 0);
        assert_eq!(peer.session.stats().desync_count, 0);
    }
    for tick in 0..=common_confirmed {
        let expected = peers[0].hashes_by_tick[&tick];
        for peer in &peers[1..] {
            assert_eq!(peer.hashes_by_tick[&tick], expected);
        }
    }
}

#[test]
fn chaos_high_jitter_loss_reorder_duplicate_converges_six_layers() {
    let profile = NetLinkProfile {
        base_latency_ticks: 3,
        jitter_ticks: 4,
        loss_rate_ppm: 100_000,
        reorder_rate_ppm: 150_000,
        duplicate_rate_ppm: 50_000,
        burst_loss_len: 2,
        blackout_windows: vec![(320, 326)],
    };

    let run_chaos_match =
        |seed: u64| -> (LayeredWorldHash, SessionStats, SessionStats, NetSimStats) {
            let mut sim = InMemoryNetSim::new(seed, profile.clone()).unwrap();
            let mut p0 = PeerNode::new(default_config(2, 0));
            let mut p1 = PeerNode::new(default_config(2, 1));

            for _ in 0..1200_u64 {
                p0.step(&mut sim);
                p1.step(&mut sim);
                sim.advance_tick();
            }
            sim.advance_ticks(16);
            p0.session.poll_transport(&mut sim).unwrap();
            p1.session.poll_transport(&mut sim).unwrap();

            let common_confirmed = p0
                .session
                .confirmed_tick()
                .unwrap()
                .min(p1.session.confirmed_tick().unwrap())
                .min(p0.session.current_tick() - 1)
                .min(p1.session.current_tick() - 1);
            assert!(common_confirmed >= 700);

            for tick in 0..=common_confirmed {
                let h0 = p0.hashes_by_tick[&tick];
                let h1 = p1.hashes_by_tick[&tick];
                assert_eq!(h0, h1, "chaos hash mismatch at confirmed tick {tick}");
                assert!(h0.diagnose_against(&h1).is_consistent());
            }

            assert_eq!(p0.session.stats().desync_count, 0);
            assert_eq!(p1.session.stats().desync_count, 0);
            assert!(p0.session.stats().checksums_verified > 0);
            assert!(p1.session.stats().checksums_verified > 0);
            assert!(p0.session.stats().rollback_count > 0 || p1.session.stats().rollback_count > 0);
            assert!(
                p0.session.stats().resimulated_frames > 0
                    || p1.session.stats().resimulated_frames > 0
            );
            assert!(p0.session.stats().max_rollback_depth <= 16);
            assert!(p1.session.stats().max_rollback_depth <= 16);

            let net_stats = *sim.stats();
            assert!(net_stats.dropped_loss_packets > 0);
            assert!(net_stats.dropped_burst_packets > 0);
            assert!(net_stats.dropped_blackout_packets > 0);
            assert!(net_stats.reordered_packets > 0);
            assert!(net_stats.duplicated_packets > 0);

            (
                p0.hashes_by_tick[&common_confirmed],
                p0.session.stats(),
                p1.session.stats(),
                net_stats,
            )
        };

    let (hash_a, s0_a, s1_a, net_a) = run_chaos_match(0x294_C4A05);
    let (hash_b, s0_b, s1_b, net_b) = run_chaos_match(0x294_C4A05);
    assert_eq!(hash_a, hash_b);
    assert_eq!(s0_a, s0_b);
    assert_eq!(s1_a, s1_b);
    assert_eq!(net_a, net_b);
}

#[test]
fn chaos_asymmetric_links_and_short_blackout_converge_deterministically() {
    let mut sim = InMemoryNetSim::new(0xA57_9988, NetLinkProfile::ideal()).unwrap();
    let p0_to_p1 = NetLinkProfile {
        base_latency_ticks: 1,
        jitter_ticks: 1,
        loss_rate_ppm: 50_000,
        reorder_rate_ppm: 80_000,
        duplicate_rate_ppm: 40_000,
        burst_loss_len: 1,
        blackout_windows: vec![(150, 155)],
    };
    let p1_to_p0 = NetLinkProfile {
        base_latency_ticks: 4,
        jitter_ticks: 2,
        loss_rate_ppm: 120_000,
        reorder_rate_ppm: 150_000,
        duplicate_rate_ppm: 60_000,
        burst_loss_len: 2,
        blackout_windows: vec![(220, 224)],
    };
    sim.set_link_profile(PlayerHandle(0), PlayerHandle(1), p0_to_p1.clone())
        .unwrap();
    sim.set_link_profile(PlayerHandle(1), PlayerHandle(0), p1_to_p0.clone())
        .unwrap();
    assert_eq!(
        sim.link_profile(PlayerHandle(0), PlayerHandle(1)),
        &p0_to_p1
    );
    assert_eq!(
        sim.link_profile(PlayerHandle(1), PlayerHandle(0)),
        &p1_to_p0
    );

    let mut p0 = PeerNode::new(default_config(2, 0));
    let mut p1 = PeerNode::new(default_config(2, 1));

    for _ in 0..600_u64 {
        p0.step(&mut sim);
        p1.step(&mut sim);
        sim.advance_tick();
    }

    let common_confirmed = p0
        .session
        .confirmed_tick()
        .unwrap()
        .min(p1.session.confirmed_tick().unwrap())
        .min(p0.session.current_tick() - 1)
        .min(p1.session.current_tick() - 1);
    assert!(common_confirmed >= 350);
    for tick in 0..=common_confirmed {
        assert_eq!(p0.hashes_by_tick[&tick], p1.hashes_by_tick[&tick]);
    }
    assert_eq!(p0.session.stats().desync_count, 0);
    assert_eq!(p1.session.stats().desync_count, 0);

    sim.clear_link_profile(PlayerHandle(0), PlayerHandle(1));
    assert_eq!(
        sim.link_profile(PlayerHandle(0), PlayerHandle(1)),
        &NetLinkProfile::ideal()
    );
}

#[test]
fn window_bounds_and_invalid_inputs_fail_fast_with_structured_errors() {
    let mut bad_pred_cfg = default_config(2, 0);
    bad_pred_cfg.max_rollback_frames = 8;
    bad_pred_cfg.max_prediction_frames = 9;
    assert!(matches!(
        RollbackSession::new(bad_pred_cfg),
        Err(NetError::InvalidConfig {
            field: "max_prediction_frames",
            ..
        })
    ));

    let mut bad_rollback_cfg = default_config(2, 0);
    bad_rollback_cfg.max_rollback_frames = 33;
    assert!(matches!(
        RollbackSession::new(bad_rollback_cfg),
        Err(NetError::InvalidConfig {
            field: "max_rollback_frames",
            ..
        })
    ));

    let mut bad_timeout_cfg = default_config(2, 0);
    bad_timeout_cfg.disconnect_timeout_ticks = 4;
    assert!(matches!(
        RollbackSession::new(bad_timeout_cfg),
        Err(NetError::InvalidConfig {
            field: "disconnect_timeout_ticks",
            ..
        })
    ));

    let mut bad_profile = NetLinkProfile::ideal();
    bad_profile.duplicate_rate_ppm = PPM_SCALE + 1;
    assert!(matches!(
        InMemoryNetSim::new(1, bad_profile),
        Err(NetError::InvalidLinkProfile {
            field: "duplicate_rate_ppm",
            ..
        })
    ));

    let oversized = vec![0xFF_u8; MAX_PLAYER_INPUT_BYTES + 1];
    assert!(matches!(
        NetInputBytes::new(oversized),
        Err(NetError::InputTooLarge { .. })
    ));

    let mut session = RollbackSession::new(default_config(2, 0)).unwrap();
    let unknown_err =
        session.receive_packet(PlayerHandle(5), NetPacket::DesyncProbeRequest { tick: 0 });
    assert!(matches!(
        unknown_err,
        Err(NetError::UnknownPlayer {
            player: PlayerHandle(5),
            player_count: 2
        })
    ));

    let mut ring = RollbackSnapshotRing::new(4).unwrap();
    let world = SixLayerWorld::new(2, 7);
    for tick in 0..8_u64 {
        ring.store(world.capture_keyframe(tick));
    }
    assert!(ring.get(0).is_none());
    assert!(ring.get(2).is_none());
    assert_eq!(ring.get(3).unwrap().tick, 3);
    assert_eq!(ring.get(7).unwrap().tick, 7);
}

#[test]
fn sustained_blackout_triggers_prediction_stall_and_peer_disconnect() {
    let mut sim = InMemoryNetSim::new(42, NetLinkProfile::ideal()).unwrap();
    let blackout_profile = NetLinkProfile {
        base_latency_ticks: 0,
        jitter_ticks: 0,
        loss_rate_ppm: 0,
        reorder_rate_ppm: 0,
        duplicate_rate_ppm: 0,
        burst_loss_len: 0,
        blackout_windows: vec![(12, 400)],
    };
    sim.set_bidirectional_link_profile(PlayerHandle(0), PlayerHandle(1), blackout_profile)
        .unwrap();

    let mut cfg0 = default_config(2, 0);
    cfg0.max_rollback_frames = 8;
    cfg0.max_prediction_frames = 6;
    cfg0.disconnect_timeout_ticks = 32;

    let mut cfg1 = default_config(2, 1);
    cfg1.max_rollback_frames = 8;
    cfg1.max_prediction_frames = 6;
    cfg1.disconnect_timeout_ticks = 32;

    let mut p0 = PeerNode::new(cfg0);
    let mut p1 = PeerNode::new(cfg1);

    let mut saw_prediction_stall = false;
    for _ in 0..90_u64 {
        let reqs0 = p0.step(&mut sim);
        if reqs0.iter().any(|r| {
            matches!(
                r,
                RollbackRequest::StallFrame {
                    reason: StallReason::PredictionWindowFull {
                        blocked_on: PlayerHandle(1),
                        ..
                    }
                }
            )
        }) {
            saw_prediction_stall = true;
        }
        p1.step(&mut sim);
        sim.advance_tick();

        let unconfirmed_depth = match p0.session.confirmed_tick() {
            Some(c) => p0.session.current_tick().saturating_sub(c + 1),
            None => p0.session.current_tick(),
        };
        assert!(unconfirmed_depth <= u64::from(cfg0.max_prediction_frames));
    }

    assert!(saw_prediction_stall);
    let disconnects: Vec<(PlayerHandle, u64, u64)> = p0
        .events
        .iter()
        .filter_map(|ev| match ev {
            NetEvent::PeerDisconnected {
                player,
                last_heard_step,
                current_step,
            } => Some((*player, *last_heard_step, *current_step)),
            _ => None,
        })
        .collect();
    assert_eq!(disconnects.len(), 1);
    assert_eq!(disconnects[0].0, PlayerHandle(1));
    assert!(disconnects[0].2 - disconnects[0].1 >= cfg0.disconnect_timeout_ticks);
}

#[test]
fn frame_advantage_throttle_stalls_faster_peer() {
    let mut sim = InMemoryNetSim::new(99, NetLinkProfile::ideal()).unwrap();
    let mut cfg0 = default_config(2, 0);
    cfg0.frame_advantage_limit = 2;
    cfg0.max_prediction_frames = 12;

    let mut cfg1 = default_config(2, 1);
    cfg1.frame_advantage_limit = 2;
    cfg1.max_prediction_frames = 12;

    let mut p0 = PeerNode::new(cfg0);
    let mut p1 = PeerNode::new(cfg1);

    let mut saw_throttle = false;
    for step in 0..60_u64 {
        let reqs0 = p0.step(&mut sim);
        if reqs0.iter().any(|r| {
            matches!(
                r,
                RollbackRequest::StallFrame {
                    reason: StallReason::FrameAdvantageThrottle { .. }
                }
            )
        }) {
            saw_throttle = true;
        }
        if step.is_multiple_of(3) {
            p1.step(&mut sim);
        }
        sim.advance_tick();
    }

    assert!(saw_throttle);
}

#[test]
fn deliberate_physics_tamper_pinpoints_exact_first_divergent_tick_and_layer() {
    let mut sim = InMemoryNetSim::new(505, NetLinkProfile::ideal()).unwrap();
    let mut cfg0 = default_config(2, 0);
    cfg0.checksum_interval_ticks = 1;
    let mut cfg1 = default_config(2, 1);
    cfg1.checksum_interval_ticks = 1;

    let mut p0 = PeerNode::new(cfg0);
    let mut p1 = PeerNode::new(cfg1);
    p1.world.tamper_layer_at_tick = Some((53, HashLayer::Physics));

    for _ in 0..80_u64 {
        p0.step(&mut sim);
        p1.step(&mut sim);
        sim.advance_tick();
    }

    let first_desync = p0
        .events
        .iter()
        .find_map(|ev| match ev {
            NetEvent::DesyncDetected {
                tick,
                remote,
                local_hash,
                remote_hash,
                diagnostic,
            } => Some((
                *tick,
                *remote,
                *local_hash,
                *remote_hash,
                diagnostic.clone(),
            )),
            _ => None,
        })
        .expect("expected DesyncDetected on P0");

    let (tick, remote, local_hash, remote_hash, diag) = first_desync;
    assert_eq!(tick, 53);
    assert_eq!(remote, PlayerHandle(1));
    assert_ne!(local_hash.physics_hash, remote_hash.physics_hash);
    assert_eq!(local_hash.ecs_hash, remote_hash.ecs_hash);
    assert_eq!(local_hash.nav_hash, remote_hash.nav_hash);
    assert_eq!(local_hash.input_hash, remote_hash.input_hash);
    assert_eq!(local_hash.rng_clock_hash, remote_hash.rng_clock_hash);
    assert_eq!(local_hash.animation_hash, remote_hash.animation_hash);
    assert_eq!(diag.first_divergent, Some(HashLayer::Physics));
    assert_eq!(diag.divergent_mask, HashLayer::Physics.bit_mask());
}

#[test]
fn deliberate_nav_tamper_under_chaos_identifies_exact_sublayer_without_false_positives() {
    let profile = NetLinkProfile {
        base_latency_ticks: 2,
        jitter_ticks: 2,
        loss_rate_ppm: 100_000,
        reorder_rate_ppm: 150_000,
        duplicate_rate_ppm: 50_000,
        burst_loss_len: 1,
        blackout_windows: Vec::new(),
    };
    let mut sim = InMemoryNetSim::new(0xD357_1234, profile).unwrap();
    let mut cfg0 = default_config(2, 0);
    cfg0.checksum_interval_ticks = 15;
    let mut cfg1 = default_config(2, 1);
    cfg1.checksum_interval_ticks = 15;

    let mut p0 = PeerNode::new(cfg0);
    let mut p1 = PeerNode::new(cfg1);
    p1.world.tamper_layer_at_tick = Some((75, HashLayer::Nav));

    for _ in 0..180_u64 {
        p0.step(&mut sim);
        p1.step(&mut sim);
        sim.advance_tick();
    }

    let desyncs: Vec<(u64, PlayerHandle, Option<HashLayer>, u8)> = p0
        .events
        .iter()
        .filter_map(|ev| match ev {
            NetEvent::DesyncDetected {
                tick,
                remote,
                diagnostic,
                ..
            } => Some((
                *tick,
                *remote,
                diagnostic.first_divergent,
                diagnostic.divergent_mask,
            )),
            _ => None,
        })
        .collect();

    assert!(!desyncs.is_empty(), "expected DesyncDetected under chaos");
    let (first_tick, remote, first_layer, mask) = desyncs[0];
    assert!(
        first_tick >= 75,
        "unexpected false-positive desync at tick {first_tick}"
    );
    assert_eq!(remote, PlayerHandle(1));
    assert_eq!(first_layer, Some(HashLayer::Nav));
    assert_eq!(mask, HashLayer::Nav.bit_mask());
}

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::collections::BTreeMap;

use unbound_engine_core::{
    Blake3Hasher, DeterministicRng, HashLayer, KeyframeSnapshot, LayerSnapshotBlob,
    LayeredWorldHash,
};
use unbound_engine_net::{
    ChecksumHeartbeat, FrameInputSet, InMemoryNetSim, InputAckEntry, InputPredictor,
    LayeredChecksumExchange, NetEvent, NetInputBytes, NetLinkProfile, NetPacket, NetSimStats,
    NetTransport, PlayerHandle, RedundantInputPacket, RepeatLastConfirmedPredictor, RollbackConfig,
    RollbackRequest, RollbackSession, RollbackSnapshotRing, SessionStats, StallReason,
};

struct CountingAllocator;

thread_local! {
    static COUNTING_ENABLED: Cell<bool> = const { Cell::new(false) };
    static ALLOC_COUNT: Cell<usize> = const { Cell::new(0) };
    static ALLOC_BYTES: Cell<usize> = const { Cell::new(0) };
}

#[global_allocator]
static GLOBAL_ALLOC: CountingAllocator = CountingAllocator;

unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        COUNTING_ENABLED.with(|enabled| {
            if enabled.get() {
                ALLOC_COUNT.with(|count| count.set(count.get() + 1));
                ALLOC_BYTES.with(|bytes| bytes.set(bytes.get() + layout.size()));
            }
        });
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        COUNTING_ENABLED.with(|enabled| {
            if enabled.get() {
                ALLOC_COUNT.with(|count| count.set(count.get() + 1));
                ALLOC_BYTES.with(|bytes| bytes.set(bytes.get() + layout.size()));
            }
        });
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        COUNTING_ENABLED.with(|enabled| {
            if enabled.get() {
                ALLOC_COUNT.with(|count| count.set(count.get() + 1));
                ALLOC_BYTES.with(|bytes| bytes.set(bytes.get() + new_size));
            }
        });
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

fn measure_thread_allocs<R>(f: impl FnOnce() -> R) -> (R, usize, usize) {
    ALLOC_COUNT.with(|count| count.set(0));
    ALLOC_BYTES.with(|bytes| bytes.set(0));
    COUNTING_ENABLED.with(|enabled| enabled.set(true));
    let result = f();
    COUNTING_ENABLED.with(|enabled| enabled.set(false));
    let allocs = ALLOC_COUNT.with(Cell::get);
    let bytes = ALLOC_BYTES.with(Cell::get);
    (result, allocs, bytes)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ChaosSixLayerWorld {
    tick_counter: u64,
    positions: Vec<i64>,
    velocities: Vec<i64>,
    nav_waypoints: Vec<i64>,
    input_digest: u64,
    rng_seed_state: u64,
    anim_phases: Vec<u32>,
}

impl ChaosSixLayerWorld {
    fn new(player_count: usize, rng_seed: u64) -> Self {
        Self {
            tick_counter: 0,
            positions: vec![0; player_count],
            velocities: vec![0; player_count],
            nav_waypoints: vec![100; player_count],
            input_digest: 0,
            rng_seed_state: rng_seed,
            anim_phases: vec![0; player_count],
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

    fn write_keyframe_in_place(&self, dst: &mut KeyframeSnapshot) {
        let layered = self.layered_hash();
        dst.world_hash = layered;
        let blob = dst.layers.entry(HashLayer::Ecs).or_insert_with(|| {
            LayerSnapshotBlob::with_explicit_hash(
                HashLayer::Ecs,
                "chaos_six_layer_world",
                Vec::with_capacity(128),
                layered.ecs_hash,
            )
        });
        blob.state_hash = layered.ecs_hash;
        blob.payload.clear();
        blob.payload
            .extend_from_slice(&self.tick_counter.to_le_bytes());
        blob.payload
            .extend_from_slice(&(self.positions.len() as u64).to_le_bytes());
        blob.payload
            .extend_from_slice(&self.input_digest.to_le_bytes());
        blob.payload
            .extend_from_slice(&self.rng_seed_state.to_le_bytes());
        for &p in &self.positions {
            blob.payload.extend_from_slice(&p.to_le_bytes());
        }
        for &v in &self.velocities {
            blob.payload.extend_from_slice(&v.to_le_bytes());
        }
        for &w in &self.nav_waypoints {
            blob.payload.extend_from_slice(&w.to_le_bytes());
        }
        for &phase in &self.anim_phases {
            blob.payload.extend_from_slice(&phase.to_le_bytes());
        }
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

struct ReusingPeerNode {
    session: RollbackSession,
    world: ChaosSixLayerWorld,
    ring: RollbackSnapshotRing,
    requests_buf: Vec<RollbackRequest>,
    events_buf: Vec<NetEvent>,
    hashes_by_tick: BTreeMap<u64, LayeredWorldHash>,
    events: Vec<NetEvent>,
    input_cursor: u64,
}

impl ReusingPeerNode {
    fn new(config: RollbackConfig) -> Self {
        let player_count = usize::from(config.player_count);
        let ring = RollbackSnapshotRing::new(config.max_rollback_frames).unwrap();
        let session = RollbackSession::new(config).unwrap();
        Self {
            session,
            world: ChaosSixLayerWorld::new(player_count, 0x228_2940),
            ring,
            requests_buf: Vec::with_capacity(usize::from(config.max_rollback_frames) * 2 + 4),
            events_buf: Vec::with_capacity(16),
            hashes_by_tick: BTreeMap::new(),
            events: Vec::new(),
            input_cursor: 0,
        }
    }

    fn step<T: NetTransport>(&mut self, transport: &mut T) -> bool {
        self.session.poll_transport(transport).unwrap();
        let local_id = self.session.config().local_player.0;
        let input = deterministic_input(local_id, self.input_cursor);
        self.session
            .advance_frame_into(input, &mut self.requests_buf)
            .unwrap();

        let mut stalled = false;
        for req in &self.requests_buf {
            match req {
                RollbackRequest::SaveGameState { tick, .. } => {
                    let world = &self.world;
                    self.ring.write_in_place(*tick, |dst| {
                        world.write_keyframe_in_place(dst);
                    });
                }
                RollbackRequest::LoadGameState { tick, .. } => {
                    let snap = self
                        .ring
                        .get(*tick)
                        .unwrap_or_else(|| panic!("missing snapshot for tick {tick}"));
                    self.world.restore_keyframe(snap);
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
        self.session.drain_events_into(&mut self.events_buf);
        self.events.extend(self.events_buf.drain(..));
        stalled
    }
}

fn stress_config(player_count: u8, local_player: u8) -> RollbackConfig {
    RollbackConfig {
        player_count,
        local_player: PlayerHandle(local_player),
        max_rollback_frames: 24,
        input_delay: 2,
        max_prediction_frames: 18,
        checksum_interval_ticks: 15,
        disconnect_timeout_ticks: 120,
        frame_advantage_limit: 10,
        redundant_input_window: 24,
    }
}

#[test]
fn steady_state_protocol_encode_decode_into_is_zero_alloc() {
    let layered = LayeredWorldHash::from_layers(
        [0x11; 32], [0x22; 32], [0x33; 32], [0x44; 32], [0x55; 32], [0x66; 32],
    );
    let mut entries = Vec::with_capacity(16);
    for i in 0..16_u64 {
        entries.push(InputAckEntry {
            tick: 100 + i,
            input: NetInputBytes::from_slice(&[(i as u8), 0xAA, 0x55, (i * 3) as u8]).unwrap(),
        });
    }
    let input_pkt = NetPacket::Input(RedundantInputPacket {
        sender: PlayerHandle(1),
        ack_tick: Some(99),
        local_frame_advantage: -2,
        entries,
    });
    let hb_pkt = NetPacket::ChecksumHeartbeat(ChecksumHeartbeat::from_layered(120, &layered));
    let probe_pkt = NetPacket::DesyncProbeRequest { tick: 120 };
    let layered_pkt = NetPacket::LayeredChecksum(LayeredChecksumExchange { tick: 120, layered });

    let expected_input_bytes = input_pkt.encode();
    let expected_hb_bytes = hb_pkt.encode();
    let expected_probe_bytes = probe_pkt.encode();
    let expected_layered_bytes = layered_pkt.encode();

    let mut wire_buf = Vec::with_capacity(512);
    let mut decoded_input = NetPacket::Input(RedundantInputPacket {
        sender: PlayerHandle(0),
        ack_tick: None,
        local_frame_advantage: 0,
        entries: Vec::with_capacity(16),
    });
    let mut decoded_ctrl = NetPacket::DesyncProbeRequest { tick: 0 };

    // Warm up once before measuring.
    input_pkt.encode_into(&mut wire_buf);
    NetPacket::decode_into(&wire_buf, &mut decoded_input).unwrap();
    hb_pkt.encode_into(&mut wire_buf);
    NetPacket::decode_into(&wire_buf, &mut decoded_ctrl).unwrap();

    let (_, allocs, bytes) = measure_thread_allocs(|| {
        for _ in 0..256 {
            input_pkt.encode_into(&mut wire_buf);
            assert_eq!(wire_buf.as_slice(), expected_input_bytes.as_slice());
            NetPacket::decode_into(&wire_buf, &mut decoded_input).unwrap();
            assert_eq!(decoded_input, input_pkt);

            hb_pkt.encode_into(&mut wire_buf);
            assert_eq!(wire_buf.as_slice(), expected_hb_bytes.as_slice());
            NetPacket::decode_into(&wire_buf, &mut decoded_ctrl).unwrap();
            assert_eq!(decoded_ctrl, hb_pkt);

            probe_pkt.encode_into(&mut wire_buf);
            assert_eq!(wire_buf.as_slice(), expected_probe_bytes.as_slice());
            NetPacket::decode_into(&wire_buf, &mut decoded_ctrl).unwrap();
            assert_eq!(decoded_ctrl, probe_pkt);

            layered_pkt.encode_into(&mut wire_buf);
            assert_eq!(wire_buf.as_slice(), expected_layered_bytes.as_slice());
            NetPacket::decode_into(&wire_buf, &mut decoded_ctrl).unwrap();
            assert_eq!(decoded_ctrl, layered_pkt);
        }
    });

    assert_eq!(
        allocs, 0,
        "steady-state protocol encode_into/decode_into allocated {allocs} times ({bytes} bytes)"
    );
}

#[test]
fn steady_state_frame_input_set_and_predictor_is_zero_alloc() {
    let mut src = FrameInputSet::new();
    let mut dst = FrameInputSet::new();
    for id in 0..4_u8 {
        let initial = deterministic_input(id, 0);
        src.insert(PlayerHandle(id), initial);
        dst.insert(PlayerHandle(id), initial);
    }

    let mut wire_buf = Vec::with_capacity(256);
    src.encode_deterministic_into(&mut wire_buf);
    FrameInputSet::decode_deterministic_into(&wire_buf, &mut dst).unwrap();

    let predictor = RepeatLastConfirmedPredictor;
    let (_, allocs, bytes) = measure_thread_allocs(|| {
        for tick in 1..=256_u64 {
            for id in 0..4_u8 {
                let fresh = deterministic_input(id, tick);
                let predicted = predictor.predict(PlayerHandle(id), tick + 1, Some((tick, &fresh)));
                assert_eq!(predicted, fresh);
                src.insert(PlayerHandle(id), fresh);
            }
            src.encode_deterministic_into(&mut wire_buf);
            FrameInputSet::decode_deterministic_into(&wire_buf, &mut dst).unwrap();
            assert_eq!(dst, src);
        }
    });

    assert_eq!(
        allocs, 0,
        "steady-state FrameInputSet codec and predictor allocated {allocs} times ({bytes} bytes)"
    );
}

#[test]
fn steady_state_snapshot_ring_overwrite_and_rollback_load_is_zero_alloc() {
    let mut ring = RollbackSnapshotRing::new(16).unwrap();
    let mut world = ChaosSixLayerWorld::new(4, 0xABCD_1234);
    let mut inputs = FrameInputSet::new();
    for id in 0..4_u8 {
        inputs.insert(PlayerHandle(id), deterministic_input(id, 0));
    }

    // Warm up every ring slot so all `LayerSnapshotBlob` payload Vec capacities are established.
    for tick in 0..ring.capacity() as u64 {
        world.step(tick, &inputs);
        ring.write_in_place(tick, |dst| {
            world.write_keyframe_in_place(dst);
        });
    }

    let slot0_ptr_before = ring
        .get_slot(0)
        .unwrap()
        .layer_blob(HashLayer::Ecs)
        .unwrap()
        .payload
        .as_ptr();
    let slot0_cap_before = ring
        .get_slot(0)
        .unwrap()
        .layer_blob(HashLayer::Ecs)
        .unwrap()
        .payload
        .capacity();

    let template_snap = ring.get(ring.latest_tick().unwrap()).unwrap().clone();

    let (_, allocs, bytes) = measure_thread_allocs(|| {
        let base_tick = ring.capacity() as u64;
        for step in 0..256_u64 {
            let tick = base_tick + step;
            world.step(tick, &inputs);
            ring.write_in_place(tick, |dst| {
                world.write_keyframe_in_place(dst);
            });
            let loaded = ring.get(tick).unwrap();
            world.restore_keyframe(loaded);

            if step.is_multiple_of(32) {
                ring.store_reusing(&template_snap);
            }
        }
        ring.clear();
        ring.write_in_place(1024, |dst| {
            world.write_keyframe_in_place(dst);
        });
    });

    assert_eq!(
        allocs, 0,
        "steady-state RollbackSnapshotRing overwrite/rollback allocated {allocs} times ({bytes} bytes)"
    );
    let slot0_blob_after = ring
        .get_slot(0)
        .unwrap()
        .layer_blob(HashLayer::Ecs)
        .unwrap();
    assert_eq!(slot0_blob_after.payload.as_ptr(), slot0_ptr_before);
    assert_eq!(slot0_blob_after.payload.capacity(), slot0_cap_before);
}

#[test]
fn steady_state_inmemory_net_sim_near_schedule_and_poll_recv_into_is_zero_alloc() {
    let profile = NetLinkProfile {
        base_latency_ticks: 4,
        jitter_ticks: 3,
        loss_rate_ppm: 100_000,
        reorder_rate_ppm: 300_000,
        duplicate_rate_ppm: 0,
        burst_loss_len: 0,
        blackout_windows: Vec::new(),
    };
    let mut sim = InMemoryNetSim::new(0x51A0_228, profile).unwrap();
    let mut recv_buf = Vec::with_capacity(64);
    let layered =
        LayeredWorldHash::from_layers([1; 32], [2; 32], [3; 32], [4; 32], [5; 32], [6; 32]);

    // Warm up all 64 near-schedule ring slots and both peer inboxes with bursty traffic.
    for tick in 0..200_u64 {
        for j in 0..4_u64 {
            let hb = ChecksumHeartbeat::from_layered(tick * 4 + j, &layered);
            sim.send(
                PlayerHandle(0),
                PlayerHandle(1),
                NetPacket::ChecksumHeartbeat(hb),
            );
            sim.send(
                PlayerHandle(1),
                PlayerHandle(0),
                NetPacket::DesyncProbeRequest { tick: tick * 4 + j },
            );
        }
        sim.poll_recv_into(PlayerHandle(0), &mut recv_buf);
        sim.poll_recv_into(PlayerHandle(1), &mut recv_buf);
        sim.advance_tick();
    }
    for _ in 0..24 {
        sim.poll_recv_into(PlayerHandle(0), &mut recv_buf);
        sim.poll_recv_into(PlayerHandle(1), &mut recv_buf);
        sim.advance_tick();
    }

    let (_, allocs, bytes) = measure_thread_allocs(|| {
        for tick in 1000..1120_u64 {
            let hb = ChecksumHeartbeat::from_layered(tick, &layered);
            sim.send(
                PlayerHandle(0),
                PlayerHandle(1),
                NetPacket::ChecksumHeartbeat(hb),
            );
            sim.send(
                PlayerHandle(1),
                PlayerHandle(0),
                NetPacket::DesyncProbeRequest { tick },
            );
            sim.poll_recv_into(PlayerHandle(0), &mut recv_buf);
            sim.poll_recv_into(PlayerHandle(1), &mut recv_buf);
            sim.advance_tick();
        }
    });

    assert_eq!(
        allocs, 0,
        "steady-state InMemoryNetSim near-schedule send/poll_recv_into allocated {allocs} times ({bytes} bytes)"
    );
    assert!(sim.stats().reordered_packets > 0);
    assert!(sim.stats().dropped_loss_packets > 0);
}

#[test]
fn stress_high_loss_high_jitter_heavy_reorder_converges_bit_deterministically() {
    let profile = NetLinkProfile {
        base_latency_ticks: 4,
        jitter_ticks: 5,
        loss_rate_ppm: 200_000,
        reorder_rate_ppm: 350_000,
        duplicate_rate_ppm: 150_000,
        burst_loss_len: 3,
        blackout_windows: Vec::new(),
    };

    let run_match = |seed: u64| -> (LayeredWorldHash, SessionStats, SessionStats, NetSimStats) {
        let mut sim = InMemoryNetSim::new(seed, profile.clone()).unwrap();
        let mut p0 = ReusingPeerNode::new(stress_config(2, 0));
        let mut p1 = ReusingPeerNode::new(stress_config(2, 1));

        for _ in 0..1500_u64 {
            p0.step(&mut sim);
            p1.step(&mut sim);
            sim.advance_tick();
        }
        sim.advance_ticks(24);
        p0.session.poll_transport(&mut sim).unwrap();
        p1.session.poll_transport(&mut sim).unwrap();

        let common_confirmed = p0
            .session
            .confirmed_tick()
            .unwrap()
            .min(p1.session.confirmed_tick().unwrap())
            .min(p0.session.current_tick() - 1)
            .min(p1.session.current_tick() - 1);
        assert!(
            common_confirmed >= 500,
            "expected >= 500 confirmed ticks under 20% loss + 35% reorder, got {common_confirmed}"
        );

        for tick in 0..=common_confirmed {
            let h0 = p0.hashes_by_tick[&tick];
            let h1 = p1.hashes_by_tick[&tick];
            assert_eq!(h0, h1, "6-layer hash mismatch at confirmed tick {tick}");
            assert!(h0.diagnose_against(&h1).is_consistent());
        }

        assert_eq!(p0.session.stats().desync_count, 0);
        assert_eq!(p1.session.stats().desync_count, 0);
        assert!(p0.session.stats().rollback_count > 0 || p1.session.stats().rollback_count > 0);
        assert!(p0.session.stats().max_rollback_depth <= 24);
        assert!(p1.session.stats().max_rollback_depth <= 24);

        let net_stats = *sim.stats();
        assert!(net_stats.dropped_loss_packets > 0);
        assert!(net_stats.dropped_burst_packets > 0);
        assert!(net_stats.reordered_packets > 0);
        assert!(net_stats.duplicated_packets > 0);

        (
            p0.hashes_by_tick[&common_confirmed],
            p0.session.stats(),
            p1.session.stats(),
            net_stats,
        )
    };

    let (hash_a, s0_a, s1_a, net_a) = run_match(0x228_C4A05);
    let (hash_b, s0_b, s1_b, net_b) = run_match(0x228_C4A05);
    assert_eq!(hash_a, hash_b);
    assert_eq!(s0_a, s0_b);
    assert_eq!(s1_a, s1_b);
    assert_eq!(net_a, net_b);
}

#[test]
fn stress_multi_burst_blackout_reconnect_recovers_without_desync() {
    let profile = NetLinkProfile {
        base_latency_ticks: 2,
        jitter_ticks: 3,
        loss_rate_ppm: 120_000,
        reorder_rate_ppm: 250_000,
        duplicate_rate_ppm: 80_000,
        burst_loss_len: 2,
        blackout_windows: vec![(120, 140), (300, 322), (520, 540)],
    };

    let run_reconnect = |seed: u64| -> (LayeredWorldHash, SessionStats, SessionStats) {
        let mut sim = InMemoryNetSim::new(seed, profile.clone()).unwrap();
        let mut p0 = ReusingPeerNode::new(stress_config(2, 0));
        let mut p1 = ReusingPeerNode::new(stress_config(2, 1));

        let mut saw_prediction_stall = false;
        for _ in 0..900_u64 {
            let _ = p0.step(&mut sim);
            if p0.requests_buf.iter().any(|r| {
                matches!(
                    r,
                    RollbackRequest::StallFrame {
                        reason: StallReason::PredictionWindowFull { .. }
                    }
                )
            }) {
                saw_prediction_stall = true;
            }
            let _ = p1.step(&mut sim);
            sim.advance_tick();
        }
        sim.advance_ticks(24);
        p0.session.poll_transport(&mut sim).unwrap();
        p1.session.poll_transport(&mut sim).unwrap();

        assert!(
            saw_prediction_stall,
            "expected blackout windows to exercise PredictionWindowFull stall before reconnect"
        );
        assert!(
            !p0.events
                .iter()
                .any(|ev| matches!(ev, NetEvent::PeerDisconnected { .. })),
            "transient blackout shorter than disconnect_timeout_ticks must recover cleanly"
        );
        assert!(
            !p1.events
                .iter()
                .any(|ev| matches!(ev, NetEvent::PeerDisconnected { .. })),
            "transient blackout shorter than disconnect_timeout_ticks must recover cleanly"
        );

        let common_confirmed = p0
            .session
            .confirmed_tick()
            .unwrap()
            .min(p1.session.confirmed_tick().unwrap())
            .min(p0.session.current_tick() - 1)
            .min(p1.session.current_tick() - 1);
        assert!(
            common_confirmed >= 450,
            "expected >= 450 confirmed ticks across 3 blackout/reconnect cycles, got {common_confirmed}"
        );

        for tick in 0..=common_confirmed {
            assert_eq!(
                p0.hashes_by_tick[&tick], p1.hashes_by_tick[&tick],
                "reconnect hash mismatch at tick {tick}"
            );
        }
        assert_eq!(p0.session.stats().desync_count, 0);
        assert_eq!(p1.session.stats().desync_count, 0);
        assert!(sim.stats().dropped_blackout_packets > 0);

        (
            p0.hashes_by_tick[&common_confirmed],
            p0.session.stats(),
            p1.session.stats(),
        )
    };

    let (hash_a, s0_a, s1_a) = run_reconnect(0xB1AC_007);
    let (hash_b, s0_b, s1_b) = run_reconnect(0xB1AC_007);
    assert_eq!(hash_a, hash_b);
    assert_eq!(s0_a, s0_b);
    assert_eq!(s1_a, s1_b);
}

#[test]
fn stress_four_peer_chaotic_asymmetric_links_converge_identically() {
    let run_four_peer = |seed: u64| -> (LayeredWorldHash, Vec<SessionStats>) {
        let base_profile = NetLinkProfile {
            base_latency_ticks: 2,
            jitter_ticks: 2,
            loss_rate_ppm: 80_000,
            reorder_rate_ppm: 180_000,
            duplicate_rate_ppm: 60_000,
            burst_loss_len: 2,
            blackout_windows: Vec::new(),
        };
        let mut sim = InMemoryNetSim::new(seed, base_profile).unwrap();

        let degraded_link = NetLinkProfile {
            base_latency_ticks: 5,
            jitter_ticks: 3,
            loss_rate_ppm: 160_000,
            reorder_rate_ppm: 250_000,
            duplicate_rate_ppm: 100_000,
            burst_loss_len: 2,
            blackout_windows: vec![(180, 192)],
        };
        sim.set_link_profile(PlayerHandle(0), PlayerHandle(3), degraded_link.clone())
            .unwrap();
        sim.set_link_profile(PlayerHandle(3), PlayerHandle(1), degraded_link)
            .unwrap();

        let mut peers: Vec<ReusingPeerNode> = (0..4)
            .map(|id| ReusingPeerNode::new(stress_config(4, id)))
            .collect();

        for _ in 0..600_u64 {
            for peer in &mut peers {
                peer.step(&mut sim);
            }
            sim.advance_tick();
        }
        sim.advance_ticks(24);
        for peer in &mut peers {
            peer.session.poll_transport(&mut sim).unwrap();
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
        assert!(
            common_confirmed >= 250,
            "expected >= 250 confirmed ticks across 4 chaotic peers, got {common_confirmed}"
        );

        for tick in 0..=common_confirmed {
            let expected = peers[0].hashes_by_tick[&tick];
            for peer in &peers[1..] {
                assert_eq!(
                    peer.hashes_by_tick[&tick], expected,
                    "4-peer chaos hash mismatch at tick {tick}"
                );
            }
        }
        for peer in &peers {
            assert_eq!(peer.session.stats().desync_count, 0);
            assert!(peer.session.stats().max_rollback_depth <= 24);
        }

        let stats: Vec<SessionStats> = peers.iter().map(|p| p.session.stats()).collect();
        (peers[0].hashes_by_tick[&common_confirmed], stats)
    };

    let (hash_a, stats_a) = run_four_peer(0x4EE2_2026);
    let (hash_b, stats_b) = run_four_peer(0x4EE2_2026);
    assert_eq!(hash_a, hash_b);
    assert_eq!(stats_a, stats_b);
}

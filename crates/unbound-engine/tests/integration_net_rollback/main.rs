use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use unbound_engine::core::{
    Blake3Hasher, DesyncStatus, DeterministicRng, EvictionPolicy, HashLayer, KeyframeSnapshot,
    LayerSnapshotBlob, LayeredWorldHash, TimeMachineDriver, TimeMachineError, TimelineConfig,
};
use unbound_engine::input::{ReplayCheckpoint, ReplayFile, ReplayHeader};
use unbound_engine::net_bridge::{
    DESYNC_REPORT_FILE_NAME, InMemoryBridgeLinkProfile, InMemoryBridgeNetSim,
    LOCAL_TAIL_REPLAY_FILE_NAME, NetBridgeConfig, NetBridgeEvent, NetBridgeInputBytes,
    NetBridgeStepOutcome, NetFrameInputs, NetPlayerHandle, REMOTE_CHECKSUMS_FILE_NAME,
    RollbackTimeMachineBridge, bisect_desync_between_timelines, bisect_desync_with_driver,
};

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

fn unique_temp_dir(label: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "unbound-engine-net-rollback-{label}-{}-{seq}",
        std::process::id()
    ))
}

#[derive(Debug, Clone)]
struct DeterministicMultiLayerWorld {
    tick: u64,
    ecs_positions: [i64; 2],
    physics_velocities: [i64; 2],
    nav_waypoints: [i64; 2],
    input_checksum: u64,
    rng: DeterministicRng,
    anim_phase: [u32; 2],
    inject_physics_tamper_at_tick: Option<u64>,
}

impl DeterministicMultiLayerWorld {
    fn new(seed: u64, inject_physics_tamper_at_tick: Option<u64>) -> Self {
        Self {
            tick: 0,
            ecs_positions: [0, 1000],
            physics_velocities: [0, 0],
            nav_waypoints: [10, 20],
            input_checksum: 0,
            rng: DeterministicRng::new(seed),
            anim_phase: [0, 0],
            inject_physics_tamper_at_tick,
        }
    }

    fn compute_layer_hashes(&self) -> [([u8; 32], Vec<u8>); 6] {
        let mut ecs_blob = Vec::with_capacity(24);
        ecs_blob.extend_from_slice(&self.tick.to_le_bytes());
        for pos in self.ecs_positions {
            ecs_blob.extend_from_slice(&pos.to_le_bytes());
        }
        let mut ecs_h = Blake3Hasher::new();
        ecs_h.write_bytes(&ecs_blob);

        let mut phys_blob = Vec::with_capacity(16);
        for vel in self.physics_velocities {
            phys_blob.extend_from_slice(&vel.to_le_bytes());
        }
        let mut phys_h = Blake3Hasher::new();
        phys_h.write_bytes(&phys_blob);

        let mut nav_blob = Vec::with_capacity(16);
        for wp in self.nav_waypoints {
            nav_blob.extend_from_slice(&wp.to_le_bytes());
        }
        let mut nav_h = Blake3Hasher::new();
        nav_h.write_bytes(&nav_blob);

        let input_blob = self.input_checksum.to_le_bytes().to_vec();
        let mut input_h = Blake3Hasher::new();
        input_h.write_bytes(&input_blob);

        let rng_blob = self.rng.state().to_le_bytes().to_vec();
        let mut rng_h = Blake3Hasher::new();
        rng_h.write_bytes(&rng_blob);

        let mut anim_blob = Vec::with_capacity(8);
        for phase in self.anim_phase {
            anim_blob.extend_from_slice(&phase.to_le_bytes());
        }
        let mut anim_h = Blake3Hasher::new();
        anim_h.write_bytes(&anim_blob);

        [
            (ecs_h.finalize(), ecs_blob),
            (phys_h.finalize(), phys_blob),
            (nav_h.finalize(), nav_blob),
            (input_h.finalize(), input_blob),
            (rng_h.finalize(), rng_blob),
            (anim_h.finalize(), anim_blob),
        ]
    }
}

impl TimeMachineDriver for DeterministicMultiLayerWorld {
    fn restore_keyframe(&mut self, snapshot: &KeyframeSnapshot) -> Result<(), TimeMachineError> {
        let ecs_blob =
            snapshot
                .layer_blob(HashLayer::Ecs)
                .ok_or(TimeMachineError::MissingLayerBlob {
                    tick: snapshot.tick,
                    layer: HashLayer::Ecs,
                })?;
        let phys_blob =
            snapshot
                .layer_blob(HashLayer::Physics)
                .ok_or(TimeMachineError::MissingLayerBlob {
                    tick: snapshot.tick,
                    layer: HashLayer::Physics,
                })?;
        let nav_blob =
            snapshot
                .layer_blob(HashLayer::Nav)
                .ok_or(TimeMachineError::MissingLayerBlob {
                    tick: snapshot.tick,
                    layer: HashLayer::Nav,
                })?;
        let input_blob =
            snapshot
                .layer_blob(HashLayer::Input)
                .ok_or(TimeMachineError::MissingLayerBlob {
                    tick: snapshot.tick,
                    layer: HashLayer::Input,
                })?;
        let rng_blob =
            snapshot
                .layer_blob(HashLayer::RngClock)
                .ok_or(TimeMachineError::MissingLayerBlob {
                    tick: snapshot.tick,
                    layer: HashLayer::RngClock,
                })?;
        let anim_blob = snapshot.layer_blob(HashLayer::Animation).ok_or(
            TimeMachineError::MissingLayerBlob {
                tick: snapshot.tick,
                layer: HashLayer::Animation,
            },
        )?;

        self.tick = u64::from_le_bytes(ecs_blob.payload[0..8].try_into().unwrap());
        self.ecs_positions[0] = i64::from_le_bytes(ecs_blob.payload[8..16].try_into().unwrap());
        self.ecs_positions[1] = i64::from_le_bytes(ecs_blob.payload[16..24].try_into().unwrap());

        self.physics_velocities[0] =
            i64::from_le_bytes(phys_blob.payload[0..8].try_into().unwrap());
        self.physics_velocities[1] =
            i64::from_le_bytes(phys_blob.payload[8..16].try_into().unwrap());

        self.nav_waypoints[0] = i64::from_le_bytes(nav_blob.payload[0..8].try_into().unwrap());
        self.nav_waypoints[1] = i64::from_le_bytes(nav_blob.payload[8..16].try_into().unwrap());

        self.input_checksum = u64::from_le_bytes(input_blob.payload[0..8].try_into().unwrap());

        let rng_state = u64::from_le_bytes(rng_blob.payload[0..8].try_into().unwrap());
        self.rng = DeterministicRng::new(rng_state);

        self.anim_phase[0] = u32::from_le_bytes(anim_blob.payload[0..4].try_into().unwrap());
        self.anim_phase[1] = u32::from_le_bytes(anim_blob.payload[4..8].try_into().unwrap());

        Ok(())
    }

    fn step_tick(
        &mut self,
        tick: u64,
        recorded_input: Option<&[u8]>,
    ) -> Result<LayeredWorldHash, TimeMachineError> {
        self.tick = tick;
        let frame_inputs = match recorded_input {
            Some(bytes) if !bytes.is_empty() => {
                NetFrameInputs::decode_deterministic(bytes).unwrap_or_default()
            }
            _ => NetFrameInputs::new(),
        };

        let noise = (self.rng.next_u64() % 5) as i64 - 2;
        for idx in 0..2_usize {
            let player = NetPlayerHandle::new(idx as u8);
            let bytes = frame_inputs
                .get(player)
                .map_or(&[][..], NetBridgeInputBytes::as_slice);
            let accel = bytes.first().copied().map_or(0_i64, |b| i64::from(b as i8));
            let jump = bytes.get(1).copied().unwrap_or(0);
            self.physics_velocities[idx] = self.physics_velocities[idx]
                .wrapping_add(accel)
                .wrapping_add(noise);
            self.ecs_positions[idx] = self.ecs_positions[idx]
                .wrapping_add(self.physics_velocities[idx])
                .wrapping_add(i64::from(jump) * 3);
            self.nav_waypoints[idx] = self.nav_waypoints[idx].wrapping_add(accel.signum());
            self.anim_phase[idx] = self.anim_phase[idx]
                .wrapping_add(1 + u32::from(jump))
                .wrapping_rem(64);
            self.input_checksum = self
                .input_checksum
                .wrapping_mul(131)
                .wrapping_add(u64::from(accel.unsigned_abs()))
                .wrapping_add(u64::from(jump));
        }

        if self.inject_physics_tamper_at_tick == Some(tick) {
            self.physics_velocities[1] ^= 1;
        }

        Ok(self.current_world_hash())
    }

    fn current_world_hash(&self) -> LayeredWorldHash {
        let layers = self.compute_layer_hashes();
        LayeredWorldHash::from_layers(
            layers[0].0,
            layers[1].0,
            layers[2].0,
            layers[3].0,
            layers[4].0,
            layers[5].0,
        )
    }

    fn capture_keyframe(&mut self, tick: u64) -> Result<KeyframeSnapshot, TimeMachineError> {
        let layers = self.compute_layer_hashes();
        let blobs = vec![
            LayerSnapshotBlob::with_explicit_hash(
                HashLayer::Ecs,
                "ecs",
                layers[0].1.clone(),
                layers[0].0,
            ),
            LayerSnapshotBlob::with_explicit_hash(
                HashLayer::Physics,
                "physics",
                layers[1].1.clone(),
                layers[1].0,
            ),
            LayerSnapshotBlob::with_explicit_hash(
                HashLayer::Nav,
                "nav",
                layers[2].1.clone(),
                layers[2].0,
            ),
            LayerSnapshotBlob::with_explicit_hash(
                HashLayer::Input,
                "input",
                layers[3].1.clone(),
                layers[3].0,
            ),
            LayerSnapshotBlob::with_explicit_hash(
                HashLayer::RngClock,
                "rng_clock",
                layers[4].1.clone(),
                layers[4].0,
            ),
            LayerSnapshotBlob::with_explicit_hash(
                HashLayer::Animation,
                "animation",
                layers[5].1.clone(),
                layers[5].0,
            ),
        ];
        KeyframeSnapshot::from_blobs(tick, blobs)
    }
}

fn scripted_player_input(player: NetPlayerHandle, step: u64) -> NetBridgeInputBytes {
    let accel = if player.0 == 0 {
        match (step / 7) % 4 {
            0 => 1_i8,
            1 => 2_i8,
            2 => -1_i8,
            _ => 0_i8,
        }
    } else {
        match (step / 5) % 4 {
            0 => -2_i8,
            1 => 1_i8,
            2 => 2_i8,
            _ => -1_i8,
        }
    };
    let jump = u8::from((step + u64::from(player.0) * 3) % 11 == 0);
    NetBridgeInputBytes::from_slice(&[accel as u8, jump]).expect("valid 2-byte input")
}

fn make_bridge_config(
    session_id: &str,
    local_player: NetPlayerHandle,
    input_delay: u8,
    max_rollback_frames: u8,
    checksum_interval_ticks: u64,
    output_dir: Option<PathBuf>,
) -> NetBridgeConfig {
    NetBridgeConfig {
        session_id: session_id.to_owned(),
        player_count: 2,
        local_player,
        max_rollback_frames,
        input_delay,
        max_prediction_frames: max_rollback_frames,
        checksum_interval_ticks,
        disconnect_timeout_ticks: 60,
        frame_advantage_limit: 4,
        output_dir,
        tail_max_ticks: 600,
        tail_max_bytes: 512 * 1024,
    }
}

fn make_replay_header(seed: u64, checkpoint_interval: u64) -> ReplayHeader {
    ReplayHeader::new_layered(
        seed,
        "0.1.0",
        "arena_net_t3",
        60,
        LayeredWorldHash::default(),
        checkpoint_interval,
    )
}

fn make_timeline_config(keyframe_interval: u64) -> TimelineConfig {
    TimelineConfig::new(
        keyframe_interval,
        64,
        4 * 1024 * 1024,
        EvictionPolicy::RingOldest,
        true,
    )
}

#[test]
fn two_peer_lossless_zero_rollback_bit_identical_with_time_machine() {
    let seed = 0xE503_0001;
    let mut world_p0 = DeterministicMultiLayerWorld::new(seed, None);
    let mut world_p1 = DeterministicMultiLayerWorld::new(seed, None);
    let mut bridge_p0 = RollbackTimeMachineBridge::new(
        make_bridge_config("lossless-p0", NetPlayerHandle::new(0), 1, 8, 15, None),
        make_replay_header(seed, 15),
        make_timeline_config(10),
    )
    .expect("create p0 bridge");
    let mut bridge_p1 = RollbackTimeMachineBridge::new(
        make_bridge_config("lossless-p1", NetPlayerHandle::new(1), 1, 8, 15, None),
        make_replay_header(seed, 15),
        make_timeline_config(10),
    )
    .expect("create p1 bridge");

    let h0 = bridge_p0
        .capture_initial_state(&mut world_p0)
        .expect("capture p0 initial");
    let h1 = bridge_p1
        .capture_initial_state(&mut world_p1)
        .expect("capture p1 initial");
    assert_eq!(h0, h1);

    let mut net =
        InMemoryBridgeNetSim::new(0x1111, InMemoryBridgeLinkProfile::lossless_zero_latency())
            .expect("create lossless net");

    for step in 1..=200_u64 {
        let in0 = scripted_player_input(NetPlayerHandle::new(0), step);
        let in1 = scripted_player_input(NetPlayerHandle::new(1), step);

        bridge_p0.poll_transport(&mut net).expect("p0 poll");
        bridge_p1.poll_transport(&mut net).expect("p1 poll");

        let out0 = bridge_p0.step_frame(&mut world_p0, in0).expect("p0 step");
        let out1 = bridge_p1.step_frame(&mut world_p1, in1).expect("p1 step");
        assert!(matches!(out0, NetBridgeStepOutcome::Advanced { .. }));
        assert!(matches!(out1, NetBridgeStepOutcome::Advanced { .. }));

        bridge_p0.flush_outbound(&mut net);
        bridge_p1.flush_outbound(&mut net);
        bridge_p0.poll_transport(&mut net).expect("p0 post poll");
        bridge_p1.poll_transport(&mut net).expect("p1 post poll");
        net.advance_sim_tick();
    }

    assert_eq!(bridge_p0.stats().rollback_count, 0);
    assert_eq!(bridge_p1.stats().rollback_count, 0);
    assert_eq!(bridge_p0.stats().desync_count, 0);
    assert_eq!(bridge_p1.stats().desync_count, 0);
    assert!(bridge_p0.stats().checksums_verified >= 10);
    assert!(bridge_p1.stats().checksums_verified >= 10);

    let diff =
        bisect_desync_between_timelines(bridge_p0.audit_timeline(), bridge_p1.audit_timeline());
    assert_eq!(diff.status, DesyncStatus::Synchronized);
    assert!(diff.compared_ticks >= 190);

    let mut verify_driver = DeterministicMultiLayerWorld::new(seed, None);
    let check_tick = bridge_p0.stats().committed_audit_tick.min(180);
    let seek = bridge_p0
        .audit_timeline()
        .seek_to_tick(check_tick, &mut verify_driver)
        .expect("seek timeline");
    assert_eq!(
        Some(seek.verified_hash),
        bridge_p1.audit_timeline().hash_at(check_tick)
    );
}

#[test]
fn two_peer_chaotic_network_rollback_converges_and_matches_time_machine_replay() {
    let seed = 0xE503_0002;
    let mut world_p0 = DeterministicMultiLayerWorld::new(seed, None);
    let mut world_p1 = DeterministicMultiLayerWorld::new(seed, None);
    let mut bridge_p0 = RollbackTimeMachineBridge::new(
        make_bridge_config("chaos-p0", NetPlayerHandle::new(0), 2, 16, 15, None),
        make_replay_header(seed, 15),
        make_timeline_config(10),
    )
    .expect("create p0 bridge");
    let mut bridge_p1 = RollbackTimeMachineBridge::new(
        make_bridge_config("chaos-p1", NetPlayerHandle::new(1), 2, 16, 15, None),
        make_replay_header(seed, 15),
        make_timeline_config(10),
    )
    .expect("create p1 bridge");

    bridge_p0
        .capture_initial_state(&mut world_p0)
        .expect("capture p0 initial");
    bridge_p1
        .capture_initial_state(&mut world_p1)
        .expect("capture p1 initial");

    let profile = InMemoryBridgeLinkProfile {
        base_latency_ticks: 3,
        jitter_ticks: 2,
        loss_rate_ppm: 100_000,
        reorder_rate_ppm: 150_000,
        duplicate_rate_ppm: 50_000,
        blackout_windows: Vec::new(),
    };
    let mut net = InMemoryBridgeNetSim::new(0xCA05_2026, profile).expect("create chaotic net");

    let mut p0_input_step = 1_u64;
    let mut p1_input_step = 1_u64;

    for _ in 0..260_u64 {
        bridge_p0.poll_transport(&mut net).expect("p0 poll");
        bridge_p1.poll_transport(&mut net).expect("p1 poll");

        let in0 = scripted_player_input(NetPlayerHandle::new(0), p0_input_step);
        if let NetBridgeStepOutcome::Advanced { .. } =
            bridge_p0.step_frame(&mut world_p0, in0).expect("p0 step")
        {
            p0_input_step += 1;
        }

        let in1 = scripted_player_input(NetPlayerHandle::new(1), p1_input_step);
        if let NetBridgeStepOutcome::Advanced { .. } =
            bridge_p1.step_frame(&mut world_p1, in1).expect("p1 step")
        {
            p1_input_step += 1;
        }

        bridge_p0.flush_outbound(&mut net);
        bridge_p1.flush_outbound(&mut net);
        net.advance_sim_tick();
    }

    assert!(
        bridge_p0.stats().rollback_count > 0 || bridge_p1.stats().rollback_count > 0,
        "chaotic network must trigger rollback and deterministic replay"
    );
    assert!(bridge_p0.stats().max_rollback_depth <= 16);
    assert!(bridge_p1.stats().max_rollback_depth <= 16);
    assert_eq!(bridge_p0.stats().desync_count, 0);
    assert_eq!(bridge_p1.stats().desync_count, 0);

    let diff =
        bisect_desync_between_timelines(bridge_p0.audit_timeline(), bridge_p1.audit_timeline());
    assert_eq!(diff.status, DesyncStatus::Synchronized);
    assert!(diff.compared_ticks >= 150);

    let common_last = bridge_p0
        .stats()
        .committed_audit_tick
        .min(bridge_p1.stats().committed_audit_tick);
    assert!(common_last >= 150);

    let mut replay_driver = DeterministicMultiLayerWorld::new(seed, None);
    let seek = bridge_p0
        .audit_timeline()
        .seek_to_tick(common_last, &mut replay_driver)
        .expect("seek p0 audit timeline");
    assert_eq!(
        Some(seek.verified_hash),
        bridge_p1.audit_timeline().hash_at(common_last)
    );
}

#[test]
fn injected_physics_bit_flip_triggers_desync_bundle_and_exact_bisection() {
    const INJECT_TICK: u64 = 73;
    let seed = 0xE503_0003;
    let out_dir = unique_temp_dir("desync-bisect");

    let mut world_p0 = DeterministicMultiLayerWorld::new(seed, None);
    let mut world_p1 = DeterministicMultiLayerWorld::new(seed, Some(INJECT_TICK));

    let mut bridge_p0 = RollbackTimeMachineBridge::new(
        make_bridge_config(
            "desync-session-alpha",
            NetPlayerHandle::new(0),
            1,
            8,
            15,
            Some(out_dir.clone()),
        ),
        make_replay_header(seed, 15),
        make_timeline_config(10),
    )
    .expect("create p0 bridge");
    let mut bridge_p1 = RollbackTimeMachineBridge::new(
        make_bridge_config(
            "desync-session-alpha",
            NetPlayerHandle::new(1),
            1,
            8,
            15,
            None,
        ),
        make_replay_header(seed, 15),
        make_timeline_config(10),
    )
    .expect("create p1 bridge");

    bridge_p0
        .capture_initial_state(&mut world_p0)
        .expect("capture p0 initial");
    bridge_p1
        .capture_initial_state(&mut world_p1)
        .expect("capture p1 initial");

    let mut net =
        InMemoryBridgeNetSim::new(0x3333, InMemoryBridgeLinkProfile::lossless_zero_latency())
            .expect("create net");

    let mut detected_desync = None;
    let mut exported_bundle = None;

    for step in 1..=110_u64 {
        let in0 = scripted_player_input(NetPlayerHandle::new(0), step);
        let in1 = scripted_player_input(NetPlayerHandle::new(1), step);

        bridge_p0.poll_transport(&mut net).expect("p0 poll");
        bridge_p1.poll_transport(&mut net).expect("p1 poll");

        let _ = bridge_p0.step_frame(&mut world_p0, in0).expect("p0 step");
        let _ = bridge_p1.step_frame(&mut world_p1, in1).expect("p1 step");

        bridge_p0.flush_outbound(&mut net);
        bridge_p1.flush_outbound(&mut net);

        bridge_p0.poll_transport(&mut net).expect("p0 post poll");
        bridge_p1.poll_transport(&mut net).expect("p1 post poll");
        bridge_p0.flush_outbound(&mut net);
        bridge_p1.flush_outbound(&mut net);
        bridge_p0.poll_transport(&mut net).expect("p0 probe poll");
        bridge_p1.poll_transport(&mut net).expect("p1 probe poll");

        for event in bridge_p0.drain_events() {
            match event {
                NetBridgeEvent::DesyncDetected(details) => {
                    if detected_desync.is_none() {
                        detected_desync = Some(details);
                    }
                }
                NetBridgeEvent::DesyncBundleExported(artifact) => {
                    if exported_bundle.is_none() {
                        exported_bundle = Some(artifact);
                    }
                }
                _ => {}
            }
        }
        let _ = bridge_p1.drain_events();
        net.advance_sim_tick();
    }

    let desync = detected_desync.expect("p0 must detect injected physics desync");
    assert_eq!(desync.detected_tick, 75);
    assert_eq!(desync.remote_player, NetPlayerHandle::new(1));
    assert!(
        desync.diagnostic.divergent_mask & HashLayer::Physics.bit_mask() != 0,
        "physics bit must be marked divergent"
    );

    let bundle = exported_bundle.expect("p0 must automatically export desync bundle");
    assert!(bundle.report_path.ends_with(DESYNC_REPORT_FILE_NAME));
    assert!(
        bundle
            .tail_replay_path
            .ends_with(LOCAL_TAIL_REPLAY_FILE_NAME)
    );
    assert!(
        bundle
            .remote_checksums_path
            .ends_with(REMOTE_CHECKSUMS_FILE_NAME)
    );
    assert!(bundle.report_path.is_file());
    assert!(bundle.tail_replay_path.is_file());
    assert!(bundle.remote_checksums_path.is_file());

    let entries: Vec<String> = fs::read_dir(&bundle.bundle_dir)
        .expect("read bundle dir")
        .map(|entry| {
            entry
                .expect("dir entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    assert!(
        entries.iter().all(|name| !name.ends_with(".tmp")),
        "atomic dump must leave zero .tmp files, found {entries:?}"
    );

    let replay_bytes = fs::read(&bundle.tail_replay_path).expect("read tail replay");
    let decoded_replay = ReplayFile::from_bytes(&replay_bytes).expect("decode v2 tail replay");
    assert!(!decoded_replay.checkpoints.is_empty());

    let remote_json = fs::read_to_string(&bundle.remote_checksums_path).expect("read remote json");
    assert!(remote_json.contains("\"checkpoints\""));
    assert!(remote_json.contains("\"physics\""));

    let report_json = fs::read_to_string(&bundle.report_path).expect("read report json");
    assert!(report_json.contains("\"detected_tick\": 75"));
    assert!(report_json.contains("\"session_id\": \"desync-session-alpha\""));

    let local_checkpoints: Vec<ReplayCheckpoint> = bridge_p0
        .audit_timeline()
        .hash_timeline()
        .iter()
        .filter(|&(&tick, _)| tick == 0 || tick % 15 == 0)
        .map(|(&tick, &hash)| ReplayCheckpoint::layered(tick, hash))
        .collect();
    let remote_checkpoints: Vec<ReplayCheckpoint> = bridge_p1
        .audit_timeline()
        .hash_timeline()
        .iter()
        .filter(|&(&tick, _)| tick == 0 || tick % 15 == 0)
        .map(|(&tick, &hash)| ReplayCheckpoint::layered(tick, hash))
        .collect();
    let remote_hashes: BTreeMap<u64, LayeredWorldHash> =
        bridge_p1.audit_timeline().hash_timeline().clone();

    let mut bisect_driver = DeterministicMultiLayerWorld::new(seed, None);
    let bisection = bisect_desync_with_driver(
        bridge_p0.audit_timeline(),
        &local_checkpoints,
        &remote_checkpoints,
        &mut bisect_driver,
        &remote_hashes,
        Some(&decoded_replay),
    )
    .expect("run desync bisection")
    .expect("must locate exact divergent tick");

    assert_eq!(bisection.bracket.lo_tick, 60);
    assert_eq!(bisection.bracket.hi_tick, 75);
    assert_eq!(bisection.exact.tick, INJECT_TICK);
    assert_eq!(
        bisection.exact.first_divergent_layer(),
        Some(HashLayer::Physics)
    );
    assert_eq!(
        bisection.timeline_diff.first_divergent_tick,
        Some(INJECT_TICK)
    );
    assert_eq!(
        bisection.timeline_diff.first_divergent_layer,
        Some(HashLayer::Physics)
    );
    let repro = bisection
        .repro_replay
        .expect("bisection must produce sliced repro replay");
    assert!(!repro.frames.is_empty());

    let _ = fs::remove_dir_all(&out_dir);
}

#[test]
fn disconnect_blackout_triggers_stall_protection_and_clean_disconnect() {
    let seed = 0xE503_0004;
    let mut world_p0 = DeterministicMultiLayerWorld::new(seed, None);
    let mut cfg = make_bridge_config("blackout-p0", NetPlayerHandle::new(0), 1, 6, 15, None);
    cfg.disconnect_timeout_ticks = 20;

    let mut bridge_p0 =
        RollbackTimeMachineBridge::new(cfg, make_replay_header(seed, 15), make_timeline_config(10))
            .expect("create p0 bridge");
    bridge_p0
        .capture_initial_state(&mut world_p0)
        .expect("capture initial");

    let mut saw_stall = false;
    let mut saw_disconnect = false;

    for step in 1..=30_u64 {
        let in0 = scripted_player_input(NetPlayerHandle::new(0), step);
        let outcome = bridge_p0.step_frame(&mut world_p0, in0).expect("p0 step");
        if matches!(outcome, NetBridgeStepOutcome::Stalled { .. }) {
            saw_stall = true;
        }
        for event in bridge_p0.drain_events() {
            if matches!(
                event,
                NetBridgeEvent::PeerDisconnected {
                    player,
                    ..
                } if player == NetPlayerHandle::new(1)
            ) {
                saw_disconnect = true;
            }
        }
    }

    assert!(saw_stall, "must stall when prediction window is exhausted");
    assert!(
        saw_disconnect,
        "must emit PeerDisconnected after disconnect_timeout_ticks"
    );
    assert!(bridge_p0.stats().stall_count > 0);
}

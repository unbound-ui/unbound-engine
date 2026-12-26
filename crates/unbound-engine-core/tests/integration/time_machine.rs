use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use unbound_engine_core::{
    Blake3Hasher, DesyncSearchStrategy, DesyncStatus, DeterministicRng, EvictionPolicy, HashLayer,
    KeyframeSnapshot, LayerSnapshotBlob, LayeredWorldHash, PieParticipant, SnapshotTimeline,
    TimeMachineDriver, TimeMachineError, TimeMachineParticipant, TimelineConfig, blake3_hash,
    capture_keyframe_from_participants, diff_snapshot_timelines, diff_timelines,
    restore_keyframe_to_participants,
};

struct DeterministicSubsystem {
    layer: HashLayer,
    name: &'static str,
    state_a: u64,
    state_b: i64,
    transient_scratch: Vec<u64>,
    pie_saved: Option<(u64, i64)>,
}

impl DeterministicSubsystem {
    fn new(layer: HashLayer, name: &'static str, seed_a: u64, seed_b: i64) -> Self {
        Self {
            layer,
            name,
            state_a: seed_a,
            state_b: seed_b,
            transient_scratch: Vec::new(),
            pie_saved: None,
        }
    }

    fn advance(&mut self, delta_a: u64, delta_b: i64) {
        self.state_a = self
            .state_a
            .wrapping_mul(6364136223846793005)
            .wrapping_add(delta_a);
        self.state_b = self.state_b.wrapping_add(delta_b);
        self.transient_scratch
            .push(self.state_a ^ (self.state_b as u64));
        if self.transient_scratch.len() > 4 {
            self.transient_scratch.remove(0);
        }
    }
}

impl PieParticipant for DeterministicSubsystem {
    fn participant_name(&self) -> &'static str {
        self.name
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_saved = Some((self.state_a, self.state_b));
    }

    fn reset_pie_state(&mut self) {
        self.transient_scratch.clear();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some((a, b)) = self.pie_saved.take() {
            self.state_a = a;
            self.state_b = b;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_str(self.name);
        hasher.write_u64(self.state_a);
        hasher.write_i64(self.state_b);
        hasher.finalize()
    }
}

impl TimeMachineParticipant for DeterministicSubsystem {
    fn hash_layer(&self) -> HashLayer {
        self.layer
    }

    fn encode_snapshot_blob(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(16);
        bytes.extend_from_slice(&self.state_a.to_le_bytes());
        bytes.extend_from_slice(&self.state_b.to_le_bytes());
        bytes
    }

    fn decode_snapshot_blob(&mut self, bytes: &[u8]) -> Result<(), TimeMachineError> {
        if bytes.len() != 16 {
            return Err(TimeMachineError::ParticipantDecodeFailed {
                participant_name: self.name.to_owned(),
                detail: format!("expected 16 bytes, got {}", bytes.len()),
            });
        }
        let mut a_bytes = [0_u8; 8];
        let mut b_bytes = [0_u8; 8];
        a_bytes.copy_from_slice(&bytes[0..8]);
        b_bytes.copy_from_slice(&bytes[8..16]);
        self.state_a = u64::from_le_bytes(a_bytes);
        self.state_b = i64::from_le_bytes(b_bytes);
        Ok(())
    }
}

struct SixLayerSim {
    ecs: DeterministicSubsystem,
    physics: DeterministicSubsystem,
    nav: DeterministicSubsystem,
    input: DeterministicSubsystem,
    rng_clock: DeterministicSubsystem,
    animation: DeterministicSubsystem,
    rng: DeterministicRng,
    fault_injection: Option<(u64, HashLayer)>,
}

impl SixLayerSim {
    fn new(seed: u64) -> Self {
        let rng = DeterministicRng::new(seed);
        let rng_state = rng.state();
        Self {
            ecs: DeterministicSubsystem::new(HashLayer::Ecs, "ecs", seed ^ 0x11, 1),
            physics: DeterministicSubsystem::new(HashLayer::Physics, "physics", seed ^ 0x22, 2),
            nav: DeterministicSubsystem::new(HashLayer::Nav, "nav", seed ^ 0x33, 3),
            input: DeterministicSubsystem::new(HashLayer::Input, "input", seed ^ 0x44, 4),
            rng_clock: DeterministicSubsystem::new(HashLayer::RngClock, "rng_clock", rng_state, 0),
            animation: DeterministicSubsystem::new(
                HashLayer::Animation,
                "animation",
                seed ^ 0x66,
                6,
            ),
            rng,
            fault_injection: None,
        }
    }

    fn participants_mut(&mut self) -> [&mut dyn TimeMachineParticipant; 6] {
        [
            &mut self.ecs,
            &mut self.physics,
            &mut self.nav,
            &mut self.input,
            &mut self.rng_clock,
            &mut self.animation,
        ]
    }

    fn step_with_input(&mut self, tick: u64, input_bytes: Option<&[u8]>) -> LayeredWorldHash {
        let input_code = input_bytes
            .and_then(|b| b.first().copied())
            .map_or(0_u64, u64::from);
        let r = self.rng.next_u64();

        self.input
            .advance(input_code.wrapping_add(tick), input_code as i64);
        self.rng_clock.state_a = self.rng.state();
        self.rng_clock.state_b = tick as i64;
        self.ecs
            .advance(self.input.state_a ^ r, (input_code as i64) * 2 + 1);
        self.physics.advance(self.ecs.state_a.rotate_left(3), 7);
        self.nav.advance(self.physics.state_a.rotate_right(5), -3);
        self.animation.advance(self.nav.state_a ^ tick, 11);

        if let Some((fault_tick, fault_layer)) = self.fault_injection
            && tick == fault_tick
        {
            match fault_layer {
                HashLayer::Ecs => self.ecs.state_a ^= 0xDEAD_BEEF,
                HashLayer::Physics => self.physics.state_a ^= 0xDEAD_BEEF,
                HashLayer::Nav => self.nav.state_a ^= 0xDEAD_BEEF,
                HashLayer::Input => self.input.state_a ^= 0xDEAD_BEEF,
                HashLayer::RngClock => self.rng_clock.state_a ^= 0xDEAD_BEEF,
                HashLayer::Animation => self.animation.state_a ^= 0xDEAD_BEEF,
            }
        }

        self.current_world_hash()
    }
}

impl TimeMachineDriver for SixLayerSim {
    fn restore_keyframe(&mut self, snapshot: &KeyframeSnapshot) -> Result<(), TimeMachineError> {
        let mut participants = self.participants_mut();
        let _ = restore_keyframe_to_participants(snapshot, &mut participants)?;
        self.rng = DeterministicRng::new(self.rng_clock.state_a);
        Ok(())
    }

    fn step_tick(
        &mut self,
        tick: u64,
        recorded_input: Option<&[u8]>,
    ) -> Result<LayeredWorldHash, TimeMachineError> {
        Ok(self.step_with_input(tick, recorded_input))
    }

    fn current_world_hash(&self) -> LayeredWorldHash {
        LayeredWorldHash::from_layers(
            self.ecs.state_hash(),
            self.physics.state_hash(),
            self.nav.state_hash(),
            self.input.state_hash(),
            self.rng_clock.state_hash(),
            self.animation.state_hash(),
        )
    }

    fn capture_keyframe(&mut self, tick: u64) -> Result<KeyframeSnapshot, TimeMachineError> {
        let mut participants = self.participants_mut();
        capture_keyframe_from_participants(tick, &mut participants)
    }
}

fn record_run(
    sim: &mut SixLayerSim,
    timeline: &mut SnapshotTimeline,
    total_ticks: u64,
    input_fn: impl Fn(u64) -> Vec<u8>,
) {
    let kf0 = sim.capture_keyframe(0).expect("capture tick 0");
    timeline.record_keyframe(kf0).expect("record tick 0");

    for tick in 1..=total_ticks {
        let input = input_fn(tick);
        timeline.record_input(tick, input.clone());
        let hash = sim.step_with_input(tick, Some(&input));
        if timeline.should_capture_keyframe(tick) {
            let kf = sim.capture_keyframe(tick).expect("capture keyframe");
            timeline.record_keyframe(kf).expect("record keyframe");
        } else {
            timeline
                .record_tick_hash(tick, hash)
                .expect("record tick hash");
        }
    }
}

#[test]
fn seek_to_tick_restores_bit_exact_state_across_arbitrary_ticks() {
    let config = TimelineConfig::new(15, 32, 256 * 1024, EvictionPolicy::RingOldest, true);
    let mut timeline = SnapshotTimeline::new(1, config).expect("valid config");
    let mut sim = SixLayerSim::new(0x2026_E402);

    record_run(&mut sim, &mut timeline, 120, |tick| vec![(tick % 7) as u8]);
    assert_eq!(timeline.earliest_tick(), Some(0));
    assert_eq!(timeline.latest_tick(), Some(120));

    for target_tick in [0_u64, 1, 7, 15, 23, 45, 59, 60, 88, 119, 120] {
        let outcome = timeline
            .seek_to_tick(target_tick, &mut sim)
            .expect("seek must succeed");
        assert_eq!(outcome.target_tick, target_tick);
        assert_eq!(
            outcome.verified_hash,
            timeline.hash_at(target_tick).expect("recorded hash")
        );
        assert_eq!(sim.current_world_hash(), outcome.verified_hash);
        assert_eq!(
            outcome.restored_from_keyframe_tick + outcome.replayed_ticks,
            target_tick
        );
        assert!(sim.ecs.transient_scratch.len() <= 4);
    }

    let seek_50 = timeline.seek_to_tick(50, &mut sim).expect("seek 50");
    assert_eq!(seek_50.restored_from_keyframe_tick, 45);
    assert_eq!(seek_50.replayed_ticks, 5);
    for tick in 51..=70 {
        let input = vec![(tick % 7) as u8];
        let hash = sim.step_with_input(tick, Some(&input));
        assert_eq!(hash, timeline.hash_at(tick).expect("hash must match"));
    }
}

#[test]
fn ring_and_sparse_eviction_enforce_budgets_deterministically() {
    let make_kf = |tick: u64, payload_len: usize| {
        let blob = LayerSnapshotBlob::new(
            HashLayer::Ecs,
            "ecs",
            vec![(tick & 0xFF) as u8; payload_len],
        );
        KeyframeSnapshot::from_blobs(tick, vec![blob]).expect("valid snapshot")
    };

    let sample_bytes = make_kf(0, 64).estimated_bytes();

    let ring_cfg = TimelineConfig::new(10, 4, sample_bytes * 4, EvictionPolicy::RingOldest, true);
    let mut ring_tl = SnapshotTimeline::new(10, ring_cfg).expect("valid ring config");
    for step in 0..8_u64 {
        let _ = ring_tl
            .record_keyframe(make_kf(step * 10, 64))
            .expect("record ring kf");
        assert!(ring_tl.keyframe_count() <= 4);
        assert!(ring_tl.memory_bytes() <= sample_bytes * 4);
    }
    let ring_ticks: Vec<u64> = ring_tl.keyframes().keys().copied().collect();
    assert_eq!(ring_ticks, vec![0, 50, 60, 70]);
    assert_eq!(ring_tl.evicted_count(), 4);

    let sparse_cfg = TimelineConfig::new(
        10,
        5,
        sample_bytes * 5,
        EvictionPolicy::SparseMinGap {
            min_protected_recent: 2,
        },
        true,
    );
    let mut sparse_a = SnapshotTimeline::new(20, sparse_cfg).expect("valid sparse config");
    let mut sparse_b = SnapshotTimeline::new(20, sparse_cfg).expect("valid sparse config");
    for step in 0..10_u64 {
        let _ = sparse_a
            .record_keyframe(make_kf(step * 10, 64))
            .expect("record sparse a");
        let _ = sparse_b
            .record_keyframe(make_kf(step * 10, 64))
            .expect("record sparse b");
    }
    assert_eq!(
        sparse_a.keyframes().keys().copied().collect::<Vec<_>>(),
        sparse_b.keyframes().keys().copied().collect::<Vec<_>>()
    );
    assert_eq!(sparse_a.keyframe_count(), 5);
    assert!(sparse_a.keyframe_at(0).is_some());
    assert!(sparse_a.keyframe_at(80).is_some());
    assert!(sparse_a.keyframe_at(90).is_some());

    let oversized = make_kf(100, sample_bytes * 10);
    assert!(matches!(
        ring_tl.record_keyframe(oversized),
        Err(TimeMachineError::SnapshotExceedsBudget { tick: 100, .. })
    ));

    assert!(matches!(
        SnapshotTimeline::new(
            1,
            TimelineConfig::new(0, 4, 1024, EvictionPolicy::RingOldest, false)
        ),
        Err(TimeMachineError::InvalidConfig { .. })
    ));
}

#[test]
fn branch_takeover_forks_at_arbitrary_tick_and_isolates_parent_timeline() {
    let config = TimelineConfig::new(20, 32, 256 * 1024, EvictionPolicy::RingOldest, true);
    let mut main_tl = SnapshotTimeline::new(1, config).expect("valid config");
    let mut sim = SixLayerSim::new(0xCAFE_BABE);

    record_run(&mut sim, &mut main_tl, 80, |tick| vec![(tick % 5) as u8]);
    let main_tick_80_hash = main_tl.hash_at(80).expect("main hash 80");

    let mut takeover = main_tl
        .branch_takeover(37, 2, &mut sim)
        .expect("branch takeover at tick 37");

    assert_eq!(takeover.branch_id, 2);
    assert_eq!(takeover.parent_branch_id, 1);
    assert_eq!(takeover.forked_from_tick, 37);
    assert_eq!(takeover.seek.restored_from_keyframe_tick, 20);
    assert_eq!(takeover.seek.replayed_ticks, 17);
    assert_eq!(takeover.branched_timeline.latest_tick(), Some(37));
    assert!(takeover.branched_timeline.keyframe_at(37).is_some());
    assert_eq!(main_tl.latest_tick(), Some(80));
    assert_eq!(main_tl.hash_at(80), Some(main_tick_80_hash));

    for tick in 38..=80 {
        let diverged_input = vec![((tick % 5) as u8).wrapping_add(1)];
        takeover
            .branched_timeline
            .record_input(tick, diverged_input.clone());
        let hash = sim.step_with_input(tick, Some(&diverged_input));
        if takeover.branched_timeline.should_capture_keyframe(tick) {
            let kf = sim.capture_keyframe(tick).expect("capture branch kf");
            takeover
                .branched_timeline
                .record_keyframe(kf)
                .expect("record branch kf");
        } else {
            takeover
                .branched_timeline
                .record_tick_hash(tick, hash)
                .expect("record branch hash");
        }
    }

    let diff_bin = diff_snapshot_timelines(
        &main_tl,
        &takeover.branched_timeline,
        DesyncSearchStrategy::Binary,
    );
    let diff_lin = diff_snapshot_timelines(
        &main_tl,
        &takeover.branched_timeline,
        DesyncSearchStrategy::Linear,
    );

    assert_eq!(diff_bin.status, DesyncStatus::Diverged);
    assert_eq!(diff_bin.first_divergent_tick, Some(38));
    assert_eq!(diff_bin.last_matching_tick, Some(37));
    assert_eq!(diff_bin.first_divergent_tick, diff_lin.first_divergent_tick);
    assert_eq!(
        diff_bin.first_divergent_layer,
        diff_lin.first_divergent_layer
    );
    assert!(diff_bin.probes < diff_lin.probes);

    let seek_branch = takeover
        .branched_timeline
        .seek_to_tick(55, &mut sim)
        .expect("seek inside branched timeline");
    assert_eq!(
        seek_branch.verified_hash,
        takeover.branched_timeline.hash_at(55).expect("branch 55")
    );
}

#[test]
fn desync_diff_pinpoints_single_layer_perturbation_for_all_six_layers() {
    let mut baseline = BTreeMap::new();
    for tick in 0..=100_u64 {
        let hash = LayeredWorldHash::from_layers(
            blake3_hash(format!("ecs:{tick}").as_bytes()),
            blake3_hash(format!("physics:{tick}").as_bytes()),
            blake3_hash(format!("nav:{tick}").as_bytes()),
            blake3_hash(format!("input:{tick}").as_bytes()),
            blake3_hash(format!("rng:{tick}").as_bytes()),
            blake3_hash(format!("anim:{tick}").as_bytes()),
        );
        baseline.insert(tick, hash);
    }

    let clean = diff_timelines(&baseline, &baseline, DesyncSearchStrategy::Binary);
    assert!(clean.is_synchronized());
    assert_eq!(clean.first_divergent_tick, None);
    assert_eq!(clean.first_divergent_layer, None);
    assert_eq!(clean.probes, 1);

    for (idx, layer) in HashLayer::ALL.into_iter().enumerate() {
        let fault_tick = 12 + (idx as u64) * 15;
        let mut perturbed = baseline.clone();
        for tick in fault_tick..=100 {
            let original = perturbed[&tick];
            let mutated = original.with_layer(
                layer,
                blake3_hash(format!("perturbed:{}:{tick}", layer.as_str()).as_bytes()),
            );
            perturbed.insert(tick, mutated);
        }

        let bin = diff_timelines(&baseline, &perturbed, DesyncSearchStrategy::Binary);
        let lin = diff_timelines(&baseline, &perturbed, DesyncSearchStrategy::Linear);

        assert!(bin.is_diverged());
        assert_eq!(bin.first_divergent_tick, Some(fault_tick));
        assert_eq!(bin.last_matching_tick, Some(fault_tick - 1));
        assert_eq!(bin.first_divergent_layer, Some(layer));
        assert_eq!(bin.divergent_mask, layer.bit_mask());
        assert_eq!(bin.divergent_layer_names(), vec![layer.as_str()]);
        assert_eq!(bin.first_divergent_tick, lin.first_divergent_tick);
        assert_eq!(bin.first_divergent_layer, lin.first_divergent_layer);
        assert!(bin.probes <= 9);

        let human = bin.format_human_report();
        assert!(human.contains(&format!("first_divergent_tick={fault_tick}")));
        assert!(human.contains(&format!("first_divergent_layer={}", layer.as_str())));

        let ai = bin.format_ai_structured_report();
        assert!(ai.contains("status=diverged\n"));
        assert!(ai.contains(&format!("first_divergent_tick={fault_tick}\n")));
        assert!(ai.contains(&format!("first_divergent_layer={}\n", layer.as_str())));
        assert!(ai.contains(&format!("layer_diff.{}=", layer.as_str())));
    }

    let empty = BTreeMap::new();
    let no_common = diff_timelines(&baseline, &empty, DesyncSearchStrategy::Linear);
    assert_eq!(no_common.status, DesyncStatus::NoCommonTicks);
    assert_eq!(no_common.only_in_expected_ticks.len(), 101);
}

#[test]
fn seek_and_record_fail_fast_on_replay_divergence_and_tampered_hashes() {
    let config = TimelineConfig::new(10, 16, 128 * 1024, EvictionPolicy::RingOldest, true);
    let mut timeline = SnapshotTimeline::new(1, config).expect("valid config");
    let mut sim = SixLayerSim::new(0x9999_0001);

    record_run(&mut sim, &mut timeline, 30, |tick| vec![(tick % 3) as u8]);

    sim.fault_injection = Some((24, HashLayer::Physics));
    let err = timeline
        .seek_to_tick(28, &mut sim)
        .expect_err("must detect physics divergence during replay");
    match err {
        TimeMachineError::ReplayDivergence { tick, diagnostic } => {
            assert_eq!(tick, 24);
            assert_eq!(diagnostic.first_divergent, Some(HashLayer::Physics));
        }
        other => panic!("expected ReplayDivergence, got {other:?}"),
    }

    assert!(matches!(
        timeline.seek_to_tick(99, &mut sim),
        Err(TimeMachineError::TargetTickOutOfRange {
            target_tick: 99,
            latest_tick: Some(30),
        })
    ));

    let mut tampered = sim.capture_keyframe(31).expect("capture kf");
    tampered.world_hash.world_hash[0] ^= 0xFF;
    assert!(matches!(
        timeline.record_keyframe(tampered),
        Err(TimeMachineError::TamperedWorldHash { tick: 31 })
    ));
}

#[test]
fn time_machine_sources_are_strictly_deterministic_and_free_of_forbidden_apis() {
    let tm_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("src")
        .join("time_machine");
    let entries = fs::read_dir(&tm_dir).expect("time_machine dir must exist");
    let mut checked = 0_usize;
    for entry in entries {
        let path = entry.expect("entry").path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("rs") {
            continue;
        }
        let content = fs::read_to_string(&path).expect("read rs");
        for forbidden in [
            "std::collections::HashMap",
            "std::collections::HashSet",
            "RandomState",
            "std::time::Instant",
            "std::time::SystemTime",
        ] {
            assert!(
                !content.contains(forbidden),
                "{} must not use `{forbidden}`",
                path.display()
            );
        }
        checked += 1;
    }
    assert_eq!(checked, 4);
}

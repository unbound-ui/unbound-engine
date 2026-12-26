use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use unbound_engine::assets::ComponentRegistry;
use unbound_engine::audio::{
    AttenuationCurve, AudioBus, AudioOcclusionParams, AudioPlayRequest, AudioService,
    BusDuckingPreset, Envelope, MixerSnapshotPreset, SfxPatch, SfxVoiceSpec, SpatialAudioParams,
    Waveform,
};
use unbound_engine::core::{
    DirtyDomain, DirtySet, EvictionPolicy, FsmEvent, FsmState, GameplayTag, HashLayer,
    HitstopRequest, KeyframeSnapshot, LayeredWorldHash, ModifierOp, PieParticipant, StatId,
    StatModifier, StateMachine, TimeMachineDriver, TimeMachineError, TimeMachineParticipant,
    TimelineConfig, Transform, Vec3, World, capture_keyframe_from_participants,
};
use unbound_engine::physics::{Collider, RigidBody};
use unbound_engine::pie::{
    AudioPieParticipant, CoreRuntimePieParticipant, EnginePieParticipants,
    GameplayPrimitivesPieParticipant, PhysicsPieParticipant, PieParticipantBundle,
    PieTimeMachineAdapter,
};
use unbound_engine::{assemble_headless_app, pie};
use unbound_engine_inspector::{InspectorComponentRegistry, PieSession};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum DemoFsmState {
    Idle,
    Active,
    Recovery,
}

impl FsmState for DemoFsmState {
    fn state_code(self) -> u64 {
        match self {
            Self::Idle => 1,
            Self::Active => 2,
            Self::Recovery => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum DemoFsmEvent {
    Start,
    Finish,
    Reset,
}

impl FsmEvent for DemoFsmEvent {
    fn event_code(self) -> u64 {
        match self {
            Self::Start => 10,
            Self::Finish => 20,
            Self::Reset => 30,
        }
    }
}

fn demo_sfx_patch() -> SfxPatch {
    SfxPatch {
        name: "spatial_ping",
        voices: vec![SfxVoiceSpec {
            waveform: Waveform::Sine,
            start_freq_hz: 440.0,
            end_freq_hz: 220.0,
            duration_secs: 0.25,
            delay_secs: 0.0,
            gain: 0.4,
            envelope: Envelope::percussive(0.01, 0.20),
        }],
    }
}

#[test]
fn audio_pie_participant_delegates_state_hash_and_tracks_mixer_ducking_spatial_occlusion() {
    let app = assemble_headless_app(0xA0D1_0001);
    let mut engine = EnginePieParticipants::new_headless(0xA0D1_0001);
    assert_eq!(
        engine.audio.state_hash(),
        <AudioService as PieParticipant>::state_hash(engine.audio.service())
    );
    assert_eq!(engine.audio_layer_hash(), engine.audio.state_hash());

    engine.audio.capture_pie_snapshot();
    let baseline_audio_hash = engine.audio.state_hash();
    let baseline_full_hash = engine.full_pie_state_hash(&app);
    let baseline_layered = engine.layered_world_hash(&app);

    engine.audio.service_mut().register_standard_mixer_presets();
    engine
        .audio
        .service_mut()
        .register_standard_ducking_presets();

    let after_register_hash = engine.audio.state_hash();
    assert_eq!(
        after_register_hash,
        <AudioService as PieParticipant>::state_hash(engine.audio.service())
    );
    assert_ne!(after_register_hash, baseline_audio_hash);

    assert!(
        engine
            .audio
            .service_mut()
            .activate_mixer_preset(MixerSnapshotPreset::Underwater, 0.25)
    );
    engine.audio.service_mut().advance_sim_tick(1);
    let after_mixer_hash = engine.audio.state_hash();
    assert_ne!(after_mixer_hash, after_register_hash);
    assert_ne!(engine.full_pie_state_hash(&app), baseline_full_hash);

    assert!(
        engine
            .audio
            .service_mut()
            .trigger_bus_ducking(BusDuckingPreset::VoiceOverBgm.name(), Some(0.5))
    );
    engine.audio.service_mut().advance_sim_tick(2);
    let after_ducking_hash = engine.audio.state_hash();
    assert_ne!(after_ducking_hash, after_mixer_hash);

    let play_req =
        AudioPlayRequest::procedural("spatial_ping", AudioBus::WorldSfx, demo_sfx_patch())
            .with_spatial(SpatialAudioParams::new(
                Vec3::new(6.0, 0.0, 2.0),
                1.0,
                20.0,
                AttenuationCurve::InverseDistance,
            ));
    let voice_handle = engine
        .audio
        .service_mut()
        .play(play_req, 2)
        .expect("spatial play request must succeed")
        .handle()
        .expect("spatial play request must spawn active voice");
    let after_spatial_hash = engine.audio.state_hash();
    assert_ne!(after_spatial_hash, after_ducking_hash);

    assert!(
        engine
            .audio
            .service_mut()
            .set_voice_occlusion(
                voice_handle.voice_id,
                AudioOcclusionParams::with_factor(0.85),
            )
            .is_some()
    );
    let after_occlusion_hash = engine.audio.state_hash();
    assert_ne!(after_occlusion_hash, after_spatial_hash);
    assert_eq!(
        after_occlusion_hash,
        <AudioService as PieParticipant>::state_hash(engine.audio.service())
    );
    assert_eq!(
        engine.layered_world_hash(&app),
        baseline_layered,
        "6-layer LayeredWorldHash stays compatible with golden replay fixtures"
    );

    engine.audio.reset_pie_state();
    engine.audio.restore_pie_snapshot();
    assert_eq!(engine.audio.state_hash(), baseline_audio_hash);
    assert_eq!(engine.full_pie_state_hash(&app), baseline_full_hash);
}

struct MultiFramePieDriver {
    core: CoreRuntimePieParticipant,
    physics: PhysicsPieParticipant,
    audio: AudioPieParticipant,
    audio_snapshots: BTreeMap<u64, Vec<u8>>,
}

impl MultiFramePieDriver {
    fn new(seed: u64) -> Self {
        let mut core = CoreRuntimePieParticipant::new(seed);
        let mut physics = PhysicsPieParticipant::default();
        let mut temp_world = World::new();
        let mut temp_dirty = DirtySet::new();
        let ent = temp_world.spawn((
            Transform::from_translation(Vec3::new(0.0, 10.0, 0.0)),
            RigidBody::dynamic(),
            Collider::ball(0.5),
        ));
        temp_dirty.mark(DirtyDomain::Physics, ent);
        physics
            .world_mut()
            .sync_from_ecs(&mut temp_world, &mut temp_dirty);

        let mut audio = AudioPieParticipant::headless();
        audio.service_mut().register_standard_mixer_presets();
        audio.service_mut().register_standard_ducking_presets();
        let _ = core.rng_mut().next_u64();
        Self {
            core,
            physics,
            audio,
            audio_snapshots: BTreeMap::new(),
        }
    }

    fn step_deterministic(&mut self, tick: u64, input_payload: &[u8]) {
        let _ = self.core.rng_mut().next_u64();
        self.core
            .clock_mut()
            .accumulator_state_mut()
            .advance_one_fixed_step();
        let dt = self.core.clock().fixed_dt();
        let _ = self.physics.world_mut().step(dt);
        if input_payload.first().copied() == Some(1) {
            let _ = self
                .audio
                .service_mut()
                .activate_mixer_preset(MixerSnapshotPreset::Pause, 0.1);
        } else if input_payload.first().copied() == Some(2) {
            let _ = self
                .audio
                .service_mut()
                .trigger_bus_ducking(BusDuckingPreset::VoiceOverBgm.name(), Some(0.25));
        }
        self.audio.service_mut().advance_sim_tick(tick);
    }

    fn compute_world_hash(&self) -> LayeredWorldHash {
        let mut map = BTreeMap::new();
        map.insert(HashLayer::RngClock, self.core.state_hash());
        map.insert(HashLayer::Physics, self.physics.state_hash());
        LayeredWorldHash::from_layer_map(&map)
    }
}

impl TimeMachineDriver for MultiFramePieDriver {
    fn restore_keyframe(&mut self, snapshot: &KeyframeSnapshot) -> Result<(), TimeMachineError> {
        let mut participants: [&mut dyn TimeMachineParticipant; 2] =
            [&mut self.core, &mut self.physics];
        let _ =
            unbound_engine::core::restore_keyframe_to_participants(snapshot, &mut participants)?;
        if let Some(audio_bytes) = self.audio_snapshots.get(&snapshot.tick) {
            self.audio.reset_pie_state();
            self.audio
                .import_time_machine_bytes(audio_bytes)
                .map_err(|err| TimeMachineError::ParticipantDecodeFailed {
                    participant_name: self.audio.participant_name().to_owned(),
                    detail: err.to_string(),
                })?;
        }
        Ok(())
    }

    fn step_tick(
        &mut self,
        tick: u64,
        input_payload: Option<&[u8]>,
    ) -> Result<LayeredWorldHash, TimeMachineError> {
        self.step_deterministic(tick, input_payload.unwrap_or(&[]));
        Ok(self.compute_world_hash())
    }

    fn current_world_hash(&self) -> LayeredWorldHash {
        self.compute_world_hash()
    }

    fn capture_keyframe(&mut self, tick: u64) -> Result<KeyframeSnapshot, TimeMachineError> {
        let mut participants: [&mut dyn TimeMachineParticipant; 2] =
            [&mut self.core, &mut self.physics];
        let mut snap = capture_keyframe_from_participants(tick, &mut participants)?;
        snap.participant_hashes.insert(
            self.audio.participant_name().to_owned(),
            self.audio.state_hash(),
        );
        self.audio_snapshots
            .insert(tick, self.audio.export_time_machine_bytes());
        Ok(snap)
    }
}

#[test]
fn pie_time_machine_adapter_captures_restores_seeks_and_branches_bit_exact() {
    let config = TimelineConfig::new(3, 8, 2 * 1024 * 1024, EvictionPolicy::RingOldest, true);
    let mut adapter = PieTimeMachineAdapter::new(1, config).expect("valid timeline config");
    let mut driver = MultiFramePieDriver::new(0x5EED_2026);
    let mut expected_world_hashes = BTreeMap::new();
    let mut expected_audio_hashes = BTreeMap::new();

    for tick in 0..=9_u64 {
        let input = match tick {
            2 => vec![1],
            5 => vec![2],
            _ => Vec::new(),
        };
        if tick > 0 {
            adapter.timeline_mut().record_input(tick, input.clone());
            driver.step_deterministic(tick, &input);
        }
        expected_world_hashes.insert(tick, driver.compute_world_hash());
        expected_audio_hashes.insert(tick, driver.audio.state_hash());

        let mut participants: [&mut dyn TimeMachineParticipant; 2] =
            [&mut driver.core, &mut driver.physics];
        let evicted = adapter
            .record_tick(tick, &mut participants, Some(&driver.audio))
            .expect("record tick must succeed");
        if tick % 3 == 0 {
            assert!(evicted.is_some());
            if let Some(bytes) = adapter.audio_snapshot_at(tick) {
                driver.audio_snapshots.insert(tick, bytes.to_vec());
            }
        } else {
            assert!(evicted.is_none());
        }
    }

    assert_eq!(adapter.timeline().keyframe_count(), 4);
    assert_eq!(adapter.audio_snapshot_count(), 4);

    for target_keyframe in [0_u64, 3, 6, 9] {
        let mut participants: [&mut dyn TimeMachineParticipant; 2] =
            [&mut driver.core, &mut driver.physics];
        let restored = adapter
            .restore_keyframe(target_keyframe, &mut participants, Some(&mut driver.audio))
            .expect("keyframe restore must succeed");
        assert_eq!(restored, expected_world_hashes[&target_keyframe]);
        assert_eq!(
            driver.audio.state_hash(),
            expected_audio_hashes[&target_keyframe]
        );
    }

    let seek_outcome = adapter
        .seek_to_tick(5, &mut driver)
        .expect("seek to intermediate tick 5 must succeed");
    assert_eq!(seek_outcome.restored_from_keyframe_tick, 3);
    assert_eq!(seek_outcome.target_tick, 5);
    assert_eq!(seek_outcome.replayed_ticks, 2);
    assert_eq!(seek_outcome.verified_hash, expected_world_hashes[&5]);
    assert_eq!(driver.audio.state_hash(), expected_audio_hashes[&5]);

    let takeover = adapter
        .branch_takeover(4, 2, &mut driver)
        .expect("branch takeover at tick 4 must succeed");
    assert_eq!(takeover.branch_id, 2);
    assert_eq!(takeover.forked_from_tick, 4);
    assert!(adapter.audio_snapshot_at(6).is_none());
    assert!(adapter.audio_snapshot_at(9).is_none());
    assert!(adapter.audio_snapshot_at(3).is_some());
}

#[test]
fn core_runtime_time_machine_rejects_fractional_subtick_accumulator() {
    let mut core = CoreRuntimePieParticipant::new(42);
    let _ = core.clock_mut().accumulator_state_mut().advance(0.005);
    let blob = core.encode_snapshot_blob();
    let mut target = CoreRuntimePieParticipant::new(0);
    let err = target
        .decode_snapshot_blob(&blob)
        .expect_err("non-zero fractional accumulator must fail fast");
    assert!(matches!(
        err,
        TimeMachineError::ParticipantDecodeFailed { .. }
    ));
}

#[test]
fn gameplay_primitives_and_state_machine_pie_bundle_roundtrip_zero_leak() {
    let mut editing_app = assemble_headless_app(0x6A3E_0242);
    let inspector = InspectorComponentRegistry::new();
    let spawner = ComponentRegistry::new();
    let mut session = PieSession::new();

    let mut engine = EnginePieParticipants::new_headless(0x6A3E_0242);
    let mut gameplay = GameplayPrimitivesPieParticipant::new();
    gameplay
        .timers_mut()
        .schedule_once(1.0, "wave_spawn")
        .expect("valid timer");
    gameplay
        .cooldowns_mut()
        .register("dash", 2.0)
        .expect("valid cooldown");
    let tag_ready = GameplayTag::new("state.ready").expect("valid tag");
    gameplay.tags_mut().insert(tag_ready);
    let stat_speed = StatId::new("move_speed").expect("valid stat id");
    gameplay
        .stats_mut()
        .set_base(stat_speed.clone(), 10.0)
        .expect("valid base stat");

    let mut fsm: StateMachine<DemoFsmState, DemoFsmEvent, ()> =
        StateMachine::new(DemoFsmState::Idle);
    fsm.add_transition(
        DemoFsmState::Idle,
        DemoFsmEvent::Start,
        DemoFsmState::Active,
    )
    .expect("idle -> active transition");
    fsm.add_transition(
        DemoFsmState::Active,
        DemoFsmEvent::Finish,
        DemoFsmState::Recovery,
    )
    .expect("active -> recovery transition");
    fsm.add_transition(
        DemoFsmState::Recovery,
        DemoFsmEvent::Reset,
        DemoFsmState::Idle,
    )
    .expect("recovery -> idle transition");

    let pre_gameplay_hash = gameplay.state_hash();
    let pre_fsm_hash = fsm.state_hash();
    let pre_audio_hash = engine.audio.state_hash();

    let play_app = {
        let mut bundle = engine
            .bundle()
            .with_gameplay_primitives(&mut gameplay)
            .with_state_machine(&mut fsm);
        assert_eq!(bundle.len(), 15);
        let hashes = bundle.participant_hashes();
        assert!(hashes.contains_key("gameplay_primitives"));
        assert!(hashes.contains_key("state_machine"));
        assert!(hashes.contains_key("audio"));
        assert!(hashes.contains_key("scene_manager"));
        assert!(hashes.contains_key("persist_scene_scope"));
        assert!(hashes.contains_key("anim_event_bridge"));
        assert!(hashes.contains_key("bridge_prompt_glyph"));
        session
            .enter(&editing_app, &inspector, &spawner, bundle.as_mut_slice(), 0)
            .expect("pie enter with gameplay bundle must succeed")
    };

    let _ = gameplay.timers_mut().tick(0.5).expect("timer tick");
    let _ = gameplay.cooldowns_mut().try_use("dash").expect("use dash");
    gameplay
        .time_scale_mut()
        .trigger_global_hitstop(HitstopRequest::freeze(0.2).expect("valid hitstop"));
    let tag_in_combat = GameplayTag::new("state.combat").expect("valid tag");
    gameplay.tags_mut().insert(tag_in_combat);
    let mod_id = gameplay.stats_mut().allocate_modifier_id();
    let modifier = StatModifier::permanent(mod_id, stat_speed, ModifierOp::Additive, 5.0)
        .expect("valid modifier");
    let _ = gameplay
        .stats_mut()
        .add_modifier(modifier)
        .expect("add modifier");
    let _ = fsm.trigger(DemoFsmEvent::Start, &mut ());
    engine.audio.service_mut().register_standard_mixer_presets();
    let _ = engine
        .audio
        .service_mut()
        .activate_mixer_preset(MixerSnapshotPreset::Cutscene, 0.1);

    assert_ne!(gameplay.state_hash(), pre_gameplay_hash);
    assert_ne!(fsm.state_hash(), pre_fsm_hash);
    assert_ne!(engine.audio.state_hash(), pre_audio_hash);

    let report = {
        let mut bundle = engine
            .bundle()
            .with_gameplay_primitives(&mut gameplay)
            .with_state_machine(&mut fsm);
        session
            .exit(
                &mut editing_app,
                play_app,
                &inspector,
                &spawner,
                bundle.as_mut_slice(),
                0,
            )
            .expect("pie exit with gameplay bundle must succeed")
    };

    assert!(report.is_zero_leak());
    assert_eq!(report.participant_count, 15);
    assert_eq!(gameplay.state_hash(), pre_gameplay_hash);
    assert_eq!(fsm.state_hash(), pre_fsm_hash);
    assert_eq!(engine.audio.state_hash(), pre_audio_hash);

    let mut standalone_bundle = PieParticipantBundle::empty()
        .with_gameplay_primitives(&mut gameplay)
        .with_state_machine(&mut fsm);
    standalone_bundle.capture_all();
    standalone_bundle.reset_all();
    standalone_bundle.restore_all();
    assert_eq!(gameplay.state_hash(), pre_gameplay_hash);
    assert_eq!(fsm.state_hash(), pre_fsm_hash);
}

#[test]
fn pie_module_and_facade_maintain_zero_inspector_leakage_under_default_features() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let cargo_toml =
        fs::read_to_string(manifest_dir.join("Cargo.toml")).expect("Cargo.toml must be readable");
    assert!(cargo_toml.contains("default = []"));
    assert!(
        cargo_toml.contains("unbound-engine-inspector = { workspace = true, optional = true }")
    );

    let pie_src =
        fs::read_to_string(manifest_dir.join("src").join("pie.rs")).expect("pie.rs readable");
    let first_inspector_pos = pie_src.find("unbound_engine_inspector");
    if let Some(pos) = first_inspector_pos {
        let prefix = &pie_src[..pos];
        let expected_cfg = "#[cfg(any(feature = \"debug-overlay\", feature = \"editor\", feature = \"live-ctl\"))]";
        assert!(
            prefix.contains(expected_cfg),
            "all unbound_engine_inspector references in pie.rs must be behind debug-overlay/editor/live-ctl cfg"
        );
    }

    let app = assemble_headless_app(0x1234);
    let engine = EnginePieParticipants::new_headless(0x1234);
    let cfg = TimelineConfig::new(10, 16, 1024 * 1024, EvictionPolicy::RingOldest, true);
    let mut adapter = PieTimeMachineAdapter::new(1, cfg).expect("timeline config must be valid");
    adapter
        .record_app_tick(0, &app, &engine)
        .expect("record_app_tick must work without inspector feature");
    assert_eq!(
        adapter.timeline().hash_at(0),
        Some(engine.layered_world_hash(&app))
    );
    let _ = pie::GameplayPrimitivesPieParticipant::new();
}

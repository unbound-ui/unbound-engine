use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use unbound_engine::animation::{
    ANIM_GRAPH_SCHEMA_VERSION, AnimEventPayload, AnimGraphAsset, AnimGraphRuntime,
    AnimGraphStateDef, AnimParamDef, AnimParamKind, AnimParamLiteral, AnimationClip,
    CompiledAnimGraph, GraphTransitionDef, Joint, JointTransform, PoseNodeDef, Skeleton,
    StateEventEmitDef, StateMachineDef, TransitionConditionExpr, compile_anim_graph,
};
use unbound_engine::audio::{AudioBus, AudioCommandEvent};
use unbound_engine::bridge::AnimEventPhaseFilter;
use unbound_engine::core::{
    BlackboardKey, Blake3Hasher, DeterministicRng, DirtySet, Entity, EventRegistry,
    EvictionPolicy, GameplayTag, HashLayer, KeyframeSnapshot, LayeredWorldHash, Mat4,
    PieParticipant, Resources, SystemContext, TimeContext, TimeMachineDriver, TimeMachineError,
    TimeMachineParticipant, TimelineConfig, Transform, World, capture_keyframe_from_participants,
    restore_keyframe_to_participants,
};
use unbound_engine::event_blueprint::{
    BlueprintCommandBuffer, BlueprintEntityState, BlueprintTriggerInput, BpActionExpr,
    BpBlackboardWriteValue, BpConditionExpr, EventBlueprintAsset, EventBlueprintRuleDef,
    EventBlueprintRuntime, EventTriggerDef, GameplayTagOp, compile_event_blueprint,
    dispatch_blueprint_commands_to_world,
};
use unbound_engine::input::{
    ActionId, ActionMap, ActionValue, InputContextStack, InputRuntime, ReplayHeader,
};
use unbound_engine::net_bridge::{
    InMemoryBridgeLinkProfile, InMemoryBridgeNetSim, NetBridgeConfig, NetBridgeInputBytes,
    NetFrameInputs, NetPlayerHandle, RollbackTimeMachineBridge,
};
use unbound_engine::persist::{
    ChecksumKind, CloudSyncDecision, ConflictResolution, InMemoryCloudSyncAdapter, PayloadEncoding,
    SaveCodec, SaveSlotManager, SlotPreview,
};

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

fn unique_temp_dir(label: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "unbound-engine-l3-hardening-{label}-{}-{seq}",
        std::process::id()
    ))
}

fn build_combat_anim_graph() -> (CompiledAnimGraph, Skeleton, Vec<AnimationClip>) {
    let skeleton = Skeleton::new(vec![Joint::new(
        "root",
        None,
        JointTransform::IDENTITY,
        Mat4::IDENTITY,
    )])
    .expect("valid skeleton");

    let idle_clip = AnimationClip::new("idle", 1.0, BTreeMap::new()).expect("valid idle clip");
    let attack_clip =
        AnimationClip::new("attack_slash", 0.5, BTreeMap::new()).expect("valid slash clip");

    let mut asset = AnimGraphAsset::new("l3_combat_graph", "humanoid.skel.ron", "final_out");
    asset.schema_version = ANIM_GRAPH_SCHEMA_VERSION;
    asset
        .clips
        .insert("idle".to_owned(), "clips/idle.gltf#0".to_owned());
    asset
        .clips
        .insert("attack_slash".to_owned(), "clips/slash.gltf#0".to_owned());
    asset.parameters.insert(
        "attack_trigger".to_owned(),
        AnimParamDef {
            kind: AnimParamKind::Trigger,
            default: AnimParamLiteral::Trigger(false),
        },
    );
    asset.parameters.insert(
        "recover_trigger".to_owned(),
        AnimParamDef {
            kind: AnimParamKind::Trigger,
            default: AnimParamLiteral::Trigger(false),
        },
    );

    let mut states = BTreeMap::new();
    states.insert(
        "idle_state".to_owned(),
        AnimGraphStateDef {
            pose_node: "idle_clip".to_owned(),
            looping: true,
            speed: 1.0,
            enter_events: Vec::new(),
            exit_events: Vec::new(),
        },
    );
    states.insert(
        "attack_state".to_owned(),
        AnimGraphStateDef {
            pose_node: "slash_clip".to_owned(),
            looping: false,
            speed: 1.0,
            enter_events: vec![StateEventEmitDef {
                event_id: "combat.swing_hit".to_owned(),
                payload: AnimEventPayload::tag("melee"),
            }],
            exit_events: Vec::new(),
        },
    );

    asset.nodes.insert(
        "idle_clip".to_owned(),
        PoseNodeDef::ClipPlayer {
            clip_key: "idle".to_owned(),
            looping: true,
            speed: 1.0,
        },
    );
    asset.nodes.insert(
        "slash_clip".to_owned(),
        PoseNodeDef::ClipPlayer {
            clip_key: "attack_slash".to_owned(),
            looping: false,
            speed: 1.0,
        },
    );
    asset.nodes.insert(
        "combat_sm".to_owned(),
        PoseNodeDef::StateMachine(StateMachineDef {
            entry_state: "idle_state".to_owned(),
            min_transition_interval_sec: 0.0,
            states,
            transitions: vec![
                GraphTransitionDef {
                    rule_id: "to_attack".to_owned(),
                    from: Some("idle_state".to_owned()),
                    to: "attack_state".to_owned(),
                    priority: 100,
                    crossfade_sec: 0.02,
                    exit_time: None,
                    interruptible: false,
                    allow_self_transition: false,
                    condition: TransitionConditionExpr::TriggerFired("attack_trigger".to_owned()),
                },
                GraphTransitionDef {
                    rule_id: "to_idle".to_owned(),
                    from: Some("attack_state".to_owned()),
                    to: "idle_state".to_owned(),
                    priority: 50,
                    crossfade_sec: 0.02,
                    exit_time: None,
                    interruptible: false,
                    allow_self_transition: false,
                    condition: TransitionConditionExpr::TriggerFired("recover_trigger".to_owned()),
                },
            ],
        }),
    );
    asset.nodes.insert(
        "final_out".to_owned(),
        PoseNodeDef::OutputPose {
            source: "combat_sm".to_owned(),
        },
    );

    let compiled = compile_anim_graph(&asset).expect("combat anim graph must compile");
    (compiled, skeleton, vec![idle_clip, attack_clip])
}

fn build_combat_blueprint(anim_graph: &CompiledAnimGraph) -> EventBlueprintRuntime {
    let asset = EventBlueprintAsset::new("l3_combat_blueprint")
        .with_rule(EventBlueprintRuleDef {
            rule_id: "swing_hit_combo".to_owned(),
            priority: 100,
            trigger: EventTriggerDef::OnAnimEvent {
                event_id: "combat.swing_hit".to_owned(),
                phase_filter: AnimEventPhaseFilter::InstantOrBegin,
            },
            guard: BpConditionExpr::HasGameplayTag("state.armed".to_owned()),
            cooldown_ticks: 2,
            actions: vec![
                BpActionExpr::PlayAudio {
                    cue_id: "sfx/slash".to_owned(),
                    bus: AudioBus::WorldSfx,
                    spatial_from_entity: false,
                    volume_scale: 0.9,
                    pitch: 1.0,
                },
                BpActionExpr::TriggerHaptic {
                    low_frequency: 0.3,
                    high_frequency: 0.7,
                    duration_ticks: 3,
                },
                BpActionExpr::WriteBlackboard {
                    key: "combat.last_hit_tick".to_owned(),
                    value: BpBlackboardWriteValue::CurrentSimTick,
                },
                BpActionExpr::RecordTelemetry {
                    tag: "combo.hit".to_owned(),
                },
                BpActionExpr::ModifyGameplayTag {
                    op: GameplayTagOp::Add,
                    tag: "state.combo_active".to_owned(),
                },
            ],
        })
        .with_rule(EventBlueprintRuleDef {
            rule_id: "combo_cascade_telemetry".to_owned(),
            priority: 50,
            trigger: EventTriggerDef::OnBlackboardChanged {
                key: "combat.last_hit_tick".to_owned(),
            },
            guard: BpConditionExpr::Always,
            cooldown_ticks: 0,
            actions: vec![BpActionExpr::RecordTelemetry {
                tag: "combo.cascade".to_owned(),
            }],
        });

    let compiled =
        compile_event_blueprint(&asset, Some(anim_graph)).expect("combat blueprint must compile");
    EventBlueprintRuntime::new(compiled)
}

#[derive(Debug, Clone)]
struct ScalarLayerParticipant {
    name: &'static str,
    layer: HashLayer,
    value: u64,
    pie_snapshot: u64,
}

impl ScalarLayerParticipant {
    fn new(name: &'static str, layer: HashLayer, initial: u64) -> Self {
        Self {
            name,
            layer,
            value: initial,
            pie_snapshot: initial,
        }
    }
}

impl PieParticipant for ScalarLayerParticipant {
    fn participant_name(&self) -> &'static str {
        self.name
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = self.value;
    }

    fn reset_pie_state(&mut self) {
        self.value = 0;
    }

    fn restore_pie_snapshot(&mut self) {
        self.value = self.pie_snapshot;
    }

    fn state_hash(&self) -> [u8; 32] {
        let mut h = Blake3Hasher::new();
        h.write_str(self.name);
        h.write_u64(self.value);
        h.finalize()
    }
}

impl TimeMachineParticipant for ScalarLayerParticipant {
    fn hash_layer(&self) -> HashLayer {
        self.layer
    }

    fn encode_snapshot_blob(&self) -> Vec<u8> {
        self.value.to_le_bytes().to_vec()
    }

    fn decode_snapshot_blob(&mut self, bytes: &[u8]) -> Result<(), TimeMachineError> {
        let raw: [u8; 8] =
            bytes
                .try_into()
                .map_err(|_| TimeMachineError::ParticipantDecodeFailed {
                    participant_name: self.name.to_owned(),
                    detail: "expected 8-byte scalar blob".to_owned(),
                })?;
        self.value = u64::from_le_bytes(raw);
        Ok(())
    }
}

struct FullCrossSubsystemHarness {
    anim_graph: CompiledAnimGraph,
    skeleton: Skeleton,
    clips: Vec<AnimationClip>,
    anim_runtime: AnimGraphRuntime,
    bp_runtime: EventBlueprintRuntime,
    physics_layer: ScalarLayerParticipant,
    nav_layer: ScalarLayerParticipant,
    input_layer: ScalarLayerParticipant,
    rng_layer: ScalarLayerParticipant,
    world: World,
    hero: Entity,
    entities: BTreeMap<Entity, BlueprintEntityState>,
    resources: Resources,
    events: EventRegistry,
    dirty: DirtySet,
    trigger_scratch: Vec<BlueprintTriggerInput>,
    command_buffer: BlueprintCommandBuffer,
}

impl FullCrossSubsystemHarness {
    fn new(seed: u64) -> Self {
        let (anim_graph, skeleton, clips) = build_combat_anim_graph();
        let anim_runtime = AnimGraphRuntime::new(anim_graph.clone(), &skeleton);
        let bp_runtime = build_combat_blueprint(&anim_graph);

        let mut world = World::new();
        let hero = world.spawn((Transform::IDENTITY,));

        let mut entities = BTreeMap::new();
        let mut hero_state = BlueprintEntityState::default();
        hero_state
            .tags
            .insert(GameplayTag::new("state.armed").expect("valid tag"));
        entities.insert(hero, hero_state);

        let mut resources = Resources::new();
        resources.insert(InputRuntime::new(
            ActionMap::new(),
            InputContextStack::new(),
        ));

        let mut events = EventRegistry::new();
        events.register::<AudioCommandEvent>();

        Self {
            anim_graph,
            skeleton,
            clips,
            anim_runtime,
            bp_runtime,
            physics_layer: ScalarLayerParticipant::new("physics_sim", HashLayer::Physics, 100),
            nav_layer: ScalarLayerParticipant::new("nav_sim", HashLayer::Nav, 200),
            input_layer: ScalarLayerParticipant::new("input_sim", HashLayer::Input, 0),
            rng_layer: ScalarLayerParticipant::new("rng_sim", HashLayer::RngClock, seed),
            world,
            hero,
            entities,
            resources,
            events,
            dirty: DirtySet::new(),
            trigger_scratch: Vec::new(),
            command_buffer: BlueprintCommandBuffer::new(),
        }
    }

    fn step_one_tick(&mut self, tick: u64, attack: bool, recover: bool) -> LayeredWorldHash {
        if attack {
            let _ = self.anim_runtime.fire_trigger("attack_trigger");
        }
        if recover {
            let _ = self.anim_runtime.fire_trigger("recover_trigger");
        }

        let anim_out = self.anim_runtime.step_fixed(
            &self.skeleton,
            &self.clips,
            1.0 / 60.0,
            Mat4::IDENTITY,
            None,
        );

        self.trigger_scratch.clear();
        BlueprintTriggerInput::push_from_emitted_graph_events(
            self.hero,
            tick,
            &self.anim_graph,
            &anim_out.state_events,
            &mut self.trigger_scratch,
        );

        let _report = self.bp_runtime.evaluate_tick(
            tick,
            &self.trigger_scratch,
            &mut self.entities,
            Some(&self.anim_graph),
            &mut self.command_buffer,
        );

        let time = TimeContext {
            fixed_dt: 1.0 / 60.0,
            frame_dt: 1.0 / 60.0,
            unscaled_dt: 1.0 / 60.0,
            alpha: 0.0,
            tick,
            is_first_fixed_tick_in_frame: true,
            fixed_steps_this_frame: 1,
        };
        let mut ctx = SystemContext {
            world: &mut self.world,
            resources: &mut self.resources,
            events: &mut self.events,
            dirty: &mut self.dirty,
            time,
        };
        let summary = dispatch_blueprint_commands_to_world(
            &mut ctx,
            &mut self.bp_runtime,
            &mut self.entities,
            Some(&self.anim_graph),
            &mut self.command_buffer,
        );

        let mut rng = DeterministicRng::new(self.rng_layer.value);
        let roll = rng.next_u64() % 17;
        self.rng_layer.value = rng.state();
        self.physics_layer.value = self
            .physics_layer
            .value
            .wrapping_add(summary.commands_dispatched)
            .wrapping_add(roll);
        self.nav_layer.value = self
            .nav_layer
            .value
            .wrapping_add(u64::from(attack) * 5 + u64::from(recover) * 3);
        self.input_layer.value = self
            .input_layer
            .value
            .wrapping_mul(131)
            .wrapping_add(u64::from(attack) * 7 + u64::from(recover) * 11 + tick);

        self.current_layered_hash()
    }

    fn current_layered_hash(&self) -> LayeredWorldHash {
        LayeredWorldHash::from_layers(
            self.bp_runtime.state_hash(),
            self.physics_layer.state_hash(),
            self.nav_layer.state_hash(),
            self.input_layer.state_hash(),
            self.rng_layer.state_hash(),
            self.anim_runtime.state_hash(),
        )
    }

    fn capture_all_6_layers(&mut self, tick: u64) -> KeyframeSnapshot {
        let mut participants: [&mut dyn TimeMachineParticipant; 6] = [
            &mut self.bp_runtime,
            &mut self.physics_layer,
            &mut self.nav_layer,
            &mut self.input_layer,
            &mut self.rng_layer,
            &mut self.anim_runtime,
        ];
        capture_keyframe_from_participants(tick, &mut participants)
            .expect("6-layer keyframe capture must succeed")
    }

    fn restore_all_6_layers(&mut self, snapshot: &KeyframeSnapshot) -> LayeredWorldHash {
        let mut participants: [&mut dyn TimeMachineParticipant; 6] = [
            &mut self.bp_runtime,
            &mut self.physics_layer,
            &mut self.nav_layer,
            &mut self.input_layer,
            &mut self.rng_layer,
            &mut self.anim_runtime,
        ];
        let restored = restore_keyframe_to_participants(snapshot, &mut participants)
            .expect("6-layer keyframe restore must succeed");
        // Reset per-entity transient blackboard/tag mirrors back to armed baseline
        // so subsequent ticks observe identical entity state.
        let hero_state = self.entities.entry(self.hero).or_default();
        hero_state.blackboard = Default::default();
        hero_state.tags.clear();
        hero_state
            .tags
            .insert(GameplayTag::new("state.armed").expect("valid tag"));
        restored
    }
}

#[test]
fn anim_graph_and_event_blueprint_time_machine_rollback_preserves_6_layer_world_hash() {
    let mut harness = FullCrossSubsystemHarness::new(0x5eed_cafe_1234_5678);

    let schedule = |tick: u64| -> (bool, bool) {
        let attack = tick % 6 == 1;
        let recover = tick % 6 == 4;
        (attack, recover)
    };

    let mut checkpoint_tick_8 = None;
    let mut golden_hashes = Vec::new();
    for tick in 1..=24_u64 {
        let (attack, recover) = schedule(tick);
        let hash = harness.step_one_tick(tick, attack, recover);
        if tick == 8 {
            checkpoint_tick_8 = Some(harness.capture_all_6_layers(tick));
        }
        golden_hashes.push((tick, hash));
    }

    assert!(
        harness.bp_runtime.telemetry_count("combo.hit") >= 2,
        "blueprint must fire across animation transitions"
    );
    assert!(
        harness.bp_runtime.telemetry_count("combo.cascade") >= 2,
        "intra-tick blackboard cascade rule must fire"
    );

    let snapshot_8 = checkpoint_tick_8.expect("checkpoint at tick 8 must exist");
    let restored_hash = harness.restore_all_6_layers(&snapshot_8);
    assert_eq!(restored_hash, golden_hashes[7].1);

    for tick in 9..=24_u64 {
        let (attack, recover) = schedule(tick);
        let replay_hash = harness.step_one_tick(tick, attack, recover);
        let expected_hash = golden_hashes[(tick - 1) as usize].1;
        assert_eq!(replay_hash.ecs_hash, expected_hash.ecs_hash);
        assert_eq!(replay_hash.physics_hash, expected_hash.physics_hash);
        assert_eq!(replay_hash.nav_hash, expected_hash.nav_hash);
        assert_eq!(replay_hash.input_hash, expected_hash.input_hash);
        assert_eq!(replay_hash.rng_clock_hash, expected_hash.rng_clock_hash);
        assert_eq!(replay_hash.animation_hash, expected_hash.animation_hash);
        assert_eq!(replay_hash.world_hash, expected_hash.world_hash);
    }
}

struct NetCrossSubsystemDriver {
    harness: FullCrossSubsystemHarness,
}

impl NetCrossSubsystemDriver {
    fn new(seed: u64) -> Self {
        Self {
            harness: FullCrossSubsystemHarness::new(seed),
        }
    }
}

impl TimeMachineDriver for NetCrossSubsystemDriver {
    fn restore_keyframe(&mut self, snapshot: &KeyframeSnapshot) -> Result<(), TimeMachineError> {
        let _ = self.harness.restore_all_6_layers(snapshot);
        Ok(())
    }

    fn step_tick(
        &mut self,
        tick: u64,
        recorded_input: Option<&[u8]>,
    ) -> Result<LayeredWorldHash, TimeMachineError> {
        let frame = match recorded_input {
            Some(bytes) if !bytes.is_empty() => {
                NetFrameInputs::decode_deterministic(bytes).unwrap_or_default()
            }
            _ => NetFrameInputs::new(),
        };

        let p0 = frame
            .get(NetPlayerHandle::new(0))
            .map_or(&[][..], NetBridgeInputBytes::as_slice);
        let p1 = frame
            .get(NetPlayerHandle::new(1))
            .map_or(&[][..], NetBridgeInputBytes::as_slice);

        let attack = p0.first().copied().unwrap_or(0) & 1 == 1;
        let recover = p1.first().copied().unwrap_or(0) & 2 == 2;
        let extra = u64::from(p0.get(1).copied().unwrap_or(0))
            + u64::from(p1.get(1).copied().unwrap_or(0)) * 3;
        self.harness.physics_layer.value = self.harness.physics_layer.value.wrapping_add(extra);

        Ok(self.harness.step_one_tick(tick, attack, recover))
    }

    fn current_world_hash(&self) -> LayeredWorldHash {
        self.harness.current_layered_hash()
    }

    fn capture_keyframe(&mut self, tick: u64) -> Result<KeyframeSnapshot, TimeMachineError> {
        Ok(self.harness.capture_all_6_layers(tick))
    }
}

#[test]
fn net_bridge_ggpo_rollback_replay_matches_clean_linear_run_bit_for_bit() {
    let seed = 0x2026_1337_cafe_babe;
    let timeline_cfg = TimelineConfig {
        keyframe_interval: 8,
        max_keyframes: 64,
        max_memory_bytes: 16 * 1024 * 1024,
        eviction_policy: EvictionPolicy::RingOldest,
        pin_earliest_keyframe: true,
    };

    let make_cfg = |player: u8| NetBridgeConfig {
        session_id: "l3-hardening-session".to_owned(),
        player_count: 2,
        local_player: NetPlayerHandle::new(player),
        max_rollback_frames: 16,
        input_delay: 1,
        max_prediction_frames: 12,
        frame_advantage_limit: 8,
        checksum_interval_ticks: 4,
        disconnect_timeout_ticks: 120,
        tail_max_ticks: 256,
        tail_max_bytes: 256 * 1024,
        output_dir: None,
    };

    let header = ReplayHeader::new(seed, "0.1.0", "l3-hardening-map", 60, 0, 4);
    let mut bridge_p0 =
        RollbackTimeMachineBridge::new(make_cfg(0), header.clone(), timeline_cfg.clone())
            .expect("p0 bridge");
    let mut bridge_p1 =
        RollbackTimeMachineBridge::new(make_cfg(1), header, timeline_cfg).expect("p1 bridge");

    let mut driver_p0 = NetCrossSubsystemDriver::new(seed);
    let mut driver_p1 = NetCrossSubsystemDriver::new(seed);
    let init_p0 = bridge_p0
        .capture_initial_state(&mut driver_p0)
        .expect("p0 initial state");
    let init_p1 = bridge_p1
        .capture_initial_state(&mut driver_p1)
        .expect("p1 initial state");
    assert_eq!(init_p0, init_p1);

    let profile = InMemoryBridgeLinkProfile {
        base_latency_ticks: 2,
        jitter_ticks: 1,
        loss_rate_ppm: 50_000,
        reorder_rate_ppm: 100_000,
        duplicate_rate_ppm: 50_000,
        blackout_windows: Vec::new(),
    };
    let mut net_sim = InMemoryBridgeNetSim::new(0x9999_u64, profile).expect("net sim");

    for step in 1..=60_u64 {
        let in0 = NetBridgeInputBytes::from_slice(&[
            if step % 5 == 0 { 1 } else { 0 },
            (step % 11) as u8,
        ])
        .expect("valid input p0");
        let in1 = NetBridgeInputBytes::from_slice(&[
            if step % 7 == 0 { 2 } else { 0 },
            ((step * 3) % 13) as u8,
        ])
        .expect("valid input p1");

        net_sim.advance_sim_tick();
        bridge_p0
            .poll_transport(&mut net_sim)
            .expect("p0 poll transport");
        bridge_p1
            .poll_transport(&mut net_sim)
            .expect("p1 poll transport");

        let _ = bridge_p0.step_frame(&mut driver_p0, in0).expect("p0 step");
        let _ = bridge_p1.step_frame(&mut driver_p1, in1).expect("p1 step");

        bridge_p0.flush_outbound(&mut net_sim);
        bridge_p1.flush_outbound(&mut net_sim);
    }

    // Drain remaining in-flight packets so both peers converge to the same confirmed tick.
    for _ in 0..10 {
        net_sim.advance_sim_tick();
        bridge_p0
            .poll_transport(&mut net_sim)
            .expect("p0 drain poll");
        bridge_p1
            .poll_transport(&mut net_sim)
            .expect("p1 drain poll");
        let idle = NetBridgeInputBytes::from_slice(&[0, 0]).expect("idle input");
        let _ = bridge_p0
            .step_frame(&mut driver_p0, idle.clone())
            .expect("p0 drain step");
        let _ = bridge_p1
            .step_frame(&mut driver_p1, idle)
            .expect("p1 drain step");
        bridge_p0.flush_outbound(&mut net_sim);
        bridge_p1.flush_outbound(&mut net_sim);
    }

    let stats_p0 = bridge_p0.stats();
    let stats_p1 = bridge_p1.stats();
    assert!(
        stats_p0.rollback_count > 0 || stats_p1.rollback_count > 0,
        "simulated latency/jitter must trigger at least one GGPO rollback"
    );
    assert_eq!(stats_p0.desync_count, 0);
    assert_eq!(stats_p1.desync_count, 0);

    let common_confirmed = stats_p0
        .committed_audit_tick
        .min(stats_p1.committed_audit_tick);
    assert!(
        common_confirmed >= 24,
        "both peers must confirm at least 24 ticks, got {common_confirmed}"
    );

    let p0_confirmed_hash = bridge_p0
        .local_world_hash_at(common_confirmed)
        .expect("p0 confirmed hash");
    let p1_confirmed_hash = bridge_p1
        .local_world_hash_at(common_confirmed)
        .expect("p1 confirmed hash");
    assert_eq!(p0_confirmed_hash, p1_confirmed_hash);

    // Run a clean linear reference driver using the exact committed audit inputs
    // recorded by P0 and verify bit-exact 6-layer equivalence at every tick.
    let mut clean_driver = NetCrossSubsystemDriver::new(seed);
    let clean_init = clean_driver
        .capture_keyframe(0)
        .expect("clean initial snapshot")
        .world_hash;
    assert_eq!(clean_init, init_p0);

    let mut last_clean_hash = clean_init;
    for tick in 1..=common_confirmed {
        let recorded = bridge_p0
            .audit_timeline()
            .input_tape()
            .get(&tick)
            .expect("committed audit input must exist");
        last_clean_hash = clean_driver
            .step_tick(tick, Some(recorded))
            .expect("clean linear step");
        let p0_tick_hash = bridge_p0
            .local_world_hash_at(tick)
            .expect("p0 tick hash must exist");
        assert_eq!(last_clean_hash.ecs_hash, p0_tick_hash.ecs_hash);
        assert_eq!(last_clean_hash.physics_hash, p0_tick_hash.physics_hash);
        assert_eq!(last_clean_hash.nav_hash, p0_tick_hash.nav_hash);
        assert_eq!(last_clean_hash.input_hash, p0_tick_hash.input_hash);
        assert_eq!(last_clean_hash.rng_clock_hash, p0_tick_hash.rng_clock_hash);
        assert_eq!(last_clean_hash.animation_hash, p0_tick_hash.animation_hash);
        assert_eq!(last_clean_hash.world_hash, p0_tick_hash.world_hash);
    }
    assert_eq!(last_clean_hash, p1_confirmed_hash);
}

#[test]
fn save_game_multi_slot_cloud_conflict_resolution_and_reload_bit_exact() {
    let root_a = unique_temp_dir("cloud-device-a");
    let root_b = unique_temp_dir("cloud-device-b");
    let _ = fs::remove_dir_all(&root_a);
    let _ = fs::remove_dir_all(&root_b);

    let codec: SaveCodec<BTreeMap<String, String>> =
        SaveCodec::new(1, PayloadEncoding::Ron, ChecksumKind::Blake3);
    let mut adapter = InMemoryCloudSyncAdapter::new();

    let mut mgr_a =
        SaveSlotManager::with_device_id(&root_a, "device-alpha").expect("manager alpha");
    let mut mgr_b = SaveSlotManager::with_device_id(&root_b, "device-beta").expect("manager beta");

    // Seed multi-slot baseline on device A and upload to cloud.
    let mut base_main = BTreeMap::new();
    base_main.insert("chapter".to_owned(), "act_1".to_owned());
    base_main.insert("gold".to_owned(), "100".to_owned());
    let base_preview = SlotPreview {
        label: "Act 1 Camp".to_owned(),
        playtime_ticks: 3_600,
        saved_epoch_secs: 1_700_000_000,
        tags: BTreeMap::new(),
    };
    mgr_a
        .save_slot("slot_main", &codec, &base_main, &base_preview)
        .expect("save slot_main");

    let mut side_slot = BTreeMap::new();
    side_slot.insert("challenge".to_owned(), "arena_rank_s".to_owned());
    mgr_a
        .save_slot("slot_challenge", &codec, &side_slot, &base_preview)
        .expect("save slot_challenge");

    let up_main = mgr_a
        .sync_slot_with_adapter("slot_main", &mut adapter)
        .expect("upload slot_main");
    assert_eq!(up_main.decision, CloudSyncDecision::FastForwardLocal);
    assert!(up_main.uploaded_to_remote);

    let up_side = mgr_a
        .sync_slot_with_adapter("slot_challenge", &mut adapter)
        .expect("upload slot_challenge");
    assert_eq!(up_side.decision, CloudSyncDecision::FastForwardLocal);

    // Device B pulls both slots from cloud cleanly.
    let down_main = mgr_b
        .sync_slot_with_adapter("slot_main", &mut adapter)
        .expect("download slot_main on B");
    assert_eq!(down_main.decision, CloudSyncDecision::FastForwardRemote);
    let down_side = mgr_b
        .sync_slot_with_adapter("slot_challenge", &mut adapter)
        .expect("download slot_challenge on B");
    assert_eq!(down_side.decision, CloudSyncDecision::FastForwardRemote);

    // Diverge offline on both devices for `slot_main`.
    let mut diverged_a = base_main.clone();
    diverged_a.insert("chapter".to_owned(), "act_2_alpha".to_owned());
    diverged_a.insert("gold".to_owned(), "240".to_owned());
    let preview_a = SlotPreview {
        label: "Alpha Progress".to_owned(),
        playtime_ticks: 4_800,
        saved_epoch_secs: 1_700_001_000,
        tags: BTreeMap::new(),
    };
    mgr_a
        .save_slot("slot_main", &codec, &diverged_a, &preview_a)
        .expect("save diverged A");
    let sync_a_up = mgr_a
        .sync_slot_with_adapter("slot_main", &mut adapter)
        .expect("alpha fast-forwards cloud");
    assert_eq!(sync_a_up.decision, CloudSyncDecision::FastForwardLocal);

    let mut diverged_b = base_main;
    diverged_b.insert("chapter".to_owned(), "act_2_beta".to_owned());
    diverged_b.insert("gold".to_owned(), "510".to_owned());
    let preview_b = SlotPreview {
        label: "Beta Progress".to_owned(),
        playtime_ticks: 5_400,
        saved_epoch_secs: 1_700_002_000,
        tags: BTreeMap::new(),
    };
    mgr_b
        .save_slot("slot_main", &codec, &diverged_b, &preview_b)
        .expect("save diverged B");

    // Device B detects TrueConflict against cloud (Alpha's upload).
    let conflict_outcome = mgr_b
        .sync_slot_with_adapter("slot_main", &mut adapter)
        .expect("beta detects conflict");
    assert_eq!(conflict_outcome.decision, CloudSyncDecision::TrueConflict);
    assert!(conflict_outcome.staged_conflict.is_some());

    // Resolve via KeepBothForkNewSlot: keep local Beta on `slot_main` and fork Alpha to `slot_main_cloud_fork`.
    let resolution_report = mgr_b
        .resolve_cloud_conflict(
            "slot_main",
            ConflictResolution::KeepBothForkNewSlot {
                new_slot_name: "slot_main_cloud_fork".to_owned(),
            },
        )
        .expect("keep-both conflict resolution must succeed");
    assert_eq!(
        resolution_report.forked_slot_name.as_deref(),
        Some("slot_main_cloud_fork")
    );
    assert!(resolution_report.upload_required);
    assert!(
        mgr_b
            .list_pending_conflicts("slot_main")
            .expect("list conflicts")
            .is_empty()
    );

    // Cold reload from disk with a fresh SaveSlotManager and verify bit-exact state.
    let reloaded_mgr =
        SaveSlotManager::with_device_id(&root_b, "device-beta").expect("cold reload manager");
    let verify = reloaded_mgr.verify_all_slots().expect("verify all slots");
    assert!(verify.all_valid());
    assert_eq!(verify.total_slots, 3);

    let loaded_main = reloaded_mgr
        .load_slot("slot_main", &codec)
        .expect("reload slot_main");
    assert_eq!(loaded_main.loaded.data, diverged_b);

    let loaded_fork = reloaded_mgr
        .load_slot("slot_main_cloud_fork", &codec)
        .expect("reload forked slot");
    assert_eq!(loaded_fork.loaded.data, diverged_a);

    let loaded_side = reloaded_mgr
        .load_slot("slot_challenge", &codec)
        .expect("reload untouched side slot");
    assert_eq!(loaded_side.loaded.data, side_slot);

    let _ = fs::remove_dir_all(&root_a);
    let _ = fs::remove_dir_all(&root_b);
}

#[test]
fn steady_state_buffer_reuse_preserves_determinism_across_repeated_ticks() {
    let (anim_graph, _, _) = build_combat_anim_graph();
    let mut bp_runtime = build_combat_blueprint(&anim_graph);
    let mut world = World::new();
    let entity = world.spawn((Transform::IDENTITY,));
    let mut entities = BTreeMap::new();
    let mut state = BlueprintEntityState::default();
    state
        .tags
        .insert(GameplayTag::new("state.armed").expect("valid tag"));
    let stamina_key = BlackboardKey::<f64>::new("combat.stamina").expect("valid key");
    state
        .blackboard
        .set(&stamina_key, 50.0)
        .expect("set stamina");
    entities.insert(entity, state);

    let mut resources = Resources::new();
    resources.insert(InputRuntime::new(
        ActionMap::new(),
        InputContextStack::new(),
    ));
    let mut events = EventRegistry::new();
    events.register::<AudioCommandEvent>();
    let mut dirty = DirtySet::new();

    let mut cmd_buf = BlueprintCommandBuffer::new();
    let mut snapshot_scratch = Vec::new();

    for tick in 1..=30_u64 {
        let input = [BlueprintTriggerInput {
            entity,
            sim_tick: tick,
            event: unbound_engine::event_blueprint::BlueprintTriggerEvent::AnimEvent {
                event_id: "combat.swing_hit".to_owned(),
                phase: unbound_engine::animation::AnimNotifyPhase::Instant,
                payload: AnimEventPayload::None,
            },
        }];
        let _ =
            bp_runtime.evaluate_tick(tick, &input, &mut entities, Some(&anim_graph), &mut cmd_buf);
        let time = TimeContext {
            fixed_dt: 1.0 / 60.0,
            frame_dt: 1.0 / 60.0,
            unscaled_dt: 1.0 / 60.0,
            alpha: 0.0,
            tick,
            is_first_fixed_tick_in_frame: true,
            fixed_steps_this_frame: 1,
        };
        let mut ctx = SystemContext {
            world: &mut world,
            resources: &mut resources,
            events: &mut events,
            dirty: &mut dirty,
            time,
        };
        let _ = dispatch_blueprint_commands_to_world(
            &mut ctx,
            &mut bp_runtime,
            &mut entities,
            Some(&anim_graph),
            &mut cmd_buf,
        );

        snapshot_scratch.clear();
        bp_runtime.encode_anbp_snapshot_into(&mut snapshot_scratch);
        assert_eq!(snapshot_scratch, bp_runtime.encode_anbp_snapshot());
    }

    // Verify NetFrameInputs::encode_deterministic_into & stack-formatted ActionId equivalence.
    let mut frame_inputs = NetFrameInputs::new();
    frame_inputs.insert(
        NetPlayerHandle::new(0),
        NetBridgeInputBytes::from_slice(&[1, 42, 255]).expect("p0 bytes"),
    );
    frame_inputs.insert(
        NetPlayerHandle::new(1),
        NetBridgeInputBytes::from_slice(&[2, 7]).expect("p1 bytes"),
    );
    let mut wire_scratch = Vec::new();
    frame_inputs.encode_deterministic_into(&mut wire_scratch);
    assert_eq!(wire_scratch, frame_inputs.encode_deterministic());

    let action_snap = frame_inputs.to_action_snapshot(12);
    assert_eq!(
        action_snap.get(ActionId::from_name("net_p0_len")),
        Some(&ActionValue::Axis1D(3.0))
    );
    assert_eq!(
        action_snap.get(ActionId::from_name("net_p0_b2")),
        Some(&ActionValue::Axis1D(255.0))
    );
    assert_eq!(
        action_snap.get(ActionId::from_name("net_p1_len")),
        Some(&ActionValue::Axis1D(2.0))
    );
    assert_eq!(
        action_snap.get(ActionId::from_name("net_p1_b1")),
        Some(&ActionValue::Axis1D(7.0))
    );
}

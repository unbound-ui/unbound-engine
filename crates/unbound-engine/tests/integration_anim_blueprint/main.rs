use std::collections::BTreeMap;

use unbound_engine::animation::{
    ANIM_GRAPH_SCHEMA_VERSION, AnimEventPayload, AnimGraphAsset, AnimGraphEvalState,
    AnimGraphStateDef, AnimNotifyPhase, AnimParamDef, AnimParamKind, AnimParamLiteral,
    AnimationClip, BlackboardParamBindingDef, BlackboardParamConversion, CompareOp,
    CompiledAnimGraph, GraphTransitionDef, Joint, JointTransform, PoseNodeDef, Skeleton,
    StateEventEmitDef, StateMachineDef, TransitionConditionExpr, compile_anim_graph,
};
use unbound_engine::audio::{AudioBus, AudioCommandEvent};
use unbound_engine::bridge::AnimEventPhaseFilter;
use unbound_engine::core::{
    BlackboardKey, BlackboardValue, DirtySet, Entity, EventRegistry, GameplayTag, HashLayer, Mat4,
    PieParticipant, Resources, SystemContext, TimeContext, TimeMachineError,
    TimeMachineParticipant, Transform, Vec3, World, capture_keyframe_from_participants,
    restore_keyframe_to_participants,
};
use unbound_engine::event_blueprint::{
    BP_MAX_ACTIONS_PER_RULE, BP_MAX_CASCADE_DEPTH, BP_MAX_COMMANDS_PER_ENTITY_PER_TICK,
    BP_MAX_EXPR_DEPTH, BlueprintCommandBuffer, BlueprintEntityState, BlueprintHotReloadOutcome,
    BlueprintTriggerEvent, BlueprintTriggerInput, BpActionExpr, BpBlackboardLiteral,
    BpBlackboardWriteValue, BpConditionExpr, E_BP_DEPTH_OR_BUDGET_EXCEEDED, E_BP_DUPLICATE_RULE_ID,
    E_BP_INVALID_ACTION_TARGET, E_BP_NON_FINITE_FLOAT, E_BP_SCHEMA_VERSION,
    E_BP_STATIC_FEEDBACK_LOOP, EVENT_BLUEPRINT_SCHEMA_VERSION, EventBlueprintAsset,
    EventBlueprintError, EventBlueprintRuleDef, EventBlueprintRuntime, EventTriggerDef,
    GameplayTagChange, GameplayTagOp, MAGIC_EVENT_BP, W_BP_CASCADE_BUDGET_EXCEEDED,
    compile_event_blueprint, compute_blueprint_structure_hash,
    dispatch_blueprint_commands_to_world, parse_event_blueprint_ron,
    project_blackboard_to_anim_graph, validate_event_blueprint,
};
use unbound_engine::input::{ActionMap, InputContextStack, InputRuntime};

fn build_sample_anim_graph() -> (
    AnimGraphAsset,
    CompiledAnimGraph,
    Skeleton,
    Vec<AnimationClip>,
) {
    let skeleton = Skeleton::new(vec![Joint::new(
        "root",
        None,
        JointTransform::IDENTITY,
        Mat4::IDENTITY,
    )])
    .expect("valid skeleton");

    let idle_clip = AnimationClip::new("idle", 1.0, BTreeMap::new()).expect("valid idle clip");
    let slash_clip =
        AnimationClip::new("attack_slash", 0.5, BTreeMap::new()).expect("valid slash clip");

    let mut asset = AnimGraphAsset::new("hero_combat_graph", "humanoid.skel.ron", "final_out");
    asset.schema_version = ANIM_GRAPH_SCHEMA_VERSION;
    asset
        .clips
        .insert("idle".to_owned(), "clips/idle.gltf#0".to_owned());
    asset
        .clips
        .insert("attack_slash".to_owned(), "clips/slash.gltf#0".to_owned());
    asset.parameters.insert(
        "speed".to_owned(),
        AnimParamDef {
            kind: AnimParamKind::Float,
            default: AnimParamLiteral::Float(0.0),
        },
    );
    asset.parameters.insert(
        "exhausted".to_owned(),
        AnimParamDef {
            kind: AnimParamKind::Bool,
            default: AnimParamLiteral::Bool(false),
        },
    );
    asset.parameters.insert(
        "attack_trigger".to_owned(),
        AnimParamDef {
            kind: AnimParamKind::Trigger,
            default: AnimParamLiteral::Trigger(false),
        },
    );
    asset.parameters.insert(
        "stagger_trigger".to_owned(),
        AnimParamDef {
            kind: AnimParamKind::Trigger,
            default: AnimParamLiteral::Trigger(false),
        },
    );
    asset.blackboard_bindings.push(BlackboardParamBindingDef {
        blackboard_key: "locomotion.speed".to_owned(),
        target_param: "speed".to_owned(),
        conversion: BlackboardParamConversion::F64ToF32Clamp {
            min: 0.0,
            max: 20.0,
        },
    });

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
            transitions: vec![GraphTransitionDef {
                rule_id: "to_attack".to_owned(),
                from: Some("idle_state".to_owned()),
                to: "attack_state".to_owned(),
                priority: 100,
                crossfade_sec: 0.05,
                exit_time: None,
                interruptible: false,
                allow_self_transition: false,
                condition: TransitionConditionExpr::TriggerFired("attack_trigger".to_owned()),
            }],
        }),
    );
    asset.nodes.insert(
        "final_out".to_owned(),
        PoseNodeDef::OutputPose {
            source: "combat_sm".to_owned(),
        },
    );

    let compiled = compile_anim_graph(&asset).expect("sample anim graph must compile");
    (asset, compiled, skeleton, vec![idle_clip, slash_clip])
}

#[test]
fn ron_parser_supports_adr_0009_schema_rejects_unknown_fields_and_ignores_editor_layout_in_hash() {
    let ron_text = r#"
EventBlueprintAssetDef(
    schema_version: 1,
    blueprint_id: "hero_combat_feel_v1",
    rules: [
        EventBlueprintRuleDef(
            rule_id: "slash_hit_feedback",
            priority: 100,
            trigger: OnAnimEvent(
                event_id: "combat.swing_hit",
                phase_filter: InstantOrBegin,
            ),
            guard: And([
                HasGameplayTag("state.combat.armed"),
                BlackboardCmp(key: "combat.stamina", op: GreaterOrEqual, rhs: F64(10.0)),
            ]),
            cooldown_ticks: 3,
            actions: [
                PlayAudio(
                    cue_id: "sfx/sword_whoosh",
                    bus: Sfx,
                    spatial_from_entity: true,
                    volume_scale: 1.0,
                    pitch: 1.0,
                ),
                TriggerHaptic(low_frequency: 0.4, high_frequency: 0.8, duration_ticks: 6),
                ApplyImpulse(impulse: (0.0, 0.0, 4.5), use_entity_forward: true),
                WriteBlackboard(key: "combat.last_swing_tick", value: CurrentSimTick),
                EmitBtSignal(signal_id: "bt.attack_committed"),
            ],
        ),
        EventBlueprintRuleDef(
            rule_id: "stamina_exhausted_anim",
            priority: 50,
            trigger: OnBlackboardChanged(key: "combat.stamina"),
            guard: BlackboardCmp(key: "combat.stamina", op: LessOrEqual, rhs: F64(0.0)),
            cooldown_ticks: 0,
            actions: [
                SetAnimParam(param: "exhausted", value: Bool(true)),
                FireAnimTrigger(param: "stagger_trigger"),
                ModifyGameplayTag(op: Add, tag: "state.exhausted"),
            ],
        ),
    ],
)
"#;

    let mut parsed = parse_event_blueprint_ron(ron_text).expect("ADR-0009 RON must parse");
    assert_eq!(parsed.schema_version, EVENT_BLUEPRINT_SCHEMA_VERSION);
    assert_eq!(parsed.blueprint_id, "hero_combat_feel_v1");
    assert_eq!(parsed.rules.len(), 2);

    let (_, anim_graph, _, _) = build_sample_anim_graph();
    let compiled_a =
        compile_event_blueprint(&parsed, Some(&anim_graph)).expect("blueprint must compile");

    let mut layout = BTreeMap::new();
    layout.insert("slash_hit_feedback".to_owned(), [120.0, 45.0]);
    parsed.editor_layout = Some(layout);
    let hash_with_layout = compute_blueprint_structure_hash(&parsed);
    assert_eq!(
        compiled_a.structure_hash(),
        hash_with_layout,
        "editor_layout must never affect structure_hash"
    );

    let unknown_field_ron = r#"
EventBlueprintAssetDef(
    schema_version: 1,
    blueprint_id: "bad_bp",
    unexpected_extra_field: 42,
    rules: [],
)
"#;
    let err =
        parse_event_blueprint_ron(unknown_field_ron).expect_err("unknown fields must be rejected");
    assert!(matches!(err, EventBlueprintError::ParseError { .. }));
}

#[test]
fn static_validator_emits_required_diagnostic_codes_deterministically() {
    let (_, anim_graph, _, _) = build_sample_anim_graph();

    // 1. Schema version mismatch + duplicate rule_id + undefined anim param + non-finite float
    let mut bad = EventBlueprintAsset::new("bad_bp");
    bad.schema_version = 99;
    bad.add_rule(EventBlueprintRuleDef {
        rule_id: "dup_rule".to_owned(),
        priority: 10,
        trigger: EventTriggerDef::OnAnimStateEnter {
            machine_id: "missing_sm".to_owned(),
            state_id: "idle_state".to_owned(),
        },
        guard: BpConditionExpr::AnimParamCmp {
            param: "nonexistent_param".to_owned(),
            op: CompareOp::Equal,
            rhs: AnimParamLiteral::Float(f32::NAN),
        },
        cooldown_ticks: 0,
        actions: vec![BpActionExpr::FireAnimTrigger {
            param: "speed".to_owned(), // Float, not Trigger
        }],
    });
    bad.add_rule(EventBlueprintRuleDef {
        rule_id: "dup_rule".to_owned(),
        priority: 5,
        trigger: EventTriggerDef::OnBlackboardChanged {
            key: "loop.key".to_owned(),
        },
        guard: BpConditionExpr::Always,
        cooldown_ticks: 0,
        actions: vec![BpActionExpr::WriteBlackboard {
            key: "loop.key".to_owned(),
            value: BpBlackboardWriteValue::CurrentSimTick,
        }],
    });

    let report = validate_event_blueprint(&bad, Some(&anim_graph));
    assert!(report.has_errors());
    assert!(report.has_code(E_BP_SCHEMA_VERSION));
    assert!(report.has_code(E_BP_DUPLICATE_RULE_ID));
    assert!(report.has_code(E_BP_INVALID_ACTION_TARGET));
    assert!(report.has_code(E_BP_NON_FINITE_FLOAT));
    assert!(report.has_code(E_BP_STATIC_FEEDBACK_LOOP));

    // 2. AST depth > 16 and actions > 32
    let mut deep_expr = BpConditionExpr::Always;
    for _ in 0..BP_MAX_EXPR_DEPTH {
        deep_expr = BpConditionExpr::Not(Box::new(deep_expr));
    }
    assert_eq!(deep_expr.depth(), BP_MAX_EXPR_DEPTH + 1);

    let too_many_actions = vec![
        BpActionExpr::RecordTelemetry {
            tag: "ping".to_owned(),
        };
        BP_MAX_ACTIONS_PER_RULE + 1
    ];
    let budget_bp = EventBlueprintAsset::new("budget_bp").with_rule(EventBlueprintRuleDef {
        rule_id: "over_budget".to_owned(),
        priority: 1,
        trigger: EventTriggerDef::OnBtSignal {
            signal_id: "sig".to_owned(),
        },
        guard: deep_expr,
        cooldown_ticks: 1,
        actions: too_many_actions,
    });
    let budget_report = validate_event_blueprint(&budget_bp, None);
    assert!(budget_report.has_code(E_BP_DEPTH_OR_BUDGET_EXCEEDED));
    assert!(budget_report.error_count() >= 2);

    // 3. Multi-rule zero-cooldown cycle A -> B -> A
    let cycle_bp = EventBlueprintAsset::new("cycle_bp")
        .with_rule(EventBlueprintRuleDef {
            rule_id: "r_a".to_owned(),
            priority: 10,
            trigger: EventTriggerDef::OnBtSignal {
                signal_id: "sig_a".to_owned(),
            },
            guard: BpConditionExpr::Always,
            cooldown_ticks: 0,
            actions: vec![BpActionExpr::EmitBtSignal {
                signal_id: "sig_b".to_owned(),
            }],
        })
        .with_rule(EventBlueprintRuleDef {
            rule_id: "r_b".to_owned(),
            priority: 10,
            trigger: EventTriggerDef::OnBtSignal {
                signal_id: "sig_b".to_owned(),
            },
            guard: BpConditionExpr::Always,
            cooldown_ticks: 0,
            actions: vec![BpActionExpr::EmitBtSignal {
                signal_id: "sig_a".to_owned(),
            }],
        });
    let cycle_report = validate_event_blueprint(&cycle_bp, None);
    assert!(cycle_report.has_code(E_BP_STATIC_FEEDBACK_LOOP));
}

#[test]
fn four_phase_pipeline_bridges_blackboard_animgraph_eventblueprint_audio_haptics_tags_and_bt() {
    let (graph_asset, anim_graph, skeleton, clips) = build_sample_anim_graph();

    let bp_asset = EventBlueprintAsset::new("combat_bridge_bp").with_rule(EventBlueprintRuleDef {
        rule_id: "slash_hit_feedback".to_owned(),
        priority: 100,
        trigger: EventTriggerDef::OnAnimEvent {
            event_id: "combat.swing_hit".to_owned(),
            phase_filter: AnimEventPhaseFilter::InstantOrBegin,
        },
        guard: BpConditionExpr::And(vec![
            BpConditionExpr::HasGameplayTag("state.combat.armed".to_owned()),
            BpConditionExpr::PayloadTagEquals("melee".to_owned()),
            BpConditionExpr::BlackboardCmp {
                key: "combat.stamina".to_owned(),
                op: CompareOp::GreaterOrEqual,
                rhs: BpBlackboardLiteral::F64(10.0),
            },
        ]),
        cooldown_ticks: 3,
        actions: vec![
            BpActionExpr::PlayAudio {
                cue_id: "sfx/sword_whoosh".to_owned(),
                bus: AudioBus::WorldSfx,
                spatial_from_entity: true,
                volume_scale: 0.9,
                pitch: 1.05,
            },
            BpActionExpr::TriggerHaptic {
                low_frequency: 0.4,
                high_frequency: 0.8,
                duration_ticks: 6,
            },
            BpActionExpr::RecordTelemetry {
                tag: "slash_hit".to_owned(),
            },
            BpActionExpr::WriteBlackboard {
                key: "combat.last_swing_tick".to_owned(),
                value: BpBlackboardWriteValue::CurrentSimTick,
            },
            BpActionExpr::ModifyGameplayTag {
                op: GameplayTagOp::Add,
                tag: "state.combat.recovering".to_owned(),
            },
            BpActionExpr::EmitBtSignal {
                signal_id: "bt.attack_committed".to_owned(),
            },
        ],
    });

    let compiled_bp =
        compile_event_blueprint(&bp_asset, Some(&anim_graph)).expect("blueprint compiles");
    let mut runtime = EventBlueprintRuntime::new(compiled_bp);

    let mut world = World::new();
    let hero = world.spawn((Transform::from_translation(Vec3::new(3.0, 1.0, -2.0)),));
    let mut resources = Resources::new();
    resources.insert(InputRuntime::new(
        ActionMap::new(),
        InputContextStack::new(),
    ));
    let mut events = EventRegistry::new();

    let mut entities = BTreeMap::new();
    let mut hero_state = BlueprintEntityState {
        anim_state: Some(AnimGraphEvalState::new(&anim_graph)),
        ..BlueprintEntityState::default()
    };
    let speed_key = BlackboardKey::<f64>::new("locomotion.speed").unwrap();
    let stamina_key = BlackboardKey::<f64>::new("combat.stamina").unwrap();
    hero_state.blackboard.set(&speed_key, 4.5).unwrap();
    hero_state.blackboard.set(&stamina_key, 25.0).unwrap();
    hero_state
        .tags
        .insert(GameplayTag::new("state.combat.armed").unwrap());
    hero_state
        .anim_state
        .as_mut()
        .unwrap()
        .fire_trigger(&anim_graph, "attack_trigger");
    entities.insert(hero, hero_state);

    // Phase 1: Blackboard -> AnimGraph projection
    let projected = {
        let hero_entry = entities.get_mut(&hero).unwrap();
        project_blackboard_to_anim_graph(
            &hero_entry.blackboard,
            &graph_asset.blackboard_bindings,
            &anim_graph,
            hero_entry.anim_state.as_mut().unwrap(),
        )
    };
    assert_eq!(projected, 1);
    assert_eq!(
        entities[&hero]
            .anim_state
            .as_ref()
            .unwrap()
            .param(&anim_graph, "speed"),
        Some(AnimParamLiteral::Float(4.5))
    );

    // Phase 2: AnimGraph fixed-step evaluation
    let step_out = entities
        .get_mut(&hero)
        .unwrap()
        .anim_state
        .as_mut()
        .unwrap()
        .step_and_evaluate(&anim_graph, &skeleton, &clips, 1.0 / 60.0);
    assert_eq!(step_out.total_transitions_this_tick, 1);
    assert_eq!(step_out.emitted_events.len(), 1);

    // Phase 3: EventBlueprint bounded evaluation
    let inputs = BlueprintTriggerInput::from_emitted_graph_events(
        hero,
        10,
        &anim_graph,
        &step_out.emitted_events,
    );
    let mut cmd_buf = BlueprintCommandBuffer::new();
    let tick_report =
        runtime.evaluate_tick(10, &inputs, &mut entities, Some(&anim_graph), &mut cmd_buf);
    assert_eq!(tick_report.rules_fired, 1);
    assert_eq!(tick_report.commands_emitted, 6);

    // Phase 4: Deterministic dispatch to World / Audio / Input / Blackboard / Tags / BT
    let mut dirty = DirtySet::new();
    let mut ctx = SystemContext {
        world: &mut world,
        resources: &mut resources,
        events: &mut events,
        dirty: &mut dirty,
        time: TimeContext {
            fixed_dt: 1.0 / 60.0,
            frame_dt: 1.0 / 60.0,
            unscaled_dt: 1.0 / 60.0,
            alpha: 0.0,
            tick: 10,
            is_first_fixed_tick_in_frame: true,
            fixed_steps_this_frame: 1,
        },
    };
    let dispatch = dispatch_blueprint_commands_to_world(
        &mut ctx,
        &mut runtime,
        &mut entities,
        Some(&anim_graph),
        &mut cmd_buf,
    );
    assert_eq!(dispatch.audio_commands_emitted, 1);
    assert_eq!(dispatch.haptics_submitted, 1);
    assert_eq!(dispatch.telemetry_records, 1);
    assert_eq!(dispatch.blackboard_writes, 1);
    assert_eq!(dispatch.gameplay_tags_modified, 1);
    assert_eq!(dispatch.bt_signals_emitted, 1);

    let audio_events: Vec<AudioCommandEvent> = events
        .read::<AudioCommandEvent>()
        .into_iter()
        .cloned()
        .collect();
    assert_eq!(audio_events.len(), 1);
    assert_eq!(audio_events[0].sim_tick, 10);
    assert_eq!(runtime.telemetry_count("slash_hit"), 1);
    assert_eq!(
        entities[&hero].blackboard.get_raw("combat.last_swing_tick"),
        Some(&BlackboardValue::U64(10))
    );
    assert!(
        entities[&hero]
            .tags
            .contains(&GameplayTag::new("state.combat.recovering").unwrap())
    );
    assert_eq!(
        runtime.take_bt_signals(hero),
        vec!["bt.attack_committed".to_owned()]
    );

    // Cooldown check: tick 11 and 12 are within cooldown_ticks=3, tick 13 fires again.
    let repeat_in = vec![BlueprintTriggerInput {
        entity: hero,
        sim_tick: 11,
        event: BlueprintTriggerEvent::AnimEvent {
            event_id: "combat.swing_hit".to_owned(),
            phase: AnimNotifyPhase::Instant,
            payload: AnimEventPayload::tag("melee"),
        },
    }];
    let rep_cd = runtime.evaluate_tick(
        11,
        &repeat_in,
        &mut entities,
        Some(&anim_graph),
        &mut cmd_buf,
    );
    assert_eq!(rep_cd.rules_fired, 0);

    let after_cd_in = vec![BlueprintTriggerInput {
        entity: hero,
        sim_tick: 13,
        event: BlueprintTriggerEvent::AnimEvent {
            event_id: "combat.swing_hit".to_owned(),
            phase: AnimNotifyPhase::Instant,
            payload: AnimEventPayload::tag("melee"),
        },
    }];
    let rep_ok = runtime.evaluate_tick(
        13,
        &after_cd_in,
        &mut entities,
        Some(&anim_graph),
        &mut cmd_buf,
    );
    assert_eq!(rep_ok.rules_fired, 1);
}

#[test]
fn bounded_cascade_and_command_budget_truncate_deterministically() {
    // Cascade chain: sig_0 -> sig_1 -> sig_2 -> sig_3 -> sig_4 -> sig_5 (6 hops, capped at 4)
    let mut bp = EventBlueprintAsset::new("cascade_cap_bp");
    for hop in 0..6 {
        bp.add_rule(EventBlueprintRuleDef {
            rule_id: format!("hop_{hop}"),
            priority: 10,
            trigger: EventTriggerDef::OnBtSignal {
                signal_id: format!("sig_{hop}"),
            },
            guard: BpConditionExpr::Always,
            cooldown_ticks: 0,
            actions: vec![
                BpActionExpr::RecordTelemetry {
                    tag: format!("hop_{hop}"),
                },
                BpActionExpr::EmitBtSignal {
                    signal_id: format!("sig_{}", hop + 1),
                },
            ],
        });
    }

    let compiled = compile_event_blueprint(&bp, None).expect("acyclic chain compiles");
    let mut runtime = EventBlueprintRuntime::new(compiled);
    let mut world = World::new();
    let entity = world.spawn((Transform::IDENTITY,));
    let mut entities = BTreeMap::new();
    entities.insert(entity, BlueprintEntityState::default());

    let inputs = vec![BlueprintTriggerInput {
        entity,
        sim_tick: 1,
        event: BlueprintTriggerEvent::BtSignal {
            signal_id: "sig_0".to_owned(),
        },
    }];
    let mut cmd_buf = BlueprintCommandBuffer::new();
    let report = runtime.evaluate_tick(1, &inputs, &mut entities, None, &mut cmd_buf);
    assert_eq!(report.cascade_rounds_used, BP_MAX_CASCADE_DEPTH);
    assert!(report.cascade_truncated);
    assert_eq!(runtime.truncated_cascade_count(), 1);
    assert!(
        runtime
            .runtime_diagnostics()
            .iter()
            .any(|d| d.code == W_BP_CASCADE_BUDGET_EXCEEDED)
    );

    // Command budget cap: 3 rules x 30 actions = 90 actions, must truncate at 64 commands.
    let mut flood_bp = EventBlueprintAsset::new("flood_bp");
    for i in 0..3 {
        flood_bp.add_rule(EventBlueprintRuleDef {
            rule_id: format!("burst_{i}"),
            priority: 100 - i,
            trigger: EventTriggerDef::OnBtSignal {
                signal_id: "burst".to_owned(),
            },
            guard: BpConditionExpr::Always,
            cooldown_ticks: 0,
            actions: vec![
                BpActionExpr::RecordTelemetry {
                    tag: format!("burst_{i}"),
                };
                30
            ],
        });
    }
    let compiled_flood = compile_event_blueprint(&flood_bp, None).expect("flood bp compiles");
    let mut flood_rt = EventBlueprintRuntime::new(compiled_flood);
    let mut flood_buf = BlueprintCommandBuffer::new();
    let flood_in = vec![BlueprintTriggerInput {
        entity,
        sim_tick: 2,
        event: BlueprintTriggerEvent::BtSignal {
            signal_id: "burst".to_owned(),
        },
    }];
    let flood_report = flood_rt.evaluate_tick(2, &flood_in, &mut entities, None, &mut flood_buf);
    assert!(flood_report.command_budget_truncated);
    assert_eq!(flood_buf.len(), BP_MAX_COMMANDS_PER_ENTITY_PER_TICK);
}

#[test]
fn anbp_snapshot_timemachine_replay_is_bit_identical_and_rejects_mismatched_topology() {
    let bp_v1 = EventBlueprintAsset::new("replay_bp").with_rule(EventBlueprintRuleDef {
        rule_id: "tick_pulse".to_owned(),
        priority: 10,
        trigger: EventTriggerDef::OnBtSignal {
            signal_id: "pulse".to_owned(),
        },
        guard: BpConditionExpr::Always,
        cooldown_ticks: 2,
        actions: vec![
            BpActionExpr::RecordTelemetry {
                tag: "pulse_hit".to_owned(),
            },
            BpActionExpr::EmitBtSignal {
                signal_id: "pulse_ack".to_owned(),
            },
        ],
    });
    let compiled_v1 = compile_event_blueprint(&bp_v1, None).expect("v1 compiles");

    let mut world = World::new();
    let entity = world.spawn((Transform::IDENTITY,));

    let step_tick = |rt: &mut EventBlueprintRuntime, tick: u64| {
        let mut entities = BTreeMap::new();
        entities.insert(entity, BlueprintEntityState::default());
        let mut cmd_buf = BlueprintCommandBuffer::new();
        let inputs = vec![BlueprintTriggerInput {
            entity,
            sim_tick: tick,
            event: BlueprintTriggerEvent::BtSignal {
                signal_id: "pulse".to_owned(),
            },
        }];
        rt.evaluate_tick(tick, &inputs, &mut entities, None, &mut cmd_buf);
        let mut tmp_world = World::new();
        let mut resources = Resources::new();
        let mut events = EventRegistry::new();
        let mut dirty = DirtySet::new();
        let mut ctx = SystemContext {
            world: &mut tmp_world,
            resources: &mut resources,
            events: &mut events,
            dirty: &mut dirty,
            time: TimeContext {
                fixed_dt: 1.0 / 60.0,
                frame_dt: 1.0 / 60.0,
                unscaled_dt: 1.0 / 60.0,
                alpha: 0.0,
                tick,
                is_first_fixed_tick_in_frame: true,
                fixed_steps_this_frame: 1,
            },
        };
        dispatch_blueprint_commands_to_world(&mut ctx, rt, &mut entities, None, &mut cmd_buf);
    };

    // Full run 0..=12 with keyframe captured at tick 5
    let mut rt = EventBlueprintRuntime::new(compiled_v1.clone());
    assert_eq!(rt.hash_layer(), HashLayer::Ecs);

    let mut keyframe_5 = None;
    for tick in 0..=12 {
        step_tick(&mut rt, tick);
        if tick == 5 {
            let blob = rt.encode_anbp_snapshot();
            assert_eq!(&blob[0..4], &MAGIC_EVENT_BP);
            let mut participants: [&mut dyn TimeMachineParticipant; 1] = [&mut rt];
            keyframe_5 = Some(
                capture_keyframe_from_participants(5, &mut participants)
                    .expect("capture keyframe 5"),
            );
        }
    }
    let full_hash_12 = rt.state_hash_blake3();
    let full_telemetry_12 = rt.telemetry_count("pulse_hit");

    // Seek back to tick 5 and replay 6..=12
    let kf = keyframe_5.expect("keyframe 5 present");
    {
        let mut participants: [&mut dyn TimeMachineParticipant; 1] = [&mut rt];
        restore_keyframe_to_participants(&kf, &mut participants).expect("restore keyframe 5");
    }
    for tick in 6..=12 {
        step_tick(&mut rt, tick);
    }
    assert_eq!(rt.state_hash_blake3(), full_hash_12);
    assert_eq!(rt.telemetry_count("pulse_hit"), full_telemetry_12);

    // PIE capture/restore leaves zero residual state
    rt.capture_pie_snapshot();
    step_tick(&mut rt, 13);
    step_tick(&mut rt, 14);
    assert_ne!(rt.state_hash_blake3(), full_hash_12);
    rt.restore_pie_snapshot();
    assert_eq!(rt.state_hash_blake3(), full_hash_12);

    // Topology mismatch must be rejected on ANBP decode
    let bp_v2 = EventBlueprintAsset::new("replay_bp").with_rule(EventBlueprintRuleDef {
        rule_id: "tick_pulse_v2".to_owned(),
        priority: 20,
        trigger: EventTriggerDef::OnBtSignal {
            signal_id: "pulse".to_owned(),
        },
        guard: BpConditionExpr::Always,
        cooldown_ticks: 4,
        actions: vec![BpActionExpr::RecordTelemetry {
            tag: "pulse_hit_v2".to_owned(),
        }],
    });
    let compiled_v2 = compile_event_blueprint(&bp_v2, None).expect("v2 compiles");
    let mut rt_v2 = EventBlueprintRuntime::new(compiled_v2);
    let old_blob = rt.encode_anbp_snapshot();
    let err = rt_v2
        .decode_anbp_snapshot(&old_blob)
        .expect_err("mismatched topology ANBP blob must fail");
    assert!(matches!(
        err,
        TimeMachineError::ParticipantDecodeFailed { .. }
    ));
}

#[test]
fn hot_reload_freezes_while_replay_locked_and_commits_cleanly_on_unlock() {
    let bp_v1 = EventBlueprintAsset::new("hr_bp")
        .with_rule(EventBlueprintRuleDef {
            rule_id: "keep_rule".to_owned(),
            priority: 10,
            trigger: EventTriggerDef::OnBtSignal {
                signal_id: "a".to_owned(),
            },
            guard: BpConditionExpr::Always,
            cooldown_ticks: 5,
            actions: vec![BpActionExpr::RecordTelemetry {
                tag: "a".to_owned(),
            }],
        })
        .with_rule(EventBlueprintRuleDef {
            rule_id: "drop_rule".to_owned(),
            priority: 5,
            trigger: EventTriggerDef::OnBtSignal {
                signal_id: "b".to_owned(),
            },
            guard: BpConditionExpr::Always,
            cooldown_ticks: 5,
            actions: vec![BpActionExpr::RecordTelemetry {
                tag: "b".to_owned(),
            }],
        });

    let mut rt = EventBlueprintRuntime::new(compile_event_blueprint(&bp_v1, None).unwrap());
    let mut world = World::new();
    let entity = world.spawn((Transform::IDENTITY,));
    let mut entities = BTreeMap::new();
    entities.insert(entity, BlueprintEntityState::default());
    let mut cmd_buf = BlueprintCommandBuffer::new();
    let inputs = vec![
        BlueprintTriggerInput {
            entity,
            sim_tick: 1,
            event: BlueprintTriggerEvent::BtSignal {
                signal_id: "a".to_owned(),
            },
        },
        BlueprintTriggerInput {
            entity,
            sim_tick: 1,
            event: BlueprintTriggerEvent::BtSignal {
                signal_id: "b".to_owned(),
            },
        },
    ];
    rt.evaluate_tick(1, &inputs, &mut entities, None, &mut cmd_buf);
    let v1_hash = rt.structure_hash();

    // Lock during .replay / TimeMachine
    rt.set_replay_or_time_machine_lock(true);
    assert!(rt.is_hot_reload_locked());

    // Invalid candidate is rejected even while locked
    let mut invalid_bp = EventBlueprintAsset::new("hr_bp");
    invalid_bp.schema_version = 42;
    assert!(matches!(
        rt.stage_hot_reload(invalid_bp, None),
        BlueprintHotReloadOutcome::Rejected(_)
    ));
    assert_eq!(rt.hot_reload_rejected_count(), 1);
    assert_eq!(rt.structure_hash(), v1_hash);

    // Valid candidate is deferred while locked (zero mutation to active blueprint)
    let bp_v2 = EventBlueprintAsset::new("hr_bp").with_rule(EventBlueprintRuleDef {
        rule_id: "keep_rule".to_owned(),
        priority: 20,
        trigger: EventTriggerDef::OnBtSignal {
            signal_id: "a".to_owned(),
        },
        guard: BpConditionExpr::Always,
        cooldown_ticks: 5,
        actions: vec![BpActionExpr::RecordTelemetry {
            tag: "a_v2".to_owned(),
        }],
    });
    assert_eq!(
        rt.stage_hot_reload(bp_v2, None),
        BlueprintHotReloadOutcome::DeferredWhileLocked
    );
    assert!(rt.has_pending_hot_reload());
    assert_eq!(rt.hot_reload_deferred_count(), 1);
    assert_eq!(rt.structure_hash(), v1_hash);

    // Unlock and flush at frame boundary safepoint
    rt.set_replay_or_time_machine_lock(false);
    let outcome = rt
        .flush_deferred_hot_reload(None)
        .expect("deferred reload must flush");
    assert_eq!(
        outcome,
        BlueprintHotReloadOutcome::Applied {
            preserved_cooldowns: 1,
            dropped_cooldowns: 1,
        }
    );
    assert!(!rt.has_pending_hot_reload());
    assert_eq!(rt.hot_reload_commit_count(), 1);
    assert_ne!(rt.structure_hash(), v1_hash);
}

#[test]
fn command_buffer_sorts_deterministically_across_entities_and_tag_change_cascades() {
    let bp = EventBlueprintAsset::new("order_and_tag_bp")
        .with_rule(EventBlueprintRuleDef {
            rule_id: "r_low".to_owned(),
            priority: 10,
            trigger: EventTriggerDef::OnBtSignal {
                signal_id: "go".to_owned(),
            },
            guard: BpConditionExpr::Always,
            cooldown_ticks: 0,
            actions: vec![BpActionExpr::ModifyGameplayTag {
                op: GameplayTagOp::Add,
                tag: "state.tagged".to_owned(),
            }],
        })
        .with_rule(EventBlueprintRuleDef {
            rule_id: "r_high".to_owned(),
            priority: 100,
            trigger: EventTriggerDef::OnBtSignal {
                signal_id: "go".to_owned(),
            },
            guard: BpConditionExpr::Always,
            cooldown_ticks: 0,
            actions: vec![BpActionExpr::RecordTelemetry {
                tag: "high_first".to_owned(),
            }],
        })
        .with_rule(EventBlueprintRuleDef {
            rule_id: "r_on_tag_added".to_owned(),
            priority: 50,
            trigger: EventTriggerDef::OnGameplayTagChanged {
                tag: "state.tagged".to_owned(),
                change: GameplayTagChange::Added,
            },
            guard: BpConditionExpr::HasGameplayTag("state.tagged".to_owned()),
            cooldown_ticks: 0,
            actions: vec![BpActionExpr::RecordTelemetry {
                tag: "tag_cascade_hit".to_owned(),
            }],
        });

    let compiled = compile_event_blueprint(&bp, None).expect("bp compiles");
    let mut world = World::new();
    let e1 = world.spawn((Transform::IDENTITY,));
    let e2 = world.spawn((Transform::IDENTITY,));

    let run_with_order = |order: [Entity; 2]| {
        let mut rt = EventBlueprintRuntime::new(compiled.clone());
        let mut entities = BTreeMap::new();
        entities.insert(e1, BlueprintEntityState::default());
        entities.insert(e2, BlueprintEntityState::default());
        let inputs: Vec<BlueprintTriggerInput> = order
            .into_iter()
            .map(|entity| BlueprintTriggerInput {
                entity,
                sim_tick: 7,
                event: BlueprintTriggerEvent::BtSignal {
                    signal_id: "go".to_owned(),
                },
            })
            .collect();
        let mut buf = BlueprintCommandBuffer::new();
        rt.evaluate_tick(7, &inputs, &mut entities, None, &mut buf);
        (buf.drain_sorted(), rt.state_hash_blake3())
    };

    let (cmds_a, hash_a) = run_with_order([e1, e2]);
    let (cmds_b, hash_b) = run_with_order([e2, e1]);
    assert_eq!(cmds_a, cmds_b);
    assert_eq!(hash_a, hash_b);
    assert_eq!(cmds_a.len(), 6);
    assert_eq!(cmds_a[0].entity, e1);
    assert_eq!(cmds_a[0].rule_id, "r_high");
    assert_eq!(cmds_a[1].rule_id, "r_low");
    assert_eq!(cmds_a[2].rule_id, "r_on_tag_added");
    assert_eq!(cmds_a[2].cascade_depth, 1);
}

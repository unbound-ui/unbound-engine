use std::collections::BTreeMap;

use serde_json::json;
use unbound_engine_core::EngineApp;
use unbound_engine_inspector::{
    AnimGraphDocument, AnimGraphInspectParams, AnimGraphSetParamParams, AnimGraphStateDoc,
    AnimGraphValidateParams, AnimParamDoc, AnimParamKindDoc, AnimParamValueDoc,
    CTL_METHOD_ANIM_GRAPH_INSPECT, CTL_METHOD_ANIM_GRAPH_SET_PARAM, CTL_METHOD_ANIM_GRAPH_VALIDATE,
    CTL_METHOD_EVENT_BP_TRACE_TICK, CtlCommand, CtlCommandResult, CtlErrorCode, CtlRequest,
    E_AG_POSE_DAG_CYCLE, E_BP_STATIC_FEEDBACK_LOOP, EventBpTraceTickParams, GraphAssetKind,
    GraphTransitionDoc, HeadlessInspector, LIVE_CTL_SUPPORTED_METHODS, LiveAnimGraphState,
    LiveAnimMachineState, LiveCtlConfig, LiveCtlDispatcher, LiveEventBpTraceEntry, PoseNodeDoc,
    StateMachineDoc, TransitionConditionDoc, W_AG_UNREACHABLE_STATE,
};

fn build_sample_anim_graph_doc() -> AnimGraphDocument {
    let mut doc = AnimGraphDocument::new("hero_loco_v1", "skeletons/hero.skel.ron", "out");
    doc.clips
        .insert("idle".to_owned(), "clips/idle.gltf#0".to_owned());
    doc.clips
        .insert("attack".to_owned(), "clips/attack.gltf#0".to_owned());
    doc.parameters.insert(
        "speed".to_owned(),
        AnimParamDoc {
            kind: AnimParamKindDoc::Float,
            default: AnimParamValueDoc::Float(0.0),
        },
    );
    doc.parameters.insert(
        "attack_trigger".to_owned(),
        AnimParamDoc {
            kind: AnimParamKindDoc::Trigger,
            default: AnimParamValueDoc::Trigger(false),
        },
    );
    doc.nodes.insert(
        "idle_clip".to_owned(),
        PoseNodeDoc::ClipPlayer {
            clip_key: "idle".to_owned(),
            looping: true,
            speed: 1.0,
        },
    );
    doc.nodes.insert(
        "attack_clip".to_owned(),
        PoseNodeDoc::ClipPlayer {
            clip_key: "attack".to_owned(),
            looping: false,
            speed: 1.0,
        },
    );

    let mut states = BTreeMap::new();
    states.insert(
        "idle".to_owned(),
        AnimGraphStateDoc {
            pose_node: "idle_clip".to_owned(),
            looping: true,
            speed: 1.0,
            enter_events: Vec::new(),
            exit_events: Vec::new(),
        },
    );
    states.insert(
        "attack".to_owned(),
        AnimGraphStateDoc {
            pose_node: "attack_clip".to_owned(),
            looping: false,
            speed: 1.0,
            enter_events: Vec::new(),
            exit_events: Vec::new(),
        },
    );
    doc.nodes.insert(
        "loco_sm".to_owned(),
        PoseNodeDoc::StateMachine(StateMachineDoc {
            entry_state: "idle".to_owned(),
            min_transition_interval_sec: 0.05,
            states,
            transitions: vec![GraphTransitionDoc {
                rule_id: "to_attack".to_owned(),
                from: Some("idle".to_owned()),
                to: "attack".to_owned(),
                priority: 100,
                crossfade_sec: 0.08,
                exit_time: None,
                interruptible: false,
                allow_self_transition: false,
                condition: TransitionConditionDoc::TriggerFired("attack_trigger".to_owned()),
            }],
        }),
    );
    doc.nodes.insert(
        "out".to_owned(),
        PoseNodeDoc::OutputPose {
            source: "loco_sm".to_owned(),
        },
    );
    doc
}

#[test]
fn live_ctl_supports_all_four_anim_graph_and_event_bp_methods() {
    assert!(LIVE_CTL_SUPPORTED_METHODS.contains(&CTL_METHOD_ANIM_GRAPH_INSPECT));
    assert!(LIVE_CTL_SUPPORTED_METHODS.contains(&CTL_METHOD_ANIM_GRAPH_SET_PARAM));
    assert!(LIVE_CTL_SUPPORTED_METHODS.contains(&CTL_METHOD_ANIM_GRAPH_VALIDATE));
    assert!(LIVE_CTL_SUPPORTED_METHODS.contains(&CTL_METHOD_EVENT_BP_TRACE_TICK));

    let mut app = EngineApp::new();
    let mut dispatcher = LiveCtlDispatcher::new(HeadlessInspector::new());

    let mut params = BTreeMap::new();
    params.insert("speed".to_owned(), AnimParamValueDoc::Float(2.5));
    params.insert(
        "attack_trigger".to_owned(),
        AnimParamValueDoc::Trigger(false),
    );

    let recent_events: Vec<String> = (0..24).map(|i| format!("evt_{i:02}")).collect();
    dispatcher.register_anim_graph_state(LiveAnimGraphState {
        entity_bits: 1001,
        graph_id: "hero_loco_v1".to_owned(),
        structure_hash: "abcd1234".to_owned(),
        params,
        machines: vec![LiveAnimMachineState {
            machine_id: "loco_sm".to_owned(),
            active_state_id: "idle".to_owned(),
            state_time_sec: 0.4,
            crossfade_target: None,
            crossfade_weight: 0.0,
            transition_count: 1,
        }],
        active_notifies: vec!["combat.iframe".to_owned()],
        recent_events,
    });

    // 1. anim_graph.inspect caps recent_events to 16
    let inspect_res = dispatcher
        .dispatch_command(
            &mut app,
            CtlCommand::AnimGraphInspect(AnimGraphInspectParams { entity_bits: 1001 }),
        )
        .expect("anim_graph.inspect should succeed");
    let CtlCommandResult::AnimGraphInspect(reply) = inspect_res else {
        panic!("expected AnimGraphInspect reply");
    };
    assert_eq!(reply.graph_id, "hero_loco_v1");
    assert_eq!(reply.recent_events.len(), 16);
    assert_eq!(
        reply.recent_events.first().map(String::as_str),
        Some("evt_08")
    );
    assert_eq!(
        reply.recent_events.last().map(String::as_str),
        Some("evt_23")
    );

    // 2. anim_graph.set_param updates value & respects read-only MutationDisabled gate
    let set_res = dispatcher
        .dispatch_command(
            &mut app,
            CtlCommand::AnimGraphSetParam(AnimGraphSetParamParams {
                entity_bits: 1001,
                param_name: "speed".to_owned(),
                value: AnimParamValueDoc::Float(5.5),
            }),
        )
        .expect("anim_graph.set_param should succeed");
    let CtlCommandResult::AnimGraphSetParam(set_reply) = set_res else {
        panic!("expected AnimGraphSetParam reply");
    };
    assert_eq!(
        set_reply.previous_value,
        Some(AnimParamValueDoc::Float(2.5))
    );
    assert_eq!(set_reply.current_value, AnimParamValueDoc::Float(5.5));

    dispatcher.set_config(LiveCtlConfig {
        allow_world_mutations: false,
        ..LiveCtlConfig::default()
    });
    let blocked = dispatcher
        .dispatch_command(
            &mut app,
            CtlCommand::AnimGraphSetParam(AnimGraphSetParamParams {
                entity_bits: 1001,
                param_name: "speed".to_owned(),
                value: AnimParamValueDoc::Float(1.0),
            }),
        )
        .expect_err("read-only mode must block anim_graph.set_param");
    assert_eq!(blocked.kind, CtlErrorCode::MutationDisabled);

    // 3. anim_graph.validate works for both valid/invalid AnimGraph and EventBlueprint RON
    let valid_doc = build_sample_anim_graph_doc();
    let valid_ron = valid_doc.to_canonical_ron().expect("serialize valid doc");
    let val_ok = dispatcher
        .dispatch_command(
            &mut app,
            CtlCommand::AnimGraphValidate(AnimGraphValidateParams {
                ron_source: valid_ron,
                asset_kind: Some(GraphAssetKind::AnimGraph),
            }),
        )
        .expect("validate should succeed");
    let CtlCommandResult::AnimGraphValidate(val_reply) = val_ok else {
        panic!("expected AnimGraphValidate reply");
    };
    assert!(val_reply.valid);
    assert_eq!(val_reply.error_count, 0);
    assert_eq!(
        val_reply.structure_hash.as_deref(),
        Some(valid_doc.graph_structure_hash_hex().as_str())
    );

    let mut cyclic_doc = valid_doc;
    cyclic_doc.nodes.insert(
        "a".to_owned(),
        PoseNodeDoc::PoseCache {
            source: "b".to_owned(),
        },
    );
    cyclic_doc.nodes.insert(
        "b".to_owned(),
        PoseNodeDoc::PoseCache {
            source: "a".to_owned(),
        },
    );
    let cyclic_ron = cyclic_doc.to_canonical_ron().expect("serialize cyclic");
    let val_bad = dispatcher
        .dispatch_command(
            &mut app,
            CtlCommand::AnimGraphValidate(AnimGraphValidateParams {
                ron_source: cyclic_ron,
                asset_kind: Some(GraphAssetKind::AnimGraph),
            }),
        )
        .expect("validate cyclic should return diagnostics");
    let CtlCommandResult::AnimGraphValidate(bad_reply) = val_bad else {
        panic!("expected AnimGraphValidate reply");
    };
    assert!(!bad_reply.valid);
    assert!(
        bad_reply
            .diagnostics
            .iter()
            .any(|d| d.code == E_AG_POSE_DAG_CYCLE)
    );

    // EventBlueprint static feedback loop validation via JSON-RPC envelope
    let bp_feedback_ron = r#"EventBlueprintAssetDef(
        schema_version: 1,
        blueprint_id: "loop_bp",
        rules: [
            EventBlueprintRuleDef(
                rule_id: "self_loop",
                priority: 10,
                trigger: OnBlackboardChanged(key: "combat.stamina"),
                guard: Always,
                cooldown_ticks: 0,
                actions: [
                    WriteBlackboard(key: "combat.stamina", value: Literal(F64(1.0))),
                ],
            ),
        ],
    )"#;
    let req = CtlRequest::new(
        42_u64,
        CTL_METHOD_ANIM_GRAPH_VALIDATE,
        json!({ "ron_source": bp_feedback_ron }),
    );
    let resp = dispatcher.dispatch_request(&mut app, &req);
    assert!(resp.error.is_none());
    let result = resp.result.expect("json result");
    assert_eq!(result["valid"], json!(false));
    assert_eq!(
        result["diagnostics"][0]["code"],
        json!(E_BP_STATIC_FEEDBACK_LOOP)
    );

    // 4. event_bp.trace_tick returns deterministically sorted traces
    dispatcher.record_event_bp_trace(LiveEventBpTraceEntry {
        sim_tick: 15,
        entity_bits: 20,
        rule_id: "r_b".to_owned(),
        trigger_summary: "OnAnimEvent(hit)".to_owned(),
        guard_passed: true,
        emitted_commands: vec!["PlayAudio(sfx/hit)".to_owned()],
        cascade_truncated: false,
    });
    dispatcher.record_event_bp_trace(LiveEventBpTraceEntry {
        sim_tick: 15,
        entity_bits: 10,
        rule_id: "r_a".to_owned(),
        trigger_summary: "OnAnimEvent(swing)".to_owned(),
        guard_passed: true,
        emitted_commands: vec![
            "PlayAudio(sfx/swing)".to_owned(),
            "TriggerHaptic(6t)".to_owned(),
        ],
        cascade_truncated: true,
    });

    let trace_res = dispatcher
        .dispatch_command(
            &mut app,
            CtlCommand::EventBpTraceTick(EventBpTraceTickParams {
                sim_tick: 15,
                entity_bits: None,
            }),
        )
        .expect("event_bp.trace_tick should succeed");
    let CtlCommandResult::EventBpTraceTick(trace_reply) = trace_res else {
        panic!("expected EventBpTraceTick reply");
    };
    assert_eq!(trace_reply.entry_count, 2);
    assert_eq!(trace_reply.total_commands, 3);
    assert!(trace_reply.cascade_truncated);
    assert_eq!(trace_reply.entries[0].entity_bits, 10);
    assert_eq!(trace_reply.entries[1].entity_bits, 20);
}

#[test]
fn anim_graph_editor_layout_does_not_affect_structure_hash_and_detects_unreachable_state() {
    let mut doc = build_sample_anim_graph_doc();
    let hash_before = doc.graph_structure_hash();

    let mut layout = BTreeMap::new();
    layout.insert("loco_sm".to_owned(), [120.0, 240.0]);
    layout.insert("out".to_owned(), [480.0, 240.0]);
    doc.editor_layout = Some(layout);

    assert_eq!(
        doc.graph_structure_hash(),
        hash_before,
        "editor_layout changes must not alter graph_structure_hash"
    );

    if let Some(PoseNodeDoc::StateMachine(sm)) = doc.nodes.get_mut("loco_sm") {
        sm.states.insert(
            "orphan_state".to_owned(),
            AnimGraphStateDoc {
                pose_node: "idle_clip".to_owned(),
                looping: true,
                speed: 1.0,
                enter_events: Vec::new(),
                exit_events: Vec::new(),
            },
        );
    }
    let diags = doc.validate();
    assert!(diags.iter().any(|d| d.code == W_AG_UNREACHABLE_STATE));
}

#[cfg(feature = "editor")]
#[test]
fn editor_anim_graph_and_event_bp_panels_undo_redo_and_timeline_scrub_linkage() {
    use unbound_engine_inspector::{
        ActiveStateHighlight, AnimEventPhaseFilterDoc, AnimGraphTickSnapshot, BpActionDoc,
        BpConditionDoc, DOCK_CONTENT_ANIM_GRAPH, DOCK_CONTENT_EVENT_BLUEPRINT,
        DOCK_CONTENT_TIMELINE, EditorShell, EventBlueprintDocument, EventBlueprintRuleDoc,
        EventBpEditCommand, EventBpMergeKey, EventBpRuleTraceRecord, EventTriggerDoc,
        FrameBudgetSummary, GraphEditCommand, GraphMergeKey, SerializedLayeredWorldHash,
        StepExecutionReport,
    };

    assert_ne!(DOCK_CONTENT_ANIM_GRAPH, DOCK_CONTENT_TIMELINE);
    assert_ne!(DOCK_CONTENT_EVENT_BLUEPRINT, DOCK_CONTENT_TIMELINE);
    assert_ne!(DOCK_CONTENT_ANIM_GRAPH, DOCK_CONTENT_EVENT_BLUEPRINT);

    let mut shell = EditorShell::new("anim_editor_scene");
    let doc = build_sample_anim_graph_doc();
    let initial_hash = doc.graph_structure_hash();
    let initial_hash_hex = doc.graph_structure_hash_hex();
    shell.anim_graph_panel.open_document(doc);

    // SSOT Undo/Redo + drag coalescing + structure hash invariance on MoveNode
    let session = shell
        .anim_graph_panel
        .session_mut()
        .expect("anim graph session");
    let drag_key = GraphMergeKey::new("loco_sm", "position", 7);
    for step in 1..=4 {
        session
            .apply(GraphEditCommand::MoveNode {
                node_id: "loco_sm".to_owned(),
                new_pos: [step as f32 * 25.0, 100.0],
                merge_key: Some(drag_key.clone()),
            })
            .expect("move node");
    }
    assert_eq!(session.undo_len(), 1, "continuous drag must coalesce");
    assert_eq!(
        session.graph_structure_hash(),
        initial_hash,
        "layout edits must not alter graph_structure_hash"
    );

    // Structural edit changes structure hash, Undo restores it
    session
        .apply(GraphEditCommand::AddTransition {
            machine_node_id: "loco_sm".to_owned(),
            transition: GraphTransitionDoc {
                rule_id: "recover".to_owned(),
                from: Some("attack".to_owned()),
                to: "idle".to_owned(),
                priority: 10,
                crossfade_sec: 0.1,
                exit_time: Some(0.9),
                interruptible: true,
                allow_self_transition: false,
                condition: TransitionConditionDoc::ParamCmp {
                    param: "speed".to_owned(),
                    op: unbound_engine_inspector::CompareOpDoc::GreaterOrEqual,
                    rhs: AnimParamValueDoc::Float(0.0),
                },
            },
        })
        .expect("add transition");
    assert_ne!(session.graph_structure_hash(), initial_hash);
    assert!(session.undo());
    assert_eq!(session.graph_structure_hash(), initial_hash);
    assert!(session.redo());
    assert_ne!(session.graph_structure_hash(), initial_hash);
    assert!(session.undo()); // back to initial_hash for timeline scrub test

    // EventBlueprintEditSession Undo/Redo + layout hash invariance
    let mut bp_doc = EventBlueprintDocument::new("hero_bp");
    bp_doc.rules.push(EventBlueprintRuleDoc {
        rule_id: "slash_sfx".to_owned(),
        priority: 100,
        trigger: EventTriggerDoc::OnAnimEvent {
            event_id: "combat.swing".to_owned(),
            phase_filter: AnimEventPhaseFilterDoc::InstantOrBegin,
        },
        guard: BpConditionDoc::Always,
        cooldown_ticks: 2,
        actions: vec![BpActionDoc::RecordTelemetry {
            metric_id: "combat.swings".to_owned(),
        }],
    });
    let bp_hash = bp_doc.structure_hash();
    shell.event_bp_panel.open_document(bp_doc);
    let bp_session = shell
        .event_bp_panel
        .session_mut()
        .expect("event bp session");
    let bp_drag = EventBpMergeKey::new("slash_sfx", "position", 9);
    bp_session
        .apply(EventBpEditCommand::MoveRuleNode {
            rule_id: "slash_sfx".to_owned(),
            new_pos: [10.0, 20.0],
            merge_key: Some(bp_drag.clone()),
        })
        .expect("move rule 1");
    bp_session
        .apply(EventBpEditCommand::MoveRuleNode {
            rule_id: "slash_sfx".to_owned(),
            new_pos: [80.0, 90.0],
            merge_key: Some(bp_drag),
        })
        .expect("move rule 2");
    assert_eq!(bp_session.undo_len(), 1);
    assert_eq!(bp_session.structure_hash(), bp_hash);

    // TimelinePanel TimeMachine cursor scrub linkage
    let make_step_report = |tick: u64| StepExecutionReport {
        tick,
        frame_count: tick,
        fixed_steps: 1,
        entity_count: 0,
        world_hash: String::new(),
        layered_hash: SerializedLayeredWorldHash::default(),
        frame_budget: FrameBudgetSummary {
            fixed_dt_ms: 16.6667,
            max_frame_dt_ms: 50.0,
            max_fixed_steps_per_frame: 4,
            time_scale: 1.0,
            accumulator_ms: 0.0,
            interpolation_alpha: 0.0,
            frame_dt_ms: 16.6667,
            budget_utilization: 1.0,
            clamped: false,
        },
    };
    shell.timeline.record_step(make_step_report(10));
    shell.timeline.record_step(make_step_report(20));

    let mut states_10 = BTreeMap::new();
    states_10.insert(
        "loco_sm".to_owned(),
        ActiveStateHighlight {
            machine_id: "loco_sm".to_owned(),
            active_state_id: "idle".to_owned(),
            state_time_sec: 0.16,
            crossfade_target: None,
            crossfade_weight: 0.0,
            transition_count: 0,
        },
    );
    shell
        .anim_graph_panel
        .record_runtime_tick(AnimGraphTickSnapshot {
            sim_tick: 10,
            entity_bits: 1,
            graph_id: "hero_loco_v1".to_owned(),
            structure_hash_hex: initial_hash_hex.clone(),
            params: BTreeMap::new(),
            active_states: states_10,
            active_notifies: Vec::new(),
            recent_events: Vec::new(),
        });

    let mut states_20 = BTreeMap::new();
    states_20.insert(
        "loco_sm".to_owned(),
        ActiveStateHighlight {
            machine_id: "loco_sm".to_owned(),
            active_state_id: "attack".to_owned(),
            state_time_sec: 0.04,
            crossfade_target: Some("idle".to_owned()),
            crossfade_weight: 0.5,
            transition_count: 1,
        },
    );
    shell
        .anim_graph_panel
        .record_runtime_tick(AnimGraphTickSnapshot {
            sim_tick: 20,
            entity_bits: 1,
            graph_id: "hero_loco_v1".to_owned(),
            structure_hash_hex: initial_hash_hex,
            params: BTreeMap::new(),
            active_states: states_20,
            active_notifies: vec!["combat.hit_window".to_owned()],
            recent_events: vec!["combat.swing".to_owned()],
        });

    shell
        .event_bp_panel
        .record_tick_trace(EventBpRuleTraceRecord {
            sim_tick: 20,
            entity_bits: 1,
            rule_id: "slash_sfx".to_owned(),
            trigger_summary: "OnAnimEvent(combat.swing)".to_owned(),
            guard_passed: true,
            emitted_commands: vec!["RecordTelemetry(combat.swings)".to_owned()],
            cascade_truncated: false,
        });

    shell.timeline.pause();
    shell.timeline.scrub_to(10);
    shell.sync_graph_panels_with_timeline();
    assert!(
        shell
            .anim_graph_panel
            .is_state_highlighted("loco_sm", "idle")
    );
    assert!(!shell.event_bp_panel.is_rule_highlighted("slash_sfx"));

    shell.timeline.scrub_to(20);
    shell.sync_graph_panels_with_timeline();
    assert!(
        shell
            .anim_graph_panel
            .is_state_highlighted("loco_sm", "attack")
    );
    assert!(shell.event_bp_panel.is_rule_highlighted("slash_sfx"));
    assert_eq!(shell.event_bp_panel.rule_pulse_count("slash_sfx"), 1);
}

use std::collections::BTreeMap;

use unbound_engine_core::{
    EvictionPolicy, GameplayTag, HashLayer, PieParticipant, SnapshotTimeline, StatId, StatSet,
    TimeMachineParticipant, TimelineConfig, capture_keyframe_from_participants,
    restore_keyframe_to_participants,
};
use unbound_engine_ui::{
    ActionExpr, ChoiceLockPolicy, ChoiceOptionDef, CmpOp, ConditionExpr, DialogueEndReason,
    DialogueGraphDef, DialogueInputEvent, DialogueNodeDef, DialogueRuntime, DialogueStepOutcome,
    DialogueView, LocalizationStatus, LocalizationTable, NARRATIVE_SCHEMA_VERSION,
    NarrativeCommandBuffer, NarrativeError, NarrativeRuntime, NarrativeValue, QuestGraphDef,
    QuestObjectiveDef, QuestOutcome, QuestStageDef, QuestStageKind, QuestStatus,
    QuestTransitionDef,
};
use unbound_i18n::Locale;

fn build_forge_quest() -> QuestGraphDef {
    let mut stages = BTreeMap::new();
    stages.insert(
        "s_collect_ore".to_owned(),
        QuestStageDef {
            title_key: "quest.forge_blade.s_collect_ore.title".to_owned(),
            kind: QuestStageKind::Active,
            objectives: vec![QuestObjectiveDef {
                objective_id: "obj_iron_ore".to_owned(),
                desc_key: "quest.forge_blade.obj_iron_ore".to_owned(),
                required_count: 3,
                optional: false,
            }],
            on_enter: Vec::new(),
            transitions: vec![QuestTransitionDef {
                condition: ConditionExpr::ObjectiveCompleted {
                    quest_id: "quest.forge_blade".to_owned(),
                    objective_id: "obj_iron_ore".to_owned(),
                },
                actions: Vec::new(),
                next_stage: "s_return_npc".to_owned(),
            }],
        },
    );
    stages.insert(
        "s_return_npc".to_owned(),
        QuestStageDef {
            title_key: "quest.forge_blade.s_return_npc.title".to_owned(),
            kind: QuestStageKind::Active,
            objectives: Vec::new(),
            on_enter: vec![ActionExpr::AddTag(
                GameplayTag::new("quest.forge.ready_turnin").expect("valid tag"),
            )],
            transitions: vec![QuestTransitionDef {
                condition: ConditionExpr::HasTag(
                    GameplayTag::new("quest.forge.turned_in").expect("valid tag"),
                ),
                actions: vec![
                    ActionExpr::GrantItem {
                        item_id: "item.iron_sword".to_owned(),
                        count: 1,
                    },
                    ActionExpr::EmitEvent {
                        topic: "quest.completed".to_owned(),
                        payload: BTreeMap::from([(
                            "reward_gold".to_owned(),
                            NarrativeValue::I64(250),
                        )]),
                    },
                ],
                next_stage: "s_completed".to_owned(),
            }],
        },
    );
    stages.insert(
        "s_completed".to_owned(),
        QuestStageDef {
            title_key: "quest.forge_blade.s_completed.title".to_owned(),
            kind: QuestStageKind::Terminal(QuestOutcome::Completed),
            objectives: Vec::new(),
            on_enter: vec![ActionExpr::RemoveTag(
                GameplayTag::new("quest.forge.ready_turnin").expect("valid tag"),
            )],
            transitions: Vec::new(),
        },
    );
    QuestGraphDef {
        schema_version: NARRATIVE_SCHEMA_VERSION,
        quest_id: "quest.forge_blade".to_owned(),
        title_key: "quest.forge_blade.title".to_owned(),
        summary_key: "quest.forge_blade.summary".to_owned(),
        entry_stage: "s_collect_ore".to_owned(),
        stages,
    }
}

fn build_blacksmith_dialogue() -> DialogueGraphDef {
    let mut nodes = BTreeMap::new();
    nodes.insert(
        "n_router".to_owned(),
        DialogueNodeDef::Branch {
            cases: vec![
                (
                    ConditionExpr::HasTag(
                        GameplayTag::new("quest.forge.ready_turnin").expect("tag"),
                    ),
                    "n_turnin_jump".to_owned(),
                ),
                (
                    ConditionExpr::QuestStatusIs {
                        quest_id: "quest.forge_blade".to_owned(),
                        status: QuestStatus::Active,
                    },
                    "n_reminder".to_owned(),
                ),
            ],
            default_next: "n_greet".to_owned(),
        },
    );
    nodes.insert(
        "n_greet".to_owned(),
        DialogueNodeDef::Line {
            speaker_id: "npc.blacksmith".to_owned(),
            speaker_name_key: "npc.blacksmith.name".to_owned(),
            text_key: "dlg.blacksmith.intro.greet".to_owned(),
            voice_cue: Some("vo/blacksmith/intro_01".to_owned()),
            actions: vec![ActionExpr::AddVar {
                key: "blacksmith_talks".to_owned(),
                delta: 1,
            }],
            next: "n_choice".to_owned(),
        },
    );
    nodes.insert(
        "n_choice".to_owned(),
        DialogueNodeDef::Choice {
            speaker_id: "npc.blacksmith".to_owned(),
            speaker_name_key: "npc.blacksmith.name".to_owned(),
            prompt_key: "dlg.blacksmith.intro.prompt".to_owned(),
            options: vec![
                ChoiceOptionDef {
                    option_id: "opt_accept".to_owned(),
                    label_key: "dlg.blacksmith.intro.opt_accept".to_owned(),
                    condition: Some(ConditionExpr::StatCmp {
                        stat: StatId::new("strength").expect("stat"),
                        op: CmpOp::Ge,
                        rhs_permille: 10_000,
                    }),
                    lock_policy: ChoiceLockPolicy::DisableWithReason(
                        "dlg.blacksmith.intro.need_strength".to_owned(),
                    ),
                    actions: vec![
                        ActionExpr::AddTag(GameplayTag::new("quest.forge.started").expect("tag")),
                        ActionExpr::StartQuest("quest.forge_blade".to_owned()),
                    ],
                    next: "n_end_accept".to_owned(),
                },
                ChoiceOptionDef {
                    option_id: "opt_leave".to_owned(),
                    label_key: "dlg.blacksmith.intro.opt_leave".to_owned(),
                    condition: None,
                    lock_policy: ChoiceLockPolicy::Hide,
                    actions: Vec::new(),
                    next: "n_end_leave".to_owned(),
                },
            ],
        },
    );
    nodes.insert(
        "n_reminder".to_owned(),
        DialogueNodeDef::Line {
            speaker_id: "npc.blacksmith".to_owned(),
            speaker_name_key: "npc.blacksmith.name".to_owned(),
            text_key: "dlg.blacksmith.intro.reminder".to_owned(),
            voice_cue: None,
            actions: Vec::new(),
            next: "n_end_leave".to_owned(),
        },
    );
    nodes.insert(
        "n_turnin_jump".to_owned(),
        DialogueNodeDef::Jump {
            target_dialogue: "dlg.blacksmith.turnin".to_owned(),
            target_node: "n_finish".to_owned(),
            actions: vec![ActionExpr::AddTag(
                GameplayTag::new("quest.forge.turned_in").expect("tag"),
            )],
        },
    );
    nodes.insert(
        "n_end_accept".to_owned(),
        DialogueNodeDef::End {
            reason: DialogueEndReason::Completed,
            actions: Vec::new(),
        },
    );
    nodes.insert(
        "n_end_leave".to_owned(),
        DialogueNodeDef::End {
            reason: DialogueEndReason::Cancelled,
            actions: Vec::new(),
        },
    );
    DialogueGraphDef {
        schema_version: NARRATIVE_SCHEMA_VERSION,
        dialogue_id: "dlg.blacksmith.intro".to_owned(),
        entry_node: "n_router".to_owned(),
        nodes,
    }
}

fn build_turnin_dialogue() -> DialogueGraphDef {
    let mut nodes = BTreeMap::new();
    nodes.insert(
        "n_finish".to_owned(),
        DialogueNodeDef::Line {
            speaker_id: "npc.blacksmith".to_owned(),
            speaker_name_key: "npc.blacksmith.name".to_owned(),
            text_key: "dlg.blacksmith.turnin.thanks".to_owned(),
            voice_cue: None,
            actions: Vec::new(),
            next: "n_done".to_owned(),
        },
    );
    nodes.insert(
        "n_done".to_owned(),
        DialogueNodeDef::End {
            reason: DialogueEndReason::Completed,
            actions: Vec::new(),
        },
    );
    DialogueGraphDef {
        schema_version: NARRATIVE_SCHEMA_VERSION,
        dialogue_id: "dlg.blacksmith.turnin".to_owned(),
        entry_node: "n_finish".to_owned(),
        nodes,
    }
}

fn build_localization_table() -> LocalizationTable {
    let mut loc = LocalizationTable::new();
    loc.insert_batch(
        Locale::EnUs,
        [
            ("npc.blacksmith.name", "Blacksmith"),
            ("dlg.blacksmith.intro.greet", "Welcome, {player_name}."),
            ("dlg.blacksmith.intro.prompt", "Need a blade forged?"),
            ("dlg.blacksmith.intro.opt_accept", "Yes, I will gather ore."),
            ("dlg.blacksmith.intro.opt_leave", "Not right now."),
            (
                "dlg.blacksmith.intro.need_strength",
                "Requires Strength 10.",
            ),
            ("dlg.blacksmith.intro.reminder", "Bring me 3 iron ore."),
            ("dlg.blacksmith.turnin.thanks", "Here is your iron sword!"),
            ("quest.forge_blade.title", "Forge the Blade"),
            (
                "quest.forge_blade.summary",
                "Gather ore for the blacksmith.",
            ),
            ("quest.forge_blade.s_collect_ore.title", "Collect Iron Ore"),
            (
                "quest.forge_blade.obj_iron_ore",
                "Collect iron ore ({current}/{required})",
            ),
            (
                "quest.forge_blade.s_return_npc.title",
                "Return to Blacksmith",
            ),
            ("quest.forge_blade.s_completed.title", "Blade Forged"),
        ],
    );
    loc.insert_batch(
        Locale::ZhCn,
        [
            ("npc.blacksmith.name", "铁匠"),
            ("dlg.blacksmith.intro.greet", "欢迎，{player_name}。"),
            (
                "quest.forge_blade.obj_iron_ore",
                "收集铁矿石（{current}/{required}）",
            ),
        ],
    );
    loc
}

#[test]
fn e5_narrative_dialogue_quest_localization_and_time_machine_rewind() {
    let loc = build_localization_table();
    let mut narrative = NarrativeRuntime::new(2026);
    narrative
        .dialogue
        .register_graph(build_blacksmith_dialogue())
        .expect("register intro dialogue");
    narrative
        .dialogue
        .register_graph(build_turnin_dialogue())
        .expect("register turnin dialogue");
    narrative
        .dialogue
        .validate_cross_graph_references()
        .expect("cross graph references valid");
    narrative
        .quests
        .register_quest(build_forge_quest())
        .expect("register forge quest");

    assert!(
        narrative
            .dialogue
            .missing_loc_keys(Locale::EnUs, &loc)
            .is_empty()
    );
    assert!(
        narrative
            .quests
            .missing_loc_keys(Locale::EnUs, &loc)
            .is_empty()
    );

    let mut stats = StatSet::new();
    let str_id = StatId::new("strength").expect("stat");
    stats.set_base(str_id.clone(), 5.0).expect("set base");

    let placeholders = BTreeMap::from([("player_name".to_owned(), "Aria".to_owned())]);

    let outcome = narrative
        .start_dialogue("dlg.blacksmith.intro", Some(&stats))
        .expect("start intro");
    assert_eq!(outcome, DialogueStepOutcome::WaitingForInput);

    let view = narrative
        .current_dialogue_view(Locale::ZhCn, &loc, &placeholders, Some(&stats))
        .expect("view")
        .expect("active");
    match view {
        DialogueView::Line {
            speaker_name, text, ..
        } => {
            assert_eq!(speaker_name.text, "铁匠");
            assert_eq!(text.status, LocalizationStatus::Exact);
            assert_eq!(text.text, "欢迎，Aria。");
        }
        DialogueView::Choice { .. } => panic!("expected Line"),
    }

    narrative
        .apply_dialogue_input(DialogueInputEvent::Advance, Some(&stats))
        .expect("advance to choice");
    let _ = narrative
        .flush_commands_and_evaluate_quests(Some(&stats))
        .expect("flush talk var");
    assert_eq!(
        narrative.dialogue.vars().get("blacksmith_talks"),
        Some(&NarrativeValue::I64(1))
    );

    // Strength is 5 (< 10), so opt_accept is visible but disabled with reason.
    let choice_view = narrative
        .current_dialogue_view(Locale::EnUs, &loc, &placeholders, Some(&stats))
        .expect("choice view")
        .expect("active choice");
    match choice_view {
        DialogueView::Choice { options, .. } => {
            assert_eq!(options.len(), 2);
            assert!(!options[0].enabled);
            assert_eq!(
                options[0]
                    .disabled_reason
                    .as_ref()
                    .expect("disabled reason")
                    .text,
                "Requires Strength 10."
            );
            assert!(options[1].enabled);
        }
        DialogueView::Line { .. } => panic!("expected Choice"),
    }

    assert!(matches!(
        narrative.apply_dialogue_input(
            DialogueInputEvent::SelectChoice { choice_index: 0 },
            Some(&stats),
        ),
        Err(NarrativeError::ChoiceLocked { .. })
    ));

    // Raise strength to 12 and capture TimeMachine keyframe at tick 10 before accepting quest.
    stats.set_base(str_id, 12.0).expect("raise strength");
    assert_eq!(narrative.hash_layer(), HashLayer::Input);
    let tick10_hash = PieParticipant::state_hash(&narrative);

    let config = TimelineConfig::new(10, 16, 1024 * 1024, EvictionPolicy::RingOldest, true);
    let mut timeline = SnapshotTimeline::new(1, config).expect("timeline");
    let snap_t10 = {
        let mut participants: [&mut dyn TimeMachineParticipant; 1] = [&mut narrative];
        capture_keyframe_from_participants(10, &mut participants).expect("capture t10")
    };
    timeline.record_keyframe(snap_t10).expect("record t10");

    // Accept quest, collect 3 ore, turn in via cross-graph Jump, and complete quest.
    let accepted = narrative
        .apply_dialogue_input(
            DialogueInputEvent::SelectChoice { choice_index: 0 },
            Some(&stats),
        )
        .expect("accept quest");
    assert_eq!(
        accepted,
        DialogueStepOutcome::Ended(DialogueEndReason::Completed)
    );
    let ext0 = narrative
        .flush_commands_and_evaluate_quests(Some(&stats))
        .expect("flush start quest");
    assert!(ext0.is_empty());
    assert_eq!(
        narrative.quests.status("quest.forge_blade"),
        QuestStatus::Active
    );

    narrative
        .quests
        .increment_objective("quest.forge_blade", "obj_iron_ore", 3)
        .expect("collect ore");
    let quest_view = narrative
        .quests
        .resolve_quest_view("quest.forge_blade", Locale::ZhCn, &loc)
        .expect("quest view");
    assert_eq!(
        quest_view.objectives[0].description.text,
        "收集铁矿石（3/3）"
    );

    let _ = narrative
        .flush_commands_and_evaluate_quests(Some(&stats))
        .expect("transition to s_return_npc");
    assert!(
        narrative
            .tags
            .contains(&GameplayTag::new("quest.forge.ready_turnin").expect("tag"))
    );

    // Start intro dialogue again; Branch routes to Jump -> dlg.blacksmith.turnin::n_finish.
    let turnin = narrative
        .start_dialogue("dlg.blacksmith.intro", Some(&stats))
        .expect("start turnin");
    assert_eq!(turnin, DialogueStepOutcome::WaitingForInput);
    assert_eq!(
        narrative
            .dialogue
            .active_cursor()
            .expect("cursor")
            .dialogue_id,
        "dlg.blacksmith.turnin"
    );
    let ext_final = narrative
        .flush_commands_and_evaluate_quests(Some(&stats))
        .expect("complete quest");
    assert_eq!(
        narrative.quests.status("quest.forge_blade"),
        QuestStatus::Completed
    );
    assert_eq!(ext_final.len(), 2);
    assert_ne!(PieParticipant::state_hash(&narrative), tick10_hash);

    // Rewind to tick 10 via SnapshotTimeline and verify bit-exact hash & state restoration.
    let keyframe = timeline
        .nearest_keyframe_at_or_before(10)
        .expect("keyframe at 10")
        .clone();
    {
        let mut participants: [&mut dyn TimeMachineParticipant; 1] = [&mut narrative];
        restore_keyframe_to_participants(&keyframe, &mut participants).expect("restore t10");
    }
    assert_eq!(PieParticipant::state_hash(&narrative), tick10_hash);
    assert_eq!(
        narrative.quests.status("quest.forge_blade"),
        QuestStatus::Inactive
    );
    assert_eq!(
        narrative.dialogue.active_cursor().expect("cursor").node_id,
        "n_choice"
    );
}

#[test]
fn e5_random_branch_is_deterministic_for_identical_world_seed() {
    let mut nodes = BTreeMap::new();
    nodes.insert(
        "n_roll".to_owned(),
        DialogueNodeDef::RandomBranch {
            weighted_targets: vec![
                (10, "n_a".to_owned()),
                (30, "n_b".to_owned()),
                (60, "n_c".to_owned()),
            ],
        },
    );
    for (id, key) in [
        ("n_a", "dlg.roll.a"),
        ("n_b", "dlg.roll.b"),
        ("n_c", "dlg.roll.c"),
    ] {
        nodes.insert(
            id.to_owned(),
            DialogueNodeDef::Line {
                speaker_id: "npc.oracle".to_owned(),
                speaker_name_key: "npc.oracle.name".to_owned(),
                text_key: key.to_owned(),
                voice_cue: None,
                actions: Vec::new(),
                next: "n_end".to_owned(),
            },
        );
    }
    nodes.insert(
        "n_end".to_owned(),
        DialogueNodeDef::End {
            reason: DialogueEndReason::Completed,
            actions: Vec::new(),
        },
    );
    let graph = DialogueGraphDef {
        schema_version: NARRATIVE_SCHEMA_VERSION,
        dialogue_id: "dlg.oracle.roll".to_owned(),
        entry_node: "n_roll".to_owned(),
        nodes,
    };

    let mut run_a = DialogueRuntime::new(987_654_321);
    let mut run_b = DialogueRuntime::new(987_654_321);
    run_a.register_graph(graph.clone()).expect("register a");
    run_b.register_graph(graph).expect("register b");

    let tags = unbound_engine_core::GameplayTagSet::new();
    let mut cmds_a = NarrativeCommandBuffer::new();
    let mut cmds_b = NarrativeCommandBuffer::new();

    for _ in 0..8 {
        run_a
            .start_dialogue("dlg.oracle.roll", &tags, None, None, &mut cmds_a)
            .expect("start a");
        run_b
            .start_dialogue("dlg.oracle.roll", &tags, None, None, &mut cmds_b)
            .expect("start b");
        assert_eq!(run_a.active_cursor(), run_b.active_cursor());
        assert_eq!(run_a.state_hash(), run_b.state_hash());
    }
}

#[test]
fn e5_command_buffer_enforces_bounded_capacity() {
    let mut buf = NarrativeCommandBuffer::with_capacity(2);
    buf.push(ActionExpr::AddVar {
        key: "k".to_owned(),
        delta: 1,
    })
    .expect("push 1");
    buf.push(ActionExpr::AddVar {
        key: "k".to_owned(),
        delta: 2,
    })
    .expect("push 2");
    let overflow = buf.push(ActionExpr::AddVar {
        key: "k".to_owned(),
        delta: 3,
    });
    assert_eq!(
        overflow,
        Err(NarrativeError::CommandBufferOverflow { capacity: 2 })
    );
}

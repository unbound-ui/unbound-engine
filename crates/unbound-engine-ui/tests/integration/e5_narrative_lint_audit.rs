use std::collections::BTreeMap;

use unbound_engine_core::GameplayTag;
use unbound_engine_ui::{
    ChoiceLockPolicy, ChoiceOptionDef, CmpOp, ConditionExpr, DialogueEndReason, DialogueGraphDef,
    DialogueNodeDef, LocalizationTable, NARRATIVE_LINT_REPORT_SCHEMA_VERSION,
    NARRATIVE_SCHEMA_VERSION, NarrativeLintCode, NarrativeLintConfig, NarrativeLintScope,
    NarrativeLintSeverity, NarrativeValue, QuestGraphDef, QuestObjectiveDef, QuestOutcome,
    QuestStageDef, QuestStageKind, QuestStatus, QuestTransitionDef,
    export_narrative_lint_report_json, export_narrative_lint_report_json_into,
    export_narrative_lint_report_json_with_config,
    export_narrative_lint_report_json_with_config_into, format_narrative_lint_report_json,
    format_narrative_lint_report_json_into, lint_narrative, lint_narrative_with_config,
};
use unbound_i18n::Locale;

fn healthy_dialogue_a() -> DialogueGraphDef {
    let mut nodes = BTreeMap::new();
    nodes.insert(
        "start".to_owned(),
        DialogueNodeDef::Choice {
            speaker_id: "smith".to_owned(),
            speaker_name_key: "npc.smith.name".to_owned(),
            prompt_key: "dlg.forge.prompt".to_owned(),
            options: vec![
                ChoiceOptionDef {
                    option_id: "ask_loop".to_owned(),
                    label_key: "dlg.forge.opt_loop".to_owned(),
                    condition: None,
                    lock_policy: ChoiceLockPolicy::Hide,
                    actions: Vec::new(),
                    next: "detail".to_owned(),
                },
                ChoiceOptionDef {
                    option_id: "accept".to_owned(),
                    label_key: "dlg.forge.opt_accept".to_owned(),
                    condition: Some(ConditionExpr::VarCmp {
                        key: "rank".to_owned(),
                        op: CmpOp::Ge,
                        rhs: NarrativeValue::I64(1),
                    }),
                    lock_policy: ChoiceLockPolicy::DisableWithReason("dlg.forge.locked".to_owned()),
                    actions: Vec::new(),
                    next: "jump_followup".to_owned(),
                },
            ],
        },
    );
    nodes.insert(
        "detail".to_owned(),
        DialogueNodeDef::Line {
            speaker_id: "smith".to_owned(),
            speaker_name_key: "npc.smith.name".to_owned(),
            text_key: "dlg.forge.detail".to_owned(),
            voice_cue: None,
            actions: Vec::new(),
            next: "start".to_owned(),
        },
    );
    nodes.insert(
        "jump_followup".to_owned(),
        DialogueNodeDef::Jump {
            target_dialogue: "forge_followup".to_owned(),
            target_node: "confirm".to_owned(),
            actions: Vec::new(),
        },
    );
    DialogueGraphDef {
        schema_version: NARRATIVE_SCHEMA_VERSION,
        dialogue_id: "forge_intro".to_owned(),
        entry_node: "start".to_owned(),
        nodes,
    }
}

fn healthy_dialogue_b() -> DialogueGraphDef {
    let mut nodes = BTreeMap::new();
    nodes.insert(
        "confirm".to_owned(),
        DialogueNodeDef::Line {
            speaker_id: "smith".to_owned(),
            speaker_name_key: "npc.smith.name".to_owned(),
            text_key: "dlg.forge.confirm".to_owned(),
            voice_cue: None,
            actions: Vec::new(),
            next: "done".to_owned(),
        },
    );
    nodes.insert(
        "done".to_owned(),
        DialogueNodeDef::End {
            reason: DialogueEndReason::Completed,
            actions: Vec::new(),
        },
    );
    DialogueGraphDef {
        schema_version: NARRATIVE_SCHEMA_VERSION,
        dialogue_id: "forge_followup".to_owned(),
        entry_node: "confirm".to_owned(),
        nodes,
    }
}

fn healthy_quest() -> QuestGraphDef {
    let mut stages = BTreeMap::new();
    stages.insert(
        "collect".to_owned(),
        QuestStageDef {
            title_key: "quest.forge.stage_collect".to_owned(),
            kind: QuestStageKind::Active,
            objectives: vec![QuestObjectiveDef {
                objective_id: "ore".to_owned(),
                desc_key: "quest.forge.obj_ore".to_owned(),
                required_count: 5,
                optional: false,
            }],
            on_enter: Vec::new(),
            transitions: vec![QuestTransitionDef {
                condition: ConditionExpr::ObjectiveCompleted {
                    quest_id: "forge_blade".to_owned(),
                    objective_id: "ore".to_owned(),
                },
                actions: Vec::new(),
                next_stage: "complete".to_owned(),
            }],
        },
    );
    stages.insert(
        "complete".to_owned(),
        QuestStageDef {
            title_key: "quest.forge.stage_complete".to_owned(),
            kind: QuestStageKind::Terminal(QuestOutcome::Completed),
            objectives: Vec::new(),
            on_enter: Vec::new(),
            transitions: Vec::new(),
        },
    );
    QuestGraphDef {
        schema_version: NARRATIVE_SCHEMA_VERSION,
        quest_id: "forge_blade".to_owned(),
        title_key: "quest.forge.title".to_owned(),
        summary_key: "quest.forge.summary".to_owned(),
        entry_stage: "collect".to_owned(),
        stages,
    }
}

fn healthy_loc_table() -> LocalizationTable {
    let mut table = LocalizationTable::new();
    table.insert_batch(
        Locale::EnUs,
        [
            ("npc.smith.name", "Blacksmith Orin"),
            ("dlg.forge.prompt", "Need a blade forged, {player}?"),
            ("dlg.forge.opt_loop", "Tell me about the forge."),
            ("dlg.forge.opt_accept", "I will bring the ore."),
            ("dlg.forge.locked", "Requires rank {min_rank:int}."),
            ("dlg.forge.detail", "Only star-iron holds an edge."),
            ("dlg.forge.confirm", "Bring me {count:int} ore."),
            ("quest.forge.title", "Forge the Blade"),
            ("quest.forge.summary", "Gather star-iron for Orin."),
            ("quest.forge.stage_collect", "Collect Ore"),
            ("quest.forge.obj_ore", "Mine {count:int} star-iron"),
            ("quest.forge.stage_complete", "Blade Forged"),
        ],
    );
    table.insert_batch(
        Locale::ZhCn,
        [
            ("npc.smith.name", "铁匠奥林"),
            ("dlg.forge.prompt", "需要锻造武器吗，{player}？"),
            ("dlg.forge.opt_loop", "跟我讲讲这座铁匠铺。"),
            ("dlg.forge.opt_accept", "我去收集矿石。"),
            ("dlg.forge.locked", "需要等级 {min_rank:int}。"),
            ("dlg.forge.detail", "只有星铁能铸出利刃。"),
            ("dlg.forge.confirm", "给我带 {count:int} 块矿石。"),
            ("quest.forge.title", "锻造之刃"),
            ("quest.forge.summary", "为奥林收集星铁。"),
            ("quest.forge.stage_collect", "收集矿石"),
            ("quest.forge.obj_ore", "采集 {count:int} 块星铁"),
            ("quest.forge.stage_complete", "锻造完成"),
        ],
    );
    table
}

#[test]
fn healthy_narrative_graphs_and_loc_table_pass_with_zero_diagnostics() {
    let dialogues = [healthy_dialogue_a(), healthy_dialogue_b()];
    let quests = [healthy_quest()];
    let table = healthy_loc_table();

    let report = lint_narrative(&dialogues, &quests, &table);
    assert_eq!(report.schema_version, NARRATIVE_LINT_REPORT_SCHEMA_VERSION);
    assert!(
        report.is_clean(),
        "unexpected diagnostics: {:?}",
        report.diagnostics
    );
    assert!(!report.has_errors());
    assert_eq!(report.error_count, 0);
    assert_eq!(report.warning_count, 0);
    assert_eq!(report.dialogue_count, 2);
    assert_eq!(report.quest_count, 1);
    assert_eq!(report.referenced_loc_key_count, 12);
    assert_eq!(report.fingerprint_hex().len(), 64);

    let json = report.to_json();
    assert!(!json.contains("\r\n"));
    assert!(json.ends_with("}\n"));
    assert!(json.contains("\"is_clean\": true"));
    assert!(json.contains("\"error_count\": 0"));
    assert!(json.contains("\"warning_count\": 0"));
}

#[test]
fn graph_lint_detects_dangling_unreachable_dead_end_scc_duplicates_and_contradictory_guards() {
    let mut dialogue_nodes = BTreeMap::new();
    dialogue_nodes.insert(
        "entry".to_owned(),
        DialogueNodeDef::Choice {
            speaker_id: "guide".to_owned(),
            speaker_name_key: "npc.guide.name".to_owned(),
            prompt_key: "dlg.bad.prompt".to_owned(),
            options: vec![
                ChoiceOptionDef {
                    option_id: "dup_opt".to_owned(),
                    label_key: "dlg.bad.opt_a".to_owned(),
                    condition: Some(ConditionExpr::All(vec![
                        ConditionExpr::HasTag(GameplayTag::new("flag.a").expect("tag")),
                        ConditionExpr::Not(Box::new(ConditionExpr::HasTag(
                            GameplayTag::new("flag.a").expect("tag"),
                        ))),
                    ])),
                    lock_policy: ChoiceLockPolicy::Hide,
                    actions: Vec::new(),
                    next: "missing_target".to_owned(),
                },
                ChoiceOptionDef {
                    option_id: "dup_opt".to_owned(),
                    label_key: "dlg.bad.opt_b".to_owned(),
                    condition: None,
                    lock_policy: ChoiceLockPolicy::Hide,
                    actions: Vec::new(),
                    next: "loop_a".to_owned(),
                },
                ChoiceOptionDef {
                    option_id: "".to_owned(),
                    label_key: "dlg.bad.opt_c".to_owned(),
                    condition: None,
                    lock_policy: ChoiceLockPolicy::Hide,
                    actions: Vec::new(),
                    next: "empty_choice".to_owned(),
                },
            ],
        },
    );
    dialogue_nodes.insert(
        "loop_a".to_owned(),
        DialogueNodeDef::Line {
            speaker_id: "guide".to_owned(),
            speaker_name_key: "npc.guide.name".to_owned(),
            text_key: "dlg.bad.loop_a".to_owned(),
            voice_cue: None,
            actions: Vec::new(),
            next: "loop_b".to_owned(),
        },
    );
    dialogue_nodes.insert(
        "loop_b".to_owned(),
        DialogueNodeDef::Line {
            speaker_id: "guide".to_owned(),
            speaker_name_key: "npc.guide.name".to_owned(),
            text_key: "dlg.bad.loop_b".to_owned(),
            voice_cue: None,
            actions: Vec::new(),
            next: "loop_a".to_owned(),
        },
    );
    dialogue_nodes.insert(
        "empty_choice".to_owned(),
        DialogueNodeDef::Choice {
            speaker_id: "guide".to_owned(),
            speaker_name_key: "npc.guide.name".to_owned(),
            prompt_key: "dlg.bad.empty_choice".to_owned(),
            options: Vec::new(),
        },
    );
    dialogue_nodes.insert(
        "orphan_end".to_owned(),
        DialogueNodeDef::End {
            reason: DialogueEndReason::Completed,
            actions: Vec::new(),
        },
    );
    let bad_dialogue = DialogueGraphDef {
        schema_version: NARRATIVE_SCHEMA_VERSION,
        dialogue_id: "broken_dlg".to_owned(),
        entry_node: "entry".to_owned(),
        nodes: dialogue_nodes,
    };

    let mut quest_stages = BTreeMap::new();
    quest_stages.insert(
        "s_start".to_owned(),
        QuestStageDef {
            title_key: "quest.bad.s_start".to_owned(),
            kind: QuestStageKind::Active,
            objectives: vec![
                QuestObjectiveDef {
                    objective_id: "obj_dup".to_owned(),
                    desc_key: "quest.bad.obj_a".to_owned(),
                    required_count: 1,
                    optional: false,
                },
                QuestObjectiveDef {
                    objective_id: "obj_dup".to_owned(),
                    desc_key: "quest.bad.obj_b".to_owned(),
                    required_count: 1,
                    optional: false,
                },
            ],
            on_enter: Vec::new(),
            transitions: vec![
                QuestTransitionDef {
                    condition: ConditionExpr::All(vec![
                        ConditionExpr::QuestStatusIs {
                            quest_id: "q_other".to_owned(),
                            status: QuestStatus::Active,
                        },
                        ConditionExpr::QuestStatusIs {
                            quest_id: "q_other".to_owned(),
                            status: QuestStatus::Completed,
                        },
                    ]),
                    actions: Vec::new(),
                    next_stage: "ghost_stage".to_owned(),
                },
                QuestTransitionDef {
                    condition: ConditionExpr::VarCmp {
                        key: "step".to_owned(),
                        op: CmpOp::Eq,
                        rhs: NarrativeValue::I64(1),
                    },
                    actions: Vec::new(),
                    next_stage: "s_dead".to_owned(),
                },
                QuestTransitionDef {
                    condition: ConditionExpr::VarCmp {
                        key: "step".to_owned(),
                        op: CmpOp::Eq,
                        rhs: NarrativeValue::I64(2),
                    },
                    actions: Vec::new(),
                    next_stage: "s_self_loop".to_owned(),
                },
            ],
        },
    );
    quest_stages.insert(
        "s_dead".to_owned(),
        QuestStageDef {
            title_key: "quest.bad.s_dead".to_owned(),
            kind: QuestStageKind::Active,
            objectives: Vec::new(),
            on_enter: Vec::new(),
            transitions: Vec::new(),
        },
    );
    quest_stages.insert(
        "s_self_loop".to_owned(),
        QuestStageDef {
            title_key: "quest.bad.s_loop".to_owned(),
            kind: QuestStageKind::Active,
            objectives: Vec::new(),
            on_enter: Vec::new(),
            transitions: vec![QuestTransitionDef {
                condition: ConditionExpr::VarCmp {
                    key: "retry".to_owned(),
                    op: CmpOp::Eq,
                    rhs: NarrativeValue::Bool(true),
                },
                actions: Vec::new(),
                next_stage: "s_self_loop".to_owned(),
            }],
        },
    );
    quest_stages.insert(
        "s_unreachable".to_owned(),
        QuestStageDef {
            title_key: "quest.bad.s_unreach".to_owned(),
            kind: QuestStageKind::Terminal(QuestOutcome::Completed),
            objectives: Vec::new(),
            on_enter: Vec::new(),
            transitions: Vec::new(),
        },
    );
    let bad_quest = QuestGraphDef {
        schema_version: NARRATIVE_SCHEMA_VERSION,
        quest_id: "broken_quest".to_owned(),
        title_key: "quest.bad.title".to_owned(),
        summary_key: "quest.bad.summary".to_owned(),
        entry_stage: "s_start".to_owned(),
        stages: quest_stages,
    };

    let mut table = LocalizationTable::new();
    for key in bad_dialogue
        .referenced_loc_keys()
        .into_iter()
        .chain(bad_quest.referenced_loc_keys())
    {
        table.insert(Locale::EnUs, key, "Sample text");
    }

    let report = lint_narrative(&[bad_dialogue], &[bad_quest], &table);
    assert!(report.has_errors());
    assert_eq!(
        report
            .diagnostics_for_code(NarrativeLintCode::DanglingNode)
            .len(),
        1
    );
    assert_eq!(
        report
            .diagnostics_for_code(NarrativeLintCode::DanglingStage)
            .len(),
        1
    );
    assert_eq!(
        report
            .diagnostics_for_code(NarrativeLintCode::UnreachableNode)
            .len(),
        2
    );
    assert_eq!(
        report
            .diagnostics_for_code(NarrativeLintCode::DeadEndNonTerminal)
            .len(),
        2
    );
    assert_eq!(
        report
            .diagnostics_for_code(NarrativeLintCode::InfiniteLoopScc)
            .len(),
        2
    );
    assert_eq!(
        report
            .diagnostics_for_code(NarrativeLintCode::DuplicateId)
            .len(),
        2
    );
    assert_eq!(
        report
            .diagnostics_for_code(NarrativeLintCode::EmptyIdentifier)
            .len(),
        1
    );
    assert_eq!(
        report
            .diagnostics_for_code(NarrativeLintCode::ContradictoryGuard)
            .len(),
        2
    );

    let first_warning_pos = report
        .diagnostics
        .iter()
        .position(|d| d.severity == NarrativeLintSeverity::Warning)
        .expect("at least one warning");
    assert!(
        report.diagnostics[..first_warning_pos]
            .iter()
            .all(|d| d.severity == NarrativeLintSeverity::Error)
    );
    assert!(
        report.diagnostics[first_warning_pos..]
            .iter()
            .all(|d| d.severity == NarrativeLintSeverity::Warning)
    );
}

#[test]
fn localization_cross_audit_catches_missing_unused_placeholder_mismatch_and_raw_key_leaks() {
    let mut nodes = BTreeMap::new();
    nodes.insert(
        "start".to_owned(),
        DialogueNodeDef::Line {
            speaker_id: "npc".to_owned(),
            speaker_name_key: "npc.trader.name".to_owned(),
            text_key: "Hello traveler, welcome to my shop!".to_owned(),
            voice_cue: None,
            actions: Vec::new(),
            next: "line2".to_owned(),
        },
    );
    nodes.insert(
        "line2".to_owned(),
        DialogueNodeDef::Line {
            speaker_id: "npc".to_owned(),
            speaker_name_key: "npc.trader.name".to_owned(),
            text_key: "dlg.trader.offer".to_owned(),
            voice_cue: None,
            actions: Vec::new(),
            next: "end".to_owned(),
        },
    );
    nodes.insert(
        "end".to_owned(),
        DialogueNodeDef::End {
            reason: DialogueEndReason::Completed,
            actions: Vec::new(),
        },
    );
    let dialogue = DialogueGraphDef {
        schema_version: NARRATIVE_SCHEMA_VERSION,
        dialogue_id: "trader".to_owned(),
        entry_node: "start".to_owned(),
        nodes,
    };

    let mut table = LocalizationTable::new();
    table.insert(Locale::EnUs, "npc.trader.name", "Merchant Vera");
    table.insert(
        Locale::EnUs,
        "dlg.trader.offer",
        "Buy {item} for {gold:int}g",
    );
    table.insert(Locale::EnUs, "hud.known_title", "Inventory");
    table.insert(Locale::EnUs, "unused.legacy_banner", "Legacy Event");

    table.insert(Locale::ZhCn, "npc.trader.name", "npc.trader.name");
    table.insert(Locale::ZhCn, "dlg.trader.offer", "花费 {gold} 购买 {item}");
    table.insert(Locale::ZhCn, "hud.known_title", "背包");

    let mut quest = healthy_quest();
    quest.stages.clear();
    quest.stages.insert(
        "done".to_owned(),
        QuestStageDef {
            title_key: "quest.only_en.title".to_owned(),
            kind: QuestStageKind::Terminal(QuestOutcome::Completed),
            objectives: Vec::new(),
            on_enter: Vec::new(),
            transitions: Vec::new(),
        },
    );
    quest.entry_stage = "done".to_owned();
    table.insert(Locale::EnUs, "quest.forge.title", "Forge");
    table.insert(Locale::EnUs, "quest.forge.summary", "Summary");
    table.insert(Locale::EnUs, "quest.only_en.title", "Done");
    table.insert(Locale::ZhCn, "quest.forge.title", "锻造");
    table.insert(Locale::ZhCn, "quest.forge.summary", "摘要");

    let config = NarrativeLintConfig::default().with_known_external_loc_keys(["hud.known_title"]);
    let report = lint_narrative_with_config(&[dialogue], &[quest], &table, &config);

    let missing = report.diagnostics_for_code(NarrativeLintCode::LocMissingKey);
    assert_eq!(missing.len(), 1);
    assert_eq!(missing[0].path, "loc:zh-CN/quest.only_en.title");
    assert_eq!(missing[0].scope, NarrativeLintScope::Localization);

    let unused = report.diagnostics_for_code(NarrativeLintCode::LocUnusedKey);
    assert_eq!(unused.len(), 1);
    assert_eq!(unused[0].path, "loc:unused.legacy_banner");

    let mismatches = report.diagnostics_for_code(NarrativeLintCode::LocPlaceholderMismatch);
    assert_eq!(mismatches.len(), 1);
    assert_eq!(mismatches[0].path, "loc:zh-CN/dlg.trader.offer");

    let leaks = report.diagnostics_for_code(NarrativeLintCode::LocRawKeyLeak);
    assert_eq!(leaks.len(), 2);
    assert!(
        leaks
            .iter()
            .any(|d| d.path == "dialogue:trader/node:start/text_key")
    );
    assert!(
        leaks
            .iter()
            .any(|d| d.path == "loc:zh-CN/npc.trader.name/text")
    );
}

#[test]
fn report_and_json_export_are_bit_identical_across_input_orders_and_buffer_reuse() {
    let d1 = healthy_dialogue_a();
    let d2 = healthy_dialogue_b();
    let mut q1 = healthy_quest();
    q1.quest_id = "quest_alpha".to_owned();
    let mut q2 = healthy_quest();
    q2.quest_id = "quest_beta".to_owned();

    let mut table_a = healthy_loc_table();
    table_a.insert(Locale::EnUs, "orphan.key_z", "Orphan Z");
    table_a.insert(Locale::EnUs, "orphan.key_a", "Orphan A");
    table_a.remove(Locale::ZhCn, "quest.forge.summary");

    let mut table_b = LocalizationTable::new();
    table_b.insert(Locale::ZhCn, "quest.forge.stage_complete", "锻造完成");
    table_b.insert(
        Locale::ZhCn,
        "quest.forge.obj_ore",
        "采集 {count:int} 块星铁",
    );
    table_b.insert(Locale::ZhCn, "quest.forge.stage_collect", "收集矿石");
    table_b.insert(Locale::ZhCn, "quest.forge.title", "锻造之刃");
    table_b.insert(
        Locale::ZhCn,
        "dlg.forge.confirm",
        "给我带 {count:int} 块矿石。",
    );
    table_b.insert(Locale::ZhCn, "dlg.forge.detail", "只有星铁能铸出利刃。");
    table_b.insert(
        Locale::ZhCn,
        "dlg.forge.locked",
        "需要等级 {min_rank:int}。",
    );
    table_b.insert(Locale::ZhCn, "dlg.forge.opt_accept", "我去收集矿石。");
    table_b.insert(Locale::ZhCn, "dlg.forge.opt_loop", "跟我讲讲这座铁匠铺。");
    table_b.insert(
        Locale::ZhCn,
        "dlg.forge.prompt",
        "需要锻造武器吗，{player}？",
    );
    table_b.insert(Locale::ZhCn, "npc.smith.name", "铁匠奥林");
    table_b.insert(Locale::EnUs, "orphan.key_a", "Orphan A");
    table_b.insert(Locale::EnUs, "orphan.key_z", "Orphan Z");
    table_b.insert(Locale::EnUs, "quest.forge.stage_complete", "Blade Forged");
    table_b.insert(
        Locale::EnUs,
        "quest.forge.obj_ore",
        "Mine {count:int} star-iron",
    );
    table_b.insert(Locale::EnUs, "quest.forge.stage_collect", "Collect Ore");
    table_b.insert(
        Locale::EnUs,
        "quest.forge.summary",
        "Gather star-iron for Orin.",
    );
    table_b.insert(Locale::EnUs, "quest.forge.title", "Forge the Blade");
    table_b.insert(
        Locale::EnUs,
        "dlg.forge.confirm",
        "Bring me {count:int} ore.",
    );
    table_b.insert(
        Locale::EnUs,
        "dlg.forge.detail",
        "Only star-iron holds an edge.",
    );
    table_b.insert(
        Locale::EnUs,
        "dlg.forge.locked",
        "Requires rank {min_rank:int}.",
    );
    table_b.insert(
        Locale::EnUs,
        "dlg.forge.opt_accept",
        "I will bring the ore.",
    );
    table_b.insert(
        Locale::EnUs,
        "dlg.forge.opt_loop",
        "Tell me about the forge.",
    );
    table_b.insert(
        Locale::EnUs,
        "dlg.forge.prompt",
        "Need a blade forged, {player}?",
    );
    table_b.insert(Locale::EnUs, "npc.smith.name", "Blacksmith Orin");

    let report_a = lint_narrative(
        &[d1.clone(), d2.clone()],
        &[q1.clone(), q2.clone()],
        &table_a,
    );
    let report_b = lint_narrative(
        &[d2.clone(), d1.clone()],
        &[q2.clone(), q1.clone()],
        &table_b,
    );

    assert_eq!(report_a, report_b);
    assert_eq!(report_a.fingerprint, report_b.fingerprint);
    assert_eq!(report_a.fingerprint_hex(), report_b.fingerprint_hex());

    let json_a = export_narrative_lint_report_json(
        &[d1.clone(), d2.clone()],
        &[q1.clone(), q2.clone()],
        &table_a,
    );
    let json_b = export_narrative_lint_report_json(&[d2, d1], &[q2, q1], &table_b);
    assert_eq!(json_a, json_b);
    assert_eq!(json_a, format_narrative_lint_report_json(&report_a));
    assert!(!json_a.contains("\r\n"));
    assert!(json_a.ends_with("}\n"));

    let mut scratch = String::with_capacity(16_384);
    scratch.push_str("stale-payload-must-be-cleared");
    let cap_before = scratch.capacity();
    let ptr_before = scratch.as_ptr();
    format_narrative_lint_report_json_into(&report_a, &mut scratch);
    assert_eq!(scratch, json_a);
    assert_eq!(scratch.capacity(), cap_before);
    assert_eq!(scratch.as_ptr(), ptr_before);

    export_narrative_lint_report_json_into(
        &[healthy_dialogue_a(), healthy_dialogue_b()],
        &[healthy_quest()],
        &healthy_loc_table(),
        &mut scratch,
    );
    assert_eq!(scratch.capacity(), cap_before);
    assert_eq!(scratch.as_ptr(), ptr_before);
    assert!(scratch.contains("\"is_clean\": true"));

    let cfg = NarrativeLintConfig::default().with_check_unused_loc_keys(false);
    let json_cfg = export_narrative_lint_report_json_with_config(
        &[healthy_dialogue_a(), healthy_dialogue_b()],
        &[healthy_quest()],
        &table_a,
        &cfg,
    );
    export_narrative_lint_report_json_with_config_into(
        &[healthy_dialogue_a(), healthy_dialogue_b()],
        &[healthy_quest()],
        &table_a,
        &cfg,
        &mut scratch,
    );
    assert_eq!(scratch, json_cfg);
    assert!(!json_cfg.contains("W_LOC_UNUSED_KEY"));
}

use unbound_engine_ui::{
    ChoiceLockPolicy, ChoiceOptionDef, DialogueChoiceInput, DialogueGraphDef, DialogueNodeDef,
    DialoguePanelInput, DialogueRuntime, LocalizationTable, NARRATIVE_HUD_AUDIT_DIGEST_DOMAIN,
    NARRATIVE_HUD_SNAPSHOT_DIGEST_DOMAIN, NARRATIVE_HUD_STATE_DIGEST_DOMAIN,
    NARRATIVE_HUD_VIEW_SCHEMA_VERSION, NARRATIVE_SCHEMA_VERSION, NarrativeCommandBuffer,
    NarrativeHudAction, NarrativeHudActionError, NarrativeHudCodecError, NarrativeHudFilter,
    NarrativeHudIntent, NarrativeHudViewModel, NarrativeLocAuditKind, NarrativeLocStatus,
    NarrativeQuestStatus, QuestObjectiveInput, QuestTrackerInput, TableMissingKeyPolicy,
    format_narrative_hud_snapshot_json, format_narrative_hud_snapshot_json_into,
    format_narrative_hud_snapshot_ron, format_narrative_hud_snapshot_ron_into,
    parse_narrative_hud_snapshot_json_strict, parse_narrative_hud_snapshot_ron_strict,
};
use unbound_i18n::Locale;

fn build_fixture_table() -> LocalizationTable {
    let mut table = LocalizationTable::with_fallback_locale(Locale::EnUs);
    table.set_missing_key_policy(TableMissingKeyPolicy::Marker);
    table.insert_batch(
        Locale::EnUs,
        [
            ("npc.archivist.name", "Archivist Lyra"),
            ("dlg.citadel.prompt", "Choose how to unlock the vault."),
            ("dlg.citadel.opt.key", "Use the Astral Key"),
            ("dlg.citadel.opt.force", "Force the mechanism"),
            ("dlg.citadel.opt.retreat", "Step back for now"),
            ("dlg.citadel.lock.need_str", "Requires Strength 18"),
            ("quest.main.title", "Shattered Meridian"),
            ("quest.main.stage.vault", "Enter the Vault"),
            ("quest.main.obj.seal", "Align resonance seals"),
            ("quest.main.obj.relic", "Inspect ancient inscription"),
            ("quest.bounty.title", "Ashwood Bounty"),
            ("quest.bounty.stage.hunt", "Track the stalker"),
            ("quest.bounty.obj.tracks", "Follow ash tracks"),
            ("quest.archive.title", "Old Chronicles"),
            ("quest.archive.stage.done", "Chronicles restored"),
            ("quest.archive.obj.pages", "Deliver lost pages"),
            ("quest.failed.title", "Escort at Dusk"),
            ("quest.failed.stage.lost", "Caravan ambushed"),
            ("quest.abandoned.title", "Forgotten Errand"),
            ("quest.abandoned.stage.drop", "Left behind"),
            ("quest.dormant.title", "Dormant Beacon"),
            ("quest.dormant.stage.wait", "Awaiting signal"),
            ("ui.narrative.quest.status.inactive", "Inactive"),
            ("ui.narrative.quest.status.active", "Active"),
            ("ui.narrative.quest.status.completed", "Completed"),
            ("ui.narrative.quest.status.failed", "Failed"),
            ("ui.narrative.quest.status.abandoned", "Abandoned"),
        ],
    );
    table.insert_batch(
        Locale::ZhCn,
        [
            ("npc.archivist.name", "档案官莱拉"),
            ("dlg.citadel.prompt", "选择开启密室的方式。"),
            ("dlg.citadel.opt.key", "使用星界钥匙"),
            ("dlg.citadel.opt.retreat", "暂时退后"),
            ("quest.main.title", "破碎子午线"),
            ("quest.main.stage.vault", "进入密室"),
            ("quest.main.obj.seal", "校准共鸣封印"),
            ("quest.bounty.title", "灰林悬赏"),
            ("quest.bounty.stage.hunt", "追踪潜行者"),
            ("quest.bounty.obj.tracks", "沿灰烬足迹追踪"),
            ("quest.archive.title", "旧日编年史"),
            ("ui.narrative.quest.status.inactive", "未激活"),
            ("ui.narrative.quest.status.active", "进行中"),
            ("ui.narrative.quest.status.completed", "已完成"),
            ("ui.narrative.quest.status.failed", "已失败"),
            ("ui.narrative.quest.status.abandoned", "已放弃"),
        ],
    );
    table
}

fn build_fixture_dialogue() -> DialoguePanelInput {
    DialoguePanelInput::choice(
        "dlg_citadel_vault",
        "node_vault_choice",
        "npc_archivist",
        "npc.archivist.name",
        "dlg.citadel.prompt",
        vec![
            DialogueChoiceInput::available(2, "opt_retreat", "dlg.citadel.opt.retreat"),
            DialogueChoiceInput::locked(
                1,
                "opt_force",
                "dlg.citadel.opt.force",
                "dlg.citadel.lock.need_str",
            ),
            DialogueChoiceInput::available(0, "opt_key", "dlg.citadel.opt.key"),
        ],
    )
}

fn build_fixture_quests() -> Vec<QuestTrackerInput> {
    vec![
        QuestTrackerInput::new(
            "q_abandoned_errand",
            "quest.abandoned.title",
            "stage_drop",
            NarrativeQuestStatus::Abandoned,
        )
        .with_stage_title_key("quest.abandoned.stage.drop")
        .with_priority(10),
        QuestTrackerInput::new(
            "q_bounty_ashwood",
            "quest.bounty.title",
            "stage_hunt",
            NarrativeQuestStatus::Active,
        )
        .with_stage_title_key("quest.bounty.stage.hunt")
        .with_priority(80)
        .with_objective(QuestObjectiveInput::new(
            "obj_tracks",
            "quest.bounty.obj.tracks",
            1,
            2,
        )),
        QuestTrackerInput::new(
            "q_main_meridian",
            "quest.main.title",
            "stage_vault",
            NarrativeQuestStatus::Active,
        )
        .with_stage_title_key("quest.main.stage.vault")
        .with_priority(120)
        .with_pinned(true)
        .with_objective(QuestObjectiveInput::new(
            "obj_seal",
            "quest.main.obj.seal",
            3,
            4,
        ))
        .with_objective(
            QuestObjectiveInput::new("obj_relic", "quest.main.obj.relic", 1, 1).with_optional(true),
        ),
        QuestTrackerInput::new(
            "q_archive_chronicles",
            "quest.archive.title",
            "stage_done",
            NarrativeQuestStatus::Completed,
        )
        .with_stage_title_key("quest.archive.stage.done")
        .with_priority(50)
        .with_objective(QuestObjectiveInput::new(
            "obj_pages",
            "quest.archive.obj.pages",
            5,
            5,
        )),
        QuestTrackerInput::new(
            "q_failed_escort",
            "quest.failed.title",
            "stage_lost",
            NarrativeQuestStatus::Failed,
        )
        .with_stage_title_key("quest.failed.stage.lost")
        .with_priority(60),
        QuestTrackerInput::new(
            "q_dormant_beacon",
            "quest.dormant.title",
            "stage_wait",
            NarrativeQuestStatus::Inactive,
        )
        .with_stage_title_key("quest.dormant.stage.wait")
        .with_priority(40),
    ]
}

#[test]
fn dialogue_projection_and_illegal_choice_interception_work_deterministically() {
    assert_eq!(NARRATIVE_HUD_VIEW_SCHEMA_VERSION, 1);
    assert_eq!(
        NARRATIVE_HUD_STATE_DIGEST_DOMAIN,
        "unbound-engine-ui.narrative-hud-state.v1"
    );
    assert_eq!(
        NARRATIVE_HUD_SNAPSHOT_DIGEST_DOMAIN,
        "unbound-engine-ui.narrative-hud-snapshot.v1"
    );
    assert_eq!(
        NARRATIVE_HUD_AUDIT_DIGEST_DOMAIN,
        "unbound-engine-ui.narrative-hud-audit.v1"
    );

    let table = build_fixture_table();
    let mut vm = NarrativeHudViewModel::from_inputs(
        Locale::EnUs,
        Some(build_fixture_dialogue()),
        &build_fixture_quests(),
    )
    .expect("construct narrative hud view model");

    let snap = vm.snapshot(&table);
    let panel = snap.dialogue.as_ref().expect("dialogue panel present");
    assert_eq!(panel.speaker.rendered_text, "Archivist Lyra");
    assert_eq!(panel.body.rendered_text, "Choose how to unlock the vault.");
    assert!(!panel.fallback_hit);
    assert!(!panel.missing_degraded);
    assert!(!panel.raw_key_leak_detected);

    // 选项按 (option_index, option_id) 确定性排序
    let option_ids: Vec<&str> = panel.choices.iter().map(|c| c.option_id.as_str()).collect();
    assert_eq!(option_ids, vec!["opt_key", "opt_force", "opt_retreat"]);
    assert!(panel.choices[0].available);
    assert!(!panel.choices[1].available);
    assert_eq!(
        panel.choices[1]
            .lock_hint
            .as_ref()
            .map(|h| h.rendered_text.as_str()),
        Some("Requires Strength 18")
    );

    // 拦截不可用选项
    let err_locked = vm
        .apply_action(
            NarrativeHudAction::SelectDialogueChoice { choice_index: 1 },
            &table,
        )
        .expect_err("locked choice must fail");
    assert!(matches!(
        err_locked,
        NarrativeHudActionError::ChoiceUnavailable {
            option_index: 1,
            ref option_id,
            ..
        } if option_id == "opt_force"
    ));

    // 拦截越界索引
    let err_oob = vm
        .apply_action(
            NarrativeHudAction::SelectDialogueChoice { choice_index: 5 },
            &table,
        )
        .expect_err("out-of-bounds choice must fail");
    assert!(matches!(
        err_oob,
        NarrativeHudActionError::ChoiceIndexOutOfBounds {
            index: 5,
            available: 3
        }
    ));

    // 合法选项输出受控提交意图
    let ok = vm
        .apply_action(
            NarrativeHudAction::SelectDialogueChoice { choice_index: 2 },
            &table,
        )
        .expect("available choice should produce commit intent");
    assert_eq!(
        ok.intent,
        NarrativeHudIntent::CommitDialogueChoice {
            dialogue_id: "dlg_citadel_vault".to_owned(),
            node_id: "node_vault_choice".to_owned(),
            choice_index: 2,
            option_id: "opt_retreat".to_owned(),
        }
    );

    // 非选项节点与无对话场景拦截
    vm.set_dialogue(Some(DialoguePanelInput::line(
        "dlg_citadel_vault",
        "node_intro",
        "npc_archivist",
        "npc.archivist.name",
        "dlg.citadel.prompt",
    )))
    .expect("set line node");
    assert!(matches!(
        vm.apply_action(
            NarrativeHudAction::SelectDialogueChoice { choice_index: 0 },
            &table,
        ),
        Err(NarrativeHudActionError::DialogueNotAtChoiceNode { .. })
    ));

    vm.set_dialogue(None).expect("clear dialogue");
    assert!(matches!(
        vm.apply_action(
            NarrativeHudAction::SelectDialogueChoice { choice_index: 0 },
            &table,
        ),
        Err(NarrativeHudActionError::NoActiveDialogue)
    ));
}

#[test]
fn quest_tracker_sorting_filtering_progress_and_toggling_work() {
    let table = build_fixture_table();
    let mut vm = NarrativeHudViewModel::from_inputs(Locale::EnUs, None, &build_fixture_quests())
        .expect("build view model");

    // 默认追踪优先级最高的置顶活跃任务
    assert_eq!(vm.tracked_quest_id(), Some("q_main_meridian"));

    let snap = vm.snapshot(&table);
    assert_eq!(snap.total_quests, 6);
    assert_eq!(snap.visible_quests, 6);

    // 排序：置顶优先 -> priority 降序 -> tracked -> status -> quest_id
    let ids: Vec<&str> = snap.quests.iter().map(|q| q.quest_id.as_str()).collect();
    assert_eq!(
        ids,
        vec![
            "q_main_meridian",
            "q_bounty_ashwood",
            "q_failed_escort",
            "q_archive_chronicles",
            "q_dormant_beacon",
            "q_abandoned_errand",
        ]
    );

    // 主线任务进度统计：必选目标 3/4 = 750 permille，可选目标不计入必选总数
    let main_card = &snap.quests[0];
    assert!(main_card.pinned);
    assert!(main_card.tracked);
    assert!(main_card.objectives_expanded);
    assert_eq!(main_card.completed_required_objectives, 0);
    assert_eq!(main_card.total_required_objectives, 1);
    assert_eq!(main_card.progress_permille, 750);
    assert_eq!(main_card.objectives.len(), 2);

    // 切换追踪任务 + 折叠目标
    let track_out = vm
        .apply_action(
            NarrativeHudAction::SetTrackedQuest {
                quest_id: Some("q_bounty_ashwood".to_owned()),
            },
            &table,
        )
        .expect("switch tracked quest");
    assert_eq!(
        track_out.intent,
        NarrativeHudIntent::TrackedQuestChanged {
            previous_quest_id: Some("q_main_meridian".to_owned()),
            current_quest_id: Some("q_bounty_ashwood".to_owned()),
        }
    );

    let toggle_out = vm
        .apply_action(
            NarrativeHudAction::ToggleQuestObjectivesExpanded {
                quest_id: "q_main_meridian".to_owned(),
            },
            &table,
        )
        .expect("toggle objectives");
    assert_eq!(
        toggle_out.intent,
        NarrativeHudIntent::QuestObjectivesToggled {
            quest_id: "q_main_meridian".to_owned(),
            expanded: false,
        }
    );
    assert!(
        !toggle_out
            .snapshot
            .quests
            .iter()
            .find(|q| q.quest_id == "q_main_meridian")
            .expect("main quest present")
            .objectives_expanded
    );

    // 过滤：仅活跃 + 隐藏已完成目标
    let filter_out = vm
        .apply_action(
            NarrativeHudAction::SetFilter(
                NarrativeHudFilter::active_only().with_include_completed_objectives(false),
            ),
            &table,
        )
        .expect("apply active filter");
    assert_eq!(filter_out.snapshot.visible_quests, 2);
    let filtered_main = filter_out
        .snapshot
        .quests
        .iter()
        .find(|q| q.quest_id == "q_main_meridian")
        .expect("main quest visible");
    // 可选目标 obj_relic (1/1) 已完成，被过滤隐藏，仅剩 obj_seal (3/4)
    assert_eq!(filtered_main.objectives.len(), 1);
    assert_eq!(filtered_main.objectives[0].objective_id, "obj_seal");

    // 过滤：仅追踪任务
    let tracked_only_out = vm
        .apply_action(
            NarrativeHudAction::SetFilter(NarrativeHudFilter::default().with_tracked_only(true)),
            &table,
        )
        .expect("apply tracked_only filter");
    assert_eq!(tracked_only_out.snapshot.visible_quests, 1);
    assert_eq!(
        tracked_only_out.snapshot.quests[0].quest_id,
        "q_bounty_ashwood"
    );
}

#[test]
fn locale_reprojection_and_loc_audit_capture_fallback_missing_leak_and_invalid_key() {
    let mut table = build_fixture_table();
    // 故意在 zh-CN 中注入疑似裸键泄露（译文等于裸键）
    table.insert(Locale::ZhCn, "quest.main.obj.relic", "quest.main.obj.relic");

    let mut dialogue = build_fixture_dialogue();
    // 故意注入一个在所有语言中均缺失的键和一个非法格式键
    dialogue.body_key = "dlg.citadel.missing_prompt".to_owned();
    dialogue.choices.push(DialogueChoiceInput::available(
        3,
        "opt_bad_key",
        "Bad Key With Spaces!",
    ));

    let mut vm = NarrativeHudViewModel::from_inputs(
        Locale::EnUs,
        Some(dialogue),
        &build_fixture_quests()[..3],
    )
    .expect("build model");

    let zh_outcome = vm
        .apply_action(
            NarrativeHudAction::ReprojectLocale {
                locale: Locale::ZhCn,
            },
            &table,
        )
        .expect("reproject to zh-CN");
    assert_eq!(
        zh_outcome.intent,
        NarrativeHudIntent::LocaleReprojected {
            previous_locale: "en-US".to_owned(),
            current_locale: "zh-CN".to_owned(),
        }
    );

    let snap = zh_outcome.snapshot;
    let dlg = snap.dialogue.as_ref().expect("dialogue present");
    assert_eq!(dlg.speaker.rendered_text, "档案官莱拉");
    assert_eq!(dlg.speaker.status, NarrativeLocStatus::Exact);
    assert!(dlg.fallback_hit);
    assert!(dlg.missing_degraded);
    assert_eq!(dlg.body.status, NarrativeLocStatus::MissingKey);
    assert!(dlg.body.missing_degraded);

    // 审计报告应准确捕获缺键、回退、裸键泄露与非法键格式
    assert!(snap.loc_audit.missing_key_count >= 2);
    assert!(snap.loc_audit.fallback_count >= 1);
    assert!(snap.loc_audit.raw_key_leak_count >= 1);
    assert_eq!(snap.loc_audit.invalid_key_count, 1);
    assert!(snap.loc_audit.has_errors());
    assert!(!snap.loc_audit.is_clean());
    assert!(
        snap.loc_audit
            .findings
            .iter()
            .any(|f| f.kind == NarrativeLocAuditKind::MissingKey && f.slot_path == "dialogue.body")
    );
    assert!(
        snap.loc_audit
            .findings
            .iter()
            .any(|f| f.kind == NarrativeLocAuditKind::RawKeyLeak
                && f.key == "quest.main.obj.relic")
    );
    assert!(
        snap.loc_audit
            .findings
            .iter()
            .any(|f| f.kind == NarrativeLocAuditKind::InvalidKeyFormat
                && f.key == "Bad Key With Spaces!")
    );
    assert!(snap.verify_digest());
}

#[test]
fn ron_json_roundtrip_into_buffer_and_input_order_determinism() {
    let table = build_fixture_table();

    let quests_a = build_fixture_quests();
    let mut quests_b = quests_a.clone();
    quests_b.reverse();
    for quest in &mut quests_b {
        quest.objectives.reverse();
    }

    let dlg_a = build_fixture_dialogue();
    let mut dlg_b = dlg_a.clone();
    dlg_b.choices.reverse();

    let vm_a = NarrativeHudViewModel::from_inputs(Locale::ZhCn, Some(dlg_a), &quests_a)
        .expect("build vm_a");
    let vm_b = NarrativeHudViewModel::from_inputs(Locale::ZhCn, Some(dlg_b), &quests_b)
        .expect("build vm_b");

    // 跨输入顺序状态摘要与快照逐字节一致
    assert_eq!(vm_a.state_digest(), vm_b.state_digest());
    let snap_a = vm_a.snapshot(&table);
    let snap_b = vm_b.snapshot(&table);
    assert_eq!(snap_a, snap_b);
    assert_eq!(snap_a.digest_blake3, snap_b.digest_blake3);

    // JSON 与 *_into 逐字节一致 + 严格往返
    let json_a = format_narrative_hud_snapshot_json(&snap_a);
    let json_b = format_narrative_hud_snapshot_json(&snap_b);
    assert_eq!(json_a, json_b);
    assert!(!json_a.contains("\r\n"));

    let mut json_buf = String::from("stale-buffer-content-to-be-cleared");
    format_narrative_hud_snapshot_json_into(&snap_a, &mut json_buf);
    assert_eq!(json_a, json_buf);

    let parsed_json = parse_narrative_hud_snapshot_json_strict(&json_a).expect("parse json strict");
    assert_eq!(parsed_json, snap_a);
    assert!(parsed_json.verify_digest());

    // RON 与 *_into 逐字节一致 + 严格往返
    let ron_a = format_narrative_hud_snapshot_ron(&snap_a);
    let ron_b = format_narrative_hud_snapshot_ron(&snap_b);
    assert_eq!(ron_a, ron_b);
    assert!(!ron_a.contains("\r\n"));

    let mut ron_buf = String::from("stale-ron-buffer");
    format_narrative_hud_snapshot_ron_into(&snap_a, &mut ron_buf);
    assert_eq!(ron_a, ron_buf);

    let parsed_ron = parse_narrative_hud_snapshot_ron_strict(&ron_a).expect("parse ron strict");
    assert_eq!(parsed_ron, snap_a);
    assert!(parsed_ron.verify_digest());

    // 严格拒绝未知字段、版本不匹配与指纹篡改
    let unknown_ron = ron_a.replacen(
        "schema_version: 1,",
        "schema_version: 1,\n  unexpected_extra: 42,",
        1,
    );
    assert!(matches!(
        parse_narrative_hud_snapshot_ron_strict(&unknown_ron),
        Err(NarrativeHudCodecError::UnknownField { .. })
    ));

    let bad_ver_json = json_a.replacen("\"schema_version\": 1,", "\"schema_version\": 99,", 1);
    assert!(matches!(
        parse_narrative_hud_snapshot_json_strict(&bad_ver_json),
        Err(NarrativeHudCodecError::UnsupportedSchemaVersion {
            found: 99,
            expected: 1,
            ..
        })
    ));

    let tampered_json = json_a.replacen("\"visible_quests\": 6,", "\"visible_quests\": 5,", 1);
    assert!(matches!(
        parse_narrative_hud_snapshot_json_strict(&tampered_json),
        Err(NarrativeHudCodecError::DigestMismatch { .. })
    ));
}

#[test]
fn adapts_runtime_dialogue_view_into_hud_projection() {
    let table = build_fixture_table();
    let mut nodes = std::collections::BTreeMap::new();
    nodes.insert(
        "node_choice".to_owned(),
        DialogueNodeDef::Choice {
            speaker_id: "npc_archivist".to_owned(),
            speaker_name_key: "npc.archivist.name".to_owned(),
            prompt_key: "dlg.citadel.prompt".to_owned(),
            options: vec![
                ChoiceOptionDef {
                    option_id: "opt_key".to_owned(),
                    label_key: "dlg.citadel.opt.key".to_owned(),
                    condition: None,
                    lock_policy: ChoiceLockPolicy::Hide,
                    actions: Vec::new(),
                    next: "node_end".to_owned(),
                },
                ChoiceOptionDef {
                    option_id: "opt_retreat".to_owned(),
                    label_key: "dlg.citadel.opt.retreat".to_owned(),
                    condition: None,
                    lock_policy: ChoiceLockPolicy::Hide,
                    actions: Vec::new(),
                    next: "node_end".to_owned(),
                },
            ],
        },
    );
    nodes.insert(
        "node_end".to_owned(),
        DialogueNodeDef::End {
            reason: unbound_engine_ui::DialogueEndReason::Completed,
            actions: Vec::new(),
        },
    );

    let graph = DialogueGraphDef {
        schema_version: NARRATIVE_SCHEMA_VERSION,
        dialogue_id: "dlg_citadel_vault".to_owned(),
        entry_node: "node_choice".to_owned(),
        nodes,
    };

    let mut runtime = DialogueRuntime::new(42);
    runtime.register_graph(graph).expect("register graph");
    let tags = unbound_engine_core::GameplayTagSet::new();
    let mut commands = NarrativeCommandBuffer::default();
    runtime
        .start_dialogue("dlg_citadel_vault", &tags, None, None, &mut commands)
        .expect("start dialogue");

    let placeholders = std::collections::BTreeMap::new();
    let rt_view = runtime
        .current_view(Locale::EnUs, &table, &placeholders, &tags, None, None)
        .expect("resolve dialogue view")
        .expect("active dialogue view");

    let panel_input = DialoguePanelInput::from_dialogue_view(&rt_view);
    let mut vm = NarrativeHudViewModel::from_inputs(Locale::EnUs, Some(panel_input), &[])
        .expect("build vm from runtime dialogue view");

    let en_snap = vm.snapshot(&table);
    assert_eq!(
        en_snap.dialogue.as_ref().expect("dlg").choices[0]
            .label
            .rendered_text,
        "Use the Astral Key"
    );

    let zh_snap = vm.reproject_locale(Locale::ZhCn, &table);
    assert_eq!(
        zh_snap.dialogue.as_ref().expect("dlg").choices[0]
            .label
            .rendered_text,
        "使用星界钥匙"
    );
    assert!(zh_snap.loc_audit.is_clean());
}

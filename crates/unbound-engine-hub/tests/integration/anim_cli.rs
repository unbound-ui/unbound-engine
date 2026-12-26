use std::fs;

use unbound_engine_hub::{
    E_AG_DANGLING_REF, E_AG_POSE_DAG_CYCLE, E_AG_SCHEMA_VERSION, E_AG_ZERO_TIME_TRANSITION_CYCLE,
    E_BP_STATIC_FEEDBACK_LOOP, EXIT_ANIM_CHECK_FAILED, EXIT_INVALID_ARGS, HubError,
    W_AG_UNREACHABLE_STATE, run_hub_args,
};

use super::{TempDir, parse_json};

const VALID_ANIM_GRAPH_RON: &str = r#"AnimGraphAssetDef(
    schema_version: 1,
    graph_id: "hero_locomotion_v1",
    skeleton_ref: "skeletons/humanoid_base.skel.ron",
    clips: {
        "idle": "clips/hero_idle.gltf#0",
        "attack_slash": "clips/hero_slash.gltf#0",
    },
    bone_masks: {},
    parameters: {
        "speed": AnimParamDef(kind: Float, default: Float(0.0)),
        "attack_trigger": AnimParamDef(kind: Trigger, default: Trigger(false)),
    },
    blackboard_bindings: [
        BlackboardParamBindingDef(
            blackboard_key: "locomotion.speed",
            target_param: "speed",
            conversion: F64ToF32Clamp(min: 0.0, max: 20.0),
        ),
    ],
    root_node: "final_out",
    nodes: {
        "idle_clip": ClipPlayer(clip_key: "idle", looping: true, speed: 1.0),
        "attack_clip": ClipPlayer(clip_key: "attack_slash", looping: false, speed: 1.0),
        "loco_sm": StateMachine(StateMachineDef(
            entry_state: "idle",
            min_transition_interval_sec: 0.05,
            states: {
                "idle": AnimGraphStateDef(
                    pose_node: "idle_clip",
                    looping: true,
                    speed: 1.0,
                    enter_events: [],
                    exit_events: [],
                ),
                "attack": AnimGraphStateDef(
                    pose_node: "attack_clip",
                    looping: false,
                    speed: 1.0,
                    enter_events: [],
                    exit_events: [],
                ),
            },
            transitions: [
                GraphTransitionDef(
                    rule_id: "to_attack",
                    from: Some("idle"),
                    to: "attack",
                    priority: 100,
                    crossfade_sec: 0.08,
                    exit_time: None,
                    interruptible: false,
                    allow_self_transition: false,
                    condition: TriggerFired("attack_trigger"),
                ),
            ],
        )),
        "final_out": OutputPose(source: "loco_sm"),
    },
    editor_layout: None,
)"#;

const VALID_EVENT_BP_RON: &str = r#"EventBlueprintAssetDef(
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
            guard: HasGameplayTag("state.combat.armed"),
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
                WriteBlackboard(key: "combat.last_swing_tick", value: CurrentSimTick),
            ],
        ),
    ],
)"#;

#[test]
fn anim_check_passes_valid_directory_with_byte_deterministic_json() {
    let dir = TempDir::new("anim_check_ok");
    let anim_dir = dir.path().join("anim");
    fs::create_dir_all(&anim_dir).expect("mkdir anim");
    fs::write(anim_dir.join("hero.animgraph.ron"), VALID_ANIM_GRAPH_RON).expect("write animgraph");
    fs::write(anim_dir.join("combat.eventbp.ron"), VALID_EVENT_BP_RON).expect("write eventbp");

    let target = anim_dir.to_string_lossy().into_owned();
    let json_a = run_hub_args(["anim-check", &target, "--json"]).expect("first anim-check");
    let json_b = run_hub_args(["anim-check", &target, "--json"]).expect("second anim-check");
    assert_eq!(json_a, json_b, "anim-check --json must be deterministic");

    let parsed = parse_json(&json_a);
    let obj = parsed.as_object().expect("json object");
    assert_eq!(
        obj.get("command").and_then(|v| v.as_str().ok()),
        Some("anim-check")
    );
    assert_eq!(obj.get("status").and_then(|v| v.as_str().ok()), Some("ok"));
    assert_eq!(
        obj.get("files_checked").and_then(|v| v.as_u64().ok()),
        Some(2)
    );
    assert_eq!(
        obj.get("anim_graph_count").and_then(|v| v.as_u64().ok()),
        Some(1)
    );
    assert_eq!(
        obj.get("event_blueprint_count")
            .and_then(|v| v.as_u64().ok()),
        Some(1)
    );
    assert_eq!(
        obj.get("error_count").and_then(|v| v.as_u64().ok()),
        Some(0)
    );
    assert_eq!(
        obj.get("warning_count").and_then(|v| v.as_u64().ok()),
        Some(0)
    );

    let text = run_hub_args(["anim-check", &target]).expect("plain text anim-check");
    assert!(text.contains("anim-check: status=ok"), "text: {text}");
}

#[test]
fn anim_check_reports_cycles_dangling_refs_feedback_loops_and_strict_warnings() {
    let dir = TempDir::new("anim_check_defects");

    // 1. Pose DAG cycle + dangling clip + zero-time Always cycle + unreachable state
    let bad_graph = r#"AnimGraphAssetDef(
        schema_version: 1,
        graph_id: "broken_graph",
        skeleton_ref: "skeletons/base.skel.ron",
        clips: {},
        bone_masks: {},
        parameters: {},
        blackboard_bindings: [],
        root_node: "c1",
        nodes: {
            "c1": PoseCache(source: "c2"),
            "c2": PoseCache(source: "c1"),
            "missing_clip": ClipPlayer(clip_key: "nope", looping: true, speed: 1.0),
            "sm": StateMachine(StateMachineDef(
                entry_state: "a",
                min_transition_interval_sec: 0.0,
                states: {
                    "a": AnimGraphStateDef(pose_node: "missing_clip", looping: true, speed: 1.0, enter_events: [], exit_events: []),
                    "b": AnimGraphStateDef(pose_node: "missing_clip", looping: true, speed: 1.0, enter_events: [], exit_events: []),
                    "orphan": AnimGraphStateDef(pose_node: "missing_clip", looping: true, speed: 1.0, enter_events: [], exit_events: []),
                },
                transitions: [
                    GraphTransitionDef(rule_id: "ab", from: Some("a"), to: "b", priority: 1, crossfade_sec: 0.0, exit_time: None, interruptible: true, allow_self_transition: false, condition: Always),
                    GraphTransitionDef(rule_id: "ba", from: Some("b"), to: "a", priority: 1, crossfade_sec: 0.0, exit_time: None, interruptible: true, allow_self_transition: false, condition: Always),
                ],
            )),
        },
        editor_layout: None,
    )"#;
    let bad_graph_path = dir.path().join("broken.animgraph.ron");
    fs::write(&bad_graph_path, bad_graph).expect("write broken graph");
    let bad_graph_str = bad_graph_path.to_string_lossy().into_owned();

    let err =
        run_hub_args(["anim-check", &bad_graph_str, "--json"]).expect_err("broken graph must fail");
    assert_eq!(err.exit_code(), EXIT_ANIM_CHECK_FAILED);
    let HubError::AnimCheckFailed { report, .. } = err else {
        panic!("expected AnimCheckFailed");
    };
    assert!(report.contains(E_AG_POSE_DAG_CYCLE), "report: {report}");
    assert!(report.contains(E_AG_DANGLING_REF), "report: {report}");
    assert!(
        report.contains(E_AG_ZERO_TIME_TRANSITION_CYCLE),
        "report: {report}"
    );
    assert!(report.contains(W_AG_UNREACHABLE_STATE), "report: {report}");

    // 2. EventBlueprint static feedback loop
    let bad_bp = r#"EventBlueprintAssetDef(
        schema_version: 1,
        blueprint_id: "loop_bp",
        rules: [
            EventBlueprintRuleDef(
                rule_id: "loop_rule",
                priority: 10,
                trigger: OnBlackboardChanged(key: "combat.stamina"),
                guard: Always,
                cooldown_ticks: 0,
                actions: [
                    WriteBlackboard(key: "combat.stamina", value: Literal(F64(0.0))),
                ],
            ),
        ],
    )"#;
    let bad_bp_path = dir.path().join("loop.eventbp.ron");
    fs::write(&bad_bp_path, bad_bp).expect("write bad bp");
    let bad_bp_str = bad_bp_path.to_string_lossy().into_owned();

    let bp_err =
        run_hub_args(["anim-check", &bad_bp_str, "--json"]).expect_err("feedback loop must fail");
    assert_eq!(bp_err.exit_code(), EXIT_ANIM_CHECK_FAILED);
    let HubError::AnimCheckFailed {
        report: bp_report, ..
    } = bp_err
    else {
        panic!("expected AnimCheckFailed");
    };
    assert!(
        bp_report.contains(E_BP_STATIC_FEEDBACK_LOOP),
        "bp_report: {bp_report}"
    );

    // 3. Unknown field rejected with E_AG_SCHEMA_VERSION
    let unknown_field_path = dir.path().join("unknown.animgraph.ron");
    fs::write(
        &unknown_field_path,
        "AnimGraphAssetDef(schema_version: 1, graph_id: \"u\", rogue_field: 1, root_node: \"n\", nodes: {})",
    )
    .expect("write unknown field graph");
    let unknown_str = unknown_field_path.to_string_lossy().into_owned();
    let uf_err =
        run_hub_args(["anim-check", &unknown_str, "--json"]).expect_err("unknown field must fail");
    assert_eq!(uf_err.exit_code(), EXIT_ANIM_CHECK_FAILED);
    assert!(uf_err.to_string().contains(E_AG_SCHEMA_VERSION));

    // 4. Warning-only graph passes normally, fails under --strict
    let warn_graph = r#"AnimGraphAssetDef(
        schema_version: 1,
        graph_id: "warn_only",
        skeleton_ref: "skeletons/base.skel.ron",
        clips: { "idle": "clips/idle.gltf#0" },
        bone_masks: {},
        parameters: {},
        blackboard_bindings: [],
        root_node: "out",
        nodes: {
            "idle_clip": ClipPlayer(clip_key: "idle", looping: true, speed: 1.0),
            "sm": StateMachine(StateMachineDef(
                entry_state: "idle",
                min_transition_interval_sec: 0.0,
                states: {
                    "idle": AnimGraphStateDef(pose_node: "idle_clip", looping: true, speed: 1.0, enter_events: [], exit_events: []),
                    "unused": AnimGraphStateDef(pose_node: "idle_clip", looping: true, speed: 1.0, enter_events: [], exit_events: []),
                },
                transitions: [],
            )),
            "out": OutputPose(source: "sm"),
        },
        editor_layout: None,
    )"#;
    let warn_path = dir.path().join("warn.animgraph.ron");
    fs::write(&warn_path, warn_graph).expect("write warn graph");
    let warn_str = warn_path.to_string_lossy().into_owned();

    let non_strict = run_hub_args(["anim-check", &warn_str, "--json"])
        .expect("warning-only graph should pass without --strict");
    assert!(non_strict.contains(W_AG_UNREACHABLE_STATE));

    let strict_err = run_hub_args(["anim-check", &warn_str, "--strict", "--json"])
        .expect_err("warning-only graph must fail under --strict");
    assert_eq!(strict_err.exit_code(), EXIT_ANIM_CHECK_FAILED);

    // 5. Missing args returns EXIT_INVALID_ARGS
    let bad_args = run_hub_args(["anim-check"]).expect_err("missing target must fail");
    assert_eq!(bad_args.exit_code(), EXIT_INVALID_ARGS);
}

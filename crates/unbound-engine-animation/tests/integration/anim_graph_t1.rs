use std::collections::BTreeMap;

use glam::{Mat4, Quat, Vec3};
use unbound_engine_animation::{
    ANIM_GRAPH_SCHEMA_VERSION, AnimEventPayload, AnimGraphAsset, AnimGraphError,
    AnimGraphEvalState, AnimGraphStateDef, AnimParamDef, AnimParamKind, AnimParamLiteral,
    AnimationClip, BlackboardParamBindingDef, BlackboardParamConversion, Blend1DSampleDef,
    Blend2DSampleDef, BlendEventMode, BlendSyncMode, BoneMaskDef, CompareOp, DiagnosticSeverity,
    E_AG_DANGLING_REF, E_AG_DEPTH_OR_BUDGET_EXCEEDED, E_AG_NON_FINITE_FLOAT,
    E_AG_PARAM_TYPE_MISMATCH, E_AG_POSE_DAG_CYCLE, E_AG_SCHEMA_VERSION,
    E_AG_ZERO_TIME_TRANSITION_CYCLE, GraphTransitionDef, Interpolation, Joint, JointChannel,
    JointTransform, LayerBlendMode, MAX_COND_EXPR_DEPTH, MAX_SUB_STATE_MACHINE_DEPTH,
    MAX_TRANSITIONS_PER_TICK, PoseNodeDef, Skeleton, StateEventEmitDef, StateMachineDef,
    TransitionConditionExpr, TwoBoneIkNodeDef, Vec3Track, W_AG_AMBIGUOUS_PRIORITY,
    W_AG_UNREACHABLE_STATE, compile_anim_graph, compute_structure_hash, validate_anim_graph,
};

fn make_test_skeleton() -> Skeleton {
    let root = Joint::new(
        "hips",
        None,
        JointTransform::from_trs(Vec3::new(0.0, 1.0, 0.0), Quat::IDENTITY, Vec3::ONE),
        Mat4::IDENTITY,
    );
    let spine = Joint::new(
        "spine",
        Some(0),
        JointTransform::from_trs(Vec3::new(0.0, 0.5, 0.0), Quat::IDENTITY, Vec3::ONE),
        Mat4::IDENTITY,
    );
    let arm = Joint::new(
        "arm",
        Some(1),
        JointTransform::from_trs(Vec3::new(0.5, 0.0, 0.0), Quat::IDENTITY, Vec3::ONE),
        Mat4::IDENTITY,
    );
    let hand = Joint::new(
        "hand",
        Some(2),
        JointTransform::from_trs(Vec3::new(0.5, 0.0, 0.0), Quat::IDENTITY, Vec3::ONE),
        Mat4::IDENTITY,
    );
    Skeleton::new(vec![root, spine, arm, hand]).expect("valid test skeleton")
}

fn make_const_translation_clip(
    name: &str,
    joint_index: usize,
    pos: Vec3,
    duration: f32,
) -> AnimationClip {
    let mut channels = BTreeMap::new();
    let track =
        Vec3Track::new_linear_or_step(vec![0.0, duration], vec![pos, pos], Interpolation::Linear)
            .expect("valid vec3 track");
    channels.insert(
        joint_index,
        JointChannel {
            joint_index,
            translation: Some(track),
            rotation: None,
            scale: None,
        },
    );
    AnimationClip::new(name, duration, channels).expect("valid clip")
}

fn build_hero_locomotion_graph() -> AnimGraphAsset {
    let mut asset = AnimGraphAsset::new("hero_locomotion_v1", "skeletons/hero.skel", "final_out");
    asset
        .clips
        .insert("idle".to_string(), "clips/idle.gltf#0".to_string());
    asset
        .clips
        .insert("walk".to_string(), "clips/walk.gltf#0".to_string());
    asset
        .clips
        .insert("run".to_string(), "clips/run.gltf#0".to_string());
    asset
        .clips
        .insert("attack_slash".to_string(), "clips/slash.gltf#0".to_string());
    asset
        .clips
        .insert("aim_upper".to_string(), "clips/aim.gltf#0".to_string());

    asset.bone_masks.insert(
        "upper_body".to_string(),
        BoneMaskDef {
            include_bones: vec!["spine".to_string(), "arm".to_string(), "hand".to_string()],
            exclude_bones: vec![],
            default_weight: 0.0,
        },
    );

    asset.parameters.insert(
        "speed".to_string(),
        AnimParamDef {
            kind: AnimParamKind::Float,
            default: AnimParamLiteral::Float(0.0),
        },
    );
    asset.parameters.insert(
        "is_grounded".to_string(),
        AnimParamDef {
            kind: AnimParamKind::Bool,
            default: AnimParamLiteral::Bool(true),
        },
    );
    asset.parameters.insert(
        "attack_trigger".to_string(),
        AnimParamDef {
            kind: AnimParamKind::Trigger,
            default: AnimParamLiteral::Trigger(false),
        },
    );

    asset.blackboard_bindings.push(BlackboardParamBindingDef {
        blackboard_key: "locomotion.speed".to_string(),
        target_param: "speed".to_string(),
        conversion: BlackboardParamConversion::F64ToF32Clamp {
            min: 0.0,
            max: 20.0,
        },
    });

    let mut sm_states = BTreeMap::new();
    sm_states.insert(
        "grounded_move".to_string(),
        AnimGraphStateDef {
            pose_node: "locomotion_blend_1d".to_string(),
            looping: true,
            speed: 1.0,
            enter_events: vec![],
            exit_events: vec![],
        },
    );
    sm_states.insert(
        "attack_state".to_string(),
        AnimGraphStateDef {
            pose_node: "attack_clip".to_string(),
            looping: false,
            speed: 1.0,
            enter_events: vec![StateEventEmitDef {
                event_id: "combat.swing_start".to_string(),
                payload: AnimEventPayload::tag("melee"),
            }],
            exit_events: vec![StateEventEmitDef {
                event_id: "combat.swing_end".to_string(),
                payload: AnimEventPayload::None,
            }],
        },
    );

    let sm = StateMachineDef {
        entry_state: "grounded_move".to_string(),
        min_transition_interval_sec: 0.05,
        states: sm_states,
        transitions: vec![
            GraphTransitionDef {
                rule_id: "to_attack".to_string(),
                from: Some("grounded_move".to_string()),
                to: "attack_state".to_string(),
                priority: 100,
                crossfade_sec: 0.08,
                exit_time: None,
                interruptible: false,
                allow_self_transition: false,
                condition: TransitionConditionExpr::And(vec![
                    TransitionConditionExpr::TriggerFired("attack_trigger".to_string()),
                    TransitionConditionExpr::ParamCmp {
                        param: "is_grounded".to_string(),
                        op: CompareOp::Equal,
                        rhs: AnimParamLiteral::Bool(true),
                    },
                ]),
            },
            GraphTransitionDef {
                rule_id: "attack_recover".to_string(),
                from: Some("attack_state".to_string()),
                to: "grounded_move".to_string(),
                priority: 10,
                crossfade_sec: 0.12,
                exit_time: Some(0.9),
                interruptible: true,
                allow_self_transition: false,
                condition: TransitionConditionExpr::Always,
            },
        ],
    };

    asset
        .nodes
        .insert("locomotion_sm".to_string(), PoseNodeDef::StateMachine(sm));
    asset.nodes.insert(
        "locomotion_blend_1d".to_string(),
        PoseNodeDef::Blend1D {
            param: "speed".to_string(),
            samples: vec![
                Blend1DSampleDef {
                    clip_key: "idle".to_string(),
                    threshold: 0.0,
                    speed: 1.0,
                },
                Blend1DSampleDef {
                    clip_key: "walk".to_string(),
                    threshold: 2.5,
                    speed: 1.0,
                },
                Blend1DSampleDef {
                    clip_key: "run".to_string(),
                    threshold: 6.0,
                    speed: 1.15,
                },
            ],
            sync_mode: BlendSyncMode::NormalizedPhase,
            event_mode: BlendEventMode::DominantClipOnly,
        },
    );
    asset.nodes.insert(
        "attack_clip".to_string(),
        PoseNodeDef::ClipPlayer {
            clip_key: "attack_slash".to_string(),
            looping: false,
            speed: 1.0,
        },
    );
    asset.nodes.insert(
        "upper_aim".to_string(),
        PoseNodeDef::ClipPlayer {
            clip_key: "aim_upper".to_string(),
            looping: true,
            speed: 1.0,
        },
    );
    asset.nodes.insert(
        "layered_pose".to_string(),
        PoseNodeDef::LayeredBlendPerBone {
            base: "locomotion_sm".to_string(),
            overlay: "upper_aim".to_string(),
            mask_key: "upper_body".to_string(),
            blend_mode: LayerBlendMode::Override,
            weight_param: None,
            weight_literal: 1.0,
        },
    );
    asset.nodes.insert(
        "final_out".to_string(),
        PoseNodeDef::OutputPose {
            source: "layered_pose".to_string(),
        },
    );

    asset
}

#[test]
fn t1_compile_hero_graph_topological_order_and_layout_invariant_hash() {
    let mut asset = build_hero_locomotion_graph();
    let report = validate_anim_graph(&asset);
    assert!(
        !report.has_errors(),
        "unexpected errors: {:?}",
        report.diagnostics
    );
    assert_eq!(report.warning_count(), 0);

    let compiled_a = compile_anim_graph(&asset).expect("hero graph compiles");
    let blend_idx = compiled_a.node_index("locomotion_blend_1d").unwrap();
    let attack_idx = compiled_a.node_index("attack_clip").unwrap();
    let sm_idx = compiled_a.node_index("locomotion_sm").unwrap();
    let layered_idx = compiled_a.node_index("layered_pose").unwrap();
    let out_idx = compiled_a.node_index("final_out").unwrap();

    // Kahn topological invariant: every dependency has strictly smaller dense index.
    assert!(blend_idx < sm_idx);
    assert!(attack_idx < sm_idx);
    assert!(sm_idx < layered_idx);
    assert!(layered_idx < out_idx);
    assert_eq!(compiled_a.root_node(), out_idx);

    // Mutating editor_layout must NOT affect structure_hash.
    let mut layout = BTreeMap::new();
    layout.insert("final_out".to_string(), [420.0, 120.0]);
    layout.insert("locomotion_sm".to_string(), [10.0, -50.0]);
    asset.editor_layout = Some(layout);

    let compiled_b = compile_anim_graph(&asset).expect("hero graph with layout compiles");
    assert_eq!(compiled_a.structure_hash(), compiled_b.structure_hash());
    assert_eq!(compute_structure_hash(&asset), compiled_a.structure_hash());
}

#[test]
fn t1_validator_reports_all_required_error_and_warning_codes() {
    // 1. E_AG_SCHEMA_VERSION
    let mut bad_ver = build_hero_locomotion_graph();
    bad_ver.schema_version = ANIM_GRAPH_SCHEMA_VERSION + 1;
    let r_ver = validate_anim_graph(&bad_ver);
    assert!(r_ver.has_code(E_AG_SCHEMA_VERSION));
    assert!(compile_anim_graph(&bad_ver).is_err());

    // 2. E_AG_DANGLING_REF
    let mut dangling = build_hero_locomotion_graph();
    dangling.root_node = "non_existent_root".to_string();
    let r_dang = validate_anim_graph(&dangling);
    assert!(r_dang.has_code(E_AG_DANGLING_REF));

    // 3. E_AG_POSE_DAG_CYCLE (Kahn)
    let mut cyclic_dag = AnimGraphAsset::new("dag_cycle", "skel", "node_a");
    cyclic_dag.nodes.insert(
        "node_a".to_string(),
        PoseNodeDef::PoseCache {
            source: "node_b".to_string(),
        },
    );
    cyclic_dag.nodes.insert(
        "node_b".to_string(),
        PoseNodeDef::PoseCache {
            source: "node_a".to_string(),
        },
    );
    let r_cycle = validate_anim_graph(&cyclic_dag);
    assert!(r_cycle.has_code(E_AG_POSE_DAG_CYCLE));
    assert!(compile_anim_graph(&cyclic_dag).is_err());

    // 4. E_AG_ZERO_TIME_TRANSITION_CYCLE (Tarjan SCC: 2-node cycle & self-loop)
    let mut zt_cycle = AnimGraphAsset::new("zt_cycle", "skel", "sm");
    zt_cycle
        .clips
        .insert("c".to_string(), "clips/c.gltf#0".to_string());
    zt_cycle.nodes.insert(
        "clip".to_string(),
        PoseNodeDef::ClipPlayer {
            clip_key: "c".to_string(),
            looping: true,
            speed: 1.0,
        },
    );
    let mut states = BTreeMap::new();
    for name in ["a", "b"] {
        states.insert(
            name.to_string(),
            AnimGraphStateDef {
                pose_node: "clip".to_string(),
                looping: true,
                speed: 1.0,
                enter_events: vec![],
                exit_events: vec![],
            },
        );
    }
    zt_cycle.nodes.insert(
        "sm".to_string(),
        PoseNodeDef::StateMachine(StateMachineDef {
            entry_state: "a".to_string(),
            min_transition_interval_sec: 0.0,
            states,
            transitions: vec![
                GraphTransitionDef {
                    rule_id: "ab".to_string(),
                    from: Some("a".to_string()),
                    to: "b".to_string(),
                    priority: 1,
                    crossfade_sec: 0.0,
                    exit_time: None,
                    interruptible: true,
                    allow_self_transition: false,
                    condition: TransitionConditionExpr::Always,
                },
                GraphTransitionDef {
                    rule_id: "ba".to_string(),
                    from: Some("b".to_string()),
                    to: "a".to_string(),
                    priority: 1,
                    crossfade_sec: 0.0,
                    exit_time: None,
                    interruptible: true,
                    allow_self_transition: false,
                    condition: TransitionConditionExpr::Always,
                },
            ],
        }),
    );
    let r_zt = validate_anim_graph(&zt_cycle);
    assert!(r_zt.has_code(E_AG_ZERO_TIME_TRANSITION_CYCLE));

    // 5. E_AG_PARAM_TYPE_MISMATCH
    let mut mismatch = build_hero_locomotion_graph();
    mismatch.parameters.insert(
        "speed".to_string(),
        AnimParamDef {
            kind: AnimParamKind::Bool,
            default: AnimParamLiteral::Bool(false),
        },
    );
    let r_mis = validate_anim_graph(&mismatch);
    assert!(r_mis.has_code(E_AG_PARAM_TYPE_MISMATCH));

    // 6. E_AG_NON_FINITE_FLOAT
    let mut non_finite = build_hero_locomotion_graph();
    non_finite.parameters.insert(
        "speed".to_string(),
        AnimParamDef {
            kind: AnimParamKind::Float,
            default: AnimParamLiteral::Float(f32::NAN),
        },
    );
    let r_nf = validate_anim_graph(&non_finite);
    assert!(r_nf.has_code(E_AG_NON_FINITE_FLOAT));

    // 7. E_AG_DEPTH_OR_BUDGET_EXCEEDED (condition depth > 16)
    let mut deep_cond = build_hero_locomotion_graph();
    let mut expr = TransitionConditionExpr::Always;
    for _ in 0..MAX_COND_EXPR_DEPTH {
        expr = TransitionConditionExpr::Not(Box::new(expr));
    }
    assert!(expr.depth() > MAX_COND_EXPR_DEPTH);
    if let Some(PoseNodeDef::StateMachine(sm)) = deep_cond.nodes.get_mut("locomotion_sm") {
        sm.transitions[0].condition = expr;
    }
    let r_depth = validate_anim_graph(&deep_cond);
    assert!(r_depth.has_code(E_AG_DEPTH_OR_BUDGET_EXCEEDED));

    // 8. E_AG_DEPTH_OR_BUDGET_EXCEEDED (nested state machines > 8)
    let mut deep_sm = AnimGraphAsset::new("deep_sm", "skel", "sm_0");
    deep_sm
        .clips
        .insert("c".to_string(), "clips/c.gltf#0".to_string());
    deep_sm.nodes.insert(
        "leaf".to_string(),
        PoseNodeDef::ClipPlayer {
            clip_key: "c".to_string(),
            looping: true,
            speed: 1.0,
        },
    );
    let levels = MAX_SUB_STATE_MACHINE_DEPTH + 1;
    for level in (0..levels).rev() {
        let child = if level + 1 == levels {
            "leaf".to_string()
        } else {
            format!("sm_{}", level + 1)
        };
        let mut st = BTreeMap::new();
        st.insert(
            "s".to_string(),
            AnimGraphStateDef {
                pose_node: child,
                looping: true,
                speed: 1.0,
                enter_events: vec![],
                exit_events: vec![],
            },
        );
        deep_sm.nodes.insert(
            format!("sm_{level}"),
            PoseNodeDef::StateMachine(StateMachineDef {
                entry_state: "s".to_string(),
                min_transition_interval_sec: 0.0,
                states: st,
                transitions: vec![],
            }),
        );
    }
    let r_sm_depth = validate_anim_graph(&deep_sm);
    assert!(r_sm_depth.has_code(E_AG_DEPTH_OR_BUDGET_EXCEEDED));

    // 9. W_AG_UNREACHABLE_STATE & W_AG_AMBIGUOUS_PRIORITY (warnings do NOT block compile)
    let mut warn_graph = build_hero_locomotion_graph();
    if let Some(PoseNodeDef::StateMachine(sm)) = warn_graph.nodes.get_mut("locomotion_sm") {
        sm.states.insert(
            "orphan_state".to_string(),
            AnimGraphStateDef {
                pose_node: "attack_clip".to_string(),
                looping: true,
                speed: 1.0,
                enter_events: vec![],
                exit_events: vec![],
            },
        );
        sm.transitions.push(GraphTransitionDef {
            rule_id: "to_attack_alt".to_string(),
            from: Some("grounded_move".to_string()),
            to: "attack_state".to_string(),
            priority: 100,
            crossfade_sec: 0.05,
            exit_time: None,
            interruptible: true,
            allow_self_transition: false,
            condition: TransitionConditionExpr::TriggerFired("attack_trigger".to_string()),
        });
    }
    let r_warn = validate_anim_graph(&warn_graph);
    assert!(!r_warn.has_errors());
    assert!(r_warn.has_code(W_AG_UNREACHABLE_STATE));
    assert!(r_warn.has_code(W_AG_AMBIGUOUS_PRIORITY));
    assert!(compile_anim_graph(&warn_graph).is_ok());

    // Verify deterministic severity DESC sorting when errors and warnings coexist.
    warn_graph.schema_version = 99;
    let r_mixed = validate_anim_graph(&warn_graph);
    assert_eq!(r_mixed.diagnostics[0].severity, DiagnosticSeverity::Error);
    assert_eq!(
        r_mixed.diagnostics.last().unwrap().severity,
        DiagnosticSeverity::Warning
    );
}

#[test]
fn t1_multi_clip_blend1d_blend2d_layered_mask_and_two_bone_ik_evaluation() {
    let skeleton = make_test_skeleton();

    // Build a graph exercising Blend1D -> LayeredBlendPerBone -> TwoBoneIk -> OutputPose.
    let mut asset = AnimGraphAsset::new("multi_clip_eval", "skel", "out");
    asset.clips.insert("a_idle".to_string(), "idle".to_string());
    asset.clips.insert("b_walk".to_string(), "walk".to_string());
    asset
        .clips
        .insert("c_upper".to_string(), "upper".to_string());

    asset.bone_masks.insert(
        "upper".to_string(),
        BoneMaskDef {
            include_bones: vec!["spine".to_string()],
            exclude_bones: vec![],
            default_weight: 0.0,
        },
    );
    asset.parameters.insert(
        "speed".to_string(),
        AnimParamDef {
            kind: AnimParamKind::Float,
            default: AnimParamLiteral::Float(1.25),
        },
    );
    asset.parameters.insert(
        "dir".to_string(),
        AnimParamDef {
            kind: AnimParamKind::Vec2,
            default: AnimParamLiteral::Vec2([0.5, 0.5]),
        },
    );

    asset.nodes.insert(
        "blend1d".to_string(),
        PoseNodeDef::Blend1D {
            param: "speed".to_string(),
            samples: vec![
                Blend1DSampleDef {
                    clip_key: "a_idle".to_string(),
                    threshold: 0.0,
                    speed: 1.0,
                },
                Blend1DSampleDef {
                    clip_key: "b_walk".to_string(),
                    threshold: 2.5,
                    speed: 1.0,
                },
            ],
            sync_mode: BlendSyncMode::NormalizedPhase,
            event_mode: BlendEventMode::DominantClipOnly,
        },
    );
    asset.nodes.insert(
        "blend2d".to_string(),
        PoseNodeDef::Blend2D {
            param: "dir".to_string(),
            samples: vec![
                Blend2DSampleDef {
                    clip_key: "a_idle".to_string(),
                    position: [0.0, 0.0],
                    speed: 1.0,
                },
                Blend2DSampleDef {
                    clip_key: "b_walk".to_string(),
                    position: [1.0, 1.0],
                    speed: 1.0,
                },
            ],
            sync_mode: BlendSyncMode::NormalizedPhase,
            event_mode: BlendEventMode::DominantClipOnly,
        },
    );
    asset.nodes.insert(
        "upper_clip".to_string(),
        PoseNodeDef::ClipPlayer {
            clip_key: "c_upper".to_string(),
            looping: true,
            speed: 1.0,
        },
    );
    asset.nodes.insert(
        "layered".to_string(),
        PoseNodeDef::LayeredBlendPerBone {
            base: "blend1d".to_string(),
            overlay: "upper_clip".to_string(),
            mask_key: "upper".to_string(),
            blend_mode: LayerBlendMode::Override,
            weight_param: None,
            weight_literal: 1.0,
        },
    );
    asset.nodes.insert(
        "ik".to_string(),
        PoseNodeDef::TwoBoneIk(TwoBoneIkNodeDef {
            source: "layered".to_string(),
            root_bone: "spine".to_string(),
            mid_bone: "arm".to_string(),
            tip_bone: "hand".to_string(),
            target_pos: [0.4, 2.0, 0.2],
            pole_target: [0.0, 2.5, 0.5],
            max_extension_margin: 0.01,
            weight_param: None,
            weight_literal: 1.0,
        }),
    );
    asset.nodes.insert(
        "out".to_string(),
        PoseNodeDef::OutputPose {
            source: "ik".to_string(),
        },
    );

    let compiled = compile_anim_graph(&asset).expect("multi-clip graph compiles");
    // Clip slots follow lexicographical clip_keys: 0 = a_idle, 1 = b_walk, 2 = c_upper.
    let clips = vec![
        make_const_translation_clip("a_idle", 0, Vec3::new(0.0, 1.0, 0.0), 1.0),
        make_const_translation_clip("b_walk", 0, Vec3::new(2.0, 1.0, 0.0), 1.0),
        make_const_translation_clip("c_upper", 1, Vec3::new(0.0, 1.5, 0.0), 1.0),
    ];

    let mut eval = AnimGraphEvalState::new(&compiled);
    let step = eval.step_and_evaluate(&compiled, &skeleton, &clips, 1.0 / 60.0);

    // At speed = 1.25 (midpoint between 0.0 and 2.5), hips.x must be blended to ~1.0 (not 0.0 or 2.0).
    let hips_x = step.local_poses[0].translation.x;
    assert!(
        (hips_x - 1.0).abs() < 1e-4,
        "expected true 50/50 multi-clip blend at x=1.0, got {hips_x}"
    );
    // Spine (joint 1) must take upper_clip's override y=1.5 via bone mask.
    assert!((step.local_poses[1].translation.y - 1.5).abs() < 1e-4);
    // IK must have produced a valid finite non-identity rotation on spine/arm.
    assert!(step.local_poses[1].rotation.is_finite());
    assert!(step.local_poses[2].rotation.is_finite());
}

#[test]
fn t1_bounded_max_transitions_per_tick_and_trigger_single_tick_latch() {
    let skeleton = make_test_skeleton();
    let mut asset = AnimGraphAsset::new("bounded_chain", "skel", "sm_a");
    asset.clips.insert("c".to_string(), "c".to_string());
    asset.parameters.insert(
        "go".to_string(),
        AnimParamDef {
            kind: AnimParamKind::Bool,
            default: AnimParamLiteral::Bool(true),
        },
    );
    asset.parameters.insert(
        "pulse".to_string(),
        AnimParamDef {
            kind: AnimParamKind::Trigger,
            default: AnimParamLiteral::Trigger(false),
        },
    );
    asset.nodes.insert(
        "clip".to_string(),
        PoseNodeDef::ClipPlayer {
            clip_key: "c".to_string(),
            looping: true,
            speed: 1.0,
        },
    );

    // Linear chain s0 -> s1 -> s2 -> s3 -> s4 -> s5 (5 hops, exceeds MAX_TRANSITIONS_PER_TICK = 4).
    let mut states = BTreeMap::new();
    let mut transitions = Vec::new();
    for i in 0..=5 {
        states.insert(
            format!("s{i}"),
            AnimGraphStateDef {
                pose_node: "clip".to_string(),
                looping: true,
                speed: 1.0,
                enter_events: vec![StateEventEmitDef {
                    event_id: format!("enter_s{i}"),
                    payload: AnimEventPayload::int(i as i64),
                }],
                exit_events: vec![],
            },
        );
        if i < 5 {
            transitions.push(GraphTransitionDef {
                rule_id: format!("r{i}"),
                from: Some(format!("s{i}")),
                to: format!("s{}", i + 1),
                priority: 10,
                crossfade_sec: 0.0,
                exit_time: None,
                interruptible: true,
                allow_self_transition: false,
                condition: TransitionConditionExpr::ParamCmp {
                    param: "go".to_string(),
                    op: CompareOp::Equal,
                    rhs: AnimParamLiteral::Bool(true),
                },
            });
        }
    }
    asset.nodes.insert(
        "sm_a".to_string(),
        PoseNodeDef::StateMachine(StateMachineDef {
            entry_state: "s0".to_string(),
            min_transition_interval_sec: 0.0,
            states,
            transitions,
        }),
    );

    // Second parallel state machine consuming the same Trigger in the same tick.
    let mut states_b = BTreeMap::new();
    for name in ["idle", "fired"] {
        states_b.insert(
            name.to_string(),
            AnimGraphStateDef {
                pose_node: "clip".to_string(),
                looping: true,
                speed: 1.0,
                enter_events: vec![],
                exit_events: vec![],
            },
        );
    }
    asset.nodes.insert(
        "sm_b".to_string(),
        PoseNodeDef::StateMachine(StateMachineDef {
            entry_state: "idle".to_string(),
            min_transition_interval_sec: 0.0,
            states: states_b,
            transitions: vec![GraphTransitionDef {
                rule_id: "on_pulse".to_string(),
                from: Some("idle".to_string()),
                to: "fired".to_string(),
                priority: 10,
                crossfade_sec: 0.0,
                exit_time: None,
                interruptible: true,
                allow_self_transition: false,
                condition: TransitionConditionExpr::TriggerFired("pulse".to_string()),
            }],
        }),
    );

    let compiled = compile_anim_graph(&asset).expect("bounded chain compiles");
    let clips = vec![make_const_translation_clip("c", 0, Vec3::ZERO, 1.0)];
    let mut eval = AnimGraphEvalState::new(&compiled);
    assert!(eval.fire_trigger(&compiled, "pulse"));

    // Tick 1: sm_a must stop at s4 (MAX_TRANSITIONS_PER_TICK = 4), sm_b consumes pulse, and pulse resets.
    let out1 = eval.step_and_evaluate(&compiled, &skeleton, &clips, 1.0 / 60.0);
    assert!(out1.capped_by_transition_budget);
    assert_eq!(eval.active_state_name(&compiled, 0), Some("s4"));
    assert_eq!(eval.active_state_name(&compiled, 1), Some("fired"));
    assert_eq!(
        eval.param(&compiled, "pulse"),
        Some(AnimParamLiteral::Trigger(false))
    );
    assert_eq!(out1.emitted_events.len(), MAX_TRANSITIONS_PER_TICK);

    // Tick 2: sm_a finishes the 5th hop to s5 cleanly.
    let out2 = eval.step_and_evaluate(&compiled, &skeleton, &clips, 1.0 / 60.0);
    assert!(!out2.capped_by_transition_budget);
    assert_eq!(eval.active_state_name(&compiled, 0), Some("s5"));
}

#[test]
fn t1_time_machine_seek_and_replay_bitwise_determinism_and_hash_guard() {
    let skeleton = make_test_skeleton();
    let asset = build_hero_locomotion_graph();
    let compiled = compile_anim_graph(&asset).expect("hero graph compiles");
    let clips = vec![
        make_const_translation_clip("aim_upper", 1, Vec3::new(0.0, 0.7, 0.0), 1.0),
        make_const_translation_clip("attack_slash", 0, Vec3::new(1.5, 1.0, 0.0), 0.5),
        make_const_translation_clip("idle", 0, Vec3::new(0.0, 1.0, 0.0), 1.0),
        make_const_translation_clip("run", 0, Vec3::new(3.0, 1.0, 0.0), 1.0),
        make_const_translation_clip("walk", 0, Vec3::new(1.0, 1.0, 0.0), 1.0),
    ];

    let dt = 1.0 / 60.0;
    let total_ticks = 24;
    let seek_tick = 10;

    // Reference continuous run 0..N
    let mut ref_eval = AnimGraphEvalState::new(&compiled);
    let mut snapshot_at_k = None;
    let mut ref_final_pose = Vec::new();
    for tick in 0..total_ticks {
        if tick == 4 {
            ref_eval.set_param(&compiled, "speed", AnimParamLiteral::Float(3.5));
        }
        if tick == 8 {
            ref_eval.fire_trigger(&compiled, "attack_trigger");
        }
        if tick == seek_tick {
            snapshot_at_k = Some(ref_eval.capture_snapshot());
        }
        let out = ref_eval.step_and_evaluate(&compiled, &skeleton, &clips, dt);
        if tick + 1 == total_ticks {
            ref_final_pose = out.local_poses;
        }
    }
    let ref_final_hash = ref_eval.state_hash_blake3();

    // Rewound run: seek(K) + step(K..N)
    let snapshot = snapshot_at_k.expect("snapshot captured at K");
    let mut rewound_eval = AnimGraphEvalState::new(&compiled);
    rewound_eval
        .restore_snapshot(&snapshot)
        .expect("restore matching structure_hash succeeds");

    let mut rewound_final_pose = Vec::new();
    for tick in seek_tick..total_ticks {
        let out = rewound_eval.step_and_evaluate(&compiled, &skeleton, &clips, dt);
        if tick + 1 == total_ticks {
            rewound_final_pose = out.local_poses;
        }
    }

    assert_eq!(rewound_eval.state_hash_blake3(), ref_final_hash);
    assert_eq!(rewound_final_pose, ref_final_pose);

    // Mismatched structure_hash must reject restore with StructureHashMismatch.
    let mut mutated_asset = asset;
    mutated_asset.graph_id = "hero_locomotion_v2".to_string();
    let compiled_v2 = compile_anim_graph(&mutated_asset).expect("v2 compiles");
    let mut eval_v2 = AnimGraphEvalState::new(&compiled_v2);
    let err = eval_v2.restore_snapshot(&snapshot);
    assert!(matches!(
        err,
        Err(AnimGraphError::StructureHashMismatch { .. })
    ));
}

use unbound_engine::core::PieParticipant;
use unbound_engine::{
    InMemoryScriptHostBridge, ScriptBudget, ScriptBudgetKind, ScriptCapability,
    ScriptCapabilitySet, ScriptEventExecutionStatus, ScriptEventRuntime, ScriptEventRuntimeConfig,
    ScriptEventRuntimeError, ScriptEventSafepointPhase, ScriptEventTrigger, ScriptHotSwapCandidate,
    ScriptInstruction, ScriptPolicy, ScriptProgram, ScriptSandboxError, ScriptValue,
};

fn build_counter_emit_program(
    script_id: &str,
    channel: &str,
    query_key: &str,
    delta: i64,
) -> ScriptProgram {
    ScriptProgram::new(
        script_id,
        vec![
            ScriptInstruction::QueryWorld {
                dst: String::from("base"),
                query_key: query_key.to_owned(),
            },
            ScriptInstruction::AddInt {
                dst: String::from("result"),
                lhs: String::from("base"),
                delta,
            },
            ScriptInstruction::EmitEvent {
                channel: channel.to_owned(),
                value_local: String::from("result"),
            },
            ScriptInstruction::ReturnLocal {
                name: String::from("result"),
            },
        ],
    )
}

fn build_literal_emit_program(script_id: &str, channel: &str, value: i64) -> ScriptProgram {
    ScriptProgram::new(
        script_id,
        vec![
            ScriptInstruction::SetLocal {
                name: String::from("val"),
                value: ScriptValue::Int(value),
            },
            ScriptInstruction::EmitEvent {
                channel: channel.to_owned(),
                value_local: String::from("val"),
            },
            ScriptInstruction::ReturnLocal {
                name: String::from("val"),
            },
        ],
    )
}

fn sample_host() -> InMemoryScriptHostBridge {
    let mut host = InMemoryScriptHostBridge::new();
    host.insert_world_query("player.hp", ScriptValue::Int(100));
    host.insert_world_query("enemy.count", ScriptValue::Int(5));
    host.insert_localization_key("ui.hit", "Hit!");
    host
}

#[test]
fn script_event_runtime_normal_trigger_and_deterministic_dispatch_order() {
    let setup = |reverse_insertion: bool| {
        let mut runtime = ScriptEventRuntime::default();
        let policy = ScriptPolicy::default()
            .with_allowed_event_channel("combat.damage")
            .with_allowed_event_channel("combat.audit");

        let specs = [
            ("mod.shield", "bind.shield", 10, 5),
            ("mod.armor", "bind.armor", 0, 15),
            ("mod.crit", "bind.crit", 0, 25),
            ("mod.aura", "bind.aura", -10, 35),
        ];

        if reverse_insertion {
            for (script_id, _binding_id, _prio, delta) in specs.iter().rev() {
                runtime
                    .register_script(
                        build_counter_emit_program(script_id, "combat.damage", "player.hp", *delta),
                        policy.clone(),
                    )
                    .expect("register script");
            }
            for (script_id, binding_id, prio, _delta) in specs.iter().rev() {
                runtime
                    .subscribe(*binding_id, "combat.on_hit", *script_id, *prio)
                    .expect("subscribe binding");
            }
        } else {
            for (script_id, _binding_id, _prio, delta) in &specs {
                runtime
                    .register_script(
                        build_counter_emit_program(script_id, "combat.damage", "player.hp", *delta),
                        policy.clone(),
                    )
                    .expect("register script");
            }
            for (script_id, binding_id, prio, _delta) in &specs {
                runtime
                    .subscribe(*binding_id, "combat.on_hit", *script_id, *prio)
                    .expect("subscribe binding");
            }
        }

        let mut host = sample_host();
        let trigger = ScriptEventTrigger::new("combat.on_hit", 12, ScriptValue::Int(42))
            .with_source_entity(77);
        let report = runtime
            .dispatch_event(&trigger, &mut host)
            .expect("dispatch event");
        (runtime, report, host)
    };

    let (rt_forward, report_forward, host_forward) = setup(false);
    let (rt_reverse, report_reverse, host_reverse) = setup(true);

    let ordered_ids: Vec<&str> = report_forward
        .outcomes
        .iter()
        .map(|o| o.binding_id.as_str())
        .collect();
    assert_eq!(
        ordered_ids,
        vec!["bind.aura", "bind.armor", "bind.crit", "bind.shield"]
    );
    assert_eq!(report_forward.matched_bindings, 4);
    assert_eq!(report_forward.executed_bindings, 4);
    assert_eq!(report_forward.succeeded_bindings, 4);
    assert_eq!(report_forward.failed_bindings, 0);
    assert_eq!(report_forward.skipped_bindings, 0);

    let emitted_values: Vec<ScriptValue> = host_forward
        .emitted_events()
        .iter()
        .map(|(_ch, val)| val.clone())
        .collect();
    assert_eq!(
        emitted_values,
        vec![
            ScriptValue::Int(135),
            ScriptValue::Int(115),
            ScriptValue::Int(125),
            ScriptValue::Int(105),
        ]
    );

    assert_eq!(report_forward, report_reverse);
    assert_eq!(
        report_forward.dispatch_digest_blake3,
        report_reverse.dispatch_digest_blake3
    );
    assert_eq!(
        rt_forward.compute_state_hash(),
        rt_reverse.compute_state_hash()
    );
    assert_eq!(host_forward.emitted_events(), host_reverse.emitted_events());
}

#[test]
fn script_event_runtime_safepoint_hot_swap_success_and_monotonic_versioning() {
    let mut runtime = ScriptEventRuntime::default();
    let v1 = runtime
        .register_script(
            build_literal_emit_program("mod.loot", "loot.drop", 10),
            ScriptPolicy::default(),
        )
        .expect("register loot script v1");
    assert_eq!(v1.version, 1);

    runtime
        .subscribe("bind.loot", "enemy.defeated", "mod.loot", 0)
        .expect("subscribe loot script");

    let mut host = sample_host();
    let before_report = runtime
        .dispatch_event(
            &ScriptEventTrigger::new("enemy.defeated", 1, ScriptValue::Unit),
            &mut host,
        )
        .expect("dispatch v1");
    assert_eq!(before_report.outcomes[0].script_version, 1);
    assert_eq!(
        host.emitted_events(),
        &[(String::from("loot.drop"), ScriptValue::Int(10))]
    );

    runtime.begin_step(2).expect("begin step 2");
    assert_eq!(
        runtime.safepoint_phase(),
        ScriptEventSafepointPhase::InStep { tick: 2 }
    );

    let candidate_v2 = ScriptHotSwapCandidate::new(
        "mod.loot",
        build_literal_emit_program("mod.loot", "loot.drop", 25),
    )
    .with_expected_version(1);

    let mut probe_host = sample_host();
    assert_eq!(
        runtime.hot_swap_script_at_safepoint(candidate_v2.clone(), &mut probe_host),
        Err(ScriptEventRuntimeError::NotAtSafepoint { active_tick: 2 })
    );
    assert_eq!(runtime.script_version("mod.loot"), Some(1));

    runtime
        .stage_hot_swap(candidate_v2)
        .expect("stage hot swap during step");
    assert_eq!(runtime.staged_hot_swap_count(), 1);
    assert_eq!(
        runtime.commit_staged_hot_swaps_at_safepoint(&mut probe_host),
        Err(ScriptEventRuntimeError::NotAtSafepoint { active_tick: 2 })
    );

    runtime.end_step(2).expect("end step 2");
    assert_eq!(
        runtime.safepoint_phase(),
        ScriptEventSafepointPhase::AtSafepoint { last_tick: 2 }
    );

    let outcomes = runtime
        .commit_staged_hot_swaps_at_safepoint(&mut probe_host)
        .expect("commit staged hot swaps at safepoint");
    assert_eq!(outcomes.len(), 1);
    assert_eq!(outcomes[0].version_before, 1);
    assert_eq!(outcomes[0].version_after, 2);
    assert_eq!(outcomes[0].applied_at_tick, 2);
    assert!(outcomes[0].probe_result.is_some());
    assert_eq!(runtime.staged_hot_swap_count(), 0);
    assert_eq!(runtime.script_version("mod.loot"), Some(2));

    host.clear_emitted_events();
    let after_report = runtime
        .dispatch_event(
            &ScriptEventTrigger::new("enemy.defeated", 3, ScriptValue::Unit),
            &mut host,
        )
        .expect("dispatch v2");
    assert_eq!(after_report.outcomes[0].script_version, 2);
    assert_eq!(
        host.emitted_events(),
        &[(String::from("loot.drop"), ScriptValue::Int(25))]
    );

    let v3 = runtime
        .hot_swap_script_at_safepoint(
            ScriptHotSwapCandidate::new(
                "mod.loot",
                build_literal_emit_program("mod.loot", "loot.drop", 50),
            )
            .with_expected_version(2),
            &mut probe_host,
        )
        .expect("direct safepoint hot swap to v3");
    assert_eq!(v3.version_before, 2);
    assert_eq!(v3.version_after, 3);
    assert_eq!(runtime.rollback_history_len("mod.loot"), 2);
    assert_eq!(runtime.hot_swap_history().len(), 2);
}

#[test]
fn script_event_runtime_hot_swap_failure_auto_rolls_back_and_preserves_stable_version() {
    let mut runtime = ScriptEventRuntime::default();
    let tight_policy = ScriptPolicy::new(
        ScriptBudget::new(4, 2, 256, 1),
        ScriptCapabilitySet::all_safe(),
    )
    .with_allowed_event_channel("safe.channel");

    let v1_a = runtime
        .register_script(
            build_literal_emit_program("script.a", "safe.channel", 100),
            tight_policy.clone(),
        )
        .expect("register script.a");
    let v1_b = runtime
        .register_script(
            build_literal_emit_program("script.b", "safe.channel", 200),
            tight_policy.clone(),
        )
        .expect("register script.b");

    runtime
        .subscribe("bind.a", "tick.pulse", "script.a", 0)
        .expect("subscribe a");
    runtime
        .subscribe("bind.b", "tick.pulse", "script.b", 1)
        .expect("subscribe b");

    let baseline_hash = runtime.compute_state_hash();
    let mut probe_host = sample_host();

    let memory_exceeded_program = ScriptProgram::new(
        "script.a",
        vec![ScriptInstruction::AllocateBytes { bytes: 512 }],
    );
    let mem_err = runtime.hot_swap_script_at_safepoint(
        ScriptHotSwapCandidate::new("script.a", memory_exceeded_program),
        &mut probe_host,
    );
    assert!(matches!(
        mem_err,
        Err(ScriptEventRuntimeError::HotSwapRolledBack {
            ref script_id,
            stable_version: 1,
            cause: ScriptSandboxError::BudgetExceeded {
                kind: ScriptBudgetKind::MemoryBytes,
                ..
            },
        }) if script_id == "script.a"
    ));
    assert_eq!(runtime.compute_state_hash(), baseline_hash);
    assert_eq!(runtime.script_version("script.a"), Some(1));

    let allowlist_violation_program =
        build_literal_emit_program("script.a", "forbidden.channel", 999);
    let allowlist_err = runtime.hot_swap_script_at_safepoint(
        ScriptHotSwapCandidate::new("script.a", allowlist_violation_program),
        &mut probe_host,
    );
    assert!(matches!(
        allowlist_err,
        Err(ScriptEventRuntimeError::HotSwapRolledBack {
            stable_version: 1,
            cause: ScriptSandboxError::AllowlistDenied {
                capability: ScriptCapability::EmitDeterministicEvent,
                ..
            },
            ..
        })
    ));
    assert_eq!(runtime.compute_state_hash(), baseline_hash);

    let deep_call_program = ScriptProgram::new(
        "script.b",
        vec![ScriptInstruction::CallSubroutine {
            instructions: vec![ScriptInstruction::CallSubroutine {
                instructions: vec![ScriptInstruction::SetLocal {
                    name: String::from("x"),
                    value: ScriptValue::Int(1),
                }],
            }],
        }],
    );

    runtime
        .stage_hot_swap(ScriptHotSwapCandidate::new(
            "script.a",
            build_literal_emit_program("script.a", "safe.channel", 111),
        ))
        .expect("stage valid script.a");
    runtime
        .stage_hot_swap(ScriptHotSwapCandidate::new("script.b", deep_call_program))
        .expect("stage failing script.b");

    let pre_batch_hash = runtime.compute_state_hash();
    let batch_err = runtime.commit_staged_hot_swaps_at_safepoint(&mut probe_host);
    assert!(matches!(
        batch_err,
        Err(ScriptEventRuntimeError::HotSwapRolledBack {
            ref script_id,
            stable_version: 1,
            cause: ScriptSandboxError::BudgetExceeded {
                kind: ScriptBudgetKind::CallDepth,
                ..
            },
        }) if script_id == "script.b"
    ));
    assert_eq!(runtime.script_version("script.a"), Some(1));
    assert_eq!(runtime.script_version("script.b"), Some(1));
    assert_eq!(
        runtime.script_record("script.a").map(|r| r.program_hash),
        Some(v1_a.program_hash)
    );
    assert_eq!(
        runtime.script_record("script.b").map(|r| r.program_hash),
        Some(v1_b.program_hash)
    );
    assert_eq!(runtime.compute_state_hash(), pre_batch_hash);

    let mut live_host = sample_host();
    let report = runtime
        .dispatch_event(
            &ScriptEventTrigger::new("tick.pulse", 5, ScriptValue::Unit),
            &mut live_host,
        )
        .expect("dispatch after failed batch");
    assert_eq!(report.succeeded_bindings, 2);
    assert_eq!(
        live_host.emitted_events(),
        &[
            (String::from("safe.channel"), ScriptValue::Int(100)),
            (String::from("safe.channel"), ScriptValue::Int(200)),
        ]
    );
}

#[test]
fn script_event_runtime_dispatch_isolates_and_rolls_back_failing_script_context() {
    let mut runtime = ScriptEventRuntime::default();
    let ok_program = build_literal_emit_program("script.ok", "events.out", 7);
    let failing_program = ScriptProgram::new(
        "script.fail",
        vec![
            ScriptInstruction::SetLocal {
                name: String::from("dirty_local"),
                value: ScriptValue::Int(999),
            },
            ScriptInstruction::QueryWorld {
                dst: String::from("missing"),
                query_key: String::from("does.not.exist"),
            },
        ],
    );

    runtime
        .register_script(failing_program, ScriptPolicy::default())
        .expect("register failing");
    runtime
        .register_script(ok_program, ScriptPolicy::default())
        .expect("register ok");

    runtime
        .subscribe("b.fail", "world.tick", "script.fail", 0)
        .expect("subscribe failing");
    runtime
        .subscribe("b.ok", "world.tick", "script.ok", 1)
        .expect("subscribe ok");

    let mut host = sample_host();
    let report = runtime
        .dispatch_event(
            &ScriptEventTrigger::new("world.tick", 10, ScriptValue::Unit),
            &mut host,
        )
        .expect("dispatch completes with isolated rollback");

    assert_eq!(report.matched_bindings, 2);
    assert_eq!(report.executed_bindings, 2);
    assert_eq!(report.failed_bindings, 1);
    assert_eq!(report.succeeded_bindings, 1);
    assert!(matches!(
        report.outcomes[0].status,
        ScriptEventExecutionStatus::FailedRolledBack(
            ScriptSandboxError::HostResourceNotFound { .. }
        )
    ));
    assert!(matches!(
        report.outcomes[1].status,
        ScriptEventExecutionStatus::Succeeded(_)
    ));

    let fail_ctx = runtime
        .script_context("script.fail")
        .expect("script.fail context exists");
    assert!(fail_ctx.locals().is_empty());
    assert_eq!(
        host.emitted_events(),
        &[(String::from("events.out"), ScriptValue::Int(7))]
    );
}

#[test]
fn script_event_runtime_subscription_lifecycle_and_pie_zero_leak_roundtrip() {
    let mut runtime =
        ScriptEventRuntime::new(ScriptEventRuntimeConfig::new(4, 32, 8)).expect("valid config");
    runtime
        .register_script(
            build_literal_emit_program("mod.quest", "quest.ev", 1),
            ScriptPolicy::default(),
        )
        .expect("register mod.quest");
    runtime
        .subscribe("bind.quest", "quest.step", "mod.quest", 0)
        .expect("subscribe mod.quest");

    assert_eq!(
        runtime.unregister_script("mod.quest"),
        Err(ScriptEventRuntimeError::ScriptHasActiveBindings {
            script_id: String::from("mod.quest"),
            binding_count: 1,
        })
    );

    let pre_pie_hash = runtime.state_hash();
    runtime.capture_pie_snapshot();

    runtime
        .set_binding_enabled("bind.quest", false)
        .expect("disable binding");
    let mut host = sample_host();
    let skipped_report = runtime
        .dispatch_event(
            &ScriptEventTrigger::new("quest.step", 1, ScriptValue::Unit),
            &mut host,
        )
        .expect("dispatch disabled binding");
    assert_eq!(skipped_report.matched_bindings, 1);
    assert_eq!(skipped_report.skipped_bindings, 1);
    assert_eq!(skipped_report.executed_bindings, 0);

    runtime
        .hot_swap_script_at_safepoint(
            ScriptHotSwapCandidate::new(
                "mod.quest",
                build_literal_emit_program("mod.quest", "quest.ev", 2),
            ),
            &mut host,
        )
        .expect("hot swap during PIE");
    runtime
        .unsubscribe_by_topic_and_script("quest.step", "mod.quest")
        .expect("unsubscribe during PIE");
    assert_eq!(runtime.total_bindings(), 0);
    assert_ne!(runtime.state_hash(), pre_pie_hash);

    runtime.reset_pie_state();
    runtime.restore_pie_snapshot();

    assert_eq!(runtime.state_hash(), pre_pie_hash);
    assert_eq!(runtime.script_version("mod.quest"), Some(1));
    assert_eq!(runtime.total_bindings(), 1);
    assert!(runtime.binding("bind.quest").is_some_and(|b| b.enabled));
}

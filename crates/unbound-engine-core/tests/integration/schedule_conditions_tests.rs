use unbound_engine_core::{
    ConditionContext, ConditionExpr, ConditionalScheduleFilter, DependencySkipPolicy, RunCondition,
    ScheduleDag, ScheduleTieBreak, SkipReason, TimeContext,
};

fn build_pipeline_dag() -> ScheduleDag {
    let mut dag = ScheduleDag::new();
    for system in [
        "input_poll",
        "ai_plan",
        "physics_step",
        "combat_resolve",
        "telemetry_flush",
        "render_prep",
    ] {
        dag.add_system(system).expect("register system");
    }
    dag.add_edge("input_poll", "ai_plan")
        .add_edge("input_poll", "physics_step")
        .add_edge("ai_plan", "combat_resolve")
        .add_edge("physics_step", "combat_resolve")
        .add_edge("combat_resolve", "render_prep")
        .add_edge("combat_resolve", "telemetry_flush");
    dag
}

#[test]
fn complex_nested_boolean_conditions_evaluate_deterministically_with_short_circuit_audit() {
    let expr = ConditionExpr::all([
        ConditionExpr::in_state("InGame"),
        ConditionExpr::negated(ConditionExpr::in_state("Paused")),
        ConditionExpr::any([
            ConditionExpr::event_pending("combat_hit"),
            ConditionExpr::all([
                ConditionExpr::every_n_ticks(4),
                ConditionExpr::resource_changed("world_config", 2),
            ]),
        ]),
    ]);

    let pass_by_event = ConditionContext::new(3)
        .with_machine_state("game_flow", "InGame")
        .with_event_pending("combat_hit", 1)
        .with_resource_version("world_config", 2);
    let eval_event = expr.evaluate(&pass_by_event);
    assert!(eval_event.passed);
    assert!(eval_event.short_circuited);
    assert_eq!(eval_event.skip_reason, None);

    let pass_by_second_branch = ConditionContext::new(8)
        .with_machine_state("game_flow", "InGame")
        .with_resource_version("world_config", 3);
    let eval_second = expr.evaluate(&pass_by_second_branch);
    assert!(eval_second.passed);
    assert!(!eval_second.short_circuited);

    let blocked_by_pause = ConditionContext::new(8)
        .with_machine_state("game_flow", "InGame")
        .with_state("Paused")
        .with_event_pending("combat_hit", 5)
        .with_resource_version("world_config", 10);
    let eval_paused = expr.evaluate(&blocked_by_pause);
    assert!(!eval_paused.passed);
    assert!(eval_paused.short_circuited);
    assert_eq!(
        eval_paused.skip_reason,
        Some(SkipReason::AllBranchFailed {
            branch_index: 1,
            reason: Box::new(SkipReason::NegatedConditionPassed {
                inner_summary: "InState(Paused)".to_string(),
            }),
        })
    );

    let blocked_all_any = ConditionContext::new(5)
        .with_machine_state("game_flow", "InGame")
        .with_resource_version("world_config", 2);
    let eval_any_fail = expr.evaluate(&blocked_all_any);
    assert!(!eval_any_fail.passed);
    assert!(matches!(
        eval_any_fail.skip_reason,
        Some(SkipReason::AllBranchFailed {
            branch_index: 2,
            ..
        })
    ));
}

#[test]
fn cadence_and_state_transition_gating_track_tick_progression() {
    let dag = build_pipeline_dag();
    let mut filter = ConditionalScheduleFilter::new(DependencySkipPolicy::SkipSelfOnly);
    filter
        .set_expr("ai_plan", ConditionExpr::every_n_ticks(2))
        .expect("set ai_plan");
    filter
        .set_expr(
            "physics_step",
            ConditionExpr::in_state("Playing")
                .and(ConditionExpr::negated(ConditionExpr::in_state("Hitstop"))),
        )
        .expect("set physics_step");
    filter
        .set_expr(
            "telemetry_flush",
            ConditionExpr::every_n_ticks_with_offset(3, 1)
                .or(ConditionExpr::event_pending("critical_error")),
        )
        .expect("set telemetry_flush");

    let mut ai_ticks = Vec::new();
    let mut physics_ticks = Vec::new();
    let mut telemetry_ticks = Vec::new();

    for tick in 0..7_u64 {
        let time = TimeContext {
            fixed_dt: 1.0 / 60.0,
            frame_dt: 1.0 / 60.0,
            unscaled_dt: 1.0 / 60.0,
            alpha: 0.0,
            tick,
            is_first_fixed_tick_in_frame: true,
            fixed_steps_this_frame: 1,
        };
        let mut ctx = ConditionContext::from_time_context(&time);
        if tick < 5 {
            ctx.set_machine_state("mode", "Playing");
        } else {
            ctx.set_machine_state("mode", "Menu");
        }
        if tick == 2 {
            ctx.insert_state("Hitstop");
        }
        if tick == 6 {
            ctx.set_event_pending("critical_error", 1);
        }

        let gated = filter
            .plan_from_dag_strict(&dag, ScheduleTieBreak::Lexicographical, &ctx)
            .expect("plan tick");
        if gated.is_active("ai_plan") {
            ai_ticks.push(tick);
        }
        if gated.is_active("physics_step") {
            physics_ticks.push(tick);
        }
        if gated.is_active("telemetry_flush") {
            telemetry_ticks.push(tick);
        }
    }

    assert_eq!(ai_ticks, vec![0, 2, 4, 6]);
    assert_eq!(physics_ticks, vec![0, 1, 3, 4]);
    assert_eq!(telemetry_ticks, vec![1, 4, 6]);
}

#[test]
fn skip_self_only_versus_cascade_skip_dependents_strategies() {
    let dag = build_pipeline_dag();
    let ctx = ConditionContext::new(1).with_state("Playing");

    let mut self_only = ConditionalScheduleFilter::new(DependencySkipPolicy::SkipSelfOnly);
    self_only
        .set_expr("ai_plan", ConditionExpr::every_n_ticks(2))
        .expect("set ai_plan");
    let self_plan = self_only
        .plan_from_dag_strict(&dag, ScheduleTieBreak::Lexicographical, &ctx)
        .expect("self-only plan");

    assert_eq!(
        self_plan.active_systems,
        vec![
            "input_poll",
            "physics_step",
            "combat_resolve",
            "render_prep",
            "telemetry_flush",
        ]
    );
    assert_eq!(self_plan.skipped_count(), 1);
    let ai_diag = self_plan
        .skip_diagnostic("ai_plan")
        .expect("ai_plan skipped");
    assert!(!ai_diag.cascaded);
    assert_eq!(ai_diag.wave_depth, 1);

    let mut cascade = ConditionalScheduleFilter::new(DependencySkipPolicy::CascadeSkipDependents);
    cascade
        .set_expr("ai_plan", ConditionExpr::every_n_ticks(2))
        .expect("set ai_plan");
    let cascade_plan = cascade
        .plan_from_dag_strict(&dag, ScheduleTieBreak::Lexicographical, &ctx)
        .expect("cascade plan");

    assert_eq!(
        cascade_plan.active_systems,
        vec!["input_poll", "physics_step"]
    );
    assert_eq!(cascade_plan.skipped_count(), 4);

    let combat_diag = cascade_plan
        .skip_diagnostic("combat_resolve")
        .expect("combat_resolve cascade skipped");
    assert!(combat_diag.cascaded);
    assert_eq!(combat_diag.evaluated_nodes, 0);
    assert_eq!(
        combat_diag.reason,
        SkipReason::CascadedFromUpstream {
            upstream_system: "ai_plan".to_string(),
            root_upstream: "ai_plan".to_string(),
        }
    );

    let render_diag = cascade_plan
        .skip_diagnostic("render_prep")
        .expect("render_prep transitively skipped");
    assert!(render_diag.cascaded);
    assert_eq!(
        render_diag.reason,
        SkipReason::CascadedFromUpstream {
            upstream_system: "combat_resolve".to_string(),
            root_upstream: "ai_plan".to_string(),
        }
    );

    let active_waves = cascade_plan.active_waves();
    assert_eq!(active_waves.len(), 2);
    assert_eq!(active_waves[0].depth, 0);
    assert_eq!(active_waves[0].systems, vec!["input_poll"]);
    assert_eq!(active_waves[1].depth, 1);
    assert_eq!(active_waves[1].systems, vec!["physics_step"]);
}

#[test]
fn per_system_policy_override_isolates_cascade_boundary() {
    let dag = build_pipeline_dag();
    let ctx = ConditionContext::new(3);

    let mut filter = ConditionalScheduleFilter::new(DependencySkipPolicy::CascadeSkipDependents);
    filter
        .set_condition(
            "ai_plan",
            RunCondition::new(ConditionExpr::Never)
                .with_name("disable_ai")
                .with_dependency_policy(DependencySkipPolicy::CascadeSkipDependents),
        )
        .expect("set ai_plan");
    filter
        .set_dependency_policy("combat_resolve", DependencySkipPolicy::SkipSelfOnly)
        .expect("override combat_resolve");

    let plan = filter
        .plan_from_dag_strict(&dag, ScheduleTieBreak::Lexicographical, &ctx)
        .expect("plan with override");

    assert!(!plan.is_active("ai_plan"));
    assert!(!plan.is_active("combat_resolve"));
    assert!(plan.is_active("render_prep"));
    assert!(plan.is_active("telemetry_flush"));
}

#[test]
fn deterministic_double_run_produces_identical_blake3_plan_hashes() {
    let build_and_run = |reverse_registration: bool| {
        let mut dag = ScheduleDag::new();
        let mut systems = vec![
            "input_poll",
            "ai_plan",
            "physics_step",
            "combat_resolve",
            "telemetry_flush",
            "render_prep",
        ];
        if reverse_registration {
            systems.reverse();
        }
        for system in systems {
            dag.add_system(system).expect("add system");
        }
        let mut edges = vec![
            ("input_poll", "ai_plan"),
            ("input_poll", "physics_step"),
            ("ai_plan", "combat_resolve"),
            ("physics_step", "combat_resolve"),
            ("combat_resolve", "render_prep"),
            ("combat_resolve", "telemetry_flush"),
        ];
        if reverse_registration {
            edges.reverse();
        }
        for (before, after) in edges {
            dag.add_edge(before, after);
        }

        let mut filter =
            ConditionalScheduleFilter::new(DependencySkipPolicy::CascadeSkipDependents);
        filter
            .set_expr(
                "ai_plan",
                ConditionExpr::every_n_ticks(2)
                    .and(ConditionExpr::resource_present("navmesh"))
                    .and(ConditionExpr::resource_changed("navmesh", 1)),
            )
            .expect("set ai");
        filter
            .set_expr("telemetry_flush", ConditionExpr::event_pending("metrics"))
            .expect("set telemetry");

        let mut tick_hashes = Vec::new();
        for tick in 0..12_u64 {
            let mut ctx = ConditionContext::new(tick)
                .with_machine_state("scene", "Battle")
                .with_resource_version("navmesh", if tick >= 4 { 2 } else { 1 });
            if tick % 3 == 0 {
                ctx.set_event_pending("metrics", 3);
            }
            let gated = filter
                .plan_from_dag_strict(&dag, ScheduleTieBreak::Lexicographical, &ctx)
                .expect("gated plan");
            tick_hashes.push((gated.plan_hash(), gated.plan_hash_hex()));
        }
        tick_hashes
    };

    let run_a = build_and_run(false);
    let run_b = build_and_run(true);
    assert_eq!(run_a, run_b);
    assert_ne!(run_a[0].0, run_a[4].0);
    assert_eq!(run_a[0].1.len(), 64);
}

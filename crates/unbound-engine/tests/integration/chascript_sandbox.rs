use unbound_engine::{
    ChaScriptCompileError, ChaScriptHotReloadError, ChaScriptHotReloadSession,
    InMemoryScriptHostBridge, ScriptBudget, ScriptBudgetKind, ScriptCapability,
    ScriptCapabilitySet, ScriptPolicy, ScriptSandboxError, ScriptValue, compile_chascript_source,
};

fn build_demo_host() -> InMemoryScriptHostBridge {
    let mut host = InMemoryScriptHostBridge::new();
    host.insert_world_query("enemy_count", ScriptValue::Int(12));
    host.insert_world_query("wave_bonus", ScriptValue::Int(5));
    host.insert_localization_key("ui.wave.title", "Wave Ready");
    host.insert_restricted_component(42, "Health", ScriptValue::Int(100));
    host
}

fn build_standard_policy(max_instructions: u64) -> ScriptPolicy {
    let caps = ScriptCapabilitySet::from_capabilities([
        ScriptCapability::ReadWorldQuery,
        ScriptCapability::EmitDeterministicEvent,
        ScriptCapability::ReadLocalizationKey,
        ScriptCapability::ReadRestrictedComponent,
    ]);
    let budget = ScriptBudget::new(max_instructions, 8, 256 * 1024, 16);
    ScriptPolicy::new(budget, caps)
}

#[test]
fn chascript_100_tick_dual_run_is_bit_exact() {
    let source = r#"
        fn pulse() {
            allocate_bytes(64);
            release_bytes(64);
        }
        let enemies = query_world("enemy_count");
        let bonus = query_world("wave_bonus");
        let mut score = enemies + 3;
        score += 2;
        pulse();
        emit_event("combat.score", score);
        return score;
    "#;

    let run_once = || -> Vec<[u8; 32]> {
        let mut host = build_demo_host();
        let mut session = ChaScriptHotReloadSession::new(
            "mod.combat.scoring",
            source,
            build_standard_policy(500),
        )
        .expect("compile initial chascript module");
        let mut hashes = Vec::with_capacity(100);
        for tick in 1..=100_u64 {
            let result = session.step_tick(&mut host).expect("step chascript tick");
            assert_eq!(result.tick, tick);
            assert_eq!(result.return_value, ScriptValue::Int(17));
            assert_eq!(result.emitted_events.len(), 1);
            hashes.push(result.state_hash);
        }
        hashes
    };

    let run_a = run_once();
    let run_b = run_once();
    assert_eq!(run_a.len(), 100);
    assert_eq!(run_a, run_b);
}

#[test]
fn chascript_budget_exhaustion_aborts_deterministically_and_rolls_back() {
    let source = r#"
        let mut acc = 0;
        for _ in 0..50 {
            acc += 1;
        }
        return acc;
    "#;

    let mut host = build_demo_host();
    let mut session =
        ChaScriptHotReloadSession::new("mod.budget.guard", source, build_standard_policy(12))
            .expect("compile bounded loop chascript");
    let before_hash = session.state_hash();
    let err = session
        .step_tick(&mut host)
        .expect_err("must hit instruction budget limit");
    assert!(matches!(
        err,
        ScriptSandboxError::BudgetExceeded {
            kind: ScriptBudgetKind::Instructions,
            ..
        }
    ));
    assert_eq!(session.state_hash(), before_hash);
    assert_eq!(session.context().tick(), 0);
}

#[test]
fn chascript_safepoint_hot_reload_commits_valid_and_rolls_back_invalid_updates() {
    let v1_source = r#"
        let base = query_world("enemy_count");
        let total = base + 10;
        return total;
    "#;
    let v2_source = r#"
        let base = query_world("enemy_count");
        let total = base + 25;
        emit_event("combat.upgraded", total);
        return total;
    "#;
    let syntax_broken = "let x = (;";
    let capability_forbidden = r#"
        probe_capability("filesystem_access", "/etc/passwd");
        return 1;
    "#;
    let budget_exceeding = r#"
        let mut acc = 0;
        for _ in 0..64 {
            acc += 1;
        }
        return acc;
    "#;

    let mut host = build_demo_host();
    let mut session =
        ChaScriptHotReloadSession::new("mod.hotreload.demo", v1_source, build_standard_policy(24))
            .expect("init v1 session");

    let r1 = session.step_tick(&mut host).expect("v1 tick 1");
    assert_eq!(r1.return_value, ScriptValue::Int(22));
    assert_eq!(session.active_revision(), 1);

    let state_before_failures = session.state_hash();
    let v1_hash = session.active_module().program_hash();

    let err_syntax = session
        .hot_reload_at_safepoint(syntax_broken, &mut host)
        .expect_err("syntax error must roll back");
    assert!(matches!(
        err_syntax,
        ChaScriptHotReloadError::CompileFailed(ChaScriptCompileError::ParseFailed { .. })
    ));
    assert_eq!(session.active_revision(), 1);
    assert_eq!(session.active_module().program_hash(), v1_hash);
    assert_eq!(session.state_hash(), state_before_failures);

    let err_cap = session
        .hot_reload_at_safepoint(capability_forbidden, &mut host)
        .expect_err("forbidden capability must roll back");
    assert!(matches!(
        err_cap,
        ChaScriptHotReloadError::SandboxFailed(ScriptSandboxError::ForbiddenCapability { .. })
    ));
    assert_eq!(session.active_revision(), 1);
    assert_eq!(session.state_hash(), state_before_failures);

    let err_budget = session
        .hot_reload_at_safepoint(budget_exceeding, &mut host)
        .expect_err("budget overflow must roll back");
    assert!(matches!(
        err_budget,
        ChaScriptHotReloadError::SandboxFailed(ScriptSandboxError::BudgetExceeded {
            kind: ScriptBudgetKind::Instructions,
            ..
        })
    ));
    assert_eq!(session.active_revision(), 1);
    assert_eq!(session.state_hash(), state_before_failures);

    let r1_after_rollbacks = session.step_tick(&mut host).expect("v1 still runs cleanly");
    assert_eq!(r1_after_rollbacks.return_value, ScriptValue::Int(22));

    let commit_report = session
        .hot_reload_at_safepoint(v2_source, &mut host)
        .expect("valid v2 must commit");
    assert!(commit_report.committed);
    assert!(!commit_report.rolled_back);
    assert_eq!(commit_report.previous_revision, 1);
    assert_eq!(commit_report.active_revision, 2);
    assert_ne!(
        commit_report.previous_program_hash,
        commit_report.active_program_hash
    );

    let r2 = session.step_tick(&mut host).expect("v2 tick");
    assert_eq!(r2.return_value, ScriptValue::Int(37));
    assert_eq!(r2.emitted_events.len(), 1);
    assert_eq!(session.reload_history().len(), 4);
}

#[test]
fn chascript_pie_session_rolls_back_state_with_zero_leak() {
    let source = r#"
        let hp = read_component(42, "Health");
        let label = read_localization("ui.wave.title");
        let next_hp = hp - 15;
        emit_event("combat.damage", next_hp);
        return next_hp;
    "#;

    let mut host = build_demo_host();
    let mut session =
        ChaScriptHotReloadSession::new("mod.pie.rollback", source, build_standard_policy(200))
            .expect("init pie session");

    let baseline = session.step_tick(&mut host).expect("pre-pie tick");
    assert_eq!(baseline.return_value, ScriptValue::Int(85));

    let pre_pie_hash = session.enter_pie_session().expect("enter PIE");
    for _ in 0..5 {
        let _ = session.step_tick(&mut host).expect("play tick inside PIE");
    }
    assert_ne!(session.state_hash(), pre_pie_hash);

    let rollback = session.exit_pie_session().expect("exit PIE");
    assert!(rollback.zero_leak);
    assert_eq!(rollback.pre_pie_hash, pre_pie_hash);
    assert_eq!(rollback.post_pie_hash, pre_pie_hash);
    assert_eq!(session.state_hash(), pre_pie_hash);
}

#[test]
fn chascript_compiler_rejects_empty_script_id_and_oversized_loops() {
    assert_eq!(
        compile_chascript_source("   ", "return 1;"),
        Err(ChaScriptCompileError::EmptyScriptId)
    );
    let huge_loop = "for _ in 0..20000 { allocate_bytes(1); }";
    assert!(matches!(
        compile_chascript_source("mod.huge", huge_loop),
        Err(ChaScriptCompileError::LoopBoundExceeded { .. })
    ));
}

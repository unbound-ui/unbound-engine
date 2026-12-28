use std::collections::BTreeMap;

use unbound_engine::core::{DeterministicHash, PieParticipant};
use unbound_engine::{
    InMemoryScriptHostBridge, SCRIPT_SANDBOX_PARTICIPANT_NAME, ScriptAuditDecision, ScriptBudget,
    ScriptBudgetKind, ScriptBudgetMeter, ScriptCapability, ScriptCapabilitySet,
    ScriptExecutionContext, ScriptFloat, ScriptInstruction, ScriptPolicy, ScriptProgram,
    ScriptSandboxError, ScriptValue,
};

fn build_fixture_host() -> InMemoryScriptHostBridge {
    let mut host = InMemoryScriptHostBridge::new();
    host.insert_world_query("arena.enemy_count", ScriptValue::Int(12))
        .insert_localization_key("hud.wave_clear", "Wave Cleared")
        .insert_restricted_component(
            7,
            "Health",
            ScriptValue::Map(BTreeMap::from([
                ("current".to_string(), ScriptValue::Int(85)),
                ("max".to_string(), ScriptValue::Int(100)),
            ])),
        )
        .insert_restricted_component(7, "SecretKernelState", ScriptValue::Int(999));
    host
}

fn build_standard_policy() -> ScriptPolicy {
    ScriptPolicy::new(ScriptBudget::standard(), ScriptCapabilitySet::all_safe())
        .with_allowed_component("Health")
        .with_allowed_event_channel("gameplay.wave")
}

fn build_deterministic_program() -> ScriptProgram {
    ScriptProgram::new(
        "mod.wave_controller",
        vec![
            ScriptInstruction::QueryWorld {
                dst: "enemies".to_string(),
                query_key: "arena.enemy_count".to_string(),
            },
            ScriptInstruction::AddInt {
                dst: "enemies".to_string(),
                lhs: "enemies".to_string(),
                delta: 3,
            },
            ScriptInstruction::ReadLocalization {
                dst: "banner".to_string(),
                locale_key: "hud.wave_clear".to_string(),
            },
            ScriptInstruction::ReadRestrictedComponent {
                dst: "hp".to_string(),
                entity_id: 7,
                component_name: "Health".to_string(),
            },
            ScriptInstruction::SetLocal {
                name: "multiplier".to_string(),
                value: ScriptValue::float(1.5).expect("finite float"),
            },
            ScriptInstruction::AddFloat {
                dst: "multiplier".to_string(),
                lhs: "multiplier".to_string(),
                delta: ScriptFloat::new(-0.0).expect("canonical negative zero"),
            },
            ScriptInstruction::EmitEvent {
                channel: "gameplay.wave".to_string(),
                value_local: "enemies".to_string(),
            },
            ScriptInstruction::ReturnLocal {
                name: "enemies".to_string(),
            },
        ],
    )
}

#[test]
fn script_sandbox_budget_exhaustion_intercepts_all_four_quotas_precisely() {
    let mut host = build_fixture_host();

    let mut inst_ctx = ScriptExecutionContext::new(ScriptPolicy::new(
        ScriptBudget::new(2, 4, 4096, 4),
        ScriptCapabilitySet::all_safe(),
    ))
    .expect("valid instruction budget context");
    let inst_prog = ScriptProgram::new(
        "mod.inst_limit",
        vec![
            ScriptInstruction::SetLocal {
                name: "a".to_string(),
                value: ScriptValue::Int(1),
            },
            ScriptInstruction::SetLocal {
                name: "b".to_string(),
                value: ScriptValue::Int(2),
            },
            ScriptInstruction::SetLocal {
                name: "c".to_string(),
                value: ScriptValue::Int(3),
            },
        ],
    );
    assert_eq!(
        inst_ctx.execute(&inst_prog, &mut host),
        Err(ScriptSandboxError::BudgetExceeded {
            kind: ScriptBudgetKind::Instructions,
            limit: 2,
            attempted: 3,
        })
    );

    let mut depth_ctx = ScriptExecutionContext::new(ScriptPolicy::new(
        ScriptBudget::new(32, 2, 4096, 4),
        ScriptCapabilitySet::all_safe(),
    ))
    .expect("valid depth budget context");
    let depth_prog = ScriptProgram::new(
        "mod.depth_limit",
        vec![ScriptInstruction::CallSubroutine {
            instructions: vec![ScriptInstruction::CallSubroutine {
                instructions: vec![ScriptInstruction::SetLocal {
                    name: "too_deep".to_string(),
                    value: ScriptValue::Bool(true),
                }],
            }],
        }],
    );
    assert_eq!(
        depth_ctx.execute(&depth_prog, &mut host),
        Err(ScriptSandboxError::BudgetExceeded {
            kind: ScriptBudgetKind::CallDepth,
            limit: 2,
            attempted: 3,
        })
    );

    let mut mem_ctx = ScriptExecutionContext::new(ScriptPolicy::new(
        ScriptBudget::new(32, 4, 128, 4),
        ScriptCapabilitySet::all_safe(),
    ))
    .expect("valid memory budget context");
    let mem_prog = ScriptProgram::new(
        "mod.mem_limit",
        vec![
            ScriptInstruction::AllocateBytes { bytes: 100 },
            ScriptInstruction::AllocateBytes { bytes: 29 },
        ],
    );
    assert_eq!(
        mem_ctx.execute(&mem_prog, &mut host),
        Err(ScriptSandboxError::BudgetExceeded {
            kind: ScriptBudgetKind::MemoryBytes,
            limit: 128,
            attempted: 129,
        })
    );

    let mut event_ctx = ScriptExecutionContext::new(ScriptPolicy::new(
        ScriptBudget::new(32, 4, 4096, 1),
        ScriptCapabilitySet::all_safe(),
    ))
    .expect("valid event budget context");
    let event_prog = ScriptProgram::new(
        "mod.event_limit",
        vec![
            ScriptInstruction::SetLocal {
                name: "payload".to_string(),
                value: ScriptValue::Int(42),
            },
            ScriptInstruction::EmitEvent {
                channel: "gameplay.wave".to_string(),
                value_local: "payload".to_string(),
            },
            ScriptInstruction::EmitEvent {
                channel: "gameplay.wave".to_string(),
                value_local: "payload".to_string(),
            },
        ],
    );
    assert_eq!(
        event_ctx.execute(&event_prog, &mut host),
        Err(ScriptSandboxError::BudgetExceeded {
            kind: ScriptBudgetKind::EventsPerTick,
            limit: 1,
            attempted: 2,
        })
    );
    assert_eq!(
        event_ctx.audit_log().last().map(|entry| entry.decision),
        Some(ScriptAuditDecision::DeniedBudgetExceeded)
    );
}

#[test]
fn script_sandbox_capability_gating_denies_unauthorized_and_forbidden_calls_with_audit() {
    let mut host = build_fixture_host();

    let policy = ScriptPolicy::new(
        ScriptBudget::strict(),
        ScriptCapabilitySet::from_capabilities([
            ScriptCapability::ReadWorldQuery,
            ScriptCapability::ReadRestrictedComponent,
        ]),
    )
    .with_allowed_component("Health");
    let mut ctx = ScriptExecutionContext::new(policy).expect("valid policy");

    let denied_locale = ScriptProgram::new(
        "mod.denied_locale",
        vec![ScriptInstruction::ReadLocalization {
            dst: "txt".to_string(),
            locale_key: "hud.wave_clear".to_string(),
        }],
    );
    assert_eq!(
        ctx.execute(&denied_locale, &mut host),
        Err(ScriptSandboxError::CapabilityDenied {
            capability: ScriptCapability::ReadLocalizationKey,
            target: "hud.wave_clear".to_string(),
        })
    );
    assert_eq!(ctx.audit_log().len(), 1);
    assert_eq!(
        ctx.audit_log()[0].decision,
        ScriptAuditDecision::DeniedCapability
    );
    assert_eq!(
        ctx.audit_log()[0].capability,
        ScriptCapability::ReadLocalizationKey
    );

    let denied_component = ScriptProgram::new(
        "mod.denied_component",
        vec![ScriptInstruction::ReadRestrictedComponent {
            dst: "secret".to_string(),
            entity_id: 7,
            component_name: "SecretKernelState".to_string(),
        }],
    );
    assert_eq!(
        ctx.execute(&denied_component, &mut host),
        Err(ScriptSandboxError::AllowlistDenied {
            capability: ScriptCapability::ReadRestrictedComponent,
            target: "SecretKernelState".to_string(),
        })
    );
    assert_eq!(
        ctx.audit_log().last().map(|entry| entry.decision),
        Some(ScriptAuditDecision::DeniedAllowlist)
    );

    for forbidden in ScriptCapability::PERMANENTLY_FORBIDDEN {
        let probe = ScriptProgram::new(
            "mod.forbidden_probe",
            vec![ScriptInstruction::RequestCapabilityProbe {
                capability: forbidden,
                target: "host://blocked".to_string(),
            }],
        );
        assert_eq!(
            ctx.execute(&probe, &mut host),
            Err(ScriptSandboxError::ForbiddenCapability {
                capability: forbidden,
                target: "host://blocked".to_string(),
            })
        );
        let last = ctx.audit_log().last().expect("audit entry recorded");
        assert_eq!(last.capability, forbidden);
        assert_eq!(
            last.decision,
            ScriptAuditDecision::DeniedForbiddenCapability
        );
    }

    assert!(host.emitted_events().is_empty());
}

#[test]
fn script_sandbox_dual_run_produces_bit_exact_blake3_hashes() {
    let program = build_deterministic_program();
    let policy = build_standard_policy();

    let mut host_a = build_fixture_host();
    let mut ctx_a = ScriptExecutionContext::new(policy.clone()).expect("ctx_a");
    ctx_a.set_tick(17);
    let res_a = ctx_a
        .execute(&program, &mut host_a)
        .expect("first run succeeds");

    let mut host_b = build_fixture_host();
    let mut ctx_b = ScriptExecutionContext::new(policy).expect("ctx_b");
    ctx_b.set_tick(17);
    let res_b = ctx_b
        .execute(&program, &mut host_b)
        .expect("second run succeeds");

    assert_eq!(res_a.return_value, ScriptValue::Int(15));
    assert_eq!(res_a, res_b);
    assert_eq!(res_a.output_hash, res_b.output_hash);
    assert_eq!(res_a.state_hash, res_b.state_hash);
    assert_eq!(res_a.output_hash_hex(), res_b.output_hash_hex());
    assert_eq!(res_a.state_hash_hex(), res_b.state_hash_hex());
    assert_eq!(res_a.deterministic_digest(), res_b.deterministic_digest());
    assert_eq!(host_a.deterministic_digest(), host_b.deterministic_digest());
    assert_eq!(program.program_hash(), program.program_hash());
    assert_eq!(res_a.emitted_events.len(), 1);
    assert_eq!(res_a.audit_entries_recorded, 4);
}

#[test]
fn script_sandbox_pie_session_isolation_and_rollback_zero_leak() {
    let policy = build_standard_policy();
    let program = build_deterministic_program();
    let mut host = build_fixture_host();

    let mut ctx = ScriptExecutionContext::new(policy).expect("valid context");
    assert_eq!(ctx.participant_name(), SCRIPT_SANDBOX_PARTICIPANT_NAME);

    ctx.set_tick(5);
    let baseline_prog = ScriptProgram::new(
        "mod.baseline",
        vec![ScriptInstruction::SetLocal {
            name: "persisted_flag".to_string(),
            value: ScriptValue::Bool(true),
        }],
    );
    let _ = ctx
        .execute(&baseline_prog, &mut host)
        .expect("baseline execution");
    let baseline_hash = ctx.state_hash();

    for round in 1..=3_u64 {
        let pre_hash = ctx.enter_pie_session().expect("enter PIE session");
        assert_eq!(pre_hash, baseline_hash);
        assert!(ctx.is_pie_session_active());
        assert_eq!(
            ctx.enter_pie_session(),
            Err(ScriptSandboxError::PieSessionAlreadyActive)
        );

        ctx.set_tick(100 + round);
        let _ = ctx
            .execute(&program, &mut host)
            .expect("PIE execution succeeds");
        assert_ne!(
            ctx.state_hash(),
            baseline_hash,
            "PIE mutations must diverge state hash before rollback"
        );

        let report = ctx.exit_pie_session().expect("exit PIE session");
        assert!(report.zero_leak);
        assert_eq!(report.pre_pie_hash, baseline_hash);
        assert_eq!(report.post_pie_hash, baseline_hash);
        assert_eq!(ctx.state_hash(), baseline_hash);
        assert!(!ctx.is_pie_session_active());
        assert_eq!(ctx.tick(), 5);
        assert_eq!(ctx.emitted_events().len(), 0);
        assert_eq!(
            ctx.locals().get("persisted_flag"),
            Some(&ScriptValue::Bool(true))
        );
        assert!(!ctx.locals().contains_key("enemies"));
    }

    ctx.capture_pie_snapshot();
    ctx.advance_tick();
    let _ = ctx.execute(&program, &mut host).expect("trait PIE run");
    assert_ne!(ctx.state_hash(), baseline_hash);
    ctx.reset_pie_state();
    ctx.restore_pie_snapshot();
    assert_eq!(ctx.state_hash(), baseline_hash);
    assert_eq!(
        ctx.exit_pie_session(),
        Err(ScriptSandboxError::PieSessionNotActive)
    );
}

#[test]
fn script_sandbox_boundary_validation_is_panic_free() {
    let mut host = build_fixture_host();
    let mut ctx = ScriptExecutionContext::new(build_standard_policy()).expect("valid context");

    let empty_id = ScriptProgram::new("   ", vec![]);
    assert!(matches!(
        ctx.execute(&empty_id, &mut host),
        Err(ScriptSandboxError::InvalidProgram { .. })
    ));

    let missing_local = ScriptProgram::new(
        "mod.missing",
        vec![ScriptInstruction::ReturnLocal {
            name: "does_not_exist".to_string(),
        }],
    );
    assert_eq!(
        ctx.execute(&missing_local, &mut host),
        Err(ScriptSandboxError::MissingLocal {
            name: "does_not_exist".to_string(),
        })
    );

    let type_mismatch = ScriptProgram::new(
        "mod.mismatch",
        vec![
            ScriptInstruction::SetLocal {
                name: "x".to_string(),
                value: ScriptValue::Text("not_an_int".to_string()),
            },
            ScriptInstruction::AddInt {
                dst: "x".to_string(),
                lhs: "x".to_string(),
                delta: 1,
            },
        ],
    );
    assert_eq!(
        ctx.execute(&type_mismatch, &mut host),
        Err(ScriptSandboxError::TypeMismatch {
            expected: "Int",
            local: "x".to_string(),
        })
    );

    let int_overflow = ScriptProgram::new(
        "mod.overflow",
        vec![
            ScriptInstruction::SetLocal {
                name: "n".to_string(),
                value: ScriptValue::Int(i64::MAX),
            },
            ScriptInstruction::AddInt {
                dst: "n".to_string(),
                lhs: "n".to_string(),
                delta: 1,
            },
        ],
    );
    assert_eq!(
        ctx.execute(&int_overflow, &mut host),
        Err(ScriptSandboxError::IntegerOverflow)
    );

    assert_eq!(
        ScriptValue::float(f64::NAN),
        Err(ScriptSandboxError::NonFiniteFloat)
    );
    assert_eq!(
        ScriptValue::float(f64::INFINITY),
        Err(ScriptSandboxError::NonFiniteFloat)
    );

    let mut meter = ScriptBudgetMeter::new(ScriptBudget::strict()).expect("valid meter");
    assert_eq!(
        meter.charge_instructions(u64::MAX),
        Err(ScriptSandboxError::BudgetExceeded {
            kind: ScriptBudgetKind::Instructions,
            limit: ScriptBudget::strict().max_instructions,
            attempted: u64::MAX,
        })
    );
    assert_eq!(
        meter.allocate_memory(u64::MAX),
        Err(ScriptSandboxError::BudgetExceeded {
            kind: ScriptBudgetKind::MemoryBytes,
            limit: ScriptBudget::strict().max_memory_bytes,
            attempted: u64::MAX,
        })
    );
}

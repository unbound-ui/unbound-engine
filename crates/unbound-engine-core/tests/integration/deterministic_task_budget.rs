use unbound_engine_core::{
    BudgetedTaskId, DeterministicTaskBudget, PieParticipant, TASK_BUDGET_HASH_DOMAIN,
    TaskBudgetConfig, TaskBudgetError, TaskPriority, TaskSliceSpec,
};

fn make_spec(
    id: u64,
    priority: TaskPriority,
    total_steps: u32,
    unit_cost_per_step: u32,
    enqueued_tick: u64,
) -> TaskSliceSpec {
    TaskSliceSpec {
        id: BudgetedTaskId::new(id),
        priority,
        total_steps,
        unit_cost_per_step,
        enqueued_tick,
    }
}

#[test]
fn priority_ordering_and_deterministic_tie_breaking() {
    let config = TaskBudgetConfig {
        frame_unit_budget: 100,
        max_pending_tasks: 16,
        aging_boost_per_tick: 1,
        starvation_threshold_ticks: 100,
        max_starvation_override_per_tick: 2,
    };
    let mut scheduler = DeterministicTaskBudget::new(config);

    // Enqueue out of order to verify strict ordering:
    // (effective_priority DESC, enqueued_tick ASC, task_id ASC)
    assert!(
        scheduler
            .enqueue(make_spec(20, TaskPriority::Normal, 2, 20, 5))
            .is_ok()
    );
    assert!(
        scheduler
            .enqueue(make_spec(10, TaskPriority::Normal, 2, 20, 5))
            .is_ok()
    );
    assert!(
        scheduler
            .enqueue(make_spec(30, TaskPriority::Normal, 2, 20, 2))
            .is_ok()
    );
    assert!(
        scheduler
            .enqueue(make_spec(40, TaskPriority::Critical, 1, 20, 10))
            .is_ok()
    );
    assert!(
        scheduler
            .enqueue(make_spec(50, TaskPriority::High, 1, 20, 9))
            .is_ok()
    );

    let report = scheduler.dispatch_tick(11);
    let granted_ids: Vec<u64> = report.grants.iter().map(|g| g.task_id.raw()).collect();
    assert_eq!(granted_ids, vec![40, 50, 30, 10]);
    assert_eq!(report.consumed_units, 100);
    assert_eq!(report.remaining_units, 0);
    assert_eq!(
        report.completed_tasks,
        vec![
            BudgetedTaskId::new(40),
            BudgetedTaskId::new(50),
            BudgetedTaskId::new(30),
        ]
    );
    assert_eq!(report.active_task_count, 2);

    // Task 10 received 1 of 2 steps; task 20 waited 1 tick.
    let t10 = scheduler.get(BudgetedTaskId::new(10));
    assert!(t10.is_some());
    if let Some(record) = t10 {
        assert_eq!(record.completed_steps, 1);
        assert_eq!(record.waiting_ticks, 0);
    }
    let t20 = scheduler.get(BudgetedTaskId::new(20));
    assert!(t20.is_some());
    if let Some(record) = t20 {
        assert_eq!(record.completed_steps, 0);
        assert_eq!(record.waiting_ticks, 1);
    }

    let drained = scheduler.drain_completed();
    assert_eq!(drained, report.completed_tasks);
    assert!(scheduler.drain_completed().is_empty());
}

#[test]
fn aging_and_starvation_override_prevent_indefinite_blocking() {
    let config = TaskBudgetConfig {
        frame_unit_budget: 50,
        max_pending_tasks: 16,
        aging_boost_per_tick: 5,
        starvation_threshold_ticks: 3,
        max_starvation_override_per_tick: 1,
    };
    let mut scheduler = DeterministicTaskBudget::new(config);

    // Low-priority background task enqueued early.
    assert!(
        scheduler
            .enqueue(make_spec(1, TaskPriority::Background, 3, 25, 0))
            .is_ok()
    );
    // High-priority heavy task consumes full budget each tick.
    assert!(
        scheduler
            .enqueue(make_spec(2, TaskPriority::Critical, 20, 50, 0))
            .is_ok()
    );

    // Ticks 1..=3: Critical task consumes all 50 units; Background waits 1, 2, 3 ticks.
    for tick in 1..=3 {
        let rep = scheduler.dispatch_tick(tick);
        assert_eq!(rep.grants.len(), 1);
        assert_eq!(rep.grants[0].task_id, BudgetedTaskId::new(2));
        assert!(!rep.grants[0].starvation_promoted);
    }

    // Tick 4: Background has waiting_ticks == 3 >= threshold(3) -> starvation promoted!
    let rep4 = scheduler.dispatch_tick(4);
    assert_eq!(rep4.starving_task_count, 1);
    assert!(!rep4.grants.is_empty());
    assert_eq!(rep4.grants[0].task_id, BudgetedTaskId::new(1));
    assert!(rep4.grants[0].starvation_promoted);
    assert_eq!(rep4.grants[0].start_step, 0);
    assert_eq!(rep4.grants[0].step_count, 2);
    assert_eq!(rep4.grants[0].charged_units, 50);
    assert_eq!(scheduler.total_starvation_promotions(), 1);
}

#[test]
fn starvation_override_respects_max_override_per_tick_cap() {
    let config = TaskBudgetConfig {
        frame_unit_budget: 10,
        max_pending_tasks: 16,
        aging_boost_per_tick: 1,
        starvation_threshold_ticks: 2,
        max_starvation_override_per_tick: 1,
    };
    let mut scheduler = DeterministicTaskBudget::new(config);

    // Blocking critical task takes 10 units per step.
    assert!(
        scheduler
            .enqueue(make_spec(1, TaskPriority::Critical, 10, 10, 0))
            .is_ok()
    );
    // Two background tasks that will both starve simultaneously.
    assert!(
        scheduler
            .enqueue(make_spec(2, TaskPriority::Background, 2, 10, 0))
            .is_ok()
    );
    assert!(
        scheduler
            .enqueue(make_spec(3, TaskPriority::Background, 2, 10, 0))
            .is_ok()
    );

    let _ = scheduler.dispatch_tick(1);
    let _ = scheduler.dispatch_tick(2);

    // Tick 3: both tasks 2 and 3 are starving, but cap is 1 -> only task 2 promoted.
    let rep3 = scheduler.dispatch_tick(3);
    assert_eq!(rep3.starving_task_count, 2);
    assert_eq!(rep3.grants.len(), 1);
    assert_eq!(rep3.grants[0].task_id, BudgetedTaskId::new(2));
    assert!(rep3.grants[0].starvation_promoted);
}

#[test]
fn head_of_line_single_step_overrun_prevents_deadlock() {
    let config = TaskBudgetConfig {
        frame_unit_budget: 100,
        max_pending_tasks: 8,
        aging_boost_per_tick: 10,
        starvation_threshold_ticks: 4,
        max_starvation_override_per_tick: 2,
    };
    let mut scheduler = DeterministicTaskBudget::new(config);

    // Single step costs 250 > frame_unit_budget(100), must still advance 1 step at head of line.
    assert!(
        scheduler
            .enqueue(make_spec(7, TaskPriority::High, 2, 250, 0))
            .is_ok()
    );
    assert!(
        scheduler
            .enqueue(make_spec(8, TaskPriority::Normal, 2, 50, 0))
            .is_ok()
    );

    let rep1 = scheduler.dispatch_tick(1);
    assert_eq!(rep1.grants.len(), 1);
    assert_eq!(rep1.grants[0].task_id, BudgetedTaskId::new(7));
    assert_eq!(rep1.grants[0].start_step, 0);
    assert_eq!(rep1.grants[0].step_count, 1);
    assert_eq!(rep1.grants[0].charged_units, 250);
    assert_eq!(rep1.consumed_units, 250);
    assert_eq!(rep1.remaining_units, 0);

    let rep2 = scheduler.dispatch_tick(2);
    assert_eq!(rep2.grants.len(), 1);
    assert_eq!(rep2.grants[0].task_id, BudgetedTaskId::new(7));
    assert_eq!(rep2.grants[0].start_step, 1);
    assert_eq!(rep2.grants[0].step_count, 1);
    assert_eq!(rep2.completed_tasks, vec![BudgetedTaskId::new(7)]);
}

#[test]
fn cancel_reprioritize_advance_progress_and_structured_errors() {
    let config = TaskBudgetConfig {
        frame_unit_budget: 100,
        max_pending_tasks: 2,
        aging_boost_per_tick: 1,
        starvation_threshold_ticks: 10,
        max_starvation_override_per_tick: 1,
    };
    let mut scheduler = DeterministicTaskBudget::new(config);

    // Invalid zero steps
    assert_eq!(
        scheduler.enqueue(make_spec(1, TaskPriority::Normal, 0, 10, 0)),
        Err(TaskBudgetError::InvalidZeroSteps {
            task_id: BudgetedTaskId::new(1),
        })
    );
    // Invalid zero unit cost
    assert!(matches!(
        scheduler.enqueue(make_spec(1, TaskPriority::Normal, 5, 0, 0)),
        Err(TaskBudgetError::InvalidSpec {
            task_id,
            ..
        }) if task_id == BudgetedTaskId::new(1)
    ));

    // Normal enqueue up to capacity
    assert!(
        scheduler
            .enqueue(make_spec(1, TaskPriority::Background, 5, 10, 0))
            .is_ok()
    );
    // Duplicate ID
    assert_eq!(
        scheduler.enqueue(make_spec(1, TaskPriority::High, 3, 10, 0)),
        Err(TaskBudgetError::DuplicateTaskId {
            task_id: BudgetedTaskId::new(1),
        })
    );
    assert!(
        scheduler
            .enqueue(make_spec(2, TaskPriority::Normal, 5, 10, 0))
            .is_ok()
    );
    // Queue full
    assert_eq!(
        scheduler.enqueue(make_spec(3, TaskPriority::Critical, 1, 10, 0)),
        Err(TaskBudgetError::QueueFull {
            max_pending_tasks: 2,
        })
    );

    // Not found errors
    assert_eq!(
        scheduler.cancel(BudgetedTaskId::new(99)),
        Err(TaskBudgetError::TaskNotFound {
            task_id: BudgetedTaskId::new(99),
        })
    );
    assert_eq!(
        scheduler.reprioritize(BudgetedTaskId::new(99), TaskPriority::Critical),
        Err(TaskBudgetError::TaskNotFound {
            task_id: BudgetedTaskId::new(99),
        })
    );
    assert_eq!(
        scheduler.advance_progress(BudgetedTaskId::new(99), 1),
        Err(TaskBudgetError::TaskNotFound {
            task_id: BudgetedTaskId::new(99),
        })
    );

    // Reprioritize task 1 above task 2
    assert!(
        scheduler
            .reprioritize(BudgetedTaskId::new(1), TaskPriority::Critical)
            .is_ok()
    );
    // Advance progress partially and then to completion
    assert_eq!(
        scheduler.advance_progress(BudgetedTaskId::new(1), 2),
        Ok(false)
    );
    assert_eq!(
        scheduler.advance_progress(BudgetedTaskId::new(1), 10),
        Ok(true)
    );
    assert_eq!(scheduler.drain_completed(), vec![BudgetedTaskId::new(1)]);
    assert_eq!(scheduler.total_tasks_completed(), 1);

    // Cancel task 2
    let cancelled = scheduler.cancel(BudgetedTaskId::new(2));
    assert!(cancelled.is_ok());
    assert_eq!(scheduler.total_tasks_cancelled(), 1);
    assert!(scheduler.is_empty());
}

#[test]
fn zero_budget_and_extreme_overflow_boundaries_never_panic() {
    // 1. Zero frame budget
    let zero_cfg = TaskBudgetConfig {
        frame_unit_budget: 0,
        max_pending_tasks: 8,
        aging_boost_per_tick: u32::MAX,
        starvation_threshold_ticks: 1,
        max_starvation_override_per_tick: 4,
    };
    let mut zero_sched = DeterministicTaskBudget::new(zero_cfg);
    assert!(
        zero_sched
            .enqueue(make_spec(
                1,
                TaskPriority::Critical,
                u32::MAX,
                u32::MAX,
                u64::MAX
            ))
            .is_ok()
    );
    for tick in [0_u64, 1, u64::MAX - 1, u64::MAX] {
        let rep = zero_sched.dispatch_tick(tick);
        assert!(rep.grants.is_empty());
        assert_eq!(rep.consumed_units, 0);
        assert_eq!(rep.remaining_units, 0);
        assert_eq!(rep.active_task_count, 1);
    }

    // 2. Extreme budget, step count, cost, and tick saturation
    let max_cfg = TaskBudgetConfig {
        frame_unit_budget: u64::MAX,
        max_pending_tasks: 4,
        aging_boost_per_tick: u32::MAX,
        starvation_threshold_ticks: u32::MAX,
        max_starvation_override_per_tick: usize::MAX,
    };
    let mut max_sched = DeterministicTaskBudget::new(max_cfg);
    assert!(
        max_sched
            .enqueue(make_spec(
                u64::MAX,
                TaskPriority::Critical,
                u32::MAX,
                u32::MAX,
                u64::MAX,
            ))
            .is_ok()
    );
    let rep = max_sched.dispatch_tick(u64::MAX);
    assert_eq!(rep.grants.len(), 1);
    assert_eq!(rep.grants[0].step_count, u32::MAX);
    assert!(rep.consumed_units > 0);
    assert_eq!(rep.active_task_count, 0);
}

#[test]
fn blake3_state_hash_is_bit_exact_across_replays_and_enqueue_permutations() {
    assert_eq!(
        TASK_BUDGET_HASH_DOMAIN,
        "unbound.core.deterministic_task_budget.v1"
    );

    let config = TaskBudgetConfig {
        frame_unit_budget: 75,
        max_pending_tasks: 32,
        aging_boost_per_tick: 15,
        starvation_threshold_ticks: 3,
        max_starvation_override_per_tick: 2,
    };

    let specs_a = [
        make_spec(1, TaskPriority::Background, 6, 20, 0),
        make_spec(2, TaskPriority::Normal, 4, 25, 0),
        make_spec(3, TaskPriority::High, 5, 30, 0),
        make_spec(4, TaskPriority::Critical, 3, 40, 0),
    ];
    let specs_b = [specs_a[3], specs_a[1], specs_a[0], specs_a[2]];

    let mut run_a = DeterministicTaskBudget::new(config);
    let mut run_b = DeterministicTaskBudget::new(config);

    for spec in specs_a {
        assert!(run_a.enqueue(spec).is_ok());
    }
    for spec in specs_b {
        assert!(run_b.enqueue(spec).is_ok());
    }

    // Cross-order reconstruction must yield identical state hash immediately.
    assert_eq!(run_a.state_hash(), run_b.state_hash());
    assert_eq!(run_a.state_hash_hex(), run_b.state_hash_hex());

    for tick in 1..=12 {
        let ra = run_a.dispatch_tick(tick);
        let rb = run_b.dispatch_tick(tick);
        assert_eq!(ra, rb);
        assert_eq!(run_a.state_hash(), run_b.state_hash());
    }
    assert!(run_a.is_empty());
    assert!(run_b.is_empty());
}

#[test]
fn pie_participant_zero_residue_and_snapshot_roundtrip() {
    let config = TaskBudgetConfig {
        frame_unit_budget: 60,
        max_pending_tasks: 16,
        aging_boost_per_tick: 10,
        starvation_threshold_ticks: 2,
        max_starvation_override_per_tick: 1,
    };

    let clean_reference = DeterministicTaskBudget::new(config);
    let clean_hash = clean_reference.state_hash();

    let mut scheduler = DeterministicTaskBudget::new(config);
    assert_eq!(scheduler.participant_name(), "deterministic_task_budget");
    assert_eq!(PieParticipant::state_hash(&scheduler), clean_hash);

    // Enter PIE from clean state
    scheduler.capture_pie_snapshot();

    let id1 = scheduler.allocate_task_id();
    let id2 = scheduler.allocate_task_id();
    assert!(
        scheduler
            .enqueue(TaskSliceSpec {
                id: id1,
                priority: TaskPriority::Normal,
                total_steps: 4,
                unit_cost_per_step: 20,
                enqueued_tick: 1,
            })
            .is_ok()
    );
    assert!(
        scheduler
            .enqueue(TaskSliceSpec {
                id: id2,
                priority: TaskPriority::Background,
                total_steps: 3,
                unit_cost_per_step: 30,
                enqueued_tick: 1,
            })
            .is_ok()
    );
    let _ = scheduler.dispatch_tick(1);
    let _ = scheduler.dispatch_tick(2);
    assert_ne!(scheduler.state_hash(), clean_hash);

    // Exit PIE: reset + restore must match clean_hash bit-for-bit
    scheduler.reset_pie_state();
    assert_eq!(scheduler.state_hash(), clean_hash);
    scheduler.restore_pie_snapshot();
    assert_eq!(scheduler.state_hash(), clean_hash);

    // Second PIE run with identical inputs must produce identical hash trajectory
    let mut replay = DeterministicTaskBudget::new(config);
    for target in [&mut scheduler, &mut replay] {
        let a = target.allocate_task_id();
        assert!(
            target
                .enqueue(TaskSliceSpec {
                    id: a,
                    priority: TaskPriority::High,
                    total_steps: 2,
                    unit_cost_per_step: 30,
                    enqueued_tick: 1,
                })
                .is_ok()
        );
        let _ = target.dispatch_tick(1);
    }
    assert_eq!(scheduler.state_hash(), replay.state_hash());
}

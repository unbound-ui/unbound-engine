use unbound_engine_assets::{
    PrefetchBandwidthConfig, PrefetchBandwidthScheduler, PrefetchCancelOutcome,
    PrefetchDeferReason, PrefetchEnqueueOutcome, PrefetchError, PrefetchPriorityTier,
    PrefetchRequest, PrefetchRetryOutcome,
};
use unbound_engine_core::PieParticipant;

#[test]
fn priority_order_and_lexicographical_tie_break() {
    let config = PrefetchBandwidthConfig::new(4096, 8192, 16).with_aging_interval_ticks(0);
    let mut scheduler = PrefetchBandwidthScheduler::new(config).expect("valid config");

    for key in ["asset/c.bin", "asset/a.bin", "asset/b.bin"] {
        let outcome = scheduler
            .enqueue(PrefetchRequest::new(
                key,
                256,
                PrefetchPriorityTier::Normal,
                40,
                300,
                1,
                0,
            ))
            .expect("enqueue tied request");
        assert_eq!(outcome, PrefetchEnqueueOutcome::Enqueued);
    }

    scheduler
        .enqueue(PrefetchRequest::new(
            "asset/closer.bin",
            256,
            PrefetchPriorityTier::Normal,
            10,
            300,
            1,
            0,
        ))
        .expect("enqueue closer");
    scheduler
        .enqueue(PrefetchRequest::new(
            "asset/more_visible.bin",
            256,
            PrefetchPriorityTier::Normal,
            90,
            900,
            1,
            0,
        ))
        .expect("enqueue more visible");
    scheduler
        .enqueue(PrefetchRequest::new(
            "asset/lod_high.bin",
            256,
            PrefetchPriorityTier::Lod,
            200,
            10,
            2,
            0,
        ))
        .expect("enqueue lod");
    scheduler
        .enqueue(PrefetchRequest::new(
            "asset/critical_boot.bin",
            256,
            PrefetchPriorityTier::Critical,
            500,
            1,
            3,
            0,
        ))
        .expect("enqueue critical");

    let plan = scheduler.plan_tick_dispatches(0).expect("plan tick 0");
    assert_eq!(
        plan.dispatched_keys(),
        vec![
            "asset/critical_boot.bin",
            "asset/lod_high.bin",
            "asset/more_visible.bin",
            "asset/closer.bin",
            "asset/a.bin",
            "asset/b.bin",
            "asset/c.bin",
        ]
    );
    assert_eq!(plan.dispatched_bytes, 7 * 256);
    assert_eq!(plan.remaining_budget_bytes, 4096 - 7 * 256);
}

#[test]
fn bandwidth_throttling_burst_cap_and_oversized_rejection() {
    let config = PrefetchBandwidthConfig::new(512, 1024, 4).with_aging_interval_ticks(0);
    let mut scheduler = PrefetchBandwidthScheduler::new(config).expect("valid config");

    assert!(matches!(
        scheduler.enqueue(PrefetchRequest::new(
            "oversized.pak",
            1025,
            PrefetchPriorityTier::Critical,
            0,
            100,
            0,
            0,
        )),
        Err(PrefetchError::RequestExceedsBurstCapacity {
            size_bytes: 1025,
            burst_capacity_bytes: 1024,
            ..
        })
    ));

    let p0 = scheduler.plan_tick_dispatches(0).expect("tick 0");
    assert_eq!(p0.remaining_budget_bytes, 512);

    let p4 = scheduler.plan_tick_dispatches(4).expect("tick 4");
    assert_eq!(p4.remaining_budget_bytes, 1024);

    scheduler
        .enqueue(PrefetchRequest::new(
            "chunk_01.bin",
            768,
            PrefetchPriorityTier::Critical,
            0,
            500,
            0,
            4,
        ))
        .expect("enqueue chunk 1");
    scheduler
        .enqueue(PrefetchRequest::new(
            "chunk_02.bin",
            512,
            PrefetchPriorityTier::Normal,
            0,
            500,
            0,
            4,
        ))
        .expect("enqueue chunk 2");

    let d4 = scheduler.plan_tick_dispatches(4).expect("dispatch tick 4");
    assert_eq!(d4.dispatched_keys(), vec!["chunk_01.bin"]);
    assert_eq!(d4.remaining_budget_bytes, 256);
    assert_eq!(d4.deferred.len(), 1);
    assert_eq!(d4.deferred[0].asset_key, "chunk_02.bin");
    assert_eq!(
        d4.deferred[0].reason,
        PrefetchDeferReason::InsufficientBandwidth
    );

    let d5 = scheduler.plan_tick_dispatches(5).expect("dispatch tick 5");
    assert_eq!(d5.dispatched_keys(), vec!["chunk_02.bin"]);
    assert_eq!(d5.remaining_budget_bytes, 256);
    assert_eq!(scheduler.stats().total_dispatched_bytes, 1280);
    assert_eq!(scheduler.stats().deferred_by_bandwidth, 1);
}

#[test]
fn concurrency_slot_limit_and_completion_cancel_release() {
    let config = PrefetchBandwidthConfig::new(4096, 4096, 2).with_aging_interval_ticks(0);
    let mut scheduler = PrefetchBandwidthScheduler::new(config).expect("valid config");

    for key in ["a.bin", "b.bin", "c.bin", "d.bin"] {
        scheduler
            .enqueue(PrefetchRequest::new(
                key,
                256,
                PrefetchPriorityTier::Normal,
                10,
                100,
                0,
                0,
            ))
            .expect("enqueue");
    }

    let p0 = scheduler.plan_tick_dispatches(0).expect("tick 0");
    assert_eq!(p0.dispatched_keys(), vec!["a.bin", "b.bin"]);
    assert_eq!(p0.inflight_count, 2);
    assert_eq!(p0.pending_count, 2);
    assert_eq!(p0.deferred.len(), 2);
    assert!(
        p0.deferred
            .iter()
            .all(|item| item.reason == PrefetchDeferReason::ConcurrencyLimitReached)
    );

    let completed = scheduler.complete("a.bin").expect("complete a");
    assert_eq!(completed.request.asset_key, "a.bin");
    let cancelled = scheduler.cancel("b.bin").expect("cancel inflight b");
    assert_eq!(cancelled, PrefetchCancelOutcome::CancelledInflight);

    let p1 = scheduler.plan_tick_dispatches(1).expect("tick 1");
    assert_eq!(p1.dispatched_keys(), vec!["c.bin", "d.bin"]);
    assert_eq!(scheduler.stats().total_completed_count, 1);
    assert_eq!(scheduler.stats().total_cancelled_count, 1);
    assert_eq!(scheduler.stats().deferred_by_concurrency, 2);
}

#[test]
fn aging_promotion_prevents_starvation() {
    let config = PrefetchBandwidthConfig::new(1000, 1000, 1).with_aging_interval_ticks(3);
    let mut scheduler = PrefetchBandwidthScheduler::new(config).expect("valid config");

    scheduler
        .enqueue(PrefetchRequest::new(
            "blocker.bin",
            1000,
            PrefetchPriorityTier::Critical,
            0,
            100,
            0,
            0,
        ))
        .expect("enqueue blocker");
    scheduler
        .enqueue(PrefetchRequest::new(
            "starved_speculative.bin",
            500,
            PrefetchPriorityTier::Speculative,
            100,
            10,
            2,
            0,
        ))
        .expect("enqueue starved");

    let p0 = scheduler.plan_tick_dispatches(0).expect("tick 0");
    assert_eq!(p0.dispatched_keys(), vec!["blocker.bin"]);

    scheduler.complete("blocker.bin").expect("complete blocker");
    scheduler
        .enqueue(PrefetchRequest::new(
            "fresh_normal.bin",
            500,
            PrefetchPriorityTier::Normal,
            100,
            10,
            2,
            6,
        ))
        .expect("enqueue fresh normal");

    let p6 = scheduler.plan_tick_dispatches(6).expect("tick 6");
    assert_eq!(p6.aging_promotions_this_tick, 2);
    assert_eq!(p6.dispatched_keys(), vec!["starved_speculative.bin"]);
    assert_eq!(
        p6.dispatched[0].base_tier,
        PrefetchPriorityTier::Speculative
    );
    assert_eq!(p6.dispatched[0].effective_tier, PrefetchPriorityTier::Lod);
    assert_eq!(scheduler.stats().aging_promotions, 2);
}

#[test]
fn retry_backoff_and_exhaustion_lifecycle() {
    let config = PrefetchBandwidthConfig::new(1024, 1024, 2)
        .with_aging_interval_ticks(0)
        .with_retry_policy(2, 6, 2);
    let mut scheduler = PrefetchBandwidthScheduler::new(config).expect("valid config");

    scheduler
        .enqueue(PrefetchRequest::new(
            "flaky.mesh",
            256,
            PrefetchPriorityTier::Lod,
            5,
            200,
            0,
            0,
        ))
        .expect("enqueue flaky");

    let p0 = scheduler.plan_tick_dispatches(0).expect("tick 0");
    assert_eq!(p0.dispatched_keys(), vec!["flaky.mesh"]);

    let retry1 = scheduler
        .fail_and_schedule_retry("flaky.mesh")
        .expect("retry 1");
    assert_eq!(
        retry1,
        PrefetchRetryOutcome::ScheduledRetry {
            attempt: 1,
            backoff_ticks: 2,
            ready_tick: 2,
        }
    );

    let p1 = scheduler.plan_tick_dispatches(1).expect("tick 1");
    assert!(p1.dispatched.is_empty());
    assert_eq!(p1.deferred.len(), 1);
    assert_eq!(
        p1.deferred[0].reason,
        PrefetchDeferReason::RetryBackoffPending
    );

    let p2 = scheduler.plan_tick_dispatches(2).expect("tick 2");
    assert_eq!(p2.dispatched_keys(), vec!["flaky.mesh"]);
    assert_eq!(p2.dispatched[0].retry_count, 1);

    let retry2 = scheduler
        .fail_and_schedule_retry("flaky.mesh")
        .expect("retry 2");
    assert_eq!(
        retry2,
        PrefetchRetryOutcome::ScheduledRetry {
            attempt: 2,
            backoff_ticks: 4,
            ready_tick: 6,
        }
    );

    let p6 = scheduler.plan_tick_dispatches(6).expect("tick 6");
    assert_eq!(p6.dispatched_keys(), vec!["flaky.mesh"]);
    assert_eq!(p6.dispatched[0].retry_count, 2);

    let exhausted = scheduler
        .fail_and_schedule_retry("flaky.mesh")
        .expect("exhaust");
    assert_eq!(exhausted, PrefetchRetryOutcome::Exhausted { attempts: 2 });
    assert_eq!(scheduler.pending_len(), 0);
    assert_eq!(scheduler.inflight_len(), 0);
    assert_eq!(scheduler.stats().total_retries_scheduled, 2);
    assert_eq!(scheduler.stats().total_failed_exhausted, 1);
}

fn run_deterministic_scenario() -> ([u8; 32], Vec<[u8; 32]>) {
    let config = PrefetchBandwidthConfig::new(1024, 2048, 2)
        .with_aging_interval_ticks(4)
        .with_retry_policy(2, 8, 2);
    let mut scheduler = PrefetchBandwidthScheduler::new(config).expect("valid config");
    let mut plan_hashes = Vec::new();

    for (idx, (key, tier, size)) in [
        ("tex/sky.ktx2", PrefetchPriorityTier::Speculative, 512),
        ("mesh/hero.glb", PrefetchPriorityTier::Critical, 768),
        ("tex/ground.ktx2", PrefetchPriorityTier::Normal, 512),
        ("mesh/tree_lod1.glb", PrefetchPriorityTier::Lod, 512),
    ]
    .into_iter()
    .enumerate()
    {
        scheduler
            .enqueue(PrefetchRequest::new(
                key,
                size,
                tier,
                u32::try_from(idx * 10).unwrap_or(u32::MAX),
                400,
                1,
                0,
            ))
            .expect("enqueue");
    }

    let p0 = scheduler.plan_tick_dispatches(0).expect("tick 0");
    plan_hashes.push(p0.plan_hash);
    scheduler.complete("mesh/hero.glb").expect("complete hero");

    let p2 = scheduler.plan_tick_dispatches(2).expect("tick 2");
    plan_hashes.push(p2.plan_hash);
    let _ = scheduler
        .fail_and_schedule_retry("mesh/tree_lod1.glb")
        .expect("retry tree");

    let p5 = scheduler.plan_tick_dispatches(5).expect("tick 5");
    plan_hashes.push(p5.plan_hash);

    (scheduler.state_hash(), plan_hashes)
}

#[test]
fn repeated_execution_produces_identical_blake3_hashes_and_pie_reset_isolates_state() {
    let (hash_a, plans_a) = run_deterministic_scenario();
    let (hash_b, plans_b) = run_deterministic_scenario();
    assert_eq!(hash_a, hash_b);
    assert_eq!(plans_a, plans_b);

    let config = PrefetchBandwidthConfig::new(1024, 2048, 2);
    let mut fresh = PrefetchBandwidthScheduler::new(config).expect("valid config");
    let empty_hash = fresh.state_hash();

    fresh
        .enqueue(PrefetchRequest::new(
            "scene/level01.ron",
            512,
            PrefetchPriorityTier::Critical,
            0,
            1000,
            0,
            0,
        ))
        .expect("enqueue");
    let _ = fresh.plan_tick_dispatches(0).expect("tick 0");
    assert_ne!(fresh.state_hash(), empty_hash);

    fresh.reset();
    assert_eq!(fresh.state_hash(), empty_hash);
    assert_eq!(fresh.logical_tick(), 0);
    assert_eq!(fresh.available_budget_bytes(), 0);
    assert_eq!(fresh.pending_len(), 0);
    assert_eq!(fresh.inflight_len(), 0);

    fresh.capture_pie_snapshot();
    fresh
        .enqueue(PrefetchRequest::new(
            "scene/pie_only.ron",
            256,
            PrefetchPriorityTier::Normal,
            5,
            100,
            0,
            0,
        ))
        .expect("enqueue pie");
    let _ = fresh.plan_tick_dispatches(1).expect("tick 1");
    assert_ne!(PieParticipant::state_hash(&fresh), empty_hash);

    fresh.restore_pie_snapshot();
    assert_eq!(PieParticipant::state_hash(&fresh), empty_hash);
}

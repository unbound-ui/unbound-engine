use std::panic::{AssertUnwindSafe, catch_unwind};

use unbound_engine_core::PieParticipant;
use unbound_engine_ui::{
    ToastCooldownPolicy, ToastMergeTtlPolicy, ToastMessageKey, ToastPreemptionPolicy,
    ToastRateLimiterConfig, ToastRateLimiterEvent, ToastRateLimiterId, ToastRateLimiterPriority,
    ToastSubmission, ToastSubmitDecision, UI_NOTIFICATION_TOAST_RATE_LIMITER_PIE_PARTICIPANT_NAME,
    UiNotificationToastRateLimiter,
};

#[test]
fn toast_rate_limiter_merges_same_key_across_all_ttl_policies_and_saturates_counts() {
    let keep_cfg = ToastRateLimiterConfig {
        default_ttl_ticks: 40,
        merge_ttl_policy: ToastMergeTtlPolicy::KeepExisting,
        ..ToastRateLimiterConfig::default()
    };
    let mut keep_limiter = UiNotificationToastRateLimiter::new(keep_cfg).expect("valid config");
    let (first_dec, _) = keep_limiter
        .submit(
            ToastSubmission::new(ToastMessageKey(10), ToastRateLimiterPriority::Normal, 1)
                .with_count_delta(u32::MAX - 2),
        )
        .expect("first submit");
    let ToastSubmitDecision::Activated { id: first_id, .. } = first_dec else {
        panic!("expected Activated");
    };
    assert!(keep_limiter.advance_ticks(15).is_empty());
    let (merged_dec, merged_events) = keep_limiter
        .submit(
            ToastSubmission::new(ToastMessageKey(10), ToastRateLimiterPriority::Low, 2)
                .with_count_delta(10),
        )
        .expect("merge submit");
    assert_eq!(
        merged_dec,
        ToastSubmitDecision::Merged {
            id: first_id,
            merged_count: u32::MAX,
            merge_hits: 1,
        }
    );
    assert_eq!(
        merged_events,
        vec![ToastRateLimiterEvent::Merged {
            id: first_id,
            message_key: ToastMessageKey(10),
            merged_count: u32::MAX,
            merge_hits: 1,
            priority: ToastRateLimiterPriority::Normal,
            expires_at_tick: 40,
        }]
    );

    let extend_cfg = ToastRateLimiterConfig {
        default_ttl_ticks: 20,
        max_ttl_ticks: 50,
        merge_ttl_policy: ToastMergeTtlPolicy::ExtendByHalfTtl,
        ..ToastRateLimiterConfig::default()
    };
    let mut extend_limiter = UiNotificationToastRateLimiter::new(extend_cfg).expect("valid config");
    let _ = extend_limiter
        .submit(ToastSubmission::new(
            ToastMessageKey(20),
            ToastRateLimiterPriority::Normal,
            10,
        ))
        .expect("activate");
    let _ = extend_limiter.advance_ticks(5);
    let _ = extend_limiter
        .submit(ToastSubmission::new(
            ToastMessageKey(20),
            ToastRateLimiterPriority::High,
            11,
        ))
        .expect("merge extend");
    let slot = extend_limiter
        .get_active_by_key(ToastMessageKey(20))
        .expect("active slot");
    assert_eq!(slot.expires_at_tick, 30);
    assert_eq!(slot.priority, ToastRateLimiterPriority::High);
    assert_eq!(slot.merged_count, 2);
}

#[test]
fn toast_rate_limiter_enforces_cooldown_window_and_drop_vs_bypass_policies() {
    let drop_cfg = ToastRateLimiterConfig {
        cooldown_ticks: 25,
        default_ttl_ticks: 10,
        cooldown_policy: ToastCooldownPolicy::DropDuringCooldown,
        refresh_cooldown_on_throttle: false,
        ..ToastRateLimiterConfig::default()
    };
    let mut limiter = UiNotificationToastRateLimiter::new(drop_cfg).expect("valid config");

    let (dec, _) = limiter
        .submit(ToastSubmission::new(
            ToastMessageKey(100),
            ToastRateLimiterPriority::Normal,
            1,
        ))
        .expect("activate");
    assert!(matches!(dec, ToastSubmitDecision::Activated { .. }));

    let expired = limiter.advance_ticks(10);
    assert_eq!(expired.len(), 1);
    assert!(limiter.is_empty());
    assert_eq!(limiter.active_cooldown_count(), 1);
    assert_eq!(limiter.cooldown_remaining_ticks(ToastMessageKey(100)), 15);

    let (throttled, events) = limiter
        .submit(ToastSubmission::new(
            ToastMessageKey(100),
            ToastRateLimiterPriority::Critical,
            2,
        ))
        .expect("throttled even for critical under DropDuringCooldown");
    assert_eq!(
        throttled,
        ToastSubmitDecision::Throttled {
            cooldown_until_tick: 25,
        }
    );
    assert_eq!(events.len(), 1);

    let _ = limiter.advance_ticks(15);
    assert_eq!(limiter.active_cooldown_count(), 0);
    assert_eq!(limiter.cooldown_remaining_ticks(ToastMessageKey(100)), 0);

    let (reactivated, _) = limiter
        .submit(ToastSubmission::new(
            ToastMessageKey(100),
            ToastRateLimiterPriority::Normal,
            3,
        ))
        .expect("reactivate after cooldown");
    assert!(matches!(reactivated, ToastSubmitDecision::Activated { .. }));
    assert_eq!(limiter.stats().total_throttled, 1);
    assert_eq!(limiter.stats().total_activated, 2);
}

#[test]
fn toast_rate_limiter_priority_preemption_and_deterministic_victim_selection() {
    let strict_cfg = ToastRateLimiterConfig {
        max_active_slots: 2,
        cooldown_ticks: 0,
        default_ttl_ticks: 50,
        preemption_policy: ToastPreemptionPolicy::PreemptStrictlyLowerPriority,
        ..ToastRateLimiterConfig::default()
    };
    let mut limiter = UiNotificationToastRateLimiter::new(strict_cfg).expect("valid config");

    let (d1, _) = limiter
        .submit(
            ToastSubmission::new(ToastMessageKey(1), ToastRateLimiterPriority::Normal, 10)
                .with_ttl_override_ticks(60),
        )
        .expect("slot 1");
    let (d2, _) = limiter
        .submit(
            ToastSubmission::new(ToastMessageKey(2), ToastRateLimiterPriority::Normal, 20)
                .with_ttl_override_ticks(30),
        )
        .expect("slot 2");
    let ToastSubmitDecision::Activated { id: id1, .. } = d1 else {
        panic!("expected id1");
    };
    let ToastSubmitDecision::Activated { id: id2, .. } = d2 else {
        panic!("expected id2");
    };

    let (rejected, rej_events) = limiter
        .submit(ToastSubmission::new(
            ToastMessageKey(3),
            ToastRateLimiterPriority::Normal,
            30,
        ))
        .expect("equal priority rejected under strict policy");
    assert_eq!(rejected, ToastSubmitDecision::RejectedCapacity);
    assert_eq!(
        rej_events,
        vec![ToastRateLimiterEvent::RejectedCapacity {
            message_key: ToastMessageKey(3),
            priority: ToastRateLimiterPriority::Normal,
        }]
    );

    let (preempt_dec, preempt_events) = limiter
        .submit(ToastSubmission::new(
            ToastMessageKey(4),
            ToastRateLimiterPriority::High,
            40,
        ))
        .expect("high priority preempts earliest-expiring normal");
    let ToastSubmitDecision::Activated {
        id: id4,
        preempted_id,
    } = preempt_dec
    else {
        panic!("expected Activated with preemption");
    };
    assert_eq!(preempted_id, Some(id2));
    assert_eq!(
        preempt_events,
        vec![
            ToastRateLimiterEvent::Preempted {
                evicted_id: id2,
                evicted_key: ToastMessageKey(2),
                evicted_priority: ToastRateLimiterPriority::Normal,
                replaced_by_id: id4,
                replaced_by_key: ToastMessageKey(4),
            },
            ToastRateLimiterEvent::Activated {
                id: id4,
                message_key: ToastMessageKey(4),
                priority: ToastRateLimiterPriority::High,
                expires_at_tick: 50,
            },
        ]
    );
    assert!(limiter.get_active(id1).is_some());
    assert!(limiter.get_active(id2).is_none());
    assert!(limiter.get_active(id4).is_some());

    let equal_cfg = ToastRateLimiterConfig {
        max_active_slots: 1,
        cooldown_ticks: 0,
        default_ttl_ticks: 40,
        preemption_policy: ToastPreemptionPolicy::PreemptLowerOrEqualPriority,
        ..ToastRateLimiterConfig::default()
    };
    let mut equal_limiter = UiNotificationToastRateLimiter::new(equal_cfg).expect("valid config");
    let _ = equal_limiter
        .submit(ToastSubmission::new(
            ToastMessageKey(10),
            ToastRateLimiterPriority::High,
            1,
        ))
        .expect("first");
    let (eq_dec, _) = equal_limiter
        .submit(ToastSubmission::new(
            ToastMessageKey(11),
            ToastRateLimiterPriority::High,
            2,
        ))
        .expect("equal priority preempts");
    assert_eq!(
        eq_dec,
        ToastSubmitDecision::Activated {
            id: ToastRateLimiterId(2),
            preempted_id: Some(ToastRateLimiterId(1)),
        }
    );

    let reject_cfg = ToastRateLimiterConfig {
        max_active_slots: 1,
        cooldown_ticks: 0,
        default_ttl_ticks: 40,
        preemption_policy: ToastPreemptionPolicy::RejectWhenFull,
        ..ToastRateLimiterConfig::default()
    };
    let mut reject_limiter = UiNotificationToastRateLimiter::new(reject_cfg).expect("valid config");
    let _ = reject_limiter
        .submit(ToastSubmission::new(
            ToastMessageKey(20),
            ToastRateLimiterPriority::Low,
            1,
        ))
        .expect("first");
    let (rej_full, _) = reject_limiter
        .submit(ToastSubmission::new(
            ToastMessageKey(21),
            ToastRateLimiterPriority::Critical,
            2,
        ))
        .expect("reject when full");
    assert_eq!(rej_full, ToastSubmitDecision::RejectedCapacity);
}

#[test]
fn toast_rate_limiter_render_queue_order_and_ttl_expiration_events_are_deterministic() {
    let cfg = ToastRateLimiterConfig {
        max_active_slots: 4,
        cooldown_ticks: 5,
        default_ttl_ticks: 20,
        ..ToastRateLimiterConfig::default()
    };
    let mut limiter = UiNotificationToastRateLimiter::new(cfg).expect("valid config");

    let _ = limiter
        .submit(
            ToastSubmission::new(ToastMessageKey(1), ToastRateLimiterPriority::Normal, 100)
                .with_ttl_override_ticks(12),
        )
        .expect("submit 1");
    let _ = limiter.tick();
    let _ = limiter
        .submit(
            ToastSubmission::new(ToastMessageKey(2), ToastRateLimiterPriority::Critical, 200)
                .with_ttl_override_ticks(8),
        )
        .expect("submit 2");
    let _ = limiter.tick();
    let _ = limiter
        .submit(
            ToastSubmission::new(ToastMessageKey(3), ToastRateLimiterPriority::Normal, 300)
                .with_ttl_override_ticks(10),
        )
        .expect("submit 3");

    let queue = limiter.render_queue();
    assert_eq!(queue.len(), 3);
    assert_eq!(queue[0].message_key, ToastMessageKey(2));
    assert_eq!(queue[1].message_key, ToastMessageKey(3));
    assert_eq!(queue[2].message_key, ToastMessageKey(1));

    let events = limiter.advance_ticks(10);
    assert_eq!(
        events,
        vec![
            ToastRateLimiterEvent::Expired {
                id: ToastRateLimiterId(2),
                message_key: ToastMessageKey(2),
                merged_count: 1,
                expired_at_tick: 9,
            },
            ToastRateLimiterEvent::Expired {
                id: ToastRateLimiterId(1),
                message_key: ToastMessageKey(1),
                merged_count: 1,
                expired_at_tick: 12,
            },
            ToastRateLimiterEvent::Expired {
                id: ToastRateLimiterId(3),
                message_key: ToastMessageKey(3),
                merged_count: 1,
                expired_at_tick: 12,
            },
        ]
    );
    assert!(limiter.is_empty());
    assert_eq!(limiter.stats().total_expired, 3);
}

#[test]
fn toast_rate_limiter_dual_run_determinism_and_pie_normal_and_panic_rollback() {
    let config = ToastRateLimiterConfig {
        max_active_slots: 3,
        cooldown_ticks: 12,
        default_ttl_ticks: 30,
        min_ttl_ticks: 5,
        max_ttl_ticks: 120,
        cooldown_policy: ToastCooldownPolicy::AllowCriticalBypass,
        preemption_policy: ToastPreemptionPolicy::PreemptStrictlyLowerPriority,
        merge_ttl_policy: ToastMergeTtlPolicy::RefreshFromCurrentTick,
        refresh_cooldown_on_throttle: true,
    };

    let run_scenario = || {
        let mut limiter = UiNotificationToastRateLimiter::new(config).expect("valid config");
        let mut trace = Vec::new();

        let (d1, e1) = limiter
            .submit(ToastSubmission::new(
                ToastMessageKey(1),
                ToastRateLimiterPriority::Low,
                10,
            ))
            .expect("submit 1");
        trace.push((d1, e1));

        let (d2, e2) = limiter
            .submit(
                ToastSubmission::new(ToastMessageKey(2), ToastRateLimiterPriority::Normal, 20)
                    .with_ttl_override_ticks(15),
            )
            .expect("submit 2");
        trace.push((d2, e2));

        let _ = limiter.advance_ticks(4);

        let (d3, e3) = limiter
            .submit(
                ToastSubmission::new(ToastMessageKey(1), ToastRateLimiterPriority::Normal, 11)
                    .with_count_delta(4),
            )
            .expect("merge 1");
        trace.push((d3, e3));

        let (d4, e4) = limiter
            .submit(ToastSubmission::new(
                ToastMessageKey(3),
                ToastRateLimiterPriority::High,
                30,
            ))
            .expect("submit 3");
        trace.push((d4, e4));

        let (d5, e5) = limiter
            .submit(ToastSubmission::new(
                ToastMessageKey(4),
                ToastRateLimiterPriority::Critical,
                40,
            ))
            .expect("preempt");
        trace.push((d5, e5));

        let dismissed = limiter.dismiss_by_key(ToastMessageKey(3));
        assert!(dismissed.is_some());

        let (d6, e6) = limiter
            .submit(ToastSubmission::new(
                ToastMessageKey(3),
                ToastRateLimiterPriority::High,
                31,
            ))
            .expect("throttled");
        trace.push((d6, e6));

        let expired = limiter.advance_ticks(12);
        (limiter, trace, expired)
    };

    let (mut run_a, trace_a, expired_a) = run_scenario();
    let (run_b, trace_b, expired_b) = run_scenario();

    assert_eq!(trace_a, trace_b);
    assert_eq!(expired_a, expired_b);
    assert_eq!(run_a.render_queue(), run_b.render_queue());
    assert_eq!(run_a.state_digest(), run_b.state_digest());
    assert_eq!(run_a.state_hash(), run_b.state_hash());
    assert_eq!(run_a.state_hash_hex(), run_b.state_hash_hex());
    assert_eq!(
        run_a.participant_name(),
        UI_NOTIFICATION_TOAST_RATE_LIMITER_PIE_PARTICIPANT_NAME
    );

    let fresh = UiNotificationToastRateLimiter::new(config).expect("valid config");
    let fresh_digest = fresh.state_digest();
    let baseline_digest = run_a.state_digest();
    let baseline_queue = run_a.render_queue();
    let baseline_stats = run_a.stats();
    let baseline_tick = run_a.current_tick();

    for cycle in 0..3u32 {
        run_a.capture_pie_snapshot();
        run_a.reset_pie_state();
        assert_eq!(run_a.state_digest(), fresh_digest);
        assert!(run_a.is_empty());
        assert_eq!(run_a.active_cooldown_count(), 0);

        let pie_result = catch_unwind(AssertUnwindSafe(|| {
            let _ = run_a
                .submit(ToastSubmission::new(
                    ToastMessageKey(900 + u64::from(cycle)),
                    ToastRateLimiterPriority::Critical,
                    777,
                ))
                .expect("pie submit");
            let _ = run_a.advance_ticks(7);
            assert_eq!(run_a.active_count(), 1);
            assert_ne!(run_a.state_digest(), fresh_digest);
            if cycle == 2 {
                panic!("simulated PIE panic");
            }
        }));

        if cycle == 2 {
            assert!(pie_result.is_err());
        } else {
            assert!(pie_result.is_ok());
        }

        run_a.restore_pie_snapshot();
        assert_eq!(run_a.state_digest(), baseline_digest);
        assert_eq!(PieParticipant::state_hash(&run_a), baseline_digest);
        assert_eq!(run_a.render_queue(), baseline_queue);
        assert_eq!(run_a.stats(), baseline_stats);
        assert_eq!(run_a.current_tick(), baseline_tick);
    }

    run_a.reset_for_pie();
    assert_eq!(run_a.state_digest(), fresh_digest);
}

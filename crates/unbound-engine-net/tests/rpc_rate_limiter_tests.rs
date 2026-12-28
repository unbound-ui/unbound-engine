use unbound_engine_core::PieParticipant;
use unbound_engine_net::{
    RPC_MILLI_TOKEN_SCALE, RPC_RATE_LIMITER_HASH_DOMAIN, RpcBucketPolicy, RpcChannelId,
    RpcDecision, RpcPeerId, RpcRateLimiter, RpcRateLimiterError,
};

fn standard_policy() -> RpcBucketPolicy {
    RpcBucketPolicy {
        capacity_milli_tokens: 3 * RPC_MILLI_TOKEN_SCALE,
        refill_milli_tokens_per_tick: 500,
        base_cost_milli_tokens: RPC_MILLI_TOKEN_SCALE,
        violation_threshold: 3,
        quarantine_cooldown_ticks: 10,
    }
}

#[test]
fn burst_quota_consumption_and_integer_milli_token_refill_are_exact() {
    let mut limiter = match RpcRateLimiter::try_new(standard_policy()) {
        Ok(l) => l,
        Err(err) => panic!("expected valid default policy, got {err}"),
    };
    let peer = RpcPeerId::new(1);
    let ch = RpcChannelId::new(10);

    // Bucket starts full at 3_000 milli-tokens -> 3 consecutive burst calls succeed at tick 100.
    assert_eq!(
        limiter.check_rpc(peer, ch, 100),
        Ok(RpcDecision::Allowed {
            remaining_milli_tokens: 2_000,
        })
    );
    assert_eq!(
        limiter.check_rpc(peer, ch, 100),
        Ok(RpcDecision::Allowed {
            remaining_milli_tokens: 1_000,
        })
    );
    assert_eq!(
        limiter.check_rpc(peer, ch, 100),
        Ok(RpcDecision::Allowed {
            remaining_milli_tokens: 0,
        })
    );

    // 4th call at tick 100 is rate-limited with exact deficit and retry_after_ticks = ceil(1000/500) = 2.
    assert_eq!(
        limiter.check_rpc(peer, ch, 100),
        Ok(RpcDecision::RateLimited {
            remaining_milli_tokens: 0,
            deficit_milli_tokens: 1_000,
            consecutive_violations: 1,
            retry_after_ticks: Some(2),
        })
    );

    // After 1 tick (tick 101): refills +500 milli-tokens, still short by 500 -> retry_after_ticks = 1.
    assert_eq!(
        limiter.check_rpc(peer, ch, 101),
        Ok(RpcDecision::RateLimited {
            remaining_milli_tokens: 500,
            deficit_milli_tokens: 500,
            consecutive_violations: 2,
            retry_after_ticks: Some(1),
        })
    );

    // After 1 more tick (tick 102): refills +500 -> 1_000 milli-tokens -> allowed and resets violations.
    assert_eq!(
        limiter.check_rpc(peer, ch, 102),
        Ok(RpcDecision::Allowed {
            remaining_milli_tokens: 0,
        })
    );

    // Long idle gap (tick 200): refills saturating and caps strictly at capacity (3_000).
    let snap = match limiter.peer_quota_snapshot(peer, ch, 200) {
        Some(s) => s,
        None => panic!("expected quota snapshot"),
    };
    assert_eq!(snap.available_milli_tokens, 3_000);
    assert_eq!(snap.consecutive_violations, 0);
    assert_eq!(snap.total_allowed, 4);
    assert_eq!(snap.total_rate_limited, 2);
    assert!(!snap.is_quarantined);
}

#[test]
fn consecutive_violations_trip_quarantine_and_recover_deterministically_after_cooldown() {
    let mut limiter = match RpcRateLimiter::try_new(standard_policy()) {
        Ok(l) => l,
        Err(err) => panic!("expected valid policy, got {err}"),
    };
    let attacker = RpcPeerId::new(99);
    let innocent = RpcPeerId::new(100);
    let ch_combat = RpcChannelId::new(1);
    let ch_chat = RpcChannelId::new(2);

    // Drain attacker's burst capacity on ch_combat at tick 10.
    for _ in 0..3 {
        let decision = limiter.check_rpc(attacker, ch_combat, 10);
        assert!(matches!(decision, Ok(RpcDecision::Allowed { .. })));
    }

    // Violations 1 and 2 -> RateLimited.
    assert_eq!(
        limiter.check_rpc(attacker, ch_combat, 10),
        Ok(RpcDecision::RateLimited {
            remaining_milli_tokens: 0,
            deficit_milli_tokens: 1_000,
            consecutive_violations: 1,
            retry_after_ticks: Some(2),
        })
    );
    assert_eq!(
        limiter.check_rpc(attacker, ch_combat, 10),
        Ok(RpcDecision::RateLimited {
            remaining_milli_tokens: 0,
            deficit_milli_tokens: 1_000,
            consecutive_violations: 2,
            retry_after_ticks: Some(2),
        })
    );

    // Violation 3 reaches violation_threshold -> Quarantined until tick 10 + 10 = 20.
    assert_eq!(
        limiter.check_rpc(attacker, ch_combat, 10),
        Ok(RpcDecision::Quarantined {
            quarantine_until_tick: 20,
            remaining_cooldown_ticks: 10,
            consecutive_violations: 3,
        })
    );
    assert!(limiter.is_peer_quarantined(attacker, 10));
    assert_eq!(limiter.quarantine_until_tick(attacker), Some(20));
    assert_eq!(limiter.quarantined_peer_count(10), 1);

    // Quarantine isolates the attacker across ALL channels (including untouched ch_chat).
    assert_eq!(
        limiter.check_rpc(attacker, ch_chat, 15),
        Ok(RpcDecision::Quarantined {
            quarantine_until_tick: 20,
            remaining_cooldown_ticks: 5,
            consecutive_violations: 3,
        })
    );
    // Innocent peer is completely unaffected.
    assert!(matches!(
        limiter.check_rpc(innocent, ch_combat, 15),
        Ok(RpcDecision::Allowed { .. })
    ));

    // Still quarantined at tick 19 (1 tick remaining).
    assert_eq!(
        limiter.check_rpc(attacker, ch_combat, 19),
        Ok(RpcDecision::Quarantined {
            quarantine_until_tick: 20,
            remaining_cooldown_ticks: 1,
            consecutive_violations: 3,
        })
    );

    // At tick 20 (cooldown expired): deterministically recovers and tokens refilled during cooldown.
    assert!(!limiter.is_peer_quarantined(attacker, 20));
    assert_eq!(
        limiter.check_rpc(attacker, ch_combat, 20),
        Ok(RpcDecision::Allowed {
            remaining_milli_tokens: 2_000,
        })
    );
    assert_eq!(limiter.quarantined_peer_count(20), 0);
    assert_eq!(limiter.quarantine_until_tick(attacker), None);
}

#[test]
fn boundary_conditions_zero_capacity_zero_refill_huge_cost_tick_regression_and_u64_max_never_panic()
{
    // 1. Zero-capacity policy rejected by try_new/register, and handled panic-free by new().
    let zero_cap_policy = RpcBucketPolicy {
        capacity_milli_tokens: 0,
        refill_milli_tokens_per_tick: 1_000,
        base_cost_milli_tokens: 1_000,
        violation_threshold: 2,
        quarantine_cooldown_ticks: 5,
    };
    assert_eq!(
        RpcRateLimiter::try_new(zero_cap_policy).err(),
        Some(RpcRateLimiterError::ZeroCapacity)
    );
    let mut zero_cap_limiter = RpcRateLimiter::new(zero_cap_policy);
    let peer = RpcPeerId::new(7);
    let ch = RpcChannelId::new(1);
    assert_eq!(
        zero_cap_limiter.check_rpc(peer, ch, 1),
        Ok(RpcDecision::RateLimited {
            remaining_milli_tokens: 0,
            deficit_milli_tokens: 1_000,
            consecutive_violations: 1,
            retry_after_ticks: None,
        })
    );
    assert_eq!(
        zero_cap_limiter.check_rpc(peer, ch, 2),
        Ok(RpcDecision::Quarantined {
            quarantine_until_tick: 7,
            remaining_cooldown_ticks: 5,
            consecutive_violations: 2,
        })
    );

    // 2. Zero refill rate: finite burst works, then permanently rate-limited (retry_after = None) until quarantine.
    let zero_refill_policy = RpcBucketPolicy {
        capacity_milli_tokens: 1_000,
        refill_milli_tokens_per_tick: 0,
        base_cost_milli_tokens: 1_000,
        violation_threshold: 2,
        quarantine_cooldown_ticks: 5,
    };
    let mut zero_refill = match RpcRateLimiter::try_new(zero_refill_policy) {
        Ok(l) => l,
        Err(err) => panic!("expected zero refill policy to be valid, got {err}"),
    };
    assert_eq!(
        zero_refill.check_rpc(peer, ch, 10),
        Ok(RpcDecision::Allowed {
            remaining_milli_tokens: 0,
        })
    );
    assert_eq!(
        zero_refill.check_rpc(peer, ch, 10_000),
        Ok(RpcDecision::RateLimited {
            remaining_milli_tokens: 0,
            deficit_milli_tokens: 1_000,
            consecutive_violations: 1,
            retry_after_ticks: None,
        })
    );

    // 3. Unregistered channel fallback vs strict mode.
    let mut strict = RpcRateLimiter::with_strict_channels();
    assert_eq!(
        strict.check_rpc(peer, RpcChannelId::new(404), 1),
        Err(RpcRateLimiterError::UnregisteredChannel {
            channel_id: RpcChannelId::new(404),
        })
    );
    assert!(
        strict
            .register_channel_policy(ch, standard_policy())
            .is_ok()
    );
    assert!(matches!(
        strict.check_rpc(peer, ch, 1),
        Ok(RpcDecision::Allowed { .. })
    ));

    // 4. Single huge cost (u64::MAX), zero request cost, tick regression, and u64::MAX tick.
    assert_eq!(
        strict.check_rpc_with_cost(peer, ch, 1, 0),
        Err(RpcRateLimiterError::ZeroRequestCost)
    );
    assert_eq!(
        strict.check_rpc_with_cost(peer, ch, 2, u64::MAX),
        Ok(RpcDecision::RateLimited {
            remaining_milli_tokens: 2_500,
            deficit_milli_tokens: u64::MAX - 2_500,
            consecutive_violations: 1,
            retry_after_ticks: None,
        })
    );

    // Tick regression returns explicit error and increments backward_tick_count.
    assert_eq!(
        strict.check_rpc(peer, ch, 1),
        Err(RpcRateLimiterError::TickRegression {
            previous_tick: 2,
            provided_tick: 1,
        })
    );
    assert_eq!(strict.backward_tick_count(), 1);

    // u64::MAX tick with saturating refill & quarantine arithmetic never overflows or panics.
    assert_eq!(
        strict.check_rpc_with_cost(peer, ch, u64::MAX, u64::MAX),
        Ok(RpcDecision::RateLimited {
            remaining_milli_tokens: 3_000,
            deficit_milli_tokens: u64::MAX - 3_000,
            consecutive_violations: 2,
            retry_after_ticks: None,
        })
    );
    assert_eq!(
        strict.check_rpc_with_cost(peer, ch, u64::MAX, u64::MAX),
        Ok(RpcDecision::Quarantined {
            quarantine_until_tick: u64::MAX,
            remaining_cooldown_ticks: 0,
            consecutive_violations: 3,
        })
    );
}

#[test]
fn dual_run_state_hash_consistency_and_domain_prefix() {
    assert_eq!(
        RPC_RATE_LIMITER_HASH_DOMAIN,
        b"unbound.net.rpc_rate_limiter.v1"
    );

    let policy_a = standard_policy();
    let policy_b = RpcBucketPolicy {
        capacity_milli_tokens: 5_000,
        refill_milli_tokens_per_tick: 250,
        base_cost_milli_tokens: 2_000,
        violation_threshold: 2,
        quarantine_cooldown_ticks: 15,
    };

    let build_limiter = || {
        let mut limiter = RpcRateLimiter::new(policy_a);
        let _ = limiter.register_channel_policy(RpcChannelId::new(2), policy_b);
        limiter
    };

    let mut run_a = build_limiter();
    let mut run_b = build_limiter();
    assert_eq!(run_a.state_hash(), run_b.state_hash());

    let script = [
        (RpcPeerId::new(1), RpcChannelId::new(1), 10u64, 1_000u64),
        (RpcPeerId::new(2), RpcChannelId::new(2), 10u64, 2_000u64),
        (RpcPeerId::new(2), RpcChannelId::new(2), 10u64, 2_000u64),
        (RpcPeerId::new(2), RpcChannelId::new(2), 10u64, 2_000u64),
        (RpcPeerId::new(2), RpcChannelId::new(2), 11u64, 2_000u64),
        (RpcPeerId::new(1), RpcChannelId::new(1), 15u64, 1_500u64),
        (RpcPeerId::new(2), RpcChannelId::new(2), 26u64, 2_000u64),
    ];

    for &(peer, ch, tick, cost) in &script {
        let da = run_a.check_rpc_with_cost(peer, ch, tick, cost);
        let db = run_b.check_rpc_with_cost(peer, ch, tick, cost);
        assert_eq!(da, db);
        assert_eq!(run_a.state_hash(), run_b.state_hash());
    }

    // Mutate run_b only -> hash must diverge.
    let _ = run_b.check_rpc(RpcPeerId::new(3), RpcChannelId::new(1), 30);
    assert_ne!(run_a.state_hash(), run_b.state_hash());
}

#[test]
fn pie_participant_snapshot_restore_and_reset_leave_zero_residue() {
    let policy = standard_policy();
    let fresh = RpcRateLimiter::new(policy);
    let fresh_hash = fresh.state_hash();

    let mut limiter = RpcRateLimiter::new(policy);
    assert_eq!(limiter.participant_name(), "net_rpc_rate_limiter");
    assert_eq!(PieParticipant::state_hash(&limiter), fresh_hash);

    // Seed baseline pre-PIE state and capture PIE snapshot.
    let p1 = RpcPeerId::new(1);
    let p2 = RpcPeerId::new(2);
    let ch = RpcChannelId::new(1);
    assert!(matches!(
        limiter.check_rpc(p1, ch, 10),
        Ok(RpcDecision::Allowed { .. })
    ));
    let pre_pie_hash = PieParticipant::state_hash(&limiter);
    assert_ne!(pre_pie_hash, fresh_hash);
    limiter.capture_pie_snapshot();

    // Mutate heavily during PIE: drain, rate-limit, trip quarantine on p2, trigger tick regression.
    for _ in 0..6 {
        let _ = limiter.check_rpc(p2, ch, 12);
    }
    assert!(limiter.is_peer_quarantined(p2, 12));
    let _ = limiter.check_rpc(p1, ch, 5); // backward tick
    assert_ne!(PieParticipant::state_hash(&limiter), pre_pie_hash);

    // Restore PIE snapshot -> bit-exact state_hash restoration and zero post-snapshot residue.
    limiter.restore_pie_snapshot();
    assert_eq!(PieParticipant::state_hash(&limiter), pre_pie_hash);
    assert!(!limiter.is_peer_quarantined(p2, 12));
    assert_eq!(limiter.tracked_bucket_count(), 1);
    assert_eq!(limiter.backward_tick_count(), 0);

    // Reset PIE state -> zero residue, bit-exact match with a freshly constructed limiter.
    limiter.reset_pie_state();
    assert_eq!(PieParticipant::state_hash(&limiter), fresh_hash);
    assert_eq!(limiter.tracked_bucket_count(), 0);
    assert_eq!(limiter.quarantined_peer_count(0), 0);
    assert_eq!(limiter.backward_tick_count(), 0);
}

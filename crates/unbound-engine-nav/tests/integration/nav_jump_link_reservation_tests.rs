use unbound_engine_core::PieParticipant;
use unbound_engine_nav::nav_jump_link_reservation::{
    LinkReservationPolicy, LinkReservationPolicyError, LinkTraversalDirection, MAX_LINK_QUEUE_LEN,
    MAX_MANAGED_LINKS, NavJumpLinkReservation, ReservationDecision, ReservationGrant,
    ReservationRejectReason, ReservationRequest,
};

fn ladder_policy(link_id: u64) -> LinkReservationPolicy {
    LinkReservationPolicy {
        link_id,
        max_concurrent: 1,
        allow_bidirectional_concurrent: false,
        max_queue_len: 8,
        lease_timeout_ms: 500,
        max_consecutive_same_dir: 2,
    }
}

fn wide_bridge_policy(link_id: u64) -> LinkReservationPolicy {
    LinkReservationPolicy {
        link_id,
        max_concurrent: 3,
        allow_bidirectional_concurrent: true,
        max_queue_len: 16,
        lease_timeout_ms: 1000,
        max_consecutive_same_dir: 4,
    }
}

fn req(
    agent_id: u64,
    link_id: u64,
    direction: LinkTraversalDirection,
    priority: u8,
    requested_at_ms: u64,
) -> ReservationRequest {
    ReservationRequest {
        agent_id,
        link_id,
        direction,
        priority,
        requested_at_ms,
    }
}

#[test]
fn single_slot_ladder_enforces_capacity_and_priority_promotion() {
    let mut arbiter = NavJumpLinkReservation::new();
    assert_eq!(arbiter.register_link(ladder_policy(1)), Ok(()));

    let g1 = arbiter.request_reservation(req(100, 1, LinkTraversalDirection::Forward, 1, 100));
    assert_eq!(
        g1,
        ReservationDecision::Granted(ReservationGrant {
            link_id: 1,
            agent_id: 100,
            direction: LinkTraversalDirection::Forward,
            expires_at_ms: 600,
        })
    );

    let q_low = arbiter.request_reservation(req(101, 1, LinkTraversalDirection::Forward, 2, 110));
    assert_eq!(q_low, ReservationDecision::Queued { position: 0 });

    let q_high = arbiter.request_reservation(req(102, 1, LinkTraversalDirection::Forward, 9, 120));
    assert_eq!(q_high, ReservationDecision::Queued { position: 0 });

    let q_tie_earlier =
        arbiter.request_reservation(req(104, 1, LinkTraversalDirection::Forward, 9, 115));
    assert_eq!(q_tie_earlier, ReservationDecision::Queued { position: 0 });

    let q_tie_smaller_id =
        arbiter.request_reservation(req(103, 1, LinkTraversalDirection::Forward, 9, 115));
    assert_eq!(
        q_tie_smaller_id,
        ReservationDecision::Queued { position: 0 }
    );

    assert_eq!(arbiter.queued_agents(1), vec![103, 104, 102, 101]);

    let promoted = arbiter.release(1, 100, 150);
    assert_eq!(
        promoted,
        vec![ReservationGrant {
            link_id: 1,
            agent_id: 103,
            direction: LinkTraversalDirection::Forward,
            expires_at_ms: 650,
        }]
    );
    assert_eq!(arbiter.active_count(1), 1);
    assert_eq!(arbiter.queue_len(1), 3);
}

#[test]
fn unidirectional_anti_starvation_drains_and_switches_direction() {
    let mut arbiter = NavJumpLinkReservation::new();
    let policy = LinkReservationPolicy {
        link_id: 10,
        max_concurrent: 2,
        allow_bidirectional_concurrent: false,
        max_queue_len: 16,
        lease_timeout_ms: 1000,
        max_consecutive_same_dir: 2,
    };
    assert_eq!(arbiter.register_link(policy), Ok(()));

    assert!(matches!(
        arbiter.request_reservation(req(1, 10, LinkTraversalDirection::Forward, 5, 10)),
        ReservationDecision::Granted(_)
    ));
    assert!(matches!(
        arbiter.request_reservation(req(2, 10, LinkTraversalDirection::Forward, 5, 10)),
        ReservationDecision::Granted(_)
    ));
    assert_eq!(arbiter.consecutive_same_dir(10), 2);
    assert_eq!(
        arbiter.active_direction(10),
        Some(LinkTraversalDirection::Forward)
    );

    assert_eq!(
        arbiter.request_reservation(req(3, 10, LinkTraversalDirection::Forward, 255, 11)),
        ReservationDecision::Queued { position: 0 }
    );
    assert_eq!(
        arbiter.request_reservation(req(4, 10, LinkTraversalDirection::Backward, 1, 12)),
        ReservationDecision::Queued { position: 1 }
    );
    assert!(arbiter.is_draining_for_switch(10));

    let after_first_release = arbiter.release(10, 1, 50);
    assert!(after_first_release.is_empty());
    assert_eq!(arbiter.active_count(10), 1);
    assert!(arbiter.is_draining_for_switch(10));

    let after_second_release = arbiter.release(10, 2, 60);
    assert_eq!(
        after_second_release,
        vec![ReservationGrant {
            link_id: 10,
            agent_id: 4,
            direction: LinkTraversalDirection::Backward,
            expires_at_ms: 1060,
        }]
    );
    assert_eq!(
        arbiter.active_direction(10),
        Some(LinkTraversalDirection::Backward)
    );
    assert_eq!(arbiter.consecutive_same_dir(10), 1);
    assert!(!arbiter.is_draining_for_switch(10));

    let after_backward_release = arbiter.release(10, 4, 90);
    assert_eq!(
        after_backward_release,
        vec![ReservationGrant {
            link_id: 10,
            agent_id: 3,
            direction: LinkTraversalDirection::Forward,
            expires_at_ms: 1090,
        }]
    );
    assert_eq!(
        arbiter.active_direction(10),
        Some(LinkTraversalDirection::Forward)
    );
    assert_eq!(arbiter.consecutive_same_dir(10), 1);
}

#[test]
fn opposite_direction_request_blocks_when_unidirectional_even_with_spare_slot() {
    let mut arbiter = NavJumpLinkReservation::new();
    let policy = LinkReservationPolicy {
        link_id: 11,
        max_concurrent: 3,
        allow_bidirectional_concurrent: false,
        max_queue_len: 8,
        lease_timeout_ms: 400,
        max_consecutive_same_dir: 3,
    };
    assert_eq!(arbiter.register_link(policy), Ok(()));

    assert!(matches!(
        arbiter.request_reservation(req(1, 11, LinkTraversalDirection::Forward, 1, 0)),
        ReservationDecision::Granted(_)
    ));

    let opp = arbiter.request_reservation(req(2, 11, LinkTraversalDirection::Backward, 255, 1));
    assert_eq!(opp, ReservationDecision::Queued { position: 0 });
    assert_eq!(arbiter.active_count(11), 1);

    let same = arbiter.request_reservation(req(3, 11, LinkTraversalDirection::Forward, 1, 2));
    assert!(matches!(same, ReservationDecision::Granted(_)));
    assert_eq!(arbiter.active_count(11), 2);
}

#[test]
fn bidirectional_link_allows_concurrent_opposite_directions() {
    let mut arbiter = NavJumpLinkReservation::new();
    assert_eq!(arbiter.register_link(wide_bridge_policy(20)), Ok(()));

    assert!(matches!(
        arbiter.request_reservation(req(1, 20, LinkTraversalDirection::Forward, 1, 0)),
        ReservationDecision::Granted(_)
    ));
    assert!(matches!(
        arbiter.request_reservation(req(2, 20, LinkTraversalDirection::Backward, 1, 0)),
        ReservationDecision::Granted(_)
    ));
    assert!(matches!(
        arbiter.request_reservation(req(3, 20, LinkTraversalDirection::Forward, 1, 0)),
        ReservationDecision::Granted(_)
    ));
    assert_eq!(arbiter.active_count(20), 3);

    assert_eq!(
        arbiter.request_reservation(req(4, 20, LinkTraversalDirection::Backward, 10, 5)),
        ReservationDecision::Queued { position: 0 }
    );
    assert_eq!(
        arbiter.request_reservation(req(5, 20, LinkTraversalDirection::Forward, 20, 6)),
        ReservationDecision::Queued { position: 0 }
    );

    let promoted = arbiter.release(20, 2, 100);
    assert_eq!(
        promoted,
        vec![ReservationGrant {
            link_id: 20,
            agent_id: 5,
            direction: LinkTraversalDirection::Forward,
            expires_at_ms: 1100,
        }]
    );
}

#[test]
fn tick_evicts_expired_leases_and_promotes_deterministically_across_links() {
    let mut arbiter = NavJumpLinkReservation::new();
    assert_eq!(arbiter.register_link(ladder_policy(2)), Ok(()));
    assert_eq!(arbiter.register_link(ladder_policy(1)), Ok(()));

    assert!(matches!(
        arbiter.request_reservation(req(10, 2, LinkTraversalDirection::Forward, 1, 100)),
        ReservationDecision::Granted(_)
    ));
    assert_eq!(
        arbiter.request_reservation(req(11, 2, LinkTraversalDirection::Forward, 5, 110)),
        ReservationDecision::Queued { position: 0 }
    );

    assert!(matches!(
        arbiter.request_reservation(req(20, 1, LinkTraversalDirection::Backward, 1, 100)),
        ReservationDecision::Granted(_)
    ));
    assert_eq!(
        arbiter.request_reservation(req(21, 1, LinkTraversalDirection::Forward, 3, 120)),
        ReservationDecision::Queued { position: 0 }
    );

    assert!(arbiter.tick(599).is_empty());
    assert_eq!(arbiter.active_count(1), 1);
    assert_eq!(arbiter.active_count(2), 1);

    let promoted = arbiter.tick(600);
    assert_eq!(
        promoted,
        vec![
            ReservationGrant {
                link_id: 1,
                agent_id: 21,
                direction: LinkTraversalDirection::Forward,
                expires_at_ms: 1100,
            },
            ReservationGrant {
                link_id: 2,
                agent_id: 11,
                direction: LinkTraversalDirection::Forward,
                expires_at_ms: 1100,
            },
        ]
    );
    assert!(arbiter.active_grant(1, 20).is_none());
    assert!(arbiter.active_grant(2, 10).is_none());
}

#[test]
fn boundary_guards_prevent_panic_overflow_and_invalid_states() {
    let mut arbiter = NavJumpLinkReservation::new();

    assert_eq!(
        arbiter.register_link(LinkReservationPolicy {
            link_id: 1,
            max_concurrent: 0,
            allow_bidirectional_concurrent: false,
            max_queue_len: 4,
            lease_timeout_ms: 100,
            max_consecutive_same_dir: 1,
        }),
        Err(LinkReservationPolicyError::ZeroConcurrency)
    );
    assert_eq!(
        arbiter.register_link(LinkReservationPolicy {
            link_id: 1,
            max_concurrent: 1,
            allow_bidirectional_concurrent: false,
            max_queue_len: 4,
            lease_timeout_ms: 0,
            max_consecutive_same_dir: 1,
        }),
        Err(LinkReservationPolicyError::ZeroLeaseTimeout)
    );
    assert_eq!(
        arbiter.register_link(LinkReservationPolicy {
            link_id: 1,
            max_concurrent: 1,
            allow_bidirectional_concurrent: false,
            max_queue_len: 4,
            lease_timeout_ms: 100,
            max_consecutive_same_dir: 0,
        }),
        Err(LinkReservationPolicyError::ZeroMaxConsecutiveSameDir)
    );
    assert_eq!(
        arbiter.register_link(LinkReservationPolicy {
            link_id: 1,
            max_concurrent: 1,
            allow_bidirectional_concurrent: false,
            max_queue_len: MAX_LINK_QUEUE_LEN + 1,
            lease_timeout_ms: 100,
            max_consecutive_same_dir: 1,
        }),
        Err(LinkReservationPolicyError::QueueLimitExceeded {
            requested: MAX_LINK_QUEUE_LEN + 1,
            max: MAX_LINK_QUEUE_LEN,
        })
    );

    assert_eq!(
        arbiter.request_reservation(req(1, 999, LinkTraversalDirection::Forward, 1, 0)),
        ReservationDecision::Rejected(ReservationRejectReason::UnknownLink)
    );
    assert!(arbiter.release(999, 1, 0).is_empty());
    assert!(arbiter.cancel_wait(999, 1, 0).is_empty());

    let mut zero_queue_policy = ladder_policy(5);
    zero_queue_policy.max_queue_len = 0;
    assert_eq!(arbiter.register_link(zero_queue_policy), Ok(()));

    let near_max_grant =
        arbiter.request_reservation(req(1, 5, LinkTraversalDirection::Forward, 1, u64::MAX - 10));
    assert_eq!(
        near_max_grant,
        ReservationDecision::Granted(ReservationGrant {
            link_id: 5,
            agent_id: 1,
            direction: LinkTraversalDirection::Forward,
            expires_at_ms: u64::MAX,
        })
    );

    assert_eq!(
        arbiter.request_reservation(req(1, 5, LinkTraversalDirection::Forward, 1, 0)),
        ReservationDecision::AlreadyHeld
    );
    assert_eq!(
        arbiter.request_reservation(req(2, 5, LinkTraversalDirection::Forward, 1, 0)),
        ReservationDecision::Rejected(ReservationRejectReason::QueueFull)
    );

    assert!(arbiter.tick(10).is_empty());
    assert_eq!(arbiter.active_count(5), 1);

    assert!(arbiter.release(5, 777, 100).is_empty());
    assert_eq!(arbiter.active_count(5), 1);

    assert!(arbiter.tick(u64::MAX).is_empty());
    assert_eq!(arbiter.active_count(5), 0);
}

#[test]
fn duplicate_queued_agent_and_queue_capacity_limit_are_rejected() {
    let mut arbiter = NavJumpLinkReservation::new();
    let policy = LinkReservationPolicy {
        link_id: 3,
        max_concurrent: 1,
        allow_bidirectional_concurrent: true,
        max_queue_len: 2,
        lease_timeout_ms: 500,
        max_consecutive_same_dir: 1,
    };
    assert_eq!(arbiter.register_link(policy), Ok(()));

    assert!(matches!(
        arbiter.request_reservation(req(1, 3, LinkTraversalDirection::Forward, 1, 0)),
        ReservationDecision::Granted(_)
    ));
    assert_eq!(
        arbiter.request_reservation(req(2, 3, LinkTraversalDirection::Forward, 1, 1)),
        ReservationDecision::Queued { position: 0 }
    );
    assert_eq!(
        arbiter.request_reservation(req(2, 3, LinkTraversalDirection::Backward, 9, 2)),
        ReservationDecision::Rejected(ReservationRejectReason::AlreadyQueued)
    );
    assert_eq!(
        arbiter.request_reservation(req(3, 3, LinkTraversalDirection::Forward, 1, 3)),
        ReservationDecision::Queued { position: 1 }
    );
    assert_eq!(
        arbiter.request_reservation(req(4, 3, LinkTraversalDirection::Forward, 255, 4)),
        ReservationDecision::Rejected(ReservationRejectReason::QueueFull)
    );

    assert_eq!(arbiter.queue_position(3, 2), Some(0));
    assert_eq!(arbiter.queue_position(3, 3), Some(1));
    assert!(arbiter.cancel_wait(3, 2, 10).is_empty());
    assert_eq!(arbiter.queue_position(3, 3), Some(0));
}

#[test]
fn managed_link_capacity_enforces_max_512_links() {
    let mut arbiter = NavJumpLinkReservation::new();
    for id in 0..MAX_MANAGED_LINKS {
        assert_eq!(arbiter.register_link(ladder_policy(id as u64)), Ok(()));
    }
    assert_eq!(arbiter.managed_link_count(), MAX_MANAGED_LINKS);
    assert_eq!(
        arbiter.register_link(ladder_policy(MAX_MANAGED_LINKS as u64)),
        Err(LinkReservationPolicyError::ManagedLinkCapacityExceeded {
            max: MAX_MANAGED_LINKS,
        })
    );

    assert!(arbiter.unregister_link(0));
    assert_eq!(
        arbiter.register_link(ladder_policy(MAX_MANAGED_LINKS as u64)),
        Ok(())
    );
    assert_eq!(arbiter.managed_link_count(), MAX_MANAGED_LINKS);
}

#[test]
fn cancel_opposite_waiter_clears_drain_and_promotes_same_dir_waiter() {
    let mut arbiter = NavJumpLinkReservation::new();
    let policy = LinkReservationPolicy {
        link_id: 42,
        max_concurrent: 2,
        allow_bidirectional_concurrent: false,
        max_queue_len: 8,
        lease_timeout_ms: 1000,
        max_consecutive_same_dir: 2,
    };
    assert_eq!(arbiter.register_link(policy), Ok(()));

    assert!(matches!(
        arbiter.request_reservation(req(1, 42, LinkTraversalDirection::Forward, 5, 0)),
        ReservationDecision::Granted(_)
    ));
    assert!(matches!(
        arbiter.request_reservation(req(2, 42, LinkTraversalDirection::Forward, 5, 0)),
        ReservationDecision::Granted(_)
    ));
    assert_eq!(
        arbiter.request_reservation(req(3, 42, LinkTraversalDirection::Forward, 10, 1)),
        ReservationDecision::Queued { position: 0 }
    );
    assert_eq!(
        arbiter.request_reservation(req(4, 42, LinkTraversalDirection::Backward, 1, 2)),
        ReservationDecision::Queued { position: 1 }
    );
    assert!(arbiter.is_draining_for_switch(42));

    assert!(arbiter.release(42, 1, 10).is_empty());
    assert_eq!(arbiter.active_count(42), 1);

    let promoted = arbiter.cancel_wait(42, 4, 20);
    assert!(!arbiter.is_draining_for_switch(42));
    assert_eq!(
        promoted,
        vec![ReservationGrant {
            link_id: 42,
            agent_id: 3,
            direction: LinkTraversalDirection::Forward,
            expires_at_ms: 1020,
        }]
    );
    assert_eq!(arbiter.active_count(42), 2);
}

#[test]
fn renew_lease_extends_active_lease_and_rejects_expired_or_missing() {
    let mut arbiter = NavJumpLinkReservation::new();
    assert_eq!(arbiter.register_link(ladder_policy(9)), Ok(()));
    assert!(matches!(
        arbiter.request_reservation(req(50, 9, LinkTraversalDirection::Forward, 1, 100)),
        ReservationDecision::Granted(_)
    ));

    let renewed = arbiter.renew_lease(9, 50, 400);
    assert_eq!(
        renewed,
        Some(ReservationGrant {
            link_id: 9,
            agent_id: 50,
            direction: LinkTraversalDirection::Forward,
            expires_at_ms: 900,
        })
    );
    assert!(arbiter.tick(600).is_empty());
    assert_eq!(arbiter.active_count(9), 1);

    assert_eq!(arbiter.renew_lease(9, 50, 900), None);
    assert_eq!(arbiter.renew_lease(9, 999, 400), None);
}

#[test]
fn state_hash_is_deterministic_and_insertion_order_independent() {
    let mut a = NavJumpLinkReservation::new();
    let mut b = NavJumpLinkReservation::new();

    assert_eq!(a.register_link(ladder_policy(1)), Ok(()));
    assert_eq!(a.register_link(wide_bridge_policy(2)), Ok(()));

    assert_eq!(b.register_link(wide_bridge_policy(2)), Ok(()));
    assert_eq!(b.register_link(ladder_policy(1)), Ok(()));

    assert_eq!(a.state_hash(), b.state_hash());

    let _ = a.request_reservation(req(10, 1, LinkTraversalDirection::Forward, 5, 100));
    let _ = a.request_reservation(req(11, 1, LinkTraversalDirection::Backward, 3, 110));
    let _ = a.request_reservation(req(20, 2, LinkTraversalDirection::Forward, 1, 100));
    let _ = a.request_reservation(req(21, 2, LinkTraversalDirection::Backward, 1, 100));

    let _ = b.request_reservation(req(21, 2, LinkTraversalDirection::Backward, 1, 100));
    let _ = b.request_reservation(req(20, 2, LinkTraversalDirection::Forward, 1, 100));
    let _ = b.request_reservation(req(10, 1, LinkTraversalDirection::Forward, 5, 100));
    let _ = b.request_reservation(req(11, 1, LinkTraversalDirection::Backward, 3, 110));

    assert_eq!(a.state_hash(), b.state_hash());

    let _ = b.request_reservation(req(12, 1, LinkTraversalDirection::Forward, 8, 120));
    assert_ne!(a.state_hash(), b.state_hash());
}

#[test]
fn pie_reset_returns_to_exact_empty_baseline_and_snapshot_restores() {
    let empty_baseline = NavJumpLinkReservation::new().state_hash();

    let mut arbiter = NavJumpLinkReservation::new();
    assert_eq!(
        arbiter.participant_name(),
        "unbound_engine_nav::nav_jump_link_reservation"
    );
    assert_eq!(arbiter.register_link(ladder_policy(1)), Ok(()));
    assert_eq!(arbiter.register_link(wide_bridge_policy(2)), Ok(()));
    let snapshot_hash = arbiter.state_hash();
    assert_ne!(snapshot_hash, empty_baseline);

    arbiter.capture_pie_snapshot();

    let _ = arbiter.request_reservation(req(1, 1, LinkTraversalDirection::Forward, 5, 10));
    let _ = arbiter.request_reservation(req(2, 1, LinkTraversalDirection::Backward, 8, 20));
    let _ = arbiter.request_reservation(req(3, 2, LinkTraversalDirection::Forward, 2, 30));
    assert_ne!(arbiter.state_hash(), snapshot_hash);
    assert_ne!(arbiter.state_hash(), empty_baseline);

    arbiter.reset_for_pie();
    assert_eq!(arbiter.managed_link_count(), 0);
    assert_eq!(arbiter.state_hash(), empty_baseline);
    assert_eq!(PieParticipant::state_hash(&arbiter), empty_baseline);

    arbiter.restore_pie_snapshot();
    assert_eq!(arbiter.managed_link_count(), 2);
    assert_eq!(arbiter.active_count(1), 0);
    assert_eq!(arbiter.queue_len(1), 0);
    assert_eq!(arbiter.state_hash(), snapshot_hash);

    arbiter.reset_pie_state();
    assert_eq!(arbiter.state_hash(), empty_baseline);

    arbiter.restore_pie_snapshot();
    assert_eq!(arbiter.state_hash(), empty_baseline);
}

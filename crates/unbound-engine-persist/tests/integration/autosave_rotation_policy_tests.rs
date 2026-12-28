use unbound_engine_core::PieParticipant;
use unbound_engine_persist::{
    AUTOSAVE_ROTATION_POLICY_STATE_DOMAIN, AutosaveDecision, AutosavePolicyConfig,
    AutosavePolicyError, AutosaveRotationPolicy, AutosaveTriggerReason, MAX_AUTOSAVE_RING_CAPACITY,
};

fn hash_tag(seed: u8) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0] = seed;
    out[31] = seed.wrapping_mul(31).wrapping_add(7);
    out
}

fn default_test_config() -> AutosavePolicyConfig {
    AutosavePolicyConfig::new(4, 2, 10_000, 2_000, 1_000).expect("valid config")
}

#[test]
fn config_validation_and_clamping_handle_all_boundaries() {
    assert_eq!(
        AutosavePolicyConfig::new(0, 0, 1_000, 500, 100),
        Err(AutosavePolicyError::ZeroRingCapacity)
    );
    assert_eq!(
        AutosavePolicyConfig::new(MAX_AUTOSAVE_RING_CAPACITY + 1, 0, 1_000, 500, 100),
        Err(AutosavePolicyError::RingCapacityExceeded {
            actual: MAX_AUTOSAVE_RING_CAPACITY + 1,
            max_allowed: MAX_AUTOSAVE_RING_CAPACITY,
        })
    );
    assert_eq!(
        AutosavePolicyConfig::new(4, 4, 1_000, 500, 100),
        Err(AutosavePolicyError::MaxPinnedSlotsNotLessThanCapacity {
            max_pinned_slots: 4,
            ring_capacity: 4,
        })
    );
    assert_eq!(
        AutosavePolicyConfig::new(4, 5, 1_000, 500, 100),
        Err(AutosavePolicyError::MaxPinnedSlotsNotLessThanCapacity {
            max_pinned_slots: 5,
            ring_capacity: 4,
        })
    );
    assert_eq!(
        AutosavePolicyConfig::new(4, 1, 1_000, 500, 0),
        Err(AutosavePolicyError::ZeroMaxTotalBytes)
    );
    assert_eq!(
        AutosavePolicyConfig::new(4, 1, 1_000, 2_000, 100),
        Err(AutosavePolicyError::UrgentIntervalExceedsMinInterval {
            urgent_min_interval_ms: 2_000,
            min_interval_ms: 1_000,
        })
    );

    let clamped = AutosavePolicyConfig {
        ring_capacity: 0,
        max_pinned_slots: 99,
        min_interval_ms: 1_000,
        urgent_min_interval_ms: 5_000,
        max_total_bytes: 0,
    }
    .clamped();
    assert_eq!(clamped.ring_capacity, 1);
    assert_eq!(clamped.max_pinned_slots, 0);
    assert_eq!(clamped.urgent_min_interval_ms, 1_000);
    assert_eq!(clamped.max_total_bytes, 1);
    assert!(clamped.validate().is_ok());

    let policy = AutosaveRotationPolicy::from_config_clamped(AutosavePolicyConfig {
        ring_capacity: 200,
        max_pinned_slots: 200,
        min_interval_ms: 5_000,
        urgent_min_interval_ms: 1_000,
        max_total_bytes: 10_000,
    });
    assert_eq!(policy.config().ring_capacity, MAX_AUTOSAVE_RING_CAPACITY);
    assert_eq!(
        policy.config().max_pinned_slots,
        MAX_AUTOSAVE_RING_CAPACITY - 1
    );
}

#[test]
fn debounce_urgent_interval_identical_hash_and_time_rollback() {
    let mut policy = AutosaveRotationPolicy::new(default_test_config()).expect("policy");

    let first = policy.request_autosave(
        10_000,
        AutosaveTriggerReason::PeriodicTimer,
        100,
        hash_tag(1),
    );
    assert_eq!(
        first,
        AutosaveDecision::WriteToSlot {
            slot_index: 0,
            replaces_revision: None,
            evicted_slots: Vec::new(),
        }
    );

    let identical = policy.request_autosave(
        50_000,
        AutosaveTriggerReason::PeriodicTimer,
        100,
        hash_tag(1),
    );
    assert_eq!(identical, AutosaveDecision::SkippedIdenticalHash);

    let debounced = policy.request_autosave(
        13_000,
        AutosaveTriggerReason::PeriodicTimer,
        100,
        hash_tag(2),
    );
    assert_eq!(
        debounced,
        AutosaveDecision::Debounced {
            retry_after_ms: 7_000,
        }
    );

    let urgent_debounced = policy.request_autosave(
        11_500,
        AutosaveTriggerReason::PreBossEncounter,
        100,
        hash_tag(2),
    );
    assert_eq!(
        urgent_debounced,
        AutosaveDecision::Debounced {
            retry_after_ms: 500,
        }
    );

    let rollback = policy.request_autosave(
        5_000,
        AutosaveTriggerReason::PeriodicTimer,
        100,
        hash_tag(2),
    );
    assert_eq!(
        rollback,
        AutosaveDecision::Debounced {
            retry_after_ms: 10_000,
        }
    );

    let urgent_allowed = policy.request_autosave(
        12_000,
        AutosaveTriggerReason::QuestMilestone,
        120,
        hash_tag(2),
    );
    assert_eq!(
        urgent_allowed,
        AutosaveDecision::WriteToSlot {
            slot_index: 1,
            replaces_revision: None,
            evicted_slots: Vec::new(),
        }
    );
}

#[test]
fn ring_rotation_respects_pinned_slots_and_total_order() {
    let config = AutosavePolicyConfig::new(3, 2, 100, 50, 10_000).expect("valid");
    let mut policy = AutosaveRotationPolicy::new(config).expect("policy");

    assert_eq!(
        policy.request_autosave(
            1_000,
            AutosaveTriggerReason::PeriodicTimer,
            100,
            hash_tag(1)
        ),
        AutosaveDecision::WriteToSlot {
            slot_index: 0,
            replaces_revision: None,
            evicted_slots: Vec::new(),
        }
    );
    assert_eq!(
        policy.request_autosave(
            2_000,
            AutosaveTriggerReason::QuestMilestone,
            100,
            hash_tag(2)
        ),
        AutosaveDecision::WriteToSlot {
            slot_index: 1,
            replaces_revision: None,
            evicted_slots: Vec::new(),
        }
    );
    assert_eq!(
        policy.request_autosave(
            3_000,
            AutosaveTriggerReason::SceneTransition,
            100,
            hash_tag(3)
        ),
        AutosaveDecision::WriteToSlot {
            slot_index: 2,
            replaces_revision: None,
            evicted_slots: Vec::new(),
        }
    );

    assert!(policy.pin_slot(0).is_ok());
    assert!(policy.pin_slot(0).is_ok());
    assert!(policy.pin_slot(1).is_ok());
    assert_eq!(
        policy.pin_slot(2),
        Err(AutosavePolicyError::PinnedSlotLimitReached {
            pinned_count: 2,
            max_pinned_slots: 2,
        })
    );
    assert_eq!(
        policy.pin_slot(99),
        Err(AutosavePolicyError::SlotNotFound { slot_index: 99 })
    );
    assert!(!policy.unpin_slot(99));

    assert_eq!(
        policy.request_autosave(
            4_000,
            AutosaveTriggerReason::PeriodicTimer,
            100,
            hash_tag(4)
        ),
        AutosaveDecision::WriteToSlot {
            slot_index: 2,
            replaces_revision: Some(3),
            evicted_slots: Vec::new(),
        }
    );
    assert!(policy.get_slot(0).expect("slot 0").pinned);
    assert!(policy.get_slot(1).expect("slot 1").pinned);
    assert_eq!(policy.get_slot(2).expect("slot 2").revision, 4);

    assert!(policy.unpin_slot(0));
    assert!(!policy.unpin_slot(0));

    assert_eq!(
        policy.request_autosave(
            5_000,
            AutosaveTriggerReason::PeriodicTimer,
            100,
            hash_tag(5)
        ),
        AutosaveDecision::WriteToSlot {
            slot_index: 0,
            replaces_revision: Some(1),
            evicted_slots: Vec::new(),
        }
    );
    assert_eq!(policy.get_slot(0).expect("slot 0").revision, 5);
}

#[test]
fn quota_eviction_and_oversized_rejection_preserve_slots() {
    let config = AutosavePolicyConfig::new(4, 1, 100, 50, 500).expect("valid");
    let mut policy = AutosaveRotationPolicy::new(config).expect("policy");

    let _ = policy.request_autosave(
        1_000,
        AutosaveTriggerReason::QuestMilestone,
        200,
        hash_tag(1),
    );
    assert!(policy.pin_slot(0).is_ok());
    let _ = policy.request_autosave(
        2_000,
        AutosaveTriggerReason::PeriodicTimer,
        150,
        hash_tag(2),
    );
    let _ = policy.request_autosave(
        3_000,
        AutosaveTriggerReason::PeriodicTimer,
        150,
        hash_tag(3),
    );
    assert_eq!(policy.total_bytes(), 500);

    let rejected_single = policy.request_autosave(
        4_000,
        AutosaveTriggerReason::PeriodicTimer,
        501,
        hash_tag(4),
    );
    assert_eq!(rejected_single, AutosaveDecision::RejectedQuota);
    assert_eq!(policy.slot_count(), 3);
    assert_eq!(policy.total_bytes(), 500);

    let rejected_with_pinned = policy.request_autosave(
        4_500,
        AutosaveTriggerReason::PeriodicTimer,
        301,
        hash_tag(5),
    );
    assert_eq!(rejected_with_pinned, AutosaveDecision::RejectedQuota);
    assert_eq!(policy.slot_count(), 3);

    let accepted_with_eviction = policy.request_autosave(
        5_000,
        AutosaveTriggerReason::PreBossEncounter,
        250,
        hash_tag(6),
    );
    assert_eq!(
        accepted_with_eviction,
        AutosaveDecision::WriteToSlot {
            slot_index: 3,
            replaces_revision: None,
            evicted_slots: vec![1, 2],
        }
    );
    assert_eq!(policy.total_bytes(), 450);
    assert!(policy.get_slot(0).expect("pinned slot 0").pinned);
    assert!(policy.get_slot(1).is_none());
    assert!(policy.get_slot(2).is_none());
    assert_eq!(policy.get_slot(3).expect("slot 3").bytes, 250);
}

#[test]
fn unsafe_state_defers_merges_highest_priority_and_flushes_deterministically() {
    let config = AutosavePolicyConfig::new(4, 1, 10_000, 2_000, 1_000).expect("valid");
    let mut policy = AutosaveRotationPolicy::new(config).expect("policy");

    let _ = policy.request_autosave(
        1_000,
        AutosaveTriggerReason::PeriodicTimer,
        100,
        hash_tag(1),
    );

    policy.set_unsafe_state(true);
    assert!(policy.in_unsafe_state());

    assert_eq!(
        policy.request_autosave(
            2_000,
            AutosaveTriggerReason::PeriodicTimer,
            110,
            hash_tag(2)
        ),
        AutosaveDecision::DeferredUnsafeState
    );
    assert_eq!(
        policy.request_autosave(
            2_500,
            AutosaveTriggerReason::PreBossEncounter,
            120,
            hash_tag(3)
        ),
        AutosaveDecision::DeferredUnsafeState
    );
    assert_eq!(
        policy.request_autosave(
            2_800,
            AutosaveTriggerReason::SceneTransition,
            130,
            hash_tag(4)
        ),
        AutosaveDecision::DeferredUnsafeState
    );

    let pending = policy.deferred_request().expect("deferred request");
    assert_eq!(pending.reason, AutosaveTriggerReason::PreBossEncounter);
    assert_eq!(pending.content_hash, hash_tag(3));

    assert_eq!(
        policy.evaluate_deferred(2_900),
        Some(AutosaveDecision::DeferredUnsafeState)
    );

    policy.set_unsafe_state(false);
    assert_eq!(
        policy.evaluate_deferred(2_500),
        Some(AutosaveDecision::Debounced {
            retry_after_ms: 500,
        })
    );
    assert!(policy.deferred_request().is_some());

    assert_eq!(
        policy.evaluate_deferred(3_000),
        Some(AutosaveDecision::WriteToSlot {
            slot_index: 1,
            replaces_revision: None,
            evicted_slots: Vec::new(),
        })
    );
    assert!(policy.deferred_request().is_none());
    assert_eq!(policy.evaluate_deferred(4_000), None);
    assert_eq!(
        policy.get_slot(1).expect("slot 1").reason,
        AutosaveTriggerReason::PreBossEncounter
    );
}

#[test]
fn state_hash_determinism_and_pie_zero_residue() {
    assert_eq!(
        AUTOSAVE_ROTATION_POLICY_STATE_DOMAIN,
        b"unbound.persist.autosave_rotation_policy.v1"
    );

    let config = default_test_config();
    let mut policy_a = AutosaveRotationPolicy::new(config).expect("policy a");
    let mut policy_b = AutosaveRotationPolicy::new(config).expect("policy b");
    let empty_baseline_hash = policy_a.state_hash();
    assert_eq!(empty_baseline_hash, policy_b.state_hash());

    let _ = policy_a.request_autosave(
        1_000,
        AutosaveTriggerReason::PeriodicTimer,
        100,
        hash_tag(1),
    );
    let _ = policy_b.request_autosave(
        1_000,
        AutosaveTriggerReason::PeriodicTimer,
        100,
        hash_tag(1),
    );
    assert!(policy_a.pin_slot(0).is_ok());
    assert!(policy_b.pin_slot(0).is_ok());
    policy_a.set_unsafe_state(true);
    policy_b.set_unsafe_state(true);
    let _ = policy_a.request_autosave(
        2_000,
        AutosaveTriggerReason::PreBossEncounter,
        150,
        hash_tag(2),
    );
    let _ = policy_b.request_autosave(
        2_000,
        AutosaveTriggerReason::PreBossEncounter,
        150,
        hash_tag(2),
    );
    assert_eq!(policy_a.state_hash(), policy_b.state_hash());
    assert_ne!(policy_a.state_hash(), empty_baseline_hash);

    policy_a.capture_pie_snapshot();
    let snapshot_hash = PieParticipant::state_hash(&policy_a);
    policy_a.set_unsafe_state(false);
    let _ = policy_a.evaluate_deferred(15_000);
    assert_ne!(policy_a.state_hash(), snapshot_hash);

    policy_a.restore_pie_snapshot();
    assert_eq!(policy_a.state_hash(), snapshot_hash);

    policy_a.reset_for_pie();
    assert_eq!(policy_a.slot_count(), 0);
    assert!(!policy_a.in_unsafe_state());
    assert!(policy_a.deferred_request().is_none());
    assert!(policy_a.last_saved_at_ms().is_none());
    assert!(policy_a.last_content_hash().is_none());
    assert_eq!(policy_a.state_hash(), empty_baseline_hash);

    policy_b.reset_pie_state();
    assert_eq!(policy_b.state_hash(), empty_baseline_hash);
}

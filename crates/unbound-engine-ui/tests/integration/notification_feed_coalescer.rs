use unbound_engine_core::PieParticipant;
use unbound_engine_ui::{
    CoalesceKey, FeedConfig, IncomingNotification, NotificationChannel, NotificationFeedCoalescer,
    NotificationId, NotificationPriority,
};

fn item(
    key: Option<u64>,
    channel: u16,
    priority: NotificationPriority,
    delta_count: u32,
    ttl_override_ms: Option<u32>,
    payload_tag: u32,
) -> IncomingNotification {
    IncomingNotification {
        key: key.map(CoalesceKey),
        channel: NotificationChannel(channel),
        priority,
        delta_count,
        ttl_override_ms,
        payload_tag,
    }
}

#[test]
fn notification_feed_coalescer_merges_same_key_in_visible_pending_and_window() {
    let config = FeedConfig::new(2, 8, 1_500, 1_000, 200);
    let mut feed = NotificationFeedCoalescer::new(config);

    // First push enters visible immediately.
    let id1 = feed.push(item(
        Some(100),
        1,
        NotificationPriority::Normal,
        3,
        None,
        10,
    ));
    let snap = feed.snapshot();
    assert_eq!(snap.visible.len(), 1);
    assert_eq!(snap.visible[0].id, id1);
    assert_eq!(snap.visible[0].accumulated_count, 3);
    assert_eq!(snap.visible[0].remaining_ttl_ms, 1_000);
    assert_eq!(snap.visible[0].merge_hits, 0);

    // Advance 600ms, then push same key -> coalesces in visible, saturating_add, refreshes TTL.
    let _ = feed.tick(600);
    let id1_merged = feed.push(item(
        Some(100),
        1,
        NotificationPriority::High,
        7,
        Some(1_200),
        11,
    ));
    assert_eq!(id1_merged, id1);
    let snap = feed.snapshot();
    assert_eq!(snap.visible.len(), 1);
    assert_eq!(snap.visible[0].accumulated_count, 10);
    assert_eq!(snap.visible[0].remaining_ttl_ms, 1_200);
    assert_eq!(snap.visible[0].merge_hits, 1);
    assert_eq!(snap.visible[0].priority, NotificationPriority::High);
    assert_eq!(snap.visible[0].payload_tag, 11);

    // Second key goes to visible (cooldown elapsed during 600ms tick).
    let id2 = feed.push(item(
        Some(200),
        2,
        NotificationPriority::Normal,
        1,
        None,
        20,
    ));
    assert_ne!(id2, id1);
    assert_eq!(feed.visible_count(), 2);

    // Third key goes to pending (visible full + cooldown active).
    let id3 = feed.push(item(
        Some(300),
        3,
        NotificationPriority::Normal,
        2,
        None,
        30,
    ));
    assert_eq!(feed.pending_count(), 1);

    // Pushing same key while still pending merges into pending entry without duplicates.
    let id3_merged = feed.push(item(
        Some(300),
        3,
        NotificationPriority::Normal,
        5,
        None,
        31,
    ));
    assert_eq!(id3_merged, id3);
    assert_eq!(feed.pending_count(), 1);

    // Expire id1 (remaining 1200ms) while staying within coalesce_window_ms (1500ms).
    let snap = feed.tick(1_200);
    assert!(snap.visible.iter().all(|v| v.id != id1));
    // id3 should have been promoted from pending with accumulated_count = 7, merge_hits = 1.
    let promoted = snap
        .visible
        .iter()
        .find(|v| v.id == id3)
        .expect("id3 promoted to visible");
    assert_eq!(promoted.accumulated_count, 7);
    assert_eq!(promoted.merge_hits, 1);
    assert_eq!(promoted.payload_tag, 31);

    // Push key 100 again within 1500ms coalesce window (elapsed = 1200ms <= 1500ms).
    let id1_revived = feed.push(item(
        Some(100),
        1,
        NotificationPriority::Normal,
        4,
        None,
        12,
    ));
    assert_eq!(id1_revived, id1);
    let _ = feed.tick(200);
    let snap = feed.snapshot();
    let revived = snap
        .visible
        .iter()
        .find(|v| v.id == id1)
        .expect("id1 revived within coalesce window");
    assert_eq!(revived.accumulated_count, 14);
    assert_eq!(revived.merge_hits, 2);
}

#[test]
fn notification_feed_coalescer_critical_bypasses_rate_limit_and_preempts_lowest_priority() {
    let config = FeedConfig::new(2, 4, 1_000, 3_000, 500);
    let mut feed = NotificationFeedCoalescer::new(config);

    // Push Low -> visible immediately; cooldown becomes 500ms.
    let low_id = feed.push(item(Some(1), 1, NotificationPriority::Low, 1, None, 1));
    assert_eq!(feed.visible_count(), 1);

    // Push Normal while cooldown is active -> queued in pending.
    let normal_id = feed.push(item(Some(2), 1, NotificationPriority::Normal, 1, None, 2));
    assert_eq!(feed.visible_count(), 1);
    assert_eq!(feed.pending_count(), 1);

    // Advance 500ms so Normal is promoted to visible (now 2/2 full, cooldown 500ms).
    let _ = feed.tick(500);
    assert_eq!(feed.visible_count(), 2);
    assert_eq!(feed.pending_count(), 0);

    // Push Critical immediately while cooldown is active and visible is full:
    // must bypass min_emit_interval_ms and preempt Low (archived safely into pending).
    let crit1_id = feed.push(item(
        Some(3),
        9,
        NotificationPriority::Critical,
        1,
        None,
        90,
    ));
    let snap = feed.snapshot();
    assert_eq!(snap.visible.len(), 2);
    assert_eq!(snap.visible[0].id, crit1_id);
    assert_eq!(snap.visible[0].priority, NotificationPriority::Critical);
    assert_eq!(snap.visible[1].id, normal_id);
    assert_eq!(snap.pending_count, 1);
    assert_eq!(snap.dropped_count, 0);

    // Push a second Critical immediately (still 0ms elapsed): preempts Normal too.
    let crit2_id = feed.push(item(
        Some(4),
        9,
        NotificationPriority::Critical,
        1,
        None,
        91,
    ));
    let snap = feed.snapshot();
    assert_eq!(snap.visible.len(), 2);
    assert_eq!(snap.visible[0].id, crit2_id);
    assert_eq!(snap.visible[1].id, crit1_id);
    assert_eq!(snap.pending_count, 2);
    assert_eq!(snap.dropped_count, 0);

    // Dismiss both Critical alerts and tick -> Normal and Low recover cleanly.
    assert!(feed.dismiss(crit1_id));
    assert!(feed.dismiss(crit2_id));
    assert!(!feed.dismiss(crit2_id));
    let snap = feed.tick(500);
    assert_eq!(snap.visible.len(), 1);
    assert_eq!(snap.visible[0].id, normal_id);
    let snap = feed.tick(500);
    assert_eq!(snap.visible.len(), 2);
    assert!(snap.visible.iter().any(|v| v.id == low_id));
}

#[test]
fn notification_feed_coalescer_pending_overflow_evicts_oldest_low_priority_deterministically() {
    let config = FeedConfig::new(1, 3, 0, 5_000, 1_000);
    let mut feed = NotificationFeedCoalescer::new(config);

    // Fill the single visible slot.
    let _visible = feed.push(item(None, 0, NotificationPriority::Normal, 1, None, 0));
    assert_eq!(feed.visible_count(), 1);

    // Fill pending queue (capacity 3): Low(A), Normal(B), Low(C).
    let low_a = feed.push(item(None, 0, NotificationPriority::Low, 1, None, 1));
    let normal_b = feed.push(item(None, 0, NotificationPriority::Normal, 1, None, 2));
    let low_c = feed.push(item(None, 0, NotificationPriority::Low, 1, None, 3));
    assert_eq!(feed.pending_count(), 3);
    assert_eq!(feed.dropped_count(), 0);

    // Push High(D) -> must evict oldest Low (low_a) and increment dropped_count.
    let high_d = feed.push(item(None, 0, NotificationPriority::High, 1, None, 4));
    assert_eq!(feed.pending_count(), 3);
    assert_eq!(feed.dropped_count(), 1);
    assert!(!feed.dismiss(low_a)); // already evicted

    // Push High(E) -> must evict remaining Low (low_c).
    let high_e = feed.push(item(None, 0, NotificationPriority::High, 1, None, 5));
    assert_eq!(feed.pending_count(), 3);
    assert_eq!(feed.dropped_count(), 2);
    assert!(!feed.dismiss(low_c)); // already evicted

    // Push Low(F) when pending holds only High/Normal -> Low(F) itself is dropped!
    let low_f = feed.push(item(None, 0, NotificationPriority::Low, 1, None, 6));
    assert_eq!(feed.pending_count(), 3);
    assert_eq!(feed.dropped_count(), 3);
    assert!(!feed.dismiss(low_f));

    // Remaining pending entries are high_d, high_e, normal_b.
    assert!(feed.dismiss(high_d));
    assert!(feed.dismiss(high_e));
    assert!(feed.dismiss(normal_b));
    assert_eq!(feed.pending_count(), 0);
}

#[test]
fn notification_feed_coalescer_visible_sorting_order_is_deterministic() {
    let config = FeedConfig::new(5, 8, 1_000, 5_000, 0);
    let mut feed = NotificationFeedCoalescer::new(config);

    let low_1 = feed.push(item(Some(10), 1, NotificationPriority::Low, 1, None, 1));
    let norm_1 = feed.push(item(Some(20), 1, NotificationPriority::Normal, 1, None, 2));
    let norm_2 = feed.push(item(Some(30), 1, NotificationPriority::Normal, 1, None, 3));
    let high_1 = feed.push(item(Some(40), 1, NotificationPriority::High, 1, None, 4));
    let crit_1 = feed.push(item(
        Some(50),
        1,
        NotificationPriority::Critical,
        1,
        None,
        5,
    ));

    // Order: priority DESC, last_update_seq DESC, id ASC.
    let ids: Vec<NotificationId> = feed.snapshot().visible.iter().map(|v| v.id).collect();
    assert_eq!(ids, vec![crit_1, high_1, norm_2, norm_1, low_1]);

    // Updating norm_1 bumps its last_update_seq above norm_2.
    let _ = feed.push(item(Some(20), 1, NotificationPriority::Normal, 2, None, 2));
    let ids_after: Vec<NotificationId> = feed.snapshot().visible.iter().map(|v| v.id).collect();
    assert_eq!(ids_after, vec![crit_1, high_1, norm_1, norm_2, low_1]);
}

#[test]
fn notification_feed_coalescer_boundary_zero_values_and_saturation_never_panic() {
    // max_visible == 0, max_pending == 0, dt_ms == 0, delta_count == 0
    let zero_cfg = FeedConfig::new(0, 0, 0, 0, 0);
    let mut zero_feed = NotificationFeedCoalescer::new(zero_cfg);
    let id = zero_feed.push(item(
        Some(1),
        0,
        NotificationPriority::Critical,
        0,
        Some(0),
        0,
    ));
    assert_eq!(id, NotificationId(1));
    let snap = zero_feed.tick(0);
    assert!(snap.visible.is_empty());
    assert_eq!(snap.pending_count, 0);
    assert_eq!(snap.dropped_count, 1);

    // max_visible == 0 with pending capacity > 0
    let no_vis_cfg = FeedConfig::new(0, 2, 100, 1_000, 100);
    let mut no_vis = NotificationFeedCoalescer::new(no_vis_cfg);
    let _ = no_vis.push(item(Some(1), 1, NotificationPriority::Normal, 0, None, 0));
    let snap = no_vis.tick(0);
    assert!(snap.visible.is_empty());
    assert_eq!(snap.pending_count, 1);
    assert_eq!(snap.dropped_count, 0);

    // Saturation on accumulated_count and u32::MAX dt_ms
    let sat_cfg = FeedConfig::new(2, 4, 1_000, 1_000, 0);
    let mut sat = NotificationFeedCoalescer::new(sat_cfg);
    let _ = sat.push(item(
        Some(99),
        1,
        NotificationPriority::Normal,
        u32::MAX,
        None,
        1,
    ));
    let _ = sat.push(item(
        Some(99),
        1,
        NotificationPriority::Normal,
        u32::MAX,
        None,
        1,
    ));
    let snap = sat.snapshot();
    assert_eq!(snap.visible[0].accumulated_count, u64::from(u32::MAX) * 2);
    let snap = sat.tick(u32::MAX);
    assert!(snap.visible.is_empty());
}

#[test]
fn notification_feed_coalescer_state_hash_determinism_and_pie_reset_zero_residual() {
    let config = FeedConfig::new(3, 12, 1_500, 2_000, 100);
    let fresh = NotificationFeedCoalescer::new(config);
    let fresh_hash = fresh.state_hash();

    let run_sequence = || {
        let mut feed = NotificationFeedCoalescer::new(config);
        let id1 = feed.push(item(
            Some(10),
            1,
            NotificationPriority::Normal,
            5,
            None,
            101,
        ));
        let _ = feed.push(item(Some(20), 2, NotificationPriority::Low, 2, None, 102));
        let _ = feed.tick(50);
        let _ = feed.push(item(
            Some(10),
            1,
            NotificationPriority::Normal,
            3,
            None,
            103,
        ));
        let _ = feed.push(item(
            Some(30),
            3,
            NotificationPriority::Critical,
            1,
            None,
            104,
        ));
        let _ = feed.tick(120);
        let _ = feed.dismiss(id1);
        let _ = feed.tick(250);
        feed
    };

    let mut run_a = run_sequence();
    let run_b = run_sequence();
    assert_eq!(run_a.state_hash(), run_b.state_hash());
    assert_eq!(run_a.state_hash_hex(), run_b.state_hash_hex());
    assert_ne!(run_a.state_hash(), fresh_hash);

    // PIE snapshot / reset / restore roundtrip
    let pre_pie_hash = run_a.state_hash();
    run_a.capture_pie_snapshot();
    run_a.reset_pie_state();
    assert_eq!(run_a.state_hash(), fresh_hash);
    assert_eq!(run_a.visible_count(), 0);
    assert_eq!(run_a.pending_count(), 0);
    assert_eq!(run_a.dropped_count(), 0);
    assert_eq!(run_a.logical_clock_ms(), 0);

    let _ = run_a.push(item(Some(777), 5, NotificationPriority::High, 9, None, 999));
    assert_ne!(run_a.state_hash(), fresh_hash);

    run_a.restore_pie_snapshot();
    assert_eq!(run_a.state_hash(), pre_pie_hash);

    // Direct reset_for_pie matches fresh instance bit-for-bit
    run_a.reset_for_pie();
    assert_eq!(run_a.state_hash(), fresh_hash);
}

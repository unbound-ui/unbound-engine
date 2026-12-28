use unbound_engine_core::PieParticipant;
use unbound_engine_ui::{
    HUD_STATUS_BUFF_BAR_SORTER_PIE_PARTICIPANT_NAME, HudStatusBuffBarConfig,
    HudStatusBuffBarSorter, StatusBuffCategory, StatusBuffEntry, StatusBuffId,
};

#[test]
fn hud_status_buff_bar_sorter_full_combat_lifecycle_and_overflow_promotion() {
    let mut sorter = HudStatusBuffBarSorter::new(HudStatusBuffBarConfig {
        max_visible_slots: 3,
        expiring_blink_threshold_ticks: 30,
        blink_half_period_ticks: 10,
    });

    // Insert mixed pinned, debuff, buff, and passive effects in arbitrary order.
    sorter
        .upsert(StatusBuffEntry::new(
            StatusBuffId(500),
            StatusBuffCategory::Passive,
            10,
            None,
            1,
            false,
        ))
        .unwrap();
    sorter
        .upsert(StatusBuffEntry::new(
            StatusBuffId(300),
            StatusBuffCategory::Buff,
            40,
            Some(100),
            2,
            false,
        ))
        .unwrap();
    sorter
        .upsert(StatusBuffEntry::new(
            StatusBuffId(100),
            StatusBuffCategory::Debuff,
            80,
            Some(25),
            3,
            false,
        ))
        .unwrap();
    sorter
        .upsert(StatusBuffEntry::new(
            StatusBuffId(200),
            StatusBuffCategory::Debuff,
            80,
            Some(60),
            1,
            false,
        ))
        .unwrap();
    sorter
        .upsert(StatusBuffEntry::new(
            StatusBuffId(400),
            StatusBuffCategory::Buff,
            5,
            Some(200),
            1,
            true,
        ))
        .unwrap();

    // Expected initial visible order:
    // 0: 400 (pinned)
    // 1: 100 (debuff, prio 80, rem 25 -> expiring blink!)
    // 2: 200 (debuff, prio 80, rem 60)
    // Overflow: 300 (buff), 500 (passive)
    let layout0 = sorter.compute_layout();
    assert_eq!(layout0.total_active_count, 5);
    assert_eq!(layout0.visible_slots.len(), 3);
    assert_eq!(layout0.visible_slots[0].buff_id, StatusBuffId(400));
    assert_eq!(layout0.visible_slots[1].buff_id, StatusBuffId(100));
    assert!(layout0.visible_slots[1].is_expiring_blink);
    assert!(layout0.visible_slots[1].blink_phase_on);
    assert_eq!(layout0.visible_slots[2].buff_id, StatusBuffId(200));
    assert!(!layout0.visible_slots[2].is_expiring_blink);
    assert_eq!(layout0.overflow_count, 2);
    assert_eq!(layout0.overflow_by_category.buffs, 1);
    assert_eq!(layout0.overflow_by_category.passives, 1);

    // Advance 25 ticks -> buff 100 expires; buff 300 gets promoted into slot 2; buff 200 has 35 rem.
    let expired = sorter.advance_ticks(25);
    assert_eq!(expired, vec![StatusBuffId(100)]);

    let layout1 = sorter.compute_layout();
    assert_eq!(layout1.total_active_count, 4);
    assert_eq!(
        layout1
            .visible_slots
            .iter()
            .map(|s| s.buff_id.0)
            .collect::<Vec<_>>(),
        vec![400, 200, 300]
    );
    assert_eq!(layout1.overflow_count, 1);
    assert_eq!(layout1.overflow_by_category.passives, 1);
}

#[test]
fn hud_status_buff_bar_sorter_pie_snapshot_and_deterministic_replay() {
    let mut sorter = HudStatusBuffBarSorter::new(HudStatusBuffBarConfig {
        max_visible_slots: 4,
        expiring_blink_threshold_ticks: 45,
        blink_half_period_ticks: 15,
    });
    sorter
        .upsert(StatusBuffEntry::new(
            StatusBuffId(11),
            StatusBuffCategory::Debuff,
            70,
            Some(90),
            4,
            false,
        ))
        .unwrap();
    sorter
        .upsert(StatusBuffEntry::new(
            StatusBuffId(22),
            StatusBuffCategory::Buff,
            30,
            None,
            1,
            true,
        ))
        .unwrap();

    assert_eq!(
        sorter.participant_name(),
        HUD_STATUS_BUFF_BAR_SORTER_PIE_PARTICIPANT_NAME
    );

    let baseline_hash = PieParticipant::state_hash(&sorter);
    sorter.capture_pie_snapshot();
    sorter.reset_pie_state();
    assert_eq!(sorter.active_count(), 0);

    // Mutate heavily during PIE session.
    sorter
        .upsert(StatusBuffEntry::new(
            StatusBuffId(99),
            StatusBuffCategory::Passive,
            1,
            Some(12),
            1,
            false,
        ))
        .unwrap();
    let _ = sorter.advance_ticks(5);
    assert_ne!(PieParticipant::state_hash(&sorter), baseline_hash);

    // Restore snapshot after PIE exit.
    sorter.restore_pie_snapshot();
    assert_eq!(PieParticipant::state_hash(&sorter), baseline_hash);
    assert_eq!(sorter.active_count(), 2);
    assert_eq!(sorter.current_tick(), 0);

    // Identical replay on a fresh clone produces identical hash and layout.
    let mut replay = sorter.clone();
    let _ = sorter.advance_ticks(50);
    let _ = replay.advance_ticks(50);
    assert_eq!(sorter.state_hash(), replay.state_hash());
    assert_eq!(sorter.compute_layout(), replay.compute_layout());
}

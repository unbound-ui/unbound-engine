use unbound_engine_core::PieParticipant;
use unbound_engine_ui::{
    MAX_AVOID_RECTS, RectPx, TOOLTIP_ANCHOR_PLACER_PIE_PARTICIPANT_NAME,
    TOOLTIP_ANCHOR_PLACER_STATE_HASH_DOMAIN, TooltipAnchorPlacer, TooltipAnchorSpec,
    TooltipPlacement, TooltipTimingConfig, TooltipVisibilityState,
};

fn default_placer() -> TooltipAnchorPlacer {
    TooltipAnchorPlacer::new((1280, 720), TooltipTimingConfig::new(300, 150, 250))
}

#[test]
fn placement_prefers_first_fit_in_preferred_order() {
    let placer = default_placer();
    let spec = TooltipAnchorSpec::new(
        101,
        RectPx::new(600, 340, 80, 40),
        (160, 60),
        [
            TooltipPlacement::Top,
            TooltipPlacement::Bottom,
            TooltipPlacement::Right,
            TooltipPlacement::Left,
        ],
        8,
        12,
    );

    let placed = placer.compute_placement(&spec);
    assert_eq!(placed.target_id, 101);
    assert_eq!(placed.chosen_placement, TooltipPlacement::Top);
    assert_eq!(placed.rect, RectPx::new(560, 272, 160, 60));
    assert!(!placed.clamped_to_viewport);
    assert_eq!(placed.overlap_area_px2, 0);
}

#[test]
fn viewport_edges_flip_to_opposite_side_without_clamping() {
    let placer = default_placer();

    let near_top = TooltipAnchorSpec::new(
        1,
        RectPx::new(600, 16, 80, 40),
        (160, 60),
        [
            TooltipPlacement::Top,
            TooltipPlacement::Bottom,
            TooltipPlacement::Right,
            TooltipPlacement::Left,
        ],
        8,
        12,
    );
    let placed_top = placer.compute_placement(&near_top);
    assert_eq!(placed_top.chosen_placement, TooltipPlacement::Bottom);
    assert_eq!(placed_top.rect, RectPx::new(560, 64, 160, 60));
    assert!(!placed_top.clamped_to_viewport);
    assert_eq!(placed_top.overlap_area_px2, 0);

    let near_bottom = TooltipAnchorSpec::new(
        2,
        RectPx::new(600, 660, 80, 40),
        (160, 60),
        [
            TooltipPlacement::Bottom,
            TooltipPlacement::Top,
            TooltipPlacement::Right,
            TooltipPlacement::Left,
        ],
        8,
        12,
    );
    let placed_bottom = placer.compute_placement(&near_bottom);
    assert_eq!(placed_bottom.chosen_placement, TooltipPlacement::Top);
    assert_eq!(placed_bottom.rect, RectPx::new(560, 592, 160, 60));
    assert!(!placed_bottom.clamped_to_viewport);
    assert_eq!(placed_bottom.overlap_area_px2, 0);

    let near_left = TooltipAnchorSpec::new(
        3,
        RectPx::new(16, 340, 60, 40),
        (160, 60),
        [
            TooltipPlacement::Left,
            TooltipPlacement::Right,
            TooltipPlacement::Top,
            TooltipPlacement::Bottom,
        ],
        8,
        12,
    );
    let placed_left = placer.compute_placement(&near_left);
    assert_eq!(placed_left.chosen_placement, TooltipPlacement::Right);
    assert_eq!(placed_left.rect, RectPx::new(84, 330, 160, 60));
    assert!(!placed_left.clamped_to_viewport);
    assert_eq!(placed_left.overlap_area_px2, 0);

    let near_right = TooltipAnchorSpec::new(
        4,
        RectPx::new(1200, 340, 60, 40),
        (160, 60),
        [
            TooltipPlacement::Right,
            TooltipPlacement::Left,
            TooltipPlacement::Top,
            TooltipPlacement::Bottom,
        ],
        8,
        12,
    );
    let placed_right = placer.compute_placement(&near_right);
    assert_eq!(placed_right.chosen_placement, TooltipPlacement::Left);
    assert_eq!(placed_right.rect, RectPx::new(1032, 330, 160, 60));
    assert!(!placed_right.clamped_to_viewport);
    assert_eq!(placed_right.overlap_area_px2, 0);
}

#[test]
fn obstacle_avoidance_picks_minimal_overlap_and_breaks_ties_by_preferred_order() {
    let mut placer = default_placer();
    assert!(placer.add_avoid_rect(RectPx::new(560, 270, 160, 55)));
    assert!(placer.add_avoid_rect(RectPx::new(560, 395, 160, 55)));

    let spec = TooltipAnchorSpec::new(
        77,
        RectPx::new(600, 340, 80, 40),
        (160, 60),
        [
            TooltipPlacement::Top,
            TooltipPlacement::Bottom,
            TooltipPlacement::Left,
            TooltipPlacement::Right,
        ],
        8,
        12,
    );

    let placed = placer.compute_placement(&spec);
    assert_eq!(placed.chosen_placement, TooltipPlacement::Left);
    assert!(!placed.clamped_to_viewport);
    assert_eq!(placed.overlap_area_px2, 0);

    assert!(placer.add_avoid_rect(RectPx::new(420, 320, 175, 80)));
    let placed_after_left_blocked = placer.compute_placement(&spec);
    assert_eq!(
        placed_after_left_blocked.chosen_placement,
        TooltipPlacement::Right
    );
    assert_eq!(placed_after_left_blocked.overlap_area_px2, 0);
}

#[test]
fn avoid_rects_capacity_is_strictly_bounded_to_max() {
    let mut placer = default_placer();
    for i in 0..MAX_AVOID_RECTS {
        assert!(placer.add_avoid_rect(RectPx::new(i as i32 * 10, 0, 8, 8)));
    }
    assert_eq!(placer.avoid_rects().len(), MAX_AVOID_RECTS);
    assert!(!placer.add_avoid_rect(RectPx::new(999, 999, 10, 10)));
    assert_eq!(placer.avoid_rects().len(), MAX_AVOID_RECTS);

    let oversized: Vec<RectPx> = (0..(MAX_AVOID_RECTS + 10))
        .map(|i| RectPx::new(i as i32, 0, 4, 4))
        .collect();
    placer.set_avoid_rects(&oversized);
    assert_eq!(placer.avoid_rects().len(), MAX_AVOID_RECTS);
}

#[test]
fn visibility_state_machine_show_delay_hide_grace_and_fast_switch() {
    let mut placer = TooltipAnchorPlacer::new((1280, 720), TooltipTimingConfig::new(300, 150, 200));
    let spec_a = TooltipAnchorSpec::new(
        10,
        RectPx::new(400, 300, 60, 30),
        (120, 50),
        TooltipPlacement::DEFAULT_ORDER,
        6,
        8,
    );
    let spec_b = TooltipAnchorSpec::new(
        20,
        RectPx::new(700, 300, 60, 30),
        (120, 50),
        TooltipPlacement::DEFAULT_ORDER,
        6,
        8,
    );

    assert_eq!(placer.state(), TooltipVisibilityState::Hidden);

    assert_eq!(
        placer.request_show(spec_a),
        TooltipVisibilityState::PendingShow {
            target_id: 10,
            remaining_ms: 300,
        }
    );
    assert_eq!(
        placer.tick(120),
        TooltipVisibilityState::PendingShow {
            target_id: 10,
            remaining_ms: 180,
        }
    );
    let visible_a = placer.tick(180);
    let TooltipVisibilityState::Visible(placed_a) = visible_a else {
        panic!("expected Visible after show_delay_ms elapsed");
    };
    assert_eq!(placed_a.target_id, 10);

    assert_eq!(
        placer.request_hide(),
        TooltipVisibilityState::PendingHide {
            tooltip: placed_a,
            remaining_ms: 150,
        }
    );
    assert_eq!(
        placer.tick(100),
        TooltipVisibilityState::PendingHide {
            tooltip: placed_a,
            remaining_ms: 50,
        }
    );

    assert_eq!(placer.tick(50), TooltipVisibilityState::Hidden);
    assert_eq!(placer.fast_switch_remaining_ms(), 200);

    assert_eq!(placer.tick(100), TooltipVisibilityState::Hidden);
    assert_eq!(placer.fast_switch_remaining_ms(), 100);

    let fast_switched = placer.request_show(spec_b);
    let TooltipVisibilityState::Visible(placed_b) = fast_switched else {
        panic!("expected immediate Visible within fast_switch_window_ms");
    };
    assert_eq!(placed_b.target_id, 20);
    assert_eq!(placer.fast_switch_remaining_ms(), 0);

    let _ = placer.request_hide();
    assert_eq!(placer.tick(150), TooltipVisibilityState::Hidden);
    assert_eq!(placer.tick(200), TooltipVisibilityState::Hidden);
    assert_eq!(placer.fast_switch_remaining_ms(), 0);

    assert_eq!(
        placer.request_show(spec_a),
        TooltipVisibilityState::PendingShow {
            target_id: 10,
            remaining_ms: 300,
        }
    );
    assert_eq!(placer.request_hide(), TooltipVisibilityState::Hidden);
    assert_eq!(placer.fast_switch_remaining_ms(), 0);
}

#[test]
fn pending_hide_rehover_cancels_hide_and_tick_is_associative() {
    let timing = TooltipTimingConfig::new(0, 100, 200);
    let spec = TooltipAnchorSpec::new(
        5,
        RectPx::new(300, 300, 40, 40),
        (100, 40),
        TooltipPlacement::DEFAULT_ORDER,
        4,
        8,
    );

    let mut placer = TooltipAnchorPlacer::new((800, 600), timing);
    assert!(matches!(
        placer.request_show(spec),
        TooltipVisibilityState::Visible(_)
    ));
    assert!(matches!(
        placer.request_hide(),
        TooltipVisibilityState::PendingHide {
            remaining_ms: 100,
            ..
        }
    ));
    let _ = placer.tick(60);
    assert!(matches!(
        placer.request_show(spec),
        TooltipVisibilityState::Visible(_)
    ));

    let mut split = TooltipAnchorPlacer::new((800, 600), timing);
    let mut single = TooltipAnchorPlacer::new((800, 600), timing);
    let _ = split.request_show(spec);
    let _ = single.request_show(spec);
    let _ = split.request_hide();
    let _ = single.request_hide();

    let _ = split.tick(60);
    let _ = split.tick(90);
    let _ = single.tick(150);

    assert_eq!(split.state(), TooltipVisibilityState::Hidden);
    assert_eq!(single.state(), TooltipVisibilityState::Hidden);
    assert_eq!(split.fast_switch_remaining_ms(), 150);
    assert_eq!(single.fast_switch_remaining_ms(), 150);
    assert_eq!(split.state_hash(), single.state_hash());
}

#[test]
fn extreme_boundaries_and_degenerate_inputs_never_panic_or_overflow() {
    let mut placer = TooltipAnchorPlacer::new((-100, 0), TooltipTimingConfig::new(200, 100, 150));
    assert_eq!(placer.viewport_size(), (0, 0));

    let negative_spec = TooltipAnchorSpec::new(
        1,
        RectPx::new(i32::MIN, i32::MIN, -50, -20),
        (-30, 0),
        TooltipPlacement::DEFAULT_ORDER,
        -10,
        -5,
    );
    let placed_neg = placer.compute_placement(&negative_spec);
    assert_eq!(placed_neg.rect.width, 0);
    assert_eq!(placed_neg.rect.height, 0);
    assert_eq!(placed_neg.overlap_area_px2, 0);

    placer.set_viewport_size((100, 80));
    let oversized_spec = TooltipAnchorSpec::new(
        2,
        RectPx::new(40, 30, 20, 20),
        (500, 400),
        TooltipPlacement::DEFAULT_ORDER,
        8,
        60,
    );
    let placed_oversized = placer.compute_placement(&oversized_spec);
    assert_eq!(placed_oversized.rect, RectPx::new(0, 0, 500, 400));
    assert!(placed_oversized.clamped_to_viewport);

    placer.set_viewport_size((200, 200));
    let margin_overflow_spec = TooltipAnchorSpec::new(
        3,
        RectPx::new(90, 90, 20, 20),
        (60, 40),
        TooltipPlacement::DEFAULT_ORDER,
        8,
        120,
    );
    let placed_margin = placer.compute_placement(&margin_overflow_spec);
    assert!(placed_margin.clamped_to_viewport);
    assert!(placed_margin.rect.x >= 0 && placed_margin.rect.x + placed_margin.rect.width <= 200);
    assert!(placed_margin.rect.y >= 0 && placed_margin.rect.y + placed_margin.rect.height <= 200);

    let max_rect_a = RectPx::new(i32::MAX - 10, i32::MAX - 10, i32::MAX, i32::MAX);
    let max_rect_b = RectPx::new(i32::MAX - 5, i32::MAX - 5, i32::MAX, i32::MAX);
    let min_rect = RectPx::new(i32::MIN, i32::MIN, i32::MAX, i32::MAX);
    assert!(max_rect_a.intersection_area_px2(max_rect_b) > 0);
    assert_eq!(min_rect.intersection_area_px2(max_rect_a), 0);

    assert!(placer.add_avoid_rect(max_rect_a));
    assert!(placer.add_avoid_rect(min_rect));
    let extreme_spec = TooltipAnchorSpec::new(
        4,
        max_rect_b,
        (i32::MAX, i32::MAX),
        TooltipPlacement::DEFAULT_ORDER,
        i32::MAX,
        i32::MAX,
    );
    let _ = placer.compute_placement(&extreme_spec);

    let _ = placer.request_show(margin_overflow_spec);
    assert!(matches!(
        placer.tick(u32::MAX),
        TooltipVisibilityState::Visible(_)
    ));
    let _ = placer.request_hide();
    assert_eq!(placer.tick(u32::MAX), TooltipVisibilityState::Hidden);
    assert_eq!(placer.fast_switch_remaining_ms(), 0);
    assert_eq!(placer.tick(u32::MAX), TooltipVisibilityState::Hidden);
}

#[test]
fn state_hash_is_domain_separated_and_sensitive_to_all_state_fields() {
    assert_eq!(
        TOOLTIP_ANCHOR_PLACER_STATE_HASH_DOMAIN,
        b"unbound.ui.tooltip_anchor_placer.v1"
    );

    let mut a = default_placer();
    let mut b = default_placer();
    assert_eq!(a.state_hash(), b.state_hash());
    assert_eq!(a.state_hash_hex(), b.state_hash_hex());

    let baseline = a.state_hash();

    a.set_viewport_size((1920, 1080));
    assert_ne!(a.state_hash(), baseline);
    a.set_viewport_size((1280, 720));
    assert_eq!(a.state_hash(), baseline);

    assert!(a.add_avoid_rect(RectPx::new(10, 20, 30, 40)));
    assert_ne!(a.state_hash(), baseline);
    a.clear_avoid_rects();
    assert_eq!(a.state_hash(), baseline);

    let spec = TooltipAnchorSpec::new(
        99,
        RectPx::new(500, 300, 50, 30),
        (120, 40),
        TooltipPlacement::DEFAULT_ORDER,
        8,
        12,
    );
    let _ = a.request_show(spec);
    let hash_pending = a.state_hash();
    assert_ne!(hash_pending, baseline);

    let _ = a.tick(100);
    let hash_pending_ticked = a.state_hash();
    assert_ne!(hash_pending_ticked, hash_pending);

    let _ = a.tick(200);
    let hash_visible = a.state_hash();
    assert_ne!(hash_visible, hash_pending_ticked);

    let _ = a.request_hide();
    let hash_pending_hide = a.state_hash();
    assert_ne!(hash_pending_hide, hash_visible);

    let _ = a.tick(150);
    let hash_hidden_with_fast_switch = a.state_hash();
    assert_ne!(hash_hidden_with_fast_switch, baseline);

    let _ = b.request_show(spec);
    let _ = b.tick(300);
    let _ = b.request_hide();
    let _ = b.tick(150);
    assert_eq!(a.state_hash(), b.state_hash());
}

#[test]
fn pie_participant_reset_and_restore_leave_zero_residue() {
    let mut placer = default_placer();
    assert_eq!(
        placer.participant_name(),
        TOOLTIP_ANCHOR_PLACER_PIE_PARTICIPANT_NAME
    );
    let baseline_hash = placer.state_hash();

    let spec = TooltipAnchorSpec::new(
        42,
        RectPx::new(500, 300, 60, 30),
        (140, 50),
        TooltipPlacement::DEFAULT_ORDER,
        8,
        12,
    );

    assert!(placer.add_avoid_rect(RectPx::new(100, 100, 80, 80)));
    let _ = placer.request_show(spec);
    let _ = placer.tick(300);
    let _ = placer.request_hide();
    let _ = placer.tick(150);
    assert!(placer.fast_switch_remaining_ms() > 0);
    assert_ne!(placer.state_hash(), baseline_hash);

    placer.reset_for_pie();
    assert_eq!(placer.state(), TooltipVisibilityState::Hidden);
    assert!(placer.avoid_rects().is_empty());
    assert_eq!(placer.fast_switch_remaining_ms(), 0);
    assert_eq!(placer.state_hash(), baseline_hash);
    assert_eq!(PieParticipant::state_hash(&placer), baseline_hash);

    assert!(placer.add_avoid_rect(RectPx::new(20, 20, 40, 40)));
    let pre_pie_hash = placer.state_hash();
    placer.capture_pie_snapshot();

    let _ = placer.request_show(spec);
    let _ = placer.tick(300);
    assert!(placer.add_avoid_rect(RectPx::new(200, 200, 50, 50)));
    assert_ne!(placer.state_hash(), pre_pie_hash);

    placer.reset_pie_state();
    assert_eq!(placer.state_hash(), baseline_hash);

    placer.restore_pie_snapshot();
    assert_eq!(placer.state_hash(), pre_pie_hash);
    assert_eq!(placer.avoid_rects().len(), 1);
}

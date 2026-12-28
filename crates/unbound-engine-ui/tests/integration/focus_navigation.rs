use unbound_engine_ui::{
    FocusBoundaryBehavior, FocusBounds, FocusChangeReason, FocusDirection, FocusFallbackPolicy,
    FocusNavigationGrid, FocusNeighbors, FocusNode, FocusNodeId, FocusScopeConfig, FocusScopeId,
    SpatialRoutingConfig,
};

fn build_irregular_hud_grid(reverse_insert: bool) -> FocusNavigationGrid {
    let mut grid = FocusNavigationGrid::new();
    grid.register_scope(
        FocusScopeConfig::new(FocusScopeId::ROOT)
            .with_horizontal_boundary(FocusBoundaryBehavior::Wrap)
            .with_vertical_boundary(FocusBoundaryBehavior::Clamp)
            .with_default_focus(FocusNodeId::new(1)),
    );

    let nodes = [
        // Top row: wide header button + two action buttons
        FocusNode::new(
            FocusNodeId::new(1),
            FocusScopeId::ROOT,
            FocusBounds::new(0.0, 0.0, 220.0, 48.0),
        )
        .with_tab_index(10),
        FocusNode::new(
            FocusNodeId::new(2),
            FocusScopeId::ROOT,
            FocusBounds::new(260.0, 0.0, 100.0, 48.0),
        )
        .with_tab_index(20),
        FocusNode::new(
            FocusNodeId::new(3),
            FocusScopeId::ROOT,
            FocusBounds::new(400.0, 0.0, 100.0, 48.0),
        )
        .with_tab_index(30),
        // Second row: 3 aligned buttons below top row
        FocusNode::new(
            FocusNodeId::new(4),
            FocusScopeId::ROOT,
            FocusBounds::new(0.0, 88.0, 100.0, 48.0),
        )
        .with_tab_index(40),
        FocusNode::new(
            FocusNodeId::new(5),
            FocusScopeId::ROOT,
            FocusBounds::new(120.0, 88.0, 100.0, 48.0),
        )
        .with_tab_index(50),
        FocusNode::new(
            FocusNodeId::new(6),
            FocusScopeId::ROOT,
            FocusBounds::new(260.0, 88.0, 240.0, 48.0),
        )
        .with_tab_index(60),
    ];

    if reverse_insert {
        for node in nodes.iter().rev() {
            grid.upsert_node(*node);
        }
    } else {
        for node in &nodes {
            grid.upsert_node(*node);
        }
    }
    grid
}

#[test]
fn spatial_routing_respects_cross_overlap_wrap_and_clamp_boundaries() {
    let mut grid = build_irregular_hud_grid(false);
    grid.set_focus(FocusNodeId::new(1));

    // Horizontal wrap: 1 -> 2 -> 3 -> wrap to 1
    assert_eq!(
        grid.navigate(FocusDirection::Right).current,
        Some(FocusNodeId::new(2))
    );
    assert_eq!(
        grid.navigate(FocusDirection::Right).current,
        Some(FocusNodeId::new(3))
    );
    let wrapped = grid.navigate(FocusDirection::Right);
    assert!(wrapped.changed);
    assert!(wrapped.wrapped);
    assert_eq!(wrapped.current, Some(FocusNodeId::new(1)));
    assert_eq!(
        wrapped.reason,
        FocusChangeReason::DirectionalMove {
            direction: FocusDirection::Right,
            wrapped: true,
            explicit_override: false,
        }
    );

    // Vertical clamp at top edge
    let clamped_up = grid.navigate(FocusDirection::Up);
    assert!(!clamped_up.changed);
    assert_eq!(clamped_up.current, Some(FocusNodeId::new(1)));
    assert_eq!(
        clamped_up.reason,
        FocusChangeReason::BoundaryClamped {
            direction: FocusDirection::Up,
        }
    );

    // Moving down from wide button 1 (center x=110) picks overlapping node 4 (x=0..100, center=50)
    // vs node 5 (x=120..220, center=170): both have primary_gap=40 and |dx|=60, so tie-break picks smaller ID 4.
    let down = grid.navigate(FocusDirection::Down);
    assert_eq!(down.current, Some(FocusNodeId::new(4)));

    // Vertical clamp at bottom edge
    let clamped_down = grid.navigate(FocusDirection::Down);
    assert!(!clamped_down.changed);
    assert_eq!(clamped_down.current, Some(FocusNodeId::new(4)));
}

#[test]
fn tie_break_hierarchy_cost_then_primary_then_orthogonal_then_id() {
    let mut grid = FocusNavigationGrid::new().with_routing_config(SpatialRoutingConfig {
        orthogonal_weight: 2.0,
        primary_center_weight: 0.0,
        prefer_cross_overlap: false,
        tie_epsilon: 1e-4,
        max_explicit_hops: 16,
    });

    // Origin centered at (20, 120)
    grid.upsert_node(FocusNode::new(
        FocusNodeId::new(1),
        FocusScopeId::ROOT,
        FocusBounds::new(0.0, 100.0, 40.0, 40.0),
    ));
    // Candidate A (ID 500): centered at (120, 70) -> dx=100, dy=-50
    grid.upsert_node(FocusNode::new(
        FocusNodeId::new(500),
        FocusScopeId::ROOT,
        FocusBounds::new(100.0, 50.0, 40.0, 40.0),
    ));
    // Candidate B (ID 100): centered at (120, 170) -> dx=100, dy=+50 (exact symmetric tie)
    grid.upsert_node(FocusNode::new(
        FocusNodeId::new(100),
        FocusScopeId::ROOT,
        FocusBounds::new(100.0, 150.0, 40.0, 40.0),
    ));

    grid.set_focus(FocusNodeId::new(1));
    let res = grid.navigate(FocusDirection::Right);
    assert_eq!(res.current, Some(FocusNodeId::new(100)));
}

#[test]
fn tab_order_navigation_supports_custom_tab_index_wrap_and_clamp() {
    let mut grid = FocusNavigationGrid::new();
    grid.register_scope(FocusScopeConfig::new(FocusScopeId::ROOT).with_tab_wrap(false));
    grid.upsert_node(
        FocusNode::new(
            FocusNodeId::new(10),
            FocusScopeId::ROOT,
            FocusBounds::new(0.0, 0.0, 50.0, 20.0),
        )
        .with_tab_index(2),
    );
    grid.upsert_node(
        FocusNode::new(
            FocusNodeId::new(20),
            FocusScopeId::ROOT,
            FocusBounds::new(100.0, 0.0, 50.0, 20.0),
        )
        .with_tab_index(1),
    );
    grid.upsert_node(
        FocusNode::new(
            FocusNodeId::new(5),
            FocusScopeId::ROOT,
            FocusBounds::new(200.0, 0.0, 50.0, 20.0),
        )
        .with_tab_index(1),
    );

    // Deterministic order: (1, 5) -> (1, 20) -> (2, 10)
    let first = grid.navigate(FocusDirection::Next);
    assert_eq!(first.current, Some(FocusNodeId::new(5)));
    assert_eq!(
        grid.navigate(FocusDirection::Next).current,
        Some(FocusNodeId::new(20))
    );
    assert_eq!(
        grid.navigate(FocusDirection::Next).current,
        Some(FocusNodeId::new(10))
    );

    // tab_wrap = false clamps at the end
    let clamped = grid.navigate(FocusDirection::Next);
    assert!(!clamped.changed);
    assert_eq!(clamped.current, Some(FocusNodeId::new(10)));

    // Enable tab_wrap and verify wrap-around in both directions
    grid.register_scope(FocusScopeConfig::new(FocusScopeId::ROOT).with_tab_wrap(true));
    let wrapped_next = grid.navigate(FocusDirection::Next);
    assert!(wrapped_next.wrapped);
    assert_eq!(wrapped_next.current, Some(FocusNodeId::new(5)));

    let wrapped_prev = grid.navigate(FocusDirection::Prev);
    assert!(wrapped_prev.wrapped);
    assert_eq!(wrapped_prev.current, Some(FocusNodeId::new(10)));
}

#[test]
fn nested_modal_stack_traps_navigation_and_handles_parent_invalidation_on_pop() {
    let mut grid = build_irregular_hud_grid(false);
    let settings_scope = FocusScopeId::from_name("settings_modal");
    let confirm_scope = FocusScopeId::from_name("confirm_modal");

    grid.register_scope(
        FocusScopeConfig::modal(settings_scope)
            .with_wrap_xy(true, false)
            .with_default_focus(FocusNodeId::new(100)),
    );
    grid.register_scope(
        FocusScopeConfig::modal(confirm_scope).with_default_focus(FocusNodeId::new(200)),
    );

    // Settings modal nodes (with explicit override attempting to escape to ROOT node 1)
    grid.upsert_node(
        FocusNode::new(
            FocusNodeId::new(100),
            settings_scope,
            FocusBounds::new(100.0, 100.0, 120.0, 40.0),
        )
        .with_neighbors(FocusNeighbors::new().with_up(FocusNodeId::new(1))),
    );
    grid.upsert_node(FocusNode::new(
        FocusNodeId::new(101),
        settings_scope,
        FocusBounds::new(260.0, 100.0, 120.0, 40.0),
    ));

    // Confirm sub-modal nodes
    grid.upsert_node(FocusNode::new(
        FocusNodeId::new(200),
        confirm_scope,
        FocusBounds::new(140.0, 180.0, 90.0, 36.0),
    ));
    grid.upsert_node(FocusNode::new(
        FocusNodeId::new(201),
        confirm_scope,
        FocusBounds::new(260.0, 180.0, 90.0, 36.0),
    ));

    // Focus root node 2, then push settings modal
    grid.set_focus(FocusNodeId::new(2));
    let push_settings = grid.push_modal_scope(settings_scope, None);
    assert_eq!(push_settings.current, Some(FocusNodeId::new(100)));
    assert_eq!(grid.modal_stack().len(), 1);
    assert_eq!(
        grid.modal_stack()[0].saved_parent_focus,
        Some(FocusNodeId::new(2))
    );

    // Explicit override pointing outside modal trap must be blocked
    let escape_attempt = grid.navigate(FocusDirection::Up);
    assert!(!escape_attempt.changed);
    assert_eq!(escape_attempt.current, Some(FocusNodeId::new(100)));

    // Move inside settings modal to 101, then push confirm sub-modal
    assert_eq!(
        grid.navigate(FocusDirection::Right).current,
        Some(FocusNodeId::new(101))
    );
    let push_confirm = grid.push_modal_scope(confirm_scope, Some(FocusNodeId::new(201)));
    assert_eq!(push_confirm.current, Some(FocusNodeId::new(201)));
    assert_eq!(grid.modal_stack().len(), 2);

    // Pop confirm sub-modal -> restores settings node 101
    let (popped_confirm, restore_settings) = grid.pop_modal_scope().expect("pop confirm");
    assert_eq!(popped_confirm.scope, confirm_scope);
    assert_eq!(restore_settings.current, Some(FocusNodeId::new(101)));
    assert_eq!(
        restore_settings.reason,
        FocusChangeReason::ModalPopRestore {
            popped_scope: confirm_scope
        }
    );

    // Disable saved root parent focus (node 2) while settings modal is still open
    assert!(grid.set_node_enabled(FocusNodeId::new(2), false));

    // Pop settings modal -> cannot restore disabled node 2, falls back to ROOT default_focus (node 1)
    let (popped_settings, fallback_root) = grid.pop_modal_scope().expect("pop settings");
    assert_eq!(popped_settings.scope, settings_scope);
    assert_eq!(fallback_root.current, Some(FocusNodeId::new(1)));
    assert_eq!(
        fallback_root.reason,
        FocusChangeReason::ModalPopFallback {
            popped_scope: settings_scope
        }
    );
    assert!(!grid.is_modal_trapped());
}

#[test]
fn invalidation_hidden_unfocusable_nan_bounds_and_removal_fallback_policies() {
    let mut grid =
        FocusNavigationGrid::new().with_fallback_policy(FocusFallbackPolicy::LowestNodeId);
    grid.upsert_node(FocusNode::new(
        FocusNodeId::new(30),
        FocusScopeId::ROOT,
        FocusBounds::new(0.0, 0.0, 40.0, 40.0),
    ));
    grid.upsert_node(FocusNode::new(
        FocusNodeId::new(10),
        FocusScopeId::ROOT,
        FocusBounds::new(200.0, 200.0, 40.0, 40.0),
    ));
    grid.upsert_node(FocusNode::new(
        FocusNodeId::new(20),
        FocusScopeId::ROOT,
        FocusBounds::new(50.0, 0.0, 40.0, 40.0),
    ));

    grid.set_focus(FocusNodeId::new(30));
    // Hide node 30 -> LowestNodeId picks 10
    assert!(grid.set_node_visible(FocusNodeId::new(30), false));
    assert_eq!(grid.active_focus(), Some(FocusNodeId::new(10)));

    // Set invalid NaN bounds on node 10 -> falls back to 20
    assert!(grid.set_node_bounds(
        FocusNodeId::new(10),
        FocusBounds::new(f32::NAN, 0.0, 40.0, 40.0)
    ));
    assert_eq!(grid.active_focus(), Some(FocusNodeId::new(20)));

    // Mark last remaining node 20 unfocusable -> focus becomes None
    assert!(grid.set_node_focusable(FocusNodeId::new(20), false));
    assert_eq!(grid.active_focus(), None);

    // Verify audit log recorded AutoFallback events in strict sequence
    let events = grid.drain_events();
    assert!(events.windows(2).all(|w| w[0].seq < w[1].seq));
    let fallback_count = events
        .iter()
        .filter(|e| matches!(e.reason, FocusChangeReason::AutoFallback { .. }))
        .count();
    assert_eq!(fallback_count, 3);
}

#[test]
fn multi_round_execution_and_insertion_order_produce_bit_exact_hashes() {
    let run_scenario = |reverse_insert: bool| {
        let mut grid = build_irregular_hud_grid(reverse_insert);
        let dialog = FocusScopeId::from_name("pause_menu");
        grid.register_scope(
            FocusScopeConfig::modal(dialog)
                .with_wrap_xy(true, true)
                .with_default_focus(FocusNodeId::new(50)),
        );
        let modal_nodes = [
            FocusNode::new(
                FocusNodeId::new(50),
                dialog,
                FocusBounds::new(20.0, 20.0, 100.0, 32.0),
            )
            .with_tab_index(1),
            FocusNode::new(
                FocusNodeId::new(51),
                dialog,
                FocusBounds::new(20.0, 72.0, 100.0, 32.0),
            )
            .with_tab_index(2),
            FocusNode::new(
                FocusNodeId::new(52),
                dialog,
                FocusBounds::new(20.0, 124.0, 100.0, 32.0),
            )
            .with_tab_index(3),
        ];
        if reverse_insert {
            for n in modal_nodes.iter().rev() {
                grid.upsert_node(*n);
            }
        } else {
            for n in &modal_nodes {
                grid.upsert_node(*n);
            }
        }

        grid.set_focus(FocusNodeId::new(1));
        grid.navigate(FocusDirection::Right);
        grid.navigate(FocusDirection::Down);
        grid.navigate(FocusDirection::Next);
        grid.push_modal_scope(dialog, None);
        grid.navigate(FocusDirection::Down);
        grid.set_node_enabled(FocusNodeId::new(51), false);
        grid.navigate(FocusDirection::Up);
        grid.pop_modal_scope();
        grid.navigate(FocusDirection::Left);

        (
            grid.active_focus(),
            grid.state_hash(),
            grid.state_hash_hex(),
            grid.audit_log_hash(),
            grid.events().to_vec(),
        )
    };

    let baseline = run_scenario(false);
    for round in 0..8 {
        let current = run_scenario(round % 2 == 1);
        assert_eq!(
            current.0, baseline.0,
            "active focus mismatch on round {round}"
        );
        assert_eq!(
            current.1, baseline.1,
            "state_hash mismatch on round {round}"
        );
        assert_eq!(
            current.2, baseline.2,
            "state_hash_hex mismatch on round {round}"
        );
        assert_eq!(
            current.3, baseline.3,
            "audit_log_hash mismatch on round {round}"
        );
        assert_eq!(
            current.4, baseline.4,
            "audit events mismatch on round {round}"
        );
    }
}

use unbound_engine_ui::{
    A11yBounds, A11yDiffEntry, A11yDiffKind, A11yLivePoliteness, A11yNode, A11yNodeId, A11yRole,
    A11yStateFlags, A11yTree, A11yTreeError, A11yValue, AccessibilityPreferences,
    AccessibilityRuntime, AnnouncementDecision, AnnouncementQueue, AnnouncementQueueConfig,
    AnnouncementRequest, ColorBlindFilterPreset, DEFAULT_TEXT_SCALE_MAX, DEFAULT_TEXT_SCALE_MIN,
    MAX_LONG_PRESS_CONFIRM_MS, MIN_LONG_PRESS_CONFIRM_MS,
};

fn sample_hud_nodes() -> Vec<A11yNode> {
    vec![
        A11yNode::new(A11yNodeId::ROOT, A11yRole::Window, "Unbound Engine HUD")
            .with_bounds(A11yBounds::new(0.0, 0.0, 1920.0, 1080.0)),
        A11yNode::new(A11yNodeId::new(10), A11yRole::Region, "Action Bar")
            .with_parent(Some(A11yNodeId::ROOT))
            .with_sort_order(1)
            .with_bounds(A11yBounds::new(20.0, 960.0, 600.0, 96.0)),
        A11yNode::new(A11yNodeId::new(11), A11yRole::Button, "Resume")
            .with_parent(Some(A11yNodeId::new(10)))
            .with_sort_order(1)
            .with_bounds(A11yBounds::new(32.0, 976.0, 140.0, 48.0)),
        A11yNode::new(A11yNodeId::new(12), A11yRole::Toggle, "Subtitles")
            .with_parent(Some(A11yNodeId::new(10)))
            .with_sort_order(2)
            .with_flags(A11yStateFlags::CHECKED)
            .with_bounds(A11yBounds::new(188.0, 976.0, 48.0, 48.0)),
        A11yNode::new(A11yNodeId::new(13), A11yRole::Slider, "Master Volume")
            .with_parent(Some(A11yNodeId::new(10)))
            .with_sort_order(3)
            .with_value(A11yValue::numeric_range(80.0, 0.0, 100.0, Some(5.0)))
            .with_bounds(A11yBounds::new(252.0, 976.0, 220.0, 44.0)),
        A11yNode::new(A11yNodeId::new(14), A11yRole::ProgressBar, "Health")
            .with_parent(Some(A11yNodeId::ROOT))
            .with_sort_order(0)
            .with_live(A11yLivePoliteness::Polite)
            .with_value(A11yValue::percentage(92.5))
            .with_bounds(A11yBounds::new(20.0, 20.0, 300.0, 24.0)),
    ]
}

#[test]
fn a11y_tree_hierarchy_cycle_rejection_orphan_governance_and_modal_shielding() {
    let mut tree = A11yTree::new();
    for node in sample_hud_nodes() {
        tree.upsert_node(node).expect("valid node insert");
    }

    // Deterministic preorder respects sort_order (Health sort_order=0 before Action Bar sort_order=1).
    assert_eq!(
        tree.exposed_nodes_preorder(),
        vec![
            A11yNodeId::ROOT,
            A11yNodeId::new(14),
            A11yNodeId::new(10),
            A11yNodeId::new(11),
            A11yNodeId::new(12),
            A11yNodeId::new(13),
        ]
    );

    // Cycle detection rejects reparenting an ancestor under its descendant.
    assert_eq!(
        tree.reparent(A11yNodeId::new(10), Some(A11yNodeId::new(13))),
        Err(A11yTreeError::CycleDetected {
            node: A11yNodeId::new(10),
            parent: A11yNodeId::new(13),
        })
    );

    // Push two stacked modals: layer 1 and layer 3. Only layer 3 subtree should be exposed.
    tree.upsert_node(
        A11yNode::new(A11yNodeId::new(100), A11yRole::Dialog, "Pause Menu")
            .with_parent(Some(A11yNodeId::ROOT))
            .with_flags(A11yStateFlags::MODAL)
            .with_modal_layer(1),
    )
    .expect("modal 1");
    tree.upsert_node(
        A11yNode::new(A11yNodeId::new(101), A11yRole::Button, "Settings")
            .with_parent(Some(A11yNodeId::new(100)))
            .with_bounds(A11yBounds::new(400.0, 300.0, 160.0, 48.0)),
    )
    .expect("modal 1 child");
    assert!(tree.set_focus(Some(A11yNodeId::new(101))));

    tree.upsert_node(
        A11yNode::new(A11yNodeId::new(200), A11yRole::Alert, "Confirm Quit")
            .with_parent(Some(A11yNodeId::ROOT))
            .with_flags(A11yStateFlags::MODAL)
            .with_modal_layer(3),
    )
    .expect("modal 2");
    tree.upsert_node(
        A11yNode::new(A11yNodeId::new(201), A11yRole::Button, "Quit Now")
            .with_parent(Some(A11yNodeId::new(200)))
            .with_bounds(A11yBounds::new(500.0, 420.0, 140.0, 48.0)),
    )
    .expect("modal 2 child");

    assert_eq!(tree.active_modal_root(), Some(A11yNodeId::new(200)));
    assert_eq!(tree.focused(), None, "focus outside top modal must clear");
    assert!(!tree.is_node_exposed(A11yNodeId::new(11)));
    assert!(!tree.is_node_exposed(A11yNodeId::new(101)));
    assert!(tree.is_node_exposed(A11yNodeId::new(200)));
    assert!(tree.is_node_exposed(A11yNodeId::new(201)));
    assert_eq!(
        tree.exposed_nodes_preorder(),
        vec![A11yNodeId::new(200), A11yNodeId::new(201)]
    );

    // Removing the top modal subtree falls back cleanly to modal 1.
    let removed = tree.remove_subtree(A11yNodeId::new(200));
    assert_eq!(removed, vec![A11yNodeId::new(200), A11yNodeId::new(201)]);
    assert_eq!(tree.active_modal_root(), Some(A11yNodeId::new(100)));
    assert!(tree.is_node_exposed(A11yNodeId::new(101)));

    // Hiding modal 1 unmasks the underlying HUD.
    tree.upsert_node(
        A11yNode::new(A11yNodeId::new(100), A11yRole::Dialog, "Pause Menu")
            .with_parent(Some(A11yNodeId::ROOT))
            .with_flags(A11yStateFlags::MODAL.union(A11yStateFlags::HIDDEN))
            .with_modal_layer(1),
    )
    .expect("hide modal 1");
    assert_eq!(tree.active_modal_root(), None);
    assert!(tree.is_node_exposed(A11yNodeId::new(11)));
    assert!(!tree.is_node_exposed(A11yNodeId::new(101)));
}

#[test]
fn announcement_queue_preemption_dedup_priority_and_backpressure_are_deterministic() {
    let config = AnnouncementQueueConfig {
        max_capacity: 3,
        dedup_window_ticks: 8,
        assertive_preempts_polite: true,
        max_audit_entries: 32,
    };
    let mut queue = AnnouncementQueue::new(config);

    // Enqueue Polite announcements in FIFO order with different priority bias.
    assert_eq!(
        queue.enqueue(
            100,
            AnnouncementRequest::new(
                Some(A11yNodeId::new(1)),
                A11yLivePoliteness::Polite,
                "Item collected",
            ),
        ),
        AnnouncementDecision::Enqueued { seq: 1 }
    );
    assert_eq!(
        queue.enqueue(
            101,
            AnnouncementRequest::new(
                Some(A11yNodeId::new(2)),
                A11yLivePoliteness::Polite,
                "Level up",
            )
            .with_priority_bias(5),
        ),
        AnnouncementDecision::Enqueued { seq: 2 }
    );
    assert_eq!(
        queue.enqueue(
            102,
            AnnouncementRequest::new(
                Some(A11yNodeId::new(3)),
                A11yLivePoliteness::Polite,
                "Checkpoint reached",
            ),
        ),
        AnnouncementDecision::Enqueued { seq: 3 }
    );

    // Same text within 8-tick window is deduplicated.
    assert_eq!(
        queue.enqueue(
            105,
            AnnouncementRequest::new(
                Some(A11yNodeId::new(1)),
                A11yLivePoliteness::Polite,
                "Item collected",
            ),
        ),
        AnnouncementDecision::Deduplicated { last_tick: 100 }
    );

    // Higher priority bias evicts lowest-priority tail when full.
    assert_eq!(
        queue.enqueue(
            106,
            AnnouncementRequest::new(
                Some(A11yNodeId::new(4)),
                A11yLivePoliteness::Polite,
                "Boss incoming",
            )
            .with_priority_bias(10),
        ),
        AnnouncementDecision::EvictedLowerPriority {
            seq: 4,
            evicted_seq: 3,
        }
    );

    let pending_texts: Vec<&str> = queue.pending().iter().map(|e| e.text.as_str()).collect();
    assert_eq!(
        pending_texts,
        vec!["Boss incoming", "Level up", "Item collected"]
    );

    // Assertive preempts all queued Polite entries.
    assert_eq!(
        queue.enqueue(
            107,
            AnnouncementRequest::new(
                Some(A11yNodeId::new(9)),
                A11yLivePoliteness::Assertive,
                "Critical battery",
            ),
        ),
        AnnouncementDecision::PreemptedPolite {
            seq: 5,
            evicted_count: 3,
        }
    );
    let drained = queue.drain_all();
    assert_eq!(drained.len(), 1);
    assert_eq!(drained[0].text, "Critical battery");
    assert_eq!(drained[0].politeness, A11yLivePoliteness::Assertive);
    assert_eq!(queue.audit_log().len(), 6);
}

#[test]
fn accessibility_preferences_scaling_and_tree_hit_target_audit() {
    let prefs = AccessibilityPreferences::new()
        .with_text_scale(0.1)
        .with_long_press_confirm_ms(9999)
        .with_color_blind_filter(ColorBlindFilterPreset::Tritanopia)
        .with_high_contrast(true)
        .with_reduced_motion(true)
        .with_min_hit_target_px(44.0);

    assert_eq!(prefs.text_scale(), DEFAULT_TEXT_SCALE_MIN);
    assert_eq!(prefs.long_press_confirm_ms(), MAX_LONG_PRESS_CONFIRM_MS);
    assert_eq!(prefs.color_blind_filter().as_str(), "tritanopia");
    assert_eq!(prefs.effective_animation_duration_ms(400), 0);
    assert!(!prefs.is_long_press_confirmed(2999));
    assert!(prefs.is_long_press_confirmed(3000));

    let large_prefs = AccessibilityPreferences::new()
        .with_text_scale(10.0)
        .with_long_press_confirm_ms(10)
        .with_min_hit_target_px(44.0);
    assert_eq!(large_prefs.text_scale(), DEFAULT_TEXT_SCALE_MAX);
    assert_eq!(
        large_prefs.long_press_confirm_ms(),
        MIN_LONG_PRESS_CONFIRM_MS
    );
    assert_eq!(large_prefs.scale_font_size(14.0, 12.0, 32.0), 32.0);
    assert_eq!(large_prefs.scale_spacing(12.0, 30.0), 21.0);

    let mut tree = A11yTree::new();
    for node in sample_hud_nodes() {
        tree.upsert_node(node).expect("valid node");
    }
    // Add one undersized interactive button and one undersized disabled button.
    tree.upsert_node(
        A11yNode::new(A11yNodeId::new(30), A11yRole::Button, "Tiny Close")
            .with_parent(Some(A11yNodeId::new(10)))
            .with_bounds(A11yBounds::new(500.0, 10.0, 24.0, 30.0)),
    )
    .expect("tiny button");
    tree.upsert_node(
        A11yNode::new(A11yNodeId::new(31), A11yRole::Button, "Disabled Tiny")
            .with_parent(Some(A11yNodeId::new(10)))
            .with_flags(A11yStateFlags::DISABLED)
            .with_bounds(A11yBounds::new(530.0, 10.0, 20.0, 20.0)),
    )
    .expect("disabled tiny button");

    let issues = prefs.audit_tree_hit_targets(&tree);
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].node_id, A11yNodeId::new(30));
    assert_eq!(issues[0].validation.width_deficit_px, 20.0);
    assert_eq!(issues[0].validation.height_deficit_px, 14.0);
}

#[test]
fn incremental_diff_runtime_announcements_and_cross_order_hash_bit_exactness() {
    let run_scenario = |reverse_insert: bool| -> ([u8; 32], Vec<String>, Vec<A11yDiffEntry>) {
        let mut rt = AccessibilityRuntime::with_config(
            AnnouncementQueueConfig::default(),
            AccessibilityPreferences::new()
                .with_text_scale(1.25)
                .with_screen_reader_enabled(true)
                .with_color_blind_filter(ColorBlindFilterPreset::Protanopia),
        );

        let nodes = sample_hud_nodes();
        if reverse_insert {
            for node in nodes.into_iter().rev() {
                rt.tree.upsert_node(node).expect("reverse insert");
            }
        } else {
            for node in nodes {
                rt.tree.upsert_node(node).expect("forward insert");
            }
        }
        assert!(rt.tree.set_focus(Some(A11yNodeId::new(11))));
        let first_diff = rt.commit_and_announce(10);
        assert_eq!(first_diff.changes.len(), 7); // 6 Added + 1 FocusChanged

        // Drain initial announcements (focus + polite live Health bar).
        let mut spoken: Vec<String> = rt
            .announcements
            .drain_all()
            .into_iter()
            .map(|e| e.text)
            .collect();

        // Update Health bar and add an Assertive alert, remove Toggle 12, move focus to Slider 13.
        rt.tree
            .upsert_node(
                A11yNode::new(A11yNodeId::new(14), A11yRole::ProgressBar, "Health")
                    .with_parent(Some(A11yNodeId::ROOT))
                    .with_sort_order(0)
                    .with_live(A11yLivePoliteness::Polite)
                    .with_value(A11yValue::percentage(15.0))
                    .with_bounds(A11yBounds::new(20.0, 20.0, 300.0, 24.0)),
            )
            .expect("update health");
        rt.tree
            .upsert_node(
                A11yNode::new(A11yNodeId::new(90), A11yRole::Alert, "Shield Depleted")
                    .with_parent(Some(A11yNodeId::ROOT))
                    .with_live(A11yLivePoliteness::Assertive),
            )
            .expect("insert alert");
        assert!(rt.tree.remove_node(A11yNodeId::new(12)).is_some());
        assert!(rt.tree.set_focus(Some(A11yNodeId::new(13))));

        let second_diff = rt.commit_and_announce(25);
        spoken.extend(rt.announcements.drain_all().into_iter().map(|e| e.text));

        (rt.state_hash(), spoken, second_diff.changes)
    };

    let (hash_fwd, spoken_fwd, diff_fwd) = run_scenario(false);
    let (hash_rev, spoken_rev, diff_rev) = run_scenario(true);
    let (hash_repeat, spoken_repeat, diff_repeat) = run_scenario(false);

    assert_eq!(hash_fwd, hash_rev, "hash must be insertion-order invariant");
    assert_eq!(hash_fwd, hash_repeat, "hash must be replay bit-exact");
    assert_eq!(spoken_fwd, spoken_rev);
    assert_eq!(spoken_fwd, spoken_repeat);
    assert_eq!(diff_fwd, diff_rev);
    assert_eq!(diff_fwd, diff_repeat);

    // Assertive alert preempted the second tick's Polite announcements.
    assert_eq!(
        spoken_fwd.last().map(String::as_str),
        Some("Shield Depleted")
    );
    assert_eq!(
        diff_fwd,
        vec![
            A11yDiffEntry {
                node_id: Some(A11yNodeId::new(90)),
                kind: A11yDiffKind::Added,
            },
            A11yDiffEntry {
                node_id: Some(A11yNodeId::new(14)),
                kind: A11yDiffKind::Updated,
            },
            A11yDiffEntry {
                node_id: Some(A11yNodeId::new(12)),
                kind: A11yDiffKind::Removed,
            },
            A11yDiffEntry {
                node_id: Some(A11yNodeId::new(13)),
                kind: A11yDiffKind::FocusChanged {
                    previous: Some(A11yNodeId::new(11)),
                    current: Some(A11yNodeId::new(13)),
                },
            },
        ]
    );
}

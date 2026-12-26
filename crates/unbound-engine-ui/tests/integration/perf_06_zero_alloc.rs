use unbound_engine_core::{Vec2, Vec3};
use unbound_engine_ui::{
    ActivePromptGlyphState, CanvasScaler, FloatingAnchorItem, FloatingAnchorLayoutConfig,
    FloatingHudPool, FloatingHudSpawnDesc, FloatingPlacement, FloatingTextBackpressurePolicy,
    FloatingTextKind, FloatingTextQueue, FloatingTextQueueConfig, FloatingTextSpawnRequest,
    HudAnimClockKind, HudTimeDelta, MinimapConfig, MinimapMarkerInput, MinimapObserver,
    MinimapProjector, PromptGlyphSlot, PromptGlyphSpec, REFERENCE_RESOLUTION, SafeAreaInsets,
    ScalePolicy, ToastPriority, ToastQueue, ToastRequest, UiInputSourceKind, UiRuntime,
    WorldAnchor3D, floating_anchor_layout_hash, map_anchors_to_safe_area, minimap_projection_hash,
    project_world_anchors_batch, project_world_anchors_batch_visible,
    project_world_anchors_with_edge_indicator_batch, resolve_floating_anchors_batch,
    resolve_floating_anchors_batch_with_scratch,
};

use super::{measure_thread_allocations, test_view_proj};

#[test]
fn floating_text_queue_adjacent_merge_determinism_and_steady_state_zero_alloc() {
    let run_scenario = || {
        let mut queue = FloatingTextQueue::new(FloatingTextQueueConfig {
            capacity: 32,
            backpressure: FloatingTextBackpressurePolicy::DropLowestPriority,
            merge_same_frame: true,
            merge_radius: 24.0,
            ..FloatingTextQueueConfig::default()
        });

        queue.enqueue(
            FloatingTextSpawnRequest::numeric(
                10,
                FloatingTextKind::Damage,
                25,
                Vec2::new(400.0, 300.0),
            )
            .with_priority(2),
        );
        queue.enqueue(
            FloatingTextSpawnRequest::numeric(
                10,
                FloatingTextKind::Damage,
                40,
                Vec2::new(404.0, 302.0),
            )
            .with_priority(10),
        );
        queue.enqueue(
            FloatingTextSpawnRequest::numeric(
                10,
                FloatingTextKind::Damage,
                15,
                Vec2::new(402.0, 301.0),
            )
            .with_priority(10)
            .with_allow_merge(false),
        );
        queue.enqueue(
            FloatingTextSpawnRequest::numeric(
                10,
                FloatingTextKind::Damage,
                30,
                Vec2::new(402.0, 301.0),
            )
            .with_priority(1)
            .with_clock(HudAnimClockKind::Unscaled),
        );
        queue.enqueue(
            FloatingTextSpawnRequest::numeric(
                20,
                FloatingTextKind::Critical,
                99,
                Vec2::new(400.0, 300.0),
            )
            .with_priority(15),
        );
        queue.enqueue(
            FloatingTextSpawnRequest::numeric(
                10,
                FloatingTextKind::Heal,
                50,
                Vec2::new(500.0, 300.0),
            )
            .with_priority(5),
        );

        let report = queue.flush_frame();
        assert_eq!(report.merged_count, 1);
        assert_eq!(report.spawned_count, 5);
        assert_eq!(report.active_count, 5);

        let _ = queue.step(HudTimeDelta::new(0.1, 0.1));
        (
            queue.blake3_hash(),
            queue.active_instances().cloned().collect::<Vec<_>>(),
        )
    };

    let (hash_a, items_a) = run_scenario();
    let (hash_b, items_b) = run_scenario();
    assert_eq!(hash_a, hash_b);
    assert_eq!(items_a, items_b);

    let merged_damage = items_a
        .iter()
        .find(|item| {
            item.source_key == 10 && item.kind == FloatingTextKind::Damage && item.merge_count == 2
        })
        .expect("merged damage instance must exist");
    assert_eq!(merged_damage.amount, 65);
    assert_eq!(merged_damage.priority, 10);

    let mut steady = FloatingTextQueue::new(FloatingTextQueueConfig {
        capacity: 16,
        backpressure: FloatingTextBackpressurePolicy::DropNewest,
        merge_same_frame: true,
        ..FloatingTextQueueConfig::default()
    });

    for i in 0..16u64 {
        steady.enqueue(
            FloatingTextSpawnRequest::numeric(
                i + 1,
                FloatingTextKind::Damage,
                10 + i as i64,
                Vec2::new(100.0 + i as f32 * 30.0, 200.0),
            )
            .with_lifetime(0.05),
        );
    }
    let _ = steady.flush_frame();
    let _ = steady.step(HudTimeDelta::new(0.1, 0.1));
    assert_eq!(steady.active_count(), 0);

    for i in 0..8u64 {
        steady.enqueue(
            FloatingTextSpawnRequest::numeric(
                i + 100,
                FloatingTextKind::Damage,
                20,
                Vec2::new(200.0 + i as f32 * 30.0, 300.0),
            )
            .with_lifetime(0.5),
        );
    }
    let _ = steady.flush_frame();
    assert_eq!(steady.active_count(), 8);

    let step_allocs = measure_thread_allocations(|| {
        for _ in 0..40 {
            let _ = steady.step(HudTimeDelta::new(1.0 / 60.0, 1.0 / 60.0));
        }
    });
    assert_eq!(
        step_allocs, 0,
        "FloatingTextQueue::step must perform 0 heap allocations in steady state"
    );
    assert_eq!(steady.active_count(), 0);

    let mut drop_queue = FloatingTextQueue::new(FloatingTextQueueConfig {
        capacity: 0,
        backpressure: FloatingTextBackpressurePolicy::DropNewest,
        merge_same_frame: true,
        ..FloatingTextQueueConfig::default()
    });
    for i in 0..8u64 {
        drop_queue.enqueue(FloatingTextSpawnRequest::numeric(
            i % 3,
            FloatingTextKind::Damage,
            10,
            Vec2::new(100.0, 100.0),
        ));
    }
    let _ = drop_queue.flush_frame();

    let flush_allocs = measure_thread_allocations(|| {
        for _ in 0..20 {
            for i in 0..8u64 {
                drop_queue.enqueue(FloatingTextSpawnRequest::numeric(
                    i % 3,
                    FloatingTextKind::Damage,
                    10,
                    Vec2::new(100.0, 100.0),
                ));
            }
            let report = drop_queue.flush_frame();
            assert_eq!(report.merged_count, 5);
            assert_eq!(report.dropped_count, 3);
        }
    });
    assert_eq!(
        flush_allocs, 0,
        "FloatingTextQueue::flush_frame scratch & adjacent scan must perform 0 heap allocations"
    );
}

#[test]
fn anchor_layout_with_scratch_matches_baseline_and_zero_allocs_in_steady_state() {
    let scaler = CanvasScaler::new(
        REFERENCE_RESOLUTION,
        ScalePolicy::Expand,
        SafeAreaInsets::new(48.0, 24.0, 48.0, 24.0),
    );
    let metrics = scaler.resolve(REFERENCE_RESOLUTION);
    let config = FloatingAnchorLayoutConfig::default();

    let mut items = Vec::with_capacity(24);
    for i in (0..24u64).rev() {
        items.push(
            FloatingAnchorItem::new(
                100 + i,
                Vec2::new(960.0 + (i % 4) as f32 * 8.0, 540.0 + (i / 4) as f32 * 6.0),
                Vec2::new(120.0, 32.0),
                FloatingPlacement::Bottom,
            )
            .with_priority((i % 5) as i32)
            .with_gap(6.0),
        );
    }

    let mut baseline = Vec::new();
    resolve_floating_anchors_batch(&items, &metrics, config, &mut baseline);

    let mut scratch = Vec::new();
    let mut with_scratch = Vec::new();
    resolve_floating_anchors_batch_with_scratch(
        &items,
        &metrics,
        config,
        &mut scratch,
        &mut with_scratch,
    );

    assert_eq!(baseline, with_scratch);
    assert_eq!(
        floating_anchor_layout_hash(&baseline),
        floating_anchor_layout_hash(&with_scratch)
    );

    let allocs = measure_thread_allocations(|| {
        for _ in 0..50 {
            resolve_floating_anchors_batch_with_scratch(
                &items,
                &metrics,
                config,
                &mut scratch,
                &mut with_scratch,
            );
        }
    });
    assert_eq!(
        allocs, 0,
        "resolve_floating_anchors_batch_with_scratch must perform 0 heap allocations"
    );

    let mut ui = UiRuntime::new();
    let _ = ui.set_viewport(REFERENCE_RESOLUTION);
    ui.resolve_floating_anchors_with_scratch(&items, config, &mut scratch, &mut with_scratch);
    let runtime_allocs = measure_thread_allocations(|| {
        for _ in 0..25 {
            ui.resolve_floating_anchors_with_scratch(
                &items,
                config,
                &mut scratch,
                &mut with_scratch,
            );
        }
    });
    assert_eq!(
        runtime_allocs, 0,
        "UiRuntime::resolve_floating_anchors_with_scratch must perform 0 heap allocations"
    );
}

#[test]
fn projection_minimap_and_hud_sorted_batches_zero_alloc_in_steady_state() {
    let view_proj = test_view_proj(
        Vec3::new(0.0, 2.0, 10.0),
        Vec3::ZERO,
        Vec3::Y,
        std::f32::consts::FRAC_PI_2,
        16.0 / 9.0,
    );
    let safe = SafeAreaInsets::new(48.0, 24.0, 48.0, 24.0);
    let scaler = CanvasScaler::new(REFERENCE_RESOLUTION, ScalePolicy::Expand, safe);
    let metrics = scaler.resolve(REFERENCE_RESOLUTION);
    let pad = Vec2::new(24.0, 24.0);

    let mut anchors = Vec::with_capacity(64);
    for i in (0..64u64).rev() {
        let z = if i % 7 == 0 { 20.0 } else { 0.0 };
        anchors.push(WorldAnchor3D::at_world_pos(
            i + 1,
            Vec3::new((i as f32 - 32.0) * 0.5, 1.0, z),
            Vec3::ZERO,
        ));
    }

    let mut all_out = Vec::new();
    let mut visible_out = Vec::new();
    let mut edge_out = Vec::new();
    let mut safe_out = Vec::new();

    project_world_anchors_batch(&anchors, view_proj, &metrics, &mut all_out);
    project_world_anchors_batch_visible(&anchors, view_proj, &metrics, &mut visible_out);
    project_world_anchors_with_edge_indicator_batch(
        &anchors,
        view_proj,
        &metrics,
        pad,
        &mut edge_out,
    );
    map_anchors_to_safe_area(&visible_out, &metrics, pad, &mut safe_out);

    let mut ui = UiRuntime::new();
    ui.scaler = scaler;
    let _ = ui.set_viewport(REFERENCE_RESOLUTION);
    let mut runtime_safe_out = Vec::new();
    ui.project_world_anchors_safe(&anchors, view_proj, pad, &mut runtime_safe_out);

    let proj_allocs = measure_thread_allocations(|| {
        for _ in 0..40 {
            project_world_anchors_batch(&anchors, view_proj, &metrics, &mut all_out);
            project_world_anchors_batch_visible(&anchors, view_proj, &metrics, &mut visible_out);
            project_world_anchors_with_edge_indicator_batch(
                &anchors,
                view_proj,
                &metrics,
                pad,
                &mut edge_out,
            );
            map_anchors_to_safe_area(&visible_out, &metrics, pad, &mut safe_out);
            ui.project_world_anchors_safe(&anchors, view_proj, pad, &mut runtime_safe_out);
        }
    });
    assert_eq!(
        proj_allocs, 0,
        "projection batch functions must perform 0 heap allocations in steady state"
    );
    assert!(all_out.windows(2).all(|w| w[0].id < w[1].id));
    assert!(visible_out.windows(2).all(|w| w[0].id < w[1].id));
    assert!(
        edge_out
            .windows(2)
            .all(|w| w[0].projected.id < w[1].projected.id)
    );
    assert!(
        runtime_safe_out
            .windows(2)
            .all(|w| w[0].projected.id < w[1].projected.id)
    );

    let projector = MinimapProjector::new(MinimapConfig::default());
    let observer = MinimapObserver::new(Vec2::new(10.0, -5.0), 0.35);
    let mut markers = Vec::with_capacity(64);
    for i in (0..64u64).rev() {
        markers.push(MinimapMarkerInput::new(
            i + 1,
            Vec2::new((i as f32) * 3.5 - 80.0, (i as f32) * 2.1 - 60.0),
        ));
    }
    let mut minimap_out = Vec::new();
    let expected_hash = projector.project_batch_with_hash(observer, &markers, &mut minimap_out);

    let minimap_allocs = measure_thread_allocations(|| {
        for _ in 0..40 {
            let hash = projector.project_batch_with_hash(observer, &markers, &mut minimap_out);
            assert_eq!(hash, expected_hash);
        }
    });
    assert_eq!(
        minimap_allocs, 0,
        "MinimapProjector::project_batch_with_hash must perform 0 heap allocations in steady state"
    );
    assert_eq!(minimap_projection_hash(&minimap_out), expected_hash);
    assert!(minimap_out.windows(2).all(|w| w[0].id < w[1].id));

    let mut pool = FloatingHudPool::with_capacity(32);
    for i in 0..32u32 {
        let _ = pool.spawn(FloatingHudSpawnDesc {
            tag: i,
            value: i as f32,
            label: "DMG",
            origin: Vec2::new(100.0 + i as f32, 200.0),
            velocity: Vec2::new(0.0, -20.0),
            lifetime_secs: 1.0,
            clock: HudAnimClockKind::Scaled,
        });
    }
    let mut hud_sorted = Vec::new();
    pool.active_items_sorted_by_id(&mut hud_sorted);
    let hud_allocs = measure_thread_allocations(|| {
        for _ in 0..40 {
            pool.active_items_sorted_by_id(&mut hud_sorted);
        }
    });
    assert_eq!(
        hud_allocs, 0,
        "FloatingHudPool::active_items_sorted_by_id must perform 0 heap allocations in steady state"
    );
    assert!(hud_sorted.windows(2).all(|w| w[0].id < w[1].id));
}

#[test]
fn prompt_glyph_revision_cache_zero_alloc_invalidation_and_pie_safety() {
    let mut state = ActivePromptGlyphState::new();
    state.upsert_slot(PromptGlyphSlot::new("b_cancel", "ui.cancel").with_order(2));
    state.upsert_slot(PromptGlyphSlot::new("a_confirm", "ui.confirm").with_order(1));
    state.upsert_slot(
        PromptGlyphSlot::new("hidden", "ui.pause")
            .with_order(0)
            .with_visible(false),
    );

    assert!(state.cached_visible_slots().is_none());
    let uncached_clone = state.clone();
    let expected = state.resolve_visible_slots();
    let cached_first = state.resolve_visible_slots_cached().to_vec();
    assert_eq!(cached_first, expected);
    assert_eq!(state, uncached_clone);
    assert_eq!(state.state_hash(), uncached_clone.state_hash());
    assert_eq!(
        state.cached_visible_slots().map(<[_]>::len),
        Some(expected.len())
    );

    let read_allocs = measure_thread_allocations(|| {
        for _ in 0..100 {
            let slots = state.resolve_visible_slots_cached();
            assert_eq!(slots.len(), 2);
            assert_eq!(slots[0].0, "a_confirm");
            assert_eq!(slots[1].0, "b_cancel");
            let readonly = state
                .cached_visible_slots()
                .expect("cache must remain warm");
            assert_eq!(readonly.len(), 2);
        }
    });
    assert_eq!(
        read_allocs, 0,
        "resolve_visible_slots_cached must perform 0 heap allocations when revision is unchanged"
    );

    assert!(state.set_active_source(UiInputSourceKind::Xbox));
    assert!(state.cached_visible_slots().is_none());
    let xbox_slots = state.resolve_visible_slots_cached().to_vec();
    assert_eq!(xbox_slots, state.resolve_visible_slots());
    assert_eq!(xbox_slots[0].1.resolved_source, UiInputSourceKind::Xbox);

    state.register_glyph(
        "ui.confirm",
        UiInputSourceKind::Xbox,
        PromptGlyphSpec::new("glyph.xbox.custom_a", "A+", "Custom Xbox A"),
    );
    assert!(state.cached_visible_slots().is_none());
    assert_eq!(
        state.resolve_visible_slots_cached()[0].1.icon_id,
        "glyph.xbox.custom_a"
    );

    state
        .style_table_mut()
        .set_fallback_icon_id("glyph.custom.fallback");
    assert!(state.cached_visible_slots().is_none());
    let _ = state.resolve_visible_slots_cached();
    assert!(state.cached_visible_slots().is_some());

    let snapshot = state.capture_pie_snapshot();
    state.reset_pie_state();
    assert!(state.cached_visible_slots().is_none());
    assert!(state.resolve_visible_slots_cached().is_empty());

    state.restore_pie_snapshot(&snapshot);
    assert!(state.cached_visible_slots().is_none());
    let expected_restored = state.resolve_visible_slots();
    assert_eq!(
        state.resolve_visible_slots_cached(),
        expected_restored.as_slice()
    );

    let _ = state.remove_slot("b_cancel");
    assert!(state.cached_visible_slots().is_none());
    assert_eq!(state.resolve_visible_slots_cached().len(), 1);

    state.clear_slots();
    assert!(state.cached_visible_slots().is_none());
    assert!(state.resolve_visible_slots_cached().is_empty());
}

#[test]
fn toast_queue_unstable_sort_preserves_deterministic_priority_and_id_order() {
    let mut queue = ToastQueue::new(8, 20);
    for i in 0..8u64 {
        let priority = match i % 3 {
            0 => ToastPriority::Low,
            1 => ToastPriority::Normal,
            _ => ToastPriority::Critical,
        };
        let _ = queue.push(ToastRequest::new(format!("T{i}"), "msg").with_priority(priority));
    }

    let entries = queue.entries();
    assert_eq!(entries.len(), 8);
    assert!(entries.windows(2).all(|w| {
        (std::cmp::Reverse(w[0].priority), w[0].created_tick, w[0].id)
            < (std::cmp::Reverse(w[1].priority), w[1].created_tick, w[1].id)
    }));
}

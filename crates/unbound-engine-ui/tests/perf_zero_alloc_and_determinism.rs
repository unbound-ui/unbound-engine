use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use unbound_app::{FocusCause, FocusId, NavAction, PointerButton, ScopeId};
use unbound_engine_core::{Blake3Hasher, DeterministicHasher, Mat4, Vec2, Vec3};
use unbound_engine_ui::{
    ActivePromptGlyphState, CanvasScaler, FloatingAnchorItem, FloatingAnchorLayoutConfig,
    FloatingHudPool, FloatingHudSpawnDesc, FloatingPlacement, HudAnimClockKind, HudFastPath,
    HudTimeDelta, InputRouteTarget, MinimapConfig, MinimapMarkerInput, MinimapObserver,
    MinimapProjector, PromptGlyphSlot, REFERENCE_RESOLUTION, SafeAreaInsets, ScalePolicy,
    ScreenDescriptor, ScreenId, Spatial2DNavigator, SpatialFocusNeighbors, SpatialFocusNode,
    SwallowKey, ToastPriority, ToastQueue, ToastRequest, UiAbstractAction, UiActionFrame,
    UiInputArbiter, UiInputSourceKind, UiNavBridge, UiRuntime, UiScreenStack,
    VirtualListConfig, VirtualListModel, VirtualListNavDirection, WorldAnchor3D,
    floating_anchor_layout_hash, map_anchors_to_safe_area, minimap_projection_hash,
    project_world_anchors_batch, project_world_anchors_with_edge_indicator_batch,
    resolve_floating_anchors_batch, resolve_floating_anchors_batch_with_scratch,
};
use unbound_ui::gpu::NineSliceInsets;
use unbound_ui::math::Rect;
use unbound_widgets::ViewportOverlayRegion;

struct CountingAllocator;

thread_local! {
    static COUNTING_ENABLED: Cell<bool> = const { Cell::new(false) };
    static ALLOC_COUNT: Cell<usize> = const { Cell::new(0) };
    static ALLOC_BYTES: Cell<usize> = const { Cell::new(0) };
}

#[global_allocator]
static GLOBAL_ALLOC: CountingAllocator = CountingAllocator;

unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        COUNTING_ENABLED.with(|enabled| {
            if enabled.get() {
                ALLOC_COUNT.with(|count| count.set(count.get() + 1));
                ALLOC_BYTES.with(|bytes| bytes.set(bytes.get() + layout.size()));
            }
        });
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        COUNTING_ENABLED.with(|enabled| {
            if enabled.get() {
                ALLOC_COUNT.with(|count| count.set(count.get() + 1));
                ALLOC_BYTES.with(|bytes| bytes.set(bytes.get() + layout.size()));
            }
        });
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        COUNTING_ENABLED.with(|enabled| {
            if enabled.get() {
                ALLOC_COUNT.with(|count| count.set(count.get() + 1));
                ALLOC_BYTES.with(|bytes| bytes.set(bytes.get() + new_size));
            }
        });
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

fn measure_thread_allocs<R>(f: impl FnOnce() -> R) -> (R, usize, usize) {
    ALLOC_COUNT.with(|count| count.set(0));
    ALLOC_BYTES.with(|bytes| bytes.set(0));
    COUNTING_ENABLED.with(|enabled| enabled.set(true));
    let result = f();
    COUNTING_ENABLED.with(|enabled| enabled.set(false));
    let allocs = ALLOC_COUNT.with(Cell::get);
    let bytes = ALLOC_BYTES.with(Cell::get);
    (result, allocs, bytes)
}

fn make_view_proj(eye: Vec3, target: Vec3, aspect: f32) -> Mat4 {
    let view = Mat4::look_at_rh(eye, target, Vec3::Y);
    let proj = Mat4::perspective_rh(std::f32::consts::FRAC_PI_2, aspect, 0.1, 200.0);
    proj * view
}

fn build_complex_focus_nodes() -> Vec<SpatialFocusNode> {
    let mut nodes = Vec::with_capacity(32);
    for row in 0..4u64 {
        for col in 0..6u64 {
            let id = FocusId::new(100 + row * 10 + col);
            let x = 80.0 + col as f32 * 140.0;
            let y = 90.0 + row as f32 * 96.0;
            let mut node = SpatialFocusNode::new(id, [x, y, 120.0, 64.0]);
            if row == 1 && col == 2 {
                node = node.with_enabled(false);
            }
            if row == 1 && col == 3 {
                node = node.with_visible(false);
            }
            if row == 1 && col == 1 {
                node = node.with_neighbors(SpatialFocusNeighbors {
                    right: Some(FocusId::new(100 + 10 + 2)),
                    ..Default::default()
                });
            }
            if row == 1 && col == 2 {
                node = node.with_neighbors(SpatialFocusNeighbors {
                    right: Some(FocusId::new(100 + 10 + 3)),
                    ..Default::default()
                });
            }
            if row == 1 && col == 3 {
                node = node.with_neighbors(SpatialFocusNeighbors {
                    right: Some(FocusId::new(100 + 10 + 4)),
                    ..Default::default()
                });
            }
            nodes.push(node);
        }
    }

    let loop_a = FocusId::new(501);
    let loop_b = FocusId::new(502);
    nodes.push(
        SpatialFocusNode::new(loop_a, [980.0, 200.0, 80.0, 40.0])
            .with_enabled(false)
            .with_neighbors(SpatialFocusNeighbors {
                down: Some(loop_b),
                ..Default::default()
            }),
    );
    nodes.push(
        SpatialFocusNode::new(loop_b, [980.0, 260.0, 80.0, 40.0])
            .with_enabled(false)
            .with_neighbors(SpatialFocusNeighbors {
                down: Some(loop_a),
                ..Default::default()
            }),
    );

    let bg_a = FocusId::new(10);
    let bg_b = FocusId::new(11);
    nodes.push(SpatialFocusNode::new(bg_a, [120.0, 120.0, 100.0, 48.0]));
    nodes.push(SpatialFocusNode::new(bg_b, [260.0, 120.0, 100.0, 48.0]));
    nodes
}

#[test]
fn steady_state_layout_hit_test_navigation_and_draw_list_zero_alloc() {
    let scaler = CanvasScaler::new(
        REFERENCE_RESOLUTION,
        ScalePolicy::Expand,
        SafeAreaInsets::new(48.0, 24.0, 48.0, 24.0),
    );
    let metrics = scaler.resolve(REFERENCE_RESOLUTION);
    let layout_cfg = FloatingAnchorLayoutConfig::default();

    let small_items: Vec<FloatingAnchorItem> = (0..24u64)
        .rev()
        .map(|i| {
            FloatingAnchorItem::new(
                1000 + i,
                Vec2::new(600.0 + (i % 6) as f32 * 24.0, 320.0 + (i / 6) as f32 * 18.0),
                Vec2::new(110.0, 32.0),
                FloatingPlacement::Top,
            )
            .with_priority((i % 4) as i32)
            .with_gap(6.0)
        })
        .collect();
    let large_items: Vec<FloatingAnchorItem> = (0..48u64)
        .rev()
        .map(|i| {
            FloatingAnchorItem::new(
                2000 + i,
                Vec2::new(400.0 + (i % 8) as f32 * 30.0, 220.0 + (i / 8) as f32 * 22.0),
                Vec2::new(96.0, 28.0),
                FloatingPlacement::Bottom,
            )
            .with_priority((i % 5) as i32)
            .with_gap(4.0)
        })
        .collect();

    let mut small_out = Vec::with_capacity(small_items.len());
    let mut large_scratch = Vec::with_capacity(large_items.len());
    let mut large_out = Vec::with_capacity(large_items.len());

    resolve_floating_anchors_batch(&small_items, &metrics, layout_cfg, &mut small_out);
    resolve_floating_anchors_batch_with_scratch(
        &large_items,
        &metrics,
        layout_cfg,
        &mut large_scratch,
        &mut large_out,
    );

    let view_proj = make_view_proj(Vec3::new(0.0, 4.0, 12.0), Vec3::ZERO, 16.0 / 9.0);
    let anchors: Vec<WorldAnchor3D> = (0..48u64)
        .rev()
        .map(|i| {
            WorldAnchor3D::at_world_pos(
                i + 1,
                Vec3::new((i as f32 - 24.0) * 0.4, 1.0, (i % 5) as f32 - 2.0),
                Vec3::ZERO,
            )
        })
        .collect();
    let mut projected_out = Vec::with_capacity(anchors.len());
    let mut edge_out = Vec::with_capacity(anchors.len());
    let mut safe_out = Vec::with_capacity(anchors.len());
    project_world_anchors_batch(&anchors, view_proj, &metrics, &mut projected_out);
    project_world_anchors_with_edge_indicator_batch(
        &anchors,
        view_proj,
        &metrics,
        Vec2::new(16.0, 16.0),
        &mut edge_out,
    );
    map_anchors_to_safe_area(&projected_out, &metrics, Vec2::new(16.0, 16.0), &mut safe_out);

    let nodes = build_complex_focus_nodes();
    let active_targets: Vec<FocusId> = nodes
        .iter()
        .filter(|n| n.id.raw() >= 100)
        .map(|n| n.id)
        .collect();
    let subset_targets: Vec<FocusId> = active_targets.iter().copied().take(18).collect();

    let mut stack = UiScreenStack::new();
    let base_screen = ScreenId::new(1);
    let modal_screen = ScreenId::new(2);
    stack.push(ScreenDescriptor::screen(
        base_screen,
        ScopeId::from_raw(1),
        false,
        Some(FocusId::new(10)),
        vec![FocusId::new(10), FocusId::new(11)],
    ));
    stack.push(ScreenDescriptor::modal(
        modal_screen,
        ScopeId::from_raw(2),
        true,
        Some(FocusId::new(100)),
        active_targets.clone(),
    ));

    let mut nav_bridge = UiNavBridge::new().with_wrap_around(true);
    let mut nav_events = Vec::with_capacity(16);
    let action_frame = UiActionFrame {
        source: UiInputSourceKind::Gamepad,
        triggered_actions: vec![
            UiAbstractAction::Right,
            UiAbstractAction::Down,
            UiAbstractAction::TabNext,
        ],
        nav_stick: Vec2::new(0.85, 0.15),
        scroll_stick: Vec2::new(0.0, 0.6),
    };
    let neutral_frame = UiActionFrame {
        source: UiInputSourceKind::Gamepad,
        triggered_actions: Vec::new(),
        nav_stick: Vec2::ZERO,
        scroll_stick: Vec2::ZERO,
    };

    let mut arbiter = UiInputArbiter::new();
    let overlays = [
        ViewportOverlayRegion::ignore(1, Rect::new(0.0, 0.0, 1920.0, 1080.0), 100),
        ViewportOverlayRegion::new(10, Rect::new(100.0, 100.0, 300.0, 180.0), 10),
        ViewportOverlayRegion::new(20, Rect::new(150.0, 140.0, 240.0, 160.0), 25),
        ViewportOverlayRegion::new(30, Rect::new(800.0, 400.0, 320.0, 200.0), 30),
    ];

    // Warm up arbiter swallow buffer capacity before entering zero-alloc guard.
    for key in [
        SwallowKey::Pointer(0),
        SwallowKey::Key(1),
        SwallowKey::GamepadButton(4),
        SwallowKey::LogicalAction(9),
    ] {
        arbiter.swallow_until_released(key);
    }
    arbiter.clear_swallowed();

    let mut hud = HudFastPath::with_floating_capacity(16);
    hud.upsert_bar(1, 0.75, [200.0, 24.0], NineSliceInsets::all(4.0));
    for i in 0..16 {
        let _ = hud.spawn_floating_text_str(
            "CRIT -99999999",
            Vec2::new(100.0 + i as f32 * 10.0, 200.0),
            Vec2::new(0.0, -40.0),
            0.4,
            HudAnimClockKind::Scaled,
        );
    }
    hud.clear_floating_texts();

    let mut hud_pool = FloatingHudPool::with_capacity(16);
    for i in 0..16u32 {
        let _ = hud_pool.spawn(FloatingHudSpawnDesc {
            tag: i,
            value: i as f32 * 5.0,
            label: "DMG",
            origin: Vec2::new(120.0 + i as f32 * 12.0, 240.0),
            velocity: Vec2::new(0.0, -30.0),
            lifetime_secs: 2.0,
            clock: HudAnimClockKind::Scaled,
        });
    }
    let mut sorted_hud_items = Vec::with_capacity(16);
    hud_pool.active_items_sorted_by_id(&mut sorted_hud_items);

    let mut toasts = ToastQueue::new(8, 5);
    for i in 0..4 {
        let _ = toasts.push(
            ToastRequest::new(format!("Alert {i}"), "steady")
                .with_priority(ToastPriority::Normal)
                .with_ttl_ticks(200),
        );
    }
    let mut expired_toasts = Vec::with_capacity(8);
    toasts.advance_by_into(1, &mut expired_toasts);

    let mut prompt_glyphs = ActivePromptGlyphState::new();
    prompt_glyphs.upsert_slot(PromptGlyphSlot::new("confirm", "ui.confirm").with_order(1));
    prompt_glyphs.upsert_slot(PromptGlyphSlot::new("cancel", "ui.cancel").with_order(2));
    let _ = prompt_glyphs.resolve_visible_slots_cached();

    let mut vlist = VirtualListModel::with_config(
        10_000,
        VirtualListConfig {
            item_extent: 36.0,
            viewport_extent: 360.0,
            overscan_items: 3,
            wrap_around: true,
        },
    );

    let minimap = MinimapProjector::new(MinimapConfig::default());
    let observer = MinimapObserver::new(Vec2::new(12.0, -8.0), 0.25);
    let minimap_markers: Vec<MinimapMarkerInput> = (0..32u64)
        .rev()
        .map(|i| {
            MinimapMarkerInput::new(
                i + 1,
                Vec2::new(i as f32 * 4.0 - 50.0, i as f32 * 3.0 - 40.0),
            )
        })
        .collect();
    let mut minimap_out = Vec::with_capacity(minimap_markers.len());
    let _ = minimap.project_batch_with_hash(observer, &minimap_markers, &mut minimap_out);

    let navigator = Spatial2DNavigator::default();

    let (_, allocs, bytes) = measure_thread_allocs(|| {
        for frame_idx in 0..60u64 {
            // 1. Layout pass: stack scratch + external scratch + projection + virtual list
            resolve_floating_anchors_batch(&small_items, &metrics, layout_cfg, &mut small_out);
            resolve_floating_anchors_batch_with_scratch(
                &large_items,
                &metrics,
                layout_cfg,
                &mut large_scratch,
                &mut large_out,
            );
            project_world_anchors_batch(&anchors, view_proj, &metrics, &mut projected_out);
            project_world_anchors_with_edge_indicator_batch(
                &anchors,
                view_proj,
                &metrics,
                Vec2::new(16.0, 16.0),
                &mut edge_out,
            );
            map_anchors_to_safe_area(
                &projected_out,
                &metrics,
                Vec2::new(16.0, 16.0),
                &mut safe_out,
            );
            let _ = minimap.project_batch_with_hash(observer, &minimap_markers, &mut minimap_out);
            let _ = vlist.move_focus(if frame_idx % 2 == 0 {
                VirtualListNavDirection::Down
            } else {
                VirtualListNavDirection::PageDown
            });
            let _ = vlist.visible_range();

            // 2. Focus navigation + event dispatch + slice focusable updates
            let slice_ref = if frame_idx % 2 == 0 {
                active_targets.as_slice()
            } else {
                subset_targets.as_slice()
            };
            assert!(stack.update_screen_focusables_slice(
                modal_screen,
                slice_ref,
                Some(FocusId::new(100))
            ));

            let frame_ref = if frame_idx % 2 == 0 {
                &action_frame
            } else {
                &neutral_frame
            };
            nav_bridge.translate_frame_into(frame_ref, &mut stack, &mut nav_events);
            for &ev in &nav_events {
                let _ = nav_bridge.apply_semantic_event(ev, &nodes, &mut stack);
            }
            let _ = nav_bridge.apply_nav_action(NavAction::Right, &nodes, &mut stack);
            let _ = navigator.find_next_by_vector(&nodes[7], Vec2::new(1.0, 0.0), &nodes);
            let _ = navigator.find_next_by_vector(&nodes[24], Vec2::new(0.0, 1.0), &nodes);

            // 3. Hit-test + swallow/release input arbitration
            let hit = arbiter.route_pointer_and_sync(
                Vec2::new(200.0, 160.0),
                Some(PointerButton::Left),
                true,
                &mut stack,
                &overlays,
            );
            assert_eq!(hit, InputRouteTarget::Ui { node_id: Some(20) });
            arbiter.swallow_until_released(SwallowKey::Pointer(0));
            arbiter.swallow_until_released(SwallowKey::Key(1));
            assert_eq!(
                arbiter.route_pointer(
                    Vec2::new(200.0, 160.0),
                    Some(PointerButton::Left),
                    false,
                    &stack,
                    &overlays
                ),
                InputRouteTarget::Swallowed
            );
            assert_eq!(
                arbiter.route_digital_and_sync(SwallowKey::Key(1), false, false, &mut stack),
                InputRouteTarget::Swallowed
            );

            // 4. Draw list / HUD / Toast / Prompt glyph steady-state updates
            let _ = hud.spawn_floating_text_str(
                "-128",
                Vec2::new(320.0, 180.0),
                Vec2::new(0.0, -32.0),
                0.25,
                HudAnimClockKind::Scaled,
            );
            let _ = hud.step(HudTimeDelta::new(1.0 / 60.0, 1.0 / 60.0));
            hud_pool.active_items_sorted_by_id(&mut sorted_hud_items);
            toasts.advance_by_into(1, &mut expired_toasts);
            let glyphs = prompt_glyphs.resolve_visible_slots_cached();
            assert_eq!(glyphs.len(), 2);
        }
    });

    assert_eq!(
        allocs, 0,
        "steady-state UI layout, hit-test, navigation, and draw-list loop must perform 0 heap allocations (allocated {bytes} bytes across {allocs} calls)"
    );
    assert_eq!(bytes, 0);
}

fn run_complex_determinism_simulation(reverse_unordered_inputs: bool) -> ([u8; 32], u64, u64) {
    let mut ui = UiRuntime::new();
    let mut nodes = build_complex_focus_nodes();
    let active_targets: Vec<FocusId> = nodes
        .iter()
        .filter(|n| n.id.raw() >= 100)
        .map(|n| n.id)
        .collect();
    if reverse_unordered_inputs {
        nodes.reverse();
    }

    let base_screen = ScreenId::new(1);
    let inventory_screen = ScreenId::new(2);
    let popup_screen = ScreenId::new(3);
    let modal_screen = ScreenId::new(4);

    ui.stack.push(ScreenDescriptor::screen(
        base_screen,
        ScopeId::from_raw(1),
        false,
        Some(FocusId::new(10)),
        vec![FocusId::new(10), FocusId::new(11)],
    ));
    ui.stack.push(ScreenDescriptor::screen(
        inventory_screen,
        ScopeId::from_raw(2),
        true,
        Some(FocusId::new(100)),
        active_targets.clone(),
    ));
    ui.stack.push(ScreenDescriptor::popup(
        popup_screen,
        ScopeId::from_raw(3),
        Some(FocusId::new(110)),
        vec![FocusId::new(110), FocusId::new(111), FocusId::new(112)],
    ));
    ui.nav_bridge.set_wrap_around(true);

    ui.hud
        .upsert_bar(1, 0.85, [240.0, 28.0], NineSliceInsets::all(4.0));
    ui.hud
        .upsert_bar(2, 0.40, [180.0, 20.0], NineSliceInsets::all(2.0));
    ui.prompt_glyphs
        .upsert_slot(PromptGlyphSlot::new("confirm", "ui.confirm").with_order(1));
    ui.prompt_glyphs
        .upsert_slot(PromptGlyphSlot::new("cancel", "ui.cancel").with_order(2));
    ui.prompt_glyphs
        .upsert_slot(PromptGlyphSlot::new("inspect", "ui.pause").with_order(3));

    let mut vlist = VirtualListModel::with_config(
        4096,
        VirtualListConfig {
            item_extent: 40.0,
            viewport_extent: 320.0,
            overscan_items: 2,
            wrap_around: true,
        },
    );
    let mut toasts = ToastQueue::new(6, 15);
    let mut expired_toasts = Vec::with_capacity(8);
    let minimap = MinimapProjector::new(MinimapConfig::default());

    let viewports = [
        (
            Vec2::new(1920.0, 1080.0),
            ScalePolicy::Expand,
            SafeAreaInsets::new(48.0, 24.0, 48.0, 24.0),
        ),
        (
            Vec2::new(1280.0, 720.0),
            ScalePolicy::Integer,
            SafeAreaInsets::new(16.0, 12.0, 16.0, 12.0),
        ),
        (
            Vec2::new(2560.0, 1080.0),
            ScalePolicy::Expand,
            SafeAreaInsets::new(120.0, 32.0, 120.0, 32.0),
        ),
        (
            Vec2::new(800.0, 600.0),
            ScalePolicy::Expand,
            SafeAreaInsets::new(20.0, 20.0, 20.0, 20.0),
        ),
    ];

    let overlays = [
        ViewportOverlayRegion::ignore(1, Rect::new(0.0, 0.0, 2560.0, 1440.0), 100),
        ViewportOverlayRegion::new(11, Rect::new(60.0, 60.0, 340.0, 220.0), 10),
        ViewportOverlayRegion::new(22, Rect::new(180.0, 120.0, 260.0, 180.0), 20),
        ViewportOverlayRegion::new(33, Rect::new(500.0, 300.0, 400.0, 240.0), 15),
    ];

    let mut anchor_scratch = Vec::with_capacity(32);
    let mut resolved_anchors = Vec::with_capacity(32);
    let mut projected_anchors = Vec::with_capacity(24);
    let mut minimap_out = Vec::with_capacity(24);
    let mut nav_events = Vec::with_capacity(16);

    let mut stream_hasher = Blake3Hasher::new();
    let mut last_layout_hash = 0u64;

    for tick in 0..96u64 {
        // Dynamic viewport & safe-area constraint changes
        let (vp, policy, insets) = viewports[(tick as usize / 8) % viewports.len()];
        ui.scaler = CanvasScaler::new(REFERENCE_RESOLUTION, policy, insets);
        let metrics = ui.set_viewport(vp);

        // Dynamic nested screen stack push/pop transitions
        if tick == 16 {
            let _ = ui.stack.push(ScreenDescriptor::modal(
                modal_screen,
                ScopeId::from_raw(4),
                true,
                Some(FocusId::new(111)),
                active_targets.clone(),
            ));
        } else if tick == 48 {
            let _ = ui.stack.pop_by_id(modal_screen);
        } else if tick == 64 {
            let _ = ui.stack.dismiss_light_popups();
        } else if tick == 80 {
            let _ = ui.stack.push(ScreenDescriptor::popup(
                popup_screen,
                ScopeId::from_raw(3),
                Some(FocusId::new(110)),
                vec![FocusId::new(110), FocusId::new(111), FocusId::new(112)],
            ));
        }

        // Dynamic virtual list viewport constraint resizing + focus movement
        vlist.set_viewport_extent(240.0 + ((tick % 5) as f32) * 48.0);
        let v_dir = match tick % 6 {
            0 => VirtualListNavDirection::Down,
            1 => VirtualListNavDirection::PageDown,
            2 => VirtualListNavDirection::Up,
            3 => VirtualListNavDirection::End,
            4 => VirtualListNavDirection::PageUp,
            _ => VirtualListNavDirection::Home,
        };
        let focused_row = vlist.move_focus(v_dir).unwrap_or(0);
        let vis = vlist.visible_range();

        // High-concurrency mixed input event stream
        let stick = if tick % 3 == 0 {
            Vec2::new(((tick % 7) as f32 - 3.0) * 0.3, ((tick % 5) as f32 - 2.0) * 0.4)
        } else {
            Vec2::ZERO
        };
        let frame = UiActionFrame {
            source: match tick % 3 {
                0 => UiInputSourceKind::Keyboard,
                1 => UiInputSourceKind::Xbox,
                _ => UiInputSourceKind::PlayStation,
            },
            triggered_actions: match tick % 4 {
                0 => vec![UiAbstractAction::Right, UiAbstractAction::Down],
                1 => vec![UiAbstractAction::Left, UiAbstractAction::TabNext],
                2 => vec![UiAbstractAction::Up, UiAbstractAction::End],
                _ => vec![UiAbstractAction::Home, UiAbstractAction::TabPrev],
            },
            nav_stick: stick,
            scroll_stick: Vec2::new(0.0, if tick % 2 == 0 { 0.5 } else { -0.4 }),
        };
        ui.nav_bridge
            .translate_frame_into(&frame, &mut ui.stack, &mut nav_events);
        for &ev in &nav_events {
            let next_focus = ui.nav_bridge.apply_semantic_event(ev, &nodes, &mut ui.stack);
            stream_hasher.update(&next_focus.map_or(0u64, FocusId::raw).to_le_bytes());
        }
        let _ = ui.sync_prompt_glyph_source(frame.source);
        let glyph_count = ui.prompt_glyphs.resolve_visible_slots_cached().len() as u64;

        // Pointer hit-test + swallow/release burst
        let px = 80.0 + ((tick * 37) % 700) as f32;
        let py = 70.0 + ((tick * 29) % 420) as f32;
        let route_press = ui.arbiter.route_pointer_and_sync(
            Vec2::new(px, py),
            Some(PointerButton::Left),
            true,
            &mut ui.stack,
            &overlays,
        );
        if tick % 5 == 0 {
            ui.arbiter.swallow_until_released(SwallowKey::Pointer(0));
            ui.arbiter.swallow_until_released(SwallowKey::Key(tick % 4));
        }
        let route_release = ui.arbiter.route_pointer_and_sync(
            Vec2::new(px, py),
            Some(PointerButton::Left),
            false,
            &mut ui.stack,
            &overlays,
        );
        let route_digital = ui.arbiter.route_digital_and_sync(
            SwallowKey::Key(tick % 4),
            false,
            tick % 2 == 1,
            &mut ui.stack,
        );

        // Dynamic floating anchor layout pass (order-independent)
        let mut items: Vec<FloatingAnchorItem> = (0..20u64)
            .map(|i| {
                FloatingAnchorItem::new(
                    500 + i,
                    Vec2::new(
                        120.0 + ((i * 53 + tick * 7) % 1000) as f32,
                        90.0 + ((i * 31 + tick * 5) % 520) as f32,
                    ),
                    Vec2::new(108.0, 30.0),
                    match i % 4 {
                        0 => FloatingPlacement::Top,
                        1 => FloatingPlacement::Bottom,
                        2 => FloatingPlacement::Left,
                        _ => FloatingPlacement::Right,
                    },
                )
                .with_priority(((i + tick) % 5) as i32)
                .with_gap(6.0)
            })
            .collect();
        if reverse_unordered_inputs {
            items.reverse();
        }
        ui.resolve_floating_anchors_with_scratch(
            &items,
            FloatingAnchorLayoutConfig::default(),
            &mut anchor_scratch,
            &mut resolved_anchors,
        );
        last_layout_hash = floating_anchor_layout_hash(&resolved_anchors);

        // World anchor projection + minimap projection
        let angle = (tick as f32) * 0.04;
        let view_proj = make_view_proj(
            Vec3::new(angle.sin() * 14.0, 5.0, angle.cos() * 14.0),
            Vec3::ZERO,
            metrics.viewport_size.x / metrics.viewport_size.y,
        );
        let mut world_anchors: Vec<WorldAnchor3D> = (0..16u64)
            .map(|i| {
                WorldAnchor3D::at_world_pos(
                    i + 1,
                    Vec3::new((i as f32 - 8.0) * 1.2, 0.5, (i % 4) as f32 - 1.5),
                    Vec3::ZERO,
                )
            })
            .collect();
        if reverse_unordered_inputs {
            world_anchors.reverse();
        }
        ui.project_world_anchors(&world_anchors, view_proj, &mut projected_anchors);

        let mut minimap_markers: Vec<MinimapMarkerInput> = (0..16u64)
            .map(|i| {
                MinimapMarkerInput::new(
                    i + 1,
                    Vec2::new((i as f32) * 6.0 - 40.0, (i as f32) * 4.5 - 30.0),
                )
            })
            .collect();
        if reverse_unordered_inputs {
            minimap_markers.reverse();
        }
        let minimap_hash = minimap.project_batch_with_hash(
            MinimapObserver::new(Vec2::new(tick as f32 * 0.5, -4.0), angle),
            &minimap_markers,
            &mut minimap_out,
        );
        assert_eq!(minimap_hash, minimap_projection_hash(&minimap_out));

        // HUD + Toast deterministic stepping
        if tick % 4 == 0 {
            let _ = ui.hud.spawn_floating_text_str(
                "HIT",
                Vec2::new(px, py),
                Vec2::new(0.0, -25.0),
                0.35,
                HudAnimClockKind::Scaled,
            );
            let _ = toasts.push(
                ToastRequest::new(format!("T{tick}"), "event")
                    .with_priority(if tick % 8 == 0 {
                        ToastPriority::High
                    } else {
                        ToastPriority::Normal
                    })
                    .with_ttl_ticks(12),
            );
        }
        let _ = ui.step_animations(1.0 / 60.0, 1.0 / 60.0);
        toasts.advance_by_into(1, &mut expired_toasts);

        // Fold per-frame deterministic fingerprint
        let mut frame_hasher = DeterministicHasher::new();
        frame_hasher.write_u64(last_layout_hash);
        frame_hasher.write_u64(minimap_hash);
        frame_hasher.write_u64(ui.state_hash());
        frame_hasher.write_u64(toasts.state_hash());
        frame_hasher.write_u64(focused_row as u64);
        frame_hasher.write_u64(vis.render_start as u64);
        frame_hasher.write_u64(vis.render_end as u64);
        frame_hasher.write_u64(glyph_count);
        frame_hasher.write_u64(route_tag(route_press));
        frame_hasher.write_u64(route_tag(route_release));
        frame_hasher.write_u64(route_tag(route_digital));
        frame_hasher.write_u64(expired_toasts.len() as u64);
        frame_hasher.write_u64(projected_anchors.len() as u64);
        stream_hasher.update(&frame_hasher.finish().to_le_bytes());
    }

    (stream_hasher.finalize(), ui.state_hash(), last_layout_hash)
}

fn route_tag(target: InputRouteTarget) -> u64 {
    match target {
        InputRouteTarget::Ui { node_id: Some(id) } => 0x1000_0000_0000_0000 | id,
        InputRouteTarget::Ui { node_id: None } => 0x2000_0000_0000_0000,
        InputRouteTarget::Game => 0x3000_0000_0000_0000,
        InputRouteTarget::Swallowed => 0x4000_0000_0000_0000,
    }
}

#[test]
fn complex_nested_ui_dynamic_constraints_and_concurrent_inputs_bit_deterministic() {
    let run_a = run_complex_determinism_simulation(false);
    let run_b = run_complex_determinism_simulation(false);
    let run_permuted = run_complex_determinism_simulation(true);

    assert_eq!(
        run_a, run_b,
        "identical runs must produce bit-identical frame stream, runtime state, and layout hashes"
    );
    assert_eq!(
        run_a, run_permuted,
        "permuted unordered anchor/marker/focus inputs must remain bit-identical across runs"
    );

    // Verify FocusCause programmatic/keyboard focus recovery stays valid and deterministic
    let mut stack = UiScreenStack::new();
    let s1 = ScreenId::new(99);
    let f1 = FocusId::new(901);
    let f2 = FocusId::new(902);
    stack.push(ScreenDescriptor::screen(
        s1,
        ScopeId::from_raw(9),
        true,
        Some(f1),
        vec![f1, f2],
    ));
    assert!(stack.set_focus(f2, FocusCause::Keyboard));
    assert!(stack.update_screen_focusables_slice(s1, &[f1, f2], Some(f1)));
    assert_eq!(stack.active_focus(), Some(f2));
}

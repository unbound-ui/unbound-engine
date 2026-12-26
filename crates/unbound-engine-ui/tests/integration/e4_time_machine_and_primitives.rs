use std::collections::BTreeMap;

use unbound_app::{AppKey, FocusCause, FocusId, FocusVisualPolicy, PointerButton, ScopeId};
use unbound_engine_core::{
    EvictionPolicy, HashLayer, PieParticipant, SnapshotTimeline, TimeMachineParticipant,
    TimelineConfig, Vec2, capture_keyframe_from_participants, restore_keyframe_to_participants,
};
use unbound_engine_ui::{
    CanvasScaler, HudAnimClockKind, HudFastPath, LocalePreference, LocalizationStatus,
    LocalizationTable, PromptGlyphIconKind, PromptGlyphSlot, PromptGlyphSpec, REFERENCE_RESOLUTION,
    SafeAreaInsets, ScalePolicy, ScreenDescriptor, ScreenId, SwallowKey, ToastOverflowPolicy,
    ToastPriority, ToastPushOutcome, ToastQueue, ToastQueueConfig, ToastRequest, UiAbstractAction,
    UiActionFrame, UiInputSourceKind, UiRuntime, VirtualListConfig, VirtualListModel,
    VirtualListNavDirection,
};
use unbound_i18n::Locale;
use unbound_ui::gpu::NineSliceInsets;

#[test]
fn time_machine_ui_rewind_restores_focus_hud_and_hashes_bit_exact() {
    let mut ui = UiRuntime::new();
    ui.hud = HudFastPath::with_floating_capacity(12);
    ui.scaler = CanvasScaler::new(
        REFERENCE_RESOLUTION,
        ScalePolicy::Expand,
        SafeAreaInsets::new(40.0, 20.0, 40.0, 20.0),
    );
    let _ = ui.set_viewport(Vec2::new(2560.0, 1080.0));
    ui.locale_preference = LocalePreference::Fixed(Locale::ZhCn);

    let pause_id = ScreenId::from_name("pause_menu");
    let inventory_id = ScreenId::from_name("inventory_popup");
    let f_resume = FocusId::new(1001);
    let f_settings = FocusId::new(1002);
    let f_slot_1 = FocusId::new(2001);
    let f_slot_2 = FocusId::new(2002);

    ui.stack.set_visual_policy(FocusVisualPolicy::Auto);
    ui.stack.push(ScreenDescriptor::screen(
        pause_id,
        ScopeId::from_raw(10),
        true,
        Some(f_resume),
        vec![f_resume, f_settings],
    ));
    assert!(ui.stack.set_focus(f_settings, FocusCause::Gamepad));
    ui.stack.push(ScreenDescriptor::popup(
        inventory_id,
        ScopeId::from_raw(20),
        Some(f_slot_1),
        vec![f_slot_1, f_slot_2],
    ));
    assert!(ui.stack.set_focus(f_slot_2, FocusCause::Gamepad));
    assert!(ui.sync_prompt_glyph_source(UiInputSourceKind::PlayStation));
    ui.prompt_glyphs.register_glyph(
        "ui.equip",
        UiInputSourceKind::PlayStation,
        PromptGlyphSpec::new("glyph.ps.square", "Square", "PlayStation Square")
            .with_icon_kind(PromptGlyphIconKind::FaceButton),
    );
    ui.prompt_glyphs.upsert_slot(
        PromptGlyphSlot::new("equip", "ui.equip")
            .with_prompt_text("Equip")
            .with_order(2),
    );

    let nav_frame = UiActionFrame {
        source: UiInputSourceKind::PlayStation,
        triggered_actions: vec![UiAbstractAction::Confirm],
        nav_stick: Vec2::new(0.95, 0.0),
        scroll_stick: Vec2::ZERO,
    };
    let _ = ui.nav_bridge.translate_frame(&nav_frame, &mut ui.stack);
    ui.nav_bridge.set_wrap_around(true);
    ui.arbiter
        .swallow_until_released(SwallowKey::from_app_key(AppKey::Escape));
    ui.arbiter
        .swallow_until_released(SwallowKey::from_pointer_button(PointerButton::Left));

    ui.hud
        .upsert_bar(1, 0.75, [128.0, 16.0], NineSliceInsets::uniform(4.0));
    ui.hud.upsert_cooldown_slot(0, None).trigger(4.5);
    ui.hud.pause_menu_spring_mut().set_target(1.0);
    let _ = ui.step_animations(1.0 / 60.0, 1.0 / 60.0);
    ui.hud.spawn_floating_text(
        "-256",
        Vec2::new(420.0, 310.0),
        Vec2::new(0.0, -32.0),
        0.9,
        HudAnimClockKind::Scaled,
    );

    assert_eq!(ui.hash_layer(), HashLayer::Input);
    let tick10_u64_hash = ui.state_hash();
    let tick10_blake3 = PieParticipant::state_hash(&ui);
    let tick10_focus = ui.stack.active_focus();
    let tick10_ring = ui.stack.focus_ring_visible();

    let config = TimelineConfig::new(10, 16, 1024 * 1024, EvictionPolicy::RingOldest, true);
    let mut timeline = SnapshotTimeline::new(1, config).expect("valid timeline config");
    let snap_t10 = {
        let mut participants: [&mut dyn TimeMachineParticipant; 1] = [&mut ui];
        capture_keyframe_from_participants(10, &mut participants).expect("capture tick 10")
    };
    assert!(snap_t10.verify_integrity(true).is_ok());
    timeline.record_keyframe(snap_t10).expect("record tick 10");

    ui.stack.set_input_source(UiInputSourceKind::Mouse);
    let _ = ui.stack.pop();
    let _ = ui.stack.pop();
    ui.arbiter.clear_swallowed();
    ui.hud
        .upsert_bar(1, 0.10, [128.0, 16.0], NineSliceInsets::uniform(4.0));
    let _ = ui.step_animations(0.5, 0.5);
    ui.locale_preference = LocalePreference::Fixed(Locale::JaJp);
    assert_ne!(ui.state_hash(), tick10_u64_hash);
    assert_ne!(PieParticipant::state_hash(&ui), tick10_blake3);

    let keyframe = timeline
        .nearest_keyframe_at_or_before(10)
        .expect("tick 10 keyframe exists")
        .clone();
    {
        let mut participants: [&mut dyn TimeMachineParticipant; 1] = [&mut ui];
        restore_keyframe_to_participants(&keyframe, &mut participants)
            .expect("rewind UI runtime to tick 10");
    }

    assert_eq!(ui.state_hash(), tick10_u64_hash);
    assert_eq!(PieParticipant::state_hash(&ui), tick10_blake3);
    assert_eq!(ui.stack.active_focus(), tick10_focus);
    assert_eq!(ui.stack.focus_ring_visible(), tick10_ring);
    assert_eq!(ui.stack.trap_depth(), 2);
    assert!(ui.nav_bridge.is_stick_engaged());
    assert!(ui.nav_bridge.wrap_around());
    assert_eq!(ui.arbiter.swallowed_count(), 2);
    assert_eq!(ui.hud.active_floating_text_count(), 1);
    assert_eq!(ui.locale_preference, LocalePreference::Fixed(Locale::ZhCn));

    let restored_glyph = ui
        .prompt_glyphs
        .resolve_slot("equip")
        .expect("equip slot preserved");
    assert_eq!(restored_glyph.icon_id, "glyph.ps.square");

    assert!(ui.stack.pop().is_some());
    assert_eq!(ui.stack.active_focus(), Some(f_settings));

    let mut corrupt = ui.encode_time_machine_snapshot();
    corrupt.push(0xFF);
    let pre_corrupt_hash = ui.state_hash();
    assert!(ui.decode_time_machine_snapshot(&corrupt).is_err());
    assert_eq!(ui.state_hash(), pre_corrupt_hash);
}

#[test]
fn virtual_list_handles_large_inventory_scrolling_focus_bounds_and_resizing() {
    let mut list = VirtualListModel::with_config(
        10_000,
        VirtualListConfig {
            item_extent: 32.0,
            viewport_extent: 320.0,
            overscan_items: 3,
            wrap_around: false,
        },
    );
    assert_eq!(list.items_per_page(), 10);
    assert_eq!(list.focused_index(), Some(0));
    assert_eq!(list.visible_range().indices(), 0..13);
    assert_eq!(list.visible_range().visible_indices(), 0..10);

    assert_eq!(list.move_focus(VirtualListNavDirection::Up), Some(0));
    assert_eq!(list.scroll_offset(), 0.0);

    assert_eq!(list.move_focus(VirtualListNavDirection::PageDown), Some(10));
    assert_eq!(list.scroll_offset(), 32.0);
    assert_eq!(list.visible_range().visible_indices(), 1..11);
    assert_eq!(list.visible_range().indices(), 0..14);

    assert_eq!(list.move_focus(VirtualListNavDirection::End), Some(9_999));
    assert_eq!(list.scroll_offset(), list.max_scroll_offset());
    assert_eq!(list.move_focus(VirtualListNavDirection::Down), Some(9_999));
    assert_eq!(list.select_focused(), Some(9_999));

    assert_eq!(list.set_focus(500), Some(500));
    assert_eq!(list.item_offset(500), Some(16_000.0));
    let r = list.visible_range();
    assert!(r.visible_indices().contains(&500));

    list.set_scroll_offset(f32::NAN);
    assert_eq!(list.scroll_offset(), 0.0);
    list.set_scroll_offset(999_999_999.0);
    assert_eq!(list.scroll_offset(), list.max_scroll_offset());

    list.set_total_items(4);
    assert_eq!(list.focused_index(), Some(3));
    assert_eq!(list.selected_index(), Some(3));
    assert_eq!(list.scroll_offset(), 0.0);

    list.set_total_items(0);
    assert_eq!(list.focused_index(), None);
    assert_eq!(list.selected_index(), None);
    assert_eq!(list.move_focus(VirtualListNavDirection::Down), None);
}

#[test]
fn toast_queue_enforces_priority_capacity_dedupe_and_deterministic_tick_expiry() {
    let mut queue = ToastQueue::with_config(ToastQueueConfig {
        max_capacity: 3,
        default_ttl_ticks: 100,
        overflow_policy: ToastOverflowPolicy::EvictLowestPriorityOldest,
    });

    let p1 = queue.push(
        ToastRequest::new("Hint", "Press E to open")
            .with_priority(ToastPriority::Low)
            .with_ttl_ticks(60),
    );
    let ToastPushOutcome::Enqueued { id: id1, .. } = p1 else {
        panic!("expected enqueued");
    };

    let _ = queue.advance_by(10);
    let p2 = queue.push(
        ToastRequest::new("Quest", "New objective")
            .with_priority(ToastPriority::Normal)
            .with_ttl_ticks(40)
            .with_dedupe_key("quest.main"),
    );
    let ToastPushOutcome::Enqueued { id: id2, .. } = p2 else {
        panic!("expected enqueued");
    };

    let _ = queue.advance_by(5);
    let p3 = queue.push(
        ToastRequest::new("Warning", "Low oxygen")
            .with_priority(ToastPriority::High)
            .with_ttl_ticks(20),
    );
    let ToastPushOutcome::Enqueued { id: id3, .. } = p3 else {
        panic!("expected enqueued");
    };

    let replaced = queue.push(
        ToastRequest::new("Quest", "Objective updated")
            .with_priority(ToastPriority::Normal)
            .with_ttl_ticks(50)
            .with_dedupe_key("quest.main"),
    );
    assert_eq!(replaced, ToastPushOutcome::ReplacedDuplicate { id: id2 });
    assert_eq!(queue.len(), 3);

    let p4 = queue.push(
        ToastRequest::new("Boss", "Phase 2")
            .with_priority(ToastPriority::Critical)
            .with_ttl_ticks(120),
    );
    let ToastPushOutcome::Enqueued {
        id: id4,
        evicted_id,
    } = p4
    else {
        panic!("expected critical toast to evict lowest priority");
    };
    assert_eq!(evicted_id, Some(id1));
    assert_eq!(
        queue.entries().iter().map(|e| e.id).collect::<Vec<_>>(),
        vec![id4, id3, id2]
    );

    assert!(queue.advance_to_tick(34).is_empty());
    assert_eq!(queue.advance_to_tick(35), vec![id3]);
    assert_eq!(queue.advance_to_tick(65), vec![id2]);
    assert_eq!(queue.len(), 1);
    assert_eq!(queue.top().map(|e| e.id), Some(id4));
    assert_eq!(queue.top().map(|e| e.remaining_ticks(65)), Some(70));
}

#[test]
fn localization_table_supports_multi_locale_fallback_interpolation_and_diagnostics() {
    let mut table = LocalizationTable::with_fallback_locale(Locale::ZhCn);
    table.insert_batch(
        Locale::EnUs,
        [
            ("menu.play", "Play"),
            ("hud.ammo", "Ammo {cur}/{max}"),
            ("hud.only_en", "English Only {tag}"),
        ],
    );
    table.insert_batch(
        Locale::ZhCn,
        [("menu.play", "开始游戏"), ("hud.ammo", "弹药 {cur}/{max}")],
    );
    table.insert(Locale::JaJp, "menu.play", "プレイ");

    let ja_exact = table.lookup(Locale::JaJp, "menu.play");
    assert_eq!(ja_exact.status, LocalizationStatus::Exact);
    assert_eq!(ja_exact.resolved_locale, Some(Locale::JaJp));
    assert_eq!(ja_exact.text, "プレイ");
    assert!(!ja_exact.has_diagnostics());

    let mut args = BTreeMap::new();
    args.insert("cur".to_owned(), "12".to_owned());
    args.insert("max".to_owned(), "30".to_owned());
    let ja_fallback_zh = table.format_map(Locale::JaJp, "hud.ammo", &args);
    assert_eq!(ja_fallback_zh.status, LocalizationStatus::FallbackLocale);
    assert_eq!(ja_fallback_zh.resolved_locale, Some(Locale::ZhCn));
    assert_eq!(ja_fallback_zh.text, "弹药 12/30");
    assert!(ja_fallback_zh.diagnostic_summary().is_some());

    let ja_fallback_en = table.format(Locale::JaJp, "hud.only_en", &[]);
    assert_eq!(ja_fallback_en.status, LocalizationStatus::FallbackLocale);
    assert_eq!(ja_fallback_en.resolved_locale, Some(Locale::EnUs));
    assert_eq!(ja_fallback_en.text, "English Only {tag}");
    assert_eq!(ja_fallback_en.missing_placeholders, vec!["tag"]);

    let missing = table.format_for_preference(
        LocalePreference::Fixed(Locale::KoKr),
        "hud.nonexistent",
        &[],
    );
    assert!(missing.is_missing_key());
    assert_eq!(missing.resolved_locale, None);
    assert_eq!(missing.text, "[[missing:hud.nonexistent]]");
    assert!(
        missing
            .diagnostic_summary()
            .is_some_and(|s| s.contains("missing_key:hud.nonexistent@ko-KR"))
    );

    let hash_a = table.state_hash();
    let hash_b = table.state_hash();
    assert_eq!(hash_a, hash_b);
}

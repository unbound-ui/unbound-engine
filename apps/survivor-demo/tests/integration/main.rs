//! `survivor-demo` 端到端无头集成测试。
//!
//! 通过 `unbound_app::testing::HeadlessTestHarness` 完整验证：
//! 标题主菜单 -> 开始游戏 -> 方向一致的 3D 移动与冲刺 -> 实战升级自动暂停与选卡 ->
//! 暂停恢复与静音控制 -> 窗口多宽高比 Resize -> Boss 战/胜负结算 -> 一键重开零残留 ->
//! 无头音频事件静默路由 -> 200+ 实体同屏批次合并稳定性。

use survivor_demo::{DEFAULT_WINDOW_HEIGHT, DEFAULT_WINDOW_WIDTH, SurvivorApp};
use unbound_engine::app::InteractionDriver;
use unbound_engine::app::prelude::Vec2 as UiVec2;
use unbound_engine::app::testing::HeadlessTestHarness;
use unbound_engine::core::{
    EnemyKind, GamePhase, RenderEntityKind, SurvivorConfig, Vec2, WeaponKind,
};
use unbound_engine::prelude::{
    AppEvent, AppKey, Locale, LocalePreference, Modifiers, SurvivorStrings, global_locale,
};
use unbound_engine::ui::widget_keys;

fn headless_harness(config: SurvivorConfig) -> HeadlessTestHarness<SurvivorApp> {
    let mut harness = HeadlessTestHarness::new(
        SurvivorApp::new_headless(config),
        DEFAULT_WINDOW_WIDTH as u32,
        DEFAULT_WINDOW_HEIGHT as u32,
    );
    let _ = harness.step_frame(1.0 / 60.0);
    harness
}

fn dispatch_key(harness: &mut HeadlessTestHarness<SurvivorApp>, key: AppKey, pressed: bool) {
    let _ = harness.runtime_mut().dispatch(AppEvent::Key {
        key,
        pressed,
        modifiers: Modifiers::default(),
    });
}

fn dispatch_click_node(harness: &mut HeadlessTestHarness<SurvivorApp>, node: u64) {
    let _ = harness.runtime_mut().dispatch(AppEvent::Click {
        node,
        pos: UiVec2::new(100.0, 100.0),
        count: 1,
    });
}

#[test]
fn title_start_wasd_direction_dash_and_audio_routing() {
    let mut harness = headless_harness(SurvivorConfig {
        seed: 42,
        ..SurvivorConfig::default()
    });
    assert_eq!(harness.runtime().state().phase(), GamePhase::Title);
    assert_eq!(harness.runtime().state().last_steps_executed, 0);

    // 通过主菜单开始按钮进入局内实时战斗。
    dispatch_click_node(&mut harness, widget_keys::BTN_START_GAME);
    let _ = harness.step_frame(1.0 / 60.0);
    assert_eq!(harness.runtime().state().phase(), GamePhase::Playing);
    assert!(harness.runtime().state().total_audio_events_routed > 0);

    // 验证 W（画面向上 -> 世界 -Z）与 D（画面向右 -> 世界 +X）与相机朝向严格一致。
    let start_pos = harness.runtime().state().simulation.player_position();
    dispatch_key(&mut harness, AppKey::Character('w'), true);
    dispatch_key(&mut harness, AppKey::Character('d'), true);
    harness.step_frames(20, 1.0 / 60.0);
    dispatch_key(&mut harness, AppKey::Character('w'), false);
    dispatch_key(&mut harness, AppKey::Character('d'), false);

    let moved_pos = harness.runtime().state().simulation.player_position();
    assert!(
        moved_pos.x > start_pos.x + 1.0,
        "D should move player toward +X (screen right), got {moved_pos:?} from {start_pos:?}"
    );
    assert!(
        moved_pos.y < start_pos.y - 1.0,
        "W should move player toward -Z (screen up), got {moved_pos:?} from {start_pos:?}"
    );

    // 验证 Space 冲刺触发冷却、无敌帧，并同步至 UI 控制器冲刺条。
    dispatch_key(&mut harness, AppKey::Character('d'), true);
    dispatch_key(&mut harness, AppKey::Space, true);
    let _ = harness.step_frame(1.0 / 60.0);
    dispatch_key(&mut harness, AppKey::Space, false);
    dispatch_key(&mut harness, AppKey::Character('d'), false);

    let state = harness.runtime().state();
    assert!(state.simulation.is_dashing());
    assert!(state.simulation.is_player_invulnerable());
    assert!(state.ui_controller.dash_hud().remaining_secs > 0.0);
    assert!(state.last_batch_stats.entity_count > 0);
    harness.assert_overlay_stack_invariants();
}

#[test]
fn level_up_auto_pause_card_selection_and_esc_pause_resume() {
    let mut harness = headless_harness(SurvivorConfig {
        seed: 99,
        ..SurvivorConfig::default()
    });

    // 通过 Enter 快捷键开局。
    dispatch_key(&mut harness, AppKey::Enter, true);
    dispatch_key(&mut harness, AppKey::Enter, false);
    let _ = harness.step_frame(1.0 / 60.0);
    assert_eq!(harness.runtime().state().phase(), GamePhase::Playing);

    // 触发一次升级并核验自动暂停与物理冻结。
    let xp_needed = harness.runtime().state().last_hud.xp_next;
    harness
        .runtime_mut()
        .state_mut()
        .simulation
        .grant_xp(xp_needed);
    let _ = harness.step_frame(1.0 / 60.0);
    assert_eq!(harness.runtime().state().phase(), GamePhase::LevelUp);
    assert!(!harness.runtime().state().last_hud.upgrade_cards.is_empty());

    let frozen_time = harness.runtime().state().last_hud.elapsed_secs;
    harness.step_frames(15, 1.0 / 60.0);
    assert_eq!(harness.runtime().state().last_steps_executed, 0);
    assert_eq!(harness.runtime().state().last_hud.elapsed_secs, frozen_time);
    assert_eq!(
        harness
            .runtime()
            .state()
            .last_scene
            .camera_target
            .shake_intensity,
        0.0
    );

    // 使用键盘快捷键 `1` 选卡，验证自动恢复战斗。
    dispatch_key(&mut harness, AppKey::Character('1'), true);
    dispatch_key(&mut harness, AppKey::Character('1'), false);
    let _ = harness.step_frame(1.0 / 60.0);
    assert_eq!(harness.runtime().state().phase(), GamePhase::Playing);
    assert!(harness.runtime().state().last_hud.level >= 2);

    // 再次升级并用鼠标点击卡片按钮完成选卡。
    let xp_needed_2 = harness.runtime().state().last_hud.xp_next;
    harness
        .runtime_mut()
        .state_mut()
        .simulation
        .grant_xp(xp_needed_2);
    let _ = harness.step_frame(1.0 / 60.0);
    assert_eq!(harness.runtime().state().phase(), GamePhase::LevelUp);
    dispatch_click_node(&mut harness, widget_keys::BTN_UPGRADE_CARD_0);
    let _ = harness.step_frame(1.0 / 60.0);
    assert_eq!(harness.runtime().state().phase(), GamePhase::Playing);

    // 按 Esc 进入暂停菜单（不会双触发回 Playing），验证物理冻结与静音切换。
    dispatch_key(&mut harness, AppKey::Escape, true);
    dispatch_key(&mut harness, AppKey::Escape, false);
    let _ = harness.step_frame(1.0 / 60.0);
    assert_eq!(harness.runtime().state().phase(), GamePhase::Paused);
    assert_eq!(harness.runtime().state().last_steps_executed, 0);

    let was_muted = harness.runtime().state().ui_controller.is_muted();
    dispatch_click_node(&mut harness, widget_keys::BTN_TOGGLE_MUTE);
    assert_eq!(
        harness.runtime().state().ui_controller.is_muted(),
        !was_muted
    );
    assert_eq!(harness.runtime().state().audio.mixer().muted, !was_muted);

    // 再次按 Esc 恢复战斗。
    dispatch_key(&mut harness, AppKey::Escape, true);
    dispatch_key(&mut harness, AppKey::Escape, false);
    let _ = harness.step_frame(1.0 / 60.0);
    assert_eq!(harness.runtime().state().phase(), GamePhase::Playing);

    // 失焦自动暂停，避免切窗期间无辜掉血。
    let _ = harness
        .runtime_mut()
        .dispatch(AppEvent::WindowFocused(false));
    assert_eq!(harness.runtime().state().phase(), GamePhase::Paused);
}

#[test]
fn resize_aspect_ratio_resilience_without_distortion_or_panic() {
    let mut harness = headless_harness(SurvivorConfig::default());
    dispatch_click_node(&mut harness, widget_keys::BTN_START_GAME);
    let _ = harness.step_frame(1.0 / 60.0);

    let sizes = [
        (1920.0_f32, 1080.0_f32),
        (2560.0, 1080.0),
        (800.0, 600.0),
        (640.0, 960.0),
        (1280.0, 720.0),
    ];
    for (w, h) in sizes {
        let _ = harness.resize(UiVec2::new(w, h));
        let _ = harness.step_frame(1.0 / 60.0);
        let state = harness.runtime().state();
        assert_eq!(state.viewport_size, (w, h));
        assert!((state.aspect_ratio() - (w / h)).abs() < 1e-4);
        assert!(state.last_batch_stats.entity_count > 0);
        harness.assert_overlay_stack_invariants();
    }

    // 极端零尺寸事件会被安全忽略，不会产生 NaN/Inf 宽高比。
    let _ = harness
        .runtime_mut()
        .dispatch(AppEvent::Resize { size: UiVec2::ZERO });
    assert!(harness.runtime().state().aspect_ratio().is_finite());
    assert!(harness.runtime().state().aspect_ratio() > 0.0);
}

#[test]
fn boss_victory_defeat_and_zero_residue_restart() {
    let mut harness = headless_harness(SurvivorConfig {
        seed: 314,
        boss_spawn_time_secs: 1.0,
        player_base_hp: 1200.0,
        ..SurvivorConfig::default()
    });
    dispatch_click_node(&mut harness, widget_keys::BTN_START_GAME);

    // 推进至 Boss 现身并等待其释放地面红圈预警，避免高火力秒杀跳过预警阶段。
    let mut saw_boss = false;
    let mut saw_boss_telegraph = false;
    for _ in 0..420 {
        let _ = harness.step_frame(1.0 / 60.0);
        if harness.runtime().state().phase() == GamePhase::LevelUp {
            dispatch_key(&mut harness, AppKey::Character('1'), true);
            dispatch_key(&mut harness, AppKey::Character('1'), false);
            continue;
        }
        let state = harness.runtime().state();
        if state.last_hud.boss_hp_ratio.is_some()
            && state
                .last_scene
                .entities
                .iter()
                .any(|e| e.kind == RenderEntityKind::Enemy(EnemyKind::Boss))
        {
            saw_boss = true;
        }
        if saw_boss
            && state
                .last_scene
                .telegraphs
                .iter()
                .any(|t| t.color[0] > 0.7 && t.color[1] < 0.35)
        {
            saw_boss_telegraph = true;
            break;
        }
    }

    // 装配满级进化构筑击杀 Boss 进入胜利结算。
    {
        let sim = &mut harness.runtime_mut().state_mut().simulation;
        sim.set_weapon_level(WeaponKind::ArcBolt, 6);
        sim.set_weapon_level(WeaponKind::OrbitBlade, 6);
        sim.set_weapon_level(WeaponKind::MeteorOrb, 6);
        sim.set_weapon_level(WeaponKind::PiercingLance, 5);
        sim.set_weapon_level(WeaponKind::PulseNova, 5);
    }
    for _ in 0..900 {
        let _ = harness.step_frame(1.0 / 60.0);
        if harness.runtime().state().phase() == GamePhase::LevelUp {
            dispatch_key(&mut harness, AppKey::Character('1'), true);
            dispatch_key(&mut harness, AppKey::Character('1'), false);
            continue;
        }
        if harness.runtime().state().phase() == GamePhase::Victory {
            break;
        }
    }
    assert!(saw_boss, "Boss HUD bar and entity should appear");
    assert!(saw_boss_telegraph, "Boss should emit red ground telegraphs");
    assert_eq!(
        harness.runtime().state().phase(),
        GamePhase::Victory,
        "Full evolved build should defeat Boss and reach Victory"
    );
    assert!(harness.runtime().state().last_hud.kills >= 1);

    // 点击重开按钮验证一键重开零残留。
    dispatch_click_node(&mut harness, widget_keys::BTN_RESTART_GAME);
    let _ = harness.step_frame(1.0 / 60.0);
    {
        let state = harness.runtime().state();
        assert_eq!(state.phase(), GamePhase::Playing);
        assert_eq!(state.last_hud.kills, 0);
        assert_eq!(state.last_hud.level, 1);
        assert!(state.last_hud.elapsed_secs < 0.1);
        assert!(state.last_hud.boss_hp_ratio.is_none());
        assert!(state.simulation.player_position().length() < 0.5);
    }

    // 贴脸刷入多只重甲怪触发失败结算，再点击返回主菜单按钮。
    let mut defeat_harness = headless_harness(SurvivorConfig {
        seed: 77,
        player_base_hp: 20.0,
        ..SurvivorConfig::default()
    });
    dispatch_click_node(&mut defeat_harness, widget_keys::BTN_START_GAME);
    {
        let sim = &mut defeat_harness.runtime_mut().state_mut().simulation;
        let player_pos = sim.player_position();
        for i in 0..8 {
            let offset = Vec2::from_angle(i as f32 * 0.8).scale(0.3);
            let _ = sim.spawn_enemy_at(EnemyKind::Brute, player_pos + offset, false);
        }
    }
    for _ in 0..180 {
        let _ = defeat_harness.step_frame(1.0 / 60.0);
        if defeat_harness.runtime().state().phase() == GamePhase::Defeat {
            break;
        }
    }
    assert_eq!(defeat_harness.runtime().state().phase(), GamePhase::Defeat);

    dispatch_click_node(&mut defeat_harness, widget_keys::BTN_RETURN_TITLE);
    let _ = defeat_harness.step_frame(1.0 / 60.0);
    assert_eq!(defeat_harness.runtime().state().phase(), GamePhase::Title);
}

#[test]
fn stress_220_entities_batching_and_scene_snapshot_stability() {
    let mut harness = headless_harness(SurvivorConfig {
        seed: 2026,
        max_enemies: 260,
        player_base_hp: 5000.0,
        ..SurvivorConfig::default()
    });
    dispatch_click_node(&mut harness, widget_keys::BTN_START_GAME);
    {
        let sim = &mut harness.runtime_mut().state_mut().simulation;
        sim.set_weapon_level(WeaponKind::ArcBolt, 5);
        sim.set_weapon_level(WeaponKind::OrbitBlade, 5);
        sim.set_weapon_level(WeaponKind::MeteorOrb, 5);
        sim.set_weapon_level(WeaponKind::PiercingLance, 5);
        sim.set_weapon_level(WeaponKind::PulseNova, 5);

        let kinds = [
            EnemyKind::Swarmer,
            EnemyKind::Sprinter,
            EnemyKind::Brute,
            EnemyKind::Spitter,
        ];
        for i in 0..220 {
            let ring = 7.0 + (i / 24) as f32 * 1.4;
            let angle = (i % 24) as f32 * (std::f32::consts::TAU / 24.0);
            let pos = Vec2::from_angle(angle).scale(ring);
            let _ = sim.spawn_enemy_at(kinds[i % kinds.len()], pos, i % 55 == 0);
        }
    }

    for _ in 0..30 {
        let _ = harness.step_frame(1.0 / 60.0);
        if harness.runtime().state().phase() == GamePhase::LevelUp {
            dispatch_key(&mut harness, AppKey::Character('1'), true);
            dispatch_key(&mut harness, AppKey::Character('1'), false);
        }
    }

    let state = harness.runtime().state();
    assert!(
        state.last_scene.entities.len() >= 180,
        "expected >= 180 active 3D scene entities, got {}",
        state.last_scene.entities.len()
    );
    assert!(state.last_batch_stats.entity_count >= 180);
    // 验证批次合并有效压缩 DrawCall（远小于实体数）。
    assert!(
        state.last_batch_stats.submesh_count <= 24,
        "expected compact batched submesh draw calls, got {}",
        state.last_batch_stats.submesh_count
    );
    assert!(state.total_audio_events_routed > 0);
}

#[test]
fn language_switcher_cycles_locales_in_title_and_pause_menus_and_syncs_global_locale() {
    let mut harness = headless_harness(SurvivorConfig::default());
    assert_eq!(harness.runtime().state().phase(), GamePhase::Title);
    assert_eq!(
        harness.runtime().state().ui_controller.locale_preference(),
        LocalePreference::Auto
    );
    assert_eq!(
        harness.runtime().state().ui_controller.active_locale(),
        global_locale()
    );

    // 标题页点击语言切换按钮：Auto -> en-US -> zh-CN
    dispatch_click_node(&mut harness, widget_keys::BTN_CYCLE_LANGUAGE);
    let _ = harness.step_frame(1.0 / 60.0);
    assert_eq!(
        harness.runtime().state().ui_controller.locale_preference(),
        LocalePreference::Fixed(Locale::EnUs)
    );
    assert_eq!(global_locale(), Locale::EnUs);

    dispatch_click_node(&mut harness, widget_keys::BTN_CYCLE_LANGUAGE);
    let _ = harness.step_frame(1.0 / 60.0);
    assert_eq!(
        harness.runtime().state().ui_controller.locale_preference(),
        LocalePreference::Fixed(Locale::ZhCn)
    );
    assert_eq!(global_locale(), Locale::ZhCn);
    let title_vm = harness
        .runtime()
        .state()
        .ui_controller
        .build_title_view_model();
    assert_eq!(
        title_vm.title,
        SurvivorStrings::for_locale(Locale::ZhCn).title_heading
    );
    assert!(harness.runtime().state().total_audio_events_routed >= 2);

    // 开局并暂停后，在暂停菜单内继续切换语言：zh-CN -> zh-TW，且保持物理冻结
    dispatch_click_node(&mut harness, widget_keys::BTN_START_GAME);
    let _ = harness.step_frame(1.0 / 60.0);
    dispatch_key(&mut harness, AppKey::Escape, true);
    dispatch_key(&mut harness, AppKey::Escape, false);
    let _ = harness.step_frame(1.0 / 60.0);
    assert_eq!(harness.runtime().state().phase(), GamePhase::Paused);

    dispatch_click_node(&mut harness, widget_keys::BTN_CYCLE_LANGUAGE);
    let _ = harness.step_frame(1.0 / 60.0);
    assert_eq!(harness.runtime().state().phase(), GamePhase::Paused);
    assert_eq!(harness.runtime().state().last_steps_executed, 0);
    assert_eq!(
        harness.runtime().state().ui_controller.locale_preference(),
        LocalePreference::Fixed(Locale::ZhTw)
    );
    assert_eq!(global_locale(), Locale::ZhTw);
    let pause_vm = harness
        .runtime()
        .state()
        .ui_controller
        .build_pause_view_model(&harness.runtime().state().last_hud);
    assert_eq!(
        pause_vm.title,
        SurvivorStrings::for_locale(Locale::ZhTw).pause_title
    );
}

mod qa_wave4;

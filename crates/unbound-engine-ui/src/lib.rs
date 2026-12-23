//! 局内外 UI 状态控制器、输入映射器、视图模型与 `unbound-ui` 覆层构建器。

pub mod controller;
pub mod input;
pub mod overlay;
pub mod viewmodel;

pub use controller::{SurvivorUiController, UiScreen};
pub use input::{DEFAULT_DASH_COOLDOWN_SECS, DashCooldownHud, DashCooldownTracker, InputMapper};
pub use overlay::{SurvivorOverlayBuilder, UiOverlayBuilder, resolve_widget_action, widget_keys};
pub use viewmodel::{
    BossBarView, ControlHintItem, EVOLUTION_LEVEL_THRESHOLD, HudViewModel, LevelUpViewModel,
    PassiveSlotView, PauseMenuViewModel, SURVIVAL_TARGET_SECS, SummaryViewModel,
    TitleMenuViewModel, UpgradeCardCategory, UpgradeCardView, WeaponSlotView, build_hud_view_model,
    build_level_up_view_model, build_pause_view_model, build_summary_view_model, format_countdown,
    format_mm_ss, is_evolution_card, passive_display_name, passive_icon_code, weapon_display_name,
    weapon_icon_code,
};

#[cfg(test)]
mod tests {
    use super::{
        InputMapper, SurvivorOverlayBuilder, SurvivorUiController, UiOverlayBuilder, UiScreen,
        UpgradeCardCategory, format_countdown, resolve_widget_action, widget_keys,
    };
    use unbound_app::prelude::{AppContext, AppEvent, Application, DirtyFlags, EventOutcome};
    use unbound_app::testing::HeadlessTestHarness;
    use unbound_app::{AppKey, Modifiers, ViewBuilder};
    use unbound_engine_core::{
        GamePhase, HudSnapshot, PassiveKind, PassiveSlotHud, UiAction, UpgradeCard, UpgradeChoice,
        WeaponKind, WeaponSlotHud,
    };

    #[test]
    fn input_mapper_handles_wasd_arrows_dash_pause_and_card_hotkeys() {
        let mut mapper = InputMapper::new();
        let mods = Modifiers::default();

        // WASD 斜向移动归一化 + Space 冲刺 + Esc 暂停 + 数字 2 选卡
        mapper.on_key(AppKey::Character('w'), true, mods);
        mapper.on_key(AppKey::Character('d'), true, mods);
        mapper.on_key(AppKey::Space, true, mods);
        mapper.on_key(AppKey::Escape, true, mods);
        mapper.on_key(AppKey::Character('2'), true, mods);
        assert!(mapper.dash_edge_pending());

        let first = mapper.sample_and_clear_edges();
        assert!((first.move_axis.length() - 1.0).abs() < 1e-5);
        assert!(first.move_axis.x > 0.0 && first.move_axis.y < 0.0);
        assert!(first.pause_pressed);
        assert!(first.confirm_pressed);
        assert_eq!(first.select_card_hotkey, Some(1));
        assert!(!mapper.dash_edge_pending());

        // 边沿已清除但持续方向键仍保持
        let second = mapper.sample_and_clear_edges();
        assert!(!second.pause_pressed);
        assert!(!second.confirm_pressed);
        assert_eq!(second.select_card_hotkey, None);
        assert!((second.move_axis.length() - 1.0).abs() < 1e-5);

        // 方向键替代与失焦清空
        mapper.clear_held_keys();
        mapper.on_key(AppKey::Left, true, mods);
        mapper.set_aim_from_viewport_cursor(960.0, 540.0, 1280.0, 720.0);
        let third = mapper.sample_and_clear_edges();
        assert!((third.move_axis.x + 1.0).abs() < 1e-5);
        assert!(third.aim_dir.is_some());
    }

    #[test]
    fn ui_controller_state_machine_and_widget_clicks_emit_expected_actions() {
        let mut ui = SurvivorUiController::default();
        assert_eq!(ui.active_screen(), UiScreen::TitleMenu);

        // 标题页：点击开始游戏按钮
        assert_eq!(
            ui.on_widget_click(widget_keys::BTN_START_GAME),
            Some(UiAction::StartGame)
        );
        assert_eq!(ui.drain_actions(), vec![UiAction::StartGame]);

        // 进入局内：Space 触发冲刺冷却，Esc 切换暂停
        ui.sync_hud(&HudSnapshot {
            phase: GamePhase::Playing,
            ..HudSnapshot::default()
        });
        assert_eq!(ui.active_screen(), UiScreen::ActiveHud);
        assert!(ui.dash_hud().ready);

        let mut mapper = InputMapper::new();
        mapper.on_key(AppKey::Space, true, Modifiers::default());
        ui.handle_input_edges(&mapper.sample_and_clear_edges());
        assert!(!ui.dash_hud().ready);
        ui.tick_dash_cooldown(3.0);
        assert!(ui.dash_hud().ready);

        mapper.on_key(AppKey::Escape, true, Modifiers::default());
        ui.handle_input_edges(&mapper.sample_and_clear_edges());
        assert_eq!(ui.drain_actions(), vec![UiAction::PauseGame]);

        // 暂停菜单：Esc 恢复、静音切换与返回主菜单
        ui.sync_hud(&HudSnapshot {
            phase: GamePhase::Paused,
            ..HudSnapshot::default()
        });
        assert_eq!(ui.active_screen(), UiScreen::PauseMenu);
        assert_eq!(
            ui.on_widget_click(widget_keys::BTN_TOGGLE_MUTE),
            Some(UiAction::ToggleMute)
        );
        assert!(ui.is_muted());
        mapper.on_key(AppKey::Escape, true, Modifiers::default());
        ui.handle_input_edges(&mapper.sample_and_clear_edges());
        assert_eq!(
            ui.drain_actions(),
            vec![UiAction::ToggleMute, UiAction::ResumeGame]
        );

        // 升级三选一：支持快捷键 1/2/3 与鼠标点击
        let level_up_hud = HudSnapshot {
            phase: GamePhase::LevelUp,
            upgrade_cards: vec![
                UpgradeCard {
                    choice: UpgradeChoice::Weapon(WeaponKind::ArcBolt),
                    title: String::from("Arc Bolt"),
                    description: String::from("Adds +1 lightning bolt."),
                    next_level: 2,
                },
                UpgradeCard {
                    choice: UpgradeChoice::Weapon(WeaponKind::OrbitBlade),
                    title: String::from("Evolved Storm Blades"),
                    description: String::from("Continuous high-speed orbit."),
                    next_level: 6,
                },
            ],
            ..HudSnapshot::default()
        };
        ui.sync_hud(&level_up_hud);
        assert_eq!(ui.active_screen(), UiScreen::LevelUpModal);

        // 第 3 张卡不存在时，按 3 不应产生越界动作
        mapper.on_key(AppKey::Character('3'), true, Modifiers::default());
        ui.handle_input_edges(&mapper.sample_and_clear_edges());
        assert!(ui.drain_actions().is_empty());

        // 按 2 或点击第 2 张卡正常选择索引 1
        mapper.on_key(AppKey::Character('2'), true, Modifiers::default());
        ui.handle_input_edges(&mapper.sample_and_clear_edges());
        assert_eq!(ui.drain_actions(), vec![UiAction::SelectUpgrade(1)]);

        // 胜利/失败结算页：确认键一键重开
        ui.sync_hud(&HudSnapshot {
            phase: GamePhase::Victory,
            ..HudSnapshot::default()
        });
        assert_eq!(ui.active_screen(), UiScreen::VictorySummary);
        mapper.on_key(AppKey::Enter, true, Modifiers::default());
        ui.handle_input_edges(&mapper.sample_and_clear_edges());
        assert_eq!(ui.drain_actions(), vec![UiAction::RestartGame]);

        assert_eq!(
            resolve_widget_action(widget_keys::BTN_RETURN_TITLE),
            Some(UiAction::ReturnToTitle)
        );
    }

    #[test]
    fn view_models_format_countdown_boss_bar_evolution_and_summary() {
        assert_eq!(format_countdown(0.0, 300.0), "05:00");
        assert_eq!(format_countdown(125.0, 300.0), "02:55");
        assert_eq!(format_countdown(360.0, 300.0), "00:00");

        let hud = HudSnapshot {
            phase: GamePhase::Playing,
            elapsed_secs: 185.0,
            player_hp: 72.0,
            player_max_hp: 120.0,
            level: 9,
            xp_current: 45,
            xp_next: 90,
            kills: 312,
            wave: 6,
            weapons: vec![
                WeaponSlotHud {
                    kind: WeaponKind::ArcBolt,
                    level: 6,
                    cooldown_ratio: 0.75,
                },
                WeaponSlotHud {
                    kind: WeaponKind::PulseNova,
                    level: 3,
                    cooldown_ratio: 0.5,
                },
            ],
            passives: vec![PassiveSlotHud {
                kind: PassiveKind::Haste,
                level: 4,
            }],
            upgrade_cards: vec![
                UpgradeCard {
                    choice: UpgradeChoice::Weapon(WeaponKind::ArcBolt),
                    title: String::from("Arc Overdrive"),
                    description: String::from("Evolved chain lightning."),
                    next_level: 6,
                },
                UpgradeCard {
                    choice: UpgradeChoice::Passive(PassiveKind::Might),
                    title: String::from("Might"),
                    description: String::from("+15% global damage."),
                    next_level: 2,
                },
                UpgradeCard {
                    choice: UpgradeChoice::Heal,
                    title: String::from("Field Repair"),
                    description: String::from("Restore 30 HP."),
                    next_level: 0,
                },
            ],
            boss_hp_ratio: Some(0.64),
        };

        let controller = SurvivorUiController::default();
        let hud_vm = controller.build_hud_view_model(&hud);
        assert_eq!(hud_vm.countdown_text, "01:55");
        assert_eq!(hud_vm.kills, 312);
        assert!(hud_vm.weapons[0].evolved);
        assert!(!hud_vm.weapons[1].evolved);
        let boss = hud_vm.boss_bar.as_ref();
        assert!(boss.is_some());
        if let Some(bar) = boss {
            assert_eq!(bar.hp_percent_text, "64%");
        }

        let level_vm = controller.build_level_up_view_model(&hud);
        assert_eq!(level_vm.cards.len(), 3);
        assert_eq!(level_vm.cards[0].category, UpgradeCardCategory::Evolution);
        assert!(level_vm.cards[0].is_evolution);
        assert_eq!(level_vm.cards[1].category, UpgradeCardCategory::Passive);
        assert_eq!(level_vm.cards[2].category, UpgradeCardCategory::Heal);

        let victory_hud = HudSnapshot {
            phase: GamePhase::Victory,
            ..hud
        };
        let summary_vm = controller.build_summary_view_model(&victory_hud);
        assert!(summary_vm.victory);
        assert_eq!(summary_vm.survival_time_text, "03:05");
        assert_eq!(summary_vm.final_weapons.len(), 2);
        assert_eq!(summary_vm.final_passives.len(), 1);
    }

    struct OverlaySmokeApp {
        hud: HudSnapshot,
        builder: SurvivorOverlayBuilder,
    }

    impl Application for OverlaySmokeApp {
        type State = ();

        fn init(&mut self, _ctx: &mut AppContext) -> Self::State {}

        fn reduce(
            &mut self,
            _state: &mut Self::State,
            _event: AppEvent,
            _ctx: &mut AppContext,
        ) -> EventOutcome {
            EventOutcome::new(DirtyFlags::NONE)
        }

        fn view(&mut self, _state: &Self::State, view: &mut ViewBuilder<'_>) {
            let screen = UiScreen::from_phase(self.hud.phase);
            self.builder.build_overlay(screen, &self.hud, view);
        }
    }

    #[test]
    fn headless_overlay_builder_renders_all_five_screens_without_panic() {
        let phases = [
            GamePhase::Title,
            GamePhase::Playing,
            GamePhase::LevelUp,
            GamePhase::Paused,
            GamePhase::Victory,
            GamePhase::Defeat,
        ];

        for phase in phases {
            let hud = HudSnapshot {
                phase,
                elapsed_secs: 95.0,
                player_hp: 80.0,
                player_max_hp: 100.0,
                level: 4,
                xp_current: 15,
                xp_next: 40,
                kills: 42,
                wave: 3,
                weapons: vec![WeaponSlotHud {
                    kind: WeaponKind::ArcBolt,
                    level: 3,
                    cooldown_ratio: 0.6,
                }],
                passives: vec![PassiveSlotHud {
                    kind: PassiveKind::Vitality,
                    level: 2,
                }],
                upgrade_cards: vec![
                    UpgradeCard {
                        choice: UpgradeChoice::Weapon(WeaponKind::ArcBolt),
                        title: String::from("Arc Bolt"),
                        description: String::from("Fires an extra bolt."),
                        next_level: 4,
                    },
                    UpgradeCard {
                        choice: UpgradeChoice::Passive(PassiveKind::Swiftness),
                        title: String::from("Swiftness"),
                        description: String::from("+10% move speed."),
                        next_level: 1,
                    },
                    UpgradeCard {
                        choice: UpgradeChoice::Heal,
                        title: String::from("Field Repair"),
                        description: String::from("Heal 25 HP."),
                        next_level: 0,
                    },
                ],
                boss_hp_ratio: if phase == GamePhase::Playing {
                    Some(0.85)
                } else {
                    None
                },
            };

            let app = OverlaySmokeApp {
                hud,
                builder: SurvivorOverlayBuilder::new(),
            };
            let mut harness = HeadlessTestHarness::new(app, 1280, 720);
            let _report = harness.step_frame(1.0 / 60.0);
        }
    }
}

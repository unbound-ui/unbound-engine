//! 基于 `unbound-ui` / `unbound-app` 的声明式 Survivor-like 多语言局内外覆层构建器。

use unbound_app::prelude::{
    Align, BadgeDesc, BadgeVariant, ButtonDesc, ButtonSize, ButtonVariant, Dim, DividerDesc,
    Justify, NodeFlags, ProgressDesc, RawNodeDesc, Rect, Token,
};
use unbound_app::{Edges, ViewBuilder};
use unbound_engine_core::{HudSnapshot, UiAction};

use crate::controller::{SurvivorUiController, UiScreen};
use crate::i18n::SurvivorStrings;
use crate::input::DashCooldownHud;
use crate::viewmodel::{
    HudViewModel, LevelUpViewModel, PauseMenuViewModel, SummaryViewModel, TitleMenuViewModel,
    UpgradeCardCategory, build_hud_view_model, build_level_up_view_model, build_pause_view_model,
    build_summary_view_model,
};

/// 所有可交互覆层按钮与容器的稳定控件键定义（用于点击路由与无头测试断言）。
pub mod widget_keys {
    /// 标题页：开始游戏按钮。
    pub const BTN_START_GAME: u64 = 0x5355_5256_0001;
    /// 暂停菜单：继续游戏按钮。
    pub const BTN_RESUME_GAME: u64 = 0x5355_5256_0002;
    /// 暂停/结算页：重新开始按钮。
    pub const BTN_RESTART_GAME: u64 = 0x5355_5256_0003;
    /// 暂停/结算页：返回主菜单按钮。
    pub const BTN_RETURN_TITLE: u64 = 0x5355_5256_0004;
    /// 暂停菜单：切换静音按钮。
    pub const BTN_TOGGLE_MUTE: u64 = 0x5355_5256_0005;
    /// 暂停菜单：退出应用按钮。
    pub const BTN_QUIT_APP: u64 = 0x5355_5256_0006;
    /// 局内 HUD：暂停按钮。
    pub const BTN_HUD_PAUSE: u64 = 0x5355_5256_0007;
    /// 标题页/暂停菜单：循环切换语言按钮。
    pub const BTN_CYCLE_LANGUAGE: u64 = 0x5355_5256_0008;
    /// 升级三选一：第 1 张卡片选择按钮。
    pub const BTN_UPGRADE_CARD_0: u64 = 0x5355_5256_0100;
    /// 升级三选一：第 2 张卡片选择按钮。
    pub const BTN_UPGRADE_CARD_1: u64 = 0x5355_5256_0101;
    /// 升级三选一：第 3 张卡片选择按钮。
    pub const BTN_UPGRADE_CARD_2: u64 = 0x5355_5256_0102;

    /// 内部布局节点起始键偏移（非交互展示节点）。
    pub const LAYOUT_BASE: u64 = 0x5355_5256_1000;
}

/// 将稳定按钮控件键解析为冻结契约 [`UiAction`]。
#[must_use]
pub const fn resolve_widget_action(widget_key: u64) -> Option<UiAction> {
    match widget_key {
        widget_keys::BTN_START_GAME => Some(UiAction::StartGame),
        widget_keys::BTN_RESUME_GAME => Some(UiAction::ResumeGame),
        widget_keys::BTN_RESTART_GAME => Some(UiAction::RestartGame),
        widget_keys::BTN_RETURN_TITLE => Some(UiAction::ReturnToTitle),
        widget_keys::BTN_TOGGLE_MUTE => Some(UiAction::ToggleMute),
        widget_keys::BTN_QUIT_APP => Some(UiAction::QuitApp),
        widget_keys::BTN_HUD_PAUSE => Some(UiAction::PauseGame),
        widget_keys::BTN_UPGRADE_CARD_0 => Some(UiAction::SelectUpgrade(0)),
        widget_keys::BTN_UPGRADE_CARD_1 => Some(UiAction::SelectUpgrade(1)),
        widget_keys::BTN_UPGRADE_CARD_2 => Some(UiAction::SelectUpgrade(2)),
        _ => None,
    }
}

/// 声明式 `unbound-ui` 局内外覆层构建器契约。
pub trait UiOverlayBuilder {
    /// 根据当前界面与 [`HudSnapshot`] 向 [`ViewBuilder`] 声明覆层节点。
    fn build_overlay(&self, screen: UiScreen, hud: &HudSnapshot, view: &mut ViewBuilder<'_>);
}

/// Survivor-like 标准 `unbound-ui` 声明式覆层构建器。
#[derive(Debug, Default, Clone, Copy)]
pub struct SurvivorOverlayBuilder;

impl SurvivorOverlayBuilder {
    /// 创建覆层构建器实例。
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// 结合 [`SurvivorUiController`] 的语言、冲刺冷却与音量状态构建当前界面覆层。
    pub fn build_for_controller(
        &self,
        controller: &SurvivorUiController,
        hud: &HudSnapshot,
        view: &mut ViewBuilder<'_>,
    ) {
        let screen = controller.active_screen();
        match screen {
            UiScreen::TitleMenu => {
                let vm = controller.build_title_view_model();
                build_title_menu(&vm, view);
            }
            UiScreen::ActiveHud => {
                let vm = controller.build_hud_view_model(hud);
                build_active_hud(&vm, view);
            }
            UiScreen::LevelUpModal => {
                let vm = controller.build_level_up_view_model(hud);
                build_level_up_modal(&vm, view);
            }
            UiScreen::PauseMenu => {
                let vm = controller.build_pause_view_model(hud);
                build_pause_menu(&vm, view);
            }
            UiScreen::VictorySummary | UiScreen::DefeatSummary => {
                let vm = controller.build_summary_view_model(hud);
                build_summary_screen(&vm, view);
            }
        }
    }
}

impl UiOverlayBuilder for SurvivorOverlayBuilder {
    fn build_overlay(&self, screen: UiScreen, hud: &HudSnapshot, view: &mut ViewBuilder<'_>) {
        match screen {
            UiScreen::TitleMenu => build_title_menu(&TitleMenuViewModel::default(), view),
            UiScreen::ActiveHud => {
                let vm = build_hud_view_model(hud, DashCooldownHud::default());
                build_active_hud(&vm, view);
            }
            UiScreen::LevelUpModal => {
                let vm = build_level_up_view_model(hud);
                build_level_up_modal(&vm, view);
            }
            UiScreen::PauseMenu => {
                let vm = build_pause_view_model(hud, 0.8, false);
                build_pause_menu(&vm, view);
            }
            UiScreen::VictorySummary | UiScreen::DefeatSummary => {
                let vm = build_summary_view_model(hud);
                build_summary_screen(&vm, view);
            }
        }
    }
}

/// 构造全屏居中模态外框（遮罩底色 + 居中主卡片）。
fn centered_modal_shell(
    view: &mut ViewBuilder<'_>,
    root_key: u64,
    card_width: f32,
    build_body: impl FnOnce(&mut ViewBuilder<'_>),
) {
    let shell_desc = RawNodeDesc::container()
        .column()
        .width(Dim::percent(100.0))
        .height(Dim::percent(100.0))
        .align(Align::Center)
        .justify(Justify::Center)
        .padding(Edges::all(24.0))
        .fill_rgba([10, 12, 18, 178]);

    view.container(root_key, shell_desc, |v| {
        let card_desc = RawNodeDesc::container()
            .column()
            .width(Dim::px(card_width))
            .padding(Edges::all(24.0))
            .gap(14.0)
            .radius(8.0)
            .fill_token(u32::from(Token::CARD_BG.raw()))
            .border(u32::from(Token::CARD_BORDER.raw()), 1.0);
        v.container(root_key + 1, card_desc, build_body);
    });
}

/// 构建标题主菜单界面。
fn build_title_menu(vm: &TitleMenuViewModel, view: &mut ViewBuilder<'_>) {
    let base = widget_keys::LAYOUT_BASE + 100;
    centered_modal_shell(view, base, 560.0, |v| {
        v.text_accent(base + 10, vm.title, 28.0, 700);
        v.text_muted(base + 11, vm.subtitle, 14.0);

        v.divider(base + 12, DividerDesc::horizontal(Rect::ZERO));

        v.text_primary(base + 20, vm.controls_heading, 15.0, 600);
        v.column(base + 21, |col| {
            for (idx, item) in vm.controls.iter().enumerate() {
                let row_key = base + 30 + (idx as u64) * 4;
                col.row_between(row_key, |row| {
                    row.badge(
                        row_key + 1,
                        BadgeDesc::tag(item.keys).variant(BadgeVariant::Primary),
                    );
                    row.text_muted(row_key + 2, item.action, 13.0);
                });
            }
        });

        v.divider(base + 60, DividerDesc::horizontal(Rect::ZERO));

        v.text_primary(base + 61, vm.mechanics_heading, 15.0, 600);
        v.column(base + 62, |col| {
            for (idx, line) in vm.mechanics.iter().enumerate() {
                col.text_muted(base + 70 + idx as u64, format!("- {line}"), 13.0);
            }
        });

        v.divider(base + 90, DividerDesc::horizontal(Rect::ZERO));

        v.row_center(base + 91, 12.0, |row| {
            let start_btn = ButtonDesc::new(Rect::ZERO, vm.start_button_text)
                .with_variant(ButtonVariant::Primary)
                .with_size(ButtonSize::Lg);
            row.button_action(widget_keys::BTN_START_GAME, start_btn, UiAction::StartGame);

            let lang_btn = ButtonDesc::new(Rect::ZERO, vm.language_button_text.as_str())
                .with_variant(ButtonVariant::Secondary)
                .with_size(ButtonSize::Md);
            row.button(widget_keys::BTN_CYCLE_LANGUAGE, lang_btn);
        });
    });
}

/// 构建局内实时 HUD 覆层（非交互区域穿透指针，确保 3D 视口可接收操作）。
fn build_active_hud(vm: &HudViewModel, view: &mut ViewBuilder<'_>) {
    let base = widget_keys::LAYOUT_BASE + 300;
    let s = SurvivorStrings::for_locale(vm.locale);
    let root_desc = RawNodeDesc::container()
        .column()
        .width(Dim::percent(100.0))
        .height(Dim::percent(100.0))
        .padding(Edges::all(16.0))
        .gap(12.0)
        .flags(NodeFlags::POINTER_THROUGH);

    view.container(base, root_desc, |v| {
        // 顶部状态栏：左（血条+经验条）、中（5 分钟倒计时+波次）、右（击杀数+冲刺冷却+暂停按钮）
        v.row_between(base + 1, |top| {
            // 左侧：血条与经验条
            let left_desc = RawNodeDesc::container()
                .column()
                .width(Dim::px(280.0))
                .padding(Edges::all(12.0))
                .gap(6.0)
                .radius(6.0)
                .fill_token(u32::from(Token::CARD_BG.raw()))
                .border(u32::from(Token::CARD_BORDER.raw()), 1.0)
                .flags(NodeFlags::POINTER_THROUGH);
            top.container(base + 10, left_desc, |vitals| {
                vitals.row_between(base + 11, |r| {
                    r.text_primary(base + 12, vm.hp_text.as_str(), 13.0, 600);
                    r.badge(
                        base + 13,
                        BadgeDesc::tag(s.fmt_hud_level_badge(vm.level))
                            .variant(BadgeVariant::Primary),
                    );
                });
                vitals.progress(
                    base + 14,
                    ProgressDesc::new(Rect::new(0.0, 0.0, 252.0, 8.0))
                        .value(vm.hp_ratio)
                        .with_label(s.a11y_player_health),
                );
                vitals.text_muted(base + 15, vm.xp_text.as_str(), 12.0);
                vitals.progress(
                    base + 16,
                    ProgressDesc::new(Rect::new(0.0, 0.0, 252.0, 6.0))
                        .value(vm.xp_ratio)
                        .with_label(s.a11y_xp_progress),
                );
            });

            // 中央：5 分钟倒计时与波次
            let center_desc = RawNodeDesc::container()
                .column()
                .align(Align::Center)
                .padding(Edges::xy(18.0, 10.0))
                .gap(4.0)
                .radius(6.0)
                .fill_token(u32::from(Token::CARD_BG.raw()))
                .border(u32::from(Token::CARD_BORDER.raw()), 1.0)
                .flags(NodeFlags::POINTER_THROUGH);
            top.container(base + 20, center_desc, |timer| {
                timer.text_accent(base + 21, vm.countdown_text.as_str(), 24.0, 700);
                timer.badge(
                    base + 22,
                    BadgeDesc::tag(s.fmt_hud_wave_badge(vm.wave)).variant(BadgeVariant::Neutral),
                );
            });

            // 右侧：击杀数、冲刺冷却与暂停按钮
            let right_desc = RawNodeDesc::container()
                .column()
                .width(Dim::px(240.0))
                .padding(Edges::all(12.0))
                .gap(6.0)
                .radius(6.0)
                .fill_token(u32::from(Token::CARD_BG.raw()))
                .border(u32::from(Token::CARD_BORDER.raw()), 1.0);
            top.container(base + 30, right_desc, |stats| {
                stats.row_between(base + 31, |r| {
                    r.text_primary(base + 32, s.fmt_hud_kills(vm.kills), 13.0, 600);
                    let pause_btn = ButtonDesc::new(Rect::ZERO, s.btn_hud_pause)
                        .with_variant(ButtonVariant::Secondary)
                        .with_size(ButtonSize::Sm);
                    r.button_action(widget_keys::BTN_HUD_PAUSE, pause_btn, UiAction::PauseGame);
                });
                let dash_variant = if vm.dash.ready {
                    BadgeVariant::Success
                } else {
                    BadgeVariant::Warning
                };
                stats.badge(
                    base + 33,
                    BadgeDesc::tag(vm.dash_text.as_str()).variant(dash_variant),
                );
                stats.progress(
                    base + 34,
                    ProgressDesc::new(Rect::new(0.0, 0.0, 212.0, 6.0))
                        .value(vm.dash.readiness_ratio)
                        .with_label(s.a11y_dash_cooldown),
                );
            });
        });

        // Boss 专属血条（仅 Boss 出现时显示）
        if let Some(boss) = &vm.boss_bar {
            let boss_shell = RawNodeDesc::container()
                .row()
                .width(Dim::percent(100.0))
                .justify(Justify::Center)
                .flags(NodeFlags::POINTER_THROUGH);
            v.container(base + 50, boss_shell, |center| {
                let boss_card = RawNodeDesc::container()
                    .column()
                    .width(Dim::px(480.0))
                    .padding(Edges::xy(16.0, 10.0))
                    .gap(6.0)
                    .radius(6.0)
                    .fill_token(u32::from(Token::CARD_BG.raw()))
                    .border(u32::from(Token::CARD_BORDER.raw()), 1.0)
                    .flags(NodeFlags::POINTER_THROUGH);
                center.container(base + 51, boss_card, |bar| {
                    bar.row_between(base + 52, |hdr| {
                        hdr.badge(
                            base + 53,
                            BadgeDesc::tag(boss.title).variant(BadgeVariant::Error),
                        );
                        hdr.text_primary(base + 54, boss.hp_percent_text.as_str(), 13.0, 700);
                    });
                    bar.progress(
                        base + 55,
                        ProgressDesc::new(Rect::new(0.0, 0.0, 444.0, 10.0))
                            .value(boss.hp_ratio)
                            .with_label(s.a11y_boss_health),
                    );
                });
            });
        }

        v.spacer(base + 60);

        // 底部：当前武器栏与被动栏
        let loadout_desc = RawNodeDesc::container()
            .column()
            .width(Dim::percent(100.0))
            .padding(Edges::all(12.0))
            .gap(8.0)
            .radius(6.0)
            .fill_token(u32::from(Token::CARD_BG.raw()))
            .border(u32::from(Token::CARD_BORDER.raw()), 1.0)
            .flags(NodeFlags::POINTER_THROUGH);
        v.container(base + 70, loadout_desc, |loadout| {
            loadout.row_wrap(base + 71, 8.0, |row| {
                row.text_muted(base + 72, s.hud_weapons_label, 12.0);
                if vm.weapons.is_empty() {
                    row.text_muted(base + 73, s.hud_none, 12.0);
                } else {
                    for (idx, weapon) in vm.weapons.iter().enumerate() {
                        let label = if weapon.evolved {
                            s.fmt_hud_weapon_evo_badge(weapon.icon_code, weapon.level, weapon.name)
                        } else {
                            s.fmt_hud_weapon_badge(weapon.icon_code, weapon.level, weapon.name)
                        };
                        let variant = if weapon.evolved {
                            BadgeVariant::Warning
                        } else {
                            BadgeVariant::Primary
                        };
                        row.badge(
                            base + 80 + idx as u64,
                            BadgeDesc::tag(label).variant(variant),
                        );
                    }
                }
            });

            loadout.row_wrap(base + 110, 8.0, |row| {
                row.text_muted(base + 111, s.hud_passives_label, 12.0);
                if vm.passives.is_empty() {
                    row.text_muted(base + 112, s.hud_none, 12.0);
                } else {
                    for (idx, passive) in vm.passives.iter().enumerate() {
                        let label =
                            s.fmt_hud_passive_badge(passive.icon_code, passive.level, passive.name);
                        row.badge(
                            base + 120 + idx as u64,
                            BadgeDesc::tag(label).variant(BadgeVariant::Neutral),
                        );
                    }
                }
            });
        });
    });
}

/// 构建升级三选一弹卡界面（支持鼠标点击与 `1`/`2`/`3` 快捷键）。
fn build_level_up_modal(vm: &LevelUpViewModel, view: &mut ViewBuilder<'_>) {
    let base = widget_keys::LAYOUT_BASE + 600;
    let s = SurvivorStrings::for_locale(vm.locale);
    const CARD_KEYS: [u64; 3] = [
        widget_keys::BTN_UPGRADE_CARD_0,
        widget_keys::BTN_UPGRADE_CARD_1,
        widget_keys::BTN_UPGRADE_CARD_2,
    ];

    centered_modal_shell(view, base, 760.0, |v| {
        v.row_between(base + 10, |hdr| {
            hdr.text_accent(base + 11, vm.header, 22.0, 700);
            hdr.badge(
                base + 12,
                BadgeDesc::tag(s.fmt_level_up_level_badge(vm.level)).variant(BadgeVariant::Primary),
            );
        });
        v.text_muted(base + 13, s.level_up_hint, 13.0);

        v.row_start(base + 20, 12.0, |cards_row| {
            for card in &vm.cards {
                let card_base = base + 40 + (card.index as u64) * 20;
                let badge_variant = match card.category {
                    UpgradeCardCategory::Weapon => BadgeVariant::Primary,
                    UpgradeCardCategory::Passive => BadgeVariant::Neutral,
                    UpgradeCardCategory::Evolution => BadgeVariant::Warning,
                    UpgradeCardCategory::Heal => BadgeVariant::Success,
                };
                let card_desc = RawNodeDesc::container()
                    .column()
                    .width(Dim::px(224.0))
                    .padding(Edges::all(14.0))
                    .gap(8.0)
                    .radius(6.0)
                    .fill_token(u32::from(Token::CARD_BG.raw()))
                    .border(u32::from(Token::CARD_BORDER.raw()), 1.0);

                cards_row.container(card_base, card_desc, |c| {
                    c.row_between(card_base + 1, |top| {
                        top.badge(
                            card_base + 2,
                            BadgeDesc::tag(card.category.badge_label_for_locale(vm.locale))
                                .variant(badge_variant),
                        );
                        top.badge(
                            card_base + 3,
                            BadgeDesc::tag(card.level_badge.as_str())
                                .variant(BadgeVariant::Neutral),
                        );
                    });
                    c.text_primary(
                        card_base + 4,
                        format!("[{}] {}", card.icon_code, card.title),
                        15.0,
                        700,
                    );
                    c.text_muted(card_base + 5, card.description.as_str(), 12.0);
                    c.spacer(card_base + 6);

                    let btn_variant = if card.is_evolution {
                        ButtonVariant::Primary
                    } else {
                        ButtonVariant::Secondary
                    };
                    let btn = ButtonDesc::new(Rect::ZERO, s.fmt_btn_select_card(card.hotkey_label))
                        .with_variant(btn_variant)
                        .with_size(ButtonSize::Md);
                    c.button_action(
                        CARD_KEYS[card.index],
                        btn,
                        UiAction::SelectUpgrade(card.index),
                    );
                });
            }
        });
    });
}

/// 构建暂停菜单界面。
fn build_pause_menu(vm: &PauseMenuViewModel, view: &mut ViewBuilder<'_>) {
    let base = widget_keys::LAYOUT_BASE + 800;
    let s = SurvivorStrings::for_locale(vm.locale);
    centered_modal_shell(view, base, 420.0, |v| {
        v.text_accent(base + 10, vm.title, 24.0, 700);
        v.text_muted(
            base + 11,
            s.fmt_pause_stats_elapsed(&vm.elapsed_text, &vm.stats_summary),
            13.0,
        );
        v.badge(
            base + 12,
            BadgeDesc::tag(vm.audio_status_text.as_str()).variant(BadgeVariant::Neutral),
        );

        v.divider(base + 13, DividerDesc::horizontal(Rect::ZERO));

        v.column(base + 20, |col| {
            let resume_btn = ButtonDesc::new(Rect::ZERO, s.btn_resume)
                .with_variant(ButtonVariant::Primary)
                .with_size(ButtonSize::Lg);
            col.button_action(
                widget_keys::BTN_RESUME_GAME,
                resume_btn,
                UiAction::ResumeGame,
            );

            let mute_btn = ButtonDesc::new(Rect::ZERO, vm.mute_button_text)
                .with_variant(ButtonVariant::Secondary)
                .with_size(ButtonSize::Md);
            col.button_action(widget_keys::BTN_TOGGLE_MUTE, mute_btn, UiAction::ToggleMute);

            let lang_btn = ButtonDesc::new(Rect::ZERO, vm.language_button_text.as_str())
                .with_variant(ButtonVariant::Secondary)
                .with_size(ButtonSize::Md);
            col.button(widget_keys::BTN_CYCLE_LANGUAGE, lang_btn);

            let restart_btn = ButtonDesc::new(Rect::ZERO, s.btn_restart)
                .with_variant(ButtonVariant::Secondary)
                .with_size(ButtonSize::Md);
            col.button_action(
                widget_keys::BTN_RESTART_GAME,
                restart_btn,
                UiAction::RestartGame,
            );

            let title_btn = ButtonDesc::new(Rect::ZERO, s.btn_return_title)
                .with_variant(ButtonVariant::Subtle)
                .with_size(ButtonSize::Md);
            col.button_action(
                widget_keys::BTN_RETURN_TITLE,
                title_btn,
                UiAction::ReturnToTitle,
            );

            let quit_btn = ButtonDesc::new(Rect::ZERO, s.btn_quit)
                .with_variant(ButtonVariant::Danger)
                .with_size(ButtonSize::Sm);
            col.button_action(widget_keys::BTN_QUIT_APP, quit_btn, UiAction::QuitApp);
        });
    });
}

/// 构建胜利或死亡结算页。
fn build_summary_screen(vm: &SummaryViewModel, view: &mut ViewBuilder<'_>) {
    let base = widget_keys::LAYOUT_BASE + 950;
    let s = SurvivorStrings::for_locale(vm.locale);
    centered_modal_shell(view, base, 540.0, |v| {
        let title_badge_variant = if vm.victory {
            BadgeVariant::Success
        } else {
            BadgeVariant::Error
        };
        v.row_between(base + 10, |hdr| {
            hdr.text_accent(base + 11, vm.title, 26.0, 700);
            hdr.badge(
                base + 12,
                BadgeDesc::tag(s.fmt_hud_wave_badge(vm.wave)).variant(title_badge_variant),
            );
        });
        v.text_muted(base + 13, vm.subtitle, 13.0);

        v.divider(base + 14, DividerDesc::horizontal(Rect::ZERO));

        v.row_between(base + 20, |stats| {
            stats.text_primary(
                base + 21,
                s.fmt_summary_survival(&vm.survival_time_text),
                14.0,
                600,
            );
            stats.text_primary(base + 22, s.fmt_summary_kills(vm.kills), 14.0, 600);
            stats.text_primary(base + 23, s.fmt_summary_level(vm.level), 14.0, 600);
        });

        v.divider(base + 24, DividerDesc::horizontal(Rect::ZERO));

        v.text_primary(base + 30, s.summary_final_build, 15.0, 600);
        v.row_wrap(base + 31, 6.0, |row| {
            if vm.final_weapons.is_empty() {
                row.text_muted(base + 32, s.summary_no_weapons, 12.0);
            } else {
                for (idx, weapon) in vm.final_weapons.iter().enumerate() {
                    row.badge(
                        base + 40 + idx as u64,
                        BadgeDesc::tag(weapon.as_str()).variant(BadgeVariant::Primary),
                    );
                }
            }
        });
        v.row_wrap(base + 60, 6.0, |row| {
            if vm.final_passives.is_empty() {
                row.text_muted(base + 61, s.summary_no_passives, 12.0);
            } else {
                for (idx, passive) in vm.final_passives.iter().enumerate() {
                    row.badge(
                        base + 70 + idx as u64,
                        BadgeDesc::tag(passive.as_str()).variant(BadgeVariant::Neutral),
                    );
                }
            }
        });

        v.divider(base + 90, DividerDesc::horizontal(Rect::ZERO));

        v.row_center(base + 91, 12.0, |actions| {
            let restart_btn = ButtonDesc::new(Rect::ZERO, s.btn_play_again)
                .with_variant(ButtonVariant::Primary)
                .with_size(ButtonSize::Lg);
            actions.button_action(
                widget_keys::BTN_RESTART_GAME,
                restart_btn,
                UiAction::RestartGame,
            );

            let menu_btn = ButtonDesc::new(Rect::ZERO, s.btn_main_menu)
                .with_variant(ButtonVariant::Secondary)
                .with_size(ButtonSize::Lg);
            actions.button_action(
                widget_keys::BTN_RETURN_TITLE,
                menu_btn,
                UiAction::ReturnToTitle,
            );
        });
    });
}

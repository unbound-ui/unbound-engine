//! 严格消费冻结契约 [`HudSnapshot`] 派生的纯 CPU 多语言界面视图模型。

use unbound_engine_core::{
    GamePhase, HudSnapshot, PassiveKind, PassiveSlotHud, UpgradeCard, UpgradeChoice, WeaponKind,
    WeaponSlotHud,
};
use unbound_i18n::{Locale, global_locale};

use crate::i18n::{LocalePreference, SurvivorStrings};
use crate::input::DashCooldownHud;

/// 标准单局生存目标倒计时（5 分钟 = 300 秒）。
pub const SURVIVAL_TARGET_SECS: f32 = 300.0;

/// 超武进化判定等级阈值（达到或超过该等级视为超武进化形态）。
pub const EVOLUTION_LEVEL_THRESHOLD: u8 = 6;

/// 标题主菜单键位说明条目。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlHintItem {
    /// 键位组合标签。
    pub keys: &'static str,
    /// 对应操作说明。
    pub action: &'static str,
}

/// 标题主菜单视图模型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TitleMenuViewModel {
    /// 主标题文案。
    pub title: &'static str,
    /// 副标题说明。
    pub subtitle: &'static str,
    /// 键位区标题。
    pub controls_heading: &'static str,
    /// 键位提示列表。
    pub controls: Vec<ControlHintItem>,
    /// 核心玩法区标题。
    pub mechanics_heading: &'static str,
    /// 核心玩法机制摘要列表。
    pub mechanics: Vec<&'static str>,
    /// 开始游戏按钮文案。
    pub start_button_text: &'static str,
    /// 语言切换按钮文案。
    pub language_button_text: String,
}

impl TitleMenuViewModel {
    /// 按指定语种与语言偏好构建本地化标题主菜单视图模型。
    #[must_use]
    pub fn for_locale(locale: Locale, preference: LocalePreference) -> Self {
        let s = SurvivorStrings::for_locale(locale);
        let current_lang = preference.display_label(locale);
        let language_button_text = s.fmt_btn_cycle_language(&current_lang, s.language_label);
        Self {
            title: s.title_heading,
            subtitle: s.title_subtitle,
            controls_heading: s.section_controls,
            controls: vec![
                ControlHintItem {
                    keys: s.ctrl_move_keys,
                    action: s.ctrl_move_action,
                },
                ControlHintItem {
                    keys: s.ctrl_dash_keys,
                    action: s.ctrl_dash_action,
                },
                ControlHintItem {
                    keys: s.ctrl_pause_keys,
                    action: s.ctrl_pause_action,
                },
                ControlHintItem {
                    keys: s.ctrl_card_keys,
                    action: s.ctrl_card_action,
                },
            ],
            mechanics_heading: s.section_core_loop,
            mechanics: vec![s.mechanic_1, s.mechanic_2, s.mechanic_3, s.mechanic_4],
            start_button_text: s.btn_start_run,
            language_button_text,
        }
    }
}

impl Default for TitleMenuViewModel {
    fn default() -> Self {
        Self::for_locale(global_locale(), LocalePreference::Auto)
    }
}

/// 武器槽位 HUD 视图项。
#[derive(Debug, Clone, PartialEq)]
pub struct WeaponSlotView {
    /// 原始武器枚举。
    pub kind: WeaponKind,
    /// 紧凑图标代码（用于徽章展示）。
    pub icon_code: &'static str,
    /// 展示名称。
    pub name: &'static str,
    /// 当前等级。
    pub level: u8,
    /// 是否处于超武进化形态。
    pub evolved: bool,
    /// 冷却完成进度（`0.0..=1.0`）。
    pub cooldown_ratio: f32,
}

/// 被动槽位 HUD 视图项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PassiveSlotView {
    /// 原始被动枚举。
    pub kind: PassiveKind,
    /// 紧凑图标代码。
    pub icon_code: &'static str,
    /// 展示名称。
    pub name: &'static str,
    /// 当前等级。
    pub level: u8,
}

/// Boss 专属血条视图模型。
#[derive(Debug, Clone, PartialEq)]
pub struct BossBarView {
    /// Boss 血条标题。
    pub title: &'static str,
    /// 归一化生命比例（`0.0..=1.0`）。
    pub hp_ratio: f32,
    /// 百分比展示文案（如 `"74%"`）。
    pub hp_percent_text: String,
}

/// 局内实时 HUD 视图模型。
#[derive(Debug, Clone, PartialEq)]
pub struct HudViewModel {
    /// 生命值比例（`0.0..=1.0`）。
    pub hp_ratio: f32,
    /// 生命值数值文案（如 `"HP 82 / 100"`）。
    pub hp_text: String,
    /// 经验值比例（`0.0..=1.0`）。
    pub xp_ratio: f32,
    /// 经验值与等级文案（如 `"LV 4  12 / 30 XP"`）。
    pub xp_text: String,
    /// 当前等级。
    pub level: u32,
    /// 当前波次。
    pub wave: u32,
    /// 5 分钟倒计时格式化文案（`MM:SS`）。
    pub countdown_text: String,
    /// 累计击杀数。
    pub kills: u32,
    /// 冲刺冷却指示快照。
    pub dash: DashCooldownHud,
    /// 冲刺状态文案。
    pub dash_text: String,
    /// 当前武器栏列表。
    pub weapons: Vec<WeaponSlotView>,
    /// 当前被动栏列表。
    pub passives: Vec<PassiveSlotView>,
    /// Boss 专属血条（仅 Boss 存活时为 `Some`）。
    pub boss_bar: Option<BossBarView>,
    /// 当前生效语种。
    pub locale: Locale,
}

/// 升级卡片语义分类。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UpgradeCardCategory {
    /// 常规武器新增或升级。
    Weapon,
    /// 被动属性增益。
    Passive,
    /// 超武进化卡片。
    Evolution,
    /// 生命值恢复卡片。
    Heal,
}

impl UpgradeCardCategory {
    /// 返回英文默认徽章标签。
    #[must_use]
    pub const fn badge_label(self) -> &'static str {
        self.badge_label_for_locale(Locale::EnUs)
    }

    /// 返回指定语种的徽章标签。
    #[must_use]
    pub const fn badge_label_for_locale(self, locale: Locale) -> &'static str {
        let s = SurvivorStrings::for_locale(locale);
        match self {
            Self::Weapon => s.cat_weapon,
            Self::Passive => s.cat_passive,
            Self::Evolution => s.cat_evolution,
            Self::Heal => s.cat_heal,
        }
    }
}

/// 单张升级三选一卡片视图模型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpgradeCardView {
    /// 对应提交给 `UiAction::SelectUpgrade` 的索引（`0..=2`）。
    pub index: usize,
    /// 快捷键提示文本（`"[1]"` / `"[2]"` / `"[3]"`）。
    pub hotkey_label: &'static str,
    /// 卡片分类。
    pub category: UpgradeCardCategory,
    /// 紧凑图标代码。
    pub icon_code: &'static str,
    /// 卡片标题。
    pub title: String,
    /// 效果描述。
    pub description: String,
    /// 目标等级徽章文案。
    pub level_badge: String,
    /// 是否为超武进化。
    pub is_evolution: bool,
}

/// 升级三选一弹卡视图模型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LevelUpViewModel {
    /// 弹窗标题。
    pub header: &'static str,
    /// 当前角色等级。
    pub level: u32,
    /// 候选卡片列表（最多 3 张）。
    pub cards: Vec<UpgradeCardView>,
    /// 当前生效语种。
    pub locale: Locale,
}

/// 暂停菜单视图模型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PauseMenuViewModel {
    /// 标题。
    pub title: &'static str,
    /// 音频状态文案。
    pub audio_status_text: String,
    /// 静音按钮文案。
    pub mute_button_text: &'static str,
    /// 语言切换按钮文案。
    pub language_button_text: String,
    /// 当前已存活时间文案。
    pub elapsed_text: String,
    /// 当前波次与击杀摘要。
    pub stats_summary: String,
    /// 当前生效语种。
    pub locale: Locale,
}

/// 胜利 / 死亡结算页视图模型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SummaryViewModel {
    /// 是否为胜利结局。
    pub victory: bool,
    /// 结果主标题。
    pub title: &'static str,
    /// 结果副标题。
    pub subtitle: &'static str,
    /// 生存时长格式化文案（`MM:SS`）。
    pub survival_time_text: String,
    /// 累计击杀数。
    pub kills: u32,
    /// 最终等级。
    pub level: u32,
    /// 最终波次。
    pub wave: u32,
    /// 最终构筑武器摘要列表。
    pub final_weapons: Vec<String>,
    /// 最终构筑被动摘要列表。
    pub final_passives: Vec<String>,
    /// 当前生效语种。
    pub locale: Locale,
}

/// 返回武器在指定语种下的展示名称。
#[must_use]
pub const fn weapon_display_name_for_locale(kind: WeaponKind, locale: Locale) -> &'static str {
    let s = SurvivorStrings::for_locale(locale);
    match kind {
        WeaponKind::ArcBolt => s.weapon_arc_bolt,
        WeaponKind::OrbitBlade => s.weapon_orbit_blade,
        WeaponKind::PulseNova => s.weapon_pulse_nova,
        WeaponKind::PiercingLance => s.weapon_piercing_lance,
        WeaponKind::MeteorOrb => s.weapon_meteor_orb,
    }
}

/// 返回武器的人类可读英文名称。
#[must_use]
pub const fn weapon_display_name(kind: WeaponKind) -> &'static str {
    weapon_display_name_for_locale(kind, Locale::EnUs)
}

/// 返回武器的紧凑图标代码。
#[must_use]
pub const fn weapon_icon_code(kind: WeaponKind) -> &'static str {
    match kind {
        WeaponKind::ArcBolt => "ARC",
        WeaponKind::OrbitBlade => "ORB",
        WeaponKind::PulseNova => "PLS",
        WeaponKind::PiercingLance => "LNC",
        WeaponKind::MeteorOrb => "MTR",
    }
}

/// 返回被动增益在指定语种下的展示名称。
#[must_use]
pub const fn passive_display_name_for_locale(kind: PassiveKind, locale: Locale) -> &'static str {
    let s = SurvivorStrings::for_locale(locale);
    match kind {
        PassiveKind::Vitality => s.passive_vitality,
        PassiveKind::Swiftness => s.passive_swiftness,
        PassiveKind::Might => s.passive_might,
        PassiveKind::Haste => s.passive_haste,
        PassiveKind::Magnet => s.passive_magnet,
        PassiveKind::Armor => s.passive_armor,
    }
}

/// 返回被动增益的人类可读英文名称。
#[must_use]
pub const fn passive_display_name(kind: PassiveKind) -> &'static str {
    passive_display_name_for_locale(kind, Locale::EnUs)
}

/// 返回被动增益的紧凑图标代码。
#[must_use]
pub const fn passive_icon_code(kind: PassiveKind) -> &'static str {
    match kind {
        PassiveKind::Vitality => "VIT",
        PassiveKind::Swiftness => "SWF",
        PassiveKind::Might => "MGT",
        PassiveKind::Haste => "HST",
        PassiveKind::Magnet => "MAG",
        PassiveKind::Armor => "ARM",
    }
}

/// 返回升级卡片在指定语种下的标题与描述。
#[must_use]
fn upgrade_card_copy(
    card: &UpgradeCard,
    evolution: bool,
    locale: Locale,
) -> (&'static str, &'static str) {
    let s = SurvivorStrings::for_locale(locale);
    match card.choice {
        UpgradeChoice::Weapon(kind) => {
            if evolution {
                match kind {
                    WeaponKind::ArcBolt => (s.evo_storm_tempest, s.evo_storm_tempest_desc),
                    WeaponKind::OrbitBlade => (s.evo_phantom_sawstorm, s.evo_phantom_sawstorm_desc),
                    WeaponKind::MeteorOrb => {
                        (s.evo_cataclysm_barrage, s.evo_cataclysm_barrage_desc)
                    }
                    WeaponKind::PulseNova => (s.weapon_pulse_nova, s.weapon_pulse_nova_desc),
                    WeaponKind::PiercingLance => {
                        (s.weapon_piercing_lance, s.weapon_piercing_lance_desc)
                    }
                }
            } else {
                match kind {
                    WeaponKind::ArcBolt => (s.weapon_arc_bolt, s.weapon_arc_bolt_desc),
                    WeaponKind::OrbitBlade => (s.weapon_orbit_blade, s.weapon_orbit_blade_desc),
                    WeaponKind::PulseNova => (s.weapon_pulse_nova, s.weapon_pulse_nova_desc),
                    WeaponKind::PiercingLance => {
                        (s.weapon_piercing_lance, s.weapon_piercing_lance_desc)
                    }
                    WeaponKind::MeteorOrb => (s.weapon_meteor_orb, s.weapon_meteor_orb_desc),
                }
            }
        }
        UpgradeChoice::Passive(kind) => match kind {
            PassiveKind::Vitality => (s.passive_vitality_card, s.passive_vitality_desc),
            PassiveKind::Swiftness => (s.passive_swiftness_card, s.passive_swiftness_desc),
            PassiveKind::Might => (s.passive_might_card, s.passive_might_desc),
            PassiveKind::Haste => (s.passive_haste_card, s.passive_haste_desc),
            PassiveKind::Magnet => (s.passive_magnet_card, s.passive_magnet_desc),
            PassiveKind::Armor => (s.passive_armor_card, s.passive_armor_desc),
        },
        UpgradeChoice::Heal => (s.heal_title, s.heal_desc),
    }
}

/// 将秒数格式化为 `MM:SS`（负数或非有限值安全钳制为 `00:00`）。
#[must_use]
pub fn format_mm_ss(seconds: f32) -> String {
    let clamped = if seconds.is_finite() && seconds > 0.0 {
        seconds.floor() as u32
    } else {
        0
    };
    let mins = clamped / 60;
    let secs = clamped % 60;
    format!("{mins:02}:{secs:02}")
}

/// 计算 5 分钟倒计时剩余文案（`MM:SS`）。
#[must_use]
pub fn format_countdown(elapsed_secs: f32, target_secs: f32) -> String {
    let safe_target = if target_secs.is_finite() && target_secs > 0.0 {
        target_secs
    } else {
        SURVIVAL_TARGET_SECS
    };
    let safe_elapsed = if elapsed_secs.is_finite() && elapsed_secs > 0.0 {
        elapsed_secs
    } else {
        0.0
    };
    let remaining = (safe_target - safe_elapsed).max(0.0);
    format_mm_ss(remaining)
}

/// 判断单张升级卡片是否为超武进化形态。
#[must_use]
pub const fn is_evolution_card(card: &UpgradeCard) -> bool {
    if !matches!(card.choice, UpgradeChoice::Weapon(_)) {
        return false;
    }
    card.is_evolution || card.next_level >= EVOLUTION_LEVEL_THRESHOLD
}

/// 按全局语种从 [`HudSnapshot`] 与冲刺状态构建局内 HUD 视图模型。
#[must_use]
pub fn build_hud_view_model(hud: &HudSnapshot, dash: DashCooldownHud) -> HudViewModel {
    build_hud_view_model_for_locale(hud, dash, global_locale())
}

/// 按指定语种从 [`HudSnapshot`] 与冲刺状态构建局内 HUD 视图模型。
#[must_use]
pub fn build_hud_view_model_for_locale(
    hud: &HudSnapshot,
    dash: DashCooldownHud,
    locale: Locale,
) -> HudViewModel {
    let s = SurvivorStrings::for_locale(locale);
    let max_hp = if hud.player_max_hp.is_finite() && hud.player_max_hp > 0.0 {
        hud.player_max_hp
    } else {
        1.0
    };
    let cur_hp = if hud.player_hp.is_finite() {
        hud.player_hp.clamp(0.0, max_hp)
    } else {
        0.0
    };
    let hp_ratio = (cur_hp / max_hp).clamp(0.0, 1.0);

    let xp_next = hud.xp_next.max(1);
    let xp_ratio = (hud.xp_current as f32 / xp_next as f32).clamp(0.0, 1.0);

    let dash_text = if dash.ready {
        String::from(s.dash_ready)
    } else {
        let secs = format!("{:.1}", dash.remaining_secs);
        s.fmt_dash_cooldown(&secs)
    };

    let weapons = hud
        .weapons
        .iter()
        .map(|slot| weapon_slot_to_view(slot, locale))
        .collect();
    let passives = hud
        .passives
        .iter()
        .map(|slot| passive_slot_to_view(slot, locale))
        .collect();
    let boss_bar = hud
        .boss_hp_ratio
        .filter(|ratio| ratio.is_finite())
        .map(|ratio| {
            let clamped = ratio.clamp(0.0, 1.0);
            let pct = (clamped * 100.0).round() as u32;
            BossBarView {
                title: s.boss_title,
                hp_ratio: clamped,
                hp_percent_text: format!("{pct}%"),
            }
        });

    HudViewModel {
        hp_ratio,
        hp_text: s.fmt_hud_hp(cur_hp.round() as u32, max_hp.round() as u32),
        xp_ratio,
        xp_text: s.fmt_hud_xp(hud.xp_current, hud.level, hud.xp_next),
        level: hud.level,
        wave: hud.wave,
        countdown_text: format_countdown(hud.elapsed_secs, SURVIVAL_TARGET_SECS),
        kills: hud.kills,
        dash,
        dash_text,
        weapons,
        passives,
        boss_bar,
        locale,
    }
}

/// 按全局语种从 [`HudSnapshot`] 构建升级三选一弹卡视图模型。
#[must_use]
pub fn build_level_up_view_model(hud: &HudSnapshot) -> LevelUpViewModel {
    build_level_up_view_model_for_locale(hud, global_locale())
}

/// 按指定语种从 [`HudSnapshot`] 构建升级三选一弹卡视图模型。
#[must_use]
pub fn build_level_up_view_model_for_locale(hud: &HudSnapshot, locale: Locale) -> LevelUpViewModel {
    const HOTKEYS: [&str; 3] = ["[1]", "[2]", "[3]"];
    let s = SurvivorStrings::for_locale(locale);

    let cards = hud
        .upgrade_cards
        .iter()
        .take(3)
        .enumerate()
        .map(|(index, card)| {
            let evolution = is_evolution_card(card);
            let (category, icon_code) = match card.choice {
                UpgradeChoice::Weapon(kind) => (
                    if evolution {
                        UpgradeCardCategory::Evolution
                    } else {
                        UpgradeCardCategory::Weapon
                    },
                    weapon_icon_code(kind),
                ),
                UpgradeChoice::Passive(kind) => {
                    (UpgradeCardCategory::Passive, passive_icon_code(kind))
                }
                UpgradeChoice::Heal => (UpgradeCardCategory::Heal, "HP+"),
            };

            let (title, description) = upgrade_card_copy(card, evolution, locale);

            let level_badge = if evolution {
                String::from(s.badge_evo)
            } else if card.next_level == 0 {
                String::from(s.badge_instant)
            } else {
                s.fmt_hud_level_badge(card.next_level)
            };

            UpgradeCardView {
                index,
                hotkey_label: HOTKEYS[index],
                category,
                icon_code,
                title: String::from(title),
                description: String::from(description),
                level_badge,
                is_evolution: evolution,
            }
        })
        .collect();

    LevelUpViewModel {
        header: s.level_up_header,
        level: hud.level,
        cards,
        locale,
    }
}

/// 按全局语种构建暂停菜单视图模型。
#[must_use]
pub fn build_pause_view_model(
    hud: &HudSnapshot,
    master_volume: f32,
    muted: bool,
) -> PauseMenuViewModel {
    build_pause_view_model_for_locale(
        hud,
        master_volume,
        muted,
        global_locale(),
        LocalePreference::Auto,
    )
}

/// 按指定语种与语言偏好构建暂停菜单视图模型。
#[must_use]
pub fn build_pause_view_model_for_locale(
    hud: &HudSnapshot,
    master_volume: f32,
    muted: bool,
    locale: Locale,
    preference: LocalePreference,
) -> PauseMenuViewModel {
    let s = SurvivorStrings::for_locale(locale);
    let volume_pct = if master_volume.is_finite() {
        (master_volume.clamp(0.0, 1.0) * 100.0).round() as u32
    } else {
        0
    };
    let audio_status_text = if muted {
        String::from(s.pause_audio_muted)
    } else {
        s.fmt_pause_audio_volume(volume_pct)
    };
    let mute_button_text = if muted { s.pause_unmute } else { s.pause_mute };
    let current_lang = preference.display_label(locale);
    let language_button_text = s.fmt_btn_cycle_language(&current_lang, s.language_label);

    PauseMenuViewModel {
        title: s.pause_title,
        audio_status_text,
        mute_button_text,
        language_button_text,
        elapsed_text: format_mm_ss(hud.elapsed_secs),
        stats_summary: s.fmt_pause_stats(hud.kills, hud.level, hud.wave),
        locale,
    }
}

/// 按全局语种构建胜利或死亡结算页视图模型。
#[must_use]
pub fn build_summary_view_model(hud: &HudSnapshot) -> SummaryViewModel {
    build_summary_view_model_for_locale(hud, global_locale())
}

/// 按指定语种构建胜利或死亡结算页视图模型。
#[must_use]
pub fn build_summary_view_model_for_locale(hud: &HudSnapshot, locale: Locale) -> SummaryViewModel {
    let s = SurvivorStrings::for_locale(locale);
    let victory = hud.phase == GamePhase::Victory;
    let final_weapons = hud
        .weapons
        .iter()
        .map(|slot| {
            let name = weapon_display_name_for_locale(slot.kind, locale);
            if slot.level >= EVOLUTION_LEVEL_THRESHOLD {
                s.fmt_summary_weapon_evo_item(slot.level, name)
            } else {
                s.fmt_summary_weapon_item(slot.level, name)
            }
        })
        .collect();

    let final_passives = hud
        .passives
        .iter()
        .map(|slot| {
            let name = passive_display_name_for_locale(slot.kind, locale);
            s.fmt_summary_passive_item(slot.level, name)
        })
        .collect();

    SummaryViewModel {
        victory,
        title: if victory {
            s.summary_victory_title
        } else {
            s.summary_defeat_title
        },
        subtitle: if victory {
            s.summary_victory_subtitle
        } else {
            s.summary_defeat_subtitle
        },
        survival_time_text: format_mm_ss(hud.elapsed_secs),
        kills: hud.kills,
        level: hud.level,
        wave: hud.wave,
        final_weapons,
        final_passives,
        locale,
    }
}

/// 将单条武器 HUD 槽位转换为视图项。
fn weapon_slot_to_view(slot: &WeaponSlotHud, locale: Locale) -> WeaponSlotView {
    let cooldown_ratio = if slot.cooldown_ratio.is_finite() {
        slot.cooldown_ratio.clamp(0.0, 1.0)
    } else {
        0.0
    };
    WeaponSlotView {
        kind: slot.kind,
        icon_code: weapon_icon_code(slot.kind),
        name: weapon_display_name_for_locale(slot.kind, locale),
        level: slot.level,
        evolved: slot.level >= EVOLUTION_LEVEL_THRESHOLD,
        cooldown_ratio,
    }
}

/// 将单条被动 HUD 槽位转换为视图项。
fn passive_slot_to_view(slot: &PassiveSlotHud, locale: Locale) -> PassiveSlotView {
    PassiveSlotView {
        kind: slot.kind,
        icon_code: passive_icon_code(slot.kind),
        name: passive_display_name_for_locale(slot.kind, locale),
        level: slot.level,
    }
}

//! 严格消费冻结契约 [`HudSnapshot`] 派生的纯 CPU 界面视图模型。

use unbound_engine_core::{
    GamePhase, HudSnapshot, PassiveKind, PassiveSlotHud, UpgradeCard, UpgradeChoice, WeaponKind,
    WeaponSlotHud,
};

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
    /// 键位提示列表。
    pub controls: Vec<ControlHintItem>,
    /// 核心玩法机制摘要列表。
    pub mechanics: Vec<&'static str>,
}

impl Default for TitleMenuViewModel {
    fn default() -> Self {
        Self {
            title: "UNBOUND SURVIVOR",
            subtitle: "Hold the arena for 5 minutes, evolve your build, and defeat the Boss.",
            controls: vec![
                ControlHintItem {
                    keys: "WASD / Arrows",
                    action: "360-degree movement",
                },
                ControlHintItem {
                    keys: "Space",
                    action: "Dash burst / Confirm",
                },
                ControlHintItem {
                    keys: "Esc",
                    action: "Pause or resume",
                },
                ControlHintItem {
                    keys: "1 / 2 / 3",
                    action: "Pick upgrade card",
                },
            ],
            mechanics: vec![
                "Weapons fire automatically while you dodge incoming waves.",
                "Collect XP gems to level up and choose 1 of 3 upgrades.",
                "Max out weapons and passives to unlock evolved forms.",
                "Survive the 05:00 countdown and bring down the final Boss.",
            ],
        }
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
    /// 生命值数值文案（如 `"82 / 100"`）。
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
    /// 冲刺状态文案（如 `"DASH READY"` 或 `"DASH 1.2s"`）。
    pub dash_text: String,
    /// 当前武器栏列表。
    pub weapons: Vec<WeaponSlotView>,
    /// 当前被动栏列表。
    pub passives: Vec<PassiveSlotView>,
    /// Boss 专属血条（仅 Boss 存活时为 `Some`）。
    pub boss_bar: Option<BossBarView>,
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
    /// 返回英文徽章标签。
    #[must_use]
    pub const fn badge_label(self) -> &'static str {
        match self {
            Self::Weapon => "WEAPON",
            Self::Passive => "PASSIVE",
            Self::Evolution => "EVOLUTION",
            Self::Heal => "HEAL",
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
    /// 目标等级徽章文案（如 `"LV 3"`、`"EVO"` 或 `"INSTANT"`）。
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
}

/// 暂停菜单视图模型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PauseMenuViewModel {
    /// 标题。
    pub title: &'static str,
    /// 音频状态文案（如 `"Audio: 80%"` 或 `"Audio: Muted"`）。
    pub audio_status_text: String,
    /// 静音按钮文案。
    pub mute_button_text: &'static str,
    /// 当前已存活时间文案。
    pub elapsed_text: String,
    /// 当前波次与击杀摘要。
    pub stats_summary: String,
}

/// 胜利 / 死亡结算页视图模型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SummaryViewModel {
    /// 是否为胜利结局。
    pub victory: bool,
    /// 结果主标题（`"VICTORY"` 或 `"DEFEAT"`）。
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
}

/// 返回武器的人类可读英文名称。
#[must_use]
pub const fn weapon_display_name(kind: WeaponKind) -> &'static str {
    match kind {
        WeaponKind::ArcBolt => "Arc Bolt",
        WeaponKind::OrbitBlade => "Orbit Blade",
        WeaponKind::PulseNova => "Pulse Nova",
        WeaponKind::PiercingLance => "Piercing Lance",
        WeaponKind::MeteorOrb => "Meteor Orb",
    }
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

/// 返回被动增益的人类可读英文名称。
#[must_use]
pub const fn passive_display_name(kind: PassiveKind) -> &'static str {
    match kind {
        PassiveKind::Vitality => "Vitality",
        PassiveKind::Swiftness => "Swiftness",
        PassiveKind::Might => "Might",
        PassiveKind::Haste => "Haste",
        PassiveKind::Magnet => "Magnet",
        PassiveKind::Armor => "Armor",
    }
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
pub fn is_evolution_card(card: &UpgradeCard) -> bool {
    if !matches!(card.choice, UpgradeChoice::Weapon(_)) {
        return false;
    }
    if card.next_level >= EVOLUTION_LEVEL_THRESHOLD {
        return true;
    }
    let lower_title = card.title.to_ascii_lowercase();
    lower_title.contains("evolv")
        || lower_title.contains("super")
        || lower_title.contains("overdrive")
}

/// 从 [`HudSnapshot`] 与冲刺状态构建局内 HUD 视图模型。
#[must_use]
pub fn build_hud_view_model(hud: &HudSnapshot, dash: DashCooldownHud) -> HudViewModel {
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
        String::from("DASH READY [Space]")
    } else {
        format!("DASH {:.1}s", dash.remaining_secs)
    };

    let weapons = hud.weapons.iter().map(weapon_slot_to_view).collect();
    let passives = hud.passives.iter().map(passive_slot_to_view).collect();
    let boss_bar = hud
        .boss_hp_ratio
        .filter(|ratio| ratio.is_finite())
        .map(|ratio| {
            let clamped = ratio.clamp(0.0, 1.0);
            let pct = (clamped * 100.0).round() as u32;
            BossBarView {
                title: "BOSS",
                hp_ratio: clamped,
                hp_percent_text: format!("{pct}%"),
            }
        });

    HudViewModel {
        hp_ratio,
        hp_text: format!("HP {} / {}", cur_hp.round() as u32, max_hp.round() as u32),
        xp_ratio,
        xp_text: format!("LV {}  {} / {} XP", hud.level, hud.xp_current, hud.xp_next),
        level: hud.level,
        wave: hud.wave,
        countdown_text: format_countdown(hud.elapsed_secs, SURVIVAL_TARGET_SECS),
        kills: hud.kills,
        dash,
        dash_text,
        weapons,
        passives,
        boss_bar,
    }
}

/// 从 [`HudSnapshot`] 构建升级三选一弹卡视图模型。
#[must_use]
pub fn build_level_up_view_model(hud: &HudSnapshot) -> LevelUpViewModel {
    const HOTKEYS: [&str; 3] = ["[1]", "[2]", "[3]"];

    let cards = hud
        .upgrade_cards
        .iter()
        .take(3)
        .enumerate()
        .map(|(index, card)| {
            let evolution = is_evolution_card(card);
            let (category, icon_code, fallback_title) = match card.choice {
                UpgradeChoice::Weapon(kind) => (
                    if evolution {
                        UpgradeCardCategory::Evolution
                    } else {
                        UpgradeCardCategory::Weapon
                    },
                    weapon_icon_code(kind),
                    weapon_display_name(kind),
                ),
                UpgradeChoice::Passive(kind) => (
                    UpgradeCardCategory::Passive,
                    passive_icon_code(kind),
                    passive_display_name(kind),
                ),
                UpgradeChoice::Heal => (UpgradeCardCategory::Heal, "HP+", "Field Repair"),
            };

            let title = if card.title.trim().is_empty() {
                String::from(fallback_title)
            } else {
                card.title.clone()
            };

            let level_badge = if evolution {
                String::from("EVO")
            } else if card.next_level == 0 {
                String::from("INSTANT")
            } else {
                format!("LV {}", card.next_level)
            };

            UpgradeCardView {
                index,
                hotkey_label: HOTKEYS[index],
                category,
                icon_code,
                title,
                description: card.description.clone(),
                level_badge,
                is_evolution: evolution,
            }
        })
        .collect();

    LevelUpViewModel {
        header: "LEVEL UP - CHOOSE AN UPGRADE",
        level: hud.level,
        cards,
    }
}

/// 构建暂停菜单视图模型。
#[must_use]
pub fn build_pause_view_model(
    hud: &HudSnapshot,
    master_volume: f32,
    muted: bool,
) -> PauseMenuViewModel {
    let volume_pct = if master_volume.is_finite() {
        (master_volume.clamp(0.0, 1.0) * 100.0).round() as u32
    } else {
        0
    };
    let audio_status_text = if muted {
        String::from("Audio: Muted")
    } else {
        format!("Audio: {volume_pct}%")
    };
    let mute_button_text = if muted { "Unmute Audio" } else { "Mute Audio" };

    PauseMenuViewModel {
        title: "PAUSED",
        audio_status_text,
        mute_button_text,
        elapsed_text: format_mm_ss(hud.elapsed_secs),
        stats_summary: format!("Wave {} · LV {} · {} Kills", hud.wave, hud.level, hud.kills),
    }
}

/// 构建胜利或死亡结算页视图模型。
#[must_use]
pub fn build_summary_view_model(hud: &HudSnapshot) -> SummaryViewModel {
    let victory = hud.phase == GamePhase::Victory;
    let final_weapons = hud
        .weapons
        .iter()
        .map(|slot| {
            let name = weapon_display_name(slot.kind);
            if slot.level >= EVOLUTION_LEVEL_THRESHOLD {
                format!("{name} [EVO LV {}]", slot.level)
            } else {
                format!("{name} LV {}", slot.level)
            }
        })
        .collect();

    let final_passives = hud
        .passives
        .iter()
        .map(|slot| format!("{} LV {}", passive_display_name(slot.kind), slot.level))
        .collect();

    SummaryViewModel {
        victory,
        title: if victory { "VICTORY" } else { "DEFEAT" },
        subtitle: if victory {
            "Arena cleared! Your build survived the onslaught."
        } else {
            "Overwhelmed by the swarm. Refine your build and try again."
        },
        survival_time_text: format_mm_ss(hud.elapsed_secs),
        kills: hud.kills,
        level: hud.level,
        wave: hud.wave,
        final_weapons,
        final_passives,
    }
}

/// 将单条武器 HUD 槽位转换为视图项。
fn weapon_slot_to_view(slot: &WeaponSlotHud) -> WeaponSlotView {
    let cooldown_ratio = if slot.cooldown_ratio.is_finite() {
        slot.cooldown_ratio.clamp(0.0, 1.0)
    } else {
        0.0
    };
    WeaponSlotView {
        kind: slot.kind,
        icon_code: weapon_icon_code(slot.kind),
        name: weapon_display_name(slot.kind),
        level: slot.level,
        evolved: slot.level >= EVOLUTION_LEVEL_THRESHOLD,
        cooldown_ratio,
    }
}

/// 将单条被动 HUD 槽位转换为视图项。
fn passive_slot_to_view(slot: &PassiveSlotHud) -> PassiveSlotView {
    PassiveSlotView {
        kind: slot.kind,
        icon_code: passive_icon_code(slot.kind),
        name: passive_display_name(slot.kind),
        level: slot.level,
    }
}

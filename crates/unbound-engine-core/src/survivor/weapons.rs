//! 武器槽位、6 种被动词条属性聚合与三选一升级（含超武进化）卡片生成器。

use crate::contracts::{
    PassiveKind, PassiveSlotHud, UpgradeCard, UpgradeChoice, WeaponKind, WeaponSlotHud,
};
use crate::rng::DeterministicRng;
use crate::survivor::config::{
    ALL_PASSIVES, ALL_WEAPONS, EVOLVED_WEAPON_LEVEL, MAX_BASE_WEAPON_LEVEL, MAX_PASSIVE_LEVEL,
    SurvivorConfig, WeaponEvolutionKind, evolution_for_weapon,
};

/// 玩家当前已装备的单个武器槽位运行状态。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct WeaponState {
    /// 武器类型。
    pub kind: WeaponKind,
    /// 当前等级（`1..=5` 为基础等级，`6` 为超武进化形态）。
    pub level: u8,
    /// 距离下次自动触发的剩余冷却（秒）。
    pub cooldown_remaining: f32,
    /// 本次循环的总冷却时长（秒），用于计算 HUD 冷却进度。
    pub cooldown_duration: f32,
}

impl WeaponState {
    /// 创建指定武器的初始 1 级槽位。
    #[must_use]
    pub fn new(kind: WeaponKind) -> Self {
        let base_cd = base_weapon_cooldown(kind, 1);
        Self {
            kind,
            level: 1,
            cooldown_remaining: base_cd * 0.25,
            cooldown_duration: base_cd,
        }
    }

    /// 判断该武器是否已进化为超武。
    #[must_use]
    pub const fn is_evolved(self) -> bool {
        self.level >= EVOLVED_WEAPON_LEVEL
    }

    /// 返回超武类型（若已进化）。
    #[must_use]
    pub const fn evolution_kind(self) -> Option<WeaponEvolutionKind> {
        if self.is_evolved() {
            evolution_for_weapon(self.kind)
        } else {
            None
        }
    }

    /// 转为冻结契约中的 [`WeaponSlotHud`]。
    #[must_use]
    pub fn to_hud(self) -> WeaponSlotHud {
        let ratio = if self.cooldown_duration > 1e-4 {
            (1.0 - self.cooldown_remaining / self.cooldown_duration).clamp(0.0, 1.0)
        } else {
            1.0
        };
        WeaponSlotHud {
            kind: self.kind,
            level: self.level,
            cooldown_ratio: ratio,
        }
    }
}

/// 玩家已拥有的单个被动槽位状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PassiveState {
    /// 被动类型。
    pub kind: PassiveKind,
    /// 当前等级（`1..=5`）。
    pub level: u8,
}

impl PassiveState {
    /// 转为冻结契约中的 [`PassiveSlotHud`]。
    #[must_use]
    pub const fn to_hud(self) -> PassiveSlotHud {
        PassiveSlotHud {
            kind: self.kind,
            level: self.level,
        }
    }
}

/// 由全部 6 种被动词条实时聚合的玩家最终战斗属性。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ComputedPlayerStats {
    /// 最大生命值（由 `Vitality` 提升）。
    pub max_hp: f32,
    /// 移动速度（由 `Swiftness` 提升）。
    pub move_speed: f32,
    /// 冲刺冷却时间（由 `Swiftness` 略微缩减）。
    pub dash_cooldown: f32,
    /// 全局伤害倍率（由 `Might` 提升）。
    pub damage_multiplier: f32,
    /// 暴击概率（`0.0..=0.5`，由 `Might` 增益）。
    pub crit_chance: f32,
    /// 武器冷却倍率（越小越快，由 `Haste` 缩减）。
    pub cooldown_multiplier: f32,
    /// 武器与光环作用范围倍率（由 `Magnet` 协同放大）。
    pub area_multiplier: f32,
    /// 经验宝石磁铁吸附半径（由 `Magnet` 扩大）。
    pub pickup_radius: f32,
    /// 护甲固定减伤值（由 `Armor` 提升）。
    pub armor_flat: f32,
    /// 护甲百分比减伤（上限 55%，由 `Armor` 提升）。
    pub armor_percent: f32,
}

/// 根据基础配置与当前被动列表计算聚合属性。
#[must_use]
pub fn compute_player_stats(
    config: &SurvivorConfig,
    passives: &[PassiveState],
) -> ComputedPlayerStats {
    let level_of = |kind: PassiveKind| -> f32 {
        passives
            .iter()
            .find(|p| p.kind == kind)
            .map_or(0.0, |p| f32::from(p.level))
    };

    let vitality = level_of(PassiveKind::Vitality);
    let swiftness = level_of(PassiveKind::Swiftness);
    let might = level_of(PassiveKind::Might);
    let haste = level_of(PassiveKind::Haste);
    let magnet = level_of(PassiveKind::Magnet);
    let armor = level_of(PassiveKind::Armor);

    ComputedPlayerStats {
        max_hp: config.player_base_hp + vitality * 28.0,
        move_speed: config.player_base_speed * (1.0 + swiftness * 0.09),
        dash_cooldown: (config.dash_cooldown_secs * (1.0 - swiftness * 0.06)).max(0.9),
        damage_multiplier: 1.0 + might * 0.18,
        crit_chance: (0.08 + might * 0.04).min(0.45),
        cooldown_multiplier: (1.0 - haste * 0.10).max(0.42),
        area_multiplier: 1.0 + magnet * 0.11,
        pickup_radius: config.base_pickup_radius * (1.0 + magnet * 0.28),
        armor_flat: armor * 2.5,
        armor_percent: (armor * 0.08).min(0.55),
    }
}

/// 返回指定武器在指定等级的基础冷却时间（秒）。
#[must_use]
pub fn base_weapon_cooldown(kind: WeaponKind, level: u8) -> f32 {
    let lv = f32::from(level.clamp(1, EVOLVED_WEAPON_LEVEL));
    match kind {
        WeaponKind::ArcBolt => {
            if level >= EVOLVED_WEAPON_LEVEL {
                0.34
            } else {
                (0.95 - (lv - 1.0) * 0.09).max(0.48)
            }
        }
        WeaponKind::OrbitBlade => {
            // 环绕刃持续存在，冷却仅用于周期性剑气脉冲反馈与 HUD 节奏。
            if level >= EVOLVED_WEAPON_LEVEL {
                0.65
            } else {
                1.2
            }
        }
        WeaponKind::MeteorOrb => {
            if level >= EVOLVED_WEAPON_LEVEL {
                1.45
            } else {
                (2.85 - (lv - 1.0) * 0.24).max(1.75)
            }
        }
        WeaponKind::PiercingLance => (1.55 - (lv - 1.0) * 0.13).max(0.88),
        WeaponKind::PulseNova => (2.15 - (lv - 1.0) * 0.18).max(1.25),
    }
}

/// 判断某把武器当前是否满足超武进化条件（基础等级已满且拥有对应被动）。
#[must_use]
pub fn can_evolve_weapon(
    weapon: WeaponKind,
    weapons: &[WeaponState],
    passives: &[PassiveState],
) -> Option<WeaponEvolutionKind> {
    let evo = evolution_for_weapon(weapon)?;
    let slot = weapons.iter().find(|w| w.kind == weapon)?;
    if slot.level != MAX_BASE_WEAPON_LEVEL {
        return None;
    }
    let has_passive = passives
        .iter()
        .any(|p| p.kind == evo.required_passive() && p.level >= 1);
    if has_passive { Some(evo) } else { None }
}

/// 生成升级三选一卡片列表（优先纳入已解锁条件的超武进化卡，其次武器/被动，不足 3 张时以治疗卡补齐）。
#[must_use]
pub fn generate_upgrade_cards(
    weapons: &[WeaponState],
    passives: &[PassiveState],
    rng: &mut DeterministicRng,
) -> Vec<UpgradeCard> {
    let mut evolutions = Vec::new();
    let mut regular_pool = Vec::new();

    for &weapon in &ALL_WEAPONS {
        if let Some(evo) = can_evolve_weapon(weapon, weapons, passives) {
            evolutions.push(UpgradeCard {
                choice: UpgradeChoice::Weapon(weapon),
                title: evo.title().to_owned(),
                description: evo.description().to_owned(),
                next_level: EVOLVED_WEAPON_LEVEL,
            });
            continue;
        }
        let current_level = weapons
            .iter()
            .find(|w| w.kind == weapon)
            .map_or(0, |w| w.level);
        if current_level < MAX_BASE_WEAPON_LEVEL {
            regular_pool.push(build_weapon_card(weapon, current_level + 1));
        }
    }

    for &passive in &ALL_PASSIVES {
        let current_level = passives
            .iter()
            .find(|p| p.kind == passive)
            .map_or(0, |p| p.level);
        if current_level < MAX_PASSIVE_LEVEL {
            regular_pool.push(build_passive_card(passive, current_level + 1));
        }
    }

    rng.shuffle(&mut evolutions);
    rng.shuffle(&mut regular_pool);

    let mut cards = Vec::with_capacity(3);
    for card in evolutions {
        if cards.len() < 3 {
            cards.push(card);
        }
    }
    for card in regular_pool {
        if cards.len() < 3 {
            cards.push(card);
        }
    }
    while cards.len() < 3 {
        cards.push(UpgradeCard {
            choice: UpgradeChoice::Heal,
            title: "Field Medkit".to_owned(),
            description: "Restore 35% of max HP and trigger a cleansing pulse".to_owned(),
            next_level: 0,
        });
    }

    cards
}

fn build_weapon_card(kind: WeaponKind, next_level: u8) -> UpgradeCard {
    let (title, description) = match kind {
        WeaponKind::ArcBolt => (
            "Arc Bolt",
            "Homing energy missiles that lock onto the nearest enemies",
        ),
        WeaponKind::OrbitBlade => (
            "Orbit Blade",
            "Spinning blades orbiting around you, knocking foes back",
        ),
        WeaponKind::MeteorOrb => (
            "Meteor Orb",
            "Calls down telegraphed explosive meteors over enemy clusters",
        ),
        WeaponKind::PiercingLance => (
            "Piercing Lance",
            "Boomerang energy lance that pierces enemies out and back",
        ),
        WeaponKind::PulseNova => (
            "Pulse Nova",
            "Close-range shockwave aura that damages and pushes crowds",
        ),
    };
    UpgradeCard {
        choice: UpgradeChoice::Weapon(kind),
        title: title.to_owned(),
        description: description.to_owned(),
        next_level,
    }
}

fn build_passive_card(kind: PassiveKind, next_level: u8) -> UpgradeCard {
    let (title, description) = match kind {
        PassiveKind::Haste => ("Haste Core", "Reduce all weapon cooldowns by 10%"),
        PassiveKind::Might => (
            "Might Gauntlet",
            "Increase global damage by 18% and crit chance",
        ),
        PassiveKind::Magnet => (
            "Magnet Field",
            "Expand XP magnet radius by 28% and weapon area by 11%",
        ),
        PassiveKind::Swiftness => (
            "Swift Boots",
            "Increase move speed by 9% and reduce dash cooldown",
        ),
        PassiveKind::Vitality => ("Vitality Heart", "Increase max HP by 28 and heal the bonus"),
        PassiveKind::Armor => (
            "Aegis Plating",
            "Add flat and percentage damage reduction against hits",
        ),
    };
    UpgradeCard {
        choice: UpgradeChoice::Passive(kind),
        title: title.to_owned(),
        description: description.to_owned(),
        next_level,
    }
}

/// 返回升级到下一级所需经验值（平滑递增曲线，适配 5 分钟紧凑单局）。
#[must_use]
pub const fn xp_required_for_level(level: u32) -> u32 {
    let lv = if level == 0 { 1 } else { level };
    10 + (lv - 1) * 8 + ((lv - 1) * (lv - 1)) / 2
}

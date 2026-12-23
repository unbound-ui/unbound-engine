//! Survivor-like 玩法配置、超武进化配方与敌种静态平衡参数。

use crate::contracts::{EnemyKind, PassiveKind, WeaponKind};

/// 武器基础最高等级（达到后配合对应被动可触发超武进化）。
pub const MAX_BASE_WEAPON_LEVEL: u8 = 5;
/// 武器满级进化（超武）后的等级编号。
pub const EVOLVED_WEAPON_LEVEL: u8 = 6;
/// 被动强化最高等级。
pub const MAX_PASSIVE_LEVEL: u8 = 5;

/// 武器满级进化（超武）类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WeaponEvolutionKind {
    /// `ArcBolt` + `Haste` → 雷暴追踪连射（高频率多弹 + 命中雷电溅射）。
    StormTempest,
    /// `OrbitBlade` + `Swiftness` → 幻影锯刃风暴（双倍高速旋转刃 + 更大轨道）。
    PhantomSawstorm,
    /// `MeteorOrb` + `Might` → 灾厄陨星齐射（多发密集高伤陨石雨）。
    CataclysmBarrage,
}

impl WeaponEvolutionKind {
    /// 返回超武对应的基础武器类型。
    #[must_use]
    pub const fn base_weapon(self) -> WeaponKind {
        match self {
            Self::StormTempest => WeaponKind::ArcBolt,
            Self::PhantomSawstorm => WeaponKind::OrbitBlade,
            Self::CataclysmBarrage => WeaponKind::MeteorOrb,
        }
    }

    /// 返回触发该超武进化所需的配对被动类型。
    #[must_use]
    pub const fn required_passive(self) -> PassiveKind {
        match self {
            Self::StormTempest => PassiveKind::Haste,
            Self::PhantomSawstorm => PassiveKind::Swiftness,
            Self::CataclysmBarrage => PassiveKind::Might,
        }
    }

    /// 返回面向 UI 的英文超武标题。
    #[must_use]
    pub const fn title(self) -> &'static str {
        match self {
            Self::StormTempest => "EVOLVED: Storm Tempest",
            Self::PhantomSawstorm => "EVOLVED: Phantom Sawstorm",
            Self::CataclysmBarrage => "EVOLVED: Cataclysm Barrage",
        }
    }

    /// 返回面向 UI 的英文超武效果描述。
    #[must_use]
    pub const fn description(self) -> &'static str {
        match self {
            Self::StormTempest => "Rapid homing lightning bolts with chain splash explosions",
            Self::PhantomSawstorm => "Twin-ring high-speed phantom blades that shred nearby foes",
            Self::CataclysmBarrage => {
                "Rains multiple amplified meteors across dense enemy clusters"
            }
        }
    }
}

/// 根据基础武器查找其对应的超武进化配置（若支持进化）。
#[must_use]
pub const fn evolution_for_weapon(weapon: WeaponKind) -> Option<WeaponEvolutionKind> {
    match weapon {
        WeaponKind::ArcBolt => Some(WeaponEvolutionKind::StormTempest),
        WeaponKind::OrbitBlade => Some(WeaponEvolutionKind::PhantomSawstorm),
        WeaponKind::MeteorOrb => Some(WeaponEvolutionKind::CataclysmBarrage),
        WeaponKind::PiercingLance | WeaponKind::PulseNova => None,
    }
}

/// 全部 5 种武器列表（固定顺序，确保抽卡与遍历确定性）。
pub const ALL_WEAPONS: [WeaponKind; 5] = [
    WeaponKind::ArcBolt,
    WeaponKind::OrbitBlade,
    WeaponKind::MeteorOrb,
    WeaponKind::PiercingLance,
    WeaponKind::PulseNova,
];

/// 全部 6 种被动强化词条列表（固定顺序，确保抽卡与遍历确定性）。
pub const ALL_PASSIVES: [PassiveKind; 6] = [
    PassiveKind::Haste,
    PassiveKind::Might,
    PassiveKind::Magnet,
    PassiveKind::Swiftness,
    PassiveKind::Vitality,
    PassiveKind::Armor,
];

/// 敌种基础属性模板。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct EnemyArchetype {
    /// 敌人视觉与契约分类。
    pub kind: EnemyKind,
    /// 基础生命值。
    pub max_hp: f32,
    /// 基础移动速度（世界单位/秒）。
    pub move_speed: f32,
    /// 碰撞与渲染半径。
    pub radius: f32,
    /// 接触伤害（每秒或单次碰撞伤害）。
    pub contact_damage: f32,
    /// 击杀掉落基础经验值。
    pub xp_value: u32,
    /// 击退抗性（`0.0` 无抗性，`0.9` 极高抗性）。
    pub knockback_resist: f32,
    /// 线性 RGB 色调乘子。
    pub tint: [f32; 3],
}

/// 返回常规敌种基础属性模板（按时间倍率在波次导演内进一步缩放）。
#[must_use]
pub const fn enemy_archetype(kind: EnemyKind) -> EnemyArchetype {
    match kind {
        EnemyKind::Swarmer => EnemyArchetype {
            kind,
            max_hp: 22.0,
            move_speed: 3.1,
            radius: 0.55,
            contact_damage: 9.0,
            xp_value: 3,
            knockback_resist: 0.05,
            tint: [0.35, 0.85, 0.45],
        },
        EnemyKind::Sprinter => EnemyArchetype {
            kind,
            max_hp: 18.0,
            move_speed: 5.4,
            radius: 0.45,
            contact_damage: 11.0,
            xp_value: 4,
            knockback_resist: 0.0,
            tint: [0.95, 0.72, 0.22],
        },
        EnemyKind::Brute => EnemyArchetype {
            kind,
            max_hp: 110.0,
            move_speed: 2.0,
            radius: 0.92,
            contact_damage: 18.0,
            xp_value: 10,
            knockback_resist: 0.65,
            tint: [0.68, 0.32, 0.78],
        },
        EnemyKind::Spitter => EnemyArchetype {
            kind,
            max_hp: 42.0,
            move_speed: 2.6,
            radius: 0.58,
            contact_damage: 10.0,
            xp_value: 6,
            knockback_resist: 0.15,
            tint: [0.92, 0.30, 0.42],
        },
        EnemyKind::Boss => EnemyArchetype {
            kind,
            max_hp: 1650.0,
            move_speed: 2.55,
            radius: 1.75,
            contact_damage: 26.0,
            xp_value: 80,
            knockback_resist: 0.88,
            tint: [0.98, 0.18, 0.28],
        },
    }
}

/// 5 分钟 Survivor-like 仿真核心配置。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SurvivorConfig {
    /// 随机种子（相同种子与输入严格复现整局）。
    pub seed: u64,
    /// 固定仿真步长（默认 `1/60` 秒）。
    pub fixed_dt: f32,
    /// 单帧最大耗时钳制（秒）。
    pub max_frame_dt: f32,
    /// 竞技场半边长（世界单位）。
    pub arena_half_extent: f32,
    /// 单局总时长上限（默认 300 秒 = 5 分钟）。
    pub match_duration_secs: f32,
    /// 终局 Boss 登场时间（默认 240 秒）。
    pub boss_spawn_time_secs: f32,
    /// 玩家基础最大生命值。
    pub player_base_hp: f32,
    /// 玩家基础移动速度（世界单位/秒）。
    pub player_base_speed: f32,
    /// 玩家碰撞半径。
    pub player_radius: f32,
    /// 玩家冲刺持续时间（秒）。
    pub dash_duration_secs: f32,
    /// 玩家冲刺基础冷却时间（秒）。
    pub dash_cooldown_secs: f32,
    /// 玩家冲刺速度倍率。
    pub dash_speed_multiplier: f32,
    /// 玩家冲刺附带无敌帧时长（秒）。
    pub dash_invuln_secs: f32,
    /// 玩家受击后无敌保护时间（秒）。
    pub hurt_invuln_secs: f32,
    /// 初始拾取磁铁吸附半径。
    pub base_pickup_radius: f32,
    /// 升级全屏击退冲击波半径。
    pub level_up_shockwave_radius: f32,
    /// 升级全屏击退冲击波推力速度。
    pub level_up_shockwave_impulse: f32,
    /// 同屏最大敌人软上限（防止极端堆积卡顿，支持 200+ 同屏）。
    pub max_enemies: usize,
}

impl Default for SurvivorConfig {
    fn default() -> Self {
        Self {
            seed: 0x5EED_2026_0003,
            fixed_dt: 1.0 / 60.0,
            max_frame_dt: 0.1,
            arena_half_extent: 42.0,
            match_duration_secs: 300.0,
            boss_spawn_time_secs: 240.0,
            player_base_hp: 120.0,
            player_base_speed: 6.8,
            player_radius: 0.6,
            dash_duration_secs: 0.18,
            dash_cooldown_secs: 2.2,
            dash_speed_multiplier: 2.75,
            dash_invuln_secs: 0.28,
            hurt_invuln_secs: 0.45,
            base_pickup_radius: 4.5,
            level_up_shockwave_radius: 14.0,
            level_up_shockwave_impulse: 18.0,
            max_enemies: 260,
        }
    }
}

//! 语义材质槽、sRGB 色彩转换与高对比冷暖光照配置。
//!
//! 上游 `pbr.frag.slang` 中：
//! - `base_color.rgb` 与顶点色 `v_color` 均按 sRGB 解码后相乘；
//! - `emissive` 独立于 `v_color` 计算，不乘顶点色。
//!
//! 因此本模块负责将 `contracts.rs` 中的线性 RGB 转换为 sRGB，
//! 并为不同视觉语义分配独立材质槽以避免单一白光自发光污染全场景。

use unbound_3d_core::{AlphaMode, EnvironmentSource, LightingConfig, PbrMaterial};

/// 触发独立高亮度受击闪白材质槽的 `hit_flash` 阈值。
pub const HIT_FLASH_MATERIAL_THRESHOLD: f32 = 0.15;

/// 场景渲染使用的 11 个语义材质槽。
#[repr(usize)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MaterialSlot {
    /// 竞技场深色哑光地面。
    ArenaFloor = 0,
    /// 竞技场边界、灯塔柱与视觉锚点金属饰件。
    ArenaAccent = 1,
    /// 常规不透明单位（玩家主体、普通敌人、道具主体）。
    OpaqueUnit = 2,
    /// 高金属度重装单位（Brute、精英肩甲、Boss 装甲）。
    ArmoredUnit = 3,
    /// 强烈受击闪白高亮度材质。
    HitFlash = 4,
    /// 我方冷色能量投射物与光效（ArcBolt、PiercingLance 等）。
    AllyEnergyFx = 5,
    /// 我方暖色冲击与飞刃特效（OrbitBlade、PulseNova、MeteorOrb 等）。
    AllyImpactFx = 6,
    /// 敌方高对比猩红弹幕与危险法球。
    EnemyDangerFx = 7,
    /// 经验宝石与回复/磁铁/宝箱发光材质。
    PickupGlow = 8,
    /// 地面技能/Boss 攻击半透明双面预警圈材质。
    TelegraphRing = 9,
    /// 敌人死亡碎裂粒子材质。
    DeathDebris = 10,
}

impl MaterialSlot {
    /// 材质槽总数。
    pub const COUNT: usize = 11;

    /// 按槽位索引顺序排列的全部材质枚举。
    pub const ALL: [Self; Self::COUNT] = [
        Self::ArenaFloor,
        Self::ArenaAccent,
        Self::OpaqueUnit,
        Self::ArmoredUnit,
        Self::HitFlash,
        Self::AllyEnergyFx,
        Self::AllyImpactFx,
        Self::EnemyDangerFx,
        Self::PickupGlow,
        Self::TelegraphRing,
        Self::DeathDebris,
    ];

    /// 返回材质槽对应的 `MeshData::materials` 数组下标。
    #[must_use]
    pub const fn index(self) -> usize {
        self as usize
    }
}

/// 语义材质调色板构建器。
#[derive(Debug, Default, Clone, Copy)]
pub struct MaterialPalette;

impl MaterialPalette {
    /// 构建与 [`MaterialSlot::ALL`] 一一对应的 11 个 [`PbrMaterial`]。
    #[must_use]
    pub fn build_materials() -> Vec<PbrMaterial> {
        vec![
            // ArenaFloor：冷灰蓝哑光底板，确保前景角色与弹幕清晰跳出。
            PbrMaterial::default()
                .with_base_color([0.19, 0.22, 0.27, 1.0])
                .with_roughness(0.90)
                .with_metallic(0.04),
            // ArenaAccent：带微弱冷青自发光的金属边界与灯塔锚点。
            PbrMaterial::default()
                .with_base_color([0.46, 0.66, 0.80, 1.0])
                .with_roughness(0.36)
                .with_metallic(0.62)
                .with_emissive([0.14, 0.56, 0.82], 0.65),
            // OpaqueUnit：白色乘子交由 sRGB 顶点色精确着色。
            PbrMaterial::default()
                .with_base_color([1.0, 1.0, 1.0, 1.0])
                .with_roughness(0.48)
                .with_metallic(0.12),
            // ArmoredUnit：高金属度锐利反光装甲材质。
            PbrMaterial::default()
                .with_base_color([1.0, 1.0, 1.0, 1.0])
                .with_roughness(0.30)
                .with_metallic(0.78),
            // HitFlash：强自发光受击闪白（emissive 不乘 v_color）。
            PbrMaterial::default()
                .with_base_color([1.0, 1.0, 1.0, 1.0])
                .with_roughness(0.20)
                .with_metallic(0.0)
                .with_emissive([1.0, 0.96, 0.92], 2.8),
            // AllyEnergyFx：我方冷青能量投射物。
            PbrMaterial::default()
                .with_base_color([0.92, 0.98, 1.0, 1.0])
                .with_roughness(0.22)
                .with_metallic(0.05)
                .with_emissive([0.24, 0.86, 1.0], 2.1),
            // AllyImpactFx：我方琥珀金冲击与爆裂特效。
            PbrMaterial::default()
                .with_base_color([1.0, 0.96, 0.86, 1.0])
                .with_roughness(0.24)
                .with_metallic(0.18)
                .with_emissive([1.0, 0.72, 0.24], 2.2),
            // EnemyDangerFx：高辨识猩红敌方弹幕与施法核心。
            PbrMaterial::default()
                .with_base_color([1.0, 0.82, 0.84, 1.0])
                .with_roughness(0.20)
                .with_metallic(0.05)
                .with_emissive([1.0, 0.14, 0.18], 2.6),
            // PickupGlow：高饱和翠绿青蓝掉落发光晶体。
            PbrMaterial::default()
                .with_base_color([0.95, 1.0, 0.96, 1.0])
                .with_roughness(0.18)
                .with_metallic(0.35)
                .with_emissive([0.26, 0.92, 0.62], 1.45),
            // TelegraphRing：半透明双面自发光地面预警圈。
            PbrMaterial::default()
                .with_base_color([1.0, 0.34, 0.28, 0.46])
                .with_roughness(0.32)
                .with_metallic(0.0)
                .with_alpha_mode(AlphaMode::Blend)
                .with_double_sided(true)
                .with_emissive([1.0, 0.18, 0.14], 1.75),
            // DeathDebris：低强暖灰余烬碎裂粒子。
            PbrMaterial::default()
                .with_base_color([1.0, 1.0, 1.0, 1.0])
                .with_roughness(0.42)
                .with_metallic(0.22)
                .with_emissive([0.55, 0.40, 0.30], 0.55),
        ]
    }
}

/// 返回面向 Survivor-like 战斗场景的高对比冷暖光照配置。
#[must_use]
pub fn survivor_lighting_config() -> LightingConfig {
    LightingConfig {
        key_light_direction: [0.58, 0.76, 0.36],
        key_light_color: [1.0, 0.94, 0.86],
        key_light_intensity: 2.8,
        environment: EnvironmentSource::ProceduralStudio {
            intensity: 0.85,
            rotation_rad: 0.4,
        },
        exposure: 1.05,
    }
}

/// 将单个线性色彩通道转换为 sRGB（IEC 61966-2-1）。
#[must_use]
pub fn linear_channel_to_srgb(channel: f32) -> f32 {
    if !channel.is_finite() {
        return 0.0;
    }
    let c = channel.clamp(0.0, 1.0);
    if c <= 0.003_130_8 {
        c * 12.92
    } else {
        1.055 * c.powf(1.0 / 2.4) - 0.055
    }
}

/// 将线性 RGB 颜色数组转换为 sRGB（适配 `pbr.frag.slang` 顶点色解码）。
#[must_use]
pub fn linear_to_srgb(linear: [f32; 3]) -> [f32; 3] {
    [
        linear_channel_to_srgb(linear[0]),
        linear_channel_to_srgb(linear[1]),
        linear_channel_to_srgb(linear[2]),
    ]
}

/// 清洗并钳制线性 RGB 颜色，避免 NaN/Inf 或越界负值进入顶点缓冲。
#[must_use]
pub fn sanitize_linear_color(color: [f32; 3]) -> [f32; 3] {
    [
        if color[0].is_finite() {
            color[0].clamp(0.0, 1.0)
        } else {
            0.0
        },
        if color[1].is_finite() {
            color[1].clamp(0.0, 1.0)
        } else {
            0.0
        },
        if color[2].is_finite() {
            color[2].clamp(0.0, 1.0)
        } else {
            0.0
        },
    ]
}

/// 在线性空间叠加受击闪白因子，返回平滑提亮后的线性 RGB。
#[must_use]
pub fn apply_hit_flash_tint(base_linear: [f32; 3], hit_flash: f32) -> [f32; 3] {
    let base = sanitize_linear_color(base_linear);
    let flash = if hit_flash.is_finite() {
        hit_flash.clamp(0.0, 1.0)
    } else {
        0.0
    };
    [
        base[0] + (1.0 - base[0]) * flash,
        base[1] + (1.0 - base[1]) * flash,
        base[2] + (1.0 - base[2]) * flash,
    ]
}

/// 根据线性 RGB 颜色特征区分敌方猩红弹幕与我方投射物。
///
/// 冻结契约 [`unbound_engine_core::ProjectileSnapshot`] 未单独携带阵营字段，
/// 因此以高红低绿蓝阈值识别敌方危险弹幕。
#[must_use]
pub fn is_enemy_projectile(color: [f32; 3]) -> bool {
    let [r, g, b] = sanitize_linear_color(color);
    r >= 0.72 && g <= 0.45 && b <= 0.45 && r > g * 1.8 && r > b * 1.8
}

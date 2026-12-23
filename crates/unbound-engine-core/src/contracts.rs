//! 冻结的跨 crate Survivor-like 契约类型与仿真接口。
//!
//! 本模块定义 `unbound-engine-core`、`unbound-engine-render`、`unbound-engine-ui`
//! 与 `unbound-engine-audio` 之间的唯一数据交换边界。

use crate::math::{Vec2, Vec3};

/// 游戏运行主阶段。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum GamePhase {
    /// 标题主菜单。
    #[default]
    Title,
    /// 实时战斗进行中。
    Playing,
    /// 升级三选一暂停选卡。
    LevelUp,
    /// 用户主动暂停。
    Paused,
    /// 坚持到终局目标或击败 Boss 胜利。
    Victory,
    /// 玩家生命归零失败。
    Defeat,
}

/// 武器种类枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WeaponKind {
    /// 自动索敌能量弹。
    ArcBolt,
    /// 环绕护身飞刃。
    OrbitBlade,
    /// 周期性范围冲击波。
    PulseNova,
    /// 穿透射线长矛。
    PiercingLance,
    /// 抛物线爆裂榴弹。
    MeteorOrb,
}

/// 被动增益种类枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PassiveKind {
    /// 提升最大生命值。
    Vitality,
    /// 提升移动速度。
    Swiftness,
    /// 提升全局伤害倍率。
    Might,
    /// 缩短武器冷却。
    Haste,
    /// 扩大拾取吸附半径。
    Magnet,
    /// 提升护甲减伤。
    Armor,
}

/// 敌人类型枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EnemyKind {
    /// 基础近战追击怪。
    Swarmer,
    /// 高速冲锋怪。
    Sprinter,
    /// 高血量重装怪。
    Brute,
    /// 远程施法怪。
    Spitter,
    /// 波次精英或关底 Boss。
    Boss,
}

/// 升级三选一选项内容。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UpgradeChoice {
    /// 新增或升级指定武器。
    Weapon(WeaponKind),
    /// 新增或升级指定被动。
    Passive(PassiveKind),
    /// 立即恢复一定生命值。
    Heal,
}

/// 面向 UI 展示的单张升级卡片快照。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpgradeCard {
    /// 选项载荷（提交 [`UiAction::SelectUpgrade`] 时回传对应索引）。
    pub choice: UpgradeChoice,
    /// 英文标题标识（UI 层可按需映射本地化文案）。
    pub title: String,
    /// 英文简短效果描述。
    pub description: String,
    /// 升级后的等级（恢复卡为 `0`）。
    pub next_level: u8,
}

/// 每帧从 UI / 输入层送入仿真的输入状态快照。
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct InputState {
    /// 水平移动输入向量（`x` 左右，`y` 前后，常规范围 `[-1.0, 1.0]`）。
    pub move_axis: Vec2,
    /// 可选瞄准方向向量（归一化世界 XZ 平面方向）。
    pub aim_dir: Option<Vec2>,
    /// 本帧是否触发暂停切换边沿。
    pub pause_pressed: bool,
    /// 本帧是否触发确认边沿。
    pub confirm_pressed: bool,
    /// 本帧是否触发数字快捷键选卡（`Some(0..=2)`）。
    pub select_card_hotkey: Option<u8>,
}

/// UI 层发往仿真/应用的离散意图动作。
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum UiAction {
    /// 开始新对局。
    StartGame,
    /// 重新开始当前对局。
    RestartGame,
    /// 暂停游戏。
    PauseGame,
    /// 从暂停恢复游戏。
    ResumeGame,
    /// 选择升级卡（索引 `0..=2`）。
    SelectUpgrade(usize),
    /// 调整主音量（`0.0..=1.0`）。
    SetMasterVolume(f32),
    /// 切换静音状态。
    ToggleMute,
    /// 返回标题页。
    ReturnToTitle,
    /// 退出应用。
    QuitApp,
}

/// 仿真层产出的离散音频事件。
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum AudioEvent {
    /// 武器发射音效。
    WeaponFired {
        /// 发射武器类型。
        weapon: WeaponKind,
    },
    /// 敌人受击音效。
    EnemyHit {
        /// 是否为暴击。
        critical: bool,
    },
    /// 敌人死亡音效。
    EnemyDefeated {
        /// 敌人类型。
        kind: EnemyKind,
    },
    /// 玩家受伤音效。
    PlayerDamaged {
        /// 本次伤害值。
        amount: f32,
    },
    /// 拾取经验宝石音效。
    XpCollected,
    /// 角色升级提示音。
    LevelUp,
    /// UI 按钮或选卡确认音。
    UiConfirm,
    /// 游戏阶段切换提示音（胜利/失败）。
    PhaseChanged {
        /// 新进入的游戏阶段。
        phase: GamePhase,
    },
}

/// 跟随相机目标描述。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CameraTarget {
    /// 相机注视的世界空间位置（通常为插值后的玩家位置）。
    pub focus: Vec3,
    /// 期望相机相对注视点的偏移。
    pub offset: Vec3,
    /// 当前震屏强度（`0.0` 表示无震动）。
    pub shake_intensity: f32,
}

impl Default for CameraTarget {
    fn default() -> Self {
        Self {
            focus: Vec3::ZERO,
            offset: Vec3::new(0.0, 18.0, 14.0),
            shake_intensity: 0.0,
        }
    }
}

/// 渲染快照中的实体视觉分类。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RenderEntityKind {
    /// 玩家角色。
    Player,
    /// 敌人单位。
    Enemy(EnemyKind),
    /// 经验宝石。
    XpGem,
    /// 生命回复道具。
    PickupHeal,
    /// 竞技场装饰柱或障碍物。
    Prop,
}

/// 单个可渲染实体的只读快照。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RenderEntitySnapshot {
    /// 稳定实体标识。
    pub id: u64,
    /// 实体渲染分类。
    pub kind: RenderEntityKind,
    /// 插值后的世界空间位置。
    pub position: Vec3,
    /// 偏航朝向角（弧度）。
    pub yaw_rad: f32,
    /// 视觉半径或缩放基准。
    pub radius: f32,
    /// 受击闪白因子（`0.0..=1.0`）。
    pub hit_flash: f32,
    /// 线性 RGB 色调乘子。
    pub tint: [f32; 3],
}

/// 投射物快照。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ProjectileSnapshot {
    /// 所属武器类型。
    pub weapon: WeaponKind,
    /// 插值后的世界空间位置。
    pub position: Vec3,
    /// 归一化运动方向。
    pub direction: Vec3,
    /// 视觉半径。
    pub radius: f32,
    /// 线性 RGB 颜色。
    pub color: [f32; 3],
}

/// 轻量粒子快照。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ParticleSnapshot {
    /// 世界空间位置。
    pub position: Vec3,
    /// 当前尺寸。
    pub size: f32,
    /// 归一化剩余寿命（`1.0` 为刚生成，`0.0` 为消亡）。
    pub life_ratio: f32,
    /// 线性 RGB 颜色。
    pub color: [f32; 3],
}

/// 地面技能/敌人攻击预警圈快照。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TelegraphRingSnapshot {
    /// 地面中心世界坐标。
    pub center: Vec3,
    /// 目标影响半径。
    pub radius: f32,
    /// 蓄力进度（`0.0..=1.0`）。
    pub progress: f32,
    /// 线性 RGB 预警色。
    pub color: [f32; 3],
}

/// 面向 `unbound-engine-render` 的单帧只读渲染场景快照。
#[derive(Debug, Clone, Default, PartialEq)]
pub struct RenderSceneSnapshot {
    /// 当前所处游戏阶段。
    pub phase: GamePhase,
    /// 渲染插值因子（`[0.0, 1.0]`）。
    pub interpolation_alpha: f32,
    /// 累计游戏时间（秒）。
    pub elapsed_secs: f32,
    /// 竞技场半边长（世界单位）。
    pub arena_half_extent: f32,
    /// 相机跟随目标与震屏强度。
    pub camera_target: CameraTarget,
    /// 角色、敌人与掉落物列表。
    pub entities: Vec<RenderEntitySnapshot>,
    /// 投射物列表。
    pub projectiles: Vec<ProjectileSnapshot>,
    /// 粒子效果列表。
    pub particles: Vec<ParticleSnapshot>,
    /// 地面预警圈列表。
    pub telegraphs: Vec<TelegraphRingSnapshot>,
}

/// HUD 武器栏槽位摘要。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct WeaponSlotHud {
    /// 武器类型。
    pub kind: WeaponKind,
    /// 当前等级。
    pub level: u8,
    /// 冷却完成进度（`0.0..=1.0`）。
    pub cooldown_ratio: f32,
}

/// HUD 被动栏槽位摘要。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PassiveSlotHud {
    /// 被动类型。
    pub kind: PassiveKind,
    /// 当前等级。
    pub level: u8,
}

/// 面向 `unbound-engine-ui` 的只读 HUD 状态快照。
#[derive(Debug, Clone, PartialEq)]
pub struct HudSnapshot {
    /// 当前游戏阶段。
    pub phase: GamePhase,
    /// 生存耗时（秒）。
    pub elapsed_secs: f32,
    /// 当前生命值。
    pub player_hp: f32,
    /// 最大生命值。
    pub player_max_hp: f32,
    /// 当前等级。
    pub level: u32,
    /// 当前等级内累计经验值。
    pub xp_current: u32,
    /// 升至下一级所需经验值。
    pub xp_next: u32,
    /// 累计击杀数。
    pub kills: u32,
    /// 当前波次编号。
    pub wave: u32,
    /// 已装备武器槽位。
    pub weapons: Vec<WeaponSlotHud>,
    /// 已获得被动槽位。
    pub passives: Vec<PassiveSlotHud>,
    /// 升级阶段待选卡片（非 `LevelUp` 阶段为空）。
    pub upgrade_cards: Vec<UpgradeCard>,
    /// Boss 当前生命值比例（无存活 Boss 时为 `None`）。
    pub boss_hp_ratio: Option<f32>,
}

impl Default for HudSnapshot {
    fn default() -> Self {
        Self {
            phase: GamePhase::Title,
            elapsed_secs: 0.0,
            player_hp: 100.0,
            player_max_hp: 100.0,
            level: 1,
            xp_current: 0,
            xp_next: 10,
            kills: 0,
            wave: 1,
            weapons: Vec::new(),
            passives: Vec::new(),
            upgrade_cards: Vec::new(),
            boss_hp_ratio: None,
        }
    }
}

/// 单次仿真帧步进输出集合。
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SimulationStepOutput {
    /// 本帧执行的固定仿真步数。
    pub steps_executed: u32,
    /// 供渲染层消费的场景快照。
    pub scene: RenderSceneSnapshot,
    /// 供 UI 层消费的 HUD 快照。
    pub hud: HudSnapshot,
    /// 本帧产生的离散音频事件列表。
    pub audio_events: Vec<AudioEvent>,
}

/// Survivor-like 仿真内核统一契约。
pub trait GameSimulation {
    /// 处理离散 UI 动作。
    fn apply_action(&mut self, action: UiAction);

    /// 按帧耗时推进仿真（内部应使用固定时间步与插值），并产出三路快照输出。
    fn tick(&mut self, delta_seconds: f32, input: &InputState) -> SimulationStepOutput;

    /// 获取当前游戏阶段。
    fn phase(&self) -> GamePhase;
}

#[cfg(test)]
mod tests {
    use super::{CameraTarget, GamePhase, HudSnapshot, RenderSceneSnapshot};

    #[test]
    fn contracts_have_consistent_defaults() {
        let hud = HudSnapshot::default();
        assert_eq!(hud.phase, GamePhase::Title);
        assert!(hud.player_max_hp > 0.0);
        assert_eq!(hud.level, 1);

        let scene = RenderSceneSnapshot::default();
        assert_eq!(scene.phase, GamePhase::Title);
        assert_eq!(scene.camera_target, CameraTarget::default());
        assert!(scene.entities.is_empty());
    }
}

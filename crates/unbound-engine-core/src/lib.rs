//! `unbound-engine-core`：纯 CPU、零 GPU 依赖的引擎核心与 Survivor-like 玩法仿真层。

pub mod contracts;
pub mod ecs;
pub mod events;
pub mod math;
pub mod rng;
pub mod spatial;
pub mod survivor;
pub mod time;

pub use contracts::{
    AudioEvent, CameraTarget, EnemyKind, GamePhase, GameSimulation, HudSnapshot, InputState,
    ParticleSnapshot, PassiveKind, PassiveSlotHud, ProjectileSnapshot, RenderEntityKind,
    RenderEntitySnapshot, RenderSceneSnapshot, SimulationStepOutput, TelegraphRingSnapshot,
    UiAction, UpgradeCard, UpgradeChoice, WeaponKind, WeaponSlotHud,
};
pub use ecs::{ComponentStorage, EntityId, World};
pub use events::EventBus;
pub use math::{Transform, Vec2, Vec3, lerp_angle};
pub use rng::DeterministicRng;
pub use spatial::{
    CircleBody, SpatialHashGrid, SpatialHashGrid3D, resolve_circle_overlap, segment_circle_hit,
    solve_circle_separations,
};
pub use survivor::{
    SurvivorSimulation,
    config::{
        EVOLVED_WEAPON_LEVEL, MAX_BASE_WEAPON_LEVEL, MAX_PASSIVE_LEVEL, SurvivorConfig,
        WeaponEvolutionKind,
    },
    director::WaveDirector,
    weapons::{ComputedPlayerStats, PassiveState, WeaponState},
};
pub use time::FixedTimestepClock;

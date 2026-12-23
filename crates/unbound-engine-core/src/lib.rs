//! `unbound-engine-core`：纯 CPU、零 GPU 依赖的引擎核心与 Survivor-like 契约层。

pub mod contracts;
pub mod ecs;
pub mod events;
pub mod math;
pub mod rng;
pub mod spatial;
pub mod time;

pub use contracts::{
    AudioEvent, CameraTarget, EnemyKind, GamePhase, GameSimulation, HudSnapshot, InputState,
    ParticleSnapshot, PassiveKind, PassiveSlotHud, ProjectileSnapshot, RenderEntityKind,
    RenderEntitySnapshot, RenderSceneSnapshot, SimulationStepOutput, TelegraphRingSnapshot,
    UiAction, UpgradeCard, UpgradeChoice, WeaponKind, WeaponSlotHud,
};
pub use ecs::{EntityId, World};
pub use events::EventBus;
pub use math::{Transform, Vec2, Vec3};
pub use rng::DeterministicRng;
pub use spatial::{CircleBody, SpatialHashGrid, resolve_circle_overlap};
pub use time::FixedTimestepClock;

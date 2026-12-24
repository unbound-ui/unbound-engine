//! `unbound-engine-core`：纯 CPU、零 GPU 依赖的引擎核心基础层（时钟、随机源、数学、ECS、空间索引与事件总线）。

pub mod contracts;
pub mod ecs;
pub mod events;
pub mod math;
pub mod rng;
pub mod spatial;
pub mod time;

pub use contracts::{CameraTarget, InputState};
pub use ecs::{ComponentStorage, EntityId, World};
pub use events::EventBus;
pub use math::{Transform, Vec2, Vec3, lerp_angle};
pub use rng::DeterministicRng;
pub use spatial::{
    CircleBody, SpatialHashGrid, SpatialHashGrid3D, resolve_circle_overlap, segment_circle_hit,
    solve_circle_separations,
};
pub use time::FixedTimestepClock;

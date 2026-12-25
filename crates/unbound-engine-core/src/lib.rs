//! `unbound-engine-core`：纯 CPU、零 GPU/窗口依赖的 L0 引擎核心底座。
//!
//! 提供 `hecs 0.11` 确定性 ECS 运行时、四阶段固定步长主循环（`Init -> FixedUpdate -> Update -> RenderExtract`）、
//! 确定性延迟命令队列、父子层级防环索引与变换传播、显式 `DirtySet`、位标志状态组件、可选局部并行入口、
//! 双缓冲事件总线、确定性伪随机源、空间索引、PIE 零泄漏子系统契约、6 子层 `BLAKE3` 世界状态哈希
//! 与 `#[derive(Inspectable)]` 静态元数据契约。

pub mod app;
pub mod commands;
pub mod contracts;
pub mod dirty;
pub mod ecs;
pub mod events;
pub mod flags;
pub mod hash;
pub mod hierarchy;
pub mod inspect;
pub mod math;
pub mod parallel;
pub mod perf;
pub mod pie;
pub mod resources;
pub mod rng;
pub mod spatial;
pub mod time;

pub use app::{
    DuplicateSystemDiagnostic, EngineApp, FrameReport, Plugin, ScheduleDiagnostics, Stage, System,
    SystemContext, SystemDescriptor,
};
pub use commands::{
    CommandFlushReport, CommandKind, CommandSequence, WorldCommandQueue, WorldCommandStats,
};
pub use contracts::{CameraTarget, InputState};
pub use dirty::{DirtyDomain, DirtySet};
pub use ecs::{
    Bundle, CommandBuffer, Component, ComponentError, DynamicBundle, EcsError, Entity,
    LifecycleEvent, LifecycleEventKind, LifecycleHookId, NoSuchEntity, Query, QueryBorrow,
    QueryCache, QueryCacheKey, QueryCacheStats, QueryMut, QueryOne, QueryOneError, Ref, RefMut,
    With, Without, World,
};
pub use events::{
    EventBus, EventBusTelemetry, EventCursorIter, EventCursorSeqIter, EventOverflowPolicy,
    EventQueue, EventReaderCursor, EventRegistry,
};
pub use flags::EntityFlags;
pub use hash::{
    Blake3Hasher, DeterministicHasher, HashLayer, LayerHashDiff, LayeredWorldHash,
    WorldHashDiagnostic, blake3_hash, canonical_f32_bits, canonical_f64_bits, hash_rng_clock,
    hash_to_hex, hex_to_hash,
};
pub use hierarchy::{
    Children, EntityHierarchy, HierarchyCleanupPolicy, HierarchyError, Parent, despawn_recursive,
    propagate_transforms, remove_parent, set_parent,
};
pub use inspect::{
    FieldKind, FieldMeta, FieldValue, InspectError, InspectField, Inspectable, NumericRange,
};
pub use math::{
    EulerRot, GlobalTransform, Mat3, Mat4, PreviousTransform, Quat, Transform, Vec2, Vec3, Vec4,
    lerp_angle,
};
pub use parallel::{DEFAULT_PARALLEL_THRESHOLD, par_for_each_mut, par_map_deterministic};
pub use perf::{
    AllocBudgetReport, AllocSnapshot, BudgetVerdict, DEFAULT_FAIL_REGRESSION_PCT,
    DEFAULT_WARN_REGRESSION_PCT, PerfBaselineParseError, PerfBudgetBaseline, PerfPercentiles,
    SimPerfRecorder, evaluate_budget,
};
pub use pie::PieParticipant;
pub use resources::Resources;
pub use rng::DeterministicRng;
pub use spatial::{
    CircleBody, SpatialHashGrid, SpatialHashGrid2D, SpatialHashGrid3D, resolve_circle_overlap,
    segment_circle_hit, solve_circle_separations, solve_circle_separations_with_scratch,
};
pub use time::{
    DEFAULT_FIXED_DT, DEFAULT_MAX_FRAME_DT, DEFAULT_MAX_SUBSTEPS, FixedStepAccumulator,
    FixedTimestepClock, MAX_ALLOWED_SUBSTEPS, MAX_TIME_SCALE, SubstepConfig, SubstepReport,
    TimeContext, TimeScale,
};
pub use unbound_engine_macros::Inspectable;

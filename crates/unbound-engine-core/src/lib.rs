pub mod aggro_threat_table;
pub mod app;
pub mod behavior_tree;
pub mod blackboard;
pub mod command_ledger;
pub mod commands;
pub mod contracts;
pub mod cooldown_charge_tracker;
pub mod det_hash;
pub mod deterministic_combat_hit_window_ledger;
pub mod deterministic_combo_chain_decay_ledger;
pub mod deterministic_cooldown_charge_recharge_ledger;
pub mod deterministic_status_effect_stack_ledger;
pub mod deterministic_task_budget;
pub mod dirty;
pub mod ecs;
pub mod events;
pub mod faction_reputation_ledger;
pub mod flags;
pub mod flamegraph;
pub mod fsm;
pub mod hash;
pub mod hierarchy;
pub mod hitstop;
pub mod inspect;
pub mod loot_table_pity_roller;
pub mod math;
pub mod modifier;
pub mod parallel;
pub mod perf;
pub mod pie;
pub mod profiler;
pub mod quest_objective_dag_tracker;
pub mod resource_pool_regen_ledger;
pub mod resources;
pub mod rng;
pub mod scene;
pub mod schedule_conditions;
pub mod schedule_dag;
pub mod spatial;
pub mod spatial_event_bus;
pub mod state_schedule;
pub mod status_effect_stack_ledger;
pub mod time;
pub mod time_machine;
pub mod time_scale_scheduler;
pub mod timer;
pub mod utility_scorer;

pub use aggro_threat_table::{
    AGGRO_BPS_BASE, AGGRO_THREAT_TABLE_HASH_DOMAIN, AggroConfig, AggroDecision, AggroEntry,
    AggroOwnerId, AggroRangeBand, AggroTargetId, AggroThreatTable, DEFAULT_DECAY_PER_TICK_BPS,
    DEFAULT_MAX_TARGETS_PER_OWNER, DEFAULT_MELEE_OT_THRESHOLD_BPS, DEFAULT_MIN_THREAT_FLOOR,
    DEFAULT_RANGED_OT_THRESHOLD_BPS, DEFAULT_TAUNT_BONUS_BPS, TauntOverride,
};
pub use app::{
    DuplicateSystemDiagnostic, EngineApp, FrameReport, Plugin, ScheduleDiagnostics, Stage, System,
    SystemContext, SystemDescriptor,
};
pub use behavior_tree::{
    BehaviorTree, BehaviorTreeBuilder, BehaviorTreeRunner, BtAbortFn, BtActionFn, BtError,
    BtGuardContext, BtGuardFn, BtNodeId, BtParallelPolicy, BtRepeatMode, BtStatus, BtTickContext,
};
pub use blackboard::{
    Blackboard, BlackboardError, BlackboardKey, BlackboardTyped, BlackboardValue,
    BlackboardValueKind,
};
pub use command_ledger::{
    CommandConflictDiagnostic, CommandConflictPolicy, CommandLedger, CommandLedgerConfig,
    CommandLedgerError, CommandLedgerKey, CommandOperation, CommandOutcome, CommandPriority,
    CommandTarget, CommandValue, CommitReceipt, CommittedCommandRecord, ConflictResolutionRecord,
    DEFAULT_MAX_AUDIT_HISTORY, DEFAULT_MAX_COMMANDS_PER_TICK, DEFAULT_MAX_TX_DEPTH, LedgerCommand,
    MAX_CUSTOM_STAGE_BARRIER, StageBarrier,
};
pub use commands::{
    CommandFlushReport, CommandKind, CommandSequence, WorldCommandQueue, WorldCommandStats,
};
pub use contracts::{CameraTarget, InputState};
pub use cooldown_charge_tracker::{
    COOLDOWN_CHARGE_TRACKER_HASH_DOMAIN, CooldownChargeTracker, CooldownSlotSpec,
    CooldownSlotState, CooldownTrackerError, HASTE_BPS_BASE, MAX_HASTE_BPS, MAX_TRACKED_SLOTS,
    SharedGroupState, TriggerOutcome,
};
pub use det_hash::DeterministicHash;
pub use deterministic_combat_hit_window_ledger::{
    AttackInstanceId, AttackWindowState, COMBAT_HIT_WINDOW_LEDGER_HASH_DOMAIN, CombatEntityId,
    CombatHitLedgerStats, DEFAULT_MAX_ACTIVE_ATTACKS, DEFAULT_MAX_DEDUP_TARGETS_PER_ATTACK,
    DEFAULT_MAX_DEFENDERS, DEFAULT_MAX_DEFENSE_WINDOWS_PER_ENTITY, DefenseWindowId,
    DefenseWindowKind, DefenseWindowState, DeterministicCombatHitWindowLedger,
    HitArbitrationPolicy, HitCandidate, HitDedupRecord, HitLedgerConfig, HitResolutionOutcome,
    HitResolutionRecord, HitWindowLedgerError, HitWindowPhase, HitboxWindowSpec, TickCleanupReport,
};
pub use deterministic_combo_chain_decay_ledger::{
    COMBO_MAX_MULTIPLIER_BPS, COMBO_MULTIPLIER_BPS_BASE, ComboChainDecayConfig,
    ComboChainDecayError, ComboChainEvent, ComboChainEventKind, ComboChainLedgerStats,
    ComboDecayPhase, ComboDecayTickReport, ComboEntityId, ComboFreezeState, ComboHitOutcome,
    ComboResetReason, ComboTierId, ComboTierThreshold, DEFAULT_COMBO_DECAY_WINDOW_TICKS,
    DEFAULT_COMBO_GRACE_PERIOD_TICKS, DEFAULT_COMBO_STEP_DOWN_DELTA,
    DEFAULT_COMBO_STEP_DOWN_INTERVAL_TICKS, DEFAULT_MAX_COMBO_ENTITIES, DEFAULT_MAX_COMBO_EVENTS,
    DEFAULT_MAX_COMBO_TIERS, DETERMINISTIC_COMBO_CHAIN_DECAY_LEDGER_HASH_DOMAIN,
    DeterministicComboChainDecayLedger, EntityComboState, scale_combo_bps,
};
pub use deterministic_cooldown_charge_recharge_ledger::{
    CHARGE_LEDGER_HASTE_BPS_BASE, CHARGE_LEDGER_MAX_HASTE_BPS, ChargeAbilityId,
    ChargeConsumeOutcome, ChargeEntityId, ChargeRechargeEvent, ChargeRechargeEventKind,
    ChargeRechargeLedgerConfig, ChargeRechargeLedgerError, ChargeRechargeLedgerStats,
    ChargeRechargeTickReport, ChargeSlotKey, ChargeSlotSpec, ChargeSlotState,
    CooldownReductionOutcome, DEFAULT_MAX_CHARGE_LEDGER_EVENTS, DEFAULT_MAX_CHARGE_LEDGER_SLOTS,
    DETERMINISTIC_COOLDOWN_CHARGE_RECHARGE_LEDGER_HASH_DOMAIN,
    DeterministicCooldownChargeRechargeLedger,
};
pub use deterministic_status_effect_stack_ledger::{
    DEFAULT_MAX_STATUS_AUDIT_RECORDS, DEFAULT_MAX_STATUS_DEFINITIONS, DEFAULT_MAX_STATUS_ENTITIES,
    DEFAULT_MAX_STATUS_IMMUNITIES_PER_ENTITY, DEFAULT_MAX_STATUS_INSTANCES_PER_ENTITY,
    DETERMINISTIC_STATUS_EFFECT_STACK_LEDGER_HASH_DOMAIN, DeterministicStatusEffectStackLedger,
    StatusActiveInstance, StatusApplyOutcome, StatusApplyReport, StatusAuditEvent,
    StatusAuditRecord, StatusDispelOrder, StatusDispelReport, StatusDispelRequest,
    StatusEffectApplyRequest, StatusEffectDefinition, StatusEffectId, StatusEffectLedgerConfig,
    StatusEffectLedgerError, StatusEntityId, StatusEntitySnapshot, StatusImmunityEntry,
    StatusImmunityId, StatusInstanceId, StatusLedgerStats, StatusModifierSummary,
    StatusStackPolicy, StatusStatChannel, StatusTickReport,
};
pub use deterministic_task_budget::{
    BudgetedTaskId, DEFAULT_AGING_BOOST_PER_TICK, DEFAULT_FRAME_UNIT_BUDGET,
    DEFAULT_MAX_PENDING_TASKS, DEFAULT_MAX_STARVATION_OVERRIDE_PER_TICK,
    DEFAULT_STARVATION_THRESHOLD_TICKS, DeterministicTaskBudget, TASK_BUDGET_HASH_DOMAIN,
    TaskBudgetConfig, TaskBudgetError, TaskPriority, TaskRecord, TaskSliceGrant, TaskSliceSpec,
    TickBudgetReport,
};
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
pub use faction_reputation_ledger::{
    ActorId, FACTION_REPUTATION_LEDGER_HASH_DOMAIN, FactionId, FactionRelationRule,
    FactionReputationConfig, FactionReputationLedger, ReputationChangeEvent, ReputationError,
    SPILLOVER_BPS_SCALE, StandingThresholds, StandingTier,
};
pub use flags::EntityFlags;
pub use flamegraph::{
    ChromeTraceExportConfig, ChromeTraceExportStats, DEFAULT_CHROME_TRACE_LAST_N_FRAMES,
    DEFAULT_CHROME_TRACE_MAX_BYTES, DEFAULT_FLAMEGRAPH_LAST_N_FRAMES, DEFAULT_TOP_K_HOTSPOTS,
    FlameFrameNode, FlameFrameTree, FlamegraphQuery, FlamegraphReport, FoldedStackEntry,
    HotspotEntry, MetricBudgetEvaluation, build_flamegraph_report, evaluate_report_budgets,
    export_chrome_trace_json, export_folded_stacks, format_folded_stacks_text,
    write_chrome_trace_json, write_folded_stacks_text, write_frame_folded_stacks_zero_alloc,
};
pub use fsm::{
    DEFAULT_FSM_TRACE_CAPACITY, FsmError, FsmEvent, FsmState, GuardFn, StateHookFn, StateMachine,
    TransitionHookFn, TransitionOutcome, TransitionRecord,
};
pub use hash::{
    Blake3Hasher, DeterministicHasher, HashLayer, LayerHashDiff, LayeredWorldHash,
    WorldHashDiagnostic, blake3_hash, canonical_f32_bits, canonical_f64_bits, hash_rng_clock,
    hash_to_hex, hex_to_hash,
};
pub use hierarchy::{
    Children, EntityHierarchy, HierarchyCleanupPolicy, HierarchyError, Parent, despawn_recursive,
    propagate_transforms, remove_parent, set_parent,
};
pub use hitstop::{
    HitstopDecay, HitstopError, HitstopRequest, LayeredTimeScale, TimeGroup, TimeScaleStepReport,
};
pub use inspect::{
    FieldKind, FieldMeta, FieldValue, InspectError, InspectField, Inspectable, NumericRange,
};
pub use loot_table_pity_roller::{
    LOOT_TABLE_PITY_ROLLER_HASH_DOMAIN, LootEntrySpec, LootItemId, LootRarityTier, LootRollError,
    LootRollOutcome, LootTableId, LootTablePityRoller, PityRuleConfig,
};
pub use math::{
    EulerRot, GlobalTransform, Mat3, Mat4, PreviousTransform, Quat, Transform, Vec2, Vec3, Vec4,
    lerp_angle,
};
pub use modifier::{
    GameplayTag, GameplayTagSet, ModifierError, ModifierId, ModifierOp, StatId, StatModifier,
    StatSet,
};
pub use parallel::{DEFAULT_PARALLEL_THRESHOLD, par_for_each_mut, par_map_deterministic};
pub use perf::{
    AllocBudgetReport, AllocSnapshot, BudgetVerdict, DEFAULT_FAIL_REGRESSION_PCT,
    DEFAULT_WARN_REGRESSION_PCT, PerfBaselineParseError, PerfBudgetBaseline, PerfPercentiles,
    SimPerfRecorder, evaluate_budget,
};
pub use pie::PieParticipant;
pub use profiler::{
    DEFAULT_FRAME_BUDGET_US, DEFAULT_MAX_INTERNED_NAMES, DEFAULT_MAX_SPANS_PER_FRAME,
    DEFAULT_MAX_SPIKE_FRAMES, DEFAULT_MAX_TOTAL_SPANS, DEFAULT_TRACE_RING_FRAMES,
    DeterministicMockClock, FrameRecordMeta, FrameRingConfig, FrameSpanRingBuffer, MAX_SPAN_DEPTH,
    NoopSpanGuard, NoopTelemetrySink, ProfilerDiagnostics, SpanCategory, SpanRecord, SpanToken,
    SpikeDetectionConfig, SpikeFrame, SpikeReason, TelemetryClock, detect_spike_frames,
    stage_from_id, stage_to_id,
};
pub use quest_objective_dag_tracker::{
    ObjectiveId, ObjectiveProgress, ObjectiveSpec, ObjectiveState, PrerequisiteGate,
    QUEST_OBJECTIVE_DAG_TRACKER_HASH_DOMAIN, QuestDagError, QuestObjectiveDagTracker,
};
pub use resource_pool_regen_ledger::{
    AdvanceReport, MILLI_PER_UNIT, PoolMutationFailure, PoolMutationOutcome,
    RESOURCE_POOL_REGEN_LEDGER_HASH_DOMAIN, ReservationId, ReservationRecord, ResourcePoolConfig,
    ResourcePoolError, ResourcePoolKey, ResourcePoolLedgerStats, ResourcePoolRegenLedger,
    ResourcePoolSnapshot,
};
pub use resources::Resources;
pub use rng::DeterministicRng;
pub use scene::{
    SceneEntry, SceneHandle, SceneLifecycleEvent, SceneLifecyclePhase, SceneLoadMode,
    SceneMembership, SceneStack, SceneStackError, collect_entities_for_scene,
};
pub use schedule_conditions::{
    ConditionContext, ConditionEvaluation, ConditionExpr, ConditionalScheduleFilter,
    DependencySkipPolicy, FixedTick, GatedSchedulePlan, GatedScheduleWave, RunCondition,
    ScheduleConditionError, SkipReason, SkippedSystemDiagnostic,
};
pub use schedule_dag::{
    ScheduleDag, ScheduleDagError, SchedulePlan, ScheduleTieBreak, ScheduleWave,
};
pub use spatial::{
    CircleBody, SpatialHashGrid, SpatialHashGrid2D, SpatialHashGrid3D, resolve_circle_overlap,
    segment_circle_hit, solve_circle_separations, solve_circle_separations_with_scratch,
};
pub use spatial_event_bus::{
    CellCoord3, DEFAULT_MAX_BROADCAST_RADIUS, DEFAULT_MAX_DISPATCHES_PER_TICK,
    DEFAULT_MAX_PENDING_EVENTS, SPATIAL_EVENT_BUS_HASH_DOMAIN, SpatialBusConfig,
    SpatialDispatchRecord, SpatialDistanceMetric, SpatialEventBus, SpatialEventBusError,
    SpatialEventEnvelope, SpatialFlushReport, SpatialSubscriberId, SpatialSubscription,
    SpatialTopicId, clamp_signed_radius,
};
pub use state_schedule::{
    DEFAULT_MAX_TRANSITION_CHAIN_DEPTH, StateDefinition, StateFrameSchedulePlan, StateId,
    StateLayerId, StateLifecyclePhase, StateScheduleBatch, StateScheduleError,
    StateScheduleOrchestrator, StateTransitionAudit, StateTransitionOp, StateTransitionQueue,
    StateTransitionRequest, TransitionArbitrationPolicy,
};
pub use status_effect_stack_ledger::{
    ActiveEffectInstance, ApplyOutcome, DEFAULT_MAX_ENTITIES, DEFAULT_MAX_IMMUNITIES_PER_ENTITY,
    DEFAULT_MAX_INSTANCES_PER_ENTITY, DEFAULT_MAX_REGISTERED_SPECS, EffectId, EffectSpec,
    EffectTagId, ExclusiveGroupId, LedgerConfig, STATUS_EFFECT_STACK_LEDGER_HASH_DOMAIN,
    SourceEntityId, StackRefreshPolicy, StatusEffectStackLedger, StatusEvent, TargetEntityId,
};
pub use time::{
    DEFAULT_FIXED_DT, DEFAULT_MAX_FRAME_DT, DEFAULT_MAX_SUBSTEPS, FixedStepAccumulator,
    FixedTimestepClock, MAX_ALLOWED_SUBSTEPS, MAX_TIME_SCALE, SubstepConfig, SubstepReport,
    TimeContext, TimeScale,
};
pub use time_machine::{
    BranchTakeoverOutcome, DesyncDiff, DesyncSearchStrategy, DesyncStatus, EvictionPolicy,
    EvictionSummary, KeyframeSnapshot, LayerSnapshotBlob, SeekOutcome, SnapshotTimeline,
    TickHashSample, TimeMachineDriver, TimeMachineError, TimeMachineParticipant, TimelineConfig,
    capture_keyframe_from_participants, diff_snapshot_timelines, diff_timelines,
    restore_keyframe_to_participants,
};
pub use time_scale_scheduler::{
    MAX_SCHEDULER_SUBSTEPS_PER_FRAME, MAX_TIME_SCALE_PPM, NANOS_PER_SECOND, SCALE_ONE_PPM,
    TimeScaleFrameReport, TimeScaleGroup, TimeScaleGroupReport, TimeScaleGroupSnapshot,
    TimeScaleHitstopRequest, TimeScaleRampCurve, TimeScaleRampRequest, TimeScaleScheduler,
    TimeScaleSchedulerConfig, TimeScaleSchedulerError,
};
pub use timer::{
    CooldownEntry, CooldownPool, DeterministicTimer, MAX_TIMER_TRIGGERS_PER_TICK, TimerError,
    TimerEvent, TimerId, TimerMode, TimerPool,
};
pub use unbound_engine_macros::Inspectable;
pub use utility_scorer::{
    ActionEvaluation, ActionId, ConsiderationId, ConsiderationSpec, CooldownTrigger,
    DEFAULT_DECISION_HISTORY_CAPACITY, DEFAULT_HYSTERESIS_BONUS_PPM, MAX_HYSTERESIS_BONUS_PPM,
    MAX_PRIORITY_MULTIPLIER_PPM, ResponseCurve, ScoreAggregation, SignalId, UTILITY_SCORE_SCALE,
    UtilityActionSpec, UtilityDecision, UtilityDecisionRecord, UtilityScorer, UtilityScorerConfig,
    UtilityScorerError, UtilitySignalSet, clamp_ppm, sanitize_range_f32, sanitize_range_i64,
    sanitize_unit_f32, sanitize_unit_f64,
};

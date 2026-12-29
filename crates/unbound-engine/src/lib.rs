pub mod assembly;
pub mod bridge;
#[cfg(feature = "script-chascript")]
pub mod chascript_backend;
pub mod crash_blackbox;
pub mod debug_viz;
pub mod event_blueprint;
pub mod frame_pacing_watchdog;
pub mod game_host;
pub mod i18n_bridge;
pub mod i18n_font_fallback_delta_patch_runtime_bridge;
pub mod i18n_font_fallback_runtime_bridge;
pub mod i18n_glossary_term_runtime_bridge;
pub mod i18n_hot_reload_bridge;
pub mod i18n_locale_catalog_delta_patch_runtime_bridge;
pub mod i18n_plural_rule_delta_patch_runtime_bridge;
pub mod i18n_variant_runtime_bridge;
pub mod mod_bridge;
pub mod mod_capability_policy_runtime_bridge;
pub mod mod_dependency_lock_runtime_bridge;
pub mod mod_hot_reload;
pub mod mod_hot_reload_plan_delta_patch_runtime_bridge;
pub mod mod_load_order_delta_patch_runtime_bridge;
pub mod mod_profile_delta_patch_runtime_bridge;
pub mod mod_profile_runtime_bridge;
pub mod mod_quarantine_delta_patch_runtime_bridge;
pub mod mod_runtime_bridge;
pub mod mod_sandbox_attestation_delta_patch_runtime_bridge;
pub mod mod_sandbox_attestation_runtime_bridge;
pub mod mod_sandbox_runtime_bridge;
pub mod narrative_dialogue_delta_patch_runtime_bridge;
pub mod narrative_media_delta_patch_runtime_bridge;
pub mod narrative_quest_delta_patch_runtime_bridge;
pub mod narrative_runtime_bridge;
pub mod net_bridge;
pub mod pie;
pub mod readiness_gate;
pub mod scenario_determinism_harness;
pub mod scene_manager;
pub mod script_event_runtime;
pub mod script_sandbox;

pub use unbound_3d_host as host_3d;
pub use unbound_3d_ui as ui_3d;
pub use unbound_app as app;
pub use unbound_app::crash;
pub use unbound_engine_animation as animation;
pub use unbound_engine_assets as assets;
pub use unbound_engine_audio as audio;
pub use unbound_engine_core as core;
pub use unbound_engine_input as input;
#[cfg(any(feature = "debug-overlay", feature = "editor", feature = "live-ctl"))]
pub use unbound_engine_inspector as inspector;
pub use unbound_engine_macros as macros;
pub use unbound_engine_nav as nav;
pub use unbound_engine_persist as persist;
pub use unbound_engine_physics as physics;
pub use unbound_engine_render as render;
pub use unbound_engine_ui as ui;
pub use unbound_gpu as gpu;
pub use unbound_i18n as i18n;

pub use assembly::{
    CrashBlackboxHook, DEFAULT_ENGINE_RNG_SEED, FIXED_UPDATE_ANIMATION_SYSTEM_NAME,
    FIXED_UPDATE_BRIDGE_ANIM_EVENT_SYSTEM_NAME, FIXED_UPDATE_CORE_ORDER_CONTRACT,
    FIXED_UPDATE_CRASH_BLACKBOX_SYSTEM_NAME, FIXED_UPDATE_CRASH_BLACKBOX_SYSTEM_ORDER,
    FIXED_UPDATE_PHYSICS_SYSTEM_NAME, R5DefaultSwitches, StandardEngineConfig,
    StandardEnginePlugins, assemble_headless_app, assemble_standard_app,
    compute_animation_layer_hash, compute_ecs_layer_hash, compute_input_layer_hash,
    compute_layered_world_hash, compute_layered_world_hash_with_ecs, compute_nav_layer_hash,
    compute_physics_layer_hash, compute_rng_clock_layer_hash,
    crash_blackbox_record_tick_boundary_system, extract_r4_render_state, extract_r5_render_state,
    has_active_r4_render_state, has_active_r5_render_state, verify_fixed_update_order_contract,
};
#[cfg(any(feature = "debug-overlay", feature = "editor", feature = "live-ctl"))]
pub use assembly::{
    collect_inspector_subsystem_hashes, compute_inspector_layered_world_hash,
    create_live_ctl_dispatcher, sync_live_ctl_subsystems,
};
pub use bridge::{
    ANIM_EVENT_BRIDGE_SYSTEM_ORDER, ActivePromptGlyphState as BridgeActivePromptGlyphState,
    AnimEventBridgeState, AnimEventBridgeTable, AnimEventPhaseFilter, BridgeAction,
    INPUT_UI_SYNC_BRIDGE_SYSTEM_ORDER, PhysicsCameraObstacleAdapter,
    active_device_to_prompt_glyph_source, active_device_to_ui_input_source, camera_state_view_proj,
    configure_viewport_role_routing, dispatch_animation_events_system, prompt_glyph_family_tag,
    register_viewport_role_in_world_state, resolve_spring_arm_with_physics,
    sync_camera_state_to_ui, sync_input_device_to_ui_system, sync_r4_render_state_to_viewport,
    sync_r5_render_state_to_viewport, unregister_viewport_from_world_state,
    viewport_world_domain_diagnostics,
};
#[cfg(any(feature = "debug-overlay", feature = "editor"))]
pub use bridge::{
    build_viewport_r5_feature_snapshot, build_viewport_r5_feature_snapshot_with_pool,
    inspect_viewport_hiz_mip, inspect_viewport_octahedral_normal,
    sync_viewport_r4_to_debug_overlay, sync_viewport_r5_to_debug_overlay,
};
#[cfg(feature = "script-chascript")]
pub use chascript_backend::{
    CHASCRIPT_BACKEND_SCHEMA_VERSION, CHASCRIPT_MAX_LOOP_UNROLL, CHASCRIPT_SOURCE_DIGEST_DOMAIN,
    ChaScriptCompileError, ChaScriptCompiledModule, ChaScriptHotReloadError,
    ChaScriptHotReloadReport, ChaScriptHotReloadSession, compile_chascript_module,
    compile_chascript_source, hash_chascript_source,
};
pub use crash_blackbox::{
    BacktraceFrame, CRASH_BUNDLE_DIR_NAME, CRASH_DIAGNOSTIC_FILE_NAME,
    CRASH_DIAGNOSTIC_SCHEMA_VERSION, CrashBlackboxConfig, CrashBlackboxError,
    CrashBlackboxRecorder, CrashBundleOutput, CrashCaptureOutcome, CrashDiagnosticDocument,
    DEFAULT_CRASH_BLACKBOX_CHECKPOINT_INTERVAL, DEFAULT_CRASH_BLACKBOX_MAX_BYTES,
    DEFAULT_CRASH_BLACKBOX_MAX_TAIL_TICKS, InputDeviceSummary, LayeredWorldHashHex,
    SymbolizationInput, TAIL_REPLAY_FILE_NAME, TailReplayMetadata,
    attach_blackbox_to_crash_runtime, compute_current_binary_blake3, current_target_triple,
    default_build_id, extract_raw_backtrace_frames, summarize_input_devices,
};
pub use debug_viz::{
    DdgiDebugVizConfig, DebugVizBridgeToggles, FlowFieldDebugVizConfig, KccDebugVizParams,
    NavAnimationLinkViz, R4DebugVizToggles, R5DebugVizToggles, Sh9DebugVizConfig,
    SpringArmDebugVizParams, emit_ddgi_cascade_debug_wireframe, emit_flow_field_debug_wireframe,
    emit_kcc_debug_wireframe, emit_navmesh_debug_wireframe, emit_r4_state_debug_wireframe,
    emit_r5_state_debug_wireframe, emit_sh9_volume_debug_wireframe,
    emit_spring_arm_debug_wireframe,
};
pub use event_blueprint::{
    BP_MAX_ACTIONS_PER_RULE, BP_MAX_CASCADE_DEPTH, BP_MAX_COMMANDS_PER_ENTITY_PER_TICK,
    BP_MAX_EXPR_DEPTH, BP_MAX_RETAINED_TRACES, BP_MAX_RULES_FIRED_PER_ENTITY_PER_TICK,
    BlueprintCommand, BlueprintCommandBuffer, BlueprintCommandKind, BlueprintDispatchSummary,
    BlueprintEntityState, BlueprintHotReloadOutcome, BlueprintTickReport, BlueprintTraceEntry,
    BlueprintTriggerEvent, BlueprintTriggerInput, BpActionExpr, BpBlackboardLiteral,
    BpBlackboardWriteValue, BpConditionExpr, CompiledEventBlueprint, E_BP_DEPTH_OR_BUDGET_EXCEEDED,
    E_BP_DUPLICATE_RULE_ID, E_BP_INVALID_ACTION_TARGET, E_BP_NON_FINITE_FLOAT, E_BP_SCHEMA_VERSION,
    E_BP_STATIC_FEEDBACK_LOOP, EVENT_BLUEPRINT_SCHEMA_VERSION,
    EVENT_BLUEPRINT_STRUCTURE_HASH_DOMAIN, EVENT_BP_SNAPSHOT_VERSION, EventBlueprintAsset,
    EventBlueprintAssetDef, EventBlueprintError, EventBlueprintRuleDef, EventBlueprintRuntime,
    EventTriggerDef, GameplayTagChange, GameplayTagOp, MAGIC_EVENT_BP,
    W_BP_CASCADE_BUDGET_EXCEEDED, compile_event_blueprint, compute_blueprint_structure_hash,
    dispatch_blueprint_commands_to_world, parse_event_blueprint_ron,
    project_blackboard_to_anim_graph, validate_event_blueprint,
};
pub use frame_pacing_watchdog::{
    BreakerState, BudgetValidationError, FRAME_PACING_WATCHDOG_DOMAIN,
    FRAME_PACING_WATCHDOG_PARTICIPANT_NAME, FRAME_PACING_WATCHDOG_SCHEMA_VERSION,
    FramePacingWatchdog, SubsystemBreaker, SubsystemFrameSample, SubsystemKey, WatchdogBudget,
    WatchdogDecision, WatchdogError,
};
pub use game_host::{
    DEFAULT_GAME_CRASH_DIR_ENV, DEFAULT_GAME_CRASH_PRESET, DEFAULT_GAME_WINDOW_HEIGHT,
    DEFAULT_GAME_WINDOW_MIN_HEIGHT, DEFAULT_GAME_WINDOW_MIN_WIDTH, DEFAULT_GAME_WINDOW_TITLE,
    DEFAULT_GAME_WINDOW_WIDTH, GAME_HOST_CONTROL_CLOSE_KEY, GAME_HOST_CONTROL_DRAG_KEY,
    GAME_HOST_CONTROL_MINIMIZE_KEY, GAME_HOST_CONTROLS_ROOT_KEY, GameCursorMode, GameHostApp,
    GameHostState, GameWindowConfig, GameWindowMode, HoverWindowControlsConfig,
    HoverWindowControlsState, configure_game_host_viewport_role, default_game_crash_dir,
    default_game_crash_runtime_builder, format_startup_error_diagnostic,
    install_default_game_crash_runtime, run_game, run_game_with_crash_runtime,
};
#[cfg(any(feature = "live-ctl", feature = "debug-overlay", feature = "editor"))]
pub use game_host::{
    GameLiveCtlConfig, LIVE_CTL_ADDR_ENV, LiveCtlEnvError, LiveCtlHostBridge,
    parse_live_ctl_addr_env,
};
#[cfg(any(feature = "debug-overlay", feature = "editor"))]
pub use game_host::{
    sync_game_host_r4_debug_overlay, sync_game_host_r4_performance_metrics,
    sync_game_host_r5_debug_overlay, sync_game_host_r5_performance_metrics,
};
pub use i18n_bridge::{
    I18N_BRIDGE_PARTICIPANT_NAME, I18N_BRIDGE_RELOAD_EVENT_DOMAIN, I18N_BRIDGE_SNAPSHOT_MAGIC,
    I18N_BRIDGE_SNAPSHOT_VERSION, I18N_BRIDGE_STATE_DIGEST_DOMAIN, I18N_BRIDGE_SWITCH_EVENT_DOMAIN,
    I18nBridgeError, I18nCsvReloadBatch, I18nCsvReloadRequest, I18nHotReloadAuditEvent,
    I18nRuntimeBridge, I18nRuntimeCheckpoint, I18nSafepointPhase, LocaleSwitchEvent,
};
pub use i18n_font_fallback_delta_patch_runtime_bridge::{
    DEFAULT_MAX_I18N_FONT_FALLBACK_DELTA_DIAGNOSTICS_LEN,
    DEFAULT_MAX_I18N_FONT_FALLBACK_DELTA_EVENTS_LEN,
    DEFAULT_MAX_I18N_FONT_FALLBACK_DELTA_HISTORY_LEN,
    DEFAULT_MAX_I18N_FONT_FALLBACK_DELTA_ROLLBACK_STACK_LEN,
    I18N_FONT_FALLBACK_DELTA_BRIDGE_PARTICIPANT_NAME,
    I18N_FONT_FALLBACK_DELTA_BRIDGE_SCHEMA_VERSION,
    I18N_FONT_FALLBACK_DELTA_BRIDGE_SNAPSHOT_DIGEST_DOMAIN,
    I18N_FONT_FALLBACK_DELTA_BRIDGE_STATE_DIGEST_DOMAIN,
    I18N_FONT_FALLBACK_DELTA_BRIDGE_TX_DIGEST_DOMAIN, I18nFontFallbackDeltaBridgeError,
    I18nFontFallbackDeltaDiagnosticCode, I18nFontFallbackDeltaDiagnosticSeverity,
    I18nFontFallbackDeltaEventKind, I18nFontFallbackDeltaGateDecision,
    I18nFontFallbackDeltaGateVerdict, I18nFontFallbackDeltaHotSwapFault,
    I18nFontFallbackDeltaHotSwapOutcome, I18nFontFallbackDeltaPatchRuntimeBridge,
    I18nFontFallbackDeltaResolvedChain, I18nFontFallbackDeltaRollbackOutcome,
    I18nFontFallbackDeltaRuntimeDiagnostic, I18nFontFallbackDeltaRuntimeEvent,
    I18nFontFallbackDeltaRuntimePolicy, I18nFontFallbackDeltaRuntimeSnapshot,
    I18nFontFallbackDeltaRuntimeStats, I18nFontFallbackDeltaStoreLoadMode,
    I18nFontFallbackDeltaStoreLoadOutcome, I18nFontFallbackDeltaTxKind,
    I18nFontFallbackDeltaTxRecord, I18nFontFallbackDeltaTxStatus,
};
pub use i18n_font_fallback_runtime_bridge::{
    DEFAULT_MAX_FONT_FALLBACK_DIAGNOSTICS_LEN, DEFAULT_MAX_FONT_FALLBACK_HISTORY_LEN,
    GlyphCoveragePolicy, I18N_FONT_FALLBACK_BRIDGE_PARTICIPANT_NAME,
    I18N_FONT_FALLBACK_BRIDGE_REPORT_DIGEST_DOMAIN,
    I18N_FONT_FALLBACK_BRIDGE_RESOLUTION_DIGEST_DOMAIN, I18N_FONT_FALLBACK_BRIDGE_SCHEMA_VERSION,
    I18N_FONT_FALLBACK_BRIDGE_SNAPSHOT_DIGEST_DOMAIN,
    I18N_FONT_FALLBACK_BRIDGE_STATE_DIGEST_DOMAIN, I18nFontChainDiff, I18nFontChainDiffStatus,
    I18nFontChainResolution, I18nFontFallbackChangeKind, I18nFontFallbackChangeReport,
    I18nFontFallbackDiagnosticEntry, I18nFontFallbackDiagnosticKind,
    I18nFontFallbackDiagnosticSeverity, I18nFontFallbackHistoryEntry,
    I18nFontFallbackRegistryPatch, I18nFontFallbackRuntimeBridge,
    I18nFontFallbackRuntimeBridgeError, I18nFontFallbackRuntimePolicy,
    I18nFontFallbackRuntimeSnapshot, I18nFontFallbackRuntimeStats, I18nFontRuntimeOverride,
    I18nGlyphResolutionOutcome,
};
pub use i18n_glossary_term_runtime_bridge::{
    DEFAULT_MAX_I18N_GLOSSARY_DIAGNOSTICS_LEN, DEFAULT_MAX_I18N_GLOSSARY_EVENTS_LEN,
    DEFAULT_MAX_I18N_GLOSSARY_HISTORY_LEN, DEFAULT_MAX_I18N_GLOSSARY_ROLLBACK_STACK_LEN,
    I18N_GLOSSARY_TERM_BRIDGE_PARTICIPANT_NAME, I18N_GLOSSARY_TERM_BRIDGE_SCHEMA_VERSION,
    I18N_GLOSSARY_TERM_BRIDGE_SNAPSHOT_DIGEST_DOMAIN,
    I18N_GLOSSARY_TERM_BRIDGE_STATE_DIGEST_DOMAIN, I18N_GLOSSARY_TERM_BRIDGE_TX_DIGEST_DOMAIN,
    I18nGlossaryActiveRuleSummary, I18nGlossaryActiveTermSummary, I18nGlossaryComplianceGatePolicy,
    I18nGlossaryStoreLoadMode, I18nGlossaryTermDiagnosticCode, I18nGlossaryTermDiagnosticSeverity,
    I18nGlossaryTermEventKind, I18nGlossaryTermHotSwapFault, I18nGlossaryTermRuntimeBridge,
    I18nGlossaryTermRuntimeBridgeError, I18nGlossaryTermRuntimeDiagnostic,
    I18nGlossaryTermRuntimeEvent, I18nGlossaryTermRuntimePolicy, I18nGlossaryTermRuntimeSnapshot,
    I18nGlossaryTermRuntimeStats, I18nGlossaryTermTxHistoryEntry, I18nGlossaryTermTxKind,
    I18nGlossaryTermTxOutcome, I18nGlossaryTermTxStatus,
};
pub use i18n_hot_reload_bridge::{
    I18N_HOT_RELOAD_BRIDGE_SCHEMA_VERSION, I18N_HOT_RELOAD_DIAGNOSTIC_SNAPSHOT_DOMAIN,
    I18N_HOT_RELOAD_STATE_DIGEST_DOMAIN, I18N_HOT_RELOAD_TX_DIGEST_DOMAIN,
    I18nHotReloadBootstrapSpec, I18nHotReloadBridge, I18nHotReloadBridgeError,
    I18nHotReloadDiagnostic, I18nHotReloadDiagnosticSnapshot, I18nHotReloadHistoryEntry,
    I18nHotReloadPolicy, I18nHotReloadRollbackReason, I18nHotReloadTxOutcome,
    I18nHotReloadTxRequest, I18nHotReloadTxStatus, I18nLocaleSwitchOutcome,
    I18nOverrideConflictPolicy,
};
pub use i18n_locale_catalog_delta_patch_runtime_bridge::{
    DEFAULT_MAX_I18N_LOCALE_CATALOG_DIAGNOSTICS_LEN, DEFAULT_MAX_I18N_LOCALE_CATALOG_EVENTS_LEN,
    DEFAULT_MAX_I18N_LOCALE_CATALOG_HISTORY_LEN,
    DEFAULT_MAX_I18N_LOCALE_CATALOG_ROLLBACK_STACK_LEN,
    I18N_LOCALE_CATALOG_DELTA_BRIDGE_PARTICIPANT_NAME,
    I18N_LOCALE_CATALOG_DELTA_BRIDGE_SCHEMA_VERSION,
    I18N_LOCALE_CATALOG_DELTA_BRIDGE_SNAPSHOT_DIGEST_DOMAIN,
    I18N_LOCALE_CATALOG_DELTA_BRIDGE_STATE_DIGEST_DOMAIN,
    I18N_LOCALE_CATALOG_DELTA_BRIDGE_TX_DIGEST_DOMAIN, I18nLocaleCatalogActiveMessageSummary,
    I18nLocaleCatalogAuditGatePolicy, I18nLocaleCatalogDeltaPatchRuntimeBridge,
    I18nLocaleCatalogDiagnosticCode, I18nLocaleCatalogDiagnosticSeverity,
    I18nLocaleCatalogEventKind, I18nLocaleCatalogGateVerdict, I18nLocaleCatalogHotSwapFault,
    I18nLocaleCatalogRuntimeBridgeError, I18nLocaleCatalogRuntimeDiagnostic,
    I18nLocaleCatalogRuntimeEvent, I18nLocaleCatalogRuntimePolicy,
    I18nLocaleCatalogRuntimeSnapshot, I18nLocaleCatalogRuntimeStats,
    I18nLocaleCatalogStoreLoadMode, I18nLocaleCatalogStorePreflightReport,
    I18nLocaleCatalogTxHistoryEntry, I18nLocaleCatalogTxKind, I18nLocaleCatalogTxOutcome,
    I18nLocaleCatalogTxStatus,
};
pub use i18n_plural_rule_delta_patch_runtime_bridge::{
    DEFAULT_MAX_I18N_PLURAL_RULE_DELTA_DIAGNOSTICS_LEN,
    DEFAULT_MAX_I18N_PLURAL_RULE_DELTA_EVENTS_LEN, DEFAULT_MAX_I18N_PLURAL_RULE_DELTA_HISTORY_LEN,
    DEFAULT_MAX_I18N_PLURAL_RULE_DELTA_ROLLBACK_STACK_LEN,
    I18N_PLURAL_RULE_DELTA_BRIDGE_PARTICIPANT_NAME, I18N_PLURAL_RULE_DELTA_BRIDGE_SCHEMA_VERSION,
    I18N_PLURAL_RULE_DELTA_BRIDGE_SNAPSHOT_DIGEST_DOMAIN,
    I18N_PLURAL_RULE_DELTA_BRIDGE_STATE_DIGEST_DOMAIN,
    I18N_PLURAL_RULE_DELTA_BRIDGE_TX_DIGEST_DOMAIN, I18nPluralRuleDeltaAuditGatePolicy,
    I18nPluralRuleDeltaBridgeError, I18nPluralRuleDeltaDiagnosticSeverity,
    I18nPluralRuleDeltaEventKind, I18nPluralRuleDeltaGateDecision, I18nPluralRuleDeltaGateVerdict,
    I18nPluralRuleDeltaHotSwapFault, I18nPluralRuleDeltaHotSwapOutcome,
    I18nPluralRuleDeltaPatchRuntimeBridge, I18nPluralRuleDeltaPersistRequest,
    I18nPluralRuleDeltaPreviewOutcome, I18nPluralRuleDeltaReplayOutcome,
    I18nPluralRuleDeltaRollbackOutcome, I18nPluralRuleDeltaRuntimeDiagnostic,
    I18nPluralRuleDeltaRuntimeDiagnosticCode, I18nPluralRuleDeltaRuntimeEvent,
    I18nPluralRuleDeltaRuntimePolicy, I18nPluralRuleDeltaRuntimeSnapshot,
    I18nPluralRuleDeltaStatusSummary, I18nPluralRuleDeltaStoreLoadMode,
    I18nPluralRuleDeltaStoreLoadOutcome, I18nPluralRuleDeltaTxRecord, I18nPluralRuleDeltaTxStatus,
};
pub use i18n_variant_runtime_bridge::{
    DEFAULT_MAX_VARIANT_DIAGNOSTICS_LEN, DEFAULT_MAX_VARIANT_HISTORY_LEN,
    I18N_VARIANT_BRIDGE_PARTICIPANT_NAME, I18N_VARIANT_BRIDGE_REPORT_DIGEST_DOMAIN,
    I18N_VARIANT_BRIDGE_RESOLUTION_DIGEST_DOMAIN, I18N_VARIANT_BRIDGE_SCHEMA_VERSION,
    I18N_VARIANT_BRIDGE_SNAPSHOT_DIGEST_DOMAIN, I18N_VARIANT_BRIDGE_STATE_DIGEST_DOMAIN,
    I18nVariantAssetDiff, I18nVariantAssetDiffStatus, I18nVariantCatalogPatch,
    I18nVariantChangeKind, I18nVariantChangeReport, I18nVariantDiagnosticEntry,
    I18nVariantDiagnosticKind, I18nVariantDiagnosticSeverity, I18nVariantHistoryEntry,
    I18nVariantResolutionOutcome, I18nVariantRuntimeBridge, I18nVariantRuntimeBridgeError,
    I18nVariantRuntimeOverride, I18nVariantRuntimePolicy, I18nVariantRuntimeSnapshot,
    I18nVariantRuntimeStats, VariantConstraintProfile, VariantConstraintRule,
    VariantPlatformProfile, VariantQualityTier,
};
pub use mod_bridge::{
    CrossSubsystemModReport, EngineCoreModMismatch, EngineModDescriptor, EngineModFingerprintPair,
    EngineModMismatchPolicy, EngineModStackDescriptor, ModBridgeError,
    check_cross_subsystem_mod_compatibility, check_save_preview_and_replay_mod_compatibility,
    compare_cross_subsystem_mod_fingerprints, derive_mod_fingerprints_from_snapshot,
    verify_fingerprint_pair_equivalence,
};
pub use mod_capability_policy_runtime_bridge::{
    DEFAULT_MAX_MOD_CAPABILITY_POLICY_DIAGNOSTICS_LEN,
    DEFAULT_MAX_MOD_CAPABILITY_POLICY_EVENTS_LEN, DEFAULT_MAX_MOD_CAPABILITY_POLICY_HISTORY_LEN,
    DEFAULT_MAX_MOD_CAPABILITY_POLICY_ROLLBACK_STACK_LEN,
    MOD_CAPABILITY_POLICY_BRIDGE_PARTICIPANT_NAME, MOD_CAPABILITY_POLICY_BRIDGE_SCHEMA_VERSION,
    MOD_CAPABILITY_POLICY_BRIDGE_SNAPSHOT_DIGEST_DOMAIN,
    MOD_CAPABILITY_POLICY_BRIDGE_STATE_DIGEST_DOMAIN,
    MOD_CAPABILITY_POLICY_BRIDGE_TX_DIGEST_DOMAIN, ModCapabilityPolicyActiveModSummary,
    ModCapabilityPolicyApprovalGatePolicy, ModCapabilityPolicyDiagnosticCode,
    ModCapabilityPolicyDiagnosticSeverity, ModCapabilityPolicyEventKind,
    ModCapabilityPolicyHotSwapFault, ModCapabilityPolicyRuntimeBridge,
    ModCapabilityPolicyRuntimeBridgeError, ModCapabilityPolicyRuntimeDiagnostic,
    ModCapabilityPolicyRuntimeEvent, ModCapabilityPolicyRuntimePolicy,
    ModCapabilityPolicyRuntimeSnapshot, ModCapabilityPolicyRuntimeStats,
    ModCapabilityPolicyStoreLoadMode, ModCapabilityPolicyTxHistoryEntry, ModCapabilityPolicyTxKind,
    ModCapabilityPolicyTxOutcome, ModCapabilityPolicyTxStatus,
};
pub use mod_dependency_lock_runtime_bridge::{
    DEFAULT_MAX_MOD_DEPENDENCY_LOCK_DIAGNOSTICS_LEN, DEFAULT_MAX_MOD_DEPENDENCY_LOCK_EVENTS_LEN,
    DEFAULT_MAX_MOD_DEPENDENCY_LOCK_HISTORY_LEN,
    DEFAULT_MAX_MOD_DEPENDENCY_LOCK_ROLLBACK_STACK_LEN,
    MOD_DEPENDENCY_LOCK_BRIDGE_PARTICIPANT_NAME, MOD_DEPENDENCY_LOCK_BRIDGE_SCHEMA_VERSION,
    MOD_DEPENDENCY_LOCK_BRIDGE_SNAPSHOT_DIGEST_DOMAIN,
    MOD_DEPENDENCY_LOCK_BRIDGE_STATE_DIGEST_DOMAIN, MOD_DEPENDENCY_LOCK_BRIDGE_TX_DIGEST_DOMAIN,
    ModDependencyLockActiveModSummary, ModDependencyLockDiagnosticCode,
    ModDependencyLockDiagnosticSeverity, ModDependencyLockEventKind, ModDependencyLockHotSwapFault,
    ModDependencyLockRuntimeBridge, ModDependencyLockRuntimeBridgeError,
    ModDependencyLockRuntimeDiagnostic, ModDependencyLockRuntimeEvent,
    ModDependencyLockRuntimePolicy, ModDependencyLockRuntimeSnapshot,
    ModDependencyLockRuntimeStats, ModDependencyLockStoreLoadMode, ModDependencyLockTxHistoryEntry,
    ModDependencyLockTxKind, ModDependencyLockTxOutcome, ModDependencyLockTxStatus,
    ModDependencyLockUpgradeGatePolicy,
};
pub use mod_hot_reload::{
    MOD_HOT_RELOAD_AUDIT_DIGEST_DOMAIN, MOD_HOT_RELOAD_STATE_DIGEST_DOMAIN,
    MOD_HOT_RELOAD_WORLD_BINDING_DOMAIN, ModConfigConflictPolicy, ModHotReloadAuditEvent,
    ModHotReloadCandidate, ModHotReloadCheckpoint, ModHotReloadCoordinator, ModHotReloadError,
    ModRuntimeConfigSnapshot, ModSafepointPhase, compute_world_hash_with_mod_state,
};
pub use mod_hot_reload_plan_delta_patch_runtime_bridge::{
    DEFAULT_MAX_MOD_HOT_RELOAD_PLAN_DELTA_DIAGNOSTICS_LEN,
    DEFAULT_MAX_MOD_HOT_RELOAD_PLAN_DELTA_EVENTS_LEN,
    DEFAULT_MAX_MOD_HOT_RELOAD_PLAN_DELTA_HISTORY_LEN,
    DEFAULT_MAX_MOD_HOT_RELOAD_PLAN_DELTA_ROLLBACK_STACK_LEN,
    MOD_HOT_RELOAD_PLAN_DELTA_BRIDGE_PARTICIPANT_NAME,
    MOD_HOT_RELOAD_PLAN_DELTA_BRIDGE_SCHEMA_VERSION,
    MOD_HOT_RELOAD_PLAN_DELTA_BRIDGE_SNAPSHOT_DIGEST_DOMAIN,
    MOD_HOT_RELOAD_PLAN_DELTA_BRIDGE_STATE_DIGEST_DOMAIN,
    MOD_HOT_RELOAD_PLAN_DELTA_BRIDGE_TX_DIGEST_DOMAIN, ModHotReloadPlanDeltaAuditGatePolicy,
    ModHotReloadPlanDeltaBridgeError, ModHotReloadPlanDeltaDiagnosticSeverity,
    ModHotReloadPlanDeltaEventKind, ModHotReloadPlanDeltaGateDecision,
    ModHotReloadPlanDeltaGateVerdict, ModHotReloadPlanDeltaHotSwapFault,
    ModHotReloadPlanDeltaHotSwapOutcome, ModHotReloadPlanDeltaPatchRuntimeBridge,
    ModHotReloadPlanDeltaPersistRequest, ModHotReloadPlanDeltaPreviewOutcome,
    ModHotReloadPlanDeltaReplayOutcome, ModHotReloadPlanDeltaRollbackOutcome,
    ModHotReloadPlanDeltaRuntimeDiagnostic, ModHotReloadPlanDeltaRuntimeDiagnosticCode,
    ModHotReloadPlanDeltaRuntimeEvent, ModHotReloadPlanDeltaRuntimePolicy,
    ModHotReloadPlanDeltaRuntimeSnapshot, ModHotReloadPlanDeltaStatusSummary,
    ModHotReloadPlanDeltaStoreLoadMode, ModHotReloadPlanDeltaStoreLoadOutcome,
    ModHotReloadPlanDeltaTxRecord, ModHotReloadPlanDeltaTxStatus,
};
pub use mod_load_order_delta_patch_runtime_bridge::{
    DEFAULT_MAX_MOD_LOAD_ORDER_DIAGNOSTICS_LEN, DEFAULT_MAX_MOD_LOAD_ORDER_EVENTS_LEN,
    DEFAULT_MAX_MOD_LOAD_ORDER_HISTORY_LEN, DEFAULT_MAX_MOD_LOAD_ORDER_ROLLBACK_STACK_LEN,
    MOD_LOAD_ORDER_DELTA_BRIDGE_PARTICIPANT_NAME, MOD_LOAD_ORDER_DELTA_BRIDGE_SCHEMA_VERSION,
    MOD_LOAD_ORDER_DELTA_BRIDGE_SNAPSHOT_DIGEST_DOMAIN,
    MOD_LOAD_ORDER_DELTA_BRIDGE_STATE_DIGEST_DOMAIN, MOD_LOAD_ORDER_DELTA_BRIDGE_TX_DIGEST_DOMAIN,
    ModLoadOrderActiveModSummary, ModLoadOrderApprovalGatePolicy,
    ModLoadOrderDeltaPatchRuntimeBridge, ModLoadOrderDiagnosticCode,
    ModLoadOrderDiagnosticSeverity, ModLoadOrderEventKind, ModLoadOrderGateVerdict,
    ModLoadOrderHotSwapFault, ModLoadOrderRuntimeBridgeError, ModLoadOrderRuntimeDiagnostic,
    ModLoadOrderRuntimeEvent, ModLoadOrderRuntimePolicy, ModLoadOrderRuntimeSnapshot,
    ModLoadOrderRuntimeStats, ModLoadOrderStoreLoadMode, ModLoadOrderStorePreflightReport,
    ModLoadOrderTxHistoryEntry, ModLoadOrderTxKind, ModLoadOrderTxOutcome, ModLoadOrderTxStatus,
};
pub use mod_profile_delta_patch_runtime_bridge::{
    DEFAULT_MAX_MOD_PROFILE_DELTA_DIAGNOSTICS_LEN, DEFAULT_MAX_MOD_PROFILE_DELTA_EVENTS_LEN,
    DEFAULT_MAX_MOD_PROFILE_DELTA_HISTORY_LEN, DEFAULT_MAX_MOD_PROFILE_DELTA_ROLLBACK_STACK_LEN,
    MOD_PROFILE_DELTA_BRIDGE_PARTICIPANT_NAME, MOD_PROFILE_DELTA_BRIDGE_SCHEMA_VERSION,
    MOD_PROFILE_DELTA_BRIDGE_SNAPSHOT_DIGEST_DOMAIN, MOD_PROFILE_DELTA_BRIDGE_STATE_DIGEST_DOMAIN,
    MOD_PROFILE_DELTA_BRIDGE_TX_DIGEST_DOMAIN, ModProfileDeltaAuditGatePolicy,
    ModProfileDeltaBridgeError, ModProfileDeltaDiagnosticSeverity, ModProfileDeltaEventKind,
    ModProfileDeltaGateDecision, ModProfileDeltaGateVerdict, ModProfileDeltaHotSwapFault,
    ModProfileDeltaHotSwapOutcome, ModProfileDeltaPatchRuntimeBridge,
    ModProfileDeltaPersistRequest, ModProfileDeltaPreviewOutcome, ModProfileDeltaReplayOutcome,
    ModProfileDeltaRollbackOutcome, ModProfileDeltaRuntimeDiagnostic,
    ModProfileDeltaRuntimeDiagnosticCode, ModProfileDeltaRuntimeEvent,
    ModProfileDeltaRuntimePolicy, ModProfileDeltaRuntimeSnapshot, ModProfileDeltaStatusSummary,
    ModProfileDeltaStoreLoadMode, ModProfileDeltaStoreLoadOutcome, ModProfileDeltaTxRecord,
    ModProfileDeltaTxStatus,
};
pub use mod_profile_runtime_bridge::{
    MOD_PROFILE_BRIDGE_ACTIVATION_DIGEST_DOMAIN, MOD_PROFILE_BRIDGE_PARTICIPANT_NAME,
    MOD_PROFILE_BRIDGE_SAVE_GATE_DIGEST_DOMAIN, MOD_PROFILE_BRIDGE_SCHEMA_VERSION,
    MOD_PROFILE_BRIDGE_SNAPSHOT_DIGEST_DOMAIN, MOD_PROFILE_BRIDGE_STATE_DIGEST_DOMAIN,
    ModProfileActivationHistoryEntry, ModProfileActivationOutcome, ModProfileActivationRequest,
    ModProfileActivationStatus, ModProfileActiveState, ModProfileBatchSaveGateOutcome,
    ModProfileBridgeDiagnostic, ModProfileLockfileFailurePolicy, ModProfileRuntimeBridge,
    ModProfileRuntimeBridgeError, ModProfileRuntimePolicy, ModProfileRuntimeSnapshot,
    ModProfileSaveGateOutcome,
};
pub use mod_quarantine_delta_patch_runtime_bridge::{
    DEFAULT_MAX_MOD_QUARANTINE_DELTA_DIAGNOSTICS_LEN, DEFAULT_MAX_MOD_QUARANTINE_DELTA_EVENTS_LEN,
    DEFAULT_MAX_MOD_QUARANTINE_DELTA_HISTORY_LEN,
    DEFAULT_MAX_MOD_QUARANTINE_DELTA_ROLLBACK_STACK_LEN,
    MOD_QUARANTINE_DELTA_BRIDGE_PARTICIPANT_NAME, MOD_QUARANTINE_DELTA_BRIDGE_SCHEMA_VERSION,
    MOD_QUARANTINE_DELTA_BRIDGE_SNAPSHOT_DIGEST_DOMAIN,
    MOD_QUARANTINE_DELTA_BRIDGE_STATE_DIGEST_DOMAIN, MOD_QUARANTINE_DELTA_BRIDGE_TX_DIGEST_DOMAIN,
    ModQuarantineDeltaAuditGatePolicy, ModQuarantineDeltaBridgeError,
    ModQuarantineDeltaDiagnosticSeverity, ModQuarantineDeltaEventKind,
    ModQuarantineDeltaGateDecision, ModQuarantineDeltaGateVerdict, ModQuarantineDeltaHotSwapFault,
    ModQuarantineDeltaHotSwapOutcome, ModQuarantineDeltaPatchRuntimeBridge,
    ModQuarantineDeltaPersistRequest, ModQuarantineDeltaPreviewOutcome,
    ModQuarantineDeltaReplayOutcome, ModQuarantineDeltaRollbackOutcome,
    ModQuarantineDeltaRuntimeDiagnostic, ModQuarantineDeltaRuntimeDiagnosticCode,
    ModQuarantineDeltaRuntimeEvent, ModQuarantineDeltaRuntimePolicy,
    ModQuarantineDeltaRuntimeSnapshot, ModQuarantineDeltaStatusSummary,
    ModQuarantineDeltaStoreLoadMode, ModQuarantineDeltaStoreLoadOutcome,
    ModQuarantineDeltaTxRecord, ModQuarantineDeltaTxStatus,
};
pub use mod_runtime_bridge::{
    MOD_RUNTIME_BRIDGE_SCHEMA_VERSION, MOD_RUNTIME_RELOAD_TX_DIGEST_DOMAIN,
    MOD_RUNTIME_SAVE_GATE_DIGEST_DOMAIN, MOD_RUNTIME_STACK_FINGERPRINT_DOMAIN,
    ModRuntimeBatchSaveGateReport, ModRuntimeBootstrapSpec, ModRuntimeBridge,
    ModRuntimeBridgeError, ModRuntimeEntryInput, ModRuntimeInvalidationEvent,
    ModRuntimeReloadDiagnostic, ModRuntimeReloadFault, ModRuntimeReloadOutcome,
    ModRuntimeReloadRequest, ModRuntimeReloadStatus, ModRuntimeSaveGateReport,
    ModRuntimeStackState, ModSaveGateVerdict,
};
pub use mod_sandbox_attestation_delta_patch_runtime_bridge::{
    DEFAULT_MAX_MOD_SANDBOX_ATTESTATION_DIAGNOSTICS_LEN,
    DEFAULT_MAX_MOD_SANDBOX_ATTESTATION_EVENTS_LEN,
    DEFAULT_MAX_MOD_SANDBOX_ATTESTATION_HISTORY_LEN,
    DEFAULT_MAX_MOD_SANDBOX_ATTESTATION_ROLLBACK_STACK_LEN,
    MOD_SANDBOX_ATTESTATION_DELTA_BRIDGE_PARTICIPANT_NAME,
    MOD_SANDBOX_ATTESTATION_DELTA_BRIDGE_SCHEMA_VERSION,
    MOD_SANDBOX_ATTESTATION_DELTA_BRIDGE_SNAPSHOT_DIGEST_DOMAIN,
    MOD_SANDBOX_ATTESTATION_DELTA_BRIDGE_STATE_DIGEST_DOMAIN,
    MOD_SANDBOX_ATTESTATION_DELTA_BRIDGE_TX_DIGEST_DOMAIN, ModSandboxAttestationAuditGatePolicy,
    ModSandboxAttestationBridgeError, ModSandboxAttestationDeltaAuditEvent,
    ModSandboxAttestationDeltaPatchRuntimeBridge, ModSandboxAttestationDeltaRuntimePolicy,
    ModSandboxAttestationDeltaRuntimeSnapshot, ModSandboxAttestationDiagnostic,
    ModSandboxAttestationDiagnosticCode, ModSandboxAttestationDiagnosticSeverity,
    ModSandboxAttestationEventKind, ModSandboxAttestationGateDecision,
    ModSandboxAttestationGateVerdict, ModSandboxAttestationHotSwapFault,
    ModSandboxAttestationHotSwapOutcome, ModSandboxAttestationRollbackOutcome,
    ModSandboxAttestationStoreLoadMode, ModSandboxAttestationStoreLoadOutcome,
    ModSandboxAttestationTxRecord, ModSandboxAttestationTxStatus,
};
pub use mod_sandbox_attestation_runtime_bridge::{
    ActiveAttestedModRecord, BlockedAttestedModRecord, DEFAULT_MAX_ATTESTATION_AUDIT_EVENTS,
    DEFAULT_MAX_ATTESTATION_BLOCKED_MODS, MOD_SANDBOX_ATTESTATION_BRIDGE_ADMISSION_DIGEST_DOMAIN,
    MOD_SANDBOX_ATTESTATION_BRIDGE_PARTICIPANT_NAME,
    MOD_SANDBOX_ATTESTATION_BRIDGE_PROJECTION_DIGEST_DOMAIN,
    MOD_SANDBOX_ATTESTATION_BRIDGE_RECONCILE_DIGEST_DOMAIN,
    MOD_SANDBOX_ATTESTATION_BRIDGE_SCHEMA_VERSION,
    MOD_SANDBOX_ATTESTATION_BRIDGE_SNAPSHOT_DIGEST_DOMAIN,
    MOD_SANDBOX_ATTESTATION_BRIDGE_STATE_DIGEST_DOMAIN, ModAttestationRuntimeStatus,
    ModSandboxAttestationAdmissionInput, ModSandboxAttestationAdmissionOutcome,
    ModSandboxAttestationAuditEvent, ModSandboxAttestationAuditEventKind,
    ModSandboxAttestationEnforcementMode, ModSandboxAttestationReconcileOutcome,
    ModSandboxAttestationRuntimeBridge, ModSandboxAttestationRuntimeBridgeError,
    ModSandboxAttestationRuntimePolicy, ModSandboxAttestationRuntimeProjection,
    ModSandboxAttestationRuntimeSnapshot, ModSandboxAttestationRuntimeStats,
};
pub use mod_sandbox_runtime_bridge::{
    ActiveModQuotaRecord, DEFAULT_MAX_QUARANTINED_MODS, DEFAULT_MAX_SANDBOX_DIAGNOSTICS,
    MOD_SANDBOX_BRIDGE_ADMISSION_DIGEST_DOMAIN, MOD_SANDBOX_BRIDGE_PARTICIPANT_NAME,
    MOD_SANDBOX_BRIDGE_PROJECTION_DIGEST_DOMAIN, MOD_SANDBOX_BRIDGE_SCHEMA_VERSION,
    MOD_SANDBOX_BRIDGE_SNAPSHOT_DIGEST_DOMAIN, MOD_SANDBOX_BRIDGE_STATE_DIGEST_DOMAIN,
    ModSandboxAdmissionDecision, ModSandboxAdmissionOutcome, ModSandboxDiagnosticEvent,
    ModSandboxDiagnosticEventKind, ModSandboxPolicyTier, ModSandboxQuotaLedger,
    ModSandboxRecomputeOutcome, ModSandboxRuntimeBridge, ModSandboxRuntimeBridgeError,
    ModSandboxRuntimePolicy, ModSandboxRuntimeProjection, ModSandboxRuntimeSnapshot,
    ModSandboxRuntimeStats, ModSandboxWarningAdmissionMode, QuarantinedModRecord,
};
pub use narrative_dialogue_delta_patch_runtime_bridge::{
    DEFAULT_MAX_NARRATIVE_DIALOGUE_DELTA_DIAGNOSTICS_LEN,
    DEFAULT_MAX_NARRATIVE_DIALOGUE_DELTA_EVENTS_LEN,
    DEFAULT_MAX_NARRATIVE_DIALOGUE_DELTA_HISTORY_LEN,
    DEFAULT_MAX_NARRATIVE_DIALOGUE_DELTA_ROLLBACK_STACK_LEN,
    NARRATIVE_DIALOGUE_DELTA_BRIDGE_PARTICIPANT_NAME,
    NARRATIVE_DIALOGUE_DELTA_BRIDGE_SCHEMA_VERSION,
    NARRATIVE_DIALOGUE_DELTA_BRIDGE_SNAPSHOT_DIGEST_DOMAIN,
    NARRATIVE_DIALOGUE_DELTA_BRIDGE_STATE_DIGEST_DOMAIN,
    NARRATIVE_DIALOGUE_DELTA_BRIDGE_TX_DIGEST_DOMAIN, NarrativeDialogueDeltaAuditGatePolicy,
    NarrativeDialogueDeltaBridgeError, NarrativeDialogueDeltaDiagnosticSeverity,
    NarrativeDialogueDeltaEventKind, NarrativeDialogueDeltaGateDecision,
    NarrativeDialogueDeltaGateVerdict, NarrativeDialogueDeltaHotSwapFault,
    NarrativeDialogueDeltaHotSwapOutcome, NarrativeDialogueDeltaPatchRuntimeBridge,
    NarrativeDialogueDeltaPersistRequest, NarrativeDialogueDeltaPreviewOutcome,
    NarrativeDialogueDeltaReplayOutcome, NarrativeDialogueDeltaRollbackOutcome,
    NarrativeDialogueDeltaRuntimeDiagnostic, NarrativeDialogueDeltaRuntimeDiagnosticCode,
    NarrativeDialogueDeltaRuntimeEvent, NarrativeDialogueDeltaRuntimePolicy,
    NarrativeDialogueDeltaRuntimeSnapshot, NarrativeDialogueDeltaStatusSummary,
    NarrativeDialogueDeltaStoreLoadMode, NarrativeDialogueDeltaStoreLoadOutcome,
    NarrativeDialogueDeltaTxRecord, NarrativeDialogueDeltaTxStatus,
};
pub use narrative_media_delta_patch_runtime_bridge::{
    DEFAULT_MAX_NARRATIVE_MEDIA_DELTA_DIAGNOSTICS_LEN,
    DEFAULT_MAX_NARRATIVE_MEDIA_DELTA_EVENTS_LEN, DEFAULT_MAX_NARRATIVE_MEDIA_DELTA_HISTORY_LEN,
    DEFAULT_MAX_NARRATIVE_MEDIA_DELTA_ROLLBACK_STACK_LEN,
    NARRATIVE_MEDIA_DELTA_BRIDGE_PARTICIPANT_NAME, NARRATIVE_MEDIA_DELTA_BRIDGE_SCHEMA_VERSION,
    NARRATIVE_MEDIA_DELTA_BRIDGE_SNAPSHOT_DIGEST_DOMAIN,
    NARRATIVE_MEDIA_DELTA_BRIDGE_STATE_DIGEST_DOMAIN,
    NARRATIVE_MEDIA_DELTA_BRIDGE_TX_DIGEST_DOMAIN, NarrativeMediaDeltaActiveSummary,
    NarrativeMediaDeltaAuditGatePolicy, NarrativeMediaDeltaDiagnosticCode,
    NarrativeMediaDeltaDiagnosticSeverity, NarrativeMediaDeltaEventKind,
    NarrativeMediaDeltaHotSwapFault, NarrativeMediaDeltaPatchRuntimeBridge,
    NarrativeMediaDeltaRuntimeBridgeError, NarrativeMediaDeltaRuntimeDiagnostic,
    NarrativeMediaDeltaRuntimeEvent, NarrativeMediaDeltaRuntimePolicy,
    NarrativeMediaDeltaRuntimeSnapshot, NarrativeMediaDeltaRuntimeStats,
    NarrativeMediaDeltaStoreLoadMode, NarrativeMediaDeltaTxHistoryEntry, NarrativeMediaDeltaTxKind,
    NarrativeMediaDeltaTxOutcome, NarrativeMediaDeltaTxStatus,
};
pub use narrative_quest_delta_patch_runtime_bridge::{
    DEFAULT_MAX_NARRATIVE_QUEST_DELTA_DIAGNOSTICS_LEN,
    DEFAULT_MAX_NARRATIVE_QUEST_DELTA_EVENTS_LEN, DEFAULT_MAX_NARRATIVE_QUEST_DELTA_HISTORY_LEN,
    DEFAULT_MAX_NARRATIVE_QUEST_DELTA_ROLLBACK_STACK_LEN,
    NARRATIVE_QUEST_DELTA_BRIDGE_PARTICIPANT_NAME, NARRATIVE_QUEST_DELTA_BRIDGE_SCHEMA_VERSION,
    NARRATIVE_QUEST_DELTA_BRIDGE_SNAPSHOT_DIGEST_DOMAIN,
    NARRATIVE_QUEST_DELTA_BRIDGE_STATE_DIGEST_DOMAIN,
    NARRATIVE_QUEST_DELTA_BRIDGE_TX_DIGEST_DOMAIN, NarrativeQuestDeltaAuditGatePolicy,
    NarrativeQuestDeltaBridgeError, NarrativeQuestDeltaDiagnosticSeverity,
    NarrativeQuestDeltaEventKind, NarrativeQuestDeltaGateDecision, NarrativeQuestDeltaGateVerdict,
    NarrativeQuestDeltaHotSwapFault, NarrativeQuestDeltaHotSwapOutcome,
    NarrativeQuestDeltaPatchRuntimeBridge, NarrativeQuestDeltaPersistRequest,
    NarrativeQuestDeltaPreviewOutcome, NarrativeQuestDeltaReplayOutcome,
    NarrativeQuestDeltaRollbackOutcome, NarrativeQuestDeltaRuntimeDiagnostic,
    NarrativeQuestDeltaRuntimeDiagnosticCode, NarrativeQuestDeltaRuntimeEvent,
    NarrativeQuestDeltaRuntimePolicy, NarrativeQuestDeltaRuntimeSnapshot,
    NarrativeQuestDeltaStatusSummary, NarrativeQuestDeltaStoreLoadMode,
    NarrativeQuestDeltaStoreLoadOutcome, NarrativeQuestDeltaTxRecord, NarrativeQuestDeltaTxStatus,
};
pub use narrative_runtime_bridge::{
    DEFAULT_MAX_NARRATIVE_HISTORY_LEN, NARRATIVE_BRIDGE_PARTICIPANT_NAME,
    NARRATIVE_BRIDGE_PROJECTION_DIGEST_DOMAIN, NARRATIVE_BRIDGE_SCHEMA_VERSION,
    NARRATIVE_BRIDGE_SNAPSHOT_DIGEST_DOMAIN, NARRATIVE_BRIDGE_STATE_DIGEST_DOMAIN,
    NarrativeAssetSlotRef, NarrativeChoiceSpec, NarrativeDiagnosticEntry, NarrativeDiagnosticKind,
    NarrativeDiagnosticStats, NarrativeGraphSpec, NarrativeHistoryEntry, NarrativeNodeProjection,
    NarrativeNodeSpec, NarrativeResolutionStatus, NarrativeRuntimeBridge,
    NarrativeRuntimeBridgeError, NarrativeRuntimePolicy, NarrativeRuntimeSnapshot,
    NarrativeSessionStatus, ResolvedNarrativeAssetVariant, ResolvedNarrativeChoice,
    ResolvedNarrativeText,
};
pub use net_bridge::{
    DEFAULT_NET_BRIDGE_REDUNDANT_WINDOW, DEFAULT_NET_BRIDGE_TAIL_BYTES,
    DEFAULT_NET_BRIDGE_TAIL_TICKS, DESYNC_BUNDLE_DIR_NAME, DESYNC_REPORT_FILE_NAME,
    DesyncBisectionResult, DesyncBundleArtifact, InMemoryBridgeLinkProfile, InMemoryBridgeNetSim,
    InMemoryBridgeNetStats, LOCAL_TAIL_REPLAY_FILE_NAME, MAX_NET_BRIDGE_INPUT_BYTES,
    MAX_NET_BRIDGE_INPUT_DELAY, MAX_NET_BRIDGE_PLAYERS, MAX_NET_BRIDGE_ROLLBACK_FRAMES,
    MIN_NET_BRIDGE_PLAYERS, NET_BRIDGE_PPM_SCALE, NET_BRIDGE_SCHEMA_VERSION, NetBridgeConfig,
    NetBridgeError, NetBridgeEvent, NetBridgeInputBytes, NetBridgePacket, NetBridgeStallReason,
    NetBridgeStats, NetBridgeStepOutcome, NetBridgeTransport, NetDesyncDetails, NetFrameInputs,
    NetPlayerHandle, REMOTE_CHECKSUMS_FILE_NAME, RollbackSnapshotWindow, RollbackTimeMachineBridge,
    bisect_desync_between_timelines, bisect_desync_with_driver,
};
pub use pie::{
    AnimationPieParticipant, AssetsReloadPieParticipant, AudioPieParticipant,
    CoreRuntimePieParticipant, EnginePieParticipants, GameplayPrimitivesPieParticipant,
    NavPieParticipant, PhysicsPieParticipant, PieParticipantBundle, PieTimeMachineAdapter,
    RenderCameraPieParticipant, UiPieParticipant,
};
#[cfg(any(feature = "debug-overlay", feature = "editor", feature = "live-ctl"))]
pub use pie::{enter_pie_session_with_bundle, exit_pie_session_with_bundle};
pub use readiness_gate::{
    LocaleSwitchCheckRecord, PieParticipantLeakRecord, READINESS_GATE_AGGREGATE_DIGEST_DOMAIN,
    READINESS_GATE_REPORT_DIGEST_DOMAIN, READINESS_GATE_SCHEMA_VERSION,
    READINESS_GATE_STAGE_DIGEST_DOMAIN, READINESS_GATE_SUBSYSTEM_DIGEST_DOMAIN, ReadinessGateError,
    ReadinessGateRunner, ReadinessLocaleSwitchStep, ReadinessModExpectation,
    ReadinessNarrativeAction, ReadinessNarrativeExpectation, ReadinessReport, ReadinessRunSnapshot,
    ReadinessScenario, ReadinessStage, ReadinessStageRecord, ReadinessStageStatus,
    ReadinessVerdict, ReadinessViolation, ReadinessViolationCode, ReadinessViolationSeverity,
};
pub use scenario_determinism_harness::{
    DeterminismProbe, DivergenceReport, HarnessError, HarnessVerdict,
    SCENARIO_DETERMINISM_HARNESS_DOMAIN, SCENARIO_DETERMINISM_HARNESS_PARTICIPANT_NAME,
    SCENARIO_DETERMINISM_HARNESS_SCHEMA_VERSION, ScenarioConfig, ScenarioDeterminismHarness,
    TickDigest,
};
pub use scene_manager::{
    CleanupHookInvocation, DeterministicSceneStepper, NAV_SCENE_CLEANUP_HOOK_ID,
    NavEntityAgentRegistry, NavSceneCleanupHook, PHYSICS_SCENE_CLEANUP_HOOK_ID,
    PhysicsSceneCleanupHook, RecordingCleanupHook, SceneCommitReport, SceneEntityCleanupHook,
    SceneLoadSource, SceneManager, SceneManagerError, SceneStagingJob, SceneStagingPhase,
    SceneStepBudget, SceneStepReport, StagedEntityNode, StagedEntityPlan,
    commit_ready_scenes_in_app, step_scene_staging_in_app,
};
pub use script_event_runtime::{
    DEFAULT_MAX_SCRIPT_EVENT_BINDINGS_PER_TOPIC, DEFAULT_MAX_SCRIPT_EVENT_HISTORY_LEN,
    DEFAULT_MAX_SCRIPT_EVENT_ROLLBACK_STACK_LEN, SCRIPT_EVENT_RUNTIME_DISPATCH_DIGEST_DOMAIN,
    SCRIPT_EVENT_RUNTIME_HOT_SWAP_DIGEST_DOMAIN, SCRIPT_EVENT_RUNTIME_PARTICIPANT_NAME,
    SCRIPT_EVENT_RUNTIME_SCHEMA_VERSION, SCRIPT_EVENT_RUNTIME_STATE_DIGEST_DOMAIN,
    ScriptEventBinding, ScriptEventBindingKey, ScriptEventBindingOutcome,
    ScriptEventDispatchReport, ScriptEventExecutionStatus, ScriptEventRuntime,
    ScriptEventRuntimeConfig, ScriptEventRuntimeError, ScriptEventSafepointPhase,
    ScriptEventTrigger, ScriptHotSwapCandidate, ScriptHotSwapOutcome, ScriptVersionRecord,
};
pub use script_sandbox::{
    DEFAULT_SCRIPT_MAX_AUDIT_ENTRIES, DEFAULT_SCRIPT_MAX_CALL_DEPTH,
    DEFAULT_SCRIPT_MAX_EVENTS_PER_TICK, DEFAULT_SCRIPT_MAX_INSTRUCTIONS,
    DEFAULT_SCRIPT_MAX_MEMORY_BYTES, InMemoryScriptHostBridge, SCRIPT_SANDBOX_OUTPUT_DIGEST_DOMAIN,
    SCRIPT_SANDBOX_PARTICIPANT_NAME, SCRIPT_SANDBOX_PROGRAM_DIGEST_DOMAIN,
    SCRIPT_SANDBOX_SCHEMA_VERSION, SCRIPT_SANDBOX_STATE_DIGEST_DOMAIN, ScriptAuditDecision,
    ScriptAuditEntry, ScriptBudget, ScriptBudgetKind, ScriptBudgetMeter, ScriptBudgetUsage,
    ScriptCapability, ScriptCapabilitySet, ScriptEmittedEvent, ScriptExecutionContext, ScriptFloat,
    ScriptHostBridge, ScriptInstruction, ScriptInvocationResult, ScriptPieRollbackReport,
    ScriptPolicy, ScriptProgram, ScriptSandboxError, ScriptValue,
};

pub mod prelude {
    pub use crate::assembly::{
        CrashBlackboxHook, FIXED_UPDATE_CORE_ORDER_CONTRACT,
        FIXED_UPDATE_CRASH_BLACKBOX_SYSTEM_NAME, R5DefaultSwitches, StandardEngineConfig,
        StandardEnginePlugins, assemble_headless_app, assemble_standard_app,
        compute_layered_world_hash, extract_r4_render_state, extract_r5_render_state,
        has_active_r4_render_state, has_active_r5_render_state, verify_fixed_update_order_contract,
    };
    pub use crate::bridge::{
        ActivePromptGlyphState as BridgeActivePromptGlyphState, AnimEventBridgeState,
        AnimEventBridgeTable, AnimEventPhaseFilter, BridgeAction, PhysicsCameraObstacleAdapter,
        camera_state_view_proj, configure_viewport_role_routing,
        register_viewport_role_in_world_state, resolve_spring_arm_with_physics,
        sync_camera_state_to_ui, sync_r4_render_state_to_viewport,
        sync_r5_render_state_to_viewport, unregister_viewport_from_world_state,
        viewport_world_domain_diagnostics,
    };
    pub use crate::crash_blackbox::{
        BacktraceFrame, CRASH_BUNDLE_DIR_NAME, CRASH_DIAGNOSTIC_FILE_NAME,
        CRASH_DIAGNOSTIC_SCHEMA_VERSION, CrashBlackboxConfig, CrashBlackboxError,
        CrashBlackboxRecorder, CrashBundleOutput, CrashCaptureOutcome, CrashDiagnosticDocument,
        DEFAULT_CRASH_BLACKBOX_CHECKPOINT_INTERVAL, DEFAULT_CRASH_BLACKBOX_MAX_BYTES,
        DEFAULT_CRASH_BLACKBOX_MAX_TAIL_TICKS, InputDeviceSummary, LayeredWorldHashHex,
        SymbolizationInput, TAIL_REPLAY_FILE_NAME, TailReplayMetadata,
        attach_blackbox_to_crash_runtime, compute_current_binary_blake3, current_target_triple,
        default_build_id, summarize_input_devices,
    };
    pub use crate::debug_viz::{
        DdgiDebugVizConfig, DebugVizBridgeToggles, FlowFieldDebugVizConfig, KccDebugVizParams,
        NavAnimationLinkViz, R4DebugVizToggles, R5DebugVizToggles, Sh9DebugVizConfig,
        SpringArmDebugVizParams, emit_ddgi_cascade_debug_wireframe,
        emit_flow_field_debug_wireframe, emit_kcc_debug_wireframe, emit_navmesh_debug_wireframe,
        emit_r4_state_debug_wireframe, emit_r5_state_debug_wireframe,
        emit_sh9_volume_debug_wireframe, emit_spring_arm_debug_wireframe,
    };
    pub use crate::event_blueprint::{
        BlueprintCommand, BlueprintCommandBuffer, BlueprintCommandKind, BlueprintDispatchSummary,
        BlueprintEntityState, BlueprintHotReloadOutcome, BlueprintTickReport, BlueprintTraceEntry,
        BlueprintTriggerEvent, BlueprintTriggerInput, BpActionExpr, BpBlackboardLiteral,
        BpBlackboardWriteValue, BpConditionExpr, CompiledEventBlueprint, EventBlueprintAsset,
        EventBlueprintAssetDef, EventBlueprintError, EventBlueprintRuleDef, EventBlueprintRuntime,
        EventTriggerDef, GameplayTagChange, GameplayTagOp, compile_event_blueprint,
        compute_blueprint_structure_hash, dispatch_blueprint_commands_to_world,
        parse_event_blueprint_ron, project_blackboard_to_anim_graph, validate_event_blueprint,
    };
    pub use crate::game_host::{
        DEFAULT_GAME_CRASH_DIR_ENV, DEFAULT_GAME_CRASH_PRESET, GameCursorMode, GameWindowConfig,
        GameWindowMode, HoverWindowControlsConfig, configure_game_host_viewport_role,
        default_game_crash_dir, default_game_crash_runtime_builder,
        format_startup_error_diagnostic, install_default_game_crash_runtime, run_game,
        run_game_with_crash_runtime,
    };
    #[cfg(any(feature = "live-ctl", feature = "debug-overlay", feature = "editor"))]
    pub use crate::game_host::{
        GameLiveCtlConfig, LIVE_CTL_ADDR_ENV, LiveCtlEnvError, LiveCtlHostBridge,
        parse_live_ctl_addr_env,
    };
    pub use crate::i18n_bridge::{
        I18N_BRIDGE_PARTICIPANT_NAME, I18N_BRIDGE_RELOAD_EVENT_DOMAIN, I18N_BRIDGE_SNAPSHOT_MAGIC,
        I18N_BRIDGE_SNAPSHOT_VERSION, I18N_BRIDGE_STATE_DIGEST_DOMAIN,
        I18N_BRIDGE_SWITCH_EVENT_DOMAIN, I18nBridgeError, I18nCsvReloadBatch, I18nCsvReloadRequest,
        I18nHotReloadAuditEvent, I18nRuntimeBridge, I18nRuntimeCheckpoint, I18nSafepointPhase,
        LocaleSwitchEvent,
    };
    pub use crate::i18n_font_fallback_delta_patch_runtime_bridge::{
        DEFAULT_MAX_I18N_FONT_FALLBACK_DELTA_DIAGNOSTICS_LEN,
        DEFAULT_MAX_I18N_FONT_FALLBACK_DELTA_EVENTS_LEN,
        DEFAULT_MAX_I18N_FONT_FALLBACK_DELTA_HISTORY_LEN,
        DEFAULT_MAX_I18N_FONT_FALLBACK_DELTA_ROLLBACK_STACK_LEN,
        I18N_FONT_FALLBACK_DELTA_BRIDGE_PARTICIPANT_NAME,
        I18N_FONT_FALLBACK_DELTA_BRIDGE_SCHEMA_VERSION,
        I18N_FONT_FALLBACK_DELTA_BRIDGE_SNAPSHOT_DIGEST_DOMAIN,
        I18N_FONT_FALLBACK_DELTA_BRIDGE_STATE_DIGEST_DOMAIN,
        I18N_FONT_FALLBACK_DELTA_BRIDGE_TX_DIGEST_DOMAIN, I18nFontFallbackDeltaBridgeError,
        I18nFontFallbackDeltaDiagnosticCode, I18nFontFallbackDeltaDiagnosticSeverity,
        I18nFontFallbackDeltaEventKind, I18nFontFallbackDeltaGateDecision,
        I18nFontFallbackDeltaGateVerdict, I18nFontFallbackDeltaHotSwapFault,
        I18nFontFallbackDeltaHotSwapOutcome, I18nFontFallbackDeltaPatchRuntimeBridge,
        I18nFontFallbackDeltaResolvedChain, I18nFontFallbackDeltaRollbackOutcome,
        I18nFontFallbackDeltaRuntimeDiagnostic, I18nFontFallbackDeltaRuntimeEvent,
        I18nFontFallbackDeltaRuntimePolicy, I18nFontFallbackDeltaRuntimeSnapshot,
        I18nFontFallbackDeltaRuntimeStats, I18nFontFallbackDeltaStoreLoadMode,
        I18nFontFallbackDeltaStoreLoadOutcome, I18nFontFallbackDeltaTxKind,
        I18nFontFallbackDeltaTxRecord, I18nFontFallbackDeltaTxStatus,
    };
    pub use crate::i18n_font_fallback_runtime_bridge::{
        DEFAULT_MAX_FONT_FALLBACK_DIAGNOSTICS_LEN, DEFAULT_MAX_FONT_FALLBACK_HISTORY_LEN,
        GlyphCoveragePolicy, I18N_FONT_FALLBACK_BRIDGE_PARTICIPANT_NAME,
        I18N_FONT_FALLBACK_BRIDGE_REPORT_DIGEST_DOMAIN,
        I18N_FONT_FALLBACK_BRIDGE_RESOLUTION_DIGEST_DOMAIN,
        I18N_FONT_FALLBACK_BRIDGE_SCHEMA_VERSION, I18N_FONT_FALLBACK_BRIDGE_SNAPSHOT_DIGEST_DOMAIN,
        I18N_FONT_FALLBACK_BRIDGE_STATE_DIGEST_DOMAIN, I18nFontChainDiff, I18nFontChainDiffStatus,
        I18nFontChainResolution, I18nFontFallbackChangeKind, I18nFontFallbackChangeReport,
        I18nFontFallbackDiagnosticEntry, I18nFontFallbackDiagnosticKind,
        I18nFontFallbackDiagnosticSeverity, I18nFontFallbackHistoryEntry,
        I18nFontFallbackRegistryPatch, I18nFontFallbackRuntimeBridge,
        I18nFontFallbackRuntimeBridgeError, I18nFontFallbackRuntimePolicy,
        I18nFontFallbackRuntimeSnapshot, I18nFontFallbackRuntimeStats, I18nFontRuntimeOverride,
        I18nGlyphResolutionOutcome,
    };
    pub use crate::i18n_glossary_term_runtime_bridge::{
        DEFAULT_MAX_I18N_GLOSSARY_DIAGNOSTICS_LEN, DEFAULT_MAX_I18N_GLOSSARY_EVENTS_LEN,
        DEFAULT_MAX_I18N_GLOSSARY_HISTORY_LEN, DEFAULT_MAX_I18N_GLOSSARY_ROLLBACK_STACK_LEN,
        I18N_GLOSSARY_TERM_BRIDGE_PARTICIPANT_NAME, I18N_GLOSSARY_TERM_BRIDGE_SCHEMA_VERSION,
        I18N_GLOSSARY_TERM_BRIDGE_SNAPSHOT_DIGEST_DOMAIN,
        I18N_GLOSSARY_TERM_BRIDGE_STATE_DIGEST_DOMAIN, I18N_GLOSSARY_TERM_BRIDGE_TX_DIGEST_DOMAIN,
        I18nGlossaryActiveRuleSummary, I18nGlossaryActiveTermSummary,
        I18nGlossaryComplianceGatePolicy, I18nGlossaryStoreLoadMode,
        I18nGlossaryTermDiagnosticCode, I18nGlossaryTermDiagnosticSeverity,
        I18nGlossaryTermEventKind, I18nGlossaryTermHotSwapFault, I18nGlossaryTermRuntimeBridge,
        I18nGlossaryTermRuntimeBridgeError, I18nGlossaryTermRuntimeDiagnostic,
        I18nGlossaryTermRuntimeEvent, I18nGlossaryTermRuntimePolicy,
        I18nGlossaryTermRuntimeSnapshot, I18nGlossaryTermRuntimeStats,
        I18nGlossaryTermTxHistoryEntry, I18nGlossaryTermTxKind, I18nGlossaryTermTxOutcome,
        I18nGlossaryTermTxStatus,
    };
    pub use crate::i18n_hot_reload_bridge::{
        I18N_HOT_RELOAD_BRIDGE_SCHEMA_VERSION, I18N_HOT_RELOAD_DIAGNOSTIC_SNAPSHOT_DOMAIN,
        I18N_HOT_RELOAD_STATE_DIGEST_DOMAIN, I18N_HOT_RELOAD_TX_DIGEST_DOMAIN,
        I18nHotReloadBootstrapSpec, I18nHotReloadBridge, I18nHotReloadBridgeError,
        I18nHotReloadDiagnostic, I18nHotReloadDiagnosticSnapshot, I18nHotReloadHistoryEntry,
        I18nHotReloadPolicy, I18nHotReloadRollbackReason, I18nHotReloadTxOutcome,
        I18nHotReloadTxRequest, I18nHotReloadTxStatus, I18nLocaleSwitchOutcome,
        I18nOverrideConflictPolicy,
    };
    pub use crate::i18n_locale_catalog_delta_patch_runtime_bridge::{
        DEFAULT_MAX_I18N_LOCALE_CATALOG_DIAGNOSTICS_LEN,
        DEFAULT_MAX_I18N_LOCALE_CATALOG_EVENTS_LEN, DEFAULT_MAX_I18N_LOCALE_CATALOG_HISTORY_LEN,
        DEFAULT_MAX_I18N_LOCALE_CATALOG_ROLLBACK_STACK_LEN,
        I18N_LOCALE_CATALOG_DELTA_BRIDGE_PARTICIPANT_NAME,
        I18N_LOCALE_CATALOG_DELTA_BRIDGE_SCHEMA_VERSION,
        I18N_LOCALE_CATALOG_DELTA_BRIDGE_SNAPSHOT_DIGEST_DOMAIN,
        I18N_LOCALE_CATALOG_DELTA_BRIDGE_STATE_DIGEST_DOMAIN,
        I18N_LOCALE_CATALOG_DELTA_BRIDGE_TX_DIGEST_DOMAIN, I18nLocaleCatalogActiveMessageSummary,
        I18nLocaleCatalogAuditGatePolicy, I18nLocaleCatalogDeltaPatchRuntimeBridge,
        I18nLocaleCatalogDiagnosticCode, I18nLocaleCatalogDiagnosticSeverity,
        I18nLocaleCatalogEventKind, I18nLocaleCatalogGateVerdict, I18nLocaleCatalogHotSwapFault,
        I18nLocaleCatalogRuntimeBridgeError, I18nLocaleCatalogRuntimeDiagnostic,
        I18nLocaleCatalogRuntimeEvent, I18nLocaleCatalogRuntimePolicy,
        I18nLocaleCatalogRuntimeSnapshot, I18nLocaleCatalogRuntimeStats,
        I18nLocaleCatalogStoreLoadMode, I18nLocaleCatalogStorePreflightReport,
        I18nLocaleCatalogTxHistoryEntry, I18nLocaleCatalogTxKind, I18nLocaleCatalogTxOutcome,
        I18nLocaleCatalogTxStatus,
    };
    pub use crate::i18n_plural_rule_delta_patch_runtime_bridge::{
        DEFAULT_MAX_I18N_PLURAL_RULE_DELTA_DIAGNOSTICS_LEN,
        DEFAULT_MAX_I18N_PLURAL_RULE_DELTA_EVENTS_LEN,
        DEFAULT_MAX_I18N_PLURAL_RULE_DELTA_HISTORY_LEN,
        DEFAULT_MAX_I18N_PLURAL_RULE_DELTA_ROLLBACK_STACK_LEN,
        I18N_PLURAL_RULE_DELTA_BRIDGE_PARTICIPANT_NAME,
        I18N_PLURAL_RULE_DELTA_BRIDGE_SCHEMA_VERSION,
        I18N_PLURAL_RULE_DELTA_BRIDGE_SNAPSHOT_DIGEST_DOMAIN,
        I18N_PLURAL_RULE_DELTA_BRIDGE_STATE_DIGEST_DOMAIN,
        I18N_PLURAL_RULE_DELTA_BRIDGE_TX_DIGEST_DOMAIN, I18nPluralRuleDeltaAuditGatePolicy,
        I18nPluralRuleDeltaBridgeError, I18nPluralRuleDeltaDiagnosticSeverity,
        I18nPluralRuleDeltaEventKind, I18nPluralRuleDeltaGateDecision,
        I18nPluralRuleDeltaGateVerdict, I18nPluralRuleDeltaHotSwapFault,
        I18nPluralRuleDeltaHotSwapOutcome, I18nPluralRuleDeltaPatchRuntimeBridge,
        I18nPluralRuleDeltaPersistRequest, I18nPluralRuleDeltaPreviewOutcome,
        I18nPluralRuleDeltaReplayOutcome, I18nPluralRuleDeltaRollbackOutcome,
        I18nPluralRuleDeltaRuntimeDiagnostic, I18nPluralRuleDeltaRuntimeDiagnosticCode,
        I18nPluralRuleDeltaRuntimeEvent, I18nPluralRuleDeltaRuntimePolicy,
        I18nPluralRuleDeltaRuntimeSnapshot, I18nPluralRuleDeltaStatusSummary,
        I18nPluralRuleDeltaStoreLoadMode, I18nPluralRuleDeltaStoreLoadOutcome,
        I18nPluralRuleDeltaTxRecord, I18nPluralRuleDeltaTxStatus,
    };
    pub use crate::i18n_variant_runtime_bridge::{
        DEFAULT_MAX_VARIANT_DIAGNOSTICS_LEN, DEFAULT_MAX_VARIANT_HISTORY_LEN,
        I18N_VARIANT_BRIDGE_PARTICIPANT_NAME, I18N_VARIANT_BRIDGE_REPORT_DIGEST_DOMAIN,
        I18N_VARIANT_BRIDGE_RESOLUTION_DIGEST_DOMAIN, I18N_VARIANT_BRIDGE_SCHEMA_VERSION,
        I18N_VARIANT_BRIDGE_SNAPSHOT_DIGEST_DOMAIN, I18N_VARIANT_BRIDGE_STATE_DIGEST_DOMAIN,
        I18nVariantAssetDiff, I18nVariantAssetDiffStatus, I18nVariantCatalogPatch,
        I18nVariantChangeKind, I18nVariantChangeReport, I18nVariantDiagnosticEntry,
        I18nVariantDiagnosticKind, I18nVariantDiagnosticSeverity, I18nVariantHistoryEntry,
        I18nVariantResolutionOutcome, I18nVariantRuntimeBridge, I18nVariantRuntimeBridgeError,
        I18nVariantRuntimeOverride, I18nVariantRuntimePolicy, I18nVariantRuntimeSnapshot,
        I18nVariantRuntimeStats, VariantConstraintProfile, VariantConstraintRule,
        VariantPlatformProfile, VariantQualityTier,
    };
    pub use crate::mod_bridge::{
        CrossSubsystemModReport, EngineCoreModMismatch, EngineModDescriptor,
        EngineModFingerprintPair, EngineModMismatchPolicy, EngineModStackDescriptor,
        ModBridgeError, check_cross_subsystem_mod_compatibility,
        check_save_preview_and_replay_mod_compatibility, compare_cross_subsystem_mod_fingerprints,
        derive_mod_fingerprints_from_snapshot, verify_fingerprint_pair_equivalence,
    };
    pub use crate::mod_capability_policy_runtime_bridge::{
        DEFAULT_MAX_MOD_CAPABILITY_POLICY_DIAGNOSTICS_LEN,
        DEFAULT_MAX_MOD_CAPABILITY_POLICY_EVENTS_LEN,
        DEFAULT_MAX_MOD_CAPABILITY_POLICY_HISTORY_LEN,
        DEFAULT_MAX_MOD_CAPABILITY_POLICY_ROLLBACK_STACK_LEN,
        MOD_CAPABILITY_POLICY_BRIDGE_PARTICIPANT_NAME, MOD_CAPABILITY_POLICY_BRIDGE_SCHEMA_VERSION,
        MOD_CAPABILITY_POLICY_BRIDGE_SNAPSHOT_DIGEST_DOMAIN,
        MOD_CAPABILITY_POLICY_BRIDGE_STATE_DIGEST_DOMAIN,
        MOD_CAPABILITY_POLICY_BRIDGE_TX_DIGEST_DOMAIN, ModCapabilityPolicyActiveModSummary,
        ModCapabilityPolicyApprovalGatePolicy, ModCapabilityPolicyDiagnosticCode,
        ModCapabilityPolicyDiagnosticSeverity, ModCapabilityPolicyEventKind,
        ModCapabilityPolicyHotSwapFault, ModCapabilityPolicyRuntimeBridge,
        ModCapabilityPolicyRuntimeBridgeError, ModCapabilityPolicyRuntimeDiagnostic,
        ModCapabilityPolicyRuntimeEvent, ModCapabilityPolicyRuntimePolicy,
        ModCapabilityPolicyRuntimeSnapshot, ModCapabilityPolicyRuntimeStats,
        ModCapabilityPolicyStoreLoadMode, ModCapabilityPolicyTxHistoryEntry,
        ModCapabilityPolicyTxKind, ModCapabilityPolicyTxOutcome, ModCapabilityPolicyTxStatus,
    };
    pub use crate::mod_dependency_lock_runtime_bridge::{
        DEFAULT_MAX_MOD_DEPENDENCY_LOCK_DIAGNOSTICS_LEN,
        DEFAULT_MAX_MOD_DEPENDENCY_LOCK_EVENTS_LEN, DEFAULT_MAX_MOD_DEPENDENCY_LOCK_HISTORY_LEN,
        DEFAULT_MAX_MOD_DEPENDENCY_LOCK_ROLLBACK_STACK_LEN,
        MOD_DEPENDENCY_LOCK_BRIDGE_PARTICIPANT_NAME, MOD_DEPENDENCY_LOCK_BRIDGE_SCHEMA_VERSION,
        MOD_DEPENDENCY_LOCK_BRIDGE_SNAPSHOT_DIGEST_DOMAIN,
        MOD_DEPENDENCY_LOCK_BRIDGE_STATE_DIGEST_DOMAIN,
        MOD_DEPENDENCY_LOCK_BRIDGE_TX_DIGEST_DOMAIN, ModDependencyLockActiveModSummary,
        ModDependencyLockDiagnosticCode, ModDependencyLockDiagnosticSeverity,
        ModDependencyLockEventKind, ModDependencyLockHotSwapFault, ModDependencyLockRuntimeBridge,
        ModDependencyLockRuntimeBridgeError, ModDependencyLockRuntimeDiagnostic,
        ModDependencyLockRuntimeEvent, ModDependencyLockRuntimePolicy,
        ModDependencyLockRuntimeSnapshot, ModDependencyLockRuntimeStats,
        ModDependencyLockStoreLoadMode, ModDependencyLockTxHistoryEntry, ModDependencyLockTxKind,
        ModDependencyLockTxOutcome, ModDependencyLockTxStatus, ModDependencyLockUpgradeGatePolicy,
    };
    pub use crate::mod_hot_reload::{
        MOD_HOT_RELOAD_AUDIT_DIGEST_DOMAIN, MOD_HOT_RELOAD_STATE_DIGEST_DOMAIN,
        MOD_HOT_RELOAD_WORLD_BINDING_DOMAIN, ModConfigConflictPolicy, ModHotReloadAuditEvent,
        ModHotReloadCandidate, ModHotReloadCheckpoint, ModHotReloadCoordinator, ModHotReloadError,
        ModRuntimeConfigSnapshot, ModSafepointPhase, compute_world_hash_with_mod_state,
    };
    pub use crate::mod_hot_reload_plan_delta_patch_runtime_bridge::{
        DEFAULT_MAX_MOD_HOT_RELOAD_PLAN_DELTA_DIAGNOSTICS_LEN,
        DEFAULT_MAX_MOD_HOT_RELOAD_PLAN_DELTA_EVENTS_LEN,
        DEFAULT_MAX_MOD_HOT_RELOAD_PLAN_DELTA_HISTORY_LEN,
        DEFAULT_MAX_MOD_HOT_RELOAD_PLAN_DELTA_ROLLBACK_STACK_LEN,
        MOD_HOT_RELOAD_PLAN_DELTA_BRIDGE_PARTICIPANT_NAME,
        MOD_HOT_RELOAD_PLAN_DELTA_BRIDGE_SCHEMA_VERSION,
        MOD_HOT_RELOAD_PLAN_DELTA_BRIDGE_SNAPSHOT_DIGEST_DOMAIN,
        MOD_HOT_RELOAD_PLAN_DELTA_BRIDGE_STATE_DIGEST_DOMAIN,
        MOD_HOT_RELOAD_PLAN_DELTA_BRIDGE_TX_DIGEST_DOMAIN, ModHotReloadPlanDeltaAuditGatePolicy,
        ModHotReloadPlanDeltaBridgeError, ModHotReloadPlanDeltaDiagnosticSeverity,
        ModHotReloadPlanDeltaEventKind, ModHotReloadPlanDeltaGateDecision,
        ModHotReloadPlanDeltaGateVerdict, ModHotReloadPlanDeltaHotSwapFault,
        ModHotReloadPlanDeltaHotSwapOutcome, ModHotReloadPlanDeltaPatchRuntimeBridge,
        ModHotReloadPlanDeltaPersistRequest, ModHotReloadPlanDeltaPreviewOutcome,
        ModHotReloadPlanDeltaReplayOutcome, ModHotReloadPlanDeltaRollbackOutcome,
        ModHotReloadPlanDeltaRuntimeDiagnostic, ModHotReloadPlanDeltaRuntimeDiagnosticCode,
        ModHotReloadPlanDeltaRuntimeEvent, ModHotReloadPlanDeltaRuntimePolicy,
        ModHotReloadPlanDeltaRuntimeSnapshot, ModHotReloadPlanDeltaStatusSummary,
        ModHotReloadPlanDeltaStoreLoadMode, ModHotReloadPlanDeltaStoreLoadOutcome,
        ModHotReloadPlanDeltaTxRecord, ModHotReloadPlanDeltaTxStatus,
    };
    pub use crate::mod_load_order_delta_patch_runtime_bridge::{
        DEFAULT_MAX_MOD_LOAD_ORDER_DIAGNOSTICS_LEN, DEFAULT_MAX_MOD_LOAD_ORDER_EVENTS_LEN,
        DEFAULT_MAX_MOD_LOAD_ORDER_HISTORY_LEN, DEFAULT_MAX_MOD_LOAD_ORDER_ROLLBACK_STACK_LEN,
        MOD_LOAD_ORDER_DELTA_BRIDGE_PARTICIPANT_NAME, MOD_LOAD_ORDER_DELTA_BRIDGE_SCHEMA_VERSION,
        MOD_LOAD_ORDER_DELTA_BRIDGE_SNAPSHOT_DIGEST_DOMAIN,
        MOD_LOAD_ORDER_DELTA_BRIDGE_STATE_DIGEST_DOMAIN,
        MOD_LOAD_ORDER_DELTA_BRIDGE_TX_DIGEST_DOMAIN, ModLoadOrderActiveModSummary,
        ModLoadOrderApprovalGatePolicy, ModLoadOrderDeltaPatchRuntimeBridge,
        ModLoadOrderDiagnosticCode, ModLoadOrderDiagnosticSeverity, ModLoadOrderEventKind,
        ModLoadOrderGateVerdict, ModLoadOrderHotSwapFault, ModLoadOrderRuntimeBridgeError,
        ModLoadOrderRuntimeDiagnostic, ModLoadOrderRuntimeEvent, ModLoadOrderRuntimePolicy,
        ModLoadOrderRuntimeSnapshot, ModLoadOrderRuntimeStats, ModLoadOrderStoreLoadMode,
        ModLoadOrderStorePreflightReport, ModLoadOrderTxHistoryEntry, ModLoadOrderTxKind,
        ModLoadOrderTxOutcome, ModLoadOrderTxStatus,
    };
    pub use crate::mod_profile_delta_patch_runtime_bridge::{
        DEFAULT_MAX_MOD_PROFILE_DELTA_DIAGNOSTICS_LEN, DEFAULT_MAX_MOD_PROFILE_DELTA_EVENTS_LEN,
        DEFAULT_MAX_MOD_PROFILE_DELTA_HISTORY_LEN,
        DEFAULT_MAX_MOD_PROFILE_DELTA_ROLLBACK_STACK_LEN,
        MOD_PROFILE_DELTA_BRIDGE_PARTICIPANT_NAME, MOD_PROFILE_DELTA_BRIDGE_SCHEMA_VERSION,
        MOD_PROFILE_DELTA_BRIDGE_SNAPSHOT_DIGEST_DOMAIN,
        MOD_PROFILE_DELTA_BRIDGE_STATE_DIGEST_DOMAIN, MOD_PROFILE_DELTA_BRIDGE_TX_DIGEST_DOMAIN,
        ModProfileDeltaAuditGatePolicy, ModProfileDeltaBridgeError,
        ModProfileDeltaDiagnosticSeverity, ModProfileDeltaEventKind, ModProfileDeltaGateDecision,
        ModProfileDeltaGateVerdict, ModProfileDeltaHotSwapFault, ModProfileDeltaHotSwapOutcome,
        ModProfileDeltaPatchRuntimeBridge, ModProfileDeltaPersistRequest,
        ModProfileDeltaPreviewOutcome, ModProfileDeltaReplayOutcome,
        ModProfileDeltaRollbackOutcome, ModProfileDeltaRuntimeDiagnostic,
        ModProfileDeltaRuntimeDiagnosticCode, ModProfileDeltaRuntimeEvent,
        ModProfileDeltaRuntimePolicy, ModProfileDeltaRuntimeSnapshot, ModProfileDeltaStatusSummary,
        ModProfileDeltaStoreLoadMode, ModProfileDeltaStoreLoadOutcome, ModProfileDeltaTxRecord,
        ModProfileDeltaTxStatus,
    };
    pub use crate::mod_profile_runtime_bridge::{
        MOD_PROFILE_BRIDGE_ACTIVATION_DIGEST_DOMAIN, MOD_PROFILE_BRIDGE_PARTICIPANT_NAME,
        MOD_PROFILE_BRIDGE_SAVE_GATE_DIGEST_DOMAIN, MOD_PROFILE_BRIDGE_SCHEMA_VERSION,
        MOD_PROFILE_BRIDGE_SNAPSHOT_DIGEST_DOMAIN, MOD_PROFILE_BRIDGE_STATE_DIGEST_DOMAIN,
        ModProfileActivationHistoryEntry, ModProfileActivationOutcome, ModProfileActivationRequest,
        ModProfileActivationStatus, ModProfileActiveState, ModProfileBatchSaveGateOutcome,
        ModProfileBridgeDiagnostic, ModProfileLockfileFailurePolicy, ModProfileRuntimeBridge,
        ModProfileRuntimeBridgeError, ModProfileRuntimePolicy, ModProfileRuntimeSnapshot,
        ModProfileSaveGateOutcome,
    };
    pub use crate::mod_quarantine_delta_patch_runtime_bridge::{
        DEFAULT_MAX_MOD_QUARANTINE_DELTA_DIAGNOSTICS_LEN,
        DEFAULT_MAX_MOD_QUARANTINE_DELTA_EVENTS_LEN, DEFAULT_MAX_MOD_QUARANTINE_DELTA_HISTORY_LEN,
        DEFAULT_MAX_MOD_QUARANTINE_DELTA_ROLLBACK_STACK_LEN,
        MOD_QUARANTINE_DELTA_BRIDGE_PARTICIPANT_NAME, MOD_QUARANTINE_DELTA_BRIDGE_SCHEMA_VERSION,
        MOD_QUARANTINE_DELTA_BRIDGE_SNAPSHOT_DIGEST_DOMAIN,
        MOD_QUARANTINE_DELTA_BRIDGE_STATE_DIGEST_DOMAIN,
        MOD_QUARANTINE_DELTA_BRIDGE_TX_DIGEST_DOMAIN, ModQuarantineDeltaAuditGatePolicy,
        ModQuarantineDeltaBridgeError, ModQuarantineDeltaDiagnosticSeverity,
        ModQuarantineDeltaEventKind, ModQuarantineDeltaGateDecision, ModQuarantineDeltaGateVerdict,
        ModQuarantineDeltaHotSwapFault, ModQuarantineDeltaHotSwapOutcome,
        ModQuarantineDeltaPatchRuntimeBridge, ModQuarantineDeltaPersistRequest,
        ModQuarantineDeltaPreviewOutcome, ModQuarantineDeltaReplayOutcome,
        ModQuarantineDeltaRollbackOutcome, ModQuarantineDeltaRuntimeDiagnostic,
        ModQuarantineDeltaRuntimeDiagnosticCode, ModQuarantineDeltaRuntimeEvent,
        ModQuarantineDeltaRuntimePolicy, ModQuarantineDeltaRuntimeSnapshot,
        ModQuarantineDeltaStatusSummary, ModQuarantineDeltaStoreLoadMode,
        ModQuarantineDeltaStoreLoadOutcome, ModQuarantineDeltaTxRecord, ModQuarantineDeltaTxStatus,
    };
    pub use crate::mod_runtime_bridge::{
        MOD_RUNTIME_BRIDGE_SCHEMA_VERSION, MOD_RUNTIME_RELOAD_TX_DIGEST_DOMAIN,
        MOD_RUNTIME_SAVE_GATE_DIGEST_DOMAIN, MOD_RUNTIME_STACK_FINGERPRINT_DOMAIN,
        ModRuntimeBatchSaveGateReport, ModRuntimeBootstrapSpec, ModRuntimeBridge,
        ModRuntimeBridgeError, ModRuntimeEntryInput, ModRuntimeInvalidationEvent,
        ModRuntimeReloadDiagnostic, ModRuntimeReloadFault, ModRuntimeReloadOutcome,
        ModRuntimeReloadRequest, ModRuntimeReloadStatus, ModRuntimeSaveGateReport,
        ModRuntimeStackState, ModSaveGateVerdict,
    };
    pub use crate::mod_sandbox_attestation_delta_patch_runtime_bridge::{
        DEFAULT_MAX_MOD_SANDBOX_ATTESTATION_DIAGNOSTICS_LEN,
        DEFAULT_MAX_MOD_SANDBOX_ATTESTATION_EVENTS_LEN,
        DEFAULT_MAX_MOD_SANDBOX_ATTESTATION_HISTORY_LEN,
        DEFAULT_MAX_MOD_SANDBOX_ATTESTATION_ROLLBACK_STACK_LEN,
        MOD_SANDBOX_ATTESTATION_DELTA_BRIDGE_PARTICIPANT_NAME,
        MOD_SANDBOX_ATTESTATION_DELTA_BRIDGE_SCHEMA_VERSION,
        MOD_SANDBOX_ATTESTATION_DELTA_BRIDGE_SNAPSHOT_DIGEST_DOMAIN,
        MOD_SANDBOX_ATTESTATION_DELTA_BRIDGE_STATE_DIGEST_DOMAIN,
        MOD_SANDBOX_ATTESTATION_DELTA_BRIDGE_TX_DIGEST_DOMAIN,
        ModSandboxAttestationAuditGatePolicy, ModSandboxAttestationBridgeError,
        ModSandboxAttestationDeltaAuditEvent, ModSandboxAttestationDeltaPatchRuntimeBridge,
        ModSandboxAttestationDeltaRuntimePolicy, ModSandboxAttestationDeltaRuntimeSnapshot,
        ModSandboxAttestationDiagnostic, ModSandboxAttestationDiagnosticCode,
        ModSandboxAttestationDiagnosticSeverity, ModSandboxAttestationEventKind,
        ModSandboxAttestationGateDecision, ModSandboxAttestationGateVerdict,
        ModSandboxAttestationHotSwapFault, ModSandboxAttestationHotSwapOutcome,
        ModSandboxAttestationRollbackOutcome, ModSandboxAttestationStoreLoadMode,
        ModSandboxAttestationStoreLoadOutcome, ModSandboxAttestationTxRecord,
        ModSandboxAttestationTxStatus,
    };
    pub use crate::mod_sandbox_attestation_runtime_bridge::{
        ActiveAttestedModRecord, BlockedAttestedModRecord, DEFAULT_MAX_ATTESTATION_AUDIT_EVENTS,
        DEFAULT_MAX_ATTESTATION_BLOCKED_MODS,
        MOD_SANDBOX_ATTESTATION_BRIDGE_ADMISSION_DIGEST_DOMAIN,
        MOD_SANDBOX_ATTESTATION_BRIDGE_PARTICIPANT_NAME,
        MOD_SANDBOX_ATTESTATION_BRIDGE_PROJECTION_DIGEST_DOMAIN,
        MOD_SANDBOX_ATTESTATION_BRIDGE_RECONCILE_DIGEST_DOMAIN,
        MOD_SANDBOX_ATTESTATION_BRIDGE_SCHEMA_VERSION,
        MOD_SANDBOX_ATTESTATION_BRIDGE_SNAPSHOT_DIGEST_DOMAIN,
        MOD_SANDBOX_ATTESTATION_BRIDGE_STATE_DIGEST_DOMAIN, ModAttestationRuntimeStatus,
        ModSandboxAttestationAdmissionInput, ModSandboxAttestationAdmissionOutcome,
        ModSandboxAttestationAuditEvent, ModSandboxAttestationAuditEventKind,
        ModSandboxAttestationEnforcementMode, ModSandboxAttestationReconcileOutcome,
        ModSandboxAttestationRuntimeBridge, ModSandboxAttestationRuntimeBridgeError,
        ModSandboxAttestationRuntimePolicy, ModSandboxAttestationRuntimeProjection,
        ModSandboxAttestationRuntimeSnapshot, ModSandboxAttestationRuntimeStats,
    };
    pub use crate::mod_sandbox_runtime_bridge::{
        ActiveModQuotaRecord, DEFAULT_MAX_QUARANTINED_MODS, DEFAULT_MAX_SANDBOX_DIAGNOSTICS,
        MOD_SANDBOX_BRIDGE_ADMISSION_DIGEST_DOMAIN, MOD_SANDBOX_BRIDGE_PARTICIPANT_NAME,
        MOD_SANDBOX_BRIDGE_PROJECTION_DIGEST_DOMAIN, MOD_SANDBOX_BRIDGE_SCHEMA_VERSION,
        MOD_SANDBOX_BRIDGE_SNAPSHOT_DIGEST_DOMAIN, MOD_SANDBOX_BRIDGE_STATE_DIGEST_DOMAIN,
        ModSandboxAdmissionDecision, ModSandboxAdmissionOutcome, ModSandboxDiagnosticEvent,
        ModSandboxDiagnosticEventKind, ModSandboxPolicyTier, ModSandboxQuotaLedger,
        ModSandboxRecomputeOutcome, ModSandboxRuntimeBridge, ModSandboxRuntimeBridgeError,
        ModSandboxRuntimePolicy, ModSandboxRuntimeProjection, ModSandboxRuntimeSnapshot,
        ModSandboxRuntimeStats, ModSandboxWarningAdmissionMode, QuarantinedModRecord,
    };
    pub use crate::narrative_dialogue_delta_patch_runtime_bridge::{
        DEFAULT_MAX_NARRATIVE_DIALOGUE_DELTA_DIAGNOSTICS_LEN,
        DEFAULT_MAX_NARRATIVE_DIALOGUE_DELTA_EVENTS_LEN,
        DEFAULT_MAX_NARRATIVE_DIALOGUE_DELTA_HISTORY_LEN,
        DEFAULT_MAX_NARRATIVE_DIALOGUE_DELTA_ROLLBACK_STACK_LEN,
        NARRATIVE_DIALOGUE_DELTA_BRIDGE_PARTICIPANT_NAME,
        NARRATIVE_DIALOGUE_DELTA_BRIDGE_SCHEMA_VERSION,
        NARRATIVE_DIALOGUE_DELTA_BRIDGE_SNAPSHOT_DIGEST_DOMAIN,
        NARRATIVE_DIALOGUE_DELTA_BRIDGE_STATE_DIGEST_DOMAIN,
        NARRATIVE_DIALOGUE_DELTA_BRIDGE_TX_DIGEST_DOMAIN, NarrativeDialogueDeltaAuditGatePolicy,
        NarrativeDialogueDeltaBridgeError, NarrativeDialogueDeltaDiagnosticSeverity,
        NarrativeDialogueDeltaEventKind, NarrativeDialogueDeltaGateDecision,
        NarrativeDialogueDeltaGateVerdict, NarrativeDialogueDeltaHotSwapFault,
        NarrativeDialogueDeltaHotSwapOutcome, NarrativeDialogueDeltaPatchRuntimeBridge,
        NarrativeDialogueDeltaPersistRequest, NarrativeDialogueDeltaPreviewOutcome,
        NarrativeDialogueDeltaReplayOutcome, NarrativeDialogueDeltaRollbackOutcome,
        NarrativeDialogueDeltaRuntimeDiagnostic, NarrativeDialogueDeltaRuntimeDiagnosticCode,
        NarrativeDialogueDeltaRuntimeEvent, NarrativeDialogueDeltaRuntimePolicy,
        NarrativeDialogueDeltaRuntimeSnapshot, NarrativeDialogueDeltaStatusSummary,
        NarrativeDialogueDeltaStoreLoadMode, NarrativeDialogueDeltaStoreLoadOutcome,
        NarrativeDialogueDeltaTxRecord, NarrativeDialogueDeltaTxStatus,
    };
    pub use crate::narrative_media_delta_patch_runtime_bridge::{
        DEFAULT_MAX_NARRATIVE_MEDIA_DELTA_DIAGNOSTICS_LEN,
        DEFAULT_MAX_NARRATIVE_MEDIA_DELTA_EVENTS_LEN,
        DEFAULT_MAX_NARRATIVE_MEDIA_DELTA_HISTORY_LEN,
        DEFAULT_MAX_NARRATIVE_MEDIA_DELTA_ROLLBACK_STACK_LEN,
        NARRATIVE_MEDIA_DELTA_BRIDGE_PARTICIPANT_NAME, NARRATIVE_MEDIA_DELTA_BRIDGE_SCHEMA_VERSION,
        NARRATIVE_MEDIA_DELTA_BRIDGE_SNAPSHOT_DIGEST_DOMAIN,
        NARRATIVE_MEDIA_DELTA_BRIDGE_STATE_DIGEST_DOMAIN,
        NARRATIVE_MEDIA_DELTA_BRIDGE_TX_DIGEST_DOMAIN, NarrativeMediaDeltaActiveSummary,
        NarrativeMediaDeltaAuditGatePolicy, NarrativeMediaDeltaDiagnosticCode,
        NarrativeMediaDeltaDiagnosticSeverity, NarrativeMediaDeltaEventKind,
        NarrativeMediaDeltaHotSwapFault, NarrativeMediaDeltaPatchRuntimeBridge,
        NarrativeMediaDeltaRuntimeBridgeError, NarrativeMediaDeltaRuntimeDiagnostic,
        NarrativeMediaDeltaRuntimeEvent, NarrativeMediaDeltaRuntimePolicy,
        NarrativeMediaDeltaRuntimeSnapshot, NarrativeMediaDeltaRuntimeStats,
        NarrativeMediaDeltaStoreLoadMode, NarrativeMediaDeltaTxHistoryEntry,
        NarrativeMediaDeltaTxKind, NarrativeMediaDeltaTxOutcome, NarrativeMediaDeltaTxStatus,
    };
    pub use crate::narrative_quest_delta_patch_runtime_bridge::{
        DEFAULT_MAX_NARRATIVE_QUEST_DELTA_DIAGNOSTICS_LEN,
        DEFAULT_MAX_NARRATIVE_QUEST_DELTA_EVENTS_LEN,
        DEFAULT_MAX_NARRATIVE_QUEST_DELTA_HISTORY_LEN,
        DEFAULT_MAX_NARRATIVE_QUEST_DELTA_ROLLBACK_STACK_LEN,
        NARRATIVE_QUEST_DELTA_BRIDGE_PARTICIPANT_NAME, NARRATIVE_QUEST_DELTA_BRIDGE_SCHEMA_VERSION,
        NARRATIVE_QUEST_DELTA_BRIDGE_SNAPSHOT_DIGEST_DOMAIN,
        NARRATIVE_QUEST_DELTA_BRIDGE_STATE_DIGEST_DOMAIN,
        NARRATIVE_QUEST_DELTA_BRIDGE_TX_DIGEST_DOMAIN, NarrativeQuestDeltaAuditGatePolicy,
        NarrativeQuestDeltaBridgeError, NarrativeQuestDeltaDiagnosticSeverity,
        NarrativeQuestDeltaEventKind, NarrativeQuestDeltaGateDecision,
        NarrativeQuestDeltaGateVerdict, NarrativeQuestDeltaHotSwapFault,
        NarrativeQuestDeltaHotSwapOutcome, NarrativeQuestDeltaPatchRuntimeBridge,
        NarrativeQuestDeltaPersistRequest, NarrativeQuestDeltaPreviewOutcome,
        NarrativeQuestDeltaReplayOutcome, NarrativeQuestDeltaRollbackOutcome,
        NarrativeQuestDeltaRuntimeDiagnostic, NarrativeQuestDeltaRuntimeDiagnosticCode,
        NarrativeQuestDeltaRuntimeEvent, NarrativeQuestDeltaRuntimePolicy,
        NarrativeQuestDeltaRuntimeSnapshot, NarrativeQuestDeltaStatusSummary,
        NarrativeQuestDeltaStoreLoadMode, NarrativeQuestDeltaStoreLoadOutcome,
        NarrativeQuestDeltaTxRecord, NarrativeQuestDeltaTxStatus,
    };
    pub use crate::narrative_runtime_bridge::{
        DEFAULT_MAX_NARRATIVE_HISTORY_LEN, NARRATIVE_BRIDGE_PARTICIPANT_NAME,
        NARRATIVE_BRIDGE_PROJECTION_DIGEST_DOMAIN, NARRATIVE_BRIDGE_SCHEMA_VERSION,
        NARRATIVE_BRIDGE_SNAPSHOT_DIGEST_DOMAIN, NARRATIVE_BRIDGE_STATE_DIGEST_DOMAIN,
        NarrativeAssetSlotRef, NarrativeChoiceSpec, NarrativeDiagnosticEntry,
        NarrativeDiagnosticKind, NarrativeDiagnosticStats, NarrativeGraphSpec,
        NarrativeHistoryEntry, NarrativeNodeProjection, NarrativeNodeSpec,
        NarrativeResolutionStatus, NarrativeRuntimeBridge, NarrativeRuntimeBridgeError,
        NarrativeRuntimePolicy, NarrativeRuntimeSnapshot, NarrativeSessionStatus,
        ResolvedNarrativeAssetVariant, ResolvedNarrativeChoice, ResolvedNarrativeText,
    };
    pub use crate::net_bridge::{
        DESYNC_BUNDLE_DIR_NAME, DESYNC_REPORT_FILE_NAME, DesyncBisectionResult,
        DesyncBundleArtifact, InMemoryBridgeLinkProfile, InMemoryBridgeNetSim,
        InMemoryBridgeNetStats, LOCAL_TAIL_REPLAY_FILE_NAME, NET_BRIDGE_SCHEMA_VERSION,
        NetBridgeConfig, NetBridgeError, NetBridgeEvent, NetBridgeInputBytes, NetBridgePacket,
        NetBridgeStallReason, NetBridgeStats, NetBridgeStepOutcome, NetBridgeTransport,
        NetDesyncDetails, NetFrameInputs, NetPlayerHandle, REMOTE_CHECKSUMS_FILE_NAME,
        RollbackSnapshotWindow, RollbackTimeMachineBridge, bisect_desync_between_timelines,
        bisect_desync_with_driver,
    };
    pub use crate::pie::{
        AnimationPieParticipant, AssetsReloadPieParticipant, AudioPieParticipant,
        CoreRuntimePieParticipant, EnginePieParticipants, GameplayPrimitivesPieParticipant,
        NavPieParticipant, PhysicsPieParticipant, PieParticipantBundle, PieTimeMachineAdapter,
        RenderCameraPieParticipant, UiPieParticipant,
    };
    pub use crate::readiness_gate::{
        LocaleSwitchCheckRecord, PieParticipantLeakRecord, READINESS_GATE_AGGREGATE_DIGEST_DOMAIN,
        READINESS_GATE_REPORT_DIGEST_DOMAIN, READINESS_GATE_SCHEMA_VERSION,
        READINESS_GATE_STAGE_DIGEST_DOMAIN, READINESS_GATE_SUBSYSTEM_DIGEST_DOMAIN,
        ReadinessGateError, ReadinessGateRunner, ReadinessLocaleSwitchStep,
        ReadinessModExpectation, ReadinessNarrativeAction, ReadinessNarrativeExpectation,
        ReadinessReport, ReadinessRunSnapshot, ReadinessScenario, ReadinessStage,
        ReadinessStageRecord, ReadinessStageStatus, ReadinessVerdict, ReadinessViolation,
        ReadinessViolationCode, ReadinessViolationSeverity,
    };
    pub use crate::scenario_determinism_harness::{
        DeterminismProbe, DivergenceReport, HarnessError, HarnessVerdict,
        SCENARIO_DETERMINISM_HARNESS_DOMAIN, SCENARIO_DETERMINISM_HARNESS_PARTICIPANT_NAME,
        SCENARIO_DETERMINISM_HARNESS_SCHEMA_VERSION, ScenarioConfig, ScenarioDeterminismHarness,
        TickDigest,
    };
    pub use crate::scene_manager::{
        DeterministicSceneStepper, NavEntityAgentRegistry, NavSceneCleanupHook,
        PhysicsSceneCleanupHook, SceneCommitReport, SceneEntityCleanupHook, SceneLoadSource,
        SceneManager, SceneManagerError, SceneStagingPhase, SceneStepBudget, SceneStepReport,
        commit_ready_scenes_in_app, step_scene_staging_in_app,
    };
    pub use crate::script_event_runtime::{
        DEFAULT_MAX_SCRIPT_EVENT_BINDINGS_PER_TOPIC, DEFAULT_MAX_SCRIPT_EVENT_HISTORY_LEN,
        DEFAULT_MAX_SCRIPT_EVENT_ROLLBACK_STACK_LEN, SCRIPT_EVENT_RUNTIME_DISPATCH_DIGEST_DOMAIN,
        SCRIPT_EVENT_RUNTIME_HOT_SWAP_DIGEST_DOMAIN, SCRIPT_EVENT_RUNTIME_PARTICIPANT_NAME,
        SCRIPT_EVENT_RUNTIME_SCHEMA_VERSION, SCRIPT_EVENT_RUNTIME_STATE_DIGEST_DOMAIN,
        ScriptEventBinding, ScriptEventBindingKey, ScriptEventBindingOutcome,
        ScriptEventDispatchReport, ScriptEventExecutionStatus, ScriptEventRuntime,
        ScriptEventRuntimeConfig, ScriptEventRuntimeError, ScriptEventSafepointPhase,
        ScriptEventTrigger, ScriptHotSwapCandidate, ScriptHotSwapOutcome, ScriptVersionRecord,
    };
    pub use crate::script_sandbox::{
        DEFAULT_SCRIPT_MAX_AUDIT_ENTRIES, DEFAULT_SCRIPT_MAX_CALL_DEPTH,
        DEFAULT_SCRIPT_MAX_EVENTS_PER_TICK, DEFAULT_SCRIPT_MAX_INSTRUCTIONS,
        DEFAULT_SCRIPT_MAX_MEMORY_BYTES, InMemoryScriptHostBridge,
        SCRIPT_SANDBOX_OUTPUT_DIGEST_DOMAIN, SCRIPT_SANDBOX_PARTICIPANT_NAME,
        SCRIPT_SANDBOX_PROGRAM_DIGEST_DOMAIN, SCRIPT_SANDBOX_SCHEMA_VERSION,
        SCRIPT_SANDBOX_STATE_DIGEST_DOMAIN, ScriptAuditDecision, ScriptAuditEntry, ScriptBudget,
        ScriptBudgetKind, ScriptBudgetMeter, ScriptBudgetUsage, ScriptCapability,
        ScriptCapabilitySet, ScriptEmittedEvent, ScriptExecutionContext, ScriptFloat,
        ScriptHostBridge, ScriptInstruction, ScriptInvocationResult, ScriptPieRollbackReport,
        ScriptPolicy, ScriptProgram, ScriptSandboxError, ScriptValue,
    };
    pub use unbound_3d_host::Viewport3DHostController;
    pub use unbound_3d_ui::{Viewport3DDesc, mount_viewport_3d_with_overlay};
    pub use unbound_app::crash::{CrashPreset, CrashRuntime, CrashRuntimeBuilder};
    pub use unbound_app::prelude::{
        AppContext, AppEvent, AppIcon, AppKey, Application, Dim, DirtyFlags, EventOutcome,
        HostCapabilities, HostProfile, Modifiers, PlatformError, RawNodeDesc, ViewBuilder,
    };
    pub use unbound_app::{
        ControlPlanePolicy, CursorKind, FramePacingConfig, FrameRateCap, PresentSyncMode,
    };
    pub use unbound_engine_audio::{
        AudioBackend, AudioEngine, AudioMixEngine, AudioMixerState, AudioOutputHandle,
        NullAudioBackend, ProceduralSynth,
    };
    pub use unbound_engine_core::{
        CameraTarget, DeterministicRng, EventBus, FixedTimestepClock, InputState, LayeredWorldHash,
        PieParticipant, SpatialHashGrid, SpatialHashGrid3D, Transform, Vec2, Vec3, World,
    };
    pub use unbound_engine_render::{
        CameraObstacleQuery, ComputeVfxSettings, DEFAULT_PBR_STRATEGY_NAME, DecalClusterSettings,
        DefaultPbrConfig, DefaultPbrStrategy, DiffuseGiSettings, FogMode, FollowCameraConfig,
        FollowCameraRig, HiZOcclusionCullSettings, HiZPyramidSettings, MaterialHandle,
        OutputColorContract, R5AssemblyConfig, RenderLayerMask, RenderStrategy,
        RetainedR4RenderState, RetainedR5RenderState, SceneRenderer, SceneSnapshotSettings,
        Sh9IrradianceVolume, ShakePreset, SharedAssetDiagnostics, SharedHostAssetPool,
        SharedWorldDomainDiagnostics, SharedWorldStatePool, SpringArmConfig, SpringArmState,
        SsgiSettings, SsrSettings, StrategyFrameInput, StrategyFramePlan, TaaSettings,
        ViewportBridge, ViewportBridgeConfig, ViewportFrameCommit, ViewportRole,
        ViewportSyncReport, VolumetricCloudSettings, VolumetricFogSettings,
    };
    pub use unbound_engine_ui::{InputMapper, LocalePreference};
    pub use unbound_gpu::ViewportId;
    pub use unbound_i18n::{
        AUTO_LOCALE_TAG, LayoutDirection, Locale, LocalizedText, global_locale, set_global_locale,
    };
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::fs;
    use std::path::{Path, PathBuf};

    use super::{
        animation, assets, audio, core, crash, i18n, input, nav, persist, physics, prelude, render,
        ui,
    };

    fn workspace_root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("workspace root directory must exist")
            .to_path_buf()
    }

    #[test]
    fn facade_reexports_all_engine_layers() {
        let clock = core::FixedTimestepClock::default();
        assert!(clock.fixed_dt() > 0.0);

        let _rig = render::FollowCameraRig::with_config(render::FollowCameraConfig::default());
        let _audio = audio::AudioEngine::<()>::default();
        let _mapper = ui::InputMapper::new();
        let _assets = assets::AssetsSubsystem;
        let _physics = physics::PhysicsSubsystem;
        let _animation = animation::AnimationSubsystem;
        let _input = input::InputSubsystem;
        let _nav = nav::NavSubsystem;
        let _persist = persist::PersistSubsystem;
        assert_eq!(i18n::Locale::ALL.len(), 7);
        let _bare_preset: crash::CrashPreset = prelude::DEFAULT_GAME_CRASH_PRESET;
        assert_eq!(_bare_preset, crash::CrashPreset::BareSurface);
        let _host_profile: prelude::HostProfile = prelude::HostProfile::BareSurface;
        let _game_cfg = prelude::GameWindowConfig::default();
        assert_eq!(_game_cfg.mode, prelude::GameWindowMode::BorderlessWindowed);
        assert_eq!(_game_cfg.crash_preset, crash::CrashPreset::BareSurface);
        let _builder: prelude::CrashRuntimeBuilder = prelude::default_game_crash_runtime_builder(
            "unbound-engine-test",
            std::env::temp_dir(),
        );
    }

    #[test]
    fn prelude_blocks_raw_desktop_window_entry_and_keeps_app_escape_hatch() {
        let facade_src = fs::read_to_string(
            workspace_root()
                .join("crates")
                .join("unbound-engine")
                .join("src")
                .join("lib.rs"),
        )
        .expect("facade lib.rs must be readable");
        let prelude_section = facade_src
            .split("pub mod prelude {")
            .nth(1)
            .and_then(|rest| rest.split("#[cfg(test)]").next())
            .expect("prelude module must exist in lib.rs");

        let prelude_tokens: BTreeSet<&str> = prelude_section
            .split(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '_'))
            .filter(|token| !token.is_empty())
            .collect();

        for required in [
            "GameWindowConfig",
            "GameWindowMode",
            "run_game",
            "CrashBlackboxConfig",
            "CrashBlackboxRecorder",
            "attach_blackbox_to_crash_runtime",
        ] {
            assert!(
                prelude_tokens.contains(required),
                "unbound_engine::prelude must export {required}"
            );
        }
        for forbidden in [
            "WindowConfig",
            "WindowedRunOptions",
            "run_windowed",
            "run_windowed_with_host",
            "run_windowed_with_options",
        ] {
            assert!(
                !prelude_tokens.contains(forbidden),
                "unbound_engine::prelude must not re-export raw desktop entry `{forbidden}`"
            );
        }
        let _escape_hatch_cfg = crate::app::prelude::WindowConfig::default();
    }

    #[test]
    fn workspace_contains_exact_four_layer_fourteen_crates() {
        let crates_dir = workspace_root().join("crates");
        let mut actual = BTreeSet::new();
        let entries = fs::read_dir(&crates_dir).expect("crates directory must be readable");
        for entry in entries {
            let entry = entry.expect("directory entry must be readable");
            if entry.path().is_dir() {
                let name = entry
                    .file_name()
                    .into_string()
                    .expect("crate directory name must be valid utf-8");
                actual.insert(name);
            }
        }

        let expected: BTreeSet<String> = [
            "unbound-engine-macros",
            "unbound-engine-core",
            "unbound-engine-assets",
            "unbound-engine-render",
            "unbound-engine-physics",
            "unbound-engine-animation",
            "unbound-engine-audio",
            "unbound-engine-input",
            "unbound-engine-ui",
            "unbound-engine-nav",
            "unbound-engine-net",
            "unbound-engine-persist",
            "unbound-engine-inspector",
            "unbound-engine",
            "unbound-engine-hub",
        ]
        .into_iter()
        .map(String::from)
        .collect();

        assert_eq!(actual.len(), 15);
        assert_eq!(actual, expected);
    }

    #[test]
    fn l1_subsystems_have_no_cross_or_upward_dependencies() {
        let l1_crates = [
            "unbound-engine-assets",
            "unbound-engine-render",
            "unbound-engine-physics",
            "unbound-engine-animation",
            "unbound-engine-audio",
            "unbound-engine-input",
            "unbound-engine-ui",
            "unbound-engine-nav",
            "unbound-engine-net",
            "unbound-engine-persist",
        ];
        let upper_crates = [
            "unbound-engine-inspector",
            "unbound-engine",
            "unbound-engine-hub",
        ];

        for crate_name in l1_crates {
            let manifest_path = workspace_root()
                .join("crates")
                .join(crate_name)
                .join("Cargo.toml");
            let content =
                fs::read_to_string(&manifest_path).expect("l1 crate Cargo.toml must be readable");

            for forbidden in l1_crates
                .iter()
                .filter(|other| **other != crate_name)
                .chain(upper_crates.iter())
            {
                let eq_dep = format!("{forbidden} =");
                let dot_dep = format!("{forbidden}.");
                assert!(
                    !content.contains(&eq_dep) && !content.contains(&dot_dep),
                    "crate {crate_name} must not depend on {forbidden}"
                );
            }

            if crate_name == "unbound-engine-ui" {
                assert!(
                    !content.contains("gilrs"),
                    "unbound-engine-ui must not depend on gilrs"
                );
            }
        }
    }

    #[test]
    fn workspace_locks_glam_and_m0_dependencies_with_guardrails() {
        let root_manifest = fs::read_to_string(workspace_root().join("Cargo.toml"))
            .expect("root Cargo.toml must be readable");

        for required in [
            r#"bytemuck = { version = "1.25", features = ["derive"] }"#,
            r#"serde = { version = "1", features = ["derive"] }"#,
            r#"glam = { version = "0.33", features = ["bytemuck", "serde"] }"#,
            r#"hecs = "0.11""#,
            r#"rapier3d = { version = "0.36","#,
            r#"features = ["enhanced-determinism", "serde-serialize"]"#,
            r#"gltf = { version = "1.4.1", features = ["extras", "names"] }"#,
            r#"kira = "=0.12.5""#,
            r#"gilrs = "0.11.2""#,
            r#"rerecast = "1.0.0""#,
            r#"landmass = "0.9.3""#,
            r#"ron = "0.12.3""#,
            r#"rmp-serde = "1.3""#,
            r#"tempfile = "3.27.0""#,
            r#"directories = "6.0.0""#,
            r#"crc32fast = "1.5""#,
            r#"blake3 = "1.8""#,
        ] {
            assert!(
                root_manifest.contains(required),
                "root Cargo.toml missing locked dependency: {required}"
            );
        }

        let has_simd8_config = root_manifest
            .lines()
            .map(|line| line.split('#').next().unwrap_or(""))
            .any(|line| line.contains("simd8"));
        assert!(
            !has_simd8_config,
            "rapier3d must not enable simd8 alongside enhanced-determinism"
        );

        let lockfile = fs::read_to_string(workspace_root().join("Cargo.lock"))
            .expect("Cargo.lock must be readable");
        assert!(
            !lockfile.contains("name = \"rkyv\"\nversion = \"0.7."),
            "Cargo.lock must not contain rkyv 0.7.x"
        );

        let mut all_glam_versions = std::collections::BTreeSet::new();
        let mut workspace_glam_versions = std::collections::BTreeSet::new();
        for block in lockfile.split("[[package]]").skip(1) {
            let mut pkg_name = None;
            let mut pkg_version = None;
            let mut in_deps = false;
            let mut direct_glam_deps = Vec::new();
            for raw_line in block.lines() {
                let line = raw_line.trim();
                if let Some(rest) = line.strip_prefix("name = \"")
                    && let Some(name) = rest.strip_suffix('"')
                {
                    pkg_name = Some(name);
                } else if let Some(rest) = line.strip_prefix("version = \"")
                    && let Some(ver) = rest.strip_suffix('"')
                {
                    pkg_version = Some(ver);
                } else if line == "dependencies = [" {
                    in_deps = true;
                } else if in_deps {
                    if line == "]" {
                        in_deps = false;
                    } else {
                        let dep = line.trim_end_matches(',').trim_matches('"');
                        if dep == "glam" {
                            direct_glam_deps.push(None);
                        } else if let Some(ver_part) = dep.strip_prefix("glam ") {
                            let ver = ver_part.split_whitespace().next().unwrap_or(ver_part);
                            direct_glam_deps.push(Some(ver.to_string()));
                        }
                    }
                }
            }
            if pkg_name == Some("glam")
                && let Some(ver) = pkg_version
            {
                all_glam_versions.insert(ver.to_string());
            }
            if let Some(name) = pkg_name
                && (name.starts_with("unbound-engine") || name.starts_with("unbound-3d"))
            {
                for dep_ver in direct_glam_deps {
                    match dep_ver {
                        Some(ver) => {
                            assert!(
                                ver.starts_with("0.33."),
                                "workspace crate {name} must depend on glam 0.33.x, found {ver}"
                            );
                            workspace_glam_versions.insert(ver);
                        }
                        None => {
                            workspace_glam_versions.insert("SINGLE".to_string());
                        }
                    }
                }
            }
        }
        if workspace_glam_versions.remove("SINGLE") {
            assert_eq!(
                all_glam_versions.len(),
                1,
                "unversioned glam dependency requires a single glam package in Cargo.lock"
            );
            if let Some(only_ver) = all_glam_versions.iter().next() {
                assert!(
                    only_ver.starts_with("0.33."),
                    "single glam version in Cargo.lock must be 0.33.x, found {only_ver}"
                );
                workspace_glam_versions.insert(only_ver.clone());
            }
        }
        assert_eq!(
            workspace_glam_versions.len(),
            1,
            "all unbound-engine* and unbound-3d* crates must share a single glam 0.33.x version, found {workspace_glam_versions:?}"
        );
    }

    #[test]
    fn workspace_upstream_git_revs_are_consistent_per_repository() {
        let root_manifest = fs::read_to_string(workspace_root().join("Cargo.toml"))
            .expect("root Cargo.toml must be readable");

        let collect_revs = |repo_url: &str| -> (usize, BTreeSet<String>) {
            let mut count = 0usize;
            let mut revs = BTreeSet::new();
            for line in root_manifest.lines() {
                let code = line.split('#').next().unwrap_or("");
                if !code.contains(repo_url) {
                    continue;
                }
                count += 1;
                if let Some(after_rev) = code.split("rev = \"").nth(1)
                    && let Some(rev) = after_rev.split('"').next()
                {
                    revs.insert(rev.to_string());
                }
            }
            (count, revs)
        };

        let (ui_count, ui_revs) = collect_revs("https://github.com/unbound-ui/unbound-ui.git");
        assert!(
            ui_count >= 6,
            "expected at least 6 unbound-ui workspace dependencies"
        );
        assert_eq!(
            ui_revs.len(),
            1,
            "all unbound-ui dependencies must pin a single shared rev: {ui_revs:?}"
        );

        let (three_d_count, three_d_revs) =
            collect_revs("https://github.com/unbound-ui/unbound-3d.git");
        assert!(
            three_d_count >= 4,
            "expected at least 4 unbound-3d workspace dependencies"
        );
        assert_eq!(
            three_d_revs.len(),
            1,
            "all unbound-3d dependencies must pin a single shared rev: {three_d_revs:?}"
        );
    }

    #[test]
    fn workspace_contains_no_residual_gameplay_coupling_symbols() {
        let forbidden_symbols = [
            concat!("select_card_", "hotkey"),
            concat!("DashCooldown", "Hud"),
            concat!("DashCooldown", "Tracker"),
            concat!("DEFAULT_DASH_", "COOLDOWN_SECS"),
            concat!("pending_", "dash"),
            concat!("pending_card_", "hotkey"),
            concat!("dash_edge_", "pending"),
        ];
        let guarded_files = [
            "crates/unbound-engine-core/src/contracts.rs",
            "crates/unbound-engine-core/tests/integration/main.rs",
            "crates/unbound-engine-ui/src/input.rs",
            "crates/unbound-engine-ui/src/lib.rs",
            "crates/unbound-engine/src/lib.rs",
        ];

        for rel_path in guarded_files {
            let content = fs::read_to_string(workspace_root().join(rel_path))
                .expect("guarded source file must be readable");
            for symbol in forbidden_symbols {
                assert!(
                    !content.contains(symbol),
                    "forbidden gameplay-coupled symbol `{symbol}` found in {rel_path}"
                );
            }
        }
    }

    #[test]
    fn architecture_spec_declares_spirv_ui_shader_contract() {
        let spec = fs::read_to_string(workspace_root().join("docs/architecture-spec.md"))
            .expect("architecture spec must be readable");
        assert!(
            spec.contains("SPIR-V"),
            "architecture spec must specify the Vulkan 1.3 SPIR-V runtime UI shader contract"
        );
        assert!(
            !spec.contains("WGSL UI Shader"),
            "architecture spec must not claim a runtime WGSL UI shader hook"
        );
    }

    #[test]
    fn inspector_feature_gating_prevents_default_release_leakage() {
        let facade_manifest = fs::read_to_string(
            workspace_root()
                .join("crates")
                .join("unbound-engine")
                .join("Cargo.toml"),
        )
        .expect("facade Cargo.toml must be readable");
        assert!(facade_manifest.contains("default = []"));
        assert!(facade_manifest.contains(r#"gamepad = ["unbound-engine-input/gamepad"]"#));
        assert!(facade_manifest.contains(r#"live-ctl = ["dep:unbound-engine-inspector"]"#));
        assert!(facade_manifest.contains("debug-overlay = ["));
        assert!(facade_manifest.contains("editor = ["));
        assert!(
            facade_manifest
                .contains("unbound-engine-inspector = { workspace = true, optional = true }")
        );

        let inspector_manifest = fs::read_to_string(
            workspace_root()
                .join("crates")
                .join("unbound-engine-inspector")
                .join("Cargo.toml"),
        )
        .expect("inspector Cargo.toml must be readable");
        assert!(inspector_manifest.contains("default = []"));
        assert!(inspector_manifest.contains("debug-overlay = ["));
        assert!(inspector_manifest.contains(r#"editor = ["debug-overlay"]"#));
    }
}

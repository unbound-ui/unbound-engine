pub mod asset_browser;
pub mod bisect;
pub mod diff;
pub mod error;
pub mod flamegraph_export;
pub mod graph_schema;
pub mod i18n_asset_variant_panel;
pub mod i18n_font_fallback_delta_patch_panel;
pub mod i18n_font_fallback_panel;
pub mod i18n_font_locale_panel;
pub mod i18n_glossary_term_panel;
pub mod i18n_key_coverage_panel;
pub mod i18n_locale_catalog_delta_patch_panel;
pub mod i18n_plural_rule_delta_patch_panel;
pub mod i18n_qa_panel;
pub mod i18n_subtitle_timing_delta_patch_panel;
pub mod i18n_variant_history_panel;
pub mod live_ctl;
pub mod memory_budget_audit_panel;
pub mod mod_capability_policy_panel;
pub mod mod_conflict_panel;
pub mod mod_delta_bundle_panel;
pub mod mod_dependency_lock_panel;
pub mod mod_hot_reload_panel;
pub mod mod_hot_reload_plan_delta_patch_panel;
pub mod mod_load_order_delta_patch_panel;
pub mod mod_lockfile_panel;
pub mod mod_manifest_lockfile_delta_patch_panel;
pub mod mod_quarantine_delta_patch_panel;
pub mod mod_sandbox_attestation_panel;
pub mod mod_sandbox_quota_delta_patch_panel;
pub mod mod_sandbox_quota_panel;
pub mod mod_save_quarantine_panel;
pub mod mod_stack_panel;
pub mod narrative_checkpoint_panel;
pub mod narrative_dialogue_state_panel;
pub mod narrative_media_bundle_panel;
pub mod narrative_media_delta_patch_panel;
pub mod narrative_quest_delta_patch_panel;
pub mod perf_budget_panel;
pub mod pie;
pub mod protocol;
pub mod registry;
pub mod scene_hierarchy_diff;
pub mod timeline;
pub mod timeline_codec;
pub mod undo;
pub mod value_bridge;
pub mod watchpoint_debugger;

#[cfg(feature = "debug-overlay")]
pub mod overlay;

#[cfg(feature = "editor")]
pub mod anim_graph_panel;
#[cfg(feature = "editor")]
pub mod config_table;
#[cfg(feature = "editor")]
pub mod controller;
#[cfg(feature = "editor")]
pub mod editor;
#[cfg(feature = "editor")]
pub mod event_bp_panel;
#[cfg(feature = "editor")]
pub mod scene_edit;

pub use asset_browser::{
    ASSET_BROWSER_DIGEST_DOMAIN, AssetBrowserDataSource, AssetBrowserEntry, AssetBrowserFilter,
    AssetBrowserIndex, AssetBrowserPanel, AssetBrowserQuery, AssetBrowserViewModel,
    AssetDependencySummary, AssetDirectoryNode, AssetKindFilter, AssetSortDirection, AssetSortKey,
    BrokenAssetReference, InMemoryAssetBrowserDataSource,
};
pub use bisect::{
    DEFAULT_REPRO_POST_TICKS, DEFAULT_REPRO_PRE_TICKS, DivergenceReport, EntityComponentDiff,
    EntityDiffSummary, LayerDivergence, MAX_TOP_ENTITY_DIFFS, MinimalReproSlice,
    REPRO_SLICE_SCHEMA_VERSION, ReplayBisector, ReplayCheckpoint, ReproReplayVerification,
    ReproSliceConfig, ReproSliceFrame, ReproSliceMetadata, ReproSliceWindow,
    compute_top_entity_diffs, compute_top_n_entity_diffs, format_input_window,
    summarize_top_n_entity_diffs,
};
pub use diff::{WorldLayerDiff, WorldSummaryDiff, diff_world_summaries};
pub use error::InspectorError;
pub use flamegraph_export::{
    CHROME_TRACE_DISPLAY_TIME_UNIT, CHROME_TRACE_ENGINE_NAME, CHROME_TRACE_SCHEMA_VERSION,
    ChromeTraceDocument, ChromeTraceEvent, ChromeTraceExportConfig, ChromeTraceExportOutput,
    ChromeTraceExporter, ChromeTraceMetadata, DEFAULT_TRACE_EXPORT_LAST_N_FRAMES,
    DEFAULT_TRACE_EXPORT_MAX_INLINE_BYTES, DEFAULT_TRACE_MAIN_THREAD_ID,
    DEFAULT_TRACE_MAIN_THREAD_NAME, DEFAULT_TRACE_PROCESS_ID, FlamegraphNodeSummary,
    FlamegraphSummary, SerializedFlameFrameNode, SerializedFlameFrameTree,
    SerializedFoldedStackEntry, SerializedHotspotEntry, SerializedSpikeFrame,
    aggregate_flamegraph_nodes, compute_sha256_hex, compute_sha256_hex_into, parse_stage_name,
    summarize_flamegraph,
};
pub use graph_schema::{
    ANIM_GRAPH_SCHEMA_VERSION, ANIM_GRAPH_STRUCTURE_HASH_DOMAIN, AnimEventPhaseFilterDoc,
    AnimGraphDocument, AnimGraphStateDoc, AnimParamDoc, AnimParamKindDoc, AnimParamValueDoc,
    AudioBusDoc, BP_MAX_ACTIONS_PER_RULE, BlackboardConversionDoc, BlackboardParamBindingDoc,
    Blend1DSampleDoc, Blend2DSampleDoc, BoneMaskDoc, BpActionDoc, BpBlackboardLiteralDoc,
    BpBlackboardWriteDoc, BpConditionDoc, CompareOpDoc, E_AG_DANGLING_REF,
    E_AG_DEPTH_OR_BUDGET_EXCEEDED, E_AG_NON_FINITE_FLOAT, E_AG_PARAM_TYPE_MISMATCH,
    E_AG_POSE_DAG_CYCLE, E_AG_SCHEMA_VERSION, E_AG_ZERO_TIME_TRANSITION_CYCLE,
    E_BP_DEPTH_OR_BUDGET_EXCEEDED, E_BP_DUPLICATE_RULE_ID, E_BP_INVALID_ACTION_TARGET,
    E_BP_NON_FINITE_FLOAT, E_BP_SCHEMA_VERSION, E_BP_STATIC_FEEDBACK_LOOP,
    EVENT_BLUEPRINT_SCHEMA_VERSION, EVENT_BLUEPRINT_STRUCTURE_HASH_DOMAIN, EventBlueprintDocument,
    EventBlueprintRuleDoc, EventTriggerDoc, GameplayTagChangeDoc, GameplayTagOpDoc, GraphAssetKind,
    GraphDiagnostic, GraphDiagnosticSeverity, GraphTransitionDoc, GraphValidationSummary,
    LayerBlendModeDoc, MAX_COND_EXPR_DEPTH, MAX_SUB_STATE_MACHINE_DEPTH, PoseNodeDoc,
    StateEventEmitDoc, StateEventPayloadDoc, StateMachineDoc, TransitionConditionDoc,
    W_AG_AMBIGUOUS_PRIORITY, W_AG_UNREACHABLE_STATE, W_BP_CASCADE_BUDGET_EXCEEDED,
    sanitize_signed_f32, sort_diagnostics_deterministically, validate_anim_graph_ron,
    validate_event_blueprint_ron,
};
pub use i18n_asset_variant_panel::{
    I18N_ASSET_VARIANT_PANEL_DIGEST_DOMAIN, I18N_ASSET_VARIANT_PANEL_SCHEMA_VERSION,
    I18nAssetVariantAlert, I18nAssetVariantAlertKind, I18nAssetVariantFilter,
    I18nAssetVariantHealthStatus, I18nAssetVariantLocaleSummary,
    I18nAssetVariantOverrideLayerEntry, I18nAssetVariantPanel, I18nAssetVariantPanelInput,
    I18nAssetVariantPanelSnapshot, I18nAssetVariantResolutionStatus, I18nAssetVariantRow,
    I18nAssetVariantSeverity, I18nAssetVariantSortOrder, I18nAssetVariantSummary,
    classify_audit_finding_severity, classify_variant_alert_severity,
};
pub use i18n_font_fallback_delta_patch_panel::{
    I18N_FONT_FALLBACK_DELTA_MAX_WEIGHT, I18N_FONT_FALLBACK_DELTA_MIN_WEIGHT,
    I18N_FONT_FALLBACK_DELTA_PATCH_DIFF_DIGEST_DOMAIN,
    I18N_FONT_FALLBACK_DELTA_PATCH_PANEL_BPS_SCALE,
    I18N_FONT_FALLBACK_DELTA_PATCH_PANEL_DIGEST_DOMAIN,
    I18N_FONT_FALLBACK_DELTA_PATCH_PANEL_SCHEMA_VERSION,
    I18N_FONT_FALLBACK_DELTA_PATCH_REPORT_DIGEST_DOMAIN, I18nFontFallbackAuditFindingInput,
    I18nFontFallbackAuditFindingRow, I18nFontFallbackDeltaApprovalStatusView,
    I18nFontFallbackDeltaAuditStatusView, I18nFontFallbackDeltaEntryRow,
    I18nFontFallbackDeltaEntrySortOrder, I18nFontFallbackDeltaOpKindView,
    I18nFontFallbackDeltaPatchAlert, I18nFontFallbackDeltaPatchAlertKind,
    I18nFontFallbackDeltaPatchDiffKindView, I18nFontFallbackDeltaPatchFilter,
    I18nFontFallbackDeltaPatchHealthStatus, I18nFontFallbackDeltaPatchPanel,
    I18nFontFallbackDeltaPatchPanelInput, I18nFontFallbackDeltaPatchPanelSnapshot,
    I18nFontFallbackDeltaPatchQuarantineInput, I18nFontFallbackDeltaPatchQuarantineRow,
    I18nFontFallbackDeltaPatchRecoveryInput, I18nFontFallbackDeltaPatchRecoverySourceView,
    I18nFontFallbackDeltaPatchSeverity, I18nFontFallbackDeltaPatchSnapshotInput,
    I18nFontFallbackDeltaPatchSnapshotRow, I18nFontFallbackDeltaPatchSortOrder,
    I18nFontFallbackDeltaPatchSummary, I18nFontFallbackDeltaPatchVersionDiff,
    I18nFontFallbackDeltaPlatformView, I18nFontFallbackDeltaRiskTransitionKind,
    I18nFontFallbackDeltaRoleView, I18nFontFallbackDeltaRollbackReadiness,
    I18nFontFallbackDeltaScriptView, I18nFontFallbackDeltaSimulationOutcome,
    I18nFontFallbackDeltaValidationReport, I18nFontFallbackDescriptorInput,
    I18nFontFallbackEntryDiffRow, I18nFontFallbackFontDeltaInput,
    I18nFontFallbackLocaleChainDeltaInput, I18nFontFallbackLocaleChainDeltaRow,
    I18nFontFallbackPreflightAuditInput, I18nFontFallbackRiskTransitionRow,
    I18nFontFallbackScriptPolicyDeltaInput, I18nFontFallbackScriptPolicyDeltaRow,
    classify_font_fallback_delta_alert_severity, classify_font_fallback_delta_approval_severity,
    classify_font_fallback_delta_audit_severity, classify_font_fallback_delta_recovery_severity,
    classify_font_fallback_delta_rollback_severity, diff_i18n_font_fallback_delta_patch_snapshots,
};
pub use i18n_font_fallback_panel::{
    I18N_FONT_FALLBACK_DIFF_DIGEST_DOMAIN, I18N_FONT_FALLBACK_PANEL_BPS_SCALE,
    I18N_FONT_FALLBACK_PANEL_DIGEST_DOMAIN, I18N_FONT_FALLBACK_PANEL_SCHEMA_VERSION,
    I18nFontFallbackAlert, I18nFontFallbackAlertKind, I18nFontFallbackAlertTransitionKind,
    I18nFontFallbackAlertTransitionRow, I18nFontFallbackChainEntryRow,
    I18nFontFallbackDiffKindView, I18nFontFallbackEntryInput, I18nFontFallbackFilter,
    I18nFontFallbackHealthStatus, I18nFontFallbackLocaleDiffRow, I18nFontFallbackLocaleRow,
    I18nFontFallbackPanel, I18nFontFallbackPanelInput, I18nFontFallbackPanelSnapshot,
    I18nFontFallbackQuarantineInput, I18nFontFallbackQuarantineRow, I18nFontFallbackRecoveryInput,
    I18nFontFallbackRecoverySourceView, I18nFontFallbackRoleView, I18nFontFallbackScriptProfile,
    I18nFontFallbackSeverity, I18nFontFallbackSnapshotInput, I18nFontFallbackSnapshotRow,
    I18nFontFallbackSortOrder, I18nFontFallbackSummary, I18nFontFallbackVersionDiff,
    I18nFontGlyphCoverageDiffRow, I18nFontGlyphCoverageRow, I18nFontGlyphCoverageStatus,
    I18nFontLocaleRowSortOrder, I18nGlyphCoverageDiagnosticInput, I18nLocaleFontPolicyInput,
    classify_font_fallback_alert_severity, classify_font_fallback_recovery_severity,
    classify_glyph_coverage_severity, diff_font_fallback_snapshots,
};
pub use i18n_font_locale_panel::{
    DEFAULT_TEXT_EXPANSION_BUDGET_PERMILLE, FontFallbackHitEntry,
    I18N_FONT_LOCALE_PANEL_DIGEST_DOMAIN, I18N_FONT_LOCALE_PANEL_SCHEMA_VERSION,
    I18nFontLocaleAction, I18nFontLocaleAlert, I18nFontLocaleAlertSeverity, I18nFontLocaleFilter,
    I18nFontLocalePanel, I18nFontLocaleSnapshot, I18nFontLocaleSortOrder, I18nFontLocaleSummary,
    I18nMissingGlyphReason, I18nScriptGroup, LocaleCandidateEntry, LocaleCandidateStatus,
    LocalePackCatalogInput, LocaleTextDirection, MAX_PSEUDO_EXPANSION_PERMILLE,
    PseudoPreviewConfig, PseudoPreviewMode, TextExpansionWarning,
};
pub use i18n_glossary_term_panel::{
    I18N_GLOSSARY_TERM_DIFF_DIGEST_DOMAIN, I18N_GLOSSARY_TERM_PANEL_BPS_SCALE,
    I18N_GLOSSARY_TERM_PANEL_DIGEST_DOMAIN, I18N_GLOSSARY_TERM_PANEL_SCHEMA_VERSION,
    I18nGlossaryComplianceReviewInput, I18nGlossaryComplianceVerdictView,
    I18nGlossaryConsistencyRuleInput, I18nGlossaryEntrySortOrder, I18nGlossaryLockPolicyView,
    I18nGlossaryRuleDiffRow, I18nGlossaryRuleKindView, I18nGlossaryRuleRow,
    I18nGlossaryRuleSeverityView, I18nGlossaryTermAlert, I18nGlossaryTermAlertKind,
    I18nGlossaryTermDiffKindView, I18nGlossaryTermDiffRow, I18nGlossaryTermEntryInput,
    I18nGlossaryTermFilter, I18nGlossaryTermHealthStatus, I18nGlossaryTermPanel,
    I18nGlossaryTermPanelInput, I18nGlossaryTermPanelSeverity, I18nGlossaryTermPanelSnapshot,
    I18nGlossaryTermQuarantineInput, I18nGlossaryTermQuarantineRow, I18nGlossaryTermRecoveryInput,
    I18nGlossaryTermRecoverySourceView, I18nGlossaryTermRow, I18nGlossaryTermSnapshotInput,
    I18nGlossaryTermSnapshotRow, I18nGlossaryTermSortOrder, I18nGlossaryTermSummary,
    I18nGlossaryTermVersionDiff, classify_glossary_alert_severity,
    classify_glossary_recovery_severity, classify_glossary_rule_severity,
    classify_glossary_verdict_severity, diff_i18n_glossary_term_panel_snapshots,
};
pub use i18n_key_coverage_panel::{
    CoverageAuditSnapshot, CoverageSeverity, CoverageThresholdConfig, DEFAULT_BASELINE_LOCALE,
    DEFAULT_FAIL_COVERAGE_PERMILLE, DEFAULT_MAX_DIAGNOSTICS, DEFAULT_WARN_COVERAGE_PERMILLE,
    I18N_KEY_COVERAGE_PANEL_SCHEMA_VERSION, I18N_KEY_COVERAGE_PERMILLE_SCALE,
    I18N_KEY_COVERAGE_SNAPSHOT_DIGEST_DOMAIN, I18N_KEY_COVERAGE_STATE_HASH_DOMAIN,
    I18nCoveragePanelError, I18nKeyCoveragePanel, LocKeyId,
    LocaleCoverageRow as I18nKeyLocaleCoverageRow, LocaleKeyEntry, LocaleTag,
    PlaceholderMismatchDetail, compute_key_coverage_permille, extract_placeholders,
    is_suspected_raw_key_leak,
};
pub use i18n_locale_catalog_delta_patch_panel::{
    I18N_LOCALE_CATALOG_DELTA_PATCH_DIFF_DIGEST_DOMAIN,
    I18N_LOCALE_CATALOG_DELTA_PATCH_PANEL_BPS_SCALE,
    I18N_LOCALE_CATALOG_DELTA_PATCH_PANEL_DIGEST_DOMAIN,
    I18N_LOCALE_CATALOG_DELTA_PATCH_PANEL_SCHEMA_VERSION, I18nLocaleCatalogAuditFindingInput,
    I18nLocaleCatalogAuditFindingRow, I18nLocaleCatalogDeltaApprovalStatusView,
    I18nLocaleCatalogDeltaAuditStatusView, I18nLocaleCatalogDeltaEntryRow,
    I18nLocaleCatalogDeltaEntrySortOrder, I18nLocaleCatalogDeltaOpKindView,
    I18nLocaleCatalogDeltaPatchAlert, I18nLocaleCatalogDeltaPatchAlertKind,
    I18nLocaleCatalogDeltaPatchDiffKindView, I18nLocaleCatalogDeltaPatchFilter,
    I18nLocaleCatalogDeltaPatchHealthStatus, I18nLocaleCatalogDeltaPatchPanel,
    I18nLocaleCatalogDeltaPatchPanelInput, I18nLocaleCatalogDeltaPatchPanelSnapshot,
    I18nLocaleCatalogDeltaPatchQuarantineInput, I18nLocaleCatalogDeltaPatchQuarantineRow,
    I18nLocaleCatalogDeltaPatchRecoveryInput, I18nLocaleCatalogDeltaPatchRecoverySourceView,
    I18nLocaleCatalogDeltaPatchSeverity, I18nLocaleCatalogDeltaPatchSnapshotInput,
    I18nLocaleCatalogDeltaPatchSnapshotRow, I18nLocaleCatalogDeltaPatchSortOrder,
    I18nLocaleCatalogDeltaPatchSummary, I18nLocaleCatalogDeltaPatchVersionDiff,
    I18nLocaleCatalogEntryDiffRow, I18nLocaleCatalogPreflightAuditInput,
    I18nLocaleCatalogRiskTransitionKind, I18nLocaleCatalogRiskTransitionRow,
    I18nLocaleMessageDeltaInput, I18nLocaleMessageProtectionPolicyView,
    I18nLocaleMessageRecordInput, I18nLocaleMessageStatusView, I18nLocalePlaceholderTypeView,
    I18nLocalePluralCategoryView, classify_locale_catalog_alert_severity,
    classify_locale_catalog_approval_severity, classify_locale_catalog_audit_severity,
    classify_locale_catalog_recovery_severity, diff_i18n_locale_catalog_delta_patch_snapshots,
};
pub use i18n_plural_rule_delta_patch_panel::{
    I18N_PLURAL_RULE_DELTA_PATCH_DIFF_DIGEST_DOMAIN, I18N_PLURAL_RULE_DELTA_PATCH_PANEL_BPS_SCALE,
    I18N_PLURAL_RULE_DELTA_PATCH_PANEL_DIGEST_DOMAIN,
    I18N_PLURAL_RULE_DELTA_PATCH_PANEL_SCHEMA_VERSION,
    I18N_PLURAL_RULE_DELTA_PATCH_REPORT_DIGEST_DOMAIN, I18nPluralRuleDeltaAuditFindingInput,
    I18nPluralRuleDeltaAuditFindingRow, I18nPluralRuleDeltaAuditSeverityView,
    I18nPluralRuleDeltaDiffKindView, I18nPluralRuleDeltaEntryDiffRow,
    I18nPluralRuleDeltaEntryDomainView, I18nPluralRuleDeltaEntryInput, I18nPluralRuleDeltaEntryRow,
    I18nPluralRuleDeltaEntrySortOrder, I18nPluralRuleDeltaOpKindView,
    I18nPluralRuleDeltaPatchAlert, I18nPluralRuleDeltaPatchAlertKind,
    I18nPluralRuleDeltaPatchFilter, I18nPluralRuleDeltaPatchHealthStatus,
    I18nPluralRuleDeltaPatchPanel, I18nPluralRuleDeltaPatchPanelInput,
    I18nPluralRuleDeltaPatchPanelSnapshot, I18nPluralRuleDeltaPatchQuarantineInput,
    I18nPluralRuleDeltaPatchQuarantineRow, I18nPluralRuleDeltaPatchRecoveryInput,
    I18nPluralRuleDeltaPatchRecoverySourceView, I18nPluralRuleDeltaPatchSeverity,
    I18nPluralRuleDeltaPatchSnapshotInput, I18nPluralRuleDeltaPatchSnapshotRow,
    I18nPluralRuleDeltaPatchSortOrder, I18nPluralRuleDeltaPatchSummary,
    I18nPluralRuleDeltaPatchValidationReport, I18nPluralRuleDeltaPatchVersionDiff,
    I18nPluralRuleDeltaPreflightVerdictView, I18nPluralRuleDeltaSimulationOutcome,
    classify_plural_rule_delta_alert_severity, classify_plural_rule_delta_audit_severity,
    classify_plural_rule_delta_recovery_severity, classify_plural_rule_delta_verdict_severity,
    diff_i18n_plural_rule_delta_patch_snapshots,
    simulate_i18n_plural_rule_delta_apply_and_rollback, upstream_plural_rule_delta_schema_version,
};
pub use i18n_qa_panel::{
    I18N_QA_PANEL_DIGEST_DOMAIN, I18N_QA_PANEL_SCHEMA_VERSION, I18nHotReloadRecord,
    I18nHotReloadStatus, I18nLocaleSortOrder, I18nQaAlert, I18nQaAlertKind, I18nQaPanelDiff,
    I18nQaPanelFilter, I18nQaPanelInput, I18nQaPanelSnapshot, I18nQaPanelSummary, I18nQaSeverity,
    LocaleCoverageRow, PseudoLocalizationState, compute_coverage_permille, diff_i18n_qa_panels,
};
pub use i18n_subtitle_timing_delta_patch_panel::{
    I18N_SUBTITLE_TIMING_DELTA_PATCH_DIFF_DIGEST_DOMAIN,
    I18N_SUBTITLE_TIMING_DELTA_PATCH_PANEL_BPS_SCALE,
    I18N_SUBTITLE_TIMING_DELTA_PATCH_PANEL_DIGEST_DOMAIN,
    I18N_SUBTITLE_TIMING_DELTA_PATCH_PANEL_SCHEMA_VERSION,
    I18N_SUBTITLE_TIMING_DELTA_PATCH_REPORT_DIGEST_DOMAIN,
    I18nSubtitleTimingDeltaAuditFindingInput, I18nSubtitleTimingDeltaAuditFindingRow,
    I18nSubtitleTimingDeltaAuditSeverityView, I18nSubtitleTimingDeltaDiffKindView,
    I18nSubtitleTimingDeltaEntryDiffRow, I18nSubtitleTimingDeltaEntryDomainView,
    I18nSubtitleTimingDeltaEntryInput, I18nSubtitleTimingDeltaEntryRow,
    I18nSubtitleTimingDeltaEntrySortOrder, I18nSubtitleTimingDeltaOpKindView,
    I18nSubtitleTimingDeltaPaginationMeta, I18nSubtitleTimingDeltaPatchAlert,
    I18nSubtitleTimingDeltaPatchAlertKind, I18nSubtitleTimingDeltaPatchFilter,
    I18nSubtitleTimingDeltaPatchHealthStatus, I18nSubtitleTimingDeltaPatchPanel,
    I18nSubtitleTimingDeltaPatchPanelInput, I18nSubtitleTimingDeltaPatchPanelSnapshot,
    I18nSubtitleTimingDeltaPatchQuarantineInput, I18nSubtitleTimingDeltaPatchQuarantineRow,
    I18nSubtitleTimingDeltaPatchRecoveryInput, I18nSubtitleTimingDeltaPatchRecoverySourceView,
    I18nSubtitleTimingDeltaPatchSeverity, I18nSubtitleTimingDeltaPatchSnapshotInput,
    I18nSubtitleTimingDeltaPatchSnapshotRow, I18nSubtitleTimingDeltaPatchSortOrder,
    I18nSubtitleTimingDeltaPatchSummary, I18nSubtitleTimingDeltaPatchValidationReport,
    I18nSubtitleTimingDeltaPatchVersionDiff, I18nSubtitleTimingDeltaPreflightVerdictView,
    I18nSubtitleTimingDeltaSimulationOutcome, classify_subtitle_timing_delta_alert_severity,
    classify_subtitle_timing_delta_audit_severity,
    classify_subtitle_timing_delta_recovery_severity,
    classify_subtitle_timing_delta_verdict_severity,
    diff_i18n_subtitle_timing_delta_patch_snapshots,
    simulate_i18n_subtitle_timing_delta_apply_and_rollback,
    upstream_subtitle_timing_delta_schema_version,
};
pub use i18n_variant_history_panel::{
    I18N_VARIANT_HISTORY_COVERAGE_BPS_SCALE, I18N_VARIANT_HISTORY_DIFF_DIGEST_DOMAIN,
    I18N_VARIANT_HISTORY_PANEL_DIGEST_DOMAIN, I18N_VARIANT_HISTORY_PANEL_SCHEMA_VERSION,
    I18nVariantHistoryAlert, I18nVariantHistoryAlertKind, I18nVariantHistoryDiffKind,
    I18nVariantHistoryEntryDiffRow, I18nVariantHistoryEntryInput, I18nVariantHistoryFilter,
    I18nVariantHistoryHealthStatus, I18nVariantHistoryLocaleCoverage,
    I18nVariantHistoryLocaleCoverageDiffRow, I18nVariantHistoryPanel, I18nVariantHistoryPanelInput,
    I18nVariantHistoryPanelSnapshot, I18nVariantHistoryQuarantineInput,
    I18nVariantHistoryQuarantineRow, I18nVariantHistoryRecoveryInput,
    I18nVariantHistoryRecoverySource, I18nVariantHistoryRollbackPreflight,
    I18nVariantHistoryRollbackReadiness, I18nVariantHistorySeverity,
    I18nVariantHistorySnapshotInput, I18nVariantHistorySnapshotRow, I18nVariantHistorySortOrder,
    I18nVariantHistorySummary, I18nVariantHistoryVersionDiff, classify_history_alert_severity,
    classify_recovery_source_severity,
};
pub use live_ctl::{
    ANIM_GRAPH_INSPECT_MAX_RECENT_EVENTS, AnimGraphInspectParams, AnimGraphInspectReply,
    AnimGraphSetParamParams, AnimGraphSetParamReply, AnimGraphValidateParams,
    AnimGraphValidateReply, CTL_METHOD_ANIM_GRAPH_INSPECT, CTL_METHOD_ANIM_GRAPH_SET_PARAM,
    CTL_METHOD_ANIM_GRAPH_VALIDATE, CTL_METHOD_CAPABILITIES, CTL_METHOD_EVENT_BP_TRACE_TICK,
    CTL_METHOD_INPUT_INJECT, CTL_METHOD_PERF_BUDGET_REPORT, CTL_METHOD_PERF_FLAMEGRAPH,
    CTL_METHOD_PERF_PROFILER_CONTROL, CTL_METHOD_PERF_TELEMETRY, CTL_METHOD_PERF_TRACE_EXPORT,
    CTL_METHOD_PING, CTL_METHOD_SNAPSHOT_HASH, CTL_METHOD_TIME_MACHINE_BRANCH,
    CTL_METHOD_TIME_MACHINE_DIFF, CTL_METHOD_TIME_MACHINE_SEEK, CTL_METHOD_TIME_MACHINE_SNAPSHOT,
    CTL_METHOD_TIME_MACHINE_STATUS, CTL_METHOD_TIME_MACHINE_STEP, CTL_METHOD_WORLD_INSPECT_ENTITY,
    CTL_METHOD_WORLD_QUERY_ENTITIES, CTL_METHOD_WORLD_SET_FIELD, CTL_METHOD_WORLD_STEP_TICKS,
    CTL_METHOD_WORLD_SUMMARY, CapabilitiesReply, CtlCommand, CtlCommandResult, CtlError,
    CtlErrorCode, CtlRequest, CtlRequestId, CtlResponse, DEFAULT_MAX_FRAME_BYTES,
    DEFAULT_MAX_STEP_TICKS, DEFAULT_TM_KEYFRAME_INTERVAL, DEFAULT_TM_MAX_KEYFRAMES,
    DEFAULT_TM_MAX_MEMORY_BYTES, EventBpTraceTickParams, EventBpTraceTickReply, FieldUpdatedReply,
    InMemoryCtlTransport, InputInjectParams, InputInjectReply, InspectEntityParams,
    LIVE_CTL_JSONRPC_VERSION, LIVE_CTL_PROTOCOL_VERSION, LIVE_CTL_SUPPORTED_METHODS,
    LiveAnimGraphState, LiveAnimMachineState, LiveCtlConfig, LiveCtlDispatcher, LiveCtlTimeMachine,
    LiveEventBpTraceEntry, NdjsonCodec, PerfBudgetMetricEntry, PerfBudgetReportParams,
    PerfBudgetReportReply, PerfBudgetVerdictKind, PerfFlamegraphParams, PerfFlamegraphReply,
    PerfProfilerControlParams, PerfProfilerControlReply, PerfTelemetryReply, PerfTraceExportParams,
    PerfTraceExportReply, PingReply, ProfilerControlAction, SerializedAllocBudgetReport,
    SerializedPerfBudgetBaseline, SerializedPerfPercentiles, SetFieldParams, SnapshotHashReply,
    StepTicksParams, TimeMachineBranchParams, TimeMachineBranchReply, TimeMachineDiffParams,
    TimeMachineDiffReply, TimeMachineDiffStrategy, TimeMachineSeekParams, TimeMachineSeekReply,
    TimeMachineSnapshotParams, TimeMachineSnapshotReply, TimeMachineStatusReply,
    TimeMachineStepParams, TimeMachineStepReply, TraceExportFormat, TraceExportMode,
    WorldSummaryParams, default_live_ctl_timeline_config, serve_ndjson_stream,
};
pub use memory_budget_audit_panel::{
    AlertSeverity, AuditPanelConfig, AuditPanelError, DEFAULT_LEAK_MIN_SLOPE_BYTES_PER_TICK,
    DEFAULT_LEAK_MONOTONIC_TICKS, DEFAULT_MEMORY_AUDIT_WINDOW_CAPACITY,
    MEMORY_BUDGET_AUDIT_BPS_SCALE, MEMORY_BUDGET_AUDIT_PANEL_SCHEMA_VERSION,
    MEMORY_BUDGET_AUDIT_SNAPSHOT_DIGEST_DOMAIN, MEMORY_BUDGET_AUDIT_STATE_HASH_DOMAIN,
    MemoryAuditSnapshot, MemoryBudgetAuditPanel, MemorySample, SampleDisposition,
    SubsystemAuditRow, SubsystemQuota, compute_utilization_bps,
};
pub use mod_capability_policy_panel::{
    MOD_CAPABILITY_POLICY_DIFF_DIGEST_DOMAIN, MOD_CAPABILITY_POLICY_PANEL_BPS_SCALE,
    MOD_CAPABILITY_POLICY_PANEL_DIGEST_DOMAIN, MOD_CAPABILITY_POLICY_PANEL_SCHEMA_VERSION,
    ModCapabilityApprovalStatusView, ModCapabilityBaselineDiffRow, ModCapabilityBaselineEntryInput,
    ModCapabilityBaselineRow, ModCapabilityBlockingFindingInput, ModCapabilityBlockingFindingRow,
    ModCapabilityBudgetDeltaInput, ModCapabilityDomainDeltaInput, ModCapabilityHostApiDeltaInput,
    ModCapabilityHostApiView, ModCapabilityPatchOpKindView, ModCapabilityPolicyAlert,
    ModCapabilityPolicyAlertKind, ModCapabilityPolicyDiffKindView, ModCapabilityPolicyFilter,
    ModCapabilityPolicyHealthStatus, ModCapabilityPolicyOpDiffRow, ModCapabilityPolicyOpRow,
    ModCapabilityPolicyOpSortOrder, ModCapabilityPolicyPanel, ModCapabilityPolicyPanelInput,
    ModCapabilityPolicyPanelSnapshot, ModCapabilityPolicyPatchOpInput,
    ModCapabilityPolicyQuarantineInput, ModCapabilityPolicyQuarantineRow,
    ModCapabilityPolicyRecoveryInput, ModCapabilityPolicyRecoverySourceView,
    ModCapabilityPolicyRiskTransitionKind, ModCapabilityPolicySeverity,
    ModCapabilityPolicySnapshotInput, ModCapabilityPolicySnapshotRow, ModCapabilityPolicySortOrder,
    ModCapabilityPolicySummary, ModCapabilityPolicyVersionDiff, ModCapabilityPreflightAuditInput,
    ModCapabilityRiskLevelView, ModCapabilityRiskTransitionRow, ModCapabilityScopeDeltaInput,
    ModCapabilityScriptBudgetInput, ModCapabilitySetOpKindView,
    classify_capability_approval_severity, classify_capability_policy_alert_severity,
    classify_capability_recovery_severity, classify_capability_risk_severity,
    diff_mod_capability_policy_snapshots,
};
pub use mod_conflict_panel::{
    AssetOverrideContentionEntry, AssetOwnerFlipEntry, MOD_CONFLICT_PANEL_DIGEST_DOMAIN,
    MOD_CONFLICT_PANEL_SCHEMA_VERSION, ModConflictPanelDiff, ModConflictPanelFilter,
    ModConflictPanelInput, ModConflictPanelSnapshot, ModConflictPanelSummary,
    ModDependencyDiagnosticEntry, ModTopologyDiagnosticCategory, ModTopologyNode,
    ModTopologySortOrder, classify_owner_flip_severity, classify_resolve_diagnostic_category,
    classify_resolve_severity, classify_shadow_kind_severity, diff_mod_conflict_panels,
};
pub use mod_delta_bundle_panel::{
    MOD_DELTA_BUNDLE_PANEL_DIGEST_DOMAIN, MOD_DELTA_BUNDLE_PANEL_SCHEMA_VERSION, ModDeltaAlertKind,
    ModDeltaAlertSeverity, ModDeltaApplyVerdict, ModDeltaBundleAlert, ModDeltaBundleFilter,
    ModDeltaBundlePanel, ModDeltaBundlePanelInput, ModDeltaBundlePanelSnapshot,
    ModDeltaBundleSummary, ModDeltaChangeKind, ModDeltaDiffEntry, ModDeltaEntryRollbackFeasibility,
    ModDeltaRollbackPreview, ModDeltaRollbackStatus, ModDeltaSortOrder,
    classify_delta_alert_severity,
};
pub use mod_dependency_lock_panel::{
    MOD_DEPENDENCY_LOCK_DIFF_DIGEST_DOMAIN, MOD_DEPENDENCY_LOCK_PANEL_BPS_SCALE,
    MOD_DEPENDENCY_LOCK_PANEL_DIGEST_DOMAIN, MOD_DEPENDENCY_LOCK_PANEL_SCHEMA_VERSION,
    ModDependencyLockAlert, ModDependencyLockAlertKind, ModDependencyLockBaselineDiffRow,
    ModDependencyLockBaselineEntryInput, ModDependencyLockBaselineRow,
    ModDependencyLockDiffKindView, ModDependencyLockFilter, ModDependencyLockHealthStatus,
    ModDependencyLockOpDiffRow, ModDependencyLockOpRow, ModDependencyLockOpSortOrder,
    ModDependencyLockPanel, ModDependencyLockPanelInput, ModDependencyLockPanelSnapshot,
    ModDependencyLockPatchOpInput, ModDependencyLockQuarantineInput,
    ModDependencyLockQuarantineRow, ModDependencyLockRecoveryInput,
    ModDependencyLockRecoverySourceView, ModDependencyLockRiskTransitionKind,
    ModDependencyLockRiskTransitionRow, ModDependencyLockSeverity, ModDependencyLockSnapshotInput,
    ModDependencyLockSnapshotRow, ModDependencyLockSortOrder, ModDependencyLockSummary,
    ModDependencyLockVersionDiff, ModDependencyPatchOpKindView, ModDependencyRiskLevelView,
    ModDependencyUpgradeAuditInput, ModDependencyUpgradeVerdictView,
    classify_dependency_lock_alert_severity, classify_dependency_lock_recovery_severity,
    classify_dependency_risk_severity, classify_upgrade_verdict_severity,
    diff_mod_dependency_lock_snapshots,
};
pub use mod_hot_reload_panel::{
    HotReloadAffectedModEntry, HotReloadCheckpointView, HotReloadColdRestartEntry,
    HotReloadInvalidationAssetEntry, HotReloadModImpactChange, HotReloadShadowedEventEntry,
    HotReloadTransactionEntry, HotReloadTransactionStatusChange, HotReloadTriggerEventEntry,
    MOD_HOT_RELOAD_PANEL_DIGEST_DOMAIN, MOD_HOT_RELOAD_PANEL_SCHEMA_VERSION, ModHotReloadPanelDiff,
    ModHotReloadPanelFilter, ModHotReloadPanelInput, ModHotReloadPanelSnapshot,
    ModHotReloadPanelSummary, ModHotReloadReasonCode, ModHotReloadRollbackStats,
    ModHotReloadSortOrder, ModHotReloadTransactionInput, ModHotReloadTransactionOutcome,
    classify_hot_reload_strategy_severity, classify_invalidation_reason_severity,
    classify_transaction_outcome_severity, diff_mod_hot_reload_panels,
};
pub use mod_hot_reload_plan_delta_patch_panel::{
    MOD_HOT_RELOAD_PLAN_DELTA_PATCH_DIFF_DIGEST_DOMAIN,
    MOD_HOT_RELOAD_PLAN_DELTA_PATCH_PANEL_BPS_SCALE,
    MOD_HOT_RELOAD_PLAN_DELTA_PATCH_PANEL_DIGEST_DOMAIN,
    MOD_HOT_RELOAD_PLAN_DELTA_PATCH_PANEL_SCHEMA_VERSION,
    MOD_HOT_RELOAD_PLAN_DELTA_PATCH_REPORT_DIGEST_DOMAIN, ModHotReloadExecutionStrategyView,
    ModHotReloadPlanCheckpointPolicyDeltaInput, ModHotReloadPlanDeltaAuditFindingInput,
    ModHotReloadPlanDeltaAuditFindingRow, ModHotReloadPlanDeltaAuditSeverityView,
    ModHotReloadPlanDeltaChangeRow, ModHotReloadPlanDeltaConflictInput,
    ModHotReloadPlanDeltaConflictKindView, ModHotReloadPlanDeltaConflictRow,
    ModHotReloadPlanDeltaDiffKindView, ModHotReloadPlanDeltaEntryDiffRow,
    ModHotReloadPlanDeltaEntryScopeView, ModHotReloadPlanDeltaEntrySortOrder,
    ModHotReloadPlanDeltaOpKindView, ModHotReloadPlanDeltaPaginationMeta,
    ModHotReloadPlanDeltaPatchAlert, ModHotReloadPlanDeltaPatchAlertKind,
    ModHotReloadPlanDeltaPatchFilter, ModHotReloadPlanDeltaPatchHealthStatus,
    ModHotReloadPlanDeltaPatchPanel, ModHotReloadPlanDeltaPatchPanelInput,
    ModHotReloadPlanDeltaPatchPanelSnapshot, ModHotReloadPlanDeltaPatchQuarantineInput,
    ModHotReloadPlanDeltaPatchQuarantineRow, ModHotReloadPlanDeltaPatchRecoveryInput,
    ModHotReloadPlanDeltaPatchRecoverySourceView, ModHotReloadPlanDeltaPatchSeverity,
    ModHotReloadPlanDeltaPatchSnapshotInput, ModHotReloadPlanDeltaPatchSnapshotRow,
    ModHotReloadPlanDeltaPatchSortOrder, ModHotReloadPlanDeltaPatchSummary,
    ModHotReloadPlanDeltaPatchValidationReport, ModHotReloadPlanDeltaPatchVersionDiff,
    ModHotReloadPlanDeltaPreflightVerdictView, ModHotReloadPlanDeltaRiskTransitionKind,
    ModHotReloadPlanDeltaRiskTransitionRow, ModHotReloadPlanDeltaRollbackDiagnostics,
    ModHotReloadPlanDeltaRollbackReadiness, ModHotReloadPlanDeltaSimulationOutcome,
    ModHotReloadPlanMountEdgeDeltaInput, ModHotReloadPlanProtectedDeltaInput,
    ModHotReloadPlanProtectedOpKindView, ModHotReloadPlanStageDeltaInput,
    ModHotReloadPlanStrategyDeltaInput, ModHotReloadStagePhaseView, ModHotReloadStepKindView,
    classify_mod_hot_reload_plan_delta_alert_severity,
    classify_mod_hot_reload_plan_delta_audit_severity,
    classify_mod_hot_reload_plan_delta_recovery_severity,
    classify_mod_hot_reload_plan_delta_rollback_severity,
    classify_mod_hot_reload_plan_delta_verdict_severity,
    diff_mod_hot_reload_plan_delta_patch_snapshots, inspect_mod_hot_reload_plan_patch_conflicts,
    simulate_mod_hot_reload_plan_delta_apply_and_rollback,
    upstream_mod_hot_reload_plan_delta_schema_version,
};
pub use mod_load_order_delta_patch_panel::{
    MOD_LOAD_ORDER_DELTA_PATCH_DIFF_DIGEST_DOMAIN, MOD_LOAD_ORDER_DELTA_PATCH_PANEL_BPS_SCALE,
    MOD_LOAD_ORDER_DELTA_PATCH_PANEL_DIGEST_DOMAIN,
    MOD_LOAD_ORDER_DELTA_PATCH_PANEL_SCHEMA_VERSION, ModLoadOrderApprovalStatusView,
    ModLoadOrderBaselineDiffRow, ModLoadOrderBaselineEntryInput, ModLoadOrderBaselineRow,
    ModLoadOrderConflictFindingInput, ModLoadOrderConflictFindingRow, ModLoadOrderConflictKindView,
    ModLoadOrderDeltaActionView, ModLoadOrderDeltaOpInput, ModLoadOrderDeltaOpRow,
    ModLoadOrderDeltaOpSortOrder, ModLoadOrderDeltaPatchAlert, ModLoadOrderDeltaPatchAlertKind,
    ModLoadOrderDeltaPatchDiffKindView, ModLoadOrderDeltaPatchFilter,
    ModLoadOrderDeltaPatchHealthStatus, ModLoadOrderDeltaPatchPanel,
    ModLoadOrderDeltaPatchPanelInput, ModLoadOrderDeltaPatchPanelSnapshot,
    ModLoadOrderDeltaPatchQuarantineInput, ModLoadOrderDeltaPatchQuarantineRow,
    ModLoadOrderDeltaPatchRecoveryInput, ModLoadOrderDeltaPatchRecoverySourceView,
    ModLoadOrderDeltaPatchSeverity, ModLoadOrderDeltaPatchSnapshotInput,
    ModLoadOrderDeltaPatchSnapshotRow, ModLoadOrderDeltaPatchSortOrder,
    ModLoadOrderDeltaPatchSummary, ModLoadOrderDeltaPatchVersionDiff, ModLoadOrderLockPolicyView,
    ModLoadOrderOpDiffRow, ModLoadOrderPreflightAuditInput, ModLoadOrderPriorityTierView,
    ModLoadOrderRiskLevelView, ModLoadOrderRiskTransitionKind, ModLoadOrderRiskTransitionRow,
    classify_load_order_alert_severity, classify_load_order_approval_severity,
    classify_load_order_recovery_severity, classify_load_order_risk_severity,
    diff_mod_load_order_delta_patch_snapshots,
};
pub use mod_lockfile_panel::{
    MOD_LOCKFILE_PANEL_DIGEST_DOMAIN, MOD_LOCKFILE_PANEL_SCHEMA_VERSION, ModLockfileDriftItem,
    ModLockfileDriftKind, ModLockfileFilter, ModLockfileIntegrityState, ModLockfileLaunchVerdict,
    ModLockfileModEntry, ModLockfilePanel, ModLockfilePanelInput, ModLockfilePanelSnapshot,
    ModLockfileSeverity, ModLockfileSortOrder, ModLockfileSummary, classify_drift_kind_severity,
    classify_lockfile_violation_severity,
};
pub use mod_manifest_lockfile_delta_patch_panel::{
    MOD_MANIFEST_LOCKFILE_DELTA_PATCH_DIFF_DIGEST_DOMAIN,
    MOD_MANIFEST_LOCKFILE_DELTA_PATCH_PANEL_BPS_SCALE,
    MOD_MANIFEST_LOCKFILE_DELTA_PATCH_PANEL_DIGEST_DOMAIN,
    MOD_MANIFEST_LOCKFILE_DELTA_PATCH_PANEL_SCHEMA_VERSION,
    MOD_MANIFEST_LOCKFILE_DELTA_PATCH_REPORT_DIGEST_DOMAIN, ModLockfileProtectedModDeltaInput,
    ModLockfileProtectedModDeltaRow, ModLockfileProtectedModDiffRow,
    ModLockfileProtectedModOpKindView, ModLockfileSignatureStatusView, ModLockfileSourceKindView,
    ModManifestLockLevelView, ModManifestLockfileAuditFindingInput,
    ModManifestLockfileAuditFindingRow, ModManifestLockfileDeltaApprovalStatusView,
    ModManifestLockfileDeltaAuditStatusView, ModManifestLockfileDeltaEntryRow,
    ModManifestLockfileDeltaEntrySortOrder, ModManifestLockfileDeltaOpKindView,
    ModManifestLockfileDeltaPatchAlert, ModManifestLockfileDeltaPatchAlertKind,
    ModManifestLockfileDeltaPatchDiffKindView, ModManifestLockfileDeltaPatchFilter,
    ModManifestLockfileDeltaPatchHealthStatus, ModManifestLockfileDeltaPatchPanel,
    ModManifestLockfileDeltaPatchPanelInput, ModManifestLockfileDeltaPatchPanelSnapshot,
    ModManifestLockfileDeltaPatchQuarantineInput, ModManifestLockfileDeltaPatchQuarantineRow,
    ModManifestLockfileDeltaPatchRecoveryInput, ModManifestLockfileDeltaPatchRecoverySourceView,
    ModManifestLockfileDeltaPatchSeverity, ModManifestLockfileDeltaPatchSnapshotInput,
    ModManifestLockfileDeltaPatchSnapshotRow, ModManifestLockfileDeltaPatchSortOrder,
    ModManifestLockfileDeltaPatchSummary, ModManifestLockfileDeltaPatchVersionDiff,
    ModManifestLockfileDeltaRiskTransitionKind, ModManifestLockfileDeltaRollbackReadiness,
    ModManifestLockfileDeltaSimulationOutcome, ModManifestLockfileDeltaValidationReport,
    ModManifestLockfileEntryDeltaInput, ModManifestLockfileEntryDiffRow,
    ModManifestLockfileEntryInput, ModManifestLockfilePreflightAuditInput,
    ModManifestLockfileRiskTransitionRow, classify_mod_manifest_lockfile_delta_alert_severity,
    classify_mod_manifest_lockfile_delta_approval_severity,
    classify_mod_manifest_lockfile_delta_audit_severity,
    classify_mod_manifest_lockfile_delta_recovery_severity,
    classify_mod_manifest_lockfile_delta_rollback_severity,
    diff_mod_manifest_lockfile_delta_patch_snapshots,
    simulate_mod_manifest_lockfile_delta_apply_and_rollback,
};
pub use mod_quarantine_delta_patch_panel::{
    MOD_QUARANTINE_DELTA_PATCH_DIFF_DIGEST_DOMAIN, MOD_QUARANTINE_DELTA_PATCH_PANEL_BPS_SCALE,
    MOD_QUARANTINE_DELTA_PATCH_PANEL_DIGEST_DOMAIN,
    MOD_QUARANTINE_DELTA_PATCH_PANEL_SCHEMA_VERSION,
    MOD_QUARANTINE_DELTA_PATCH_REPORT_DIGEST_DOMAIN, ModBlocklistDeltaEntryRow,
    ModBlocklistEnforcementView, ModBlocklistEntryDeltaInput, ModBlocklistEntryDiffRow,
    ModBlocklistEntryInput, ModBlocklistScopeView, ModQuarantineAuditFindingInput,
    ModQuarantineAuditFindingRow, ModQuarantineDeltaApprovalStatusView,
    ModQuarantineDeltaAuditStatusView, ModQuarantineDeltaEntryRow,
    ModQuarantineDeltaEntrySortOrder, ModQuarantineDeltaOpKindView, ModQuarantineDeltaPatchAlert,
    ModQuarantineDeltaPatchAlertKind, ModQuarantineDeltaPatchDiffKindView,
    ModQuarantineDeltaPatchFilter, ModQuarantineDeltaPatchHealthStatus,
    ModQuarantineDeltaPatchPanel, ModQuarantineDeltaPatchPanelInput,
    ModQuarantineDeltaPatchPanelSnapshot, ModQuarantineDeltaPatchQuarantineInput,
    ModQuarantineDeltaPatchQuarantineRow, ModQuarantineDeltaPatchRecoveryInput,
    ModQuarantineDeltaPatchRecoverySourceView, ModQuarantineDeltaPatchSeverity,
    ModQuarantineDeltaPatchSnapshotInput, ModQuarantineDeltaPatchSnapshotRow,
    ModQuarantineDeltaPatchSortOrder, ModQuarantineDeltaPatchSummary,
    ModQuarantineDeltaPatchVersionDiff, ModQuarantineDeltaRiskTransitionKind,
    ModQuarantineDeltaRollbackReadiness, ModQuarantineDeltaSimulationOutcome,
    ModQuarantineDeltaValidationReport, ModQuarantineEntryDeltaInput, ModQuarantineEntryDiffRow,
    ModQuarantineEntryInput, ModQuarantinePreflightAuditInput,
    ModQuarantineProtectedRuleDeltaInput, ModQuarantineProtectedRuleDeltaRow,
    ModQuarantineProtectedRuleOpKindView, ModQuarantineReasonKindView,
    ModQuarantineRiskTransitionRow, ModQuarantineSeverityView, ModQuarantineStatusView,
    classify_mod_quarantine_delta_alert_severity, classify_mod_quarantine_delta_approval_severity,
    classify_mod_quarantine_delta_audit_severity, classify_mod_quarantine_delta_recovery_severity,
    classify_mod_quarantine_delta_rollback_severity, diff_mod_quarantine_delta_patch_snapshots,
};
pub use mod_sandbox_attestation_panel::{
    MOD_SANDBOX_ATTESTATION_DIFF_DIGEST_DOMAIN, MOD_SANDBOX_ATTESTATION_PANEL_DIGEST_DOMAIN,
    MOD_SANDBOX_ATTESTATION_PANEL_SCHEMA_VERSION, ModSandboxAttestationDiagnosticCategory,
    ModSandboxAttestationDiagnosticEntry, ModSandboxAttestationEpochStatus,
    ModSandboxAttestationFilter, ModSandboxAttestationIntegrityView, ModSandboxAttestationPanel,
    ModSandboxAttestationPanelDiff, ModSandboxAttestationPanelInput,
    ModSandboxAttestationPanelSeverity, ModSandboxAttestationPanelSnapshot,
    ModSandboxAttestationPanelVerdict, ModSandboxAttestationRevocationHit,
    ModSandboxAttestationRevocationScope, ModSandboxAttestationRevocationView,
    ModSandboxAttestationSortOrder, ModSandboxAttestationSummary,
    ModSandboxAttestationUtilizationOverview, ModSandboxAttestationViolationEntry,
    classify_attestation_diagnostic_category, classify_attestation_diagnostic_severity,
    classify_attestation_violation_severity, diff_mod_sandbox_attestation_panels,
};
pub use mod_sandbox_quota_delta_patch_panel::{
    MOD_SANDBOX_QUOTA_DELTA_PATCH_DIFF_DIGEST_DOMAIN,
    MOD_SANDBOX_QUOTA_DELTA_PATCH_PANEL_BPS_SCALE,
    MOD_SANDBOX_QUOTA_DELTA_PATCH_PANEL_DIGEST_DOMAIN,
    MOD_SANDBOX_QUOTA_DELTA_PATCH_PANEL_SCHEMA_VERSION,
    MOD_SANDBOX_QUOTA_PANEL_HARD_MAX_ASSET_CACHE_BYTES,
    MOD_SANDBOX_QUOTA_PANEL_HARD_MAX_CPU_BUDGET_US, MOD_SANDBOX_QUOTA_PANEL_HARD_MAX_FILE_HANDLES,
    MOD_SANDBOX_QUOTA_PANEL_HARD_MAX_FRAME_SLICE_US, MOD_SANDBOX_QUOTA_PANEL_HARD_MAX_MEMORY_BYTES,
    MOD_SANDBOX_QUOTA_PANEL_HARD_MAX_RATE_OPS_PER_SEC, ModSandboxQuotaAuditFindingInput,
    ModSandboxQuotaAuditFindingRow, ModSandboxQuotaDeltaApprovalStatusView,
    ModSandboxQuotaDeltaAuditStatusView, ModSandboxQuotaDeltaEntryDiffRow,
    ModSandboxQuotaDeltaEntryRow, ModSandboxQuotaDeltaEntrySortOrder,
    ModSandboxQuotaDeltaOpKindView, ModSandboxQuotaDeltaPatchAlert,
    ModSandboxQuotaDeltaPatchAlertKind, ModSandboxQuotaDeltaPatchDiffKindView,
    ModSandboxQuotaDeltaPatchFilter, ModSandboxQuotaDeltaPatchHealthStatus,
    ModSandboxQuotaDeltaPatchPanel, ModSandboxQuotaDeltaPatchPanelInput,
    ModSandboxQuotaDeltaPatchPanelSnapshot, ModSandboxQuotaDeltaPatchQuarantineInput,
    ModSandboxQuotaDeltaPatchQuarantineRow, ModSandboxQuotaDeltaPatchRecoveryInput,
    ModSandboxQuotaDeltaPatchRecoveryRow, ModSandboxQuotaDeltaPatchRecoverySourceView,
    ModSandboxQuotaDeltaPatchSeverity, ModSandboxQuotaDeltaPatchSnapshotInput,
    ModSandboxQuotaDeltaPatchSnapshotRow, ModSandboxQuotaDeltaPatchSortOrder,
    ModSandboxQuotaDeltaPatchSummary, ModSandboxQuotaDeltaPatchVersionDiff,
    ModSandboxQuotaEntryDeltaInput, ModSandboxQuotaEntryInput, ModSandboxQuotaLimitsInput,
    ModSandboxQuotaLockPolicyView, ModSandboxQuotaPreflightAuditInput,
    ModSandboxQuotaProfileSummaryRow, ModSandboxQuotaRiskTransitionKind,
    ModSandboxQuotaRiskTransitionRow, ModSandboxQuotaTierView,
    classify_sandbox_quota_alert_severity, classify_sandbox_quota_approval_severity,
    classify_sandbox_quota_audit_severity, classify_sandbox_quota_recovery_severity,
    diff_mod_sandbox_quota_delta_patch_snapshots,
};
pub use mod_sandbox_quota_panel::{
    MOD_SANDBOX_QUOTA_PANEL_DIGEST_DOMAIN, MOD_SANDBOX_QUOTA_PANEL_SCHEMA_VERSION,
    ModSandboxDomainStatEntry, ModSandboxExtensionStatEntry, ModSandboxIntegrityAlertKind,
    ModSandboxMetricStatus, ModSandboxPolicyOverview, ModSandboxQuotaAlert, ModSandboxQuotaFilter,
    ModSandboxQuotaPanel, ModSandboxQuotaPanelInput, ModSandboxQuotaPanelSnapshot,
    ModSandboxQuotaSeverity, ModSandboxQuotaSortOrder, ModSandboxQuotaSummary,
    ModSandboxQuotaUtilizationView, ModSandboxQuotaVerdict, ModSandboxQuotaViolationEntry,
    ModSandboxViolationCategory, classify_violation_category, classify_violation_severity,
};
pub use mod_save_quarantine_panel::{
    MOD_SAVE_QUARANTINE_PANEL_DIGEST_DOMAIN, MOD_SAVE_QUARANTINE_PANEL_SCHEMA_VERSION,
    ModSaveOpenDecisionView, ModSavePolicyModePreview, ModSavePolicyModePreviewInput,
    ModSavePolicyModeView, ModSavePolicySwitchPreview, ModSavePolicySwitchSlotDelta,
    ModSaveQuarantineAlertEntry, ModSaveQuarantinePanelDiff, ModSaveQuarantinePanelFilter,
    ModSaveQuarantinePanelInput, ModSaveQuarantinePanelSnapshot, ModSaveQuarantinePanelSummary,
    ModSaveQuarantineReason, ModSaveRiskLevel, ModSaveSlotDecisionChange, ModSaveSlotEntry,
    ModSaveSlotHazardEntry, ModSaveSlotPolicyOutcome, ModSaveSlotRecordInput, ModSaveSlotSortOrder,
    classify_decision_risk_level, classify_reason_risk_level, diff_mod_save_quarantine_panels,
    simulate_slot_policy_outcome,
};
pub use mod_stack_panel::{
    AssetShadowChainEntry, MOD_STACK_PANEL_DIGEST_DOMAIN, MOD_STACK_PANEL_SCHEMA_VERSION,
    ModConflictSeverity, ModLayerEntry, ModPanelDiagnostic, ModStackPanelDiff, ModStackPanelFilter,
    ModStackPanelInput, ModStackPanelSummary, ModStackPanelView, ModStackSortOrder,
    PatchConflictEntry, PatchConflictSource, ShadowedLayerLink, classify_asset_conflict_severity,
    classify_patch_conflict_severity, diff_mod_stack_panels,
};
pub use narrative_checkpoint_panel::{
    NARRATIVE_CHECKPOINT_BPS_SCALE, NARRATIVE_CHECKPOINT_DIFF_DIGEST_DOMAIN,
    NARRATIVE_CHECKPOINT_PANEL_DIGEST_DOMAIN, NARRATIVE_CHECKPOINT_PANEL_SCHEMA_VERSION,
    NarrativeCheckpointAlert, NarrativeCheckpointAlertKind, NarrativeCheckpointAnchorDiffRow,
    NarrativeCheckpointAnchorInput, NarrativeCheckpointDiffKind, NarrativeCheckpointFilter,
    NarrativeCheckpointHealthStatus, NarrativeCheckpointLifecycleStatus,
    NarrativeCheckpointOrphanAuditInput, NarrativeCheckpointPanel, NarrativeCheckpointPanelInput,
    NarrativeCheckpointPanelSeverity, NarrativeCheckpointPanelSnapshot,
    NarrativeCheckpointQuarantineInput, NarrativeCheckpointQuarantineRow,
    NarrativeCheckpointRecordInput, NarrativeCheckpointRecoveryInput,
    NarrativeCheckpointRollbackPreflight, NarrativeCheckpointRollbackReadiness,
    NarrativeCheckpointRow, NarrativeCheckpointSortOrder, NarrativeCheckpointSummary,
    NarrativeCheckpointVersionDiff, NarrativeOrphanAnchorPolicyView,
    classify_narrative_checkpoint_alert_severity, classify_narrative_checkpoint_status_severity,
};
pub use narrative_dialogue_state_panel::{
    NARRATIVE_DIALOGUE_STATE_BPS_SCALE, NARRATIVE_DIALOGUE_STATE_DIFF_DIGEST_DOMAIN,
    NARRATIVE_DIALOGUE_STATE_PANEL_DIGEST_DOMAIN, NARRATIVE_DIALOGUE_STATE_PANEL_SCHEMA_VERSION,
    NarrativeDialogueAlert, NarrativeDialogueAlertKind, NarrativeDialogueDiffKind,
    NarrativeDialogueHealthStatus, NarrativeDialogueIntegrityStatus,
    NarrativeDialoguePanelSeverity, NarrativeDialogueQuarantineInput,
    NarrativeDialogueQuarantineRow, NarrativeDialogueRecoveryInput,
    NarrativeDialogueRecoverySourceView, NarrativeDialogueSortOrder, NarrativeDialogueStateFilter,
    NarrativeDialogueStatePanel, NarrativeDialogueStatePanelInput,
    NarrativeDialogueStatePanelSnapshot, NarrativeDialogueStateRecordInput,
    NarrativeDialogueStateRow, NarrativeDialogueStateSummary, NarrativeDialogueVarTypeView,
    NarrativeDialogueVarValueView, NarrativeDialogueVariableDiffRow, NarrativeDialogueVariableRow,
    NarrativeDialogueVariableSortOrder, NarrativeDialogueVersionDiff,
    classify_narrative_dialogue_alert_severity, classify_narrative_dialogue_integrity_severity,
};
pub use narrative_media_bundle_panel::{
    NARRATIVE_MEDIA_BUNDLE_PANEL_DIGEST_DOMAIN, NARRATIVE_MEDIA_BUNDLE_PANEL_SCHEMA_VERSION,
    NarrativeMediaAlert, NarrativeMediaAlertKind, NarrativeMediaBundleFilter,
    NarrativeMediaBundlePanel, NarrativeMediaBundlePanelInput, NarrativeMediaBundlePanelSnapshot,
    NarrativeMediaBundleSummary, NarrativeMediaHealthStatus, NarrativeMediaLocaleSummary,
    NarrativeMediaOverrideLayerEntry, NarrativeMediaPanelSeverity, NarrativeMediaSceneSummary,
    NarrativeMediaSortOrder, NarrativeMediaTrackResolutionStatus, NarrativeMediaTrackRow,
    classify_narrative_alert_severity, classify_narrative_audit_finding_severity,
};
pub use narrative_media_delta_patch_panel::{
    NARRATIVE_MEDIA_DELTA_PATCH_DIFF_DIGEST_DOMAIN, NARRATIVE_MEDIA_DELTA_PATCH_PANEL_BPS_SCALE,
    NARRATIVE_MEDIA_DELTA_PATCH_PANEL_DIGEST_DOMAIN,
    NARRATIVE_MEDIA_DELTA_PATCH_PANEL_SCHEMA_VERSION, NarrativeMediaAssetVariantDeltaInput,
    NarrativeMediaAuditFindingInput, NarrativeMediaAuditFindingRow,
    NarrativeMediaCategorySummaryRow, NarrativeMediaDeltaAssetVariantKindView,
    NarrativeMediaDeltaAuditStatusView, NarrativeMediaDeltaCategoryView,
    NarrativeMediaDeltaEntryDiffRow, NarrativeMediaDeltaEntryRow,
    NarrativeMediaDeltaEntrySortOrder, NarrativeMediaDeltaLayerTierView,
    NarrativeMediaDeltaOpKindView, NarrativeMediaDeltaPatchAlert,
    NarrativeMediaDeltaPatchAlertKind, NarrativeMediaDeltaPatchDiffKindView,
    NarrativeMediaDeltaPatchFilter, NarrativeMediaDeltaPatchHealthStatus,
    NarrativeMediaDeltaPatchPanel, NarrativeMediaDeltaPatchPanelInput,
    NarrativeMediaDeltaPatchPanelSnapshot, NarrativeMediaDeltaPatchQuarantineInput,
    NarrativeMediaDeltaPatchQuarantineRow, NarrativeMediaDeltaPatchRecoveryInput,
    NarrativeMediaDeltaPatchRecoverySourceView, NarrativeMediaDeltaPatchSeverity,
    NarrativeMediaDeltaPatchSnapshotInput, NarrativeMediaDeltaPatchSnapshotRow,
    NarrativeMediaDeltaPatchSortOrder, NarrativeMediaDeltaPatchSummary,
    NarrativeMediaDeltaPatchVersionDiff, NarrativeMediaDeltaRiskTransitionKind,
    NarrativeMediaDeltaRiskTransitionRow, NarrativeMediaLocaleCoverageDiffRow,
    NarrativeMediaLocaleCoverageInput, NarrativeMediaLocaleCoverageRow,
    NarrativeMediaPreflightAuditInput, NarrativeMediaSubtitleDeltaInput,
    NarrativeMediaVoiceoverDeltaInput, classify_narrative_media_audit_severity,
    classify_narrative_media_delta_alert_severity, classify_narrative_media_recovery_severity,
    diff_narrative_media_delta_patch_snapshots,
};
pub use narrative_quest_delta_patch_panel::{
    NARRATIVE_QUEST_DELTA_PATCH_DIFF_DIGEST_DOMAIN, NARRATIVE_QUEST_DELTA_PATCH_PANEL_BPS_SCALE,
    NARRATIVE_QUEST_DELTA_PATCH_PANEL_DIGEST_DOMAIN,
    NARRATIVE_QUEST_DELTA_PATCH_PANEL_SCHEMA_VERSION,
    NARRATIVE_QUEST_DELTA_PATCH_REPORT_DIGEST_DOMAIN,
    NARRATIVE_QUEST_DELTA_PATCH_SIMULATION_DIGEST_DOMAIN, NarrativeQuestAuditFindingInput,
    NarrativeQuestAuditFindingRow, NarrativeQuestDeltaAuditStatusView,
    NarrativeQuestDeltaEntryDiffRow, NarrativeQuestDeltaEntryInput, NarrativeQuestDeltaEntryRow,
    NarrativeQuestDeltaEntrySortOrder, NarrativeQuestDeltaOpKindView,
    NarrativeQuestDeltaPatchAlert, NarrativeQuestDeltaPatchAlertKind,
    NarrativeQuestDeltaPatchDiffKindView, NarrativeQuestDeltaPatchFilter,
    NarrativeQuestDeltaPatchHealthStatus, NarrativeQuestDeltaPatchPanel,
    NarrativeQuestDeltaPatchPanelInput, NarrativeQuestDeltaPatchPanelSnapshot,
    NarrativeQuestDeltaPatchSeverity, NarrativeQuestDeltaPatchSnapshotInput,
    NarrativeQuestDeltaPatchSnapshotRow, NarrativeQuestDeltaPatchSortOrder,
    NarrativeQuestDeltaPatchSummary, NarrativeQuestDeltaPatchVersionDiff,
    NarrativeQuestDeltaQuarantineInput, NarrativeQuestDeltaQuarantineRow,
    NarrativeQuestDeltaRecoveryInput, NarrativeQuestDeltaRecoveryRow,
    NarrativeQuestDeltaRecoverySourceView, NarrativeQuestDeltaRiskTransitionKind,
    NarrativeQuestDeltaRiskTransitionRow, NarrativeQuestDeltaRollbackReadiness,
    NarrativeQuestDeltaSimulationOutcome, NarrativeQuestDeltaValidationReport,
    NarrativeQuestPolicyViolationLevel, NarrativeQuestProtectedDeltaOpView,
    NarrativeQuestProtectedPolicyDeltaInput, NarrativeQuestProtectionPolicyView,
    NarrativeQuestStageDeltaInput, NarrativeQuestStageKindView,
    classify_narrative_quest_audit_severity, classify_narrative_quest_delta_alert_severity,
    classify_narrative_quest_policy_violation_level, classify_narrative_quest_recovery_severity,
    diff_narrative_quest_delta_patch_snapshots, simulate_apply_and_rollback,
};
pub use perf_budget_panel::{
    DEFAULT_FRAME_BUDGET_US, DEFAULT_PERF_WINDOW_CAPACITY, PERF_BUDGET_BPS_SCALE,
    PERF_BUDGET_DIFF_DIGEST_DOMAIN, PERF_BUDGET_PANEL_SCHEMA_VERSION,
    PERF_BUDGET_REPORT_DIGEST_DOMAIN, PerfAlertSeverity, PerfBudgetAlert, PerfBudgetAlertKind,
    PerfBudgetConfig, PerfBudgetPanel, PerfBudgetReport, PerfBudgetThreshold, PerfDiffMetric,
    PerfFrameSample, PerfPercentilesUs, PerfRegressionPolicy, PerfRegressionReport,
    PerfRegressionStatus, PerfSubsystem, PerfSubsystemDiff, PerfSubsystemReport,
    PerfTotalFrameDiff, bps_to_whole_percent, compute_budget_share_bps, diff_perf_baselines,
};
pub use pie::{PieExitReport, PieParticipant, PieSession, PieState, PieStepOutcome};
pub use protocol::{
    ComponentTypeMask, EntityFilterQuery, EntityQuery, FilteredEntityRecord, FilteredWorldSnapshot,
    FrameBudgetSummary, HeadlessCommand, HeadlessInspector, HeadlessResponse,
    R4InspectionViewState, R4RenderDiagnosticsSummary, R5_STENCIL_BIT_ALL_USED,
    R5_STENCIL_BIT_RECEIVE_DECALS, R5_STENCIL_BIT_SHADING_MODEL_TAG,
    R5_STENCIL_BIT_STYLIZED_OUTLINE_EXCLUDE, R5FeatureStateSnapshot, R5RenderDiagnosticsSummary,
    R5StencilBitEntry, R5StencilBitTableSnapshot, R5ViewportRoutingDiagnostics,
    SerializedLayeredWorldHash, SnapshotCursor, SnapshotFormat, SpatialAabb, StepExecutionReport,
    SubsystemHashes, WorldSummary, compute_app_ecs_hash, compute_app_layered_world_hash,
    compute_app_world_hash,
};
pub use registry::{
    ComponentSnapshot, EntityName, EntityPersistentId, EntitySnapshot, FieldSnapshot,
    InspectorComponentRegistry, SnapshotFieldKind, find_entity_by_bits,
};
pub use scene_hierarchy_diff::{
    ActiveStateFilter, ComponentChangeKind, ComponentChangeRecord, ComponentFilterMode,
    EntityAddedDiff, EntityComponentDiffRecord, EntityMetadataDiff, EntityRemovedDiff,
    EntityReparentDiff, HierarchyDetachmentReason, HierarchyFlatRow, HierarchySubtreeStats,
    PropertyChangeKind, PropertyFieldDiff, SCENE_DIFF_DIGEST_DOMAIN, SCENE_HIERARCHY_DIGEST_DOMAIN,
    SceneEntityQuery, SceneEntityRecord, SceneEntitySortKey, SceneHierarchyAnomaly,
    SceneHierarchyIndex, SceneHierarchyNode, SceneHierarchyViewModel, SceneSnapshotDiffReport,
    SceneSortDirection, SceneSortSpec, TagFilterMode, VisibilityStateFilter,
    canonical_field_value_eq, diff_scene_snapshots, diff_scene_snapshots_with_ticks,
    diff_world_summary_scenes,
};
pub use timeline::{
    DEFAULT_TIMELINE_CAPACITY, FrameTimelineRing, FrameTimelineSnapshot, TimelineMarker,
    TimelinePanel, TimelinePlaybackState,
};
pub use timeline_codec::{
    CompressedTimeline, CompressedTimelineFrame, DEFAULT_KEYFRAME_INTERVAL, DiagnosticExportBudget,
    DiagnosticExportBundle, DiagnosticExportFormat, DiagnosticExportFrame,
    DiagnosticExportMetadata, DiagnosticExportOutput, EntityDelta, KeyframeIndexEntry,
    TIMELINE_BINARY_MAGIC, TIMELINE_CODEC_SCHEMA_VERSION, TimelineCodecConfig,
    TimelineCompressionStats, TimelineEncoder, TimelineFrameDelta, export_timeline_diagnostic,
};
pub use unbound_3d_render::PassCaptureTarget;
pub use unbound_3d_render::contract::strategy::ViewportRole;
pub use unbound_3d_render::render_graph::{PassChannelRemap, PassInspectionTarget};
pub use unbound_engine_core::{HashLayer, LayerHashDiff, LayeredWorldHash};
#[allow(deprecated)]
pub use undo::{FieldEditCommand, MergeKey, SceneUndoManager, SceneUndoStack};
pub use value_bridge::{
    ENUM_VARIANT_KEY, MAX_EXACT_F64_INT, MAX_EXACT_F64_UINT, ValueConversionError,
    f64_to_f32_finite, f64_to_i32_exact, f64_to_i64_exact, f64_to_u32_exact, f64_to_u64_exact,
    f64_to_usize_exact, field_value_to_serialized, serialized_to_field_value,
    validate_quat_components,
};
pub use watchpoint_debugger::{
    CanonicalScalar, DEFAULT_WATCHPOINT_AUDIT_CAPACITY, MAX_WATCHPOINT_AUDIT_CAPACITY,
    MAX_WATCHPOINT_PATH_LEN, MAX_WATCHPOINT_PATH_SEGMENTS, NonFiniteFloatKind, ParsedFieldPath,
    WATCHPOINT_DEBUGGER_REPORT_DIGEST_DOMAIN, WATCHPOINT_DEBUGGER_SCHEMA_VERSION,
    WATCHPOINT_DEBUGGER_STATE_HASH_DOMAIN, WATCHPOINT_ID_DERIVATION_DOMAIN, WatchpointAnomaly,
    WatchpointAnomalyKind, WatchpointAuditEntry, WatchpointAuditFilter, WatchpointAuditReport,
    WatchpointCondition, WatchpointDebugger, WatchpointError, WatchpointHitReason, WatchpointId,
    WatchpointPauseState, WatchpointRecord, WatchpointSpec, WatchpointSummary,
    WatchpointTickOutcome, WatchpointValue,
};

#[cfg(feature = "debug-overlay")]
pub use overlay::{
    DEBUG_OVERLAY_TOGGLE_COMMAND_ID, DEFAULT_DEBUG_OVERLAY_HOTKEY, DEFAULT_TIMING_WINDOW,
    DebugOverlayState, DebugOverlaySummary, DebugVizToggles, FrameTimingStats, PERF_METRIC_CULLING,
    PERF_METRIC_DRAW_CALLS, PERF_METRIC_FIXED_UPDATE, PERF_METRIC_GROUP_3D,
    PERF_METRIC_R4_INSPECTION, PERF_METRIC_R4_PIPELINE, PERF_METRIC_R5_FOG_MODE,
    PERF_METRIC_R5_PIPELINE, PERF_METRIC_R5_VIEWPORT_ROLE, PERF_METRIC_RENDER_PASSES,
    PERF_METRIC_TRIANGLES, PERF_METRIC_VRAM,
};
#[cfg(feature = "debug-overlay")]
pub use unbound_3d_ui::{
    CaptureSnapshotBadge, DEBUG_INSPECTOR_DEFAULT_WIDTH, DebugBufferOption, DebugInspectorAction,
    DebugInspectorPart, DebugLayerToggle, ShaderReloadBadgeState, Viewport3DDebugInspectorLabels,
    Viewport3DDebugInspectorPanel, remap_display_label,
};

#[cfg(feature = "editor")]
pub use config_table::{ConfigTableError, ConfigTableSession};

#[cfg(feature = "editor")]
pub use controller::{
    EditorController, EditorHealth, EditorPieExitSummary, EntityBounds, PlayStepGateOutcome,
    ViewportEntityObservation, ViewportObservationSnapshot,
};

#[cfg(feature = "editor")]
pub use anim_graph_panel::{
    ActiveStateHighlight, AnimGraphPanel, AnimGraphTickSnapshot, GraphEditCommand, GraphEditError,
    GraphEditSession, GraphMergeKey,
};

#[cfg(feature = "editor")]
pub use editor::{
    DOCK_CONTENT_ANIM_GRAPH, DOCK_CONTENT_ASSET_BROWSER, DOCK_CONTENT_DIAGNOSTICS,
    DOCK_CONTENT_EVENT_BLUEPRINT, DOCK_CONTENT_HIERARCHY, DOCK_CONTENT_INSPECTOR,
    DOCK_CONTENT_TIMELINE, DOCK_CONTENT_VIEWPORT, EditorDockLayout, EditorShell,
    EditorShortcutRouter, EditorViewportShell, EntityEditorFlags, HIERARCHY_ACTION_LOCK,
    HIERARCHY_ACTION_VISIBILITY, InspectorPropertyPanel, PropertyRowBinding, SceneHierarchyPanel,
};

#[cfg(feature = "editor")]
pub use event_bp_panel::{
    EventBlueprintEditSession, EventBlueprintPanel, EventBpEditCommand, EventBpEditError,
    EventBpMergeKey, EventBpRuleTraceRecord, EventBpTickHighlight,
};

#[cfg(feature = "editor")]
pub use scene_edit::{
    SceneEditCommand, SceneEditError, SceneEditSession, SceneEntityMap, SceneMergeKey,
    SceneReloadOutcome, SceneSyncMode, SceneSyncOutcome, compute_prefab_override_diff,
};

#[cfg(feature = "editor")]
pub use value_bridge::{
    field_snapshot_to_property_desc, field_value_to_persist, field_value_to_ui,
    persist_to_field_value, snapshot_kind_to_field_kind, ui_property_to_field_value_with_variants,
    ui_property_to_snapshot_field_value, ui_to_field_value,
};

#[must_use]
pub const fn debug_overlay_enabled() -> bool {
    cfg!(feature = "debug-overlay")
}

#[must_use]
pub const fn editor_enabled() -> bool {
    cfg!(feature = "editor")
}

#[cfg(test)]
mod tests {
    use std::hint::black_box;

    use super::{debug_overlay_enabled, editor_enabled};

    #[test]
    fn editor_feature_implies_debug_overlay() {
        if black_box(editor_enabled()) {
            assert!(black_box(debug_overlay_enabled()));
        }
        let clock = unbound_engine_core::FixedTimestepClock::default();
        assert!(clock.fixed_dt() > 0.0);
    }
}

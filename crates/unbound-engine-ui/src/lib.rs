pub mod accessibility_tree;
pub mod anchor_layout;
pub mod arbiter;
pub mod compass_bearing_marker_projector;
pub mod damage_number_cluster;
pub mod dialogue;
pub mod floating_text;
pub mod focus_navigation;
pub mod hud;
pub mod hud_offscreen_waypoint_projector;
pub mod hud_status_buff_bar_sorter;
pub mod i18n;
pub mod i18n_export;
pub mod i18n_font_fallback_delta_patch_view;
pub mod i18n_font_fallback_view;
pub mod i18n_glossary_term_view;
pub mod i18n_import;
pub mod i18n_locale_catalog_delta_patch_view;
pub mod i18n_locale_switch_view;
pub mod i18n_plural_bidi;
pub mod i18n_plural_rule_delta_patch_view;
pub mod i18n_qa;
pub mod i18n_reflow_audit;
pub mod i18n_variant_history_view;
pub mod input;
pub mod inventory_grid_tetris_packer;
pub mod localization;
pub mod minimap;
pub mod minimap_ping_router;
pub mod mod_capability_policy_view;
pub mod mod_dependency_lock_view;
pub mod mod_hot_reload_plan_delta_patch_view;
pub mod mod_i18n_overlay_delta_patch_view;
pub mod mod_load_order_delta_patch_view;
pub mod mod_manager_view;
pub mod mod_profile_editor_view;
pub mod mod_quarantine_delta_patch_view;
pub mod mod_quarantine_view;
pub mod mod_sandbox_attestation_delta_patch_view;
pub mod mod_sandbox_attestation_view;
pub mod mod_sandbox_quota_delta_patch_view;
pub mod mod_sandbox_review_view;
pub mod narrative_checkpoint_review_view;
pub mod narrative_hud_view;
pub mod narrative_lint;
pub mod narrative_media_delta_patch_view;
pub mod narrative_media_subtitle_view;
pub mod narrative_quest_delta_patch_view;
pub mod nav_bridge;
pub mod notification_feed_coalescer;
pub mod projection;
pub mod prompt_glyph;
pub mod quest;
pub mod radial_cooldown_sweep_tracker;
pub mod radial_wheel_controller;
pub mod radial_wheel_menu_sector_selector;
pub mod rich_text_bidi;
pub mod runtime;
pub mod segmented_health_shield_bar_animator;
pub mod stack;
pub mod subtitle_cue_scheduler;
pub mod time_machine;
pub mod toast;
pub mod tooltip_anchor_placer;
pub mod ui_modal_focus_trap_stack_guard;
pub mod ui_notification_toast_rate_limiter;
pub mod virtual_list;

pub use accessibility_tree::{
    A11Y_ANNOUNCEMENT_HASH_DOMAIN, A11Y_PREFERENCES_HASH_DOMAIN, A11Y_RUNTIME_HASH_DOMAIN,
    A11Y_TREE_HASH_DOMAIN, A11yBounds, A11yDiffEntry, A11yDiffKind, A11yLivePoliteness, A11yNode,
    A11yNodeId, A11yRole, A11yStateFlags, A11yTree, A11yTreeDiff, A11yTreeError, A11yTreeSnapshot,
    A11yValue, AccessibilityPreferences, AccessibilityRuntime, AnnouncementAuditRecord,
    AnnouncementDecision, AnnouncementEntry, AnnouncementQueue, AnnouncementQueueConfig,
    AnnouncementRequest, ColorBlindFilterPreset, DEFAULT_ANNOUNCEMENT_AUDIT_CAPACITY,
    DEFAULT_ANNOUNCEMENT_DEDUP_WINDOW_TICKS, DEFAULT_ANNOUNCEMENT_QUEUE_CAPACITY,
    DEFAULT_LONG_PRESS_CONFIRM_MS, DEFAULT_MIN_HIT_TARGET_PX, DEFAULT_TEXT_SCALE_MAX,
    DEFAULT_TEXT_SCALE_MIN, HitTargetAuditIssue, HitTargetValidation, MAX_HIT_TARGET_THRESHOLD_PX,
    MAX_LONG_PRESS_CONFIRM_MS, MIN_HIT_TARGET_THRESHOLD_PX, MIN_LONG_PRESS_CONFIRM_MS,
};
pub use anchor_layout::{
    DEFAULT_FLOATING_MIN_SPACING, DEFAULT_MAX_AVOIDANCE_STEPS, FloatingAnchorItem,
    FloatingAnchorLayoutConfig, FloatingPlacement, FloatingRect, ResolvedFloatingAnchor,
    TooltipAnchorLayout, TooltipAnchorRequest, floating_anchor_layout_hash,
    resolve_floating_anchors_batch, resolve_floating_anchors_batch_with_scratch,
    resolve_tooltip_anchor,
};
pub use arbiter::{
    FrameInputSignals, HudRootContainer, InputRouteTarget, SwallowKey, UiInputArbiter,
    UiInputArbiterSnapshot, ViewportPassthroughScope,
};
pub use compass_bearing_marker_projector::{
    COMPASS_BEARING_MARKER_PROJECTOR_PIE_PARTICIPANT_NAME,
    COMPASS_BEARING_MARKER_PROJECTOR_STATE_HASH_DOMAIN, COMPASS_FULL_CIRCLE_MDEG,
    COMPASS_HALF_CIRCLE_MDEG, COMPASS_QUARTER_CIRCLE_MDEG, CompassBearingMarkerProjector,
    CompassConfig, CompassEdgePin, CompassError, CompassMarkerId, CompassMarkerInput,
    DEFAULT_COMPASS_BAR_WIDTH_PX, DEFAULT_COMPASS_FOV_MDEG, DEFAULT_COMPASS_MAX_RENDERED_SLOTS,
    DEFAULT_COMPASS_MAX_VISIBLE_RANGE_MM, DEFAULT_COMPASS_MIN_CLUSTER_GAP_PX, ProjectedCompassSlot,
    atan2_mdeg, normalize_heading_mdeg, signed_relative_bearing_mdeg,
};
pub use damage_number_cluster::{
    ActiveDamageCluster, DAMAGE_NUMBER_CLUSTER_PIE_PARTICIPANT_NAME,
    DAMAGE_NUMBER_CLUSTER_STATE_HASH_DOMAIN, DEFAULT_DAMAGE_CLUSTER_SIZE,
    DEFAULT_DAMAGE_LIFETIME_TICKS, DEFAULT_DAMAGE_MAX_AVOIDANCE_ITERS,
    DEFAULT_DAMAGE_MERGE_RADIUS_PX, DEFAULT_DAMAGE_MERGE_WINDOW_TICKS,
    DEFAULT_DAMAGE_MIN_SPACING_PX, DEFAULT_DAMAGE_VIEWPORT_SIZE,
    DEFAULT_MAX_ACTIVE_DAMAGE_CLUSTERS, DamageClusterConfig, DamageClusterError, DamageClusterId,
    DamageClusterSubmitOutcome, DamageClusterTickReport, DamageEventInput, DamageKind,
    DamageNumberClusterer, DamageTargetId,
};
pub use dialogue::{
    ActiveDialogueCursor, ChoiceLockPolicy, ChoiceOptionDef, DIALOGUE_SNAPSHOT_MAGIC,
    DIALOGUE_SNAPSHOT_VERSION, DIALOGUE_TIME_MACHINE_PARTICIPANT_NAME, DialogueEndReason,
    DialogueGraphDef, DialogueInputEvent, DialogueNodeDef, DialogueRuntime, DialogueStepOutcome,
    DialogueView, MAX_AUTO_ADVANCE_STEPS, NARRATIVE_SNAPSHOT_MAGIC, NARRATIVE_SNAPSHOT_VERSION,
    NARRATIVE_TIME_MACHINE_PARTICIPANT_NAME, NarrativeRuntime, ResolvedChoiceOption,
};
pub use floating_text::{
    DEFAULT_FLOATING_TEXT_CAPACITY, DEFAULT_FLOATING_TEXT_LIFETIME_SECS,
    FloatingTextBackpressurePolicy, FloatingTextFlushReport, FloatingTextInstance,
    FloatingTextKind, FloatingTextQueue, FloatingTextQueueConfig, FloatingTextQueueTelemetry,
    FloatingTextSpawnRequest,
};
pub use focus_navigation::{
    FocusAuditEvent, FocusBoundaryBehavior, FocusBounds, FocusChangeReason, FocusDirection,
    FocusFallbackPolicy, FocusNavigationGrid, FocusNavigationResult, FocusNeighbors, FocusNode,
    FocusNodeId, FocusScopeConfig, FocusScopeId, ModalFocusFrame, SpatialRoutingConfig,
};
pub use hud::{
    CooldownSlotEntry, FLOATING_HUD_LABEL_CAPACITY, FloatingHudItem, FloatingHudPool,
    FloatingHudPoolSnapshot, FloatingHudSpawnDesc, FloatingTextEntry, HudAnimClockKind,
    HudBarEntry, HudDirtyState, HudFastPath, HudFastPathSnapshot, HudSpring, HudTimeDelta,
    RenderTransform2D,
};
pub use hud_offscreen_waypoint_projector::{
    DEFAULT_OFFSCREEN_CLUSTER_SPACING_PX, DEFAULT_OFFSCREEN_MAX_VISIBLE_INDICATORS,
    DEFAULT_OFFSCREEN_SAFE_MARGIN_PX, DEFAULT_OFFSCREEN_VIEWPORT_HEIGHT_PX,
    DEFAULT_OFFSCREEN_VIEWPORT_WIDTH_PX, HUD_OFFSCREEN_WAYPOINT_PROJECTOR_PIE_PARTICIPANT_NAME,
    HUD_OFFSCREEN_WAYPOINT_PROJECTOR_STATE_HASH_DOMAIN, HudOffscreenWaypointProjector,
    OFFSCREEN_DIRECTION_BPS_SCALE, OffscreenProjectorConfig, ProjectedWaypointIndicator,
    ScreenEdge, WaypointId, WaypointScreenSample,
};
pub use hud_status_buff_bar_sorter::{
    DEFAULT_BLINK_HALF_PERIOD_TICKS, DEFAULT_EXPIRING_BLINK_THRESHOLD_TICKS,
    DEFAULT_MAX_VISIBLE_BUFF_SLOTS, HUD_STATUS_BUFF_BAR_SORTER_PIE_PARTICIPANT_NAME,
    HUD_STATUS_BUFF_BAR_SORTER_STATE_HASH_DOMAIN, HudStatusBuffBarConfig, HudStatusBuffBarSorter,
    StatusBuffBarError, StatusBuffBarLayout, StatusBuffCategory, StatusBuffCategoryCounts,
    StatusBuffEntry, StatusBuffId, VisibleStatusBuffSlot,
};
pub use i18n::{
    LocalePreference, default_preferences_path, load_default_locale_preference,
    load_locale_preference_from_path, save_default_locale_preference,
    save_locale_preference_to_path,
};
pub use i18n_export::{
    I18N_AUDIT_JSON_SCHEMA_VERSION, I18N_FALLBACK_ONLY_CODE, I18nAuditReport, I18nDiffStatus,
    I18nFallbackOnlyEntry, I18nLocaleCoverage, I18nMissingKeyEntry, I18nOrphanKeyEntry,
    I18nPlaceholderMismatchEntry, I18nRawKeyLeakEntry, audit_i18n, audit_i18n_with_required_keys,
    export_i18n_audit_json, export_i18n_audit_json_into, export_i18n_diff_csv,
    export_i18n_diff_csv_into, export_i18n_template_csv, export_i18n_template_csv_into,
    format_i18n_audit_json, format_i18n_audit_json_into,
};
pub use i18n_font_fallback_delta_patch_view::{
    I18N_FONT_FALLBACK_DELTA_PATCH_BATCH_DIGEST_DOMAIN,
    I18N_FONT_FALLBACK_DELTA_PATCH_BATCH_TOKEN_DOMAIN, I18N_FONT_FALLBACK_DELTA_PATCH_BPS_SCALE,
    I18N_FONT_FALLBACK_DELTA_PATCH_DEFAULT_PAGE_SIZE,
    I18N_FONT_FALLBACK_DELTA_PATCH_DEFAULT_WARN_COVERAGE_BPS,
    I18N_FONT_FALLBACK_DELTA_PATCH_DIFF_DIGEST_DOMAIN,
    I18N_FONT_FALLBACK_DELTA_PATCH_ITEM_DIGEST_DOMAIN,
    I18N_FONT_FALLBACK_DELTA_PATCH_MAX_ANNOTATIONS, I18N_FONT_FALLBACK_DELTA_PATCH_MAX_CHAIN_LEN,
    I18N_FONT_FALLBACK_DELTA_PATCH_MAX_PAGE_SIZE,
    I18N_FONT_FALLBACK_DELTA_PATCH_MAX_SIZE_ADJUST_BPS,
    I18N_FONT_FALLBACK_DELTA_PATCH_MAX_WEIGHT_CLASS,
    I18N_FONT_FALLBACK_DELTA_PATCH_MIN_SIZE_ADJUST_BPS,
    I18N_FONT_FALLBACK_DELTA_PATCH_MIN_WEIGHT_CLASS,
    I18N_FONT_FALLBACK_DELTA_PATCH_STATE_DIGEST_DOMAIN,
    I18N_FONT_FALLBACK_DELTA_PATCH_TOKEN_DOMAIN, I18N_FONT_FALLBACK_DELTA_PATCH_VIEW_DIGEST_DOMAIN,
    I18N_FONT_FALLBACK_DELTA_PATCH_VIEW_SCHEMA_VERSION, I18nFontFallbackDeltaAction,
    I18nFontFallbackDeltaAnnotationView, I18nFontFallbackDeltaBatchInput,
    I18nFontFallbackDeltaBatchReviewStateView, I18nFontFallbackDeltaBatchView,
    I18nFontFallbackDeltaCodecError, I18nFontFallbackDeltaCoverageSummary,
    I18nFontFallbackDeltaDiffLineView, I18nFontFallbackDeltaDisposition,
    I18nFontFallbackDeltaEntryInput, I18nFontFallbackDeltaError, I18nFontFallbackDeltaFilter,
    I18nFontFallbackDeltaFontSpec, I18nFontFallbackDeltaIntent, I18nFontFallbackDeltaItemView,
    I18nFontFallbackDeltaOpKind, I18nFontFallbackDeltaPagination,
    I18nFontFallbackDeltaPatchSummary, I18nFontFallbackDeltaPatchView,
    I18nFontFallbackDeltaPatchViewModel, I18nFontFallbackDeltaReviewPhase,
    I18nFontFallbackDeltaReviewStateView, I18nFontFallbackDeltaReviewVerdict,
    I18nFontFallbackDeltaRiskFlagView, I18nFontFallbackDeltaRiskKind,
    I18nFontFallbackDeltaRiskSeverity, I18nFontFallbackDeltaRole,
    I18nFontFallbackDeltaRollbackPreviewView, I18nFontFallbackDeltaScript,
    I18nFontFallbackDeltaScriptCoverageView, I18nFontFallbackDeltaSortOrder,
    I18nFontFallbackDeltaTargetKind, compute_i18n_font_fallback_delta_batch_confirmation_token,
    compute_i18n_font_fallback_delta_confirmation_token,
    format_i18n_font_fallback_delta_patch_summary,
    format_i18n_font_fallback_delta_patch_summary_into,
    format_i18n_font_fallback_delta_patch_view_json,
    format_i18n_font_fallback_delta_patch_view_json_into,
    format_i18n_font_fallback_delta_patch_view_ron,
    format_i18n_font_fallback_delta_patch_view_ron_into,
    parse_i18n_font_fallback_delta_patch_view_json_strict,
    parse_i18n_font_fallback_delta_patch_view_ron_strict,
};
pub use i18n_font_fallback_view::{
    FontChainValidationStatus, FontFallbackDispositionTarget, FontFallbackHealthStatus,
    FontFallbackHopView, FontFallbackReviewPhase, FontFallbackReviewStateView,
    FontFallbackRiskLevel, FontScriptCoverageInput, FontScriptCoverageView, FontScriptKind,
    I18N_FONT_FALLBACK_DEFAULT_WARN_COVERAGE_BPS, I18N_FONT_FALLBACK_DIFF_DIGEST_DOMAIN,
    I18N_FONT_FALLBACK_FULL_COVERAGE_BPS, I18N_FONT_FALLBACK_ITEM_DIGEST_DOMAIN,
    I18N_FONT_FALLBACK_STATE_DIGEST_DOMAIN, I18N_FONT_FALLBACK_TOKEN_DOMAIN,
    I18N_FONT_FALLBACK_VIEW_DIGEST_DOMAIN, I18N_FONT_FALLBACK_VIEW_SCHEMA_VERSION,
    I18nFontFallbackAction, I18nFontFallbackActionOutcome, I18nFontFallbackChainInput,
    I18nFontFallbackCodecError, I18nFontFallbackDiffView, I18nFontFallbackError,
    I18nFontFallbackFilter, I18nFontFallbackIntent, I18nFontFallbackItemView,
    I18nFontFallbackSortOrder, I18nFontFallbackSummary, I18nFontFallbackView,
    I18nFontFallbackViewModel, MissingGlyphDiagnosticView, MissingGlyphSeverity,
    compute_font_fallback_confirmation_token, compute_script_coverage_bps,
    format_i18n_font_fallback_summary, format_i18n_font_fallback_summary_into,
    format_i18n_font_fallback_view_json, format_i18n_font_fallback_view_json_into,
    format_i18n_font_fallback_view_ron, format_i18n_font_fallback_view_ron_into,
    parse_i18n_font_fallback_view_json_strict, parse_i18n_font_fallback_view_ron_strict,
};
pub use i18n_glossary_term_view::{
    GlossaryDispositionTarget, GlossaryReviewPhase, GlossaryReviewStateView, GlossaryReviewVerdict,
    GlossaryTermEntryInput, GlossaryTermLockPolicy, GlossaryTermReviewStatus,
    GlossaryViolationKind, GlossaryViolationSeverity, GlossaryViolationView,
    I18N_GLOSSARY_TERM_DIFF_DIGEST_DOMAIN, I18N_GLOSSARY_TERM_ITEM_DIGEST_DOMAIN,
    I18N_GLOSSARY_TERM_STATE_DIGEST_DOMAIN, I18N_GLOSSARY_TERM_TOKEN_DOMAIN,
    I18N_GLOSSARY_TERM_VIEW_DIGEST_DOMAIN, I18N_GLOSSARY_TERM_VIEW_SCHEMA_VERSION,
    I18nGlossaryTableDiffView, I18nGlossaryTermAction, I18nGlossaryTermActionOutcome,
    I18nGlossaryTermCodecError, I18nGlossaryTermDiffView, I18nGlossaryTermError,
    I18nGlossaryTermFilter, I18nGlossaryTermIntent, I18nGlossaryTermItemView,
    I18nGlossaryTermSortOrder, I18nGlossaryTermSummary, I18nGlossaryTermView,
    I18nGlossaryTermViewModel, compute_glossary_approval_token, diff_i18n_glossary_term_views,
    extract_glossary_placeholders, format_i18n_glossary_term_summary,
    format_i18n_glossary_term_summary_into, format_i18n_glossary_term_view_json,
    format_i18n_glossary_term_view_json_into, format_i18n_glossary_term_view_ron,
    format_i18n_glossary_term_view_ron_into, parse_i18n_glossary_term_view_json_strict,
    parse_i18n_glossary_term_view_ron_strict,
};
pub use i18n_import::{
    DEFAULT_MAX_CSV_FIELD_BYTES, I18N_IMPORT_REPORT_SCHEMA_VERSION, I18nCsvFormat,
    I18nCsvParseError, I18nImportAction, I18nImportDiagnostic, I18nImportDiagnosticKind,
    I18nImportEntryOutcome, I18nImportError, I18nImportOptions, I18nImportPolicy, I18nImportReport,
    I18nImportScratch, format_i18n_import_report_json, format_i18n_import_report_json_into,
    hot_reload_i18n_csv_batch, hot_reload_i18n_csv_batch_with_scratch, import_i18n_csv,
    import_i18n_csv_with_scratch, parse_rfc4180_csv_into, preview_i18n_csv_import,
    preview_i18n_csv_import_with_scratch,
};
pub use i18n_locale_catalog_delta_patch_view::{
    I18N_LOCALE_CATALOG_DELTA_BATCH_DIGEST_DOMAIN, I18N_LOCALE_CATALOG_DELTA_BATCH_TOKEN_DOMAIN,
    I18N_LOCALE_CATALOG_DELTA_DEFAULT_PAGE_SIZE, I18N_LOCALE_CATALOG_DELTA_DIFF_DIGEST_DOMAIN,
    I18N_LOCALE_CATALOG_DELTA_ITEM_DIGEST_DOMAIN, I18N_LOCALE_CATALOG_DELTA_MAX_PAGE_SIZE,
    I18N_LOCALE_CATALOG_DELTA_STATE_DIGEST_DOMAIN, I18N_LOCALE_CATALOG_DELTA_TOKEN_DOMAIN,
    I18N_LOCALE_CATALOG_DELTA_VIEW_DIGEST_DOMAIN, I18N_LOCALE_CATALOG_DELTA_VIEW_SCHEMA_VERSION,
    I18nLocaleCatalogDeltaAnnotationInput, I18nLocaleCatalogDeltaAnnotationView,
    I18nLocaleCatalogDeltaBatchDecisionStateView, I18nLocaleCatalogDeltaBatchInput,
    I18nLocaleCatalogDeltaBatchSummaryView, I18nLocaleCatalogDeltaDecisionStateView,
    I18nLocaleCatalogDeltaDecisionTarget, I18nLocaleCatalogDeltaDiffSummaryView,
    I18nLocaleCatalogDeltaEntryInput, I18nLocaleCatalogDeltaFilter, I18nLocaleCatalogDeltaOpKind,
    I18nLocaleCatalogDeltaPagination, I18nLocaleCatalogDeltaPatchAction,
    I18nLocaleCatalogDeltaPatchActionOutcome, I18nLocaleCatalogDeltaPatchCodecError,
    I18nLocaleCatalogDeltaPatchError, I18nLocaleCatalogDeltaPatchIntent,
    I18nLocaleCatalogDeltaPatchItemView, I18nLocaleCatalogDeltaPatchSummary,
    I18nLocaleCatalogDeltaPatchView, I18nLocaleCatalogDeltaPatchViewModel,
    I18nLocaleCatalogDeltaReviewPhase, I18nLocaleCatalogDeltaReviewStatus,
    I18nLocaleCatalogDeltaReviewVerdict, I18nLocaleCatalogDeltaRiskFlagView,
    I18nLocaleCatalogDeltaRiskInput, I18nLocaleCatalogDeltaRiskKind,
    I18nLocaleCatalogDeltaRiskSeverity, I18nLocaleCatalogDeltaSortOrder, I18nLocaleContractStatus,
    I18nLocaleMessageProtectionPolicy, I18nLocaleMessageStatus, I18nLocalePlaceholderDiffView,
    I18nLocalePlaceholderType, I18nLocalePluralCategory, I18nLocalePluralDiffView,
    compute_i18n_locale_catalog_delta_batch_token,
    compute_i18n_locale_catalog_delta_decision_token,
    format_i18n_locale_catalog_delta_patch_summary,
    format_i18n_locale_catalog_delta_patch_summary_into,
    format_i18n_locale_catalog_delta_patch_view_json,
    format_i18n_locale_catalog_delta_patch_view_json_into,
    format_i18n_locale_catalog_delta_patch_view_ron,
    format_i18n_locale_catalog_delta_patch_view_ron_into,
    parse_i18n_locale_catalog_delta_patch_view_json_strict,
    parse_i18n_locale_catalog_delta_patch_view_ron_strict,
};
pub use i18n_locale_switch_view::{
    DEFAULT_COVERAGE_WARNING_THRESHOLD_PERMILLE, DEFAULT_LOCALE_FALLBACK_TAG,
    DEFAULT_MISSING_KEY_MARKER, I18N_LOCALE_SWITCH_DIFF_DIGEST_DOMAIN,
    I18N_LOCALE_SWITCH_SNAPSHOT_DIGEST_DOMAIN, I18N_LOCALE_SWITCH_STATE_DIGEST_DOMAIN,
    I18N_LOCALE_SWITCH_VIEW_SCHEMA_VERSION, LocaleCoverageSummary, LocaleDebugSettings,
    LocaleDirectionFilter, LocaleFallbackHop, LocaleFallbackHopStatus, LocaleHotReloadScope,
    LocalePackAvailability, LocalePackDescriptor, LocalePackFilter, LocalePackViewItem,
    LocaleSwitchChangeEntry, LocaleSwitchChangeKind, LocaleSwitchCommitOutcome,
    LocaleSwitchDraftDiff, LocaleSwitchEditError, LocaleSwitchEditOp, LocaleSwitchViewSnapshot,
    LocaleSwitchViewState, MAX_PSEUDO_EXPANSION_PERCENT, PseudoTranslationMode,
    ResolvedFallbackChain, extract_region_code, format_locale_switch_diff_json,
    format_locale_switch_diff_json_into, format_locale_switch_snapshot_json,
    format_locale_switch_snapshot_json_into, normalize_locale_tag_canonical,
};
pub use i18n_plural_bidi::{
    BIDI_FSI, BIDI_LRI, BIDI_PDI, BIDI_RLI, BidiIsolateMode, HorizontalSpan,
    I18N_PLURAL_BIDI_DIGEST_DOMAIN, I18N_PLURAL_BIDI_REPORT_SCHEMA_VERSION, PluralBidiAuditEntry,
    PluralBidiAuditReport, PluralCategory, PluralDiagnostic, PluralFallbackReason,
    PluralMessageSet, PluralRenderOutcome, PluralRuleFamily, ResolvedTextDirection, TextDirection,
    audit_plural_bidi, classify_cldr_plural_int, detect_first_strong_direction,
    export_plural_bidi_audit_json, export_plural_bidi_audit_json_into,
    format_plural_bidi_audit_json, format_plural_bidi_audit_json_into, is_rtl_locale_tag,
    isolate_bidi_segment, isolate_bidi_segment_into, mirror_span_horizontal,
    mirror_span_horizontal_f32, normalize_language_subtag, plural_rule_family_for_tag,
    render_template_with_bidi_isolates, render_template_with_bidi_isolates_into,
    required_plural_categories, resolve_text_direction,
};
pub use i18n_plural_rule_delta_patch_view::{
    I18N_PLURAL_RULE_APPROVAL_TOKEN_MAX_LEN, I18N_PLURAL_RULE_APPROVAL_TOKEN_MIN_LEN,
    I18N_PLURAL_RULE_DELTA_PATCH_BPS_SCALE, I18N_PLURAL_RULE_DELTA_PATCH_DEFAULT_PAGE_SIZE,
    I18N_PLURAL_RULE_DELTA_PATCH_DIGEST_HEX_LEN, I18N_PLURAL_RULE_DELTA_PATCH_VIEW_SCHEMA_VERSION,
    I18nLocalePluralRuleState, I18nPlaceholderContractState, I18nPlaceholderSlotState,
    I18nPluralBranchState, I18nPluralCategory, I18nPluralPlaceholderType,
    I18nPluralRuleBatchRollbackRehearsal, I18nPluralRuleBatchSummaryView,
    I18nPluralRuleDeltaAnnotation, I18nPluralRuleDeltaAnnotationInput,
    I18nPluralRuleDeltaApprovalPolicy, I18nPluralRuleDeltaFilter, I18nPluralRuleDeltaItemInput,
    I18nPluralRuleDeltaItemKind, I18nPluralRuleDeltaItemView, I18nPluralRuleDeltaOpKind,
    I18nPluralRuleDeltaPagination, I18nPluralRuleDeltaPatchAction,
    I18nPluralRuleDeltaPatchBatchInput, I18nPluralRuleDeltaPatchCodecError,
    I18nPluralRuleDeltaPatchDispatchResult, I18nPluralRuleDeltaPatchError,
    I18nPluralRuleDeltaPatchIntent, I18nPluralRuleDeltaPatchView,
    I18nPluralRuleDeltaPatchViewModel, I18nPluralRuleDeltaSortOrder, I18nPluralRuleDiffLine,
    I18nPluralRuleDiffLineKind, I18nPluralRuleGroupSummary, I18nPluralRulePendingConfirmation,
    I18nPluralRulePolicyViolationLevel, I18nPluralRuleReviewDecision, I18nPluralRuleReviewStatus,
    I18nPluralRuleReviewVerdict, I18nPluralRuleRiskFlag, I18nPluralRuleRiskKind,
    I18nPluralRuleRollbackPreview, I18nPluralRuleRollbackRehearsalStep, I18nPluralRuleStatusBadge,
    I18nPluralRuleViewVersionDiff, compare_i18n_plural_rule_delta_patch_views,
    compute_i18n_plural_rule_delta_audit_hash_hex,
    compute_i18n_plural_rule_delta_content_blake3_hex,
    compute_i18n_plural_rule_delta_payload_blake3_hex,
    compute_i18n_plural_rule_delta_view_digest_blake3, format_i18n_plural_rule_delta_patch_summary,
    format_i18n_plural_rule_delta_patch_summary_into,
    format_i18n_plural_rule_delta_patch_view_json,
    format_i18n_plural_rule_delta_patch_view_json_into,
    format_i18n_plural_rule_delta_patch_view_ron,
    format_i18n_plural_rule_delta_patch_view_ron_into, is_valid_i18n_plural_rule_approval_token,
    is_valid_i18n_plural_rule_digest_hex, parse_i18n_plural_rule_delta_patch_view_json_strict,
    parse_i18n_plural_rule_delta_patch_view_ron_strict,
    rehearse_i18n_plural_rule_delta_patch_rollback,
};
pub use i18n_qa::{
    DEFAULT_MAX_EXPANSION_RATIO_PERMILLE, DEFAULT_MIN_BASE_CHARS_FOR_EXPANSION,
    DEFAULT_PSEUDO_EXPANSION_PERCENT, DEFAULT_PSEUDO_PAD_PATTERN, DEFAULT_PSEUDO_PREFIX,
    DEFAULT_PSEUDO_SUFFIX, I18N_QA_REPORT_SCHEMA_VERSION, I18nQaConfig, I18nQaIssue,
    I18nQaIssueKind, I18nQaReport, I18nQaSeverity, PseudoLocaleConfig, audit_i18n_qa,
    audit_i18n_qa_with_config, build_pseudo_locale_bundle, build_pseudo_locale_bundle_from_def,
    export_i18n_qa_report_json, export_i18n_qa_report_json_into,
    export_i18n_qa_report_json_with_config, export_i18n_qa_report_json_with_config_into,
    format_i18n_qa_report_json, format_i18n_qa_report_json_into, pseudolocalize_entry,
    pseudolocalize_text, pseudolocalize_text_into,
};
pub use i18n_reflow_audit::{
    DEFAULT_NARROW_CHAR_UNITS, DEFAULT_PSEUDO_LOCALE_TAG, DEFAULT_REFLOW_CONTAINER_WIDTH,
    DEFAULT_REFLOW_WARN_UTILIZATION_PERMILLE, DEFAULT_RTL_CHAR_UNITS, DEFAULT_WIDE_CHAR_UNITS,
    I18N_REFLOW_AUDIT_DIGEST_DOMAIN, I18N_REFLOW_AUDIT_SCHEMA_VERSION, ReflowAuditConfig,
    ReflowAuditIssue, ReflowAuditIssueKind, ReflowAuditReport, ReflowAuditSeverity,
    ReflowAuditTextEntry, ReflowSlotEvaluation, RtlAnchorObservation, TextReflowMetrics,
    UiSlotKind, UiTextSlotBudget, audit_ui_i18n_reflow, export_reflow_audit_json,
    export_reflow_audit_json_into, format_reflow_audit_json, format_reflow_audit_json_into,
    measure_text_reflow, mirror_floating_placement,
};
pub use i18n_variant_history_view::{
    I18N_VARIANT_HISTORY_DIFF_DIGEST_DOMAIN, I18N_VARIANT_HISTORY_SNAPSHOT_DIGEST_DOMAIN,
    I18N_VARIANT_HISTORY_STATE_DIGEST_DOMAIN, I18N_VARIANT_HISTORY_VIEW_DIGEST_DOMAIN,
    I18N_VARIANT_HISTORY_VIEW_SCHEMA_VERSION, I18nVariantHistoryAction,
    I18nVariantHistoryActionOutcome, I18nVariantHistoryCodecError, I18nVariantHistoryError,
    I18nVariantHistoryFilter, I18nVariantHistoryIntent, I18nVariantHistorySummary,
    I18nVariantHistoryView, I18nVariantHistoryViewModel, I18nVariantSnapshotInput,
    I18nVariantSnapshotView, I18nVariantVersionDiffView, VariantAssetDiffEntryView,
    VariantAssetEntryInput, VariantAssetEntryView, VariantAssetKind, VariantDiffChangeKind,
    VariantHistoryOverallVerdict, VariantHistorySortOrder, VariantIntegrityStatus,
    VariantQuarantineRecordInput, VariantQuarantineRecordView, VariantRollbackRisk,
    VariantSnapshotDisposition, format_i18n_variant_history_view_json,
    format_i18n_variant_history_view_json_into, format_i18n_variant_history_view_ron,
    format_i18n_variant_history_view_ron_into, parse_i18n_variant_history_view_json_strict,
    parse_i18n_variant_history_view_ron_strict,
};
pub use input::InputMapper;
pub use inventory_grid_tetris_packer::{
    GridItemId, GridItemSpec, GridPlacement, INVENTORY_GRID_TETRIS_PACKER_PIE_PARTICIPANT_NAME,
    INVENTORY_GRID_TETRIS_PACKER_STATE_HASH_DOMAIN, InventoryGridError, InventoryGridTetrisPacker,
    MAX_INVENTORY_GRID_CELLS,
};
pub use localization::{
    FormatIntoOutcome, LOCALE_BUNDLE_SCHEMA_VERSION, LocArg, LocEntry, LocaleBundleDef,
    LocalizationAuditReport, LocalizationAuditSeverity, LocalizationDiagnostic,
    LocalizationDiagnosticKind, LocalizationError, LocalizationStatus, LocalizationTable,
    LocalizedResolution, PlaceholderKind, PluralForms, TableMissingKeyPolicy, is_raw_key_leak,
    parse_template_placeholders, resolve_strict_locale_tag,
};
pub use minimap::{
    DEFAULT_MINIMAP_WORLD_RADIUS, MAX_MINIMAP_ZOOM, MIN_MINIMAP_ZOOM, MinimapClampPolicy,
    MinimapConfig, MinimapMarkerInput, MinimapObserver, MinimapProjector, MinimapRotationMode,
    MinimapShape, MinimapViewport, ProjectedMinimapMarker, minimap_projection_hash,
    minimap_projection_hash_hex,
};
pub use minimap_ping_router::{
    ActivePing, DEFAULT_MAX_ACTIVE_PINGS, DEFAULT_PING_COOLDOWN_TICKS, DEFAULT_PING_LIFETIME_TICKS,
    DEFAULT_PING_MERGE_RADIUS, EdgeIndicator, MINIMAP_PING_INDICATORS_HASH_DOMAIN,
    MINIMAP_PING_ROUTER_PIE_PARTICIPANT_NAME, MINIMAP_PING_ROUTER_STATE_HASH_DOMAIN,
    MinimapPingRouter, PingId, PingKind, PingOwnerId, PingRequest, PingRouteOutcome,
    PingRouterConfig, PingRouterError, PingViewportRect, edge_indicators_hash,
    edge_indicators_hash_hex, project_ping_to_viewport,
};
pub use mod_capability_policy_view::{
    MOD_CAPABILITY_DEFAULT_MAX_SCRIPT_CALL_DEPTH,
    MOD_CAPABILITY_DEFAULT_MAX_SCRIPT_FRAME_BUDGET_US,
    MOD_CAPABILITY_DEFAULT_MAX_SCRIPT_HEAP_BYTES, MOD_CAPABILITY_DEFAULT_MAX_SCRIPT_OPS_PER_TICK,
    MOD_CAPABILITY_POLICY_DIFF_DIGEST_DOMAIN, MOD_CAPABILITY_POLICY_ITEM_DIGEST_DOMAIN,
    MOD_CAPABILITY_POLICY_STATE_DIGEST_DOMAIN, MOD_CAPABILITY_POLICY_TOKEN_DOMAIN,
    MOD_CAPABILITY_POLICY_VIEW_DIGEST_DOMAIN, MOD_CAPABILITY_POLICY_VIEW_SCHEMA_VERSION,
    ModCapabilityDispositionTarget, ModCapabilityHostKind, ModCapabilityHotReloadPolicy,
    ModCapabilityIsolationLevel, ModCapabilityPolicyAction, ModCapabilityPolicyActionOutcome,
    ModCapabilityPolicyCodecError, ModCapabilityPolicyDiffView, ModCapabilityPolicyEntryInput,
    ModCapabilityPolicyError, ModCapabilityPolicyFilter, ModCapabilityPolicyIntent,
    ModCapabilityPolicyItemView, ModCapabilityPolicySetDiffView, ModCapabilityPolicySortOrder,
    ModCapabilityPolicySummary, ModCapabilityPolicyView, ModCapabilityPolicyViewModel,
    ModCapabilityReviewPhase, ModCapabilityReviewStateView, ModCapabilityReviewStatus,
    ModCapabilityReviewVerdict, ModCapabilityScriptBudgetView, ModCapabilityViolationKind,
    ModCapabilityViolationSeverity, ModCapabilityViolationView,
    compute_capability_policy_approval_token, diff_mod_capability_policy_views,
    format_mod_capability_policy_summary, format_mod_capability_policy_summary_into,
    format_mod_capability_policy_view_json, format_mod_capability_policy_view_json_into,
    format_mod_capability_policy_view_ron, format_mod_capability_policy_view_ron_into,
    parse_mod_capability_policy_view_json_strict, parse_mod_capability_policy_view_ron_strict,
};
pub use mod_dependency_lock_view::{
    MOD_DEPENDENCY_LOCK_DIFF_DIGEST_DOMAIN, MOD_DEPENDENCY_LOCK_ITEM_DIGEST_DOMAIN,
    MOD_DEPENDENCY_LOCK_STATE_DIGEST_DOMAIN, MOD_DEPENDENCY_LOCK_TOKEN_DOMAIN,
    MOD_DEPENDENCY_LOCK_VIEW_DIGEST_DOMAIN, MOD_DEPENDENCY_LOCK_VIEW_SCHEMA_VERSION,
    ModDependencyLockAction, ModDependencyLockActionOutcome, ModDependencyLockChangeInput,
    ModDependencyLockCodecError, ModDependencyLockDiffView, ModDependencyLockError,
    ModDependencyLockFilter, ModDependencyLockIntent, ModDependencyLockItemView,
    ModDependencyLockSortOrder, ModDependencyLockSummary, ModDependencyLockView,
    ModDependencyLockViewModel, ModLockChangeKind, ModLockConflictKind, ModLockConflictSeverity,
    ModLockConflictView, ModLockDispositionTarget, ModLockReviewPhase, ModLockReviewStateView,
    ModLockReviewStatus, ModLockRiskLevel, ModLockVerdict,
    compute_mod_dependency_lock_confirmation_token, format_mod_dependency_lock_summary,
    format_mod_dependency_lock_summary_into, format_mod_dependency_lock_view_json,
    format_mod_dependency_lock_view_json_into, format_mod_dependency_lock_view_ron,
    format_mod_dependency_lock_view_ron_into, parse_mod_dependency_lock_view_json_strict,
    parse_mod_dependency_lock_view_ron_strict, parse_semver_triple,
};
pub use mod_hot_reload_plan_delta_patch_view::{
    MOD_HOT_RELOAD_PLAN_APPROVAL_TOKEN_MAX_LEN, MOD_HOT_RELOAD_PLAN_APPROVAL_TOKEN_MIN_LEN,
    MOD_HOT_RELOAD_PLAN_DELTA_PATCH_BPS_SCALE, MOD_HOT_RELOAD_PLAN_DELTA_PATCH_DEFAULT_PAGE_SIZE,
    MOD_HOT_RELOAD_PLAN_DELTA_PATCH_DIGEST_HEX_LEN,
    MOD_HOT_RELOAD_PLAN_DELTA_PATCH_VIEW_SCHEMA_VERSION, ModHotReloadPlanBatchRollbackRehearsal,
    ModHotReloadPlanBatchSummaryView, ModHotReloadPlanCheckpointPolicyState,
    ModHotReloadPlanDeltaAnnotation, ModHotReloadPlanDeltaAnnotationInput,
    ModHotReloadPlanDeltaApprovalPolicy, ModHotReloadPlanDeltaFilter,
    ModHotReloadPlanDeltaItemInput, ModHotReloadPlanDeltaItemKind, ModHotReloadPlanDeltaItemView,
    ModHotReloadPlanDeltaOpKind, ModHotReloadPlanDeltaPagination, ModHotReloadPlanDeltaPatchAction,
    ModHotReloadPlanDeltaPatchBatchInput, ModHotReloadPlanDeltaPatchCodecError,
    ModHotReloadPlanDeltaPatchDispatchResult, ModHotReloadPlanDeltaPatchError,
    ModHotReloadPlanDeltaPatchIntent, ModHotReloadPlanDeltaPatchView,
    ModHotReloadPlanDeltaPatchViewModel, ModHotReloadPlanDeltaSortOrder,
    ModHotReloadPlanDeltaStrategy, ModHotReloadPlanDiffLine, ModHotReloadPlanDiffLineKind,
    ModHotReloadPlanGroupSummary, ModHotReloadPlanMountEdgeState,
    ModHotReloadPlanPendingConfirmation, ModHotReloadPlanPolicyViolationLevel,
    ModHotReloadPlanReviewDecision, ModHotReloadPlanReviewStatus, ModHotReloadPlanReviewVerdict,
    ModHotReloadPlanRiskFlag, ModHotReloadPlanRiskKind, ModHotReloadPlanRollbackPreview,
    ModHotReloadPlanRollbackRehearsalStep, ModHotReloadPlanStagePhase, ModHotReloadPlanStageState,
    ModHotReloadPlanStatusBadge, ModHotReloadPlanStepKind, ModHotReloadPlanStepState,
    ModHotReloadPlanViewVersionDiff, compare_mod_hot_reload_plan_delta_patch_views,
    compute_mod_hot_reload_plan_delta_audit_hash_hex,
    compute_mod_hot_reload_plan_delta_content_blake3_hex,
    compute_mod_hot_reload_plan_delta_payload_blake3_hex,
    compute_mod_hot_reload_plan_delta_view_digest_blake3,
    format_mod_hot_reload_plan_delta_patch_summary,
    format_mod_hot_reload_plan_delta_patch_summary_into,
    format_mod_hot_reload_plan_delta_patch_view_json,
    format_mod_hot_reload_plan_delta_patch_view_json_into,
    format_mod_hot_reload_plan_delta_patch_view_ron,
    format_mod_hot_reload_plan_delta_patch_view_ron_into,
    is_valid_mod_hot_reload_plan_approval_token, is_valid_mod_hot_reload_plan_digest_hex,
    parse_mod_hot_reload_plan_delta_patch_view_json_strict,
    parse_mod_hot_reload_plan_delta_patch_view_ron_strict,
    rehearse_mod_hot_reload_plan_delta_patch_rollback,
};
pub use mod_i18n_overlay_delta_patch_view::{
    MOD_I18N_OVERLAY_DELTA_BATCH_DIGEST_DOMAIN, MOD_I18N_OVERLAY_DELTA_BATCH_TOKEN_DOMAIN,
    MOD_I18N_OVERLAY_DELTA_DEFAULT_PAGE_SIZE, MOD_I18N_OVERLAY_DELTA_DIFF_DIGEST_DOMAIN,
    MOD_I18N_OVERLAY_DELTA_ITEM_DIGEST_DOMAIN, MOD_I18N_OVERLAY_DELTA_MAX_PAGE_SIZE,
    MOD_I18N_OVERLAY_DELTA_MAX_PLACEHOLDERS, MOD_I18N_OVERLAY_DELTA_MAX_TEXT_LEN,
    MOD_I18N_OVERLAY_DELTA_STATE_DIGEST_DOMAIN, MOD_I18N_OVERLAY_DELTA_TOKEN_DOMAIN,
    MOD_I18N_OVERLAY_DELTA_VIEW_DIGEST_DOMAIN, MOD_I18N_OVERLAY_DELTA_VIEW_SCHEMA_VERSION,
    ModI18nOverlayDeltaAnnotationInput, ModI18nOverlayDeltaAnnotationView,
    ModI18nOverlayDeltaBatchDecisionStateView, ModI18nOverlayDeltaBatchInput,
    ModI18nOverlayDeltaBatchSummaryView, ModI18nOverlayDeltaDecisionStateView,
    ModI18nOverlayDeltaDecisionTarget, ModI18nOverlayDeltaDiffSummaryView,
    ModI18nOverlayDeltaEntryInput, ModI18nOverlayDeltaFilter, ModI18nOverlayDeltaKind,
    ModI18nOverlayDeltaOpKind, ModI18nOverlayDeltaPagination, ModI18nOverlayDeltaPatchAction,
    ModI18nOverlayDeltaPatchActionOutcome, ModI18nOverlayDeltaPatchCodecError,
    ModI18nOverlayDeltaPatchError, ModI18nOverlayDeltaPatchIntent,
    ModI18nOverlayDeltaPatchItemView, ModI18nOverlayDeltaPatchSummary,
    ModI18nOverlayDeltaPatchView, ModI18nOverlayDeltaPatchViewModel,
    ModI18nOverlayDeltaReviewPhase, ModI18nOverlayDeltaReviewStatus,
    ModI18nOverlayDeltaReviewVerdict, ModI18nOverlayDeltaRiskFlagView,
    ModI18nOverlayDeltaRiskInput, ModI18nOverlayDeltaRiskKind, ModI18nOverlayDeltaRiskSeverity,
    ModI18nOverlayDeltaSortOrder, ModI18nOverlayDiffLineKind, ModI18nOverlayDiffLineView,
    ModI18nOverlayLockPolicy, ModI18nOverlayPlaceholderContractStatus,
    ModI18nOverlayPlaceholderDiffStatus, ModI18nOverlayPlaceholderDiffView,
    ModI18nOverlayPolicyTargetKind, ModI18nOverlayRollbackPreviewView,
    compute_mod_i18n_overlay_delta_batch_token, compute_mod_i18n_overlay_delta_decision_token,
    extract_mod_i18n_overlay_placeholders, format_mod_i18n_overlay_delta_patch_summary,
    format_mod_i18n_overlay_delta_patch_summary_into,
    format_mod_i18n_overlay_delta_patch_view_json,
    format_mod_i18n_overlay_delta_patch_view_json_into,
    format_mod_i18n_overlay_delta_patch_view_ron,
    format_mod_i18n_overlay_delta_patch_view_ron_into,
    parse_mod_i18n_overlay_delta_patch_view_json_strict,
    parse_mod_i18n_overlay_delta_patch_view_ron_strict,
};
pub use mod_load_order_delta_patch_view::{
    MOD_LOAD_ORDER_DELTA_BATCH_DIGEST_DOMAIN, MOD_LOAD_ORDER_DELTA_BATCH_TOKEN_DOMAIN,
    MOD_LOAD_ORDER_DELTA_DEFAULT_PAGE_SIZE, MOD_LOAD_ORDER_DELTA_DIFF_DIGEST_DOMAIN,
    MOD_LOAD_ORDER_DELTA_ITEM_DIGEST_DOMAIN, MOD_LOAD_ORDER_DELTA_MAX_PAGE_SIZE,
    MOD_LOAD_ORDER_DELTA_STATE_DIGEST_DOMAIN, MOD_LOAD_ORDER_DELTA_TOKEN_DOMAIN,
    MOD_LOAD_ORDER_DELTA_VIEW_DIGEST_DOMAIN, MOD_LOAD_ORDER_DELTA_VIEW_SCHEMA_VERSION,
    ModLoadOrderDeltaAnnotationInput, ModLoadOrderDeltaAnnotationView,
    ModLoadOrderDeltaBatchDecisionStateView, ModLoadOrderDeltaBatchInput,
    ModLoadOrderDeltaBatchSummaryView, ModLoadOrderDeltaDecisionStateView,
    ModLoadOrderDeltaDecisionTarget, ModLoadOrderDeltaDiffSummaryView, ModLoadOrderDeltaEntryInput,
    ModLoadOrderDeltaFilter, ModLoadOrderDeltaOpKind, ModLoadOrderDeltaPagination,
    ModLoadOrderDeltaPatchAction, ModLoadOrderDeltaPatchActionOutcome,
    ModLoadOrderDeltaPatchCodecError, ModLoadOrderDeltaPatchError, ModLoadOrderDeltaPatchIntent,
    ModLoadOrderDeltaPatchItemView, ModLoadOrderDeltaPatchSummary, ModLoadOrderDeltaPatchView,
    ModLoadOrderDeltaPatchViewModel, ModLoadOrderDeltaReviewPhase, ModLoadOrderDeltaReviewStatus,
    ModLoadOrderDeltaReviewVerdict, ModLoadOrderDeltaRiskFlagView, ModLoadOrderDeltaRiskInput,
    ModLoadOrderDeltaRiskKind, ModLoadOrderDeltaRiskSeverity, ModLoadOrderDeltaSortOrder,
    ModLoadOrderOverridePolicy, ModLoadOrderPinPolicy, compute_mod_load_order_delta_batch_token,
    compute_mod_load_order_delta_decision_token, format_mod_load_order_delta_patch_summary,
    format_mod_load_order_delta_patch_summary_into, format_mod_load_order_delta_patch_view_json,
    format_mod_load_order_delta_patch_view_json_into, format_mod_load_order_delta_patch_view_ron,
    format_mod_load_order_delta_patch_view_ron_into,
    parse_mod_load_order_delta_patch_view_json_strict,
    parse_mod_load_order_delta_patch_view_ron_strict,
};
pub use mod_manager_view::{
    MOD_MANAGER_DIFF_DIGEST_DOMAIN, MOD_MANAGER_SNAPSHOT_DIGEST_DOMAIN,
    MOD_MANAGER_STATE_DIGEST_DOMAIN, MOD_MANAGER_VIEW_SCHEMA_VERSION, ModChangeEntry,
    ModChangeKind, ModCommitOutcome, ModConflictBadge, ModConflictKind, ModConflictLevelFilter,
    ModConflictMarker, ModConflictSeverity, ModConflictSummary, ModDraftDiff, ModEditError,
    ModEditOp, ModEntryDescriptor, ModListFilter, ModManagerViewSnapshot, ModManagerViewState,
    ModReloadPolicy, ModStatusFilter, ModViewItem, format_mod_draft_diff_json,
    format_mod_draft_diff_json_into, format_mod_manager_snapshot_json,
    format_mod_manager_snapshot_json_into,
};
pub use mod_profile_editor_view::{
    LockfileDiffItemView, LockfileDiffKind, LockfileHealth,
    MOD_PROFILE_EDITOR_PROFILE_DIGEST_DOMAIN, MOD_PROFILE_EDITOR_STATE_DIGEST_DOMAIN,
    MOD_PROFILE_EDITOR_VIEW_DIGEST_DOMAIN, MOD_PROFILE_EDITOR_VIEW_SCHEMA_VERSION,
    ModLockfileEntryInput, ModProfileDiffSeverity, ModProfileEditorAction,
    ModProfileEditorActionOutcome, ModProfileEditorCodecError, ModProfileEditorError,
    ModProfileEditorFilter, ModProfileEditorIntent, ModProfileEditorView,
    ModProfileEditorViewModel, ModProfileEntryBadge, ModProfileEntryBadgeKind, ModProfileEntryView,
    ModProfileInput, ModProfileModInput, ModProfileSummaryView,
    format_mod_profile_editor_view_json, format_mod_profile_editor_view_json_into,
    format_mod_profile_editor_view_ron, format_mod_profile_editor_view_ron_into,
    parse_mod_profile_editor_view_json_strict, parse_mod_profile_editor_view_ron_strict,
};
pub use mod_quarantine_delta_patch_view::{
    MOD_QUARANTINE_DELTA_PATCH_BATCH_DIGEST_DOMAIN, MOD_QUARANTINE_DELTA_PATCH_BATCH_TOKEN_DOMAIN,
    MOD_QUARANTINE_DELTA_PATCH_BPS_SCALE, MOD_QUARANTINE_DELTA_PATCH_CONTENT_DIGEST_DOMAIN,
    MOD_QUARANTINE_DELTA_PATCH_DEFAULT_PAGE_SIZE, MOD_QUARANTINE_DELTA_PATCH_DIFF_DIGEST_DOMAIN,
    MOD_QUARANTINE_DELTA_PATCH_DIGEST_HEX_LEN, MOD_QUARANTINE_DELTA_PATCH_ITEM_DIGEST_DOMAIN,
    MOD_QUARANTINE_DELTA_PATCH_MAX_ANNOTATIONS, MOD_QUARANTINE_DELTA_PATCH_MAX_PAGE_SIZE,
    MOD_QUARANTINE_DELTA_PATCH_PAYLOAD_DIGEST_DOMAIN,
    MOD_QUARANTINE_DELTA_PATCH_STATE_DIGEST_DOMAIN, MOD_QUARANTINE_DELTA_PATCH_TOKEN_DOMAIN,
    MOD_QUARANTINE_DELTA_PATCH_VIEW_DIGEST_DOMAIN, MOD_QUARANTINE_DELTA_PATCH_VIEW_SCHEMA_VERSION,
    ModBlocklistEnforcement, ModBlocklistRuleState, ModBlocklistScope,
    ModQuarantineDeltaAnnotationInput, ModQuarantineDeltaAnnotationView,
    ModQuarantineDeltaApprovalPolicy, ModQuarantineDeltaBatchSummaryView,
    ModQuarantineDeltaDecisionStateView, ModQuarantineDeltaFilter, ModQuarantineDeltaItemInput,
    ModQuarantineDeltaItemKind, ModQuarantineDeltaItemView, ModQuarantineDeltaOpKind,
    ModQuarantineDeltaPagination, ModQuarantineDeltaPatchAction,
    ModQuarantineDeltaPatchActionOutcome, ModQuarantineDeltaPatchBatchInput,
    ModQuarantineDeltaPatchCodecError, ModQuarantineDeltaPatchError, ModQuarantineDeltaPatchIntent,
    ModQuarantineDeltaPatchView, ModQuarantineDeltaPatchViewModel, ModQuarantineDeltaSortOrder,
    ModQuarantineDiffLineKind, ModQuarantineDiffLineView, ModQuarantineEntryState,
    ModQuarantinePolicyViolationLevel, ModQuarantineReasonKind, ModQuarantineReviewPhase,
    ModQuarantineReviewStatus, ModQuarantineReviewVerdict, ModQuarantineRiskFlagView,
    ModQuarantineRiskKind, ModQuarantineRollbackPreviewView, ModQuarantineSeverity,
    ModQuarantineStatus, compute_mod_quarantine_delta_batch_token,
    compute_mod_quarantine_delta_content_blake3_hex, compute_mod_quarantine_delta_decision_token,
    compute_mod_quarantine_delta_payload_blake3_hex, compute_mod_quarantine_delta_view_digest,
    format_mod_quarantine_delta_patch_summary, format_mod_quarantine_delta_patch_summary_into,
    format_mod_quarantine_delta_patch_view_json, format_mod_quarantine_delta_patch_view_json_into,
    format_mod_quarantine_delta_patch_view_ron, format_mod_quarantine_delta_patch_view_ron_into,
    is_valid_quarantine_digest_hex, parse_mod_quarantine_delta_patch_view_json_strict,
    parse_mod_quarantine_delta_patch_view_ron_strict,
};
pub use mod_quarantine_view::{
    MOD_QUARANTINE_DISCARD_TOKEN_DOMAIN, MOD_QUARANTINE_ENTRY_DIGEST_DOMAIN,
    MOD_QUARANTINE_PREVIEW_DIGEST_DOMAIN, MOD_QUARANTINE_SNAPSHOT_DIGEST_DOMAIN,
    MOD_QUARANTINE_STATE_DIGEST_DOMAIN, MOD_QUARANTINE_VIEW_SCHEMA_VERSION, ModCompatibilityIssue,
    ModQuarantineAction, ModQuarantineActionError, ModQuarantineActionOutcome,
    ModQuarantineCodecError, ModQuarantineFilter, ModQuarantineIntent, ModQuarantineSummary,
    ModQuarantineViewModel, ModQuarantineViewSnapshot, QuarantineReason,
    QuarantineRecoveryDiffItem, QuarantineRecoveryPreview, QuarantineRiskLevel,
    QuarantineSortOrder, QuarantinedSaveEntryView, QuarantinedSaveInput, RecoveryReadiness,
    compute_discard_confirmation_token, format_mod_quarantine_snapshot_json,
    format_mod_quarantine_snapshot_json_into, format_mod_quarantine_snapshot_ron,
    format_mod_quarantine_snapshot_ron_into, parse_mod_quarantine_snapshot_json_strict,
    parse_mod_quarantine_snapshot_ron_strict,
};
pub use mod_sandbox_attestation_delta_patch_view::{
    MOD_SANDBOX_ATTESTATION_DELTA_BATCH_DIGEST_DOMAIN,
    MOD_SANDBOX_ATTESTATION_DELTA_BATCH_TOKEN_DOMAIN,
    MOD_SANDBOX_ATTESTATION_DELTA_DEFAULT_PAGE_SIZE,
    MOD_SANDBOX_ATTESTATION_DELTA_DIFF_DIGEST_DOMAIN, MOD_SANDBOX_ATTESTATION_DELTA_DIGEST_HEX_LEN,
    MOD_SANDBOX_ATTESTATION_DELTA_ITEM_DIGEST_DOMAIN,
    MOD_SANDBOX_ATTESTATION_DELTA_MAX_CHAIN_DEPTH, MOD_SANDBOX_ATTESTATION_DELTA_MAX_PAGE_SIZE,
    MOD_SANDBOX_ATTESTATION_DELTA_MAX_TEXT_LEN, MOD_SANDBOX_ATTESTATION_DELTA_STATE_DIGEST_DOMAIN,
    MOD_SANDBOX_ATTESTATION_DELTA_TOKEN_DOMAIN, MOD_SANDBOX_ATTESTATION_DELTA_VIEW_DIGEST_DOMAIN,
    MOD_SANDBOX_ATTESTATION_DELTA_VIEW_SCHEMA_VERSION, ModSandboxAttestationDeltaAnnotationInput,
    ModSandboxAttestationDeltaAnnotationView, ModSandboxAttestationDeltaAuditStatus,
    ModSandboxAttestationDeltaBatchDecisionStateView, ModSandboxAttestationDeltaBatchInput,
    ModSandboxAttestationDeltaBatchSummaryView, ModSandboxAttestationDeltaDecisionStateView,
    ModSandboxAttestationDeltaDecisionTarget, ModSandboxAttestationDeltaDiffSummaryView,
    ModSandboxAttestationDeltaEntryInput, ModSandboxAttestationDeltaFilter,
    ModSandboxAttestationDeltaKind, ModSandboxAttestationDeltaLockPolicy,
    ModSandboxAttestationDeltaOpKind, ModSandboxAttestationDeltaPagination,
    ModSandboxAttestationDeltaPatchAction, ModSandboxAttestationDeltaPatchActionOutcome,
    ModSandboxAttestationDeltaPatchCodecError, ModSandboxAttestationDeltaPatchError,
    ModSandboxAttestationDeltaPatchIntent, ModSandboxAttestationDeltaPatchItemView,
    ModSandboxAttestationDeltaPatchSummary, ModSandboxAttestationDeltaPatchView,
    ModSandboxAttestationDeltaPatchViewModel, ModSandboxAttestationDeltaReviewPhase,
    ModSandboxAttestationDeltaReviewStatus, ModSandboxAttestationDeltaReviewVerdict,
    ModSandboxAttestationDeltaRevocationSeverity, ModSandboxAttestationDeltaRevocationTargetKind,
    ModSandboxAttestationDeltaRiskFlagView, ModSandboxAttestationDeltaRiskInput,
    ModSandboxAttestationDeltaRiskKind, ModSandboxAttestationDeltaRiskSeverity,
    ModSandboxAttestationDeltaSignaturePolicy, ModSandboxAttestationDeltaSortOrder,
    ModSandboxAttestationDeltaTrustTier, ModSandboxAttestationDiffLineKind,
    ModSandboxAttestationDiffLineView, ModSandboxAttestationRollbackPreviewView,
    compute_mod_sandbox_attestation_delta_batch_token,
    compute_mod_sandbox_attestation_delta_decision_token,
    format_mod_sandbox_attestation_delta_patch_summary,
    format_mod_sandbox_attestation_delta_patch_summary_into,
    format_mod_sandbox_attestation_delta_patch_view_json,
    format_mod_sandbox_attestation_delta_patch_view_json_into,
    format_mod_sandbox_attestation_delta_patch_view_ron,
    format_mod_sandbox_attestation_delta_patch_view_ron_into, is_valid_attestation_digest_hex,
    parse_mod_sandbox_attestation_delta_patch_view_json_strict,
    parse_mod_sandbox_attestation_delta_patch_view_ron_strict,
};
pub use mod_sandbox_attestation_view::{
    AttestationAuditVerdict, AttestationComplianceStatus, AttestationDispositionStateView,
    AttestationDispositionTarget, AttestationEpochWindowStatus, AttestationIntegrityStatus,
    AttestationPackageKind, AttestationPolicyPreset, AttestationQuotaUtilizationView,
    AttestationReviewPhase, AttestationRevocationChannel, AttestationRevocationHitView,
    AttestationRiskLevel, AttestationViolationSeverity, AttestationViolationView,
    MOD_SANDBOX_ATTESTATION_DEFAULT_WARN_THRESHOLD_BPS, MOD_SANDBOX_ATTESTATION_DIFF_DIGEST_DOMAIN,
    MOD_SANDBOX_ATTESTATION_ITEM_DIGEST_DOMAIN, MOD_SANDBOX_ATTESTATION_QUOTA_FULL_BPS,
    MOD_SANDBOX_ATTESTATION_STATE_DIGEST_DOMAIN, MOD_SANDBOX_ATTESTATION_TOKEN_DOMAIN,
    MOD_SANDBOX_ATTESTATION_VIEW_DIGEST_DOMAIN, MOD_SANDBOX_ATTESTATION_VIEW_SCHEMA_VERSION,
    ModSandboxAttestationAction, ModSandboxAttestationActionOutcome,
    ModSandboxAttestationCodecError, ModSandboxAttestationDiffView,
    ModSandboxAttestationEntryInput, ModSandboxAttestationError, ModSandboxAttestationFilter,
    ModSandboxAttestationIntent, ModSandboxAttestationItemView, ModSandboxAttestationSortOrder,
    ModSandboxAttestationSummary, ModSandboxAttestationView, ModSandboxAttestationViewModel,
    ModSandboxRevocationListInput, compute_attestation_disposition_confirmation_token,
    compute_attestation_quota_bps, evaluate_epoch_window, format_mod_sandbox_attestation_summary,
    format_mod_sandbox_attestation_summary_into, format_mod_sandbox_attestation_view_json,
    format_mod_sandbox_attestation_view_json_into, format_mod_sandbox_attestation_view_ron,
    format_mod_sandbox_attestation_view_ron_into, parse_mod_sandbox_attestation_view_json_strict,
    parse_mod_sandbox_attestation_view_ron_strict,
};
pub use mod_sandbox_quota_delta_patch_view::{
    MOD_SANDBOX_QUOTA_DELTA_BATCH_DIGEST_DOMAIN, MOD_SANDBOX_QUOTA_DELTA_BATCH_TOKEN_DOMAIN,
    MOD_SANDBOX_QUOTA_DELTA_BPS_SCALE, MOD_SANDBOX_QUOTA_DELTA_DEFAULT_PAGE_SIZE,
    MOD_SANDBOX_QUOTA_DELTA_DIFF_DIGEST_DOMAIN, MOD_SANDBOX_QUOTA_DELTA_ESCALATION_BLOCK_BPS,
    MOD_SANDBOX_QUOTA_DELTA_ESCALATION_WARN_BPS,
    MOD_SANDBOX_QUOTA_DELTA_HARD_MAX_CAPABILITY_SWITCH,
    MOD_SANDBOX_QUOTA_DELTA_HARD_MAX_CONCURRENT_TASKS,
    MOD_SANDBOX_QUOTA_DELTA_HARD_MAX_CPU_BUDGET_US, MOD_SANDBOX_QUOTA_DELTA_HARD_MAX_FILE_HANDLES,
    MOD_SANDBOX_QUOTA_DELTA_HARD_MAX_FRAME_SLICE_US, MOD_SANDBOX_QUOTA_DELTA_HARD_MAX_MEMORY_BYTES,
    MOD_SANDBOX_QUOTA_DELTA_HARD_MAX_NETWORK_IPC_RATE,
    MOD_SANDBOX_QUOTA_DELTA_HARD_MAX_STORAGE_BYTES, MOD_SANDBOX_QUOTA_DELTA_ITEM_DIGEST_DOMAIN,
    MOD_SANDBOX_QUOTA_DELTA_MAX_PAGE_SIZE, MOD_SANDBOX_QUOTA_DELTA_STATE_DIGEST_DOMAIN,
    MOD_SANDBOX_QUOTA_DELTA_TOKEN_DOMAIN, MOD_SANDBOX_QUOTA_DELTA_VIEW_DIGEST_DOMAIN,
    MOD_SANDBOX_QUOTA_DELTA_VIEW_SCHEMA_VERSION, ModSandboxQuotaCategory,
    ModSandboxQuotaDecisionTarget, ModSandboxQuotaDeltaAnnotationInput,
    ModSandboxQuotaDeltaAnnotationView, ModSandboxQuotaDeltaBatchDecisionStateView,
    ModSandboxQuotaDeltaBatchInput, ModSandboxQuotaDeltaBatchSummaryView,
    ModSandboxQuotaDeltaDecisionStateView, ModSandboxQuotaDeltaDiffSummaryView,
    ModSandboxQuotaDeltaEntryInput, ModSandboxQuotaDeltaFilter, ModSandboxQuotaDeltaOpKind,
    ModSandboxQuotaDeltaPagination, ModSandboxQuotaDeltaPatchAction,
    ModSandboxQuotaDeltaPatchActionOutcome, ModSandboxQuotaDeltaPatchCodecError,
    ModSandboxQuotaDeltaPatchError, ModSandboxQuotaDeltaPatchIntent,
    ModSandboxQuotaDeltaPatchItemView, ModSandboxQuotaDeltaPatchSummary,
    ModSandboxQuotaDeltaPatchView, ModSandboxQuotaDeltaPatchViewModel,
    ModSandboxQuotaDeltaRiskFlagView, ModSandboxQuotaDeltaRiskInput, ModSandboxQuotaLockPolicy,
    ModSandboxQuotaReviewPhase, ModSandboxQuotaReviewStatus, ModSandboxQuotaReviewVerdict,
    ModSandboxQuotaRiskKind, ModSandboxQuotaRiskSeverity, ModSandboxQuotaSortOrder,
    compute_mod_sandbox_quota_delta_batch_token, compute_mod_sandbox_quota_delta_decision_token,
    format_mod_sandbox_quota_delta_patch_summary,
    format_mod_sandbox_quota_delta_patch_summary_into,
    format_mod_sandbox_quota_delta_patch_view_json,
    format_mod_sandbox_quota_delta_patch_view_json_into,
    format_mod_sandbox_quota_delta_patch_view_ron,
    format_mod_sandbox_quota_delta_patch_view_ron_into,
    parse_mod_sandbox_quota_delta_patch_view_json_strict,
    parse_mod_sandbox_quota_delta_patch_view_ron_strict,
};
pub use mod_sandbox_review_view::{
    MOD_SANDBOX_REVIEW_DEFAULT_WARN_THRESHOLD_BPS, MOD_SANDBOX_REVIEW_PACK_DIGEST_DOMAIN,
    MOD_SANDBOX_REVIEW_QUOTA_FULL_BPS, MOD_SANDBOX_REVIEW_STATE_DIGEST_DOMAIN,
    MOD_SANDBOX_REVIEW_VIEW_DIGEST_DOMAIN, MOD_SANDBOX_REVIEW_VIEW_SCHEMA_VERSION, ModPackKind,
    ModSandboxPackAuditInput, ModSandboxPackReviewView, ModSandboxReviewAction,
    ModSandboxReviewActionOutcome, ModSandboxReviewCodecError, ModSandboxReviewError,
    ModSandboxReviewFilter, ModSandboxReviewIntent, ModSandboxReviewSummary, ModSandboxReviewView,
    ModSandboxReviewViewModel, SandboxFindingSeverity, SandboxPackDisposition, SandboxQuotaLimits,
    SandboxQuotaMetricKind, SandboxQuotaMetricView, SandboxQuotaPreset, SandboxQuotaUsageInput,
    SandboxReviewBadge, SandboxReviewSortOrder, SandboxReviewVerdict, SandboxViolationCategory,
    SandboxViolationInput, SandboxViolationView, compute_quota_usage_bps,
    format_mod_sandbox_review_view_json, format_mod_sandbox_review_view_json_into,
    format_mod_sandbox_review_view_ron, format_mod_sandbox_review_view_ron_into,
    parse_mod_sandbox_review_view_json_strict, parse_mod_sandbox_review_view_ron_strict,
};
pub use narrative_checkpoint_review_view::{
    NARRATIVE_CHECKPOINT_REVIEW_DIFF_DIGEST_DOMAIN,
    NARRATIVE_CHECKPOINT_REVIEW_IMPACT_DIGEST_DOMAIN,
    NARRATIVE_CHECKPOINT_REVIEW_ITEM_DIGEST_DOMAIN,
    NARRATIVE_CHECKPOINT_REVIEW_STATE_DIGEST_DOMAIN, NARRATIVE_CHECKPOINT_REVIEW_TOKEN_DOMAIN,
    NARRATIVE_CHECKPOINT_REVIEW_VIEW_DIGEST_DOMAIN,
    NARRATIVE_CHECKPOINT_REVIEW_VIEW_SCHEMA_VERSION, NarrativeCheckpointAnchorChangeKind,
    NarrativeCheckpointAnchorDiffView, NarrativeCheckpointAnchorInput,
    NarrativeCheckpointAnchorView, NarrativeCheckpointEntryInput, NarrativeCheckpointImpactRisk,
    NarrativeCheckpointOrphanAuditInput, NarrativeCheckpointOrphanAuditView,
    NarrativeCheckpointOrphanPolicy, NarrativeCheckpointReviewAction,
    NarrativeCheckpointReviewActionOutcome, NarrativeCheckpointReviewCodecError,
    NarrativeCheckpointReviewError, NarrativeCheckpointReviewFilter,
    NarrativeCheckpointReviewIntent, NarrativeCheckpointReviewSortOrder,
    NarrativeCheckpointReviewSummary, NarrativeCheckpointReviewVerdict,
    NarrativeCheckpointReviewView, NarrativeCheckpointReviewViewModel,
    NarrativeCheckpointRollbackImpactView, NarrativeCheckpointTimelineItemView,
    NarrativeCheckpointTxStatus, NarrativeCheckpointVersionDiffView, NarrativeRollbackReviewPhase,
    NarrativeRollbackReviewStateView, compute_narrative_rollback_confirmation_token,
    format_narrative_checkpoint_review_summary, format_narrative_checkpoint_review_summary_into,
    format_narrative_checkpoint_review_view_json,
    format_narrative_checkpoint_review_view_json_into, format_narrative_checkpoint_review_view_ron,
    format_narrative_checkpoint_review_view_ron_into,
    parse_narrative_checkpoint_review_view_json_strict,
    parse_narrative_checkpoint_review_view_ron_strict,
};
pub use narrative_hud_view::{
    DialogueChoiceInput, DialogueChoiceView, DialoguePanelInput, DialoguePanelView,
    NARRATIVE_HUD_AUDIT_DIGEST_DOMAIN, NARRATIVE_HUD_SNAPSHOT_DIGEST_DOMAIN,
    NARRATIVE_HUD_STATE_DIGEST_DOMAIN, NARRATIVE_HUD_VIEW_SCHEMA_VERSION, NarrativeHudAction,
    NarrativeHudActionError, NarrativeHudActionOutcome, NarrativeHudCodecError, NarrativeHudFilter,
    NarrativeHudIntent, NarrativeHudViewModel, NarrativeHudViewSnapshot, NarrativeLocAuditFinding,
    NarrativeLocAuditKind, NarrativeLocAuditReport, NarrativeLocBinding, NarrativeLocStatus,
    NarrativeQuestStatus, QuestObjectiveInput, QuestObjectiveView, QuestTrackerCardView,
    QuestTrackerInput, format_narrative_hud_snapshot_json, format_narrative_hud_snapshot_json_into,
    format_narrative_hud_snapshot_ron, format_narrative_hud_snapshot_ron_into,
    parse_narrative_hud_snapshot_json_strict, parse_narrative_hud_snapshot_ron_strict,
};
pub use narrative_lint::{
    NARRATIVE_LINT_REPORT_SCHEMA_VERSION, NarrativeLintCode, NarrativeLintConfig,
    NarrativeLintDiagnostic, NarrativeLintReport, NarrativeLintScope, NarrativeLintSeverity,
    export_narrative_lint_report_json, export_narrative_lint_report_json_into,
    export_narrative_lint_report_json_with_config,
    export_narrative_lint_report_json_with_config_into, format_narrative_lint_report_json,
    format_narrative_lint_report_json_into, lint_narrative, lint_narrative_with_config,
};
pub use narrative_media_delta_patch_view::{
    NARRATIVE_MEDIA_DELTA_BATCH_DIGEST_DOMAIN, NARRATIVE_MEDIA_DELTA_BATCH_TOKEN_DOMAIN,
    NARRATIVE_MEDIA_DELTA_DEFAULT_BYTE_DELTA_WARN_BYTES,
    NARRATIVE_MEDIA_DELTA_DEFAULT_DURATION_DRIFT_WARN_MS, NARRATIVE_MEDIA_DELTA_DEFAULT_PAGE_SIZE,
    NARRATIVE_MEDIA_DELTA_DIFF_DIGEST_DOMAIN, NARRATIVE_MEDIA_DELTA_ITEM_DIGEST_DOMAIN,
    NARRATIVE_MEDIA_DELTA_MAX_PAGE_SIZE, NARRATIVE_MEDIA_DELTA_STATE_DIGEST_DOMAIN,
    NARRATIVE_MEDIA_DELTA_TOKEN_DOMAIN, NARRATIVE_MEDIA_DELTA_VIEW_DIGEST_DOMAIN,
    NARRATIVE_MEDIA_DELTA_VIEW_SCHEMA_VERSION, NarrativeMediaDeltaAnnotationInput,
    NarrativeMediaDeltaAnnotationView, NarrativeMediaDeltaBatchDecisionStateView,
    NarrativeMediaDeltaBatchInput, NarrativeMediaDeltaBatchSummaryView,
    NarrativeMediaDeltaDecisionStateView, NarrativeMediaDeltaDecisionTarget,
    NarrativeMediaDeltaDiffSummaryView, NarrativeMediaDeltaEntryInput, NarrativeMediaDeltaFilter,
    NarrativeMediaDeltaLayerTier, NarrativeMediaDeltaOpKind, NarrativeMediaDeltaPagination,
    NarrativeMediaDeltaPatchAction, NarrativeMediaDeltaPatchActionOutcome,
    NarrativeMediaDeltaPatchCodecError, NarrativeMediaDeltaPatchError,
    NarrativeMediaDeltaPatchIntent, NarrativeMediaDeltaPatchItemView,
    NarrativeMediaDeltaPatchSummary, NarrativeMediaDeltaPatchView,
    NarrativeMediaDeltaPatchViewModel, NarrativeMediaDeltaReviewPhase,
    NarrativeMediaDeltaReviewStatus, NarrativeMediaDeltaReviewVerdict,
    NarrativeMediaDeltaRiskFlagView, NarrativeMediaDeltaRiskInput, NarrativeMediaDeltaRiskKind,
    NarrativeMediaDeltaRiskSeverity, NarrativeMediaDeltaSortOrder, NarrativeMediaDeltaTrackKind,
    compute_narrative_media_delta_batch_token, compute_narrative_media_delta_decision_token,
    format_narrative_media_delta_patch_summary, format_narrative_media_delta_patch_summary_into,
    format_narrative_media_delta_patch_view_json,
    format_narrative_media_delta_patch_view_json_into, format_narrative_media_delta_patch_view_ron,
    format_narrative_media_delta_patch_view_ron_into,
    parse_narrative_media_delta_patch_view_json_strict,
    parse_narrative_media_delta_patch_view_ron_strict,
};
pub use narrative_media_subtitle_view::{
    ActivePlaybackProjection, ActiveSubtitleCueView, DEFAULT_SYNC_DRIFT_WARN_THRESHOLD_MS,
    MAX_SYNC_OFFSET_ABS_MS, MediaSubtitleAlertKind, MediaSubtitleAlertSeverity,
    MediaSubtitleAlertView, NARRATIVE_MEDIA_SUBTITLE_LINE_DIGEST_DOMAIN,
    NARRATIVE_MEDIA_SUBTITLE_STATE_DIGEST_DOMAIN, NARRATIVE_MEDIA_SUBTITLE_VIEW_DIGEST_DOMAIN,
    NARRATIVE_MEDIA_SUBTITLE_VIEW_SCHEMA_VERSION, NarrativeMediaLineSummaryView,
    NarrativeMediaSubtitleAction, NarrativeMediaSubtitleActionOutcome,
    NarrativeMediaSubtitleCodecError, NarrativeMediaSubtitleCueInput, NarrativeMediaSubtitleError,
    NarrativeMediaSubtitleFilter, NarrativeMediaSubtitleIntent, NarrativeMediaSubtitleView,
    NarrativeMediaSubtitleViewModel, NarrativePlaybackLineInput, NarrativeTrackBindingInput,
    PlaybackTransportState, SubtitleAccessibilityPrefs, SubtitleFontScale, SubtitlePosition,
    SubtitleTrackProjection, TrackMatchStatus, VoiceoverTrackProjection,
    format_narrative_media_subtitle_view_json, format_narrative_media_subtitle_view_json_into,
    format_narrative_media_subtitle_view_ron, format_narrative_media_subtitle_view_ron_into,
    parse_narrative_media_subtitle_view_json_strict,
    parse_narrative_media_subtitle_view_ron_strict,
};
pub use narrative_quest_delta_patch_view::{
    NARRATIVE_QUEST_DELTA_PATCH_BATCH_DIGEST_DOMAIN,
    NARRATIVE_QUEST_DELTA_PATCH_BATCH_TOKEN_DOMAIN, NARRATIVE_QUEST_DELTA_PATCH_BPS_SCALE,
    NARRATIVE_QUEST_DELTA_PATCH_CONTENT_DIGEST_DOMAIN,
    NARRATIVE_QUEST_DELTA_PATCH_DEFAULT_PAGE_SIZE, NARRATIVE_QUEST_DELTA_PATCH_DIFF_DIGEST_DOMAIN,
    NARRATIVE_QUEST_DELTA_PATCH_DIGEST_HEX_LEN, NARRATIVE_QUEST_DELTA_PATCH_ITEM_DIGEST_DOMAIN,
    NARRATIVE_QUEST_DELTA_PATCH_MAX_ANNOTATIONS, NARRATIVE_QUEST_DELTA_PATCH_MAX_PAGE_SIZE,
    NARRATIVE_QUEST_DELTA_PATCH_PAYLOAD_DIGEST_DOMAIN,
    NARRATIVE_QUEST_DELTA_PATCH_STATE_DIGEST_DOMAIN, NARRATIVE_QUEST_DELTA_PATCH_TOKEN_DOMAIN,
    NARRATIVE_QUEST_DELTA_PATCH_VIEW_DIGEST_DOMAIN,
    NARRATIVE_QUEST_DELTA_PATCH_VIEW_SCHEMA_VERSION, NarrativeQuestDeltaAnnotationInput,
    NarrativeQuestDeltaAnnotationView, NarrativeQuestDeltaApprovalPolicy,
    NarrativeQuestDeltaBatchSummaryView, NarrativeQuestDeltaDecisionStateView,
    NarrativeQuestDeltaFilter, NarrativeQuestDeltaGroupSummaryView, NarrativeQuestDeltaItemInput,
    NarrativeQuestDeltaItemKind, NarrativeQuestDeltaItemView, NarrativeQuestDeltaOpKind,
    NarrativeQuestDeltaPagination, NarrativeQuestDeltaPatchAction,
    NarrativeQuestDeltaPatchActionOutcome, NarrativeQuestDeltaPatchBatchInput,
    NarrativeQuestDeltaPatchCodecError, NarrativeQuestDeltaPatchError,
    NarrativeQuestDeltaPatchIntent, NarrativeQuestDeltaPatchView,
    NarrativeQuestDeltaPatchViewModel, NarrativeQuestDeltaSortOrder, NarrativeQuestDeltaStageKind,
    NarrativeQuestDiffLineKind, NarrativeQuestDiffLineView, NarrativeQuestPolicyViolationLevel,
    NarrativeQuestProtectionPolicy, NarrativeQuestRecordState, NarrativeQuestReviewPhase,
    NarrativeQuestReviewStatus, NarrativeQuestReviewVerdict, NarrativeQuestRiskFlagView,
    NarrativeQuestRiskKind, NarrativeQuestRollbackPreviewView, NarrativeQuestStageState,
    compute_narrative_quest_delta_batch_token, compute_narrative_quest_delta_content_blake3_hex,
    compute_narrative_quest_delta_decision_token, compute_narrative_quest_delta_payload_blake3_hex,
    compute_narrative_quest_delta_view_digest, format_narrative_quest_delta_patch_summary,
    format_narrative_quest_delta_patch_summary_into, format_narrative_quest_delta_patch_view_json,
    format_narrative_quest_delta_patch_view_json_into, format_narrative_quest_delta_patch_view_ron,
    format_narrative_quest_delta_patch_view_ron_into, is_valid_narrative_quest_digest_hex,
    parse_narrative_quest_delta_patch_view_json_strict,
    parse_narrative_quest_delta_patch_view_ron_strict,
};
pub use nav_bridge::{
    Spatial2DNavigator, SpatialFocusConfig, SpatialFocusNeighbors, SpatialFocusNode,
    UI_SCROLL_AXIS_SCALE, UiAbstractAction, UiActionFrame, UiFocusNavigationSnapshot, UiNavBridge,
    UiNavBridgeSnapshot, UiScrollAxis, UiSemanticNavEvent,
};
pub use notification_feed_coalescer::{
    CoalesceKey, DEFAULT_FEED_COALESCE_WINDOW_MS, DEFAULT_FEED_DEFAULT_TTL_MS,
    DEFAULT_FEED_MAX_PENDING, DEFAULT_FEED_MAX_VISIBLE, DEFAULT_FEED_MIN_EMIT_INTERVAL_MS,
    FeedConfig, FeedSnapshot, IncomingNotification,
    NOTIFICATION_FEED_COALESCER_PIE_PARTICIPANT_NAME,
    NOTIFICATION_FEED_COALESCER_STATE_HASH_DOMAIN, NotificationChannel, NotificationFeedCoalescer,
    NotificationId, NotificationPriority, VisibleNotification,
};
pub use projection::{
    BEHIND_CAMERA_W_EPSILON, CanvasScaler, EdgeIndicatorProjectedAnchor, MAX_HIDPI_SCALE,
    MIN_HIDPI_SCALE, ProjectedAnchor2D, REFERENCE_RESOLUTION, SafeAreaInsets,
    SafeAreaProjectedAnchor, ScalePolicy, ScreenLayoutMetrics, UiPassOrder, UiRenderPassContract,
    WorldAnchor3D, clamp_to_viewport_margin, extract_ecs_world_anchors,
    extract_ecs_world_anchors_with_metrics, interpolate_world_position, map_anchors_to_safe_area,
    project_world_anchor_with_edge_indicator, project_world_anchors_batch,
    project_world_anchors_batch_visible, project_world_anchors_with_edge_indicator_batch,
    project_world_to_screen, sanitize_hidpi_scale,
};
pub use prompt_glyph::{
    ActivePromptGlyphSnapshot, ActivePromptGlyphState, DEFAULT_FALLBACK_GLYPH_ICON_ID,
    PromptGlyphIconKind, PromptGlyphResolutionKind, PromptGlyphSlot, PromptGlyphSpec,
    PromptGlyphStyleTable, ResolvedPromptGlyph,
};
pub use quest::{
    ActionExpr, CmpOp, ConditionExpr, DEFAULT_COMMAND_BUFFER_CAPACITY, MAX_ACTIONS_PER_STEP,
    MAX_EXPR_DEPTH, MAX_QUEST_TRANSITIONS_PER_TICK, NARRATIVE_SCHEMA_VERSION,
    NarrativeCommandBuffer, NarrativeError, NarrativeEvalContext, NarrativeValue,
    QUEST_SNAPSHOT_MAGIC, QUEST_SNAPSHOT_VERSION, QUEST_TIME_MACHINE_PARTICIPANT_NAME,
    QuestGraphDef, QuestInstanceState, QuestObjectiveDef, QuestOutcome, QuestRuntime,
    QuestStageDef, QuestStageKind, QuestStatus, QuestTransitionDef, ResolvedObjectiveView,
    ResolvedQuestView, validate_identifier, validate_loc_key,
};
pub use radial_cooldown_sweep_tracker::{
    CooldownDisplayLabel, CooldownSlotConfig, RADIAL_COOLDOWN_SWEEP_PIE_PARTICIPANT_NAME,
    RADIAL_COOLDOWN_SWEEP_TRACKER_HASH_DOMAIN, RadialCooldownSweepTracker, RadialSweepSnapshot,
    SWEEP_ANGLE_MAX_MDEG, SWEEP_PROGRESS_MAX_BPS, SweepSource,
};
pub use radial_wheel_controller::{
    DEFAULT_HYSTERESIS_ANGLE_DEG, DEFAULT_INNER_CANCEL_RADIUS, DEFAULT_MAX_DEPTH,
    DEFAULT_START_ANGLE_DEG, RADIAL_WHEEL_PIE_PARTICIPANT_NAME, RADIAL_WHEEL_STATE_HASH_DOMAIN,
    RadialDisabledSlotPolicy, RadialEvent, RadialInput, RadialSlotId, RadialSlotSpec,
    RadialWheelConfig, RadialWheelController, RadialWheelError, clamp_hysteresis_deg,
    normalize_angle_deg, shortest_angular_distance_deg,
};
pub use radial_wheel_menu_sector_selector::{
    DEFAULT_DEADZONE_ENTER_PERMILLE, DEFAULT_DEADZONE_EXIT_PERMILLE,
    DEFAULT_SECTOR_HYSTERESIS_MDEG, DEFAULT_START_OFFSET_MDEG, MAX_WHEEL_SECTOR_COUNT,
    MAX_WHEEL_SUBMENU_DEPTH, MIN_WHEEL_SECTOR_COUNT,
    RADIAL_WHEEL_SECTOR_SELECTOR_PIE_PARTICIPANT_NAME,
    RADIAL_WHEEL_SECTOR_SELECTOR_STATE_HASH_DOMAIN, RadialWheelMenuSectorSelector,
    WHEEL_FULL_CIRCLE_MDEG, WHEEL_HALF_CIRCLE_MDEG, WheelMenuId, WheelQuickBindKey,
    WheelSectorEvent, WheelSectorId, WheelSectorInput, WheelSectorSelectorConfig,
    WheelSectorSelectorError, WheelSectorSlot, normalize_wheel_angle_mdeg,
    radial_sector_atan2_mdeg, resolve_sector_with_hysteresis, shortest_wheel_angle_diff_mdeg,
};
pub use rich_text_bidi::{
    DEFAULT_RICH_TEXT_BOLD_EXTRA_UNITS, DEFAULT_RICH_TEXT_HIGHLIGHT_COLOR,
    DEFAULT_RICH_TEXT_ICON_WIDTH_UNITS, DEFAULT_RICH_TEXT_LINE_HEIGHT_UNITS,
    DEFAULT_RICH_TEXT_MAX_WIDTH_UNITS, DEFAULT_RICH_TEXT_NARROW_CHAR_UNITS,
    DEFAULT_RICH_TEXT_RTL_CHAR_UNITS, DEFAULT_RICH_TEXT_WIDE_CHAR_UNITS,
    MAX_RICH_TEXT_NESTING_DEPTH, ParsedRichText, RICH_TEXT_BIDI_HASH_DOMAIN,
    RICH_TEXT_ICON_PLACEHOLDER_CHAR, RichTextAlignment, RichTextBidiRun, RichTextColor,
    RichTextDeterminismCheck, RichTextDiagnostic, RichTextDiagnosticKind, RichTextHighlightRange,
    RichTextHitSide, RichTextIconPlaceholder, RichTextLayout, RichTextLayoutConfig,
    RichTextLayoutGlyph, RichTextLayoutLine, RichTextSelectionRect, RichTextSpan, RichTextStyle,
    RichTextTagKind, RichTextVisualCursor, RichTextVisualHit, layout_parsed_rich_text,
    layout_rich_text, parse_rich_text, verify_rich_text_layout_determinism,
};
pub use runtime::{
    UI_RENDER_EXTRACT_SYSTEM_ORDER, UI_UPDATE_SYSTEM_ORDER, UiPlugin, UiRuntime,
    UiRuntimePieSnapshot, UiSubsystem,
};
pub use segmented_health_shield_bar_animator::{
    BAR_FILL_MAX_BPS, BarAnimatorConfig, BarAnimatorError, BarUnitId, BarVitalSample,
    DEFAULT_DANGER_PULSE_PERIOD_MS, DEFAULT_GHOST_DRAIN_BPS_PER_SEC, DEFAULT_GHOST_HOLD_MS,
    DEFAULT_LOW_HEALTH_THRESHOLD_BPS, DEFAULT_MAX_BAR_UNITS, DEFAULT_SEGMENT_UNIT_HP,
    DEFAULT_SHIELD_BREAK_FLASH_MS, HealthShieldBarSnapshot,
    SEGMENTED_HEALTH_SHIELD_BAR_ANIMATOR_PIE_PARTICIPANT_NAME,
    SEGMENTED_HEALTH_SHIELD_BAR_ANIMATOR_STATE_HASH_DOMAIN, SegmentedHealthShieldBarAnimator,
};
pub use stack::{
    FocusTrapSpec, InputConfig, ScreenDescriptor, ScreenId, ScreenLayerKind, UiFocusStateSnapshot,
    UiInputMode, UiInputSourceKind, UiScreenStack, UiScreenStackSnapshot,
};
pub use subtitle_cue_scheduler::{
    ActiveSubtitleSlot, DEFAULT_SUBTITLE_MAX_HOLD_TICKS, DEFAULT_SUBTITLE_MAX_PENDING_QUEUE,
    DEFAULT_SUBTITLE_MAX_VISIBLE_SLOTS, DEFAULT_SUBTITLE_MIN_HOLD_TICKS,
    DEFAULT_SUBTITLE_READING_SPEED_PERMILLE, DEFAULT_SUBTITLE_SPEAKER_COOLDOWN_TICKS,
    DEFAULT_SUBTITLE_SPEAKER_PALETTE, DEFAULT_SUBTITLE_TICKS_PER_SECOND,
    MAX_SUBTITLE_READING_SPEED_PERMILLE, MIN_SUBTITLE_READING_SPEED_PERMILLE,
    SUBTITLE_BASE_LEAD_IN_TICKS, SUBTITLE_CJK_CHAR_WEIGHT_US, SUBTITLE_CUE_FRAME_HASH_DOMAIN,
    SUBTITLE_CUE_PIE_PARTICIPANT_NAME, SUBTITLE_CUE_STATE_HASH_DOMAIN,
    SUBTITLE_LATIN_WORD_WEIGHT_US, SUBTITLE_SPEAKER_COLOR_HASH_DOMAIN,
    SUBTITLE_SYMBOL_CHAR_WEIGHT_US, SubtitleCueError, SubtitleCueRequest, SubtitleCueScheduler,
    SubtitleDirectionHint, SubtitleHoldBounds, SubtitleSchedulerConfig, SubtitleSchedulerTelemetry,
    SubtitleSpeakerColor, SubtitleStepReport, SubtitleTextMetrics, SubtitleTrack,
    compute_subtitle_hold_bounds, deterministic_speaker_color,
};
pub use time_machine::{UI_SNAPSHOT_MAGIC, UI_SNAPSHOT_VERSION, UI_TIME_MACHINE_PARTICIPANT_NAME};
pub use toast::{
    DEFAULT_TOAST_MAX_CAPACITY, DEFAULT_TOAST_TTL_TICKS, ToastEntry, ToastOverflowPolicy,
    ToastPriority, ToastPushOutcome, ToastQueue, ToastQueueConfig, ToastRequest,
};
pub use tooltip_anchor_placer::{
    DEFAULT_TOOLTIP_FAST_SWITCH_WINDOW_MS, DEFAULT_TOOLTIP_HIDE_GRACE_MS,
    DEFAULT_TOOLTIP_SHOW_DELAY_MS, MAX_AVOID_RECTS, PlacedTooltip, RectPx,
    TOOLTIP_ANCHOR_PLACER_PIE_PARTICIPANT_NAME, TOOLTIP_ANCHOR_PLACER_STATE_HASH_DOMAIN,
    TooltipAnchorPlacer, TooltipAnchorSpec, TooltipPlacement, TooltipTimingConfig,
    TooltipVisibilityState,
};
pub use ui_modal_focus_trap_stack_guard::{
    DEFAULT_MODAL_FOCUS_TRAP_MAX_STACK_DEPTH, EmptyTrapDeadlockPolicy, FocusRequestDecision,
    FocusStepDirection, FocusWidgetId, MAX_MODAL_FOCUS_TRAP_STACK_DEPTH, ModalFocusFallbackPolicy,
    ModalFocusTrapConfig, ModalFocusTrapError, ModalFocusTrapEvent, ModalFocusTrapStats,
    ModalFocusableWidget, ModalLayerId, ModalPreemptionPolicy, ModalPushDecision, ModalTrapFrame,
    ModalTrapPriority, ModalTrapRequest, UI_MODAL_FOCUS_TRAP_STACK_GUARD_PIE_PARTICIPANT_NAME,
    UI_MODAL_FOCUS_TRAP_STACK_GUARD_STATE_HASH_DOMAIN, UiModalFocusTrapStackGuard,
};
pub use ui_notification_toast_rate_limiter::{
    ActiveToastSlot, DEFAULT_TOAST_RATE_LIMITER_COOLDOWN_TICKS,
    DEFAULT_TOAST_RATE_LIMITER_DEFAULT_TTL_TICKS, DEFAULT_TOAST_RATE_LIMITER_MAX_ACTIVE_SLOTS,
    DEFAULT_TOAST_RATE_LIMITER_MAX_TTL_TICKS, DEFAULT_TOAST_RATE_LIMITER_MIN_TTL_TICKS,
    MAX_TOAST_RATE_LIMITER_ACTIVE_SLOTS, ToastCooldownPolicy, ToastMergeTtlPolicy, ToastMessageKey,
    ToastPreemptionPolicy, ToastRateLimiterConfig, ToastRateLimiterError, ToastRateLimiterEvent,
    ToastRateLimiterId, ToastRateLimiterPriority, ToastRateLimiterStats, ToastSubmission,
    ToastSubmitDecision, UI_NOTIFICATION_TOAST_RATE_LIMITER_PIE_PARTICIPANT_NAME,
    UI_NOTIFICATION_TOAST_RATE_LIMITER_STATE_HASH_DOMAIN, UiNotificationToastRateLimiter,
};
pub use virtual_list::{
    DEFAULT_VIRTUAL_LIST_ITEM_EXTENT, DEFAULT_VIRTUAL_LIST_OVERSCAN,
    DEFAULT_VIRTUAL_LIST_VIEWPORT_EXTENT, VirtualListConfig, VirtualListModel,
    VirtualListNavDirection, VirtualListRange,
};

#[cfg(test)]
mod tests {
    use super::{
        InputMapper, LocalePreference, load_locale_preference_from_path,
        save_locale_preference_to_path,
    };
    use unbound_app::{AppKey, Modifiers};
    use unbound_i18n::Locale;

    #[test]
    fn input_mapper_handles_wasd_arrows_pause_confirm_and_aim() {
        let mut mapper = InputMapper::new();
        let mods = Modifiers::default();

        mapper.on_key(AppKey::Character('w'), true, mods);
        mapper.on_key(AppKey::Character('d'), true, mods);
        mapper.on_key(AppKey::Space, true, mods);
        mapper.on_key(AppKey::Escape, true, mods);

        let first = mapper.sample_and_clear_edges();
        assert!((first.move_axis.length() - 1.0).abs() < 1e-5);
        assert!(first.move_axis.x > 0.0 && first.move_axis.y < 0.0);
        assert!(first.pause_pressed);
        assert!(first.confirm_pressed);

        let second = mapper.sample_and_clear_edges();
        assert!(!second.pause_pressed);
        assert!(!second.confirm_pressed);
        assert!((second.move_axis.length() - 1.0).abs() < 1e-5);

        mapper.clear_held_keys();
        mapper.on_key(AppKey::Character('2'), true, mods);
        let ignored_digit = mapper.sample_and_clear_edges();
        assert_eq!(ignored_digit.move_axis.length_squared(), 0.0);
        assert!(!ignored_digit.pause_pressed);
        assert!(!ignored_digit.confirm_pressed);

        mapper.on_key(AppKey::Left, true, mods);
        mapper.on_key(AppKey::Enter, true, mods);
        mapper.set_aim_from_viewport_cursor(960.0, 540.0, 1280.0, 720.0);
        let third = mapper.sample_and_clear_edges();
        assert!((third.move_axis.x + 1.0).abs() < 1e-5);
        assert!(third.confirm_pressed);
        assert!(third.aim_dir.is_some());

        mapper.set_aim_from_viewport_cursor(f32::NAN, 100.0, 1280.0, 720.0);
        let fourth = mapper.sample_and_clear_edges();
        assert!(fourth.aim_dir.is_none());
    }

    #[test]
    fn locale_preference_cycles_all_seven_locales_and_persists_roundtrip() {
        let mut pref = LocalePreference::Auto;
        assert_eq!(pref.as_tag(), "auto");

        let mut visited = Vec::new();
        for _ in 0..Locale::ALL.len() {
            pref = pref.next();
            if let LocalePreference::Fixed(locale) = pref {
                visited.push(locale);
            }
        }
        assert_eq!(visited, Locale::ALL);
        assert_eq!(pref.next(), LocalePreference::Auto);

        let temp_dir =
            std::env::temp_dir().join(format!("unbound-engine-i18n-test-{}", std::process::id()));
        let pref_path = temp_dir.join("preferences.toml");
        save_locale_preference_to_path(&pref_path, LocalePreference::Fixed(Locale::ZhCn))
            .expect("save locale preference");
        assert_eq!(
            load_locale_preference_from_path(&pref_path),
            LocalePreference::Fixed(Locale::ZhCn)
        );
        save_locale_preference_to_path(&pref_path, LocalePreference::Auto)
            .expect("save auto preference");
        assert_eq!(
            load_locale_preference_from_path(&pref_path),
            LocalePreference::Auto
        );
        let _ = std::fs::remove_dir_all(&temp_dir);

        assert_eq!(LocalePreference::from_tag("xx-ZZ"), LocalePreference::Auto);
        assert_eq!(
            LocalePreference::from_tag("ja-JP"),
            LocalePreference::Fixed(Locale::JaJp)
        );
        let missing = std::env::temp_dir().join("unbound-engine-nonexistent-pref.toml");
        assert_eq!(
            load_locale_preference_from_path(&missing),
            LocalePreference::Auto
        );
    }
}

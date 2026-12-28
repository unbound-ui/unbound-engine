pub mod cas;
pub mod dep_graph;
pub mod dependency_closure;
pub mod diagnostics;
pub mod error;
pub mod handle;
pub mod hot_reload_tx;
pub mod i18n_asset_variant;
pub mod i18n_bidi_reflow_budget_delta_patch;
pub mod i18n_font_fallback;
pub mod i18n_font_fallback_delta_patch;
pub mod i18n_glossary_term_delta_patch;
pub mod i18n_locale_catalog_delta_patch;
pub mod i18n_locale_pref_delta_patch;
pub mod i18n_plural_rule_delta_patch;
pub mod i18n_subtitle_timing_delta_patch;
pub mod i18n_variant_delta_patch;
pub mod i18n_voiceover_dubbing_delta_patch;
pub mod loader;
pub mod meta;
pub mod mod_bundle;
pub mod mod_capability_policy_patch;
pub mod mod_config_patch;
pub mod mod_delta_bundle;
pub mod mod_dependency_lock_patch;
pub mod mod_hot_reload_plan;
pub mod mod_hot_reload_plan_delta_patch;
pub mod mod_i18n_overlay;
pub mod mod_i18n_overlay_delta_patch;
pub mod mod_load_order_delta_patch;
pub mod mod_manifest;
pub mod mod_manifest_lockfile;
pub mod mod_manifest_lockfile_delta_patch;
pub mod mod_overlay_diff;
pub mod mod_overlay_diff_delta_patch;
pub mod mod_profile_delta_patch;
pub mod mod_quarantine_delta_patch;
pub mod mod_resolver;
pub mod mod_sandbox_attestation;
pub mod mod_sandbox_attestation_delta_patch;
pub mod mod_sandbox_quota;
pub mod mod_sandbox_quota_delta_patch;
pub mod mod_save_compat_delta_patch;
pub mod mod_stack;
pub mod narrative_dialogue_delta_patch;
pub mod narrative_media_bundle;
pub mod narrative_media_delta_patch;
pub mod narrative_quest_delta_patch;
pub mod patch_bundle;
pub mod reload;
pub mod scene;
pub mod server;
pub mod streaming;
pub mod uid;
pub mod vfs;
pub mod virtual_mounts;

pub use cas::{
    CAS_COOKED_PAYLOAD_DOMAIN, CAS_DEPS_MERKLE_DOMAIN, CAS_RECIPE_HASH_DOMAIN, CAS_SCHEMA_VERSION,
    CasCookProfile, CasError, CasGcReport, CasLookupOutcome, CasRecipeRecord,
    CasVerificationReport, CookRecipeHash, CookedPayloadHash, DepsMerkleRoot, LocalCasStore,
    compute_graph_deps_merkle_roots, hash_source_bytes,
};
pub use dep_graph::{AssetDependencyGraph, ImpactClosure};
pub use dependency_closure::{
    AssetSlotState, ClosureEvaluationPlan, ClosureNodeReason, CommitReceipt, HotReloadTransaction,
    HotReloadTxError, HotReloadTxState, MerkleInvalidationReport, RollbackReceipt,
    SafepointContext, StagedOutcome, VersionedAssetStore, compute_impact_plan,
    compute_merkle_invalidation_closure,
};
pub use diagnostics::{
    ASSET_MANIFEST_SCHEMA_VERSION, AssetBundleValidator, AssetDiagnostic, AssetManifest,
    AssetManifestEntry, AssetValidationOptions, AssetValidationReport, DependencyCycleRecord,
    DiagnosticCategory, DiagnosticSeverity, MissingReferenceRecord, OrphanAssetRecord,
    format_diagnostics_json,
};
pub use error::{AssetError, ValidationIssue, ValidationMode, ValidationSeverity};
pub use handle::{Asset, FallbackAsset, Handle, LoadState, UntypedHandle};
pub use hot_reload_tx::{
    AssetReloadBatchCommitted, DIAG_CODE_HOT_RELOAD_DEFERRED_REPLAY, DIAG_CODE_HOT_RELOAD_SHADOWED,
    HotReloadBatchOutcome, HotReloadShadowed, HotReloadStageFailure, HotReloadStagingTable,
    HotReloadTxCoordinator, MountFileChange, Phase0FilterReport, StagedReloadEntry,
    StagedReloadStatus, filter_winning_layer_changes,
};
pub use i18n_asset_variant::{
    AssetVariantAuditFinding, AssetVariantAuditFindingKind, AssetVariantAuditOptions,
    AssetVariantAuditSeverity, AssetVariantEntry, AssetVariantKind, AssetVariantLayerConflict,
    AssetVariantOverrideRecord, AssetVariantPolicy, AssetVariantResolution,
    AssetVariantSeveritySummary, AssetVariantSlot, I18N_ASSET_VARIANT_AUDIT_DIGEST_DOMAIN,
    I18N_ASSET_VARIANT_CATALOG_DIGEST_DOMAIN, I18N_ASSET_VARIANT_RESOLUTION_DIGEST_DOMAIN,
    I18N_ASSET_VARIANT_SCHEMA_VERSION, I18nAssetVariantAuditReport, I18nAssetVariantCatalog,
    I18nAssetVariantCatalogBuilder, I18nAssetVariantError, I18nAssetVariantResolver,
    LocaleVariantCoverage, MAX_ASSET_VARIANT_CATALOG_BYTES, MAX_VARIANT_MOUNT_ID_LEN,
    validate_variant_virtual_path,
};
pub use i18n_bidi_reflow_budget_delta_patch::{
    BidiDirection, BidiIsolationMode, HudMirrorStrategy, I18N_BIDI_REFLOW_BPS_DENOMINATOR,
    I18N_BIDI_REFLOW_BUDGET_DELTA_SCHEMA_VERSION, I18N_BIDI_REFLOW_BUDGET_SCHEMA_VERSION,
    I18N_BIDI_REFLOW_CONFLICT_REPORT_DIGEST_DOMAIN, I18N_BIDI_REFLOW_DIAGNOSTIC_DIGEST_DOMAIN,
    I18N_BIDI_REFLOW_ENTRY_DIGEST_DOMAIN, I18N_BIDI_REFLOW_LOCALE_POLICY_DIGEST_DOMAIN,
    I18N_BIDI_REFLOW_PATCH_DIGEST_DOMAIN, I18N_BIDI_REFLOW_PAYLOAD_DIGEST_DOMAIN,
    I18N_BIDI_REFLOW_PREFLIGHT_DIGEST_DOMAIN, I18N_BIDI_REFLOW_ROLLBACK_DIGEST_DOMAIN,
    I18N_BIDI_REFLOW_SNAPSHOT_DIGEST_DOMAIN, I18N_BIDI_REFLOW_VERIFICATION_DIGEST_DOMAIN,
    I18nBidiReflowBudgetApplyOptions, I18nBidiReflowBudgetApplyOutcome,
    I18nBidiReflowBudgetApplyStatus, I18nBidiReflowBudgetConflictKind,
    I18nBidiReflowBudgetConflictReport, I18nBidiReflowBudgetDeltaPatch,
    I18nBidiReflowBudgetDeltaPatchError, I18nBidiReflowBudgetDeltaPayload,
    I18nBidiReflowBudgetDeltaStats, I18nBidiReflowBudgetDiagnosticReport,
    I18nBidiReflowBudgetIssue, I18nBidiReflowBudgetIssueCode, I18nBidiReflowBudgetIssueSeverity,
    I18nBidiReflowBudgetPatchConflict, I18nBidiReflowBudgetPreflightReport,
    I18nBidiReflowBudgetPreflightStatus, I18nBidiReflowBudgetRollbackPlan,
    I18nBidiReflowBudgetSnapshot, I18nBidiReflowBudgetSnapshotBuilder,
    I18nBidiReflowBudgetVerificationReport, LocaleBidiPolicy,
    MAX_I18N_BIDI_REFLOW_APPROVAL_TOKEN_LEN, MAX_I18N_BIDI_REFLOW_ENTRIES,
    MAX_I18N_BIDI_REFLOW_EXPANSION_BPS, MAX_I18N_BIDI_REFLOW_IDENTIFIER_LEN,
    MAX_I18N_BIDI_REFLOW_LINE_HEIGHT_SCALE_BPS, MAX_I18N_BIDI_REFLOW_LINE_OVERFLOW_BPS,
    MAX_I18N_BIDI_REFLOW_LOCALE_LEN, MAX_I18N_BIDI_REFLOW_LOCALES,
    MAX_I18N_BIDI_REFLOW_PAYLOAD_BYTES, MAX_I18N_BIDI_REFLOW_SLOT_ID_LEN,
    MAX_I18N_BIDI_REFLOW_SLOT_LINES, MAX_I18N_BIDI_REFLOW_SLOT_WIDTH_PX,
    MIN_I18N_BIDI_REFLOW_APPROVAL_TOKEN_LEN, MIN_I18N_BIDI_REFLOW_CONTRACTION_BPS,
    MIN_I18N_BIDI_REFLOW_FONT_SCALE_BPS, PseudoLocQaGatePolicy, ReflowOverflowPolicy,
    SlotReflowBudgetEntry, apply_i18n_bidi_reflow_budget_delta,
    apply_i18n_bidi_reflow_budget_delta_cloned,
    apply_i18n_bidi_reflow_budget_delta_cloned_with_options,
    apply_i18n_bidi_reflow_budget_delta_rollback,
    apply_i18n_bidi_reflow_budget_delta_rollback_cloned,
    apply_i18n_bidi_reflow_budget_delta_rollback_cloned_with_options,
    apply_i18n_bidi_reflow_budget_delta_rollback_with_options,
    apply_i18n_bidi_reflow_budget_delta_with_options, bidi_reflow_entry_key,
    build_i18n_bidi_reflow_budget_rollback_plan, detect_i18n_bidi_reflow_budget_patch_conflicts,
    diagnose_i18n_bidi_reflow_budget_delta, diagnose_i18n_bidi_reflow_budget_delta_with_options,
    is_valid_bidi_reflow_approval_token, is_valid_bidi_reflow_identifier,
    is_valid_bidi_reflow_locale, is_valid_bidi_reflow_slot_id, plan_i18n_bidi_reflow_budget_delta,
    plan_i18n_bidi_reflow_budget_delta_with_rollback, preflight_i18n_bidi_reflow_budget_delta,
    preflight_i18n_bidi_reflow_budget_delta_with_options, verify_i18n_bidi_reflow_budget_delta,
    verify_i18n_bidi_reflow_budget_delta_with_options,
};
pub use i18n_font_fallback::{
    CodepointRange, FontAssetDescriptor, FontAuditOptions, FontCoverageAuditReport,
    FontFallbackError, FontFallbackRegistry, FontFallbackRegistryBuilder, FontMatchSource,
    FontRole, FontScript, GlyphHitStat, I18N_FONT_AUDIT_REPORT_DIGEST_DOMAIN,
    I18N_FONT_FALLBACK_CONFIG_DIGEST_DOMAIN, I18N_FONT_FALLBACK_SCHEMA_VERSION, KeyCoverageAudit,
    MAX_FONT_FALLBACK_CONFIG_BYTES, MAX_FONT_ID_LEN, MAX_FONT_LOCALE_LEN, MissingGlyphRecord,
    ResolvedFontChain, ResolvedFontEntry, TofuSeverity, UnicodeRangeSet, validate_font_id,
};
pub use i18n_font_fallback_delta_patch::{
    FontAssetDescriptorDelta, FontEntryConstraintDelta, FontEntryPolicyConstraint,
    FontFallbackDeltaApplyOutcome, FontFallbackDeltaDiagnostic, FontFallbackDeltaDiagnosticCode,
    FontFallbackDeltaDiagnosticReport, FontFallbackDeltaDiagnosticSeverity,
    FontFallbackDeltaDiagnosticSummary, FontFallbackDeltaError, FontFallbackDeltaOpKind,
    FontFallbackDeltaPatch, FontFallbackDeltaPreflightOptions, FontFallbackDeltaRollbackPlan,
    FontFallbackDeltaStats, FontFallbackDeltaVerificationReport, FontFallbackPolicyManifest,
    FontFallbackPolicyManifestBuilder, FontLocaleFallbackChainDelta, FontLocaleRuleDelta,
    FontPlatformConstraint, FontPlatformConstraintDelta, FontPlatformTarget,
    FontScriptCoveragePolicy, FontScriptCoveragePolicyDelta, FontScriptFallbackDelta,
    I18N_FONT_FALLBACK_DELTA_DIAGNOSTIC_DIGEST_DOMAIN,
    I18N_FONT_FALLBACK_DELTA_PATCH_DIGEST_DOMAIN, I18N_FONT_FALLBACK_DELTA_ROLLBACK_DIGEST_DOMAIN,
    I18N_FONT_FALLBACK_DELTA_SCHEMA_VERSION, I18N_FONT_FALLBACK_DELTA_VERIFICATION_DIGEST_DOMAIN,
    I18N_FONT_FALLBACK_POLICY_MANIFEST_DIGEST_DOMAIN, MAX_I18N_FONT_FALLBACK_DELTA_BYTES,
    apply_i18n_font_fallback_delta, apply_i18n_font_fallback_delta_cloned,
    apply_i18n_font_fallback_delta_cloned_with_options, apply_i18n_font_fallback_delta_rollback,
    apply_i18n_font_fallback_delta_rollback_cloned, apply_i18n_font_fallback_delta_with_options,
    diagnose_i18n_font_fallback_delta, diagnose_i18n_font_fallback_delta_with_options,
    plan_i18n_font_fallback_delta, verify_i18n_font_fallback_delta,
    verify_i18n_font_fallback_delta_with_options,
};
pub use i18n_glossary_term_delta_patch::{
    GlossaryConsistencyRule, GlossaryConsistencyRuleDelta, GlossaryRuleKind, GlossaryRuleSeverity,
    GlossaryTermDeltaApplyOutcome, GlossaryTermDeltaDiagnostic, GlossaryTermDeltaDiagnosticCode,
    GlossaryTermDeltaDiagnosticReport, GlossaryTermDeltaDiagnosticSeverity,
    GlossaryTermDeltaDiagnosticSummary, GlossaryTermDeltaError, GlossaryTermDeltaOpKind,
    GlossaryTermDeltaPatch, GlossaryTermDeltaPreflightOptions, GlossaryTermDeltaRollbackPlan,
    GlossaryTermDeltaStats, GlossaryTermDeltaVerificationReport, GlossaryTermEntry,
    GlossaryTermEntryDelta, GlossaryTermLockPolicy, GlossaryTermManifest,
    GlossaryTermManifestBuilder, I18N_GLOSSARY_TERM_DELTA_DIAGNOSTIC_DIGEST_DOMAIN,
    I18N_GLOSSARY_TERM_DELTA_PATCH_DIGEST_DOMAIN, I18N_GLOSSARY_TERM_DELTA_ROLLBACK_DIGEST_DOMAIN,
    I18N_GLOSSARY_TERM_DELTA_SCHEMA_VERSION, I18N_GLOSSARY_TERM_DELTA_VERIFICATION_DIGEST_DOMAIN,
    I18N_GLOSSARY_TERM_MANIFEST_DIGEST_DOMAIN, MAX_I18N_GLOSSARY_TERM_DELTA_BYTES,
    apply_i18n_glossary_term_delta, apply_i18n_glossary_term_delta_cloned,
    apply_i18n_glossary_term_delta_cloned_with_options, apply_i18n_glossary_term_delta_rollback,
    apply_i18n_glossary_term_delta_rollback_cloned, apply_i18n_glossary_term_delta_with_options,
    diagnose_i18n_glossary_term_delta, diagnose_i18n_glossary_term_delta_with_options,
    plan_i18n_glossary_term_delta, validate_glossary_term_identifier,
    verify_i18n_glossary_term_delta, verify_i18n_glossary_term_delta_with_options,
};
pub use i18n_locale_catalog_delta_patch::{
    I18N_LOCALE_CATALOG_DELTA_DIAGNOSTIC_DIGEST_DOMAIN,
    I18N_LOCALE_CATALOG_DELTA_PATCH_DIGEST_DOMAIN,
    I18N_LOCALE_CATALOG_DELTA_ROLLBACK_DIGEST_DOMAIN, I18N_LOCALE_CATALOG_DELTA_SCHEMA_VERSION,
    I18N_LOCALE_CATALOG_DELTA_VERIFICATION_DIGEST_DOMAIN,
    I18N_LOCALE_CATALOG_MANIFEST_DIGEST_DOMAIN, LocaleCatalogDeltaApplyOutcome,
    LocaleCatalogDeltaDiagnostic, LocaleCatalogDeltaDiagnosticCode,
    LocaleCatalogDeltaDiagnosticReport, LocaleCatalogDeltaDiagnosticSeverity,
    LocaleCatalogDeltaDiagnosticSummary, LocaleCatalogDeltaError, LocaleCatalogDeltaOpKind,
    LocaleCatalogDeltaPatch, LocaleCatalogDeltaPreflightOptions, LocaleCatalogDeltaRollbackPlan,
    LocaleCatalogDeltaStats, LocaleCatalogDeltaVerificationReport, LocaleCatalogManifest,
    LocaleCatalogManifestBuilder, LocaleMessageEntry, LocaleMessageEntryDelta,
    LocaleMessageProtectionPolicy, LocaleMessageStatus, LocalePlaceholderType,
    LocalePluralCategory, MAX_I18N_LOCALE_CATALOG_DELTA_BYTES, apply_i18n_locale_catalog_delta,
    apply_i18n_locale_catalog_delta_cloned, apply_i18n_locale_catalog_delta_cloned_with_options,
    apply_i18n_locale_catalog_delta_rollback, apply_i18n_locale_catalog_delta_rollback_cloned,
    apply_i18n_locale_catalog_delta_with_options, diagnose_i18n_locale_catalog_delta,
    diagnose_i18n_locale_catalog_delta_with_options, plan_i18n_locale_catalog_delta,
    validate_locale_catalog_identifier, validate_locale_message_key,
    verify_i18n_locale_catalog_delta, verify_i18n_locale_catalog_delta_with_options,
};
pub use i18n_locale_pref_delta_patch::{
    I18N_LOCALE_PREF_DELTA_DIAGNOSTIC_DIGEST_DOMAIN, I18N_LOCALE_PREF_DELTA_PATCH_DIGEST_DOMAIN,
    I18N_LOCALE_PREF_DELTA_PAYLOAD_DIGEST_DOMAIN, I18N_LOCALE_PREF_DELTA_ROLLBACK_DIGEST_DOMAIN,
    I18N_LOCALE_PREF_DELTA_SCHEMA_VERSION, I18N_LOCALE_PREF_DELTA_VERIFICATION_DIGEST_DOMAIN,
    I18N_LOCALE_PREF_SNAPSHOT_DIGEST_DOMAIN, LOCK_KEY_FALLBACK_CHAIN, LOCK_KEY_PRIMARY_LOCALE,
    LocalePrefDeltaApplyOutcome, LocalePrefDeltaDiagnostic, LocalePrefDeltaDiagnosticCode,
    LocalePrefDeltaDiagnosticReport, LocalePrefDeltaDiagnosticSeverity,
    LocalePrefDeltaDiagnosticSummary, LocalePrefDeltaError, LocalePrefDeltaOpKind,
    LocalePrefDeltaPatch, LocalePrefDeltaPreflightOptions, LocalePrefDeltaRollbackPlan,
    LocalePrefDeltaStats, LocalePrefDeltaVerificationReport, LocalePrefDomain,
    LocalePrefFallbackChainDelta, LocalePrefLockDelta, LocalePrefLockDeltaOp,
    LocalePrefOverrideDelta, LocalePrefOverrideDeltaOp, LocalePrefOverrideEntry,
    LocalePrefScalarDelta, LocalePrefSnapshot, LocalePrefSnapshotBuilder,
    MAX_I18N_LOCALE_PREF_DELTA_BYTES, MAX_LOCALE_PREF_FALLBACK_CHAIN_LEN,
    MAX_LOCALE_PREF_PROFILE_ID_LEN, MAX_LOCALE_PREF_TAG_LEN, MAX_LOCALE_PREF_TAGS_PER_OVERRIDE,
    MAX_LOCALE_PREF_VALUE_LEN, apply_i18n_locale_pref_delta, apply_i18n_locale_pref_delta_cloned,
    apply_i18n_locale_pref_delta_cloned_with_options, apply_i18n_locale_pref_delta_rollback,
    apply_i18n_locale_pref_delta_rollback_cloned, apply_i18n_locale_pref_delta_with_options,
    build_i18n_locale_pref_rollback_plan, diagnose_i18n_locale_pref_delta,
    diagnose_i18n_locale_pref_delta_with_options, plan_i18n_locale_pref_delta,
    plan_i18n_locale_pref_delta_with_rollback, preflight_i18n_locale_pref_delta,
    preflight_i18n_locale_pref_delta_with_options, validate_locale_pref_bcp47_tag,
    validate_locale_pref_key, validate_locale_pref_lock_key, validate_locale_pref_profile_id,
    verify_i18n_locale_pref_delta, verify_i18n_locale_pref_delta_with_options,
};
pub use i18n_plural_rule_delta_patch::{
    I18N_PLURAL_RULE_CONFLICT_REPORT_DIGEST_DOMAIN,
    I18N_PLURAL_RULE_DELTA_DIAGNOSTIC_DIGEST_DOMAIN, I18N_PLURAL_RULE_DELTA_PATCH_DIGEST_DOMAIN,
    I18N_PLURAL_RULE_DELTA_PAYLOAD_DIGEST_DOMAIN, I18N_PLURAL_RULE_DELTA_ROLLBACK_DIGEST_DOMAIN,
    I18N_PLURAL_RULE_DELTA_SCHEMA_VERSION, I18N_PLURAL_RULE_DELTA_VERIFICATION_DIGEST_DOMAIN,
    I18N_PLURAL_RULE_SNAPSHOT_DIGEST_DOMAIN, I18nPluralRuleAuditSummary,
    I18nPluralRuleConflictItem, I18nPluralRuleConflictKind, I18nPluralRuleConflictReport,
    I18nPluralRuleDeltaApplyOutcome, I18nPluralRuleDeltaDiagnostic,
    I18nPluralRuleDeltaDiagnosticCode, I18nPluralRuleDeltaDiagnosticReport,
    I18nPluralRuleDeltaDiagnosticSeverity, I18nPluralRuleDeltaDiagnosticSummary,
    I18nPluralRuleDeltaError, I18nPluralRuleDeltaOpKind, I18nPluralRuleDeltaPatch,
    I18nPluralRuleDeltaPreflightOptions, I18nPluralRuleDeltaRollbackPlan, I18nPluralRuleDeltaStats,
    I18nPluralRuleDeltaVerificationReport, I18nPluralRuleSnapshot, I18nPluralRuleSnapshotBuilder,
    LocalePluralRuleDelta, LocalePluralRuleSet, MAX_CONTRACT_KEY_LEN,
    MAX_I18N_PLURAL_RULE_DELTA_BYTES, MAX_PLACEHOLDER_CONTRACTS, MAX_PLACEHOLDER_NAME_LEN,
    MAX_PLACEHOLDER_SLOTS_PER_CONTRACT, MAX_PLURAL_APPROVAL_TOKEN_LEN, MAX_PLURAL_FORMAT_HINT_LEN,
    MAX_PLURAL_LOCALE_LEN, MAX_PLURAL_LOCALES, MAX_PLURAL_METADATA_ENTRIES,
    MAX_PLURAL_METADATA_KEY_LEN, MAX_PLURAL_METADATA_VALUE_LEN, MAX_PLURAL_NOTES_LEN,
    MAX_PLURAL_PREDICATES_PER_BRANCH, MAX_PLURAL_RANGES_PER_PREDICATE, MAX_PLURAL_TAG_LEN,
    MAX_PLURAL_TAGS, MAX_PLURAL_WORKSPACE_ID_LEN, MAX_PROTECTED_KEY_PREFIXES,
    PlaceholderContractDelta, PlaceholderFormatContract, PlaceholderSlotSpec, PlaceholderValueType,
    PluralBaseLocaleDelta, PluralIntRange, PluralMetadataDelta, PluralModuloCondition,
    PluralPredicateClause, PluralRuleBranch, PluralRuleCategory, ProtectedKeyPrefixDelta,
    apply_i18n_plural_rule_delta, apply_i18n_plural_rule_delta_cloned,
    apply_i18n_plural_rule_delta_cloned_with_options, apply_i18n_plural_rule_delta_rollback,
    apply_i18n_plural_rule_delta_rollback_cloned, apply_i18n_plural_rule_delta_with_options,
    build_i18n_plural_rule_rollback_plan, detect_i18n_plural_rule_patch_conflicts,
    diagnose_i18n_plural_rule_delta, diagnose_i18n_plural_rule_delta_with_options,
    parse_placeholder_tokens, plan_i18n_plural_rule_delta,
    plan_i18n_plural_rule_delta_with_rollback, preflight_i18n_plural_rule_delta,
    preflight_i18n_plural_rule_delta_with_options, validate_contract_message_key,
    validate_placeholder_name, validate_plural_approval_token, validate_plural_locale_tag,
    validate_plural_workspace_id, validate_protected_key_prefix, verify_i18n_plural_rule_delta,
    verify_i18n_plural_rule_delta_with_options,
};
pub use i18n_subtitle_timing_delta_patch::{
    DEFAULT_SUBTITLE_MAX_CPS_BPS, DEFAULT_SUBTITLE_MAX_LINES, DEFAULT_SUBTITLE_MIN_GAP_MS,
    I18N_SUBTITLE_TIMING_CONFLICT_REPORT_DIGEST_DOMAIN,
    I18N_SUBTITLE_TIMING_DELTA_DIAGNOSTIC_DIGEST_DOMAIN,
    I18N_SUBTITLE_TIMING_DELTA_PATCH_DIGEST_DOMAIN,
    I18N_SUBTITLE_TIMING_DELTA_PAYLOAD_DIGEST_DOMAIN,
    I18N_SUBTITLE_TIMING_DELTA_ROLLBACK_DIGEST_DOMAIN, I18N_SUBTITLE_TIMING_DELTA_SCHEMA_VERSION,
    I18N_SUBTITLE_TIMING_DELTA_VERIFICATION_DIGEST_DOMAIN,
    I18N_SUBTITLE_TIMING_SNAPSHOT_DIGEST_DOMAIN, I18nSubtitleTimingApplyOptions,
    I18nSubtitleTimingApplyOutcome, I18nSubtitleTimingApplyStatus, I18nSubtitleTimingConflict,
    I18nSubtitleTimingConflictKind, I18nSubtitleTimingConflictReport, I18nSubtitleTimingDeltaPatch,
    I18nSubtitleTimingDeltaPatchError, I18nSubtitleTimingDeltaPayload,
    I18nSubtitleTimingDeltaStats, I18nSubtitleTimingDiagnosticReport, I18nSubtitleTimingIssue,
    I18nSubtitleTimingIssueCode, I18nSubtitleTimingPreflightReport,
    I18nSubtitleTimingPreflightStatus, I18nSubtitleTimingRollbackPlan, I18nSubtitleTimingSnapshot,
    I18nSubtitleTimingSnapshotBuilder, I18nSubtitleTimingVerificationReport,
    MAX_I18N_SUBTITLE_TIMING_DELTA_BYTES, MAX_LIP_SYNC_CUES_PER_TRACK, MAX_LOCKED_LOCALES,
    MAX_PROTECTED_SCENE_IDS, MAX_SUBTITLE_APPROVAL_TOKEN_LEN, MAX_SUBTITLE_CPS_BPS_LIMIT,
    MAX_SUBTITLE_CUES_PER_TRACK, MAX_SUBTITLE_LINE_COUNT, MAX_SUBTITLE_MIN_GAP_MS,
    MAX_SUBTITLE_TIMING_LINES, MAX_SUBTITLE_TIMING_LOCALE_LEN, MAX_SUBTITLE_TIMING_PATCH_ID_LEN,
    MAX_SUBTITLE_TIMING_SPEAKER_ID_LEN, MAX_SUBTITLE_TIMING_WORKSPACE_ID_LEN,
    MAX_SUBTITLE_TRACK_DURATION_MS, MAX_SUBTITLE_TRACKS_PER_LINE, SpeakerIdChange,
    SubtitleCueEntry, SubtitleTimingLineDelta, SubtitleTimingLineEntry, SubtitleTrackTimingSpec,
    apply_i18n_subtitle_timing_delta, apply_i18n_subtitle_timing_delta_cloned,
    apply_i18n_subtitle_timing_delta_cloned_with_options,
    apply_i18n_subtitle_timing_delta_rollback, apply_i18n_subtitle_timing_delta_rollback_cloned,
    apply_i18n_subtitle_timing_delta_rollback_with_options,
    apply_i18n_subtitle_timing_delta_with_options, build_i18n_subtitle_timing_rollback_plan,
    detect_i18n_subtitle_timing_patch_conflicts, diagnose_i18n_subtitle_timing_delta,
    diagnose_i18n_subtitle_timing_delta_with_options, plan_i18n_subtitle_timing_delta,
    plan_i18n_subtitle_timing_delta_with_rollback, preflight_i18n_subtitle_timing_delta,
    preflight_i18n_subtitle_timing_delta_with_options, validate_subtitle_approval_token,
    validate_subtitle_timing_id, validate_subtitle_timing_locale,
    verify_i18n_subtitle_timing_delta, verify_i18n_subtitle_timing_delta_with_options,
};
pub use i18n_variant_delta_patch::{
    I18N_VARIANT_DELTA_DIAGNOSTIC_DIGEST_DOMAIN, I18N_VARIANT_DELTA_PATCH_DIGEST_DOMAIN,
    I18N_VARIANT_DELTA_ROLLBACK_DIGEST_DOMAIN, I18N_VARIANT_DELTA_SCHEMA_VERSION,
    I18N_VARIANT_DELTA_VERIFICATION_DIGEST_DOMAIN, I18N_VARIANT_MANIFEST_DIGEST_DOMAIN,
    I18nFallbackChainDelta, I18nRegisteredAssetDelta, I18nVariantConstraint,
    I18nVariantConstraintDelta, I18nVariantDeltaApplyOutcome, I18nVariantDeltaDiagnostic,
    I18nVariantDeltaDiagnosticCode, I18nVariantDeltaDiagnosticReport,
    I18nVariantDeltaDiagnosticSeverity, I18nVariantDeltaDiagnosticSummary, I18nVariantDeltaError,
    I18nVariantDeltaOpKind, I18nVariantDeltaPatch, I18nVariantDeltaRollbackPlan,
    I18nVariantDeltaStats, I18nVariantDeltaVerificationReport, I18nVariantEntryDelta,
    I18nVariantKey, I18nVariantManifest, I18nVariantManifestBuilder, MAX_I18N_VARIANT_DELTA_BYTES,
    VariantPlatformTarget, VariantQualityTier, apply_i18n_variant_delta,
    apply_i18n_variant_delta_cloned, diagnose_i18n_variant_delta, plan_i18n_variant_delta,
    verify_i18n_variant_delta,
};
pub use i18n_voiceover_dubbing_delta_patch::{
    DEFAULT_VOICEOVER_LIP_SYNC_TOLERANCE_MS, DEFAULT_VOICEOVER_MAX_COMPRESSION_BPS,
    DEFAULT_VOICEOVER_MAX_EXPANSION_BPS, DEFAULT_VOICEOVER_MAX_TRACK_DURATION_MS,
    I18N_VOICEOVER_DUBBING_CONFLICT_REPORT_DIGEST_DOMAIN,
    I18N_VOICEOVER_DUBBING_DELTA_PATCH_DIGEST_DOMAIN,
    I18N_VOICEOVER_DUBBING_DELTA_PAYLOAD_DIGEST_DOMAIN,
    I18N_VOICEOVER_DUBBING_DELTA_ROLLBACK_DIGEST_DOMAIN,
    I18N_VOICEOVER_DUBBING_DELTA_SCHEMA_VERSION, I18N_VOICEOVER_DUBBING_DIAGNOSTIC_DIGEST_DOMAIN,
    I18N_VOICEOVER_DUBBING_PREFLIGHT_DIGEST_DOMAIN, I18N_VOICEOVER_DUBBING_SNAPSHOT_DIGEST_DOMAIN,
    I18N_VOICEOVER_DUBBING_VERIFICATION_DIGEST_DOMAIN, I18nVoiceoverDubbingApplyOptions,
    I18nVoiceoverDubbingApplyOutcome, I18nVoiceoverDubbingApplyStatus,
    I18nVoiceoverDubbingConflict, I18nVoiceoverDubbingConflictKind,
    I18nVoiceoverDubbingConflictReport, I18nVoiceoverDubbingDeltaPatch,
    I18nVoiceoverDubbingDeltaPatchError, I18nVoiceoverDubbingDeltaPayload,
    I18nVoiceoverDubbingDeltaStats, I18nVoiceoverDubbingDiagnosticReport,
    I18nVoiceoverDubbingIssue, I18nVoiceoverDubbingIssueCode, I18nVoiceoverDubbingPreflightReport,
    I18nVoiceoverDubbingPreflightStatus, I18nVoiceoverDubbingRollbackPlan,
    I18nVoiceoverDubbingSnapshot, I18nVoiceoverDubbingSnapshotBuilder,
    I18nVoiceoverDubbingVerificationReport, MAX_I18N_VOICEOVER_DUBBING_DELTA_BYTES,
    MAX_VOICEOVER_ACTOR_ID_LEN, MAX_VOICEOVER_APPROVAL_TOKEN_LEN, MAX_VOICEOVER_CUES,
    MAX_VOICEOVER_DURATION_COMPRESSION_BPS, MAX_VOICEOVER_DURATION_EXPANSION_BPS,
    MAX_VOICEOVER_LIP_SYNC_CUES_PER_TRACK, MAX_VOICEOVER_LIP_SYNC_TOLERANCE_MS,
    MAX_VOICEOVER_LOCALE_LEN, MAX_VOICEOVER_LOCKED_MASTER_LOCALES, MAX_VOICEOVER_PATCH_ID_LEN,
    MAX_VOICEOVER_PROTECTED_SPEAKERS, MAX_VOICEOVER_PROTECTED_VOICES_PER_SPEAKER,
    MAX_VOICEOVER_SPEAKER_ID_LEN, MAX_VOICEOVER_TRACK_DURATION_MS, MAX_VOICEOVER_TRACKS_PER_CUE,
    MAX_VOICEOVER_WORKSPACE_ID_LEN, MIN_VOICEOVER_APPROVAL_TOKEN_LEN, VOICEOVER_BPS_DENOMINATOR,
    VoiceoverBudgetPolicyChange, VoiceoverDubbingBudgetPolicy, VoiceoverDubbingCueDelta,
    VoiceoverDubbingCueEntry, VoiceoverDurationChange, VoiceoverLocaleChange,
    VoiceoverStringChange, VoiceoverTrackBinding, VoiceoverTrackModification,
    apply_i18n_voiceover_dubbing_delta, apply_i18n_voiceover_dubbing_delta_cloned,
    apply_i18n_voiceover_dubbing_delta_cloned_with_options,
    apply_i18n_voiceover_dubbing_delta_rollback,
    apply_i18n_voiceover_dubbing_delta_rollback_cloned,
    apply_i18n_voiceover_dubbing_delta_rollback_cloned_with_options,
    apply_i18n_voiceover_dubbing_delta_rollback_with_options,
    apply_i18n_voiceover_dubbing_delta_with_options, build_i18n_voiceover_dubbing_rollback_plan,
    detect_i18n_voiceover_dubbing_patch_conflicts, diagnose_i18n_voiceover_dubbing_delta,
    diagnose_i18n_voiceover_dubbing_delta_with_options, plan_i18n_voiceover_dubbing_delta,
    plan_i18n_voiceover_dubbing_delta_with_rollback, preflight_i18n_voiceover_dubbing_delta,
    preflight_i18n_voiceover_dubbing_delta_with_options, validate_voiceover_approval_token,
    validate_voiceover_identifier, validate_voiceover_locale, verify_i18n_voiceover_dubbing_delta,
    verify_i18n_voiceover_dubbing_delta_with_options,
};
pub use loader::{
    AssetLoader, AudioAssetLoader, AudioFormat, AudioSourceAsset, BinaryAsset, BinaryAssetLoader,
    EnvironmentImageAssetLoader, EnvironmentImageFormat, EnvironmentImageSourceAsset,
    GltfAssetLoader, GltfSourceAsset, ImageAssetLoader, ImageFormat, ImageSourceAsset,
    LIGHT_PROBE_VOLUME_BLOB_MAGIC, LIGHT_PROBE_VOLUME_BLOB_VERSION,
    LIGHT_PROBE_VOLUME_HEADER_BYTES, LightProbeVolumeBlobAsset, LightProbeVolumeBlobAssetLoader,
    OPENEXR_MAGIC, RADIANCE_HDR_MAGIC, RADIANCE_RGBE_MAGIC, RonAssetLoader, SH9_PROBE_STRIDE_BYTES,
    TextAsset, TextAssetLoader,
};
pub use meta::{
    AssetIndex, AssetMeta, AssetRecord, META_EXTENSION, META_SCHEMA_VERSION, ScanOptions,
    is_meta_path, meta_path_for,
};
pub use mod_bundle::{
    MAX_MOD_BUNDLE_ENTRIES, MAX_MOD_BUNDLE_INDEX_BYTES, MOD_BUNDLE_CONTENT_DOMAIN,
    MOD_BUNDLE_DIGEST_DOMAIN, MOD_BUNDLE_HEADER_LEN, MOD_BUNDLE_MAGIC, MOD_BUNDLE_TRAILER_LEN,
    MOD_BUNDLE_VERSION, ModBundle, ModBundleEntry, ModBundleError, ModBundleIndex,
    ModBundleInspection, ModBundlePackOptions, ModBundleUnpackOptions, ModBundleVerificationReport,
    UnpackedModBundle, compute_mod_bundle_content_digests, inspect_mod_bundle, pack_mod_bundle,
    pack_mod_bundle_from_dir, unpack_mod_bundle_to_dir, unpack_mod_bundle_to_memory,
    verify_mod_bundle,
};
pub use mod_capability_policy_patch::{
    DEFAULT_MAX_SCRIPT_CALL_DEPTH, DEFAULT_MAX_SCRIPT_FRAME_BUDGET_US,
    DEFAULT_MAX_SCRIPT_HEAP_BYTES, DEFAULT_MAX_SCRIPT_OPS_PER_TICK,
    MAX_MOD_CAPABILITY_POLICY_PATCH_BYTES, MOD_CAPABILITY_POLICY_MANIFEST_DIGEST_DOMAIN,
    MOD_CAPABILITY_POLICY_PATCH_DIGEST_DOMAIN, MOD_CAPABILITY_POLICY_PATCH_SCHEMA_VERSION,
    MOD_CAPABILITY_POLICY_PREFLIGHT_DIGEST_DOMAIN, MOD_CAPABILITY_POLICY_ROLLBACK_DIGEST_DOMAIN,
    ModCapabilityPolicyApplyOutcome, ModCapabilityPolicyEntry, ModCapabilityPolicyEntryDelta,
    ModCapabilityPolicyManifest, ModCapabilityPolicyManifestBuilder, ModCapabilityPolicyPatch,
    ModCapabilityPolicyPatchError, ModCapabilityPolicyPatchStats,
    ModCapabilityPolicyPreflightOptions, ModCapabilityPolicyPreflightReport,
    ModCapabilityPolicyRollbackPlan, ModHostApiCapability, ModHostCapabilityDelta,
    ModPolicyDeltaOpKind, ModPolicyDomainDelta, ModPolicyPatchDiagnostic,
    ModPolicyPatchDiagnosticCode, ModPolicyPatchDiagnosticSeverity,
    ModPolicyPatchDiagnosticSummary, ModPolicyScopeDelta, ModPolicySetOpKind, ModScriptBudgetDelta,
    ModScriptBudgetPolicy, apply_mod_capability_policy_patch,
    apply_mod_capability_policy_patch_cloned, apply_mod_capability_policy_patch_with_options,
    apply_mod_capability_policy_rollback, apply_mod_capability_policy_rollback_cloned,
    plan_mod_capability_policy_patch, preflight_mod_capability_policy_patch,
    preflight_mod_capability_policy_patch_with_options, validate_policy_fs_scope,
    validate_policy_network_domain,
};
pub use mod_config_patch::{
    AppliedPatchRecord, CONFIG_PATCH_DIGEST_DOMAIN, CONFIG_PATCH_SCHEMA_VERSION,
    ConfigPatchConflict, ConfigPatchConflictKind, ConfigPatchError, ConfigPatchMergeReport,
    ConfigPatchOp, ConfigPatchOrigin, ConfigPatchValue, MAX_CONFIG_PATCH_DEPTH,
    MAX_CONFIG_PATCH_PATH_LEN, MAX_CONFIG_PATCH_PATH_SEGMENTS, ModConfigPatch,
    is_reserved_config_patch_path, merge_mod_config_patches,
    merge_mod_config_patches_for_active_mods, normalize_config_patch_path,
};
pub use mod_delta_bundle::{
    MAX_MOD_DELTA_BYTES, MOD_DELTA_MANIFEST_DIGEST_DOMAIN, MOD_DELTA_PLAN_DIGEST_DOMAIN,
    MOD_DELTA_SCHEMA_VERSION, MOD_DELTA_VERIFICATION_DIGEST_DOMAIN, ModDeltaEntry, ModDeltaError,
    ModDeltaFileDigest, ModDeltaManifest, ModDeltaOpKind, ModDeltaPlan, ModDeltaStats,
    ModDeltaVerificationReport, apply_mod_delta, apply_mod_delta_cloned, plan_mod_delta,
    validate_mod_delta_path, verify_mod_delta,
};
pub use mod_dependency_lock_patch::{
    MAX_MOD_DEPENDENCY_LOCK_PATCH_BYTES, MOD_DEPENDENCY_LOCK_PATCH_DIGEST_DOMAIN,
    MOD_DEPENDENCY_LOCK_PATCH_SCHEMA_VERSION, MOD_DEPENDENCY_LOCK_PREFLIGHT_DIGEST_DOMAIN,
    MOD_DEPENDENCY_LOCK_ROLLBACK_DIGEST_DOMAIN, MOD_DEPENDENCY_LOCK_SNAPSHOT_DIGEST_DOMAIN,
    ModAssetFingerprintDelta, ModConflictDelta, ModDependencyConstraintOpKind,
    ModDependencyEdgeDelta, ModDependencyLockApplyOutcome, ModDependencyLockPatch,
    ModDependencyLockPatchError, ModDependencyLockPatchOptions, ModDependencyLockPatchStats,
    ModDependencyLockPreflightReport, ModDependencyLockRollbackPlan, ModDependencyLockSnapshot,
    ModDependencyLockSnapshotBuilder, ModEntryLockDelta, ModLockPatchDiagnostic,
    ModLockPatchDiagnosticCode, ModLockPatchDiagnosticSeverity, ModLockPatchDiagnosticSummary,
    ModLockPatchOpKind, apply_mod_dependency_lock_patch, apply_mod_dependency_lock_patch_cloned,
    apply_mod_dependency_lock_patch_with_options, apply_mod_dependency_lock_rollback,
    apply_mod_dependency_lock_rollback_cloned, plan_mod_dependency_lock_patch,
    preflight_mod_dependency_lock_patch, preflight_mod_dependency_lock_patch_with_options,
};
pub use mod_hot_reload_plan::{
    AffectedModRecord, AssetInvalidationReason, ColdRestartReason, InvalidationAssetEntry,
    MOD_HOT_RELOAD_CHECKPOINT_DIGEST_DOMAIN, MOD_HOT_RELOAD_PLAN_DIGEST_DOMAIN,
    MOD_HOT_RELOAD_PLAN_SCHEMA_VERSION, ModChangeEvent, ModChangeEventKind, ModHotReloadPlan,
    ModHotReloadPlanOptions, ModHotReloadStrategy, ModImpactKind, RollbackAssetBaseline,
    RollbackCheckpointSummary, ShadowedModChangeEvent, plan_mod_hot_reload,
    plan_mod_hot_reload_with_options,
};
pub use mod_hot_reload_plan_delta_patch::{
    MAX_HOT_RELOAD_APPROVAL_TOKEN_LEN, MAX_HOT_RELOAD_ASSET_PATHS_PER_STEP,
    MAX_HOT_RELOAD_DEPS_PER_STEP, MAX_HOT_RELOAD_METADATA_ENTRIES, MAX_HOT_RELOAD_METADATA_KEY_LEN,
    MAX_HOT_RELOAD_METADATA_VALUE_LEN, MAX_HOT_RELOAD_MOUNT_EDGES, MAX_HOT_RELOAD_MOUNT_ID_LEN,
    MAX_HOT_RELOAD_PLAN_ID_LEN, MAX_HOT_RELOAD_STAGE_ID_LEN, MAX_HOT_RELOAD_STAGES,
    MAX_HOT_RELOAD_STEP_ID_LEN, MAX_HOT_RELOAD_STEPS_PER_STAGE, MAX_HOT_RELOAD_TAG_LEN,
    MAX_HOT_RELOAD_TAGS, MAX_HOT_RELOAD_WORKSPACE_ID_LEN, MAX_MOD_HOT_RELOAD_PLAN_DELTA_BYTES,
    MOD_HOT_RELOAD_PLAN_CONFLICT_REPORT_DIGEST_DOMAIN,
    MOD_HOT_RELOAD_PLAN_DELTA_DIAGNOSTIC_DIGEST_DOMAIN,
    MOD_HOT_RELOAD_PLAN_DELTA_PATCH_DIGEST_DOMAIN, MOD_HOT_RELOAD_PLAN_DELTA_PAYLOAD_DIGEST_DOMAIN,
    MOD_HOT_RELOAD_PLAN_DELTA_ROLLBACK_DIGEST_DOMAIN, MOD_HOT_RELOAD_PLAN_DELTA_SCHEMA_VERSION,
    MOD_HOT_RELOAD_PLAN_DELTA_VERIFICATION_DIGEST_DOMAIN,
    MOD_HOT_RELOAD_PLAN_SNAPSHOT_DIGEST_DOMAIN, ModHotReloadCheckpointPolicy,
    ModHotReloadCheckpointPolicyDelta, ModHotReloadExecutionStrategy, ModHotReloadMountEdge,
    ModHotReloadMountEdgeDelta, ModHotReloadPlanAuditSummary, ModHotReloadPlanConflictItem,
    ModHotReloadPlanConflictKind, ModHotReloadPlanConflictReport,
    ModHotReloadPlanDeltaApplyOutcome, ModHotReloadPlanDeltaDiagnostic,
    ModHotReloadPlanDeltaDiagnosticCode, ModHotReloadPlanDeltaDiagnosticReport,
    ModHotReloadPlanDeltaDiagnosticSeverity, ModHotReloadPlanDeltaDiagnosticSummary,
    ModHotReloadPlanDeltaError, ModHotReloadPlanDeltaOpKind, ModHotReloadPlanDeltaPatch,
    ModHotReloadPlanDeltaPreflightOptions, ModHotReloadPlanDeltaRollbackPlan,
    ModHotReloadPlanDeltaStats, ModHotReloadPlanDeltaVerificationReport, ModHotReloadPlanSnapshot,
    ModHotReloadPlanSnapshotBuilder, ModHotReloadProtectedModDelta,
    ModHotReloadProtectedStageDelta, ModHotReloadStageDelta, ModHotReloadStagePhase,
    ModHotReloadStageSpec, ModHotReloadStepKind, ModHotReloadStepSpec, ModHotReloadStrategyDelta,
    apply_mod_hot_reload_plan_delta, apply_mod_hot_reload_plan_delta_cloned,
    apply_mod_hot_reload_plan_delta_cloned_with_options, apply_mod_hot_reload_plan_delta_rollback,
    apply_mod_hot_reload_plan_delta_rollback_cloned, apply_mod_hot_reload_plan_delta_with_options,
    build_mod_hot_reload_plan_rollback_plan, detect_mod_hot_reload_plan_patch_conflicts,
    diagnose_mod_hot_reload_plan_delta, diagnose_mod_hot_reload_plan_delta_with_options,
    plan_mod_hot_reload_plan_delta, plan_mod_hot_reload_plan_delta_with_rollback,
    preflight_mod_hot_reload_plan_delta, preflight_mod_hot_reload_plan_delta_with_options,
    validate_hot_reload_approval_token, validate_hot_reload_digest_hex,
    validate_hot_reload_plan_id, validate_hot_reload_stage_id, validate_hot_reload_step_id,
    validate_hot_reload_workspace_id, verify_mod_hot_reload_plan_delta,
    verify_mod_hot_reload_plan_delta_with_options,
};
pub use mod_i18n_overlay::{
    BaseI18nCatalog, DEFAULT_FALLBACK_LOCALE, I18nAuditDiagnostic, I18nDiagnosticKind,
    I18nDiagnosticSeverity, I18nEntrySource, I18nLayerOrigin, I18nMergeOptions, I18nOverlayError,
    I18nOverrideConflict, MAX_I18N_KEY_LEN, MAX_I18N_LOCALE_LEN, MOD_I18N_OVERLAY_DIGEST_DOMAIN,
    MOD_I18N_OVERLAY_SCHEMA_VERSION, MergedI18nEntry, ModI18nOverlay, ModI18nOverlaySnapshot,
    ResolvedI18nLookup, build_locale_fallback_chain, extract_named_placeholders,
    merge_mod_i18n_overlays, merge_mod_i18n_overlays_for_active_mods, normalize_locale_tag,
    validate_i18n_key,
};
pub use mod_i18n_overlay_delta_patch::{
    MAX_MOD_I18N_OVERLAY_DELTA_BYTES, MOD_I18N_OVERLAY_DELTA_DIAGNOSTIC_DIGEST_DOMAIN,
    MOD_I18N_OVERLAY_DELTA_PATCH_DIGEST_DOMAIN, MOD_I18N_OVERLAY_DELTA_PAYLOAD_DIGEST_DOMAIN,
    MOD_I18N_OVERLAY_DELTA_ROLLBACK_DIGEST_DOMAIN, MOD_I18N_OVERLAY_DELTA_SCHEMA_VERSION,
    MOD_I18N_OVERLAY_DELTA_VERIFICATION_DIGEST_DOMAIN, MOD_I18N_OVERLAY_MANIFEST_DIGEST_DOMAIN,
    ModI18nEntryDelta, ModI18nLayerDelta, ModI18nOverlayDeltaApplyOutcome,
    ModI18nOverlayDeltaDiagnostic, ModI18nOverlayDeltaDiagnosticCode,
    ModI18nOverlayDeltaDiagnosticReport, ModI18nOverlayDeltaDiagnosticSeverity,
    ModI18nOverlayDeltaDiagnosticSummary, ModI18nOverlayDeltaError, ModI18nOverlayDeltaOpKind,
    ModI18nOverlayDeltaPatch, ModI18nOverlayDeltaPreflightOptions, ModI18nOverlayDeltaRollbackPlan,
    ModI18nOverlayDeltaStats, ModI18nOverlayDeltaVerificationReport, ModI18nOverlayLayer,
    ModI18nOverlayManifest, ModI18nOverlayManifestBuilder, ModI18nProtectionDelta,
    ModI18nProtectionScope, apply_mod_i18n_overlay_delta, apply_mod_i18n_overlay_delta_cloned,
    apply_mod_i18n_overlay_delta_cloned_with_options, apply_mod_i18n_overlay_delta_rollback,
    apply_mod_i18n_overlay_delta_rollback_cloned, apply_mod_i18n_overlay_delta_with_options,
    diagnose_mod_i18n_overlay_delta, diagnose_mod_i18n_overlay_delta_with_options,
    plan_mod_i18n_overlay_delta, validate_locked_namespace, validate_manifest_identifier,
    verify_mod_i18n_overlay_delta, verify_mod_i18n_overlay_delta_with_options,
};
pub use mod_load_order_delta_patch::{
    MAX_MOD_LOAD_ORDER_DELTA_BYTES, MOD_LOAD_ORDER_DELTA_DIAGNOSTIC_DIGEST_DOMAIN,
    MOD_LOAD_ORDER_DELTA_PATCH_DIGEST_DOMAIN, MOD_LOAD_ORDER_DELTA_ROLLBACK_DIGEST_DOMAIN,
    MOD_LOAD_ORDER_DELTA_SCHEMA_VERSION, MOD_LOAD_ORDER_DELTA_VERIFICATION_DIGEST_DOMAIN,
    MOD_LOAD_ORDER_MANIFEST_DIGEST_DOMAIN, ModLoadOrderDeltaApplyOutcome,
    ModLoadOrderDeltaDiagnostic, ModLoadOrderDeltaDiagnosticCode,
    ModLoadOrderDeltaDiagnosticReport, ModLoadOrderDeltaDiagnosticSeverity,
    ModLoadOrderDeltaDiagnosticSummary, ModLoadOrderDeltaError, ModLoadOrderDeltaOpKind,
    ModLoadOrderDeltaPatch, ModLoadOrderDeltaPreflightOptions, ModLoadOrderDeltaRollbackPlan,
    ModLoadOrderDeltaStats, ModLoadOrderDeltaVerificationReport, ModLoadOrderEntry,
    ModLoadOrderEntryDelta, ModLoadOrderManifest, ModLoadOrderManifestBuilder,
    ModLoadOrderPinPolicy, ModOverrideConflictPolicy, apply_mod_load_order_delta,
    apply_mod_load_order_delta_cloned, apply_mod_load_order_delta_cloned_with_options,
    apply_mod_load_order_delta_rollback, apply_mod_load_order_delta_rollback_cloned,
    apply_mod_load_order_delta_with_options, diagnose_mod_load_order_delta,
    diagnose_mod_load_order_delta_with_options, plan_mod_load_order_delta,
    validate_load_order_profile_id, verify_mod_load_order_delta,
    verify_mod_load_order_delta_with_options,
};
pub use mod_manifest::{
    MAX_ACTIVE_MODS, MAX_MOD_ID_LEN, MAX_MOD_MANIFEST_BYTES, MIN_MOD_ID_LEN,
    MOD_MANIFEST_FILE_NAME, MOD_MANIFEST_SCHEMA_VERSION, ModCapability, ModDependency,
    ModDiagnostic, ModDiagnosticCode, ModFileDigest, ModGameCompat, ModId, ModIntegrityAlgorithm,
    ModIntegrityManifest, ModIntegrityReport, ModLoadOrder, ModManifest, ModResolutionResult,
    ModSemVer, ModValidationOptions, ModValidationReport, ModVersionReq, RESERVED_MOD_EXACT_PATHS,
    RESERVED_MOD_PREFIXES, ScriptBackendKind, ScriptEntrySpec, ScriptStage, blake3_hex,
    build_mod_integrity_manifest, is_reserved_mod_path, is_valid_hex_digest, is_valid_mod_id,
    resolve_mod_load_order, sha256_bytes, sha256_hex, validate_mod_manifest, verify_mod_directory,
};
pub use mod_manifest_lockfile::{
    MAX_MOD_LOCKFILE_BYTES, MOD_LOCKFILE_DIFF_DIGEST_DOMAIN, MOD_LOCKFILE_MOD_DIGEST_DOMAIN,
    MOD_LOCKFILE_VERIFICATION_DIGEST_DOMAIN, MOD_MANIFEST_LOCKFILE_DIGEST_DOMAIN,
    MOD_MANIFEST_LOCKFILE_SCHEMA_VERSION, ModLockedAssetEntry, ModLockedModEntry,
    ModLockfileAssetChangeKind, ModLockfileAssetDiffEntry, ModLockfileDiagnostic,
    ModLockfileDiffReport, ModLockfileError, ModLockfileModChangeKind, ModLockfileModDiffEntry,
    ModLockfileModInput, ModLockfileObservedMod, ModLockfileVerificationReport,
    ModLockfileVerificationStatus, ModLockfileVerifyOptions, ModLockfileViolationKind,
    ModManifestLockfile, build_mod_lockfile, build_mod_lockfile_from_plan, diff_mod_lockfiles,
    verify_mod_lockfile, verify_mod_lockfile_with_options,
};
pub use mod_manifest_lockfile_delta_patch::{
    MAX_MOD_LOCKFILE_APPROVAL_TOKEN_LEN, MAX_MOD_LOCKFILE_ASSETS_PER_MOD,
    MAX_MOD_LOCKFILE_DEPS_PER_MOD, MAX_MOD_LOCKFILE_ENTRIES, MAX_MOD_LOCKFILE_METADATA_ENTRIES,
    MAX_MOD_LOCKFILE_METADATA_KEY_LEN, MAX_MOD_LOCKFILE_METADATA_VALUE_LEN,
    MAX_MOD_LOCKFILE_SOURCE_URI_LEN, MAX_MOD_LOCKFILE_TAG_LEN, MAX_MOD_LOCKFILE_TAGS,
    MAX_MOD_LOCKFILE_WORKSPACE_ID_LEN, MAX_MOD_MANIFEST_LOCKFILE_DELTA_BYTES,
    MOD_MANIFEST_LOCKFILE_CONFLICT_REPORT_DIGEST_DOMAIN,
    MOD_MANIFEST_LOCKFILE_DELTA_DIAGNOSTIC_DIGEST_DOMAIN,
    MOD_MANIFEST_LOCKFILE_DELTA_PATCH_DIGEST_DOMAIN,
    MOD_MANIFEST_LOCKFILE_DELTA_PAYLOAD_DIGEST_DOMAIN,
    MOD_MANIFEST_LOCKFILE_DELTA_ROLLBACK_DIGEST_DOMAIN, MOD_MANIFEST_LOCKFILE_DELTA_SCHEMA_VERSION,
    MOD_MANIFEST_LOCKFILE_DELTA_VERIFICATION_DIGEST_DOMAIN,
    MOD_MANIFEST_LOCKFILE_SNAPSHOT_DIGEST_DOMAIN, ModLockfileAssetChecksum,
    ModLockfileCompatConstraint, ModLockfileDependencyRef, ModLockfileEngineVersionDelta,
    ModLockfileProtectedModDelta, ModLockfileSignatureStatus, ModLockfileSourceKind,
    ModLockfileSourceRecord, ModManifestLockLevel, ModManifestLockfileAuditSummary,
    ModManifestLockfileConflictItem, ModManifestLockfileConflictKind,
    ModManifestLockfileConflictReport, ModManifestLockfileDeltaApplyOutcome,
    ModManifestLockfileDeltaDiagnostic, ModManifestLockfileDeltaDiagnosticCode,
    ModManifestLockfileDeltaDiagnosticReport, ModManifestLockfileDeltaDiagnosticSeverity,
    ModManifestLockfileDeltaDiagnosticSummary, ModManifestLockfileDeltaError,
    ModManifestLockfileDeltaOpKind, ModManifestLockfileDeltaPatch,
    ModManifestLockfileDeltaPreflightOptions, ModManifestLockfileDeltaRollbackPlan,
    ModManifestLockfileDeltaStats, ModManifestLockfileDeltaVerificationReport,
    ModManifestLockfileEntry, ModManifestLockfileEntryDelta, ModManifestLockfileSnapshot,
    ModManifestLockfileSnapshotBuilder, apply_mod_manifest_lockfile_delta,
    apply_mod_manifest_lockfile_delta_cloned,
    apply_mod_manifest_lockfile_delta_cloned_with_options,
    apply_mod_manifest_lockfile_delta_rollback, apply_mod_manifest_lockfile_delta_rollback_cloned,
    apply_mod_manifest_lockfile_delta_with_options, build_mod_manifest_lockfile_rollback_plan,
    detect_mod_manifest_lockfile_patch_conflicts, diagnose_mod_manifest_lockfile_delta,
    diagnose_mod_manifest_lockfile_delta_with_options, plan_mod_manifest_lockfile_delta,
    plan_mod_manifest_lockfile_delta_with_rollback, preflight_mod_manifest_lockfile_delta,
    preflight_mod_manifest_lockfile_delta_with_options, validate_mod_lockfile_approval_token,
    validate_mod_lockfile_checksum_hex, validate_mod_lockfile_source_uri,
    validate_mod_lockfile_workspace_id, verify_mod_manifest_lockfile_delta,
    verify_mod_manifest_lockfile_delta_with_options,
};
pub use mod_overlay_diff::{
    AssetOverlayOwnership, AssetShadowConflict, AssetShadowKind, MOD_OVERLAY_AUDIT_DIGEST_DOMAIN,
    MOD_OVERLAY_AUDIT_SCHEMA_VERSION, MOD_OVERLAY_DIFF_DIGEST_DOMAIN,
    MOD_OVERLAY_DIFF_SCHEMA_VERSION, ModLayerDelta, ModLayerDeltaKind, ModOverlayDiffReport,
    ModOverlaySnapshot, ModOverlayStats, OverlayAssetChange, OverlayAssetChangeKind,
    OverlayLayerKind, OverlayLayerRef, audit_mod_overlay_stack, audit_mod_stack_snapshot,
    audit_virtual_mount_stack, diff_mod_stacks, diff_virtual_mount_stacks,
};
pub use mod_overlay_diff_delta_patch::{
    DEFAULT_MAX_ALLOWED_OVERLAY_CONFLICTS, MAX_MOD_OVERLAY_DIFF_DELTA_BYTES,
    MAX_OVERLAY_APPROVAL_TOKEN_LEN, MAX_OVERLAY_ASSET_PATH_LEN, MAX_OVERLAY_ASSETS,
    MAX_OVERLAY_CONFLICTS, MAX_OVERLAY_CONTENDING_MODS_PER_CONFLICT, MAX_OVERLAY_LAYERS,
    MAX_OVERLAY_LOCKED_MOUNT_IDS, MAX_OVERLAY_MOUNT_ID_LEN, MAX_OVERLAY_PATCH_ID_LEN,
    MAX_OVERLAY_PATH_PREFIX_LEN, MAX_OVERLAY_PROTECTED_PATH_PREFIXES,
    MAX_OVERLAY_SHADOWED_LAYERS_PER_ASSET, MAX_OVERLAY_WORKSPACE_ID_LEN,
    MOD_OVERLAY_DIFF_CONFLICT_REPORT_DIGEST_DOMAIN,
    MOD_OVERLAY_DIFF_DELTA_DIAGNOSTIC_DIGEST_DOMAIN, MOD_OVERLAY_DIFF_DELTA_PATCH_DIGEST_DOMAIN,
    MOD_OVERLAY_DIFF_DELTA_PAYLOAD_DIGEST_DOMAIN, MOD_OVERLAY_DIFF_DELTA_ROLLBACK_DIGEST_DOMAIN,
    MOD_OVERLAY_DIFF_DELTA_SCHEMA_VERSION, MOD_OVERLAY_DIFF_DELTA_VERIFICATION_DIGEST_DOMAIN,
    MOD_OVERLAY_DIFF_SNAPSHOT_DIGEST_DOMAIN, ModOverlayConflictPolicy, ModOverlayDiffApplyOptions,
    ModOverlayDiffApplyOutcome, ModOverlayDiffApplyStatus, ModOverlayDiffConflict,
    ModOverlayDiffConflictKind, ModOverlayDiffConflictReport, ModOverlayDiffDeltaPatch,
    ModOverlayDiffDeltaPatchError, ModOverlayDiffDeltaPayload, ModOverlayDiffDeltaStats,
    ModOverlayDiffDiagnosticReport, ModOverlayDiffIssue, ModOverlayDiffIssueCode,
    ModOverlayDiffPreflightReport, ModOverlayDiffPreflightStatus, ModOverlayDiffRollbackPlan,
    ModOverlayDiffSnapshot, ModOverlayDiffSnapshotBuilder, ModOverlayDiffVerificationReport,
    ModOverlaySourceAuditDigestChange, apply_mod_overlay_diff_delta,
    apply_mod_overlay_diff_delta_cloned, apply_mod_overlay_diff_delta_cloned_with_options,
    apply_mod_overlay_diff_delta_rollback, apply_mod_overlay_diff_delta_rollback_cloned,
    apply_mod_overlay_diff_delta_rollback_cloned_with_options,
    apply_mod_overlay_diff_delta_rollback_with_options, apply_mod_overlay_diff_delta_with_options,
    build_mod_overlay_diff_rollback_plan, detect_mod_overlay_diff_patch_conflicts,
    diagnose_mod_overlay_diff_delta, diagnose_mod_overlay_diff_delta_with_options,
    plan_mod_overlay_diff_delta, plan_mod_overlay_diff_delta_with_rollback,
    preflight_mod_overlay_diff_delta, preflight_mod_overlay_diff_delta_with_options,
    validate_overlay_approval_token, validate_overlay_content_blake3_hex, validate_overlay_diff_id,
    validate_overlay_mount_id, validate_overlay_protected_prefix, verify_mod_overlay_diff_delta,
    verify_mod_overlay_diff_delta_with_options,
};
pub use mod_profile_delta_patch::{
    MAX_MOD_PROFILE_DELTA_BYTES, MAX_MOD_PROFILE_DESCRIPTION_LEN, MAX_MOD_PROFILE_ID_LEN,
    MAX_MOD_PROFILE_METADATA_ENTRIES, MAX_MOD_PROFILE_METADATA_KEY_LEN,
    MAX_MOD_PROFILE_METADATA_VALUE_LEN, MAX_MOD_PROFILE_NAME_LEN, MAX_MOD_PROFILE_OVERRIDE_KEY_LEN,
    MAX_MOD_PROFILE_OVERRIDE_VALUE_LEN, MAX_MOD_PROFILE_OVERRIDES_PER_MOD, MAX_MOD_PROFILE_TAG_LEN,
    MAX_MOD_PROFILE_TAGS, MAX_MOD_PROFILE_WORKSPACE_ID_LEN, MAX_MOD_PROFILES_PER_SET,
    MAX_MODS_PER_PROFILE, MOD_PROFILE_DELTA_DIAGNOSTIC_DIGEST_DOMAIN,
    MOD_PROFILE_DELTA_PATCH_DIGEST_DOMAIN, MOD_PROFILE_DELTA_PAYLOAD_DIGEST_DOMAIN,
    MOD_PROFILE_DELTA_ROLLBACK_DIGEST_DOMAIN, MOD_PROFILE_DELTA_SCHEMA_VERSION,
    MOD_PROFILE_DELTA_VERIFICATION_DIGEST_DOMAIN, MOD_PROFILE_SET_SNAPSHOT_DIGEST_DOMAIN,
    ModProfileCoreModDelta, ModProfileCoreModDeltaOp, ModProfileDeltaApplyOutcome,
    ModProfileDeltaDiagnostic, ModProfileDeltaDiagnosticCode, ModProfileDeltaDiagnosticReport,
    ModProfileDeltaDiagnosticSeverity, ModProfileDeltaDiagnosticSummary, ModProfileDeltaError,
    ModProfileDeltaOpKind, ModProfileDeltaPatch, ModProfileDeltaPreflightOptions,
    ModProfileDeltaRollbackPlan, ModProfileDeltaStats, ModProfileDeltaVerificationReport,
    ModProfileModEntry, ModProfileProtectionPolicy, ModProfileRecord, ModProfileRecordDelta,
    ModProfileRecordDeltaOp, ModProfileScalarDelta, ModProfileSetSnapshot,
    ModProfileSetSnapshotBuilder, apply_mod_profile_delta, apply_mod_profile_delta_cloned,
    apply_mod_profile_delta_cloned_with_options, apply_mod_profile_delta_rollback,
    apply_mod_profile_delta_rollback_cloned, apply_mod_profile_delta_with_options,
    build_mod_profile_rollback_plan, diagnose_mod_profile_delta,
    diagnose_mod_profile_delta_with_options, plan_mod_profile_delta,
    plan_mod_profile_delta_with_rollback, preflight_mod_profile_delta,
    preflight_mod_profile_delta_with_options, validate_mod_profile_id,
    validate_mod_profile_override_key, validate_mod_profile_workspace_id, verify_mod_profile_delta,
    verify_mod_profile_delta_with_options,
};
pub use mod_quarantine_delta_patch::{
    MAX_MOD_BLOCKLIST_ENTRIES, MAX_MOD_BLOCKLIST_RULE_ID_LEN, MAX_MOD_QUARANTINE_ACTOR_LEN,
    MAX_MOD_QUARANTINE_AFFECTED_VERSIONS, MAX_MOD_QUARANTINE_DELTA_BYTES,
    MAX_MOD_QUARANTINE_ENTRIES, MAX_MOD_QUARANTINE_ENTRY_ID_LEN,
    MAX_MOD_QUARANTINE_METADATA_ENTRIES, MAX_MOD_QUARANTINE_METADATA_KEY_LEN,
    MAX_MOD_QUARANTINE_METADATA_VALUE_LEN, MAX_MOD_QUARANTINE_REASON_LEN,
    MAX_MOD_QUARANTINE_TAG_LEN, MAX_MOD_QUARANTINE_TAGS, MAX_MOD_QUARANTINE_TARGET_VALUE_LEN,
    MAX_MOD_QUARANTINE_WORKSPACE_ID_LEN, MOD_QUARANTINE_CONFLICT_REPORT_DIGEST_DOMAIN,
    MOD_QUARANTINE_DELTA_DIAGNOSTIC_DIGEST_DOMAIN, MOD_QUARANTINE_DELTA_PATCH_DIGEST_DOMAIN,
    MOD_QUARANTINE_DELTA_PAYLOAD_DIGEST_DOMAIN, MOD_QUARANTINE_DELTA_ROLLBACK_DIGEST_DOMAIN,
    MOD_QUARANTINE_DELTA_SCHEMA_VERSION, MOD_QUARANTINE_DELTA_VERIFICATION_DIGEST_DOMAIN,
    MOD_QUARANTINE_SNAPSHOT_DIGEST_DOMAIN, ModBlocklistEnforcement, ModBlocklistEntry,
    ModBlocklistEntryDelta, ModBlocklistEntryDeltaOp, ModBlocklistScope, ModQuarantineAuditSummary,
    ModQuarantineConflictItem, ModQuarantineConflictKind, ModQuarantineConflictReport,
    ModQuarantineDeltaApplyOutcome, ModQuarantineDeltaDiagnostic, ModQuarantineDeltaDiagnosticCode,
    ModQuarantineDeltaDiagnosticReport, ModQuarantineDeltaDiagnosticSeverity,
    ModQuarantineDeltaDiagnosticSummary, ModQuarantineDeltaError, ModQuarantineDeltaOpKind,
    ModQuarantineDeltaPatch, ModQuarantineDeltaPreflightOptions, ModQuarantineDeltaRollbackPlan,
    ModQuarantineDeltaStats, ModQuarantineDeltaVerificationReport, ModQuarantineEntry,
    ModQuarantineEntryDelta, ModQuarantineEntryDeltaOp, ModQuarantineProtectedRuleDelta,
    ModQuarantineProtectedRuleDeltaOp, ModQuarantineReasonKind, ModQuarantineSeverity,
    ModQuarantineSnapshot, ModQuarantineSnapshotBuilder, ModQuarantineStatus,
    apply_mod_quarantine_delta, apply_mod_quarantine_delta_cloned,
    apply_mod_quarantine_delta_cloned_with_options, apply_mod_quarantine_delta_rollback,
    apply_mod_quarantine_delta_rollback_cloned, apply_mod_quarantine_delta_with_options,
    build_mod_quarantine_rollback_plan, detect_mod_quarantine_patch_conflicts,
    diagnose_mod_quarantine_delta, diagnose_mod_quarantine_delta_with_options,
    plan_mod_quarantine_delta, plan_mod_quarantine_delta_with_rollback,
    preflight_mod_quarantine_delta, preflight_mod_quarantine_delta_with_options,
    validate_mod_blocklist_rule_id, validate_mod_quarantine_entry_id,
    validate_mod_quarantine_workspace_id, verify_mod_quarantine_delta,
    verify_mod_quarantine_delta_with_options,
};
pub use mod_resolver::{
    MOD_RESOLVE_PLAN_DIGEST_DOMAIN, MOD_RESOLVE_PLAN_SCHEMA_VERSION,
    MOD_RESOLVE_REPORT_DIGEST_DOMAIN, ModConstraintStrength, ModLoadOrderConstraint, ModLoadPlan,
    ModLoadPlanEntry, ModResolveDiagnostic, ModResolveDiagnosticCode, ModResolveInput,
    ModResolveOptions, ModResolveReport, ModResolveSeverity, resolve_mod_manifests,
    resolve_mod_plan,
};
pub use mod_sandbox_attestation::{
    MAX_MOD_SANDBOX_ATTESTATION_BYTES, MOD_SANDBOX_ATTESTATION_BUNDLE_DIGEST_DOMAIN,
    MOD_SANDBOX_ATTESTATION_PACKAGE_DIGEST_DOMAIN, MOD_SANDBOX_ATTESTATION_SCHEMA_VERSION,
    MOD_SANDBOX_ATTESTATION_VERIFY_REPORT_DIGEST_DOMAIN, ModSandboxAttestationBundle,
    ModSandboxAttestationDecision, ModSandboxAttestationDiagnostic,
    ModSandboxAttestationDiagnosticKind, ModSandboxAttestationDiagnosticSeverity,
    ModSandboxAttestationError, ModSandboxAttestationIssueOptions,
    ModSandboxAttestationVerificationReport, ModSandboxAttestationVerifyOptions,
    ModSandboxRevocationList, audit_input_from_mod_bundle, audit_input_from_mod_delta_plan,
    compute_audit_package_digest_blake3, compute_audit_package_digest_blake3_into,
    issue_mod_sandbox_attestation, issue_mod_sandbox_attestation_for_bundle,
    issue_mod_sandbox_attestation_for_delta_plan, verify_mod_sandbox_attestation,
};
pub use mod_sandbox_attestation_delta_patch::{
    MAX_MOD_SANDBOX_ATTESTATION_DELTA_BYTES, MAX_MOD_SANDBOX_TRUST_CHAIN_DEPTH,
    MOD_SANDBOX_ATTESTATION_DELTA_DIAGNOSTIC_DIGEST_DOMAIN,
    MOD_SANDBOX_ATTESTATION_DELTA_PATCH_DIGEST_DOMAIN,
    MOD_SANDBOX_ATTESTATION_DELTA_PAYLOAD_DIGEST_DOMAIN,
    MOD_SANDBOX_ATTESTATION_DELTA_ROLLBACK_DIGEST_DOMAIN,
    MOD_SANDBOX_ATTESTATION_DELTA_SCHEMA_VERSION,
    MOD_SANDBOX_ATTESTATION_DELTA_VERIFICATION_DIGEST_DOMAIN,
    MOD_SANDBOX_TRUST_BASELINE_DIGEST_DOMAIN, ModSandboxAttestationDeltaApplyOutcome,
    ModSandboxAttestationDeltaDiagnostic, ModSandboxAttestationDeltaDiagnosticCode,
    ModSandboxAttestationDeltaDiagnosticReport, ModSandboxAttestationDeltaDiagnosticSeverity,
    ModSandboxAttestationDeltaDiagnosticSummary, ModSandboxAttestationDeltaError,
    ModSandboxAttestationDeltaOpKind, ModSandboxAttestationDeltaPatch,
    ModSandboxAttestationDeltaPreflightOptions, ModSandboxAttestationDeltaRollbackPlan,
    ModSandboxAttestationDeltaStats, ModSandboxAttestationDeltaVerificationReport,
    ModSandboxAttestationRecord, ModSandboxAttestationRecordDelta, ModSandboxRevocationDelta,
    ModSandboxRevocationEntry, ModSandboxRevocationKey, ModSandboxRevocationSeverity,
    ModSandboxRevocationTargetKind, ModSandboxSignaturePolicy, ModSandboxTrustAnchor,
    ModSandboxTrustAnchorDelta, ModSandboxTrustBaselineSnapshot,
    ModSandboxTrustBaselineSnapshotBuilder, ModSandboxTrustTier,
    apply_mod_sandbox_attestation_delta, apply_mod_sandbox_attestation_delta_cloned,
    apply_mod_sandbox_attestation_delta_cloned_with_options,
    apply_mod_sandbox_attestation_delta_rollback,
    apply_mod_sandbox_attestation_delta_rollback_cloned,
    apply_mod_sandbox_attestation_delta_with_options, diagnose_mod_sandbox_attestation_delta,
    diagnose_mod_sandbox_attestation_delta_with_options, plan_mod_sandbox_attestation_delta,
    validate_baseline_identifier, verify_mod_sandbox_attestation_delta,
    verify_mod_sandbox_attestation_delta_with_options,
};
pub use mod_sandbox_quota::{
    MAX_MOD_SANDBOX_QUOTA_BYTES, MOD_SANDBOX_AUDIT_REPORT_DIGEST_DOMAIN,
    MOD_SANDBOX_BASIS_POINTS_SCALE, MOD_SANDBOX_POLICY_DIGEST_DOMAIN,
    MOD_SANDBOX_QUOTA_SCHEMA_VERSION, ModAuditAssetEntry, ModAuditPackageInput,
    ModDeltaEntryAction, ModPackageKind, ModSandboxAuditReport, ModSandboxAuditSeverity,
    ModSandboxAuditVerdict, ModSandboxQuotaError, ModSandboxQuotaPolicy, ModSandboxQuotaPreset,
    ModSandboxUtilization, ModSandboxViolation, ModSandboxViolationKind, audit_mod_sandbox_quota,
};
pub use mod_sandbox_quota_delta_patch::{
    MAX_MOD_SANDBOX_QUOTA_DELTA_BYTES, MOD_SANDBOX_QUOTA_DELTA_DIAGNOSTIC_DIGEST_DOMAIN,
    MOD_SANDBOX_QUOTA_DELTA_PATCH_DIGEST_DOMAIN, MOD_SANDBOX_QUOTA_DELTA_ROLLBACK_DIGEST_DOMAIN,
    MOD_SANDBOX_QUOTA_DELTA_SCHEMA_VERSION, MOD_SANDBOX_QUOTA_DELTA_VERIFICATION_DIGEST_DOMAIN,
    ModSandboxQuotaDeltaApplyOutcome, ModSandboxQuotaDeltaDiagnostic,
    ModSandboxQuotaDeltaDiagnosticCode, ModSandboxQuotaDeltaDiagnosticReport,
    ModSandboxQuotaDeltaDiagnosticSeverity, ModSandboxQuotaDeltaDiagnosticSummary,
    ModSandboxQuotaDeltaError, ModSandboxQuotaDeltaPatch, ModSandboxQuotaDeltaPreflightOptions,
    ModSandboxQuotaDeltaRollbackPlan, ModSandboxQuotaDeltaSafetyCeiling, ModSandboxQuotaDeltaStats,
    ModSandboxQuotaDeltaVerificationReport, ModSandboxQuotaScalarDelta, ModSandboxQuotaScalarField,
    ModSandboxQuotaSetEntryDelta, ModSandboxQuotaSetField, ModSandboxQuotaSetOpKind,
    apply_mod_sandbox_quota_delta, apply_mod_sandbox_quota_delta_cloned,
    apply_mod_sandbox_quota_delta_cloned_with_options, apply_mod_sandbox_quota_delta_rollback,
    apply_mod_sandbox_quota_delta_rollback_cloned, apply_mod_sandbox_quota_delta_with_options,
    diagnose_mod_sandbox_quota_delta, diagnose_mod_sandbox_quota_delta_with_options,
    plan_mod_sandbox_quota_delta, validate_quota_policy_label, verify_mod_sandbox_quota_delta,
    verify_mod_sandbox_quota_delta_with_options,
};
pub use mod_save_compat_delta_patch::{
    MAX_MIGRATION_HANDLER_SYMBOL_LEN, MAX_MIGRATION_HOOK_ID_LEN,
    MAX_MOD_SAVE_COMPAT_APPROVAL_TOKEN_LEN, MAX_MOD_SAVE_COMPAT_PAYLOAD_BYTES,
    MAX_SAVE_NAMESPACE_LEN, MIN_MOD_SAVE_COMPAT_APPROVAL_TOKEN_LEN,
    MOD_SAVE_COMPAT_BPS_DENOMINATOR, MOD_SAVE_COMPAT_CONFLICT_REPORT_DIGEST_DOMAIN,
    MOD_SAVE_COMPAT_DELTA_SCHEMA_VERSION, MOD_SAVE_COMPAT_DIAGNOSTIC_DIGEST_DOMAIN,
    MOD_SAVE_COMPAT_ENTRY_DIGEST_DOMAIN, MOD_SAVE_COMPAT_PATCH_DIGEST_DOMAIN,
    MOD_SAVE_COMPAT_PAYLOAD_DIGEST_DOMAIN, MOD_SAVE_COMPAT_PREFLIGHT_DIGEST_DOMAIN,
    MOD_SAVE_COMPAT_ROLLBACK_DIGEST_DOMAIN, MOD_SAVE_COMPAT_SCHEMA_VERSION,
    MOD_SAVE_COMPAT_SNAPSHOT_DIGEST_DOMAIN, MOD_SAVE_COMPAT_VERIFICATION_DIGEST_DOMAIN,
    MigrationHookRule, MissingModStrategy, ModSaveCompatApplyOptions, ModSaveCompatApplyOutcome,
    ModSaveCompatApplyStatus, ModSaveCompatBudgetPolicy, ModSaveCompatConflictKind,
    ModSaveCompatConflictReport, ModSaveCompatDeltaPatch, ModSaveCompatDeltaPatchError,
    ModSaveCompatDeltaPayload, ModSaveCompatDeltaStats, ModSaveCompatDiagnosticReport,
    ModSaveCompatIssue, ModSaveCompatIssueCode, ModSaveCompatIssueSeverity,
    ModSaveCompatPatchConflict, ModSaveCompatPreflightReport, ModSaveCompatPreflightStatus,
    ModSaveCompatRollbackPlan, ModSaveCompatRuleEntry, ModSaveCompatSnapshot,
    ModSaveCompatSnapshotBuilder, ModSaveCompatVerificationReport, SaveSchemaVersionRange,
    apply_mod_save_compat_delta, apply_mod_save_compat_delta_cloned,
    apply_mod_save_compat_delta_cloned_with_options, apply_mod_save_compat_delta_rollback,
    apply_mod_save_compat_delta_rollback_cloned,
    apply_mod_save_compat_delta_rollback_cloned_with_options,
    apply_mod_save_compat_delta_rollback_with_options, apply_mod_save_compat_delta_with_options,
    build_mod_save_compat_rollback_plan, detect_mod_save_compat_patch_conflicts,
    diagnose_mod_save_compat_delta, diagnose_mod_save_compat_delta_with_options,
    is_valid_approval_token, is_valid_save_namespace, plan_mod_save_compat_delta,
    plan_mod_save_compat_delta_with_rollback, preflight_mod_save_compat_delta,
    preflight_mod_save_compat_delta_with_options, verify_mod_save_compat_delta,
    verify_mod_save_compat_delta_with_options,
};
pub use mod_stack::{
    ActiveModRecord, MOD_STACK_FINGERPRINT_DIGEST_DOMAIN, MOD_STACK_FINGERPRINT_SCHEMA_VERSION,
    ModFingerprintEntry, ModMountInput, ModStackController, ModStackError, ModStackFingerprint,
    ModStackFingerprintError, ModStackSnapshot,
};
pub use narrative_dialogue_delta_patch::{
    MAX_NARRATIVE_DIALOGUE_CHOICE_ID_LEN, MAX_NARRATIVE_DIALOGUE_CHOICES_PER_NODE,
    MAX_NARRATIVE_DIALOGUE_DELTA_BYTES, MAX_NARRATIVE_DIALOGUE_DESCRIPTION_LEN,
    MAX_NARRATIVE_DIALOGUE_FLAG_ID_LEN, MAX_NARRATIVE_DIALOGUE_FLAGS_PER_ELEMENT,
    MAX_NARRATIVE_DIALOGUE_GRAPH_ID_LEN, MAX_NARRATIVE_DIALOGUE_GRAPHS_PER_SET,
    MAX_NARRATIVE_DIALOGUE_METADATA_ENTRIES, MAX_NARRATIVE_DIALOGUE_METADATA_KEY_LEN,
    MAX_NARRATIVE_DIALOGUE_METADATA_VALUE_LEN, MAX_NARRATIVE_DIALOGUE_NAME_LEN,
    MAX_NARRATIVE_DIALOGUE_NODE_ID_LEN, MAX_NARRATIVE_DIALOGUE_NODES_PER_GRAPH,
    MAX_NARRATIVE_DIALOGUE_SPEAKER_ID_LEN, MAX_NARRATIVE_DIALOGUE_TAG_LEN,
    MAX_NARRATIVE_DIALOGUE_TAGS, MAX_NARRATIVE_DIALOGUE_WORKSPACE_ID_LEN,
    NARRATIVE_DIALOGUE_DELTA_DIAGNOSTIC_DIGEST_DOMAIN,
    NARRATIVE_DIALOGUE_DELTA_PATCH_DIGEST_DOMAIN, NARRATIVE_DIALOGUE_DELTA_PAYLOAD_DIGEST_DOMAIN,
    NARRATIVE_DIALOGUE_DELTA_ROLLBACK_DIGEST_DOMAIN, NARRATIVE_DIALOGUE_DELTA_SCHEMA_VERSION,
    NARRATIVE_DIALOGUE_DELTA_VERIFICATION_DIGEST_DOMAIN,
    NARRATIVE_DIALOGUE_SET_SNAPSHOT_DIGEST_DOMAIN, NarrativeDialogueChoice,
    NarrativeDialogueDeltaApplyOutcome, NarrativeDialogueDeltaDiagnostic,
    NarrativeDialogueDeltaDiagnosticCode, NarrativeDialogueDeltaDiagnosticReport,
    NarrativeDialogueDeltaDiagnosticSeverity, NarrativeDialogueDeltaDiagnosticSummary,
    NarrativeDialogueDeltaError, NarrativeDialogueDeltaOpKind, NarrativeDialogueDeltaPatch,
    NarrativeDialogueDeltaPreflightOptions, NarrativeDialogueDeltaRollbackPlan,
    NarrativeDialogueDeltaStats, NarrativeDialogueDeltaVerificationReport,
    NarrativeDialogueGraphDelta, NarrativeDialogueGraphDeltaOp, NarrativeDialogueGraphRecord,
    NarrativeDialogueNode, NarrativeDialogueNodeKind, NarrativeDialogueProtectedGraphDelta,
    NarrativeDialogueProtectedGraphDeltaOp, NarrativeDialogueProtectionPolicy,
    NarrativeDialogueScalarDelta, NarrativeDialogueSetSnapshot,
    NarrativeDialogueSetSnapshotBuilder, apply_narrative_dialogue_delta,
    apply_narrative_dialogue_delta_cloned, apply_narrative_dialogue_delta_cloned_with_options,
    apply_narrative_dialogue_delta_rollback, apply_narrative_dialogue_delta_rollback_cloned,
    apply_narrative_dialogue_delta_with_options, build_narrative_dialogue_rollback_plan,
    diagnose_narrative_dialogue_delta, diagnose_narrative_dialogue_delta_with_options,
    plan_narrative_dialogue_delta, plan_narrative_dialogue_delta_with_rollback,
    preflight_narrative_dialogue_delta, preflight_narrative_dialogue_delta_with_options,
    validate_narrative_dialogue_choice_id, validate_narrative_dialogue_flag_id,
    validate_narrative_dialogue_graph_id, validate_narrative_dialogue_loc_key,
    validate_narrative_dialogue_node_id, validate_narrative_dialogue_speaker_id,
    validate_narrative_dialogue_workspace_id, verify_narrative_dialogue_delta,
    verify_narrative_dialogue_delta_with_options,
};
pub use narrative_media_bundle::{
    LipSyncCue, LipSyncViseme, MAX_LIP_SYNC_WEIGHT_PERMILLE, MAX_NARRATIVE_KEY_LEN,
    MAX_NARRATIVE_MEDIA_BUNDLE_BYTES, MAX_NARRATIVE_MOUNT_ID_LEN,
    NARRATIVE_MEDIA_AUDIT_DIGEST_DOMAIN, NARRATIVE_MEDIA_BUNDLE_SCHEMA_VERSION,
    NARRATIVE_MEDIA_MANIFEST_DIGEST_DOMAIN, NARRATIVE_MEDIA_RESOLUTION_DIGEST_DOMAIN,
    NarrativeAuditFinding, NarrativeAuditFindingKind, NarrativeAuditOptions,
    NarrativeAuditSeverity, NarrativeAuditSeveritySummary, NarrativeFallbackPolicy,
    NarrativeLineSpec, NarrativeLocaleCoverage, NarrativeMediaAuditReport,
    NarrativeMediaBindingEntry, NarrativeMediaBundleBuilder, NarrativeMediaBundleManifest,
    NarrativeMediaError, NarrativeMediaLayerConflict, NarrativeMediaResolver, NarrativeMediaSlot,
    ResolvedNarrativeLine, SubtitleCue, validate_narrative_line_key, validate_narrative_scene_id,
    validate_narrative_virtual_path,
};
pub use narrative_media_delta_patch::{
    MAX_NARRATIVE_MEDIA_DELTA_BYTES, NARRATIVE_MEDIA_DELTA_DIAGNOSTIC_DIGEST_DOMAIN,
    NARRATIVE_MEDIA_DELTA_PATCH_DIGEST_DOMAIN, NARRATIVE_MEDIA_DELTA_ROLLBACK_DIGEST_DOMAIN,
    NARRATIVE_MEDIA_DELTA_SCHEMA_VERSION, NARRATIVE_MEDIA_DELTA_VERIFICATION_DIGEST_DOMAIN,
    NarrativeLineSpecDelta, NarrativeMediaAudioAssetDelta, NarrativeMediaBindingDelta,
    NarrativeMediaBindingKey, NarrativeMediaDeltaApplyOutcome, NarrativeMediaDeltaDiagnostic,
    NarrativeMediaDeltaDiagnosticCode, NarrativeMediaDeltaDiagnosticReport,
    NarrativeMediaDeltaDiagnosticSeverity, NarrativeMediaDeltaDiagnosticSummary,
    NarrativeMediaDeltaError, NarrativeMediaDeltaOpKind, NarrativeMediaDeltaPatch,
    NarrativeMediaDeltaRollbackPlan, NarrativeMediaDeltaStats,
    NarrativeMediaDeltaVerificationReport, apply_narrative_media_delta,
    apply_narrative_media_delta_cloned, diagnose_narrative_media_delta, plan_narrative_media_delta,
    verify_narrative_media_delta,
};
pub use narrative_quest_delta_patch::{
    MAX_NARRATIVE_QUEST_DELTA_BYTES, MAX_NARRATIVE_QUEST_FLAG_ID_LEN,
    MAX_NARRATIVE_QUEST_FLAGS_PER_ELEMENT, MAX_NARRATIVE_QUEST_ID_LEN,
    MAX_NARRATIVE_QUEST_METADATA_ENTRIES, MAX_NARRATIVE_QUEST_METADATA_KEY_LEN,
    MAX_NARRATIVE_QUEST_METADATA_VALUE_LEN, MAX_NARRATIVE_QUEST_OBJECTIVE_ID_LEN,
    MAX_NARRATIVE_QUEST_OBJECTIVES_PER_STAGE, MAX_NARRATIVE_QUEST_PREREQUISITES,
    MAX_NARRATIVE_QUEST_REWARD_TAGS, MAX_NARRATIVE_QUEST_STAGE_ID_LEN,
    MAX_NARRATIVE_QUEST_STAGES_PER_QUEST, MAX_NARRATIVE_QUEST_TAG_LEN, MAX_NARRATIVE_QUEST_TAGS,
    MAX_NARRATIVE_QUEST_TRANSITION_ID_LEN, MAX_NARRATIVE_QUEST_TRANSITIONS_PER_STAGE,
    MAX_NARRATIVE_QUEST_WORKSPACE_ID_LEN, MAX_NARRATIVE_QUESTS_PER_SET,
    NARRATIVE_QUEST_CONFLICT_REPORT_DIGEST_DOMAIN, NARRATIVE_QUEST_DELTA_DIAGNOSTIC_DIGEST_DOMAIN,
    NARRATIVE_QUEST_DELTA_PATCH_DIGEST_DOMAIN, NARRATIVE_QUEST_DELTA_PAYLOAD_DIGEST_DOMAIN,
    NARRATIVE_QUEST_DELTA_ROLLBACK_DIGEST_DOMAIN, NARRATIVE_QUEST_DELTA_SCHEMA_VERSION,
    NARRATIVE_QUEST_DELTA_VERIFICATION_DIGEST_DOMAIN, NARRATIVE_QUEST_SET_SNAPSHOT_DIGEST_DOMAIN,
    NarrativeQuestConflictItem, NarrativeQuestConflictKind, NarrativeQuestConflictReport,
    NarrativeQuestDeltaApplyOutcome, NarrativeQuestDeltaDiagnostic,
    NarrativeQuestDeltaDiagnosticCode, NarrativeQuestDeltaDiagnosticReport,
    NarrativeQuestDeltaDiagnosticSeverity, NarrativeQuestDeltaDiagnosticSummary,
    NarrativeQuestDeltaError, NarrativeQuestDeltaOpKind, NarrativeQuestDeltaPatch,
    NarrativeQuestDeltaPreflightOptions, NarrativeQuestDeltaRollbackPlan, NarrativeQuestDeltaStats,
    NarrativeQuestDeltaVerificationReport, NarrativeQuestGraphDelta, NarrativeQuestGraphDeltaOp,
    NarrativeQuestProtectedDelta, NarrativeQuestProtectedDeltaOp, NarrativeQuestScalarDelta,
    NarrativeQuestSetSnapshot, NarrativeQuestSetSnapshotBuilder, QuestGraphRecord, QuestObjective,
    QuestProtectionPolicy, QuestStage, QuestStageKind, QuestTransition,
    apply_narrative_quest_delta, apply_narrative_quest_delta_cloned,
    apply_narrative_quest_delta_cloned_with_options, apply_narrative_quest_delta_rollback,
    apply_narrative_quest_delta_rollback_cloned, apply_narrative_quest_delta_with_options,
    build_narrative_quest_rollback_plan, detect_narrative_quest_patch_conflicts,
    diagnose_narrative_quest_delta, diagnose_narrative_quest_delta_with_options,
    plan_narrative_quest_delta, plan_narrative_quest_delta_with_rollback,
    preflight_narrative_quest_delta, preflight_narrative_quest_delta_with_options,
    validate_narrative_quest_flag_id, validate_narrative_quest_id,
    validate_narrative_quest_loc_key, validate_narrative_quest_objective_id,
    validate_narrative_quest_stage_id, validate_narrative_quest_transition_id,
    validate_narrative_quest_workspace_id, verify_narrative_quest_delta,
    verify_narrative_quest_delta_with_options,
};
pub use patch_bundle::{
    AssetSnapshot, AssetSnapshotEntry, ChunkDeltaOp, ContentDigest, CookRecipeInput,
    DEFAULT_CHUNK_SIZE_BYTES, DELTA_FLAG_HAS_CHUNK_DELTAS, DELTA_FLAG_HAS_TOMBSTONE,
    DELTA_PACK_HEADER_LEN, DELTA_PACK_MAGIC, DELTA_PACK_VERSION, DeltaBuildConfig,
    DeltaPatchBundle, DeltaPatchManifest, DeltaPatchOp, DeltaPatchSummary, PatchBundleError,
    TombstoneScope, compute_cook_recipe_hash, compute_cooked_payload_hash,
    compute_deps_merkle_root,
};
pub use reload::{
    AssetReloadFailed, AssetReloaded, DEFAULT_RELOAD_DEBOUNCE_MS, DEFAULT_RELOAD_RETRY_BACKOFF_MS,
    PartitionedReadyReloads, ReloadDebounceQueue, ReloadReport, SLANG_SHADER_EXTENSION,
    is_slang_shader_path,
};
pub use scene::{
    ComponentData, ComponentRegistry, EntityBlueprint, FieldOverride, LocalId,
    PREFAB_SCHEMA_VERSION, PrefabAsset, PrefabAssetLoader, PrefabInstance, PrefabResolver,
    ResolvedEntity, ResolvedScene, SCENE_SCHEMA_VERSION, SceneAsset, SceneAssetLoader,
    SerializedFieldValue, resolve_scene,
};
pub use server::{AssetServer, AssetsPlugin};
pub use streaming::{
    AssetStreamingScheduler, BudgetAdmitOutcome, DEFAULT_MAX_BYTES_PER_STEP,
    DEFAULT_MAX_LOADS_PER_STEP, DEFAULT_MAX_RESIDENT_BYTES, EnqueueOutcome, MemoryBudgetManager,
    PriorityStreamingQueue, ResidencyTelemetrySnapshot, ResidentAsset, StreamingBudgetConfig,
    StreamingPriority, StreamingRequest, StreamingStepReport, StreamingTelemetry,
};
pub use uid::{AssetKind, AssetRef, AssetUid, normalize_asset_path};
pub use vfs::{
    AssetSource, COOK_PACK_MAGIC, COOK_PACK_VERSION, CookEntryStatus, CookOptions, CookReport,
    CookReportEntry, DevFsSource, IncrementalCookPlan, PipelineMode, ShipVfsSource, UbpkDiffEntry,
    UbpkEntryChangeKind, UbpkManifestDiff, UbpkModifiedEntry, UbpkVerificationReport,
    UbpkVerifiedEntry, cook_directory, cook_directory_incremental,
    cook_directory_incremental_to_bytes, cook_directory_to_bytes, diff_ship_vfs, diff_ubpk_bytes,
    diff_ubpk_manifests, plan_incremental_ship_cook, validate_asset_directory, verify_ubpk_bundle,
    verify_ubpk_bundle_file,
};
pub use virtual_mounts::{
    AssetConflictKind, AssetConflictRecord, DirectoryMount, MOUNT_PRIORITY_BASE,
    MOUNT_PRIORITY_DLC, MOUNT_PRIORITY_MOD, MOUNT_PRIORITY_PATCH, MemoryMount, MountConflictReport,
    MountDescriptor, MountLayerOrigin, MountLayerTier, ResolvedVirtualFile, ShipVfsMount,
    VirtualDirEntry, VirtualFileEntry, VirtualMountBackend, VirtualMountStack,
    normalize_virtual_dir_path, normalize_virtual_path,
};

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct AssetsSubsystem;

#[cfg(test)]
mod tests {
    use super::AssetsSubsystem;

    #[test]
    fn subsystem_skeleton_compiles_headless() {
        let _subsystem = AssetsSubsystem;
        let clock = unbound_engine_core::FixedTimestepClock::default();
        assert!(clock.fixed_dt() > 0.0);
    }
}

pub mod residency_budget;
pub use residency_budget::{
    AssetResidencyEntry, BudgetScope, DEFAULT_RESIDENCY_MAX_TOTAL_BYTES, EvictionCandidate,
    EvictionPlan, EvictionReason, RESIDENCY_BUDGET_STATE_HASH_DOMAIN,
    RESIDENCY_EVICTION_PLAN_HASH_DOMAIN, ResidencyBudgetConfig, ResidencyBudgetGovernor,
    ResidencyBudgetSnapshot, ResidencyError, ResidencyPriority, ResidencyUsageSummary,
};

pub mod hot_reload_cascade;
pub use hot_reload_cascade::{
    CascadeCommitReceipt, CascadeRollbackReceipt, CascadeTransactionPhase,
    CascadeTransactionSummary, HOT_RELOAD_CASCADE_PLAN_HASH_DOMAIN,
    HOT_RELOAD_CASCADE_STATE_HASH_DOMAIN, HotReloadAssetNode, HotReloadCascadeCoordinator,
    HotReloadCascadeError, HotReloadCascadeSnapshot, HotReloadDependencyGraph, ReloadAuditEntry,
    ReloadAuditEventKind, ReloadCascadeBatch, ReloadCascadePlan, ReloadCascadeStep,
    StagedAssetUpdate,
};

pub mod streaming_prefetch;
pub use streaming_prefetch::{
    DEFAULT_PREFETCH_AGING_INTERVAL_TICKS, DEFAULT_PREFETCH_BASE_RETRY_BACKOFF_TICKS,
    DEFAULT_PREFETCH_BURST_CAPACITY_BYTES, DEFAULT_PREFETCH_BYTES_PER_TICK,
    DEFAULT_PREFETCH_MAX_CONCURRENT_INFLIGHT, DEFAULT_PREFETCH_MAX_RETRIES,
    DEFAULT_PREFETCH_MAX_RETRY_BACKOFF_TICKS, PrefetchBandwidthConfig, PrefetchBandwidthScheduler,
    PrefetchCancelOutcome, PrefetchDeferReason, PrefetchDeferredItem, PrefetchDispatchItem,
    PrefetchEnqueueOutcome, PrefetchError, PrefetchInflightEntry, PrefetchPendingEntry,
    PrefetchPriorityKey, PrefetchPriorityTier, PrefetchRequest, PrefetchRetryOutcome,
    PrefetchSchedulerSnapshot, PrefetchSchedulerStats, PrefetchTickDispatchPlan,
    STREAMING_PREFETCH_PLAN_HASH_DOMAIN, STREAMING_PREFETCH_STATE_HASH_DOMAIN,
};

pub mod streaming_eviction;
pub use streaming_eviction::{
    BudgetPressureDiagnostic, BudgetPressureSeverity, DEFAULT_PROTECTED_REF_COUNT_THRESHOLD,
    DEFAULT_STREAMING_HARD_BUDGET_BYTES, DEFAULT_STREAMING_HIGH_WATERMARK_BYTES,
    DEFAULT_STREAMING_LOW_WATERMARK_BYTES, DEFAULT_STREAMING_MAX_BYTES_PER_TICK,
    DISTANCE_QUANTIZATION_SCALE, DeferredLoadRecord, EvictedAssetRecord, ResidentAssetRecord,
    STREAMING_EVICTION_PLAN_HASH_DOMAIN, STREAMING_EVICTION_STATE_HASH_DOMAIN, ScheduledLoadRecord,
    StreamingDeferReason, StreamingDispatchKey, StreamingEnqueueOutcome,
    StreamingEvictionAuditEntry, StreamingEvictionConfig, StreamingEvictionError,
    StreamingEvictionPlanner, StreamingEvictionReason, StreamingEvictionSnapshot,
    StreamingEvictionTickPlan, StreamingLoadRequest, StreamingLoadTier, quantize_distance_score,
};

pub mod asset_cook_cache;
pub use asset_cook_cache::{
    ASSET_COOK_CACHE_SCHEMA_VERSION, ASSET_COOK_CACHE_STATE_HASH_DOMAIN, AssetCookCacheError,
    AssetCookCacheIndex, AssetCookCacheSnapshot, AssetCookPlan, COOK_GC_PLAN_HASH_DOMAIN,
    COOK_PLAN_HASH_DOMAIN, COOK_RECIPE_KEY_HASH_DOMAIN, CookAssetEvaluation, CookAssetInput,
    CookBuildStep, CookCacheEntry, CookGcCandidate, CookGcCandidateReason, CookGcPlan,
    CookGcPolicy, CookInvalidationReason, CookRecipeKey, MAX_ASSET_COOK_CACHE_PAYLOAD_BYTES,
};

pub mod asset_pack_planner;
pub use asset_pack_planner::{
    ASSET_PACK_CHUNK_HASH_DOMAIN, ASSET_PACK_DIFF_HASH_DOMAIN, ASSET_PACK_MANIFEST_HASH_DOMAIN,
    ASSET_PACK_PLANNER_SCHEMA_VERSION, ASSET_PACK_PLANNER_STATE_HASH_DOMAIN, AssetChunkEntry,
    AssetChunkManifest, AssetChunkOverride, AssetDiffEntry, AssetDiffKind, AssetPackConfig,
    AssetPackDiffPlan, AssetPackPlanner, AssetPackPlannerError, AssetPackPlannerSnapshot,
    AssetSplitPart, ChunkAssetRecord, ChunkDiffEntry, ChunkDiffKind, DEFAULT_BASE_CHUNK_ID,
    DEFAULT_MAX_CHUNK_BYTES, DEFAULT_SHARED_PROMOTION_THRESHOLD, LevelRootInput,
    MAX_ASSET_PACK_PAYLOAD_BYTES, OversizedAssetPolicy, PackAssetInput, diff_pack_manifests,
};

pub mod asset_gc_planner;
pub use asset_gc_planner::{
    ASSET_GC_PLAN_HASH_DOMAIN, ASSET_GC_PLANNER_SCHEMA_VERSION, ASSET_GC_PLANNER_STATE_HASH_DOMAIN,
    AssetEntry, AssetGcPlanner, AssetGcPlannerError, AssetGcPlannerSnapshot, AssetNodeId,
    DEFAULT_GC_GRACE_WINDOW_TICKS, DEFAULT_GC_MAX_BATCH_ASSETS, DEFAULT_GC_MAX_BATCH_BYTES,
    GcCycleIsland, GcDiagnostic, GcDiagnosticCode, GcDiagnosticSeverity, GcPlan, GcPolicy,
    GcSweepReceipt,
};

pub mod mod_asset_quota_enforcer;
pub use mod_asset_quota_enforcer::{
    DEFAULT_MOD_MAX_ACTIVE_MODS, DEFAULT_MOD_MAX_FILES_PER_MOD, DEFAULT_MOD_MAX_SINGLE_FILE_BYTES,
    DEFAULT_MOD_MAX_TOTAL_BYTES_PER_MOD, DEFAULT_QUOTA_RESERVED_EXACT_PATHS,
    DEFAULT_QUOTA_RESERVED_PREFIXES, MOD_ASSET_QUOTA_ENFORCER_SCHEMA_VERSION,
    MOD_ASSET_QUOTA_ENFORCER_STATE_HASH_DOMAIN, ModAssetMountEntry, ModAssetQuotaEnforcer,
    ModAssetQuotaEnforcerSnapshot, ModAssetQuotaError, ModQuotaPolicy, ModQuotaReport,
    ModQuotaUsage, QuotaViolationKind, QuotaViolationRecord, normalize_mod_virtual_path,
};

pub mod asset_preload_manifest_planner;
pub use asset_preload_manifest_planner::{
    ASSET_PRELOAD_MANIFEST_PLANNER_STATE_HASH_DOMAIN, AssetPreloadManifestPlanner,
    PreloadAssetEntry, PreloadAssetId, PreloadBudget, PreloadPlan, PreloadPlanError,
    PreloadPriority, PreloadSlice,
};

pub mod asset_lod_tier_budget_planner;
pub use asset_lod_tier_budget_planner::{
    ASSET_LOD_TIER_BUDGET_PLANNER_STATE_HASH_DOMAIN, AssetLodTierBudgetPlanner, LodAssetDescriptor,
    LodAssetId, LodDemandSample, LodPlanSummary, LodPlannerConfig, LodTierSpec,
    LodTransitionAction,
};

pub mod asset_refcount_pin_ledger;
pub use asset_refcount_pin_ledger::{
    ASSET_REFCOUNT_PIN_LEDGER_STATE_HASH_DOMAIN, AssetRefSummary, AssetRefcountPinLedger,
    PinLeaseId, PinLeaseRecord, PinScopeId, RefCountKind, RefLedgerError,
};

pub mod asset_shader_variant_warmup_planner;
pub use asset_shader_variant_warmup_planner::{
    ASSET_SHADER_VARIANT_WARMUP_PLANNER_STATE_HASH_DOMAIN, AssetShaderVariantWarmupPlanner,
    ShaderVariantKey, ShaderVariantSpec, VariantWarmupState, WarmupFramePlan, WarmupPlanError,
    WarmupTier,
};

pub mod asset_mount_override_resolver;
pub use asset_mount_override_resolver::{
    ASSET_MOUNT_OVERRIDE_RESOLVER_STATE_HASH_DOMAIN, AssetMountOverrideResolver, MountEntryKind,
    MountOverrideError, MountResolverConfig, MountSourceId, MountSourceSpec, ResolvedAssetMount,
};

pub mod asset_bundle_delta_diff_planner;
pub use asset_bundle_delta_diff_planner::{
    ASSET_BUNDLE_DELTA_DIFF_PLANNER_STATE_HASH_DOMAIN, AssetBundleDeltaDiffPlanner,
    AssetBundleEntry, BundleDeltaError, BundleDeltaPlan, DeltaAction, DeltaBatch,
};

pub mod asset_streaming_bandwidth_cap_governor;
pub use asset_streaming_bandwidth_cap_governor::{
    ASSET_STREAMING_BANDWIDTH_CAP_GOVERNOR_STATE_HASH_DOMAIN, ApprovedAssetGrant,
    AssetStreamingBandwidthCapGovernor, BANDWIDTH_BPS_DENOMINATOR, BandwidthCapConfig,
    BandwidthCapError, BandwidthLoadRequest, BandwidthProfile, BandwidthTickReport,
    BandwidthTierSpec, DEFAULT_EMERGENCY_PRIORITY_THRESHOLD, DEFAULT_MAX_PENDING_REQUESTS,
    PRIORITY_BACKGROUND, PRIORITY_EMERGENCY, PRIORITY_HIGH, PRIORITY_NORMAL,
    PendingStreamingRequest,
};

pub mod asset_hot_reload_dependency_graph_invalidator;
pub use asset_hot_reload_dependency_graph_invalidator::{
    ASSET_HOT_RELOAD_DEPENDENCY_GRAPH_INVALIDATOR_STATE_HASH_DOMAIN,
    ASSET_HOT_RELOAD_DEPENDENCY_GRAPH_PLAN_HASH_DOMAIN, AssetDependencyDegreeStats,
    AssetHotReloadDependencyGraphInvalidator, DEFAULT_INVALIDATOR_MAX_EDGES,
    DEFAULT_INVALIDATOR_MAX_HISTORY_ENTRIES, DEFAULT_INVALIDATOR_MAX_NODES, HotReloadAssetRecord,
    HotReloadGraphStats, HotReloadInvalidationEntry, HotReloadInvalidationHistoryEntry,
    HotReloadInvalidationPlan, HotReloadInvalidatorConfig, HotReloadInvalidatorError,
    HotReloadTopologyLayer,
};

pub mod asset_lod_residency_pin_table;
pub use asset_lod_residency_pin_table::{
    ASSET_LOD_RESIDENCY_PIN_TABLE_STATE_HASH_DOMAIN, AssetLodResidencyBudgetConfig,
    AssetLodResidencyPinTable, AssetLodResidencyStats, AssetLodResidencySummary,
    BudgetEnforcementReport, LodLevelByteCost, LodRequestOutcome, LodResidencyAssetSpec,
    LodResidencyDirective, LodResidencyPinError, LodResidencyReason,
};

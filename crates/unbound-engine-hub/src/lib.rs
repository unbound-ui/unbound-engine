mod anim_cli;
mod asset_audit_cli;
mod asset_gc_audit_cli;
mod asset_graph_audit_cli;
mod bundle;
mod cas_cli;
mod crash_inspect;
mod ctl;
mod doctor;
mod i18n_cli;
mod i18n_delta_patch_cli;
mod i18n_font_audit_cli;
mod i18n_font_fallback_delta_patch_store_cli;
mod i18n_font_fallback_store_cli;
mod i18n_glossary_term_store_cli;
mod i18n_locale_catalog_delta_patch_store_cli;
mod i18n_locale_pref_store_cli;
mod i18n_plural_rule_delta_patch_store_cli;
mod i18n_subtitle_timing_delta_patch_store_cli;
mod i18n_variant_audit_cli;
mod i18n_variant_delta_patch_store_cli;
mod i18n_variant_store_cli;
pub mod json;
mod mod_audit;
mod mod_bundle_cli;
pub mod mod_capability_policy_store_cli;
mod mod_cli;
mod mod_compat_matrix_cli;
mod mod_delta_bundle_cli;
mod mod_dependency_lock_patch_store_cli;
mod mod_hot_reload_plan_delta_patch_store_cli;
mod mod_i18n_cli;
mod mod_i18n_coverage_cli;
mod mod_i18n_overlay_delta_patch_store_cli;
mod mod_load_order_delta_patch_store_cli;
mod mod_lockfile_cli;
mod mod_manifest_lockfile_delta_patch_store_cli;
mod mod_migration_cli;
mod mod_overlay_cli;
mod mod_profile_delta_patch_store_cli;
mod mod_profile_store_cli;
mod mod_quarantine_cli;
mod mod_quarantine_delta_patch_store_cli;
mod mod_resolve_cli;
mod mod_sandbox_attestation_cli;
mod mod_sandbox_attestation_delta_patch_store_cli;
mod mod_sandbox_audit_cli;
mod mod_sandbox_audit_store_cli;
mod mod_sandbox_quota_delta_patch_store_cli;
pub mod mod_save_policy_cli;
mod narrative_checkpoint_cli;
mod narrative_dialogue_delta_patch_store_cli;
mod narrative_dialogue_state_cli;
mod narrative_media_audit_cli;
mod narrative_media_bundle_cli;
mod narrative_media_delta_patch_store_cli;
mod narrative_quest_delta_patch_store_cli;
mod nav_bake;
mod package;
mod perf_regression_gate_cli;
mod qa_farm;
mod replay_diff;
mod replay_mod_audit;
mod replay_profile_cli;
mod replay_verify_cli;
mod save_migration_audit_cli;
mod scaffold;
mod snapshot_diff_cli;
mod stress;

use std::collections::BTreeSet;
use std::fmt::{self, Write as _};
use std::fs;
use std::path::{Path, PathBuf};

use unbound_engine_assets::{
    AssetBundleValidator, AssetDiagnostic, AssetError, AssetValidationOptions,
    AssetValidationReport, CookOptions, DiagnosticSeverity, ValidationIssue, ValidationMode,
    ValidationSeverity, cook_directory, validate_asset_directory,
};
use unbound_engine_core::time_machine::DesyncSearchStrategy;
use unbound_engine_input::{InputError, ReplayFile, ReplayModMismatchPolicy};

pub use crate::anim_cli::{
    ANIM_CHECK_JSON_SCHEMA_VERSION, AnimCheckDiagnostic, AnimCheckReport, AnimCheckSeverity,
    E_AG_DANGLING_REF, E_AG_DEPTH_OR_BUDGET_EXCEEDED, E_AG_NON_FINITE_FLOAT,
    E_AG_PARAM_TYPE_MISMATCH, E_AG_POSE_DAG_CYCLE, E_AG_SCHEMA_VERSION,
    E_AG_ZERO_TIME_TRANSITION_CYCLE, E_BP_DEPTH_OR_BUDGET_EXCEEDED, E_BP_DUPLICATE_RULE_ID,
    E_BP_INVALID_ACTION_TARGET, E_BP_NON_FINITE_FLOAT, E_BP_SCHEMA_VERSION,
    E_BP_STATIC_FEEDBACK_LOOP, W_AG_AMBIGUOUS_PRIORITY, W_AG_UNREACHABLE_STATE,
    anim_check_usage_text, check_anim_assets_path,
};
pub use crate::asset_audit_cli::{
    ASSET_AUDIT_INVENTORY_DIGEST_DOMAIN, ASSET_AUDIT_JSON_SCHEMA_VERSION,
    ASSET_AUDIT_REPORT_DIGEST_DOMAIN, AssetAuditCaseCollisionPath, AssetAuditDanglingReference,
    AssetAuditDuplicateContentHash, AssetAuditFinding, AssetAuditIssueKind, AssetAuditOptions,
    AssetAuditOrphanAsset, AssetAuditOutputFormat, AssetAuditReport, AssetAuditSeverity,
    MAX_ASSET_AUDIT_FILE_BYTES, MAX_ASSET_AUDIT_FILES, MAX_ASSET_AUDIT_PARSE_DEPTH,
    MAX_ASSET_AUDIT_WALK_DEPTH, asset_audit_usage_text, audit_project_assets_path,
};
pub use crate::asset_gc_audit_cli::{
    ASSET_GC_AUDIT_REPORT_HASH_DOMAIN, ASSET_GC_AUDIT_SCHEMA_VERSION, AssetGcAuditError,
    AssetGcAuditExitCode, AssetGcAuditInput, AssetGcAuditNode, AssetGcAuditOutputFormat,
    AssetGcAuditReport, AssetGcCycle, AssetGcDanglingRef, AssetGcOrphanEntry,
    MAX_ASSET_GC_AUDIT_ASSETS, MAX_ASSET_GC_AUDIT_CYCLES, MAX_ASSET_GC_AUDIT_FILE_BYTES,
    MAX_ASSET_GC_AUDIT_ROOTS, asset_gc_audit_usage_text, evaluate_asset_gc_audit,
    evaluate_asset_gc_audit_path, load_asset_gc_audit_input_from_path,
    parse_asset_gc_audit_input_json,
};
pub use crate::asset_graph_audit_cli::{
    ASSET_GRAPH_AUDIT_GRAPH_DIGEST_DOMAIN, ASSET_GRAPH_AUDIT_JSON_SCHEMA_VERSION,
    ASSET_GRAPH_AUDIT_REPORT_DIGEST_DOMAIN, AssetGraphAuditInputFormat, AssetGraphAuditOptions,
    AssetGraphAuditOutputFormat, AssetGraphAuditReport, DanglingReference, DuplicateAssetKey,
    MAX_ASSET_GRAPH_CYCLES, MAX_ASSET_GRAPH_FILE_BYTES, MAX_ASSET_GRAPH_NODES,
    MAX_ASSET_GRAPH_PARSE_DEPTH, RootBudgetReport, asset_graph_audit_usage_text,
    audit_asset_graph_bytes, audit_asset_graph_path,
};
pub use crate::bundle::{
    BUNDLE_DIFF_JSON_SCHEMA_VERSION, BUNDLE_VERIFY_JSON_SCHEMA_VERSION, BundleDiffReport,
    BundleVerifyReport, diff_bundle_paths, verify_bundle_path,
};
pub use crate::cas_cli::{
    CAS_GC_JSON_SCHEMA_VERSION, CAS_INSPECT_JSON_SCHEMA_VERSION,
    CAS_PLAN_RELOAD_JSON_SCHEMA_VERSION, CAS_VERIFY_JSON_SCHEMA_VERSION, CasGcCliReport,
    CasGcRootSet, CasInspectCliReport, ReloadMountSpec, ReloadPlanCliReport, ReloadPlanNode,
    cas_usage_text, gc_cas_dir, inspect_cas_dir, plan_hot_reload_offline,
};
pub use crate::crash_inspect::{
    CRASH_DIAGNOSTIC_FILE_NAME, CRASH_DIAGNOSTIC_SCHEMA_VERSION, CRASH_INSPECT_JSON_SCHEMA_VERSION,
    CrashBacktraceFrame, CrashDiagnosticDocument, CrashDiagnosticLayeredHash,
    CrashInputDeviceSummary, CrashInspectError, CrashInspectFailureKind, CrashInspectReport,
    CrashSymbolizationInput, CrashTailReplayInspection, CrashTailReplayMetadata,
    MAX_CRASH_DIAGNOSTIC_BYTES, SymbolizationGuidance, inspect_crash_bundle,
};
pub use crate::ctl::{
    CTL_JSON_SCHEMA_VERSION, CTL_PROTOCOL_VERSION, DEFAULT_CTL_TIMEOUT_MS, MAX_CTL_BATCH_REQUESTS,
    MAX_CTL_LINE_BYTES, run_ctl_ndjson_batch,
};
use crate::doctor::normalize_display_path;
pub use crate::doctor::{
    AssetInventory, DOCTOR_JSON_SCHEMA_VERSION, DoctorCheck, DoctorDiagnostic,
    DoctorEnvironmentSnapshot, DoctorOptions, DoctorPreflightCheck, DoctorReport, DoctorScope,
    DoctorStatus, PROJECT_MANIFEST_FILE, PROJECT_MANIFEST_SCHEMA_VERSION,
    WorkspaceInvariantsReport, run_doctor_with_options, run_project_doctor, run_workspace_doctor,
};
pub use crate::i18n_cli::{
    DEFAULT_MAX_EXPANSION_RATIO_PERMILLE, DEFAULT_MIN_BASE_CHARS_FOR_EXPANSION,
    DEFAULT_PSEUDO_EXPANSION_PERCENT, DEFAULT_PSEUDO_PAD_PATTERN, DEFAULT_PSEUDO_PREFIX,
    DEFAULT_PSEUDO_SUFFIX, E_I18N_DUPLICATE_KEY, E_I18N_EMPTY_TRANSLATION,
    E_I18N_MALFORMED_PLACEHOLDER, E_I18N_MISSING_KEY, E_I18N_PLACEHOLDER_MISMATCH,
    I18N_AUDIT_JSON_SCHEMA_VERSION, I18N_DIFF_JSON_SCHEMA_VERSION, I18N_PSEUDO_JSON_SCHEMA_VERSION,
    I18nAuditDiagnostic, I18nAuditOptions, I18nAuditReport, I18nDiagnosticSeverity, I18nDiffEntry,
    I18nDiffModifiedEntry, I18nDiffReport, I18nPseudoOptions, I18nPseudoReport,
    MAX_I18N_FILE_BYTES, W_I18N_EXCESSIVE_EXPANSION, W_I18N_ORPHAN_KEY, audit_i18n_paths,
    diff_i18n_paths, extract_placeholders, format_rfc4180_csv, generate_pseudo_i18n_csv,
    i18n_audit_usage_text, i18n_diff_usage_text, i18n_pseudo_usage_text, parse_rfc4180_csv,
    pseudolocalize_text,
};
pub use crate::i18n_delta_patch_cli::{
    I18N_DELTA_APPLY_CLI_JSON_SCHEMA_VERSION, I18N_DELTA_DIFF_CLI_JSON_SCHEMA_VERSION,
    I18N_DELTA_RECOVER_CLI_JSON_SCHEMA_VERSION, I18nDeltaApplyCliOptions, I18nDeltaApplyCliReport,
    I18nDeltaDiffCliOptions, I18nDeltaDiffCliReport, I18nDeltaFaultMode, I18nDeltaOutputFormat,
    I18nDeltaPatchEncoding, I18nDeltaPatchInputFormat, I18nDeltaRecoverCliOptions,
    I18nDeltaRecoverCliReport, I18nDeltaRecoveryOutcome, LOC_DELTA_PATCH_DIGEST_DOMAIN,
    LOC_DELTA_PATCH_SCHEMA_VERSION, LOC_ROLLBACK_JOURNAL_DIGEST_DOMAIN,
    LOC_ROLLBACK_JOURNAL_EXTENSION, LOC_ROLLBACK_JOURNAL_SCHEMA_VERSION, LOC_RON_DIGEST_DOMAIN,
    LOC_RON_SCHEMA_VERSION, LocDeltaOp, LocDeltaPatch, LocEntryModification, LocMetadataDelta,
    LocOptionalFieldDelta, LocRollbackJournal, LocRollbackJournalState, LocRonBundle, LocRonEntry,
    LocRonMetadata, MAX_I18N_DELTA_FILE_BYTES, MAX_I18N_DELTA_NESTING_DEPTH, apply_i18n_delta_cli,
    diff_i18n_delta_cli, i18n_delta_apply_usage_text, i18n_delta_diff_usage_text,
    i18n_delta_recover_usage_text, parse_loc_ron_str, recover_i18n_delta_cli,
    rollback_journal_path_for,
};
pub use crate::i18n_font_audit_cli::{
    I18N_FONT_AUDIT_BUNDLE_DIGEST_DOMAIN, I18N_FONT_AUDIT_CLI_JSON_SCHEMA_VERSION,
    I18N_FONT_RESOLVE_BUNDLE_DIGEST_DOMAIN, I18N_FONT_RESOLVE_CLI_JSON_SCHEMA_VERSION,
    I18nFontAuditCliOptions, I18nFontAuditCliReport, I18nFontAuditOutputFormat,
    I18nFontResolveCliOptions, I18nFontResolveCliReport, MAX_I18N_FONT_AUDIT_FILE_BYTES,
    MAX_I18N_FONT_AUDIT_INPUT_FILES, audit_i18n_font_cli, i18n_font_audit_usage_text,
    parse_font_registry_str, resolve_i18n_font_cli,
};
pub use crate::i18n_font_fallback_delta_patch_store_cli::{
    I18N_FONT_FALLBACK_DELTA_PATCH_ACTIVE_FILE_NAME, I18N_FONT_FALLBACK_DELTA_PATCH_BACKUP_SUFFIX,
    I18N_FONT_FALLBACK_DELTA_PATCH_BPS_SCALE, I18N_FONT_FALLBACK_DELTA_PATCH_DEFAULT_MAX_HISTORY,
    I18N_FONT_FALLBACK_DELTA_PATCH_DEFAULT_MAX_QUARANTINE,
    I18N_FONT_FALLBACK_DELTA_PATCH_FILE_EXTENSION,
    I18N_FONT_FALLBACK_DELTA_PATCH_GENESIS_CHAIN_HEX,
    I18N_FONT_FALLBACK_DELTA_PATCH_HISTORY_DIR_NAME, I18N_FONT_FALLBACK_DELTA_PATCH_MAX_CHAIN_LEN,
    I18N_FONT_FALLBACK_DELTA_PATCH_MAX_DELTAS, I18N_FONT_FALLBACK_DELTA_PATCH_MAX_HISTORY_LIMIT,
    I18N_FONT_FALLBACK_DELTA_PATCH_MAX_ID_LEN, I18N_FONT_FALLBACK_DELTA_PATCH_MAX_PAYLOAD_BYTES,
    I18N_FONT_FALLBACK_DELTA_PATCH_MAX_QUARANTINE_LIMIT,
    I18N_FONT_FALLBACK_DELTA_PATCH_MAX_TEXT_LEN, I18N_FONT_FALLBACK_DELTA_PATCH_MIN_ID_LEN,
    I18N_FONT_FALLBACK_DELTA_PATCH_QUARANTINE_DIR_NAME,
    I18N_FONT_FALLBACK_DELTA_PATCH_QUARANTINE_SUFFIX,
    I18N_FONT_FALLBACK_DELTA_PATCH_SCHEMA_VERSION,
    I18N_FONT_FALLBACK_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION,
    I18N_FONT_FALLBACK_DELTA_PATCH_STORE_DIR_NAME, I18N_FONT_FALLBACK_DELTA_PATCH_TEMP_SUFFIX,
    I18nFontEntryDelta, I18nFontFallbackApprovalToken, I18nFontFallbackDeltaFontEntry,
    I18nFontFallbackDeltaOpKind, I18nFontFallbackDeltaPatchBuildParams,
    I18nFontFallbackDeltaPatchRecord, I18nFontFallbackDeltaPatchStoreAuditOptions,
    I18nFontFallbackDeltaPatchStoreAuditReport, I18nFontFallbackDeltaPatchStoreAuditTransition,
    I18nFontFallbackDeltaPatchStoreDiffOptions, I18nFontFallbackDeltaPatchStoreDiffReport,
    I18nFontFallbackDeltaPatchStoreFileCheck, I18nFontFallbackDeltaPatchStoreHistoryItem,
    I18nFontFallbackDeltaPatchStoreInspectOptions, I18nFontFallbackDeltaPatchStoreInspectReport,
    I18nFontFallbackDeltaPatchStoreIntegrityStatus, I18nFontFallbackDeltaPatchStoreOutputFormat,
    I18nFontFallbackDeltaPatchStorePruneOptions, I18nFontFallbackDeltaPatchStorePruneReport,
    I18nFontFallbackDeltaPatchStoreVerifyOptions, I18nFontFallbackDeltaPatchStoreVerifyReport,
    I18nFontFallbackDeltaPatchSummary, I18nFontFallbackDeltaRole, I18nFontFallbackDeltaScript,
    I18nFontFallbackDeltaStats, I18nLocaleChainDelta, I18nLocaleFallbackChainDelta,
    I18nScriptChainDelta, audit_i18n_font_fallback_delta_patch_store_cli,
    compute_approval_blake3_hex, diff_i18n_font_fallback_delta_patch_store_cli,
    i18n_font_fallback_delta_patch_history_file_name,
    inspect_i18n_font_fallback_delta_patch_store_cli, parse_record_from_json,
    parse_record_from_ron, prune_i18n_font_fallback_delta_patch_store_cli,
    run_i18n_font_fallback_delta_patch_store_subcommand,
    save_i18n_font_fallback_delta_patch_record, serialize_record_to_canonical_ron,
    validate_slug_id, verify_i18n_font_fallback_delta_patch_store_cli,
};
pub use crate::i18n_font_fallback_store_cli::{
    I18N_FONT_FALLBACK_ACTIVE_FILE_NAME, I18N_FONT_FALLBACK_BACKUP_SUFFIX,
    I18N_FONT_FALLBACK_CLI_JSON_SCHEMA_VERSION, I18N_FONT_FALLBACK_CLI_REPORT_DIGEST_DOMAIN,
    I18N_FONT_FALLBACK_COVERAGE_BPS_SCALE, I18N_FONT_FALLBACK_DEFAULT_MAX_HISTORY,
    I18N_FONT_FALLBACK_DEFAULT_MAX_QUARANTINE, I18N_FONT_FALLBACK_DIFF_DIGEST_DOMAIN,
    I18N_FONT_FALLBACK_FILE_EXTENSION, I18N_FONT_FALLBACK_HISTORY_DIR_NAME,
    I18N_FONT_FALLBACK_MAX_CHAIN_LEN, I18N_FONT_FALLBACK_MAX_DIAGNOSTICS,
    I18N_FONT_FALLBACK_MAX_HISTORY_LIMIT, I18N_FONT_FALLBACK_MAX_LOCALES,
    I18N_FONT_FALLBACK_MAX_PAYLOAD_BYTES, I18N_FONT_FALLBACK_MAX_QUARANTINE_LIMIT,
    I18N_FONT_FALLBACK_MAX_SIZE_ADJUST_BPS, I18N_FONT_FALLBACK_MAX_WEIGHT_CLASS,
    I18N_FONT_FALLBACK_MIN_SIZE_ADJUST_BPS, I18N_FONT_FALLBACK_MIN_WEIGHT_CLASS,
    I18N_FONT_FALLBACK_POLICY_DIGEST_DOMAIN, I18N_FONT_FALLBACK_QUARANTINE_DIR_NAME,
    I18N_FONT_FALLBACK_QUARANTINE_SUFFIX, I18N_FONT_FALLBACK_SCHEMA_VERSION,
    I18N_FONT_FALLBACK_SNAPSHOT_DIGEST_DOMAIN, I18N_FONT_FALLBACK_STORE_DIR_NAME,
    I18N_FONT_FALLBACK_TEMP_SUFFIX, I18nFontFallbackCoverageStatus, I18nFontFallbackDiffKind,
    I18nFontFallbackEntry, I18nFontFallbackPolicyDiff, I18nFontFallbackPolicySnapshot,
    I18nFontFallbackRole, I18nFontFallbackScriptProfile, I18nFontFallbackSnapshotSummary,
    I18nFontFallbackStoreAuditOptions, I18nFontFallbackStoreAuditReport,
    I18nFontFallbackStoreAuditTransition, I18nFontFallbackStoreDiffOptions,
    I18nFontFallbackStoreDiffReport, I18nFontFallbackStoreHistoryItem,
    I18nFontFallbackStoreInspectOptions, I18nFontFallbackStoreInspectReport,
    I18nFontFallbackStoreIntegrityStatus, I18nFontFallbackStoreOutputFormat,
    I18nFontFallbackStorePruneOptions, I18nFontFallbackStorePruneReport,
    I18nFontFallbackStoreVerifyOptions, I18nFontFallbackStoreVerifyReport,
    I18nGlyphCoverageDiagnostic, I18nGlyphCoverageDiff, I18nLocaleFontPolicy,
    I18nLocaleFontPolicyDiff, MAX_I18N_FONT_FALLBACK_RON_DEPTH, audit_i18n_font_fallback_store_cli,
    compute_i18n_font_fallback_diff, compute_i18n_font_glyph_coverage_bps,
    diff_i18n_font_fallback_store_cli, i18n_font_fallback_history_file_name,
    i18n_font_fallback_store_usage_text, inspect_i18n_font_fallback_store_cli,
    parse_i18n_font_fallback_history_sequence, parse_i18n_font_fallback_snapshot_str,
    prune_i18n_font_fallback_store_cli, save_i18n_font_fallback_snapshot,
    validate_i18n_font_fallback_virtual_path, verify_i18n_font_fallback_store_cli,
};
pub use crate::i18n_glossary_term_store_cli::{
    I18N_GLOSSARY_TERM_ACTIVE_FILE_NAME, I18N_GLOSSARY_TERM_BACKUP_SUFFIX,
    I18N_GLOSSARY_TERM_CLI_JSON_SCHEMA_VERSION, I18N_GLOSSARY_TERM_CLI_REPORT_DIGEST_DOMAIN,
    I18N_GLOSSARY_TERM_DEFAULT_MAX_HISTORY, I18N_GLOSSARY_TERM_DEFAULT_MAX_QUARANTINE,
    I18N_GLOSSARY_TERM_DIFF_DIGEST_DOMAIN, I18N_GLOSSARY_TERM_ENVELOPE_DIGEST_DOMAIN,
    I18N_GLOSSARY_TERM_FILE_EXTENSION, I18N_GLOSSARY_TERM_HISTORY_DIR_NAME,
    I18N_GLOSSARY_TERM_MAX_HISTORY_LIMIT, I18N_GLOSSARY_TERM_MAX_LOCALES_PER_TERM,
    I18N_GLOSSARY_TERM_MAX_PAYLOAD_BYTES, I18N_GLOSSARY_TERM_MAX_QUARANTINE_LIMIT,
    I18N_GLOSSARY_TERM_MAX_RULES, I18N_GLOSSARY_TERM_MAX_TERMS,
    I18N_GLOSSARY_TERM_PAYLOAD_DIGEST_DOMAIN, I18N_GLOSSARY_TERM_QUARANTINE_DIR_NAME,
    I18N_GLOSSARY_TERM_QUARANTINE_SUFFIX, I18N_GLOSSARY_TERM_SCHEMA_VERSION,
    I18N_GLOSSARY_TERM_STORE_DIR_NAME, I18N_GLOSSARY_TERM_TEMP_SUFFIX,
    I18nGlossaryComplianceReview, I18nGlossaryComplianceVerdict, I18nGlossaryConsistencyRule,
    I18nGlossaryDiffKind, I18nGlossaryLockPolicy, I18nGlossaryRuleDiff, I18nGlossaryRuleKind,
    I18nGlossaryRuleSeverity, I18nGlossaryTermDiff, I18nGlossaryTermEntry,
    I18nGlossaryTermSnapshot, I18nGlossaryTermSnapshotDiff, I18nGlossaryTermSnapshotSummary,
    I18nGlossaryTermStoreAuditOptions, I18nGlossaryTermStoreAuditReport,
    I18nGlossaryTermStoreAuditTransition, I18nGlossaryTermStoreDiffOptions,
    I18nGlossaryTermStoreDiffReport, I18nGlossaryTermStoreHistoryItem,
    I18nGlossaryTermStoreInspectOptions, I18nGlossaryTermStoreInspectReport,
    I18nGlossaryTermStoreIntegrityStatus, I18nGlossaryTermStoreOutputFormat,
    I18nGlossaryTermStorePruneOptions, I18nGlossaryTermStorePruneReport,
    I18nGlossaryTermStoreVerifyOptions, I18nGlossaryTermStoreVerifyReport,
    MAX_I18N_GLOSSARY_TERM_RON_DEPTH, audit_i18n_glossary_term_store_cli,
    compute_i18n_glossary_term_diff, diff_i18n_glossary_term_store_cli,
    i18n_glossary_term_history_file_name, i18n_glossary_term_store_usage_text,
    inspect_i18n_glossary_term_store_cli, parse_i18n_glossary_term_history_sequence,
    parse_i18n_glossary_term_snapshot_str, prune_i18n_glossary_term_store_cli,
    save_i18n_glossary_term_snapshot, validate_i18n_glossary_identifier,
    verify_i18n_glossary_term_store_cli,
};
pub use crate::i18n_locale_catalog_delta_patch_store_cli::{
    I18N_LOCALE_CATALOG_DELTA_PATCH_ACTIVE_FILE_NAME,
    I18N_LOCALE_CATALOG_DELTA_PATCH_BACKUP_SUFFIX,
    I18N_LOCALE_CATALOG_DELTA_PATCH_CATALOG_DIGEST_DOMAIN,
    I18N_LOCALE_CATALOG_DELTA_PATCH_CLI_REPORT_DIGEST_DOMAIN,
    I18N_LOCALE_CATALOG_DELTA_PATCH_DEFAULT_MAX_HISTORY,
    I18N_LOCALE_CATALOG_DELTA_PATCH_DEFAULT_MAX_QUARANTINE,
    I18N_LOCALE_CATALOG_DELTA_PATCH_DIFF_DIGEST_DOMAIN,
    I18N_LOCALE_CATALOG_DELTA_PATCH_FILE_EXTENSION,
    I18N_LOCALE_CATALOG_DELTA_PATCH_HISTORY_DIR_NAME,
    I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_AUDIT_FINDINGS, I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_DELTAS,
    I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_HISTORY_LIMIT,
    I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_PATCH_ID_LEN,
    I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_PAYLOAD_BYTES,
    I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_PLACEHOLDERS,
    I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_QUARANTINE_LIMIT,
    I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_TEXT_LEN, I18N_LOCALE_CATALOG_DELTA_PATCH_MIN_PATCH_ID_LEN,
    I18N_LOCALE_CATALOG_DELTA_PATCH_PAYLOAD_DIGEST_DOMAIN,
    I18N_LOCALE_CATALOG_DELTA_PATCH_QUARANTINE_DIR_NAME,
    I18N_LOCALE_CATALOG_DELTA_PATCH_QUARANTINE_SUFFIX,
    I18N_LOCALE_CATALOG_DELTA_PATCH_SCHEMA_VERSION,
    I18N_LOCALE_CATALOG_DELTA_PATCH_SNAPSHOT_DIGEST_DOMAIN,
    I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION,
    I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_DIR_NAME, I18N_LOCALE_CATALOG_DELTA_PATCH_TEMP_SUFFIX,
    I18nLocaleCatalogDeltaAuditFinding, I18nLocaleCatalogDeltaAuditStatus,
    I18nLocaleCatalogDeltaOpKind, I18nLocaleCatalogDeltaPatchBuildParams,
    I18nLocaleCatalogDeltaPatchDiff, I18nLocaleCatalogDeltaPatchDiffChangeKind,
    I18nLocaleCatalogDeltaPatchDiffEntry, I18nLocaleCatalogDeltaPatchSnapshot,
    I18nLocaleCatalogDeltaPatchStats, I18nLocaleCatalogDeltaPatchStoreAuditOptions,
    I18nLocaleCatalogDeltaPatchStoreAuditReport, I18nLocaleCatalogDeltaPatchStoreAuditTransition,
    I18nLocaleCatalogDeltaPatchStoreDiffOptions, I18nLocaleCatalogDeltaPatchStoreDiffReport,
    I18nLocaleCatalogDeltaPatchStoreFileCheck, I18nLocaleCatalogDeltaPatchStoreHistoryItem,
    I18nLocaleCatalogDeltaPatchStoreInspectOptions, I18nLocaleCatalogDeltaPatchStoreInspectReport,
    I18nLocaleCatalogDeltaPatchStoreIntegrityStatus, I18nLocaleCatalogDeltaPatchStoreOutputFormat,
    I18nLocaleCatalogDeltaPatchStorePruneOptions, I18nLocaleCatalogDeltaPatchStorePruneReport,
    I18nLocaleCatalogDeltaPatchStoreVerifyOptions, I18nLocaleCatalogDeltaPatchStoreVerifyReport,
    I18nLocaleCatalogDeltaPatchSummary, I18nLocaleCatalogDeltaPreflightAudit,
    I18nLocaleMessageDelta, I18nLocaleMessageProtectionPolicy, I18nLocaleMessageRecord,
    I18nLocaleMessageStatus, I18nLocalePlaceholderType, I18nLocalePluralCategory,
    MAX_I18N_LOCALE_CATALOG_DELTA_PATCH_RON_DEPTH, audit_i18n_locale_catalog_delta_patch_store_cli,
    compute_i18n_locale_catalog_delta_patch_diff, diff_i18n_locale_catalog_delta_patch_store_cli,
    i18n_locale_catalog_delta_patch_history_file_name,
    i18n_locale_catalog_delta_patch_store_usage_text,
    inspect_i18n_locale_catalog_delta_patch_store_cli,
    parse_i18n_locale_catalog_delta_patch_history_sequence,
    parse_i18n_locale_catalog_delta_patch_snapshot_str,
    prune_i18n_locale_catalog_delta_patch_store_cli,
    run_i18n_locale_catalog_delta_patch_store_subcommand,
    save_i18n_locale_catalog_delta_patch_snapshot,
    to_canonical_i18n_locale_catalog_delta_patch_ron, validate_i18n_locale_catalog_delta_patch_id,
    validate_i18n_locale_catalog_id, validate_i18n_locale_message_key,
    verify_i18n_locale_catalog_delta_patch_store_cli,
};
pub use crate::i18n_locale_pref_store_cli::{
    I18N_LOCALE_PREF_DEFAULT_FILE_NAME, I18N_LOCALE_PREF_DIGEST_DOMAIN,
    I18N_LOCALE_PREF_FILE_EXTENSION, I18N_LOCALE_PREF_JOURNAL_DIGEST_DOMAIN,
    I18N_LOCALE_PREF_JOURNAL_EXTENSION, I18N_LOCALE_PREF_JOURNAL_SCHEMA_VERSION,
    I18N_LOCALE_PREF_MAX_CUSTOM_FALLBACK_LOCALES, I18N_LOCALE_PREF_MAX_FONT_SCALE_PERCENT,
    I18N_LOCALE_PREF_MAX_LETTER_SPACING_MILLI_EM, I18N_LOCALE_PREF_MAX_LINE_HEIGHT_PERCENT,
    I18N_LOCALE_PREF_MAX_PAYLOAD_BYTES, I18N_LOCALE_PREF_MIN_FONT_SCALE_PERCENT,
    I18N_LOCALE_PREF_MIN_LETTER_SPACING_MILLI_EM, I18N_LOCALE_PREF_MIN_LINE_HEIGHT_PERCENT,
    I18N_LOCALE_PREF_SCHEMA_VERSION, I18N_LOCALE_PREF_STORE_CLI_JSON_SCHEMA_VERSION,
    I18nLocaleFontWeightPreference, I18nLocaleLayoutDirectionPreference,
    I18nLocalePrefAuditViolation, I18nLocalePrefDiffEntry, I18nLocalePrefDiffKind,
    I18nLocalePrefJournalState, I18nLocalePrefJournalSummary, I18nLocalePrefRecordSummary,
    I18nLocalePrefRecoveryOutcome, I18nLocalePrefRollbackJournal, I18nLocalePrefStoreAuditOptions,
    I18nLocalePrefStoreAuditReport, I18nLocalePrefStoreDiffOptions, I18nLocalePrefStoreDiffReport,
    I18nLocalePrefStoreInspectOptions, I18nLocalePrefStoreInspectReport,
    I18nLocalePrefStoreIntegrityStatus, I18nLocalePrefStoreOutputFormat,
    I18nLocalePrefStoreRecoverOptions, I18nLocalePrefStoreRecoverReport,
    I18nLocalePrefStoreVerifyOptions, I18nLocalePrefStoreVerifyReport, I18nLocalePreferenceRecord,
    I18nLocaleTypographyPreferences, audit_i18n_locale_pref_store_cli,
    compute_i18n_locale_pref_diff_entries, compute_i18n_locale_pref_digest_hex,
    compute_i18n_locale_pref_domain_digest_hex, compute_i18n_locale_pref_journal_digest_hex,
    diff_i18n_locale_pref_store_cli, i18n_locale_pref_journal_path_for,
    i18n_locale_pref_store_usage_text, inspect_i18n_locale_pref_store_cli,
    parse_i18n_locale_pref_auto_str, parse_i18n_locale_pref_journal_ron_str,
    parse_i18n_locale_pref_json_str, parse_i18n_locale_pref_ron_str,
    recover_i18n_locale_pref_store_cli, run_i18n_locale_pref_store_subcommand,
    save_i18n_locale_pref_journal, save_i18n_locale_pref_record,
    serialize_i18n_locale_pref_journal_to_canonical_ron,
    serialize_i18n_locale_pref_to_canonical_json, serialize_i18n_locale_pref_to_canonical_ron,
    validate_bcp47_locale, verify_i18n_locale_pref_store_cli,
};
pub use crate::i18n_plural_rule_delta_patch_store_cli::{
    ApplyBaselineError, I18N_PLURAL_RULE_DELTA_PATCH_ACTIVE_FILE_NAME,
    I18N_PLURAL_RULE_DELTA_PATCH_AUDIT_CHAIN_DIGEST_DOMAIN,
    I18N_PLURAL_RULE_DELTA_PATCH_BACKUP_SUFFIX,
    I18N_PLURAL_RULE_DELTA_PATCH_BASELINE_DIGEST_DOMAIN,
    I18N_PLURAL_RULE_DELTA_PATCH_CONTENT_DIGEST_DOMAIN,
    I18N_PLURAL_RULE_DELTA_PATCH_DEFAULT_MAX_HISTORY,
    I18N_PLURAL_RULE_DELTA_PATCH_DEFAULT_MAX_QUARANTINE,
    I18N_PLURAL_RULE_DELTA_PATCH_DIFF_DIGEST_DOMAIN, I18N_PLURAL_RULE_DELTA_PATCH_FILE_EXTENSION,
    I18N_PLURAL_RULE_DELTA_PATCH_GENESIS_AUDIT_HASH_HEX,
    I18N_PLURAL_RULE_DELTA_PATCH_HISTORY_DIR_NAME, I18N_PLURAL_RULE_DELTA_PATCH_MAX_AUDIT_FINDINGS,
    I18N_PLURAL_RULE_DELTA_PATCH_MAX_CONTRACTS, I18N_PLURAL_RULE_DELTA_PATCH_MAX_DELTAS,
    I18N_PLURAL_RULE_DELTA_PATCH_MAX_HISTORY_LIMIT, I18N_PLURAL_RULE_DELTA_PATCH_MAX_LOCALES,
    I18N_PLURAL_RULE_DELTA_PATCH_MAX_PAYLOAD_BYTES,
    I18N_PLURAL_RULE_DELTA_PATCH_MAX_QUARANTINE_LIMIT,
    I18N_PLURAL_RULE_DELTA_PATCH_QUARANTINE_DIR_NAME,
    I18N_PLURAL_RULE_DELTA_PATCH_QUARANTINE_SUFFIX, I18N_PLURAL_RULE_DELTA_PATCH_SCHEMA_VERSION,
    I18N_PLURAL_RULE_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION,
    I18N_PLURAL_RULE_DELTA_PATCH_STORE_DIR_NAME, I18N_PLURAL_RULE_DELTA_PATCH_TEMP_SUFFIX,
    I18nLocalePluralRuleDelta, I18nLocalePluralRuleSet, I18nPluralBaseLocaleDelta,
    I18nPluralCategory, I18nPluralIntRange, I18nPluralMetadataDelta, I18nPluralModuloCondition,
    I18nPluralPlaceholderContract, I18nPluralPlaceholderContractDelta,
    I18nPluralPlaceholderSlotSpec, I18nPluralPlaceholderValueType, I18nPluralPredicateClause,
    I18nPluralProtectedPrefixDelta, I18nPluralProtectedPrefixOpKind,
    I18nPluralRuleBaselineSnapshot, I18nPluralRuleBranch, I18nPluralRuleDeltaApprovalOptions,
    I18nPluralRuleDeltaAuditFinding, I18nPluralRuleDeltaAuditSeverity, I18nPluralRuleDeltaOpKind,
    I18nPluralRuleDeltaPatchBuildParams, I18nPluralRuleDeltaPatchDiffEntry,
    I18nPluralRuleDeltaPatchDiffKind, I18nPluralRuleDeltaPatchSnapshot,
    I18nPluralRuleDeltaPatchStats, I18nPluralRuleDeltaPatchStoreAuditOptions,
    I18nPluralRuleDeltaPatchStoreAuditReport, I18nPluralRuleDeltaPatchStoreDiffOptions,
    I18nPluralRuleDeltaPatchStoreDiffReport, I18nPluralRuleDeltaPatchStoreFileCheck,
    I18nPluralRuleDeltaPatchStoreInspectOptions, I18nPluralRuleDeltaPatchStoreInspectReport,
    I18nPluralRuleDeltaPatchStoreIntegrityStatus, I18nPluralRuleDeltaPatchStoreOutputFormat,
    I18nPluralRuleDeltaPatchStoreQuarantineOptions, I18nPluralRuleDeltaPatchStoreQuarantineReport,
    I18nPluralRuleDeltaPatchStoreReplayOptions, I18nPluralRuleDeltaPatchStoreReplayReport,
    I18nPluralRuleDeltaPatchStoreRollbackOptions, I18nPluralRuleDeltaPatchStoreRollbackReport,
    I18nPluralRuleDeltaPatchStoreVerifyOptions, I18nPluralRuleDeltaPatchStoreVerifyReport,
    I18nPluralRuleDeltaPatchSummary, I18nPluralRuleDeltaPreflightAudit,
    I18nPluralRuleDeltaPreflightVerdict, audit_i18n_plural_rule_delta_patch_store_cli,
    compute_i18n_plural_rule_delta_patch_diff, diff_i18n_plural_rule_delta_patch_store_cli,
    i18n_plural_rule_delta_patch_history_file_name, i18n_plural_rule_delta_patch_store_usage_text,
    inspect_i18n_plural_rule_delta_patch_store_cli, parse_i18n_plural_rule_baseline_auto_str,
    parse_i18n_plural_rule_baseline_from_ron, parse_i18n_plural_rule_delta_patch_history_sequence,
    parse_i18n_plural_rule_snapshot_from_ron, quarantine_i18n_plural_rule_delta_patch_store_cli,
    replay_i18n_plural_rule_delta_patch_store_cli, rollback_i18n_plural_rule_delta_patch_store_cli,
    run_i18n_plural_rule_delta_patch_store_subcommand, save_i18n_plural_rule_delta_patch_snapshot,
    serialize_i18n_plural_rule_baseline_to_canonical_ron,
    serialize_i18n_plural_rule_snapshot_to_canonical_ron, validate_i18n_plural_contract_key,
    validate_i18n_plural_locale_tag, validate_i18n_plural_placeholder_name,
    validate_i18n_plural_protected_prefix, validate_i18n_plural_rule_approval_token,
    validate_i18n_plural_rule_delta_patch_id, verify_i18n_plural_rule_delta_patch_store_cli,
    write_i18n_plural_rule_delta_patch_atomic_lf,
};
pub use crate::i18n_subtitle_timing_delta_patch_store_cli::{
    I18N_SUBTITLE_TIMING_DEFAULT_MAX_CPS_BPS, I18N_SUBTITLE_TIMING_DEFAULT_MAX_LINES,
    I18N_SUBTITLE_TIMING_DEFAULT_MIN_GAP_MS, I18N_SUBTITLE_TIMING_DELTA_PATCH_ACTIVE_FILE_NAME,
    I18N_SUBTITLE_TIMING_DELTA_PATCH_AUDIT_CHAIN_DIGEST_DOMAIN,
    I18N_SUBTITLE_TIMING_DELTA_PATCH_BACKUP_SUFFIX,
    I18N_SUBTITLE_TIMING_DELTA_PATCH_BASELINE_DIGEST_DOMAIN,
    I18N_SUBTITLE_TIMING_DELTA_PATCH_CONTENT_DIGEST_DOMAIN,
    I18N_SUBTITLE_TIMING_DELTA_PATCH_DEFAULT_MAX_HISTORY,
    I18N_SUBTITLE_TIMING_DELTA_PATCH_DEFAULT_MAX_QUARANTINE,
    I18N_SUBTITLE_TIMING_DELTA_PATCH_DIFF_DIGEST_DOMAIN,
    I18N_SUBTITLE_TIMING_DELTA_PATCH_FILE_EXTENSION,
    I18N_SUBTITLE_TIMING_DELTA_PATCH_GENESIS_AUDIT_HASH_HEX,
    I18N_SUBTITLE_TIMING_DELTA_PATCH_HISTORY_DIR_NAME,
    I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_AUDIT_FINDINGS,
    I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_DELTAS,
    I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_HISTORY_LIMIT, I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_LINES,
    I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_LIP_SYNC_CUES_PER_TRACK,
    I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_LOCKED_LOCALES,
    I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_PAYLOAD_BYTES,
    I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_PROTECTED_SCENES,
    I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_QUARANTINE_LIMIT,
    I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_SUBTITLE_CUES_PER_TRACK,
    I18N_SUBTITLE_TIMING_DELTA_PATCH_MAX_TRACKS_PER_LINE,
    I18N_SUBTITLE_TIMING_DELTA_PATCH_QUARANTINE_DIR_NAME,
    I18N_SUBTITLE_TIMING_DELTA_PATCH_QUARANTINE_SUFFIX,
    I18N_SUBTITLE_TIMING_DELTA_PATCH_SCHEMA_VERSION,
    I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION,
    I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_DIR_NAME, I18N_SUBTITLE_TIMING_DELTA_PATCH_TEMP_SUFFIX,
    I18N_SUBTITLE_TIMING_MAX_CPS_BPS_LIMIT, I18N_SUBTITLE_TIMING_MAX_LINE_COUNT,
    I18N_SUBTITLE_TIMING_MAX_LIP_SYNC_WEIGHT_PERMILLE, I18N_SUBTITLE_TIMING_MAX_MIN_GAP_MS,
    I18N_SUBTITLE_TIMING_MAX_TRACK_DURATION_MS, I18nSubtitleCueSpec,
    I18nSubtitleDefaultLocaleDelta, I18nSubtitleLipSyncCueSpec, I18nSubtitleLipSyncViseme,
    I18nSubtitleLockedLocaleDelta, I18nSubtitleProtectedSceneDelta, I18nSubtitleTimingApplyError,
    I18nSubtitleTimingBaselineSnapshot, I18nSubtitleTimingDeltaApprovalOptions,
    I18nSubtitleTimingDeltaAuditFinding, I18nSubtitleTimingDeltaAuditSeverity,
    I18nSubtitleTimingDeltaOpKind, I18nSubtitleTimingDeltaPatchBuildParams,
    I18nSubtitleTimingDeltaPatchDiffEntry, I18nSubtitleTimingDeltaPatchDiffKind,
    I18nSubtitleTimingDeltaPatchSnapshot, I18nSubtitleTimingDeltaPatchStats,
    I18nSubtitleTimingDeltaPatchStoreAuditOptions, I18nSubtitleTimingDeltaPatchStoreAuditReport,
    I18nSubtitleTimingDeltaPatchStoreDiffOptions, I18nSubtitleTimingDeltaPatchStoreDiffReport,
    I18nSubtitleTimingDeltaPatchStoreFileCheck, I18nSubtitleTimingDeltaPatchStoreInspectOptions,
    I18nSubtitleTimingDeltaPatchStoreInspectReport,
    I18nSubtitleTimingDeltaPatchStoreIntegrityStatus,
    I18nSubtitleTimingDeltaPatchStoreOutputFormat,
    I18nSubtitleTimingDeltaPatchStoreQuarantineOptions,
    I18nSubtitleTimingDeltaPatchStoreQuarantineReport,
    I18nSubtitleTimingDeltaPatchStoreReplayOptions, I18nSubtitleTimingDeltaPatchStoreReplayReport,
    I18nSubtitleTimingDeltaPatchStoreRollbackOptions,
    I18nSubtitleTimingDeltaPatchStoreRollbackReport,
    I18nSubtitleTimingDeltaPatchStoreVerifyOptions, I18nSubtitleTimingDeltaPatchStoreVerifyReport,
    I18nSubtitleTimingDeltaPatchSummary, I18nSubtitleTimingDeltaPreflightAudit,
    I18nSubtitleTimingDeltaPreflightVerdict, I18nSubtitleTimingLineDelta,
    I18nSubtitleTimingLineSpec, I18nSubtitleTimingProtectedOpKind, I18nSubtitleTrackTimingSpec,
    audit_i18n_subtitle_timing_delta_patch_store_cli,
    compute_i18n_subtitle_timing_delta_patch_diff, diff_i18n_subtitle_timing_delta_patch_store_cli,
    i18n_subtitle_timing_delta_patch_history_file_name,
    i18n_subtitle_timing_delta_patch_store_usage_text,
    inspect_i18n_subtitle_timing_delta_patch_store_cli,
    parse_i18n_subtitle_timing_baseline_auto_str, parse_i18n_subtitle_timing_baseline_from_ron,
    parse_i18n_subtitle_timing_delta_patch_history_sequence,
    parse_i18n_subtitle_timing_snapshot_from_ron,
    quarantine_i18n_subtitle_timing_delta_patch_store_cli,
    replay_i18n_subtitle_timing_delta_patch_store_cli,
    rollback_i18n_subtitle_timing_delta_patch_store_cli,
    run_i18n_subtitle_timing_delta_patch_store_subcommand,
    save_i18n_subtitle_timing_delta_patch_snapshot,
    serialize_i18n_subtitle_timing_baseline_to_canonical_ron,
    serialize_i18n_subtitle_timing_snapshot_to_canonical_ron,
    validate_i18n_subtitle_timing_approval_token, validate_i18n_subtitle_timing_delta_patch_id,
    validate_i18n_subtitle_timing_line_key, validate_i18n_subtitle_timing_locale_tag,
    validate_i18n_subtitle_timing_scene_id, verify_i18n_subtitle_timing_delta_patch_store_cli,
    write_i18n_subtitle_timing_delta_patch_atomic_lf,
};
pub use crate::i18n_variant_audit_cli::{
    CustomFallbackChainAssetOutcome, CustomFallbackChainAuditReport,
    I18N_VARIANT_AUDIT_BUNDLE_DIGEST_DOMAIN, I18N_VARIANT_AUDIT_CLI_JSON_SCHEMA_VERSION,
    I18N_VARIANT_RESOLVE_BUNDLE_DIGEST_DOMAIN, I18N_VARIANT_RESOLVE_CLI_JSON_SCHEMA_VERSION,
    I18nVariantAuditCliOptions, I18nVariantAuditCliReport, I18nVariantAuditConfig,
    I18nVariantAuditOutputFormat, I18nVariantResolveCliOptions, I18nVariantResolveCliReport,
    I18nVariantResolveEntry, MAX_I18N_VARIANT_AUDIT_CATALOG_FILES,
    MAX_I18N_VARIANT_AUDIT_FILE_BYTES, MAX_I18N_VARIANT_AUDIT_RON_DEPTH, audit_i18n_variant_cli,
    i18n_variant_audit_usage_text, parse_variant_audit_config_str, parse_variant_catalog_str,
    resolve_i18n_variant_cli,
};
pub use crate::i18n_variant_delta_patch_store_cli::{
    I18N_VARIANT_DELTA_PATCH_ACTIVE_FILE_NAME, I18N_VARIANT_DELTA_PATCH_BACKUP_SUFFIX,
    I18N_VARIANT_DELTA_PATCH_CLI_REPORT_DIGEST_DOMAIN,
    I18N_VARIANT_DELTA_PATCH_DEFAULT_MAX_HISTORY, I18N_VARIANT_DELTA_PATCH_DEFAULT_MAX_QUARANTINE,
    I18N_VARIANT_DELTA_PATCH_DIFF_DIGEST_DOMAIN, I18N_VARIANT_DELTA_PATCH_FILE_EXTENSION,
    I18N_VARIANT_DELTA_PATCH_HISTORY_DIR_NAME, I18N_VARIANT_DELTA_PATCH_MAX_AUDIT_FINDINGS,
    I18N_VARIANT_DELTA_PATCH_MAX_DELTAS, I18N_VARIANT_DELTA_PATCH_MAX_FALLBACK_CHAIN_LEN,
    I18N_VARIANT_DELTA_PATCH_MAX_HISTORY_LIMIT, I18N_VARIANT_DELTA_PATCH_MAX_PATCH_ID_LEN,
    I18N_VARIANT_DELTA_PATCH_MAX_PAYLOAD_BYTES, I18N_VARIANT_DELTA_PATCH_MAX_QUARANTINE_LIMIT,
    I18N_VARIANT_DELTA_PATCH_MIN_PATCH_ID_LEN, I18N_VARIANT_DELTA_PATCH_PAYLOAD_DIGEST_DOMAIN,
    I18N_VARIANT_DELTA_PATCH_QUARANTINE_DIR_NAME, I18N_VARIANT_DELTA_PATCH_QUARANTINE_SUFFIX,
    I18N_VARIANT_DELTA_PATCH_SCHEMA_VERSION, I18N_VARIANT_DELTA_PATCH_SNAPSHOT_DIGEST_DOMAIN,
    I18N_VARIANT_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION,
    I18N_VARIANT_DELTA_PATCH_STORE_DIR_NAME, I18N_VARIANT_DELTA_PATCH_TEMP_SUFFIX,
    I18nFallbackChainDelta, I18nRegisteredAssetDelta, I18nVariantConstraintDelta,
    I18nVariantDeltaAssetKind, I18nVariantDeltaAuditFinding, I18nVariantDeltaAuditStatus,
    I18nVariantDeltaConstraint, I18nVariantDeltaEntry, I18nVariantDeltaKey,
    I18nVariantDeltaLayerTier, I18nVariantDeltaOpKind, I18nVariantDeltaOrigin,
    I18nVariantDeltaPatchBuildParams, I18nVariantDeltaPatchDiff,
    I18nVariantDeltaPatchDiffChangeKind, I18nVariantDeltaPatchDiffEntry,
    I18nVariantDeltaPatchSnapshot, I18nVariantDeltaPatchStats,
    I18nVariantDeltaPatchStoreAuditOptions, I18nVariantDeltaPatchStoreAuditReport,
    I18nVariantDeltaPatchStoreAuditTransition, I18nVariantDeltaPatchStoreDiffOptions,
    I18nVariantDeltaPatchStoreDiffReport, I18nVariantDeltaPatchStoreFileCheck,
    I18nVariantDeltaPatchStoreHistoryItem, I18nVariantDeltaPatchStoreInspectOptions,
    I18nVariantDeltaPatchStoreInspectReport, I18nVariantDeltaPatchStoreIntegrityStatus,
    I18nVariantDeltaPatchStoreOutputFormat, I18nVariantDeltaPatchStorePruneOptions,
    I18nVariantDeltaPatchStorePruneReport, I18nVariantDeltaPatchStoreVerifyOptions,
    I18nVariantDeltaPatchStoreVerifyReport, I18nVariantDeltaPatchSummary,
    I18nVariantDeltaPlatformTarget, I18nVariantDeltaPreflightAudit, I18nVariantDeltaQualityTier,
    I18nVariantEntryDelta, MAX_I18N_VARIANT_DELTA_PATCH_RON_DEPTH,
    audit_i18n_variant_delta_patch_store_cli, compute_i18n_variant_delta_patch_diff,
    diff_i18n_variant_delta_patch_store_cli, i18n_variant_delta_patch_history_file_name,
    i18n_variant_delta_patch_store_usage_text, inspect_i18n_variant_delta_patch_store_cli,
    parse_i18n_variant_delta_patch_history_sequence, parse_i18n_variant_delta_patch_snapshot_str,
    prune_i18n_variant_delta_patch_store_cli, run_i18n_variant_delta_patch_store_subcommand,
    save_i18n_variant_delta_patch_snapshot, to_canonical_i18n_variant_delta_patch_ron,
    validate_i18n_variant_delta_patch_id, verify_i18n_variant_delta_patch_store_cli,
};
pub use crate::i18n_variant_store_cli::{
    I18N_VARIANT_ACTIVE_FILE_NAME, I18N_VARIANT_BACKUP_SUFFIX, I18N_VARIANT_CATALOG_DIGEST_DOMAIN,
    I18N_VARIANT_DIFF_DIGEST_DOMAIN, I18N_VARIANT_FILE_EXTENSION, I18N_VARIANT_HISTORY_DIR_NAME,
    I18N_VARIANT_QUARANTINE_DIR_NAME, I18N_VARIANT_QUARANTINE_SUFFIX,
    I18N_VARIANT_SNAPSHOT_DIGEST_DOMAIN, I18N_VARIANT_SNAPSHOT_SCHEMA_VERSION,
    I18N_VARIANT_STORE_CLI_JSON_SCHEMA_VERSION, I18N_VARIANT_STORE_CLI_REPORT_DIGEST_DOMAIN,
    I18N_VARIANT_STORE_COVERAGE_BPS_SCALE, I18N_VARIANT_STORE_DEFAULT_MAX_HISTORY,
    I18N_VARIANT_STORE_DEFAULT_MAX_QUARANTINE, I18N_VARIANT_STORE_DIR_NAME,
    I18N_VARIANT_STORE_MAX_ENTRIES, I18N_VARIANT_STORE_MAX_HISTORY_LIMIT,
    I18N_VARIANT_STORE_MAX_MOUNT_ID_LEN, I18N_VARIANT_STORE_MAX_PAYLOAD_BYTES,
    I18N_VARIANT_STORE_MAX_QUARANTINE_LIMIT, I18N_VARIANT_TEMP_SUFFIX, I18nVariantStoreAssetKind,
    I18nVariantStoreDiffKind, I18nVariantStoreDiffOptions, I18nVariantStoreDiffReport,
    I18nVariantStoreEntry, I18nVariantStoreEntryDiff, I18nVariantStoreHistoryItem,
    I18nVariantStoreInspectOptions, I18nVariantStoreInspectReport, I18nVariantStoreIntegrityStatus,
    I18nVariantStoreLayerTier, I18nVariantStoreLocaleCoverage, I18nVariantStoreLocaleCoverageDiff,
    I18nVariantStoreManifestDiff, I18nVariantStoreOrigin, I18nVariantStoreOutputFormat,
    I18nVariantStoreQuarantineRecord, I18nVariantStoreRecoverOptions,
    I18nVariantStoreRecoverReport, I18nVariantStoreRecoverySource, I18nVariantStoreRollbackOptions,
    I18nVariantStoreRollbackReport, I18nVariantStoreSnapshot, I18nVariantStoreSnapshotSummary,
    MAX_I18N_VARIANT_STORE_RON_DEPTH, compute_manifest_diff, diff_i18n_variant_store_cli,
    history_file_name_for_seq, i18n_variant_store_usage_text, inspect_i18n_variant_store_cli,
    parse_history_file_sequence, parse_i18n_variant_store_snapshot_str,
    recover_i18n_variant_store_cli, rollback_i18n_variant_store_cli,
    save_i18n_variant_store_snapshot,
};
use crate::json::JsonValue;
pub use crate::json::{MAX_JSON_PARSE_DEPTH, ParsedJson};
pub use crate::mod_audit::{
    MAX_BASE_CONFIG_BYTES, MAX_MOD_CONFIG_PATCH_BYTES, MOD_AUDIT_JSON_SCHEMA_VERSION,
    ModAuditActiveMod, ModAuditAppliedPatch, ModAuditCliReport, ModAuditConfigTargetReport,
    ModAuditConflictRecord, ModAuditDiagnostic, ModAuditFingerprintSummary, ModAuditOptions,
    ModAuditOriginRecord, audit_mod_stack_cli,
};
pub use crate::mod_bundle_cli::{
    MOD_BUNDLE_VERIFY_JSON_SCHEMA_VERSION, MOD_PACK_JSON_SCHEMA_VERSION,
    MOD_UNPACK_JSON_SCHEMA_VERSION, ModBundleVerifyCliReport, ModPackCliReport, ModUnpackCliReport,
    pack_mod_bundle_cli, unpack_mod_bundle_cli, verify_mod_bundle_cli,
};
pub use crate::mod_capability_policy_store_cli::{
    MAX_MOD_CAPABILITY_POLICY_PATCH_RON_DEPTH, MOD_CAPABILITY_DEFAULT_MAX_SCRIPT_CALL_DEPTH,
    MOD_CAPABILITY_DEFAULT_MAX_SCRIPT_FRAME_BUDGET_US,
    MOD_CAPABILITY_DEFAULT_MAX_SCRIPT_HEAP_BYTES, MOD_CAPABILITY_DEFAULT_MAX_SCRIPT_OPS_PER_TICK,
    MOD_CAPABILITY_POLICY_PATCH_ACTIVE_FILE_NAME, MOD_CAPABILITY_POLICY_PATCH_BACKUP_SUFFIX,
    MOD_CAPABILITY_POLICY_PATCH_DEFAULT_MAX_HISTORY,
    MOD_CAPABILITY_POLICY_PATCH_DEFAULT_MAX_QUARANTINE,
    MOD_CAPABILITY_POLICY_PATCH_DIFF_DIGEST_DOMAIN,
    MOD_CAPABILITY_POLICY_PATCH_ENVELOPE_DIGEST_DOMAIN, MOD_CAPABILITY_POLICY_PATCH_FILE_EXTENSION,
    MOD_CAPABILITY_POLICY_PATCH_HISTORY_DIR_NAME, MOD_CAPABILITY_POLICY_PATCH_MAX_BASELINE_ENTRIES,
    MOD_CAPABILITY_POLICY_PATCH_MAX_HISTORY_LIMIT, MOD_CAPABILITY_POLICY_PATCH_MAX_OPERATIONS,
    MOD_CAPABILITY_POLICY_PATCH_MAX_PAYLOAD_BYTES,
    MOD_CAPABILITY_POLICY_PATCH_MAX_QUARANTINE_LIMIT,
    MOD_CAPABILITY_POLICY_PATCH_PAYLOAD_DIGEST_DOMAIN,
    MOD_CAPABILITY_POLICY_PATCH_QUARANTINE_DIR_NAME, MOD_CAPABILITY_POLICY_PATCH_QUARANTINE_SUFFIX,
    MOD_CAPABILITY_POLICY_PATCH_SCHEMA_VERSION, MOD_CAPABILITY_POLICY_PATCH_STORE_DIR_NAME,
    MOD_CAPABILITY_POLICY_PATCH_TEMP_SUFFIX, MOD_CAPABILITY_POLICY_STORE_CLI_JSON_SCHEMA_VERSION,
    MOD_CAPABILITY_POLICY_STORE_CLI_REPORT_DIGEST_DOMAIN, ModCapabilityApprovalStatus,
    ModCapabilityBlockingFinding, ModCapabilityBudgetDelta, ModCapabilityDomainDelta,
    ModCapabilityHostApi, ModCapabilityHostApiDelta, ModCapabilityPatchOpKind,
    ModCapabilityPolicyBaselineEntry, ModCapabilityPolicyOpDiff, ModCapabilityPolicyPatchDiff,
    ModCapabilityPolicyPatchDiffKind, ModCapabilityPolicyPatchOp, ModCapabilityPolicyPatchSnapshot,
    ModCapabilityPolicyPatchSummary, ModCapabilityPolicyStoreAuditOptions,
    ModCapabilityPolicyStoreAuditReport, ModCapabilityPolicyStoreAuditTransition,
    ModCapabilityPolicyStoreDiffOptions, ModCapabilityPolicyStoreDiffReport,
    ModCapabilityPolicyStoreHistoryItem, ModCapabilityPolicyStoreInspectOptions,
    ModCapabilityPolicyStoreInspectReport, ModCapabilityPolicyStoreIntegrityStatus,
    ModCapabilityPolicyStoreOutputFormat, ModCapabilityPolicyStorePruneOptions,
    ModCapabilityPolicyStorePruneReport, ModCapabilityPolicyStoreVerifyOptions,
    ModCapabilityPolicyStoreVerifyReport, ModCapabilityPreflightAudit, ModCapabilityRiskLevel,
    ModCapabilityScopeDelta, ModCapabilityScriptBudget, ModCapabilitySetOpKind,
    audit_mod_capability_policy_store_cli, compute_mod_capability_policy_patch_diff,
    diff_mod_capability_policy_store_cli, inspect_mod_capability_policy_store_cli,
    mod_capability_policy_history_file_name, mod_capability_policy_store_usage_text,
    parse_mod_capability_policy_history_sequence, parse_mod_capability_policy_patch_snapshot_str,
    prune_mod_capability_policy_store_cli, run_mod_capability_policy_store_subcommand,
    save_mod_capability_policy_patch_snapshot, validate_capability_fs_scope,
    validate_capability_network_domain, validate_capability_policy_patch_id,
    verify_mod_capability_policy_store_cli,
};
pub use crate::mod_cli::{
    MOD_VALIDATE_JSON_SCHEMA_VERSION, MOD_VERIFY_JSON_SCHEMA_VERSION, ModValidateCliReport,
    ModVerifyCliReport, validate_mod_dir_cli, verify_mod_dir_cli,
};
pub use crate::mod_compat_matrix_cli::{
    MAX_MOD_COMPAT_FILES_PER_MOD, MAX_MOD_COMPAT_MODS, MAX_MOD_COMPAT_NESTING_DEPTH,
    MAX_MOD_COMPAT_WALK_DEPTH, MOD_COMPAT_MATRIX_INVENTORY_DIGEST_DOMAIN,
    MOD_COMPAT_MATRIX_JSON_SCHEMA_VERSION, MOD_COMPAT_MATRIX_REPORT_DIGEST_DOMAIN,
    MOD_COMPAT_MATRIX_RUNNER_STATE_DOMAIN, ModCompatFinding, ModCompatIssueKind,
    ModCompatMatrixOptions, ModCompatMatrixReport, ModCompatMatrixRunner, ModCompatModSummary,
    ModCompatOutputFormat, ModDisableRecommendation, ModPairCompatEntry, ModPairCompatStatus,
    ModVfsOverlapHotspot, analyze_mod_compat_matrix_path, mod_compat_matrix_usage_text,
};
pub use crate::mod_delta_bundle_cli::{
    MAX_MOD_DELTA_BUNDLE_CLI_FILE_BYTES, MOD_DELTA_BUNDLE_APPLY_CLI_DIGEST_DOMAIN,
    MOD_DELTA_BUNDLE_APPLY_CLI_JSON_SCHEMA_VERSION, MOD_DELTA_BUNDLE_PLAN_CLI_DIGEST_DOMAIN,
    MOD_DELTA_BUNDLE_PLAN_CLI_JSON_SCHEMA_VERSION, MOD_DELTA_BUNDLE_VERIFY_CLI_DIGEST_DOMAIN,
    MOD_DELTA_BUNDLE_VERIFY_CLI_JSON_SCHEMA_VERSION, ModDeltaBundleApplyCliOptions,
    ModDeltaBundleApplyCliReport, ModDeltaBundleArtifactFormat, ModDeltaBundleOutputFormat,
    ModDeltaBundlePlanCliOptions, ModDeltaBundlePlanCliReport, ModDeltaBundleVerifyCliOptions,
    ModDeltaBundleVerifyCliReport, apply_mod_delta_bundle_cli, mod_delta_bundle_usage_text,
    parse_mod_delta_manifest_str, parse_mod_delta_plan_str, plan_mod_delta_bundle_cli,
    verify_mod_delta_bundle_cli,
};
pub use crate::mod_dependency_lock_patch_store_cli::{
    MAX_MOD_DEPENDENCY_LOCK_PATCH_RON_DEPTH, MOD_DEPENDENCY_LOCK_PATCH_ACTIVE_FILE_NAME,
    MOD_DEPENDENCY_LOCK_PATCH_BACKUP_SUFFIX, MOD_DEPENDENCY_LOCK_PATCH_CLI_JSON_SCHEMA_VERSION,
    MOD_DEPENDENCY_LOCK_PATCH_CLI_REPORT_DIGEST_DOMAIN,
    MOD_DEPENDENCY_LOCK_PATCH_DEFAULT_MAX_HISTORY,
    MOD_DEPENDENCY_LOCK_PATCH_DEFAULT_MAX_QUARANTINE, MOD_DEPENDENCY_LOCK_PATCH_DIFF_DIGEST_DOMAIN,
    MOD_DEPENDENCY_LOCK_PATCH_ENVELOPE_DIGEST_DOMAIN, MOD_DEPENDENCY_LOCK_PATCH_FILE_EXTENSION,
    MOD_DEPENDENCY_LOCK_PATCH_HISTORY_DIR_NAME, MOD_DEPENDENCY_LOCK_PATCH_MAX_BASELINE_ENTRIES,
    MOD_DEPENDENCY_LOCK_PATCH_MAX_HISTORY_LIMIT, MOD_DEPENDENCY_LOCK_PATCH_MAX_OPERATIONS,
    MOD_DEPENDENCY_LOCK_PATCH_MAX_PAYLOAD_BYTES, MOD_DEPENDENCY_LOCK_PATCH_MAX_QUARANTINE_LIMIT,
    MOD_DEPENDENCY_LOCK_PATCH_PAYLOAD_DIGEST_DOMAIN, MOD_DEPENDENCY_LOCK_PATCH_QUARANTINE_DIR_NAME,
    MOD_DEPENDENCY_LOCK_PATCH_QUARANTINE_SUFFIX, MOD_DEPENDENCY_LOCK_PATCH_SCHEMA_VERSION,
    MOD_DEPENDENCY_LOCK_PATCH_STORE_DIR_NAME, MOD_DEPENDENCY_LOCK_PATCH_TEMP_SUFFIX,
    ModDependencyLockEntry, ModDependencyLockPatchDiff, ModDependencyLockPatchDiffKind,
    ModDependencyLockPatchSnapshot, ModDependencyLockPatchStoreAuditOptions,
    ModDependencyLockPatchStoreAuditReport, ModDependencyLockPatchStoreAuditTransition,
    ModDependencyLockPatchStoreDiffOptions, ModDependencyLockPatchStoreDiffReport,
    ModDependencyLockPatchStoreHistoryItem, ModDependencyLockPatchStoreInspectOptions,
    ModDependencyLockPatchStoreInspectReport, ModDependencyLockPatchStoreIntegrityStatus,
    ModDependencyLockPatchStoreOutputFormat, ModDependencyLockPatchStorePruneOptions,
    ModDependencyLockPatchStorePruneReport, ModDependencyLockPatchStoreVerifyOptions,
    ModDependencyLockPatchStoreVerifyReport, ModDependencyLockPatchSummary,
    ModDependencyPatchOpKind, ModDependencyPatchOperation, ModDependencyPatchOperationDiff,
    ModDependencyRiskLevel, ModDependencyUpgradeAudit, ModDependencyUpgradeVerdict,
    audit_mod_dependency_lock_patch_store_cli, compute_mod_dependency_lock_patch_diff,
    diff_mod_dependency_lock_patch_store_cli, inspect_mod_dependency_lock_patch_store_cli,
    mod_dependency_lock_patch_history_file_name, mod_dependency_lock_patch_store_usage_text,
    parse_mod_dependency_lock_patch_history_sequence, parse_mod_dependency_lock_patch_snapshot_str,
    prune_mod_dependency_lock_patch_store_cli, save_mod_dependency_lock_patch_snapshot,
    validate_mod_id, validate_mod_version, verify_mod_dependency_lock_patch_store_cli,
};
pub use crate::mod_hot_reload_plan_delta_patch_store_cli::{
    MOD_HOT_RELOAD_PLAN_DELTA_PATCH_ACTIVE_FILE_NAME,
    MOD_HOT_RELOAD_PLAN_DELTA_PATCH_AUDIT_CHAIN_DIGEST_DOMAIN,
    MOD_HOT_RELOAD_PLAN_DELTA_PATCH_BACKUP_SUFFIX,
    MOD_HOT_RELOAD_PLAN_DELTA_PATCH_BASELINE_DIGEST_DOMAIN,
    MOD_HOT_RELOAD_PLAN_DELTA_PATCH_CONTENT_DIGEST_DOMAIN,
    MOD_HOT_RELOAD_PLAN_DELTA_PATCH_DEFAULT_MAX_HISTORY,
    MOD_HOT_RELOAD_PLAN_DELTA_PATCH_DEFAULT_MAX_QUARANTINE,
    MOD_HOT_RELOAD_PLAN_DELTA_PATCH_DIFF_DIGEST_DOMAIN,
    MOD_HOT_RELOAD_PLAN_DELTA_PATCH_FILE_EXTENSION,
    MOD_HOT_RELOAD_PLAN_DELTA_PATCH_GENESIS_AUDIT_HASH_HEX,
    MOD_HOT_RELOAD_PLAN_DELTA_PATCH_HISTORY_DIR_NAME,
    MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_ASSETS_PER_STEP,
    MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_AUDIT_FINDINGS, MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_DELTAS,
    MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_DEPS_PER_STEP,
    MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_HISTORY_LIMIT,
    MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_MOUNT_EDGES,
    MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_PAYLOAD_BYTES,
    MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_QUARANTINE_LIMIT,
    MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_STAGES,
    MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_STEPS_PER_STAGE,
    MOD_HOT_RELOAD_PLAN_DELTA_PATCH_QUARANTINE_DIR_NAME,
    MOD_HOT_RELOAD_PLAN_DELTA_PATCH_QUARANTINE_SUFFIX,
    MOD_HOT_RELOAD_PLAN_DELTA_PATCH_SCHEMA_VERSION,
    MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION,
    MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_DIR_NAME, MOD_HOT_RELOAD_PLAN_DELTA_PATCH_TEMP_SUFFIX,
    ModHotReloadPlanApplyError, ModHotReloadPlanBaselineSnapshot, ModHotReloadPlanCheckpointPolicy,
    ModHotReloadPlanCheckpointPolicyDelta, ModHotReloadPlanDeltaApprovalOptions,
    ModHotReloadPlanDeltaAuditFinding, ModHotReloadPlanDeltaAuditSeverity,
    ModHotReloadPlanDeltaOpKind, ModHotReloadPlanDeltaPatchBuildParams,
    ModHotReloadPlanDeltaPatchDiffEntry, ModHotReloadPlanDeltaPatchDiffKind,
    ModHotReloadPlanDeltaPatchSnapshot, ModHotReloadPlanDeltaPatchStats,
    ModHotReloadPlanDeltaPatchStoreAuditOptions, ModHotReloadPlanDeltaPatchStoreAuditReport,
    ModHotReloadPlanDeltaPatchStoreDiffOptions, ModHotReloadPlanDeltaPatchStoreDiffReport,
    ModHotReloadPlanDeltaPatchStoreFileCheck, ModHotReloadPlanDeltaPatchStoreInspectOptions,
    ModHotReloadPlanDeltaPatchStoreInspectReport, ModHotReloadPlanDeltaPatchStoreIntegrityStatus,
    ModHotReloadPlanDeltaPatchStoreOutputFormat, ModHotReloadPlanDeltaPatchStoreQuarantineOptions,
    ModHotReloadPlanDeltaPatchStoreQuarantineReport, ModHotReloadPlanDeltaPatchStoreReplayOptions,
    ModHotReloadPlanDeltaPatchStoreReplayReport, ModHotReloadPlanDeltaPatchStoreRollbackOptions,
    ModHotReloadPlanDeltaPatchStoreRollbackReport, ModHotReloadPlanDeltaPatchStoreVerifyOptions,
    ModHotReloadPlanDeltaPatchStoreVerifyReport, ModHotReloadPlanDeltaPatchSummary,
    ModHotReloadPlanDeltaPreflightAudit, ModHotReloadPlanDeltaPreflightVerdict,
    ModHotReloadPlanExecutionStrategy, ModHotReloadPlanMountEdge, ModHotReloadPlanMountEdgeDelta,
    ModHotReloadPlanProtectedModDelta, ModHotReloadPlanProtectedOpKind,
    ModHotReloadPlanProtectedStageDelta, ModHotReloadPlanStageDelta, ModHotReloadPlanStagePhase,
    ModHotReloadPlanStageSpec, ModHotReloadPlanStepKind, ModHotReloadPlanStepSpec,
    ModHotReloadPlanStrategyDelta, StepDagError, audit_mod_hot_reload_plan_delta_patch_store_cli,
    compute_mod_hot_reload_plan_delta_patch_diff, diff_mod_hot_reload_plan_delta_patch_store_cli,
    inspect_mod_hot_reload_plan_delta_patch_store_cli,
    mod_hot_reload_plan_delta_patch_history_file_name,
    mod_hot_reload_plan_delta_patch_store_usage_text, parse_mod_hot_reload_plan_baseline_auto_str,
    parse_mod_hot_reload_plan_baseline_from_ron,
    parse_mod_hot_reload_plan_delta_patch_history_sequence,
    parse_mod_hot_reload_plan_snapshot_from_ron,
    quarantine_mod_hot_reload_plan_delta_patch_store_cli,
    replay_mod_hot_reload_plan_delta_patch_store_cli,
    rollback_mod_hot_reload_plan_delta_patch_store_cli,
    run_mod_hot_reload_plan_delta_patch_store_subcommand,
    save_mod_hot_reload_plan_delta_patch_snapshot,
    serialize_mod_hot_reload_plan_baseline_to_canonical_ron,
    serialize_mod_hot_reload_plan_snapshot_to_canonical_ron,
    validate_mod_hot_reload_plan_approval_token, validate_mod_hot_reload_plan_delta_patch_id,
    validate_mod_hot_reload_plan_id, validate_mod_hot_reload_plan_stage_id,
    validate_mod_hot_reload_plan_step_id, validate_step_dependency_graph,
    verify_mod_hot_reload_plan_delta_patch_store_cli,
    write_mod_hot_reload_plan_delta_patch_atomic_lf,
};
pub use crate::mod_i18n_cli::{
    MAX_MOD_I18N_FILE_BYTES, MAX_MOD_I18N_OVERLAY_INPUTS, MOD_I18N_AUDIT_CLI_JSON_SCHEMA_VERSION,
    ModI18nAuditCliOptions, ModI18nAuditCliReport, ModI18nOutputFormat, audit_mod_i18n_cli,
    mod_i18n_audit_usage_text,
};
pub use crate::mod_i18n_coverage_cli::{
    MAX_MOD_I18N_GATE_COVERAGE_PERMILLE, MAX_MOD_I18N_GATE_FILE_BYTES, MAX_MOD_I18N_GATE_KEYS,
    MAX_MOD_I18N_GATE_LOCALES, MAX_MOD_I18N_GATE_MODS, MAX_MOD_I18N_GATE_PARSE_DEPTH,
    MAX_MOD_I18N_GATE_RESERVED_PREFIXES, MOD_I18N_GATE_REPORT_HASH_DOMAIN,
    MOD_I18N_GATE_SCHEMA_VERSION, ModI18nGateError, ModI18nGateExitCode, ModI18nGateFinding,
    ModI18nGateInput, ModI18nGateInputFormat, ModI18nGateOutputFormat, ModI18nGateReport,
    ModI18nGateViolationKind, ModI18nLocaleCoverage, ModI18nOverlayPack, evaluate_mod_i18n_gate,
    evaluate_mod_i18n_gate_path, load_mod_i18n_gate_input_from_path, mod_i18n_gate_usage_text,
    parse_mod_i18n_gate_input_auto, parse_mod_i18n_gate_input_json, parse_mod_i18n_gate_input_ron,
};
pub use crate::mod_i18n_overlay_delta_patch_store_cli::{
    MAX_MOD_I18N_OVERLAY_DELTA_PATCH_RON_DEPTH, MOD_I18N_OVERLAY_DELTA_PATCH_ACTIVE_FILE_NAME,
    MOD_I18N_OVERLAY_DELTA_PATCH_BACKUP_SUFFIX,
    MOD_I18N_OVERLAY_DELTA_PATCH_CLI_REPORT_DIGEST_DOMAIN,
    MOD_I18N_OVERLAY_DELTA_PATCH_DEFAULT_MAX_HISTORY,
    MOD_I18N_OVERLAY_DELTA_PATCH_DEFAULT_MAX_QUARANTINE,
    MOD_I18N_OVERLAY_DELTA_PATCH_DIFF_DIGEST_DOMAIN, MOD_I18N_OVERLAY_DELTA_PATCH_FILE_EXTENSION,
    MOD_I18N_OVERLAY_DELTA_PATCH_HISTORY_DIR_NAME,
    MOD_I18N_OVERLAY_DELTA_PATCH_MANIFEST_DIGEST_DOMAIN,
    MOD_I18N_OVERLAY_DELTA_PATCH_MAX_AUDIT_FINDINGS, MOD_I18N_OVERLAY_DELTA_PATCH_MAX_DELTAS,
    MOD_I18N_OVERLAY_DELTA_PATCH_MAX_HISTORY_LIMIT, MOD_I18N_OVERLAY_DELTA_PATCH_MAX_PATCH_ID_LEN,
    MOD_I18N_OVERLAY_DELTA_PATCH_MAX_PAYLOAD_BYTES, MOD_I18N_OVERLAY_DELTA_PATCH_MAX_PLACEHOLDERS,
    MOD_I18N_OVERLAY_DELTA_PATCH_MAX_QUARANTINE_LIMIT, MOD_I18N_OVERLAY_DELTA_PATCH_MAX_TEXT_LEN,
    MOD_I18N_OVERLAY_DELTA_PATCH_MIN_PATCH_ID_LEN,
    MOD_I18N_OVERLAY_DELTA_PATCH_PAYLOAD_DIGEST_DOMAIN,
    MOD_I18N_OVERLAY_DELTA_PATCH_QUARANTINE_DIR_NAME,
    MOD_I18N_OVERLAY_DELTA_PATCH_QUARANTINE_SUFFIX, MOD_I18N_OVERLAY_DELTA_PATCH_SCHEMA_VERSION,
    MOD_I18N_OVERLAY_DELTA_PATCH_SNAPSHOT_DIGEST_DOMAIN,
    MOD_I18N_OVERLAY_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION,
    MOD_I18N_OVERLAY_DELTA_PATCH_STORE_DIR_NAME, MOD_I18N_OVERLAY_DELTA_PATCH_TEMP_SUFFIX,
    ModI18nOverlayDeltaAuditFinding, ModI18nOverlayDeltaAuditStatus, ModI18nOverlayDeltaOpKind,
    ModI18nOverlayDeltaPatchBuildParams, ModI18nOverlayDeltaPatchDiff,
    ModI18nOverlayDeltaPatchDiffChangeKind, ModI18nOverlayDeltaPatchDiffEntry,
    ModI18nOverlayDeltaPatchSnapshot, ModI18nOverlayDeltaPatchStats,
    ModI18nOverlayDeltaPatchStoreAuditOptions, ModI18nOverlayDeltaPatchStoreAuditReport,
    ModI18nOverlayDeltaPatchStoreAuditTransition, ModI18nOverlayDeltaPatchStoreDiffOptions,
    ModI18nOverlayDeltaPatchStoreDiffReport, ModI18nOverlayDeltaPatchStoreFileCheck,
    ModI18nOverlayDeltaPatchStoreHistoryItem, ModI18nOverlayDeltaPatchStoreInspectOptions,
    ModI18nOverlayDeltaPatchStoreInspectReport, ModI18nOverlayDeltaPatchStoreIntegrityStatus,
    ModI18nOverlayDeltaPatchStoreOutputFormat, ModI18nOverlayDeltaPatchStorePruneOptions,
    ModI18nOverlayDeltaPatchStorePruneReport, ModI18nOverlayDeltaPatchStoreVerifyOptions,
    ModI18nOverlayDeltaPatchStoreVerifyReport, ModI18nOverlayDeltaPatchSummary,
    ModI18nOverlayDeltaPreflightAudit, ModI18nOverlayEntryDelta, ModI18nOverlayLayerDelta,
    ModI18nOverlayLockPolicy, ModI18nOverlayPlaceholderContractDelta, ModI18nOverlayPolicyDelta,
    ModI18nOverlayPolicyTargetKind, audit_mod_i18n_overlay_delta_patch_store_cli,
    compute_mod_i18n_overlay_delta_patch_diff, diff_mod_i18n_overlay_delta_patch_store_cli,
    inspect_mod_i18n_overlay_delta_patch_store_cli, mod_i18n_overlay_delta_patch_history_file_name,
    mod_i18n_overlay_delta_patch_store_usage_text,
    parse_mod_i18n_overlay_delta_patch_history_sequence,
    parse_mod_i18n_overlay_delta_patch_snapshot_str, prune_mod_i18n_overlay_delta_patch_store_cli,
    run_mod_i18n_overlay_delta_patch_store_subcommand, save_mod_i18n_overlay_delta_patch_snapshot,
    to_canonical_mod_i18n_overlay_delta_patch_ron, validate_mod_i18n_overlay_delta_patch_id,
    validate_mod_i18n_overlay_key, validate_mod_i18n_overlay_manifest_id,
    validate_mod_i18n_overlay_mod_id, verify_mod_i18n_overlay_delta_patch_store_cli,
};
pub use crate::mod_load_order_delta_patch_store_cli::{
    MAX_MOD_LOAD_ORDER_DELTA_PATCH_RON_DEPTH, MOD_LOAD_ORDER_DELTA_PATCH_ACTIVE_FILE_NAME,
    MOD_LOAD_ORDER_DELTA_PATCH_BACKUP_SUFFIX, MOD_LOAD_ORDER_DELTA_PATCH_DEFAULT_MAX_HISTORY,
    MOD_LOAD_ORDER_DELTA_PATCH_DEFAULT_MAX_QUARANTINE,
    MOD_LOAD_ORDER_DELTA_PATCH_DIFF_DIGEST_DOMAIN,
    MOD_LOAD_ORDER_DELTA_PATCH_ENVELOPE_DIGEST_DOMAIN, MOD_LOAD_ORDER_DELTA_PATCH_FILE_EXTENSION,
    MOD_LOAD_ORDER_DELTA_PATCH_HISTORY_DIR_NAME, MOD_LOAD_ORDER_DELTA_PATCH_MAX_BASELINE_ENTRIES,
    MOD_LOAD_ORDER_DELTA_PATCH_MAX_HISTORY_LIMIT, MOD_LOAD_ORDER_DELTA_PATCH_MAX_OPERATIONS,
    MOD_LOAD_ORDER_DELTA_PATCH_MAX_PAYLOAD_BYTES, MOD_LOAD_ORDER_DELTA_PATCH_MAX_QUARANTINE_LIMIT,
    MOD_LOAD_ORDER_DELTA_PATCH_PAYLOAD_DIGEST_DOMAIN,
    MOD_LOAD_ORDER_DELTA_PATCH_QUARANTINE_DIR_NAME, MOD_LOAD_ORDER_DELTA_PATCH_QUARANTINE_SUFFIX,
    MOD_LOAD_ORDER_DELTA_PATCH_SCHEMA_VERSION,
    MOD_LOAD_ORDER_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION,
    MOD_LOAD_ORDER_DELTA_PATCH_STORE_CLI_REPORT_DIGEST_DOMAIN,
    MOD_LOAD_ORDER_DELTA_PATCH_STORE_DIR_NAME, MOD_LOAD_ORDER_DELTA_PATCH_TEMP_SUFFIX,
    ModLoadOrderApprovalVerdict, ModLoadOrderConflictFinding, ModLoadOrderConflictKind,
    ModLoadOrderDeltaOp, ModLoadOrderDeltaOpKind, ModLoadOrderDeltaPatchDiff,
    ModLoadOrderDeltaPatchDiffKind, ModLoadOrderDeltaPatchSnapshot,
    ModLoadOrderDeltaPatchStoreAuditOptions, ModLoadOrderDeltaPatchStoreAuditReport,
    ModLoadOrderDeltaPatchStoreAuditTransition, ModLoadOrderDeltaPatchStoreDiffOptions,
    ModLoadOrderDeltaPatchStoreDiffReport, ModLoadOrderDeltaPatchStoreHistoryItem,
    ModLoadOrderDeltaPatchStoreInspectOptions, ModLoadOrderDeltaPatchStoreInspectReport,
    ModLoadOrderDeltaPatchStoreIntegrityStatus, ModLoadOrderDeltaPatchStoreOutputFormat,
    ModLoadOrderDeltaPatchStorePruneOptions, ModLoadOrderDeltaPatchStorePruneReport,
    ModLoadOrderDeltaPatchStoreVerifyOptions, ModLoadOrderDeltaPatchStoreVerifyReport,
    ModLoadOrderDeltaPatchSummary, ModLoadOrderEntry, ModLoadOrderOpDiff,
    ModLoadOrderPreflightAudit, ModLoadOrderRiskLevel, audit_mod_load_order_delta_patch_store_cli,
    compute_mod_load_order_delta_patch_diff, diff_mod_load_order_delta_patch_store_cli,
    inspect_mod_load_order_delta_patch_store_cli, mod_load_order_delta_patch_history_file_name,
    mod_load_order_delta_patch_store_usage_text, parse_mod_load_order_delta_patch_history_sequence,
    parse_mod_load_order_delta_patch_snapshot_str, prune_mod_load_order_delta_patch_store_cli,
    run_mod_load_order_delta_patch_store_subcommand, save_mod_load_order_delta_patch_snapshot,
    validate_load_order_override_domain, validate_load_order_patch_id,
    verify_mod_load_order_delta_patch_store_cli,
};
pub use crate::mod_lockfile_cli::{
    MAX_MOD_LOCKFILE_CLI_FILE_BYTES, MAX_MOD_LOCKFILE_CLI_INPUT_MODS,
    MOD_LOCKFILE_DIFF_CLI_DIGEST_DOMAIN, MOD_LOCKFILE_DIFF_CLI_JSON_SCHEMA_VERSION,
    MOD_LOCKFILE_VERIFY_CLI_DIGEST_DOMAIN, MOD_LOCKFILE_VERIFY_CLI_JSON_SCHEMA_VERSION,
    MOD_PROFILE_ACTIVE_POINTER_DIGEST_DOMAIN, MOD_PROFILE_ACTIVE_POINTER_SCHEMA_VERSION,
    MOD_PROFILE_STORE_DIGEST_DOMAIN, MOD_PROFILE_STORE_SCHEMA_VERSION, ModLockfileDiffCliOptions,
    ModLockfileDiffCliReport, ModLockfileOutputFormat, ModLockfileProfileDriftEntry,
    ModLockfileVerifyCliOptions, ModLockfileVerifyCliReport, ModProfileDocumentSnapshot,
    ModProfileDriftKind, ModProfileEntrySnapshot, diff_mod_lockfile_profile_cli,
    mod_lockfile_usage_text, parse_mod_profile_document_str, verify_mod_lockfile_cli,
};
pub use crate::mod_manifest_lockfile_delta_patch_store_cli::{
    MOD_MANIFEST_LOCKFILE_DELTA_PATCH_ACTIVE_FILE_NAME,
    MOD_MANIFEST_LOCKFILE_DELTA_PATCH_BACKUP_SUFFIX,
    MOD_MANIFEST_LOCKFILE_DELTA_PATCH_BASELINE_DIGEST_DOMAIN,
    MOD_MANIFEST_LOCKFILE_DELTA_PATCH_DEFAULT_MAX_HISTORY,
    MOD_MANIFEST_LOCKFILE_DELTA_PATCH_DEFAULT_MAX_QUARANTINE,
    MOD_MANIFEST_LOCKFILE_DELTA_PATCH_DIFF_DIGEST_DOMAIN,
    MOD_MANIFEST_LOCKFILE_DELTA_PATCH_FILE_EXTENSION,
    MOD_MANIFEST_LOCKFILE_DELTA_PATCH_HISTORY_DIR_NAME,
    MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_ACTOR_LEN,
    MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_APPROVAL_TOKEN_LEN,
    MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_ASSETS_PER_MOD,
    MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_AUDIT_FINDINGS,
    MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_DELTAS,
    MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_DEPS_PER_MOD,
    MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_ENTRIES,
    MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_HISTORY_LIMIT,
    MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_ID_LEN,
    MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_PAYLOAD_BYTES,
    MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_QUARANTINE_LIMIT,
    MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_SOURCE_URI_LEN,
    MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_TEXT_LEN,
    MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_WORKSPACE_ID_LEN,
    MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MIN_APPROVAL_TOKEN_LEN,
    MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MIN_ID_LEN,
    MOD_MANIFEST_LOCKFILE_DELTA_PATCH_PAYLOAD_DIGEST_DOMAIN,
    MOD_MANIFEST_LOCKFILE_DELTA_PATCH_QUARANTINE_DIR_NAME,
    MOD_MANIFEST_LOCKFILE_DELTA_PATCH_QUARANTINE_SUFFIX,
    MOD_MANIFEST_LOCKFILE_DELTA_PATCH_SCHEMA_VERSION,
    MOD_MANIFEST_LOCKFILE_DELTA_PATCH_SNAPSHOT_DIGEST_DOMAIN,
    MOD_MANIFEST_LOCKFILE_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION,
    MOD_MANIFEST_LOCKFILE_DELTA_PATCH_STORE_DIR_NAME,
    MOD_MANIFEST_LOCKFILE_DELTA_PATCH_TEMP_SUFFIX, ModManifestLockfileDeltaAssetChecksum,
    ModManifestLockfileDeltaAuditFinding, ModManifestLockfileDeltaAuditSeverity,
    ModManifestLockfileDeltaCompatConstraint, ModManifestLockfileDeltaDependencyRef,
    ModManifestLockfileDeltaEngineVersionChange, ModManifestLockfileDeltaEntryChange,
    ModManifestLockfileDeltaEntryRecord, ModManifestLockfileDeltaLockLevel,
    ModManifestLockfileDeltaOpKind, ModManifestLockfileDeltaPatchBuildParams,
    ModManifestLockfileDeltaPatchDiff, ModManifestLockfileDeltaPatchDiffEntry,
    ModManifestLockfileDeltaPatchDiffKind, ModManifestLockfileDeltaPatchSnapshot,
    ModManifestLockfileDeltaPatchStats, ModManifestLockfileDeltaPatchStoreAuditItem,
    ModManifestLockfileDeltaPatchStoreAuditOptions, ModManifestLockfileDeltaPatchStoreAuditReport,
    ModManifestLockfileDeltaPatchStoreDiffOptions, ModManifestLockfileDeltaPatchStoreDiffReport,
    ModManifestLockfileDeltaPatchStoreFileCheck, ModManifestLockfileDeltaPatchStoreHistoryItem,
    ModManifestLockfileDeltaPatchStoreInspectOptions,
    ModManifestLockfileDeltaPatchStoreInspectReport,
    ModManifestLockfileDeltaPatchStoreIntegrityStatus,
    ModManifestLockfileDeltaPatchStoreOutputFormat, ModManifestLockfileDeltaPatchStorePruneOptions,
    ModManifestLockfileDeltaPatchStorePruneReport, ModManifestLockfileDeltaPatchStoreVerifyOptions,
    ModManifestLockfileDeltaPatchStoreVerifyReport, ModManifestLockfileDeltaPatchSummary,
    ModManifestLockfileDeltaPreflightAudit, ModManifestLockfileDeltaPreflightVerdict,
    ModManifestLockfileDeltaProtectedModChange, ModManifestLockfileDeltaProtectedModOpKind,
    ModManifestLockfileDeltaSignatureStatus, ModManifestLockfileDeltaSourceKind,
    ModManifestLockfileDeltaSourceRecord, audit_mod_manifest_lockfile_delta_patch_store_cli,
    compute_mod_manifest_lockfile_delta_patch_diff,
    compute_mod_manifest_lockfile_domain_digest_hex, compute_mod_manifest_lockfile_patch_stats,
    compute_mod_manifest_lockfile_preflight_audit,
    diff_mod_manifest_lockfile_delta_patch_store_cli,
    inspect_mod_manifest_lockfile_delta_patch_store_cli,
    mod_manifest_lockfile_delta_patch_history_file_name,
    mod_manifest_lockfile_delta_patch_store_usage_text,
    parse_mod_manifest_lockfile_delta_patch_history_sequence,
    parse_mod_manifest_lockfile_snapshot_from_json, parse_mod_manifest_lockfile_snapshot_from_ron,
    prune_mod_manifest_lockfile_delta_patch_store_cli,
    run_mod_manifest_lockfile_delta_patch_store_subcommand,
    save_mod_manifest_lockfile_delta_patch_snapshot,
    serialize_mod_manifest_lockfile_snapshot_to_canonical_json,
    serialize_mod_manifest_lockfile_snapshot_to_canonical_ron,
    verify_mod_manifest_lockfile_delta_patch_store_cli,
};
pub use crate::mod_migration_cli::{
    DIAG_MOD_MIGRATION_EXTRA, DIAG_MOD_MIGRATION_LOAD_ORDER_CHANGED,
    DIAG_MOD_MIGRATION_MANIFEST_DIGEST_MISMATCH, DIAG_MOD_MIGRATION_MISSING,
    DIAG_MOD_MIGRATION_VERSION_MISMATCH, DIAG_MOD_MIGRATION_VFS_SNAPSHOT_MISMATCH,
    MAX_MOD_MIGRATION_ACTIVE_MODS, MAX_MOD_MIGRATION_RON_DEPTH, MAX_MOD_MIGRATION_SNAPSHOT_BYTES,
    MOD_MIGRATION_AUDIT_CLI_JSON_SCHEMA_VERSION, MOD_MIGRATION_FINGERPRINT_SCHEMA_VERSION,
    ModMigrationAuditCliReport, ModMigrationAuditOptions, ModMigrationChangeKind,
    ModMigrationClassification, ModMigrationEntryAudit, ModMigrationFingerprintEntry,
    ModMigrationOutputFormat, ModMigrationRiskLevel, ModMigrationStackSnapshot,
    ModVersionDriftKind, audit_mod_migration_files, compare_mod_migration_snapshots,
    mod_migration_audit_usage_text, parse_mod_stack_snapshot_str,
};
pub use crate::mod_overlay_cli::{
    MAX_OVERLAY_SNAPSHOT_JSON_BYTES, MOD_OVERLAY_AUDIT_CLI_JSON_SCHEMA_VERSION,
    MOD_OVERLAY_DIFF_CLI_JSON_SCHEMA_VERSION, ModOverlayAuditCliReport, ModOverlayAuditOptions,
    ModOverlayDiffCliReport, ModOverlayDiffOptions, audit_mod_overlay_cli, diff_mod_overlay_cli,
    diff_mod_overlay_snapshots_cli, mod_overlay_audit_usage_text, mod_overlay_diff_usage_text,
    parse_mod_overlay_snapshot_json,
};
pub use crate::mod_profile_delta_patch_store_cli::{
    MOD_PROFILE_DELTA_PATCH_ACTIVE_FILE_NAME, MOD_PROFILE_DELTA_PATCH_BACKUP_SUFFIX,
    MOD_PROFILE_DELTA_PATCH_BASELINE_DIGEST_DOMAIN, MOD_PROFILE_DELTA_PATCH_DEFAULT_MAX_HISTORY,
    MOD_PROFILE_DELTA_PATCH_DEFAULT_MAX_QUARANTINE, MOD_PROFILE_DELTA_PATCH_DIFF_DIGEST_DOMAIN,
    MOD_PROFILE_DELTA_PATCH_FILE_EXTENSION, MOD_PROFILE_DELTA_PATCH_HISTORY_DIR_NAME,
    MOD_PROFILE_DELTA_PATCH_MAX_AUDIT_FINDINGS, MOD_PROFILE_DELTA_PATCH_MAX_DELTAS,
    MOD_PROFILE_DELTA_PATCH_MAX_HISTORY_LIMIT, MOD_PROFILE_DELTA_PATCH_MAX_ID_LEN,
    MOD_PROFILE_DELTA_PATCH_MAX_MODS_PER_PROFILE, MOD_PROFILE_DELTA_PATCH_MAX_PAYLOAD_BYTES,
    MOD_PROFILE_DELTA_PATCH_MAX_PROFILES, MOD_PROFILE_DELTA_PATCH_MAX_QUARANTINE_LIMIT,
    MOD_PROFILE_DELTA_PATCH_MAX_TEXT_LEN, MOD_PROFILE_DELTA_PATCH_MIN_ID_LEN,
    MOD_PROFILE_DELTA_PATCH_PAYLOAD_DIGEST_DOMAIN, MOD_PROFILE_DELTA_PATCH_QUARANTINE_DIR_NAME,
    MOD_PROFILE_DELTA_PATCH_QUARANTINE_SUFFIX, MOD_PROFILE_DELTA_PATCH_SCHEMA_VERSION,
    MOD_PROFILE_DELTA_PATCH_SNAPSHOT_DIGEST_DOMAIN,
    MOD_PROFILE_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION, MOD_PROFILE_DELTA_PATCH_STORE_DIR_NAME,
    MOD_PROFILE_DELTA_PATCH_TEMP_SUFFIX, ModProfileCoreModChangeKind, ModProfileDeltaAuditFinding,
    ModProfileDeltaAuditSeverity, ModProfileDeltaCoreModChange, ModProfileDeltaModEntry,
    ModProfileDeltaOpKind, ModProfileDeltaPatchBuildParams, ModProfileDeltaPatchDiffEntry,
    ModProfileDeltaPatchDiffKind, ModProfileDeltaPatchSnapshot, ModProfileDeltaPatchStats,
    ModProfileDeltaPatchStoreAuditOptions, ModProfileDeltaPatchStoreAuditReport,
    ModProfileDeltaPatchStoreAuditTransition, ModProfileDeltaPatchStoreDiffOptions,
    ModProfileDeltaPatchStoreDiffReport, ModProfileDeltaPatchStoreFileCheck,
    ModProfileDeltaPatchStoreHistoryItem, ModProfileDeltaPatchStoreInspectOptions,
    ModProfileDeltaPatchStoreInspectReport, ModProfileDeltaPatchStoreIntegrityStatus,
    ModProfileDeltaPatchStoreOutputFormat, ModProfileDeltaPatchStorePruneOptions,
    ModProfileDeltaPatchStorePruneReport, ModProfileDeltaPatchStoreVerifyOptions,
    ModProfileDeltaPatchStoreVerifyReport, ModProfileDeltaPatchSummary,
    ModProfileDeltaPreflightAudit, ModProfileDeltaPreflightVerdict, ModProfileDeltaProfileChange,
    ModProfileDeltaProfileRecord, ModProfileDeltaProtectionPolicy, ModProfileScalarDelta,
    audit_mod_profile_delta_patch_store_cli, compute_mod_profile_delta_patch_diff,
    diff_mod_profile_delta_patch_store_cli, inspect_mod_profile_delta_patch_store_cli,
    mod_profile_delta_patch_history_file_name, parse_mod_profile_delta_patch_history_sequence,
    parse_snapshot_from_json, parse_snapshot_from_ron, prune_mod_profile_delta_patch_store_cli,
    run_mod_profile_delta_patch_store_subcommand, save_mod_profile_delta_patch_snapshot,
    serialize_snapshot_to_canonical_ron, verify_mod_profile_delta_patch_store_cli,
};
pub use crate::mod_profile_store_cli::{
    MAX_MOD_PROFILE_STORE_RON_DEPTH, MOD_PROFILE_ACTIVE_DIGEST_DOMAIN,
    MOD_PROFILE_ACTIVE_FILE_NAME, MOD_PROFILE_ACTIVE_SCHEMA_VERSION, MOD_PROFILE_BACKUP_SUFFIX,
    MOD_PROFILE_DEFAULT_MAX_HISTORY, MOD_PROFILE_DEFAULT_MAX_QUARANTINE,
    MOD_PROFILE_DIFF_DIGEST_DOMAIN, MOD_PROFILE_DOCUMENT_DIGEST_DOMAIN,
    MOD_PROFILE_DOCUMENT_SCHEMA_VERSION, MOD_PROFILE_FILE_EXTENSION, MOD_PROFILE_HISTORY_DIR_NAME,
    MOD_PROFILE_ID_MAX_LEN, MOD_PROFILE_ID_MIN_LEN, MOD_PROFILE_MAX_ENTRIES,
    MOD_PROFILE_MAX_HISTORY_LIMIT, MOD_PROFILE_MAX_PAYLOAD_BYTES, MOD_PROFILE_MAX_QUARANTINE_LIMIT,
    MOD_PROFILE_NAME_MAX_LEN, MOD_PROFILE_PROFILES_DIR_NAME, MOD_PROFILE_QUARANTINE_DIR_NAME,
    MOD_PROFILE_QUARANTINE_SUFFIX, MOD_PROFILE_STORE_CLI_JSON_SCHEMA_VERSION,
    MOD_PROFILE_STORE_CLI_REPORT_DIGEST_DOMAIN, MOD_PROFILE_STORE_DIR_NAME,
    MOD_PROFILE_TEMP_SUFFIX, ModProfileAuditRiskLevel, ModProfileStoreActivePointer,
    ModProfileStoreAuditOptions, ModProfileStoreAuditReport, ModProfileStoreAuditTransition,
    ModProfileStoreDiff, ModProfileStoreDiffKind, ModProfileStoreDiffOptions,
    ModProfileStoreDiffReport, ModProfileStoreDocument, ModProfileStoreEntry,
    ModProfileStoreEntryDiff, ModProfileStoreHistoryItem, ModProfileStoreInspectOptions,
    ModProfileStoreInspectReport, ModProfileStoreIntegrityStatus, ModProfileStoreOutputFormat,
    ModProfileStoreProfileItem, ModProfileStorePruneOptions, ModProfileStorePruneReport,
    ModProfileStoreSummary, ModProfileStoreVerifyOptions, ModProfileStoreVerifyReport,
    audit_mod_profile_store_cli, compute_mod_profile_store_diff, diff_mod_profile_store_cli,
    inspect_mod_profile_store_cli, mod_profile_history_file_name, mod_profile_store_usage_text,
    parse_mod_profile_active_pointer_str, parse_mod_profile_history_generation,
    parse_mod_profile_store_document_str, prune_mod_profile_store_cli,
    run_mod_profile_store_subcommand, save_mod_profile_store_document,
    set_mod_profile_store_active_profile, validate_mod_profile_id, verify_mod_profile_store_cli,
};
pub use crate::mod_quarantine_cli::{
    MAX_MOD_QUARANTINE_FILE_BYTES, MAX_MOD_QUARANTINE_NESTING_DEPTH,
    MOD_QUARANTINE_CATALOG_DIGEST_DOMAIN, MOD_QUARANTINE_CATALOG_FILE_NAME,
    MOD_QUARANTINE_CLI_JSON_SCHEMA_VERSION, MOD_QUARANTINE_DIR_NAME,
    MOD_QUARANTINE_ENTRIES_DIR_NAME, MOD_QUARANTINE_ENTRY_DIGEST_DOMAIN,
    MOD_QUARANTINE_ENTRY_FILE_EXTENSION, MOD_QUARANTINE_ID_DOMAIN,
    MOD_QUARANTINE_JOURNAL_DIGEST_DOMAIN, MOD_QUARANTINE_JOURNAL_FILE_EXTENSION,
    MOD_QUARANTINE_JOURNAL_SCHEMA_VERSION, MOD_QUARANTINE_JOURNALS_DIR_NAME,
    MOD_QUARANTINE_SAVE_FILE_EXTENSION, MOD_QUARANTINE_STORE_SCHEMA_VERSION,
    ModQuarantineArchiveOptions, ModQuarantineArchiveReport, ModQuarantineCatalog,
    ModQuarantineCatalogFormat, ModQuarantineEntry, ModQuarantineEntryStatus,
    ModQuarantineFaultMode, ModQuarantineFilter, ModQuarantineJournalState,
    ModQuarantineListOptions, ModQuarantineListReport, ModQuarantineOperation,
    ModQuarantineOutputFormat, ModQuarantinePurgeOptions, ModQuarantinePurgeReport,
    ModQuarantineRecoverItemReport, ModQuarantineRecoverOptions, ModQuarantineRecoverReport,
    ModQuarantineRecoveryJournal, ModQuarantineRecoveryOutcome, ModQuarantineRestoreOptions,
    ModQuarantineRestoreReport, ModQuarantineSaveDecision, ModQuarantineSlotInput,
    derive_quarantine_entry_id, list_quarantine_cli, mod_quarantine_usage_text,
    purge_quarantine_cli, quarantine_slots_cli, recover_quarantine_cli, restore_quarantine_cli,
};
pub use crate::mod_quarantine_delta_patch_store_cli::{
    MOD_QUARANTINE_DELTA_PATCH_ACTIVE_FILE_NAME, MOD_QUARANTINE_DELTA_PATCH_BACKUP_SUFFIX,
    MOD_QUARANTINE_DELTA_PATCH_BASELINE_DIGEST_DOMAIN,
    MOD_QUARANTINE_DELTA_PATCH_DEFAULT_MAX_HISTORY,
    MOD_QUARANTINE_DELTA_PATCH_DEFAULT_MAX_QUARANTINE,
    MOD_QUARANTINE_DELTA_PATCH_DIFF_DIGEST_DOMAIN, MOD_QUARANTINE_DELTA_PATCH_FILE_EXTENSION,
    MOD_QUARANTINE_DELTA_PATCH_HISTORY_DIR_NAME, MOD_QUARANTINE_DELTA_PATCH_MAX_ACTOR_LEN,
    MOD_QUARANTINE_DELTA_PATCH_MAX_AFFECTED_VERSIONS,
    MOD_QUARANTINE_DELTA_PATCH_MAX_AUDIT_FINDINGS,
    MOD_QUARANTINE_DELTA_PATCH_MAX_BLOCKLIST_ENTRIES, MOD_QUARANTINE_DELTA_PATCH_MAX_DELTAS,
    MOD_QUARANTINE_DELTA_PATCH_MAX_HISTORY_LIMIT, MOD_QUARANTINE_DELTA_PATCH_MAX_ID_LEN,
    MOD_QUARANTINE_DELTA_PATCH_MAX_PAYLOAD_BYTES,
    MOD_QUARANTINE_DELTA_PATCH_MAX_QUARANTINE_ENTRIES,
    MOD_QUARANTINE_DELTA_PATCH_MAX_QUARANTINE_LIMIT,
    MOD_QUARANTINE_DELTA_PATCH_MAX_TARGET_VALUE_LEN, MOD_QUARANTINE_DELTA_PATCH_MAX_TEXT_LEN,
    MOD_QUARANTINE_DELTA_PATCH_MAX_WORKSPACE_ID_LEN, MOD_QUARANTINE_DELTA_PATCH_MIN_ID_LEN,
    MOD_QUARANTINE_DELTA_PATCH_PAYLOAD_DIGEST_DOMAIN,
    MOD_QUARANTINE_DELTA_PATCH_QUARANTINE_DIR_NAME, MOD_QUARANTINE_DELTA_PATCH_QUARANTINE_SUFFIX,
    MOD_QUARANTINE_DELTA_PATCH_SCHEMA_VERSION, MOD_QUARANTINE_DELTA_PATCH_SNAPSHOT_DIGEST_DOMAIN,
    MOD_QUARANTINE_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION,
    MOD_QUARANTINE_DELTA_PATCH_STORE_DIR_NAME, MOD_QUARANTINE_DELTA_PATCH_TEMP_SUFFIX,
    ModQuarantineDeltaAuditFinding, ModQuarantineDeltaAuditSeverity,
    ModQuarantineDeltaBlocklistChange, ModQuarantineDeltaBlocklistEnforcement,
    ModQuarantineDeltaBlocklistRuleRecord, ModQuarantineDeltaBlocklistScope,
    ModQuarantineDeltaEntryChange, ModQuarantineDeltaEntryRecord, ModQuarantineDeltaOpKind,
    ModQuarantineDeltaPatchBuildParams, ModQuarantineDeltaPatchDiff,
    ModQuarantineDeltaPatchDiffEntry, ModQuarantineDeltaPatchDiffKind,
    ModQuarantineDeltaPatchSnapshot, ModQuarantineDeltaPatchStats,
    ModQuarantineDeltaPatchStoreAuditItem, ModQuarantineDeltaPatchStoreAuditOptions,
    ModQuarantineDeltaPatchStoreAuditReport, ModQuarantineDeltaPatchStoreDiffOptions,
    ModQuarantineDeltaPatchStoreDiffReport, ModQuarantineDeltaPatchStoreFileCheck,
    ModQuarantineDeltaPatchStoreHistoryItem, ModQuarantineDeltaPatchStoreInspectOptions,
    ModQuarantineDeltaPatchStoreInspectReport, ModQuarantineDeltaPatchStoreIntegrityStatus,
    ModQuarantineDeltaPatchStoreOutputFormat, ModQuarantineDeltaPatchStorePruneOptions,
    ModQuarantineDeltaPatchStorePruneReport, ModQuarantineDeltaPatchStoreVerifyOptions,
    ModQuarantineDeltaPatchStoreVerifyReport, ModQuarantineDeltaPatchSummary,
    ModQuarantineDeltaPreflightAudit, ModQuarantineDeltaPreflightVerdict,
    ModQuarantineDeltaProtectedRuleChange, ModQuarantineDeltaProtectedRuleOpKind,
    ModQuarantineDeltaReasonKind, ModQuarantineDeltaSeverity, ModQuarantineDeltaStatus,
    audit_mod_quarantine_delta_patch_store_cli, compute_mod_quarantine_delta_patch_diff,
    compute_mod_quarantine_domain_digest_hex, compute_mod_quarantine_patch_stats,
    compute_mod_quarantine_preflight_audit, diff_mod_quarantine_delta_patch_store_cli,
    inspect_mod_quarantine_delta_patch_store_cli, mod_quarantine_delta_patch_history_file_name,
    mod_quarantine_delta_patch_store_usage_text, parse_mod_quarantine_delta_patch_history_sequence,
    parse_mod_quarantine_snapshot_from_json, parse_mod_quarantine_snapshot_from_ron,
    prune_mod_quarantine_delta_patch_store_cli, run_mod_quarantine_delta_patch_store_subcommand,
    save_mod_quarantine_delta_patch_snapshot, serialize_mod_quarantine_snapshot_to_canonical_json,
    serialize_mod_quarantine_snapshot_to_canonical_ron,
    verify_mod_quarantine_delta_patch_store_cli,
};
pub use crate::mod_resolve_cli::{
    MAX_MOD_RESOLVE_INPUTS, MOD_RESOLVE_CLI_JSON_SCHEMA_VERSION, ModResolveCliOptions,
    ModResolveCliReport, ModResolveOutputFormat, mod_resolve_usage_text, resolve_mod_paths_cli,
};
pub use crate::mod_sandbox_attestation_cli::{
    MAX_MOD_SANDBOX_ATTESTATION_BATCH_INPUTS, MAX_MOD_SANDBOX_ATTESTATION_CLI_FILE_BYTES,
    MOD_SANDBOX_ATTESTATION_CLI_JSON_SCHEMA_VERSION,
    MOD_SANDBOX_ATTESTATION_DIFF_CLI_DIGEST_DOMAIN,
    MOD_SANDBOX_ATTESTATION_INSPECT_CLI_DIGEST_DOMAIN,
    MOD_SANDBOX_ATTESTATION_REVOCATION_CLI_DIGEST_DOMAIN,
    MOD_SANDBOX_ATTESTATION_VERIFY_CLI_DIGEST_DOMAIN, ModSandboxAttestationDiffCliOptions,
    ModSandboxAttestationDiffCliReport, ModSandboxAttestationDiffSubjectKind,
    ModSandboxAttestationInspectCliOptions, ModSandboxAttestationInspectCliReport,
    ModSandboxAttestationOutputFormat, ModSandboxAttestationUtilizationDelta,
    ModSandboxAttestationVerifyCliOptions, ModSandboxAttestationVerifyCliReport,
    ModSandboxRevocationCategory, ModSandboxRevocationCheckCliOptions,
    ModSandboxRevocationCheckCliReport, ModSandboxRevocationCheckEntry,
    check_mod_sandbox_revocation_cli, diff_mod_sandbox_attestation_cli,
    inspect_mod_sandbox_attestation_cli, mod_sandbox_attestation_usage_text,
    parse_mod_sandbox_attestation_bundle_str, parse_mod_sandbox_revocation_list_str,
    parse_mod_sandbox_verification_report_str, verify_mod_sandbox_attestation_cli,
};
pub use crate::mod_sandbox_attestation_delta_patch_store_cli::{
    MAX_MOD_SANDBOX_ATTESTATION_DELTA_PATCH_RON_DEPTH,
    MOD_SANDBOX_ATTESTATION_DELTA_PATCH_ACTIVE_FILE_NAME,
    MOD_SANDBOX_ATTESTATION_DELTA_PATCH_BACKUP_SUFFIX,
    MOD_SANDBOX_ATTESTATION_DELTA_PATCH_BASELINE_DIGEST_DOMAIN,
    MOD_SANDBOX_ATTESTATION_DELTA_PATCH_CLI_REPORT_DIGEST_DOMAIN,
    MOD_SANDBOX_ATTESTATION_DELTA_PATCH_DEFAULT_MAX_HISTORY,
    MOD_SANDBOX_ATTESTATION_DELTA_PATCH_DEFAULT_MAX_QUARANTINE,
    MOD_SANDBOX_ATTESTATION_DELTA_PATCH_DIFF_DIGEST_DOMAIN,
    MOD_SANDBOX_ATTESTATION_DELTA_PATCH_FILE_EXTENSION,
    MOD_SANDBOX_ATTESTATION_DELTA_PATCH_HISTORY_DIR_NAME,
    MOD_SANDBOX_ATTESTATION_DELTA_PATCH_MAX_AUDIT_FINDINGS,
    MOD_SANDBOX_ATTESTATION_DELTA_PATCH_MAX_CHAIN_DEPTH,
    MOD_SANDBOX_ATTESTATION_DELTA_PATCH_MAX_DELTAS,
    MOD_SANDBOX_ATTESTATION_DELTA_PATCH_MAX_HISTORY_LIMIT,
    MOD_SANDBOX_ATTESTATION_DELTA_PATCH_MAX_PATCH_ID_LEN,
    MOD_SANDBOX_ATTESTATION_DELTA_PATCH_MAX_PAYLOAD_BYTES,
    MOD_SANDBOX_ATTESTATION_DELTA_PATCH_MAX_QUARANTINE_LIMIT,
    MOD_SANDBOX_ATTESTATION_DELTA_PATCH_MAX_TEXT_LEN,
    MOD_SANDBOX_ATTESTATION_DELTA_PATCH_MIN_PATCH_ID_LEN,
    MOD_SANDBOX_ATTESTATION_DELTA_PATCH_PAYLOAD_DIGEST_DOMAIN,
    MOD_SANDBOX_ATTESTATION_DELTA_PATCH_QUARANTINE_DIR_NAME,
    MOD_SANDBOX_ATTESTATION_DELTA_PATCH_QUARANTINE_SUFFIX,
    MOD_SANDBOX_ATTESTATION_DELTA_PATCH_SCHEMA_VERSION,
    MOD_SANDBOX_ATTESTATION_DELTA_PATCH_SNAPSHOT_DIGEST_DOMAIN,
    MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION,
    MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_DIR_NAME,
    MOD_SANDBOX_ATTESTATION_DELTA_PATCH_TEMP_SUFFIX, ModSandboxAttestationDeltaAuditFinding,
    ModSandboxAttestationDeltaAuditStatus, ModSandboxAttestationDeltaLockPolicy,
    ModSandboxAttestationDeltaOpKind, ModSandboxAttestationDeltaPatchBuildParams,
    ModSandboxAttestationDeltaPatchDiff, ModSandboxAttestationDeltaPatchDiffChangeKind,
    ModSandboxAttestationDeltaPatchDiffEntry, ModSandboxAttestationDeltaPatchSnapshot,
    ModSandboxAttestationDeltaPatchStats, ModSandboxAttestationDeltaPatchStoreAuditOptions,
    ModSandboxAttestationDeltaPatchStoreAuditReport,
    ModSandboxAttestationDeltaPatchStoreAuditTransition,
    ModSandboxAttestationDeltaPatchStoreDiffOptions,
    ModSandboxAttestationDeltaPatchStoreDiffReport, ModSandboxAttestationDeltaPatchStoreFileCheck,
    ModSandboxAttestationDeltaPatchStoreHistoryItem,
    ModSandboxAttestationDeltaPatchStoreInspectOptions,
    ModSandboxAttestationDeltaPatchStoreInspectReport,
    ModSandboxAttestationDeltaPatchStoreIntegrityStatus,
    ModSandboxAttestationDeltaPatchStoreOutputFormat,
    ModSandboxAttestationDeltaPatchStorePruneOptions,
    ModSandboxAttestationDeltaPatchStorePruneReport,
    ModSandboxAttestationDeltaPatchStoreVerifyOptions,
    ModSandboxAttestationDeltaPatchStoreVerifyReport, ModSandboxAttestationDeltaPatchSummary,
    ModSandboxAttestationDeltaPreflightAudit, ModSandboxAttestationDeltaRecord,
    ModSandboxAttestationDeltaRecordDelta, ModSandboxAttestationDeltaRevocationDelta,
    ModSandboxAttestationDeltaRevocationEntry, ModSandboxAttestationDeltaRevocationKey,
    ModSandboxAttestationDeltaRevocationSeverity, ModSandboxAttestationDeltaRevocationTargetKind,
    ModSandboxAttestationDeltaSignaturePolicy, ModSandboxAttestationDeltaTrustAnchor,
    ModSandboxAttestationDeltaTrustAnchorDelta, ModSandboxAttestationDeltaTrustTier,
    audit_mod_sandbox_attestation_delta_patch_store_cli,
    compute_mod_sandbox_attestation_delta_patch_diff,
    diff_mod_sandbox_attestation_delta_patch_store_cli,
    inspect_mod_sandbox_attestation_delta_patch_store_cli,
    mod_sandbox_attestation_delta_patch_history_file_name,
    mod_sandbox_attestation_delta_patch_store_usage_text,
    parse_mod_sandbox_attestation_delta_patch_history_sequence,
    parse_mod_sandbox_attestation_delta_patch_snapshot_str,
    prune_mod_sandbox_attestation_delta_patch_store_cli,
    run_mod_sandbox_attestation_delta_patch_store_subcommand,
    save_mod_sandbox_attestation_delta_patch_snapshot,
    to_canonical_mod_sandbox_attestation_delta_patch_json,
    to_canonical_mod_sandbox_attestation_delta_patch_ron,
    validate_mod_sandbox_attestation_baseline_id, validate_mod_sandbox_attestation_delta_patch_id,
    validate_mod_sandbox_attestation_mod_id, verify_mod_sandbox_attestation_delta_patch_store_cli,
};
pub use crate::mod_sandbox_audit_cli::{
    MAX_MOD_SANDBOX_AUDIT_FILE_BYTES, MOD_SANDBOX_AUDIT_CLI_DIGEST_DOMAIN,
    MOD_SANDBOX_AUDIT_CLI_JSON_SCHEMA_VERSION, ModSandboxAuditCliOptions, ModSandboxAuditCliReport,
    ModSandboxAuditOutputFormat, ModSandboxPolicyCliOptions, ModSandboxPolicyCliReport,
    audit_mod_sandbox_cli, mod_sandbox_audit_usage_text, parse_mod_sandbox_package_input_str,
    parse_mod_sandbox_policy_str, show_mod_sandbox_policy_cli,
};
pub use crate::mod_sandbox_audit_store_cli::{
    MOD_SANDBOX_AUDIT_ACTIVE_FILE_NAME, MOD_SANDBOX_AUDIT_BACKUP_SUFFIX,
    MOD_SANDBOX_AUDIT_BPS_SCALE, MOD_SANDBOX_AUDIT_DEFAULT_MAX_HISTORY,
    MOD_SANDBOX_AUDIT_DEFAULT_MAX_QUARANTINE, MOD_SANDBOX_AUDIT_DIFF_DIGEST_DOMAIN,
    MOD_SANDBOX_AUDIT_FILE_EXTENSION, MOD_SANDBOX_AUDIT_HISTORY_DIR_NAME,
    MOD_SANDBOX_AUDIT_LEDGER_DIGEST_DOMAIN, MOD_SANDBOX_AUDIT_MAX_ENTRIES,
    MOD_SANDBOX_AUDIT_MAX_HISTORY_LIMIT, MOD_SANDBOX_AUDIT_MAX_PAYLOAD_BYTES,
    MOD_SANDBOX_AUDIT_MAX_QUARANTINE_LIMIT, MOD_SANDBOX_AUDIT_POLICY_DIGEST_DOMAIN,
    MOD_SANDBOX_AUDIT_QUARANTINE_DIR_NAME, MOD_SANDBOX_AUDIT_QUARANTINE_SUFFIX,
    MOD_SANDBOX_AUDIT_SCHEMA_VERSION, MOD_SANDBOX_AUDIT_SNAPSHOT_DIGEST_DOMAIN,
    MOD_SANDBOX_AUDIT_STORE_CLI_JSON_SCHEMA_VERSION, MOD_SANDBOX_AUDIT_STORE_DIR_NAME,
    MOD_SANDBOX_AUDIT_TEMP_SUFFIX, ModSandboxAuditAggregateQuotaDelta,
    ModSandboxAuditAggregateQuotaMetrics, ModSandboxAuditDiffRecord, ModSandboxAuditEntryDiffKind,
    ModSandboxAuditEntryDiffRecord, ModSandboxAuditLedgerEntryRecord, ModSandboxAuditPackageKind,
    ModSandboxAuditPolicyDiff, ModSandboxAuditPolicyPreset, ModSandboxAuditPolicyRecord,
    ModSandboxAuditQuotaMetrics, ModSandboxAuditSnapshotRecord, ModSandboxAuditStoreAuditOptions,
    ModSandboxAuditStoreAuditReport, ModSandboxAuditStoreDiffOptions,
    ModSandboxAuditStoreDiffReport, ModSandboxAuditStoreDiffTarget,
    ModSandboxAuditStoreExportFormat, ModSandboxAuditStoreExportOptions,
    ModSandboxAuditStoreFileCheck, ModSandboxAuditStoreInspectOptions,
    ModSandboxAuditStoreInspectReport, ModSandboxAuditStoreIntegrityStatus,
    ModSandboxAuditStoreOutputFormat, ModSandboxAuditStoreQuarantineRecord,
    ModSandboxAuditStoreRecoverOptions, ModSandboxAuditStoreRecoverReport,
    ModSandboxAuditStoreRecoverySource, ModSandboxAuditStoreRollbackOptions,
    ModSandboxAuditStoreRollbackReport, ModSandboxAuditStoreSnapshotSummary,
    ModSandboxAuditStoreVerifyOptions, ModSandboxAuditStoreVerifyReport,
    ModSandboxAuditStringSetDiff, ModSandboxAuditUtilizationDelta, ModSandboxAuditVerdictKind,
    audit_mod_sandbox_audit_store_cli, compute_mod_sandbox_audit_snapshot_diff,
    diff_mod_sandbox_audit_store_cli, export_mod_sandbox_audit_store_cli,
    inspect_mod_sandbox_audit_store_cli, mod_sandbox_audit_history_file_name,
    mod_sandbox_audit_store_usage_text, parse_mod_sandbox_audit_history_sequence,
    parse_mod_sandbox_audit_snapshot_auto, parse_mod_sandbox_audit_snapshot_from_json,
    parse_mod_sandbox_audit_snapshot_from_ron, recover_mod_sandbox_audit_store_cli,
    rollback_mod_sandbox_audit_store_cli, run_mod_sandbox_audit_store_subcommand,
    save_mod_sandbox_audit_snapshot_to_store,
    serialize_mod_sandbox_audit_snapshot_to_canonical_json,
    serialize_mod_sandbox_audit_snapshot_to_canonical_ron, verify_mod_sandbox_audit_store_cli,
    write_mod_sandbox_audit_store_atomic_lf,
};
pub use crate::mod_sandbox_quota_delta_patch_store_cli::{
    MAX_MOD_SANDBOX_QUOTA_DELTA_PATCH_RON_DEPTH, MOD_SANDBOX_QUOTA_BPS_SCALE,
    MOD_SANDBOX_QUOTA_DELTA_PATCH_ACTIVE_FILE_NAME, MOD_SANDBOX_QUOTA_DELTA_PATCH_BACKUP_SUFFIX,
    MOD_SANDBOX_QUOTA_DELTA_PATCH_CATALOG_DIGEST_DOMAIN,
    MOD_SANDBOX_QUOTA_DELTA_PATCH_CLI_REPORT_DIGEST_DOMAIN,
    MOD_SANDBOX_QUOTA_DELTA_PATCH_DEFAULT_MAX_HISTORY,
    MOD_SANDBOX_QUOTA_DELTA_PATCH_DEFAULT_MAX_QUARANTINE,
    MOD_SANDBOX_QUOTA_DELTA_PATCH_DIFF_DIGEST_DOMAIN, MOD_SANDBOX_QUOTA_DELTA_PATCH_FILE_EXTENSION,
    MOD_SANDBOX_QUOTA_DELTA_PATCH_HISTORY_DIR_NAME,
    MOD_SANDBOX_QUOTA_DELTA_PATCH_MAX_AUDIT_FINDINGS, MOD_SANDBOX_QUOTA_DELTA_PATCH_MAX_DELTAS,
    MOD_SANDBOX_QUOTA_DELTA_PATCH_MAX_HISTORY_LIMIT,
    MOD_SANDBOX_QUOTA_DELTA_PATCH_MAX_PATCH_ID_LEN,
    MOD_SANDBOX_QUOTA_DELTA_PATCH_MAX_PAYLOAD_BYTES,
    MOD_SANDBOX_QUOTA_DELTA_PATCH_MAX_QUARANTINE_LIMIT,
    MOD_SANDBOX_QUOTA_DELTA_PATCH_MIN_PATCH_ID_LEN,
    MOD_SANDBOX_QUOTA_DELTA_PATCH_PAYLOAD_DIGEST_DOMAIN,
    MOD_SANDBOX_QUOTA_DELTA_PATCH_QUARANTINE_DIR_NAME,
    MOD_SANDBOX_QUOTA_DELTA_PATCH_QUARANTINE_SUFFIX, MOD_SANDBOX_QUOTA_DELTA_PATCH_SCHEMA_VERSION,
    MOD_SANDBOX_QUOTA_DELTA_PATCH_SNAPSHOT_DIGEST_DOMAIN,
    MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION,
    MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_DIR_NAME, MOD_SANDBOX_QUOTA_DELTA_PATCH_TEMP_SUFFIX,
    MOD_SANDBOX_QUOTA_HARD_MAX_ASSET_CACHE_BYTES, MOD_SANDBOX_QUOTA_HARD_MAX_CPU_BUDGET_US,
    MOD_SANDBOX_QUOTA_HARD_MAX_FILE_HANDLES, MOD_SANDBOX_QUOTA_HARD_MAX_FRAME_SLICE_US,
    MOD_SANDBOX_QUOTA_HARD_MAX_MEMORY_BYTES, MOD_SANDBOX_QUOTA_HARD_MAX_RATE_OPS_PER_SEC,
    ModSandboxQuotaDeltaAuditFinding, ModSandboxQuotaDeltaAuditStatus, ModSandboxQuotaDeltaOpKind,
    ModSandboxQuotaDeltaPatchBuildParams, ModSandboxQuotaDeltaPatchDiff,
    ModSandboxQuotaDeltaPatchDiffChangeKind, ModSandboxQuotaDeltaPatchDiffEntry,
    ModSandboxQuotaDeltaPatchSnapshot, ModSandboxQuotaDeltaPatchStats,
    ModSandboxQuotaDeltaPatchStoreAuditOptions, ModSandboxQuotaDeltaPatchStoreAuditReport,
    ModSandboxQuotaDeltaPatchStoreAuditTransition, ModSandboxQuotaDeltaPatchStoreDiffOptions,
    ModSandboxQuotaDeltaPatchStoreDiffReport, ModSandboxQuotaDeltaPatchStoreFileCheck,
    ModSandboxQuotaDeltaPatchStoreHistoryItem, ModSandboxQuotaDeltaPatchStoreInspectOptions,
    ModSandboxQuotaDeltaPatchStoreInspectReport, ModSandboxQuotaDeltaPatchStoreIntegrityStatus,
    ModSandboxQuotaDeltaPatchStoreOutputFormat, ModSandboxQuotaDeltaPatchStorePruneOptions,
    ModSandboxQuotaDeltaPatchStorePruneReport, ModSandboxQuotaDeltaPatchStoreVerifyOptions,
    ModSandboxQuotaDeltaPatchStoreVerifyReport, ModSandboxQuotaDeltaPatchSummary,
    ModSandboxQuotaDeltaPreflightAudit, ModSandboxQuotaEntry, ModSandboxQuotaEntryDelta,
    ModSandboxQuotaLimits, ModSandboxQuotaLockPolicy, ModSandboxQuotaTier,
    audit_mod_sandbox_quota_delta_patch_store_cli, compute_mod_sandbox_quota_delta_patch_diff,
    diff_mod_sandbox_quota_delta_patch_store_cli, inspect_mod_sandbox_quota_delta_patch_store_cli,
    mod_sandbox_quota_delta_patch_history_file_name,
    mod_sandbox_quota_delta_patch_store_usage_text,
    parse_mod_sandbox_quota_delta_patch_history_sequence,
    parse_mod_sandbox_quota_delta_patch_snapshot_str,
    prune_mod_sandbox_quota_delta_patch_store_cli,
    run_mod_sandbox_quota_delta_patch_store_subcommand,
    save_mod_sandbox_quota_delta_patch_snapshot, to_canonical_mod_sandbox_quota_delta_patch_ron,
    validate_mod_sandbox_quota_delta_patch_id, validate_mod_sandbox_quota_mod_id,
    validate_mod_sandbox_quota_profile_id, verify_mod_sandbox_quota_delta_patch_store_cli,
};
pub use crate::mod_save_policy_cli::{
    BatchModSavePolicyReport, MOD_FINGERPRINT_SCHEMA_VERSION, MOD_POLICY_REPORT_DIGEST_DOMAIN,
    MOD_QUARANTINE_MANIFEST_DIGEST_DOMAIN, MOD_SAVE_POLICY_CLI_JSON_SCHEMA_VERSION,
    MOD_SAVE_POLICY_SCHEMA_VERSION, MOD_STACK_DIGEST_DOMAIN, MigrationAuditReportInput,
    MigrationAuditSlotInput, ModFingerprintEntry, ModHazardKind, ModPolicyHazard,
    ModQuarantineManifest, ModQuarantineManifestVerifyFinding, ModQuarantineManifestVerifyReport,
    ModSaveOpenDecision, ModSavePolicyConfig, ModSavePolicyMode, ModSavePolicyOutputFormat,
    ModSavePolicySummaryReport, ModStackFingerprintRecord, ModVersionRelation,
    POLICY_DIAG_CORRUPTED_SLOT, POLICY_DIAG_EXTRA_MOD, POLICY_DIAG_MANIFEST_HASH_DRIFT,
    POLICY_DIAG_PROTECTED_MOD_MISSING, POLICY_DIAG_QUARANTINE_MANIFEST_INVALID,
    POLICY_DIAG_QUARANTINE_READ_ONLY, POLICY_DIAG_SOFT_DEGRADE_LIMIT_EXCEEDED,
    POLICY_DIAG_SOFT_DEGRADE_MISSING, POLICY_DIAG_STRICT_BLOCKED, POLICY_DIAG_VERSION_DOWNGRADE,
    POLICY_DIAG_VERSION_UPGRADE, POLICY_DIAG_VFS_HASH_DRIFT, QuarantineManifestEntry,
    SlotFingerprintSource, SlotModPolicyEvaluation, build_quarantine_manifest,
    classify_mod_version_relation, compute_batch_report_digest_hex,
    compute_quarantine_manifest_digest_hex, evaluate_corrupted_slot_mod_policy,
    evaluate_migration_audit_mod_policy, evaluate_slot_mod_policy, evaluate_slots_mod_policy,
    load_slots_from_directory, mod_save_policy_usage_text, parse_migration_audit_report_auto_str,
    parse_mod_stack_fingerprint_auto_str, parse_quarantine_manifest_auto_str,
    run_mod_save_policy_subcommand, serialize_batch_report_to_canonical_json,
    serialize_batch_report_to_canonical_ron, serialize_quarantine_manifest_to_canonical_json,
    serialize_quarantine_manifest_to_canonical_ron, summarize_batch_policy_report,
    validate_mod_save_policy_mod_id, validate_mod_save_policy_slot_name,
    verify_quarantine_manifest, write_mod_save_policy_atomic_lf,
};
pub use crate::narrative_checkpoint_cli::{
    MAX_NARRATIVE_CHECKPOINT_RON_DEPTH, NARRATIVE_CHECKPOINT_BACKUP_SUFFIX,
    NARRATIVE_CHECKPOINT_CLI_JSON_SCHEMA_VERSION, NARRATIVE_CHECKPOINT_CLI_REPORT_DIGEST_DOMAIN,
    NARRATIVE_CHECKPOINT_DEFAULT_MAX_CHECKPOINTS, NARRATIVE_CHECKPOINT_DIFF_DIGEST_DOMAIN,
    NARRATIVE_CHECKPOINT_DIGEST_DOMAIN, NARRATIVE_CHECKPOINT_DIR_NAME,
    NARRATIVE_CHECKPOINT_FILE_EXTENSION, NARRATIVE_CHECKPOINT_INDEX_DIGEST_DOMAIN,
    NARRATIVE_CHECKPOINT_INDEX_FILE_NAME, NARRATIVE_CHECKPOINT_INDEX_SCHEMA_VERSION,
    NARRATIVE_CHECKPOINT_MAX_ANCHORS, NARRATIVE_CHECKPOINT_MAX_LIMIT,
    NARRATIVE_CHECKPOINT_MAX_ORPHAN_AUDITS, NARRATIVE_CHECKPOINT_MAX_PAYLOAD_BYTES,
    NARRATIVE_CHECKPOINT_SCHEMA_VERSION, NARRATIVE_CHECKPOINT_TEMP_SUFFIX, NARRATIVE_ID_MAX_LEN,
    NarrativeCheckpointAnchorDiff, NarrativeCheckpointAnchorState, NarrativeCheckpointDiff,
    NarrativeCheckpointDiffKind, NarrativeCheckpointDiffOptions, NarrativeCheckpointDiffReport,
    NarrativeCheckpointHistoryItem, NarrativeCheckpointIndex, NarrativeCheckpointInspectOptions,
    NarrativeCheckpointInspectReport, NarrativeCheckpointIntegrityStatus,
    NarrativeCheckpointOutputFormat, NarrativeCheckpointRecord, NarrativeCheckpointRecoverOptions,
    NarrativeCheckpointRecoverReport, NarrativeCheckpointRollbackOptions,
    NarrativeCheckpointRollbackReport, NarrativeCheckpointSaveResult, NarrativeCheckpointSummary,
    NarrativeOrphanAnchorPolicy, NarrativeOrphanAuditEntry, checkpoint_file_name_for_gen,
    compute_narrative_checkpoint_diff, diff_narrative_checkpoint_cli,
    inspect_narrative_checkpoint_cli, narrative_checkpoint_usage_text,
    parse_checkpoint_file_generation, parse_narrative_checkpoint_index_str,
    parse_narrative_checkpoint_record_str, recover_narrative_checkpoint_cli,
    rollback_narrative_checkpoint_cli, save_narrative_checkpoint_record,
};
pub use crate::narrative_dialogue_delta_patch_store_cli::{
    NARRATIVE_DIALOGUE_DELTA_PATCH_ACTIVE_FILE_NAME, NARRATIVE_DIALOGUE_DELTA_PATCH_BACKUP_SUFFIX,
    NARRATIVE_DIALOGUE_DELTA_PATCH_BASELINE_DIGEST_DOMAIN,
    NARRATIVE_DIALOGUE_DELTA_PATCH_DEFAULT_MAX_HISTORY,
    NARRATIVE_DIALOGUE_DELTA_PATCH_DEFAULT_MAX_QUARANTINE,
    NARRATIVE_DIALOGUE_DELTA_PATCH_DIFF_DIGEST_DOMAIN,
    NARRATIVE_DIALOGUE_DELTA_PATCH_FILE_EXTENSION, NARRATIVE_DIALOGUE_DELTA_PATCH_HISTORY_DIR_NAME,
    NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_AUDIT_FINDINGS,
    NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_CHOICES_PER_NODE, NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_DELTAS,
    NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_FLAGS_PER_ELEMENT,
    NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_GRAPHS, NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_HISTORY_LIMIT,
    NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_ID_LEN, NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_NODES_PER_GRAPH,
    NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_PAYLOAD_BYTES,
    NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_QUARANTINE_LIMIT,
    NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_TEXT_LEN,
    NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_WORKSPACE_ID_LEN, NARRATIVE_DIALOGUE_DELTA_PATCH_MIN_ID_LEN,
    NARRATIVE_DIALOGUE_DELTA_PATCH_PAYLOAD_DIGEST_DOMAIN,
    NARRATIVE_DIALOGUE_DELTA_PATCH_QUARANTINE_DIR_NAME,
    NARRATIVE_DIALOGUE_DELTA_PATCH_QUARANTINE_SUFFIX,
    NARRATIVE_DIALOGUE_DELTA_PATCH_SCHEMA_VERSION,
    NARRATIVE_DIALOGUE_DELTA_PATCH_SNAPSHOT_DIGEST_DOMAIN,
    NARRATIVE_DIALOGUE_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION,
    NARRATIVE_DIALOGUE_DELTA_PATCH_STORE_DIR_NAME, NARRATIVE_DIALOGUE_DELTA_PATCH_TEMP_SUFFIX,
    NarrativeDialogueDeltaAuditFinding, NarrativeDialogueDeltaAuditSeverity,
    NarrativeDialogueDeltaChoice, NarrativeDialogueDeltaGraphChange,
    NarrativeDialogueDeltaGraphRecord, NarrativeDialogueDeltaNode, NarrativeDialogueDeltaNodeKind,
    NarrativeDialogueDeltaOpKind, NarrativeDialogueDeltaPatchBuildParams,
    NarrativeDialogueDeltaPatchDiffChangeKind, NarrativeDialogueDeltaPatchDiffEntry,
    NarrativeDialogueDeltaPatchSnapshot, NarrativeDialogueDeltaPatchStats,
    NarrativeDialogueDeltaPatchStoreAuditItem, NarrativeDialogueDeltaPatchStoreAuditOptions,
    NarrativeDialogueDeltaPatchStoreAuditReport, NarrativeDialogueDeltaPatchStoreDiffOptions,
    NarrativeDialogueDeltaPatchStoreDiffReport, NarrativeDialogueDeltaPatchStoreFileCheck,
    NarrativeDialogueDeltaPatchStoreHistoryItem, NarrativeDialogueDeltaPatchStoreInspectOptions,
    NarrativeDialogueDeltaPatchStoreInspectReport, NarrativeDialogueDeltaPatchStoreIntegrityStatus,
    NarrativeDialogueDeltaPatchStoreOutputFormat, NarrativeDialogueDeltaPatchStorePruneOptions,
    NarrativeDialogueDeltaPatchStorePruneReport, NarrativeDialogueDeltaPatchStoreVerifyOptions,
    NarrativeDialogueDeltaPatchStoreVerifyReport, NarrativeDialogueDeltaPatchSummary,
    NarrativeDialogueDeltaPreflightAudit, NarrativeDialogueDeltaPreflightVerdict,
    NarrativeDialogueDeltaProtectionPolicy, NarrativeDialogueDeltaStringChange,
    NarrativeDialogueProtectedGraphDeltaOp, audit_narrative_dialogue_delta_patch_store_cli,
    compute_narrative_dialogue_delta_patch_diff, compute_narrative_dialogue_patch_stats,
    diff_narrative_dialogue_delta_patch_store_cli,
    inspect_narrative_dialogue_delta_patch_store_cli,
    narrative_dialogue_delta_patch_history_file_name,
    narrative_dialogue_delta_patch_store_usage_text,
    parse_narrative_dialogue_delta_patch_history_sequence,
    parse_narrative_dialogue_snapshot_from_json, parse_narrative_dialogue_snapshot_from_ron,
    prune_narrative_dialogue_delta_patch_store_cli,
    run_narrative_dialogue_delta_patch_store_subcommand,
    save_narrative_dialogue_delta_patch_snapshot,
    serialize_narrative_dialogue_snapshot_to_canonical_json,
    serialize_narrative_dialogue_snapshot_to_canonical_ron,
    verify_narrative_dialogue_delta_patch_store_cli,
};
pub use crate::narrative_dialogue_state_cli::{
    MAX_NARRATIVE_DIALOGUE_STATE_RON_DEPTH, NARRATIVE_DIALOGUE_STATE_ACTIVE_FILE_NAME,
    NARRATIVE_DIALOGUE_STATE_BACKUP_SUFFIX, NARRATIVE_DIALOGUE_STATE_CLI_JSON_SCHEMA_VERSION,
    NARRATIVE_DIALOGUE_STATE_CLI_REPORT_DIGEST_DOMAIN,
    NARRATIVE_DIALOGUE_STATE_DEFAULT_MAX_HISTORY, NARRATIVE_DIALOGUE_STATE_DEFAULT_MAX_QUARANTINE,
    NARRATIVE_DIALOGUE_STATE_DIFF_DIGEST_DOMAIN, NARRATIVE_DIALOGUE_STATE_DIGEST_DOMAIN,
    NARRATIVE_DIALOGUE_STATE_FILE_EXTENSION, NARRATIVE_DIALOGUE_STATE_HISTORY_DIR_NAME,
    NARRATIVE_DIALOGUE_STATE_MAX_FALLBACK_LOCALES, NARRATIVE_DIALOGUE_STATE_MAX_HISTORY_LIMIT,
    NARRATIVE_DIALOGUE_STATE_MAX_ID_LEN, NARRATIVE_DIALOGUE_STATE_MAX_PAYLOAD_BYTES,
    NARRATIVE_DIALOGUE_STATE_MAX_QUARANTINE_LIMIT, NARRATIVE_DIALOGUE_STATE_MAX_STRING_VALUE_LEN,
    NARRATIVE_DIALOGUE_STATE_MAX_VARIABLES, NARRATIVE_DIALOGUE_STATE_MAX_VISITED_NODES,
    NARRATIVE_DIALOGUE_STATE_PERMILLE_SCALE, NARRATIVE_DIALOGUE_STATE_QUARANTINE_DIR_NAME,
    NARRATIVE_DIALOGUE_STATE_QUARANTINE_SUFFIX, NARRATIVE_DIALOGUE_STATE_SNAPSHOT_DIGEST_DOMAIN,
    NARRATIVE_DIALOGUE_STATE_SNAPSHOT_SCHEMA_VERSION, NARRATIVE_DIALOGUE_STATE_STORE_DIR_NAME,
    NARRATIVE_DIALOGUE_STATE_TEMP_SUFFIX, NarrativeDialogueDiffKind,
    NarrativeDialogueStateAuditOptions, NarrativeDialogueStateAuditReport,
    NarrativeDialogueStateAuditTransition, NarrativeDialogueStateDiff,
    NarrativeDialogueStateDiffOptions, NarrativeDialogueStateDiffReport,
    NarrativeDialogueStateHistoryItem, NarrativeDialogueStateInspectOptions,
    NarrativeDialogueStateInspectReport, NarrativeDialogueStateIntegrityStatus,
    NarrativeDialogueStateOutputFormat, NarrativeDialogueStatePruneOptions,
    NarrativeDialogueStatePruneReport, NarrativeDialogueStateSnapshot,
    NarrativeDialogueStateSnapshotSummary, NarrativeDialogueStateVerifyOptions,
    NarrativeDialogueStateVerifyReport, NarrativeDialogueVarValue, NarrativeDialogueVariableDiff,
    audit_narrative_dialogue_state_cli, compute_narrative_dialogue_state_diff,
    diff_narrative_dialogue_state_cli, inspect_narrative_dialogue_state_cli,
    narrative_dialogue_state_history_file_name, narrative_dialogue_state_usage_text,
    parse_narrative_dialogue_state_history_sequence, parse_narrative_dialogue_state_snapshot_str,
    prune_narrative_dialogue_state_cli, save_narrative_dialogue_state_snapshot,
    validate_narrative_dialogue_identifier, verify_narrative_dialogue_state_cli,
};
pub use crate::narrative_media_audit_cli::{
    MAX_NARRATIVE_MEDIA_AUDIT_FILE_BYTES, MAX_NARRATIVE_MEDIA_AUDIT_MANIFEST_FILES,
    NARRATIVE_MEDIA_AUDIT_CLI_DIGEST_DOMAIN, NARRATIVE_MEDIA_AUDIT_CLI_JSON_SCHEMA_VERSION,
    NARRATIVE_MEDIA_RESOLVE_CLI_DIGEST_DOMAIN, NARRATIVE_MEDIA_RESOLVE_CLI_JSON_SCHEMA_VERSION,
    NarrativeMediaAuditCliOptions, NarrativeMediaAuditCliReport, NarrativeMediaAuditOutputFormat,
    NarrativeMediaResolveCliOptions, NarrativeMediaResolveCliReport, NarrativeMediaResolveEntry,
    audit_narrative_media_cli, narrative_media_audit_usage_text,
    parse_narrative_media_manifest_str, resolve_narrative_media_cli,
};
pub use crate::narrative_media_bundle_cli::{
    MAX_NARRATIVE_MEDIA_BUNDLE_RON_DEPTH, NARRATIVE_MEDIA_BUNDLE_ACTIVE_FILE_NAME,
    NARRATIVE_MEDIA_BUNDLE_BACKUP_SUFFIX, NARRATIVE_MEDIA_BUNDLE_BPS_SCALE,
    NARRATIVE_MEDIA_BUNDLE_CATALOG_DIGEST_DOMAIN, NARRATIVE_MEDIA_BUNDLE_CLI_JSON_SCHEMA_VERSION,
    NARRATIVE_MEDIA_BUNDLE_CLI_REPORT_DIGEST_DOMAIN, NARRATIVE_MEDIA_BUNDLE_DEFAULT_MAX_HISTORY,
    NARRATIVE_MEDIA_BUNDLE_DEFAULT_MAX_QUARANTINE, NARRATIVE_MEDIA_BUNDLE_DIFF_DIGEST_DOMAIN,
    NARRATIVE_MEDIA_BUNDLE_FILE_EXTENSION, NARRATIVE_MEDIA_BUNDLE_HISTORY_DIR_NAME,
    NARRATIVE_MEDIA_BUNDLE_MAX_ENTRIES, NARRATIVE_MEDIA_BUNDLE_MAX_HISTORY_LIMIT,
    NARRATIVE_MEDIA_BUNDLE_MAX_ID_LEN, NARRATIVE_MEDIA_BUNDLE_MAX_LOCALES,
    NARRATIVE_MEDIA_BUNDLE_MAX_MOUNT_ID_LEN, NARRATIVE_MEDIA_BUNDLE_MAX_PAYLOAD_BYTES,
    NARRATIVE_MEDIA_BUNDLE_MAX_QUARANTINE_LIMIT, NARRATIVE_MEDIA_BUNDLE_QUARANTINE_DIR_NAME,
    NARRATIVE_MEDIA_BUNDLE_QUARANTINE_SUFFIX, NARRATIVE_MEDIA_BUNDLE_SNAPSHOT_DIGEST_DOMAIN,
    NARRATIVE_MEDIA_BUNDLE_SNAPSHOT_SCHEMA_VERSION, NARRATIVE_MEDIA_BUNDLE_STORE_DIR_NAME,
    NARRATIVE_MEDIA_BUNDLE_TEMP_SUFFIX, NarrativeMediaBundleAuditDiff,
    NarrativeMediaBundleAuditStatus, NarrativeMediaBundleAuditSummary, NarrativeMediaBundleDiff,
    NarrativeMediaBundleDiffKind, NarrativeMediaBundleDiffOptions, NarrativeMediaBundleDiffReport,
    NarrativeMediaBundleEntry, NarrativeMediaBundleEntryDiff, NarrativeMediaBundleHistoryItem,
    NarrativeMediaBundleInspectOptions, NarrativeMediaBundleInspectReport,
    NarrativeMediaBundleIntegrityStatus, NarrativeMediaBundleLayerTier,
    NarrativeMediaBundleLocaleCoverageDiff, NarrativeMediaBundleLocaleGap,
    NarrativeMediaBundleLocaleMetrics, NarrativeMediaBundleOrigin,
    NarrativeMediaBundleOutputFormat, NarrativeMediaBundleQuarantineRecord,
    NarrativeMediaBundleRecoverOptions, NarrativeMediaBundleRecoverReport,
    NarrativeMediaBundleRecoverySource, NarrativeMediaBundleRollbackOptions,
    NarrativeMediaBundleRollbackReport, NarrativeMediaBundleSnapshot,
    NarrativeMediaBundleSnapshotSummary, compute_narrative_media_bundle_diff,
    diff_narrative_media_bundle_cli, inspect_narrative_media_bundle_cli,
    narrative_media_bundle_history_file_name, narrative_media_bundle_usage_text,
    parse_narrative_media_bundle_history_sequence, parse_narrative_media_bundle_snapshot_str,
    recover_narrative_media_bundle_cli, rollback_narrative_media_bundle_cli,
    save_narrative_media_bundle_snapshot,
};
pub use crate::narrative_media_delta_patch_store_cli::{
    MAX_NARRATIVE_MEDIA_DELTA_PATCH_RON_DEPTH, NARRATIVE_MEDIA_DELTA_PATCH_ACTIVE_FILE_NAME,
    NARRATIVE_MEDIA_DELTA_PATCH_BACKUP_SUFFIX, NARRATIVE_MEDIA_DELTA_PATCH_BPS_SCALE,
    NARRATIVE_MEDIA_DELTA_PATCH_CLI_REPORT_DIGEST_DOMAIN,
    NARRATIVE_MEDIA_DELTA_PATCH_DEFAULT_MAX_HISTORY,
    NARRATIVE_MEDIA_DELTA_PATCH_DEFAULT_MAX_QUARANTINE,
    NARRATIVE_MEDIA_DELTA_PATCH_DIFF_DIGEST_DOMAIN,
    NARRATIVE_MEDIA_DELTA_PATCH_ENVELOPE_DIGEST_DOMAIN, NARRATIVE_MEDIA_DELTA_PATCH_FILE_EXTENSION,
    NARRATIVE_MEDIA_DELTA_PATCH_HISTORY_DIR_NAME, NARRATIVE_MEDIA_DELTA_PATCH_MAX_HISTORY_LIMIT,
    NARRATIVE_MEDIA_DELTA_PATCH_MAX_LOCALES, NARRATIVE_MEDIA_DELTA_PATCH_MAX_PAYLOAD_BYTES,
    NARRATIVE_MEDIA_DELTA_PATCH_MAX_QUARANTINE_LIMIT,
    NARRATIVE_MEDIA_DELTA_PATCH_MAX_SUBTITLE_DELTAS,
    NARRATIVE_MEDIA_DELTA_PATCH_MAX_VARIANT_DELTAS,
    NARRATIVE_MEDIA_DELTA_PATCH_MAX_VOICEOVER_DELTAS,
    NARRATIVE_MEDIA_DELTA_PATCH_PAYLOAD_DIGEST_DOMAIN,
    NARRATIVE_MEDIA_DELTA_PATCH_QUARANTINE_DIR_NAME, NARRATIVE_MEDIA_DELTA_PATCH_QUARANTINE_SUFFIX,
    NARRATIVE_MEDIA_DELTA_PATCH_SCHEMA_VERSION,
    NARRATIVE_MEDIA_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION,
    NARRATIVE_MEDIA_DELTA_PATCH_STORE_DIR_NAME, NARRATIVE_MEDIA_DELTA_PATCH_TEMP_SUFFIX,
    NarrativeMediaAssetVariantDelta, NarrativeMediaDeltaAssetVariantKind,
    NarrativeMediaDeltaAuditFinding, NarrativeMediaDeltaAuditStatus, NarrativeMediaDeltaLayerTier,
    NarrativeMediaDeltaOpKind, NarrativeMediaDeltaPatchDiff, NarrativeMediaDeltaPatchDiffKind,
    NarrativeMediaDeltaPatchSnapshot, NarrativeMediaDeltaPatchStoreAuditOptions,
    NarrativeMediaDeltaPatchStoreAuditReport, NarrativeMediaDeltaPatchStoreAuditTransition,
    NarrativeMediaDeltaPatchStoreDiffOptions, NarrativeMediaDeltaPatchStoreDiffReport,
    NarrativeMediaDeltaPatchStoreHistoryItem, NarrativeMediaDeltaPatchStoreInspectOptions,
    NarrativeMediaDeltaPatchStoreInspectReport, NarrativeMediaDeltaPatchStoreIntegrityStatus,
    NarrativeMediaDeltaPatchStoreOutputFormat, NarrativeMediaDeltaPatchStorePruneOptions,
    NarrativeMediaDeltaPatchStorePruneReport, NarrativeMediaDeltaPatchStoreVerifyOptions,
    NarrativeMediaDeltaPatchStoreVerifyReport, NarrativeMediaDeltaPatchSummary,
    NarrativeMediaDeltaPreflightAudit, NarrativeMediaLocaleCoverageDelta,
    NarrativeMediaLocaleCoverageDeltaDiff, NarrativeMediaSubtitleTrackDelta,
    NarrativeMediaTrackDeltaDiff, NarrativeMediaVariantDeltaDiff,
    NarrativeMediaVoiceoverTrackDelta, audit_narrative_media_delta_patch_store_cli,
    compute_narrative_media_delta_coverage_bps, compute_narrative_media_delta_patch_diff,
    diff_narrative_media_delta_patch_store_cli, inspect_narrative_media_delta_patch_store_cli,
    narrative_media_delta_patch_history_file_name, narrative_media_delta_patch_store_usage_text,
    parse_narrative_media_delta_patch_history_sequence,
    parse_narrative_media_delta_patch_snapshot_str, prune_narrative_media_delta_patch_store_cli,
    run_narrative_media_delta_patch_store_subcommand, save_narrative_media_delta_patch_snapshot,
    validate_narrative_media_delta_patch_id, validate_narrative_media_delta_virtual_path,
    verify_narrative_media_delta_patch_store_cli,
};
pub use crate::narrative_quest_delta_patch_store_cli::{
    NARRATIVE_QUEST_DELTA_PATCH_ACTIVE_FILE_NAME, NARRATIVE_QUEST_DELTA_PATCH_BACKUP_SUFFIX,
    NARRATIVE_QUEST_DELTA_PATCH_BASELINE_DIGEST_DOMAIN,
    NARRATIVE_QUEST_DELTA_PATCH_DEFAULT_MAX_HISTORY,
    NARRATIVE_QUEST_DELTA_PATCH_DEFAULT_MAX_QUARANTINE,
    NARRATIVE_QUEST_DELTA_PATCH_DIFF_DIGEST_DOMAIN, NARRATIVE_QUEST_DELTA_PATCH_FILE_EXTENSION,
    NARRATIVE_QUEST_DELTA_PATCH_HISTORY_DIR_NAME, NARRATIVE_QUEST_DELTA_PATCH_MAX_AUDIT_FINDINGS,
    NARRATIVE_QUEST_DELTA_PATCH_MAX_DELTAS, NARRATIVE_QUEST_DELTA_PATCH_MAX_FLAGS_PER_ELEMENT,
    NARRATIVE_QUEST_DELTA_PATCH_MAX_HISTORY_LIMIT, NARRATIVE_QUEST_DELTA_PATCH_MAX_ID_LEN,
    NARRATIVE_QUEST_DELTA_PATCH_MAX_OBJECTIVES_PER_STAGE,
    NARRATIVE_QUEST_DELTA_PATCH_MAX_PAYLOAD_BYTES, NARRATIVE_QUEST_DELTA_PATCH_MAX_PREREQUISITES,
    NARRATIVE_QUEST_DELTA_PATCH_MAX_QUARANTINE_LIMIT, NARRATIVE_QUEST_DELTA_PATCH_MAX_QUESTS,
    NARRATIVE_QUEST_DELTA_PATCH_MAX_STAGES_PER_QUEST, NARRATIVE_QUEST_DELTA_PATCH_MAX_TEXT_LEN,
    NARRATIVE_QUEST_DELTA_PATCH_MAX_TRANSITIONS_PER_STAGE,
    NARRATIVE_QUEST_DELTA_PATCH_MAX_WORKSPACE_ID_LEN, NARRATIVE_QUEST_DELTA_PATCH_MIN_ID_LEN,
    NARRATIVE_QUEST_DELTA_PATCH_PAYLOAD_DIGEST_DOMAIN,
    NARRATIVE_QUEST_DELTA_PATCH_QUARANTINE_DIR_NAME, NARRATIVE_QUEST_DELTA_PATCH_QUARANTINE_SUFFIX,
    NARRATIVE_QUEST_DELTA_PATCH_SCHEMA_VERSION, NARRATIVE_QUEST_DELTA_PATCH_SNAPSHOT_DIGEST_DOMAIN,
    NARRATIVE_QUEST_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION,
    NARRATIVE_QUEST_DELTA_PATCH_STORE_DIR_NAME, NARRATIVE_QUEST_DELTA_PATCH_TEMP_SUFFIX,
    NarrativeQuestDeltaAuditFinding, NarrativeQuestDeltaAuditSeverity,
    NarrativeQuestDeltaGraphRecord, NarrativeQuestDeltaObjective, NarrativeQuestDeltaOpKind,
    NarrativeQuestDeltaPatchBuildParams, NarrativeQuestDeltaPatchDiffChangeKind,
    NarrativeQuestDeltaPatchDiffEntry, NarrativeQuestDeltaPatchSnapshot,
    NarrativeQuestDeltaPatchStats, NarrativeQuestDeltaPatchStoreAuditItem,
    NarrativeQuestDeltaPatchStoreAuditOptions, NarrativeQuestDeltaPatchStoreAuditReport,
    NarrativeQuestDeltaPatchStoreDiffOptions, NarrativeQuestDeltaPatchStoreDiffReport,
    NarrativeQuestDeltaPatchStoreFileCheck, NarrativeQuestDeltaPatchStoreHistoryItem,
    NarrativeQuestDeltaPatchStoreInspectOptions, NarrativeQuestDeltaPatchStoreInspectReport,
    NarrativeQuestDeltaPatchStoreIntegrityStatus, NarrativeQuestDeltaPatchStoreOutputFormat,
    NarrativeQuestDeltaPatchStorePruneOptions, NarrativeQuestDeltaPatchStorePruneReport,
    NarrativeQuestDeltaPatchStoreVerifyOptions, NarrativeQuestDeltaPatchStoreVerifyReport,
    NarrativeQuestDeltaPatchSummary, NarrativeQuestDeltaPreflightAudit,
    NarrativeQuestDeltaPreflightVerdict, NarrativeQuestDeltaProtectionPolicy,
    NarrativeQuestDeltaQuestChange, NarrativeQuestDeltaStage, NarrativeQuestDeltaStageKind,
    NarrativeQuestDeltaStringChange, NarrativeQuestDeltaTransition, NarrativeQuestProtectedDeltaOp,
    audit_narrative_quest_delta_patch_store_cli, compute_narrative_quest_delta_patch_diff,
    compute_narrative_quest_patch_stats, diff_narrative_quest_delta_patch_store_cli,
    inspect_narrative_quest_delta_patch_store_cli, narrative_quest_delta_patch_history_file_name,
    narrative_quest_delta_patch_store_usage_text,
    parse_narrative_quest_delta_patch_history_sequence, parse_narrative_quest_snapshot_from_json,
    parse_narrative_quest_snapshot_from_ron, prune_narrative_quest_delta_patch_store_cli,
    run_narrative_quest_delta_patch_store_subcommand, save_narrative_quest_delta_patch_snapshot,
    serialize_narrative_quest_snapshot_to_canonical_json,
    serialize_narrative_quest_snapshot_to_canonical_ron,
    verify_narrative_quest_delta_patch_store_cli,
};
pub use crate::nav_bake::{
    MAX_NAV_INPUT_BYTES, MAX_NAV_MANIFEST_BYTES, NAV_BAKE_COMMAND_JSON_SCHEMA_VERSION,
    NAV_BAKE_MANIFEST_FILE, NAV_BAKE_MANIFEST_SCHEMA_VERSION, NAV_BAKE_TILES_DIR,
    NAV_VERIFY_COMMAND_JSON_SCHEMA_VERSION, NavBakeError, NavBakeManifest, NavBakeOptions,
    NavBakeReport, NavTileManifestEntry, NavVerifyReport, bake_navmesh_incremental,
    default_deterministic_nav_scene, parse_nav_scene_config, verify_nav_bake_output,
};
pub use crate::package::{
    MAX_PACKAGE_MANIFEST_BYTES, PACKAGE_COMMAND_JSON_SCHEMA_VERSION, PACKAGE_MANIFEST_FILE,
    PACKAGE_MANIFEST_SCHEMA_VERSION, PACKAGE_VERIFY_JSON_SCHEMA_VERSION, PackageAssetInput,
    PackageError, PackageFailureKind, PackageFileEntry, PackageFileKind, PackageManifest,
    PackageOptions, PackageReport, PackageUbpkInfo, PackageVerifyReport, RELEASE_UBPK_REL_PATH,
    SYMBOL_BUNDLE_MANIFEST_FILE, SYMBOL_BUNDLE_MANIFEST_SCHEMA_VERSION, SymbolBundleManifest,
    SymbolEntry, SymbolFormat, build_release_package, default_symbols_out_dir,
    verify_release_package,
};
pub use crate::perf_regression_gate_cli::{
    DEFAULT_ABSOLUTE_NOISE_FLOOR_US, DEFAULT_MAX_MEM_REGRESSION_BPS,
    DEFAULT_MAX_P95_REGRESSION_BPS, DEFAULT_MAX_P99_REGRESSION_BPS, MAX_PERF_GATE_FILE_BYTES,
    MAX_PERF_GATE_METRICS, MetricFieldComparison, PERF_GATE_SCHEMA_VERSION,
    PERF_GATE_STATE_HASH_DOMAIN, PerfGateExit, PerfGateOutputFormat, PerfGatePolicy,
    PerfGateReport, PerfGateRunner, PerfMetricComparison, PerfMetricSample, PerfSnapshot,
    compute_delta_bps, evaluate_perf_gate, evaluate_perf_gate_paths, parse_policy_json,
    parse_snapshot_json, perf_gate_usage_text,
};
pub use crate::qa_farm::{
    BISECT_REPORT_JSON_FILE_NAME, BISECT_REPORT_JSON_SCHEMA_VERSION, BISECT_REPORT_MD_FILE_NAME,
    BisectCheckpoint, DEFAULT_MAX_REPRO_ARTIFACTS_PER_SCENARIO,
    DEFAULT_QA_FARM_CHECKPOINT_INTERVAL, DEFAULT_QA_FARM_ENTITIES, DEFAULT_QA_FARM_TICK_HZ,
    DEFAULT_REPRO_POST_TICKS, DEFAULT_REPRO_PRE_TICKS, DivergenceReport, EntityComponentDiff,
    EntityDiffSummary, HeadlessReplayBisector, LayerDivergence, MAX_QA_FARM_MANIFEST_BYTES,
    MAX_SCENARIO_SEED_COUNT, MAX_TOP_ENTITY_DIFFS, MINIMAL_REPRO_SLICE_FILE_NAME,
    MinimalReproSlice, QA_FARM_MANIFEST_SCHEMA_VERSION, QA_FARM_MERGED_REPORT_SCHEMA_VERSION,
    QA_FARM_SHARD_REPORT_SCHEMA_VERSION, QaFarmBisectOptions, QaFarmBisectReport,
    QaFarmBisectSummary, QaFarmCrashTriage, QaFarmDesyncTriage, QaFarmManifest, QaFarmMergeOptions,
    QaFarmMergedReport, QaFarmRunOptions, QaFarmScenarioMeta, QaFarmScenarioSummary,
    QaFarmSeedRecord, QaFarmShardReport, QaFarmShardScenarioReport, QaFarmTask,
    REPRO_SLICE_SCHEMA_VERSION, ReproReplayVerification, ReproSliceConfig, ReproSliceFrame,
    ReproSliceMetadata, ReproSliceWindow, SHARD_REPORT_FILE_NAME, ScenarioMatrixEntry,
    SerializedLayeredWorldHash, ShardSpec, compute_farm_matrix_hash, compute_repro_slice_digest,
    compute_scenario_matrix_hash, format_input_window, merge_qa_farm_shards, qa_farm_usage_text,
    resolve_manifest_path, run_qa_farm_bisect, run_qa_farm_shard,
};
pub use crate::replay_diff::{
    DivergenceKind, MAX_REPLAY_FILE_BYTES, REPLAY_DIFF_JSON_SCHEMA_VERSION, ReplayBatchDiffReport,
    ReplayBatchEntryReport, ReplayDiffOptions, ReplayDiffReport, ReplayLayerDiffEntry,
    ReplayLayeredDiff, ReplayMetadata, ReplaySourceKind, ReplayTickEntry, ReplayTimeline,
    classify_input_error, classify_replay_hub_error, diff_replay_directories,
    diff_replay_directories_with_mod_audit, diff_replay_directories_with_options,
    diff_replay_directories_with_strategy, diff_replay_files, diff_replay_files_with_options,
    diff_replay_files_with_strategy, diff_replay_paths, diff_replay_paths_with_mod_audit,
    diff_replay_paths_with_options, diff_replay_paths_with_strategy, diff_replay_timelines,
    diff_replay_timelines_with_mod_audit, diff_replay_timelines_with_options,
    diff_replay_timelines_with_strategy, format_hash_log_line, parse_search_strategy,
    search_strategy_name,
};
pub use crate::replay_mod_audit::{
    MAX_MOD_BASELINE_BYTES, REPLAY_MOD_AUDIT_JSON_SCHEMA_VERSION, ReplayModAuditReport,
    ReplayModEntrySummary, ReplayModFingerprintSummary, ReplayModMismatchEntry,
    load_mod_baseline_from_path, mod_mismatch_kind_name, mod_mismatch_policy_name,
    parse_mod_baseline_json, parse_mod_mismatch_policy,
};
pub use crate::replay_profile_cli::{
    DEFAULT_REPLAY_PROFILE_MAX_TICK_GAP, REPLAY_PROFILE_BPS_SCALE, REPLAY_PROFILE_DIGEST_DOMAIN,
    REPLAY_PROFILE_JSON_SCHEMA_VERSION, ReplayActionFrequency, ReplayProfileAnomaly,
    ReplayProfileOptions, ReplayProfileOutputFormat, ReplayProfileReport, profile_replay_bytes,
    profile_replay_file, profile_replay_path, replay_profile_usage_text,
};
pub use crate::replay_verify_cli::{
    MAX_REPLAY_VERIFY_BATCH_FILES, MAX_REPLAY_VERIFY_FILE_BYTES, MAX_REPLAY_VERIFY_PARSE_DEPTH,
    REPLAY_VERIFY_BATCH_DIGEST_DOMAIN, REPLAY_VERIFY_ENTRY_DIGEST_DOMAIN,
    REPLAY_VERIFY_JSON_SCHEMA_VERSION, REPLAY_VERIFY_REPORT_DIGEST_DOMAIN,
    ReplayVerifyArtifactKind, ReplayVerifyBatchReport, ReplayVerifyEntryReport,
    ReplayVerifyFinding, ReplayVerifyInputFormat, ReplayVerifyOptions, ReplayVerifyOutputFormat,
    ReplayVerifySeverity, replay_verify_usage_text, verify_replay_batch_bytes,
    verify_replay_batch_path,
};
pub use crate::save_migration_audit_cli::{
    AuditSeverity, MAX_LOSSY_FIELDS_PER_STEP, MAX_MIGRATION_FIXTURES, MAX_MIGRATION_STEPS,
    MAX_SAVE_MIGRATION_AUDIT_FILE_BYTES, MAX_SAVE_MIGRATION_AUDIT_PARSE_DEPTH, MAX_VERSION_SPAN,
    MigrationAuditFinding, MigrationAuditManifest, MigrationStepSpec,
    SAVE_MIGRATION_AUDIT_REPORT_HASH_DOMAIN, SAVE_MIGRATION_AUDIT_SCHEMA_VERSION, SaveFixtureCase,
    SaveMigrationAuditError, SaveMigrationAuditExitCode, SaveMigrationAuditInputFormat,
    SaveMigrationAuditOutputFormat, SaveMigrationAuditReport, evaluate_save_migration_audit,
    evaluate_save_migration_audit_path, load_save_migration_audit_manifest_from_path,
    parse_save_migration_audit_manifest_auto, parse_save_migration_audit_manifest_json,
    parse_save_migration_audit_manifest_ron, save_migration_audit_usage_text,
};
pub use crate::scaffold::{
    MAX_TARGET_PATH_BYTES, STARTER_RUST_TOOLCHAIN_TOML, ScaffoldFailure, ScaffoldOptions,
    ScaffoldReport, ScaffoldTemplate, sanitize_project_name, scaffold_project,
};
pub use crate::snapshot_diff_cli::{
    MAX_SNAPSHOT_FILE_BYTES, MAX_SNAPSHOT_PARSE_DEPTH, SNAPSHOT_DIFF_JSON_SCHEMA_VERSION,
    SNAPSHOT_DIFF_REPORT_DIGEST_DOMAIN, SNAPSHOT_DIFF_SNAPSHOT_DIGEST_DOMAIN,
    SnapshotComponentDiff, SnapshotDiffKind, SnapshotDiffOptions, SnapshotDiffOutputFormat,
    SnapshotDiffReport, SnapshotEntityDiff, SnapshotFieldDiff, SnapshotInputFormat,
    SnapshotResourceDiff, SnapshotSubsystemHashDiff, SnapshotValue, diff_snapshot_bytes,
    diff_snapshot_paths, snapshot_diff_usage_text,
};
pub use crate::stress::{
    BaselineEvaluation, CRASH_BUNDLE_DIR_NAME, CollectedCrashBundle, DEFAULT_SYNTHETIC_SCENARIO,
    DumpedReplayRecord, ExternalCommandRunner, RUNNER_CONTRACT_V1, RUNNER_CONTRACT_V2,
    RUNNER_CONTRACT_VERSION, STRESS_BASELINE_SCHEMA_VERSION, STRESS_REPORT_JSON_SCHEMA_VERSION,
    SeedExecutionContext, SeedExecutionStatus, SeedRunRecord, StressBaseline, StressBenchReport,
    StressCheckReport, StressMatrixConfig, StressMatrixReport, StressRunSpec, StressRunner,
    StressSeedExecution, StressSeedOutcome, StressSummary, SyntheticCoreRunner,
    discover_and_verify_crash_bundles, dump_replay_for_seed, parse_contract_outcome,
    parse_contract_v1_outcome, run_stress_matrix_with_runner, stress_usage_text,
};
pub use unbound_engine_core::time_machine::DesyncSearchStrategy as ReplayDiffSearchStrategy;

pub const REPLAY_INSPECT_JSON_SCHEMA_VERSION: u64 = 1;
pub const MAX_CLI_ARGS: usize = 64;
pub const MAX_CLI_ARG_BYTES: usize = 4096;

pub const EXIT_OK: u8 = 0;
pub const EXIT_INVALID_ARGS: u8 = 2;
pub const EXIT_IO: u8 = 3;
pub const EXIT_VALIDATION_FAILED: u8 = 4;
pub const EXIT_DOCTOR_FAILED: u8 = 5;
pub const EXIT_SCAFFOLD_FAILED: u8 = 6;
pub const EXIT_REPLAY_FAILED: u8 = 7;
pub const EXIT_REPLAY_DIVERGED: u8 = 8;
pub const EXIT_BUNDLE_FAILED: u8 = 9;
pub const EXIT_BUNDLE_CHANGED: u8 = 10;
pub const EXIT_STRESS_DETERMINISM_FAILED: u8 = 11;
pub const EXIT_STRESS_THRESHOLD_FAILED: u8 = 12;
pub const EXIT_STRESS_EXECUTION_FAILED: u8 = 13;
pub const EXIT_PACKAGE_TAMPERED: u8 = 14;
pub const EXIT_NAV_BAKE_FAILED: u8 = 15;
pub const EXIT_NAV_VERIFY_FAILED: u8 = 16;
pub const EXIT_PACKAGE_FAILED: u8 = 17;
pub const EXIT_CRASH_INSPECT_FAILED: u8 = 18;
pub const EXIT_CRASH_INSPECT_MISMATCH: u8 = 19;
pub const EXIT_CTL_FAILED: u8 = 20;
pub const EXIT_CTL_RPC_ERROR: u8 = 21;
pub const EXIT_MOD_INVALID: u8 = 22;
pub const EXIT_MOD_TAMPERED: u8 = 23;
pub const EXIT_QA_FARM_MATRIX_FAILED: u8 = 24;
pub const EXIT_QA_FARM_BISECT_FAILED: u8 = 25;
pub const EXIT_QA_FARM_CONFIG_INVALID: u8 = 26;
pub const EXIT_CAS_CORRUPTED: u8 = 27;
pub const EXIT_CAS_GC_FAILED: u8 = 28;
pub const EXIT_RELOAD_PLAN_FAILED: u8 = 29;
pub const EXIT_ANIM_CHECK_FAILED: u8 = 30;
pub const EXIT_REPLAY_MOD_MISMATCH: u8 = 31;
pub const EXIT_MOD_AUDIT_CONFLICT: u8 = 32;
pub const EXIT_I18N_AUDIT_FAILED: u8 = 33;
pub const EXIT_I18N_FAILED: u8 = 34;
pub const EXIT_MOD_OVERLAY_CONFLICT: u8 = 35;
pub const EXIT_MOD_OVERLAY_OWNER_FLIP: u8 = 36;
pub const EXIT_MOD_OVERLAY_FAILED: u8 = 37;
pub const EXIT_MOD_MIGRATION_MISSING: u8 = 38;
pub const EXIT_MOD_MIGRATION_BREAKING: u8 = 39;
pub const EXIT_MOD_MIGRATION_FAILED: u8 = 40;
pub const EXIT_MOD_RESOLVE_ERROR: u8 = 41;
pub const EXIT_MOD_RESOLVE_WARNING: u8 = 42;
pub const EXIT_MOD_RESOLVE_FAILED: u8 = 43;
pub const EXIT_MOD_I18N_CONFLICT: u8 = 44;
pub const EXIT_MOD_I18N_PLACEHOLDER_MISMATCH: u8 = 45;
pub const EXIT_MOD_I18N_MISSING: u8 = 46;
pub const EXIT_MOD_I18N_FAILED: u8 = 47;
pub const EXIT_I18N_DELTA_BASE_DRIFT: u8 = 48;
pub const EXIT_I18N_DELTA_CONFLICT: u8 = 49;
pub const EXIT_I18N_DELTA_ROLLED_BACK: u8 = 50;
pub const EXIT_I18N_DELTA_RECOVERY_FAILED: u8 = 51;
pub const EXIT_I18N_DELTA_FAILED: u8 = 52;
pub const EXIT_MOD_QUARANTINE_NOT_FOUND: u8 = 53;
pub const EXIT_MOD_QUARANTINE_CONFLICT: u8 = 54;
pub const EXIT_MOD_QUARANTINE_CORRUPTED: u8 = 55;
pub const EXIT_MOD_QUARANTINE_ROLLED_BACK: u8 = 56;
pub const EXIT_MOD_QUARANTINE_CRASH_SIMULATED: u8 = 57;
pub const EXIT_MOD_QUARANTINE_RECOVERY_FAILED: u8 = 58;
pub const EXIT_MOD_QUARANTINE_FAILED: u8 = 59;
pub const EXIT_I18N_FONT_AUDIT_CRITICAL: u8 = 60;
pub const EXIT_I18N_FONT_AUDIT_WARNING: u8 = 61;
pub const EXIT_I18N_FONT_AUDIT_FAILED: u8 = 62;
pub const EXIT_MOD_LOCKFILE_VIOLATION: u8 = 63;
pub const EXIT_MOD_LOCKFILE_PROFILE_DRIFT: u8 = 64;
pub const EXIT_MOD_LOCKFILE_FAILED: u8 = 65;
pub const EXIT_I18N_VARIANT_AUDIT_CONFLICT: u8 = 66;
pub const EXIT_I18N_VARIANT_AUDIT_COVERAGE: u8 = 67;
pub const EXIT_I18N_VARIANT_AUDIT_FAILED: u8 = 68;
pub const EXIT_MOD_DELTA_BUNDLE_REJECTED: u8 = 69;
pub const EXIT_MOD_DELTA_BUNDLE_CHANGES: u8 = 70;
pub const EXIT_MOD_DELTA_BUNDLE_FAILED: u8 = 71;
pub const EXIT_NARRATIVE_MEDIA_AUDIT_REJECTED: u8 = 72;
pub const EXIT_NARRATIVE_MEDIA_RESOLVE_MISSING: u8 = 73;
pub const EXIT_NARRATIVE_MEDIA_AUDIT_FAILED: u8 = 74;
pub const EXIT_MOD_SANDBOX_AUDIT_BLOCKED: u8 = 75;
pub const EXIT_MOD_SANDBOX_AUDIT_WARN: u8 = 76;
pub const EXIT_MOD_SANDBOX_AUDIT_FAILED: u8 = 77;
pub const EXIT_I18N_VARIANT_STORE_CORRUPTED: u8 = 78;
pub const EXIT_I18N_VARIANT_STORE_NOT_FOUND: u8 = 79;
pub const EXIT_I18N_VARIANT_STORE_FAILED: u8 = 80;
pub const EXIT_NARRATIVE_CHECKPOINT_CORRUPTED: u8 = 81;
pub const EXIT_NARRATIVE_CHECKPOINT_NOT_FOUND: u8 = 82;
pub const EXIT_NARRATIVE_CHECKPOINT_FAILED: u8 = 83;
pub const EXIT_NARRATIVE_MEDIA_BUNDLE_CORRUPTED: u8 = 84;
pub const EXIT_NARRATIVE_MEDIA_BUNDLE_NOT_FOUND: u8 = 85;
pub const EXIT_NARRATIVE_MEDIA_BUNDLE_FAILED: u8 = 86;
pub const EXIT_MOD_SANDBOX_ATTESTATION_DENIED: u8 = 87;
pub const EXIT_MOD_SANDBOX_ATTESTATION_NOT_FOUND: u8 = 88;
pub const EXIT_MOD_SANDBOX_ATTESTATION_FAILED: u8 = 89;
pub const EXIT_NARRATIVE_DIALOGUE_STATE_CORRUPTED: u8 = 90;
pub const EXIT_NARRATIVE_DIALOGUE_STATE_NOT_FOUND: u8 = 91;
pub const EXIT_NARRATIVE_DIALOGUE_STATE_FAILED: u8 = 92;
pub const EXIT_I18N_FONT_FALLBACK_STORE_CORRUPTED: u8 = 93;
pub const EXIT_I18N_FONT_FALLBACK_STORE_NOT_FOUND: u8 = 94;
pub const EXIT_I18N_FONT_FALLBACK_STORE_FAILED: u8 = 95;
pub const EXIT_MOD_DEPENDENCY_LOCK_PATCH_STORE_CORRUPTED: u8 = 96;
pub const EXIT_MOD_DEPENDENCY_LOCK_PATCH_STORE_NOT_FOUND: u8 = 97;
pub const EXIT_MOD_DEPENDENCY_LOCK_PATCH_STORE_FAILED: u8 = 98;
pub const EXIT_I18N_GLOSSARY_TERM_STORE_CORRUPTED: u8 = 99;
pub const EXIT_I18N_GLOSSARY_TERM_STORE_NOT_FOUND: u8 = 100;
pub const EXIT_I18N_GLOSSARY_TERM_STORE_FAILED: u8 = 101;
pub const EXIT_MOD_CAPABILITY_POLICY_STORE_CORRUPTED: u8 = 102;
pub const EXIT_MOD_CAPABILITY_POLICY_STORE_NOT_FOUND: u8 = 103;
pub const EXIT_MOD_CAPABILITY_POLICY_STORE_FAILED: u8 = 104;
pub const EXIT_NARRATIVE_MEDIA_DELTA_PATCH_STORE_CORRUPTED: u8 = 105;
pub const EXIT_NARRATIVE_MEDIA_DELTA_PATCH_STORE_NOT_FOUND: u8 = 106;
pub const EXIT_NARRATIVE_MEDIA_DELTA_PATCH_STORE_FAILED: u8 = 107;
pub const EXIT_MOD_LOAD_ORDER_DELTA_PATCH_STORE_CORRUPTED: u8 = 108;
pub const EXIT_MOD_LOAD_ORDER_DELTA_PATCH_STORE_NOT_FOUND: u8 = 109;
pub const EXIT_MOD_LOAD_ORDER_DELTA_PATCH_STORE_FAILED: u8 = 110;
/// 多语言资产变体增量补丁存储校验失败退出码（双层 BLAKE3 篡改/结构损坏/严格模式残留）。
pub const EXIT_I18N_VARIANT_DELTA_PATCH_STORE_VERIFY_FAILED: u8 = 111;
/// 多语言资产变体增量补丁存储审计/差异门禁违规退出码。
pub const EXIT_I18N_VARIANT_DELTA_PATCH_STORE_AUDIT_VIOLATION: u8 = 112;
/// 多语言资产变体增量补丁存储读写、缺失目录/序号或格式错误退出码。
pub const EXIT_I18N_VARIANT_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR: u8 = 113;
/// Mod 配置文件集存储离线校验失败退出码（文件损坏、未知字段、BLAKE3 摘要篡改、激活绑定不匹配或严格模式残留）。
pub const EXIT_MOD_PROFILE_STORE_VERIFY_FAILED: u8 = 114;
/// Mod 配置文件集存储策略审计或差异门禁违规退出码。
pub const EXIT_MOD_PROFILE_STORE_AUDIT_VIOLATION: u8 = 115;
/// Mod 配置文件集存储读写、缺失目录/配置档/世代或参数/格式错误退出码。
pub const EXIT_MOD_PROFILE_STORE_IO_OR_FORMAT_ERROR: u8 = 116;
/// 多语言文案目录增量补丁存储离线校验失败退出码（文件损坏、未知字段、双层 BLAKE3 摘要篡改、契约非法或严格模式残留）。
pub const EXIT_I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_VERIFY_FAILED: u8 = 117;
/// 多语言文案目录增量补丁存储合规审计或差异门禁违规退出码。
pub const EXIT_I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_AUDIT_VIOLATION: u8 = 118;
/// 多语言文案目录增量补丁存储读写、缺失目录/序号或参数/格式错误退出码。
pub const EXIT_I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR: u8 = 119;
/// Mod 沙箱资源配额增量补丁存储离线校验失败退出码（文件损坏、未知字段、双层 BLAKE3 摘要篡改、契约非法或严格模式残留）。
pub const EXIT_MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_VERIFY_FAILED: u8 = 120;
/// Mod 沙箱资源配额增量补丁存储合规审计或差异门禁违规退出码。
pub const EXIT_MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_AUDIT_VIOLATION: u8 = 121;
/// Mod 沙箱资源配额增量补丁存储读写、缺失目录/序号或参数/格式错误退出码。
pub const EXIT_MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR: u8 = 122;
/// Mod 本地化覆写层增量补丁存储离线校验失败退出码（文件损坏、未知字段、双层 BLAKE3 摘要篡改、占位符/增量非法或严格模式残留）。
pub const EXIT_MOD_I18N_OVERLAY_DELTA_PATCH_STORE_VERIFY_FAILED: u8 = 123;
/// Mod 本地化覆写层增量补丁存储合规审计或差异门禁违规退出码。
pub const EXIT_MOD_I18N_OVERLAY_DELTA_PATCH_STORE_AUDIT_VIOLATION: u8 = 124;
/// Mod 本地化覆写层增量补丁存储读写、缺失目录/序号或参数/格式错误退出码。
pub const EXIT_MOD_I18N_OVERLAY_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR: u8 = 125;
/// Mod 沙箱安全证明增量补丁存储离线校验失败退出码（文件损坏、未知字段、双层 BLAKE3 摘要篡改、序号不一致或严格模式残留）。
pub const EXIT_MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_VERIFY_FAILED: u8 = 126;
/// Mod 沙箱安全证明增量补丁存储合规审计或差异门禁违规退出码。
pub const EXIT_MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_AUDIT_VIOLATION: u8 = 127;
/// Mod 沙箱安全证明增量补丁存储读写、缺失目录/序号或参数/格式错误退出码。
pub const EXIT_MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR: u8 = 128;
/// 国际化字体回退增量补丁存储离线校验失败退出码（文件损坏、双层 BLAKE3 摘要/审批令牌篡改、哈希链断链、增量冲突或严格模式残留）。
pub const EXIT_I18N_FONT_FALLBACK_DELTA_PATCH_STORE_VERIFY_FAILED: u8 = 129;
/// 国际化字体回退增量补丁存储合规审计或差异门禁违规退出码。
pub const EXIT_I18N_FONT_FALLBACK_DELTA_PATCH_STORE_AUDIT_VIOLATION: u8 = 130;
/// 国际化字体回退增量补丁存储读写、缺失目录/序号或参数/格式错误退出码。
pub const EXIT_I18N_FONT_FALLBACK_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR: u8 = 131;
/// Mod 配置档增量补丁存储离线校验失败退出码（文件损坏、双层 BLAKE3 摘要篡改、哈希链断链或严格模式残留）。
pub const EXIT_MOD_PROFILE_DELTA_PATCH_STORE_VERIFY_FAILED: u8 = 132;
/// Mod 配置档增量补丁存储合规审计或差异门禁违规退出码。
pub const EXIT_MOD_PROFILE_DELTA_PATCH_STORE_AUDIT_VIOLATION: u8 = 133;
/// Mod 配置档增量补丁存储读写、缺失目录/序号或参数/格式错误退出码。
pub const EXIT_MOD_PROFILE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR: u8 = 134;
/// 叙事对话增量补丁存储离线校验失败退出码（文件损坏、双层 BLAKE3 摘要篡改、图拓扑违规、哈希链断链或严格模式残留）。
pub const EXIT_NARRATIVE_DIALOGUE_DELTA_PATCH_STORE_VERIFY_FAILED: u8 = 135;
/// 叙事对话增量补丁存储合规审计或差异策略违规退出码。
pub const EXIT_NARRATIVE_DIALOGUE_DELTA_PATCH_STORE_AUDIT_VIOLATION: u8 = 136;
/// 叙事对话增量补丁存储读写、缺失目录/序号或参数/格式错误退出码。
pub const EXIT_NARRATIVE_DIALOGUE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR: u8 = 137;
/// Mod 隔离区增量补丁存储离线校验失败退出码（文件损坏、双层 BLAKE3 摘要篡改、状态机/预检违规、哈希链断链或严格模式残留）。
pub const EXIT_MOD_QUARANTINE_DELTA_PATCH_STORE_VERIFY_FAILED: u8 = 138;
/// Mod 隔离区增量补丁存储合规审计或差异策略门禁违规退出码。
pub const EXIT_MOD_QUARANTINE_DELTA_PATCH_STORE_AUDIT_VIOLATION: u8 = 139;
/// Mod 隔离区增量补丁存储读写、缺失目录/序号或参数/格式错误退出码。
pub const EXIT_MOD_QUARANTINE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR: u8 = 140;
/// 叙事任务增量补丁存储离线校验失败退出码（文件损坏、双层 BLAKE3 摘要篡改、图拓扑/预检违规、哈希链断链或严格模式残留）。
pub const EXIT_NARRATIVE_QUEST_DELTA_PATCH_STORE_VERIFY_FAILED: u8 = 141;
/// 叙事任务增量补丁存储合规审计或差异策略门禁违规退出码。
pub const EXIT_NARRATIVE_QUEST_DELTA_PATCH_STORE_AUDIT_VIOLATION: u8 = 142;
/// 叙事任务增量补丁存储读写、缺失目录/序号或参数/格式错误退出码。
pub const EXIT_NARRATIVE_QUEST_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR: u8 = 143;
/// Mod 清单锁文件增量补丁存储离线校验失败退出码（文件损坏、双层 BLAKE3 摘要篡改、哈希链断链、受保护/固定锁条目契约非法或严格模式残留）。
pub const EXIT_MOD_MANIFEST_LOCKFILE_DELTA_PATCH_STORE_VERIFY_FAILED: u8 = 144;
/// Mod 清单锁文件增量补丁存储合规审计或差异策略门禁违规退出码。
pub const EXIT_MOD_MANIFEST_LOCKFILE_DELTA_PATCH_STORE_AUDIT_VIOLATION: u8 = 145;
/// Mod 清单锁文件增量补丁存储读写、缺失目录/序号或参数/格式错误退出码。
pub const EXIT_MOD_MANIFEST_LOCKFILE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR: u8 = 146;
/// i18n 本地化偏好存储离线校验失败退出码（文件损坏、BLAKE3 摘要篡改、schema 版本非法、字段越界或回滚日志一致性校验失败）。
pub const EXIT_I18N_LOCALE_PREF_STORE_VERIFY_FAILED: u8 = 147;
/// i18n 本地化偏好存储离线合规审计或差异策略门禁违规退出码。
pub const EXIT_I18N_LOCALE_PREF_STORE_AUDIT_VIOLATION: u8 = 148;
/// i18n 本地化偏好存储读写、缺失文件或参数/格式错误退出码。
pub const EXIT_I18N_LOCALE_PREF_STORE_IO_OR_FORMAT_ERROR: u8 = 149;
/// Mod 存档兼容策略阻断或严重危害退出码（`BlockAndQuarantine`）。
pub const EXIT_MOD_SAVE_POLICY_BLOCKED: u8 = 150;
/// Mod 存档兼容策略软降级/隔离只读告警或隔离清单校验失败退出码。
pub const EXIT_MOD_SAVE_POLICY_DEGRADED_OR_INVALID: u8 = 151;
/// Mod 存档兼容策略 CLI 输入、IO、解析或参数错误退出码。
pub const EXIT_MOD_SAVE_POLICY_IO_OR_FORMAT_ERROR: u8 = 152;
/// 复数规则增量补丁存储完整性、BLAKE3 摘要或审计链校验失败退出码。
pub const EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_VERIFY_FAILED: u8 = 153;
/// 复数规则增量补丁存储预检审计、受保护 `base_locale`/前缀或差异门禁阻断退出码。
pub const EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_AUDIT_VIOLATION: u8 = 154;
/// 复数规则增量补丁存储 IO、参数、格式或目标读写错误退出码。
pub const EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR: u8 = 155;
/// Mod 热重载计划增量补丁存储完整性、双层 BLAKE3 或审计链校验失败退出码。
pub const EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_VERIFY_FAILED: u8 = 156;
/// Mod 热重载计划增量补丁存储预检、受保护核心 Mod/阶段、冷重启降级、原子检查点审批或 DAG 策略违规退出码。
pub const EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_AUDIT_VIOLATION: u8 = 157;
/// Mod 热重载计划增量补丁存储 IO、参数、格式或存储读写错误退出码。
pub const EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR: u8 = 158;
/// 本地化字幕与口型时序增量补丁存储完整性、BLAKE3 哈希或审计链校验失败退出码。
pub const EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_VERIFY_FAILED: u8 = 159;
/// 本地化字幕与口型时序增量补丁存储策略、受保护场景、锁定语种、字幕时序/CPS/口型同步或审批门禁拦截退出码。
pub const EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_AUDIT_VIOLATION: u8 = 160;
/// 本地化字幕与口型时序增量补丁存储 IO、参数、格式或存储读写错误退出码。
pub const EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR: u8 = 161;
/// Mod 沙箱审计存储完整性、schema、单调序号或域分离 BLAKE3 摘要校验失败退出码。
pub const EXIT_MOD_SANDBOX_AUDIT_STORE_VERIFY_FAILED: u8 = 162;
/// Mod 沙箱审计存储离线策略与合规门禁违规退出码。
pub const EXIT_MOD_SANDBOX_AUDIT_STORE_AUDIT_VIOLATION: u8 = 163;
/// Mod 沙箱审计存储 IO、参数、格式或存储读写错误退出码。
pub const EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR: u8 = 164;
pub const EXIT_REPLAY_PROFILE_MALFORMED: u8 = 165;
pub const EXIT_REPLAY_PROFILE_IO_ERROR: u8 = 166;
pub const EXIT_REPLAY_PROFILE_ANOMALY: u8 = 167;
/// 世界快照离线差异对比命中差异（配合 `--fail-on-diff`）退出码。
pub const EXIT_SNAPSHOT_DIFF_DETECTED: u8 = 168;
/// 世界快照离线差异对比参数错误或文件 IO 不可读退出码。
pub const EXIT_SNAPSHOT_DIFF_IO_ERROR: u8 = 169;
/// 世界快照离线差异对比输入文件畸形、解析失败或结构非法退出码。
pub const EXIT_SNAPSHOT_DIFF_MALFORMED: u8 = 170;
/// 回放/存档批次一致性校验命中不一致、双跑摘要漂移或告警门禁失败退出码。
pub const EXIT_REPLAY_VERIFY_INCONSISTENT: u8 = 171;
/// 回放/存档批次一致性校验参数错误或文件/目录 IO 不可读退出码。
pub const EXIT_REPLAY_VERIFY_IO_ERROR: u8 = 172;
/// 回放/存档批次一致性校验输入文件畸形、解析失败或结构非法退出码。
pub const EXIT_REPLAY_VERIFY_MALFORMED: u8 = 173;
pub const EXIT_ASSET_GRAPH_AUDIT_VIOLATION: u8 = 174;
pub const EXIT_ASSET_GRAPH_AUDIT_IO_ERROR: u8 = 175;
pub const EXIT_ASSET_GRAPH_AUDIT_MALFORMED: u8 = 176;
pub const EXIT_ASSET_AUDIT_VIOLATION: u8 = 177;
pub const EXIT_ASSET_AUDIT_IO_ERROR: u8 = 178;
pub const EXIT_ASSET_AUDIT_MALFORMED: u8 = 179;
pub const EXIT_MOD_COMPAT_CONFLICT: u8 = 180;
pub const EXIT_MOD_COMPAT_IO_ERROR: u8 = 181;
pub const EXIT_MOD_COMPAT_MALFORMED: u8 = 182;
pub const EXIT_PERF_GATE_REGRESSION: u8 = 183;
pub const EXIT_PERF_GATE_SCHEMA_MISMATCH: u8 = 184;
pub const EXIT_PERF_GATE_INVALID_INPUT: u8 = 185;
pub const EXIT_ASSET_GC_AUDIT_PASSED: u8 = 186;
pub const EXIT_ASSET_GC_AUDIT_VIOLATION: u8 = 187;
pub const EXIT_ASSET_GC_AUDIT_INVALID_INPUT: u8 = 188;
pub const EXIT_MOD_I18N_GATE_PASSED: u8 = 189;
pub const EXIT_MOD_I18N_GATE_VIOLATION: u8 = 190;
pub const EXIT_MOD_I18N_GATE_INVALID_INPUT: u8 = 191;
pub const EXIT_SAVE_MIGRATION_AUDIT_INVALID_INPUT: u8 = 192;
pub const EXIT_SAVE_MIGRATION_AUDIT_GRAPH_VIOLATION: u8 = 193;
pub const EXIT_SAVE_MIGRATION_AUDIT_FIXTURE_FAILED: u8 = 194;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct HubCli;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HubError {
    InvalidArguments(String),
    Io {
        path: String,
        message: String,
    },
    ValidationFailed {
        issues: Vec<ValidationIssue>,
        report: String,
    },
    DoctorFailed {
        report: String,
        missing_paths: Vec<String>,
    },
    ScaffoldFailed {
        code: &'static str,
        report: String,
    },
    Asset(AssetError),
    Replay(InputError),
    ReplayLogInvalid {
        path: String,
        message: String,
    },
    ReplayFailed {
        code: &'static str,
        report: String,
        is_io: bool,
    },
    ReplayDiverged {
        report: String,
        first_divergent_tick: Option<u64>,
    },
    ReplayModMismatch {
        report: String,
        mismatch_count: usize,
    },
    BundleFailed {
        code: &'static str,
        report: String,
        is_io: bool,
    },
    BundleChanged {
        report: String,
        changed_count: usize,
    },
    StressDeterminismFailed {
        report: String,
        failed_seeds: Vec<u64>,
    },
    StressThresholdFailed {
        report: String,
        violations: Vec<String>,
    },
    StressExecutionFailed {
        code: &'static str,
        report: String,
        is_io: bool,
    },
    PackageFailed {
        code: &'static str,
        report: String,
    },
    PackageTampered {
        code: &'static str,
        report: String,
    },
    NavBakeFailed {
        code: &'static str,
        report: String,
        is_io: bool,
    },
    NavVerifyFailed {
        code: &'static str,
        report: String,
    },
    CrashInspectFailed {
        code: &'static str,
        report: String,
        is_io: bool,
    },
    CrashInspectMismatch {
        code: &'static str,
        report: String,
    },
    CtlFailed {
        code: &'static str,
        report: String,
    },
    CtlRpcError {
        code: &'static str,
        report: String,
    },
    ModInvalid {
        code: &'static str,
        report: String,
    },
    ModTampered {
        code: &'static str,
        report: String,
    },
    ModAuditConflict {
        code: &'static str,
        report: String,
    },
    QaFarmMatrixFailed {
        code: &'static str,
        report: String,
    },
    QaFarmBisectFailed {
        code: &'static str,
        report: String,
    },
    QaFarmConfigInvalid {
        code: &'static str,
        report: String,
    },
    CasCorrupted {
        code: &'static str,
        report: String,
    },
    CasGcFailed {
        code: &'static str,
        report: String,
        is_io: bool,
    },
    ReloadPlanFailed {
        code: &'static str,
        report: String,
        is_io: bool,
    },
    AnimCheckFailed {
        code: &'static str,
        report: String,
        is_io: bool,
    },
    I18nAuditFailed {
        code: &'static str,
        report: String,
    },
    I18nFailed {
        code: &'static str,
        report: String,
        is_io: bool,
    },
    ModOverlayConflict {
        code: &'static str,
        report: String,
    },
    ModOverlayOwnerFlip {
        code: &'static str,
        report: String,
    },
    ModOverlayFailed {
        code: &'static str,
        report: String,
        is_io: bool,
    },
    ModMigrationMissing {
        code: &'static str,
        report: String,
    },
    ModMigrationBreaking {
        code: &'static str,
        report: String,
    },
    ModMigrationFailed {
        code: &'static str,
        report: String,
        is_io: bool,
    },
    ModResolveError {
        code: &'static str,
        report: String,
    },
    ModResolveWarning {
        code: &'static str,
        report: String,
    },
    ModResolveFailed {
        code: &'static str,
        report: String,
        is_io: bool,
    },
    ModI18nConflict {
        code: &'static str,
        report: String,
    },
    ModI18nPlaceholderMismatch {
        code: &'static str,
        report: String,
    },
    ModI18nMissing {
        code: &'static str,
        report: String,
    },
    ModI18nFailed {
        code: &'static str,
        report: String,
        is_io: bool,
    },
    I18nDeltaBaseDrift {
        code: &'static str,
        report: String,
    },
    I18nDeltaConflict {
        code: &'static str,
        report: String,
    },
    I18nDeltaRolledBack {
        code: &'static str,
        report: String,
    },
    I18nDeltaRecoveryFailed {
        code: &'static str,
        report: String,
    },
    I18nDeltaFailed {
        code: &'static str,
        report: String,
        is_io: bool,
    },
    ModQuarantineNotFound {
        code: &'static str,
        report: String,
    },
    ModQuarantineConflict {
        code: &'static str,
        report: String,
    },
    ModQuarantineCorrupted {
        code: &'static str,
        report: String,
    },
    ModQuarantineRolledBack {
        code: &'static str,
        report: String,
    },
    ModQuarantineCrashSimulated {
        code: &'static str,
        report: String,
    },
    ModQuarantineRecoveryFailed {
        code: &'static str,
        report: String,
    },
    ModQuarantineFailed {
        code: &'static str,
        report: String,
        is_io: bool,
    },
    I18nFontAuditCritical {
        code: &'static str,
        report: String,
    },
    I18nFontAuditWarning {
        code: &'static str,
        report: String,
    },
    I18nFontAuditFailed {
        code: &'static str,
        report: String,
        is_io: bool,
    },
    ModLockfileViolation {
        code: &'static str,
        report: String,
    },
    ModLockfileProfileDrift {
        code: &'static str,
        report: String,
    },
    ModLockfileFailed {
        code: &'static str,
        report: String,
        is_io: bool,
    },
    I18nVariantAuditConflict {
        code: &'static str,
        report: String,
    },
    I18nVariantAuditCoverage {
        code: &'static str,
        report: String,
    },
    I18nVariantAuditFailed {
        code: &'static str,
        report: String,
        is_io: bool,
    },
    ModDeltaBundleRejected {
        code: &'static str,
        report: String,
    },
    ModDeltaBundleChanges {
        code: &'static str,
        report: String,
    },
    ModDeltaBundleFailed {
        code: &'static str,
        report: String,
        is_io: bool,
    },
    NarrativeMediaAuditRejected {
        code: &'static str,
        report: String,
    },
    NarrativeMediaResolveMissing {
        code: &'static str,
        report: String,
    },
    NarrativeMediaAuditFailed {
        code: &'static str,
        report: String,
    },
    ModSandboxAuditBlocked {
        code: &'static str,
        report: String,
    },
    ModSandboxAuditWarn {
        code: &'static str,
        report: String,
    },
    ModSandboxAuditFailed {
        code: &'static str,
        report: String,
    },
    I18nVariantStoreCorrupted {
        code: &'static str,
        report: String,
    },
    I18nVariantStoreNotFound {
        code: &'static str,
        report: String,
    },
    I18nVariantStoreFailed {
        code: &'static str,
        report: String,
    },
    NarrativeCheckpointCorrupted {
        code: &'static str,
        report: String,
    },
    NarrativeCheckpointNotFound {
        code: &'static str,
        report: String,
    },
    NarrativeCheckpointFailed {
        code: &'static str,
        report: String,
    },
    NarrativeMediaBundleCorrupted {
        code: &'static str,
        report: String,
    },
    NarrativeMediaBundleNotFound {
        code: &'static str,
        report: String,
    },
    NarrativeMediaBundleFailed {
        code: &'static str,
        report: String,
    },
    ModSandboxAttestationDenied {
        code: &'static str,
        report: String,
    },
    ModSandboxAttestationNotFound {
        code: &'static str,
        report: String,
    },
    ModSandboxAttestationFailed {
        code: &'static str,
        report: String,
    },
    NarrativeDialogueStateCorrupted {
        code: &'static str,
        report: String,
    },
    NarrativeDialogueStateNotFound {
        code: &'static str,
        report: String,
    },
    NarrativeDialogueStateFailed {
        code: &'static str,
        report: String,
    },
    I18nFontFallbackStoreCorrupted {
        code: &'static str,
        report: String,
    },
    I18nFontFallbackStoreNotFound {
        code: &'static str,
        report: String,
    },
    I18nFontFallbackStoreFailed {
        code: &'static str,
        report: String,
    },
    ModDependencyLockPatchStoreCorrupted {
        code: &'static str,
        report: String,
    },
    ModDependencyLockPatchStoreNotFound {
        code: &'static str,
        report: String,
    },
    ModDependencyLockPatchStoreFailed {
        code: &'static str,
        report: String,
    },
    I18nGlossaryTermStoreCorrupted {
        code: &'static str,
        report: String,
    },
    I18nGlossaryTermStoreNotFound {
        code: &'static str,
        report: String,
    },
    I18nGlossaryTermStoreFailed {
        code: &'static str,
        report: String,
    },
    ModCapabilityPolicyStoreCorrupted {
        code: &'static str,
        report: String,
    },
    ModCapabilityPolicyStoreNotFound {
        code: &'static str,
        report: String,
    },
    ModCapabilityPolicyStoreFailed {
        code: &'static str,
        report: String,
    },
    NarrativeMediaDeltaPatchStoreCorrupted {
        code: &'static str,
        report: String,
    },
    NarrativeMediaDeltaPatchStoreNotFound {
        code: &'static str,
        report: String,
    },
    NarrativeMediaDeltaPatchStoreFailed {
        code: &'static str,
        report: String,
    },
    ModLoadOrderDeltaPatchStoreCorrupted {
        code: &'static str,
        report: String,
    },
    ModLoadOrderDeltaPatchStoreNotFound {
        code: &'static str,
        report: String,
    },
    ModLoadOrderDeltaPatchStoreFailed {
        code: &'static str,
        report: String,
    },
    I18nVariantDeltaPatchStoreVerifyFailed {
        code: &'static str,
        report: String,
    },
    I18nVariantDeltaPatchStoreAuditViolation {
        code: &'static str,
        report: String,
    },
    I18nVariantDeltaPatchStoreIoOrFormatError {
        code: &'static str,
        report: String,
    },
    ModProfileStoreVerifyFailed {
        code: &'static str,
        report: String,
    },
    ModProfileStoreAuditViolation {
        code: &'static str,
        report: String,
    },
    ModProfileStoreIoOrFormatError {
        code: &'static str,
        report: String,
    },
    I18nLocaleCatalogDeltaPatchStoreVerifyFailed {
        code: &'static str,
        report: String,
    },
    I18nLocaleCatalogDeltaPatchStoreAuditViolation {
        code: &'static str,
        report: String,
    },
    I18nLocaleCatalogDeltaPatchStoreIoOrFormatError {
        code: &'static str,
        report: String,
    },
    ModSandboxQuotaDeltaPatchStoreVerifyFailed {
        code: &'static str,
        report: String,
    },
    ModSandboxQuotaDeltaPatchStoreAuditViolation {
        code: &'static str,
        report: String,
    },
    ModSandboxQuotaDeltaPatchStoreIoOrFormatError {
        code: &'static str,
        report: String,
    },
    ModI18nOverlayDeltaPatchStoreVerifyFailed {
        code: &'static str,
        report: String,
    },
    ModI18nOverlayDeltaPatchStoreAuditViolation {
        code: &'static str,
        report: String,
    },
    ModI18nOverlayDeltaPatchStoreIoOrFormatError {
        code: &'static str,
        report: String,
    },
    ModSandboxAttestationDeltaPatchStoreVerifyFailed {
        code: &'static str,
        report: String,
    },
    ModSandboxAttestationDeltaPatchStoreAuditViolation {
        code: &'static str,
        report: String,
    },
    ModSandboxAttestationDeltaPatchStoreIoOrFormatError {
        code: &'static str,
        report: String,
    },
    I18nFontFallbackDeltaPatchStoreVerifyFailed {
        code: &'static str,
        report: String,
    },
    I18nFontFallbackDeltaPatchStoreAuditViolation {
        code: &'static str,
        report: String,
    },
    I18nFontFallbackDeltaPatchStoreIoOrFormatError {
        code: &'static str,
        report: String,
    },
    ModProfileDeltaPatchStoreVerifyFailed {
        code: &'static str,
        report: String,
    },
    ModProfileDeltaPatchStoreAuditViolation {
        code: &'static str,
        report: String,
    },
    ModProfileDeltaPatchStoreIoOrFormatError {
        code: &'static str,
        report: String,
    },
    NarrativeDialogueDeltaPatchStoreVerifyFailed {
        code: &'static str,
        report: String,
    },
    NarrativeDialogueDeltaPatchStoreAuditViolation {
        code: &'static str,
        report: String,
    },
    NarrativeDialogueDeltaPatchStoreIoOrFormatError {
        code: &'static str,
        report: String,
    },
    ModQuarantineDeltaPatchStoreVerifyFailed {
        code: &'static str,
        report: String,
    },
    ModQuarantineDeltaPatchStoreAuditViolation {
        code: &'static str,
        report: String,
    },
    ModQuarantineDeltaPatchStoreIoOrFormatError {
        code: &'static str,
        report: String,
    },
    NarrativeQuestDeltaPatchStoreVerifyFailed {
        code: &'static str,
        report: String,
    },
    NarrativeQuestDeltaPatchStoreAuditViolation {
        code: &'static str,
        report: String,
    },
    NarrativeQuestDeltaPatchStoreIoOrFormatError {
        code: &'static str,
        report: String,
    },
    ModManifestLockfileDeltaPatchStoreVerifyFailed {
        code: &'static str,
        report: String,
    },
    ModManifestLockfileDeltaPatchStoreAuditViolation {
        code: &'static str,
        report: String,
    },
    ModManifestLockfileDeltaPatchStoreIoOrFormatError {
        code: &'static str,
        report: String,
    },
    I18nLocalePrefStoreVerifyFailed {
        code: &'static str,
        report: String,
    },
    I18nLocalePrefStoreAuditViolation {
        code: &'static str,
        report: String,
    },
    I18nLocalePrefStoreIoOrFormatError {
        code: &'static str,
        report: String,
    },
    ModSavePolicyBlocked {
        code: &'static str,
        report: String,
    },
    ModSavePolicyDegradedOrInvalid {
        code: &'static str,
        report: String,
    },
    ModSavePolicyIoOrFormatError {
        code: &'static str,
        report: String,
    },
    /// 复数规则增量补丁存储完整性、摘要或审计链校验失败（退出码 `153`）。
    I18nPluralRuleDeltaPatchStoreVerifyFailed {
        code: &'static str,
        report: String,
    },
    /// 复数规则增量补丁存储预检审计或受保护策略门禁阻断（退出码 `154`）。
    I18nPluralRuleDeltaPatchStoreAuditViolation {
        code: &'static str,
        report: String,
    },
    /// 复数规则增量补丁存储 IO、参数或格式错误（退出码 `155`）。
    I18nPluralRuleDeltaPatchStoreIoOrFormatError {
        code: &'static str,
        report: String,
    },
    /// Mod 热重载计划增量补丁存储完整性、双层 BLAKE3 或审计链校验失败（退出码 `156`）。
    ModHotReloadPlanDeltaPatchStoreVerifyFailed {
        code: &'static str,
        report: String,
    },
    /// Mod 热重载计划增量补丁存储预检/受保护策略/冷重启降级/审批令牌/DAG 违规（退出码 `157`）。
    ModHotReloadPlanDeltaPatchStoreAuditViolation {
        code: &'static str,
        report: String,
    },
    /// Mod 热重载计划增量补丁存储 IO、参数、格式或存储读写错误（退出码 `158`）。
    ModHotReloadPlanDeltaPatchStoreIoOrFormatError {
        code: &'static str,
        report: String,
    },
    /// 本地化字幕与口型时序增量补丁存储完整性、BLAKE3 或审计链校验失败（退出码 `159`）。
    I18nSubtitleTimingDeltaPatchStoreVerifyFailed {
        code: &'static str,
        report: String,
    },
    /// 本地化字幕与口型时序增量补丁存储策略/预检/受保护场景/锁定语种/CPS/口型同步/审批门禁拦截（退出码 `160`）。
    I18nSubtitleTimingDeltaPatchStoreAuditViolation {
        code: &'static str,
        report: String,
    },
    /// 本地化字幕与口型时序增量补丁存储 IO、参数、格式或存储读写错误（退出码 `161`）。
    I18nSubtitleTimingDeltaPatchStoreIoOrFormatError {
        code: &'static str,
        report: String,
    },
    /// Mod 沙箱审计存储完整性、schema、单调序号或域分离 BLAKE3 校验失败（退出码 `162`）。
    ModSandboxAuditStoreVerifyFailed {
        code: &'static str,
        report: String,
    },
    /// Mod 沙箱审计存储离线策略与合规门禁违规（退出码 `163`）。
    ModSandboxAuditStoreAuditViolation {
        code: &'static str,
        report: String,
    },
    /// Mod 沙箱审计存储 IO、参数、格式或存储读写错误（退出码 `164`）。
    ModSandboxAuditStoreIoOrFormatError {
        code: &'static str,
        report: String,
    },
    ReplayProfileMalformed {
        code: &'static str,
        report: String,
    },
    ReplayProfileIoError {
        code: &'static str,
        report: String,
    },
    ReplayProfileAnomaly {
        code: &'static str,
        report: String,
    },
    SnapshotDiffDetected {
        code: &'static str,
        report: String,
    },
    SnapshotDiffIoError {
        code: &'static str,
        report: String,
    },
    SnapshotDiffMalformed {
        code: &'static str,
        report: String,
    },
    ReplayVerifyInconsistent {
        code: &'static str,
        report: String,
    },
    ReplayVerifyIoError {
        code: &'static str,
        report: String,
    },
    ReplayVerifyMalformed {
        code: &'static str,
        report: String,
    },
    AssetGraphAuditViolation {
        code: &'static str,
        report: String,
    },
    AssetGraphAuditIoError {
        code: &'static str,
        report: String,
    },
    AssetGraphAuditMalformed {
        code: &'static str,
        report: String,
    },
    AssetAuditViolation {
        code: &'static str,
        report: String,
    },
    AssetAuditIoError {
        code: &'static str,
        report: String,
    },
    AssetAuditMalformed {
        code: &'static str,
        report: String,
    },
    ModCompatConflict {
        code: &'static str,
        report: String,
    },
    ModCompatIoError {
        code: &'static str,
        report: String,
    },
    ModCompatMalformed {
        code: &'static str,
        report: String,
    },
    PerfGateRegression {
        code: &'static str,
        report: String,
    },
    PerfGateSchemaMismatch {
        code: &'static str,
        report: String,
    },
    PerfGateInvalidInput {
        code: &'static str,
        report: String,
    },
    AssetGcAuditPassed {
        code: &'static str,
        report: String,
    },
    AssetGcAuditViolation {
        code: &'static str,
        report: String,
    },
    AssetGcAuditInvalidInput {
        code: &'static str,
        report: String,
    },
    ModI18nGatePassed {
        code: &'static str,
        report: String,
    },
    ModI18nGateViolation {
        code: &'static str,
        report: String,
    },
    ModI18nGateInvalidInput {
        code: &'static str,
        report: String,
    },
    SaveMigrationAuditInvalidInput {
        code: &'static str,
        report: String,
    },
    SaveMigrationAuditGraphViolation {
        code: &'static str,
        report: String,
    },
    SaveMigrationAuditFixtureFailed {
        code: &'static str,
        report: String,
    },
}

impl HubError {
    #[must_use]
    pub const fn exit_code(&self) -> u8 {
        match self {
            Self::InvalidArguments(_) => EXIT_INVALID_ARGS,
            Self::Io { .. } => EXIT_IO,
            Self::ValidationFailed { .. } | Self::Asset(_) => EXIT_VALIDATION_FAILED,
            Self::DoctorFailed { .. } => EXIT_DOCTOR_FAILED,
            Self::ScaffoldFailed { .. } => EXIT_SCAFFOLD_FAILED,
            Self::Replay(_) | Self::ReplayLogInvalid { .. } => EXIT_REPLAY_FAILED,
            Self::ReplayFailed { is_io: true, .. } => EXIT_IO,
            Self::ReplayFailed { is_io: false, .. } => EXIT_REPLAY_FAILED,
            Self::ReplayDiverged { .. } => EXIT_REPLAY_DIVERGED,
            Self::ReplayModMismatch { .. } => EXIT_REPLAY_MOD_MISMATCH,
            Self::BundleFailed { is_io: true, .. } => EXIT_IO,
            Self::BundleFailed { is_io: false, .. } => EXIT_BUNDLE_FAILED,
            Self::BundleChanged { .. } => EXIT_BUNDLE_CHANGED,
            Self::StressDeterminismFailed { .. } => EXIT_STRESS_DETERMINISM_FAILED,
            Self::StressThresholdFailed { .. } => EXIT_STRESS_THRESHOLD_FAILED,
            Self::StressExecutionFailed { is_io: true, .. } => EXIT_IO,
            Self::StressExecutionFailed { is_io: false, .. } => EXIT_STRESS_EXECUTION_FAILED,
            Self::PackageFailed { .. } => EXIT_PACKAGE_FAILED,
            Self::PackageTampered { .. } => EXIT_PACKAGE_TAMPERED,
            Self::NavBakeFailed { is_io: true, .. } => EXIT_IO,
            Self::NavBakeFailed { is_io: false, .. } => EXIT_NAV_BAKE_FAILED,
            Self::NavVerifyFailed { .. } => EXIT_NAV_VERIFY_FAILED,
            Self::CrashInspectFailed { is_io: true, .. } => EXIT_IO,
            Self::CrashInspectFailed { is_io: false, .. } => EXIT_CRASH_INSPECT_FAILED,
            Self::CrashInspectMismatch { .. } => EXIT_CRASH_INSPECT_MISMATCH,
            Self::CtlFailed { .. } => EXIT_CTL_FAILED,
            Self::CtlRpcError { .. } => EXIT_CTL_RPC_ERROR,
            Self::ModInvalid { .. } => EXIT_MOD_INVALID,
            Self::ModTampered { .. } => EXIT_MOD_TAMPERED,
            Self::ModAuditConflict { .. } => EXIT_MOD_AUDIT_CONFLICT,
            Self::QaFarmMatrixFailed { .. } => EXIT_QA_FARM_MATRIX_FAILED,
            Self::QaFarmBisectFailed { .. } => EXIT_QA_FARM_BISECT_FAILED,
            Self::QaFarmConfigInvalid { .. } => EXIT_QA_FARM_CONFIG_INVALID,
            Self::CasCorrupted { .. } => EXIT_CAS_CORRUPTED,
            Self::CasGcFailed { is_io: true, .. } => EXIT_IO,
            Self::CasGcFailed { is_io: false, .. } => EXIT_CAS_GC_FAILED,
            Self::ReloadPlanFailed { is_io: true, .. } => EXIT_IO,
            Self::ReloadPlanFailed { is_io: false, .. } => EXIT_RELOAD_PLAN_FAILED,
            Self::AnimCheckFailed { is_io: true, .. } => EXIT_IO,
            Self::AnimCheckFailed { is_io: false, .. } => EXIT_ANIM_CHECK_FAILED,
            Self::I18nAuditFailed { .. } => EXIT_I18N_AUDIT_FAILED,
            Self::I18nFailed { is_io: true, .. } => EXIT_IO,
            Self::I18nFailed { is_io: false, .. } => EXIT_I18N_FAILED,
            Self::ModOverlayConflict { .. } => EXIT_MOD_OVERLAY_CONFLICT,
            Self::ModOverlayOwnerFlip { .. } => EXIT_MOD_OVERLAY_OWNER_FLIP,
            Self::ModOverlayFailed { is_io: true, .. } => EXIT_IO,
            Self::ModOverlayFailed { is_io: false, .. } => EXIT_MOD_OVERLAY_FAILED,
            Self::ModMigrationMissing { .. } => EXIT_MOD_MIGRATION_MISSING,
            Self::ModMigrationBreaking { .. } => EXIT_MOD_MIGRATION_BREAKING,
            Self::ModMigrationFailed { is_io: true, .. } => EXIT_IO,
            Self::ModMigrationFailed { is_io: false, .. } => EXIT_MOD_MIGRATION_FAILED,
            Self::ModResolveError { .. } => EXIT_MOD_RESOLVE_ERROR,
            Self::ModResolveWarning { .. } => EXIT_MOD_RESOLVE_WARNING,
            Self::ModResolveFailed { is_io: true, .. } => EXIT_IO,
            Self::ModResolveFailed { is_io: false, .. } => EXIT_MOD_RESOLVE_FAILED,
            Self::ModI18nConflict { .. } => EXIT_MOD_I18N_CONFLICT,
            Self::ModI18nPlaceholderMismatch { .. } => EXIT_MOD_I18N_PLACEHOLDER_MISMATCH,
            Self::ModI18nMissing { .. } => EXIT_MOD_I18N_MISSING,
            Self::ModI18nFailed { is_io: true, .. } => EXIT_IO,
            Self::ModI18nFailed { is_io: false, .. } => EXIT_MOD_I18N_FAILED,
            Self::I18nDeltaBaseDrift { .. } => EXIT_I18N_DELTA_BASE_DRIFT,
            Self::I18nDeltaConflict { .. } => EXIT_I18N_DELTA_CONFLICT,
            Self::I18nDeltaRolledBack { .. } => EXIT_I18N_DELTA_ROLLED_BACK,
            Self::I18nDeltaRecoveryFailed { .. } => EXIT_I18N_DELTA_RECOVERY_FAILED,
            Self::I18nDeltaFailed { is_io: true, .. } => EXIT_IO,
            Self::I18nDeltaFailed { is_io: false, .. } => EXIT_I18N_DELTA_FAILED,
            Self::ModQuarantineNotFound { .. } => EXIT_MOD_QUARANTINE_NOT_FOUND,
            Self::ModQuarantineConflict { .. } => EXIT_MOD_QUARANTINE_CONFLICT,
            Self::ModQuarantineCorrupted { .. } => EXIT_MOD_QUARANTINE_CORRUPTED,
            Self::ModQuarantineRolledBack { .. } => EXIT_MOD_QUARANTINE_ROLLED_BACK,
            Self::ModQuarantineCrashSimulated { .. } => EXIT_MOD_QUARANTINE_CRASH_SIMULATED,
            Self::ModQuarantineRecoveryFailed { .. } => EXIT_MOD_QUARANTINE_RECOVERY_FAILED,
            Self::ModQuarantineFailed { is_io: true, .. } => EXIT_IO,
            Self::ModQuarantineFailed { is_io: false, .. } => EXIT_MOD_QUARANTINE_FAILED,
            Self::I18nFontAuditCritical { .. } => EXIT_I18N_FONT_AUDIT_CRITICAL,
            Self::I18nFontAuditWarning { .. } => EXIT_I18N_FONT_AUDIT_WARNING,
            Self::I18nFontAuditFailed { is_io: true, .. } => EXIT_IO,
            Self::I18nFontAuditFailed { is_io: false, .. } => EXIT_I18N_FONT_AUDIT_FAILED,
            Self::ModLockfileViolation { .. } => EXIT_MOD_LOCKFILE_VIOLATION,
            Self::ModLockfileProfileDrift { .. } => EXIT_MOD_LOCKFILE_PROFILE_DRIFT,
            Self::ModLockfileFailed { is_io: true, .. } => EXIT_IO,
            Self::ModLockfileFailed { is_io: false, .. } => EXIT_MOD_LOCKFILE_FAILED,
            Self::I18nVariantAuditConflict { .. } => EXIT_I18N_VARIANT_AUDIT_CONFLICT,
            Self::I18nVariantAuditCoverage { .. } => EXIT_I18N_VARIANT_AUDIT_COVERAGE,
            Self::I18nVariantAuditFailed { is_io: true, .. } => EXIT_IO,
            Self::I18nVariantAuditFailed { is_io: false, .. } => EXIT_I18N_VARIANT_AUDIT_FAILED,
            Self::ModDeltaBundleRejected { .. } => EXIT_MOD_DELTA_BUNDLE_REJECTED,
            Self::ModDeltaBundleChanges { .. } => EXIT_MOD_DELTA_BUNDLE_CHANGES,
            Self::ModDeltaBundleFailed { is_io: true, .. } => EXIT_IO,
            Self::ModDeltaBundleFailed { is_io: false, .. } => EXIT_MOD_DELTA_BUNDLE_FAILED,
            Self::NarrativeMediaAuditRejected { .. } => EXIT_NARRATIVE_MEDIA_AUDIT_REJECTED,
            Self::NarrativeMediaResolveMissing { .. } => EXIT_NARRATIVE_MEDIA_RESOLVE_MISSING,
            Self::NarrativeMediaAuditFailed { .. } => EXIT_NARRATIVE_MEDIA_AUDIT_FAILED,
            Self::ModSandboxAuditBlocked { .. } => EXIT_MOD_SANDBOX_AUDIT_BLOCKED,
            Self::ModSandboxAuditWarn { .. } => EXIT_MOD_SANDBOX_AUDIT_WARN,
            Self::ModSandboxAuditFailed { .. } => EXIT_MOD_SANDBOX_AUDIT_FAILED,
            Self::I18nVariantStoreCorrupted { .. } => EXIT_I18N_VARIANT_STORE_CORRUPTED,
            Self::I18nVariantStoreNotFound { .. } => EXIT_I18N_VARIANT_STORE_NOT_FOUND,
            Self::I18nVariantStoreFailed { .. } => EXIT_I18N_VARIANT_STORE_FAILED,
            Self::NarrativeCheckpointCorrupted { .. } => EXIT_NARRATIVE_CHECKPOINT_CORRUPTED,
            Self::NarrativeCheckpointNotFound { .. } => EXIT_NARRATIVE_CHECKPOINT_NOT_FOUND,
            Self::NarrativeCheckpointFailed { .. } => EXIT_NARRATIVE_CHECKPOINT_FAILED,
            Self::NarrativeMediaBundleCorrupted { .. } => EXIT_NARRATIVE_MEDIA_BUNDLE_CORRUPTED,
            Self::NarrativeMediaBundleNotFound { .. } => EXIT_NARRATIVE_MEDIA_BUNDLE_NOT_FOUND,
            Self::NarrativeMediaBundleFailed { .. } => EXIT_NARRATIVE_MEDIA_BUNDLE_FAILED,
            Self::ModSandboxAttestationDenied { .. } => EXIT_MOD_SANDBOX_ATTESTATION_DENIED,
            Self::ModSandboxAttestationNotFound { .. } => EXIT_MOD_SANDBOX_ATTESTATION_NOT_FOUND,
            Self::ModSandboxAttestationFailed { .. } => EXIT_MOD_SANDBOX_ATTESTATION_FAILED,
            Self::NarrativeDialogueStateCorrupted { .. } => EXIT_NARRATIVE_DIALOGUE_STATE_CORRUPTED,
            Self::NarrativeDialogueStateNotFound { .. } => EXIT_NARRATIVE_DIALOGUE_STATE_NOT_FOUND,
            Self::NarrativeDialogueStateFailed { .. } => EXIT_NARRATIVE_DIALOGUE_STATE_FAILED,
            Self::I18nFontFallbackStoreCorrupted { .. } => EXIT_I18N_FONT_FALLBACK_STORE_CORRUPTED,
            Self::I18nFontFallbackStoreNotFound { .. } => EXIT_I18N_FONT_FALLBACK_STORE_NOT_FOUND,
            Self::I18nFontFallbackStoreFailed { .. } => EXIT_I18N_FONT_FALLBACK_STORE_FAILED,
            Self::ModDependencyLockPatchStoreCorrupted { .. } => {
                EXIT_MOD_DEPENDENCY_LOCK_PATCH_STORE_CORRUPTED
            }
            Self::ModDependencyLockPatchStoreNotFound { .. } => {
                EXIT_MOD_DEPENDENCY_LOCK_PATCH_STORE_NOT_FOUND
            }
            Self::ModDependencyLockPatchStoreFailed { .. } => {
                EXIT_MOD_DEPENDENCY_LOCK_PATCH_STORE_FAILED
            }
            Self::I18nGlossaryTermStoreCorrupted { .. } => EXIT_I18N_GLOSSARY_TERM_STORE_CORRUPTED,
            Self::I18nGlossaryTermStoreNotFound { .. } => EXIT_I18N_GLOSSARY_TERM_STORE_NOT_FOUND,
            Self::I18nGlossaryTermStoreFailed { .. } => EXIT_I18N_GLOSSARY_TERM_STORE_FAILED,
            Self::ModCapabilityPolicyStoreCorrupted { .. } => {
                EXIT_MOD_CAPABILITY_POLICY_STORE_CORRUPTED
            }
            Self::ModCapabilityPolicyStoreNotFound { .. } => {
                EXIT_MOD_CAPABILITY_POLICY_STORE_NOT_FOUND
            }
            Self::ModCapabilityPolicyStoreFailed { .. } => EXIT_MOD_CAPABILITY_POLICY_STORE_FAILED,
            Self::NarrativeMediaDeltaPatchStoreCorrupted { .. } => {
                EXIT_NARRATIVE_MEDIA_DELTA_PATCH_STORE_CORRUPTED
            }
            Self::NarrativeMediaDeltaPatchStoreNotFound { .. } => {
                EXIT_NARRATIVE_MEDIA_DELTA_PATCH_STORE_NOT_FOUND
            }
            Self::NarrativeMediaDeltaPatchStoreFailed { .. } => {
                EXIT_NARRATIVE_MEDIA_DELTA_PATCH_STORE_FAILED
            }
            Self::ModLoadOrderDeltaPatchStoreCorrupted { .. } => {
                EXIT_MOD_LOAD_ORDER_DELTA_PATCH_STORE_CORRUPTED
            }
            Self::ModLoadOrderDeltaPatchStoreNotFound { .. } => {
                EXIT_MOD_LOAD_ORDER_DELTA_PATCH_STORE_NOT_FOUND
            }
            Self::ModLoadOrderDeltaPatchStoreFailed { .. } => {
                EXIT_MOD_LOAD_ORDER_DELTA_PATCH_STORE_FAILED
            }
            Self::I18nVariantDeltaPatchStoreVerifyFailed { .. } => {
                EXIT_I18N_VARIANT_DELTA_PATCH_STORE_VERIFY_FAILED
            }
            Self::I18nVariantDeltaPatchStoreAuditViolation { .. } => {
                EXIT_I18N_VARIANT_DELTA_PATCH_STORE_AUDIT_VIOLATION
            }
            Self::I18nVariantDeltaPatchStoreIoOrFormatError { .. } => {
                EXIT_I18N_VARIANT_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR
            }
            Self::ModProfileStoreVerifyFailed { .. } => EXIT_MOD_PROFILE_STORE_VERIFY_FAILED,
            Self::ModProfileStoreAuditViolation { .. } => EXIT_MOD_PROFILE_STORE_AUDIT_VIOLATION,
            Self::ModProfileStoreIoOrFormatError { .. } => {
                EXIT_MOD_PROFILE_STORE_IO_OR_FORMAT_ERROR
            }
            Self::I18nLocaleCatalogDeltaPatchStoreVerifyFailed { .. } => {
                EXIT_I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_VERIFY_FAILED
            }
            Self::I18nLocaleCatalogDeltaPatchStoreAuditViolation { .. } => {
                EXIT_I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_AUDIT_VIOLATION
            }
            Self::I18nLocaleCatalogDeltaPatchStoreIoOrFormatError { .. } => {
                EXIT_I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR
            }
            Self::ModSandboxQuotaDeltaPatchStoreVerifyFailed { .. } => {
                EXIT_MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_VERIFY_FAILED
            }
            Self::ModSandboxQuotaDeltaPatchStoreAuditViolation { .. } => {
                EXIT_MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_AUDIT_VIOLATION
            }
            Self::ModSandboxQuotaDeltaPatchStoreIoOrFormatError { .. } => {
                EXIT_MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR
            }
            Self::ModI18nOverlayDeltaPatchStoreVerifyFailed { .. } => {
                EXIT_MOD_I18N_OVERLAY_DELTA_PATCH_STORE_VERIFY_FAILED
            }
            Self::ModI18nOverlayDeltaPatchStoreAuditViolation { .. } => {
                EXIT_MOD_I18N_OVERLAY_DELTA_PATCH_STORE_AUDIT_VIOLATION
            }
            Self::ModI18nOverlayDeltaPatchStoreIoOrFormatError { .. } => {
                EXIT_MOD_I18N_OVERLAY_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR
            }
            Self::ModSandboxAttestationDeltaPatchStoreVerifyFailed { .. } => {
                EXIT_MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_VERIFY_FAILED
            }
            Self::ModSandboxAttestationDeltaPatchStoreAuditViolation { .. } => {
                EXIT_MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_AUDIT_VIOLATION
            }
            Self::ModSandboxAttestationDeltaPatchStoreIoOrFormatError { .. } => {
                EXIT_MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR
            }
            Self::I18nFontFallbackDeltaPatchStoreVerifyFailed { .. } => {
                EXIT_I18N_FONT_FALLBACK_DELTA_PATCH_STORE_VERIFY_FAILED
            }
            Self::I18nFontFallbackDeltaPatchStoreAuditViolation { .. } => {
                EXIT_I18N_FONT_FALLBACK_DELTA_PATCH_STORE_AUDIT_VIOLATION
            }
            Self::I18nFontFallbackDeltaPatchStoreIoOrFormatError { .. } => {
                EXIT_I18N_FONT_FALLBACK_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR
            }
            Self::ModProfileDeltaPatchStoreVerifyFailed { .. } => {
                EXIT_MOD_PROFILE_DELTA_PATCH_STORE_VERIFY_FAILED
            }
            Self::ModProfileDeltaPatchStoreAuditViolation { .. } => {
                EXIT_MOD_PROFILE_DELTA_PATCH_STORE_AUDIT_VIOLATION
            }
            Self::ModProfileDeltaPatchStoreIoOrFormatError { .. } => {
                EXIT_MOD_PROFILE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR
            }
            Self::NarrativeDialogueDeltaPatchStoreVerifyFailed { .. } => {
                EXIT_NARRATIVE_DIALOGUE_DELTA_PATCH_STORE_VERIFY_FAILED
            }
            Self::NarrativeDialogueDeltaPatchStoreAuditViolation { .. } => {
                EXIT_NARRATIVE_DIALOGUE_DELTA_PATCH_STORE_AUDIT_VIOLATION
            }
            Self::NarrativeDialogueDeltaPatchStoreIoOrFormatError { .. } => {
                EXIT_NARRATIVE_DIALOGUE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR
            }
            Self::ModQuarantineDeltaPatchStoreVerifyFailed { .. } => {
                EXIT_MOD_QUARANTINE_DELTA_PATCH_STORE_VERIFY_FAILED
            }
            Self::ModQuarantineDeltaPatchStoreAuditViolation { .. } => {
                EXIT_MOD_QUARANTINE_DELTA_PATCH_STORE_AUDIT_VIOLATION
            }
            Self::ModQuarantineDeltaPatchStoreIoOrFormatError { .. } => {
                EXIT_MOD_QUARANTINE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR
            }
            Self::NarrativeQuestDeltaPatchStoreVerifyFailed { .. } => {
                EXIT_NARRATIVE_QUEST_DELTA_PATCH_STORE_VERIFY_FAILED
            }
            Self::NarrativeQuestDeltaPatchStoreAuditViolation { .. } => {
                EXIT_NARRATIVE_QUEST_DELTA_PATCH_STORE_AUDIT_VIOLATION
            }
            Self::NarrativeQuestDeltaPatchStoreIoOrFormatError { .. } => {
                EXIT_NARRATIVE_QUEST_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR
            }
            Self::ModManifestLockfileDeltaPatchStoreVerifyFailed { .. } => {
                EXIT_MOD_MANIFEST_LOCKFILE_DELTA_PATCH_STORE_VERIFY_FAILED
            }
            Self::ModManifestLockfileDeltaPatchStoreAuditViolation { .. } => {
                EXIT_MOD_MANIFEST_LOCKFILE_DELTA_PATCH_STORE_AUDIT_VIOLATION
            }
            Self::ModManifestLockfileDeltaPatchStoreIoOrFormatError { .. } => {
                EXIT_MOD_MANIFEST_LOCKFILE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR
            }
            Self::I18nLocalePrefStoreVerifyFailed { .. } => {
                EXIT_I18N_LOCALE_PREF_STORE_VERIFY_FAILED
            }
            Self::I18nLocalePrefStoreAuditViolation { .. } => {
                EXIT_I18N_LOCALE_PREF_STORE_AUDIT_VIOLATION
            }
            Self::I18nLocalePrefStoreIoOrFormatError { .. } => {
                EXIT_I18N_LOCALE_PREF_STORE_IO_OR_FORMAT_ERROR
            }
            Self::ModSavePolicyBlocked { .. } => EXIT_MOD_SAVE_POLICY_BLOCKED,
            Self::ModSavePolicyDegradedOrInvalid { .. } => EXIT_MOD_SAVE_POLICY_DEGRADED_OR_INVALID,
            Self::ModSavePolicyIoOrFormatError { .. } => EXIT_MOD_SAVE_POLICY_IO_OR_FORMAT_ERROR,
            Self::I18nPluralRuleDeltaPatchStoreVerifyFailed { .. } => {
                EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_VERIFY_FAILED
            }
            Self::I18nPluralRuleDeltaPatchStoreAuditViolation { .. } => {
                EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_AUDIT_VIOLATION
            }
            Self::I18nPluralRuleDeltaPatchStoreIoOrFormatError { .. } => {
                EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR
            }
            Self::ModHotReloadPlanDeltaPatchStoreVerifyFailed { .. } => {
                EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_VERIFY_FAILED
            }
            Self::ModHotReloadPlanDeltaPatchStoreAuditViolation { .. } => {
                EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_AUDIT_VIOLATION
            }
            Self::ModHotReloadPlanDeltaPatchStoreIoOrFormatError { .. } => {
                EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR
            }
            Self::I18nSubtitleTimingDeltaPatchStoreVerifyFailed { .. } => {
                EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_VERIFY_FAILED
            }
            Self::I18nSubtitleTimingDeltaPatchStoreAuditViolation { .. } => {
                EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_AUDIT_VIOLATION
            }
            Self::I18nSubtitleTimingDeltaPatchStoreIoOrFormatError { .. } => {
                EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR
            }
            Self::ModSandboxAuditStoreVerifyFailed { .. } => {
                EXIT_MOD_SANDBOX_AUDIT_STORE_VERIFY_FAILED
            }
            Self::ModSandboxAuditStoreAuditViolation { .. } => {
                EXIT_MOD_SANDBOX_AUDIT_STORE_AUDIT_VIOLATION
            }
            Self::ModSandboxAuditStoreIoOrFormatError { .. } => {
                EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR
            }
            Self::ReplayProfileMalformed { .. } => EXIT_REPLAY_PROFILE_MALFORMED,
            Self::ReplayProfileIoError { .. } => EXIT_REPLAY_PROFILE_IO_ERROR,
            Self::ReplayProfileAnomaly { .. } => EXIT_REPLAY_PROFILE_ANOMALY,
            Self::SnapshotDiffDetected { .. } => EXIT_SNAPSHOT_DIFF_DETECTED,
            Self::SnapshotDiffIoError { .. } => EXIT_SNAPSHOT_DIFF_IO_ERROR,
            Self::SnapshotDiffMalformed { .. } => EXIT_SNAPSHOT_DIFF_MALFORMED,
            Self::ReplayVerifyInconsistent { .. } => EXIT_REPLAY_VERIFY_INCONSISTENT,
            Self::ReplayVerifyIoError { .. } => EXIT_REPLAY_VERIFY_IO_ERROR,
            Self::ReplayVerifyMalformed { .. } => EXIT_REPLAY_VERIFY_MALFORMED,
            Self::AssetGraphAuditViolation { .. } => EXIT_ASSET_GRAPH_AUDIT_VIOLATION,
            Self::AssetGraphAuditIoError { .. } => EXIT_ASSET_GRAPH_AUDIT_IO_ERROR,
            Self::AssetGraphAuditMalformed { .. } => EXIT_ASSET_GRAPH_AUDIT_MALFORMED,
            Self::AssetAuditViolation { .. } => EXIT_ASSET_AUDIT_VIOLATION,
            Self::AssetAuditIoError { .. } => EXIT_ASSET_AUDIT_IO_ERROR,
            Self::AssetAuditMalformed { .. } => EXIT_ASSET_AUDIT_MALFORMED,
            Self::ModCompatConflict { .. } => EXIT_MOD_COMPAT_CONFLICT,
            Self::ModCompatIoError { .. } => EXIT_MOD_COMPAT_IO_ERROR,
            Self::ModCompatMalformed { .. } => EXIT_MOD_COMPAT_MALFORMED,
            Self::PerfGateRegression { .. } => EXIT_PERF_GATE_REGRESSION,
            Self::PerfGateSchemaMismatch { .. } => EXIT_PERF_GATE_SCHEMA_MISMATCH,
            Self::PerfGateInvalidInput { .. } => EXIT_PERF_GATE_INVALID_INPUT,
            Self::AssetGcAuditPassed { .. } => EXIT_ASSET_GC_AUDIT_PASSED,
            Self::AssetGcAuditViolation { .. } => EXIT_ASSET_GC_AUDIT_VIOLATION,
            Self::AssetGcAuditInvalidInput { .. } => EXIT_ASSET_GC_AUDIT_INVALID_INPUT,
            Self::ModI18nGatePassed { .. } => EXIT_MOD_I18N_GATE_PASSED,
            Self::ModI18nGateViolation { .. } => EXIT_MOD_I18N_GATE_VIOLATION,
            Self::ModI18nGateInvalidInput { .. } => EXIT_MOD_I18N_GATE_INVALID_INPUT,
            Self::SaveMigrationAuditInvalidInput { .. } => EXIT_SAVE_MIGRATION_AUDIT_INVALID_INPUT,
            Self::SaveMigrationAuditGraphViolation { .. } => {
                EXIT_SAVE_MIGRATION_AUDIT_GRAPH_VIOLATION
            }
            Self::SaveMigrationAuditFixtureFailed { .. } => {
                EXIT_SAVE_MIGRATION_AUDIT_FIXTURE_FAILED
            }
        }
    }
}

impl fmt::Display for HubError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidArguments(message) => write!(f, "{message}"),
            Self::Io { path, message } => write!(f, "io error at `{path}`: {message}"),
            Self::ValidationFailed { report, .. }
            | Self::DoctorFailed { report, .. }
            | Self::ScaffoldFailed { report, .. }
            | Self::ReplayFailed { report, .. }
            | Self::ReplayDiverged { report, .. }
            | Self::ReplayModMismatch { report, .. }
            | Self::BundleFailed { report, .. }
            | Self::BundleChanged { report, .. }
            | Self::StressDeterminismFailed { report, .. }
            | Self::StressThresholdFailed { report, .. }
            | Self::StressExecutionFailed { report, .. }
            | Self::PackageFailed { report, .. }
            | Self::PackageTampered { report, .. }
            | Self::NavBakeFailed { report, .. }
            | Self::NavVerifyFailed { report, .. }
            | Self::CrashInspectFailed { report, .. }
            | Self::CrashInspectMismatch { report, .. }
            | Self::CtlFailed { report, .. }
            | Self::CtlRpcError { report, .. }
            | Self::ModInvalid { report, .. }
            | Self::ModTampered { report, .. }
            | Self::ModAuditConflict { report, .. }
            | Self::QaFarmMatrixFailed { report, .. }
            | Self::QaFarmBisectFailed { report, .. }
            | Self::QaFarmConfigInvalid { report, .. }
            | Self::CasCorrupted { report, .. }
            | Self::CasGcFailed { report, .. }
            | Self::ReloadPlanFailed { report, .. }
            | Self::AnimCheckFailed { report, .. }
            | Self::I18nAuditFailed { report, .. }
            | Self::I18nFailed { report, .. }
            | Self::ModOverlayConflict { report, .. }
            | Self::ModOverlayOwnerFlip { report, .. }
            | Self::ModOverlayFailed { report, .. }
            | Self::ModMigrationMissing { report, .. }
            | Self::ModMigrationBreaking { report, .. }
            | Self::ModMigrationFailed { report, .. }
            | Self::ModResolveError { report, .. }
            | Self::ModResolveWarning { report, .. }
            | Self::ModResolveFailed { report, .. }
            | Self::ModI18nConflict { report, .. }
            | Self::ModI18nPlaceholderMismatch { report, .. }
            | Self::ModI18nMissing { report, .. }
            | Self::ModI18nFailed { report, .. }
            | Self::I18nDeltaBaseDrift { report, .. }
            | Self::I18nDeltaConflict { report, .. }
            | Self::I18nDeltaRolledBack { report, .. }
            | Self::I18nDeltaRecoveryFailed { report, .. }
            | Self::I18nDeltaFailed { report, .. }
            | Self::ModQuarantineNotFound { report, .. }
            | Self::ModQuarantineConflict { report, .. }
            | Self::ModQuarantineCorrupted { report, .. }
            | Self::ModQuarantineRolledBack { report, .. }
            | Self::ModQuarantineCrashSimulated { report, .. }
            | Self::ModQuarantineRecoveryFailed { report, .. }
            | Self::ModQuarantineFailed { report, .. }
            | Self::I18nFontAuditCritical { report, .. }
            | Self::I18nFontAuditWarning { report, .. }
            | Self::I18nFontAuditFailed { report, .. }
            | Self::ModLockfileViolation { report, .. }
            | Self::ModLockfileProfileDrift { report, .. }
            | Self::ModLockfileFailed { report, .. }
            | Self::I18nVariantAuditConflict { report, .. }
            | Self::I18nVariantAuditCoverage { report, .. }
            | Self::I18nVariantAuditFailed { report, .. }
            | Self::ModDeltaBundleRejected { report, .. }
            | Self::ModDeltaBundleChanges { report, .. }
            | Self::ModDeltaBundleFailed { report, .. }
            | Self::NarrativeMediaAuditRejected { report, .. }
            | Self::NarrativeMediaResolveMissing { report, .. }
            | Self::NarrativeMediaAuditFailed { report, .. }
            | Self::ModSandboxAuditBlocked { report, .. }
            | Self::ModSandboxAuditWarn { report, .. }
            | Self::ModSandboxAuditFailed { report, .. }
            | Self::I18nVariantStoreCorrupted { report, .. }
            | Self::I18nVariantStoreNotFound { report, .. }
            | Self::I18nVariantStoreFailed { report, .. }
            | Self::NarrativeCheckpointCorrupted { report, .. }
            | Self::NarrativeCheckpointNotFound { report, .. }
            | Self::NarrativeCheckpointFailed { report, .. }
            | Self::NarrativeMediaBundleCorrupted { report, .. }
            | Self::NarrativeMediaBundleNotFound { report, .. }
            | Self::NarrativeMediaBundleFailed { report, .. }
            | Self::ModSandboxAttestationDenied { report, .. }
            | Self::ModSandboxAttestationNotFound { report, .. }
            | Self::ModSandboxAttestationFailed { report, .. }
            | Self::NarrativeDialogueStateCorrupted { report, .. }
            | Self::NarrativeDialogueStateNotFound { report, .. }
            | Self::NarrativeDialogueStateFailed { report, .. }
            | Self::I18nFontFallbackStoreCorrupted { report, .. }
            | Self::I18nFontFallbackStoreNotFound { report, .. }
            | Self::I18nFontFallbackStoreFailed { report, .. }
            | Self::ModDependencyLockPatchStoreCorrupted { report, .. }
            | Self::ModDependencyLockPatchStoreNotFound { report, .. }
            | Self::ModDependencyLockPatchStoreFailed { report, .. }
            | Self::I18nGlossaryTermStoreCorrupted { report, .. }
            | Self::I18nGlossaryTermStoreNotFound { report, .. }
            | Self::I18nGlossaryTermStoreFailed { report, .. }
            | Self::ModCapabilityPolicyStoreCorrupted { report, .. }
            | Self::ModCapabilityPolicyStoreNotFound { report, .. }
            | Self::ModCapabilityPolicyStoreFailed { report, .. }
            | Self::NarrativeMediaDeltaPatchStoreCorrupted { report, .. }
            | Self::NarrativeMediaDeltaPatchStoreNotFound { report, .. }
            | Self::NarrativeMediaDeltaPatchStoreFailed { report, .. }
            | Self::ModLoadOrderDeltaPatchStoreCorrupted { report, .. }
            | Self::ModLoadOrderDeltaPatchStoreNotFound { report, .. }
            | Self::ModLoadOrderDeltaPatchStoreFailed { report, .. }
            | Self::I18nVariantDeltaPatchStoreVerifyFailed { report, .. }
            | Self::I18nVariantDeltaPatchStoreAuditViolation { report, .. }
            | Self::I18nVariantDeltaPatchStoreIoOrFormatError { report, .. }
            | Self::ModProfileStoreVerifyFailed { report, .. }
            | Self::ModProfileStoreAuditViolation { report, .. }
            | Self::ModProfileStoreIoOrFormatError { report, .. }
            | Self::I18nLocaleCatalogDeltaPatchStoreVerifyFailed { report, .. }
            | Self::I18nLocaleCatalogDeltaPatchStoreAuditViolation { report, .. }
            | Self::I18nLocaleCatalogDeltaPatchStoreIoOrFormatError { report, .. }
            | Self::ModSandboxQuotaDeltaPatchStoreVerifyFailed { report, .. }
            | Self::ModSandboxQuotaDeltaPatchStoreAuditViolation { report, .. }
            | Self::ModSandboxQuotaDeltaPatchStoreIoOrFormatError { report, .. }
            | Self::ModI18nOverlayDeltaPatchStoreVerifyFailed { report, .. }
            | Self::ModI18nOverlayDeltaPatchStoreAuditViolation { report, .. }
            | Self::ModI18nOverlayDeltaPatchStoreIoOrFormatError { report, .. }
            | Self::ModSandboxAttestationDeltaPatchStoreVerifyFailed { report, .. }
            | Self::ModSandboxAttestationDeltaPatchStoreAuditViolation { report, .. }
            | Self::ModSandboxAttestationDeltaPatchStoreIoOrFormatError { report, .. }
            | Self::I18nFontFallbackDeltaPatchStoreVerifyFailed { report, .. }
            | Self::I18nFontFallbackDeltaPatchStoreAuditViolation { report, .. }
            | Self::I18nFontFallbackDeltaPatchStoreIoOrFormatError { report, .. }
            | Self::ModProfileDeltaPatchStoreVerifyFailed { report, .. }
            | Self::ModProfileDeltaPatchStoreAuditViolation { report, .. }
            | Self::ModProfileDeltaPatchStoreIoOrFormatError { report, .. }
            | Self::NarrativeDialogueDeltaPatchStoreVerifyFailed { report, .. }
            | Self::NarrativeDialogueDeltaPatchStoreAuditViolation { report, .. }
            | Self::NarrativeDialogueDeltaPatchStoreIoOrFormatError { report, .. }
            | Self::ModQuarantineDeltaPatchStoreVerifyFailed { report, .. }
            | Self::ModQuarantineDeltaPatchStoreAuditViolation { report, .. }
            | Self::ModQuarantineDeltaPatchStoreIoOrFormatError { report, .. }
            | Self::NarrativeQuestDeltaPatchStoreVerifyFailed { report, .. }
            | Self::NarrativeQuestDeltaPatchStoreAuditViolation { report, .. }
            | Self::NarrativeQuestDeltaPatchStoreIoOrFormatError { report, .. }
            | Self::ModManifestLockfileDeltaPatchStoreVerifyFailed { report, .. }
            | Self::ModManifestLockfileDeltaPatchStoreAuditViolation { report, .. }
            | Self::ModManifestLockfileDeltaPatchStoreIoOrFormatError { report, .. }
            | Self::I18nLocalePrefStoreVerifyFailed { report, .. }
            | Self::I18nLocalePrefStoreAuditViolation { report, .. }
            | Self::I18nLocalePrefStoreIoOrFormatError { report, .. }
            | Self::ModSavePolicyBlocked { report, .. }
            | Self::ModSavePolicyDegradedOrInvalid { report, .. }
            | Self::ModSavePolicyIoOrFormatError { report, .. }
            | Self::I18nPluralRuleDeltaPatchStoreVerifyFailed { report, .. }
            | Self::I18nPluralRuleDeltaPatchStoreAuditViolation { report, .. }
            | Self::I18nPluralRuleDeltaPatchStoreIoOrFormatError { report, .. }
            | Self::ModHotReloadPlanDeltaPatchStoreVerifyFailed { report, .. }
            | Self::ModHotReloadPlanDeltaPatchStoreAuditViolation { report, .. }
            | Self::ModHotReloadPlanDeltaPatchStoreIoOrFormatError { report, .. }
            | Self::I18nSubtitleTimingDeltaPatchStoreVerifyFailed { report, .. }
            | Self::I18nSubtitleTimingDeltaPatchStoreAuditViolation { report, .. }
            | Self::I18nSubtitleTimingDeltaPatchStoreIoOrFormatError { report, .. }
            | Self::ModSandboxAuditStoreVerifyFailed { report, .. }
            | Self::ModSandboxAuditStoreAuditViolation { report, .. }
            | Self::ModSandboxAuditStoreIoOrFormatError { report, .. }
            | Self::ReplayProfileMalformed { report, .. }
            | Self::ReplayProfileIoError { report, .. }
            | Self::ReplayProfileAnomaly { report, .. }
            | Self::SnapshotDiffDetected { report, .. }
            | Self::SnapshotDiffIoError { report, .. }
            | Self::SnapshotDiffMalformed { report, .. }
            | Self::ReplayVerifyInconsistent { report, .. }
            | Self::ReplayVerifyIoError { report, .. }
            | Self::ReplayVerifyMalformed { report, .. }
            | Self::AssetGraphAuditViolation { report, .. }
            | Self::AssetGraphAuditIoError { report, .. }
            | Self::AssetGraphAuditMalformed { report, .. }
            | Self::AssetAuditViolation { report, .. }
            | Self::AssetAuditIoError { report, .. }
            | Self::AssetAuditMalformed { report, .. }
            | Self::ModCompatConflict { report, .. }
            | Self::ModCompatIoError { report, .. }
            | Self::ModCompatMalformed { report, .. }
            | Self::PerfGateRegression { report, .. }
            | Self::PerfGateSchemaMismatch { report, .. }
            | Self::PerfGateInvalidInput { report, .. }
            | Self::AssetGcAuditPassed { report, .. }
            | Self::AssetGcAuditViolation { report, .. }
            | Self::AssetGcAuditInvalidInput { report, .. }
            | Self::ModI18nGatePassed { report, .. }
            | Self::ModI18nGateViolation { report, .. }
            | Self::ModI18nGateInvalidInput { report, .. }
            | Self::SaveMigrationAuditInvalidInput { report, .. }
            | Self::SaveMigrationAuditGraphViolation { report, .. }
            | Self::SaveMigrationAuditFixtureFailed { report, .. } => {
                write!(f, "{report}")
            }
            Self::Asset(err) => write!(f, "{err}"),
            Self::Replay(err) => write!(f, "{err}"),
            Self::ReplayLogInvalid { path, message } => {
                write!(f, "invalid replay hash log `{path}`: {message}")
            }
        }
    }
}

impl std::error::Error for HubError {}

impl From<AssetError> for HubError {
    fn from(err: AssetError) -> Self {
        match err {
            AssetError::ValidationFailed { mut issues } => {
                sort_validation_issues_in_place(&mut issues);
                let report = format_validation_failure(&issues);
                Self::ValidationFailed { issues, report }
            }
            other => Self::Asset(other),
        }
    }
}

impl From<InputError> for HubError {
    fn from(err: InputError) -> Self {
        Self::Replay(err)
    }
}

pub fn run_hub_args<I, S>(args: I) -> Result<String, HubError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut raw_args: Vec<String> = Vec::new();
    for arg in args {
        let owned = arg.as_ref().to_owned();
        if raw_args.len() >= MAX_CLI_ARGS {
            return Err(HubError::InvalidArguments(format!(
                "too many CLI arguments (maximum supported is {MAX_CLI_ARGS})"
            )));
        }
        if owned.len() > MAX_CLI_ARG_BYTES {
            return Err(HubError::InvalidArguments(format!(
                "CLI argument exceeds maximum length of {MAX_CLI_ARG_BYTES} bytes"
            )));
        }
        raw_args.push(owned);
    }
    let Some(command) = raw_args.first().map(String::as_str) else {
        return Err(HubError::InvalidArguments(format!(
            "missing subcommand\n\n{}",
            usage_text()
        )));
    };

    let rest = &raw_args[1..];
    match command {
        "validate" => run_validate(rest),
        "cook" => run_cook(rest),
        "bundle-verify" => crate::bundle::run_bundle_verify(rest),
        "bundle-diff" => crate::bundle::run_bundle_diff(rest),
        "replay-inspect" => run_replay_inspect(rest),
        "replay-diff" => run_replay_diff(rest),
        "replay-profile" => crate::replay_profile_cli::run_replay_profile(rest),
        "replay-verify" => crate::replay_verify_cli::run_replay_verify(rest),
        "asset-audit" => crate::asset_audit_cli::run_asset_audit(rest),
        "asset-gc-audit" => crate::asset_gc_audit_cli::run_asset_gc_audit(rest),
        "asset-graph-audit" => crate::asset_graph_audit_cli::run_asset_graph_audit(rest),
        "mod-compat-matrix" => crate::mod_compat_matrix_cli::run_mod_compat_matrix(rest),
        "perf-gate" => crate::perf_regression_gate_cli::run_perf_gate(rest),
        "snapshot-diff" => crate::snapshot_diff_cli::run_snapshot_diff(rest),
        "save-migration-audit" => crate::save_migration_audit_cli::run_save_migration_audit(rest),
        "examples" => run_examples(rest),
        "doctor" => run_doctor(rest, false),
        "preflight" => run_doctor(rest, true),
        "new" | "scaffold" | "init" => run_scaffold(rest),
        "stress" => crate::stress::run_stress_subcommand(rest),
        "package" => crate::package::run_package(rest),
        "package-verify" => crate::package::run_package_verify(rest),
        "crash-inspect" => crate::crash_inspect::run_crash_inspect(rest),
        "nav-bake" => crate::nav_bake::run_nav_bake(rest),
        "nav-verify" => crate::nav_bake::run_nav_verify(rest),
        "ctl" => crate::ctl::run_ctl(rest),
        "mod-validate" => crate::mod_cli::run_mod_validate(rest),
        "mod-verify" => crate::mod_cli::run_mod_verify(rest),
        "mod-audit" => crate::mod_audit::run_mod_audit(rest),
        "mod-delta-bundle" => crate::mod_delta_bundle_cli::run_mod_delta_bundle_subcommand(rest),
        "mod-i18n-audit" => crate::mod_i18n_cli::run_mod_i18n_audit(rest),
        "mod-i18n-gate" => crate::mod_i18n_coverage_cli::run_mod_i18n_gate(rest),
        "mod-lockfile" => crate::mod_lockfile_cli::run_mod_lockfile_subcommand(rest),
        "mod-migration-audit" => crate::mod_migration_cli::run_mod_migration_audit(rest),
        "mod-overlay-audit" => crate::mod_overlay_cli::run_mod_overlay_audit(rest),
        "mod-overlay-diff" => crate::mod_overlay_cli::run_mod_overlay_diff(rest),
        "mod-quarantine" => crate::mod_quarantine_cli::run_mod_quarantine_subcommand(rest),
        "mod-resolve" => crate::mod_resolve_cli::run_mod_resolve(rest),
        "mod-sandbox-attestation" => {
            crate::mod_sandbox_attestation_cli::run_mod_sandbox_attestation_subcommand(rest)
        }
        "mod-sandbox-attestation-delta-patch-store" => {
            crate::mod_sandbox_attestation_delta_patch_store_cli::run_mod_sandbox_attestation_delta_patch_store_subcommand(
                rest,
            )
        }
        "mod-sandbox-audit" => crate::mod_sandbox_audit_cli::run_mod_sandbox_audit_subcommand(rest),
        "mod-sandbox-quota-delta-patch-store" => {
            crate::mod_sandbox_quota_delta_patch_store_cli::run_mod_sandbox_quota_delta_patch_store_subcommand(
                rest,
            )
        }
        "mod-i18n-overlay-delta-patch-store" => {
            crate::mod_i18n_overlay_delta_patch_store_cli::run_mod_i18n_overlay_delta_patch_store_subcommand(
                rest,
            )
        }
        "mod-pack" => crate::mod_bundle_cli::run_mod_pack(rest),
        "mod-bundle-verify" => crate::mod_bundle_cli::run_mod_bundle_verify(rest),
        "mod-unpack" => crate::mod_bundle_cli::run_mod_unpack(rest),
        "qa-farm" => crate::qa_farm::run_qa_farm_subcommand(rest),
        "cas" | "cook-cache" => crate::cas_cli::run_cas_subcommand(rest),
        "anim-check" => crate::anim_cli::run_anim_check(rest),
        "i18n-audit" => crate::i18n_cli::run_i18n_audit(rest),
        "i18n-diff" => crate::i18n_cli::run_i18n_diff(rest),
        "i18n-pseudo" => crate::i18n_cli::run_i18n_pseudo(rest),
        "i18n-delta-diff" => crate::i18n_delta_patch_cli::run_i18n_delta_diff(rest),
        "i18n-delta-apply" => crate::i18n_delta_patch_cli::run_i18n_delta_apply(rest),
        "i18n-delta-recover" => crate::i18n_delta_patch_cli::run_i18n_delta_recover(rest),
        "i18n-font-audit" => crate::i18n_font_audit_cli::run_i18n_font_audit_subcommand(rest),
        "i18n-font-fallback-store" => {
            crate::i18n_font_fallback_store_cli::run_i18n_font_fallback_store_subcommand(rest)
        }
        "i18n-font-fallback-delta-patch-store" => {
            crate::i18n_font_fallback_delta_patch_store_cli::run_i18n_font_fallback_delta_patch_store_subcommand(
                rest,
            )
        }
        "mod-profile-delta-patch-store" => {
            crate::mod_profile_delta_patch_store_cli::run_mod_profile_delta_patch_store_subcommand(
                rest,
            )
        }
        "narrative-dialogue-delta-patch-store" => {
            crate::narrative_dialogue_delta_patch_store_cli::run_narrative_dialogue_delta_patch_store_subcommand(
                rest,
            )
        }
        "mod-quarantine-delta-patch-store" => {
            crate::mod_quarantine_delta_patch_store_cli::run_mod_quarantine_delta_patch_store_subcommand(
                rest,
            )
        }
        "narrative-quest-delta-patch-store" => {
            crate::narrative_quest_delta_patch_store_cli::run_narrative_quest_delta_patch_store_subcommand(
                rest,
            )
        }
        "mod-manifest-lockfile-delta-patch-store" => {
            crate::mod_manifest_lockfile_delta_patch_store_cli::run_mod_manifest_lockfile_delta_patch_store_subcommand(
                rest,
            )
        }
        "i18n-glossary-term-store" => {
            crate::i18n_glossary_term_store_cli::run_i18n_glossary_term_store_subcommand(rest)
        }
        "mod-dependency-lock-patch-store" => {
            crate::mod_dependency_lock_patch_store_cli::run_mod_dependency_lock_patch_store_subcommand(rest)
        }
        "mod-capability-policy-store" => {
            crate::mod_capability_policy_store_cli::run_mod_capability_policy_store_subcommand(rest)
        }
        "mod-load-order-delta-patch-store" => {
            crate::mod_load_order_delta_patch_store_cli::run_mod_load_order_delta_patch_store_subcommand(rest)
        }
        "mod-profile-store" => {
            crate::mod_profile_store_cli::run_mod_profile_store_subcommand(rest)
        }
        "i18n-variant-audit" => {
            crate::i18n_variant_audit_cli::run_i18n_variant_audit_subcommand(rest)
        }
        "i18n-variant-store" => {
            crate::i18n_variant_store_cli::run_i18n_variant_store_subcommand(rest)
        }
        "i18n-variant-delta-patch-store" => {
            crate::i18n_variant_delta_patch_store_cli::run_i18n_variant_delta_patch_store_subcommand(
                rest,
            )
        }
        "i18n-locale-catalog-delta-patch-store" => {
            crate::i18n_locale_catalog_delta_patch_store_cli::run_i18n_locale_catalog_delta_patch_store_subcommand(
                rest,
            )
        }
        "i18n-locale-pref-store" => {
            crate::i18n_locale_pref_store_cli::run_i18n_locale_pref_store_subcommand(rest)
        }
        "i18n-plural-rule-delta-patch-store" => {
            crate::i18n_plural_rule_delta_patch_store_cli::run_i18n_plural_rule_delta_patch_store_subcommand(rest)
        }
        "i18n-subtitle-timing-delta-patch-store" => {
            crate::i18n_subtitle_timing_delta_patch_store_cli::run_i18n_subtitle_timing_delta_patch_store_subcommand(rest)
        }
        "mod-hot-reload-plan-delta-patch-store" => {
            crate::mod_hot_reload_plan_delta_patch_store_cli::run_mod_hot_reload_plan_delta_patch_store_subcommand(rest)
        }
        "mod-sandbox-audit-store" => {
            crate::mod_sandbox_audit_store_cli::run_mod_sandbox_audit_store_subcommand(rest)
        }
        "mod-save-policy" => crate::mod_save_policy_cli::run_mod_save_policy_subcommand(rest),
        "narrative-checkpoint" => {
            crate::narrative_checkpoint_cli::run_narrative_checkpoint_subcommand(rest)
        }
        "narrative-dialogue-state" => {
            crate::narrative_dialogue_state_cli::run_narrative_dialogue_state_subcommand(rest)
        }
        "narrative-media-audit" => {
            crate::narrative_media_audit_cli::run_narrative_media_audit_subcommand(rest)
        }
        "narrative-media-bundle" => {
            crate::narrative_media_bundle_cli::run_narrative_media_bundle_subcommand(rest)
        }
        "narrative-media-delta-patch-store" => {
            crate::narrative_media_delta_patch_store_cli::run_narrative_media_delta_patch_store_subcommand(rest)
        }
        "help" | "--help" | "-h" => Ok(usage_text()),
        other => Err(HubError::InvalidArguments(format!(
            "unknown subcommand `{other}`\n\n{}",
            usage_text()
        ))),
    }
}

#[must_use]
pub fn usage_text() -> String {
    [
        "unbound-engine-hub - deterministic asset, cook, replay, scaffold, and preflight CLI",
        "",
        "USAGE:",
        "  unbound-engine-hub validate <asset_dir> [--mode dev|ship-cook] [--json]",
        "  unbound-engine-hub cook <asset_dir> <out.ubpk> [--json]",
        "  unbound-engine-hub bundle-verify <bundle.ubpk> [--json]",
        "  unbound-engine-hub bundle-diff <old.ubpk> <new.ubpk> [--json] [--fail-on-changes]",
        "  unbound-engine-hub replay-inspect <file.replay> [--mod-baseline <baseline.json|file.replay>] [--mod-policy strict|warn] [--json]",
        "  unbound-engine-hub replay-diff <expected> <actual> [--strategy binary|linear] [--window-overlap] [--mod-baseline <baseline.json|file.replay>] [--mod-policy strict|warn] [--json]",
        "  unbound-engine-hub replay-profile <file.replay> [--max-tick-gap <ticks>] [--fail-on-anomaly] [--format text|markdown|json] [--markdown] [--json]",
        "  unbound-engine-hub replay-verify <target_path> [--expected-digest <hex>] [--max-tick-gap <ticks>] [--strict-schema <version>] [--fail-on-warning] [--format text|markdown|json] [--markdown] [--json]",
        "  unbound-engine-hub asset-audit <project_dir> [--strict-orphans] [--format text|markdown|json] [--markdown] [--json]",
        "  unbound-engine-hub asset-gc-audit <manifest_path> [--format json|text|markdown] [--json] [--markdown]",
        "  unbound-engine-hub asset-graph-audit <manifest_path> [--max-budget-bytes <bytes>] [--format text|markdown|json] [--markdown] [--json]",
        "  unbound-engine-hub mod-compat-matrix <mods_dir> [--fail-on-overlap] [--format text|markdown|json] [--markdown] [--json]",
        "  unbound-engine-hub perf-gate <baseline.json> <candidate.json> [--policy <path>] [--format json|text] [--json]",
        "  unbound-engine-hub snapshot-diff <base_snapshot> <target_snapshot> [--format text|markdown|json] [--markdown] [--json] [--fail-on-diff]",
        "  unbound-engine-hub save-migration-audit <manifest_path> [--input-format auto|json|ron] [--format json|text|markdown] [--json] [--markdown] [--output <path>]",
        "  unbound-engine-hub examples [--json]",
        "  unbound-engine-hub doctor [<root>] [--project|--workspace] [--assets <dir>] [--mode dev|ship-cook] [--json]",
        "  unbound-engine-hub preflight [<project_root>] [--assets <dir>] [--mode dev|ship-cook] [--json]",
        "  unbound-engine-hub new|scaffold <target_dir> [--name <project_name>] [--template minimal|diorama|swarm] [--engine-path <path>] [--dry-run] [--json]",
        "  unbound-engine-hub stress <run|bench|check> [OPTIONS]",
        "  unbound-engine-hub package --out <out_dir> --bin <app_bin> (--assets-dir <dir> | --ubpk <file.ubpk>) --app-name <name> --app-version <ver> --build-id <id> --target-triple <triple> [--symbols-out <dir>] [--symbol <file>]... [--metadata <file>]... [--json]",
        "  unbound-engine-hub package-verify <out_dir> [--symbols-dir <dir>] [--json]",
        "  unbound-engine-hub crash-inspect <crash_bundle_dir> [--symbols-dir <dir>] [--json]",
        "  unbound-engine-hub nav-bake --out <out_dir> [--input <scene.navcfg>] [--tile-size <cells>] [--force] [--verify] [--json]",
        "  unbound-engine-hub nav-verify <out_dir> [--json]",
        "  unbound-engine-hub ctl --addr <host:port> (--method <rpc> [--params <json>] | --stdin) [--timeout-ms <ms>] [--json]",
        "  unbound-engine-hub mod-validate <mod_dir> [--engine-version <semver>] [--game-id <id>] [--game-version <semver>] [--json]",
        "  unbound-engine-hub mod-verify <mod_dir> [--engine-version <semver>] [--json]",
        "  unbound-engine-hub mod-audit [--base <base_dir>] [--mod <mod_dir>]... [--engine-version <semver>] [--game-id <id>] [--game-version <semver>] [--strict] [--export-fingerprint <out.json>] [--json]",
        "  unbound-engine-hub mod-migration-audit (<baseline_file> <target_file> | --baseline <file> --target <file>) [--format json|text] [--json] [--out <path>] [--fail-on-breaking] [--fail-on-missing] [--fail-on-risk <low|medium|high|critical>]",
        "  unbound-engine-hub mod-overlay-audit [--base <base_dir>] [--mod <mod_dir>]... [--dlc <dlc_dir>]... [--patch <patch_dir>]... [--engine-version <semver>] [--game-id <id>] [--game-version <semver>] [--out <snapshot.json>] [--fail-on-conflict] [--json]",
        "  unbound-engine-hub mod-overlay-diff (<before.json> <after.json> | --before <before.json> --after <after.json> | --before-base <dir> [--before-mod <dir>]... --after-base <dir> [--after-mod <dir>]...) [--engine-version <semver>] [--game-id <id>] [--game-version <semver>] [--out <diff.json>] [--fail-on-owner-flip] [--json]",
        "  unbound-engine-hub mod-quarantine <quarantine|list|restore|recover|purge> [OPTIONS]",
        "  unbound-engine-hub mod-lockfile <verify|diff> [OPTIONS]",
        "  unbound-engine-hub mod-delta-bundle <plan|verify|apply> [OPTIONS]",
        "  unbound-engine-hub mod-dependency-lock-patch-store <inspect|verify|diff|audit|prune> (<store_dir> | --store <store_dir>) [--strict] [--seq <u64>] [--from <seq>] [--to <seq>] [--fail-on-change] [--fail-on-risk-escalation] [--max-risk compatible|minor-upgrade|breaking-risk|blocked] [--require-auto-applicable] [--fail-on-blocked] [--max-history <usize>] [--max-quarantine <usize>] [--clean-tmp] [--dry-run] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub mod-resolve [--mod <mod_dir_or_manifest>]... [--manifest <mod.ron>]... [--mods-dir <dir>]... [--engine-version <semver>] [--game-id <id>] [--game-version <semver>] [--max-active-mods <usize>] [--priority <mod_id>=<i32>]... [--hard-before <mod_id>:<target_id>]... [--hard-after <mod_id>:<target_id>]... [--soft-before <mod_id>:<target_id>]... [--soft-after <mod_id>:<target_id>]... [--format json|text] [--json] [--out <path>] [--fail-on-error] [--fail-on-warning]",
        "  unbound-engine-hub mod-sandbox-attestation <verify|inspect|diff|check-revocation> [OPTIONS]",
        "  unbound-engine-hub mod-sandbox-audit [audit|show-policy|presets] [--manifest <manifest.ron|json>] [--preset strict|standard|permissive] [--policy <policy.ron|json>] [--fail-on-warn] [--format text|json|ron] [--out <path>]",
        "  unbound-engine-hub mod-sandbox-quota-delta-patch-store <inspect|verify|diff|audit|prune> (<store_dir> | --store <store_dir>) [--strict] [--seq <u64>] [--from <seq>|--from-seq <seq>] [--to <seq>|--to-seq <seq>] [--fail-on-change] [--fail-on-removed] [--fail-on-privilege-escalation] [--fail-on-locked-mutation] [--fail-on-audit-regression] [--fail-on-blocked] [--require-clean] [--fail-on-warnings] [--disallow-privilege-escalation] [--disallow-locked-mutation] [--disallow-profile-id-change] [--max-findings <usize>] [--max-memory-bytes <u64>] [--max-cpu-budget-us <u64>] [--max-frame-slice-us <u64>] [--max-file-handles <u32>] [--max-asset-cache-bytes <u64>] [--max-rate-ops-per-sec <u64>] [--max-history <usize>] [--max-quarantine <usize>] [--clean-tmp] [--dry-run] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub mod-i18n-audit --base <catalog_json_or_dir> [--mod <overlay_json_or_mod_dir>]... [--default-locale <tag>] [--require-key <key>]... [--priority <mod_id>=<i32>]... [--allow-placeholder-mismatch] [--allow-malformed-placeholders] [--allow-empty-translations] [--format json|text] [--json] [--out <path>] [--fail-on-conflict] [--fail-on-placeholder-mismatch] [--fail-on-missing] [--fail-on-error]",
        "  unbound-engine-hub mod-i18n-gate <manifest_path> [--input-format auto|json|ron] [--format json|text|markdown] [--json] [--markdown]",
        "  unbound-engine-hub mod-i18n-overlay-delta-patch-store <inspect|verify|diff|audit|prune> (<store_dir> | --store <store_dir>) [--strict] [--seq <u64>] [--from <seq>|--from-seq <seq>] [--to <seq>|--to-seq <seq>] [--fail-on-change] [--fail-on-removed] [--fail-on-policy-downgrade] [--fail-on-contract-change] [--fail-on-audit-regression] [--fail-on-blocked] [--require-clean] [--fail-on-warnings] [--disallow-policy-downgrade] [--disallow-contract-change] [--disallow-manifest-id-change] [--disallow-default-locale-change] [--max-findings <usize>] [--max-total-deltas <u64>] [--max-history <usize>] [--max-quarantine <usize>] [--clean-tmp] [--dry-run] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub mod-sandbox-attestation-delta-patch-store <inspect|verify|diff|audit|prune> (<store_dir> | --store <store_dir>) [--strict] [--seq <u64>] [--from <seq>|--from-seq <seq>] [--to <seq>|--to-seq <seq>] [--fail-on-change] [--fail-on-removed] [--fail-on-trust-tier-downgrade] [--fail-on-signature-policy-downgrade] [--fail-on-locked-change] [--fail-on-high-risk-revocation-removal] [--fail-on-audit-regression] [--fail-on-blocked] [--require-approved] [--fail-on-warnings] [--disallow-trust-tier-downgrade] [--disallow-signature-policy-downgrade] [--disallow-protected-mutation] [--disallow-immutable-mutation] [--disallow-revocation-rollback] [--disallow-high-risk-revocation-removal] [--min-trust-tier <tier>] [--min-signature-policy <policy>] [--max-chain-depth <u8>] [--max-findings <usize>] [--max-total-deltas <u32>] [--max-history <usize>] [--max-quarantine <usize>] [--clean-tmp] [--dry-run] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub mod-pack <mod_dir> --out <bundle_file> [--engine-version <semver>] [--game-id <id>] [--game-version <semver>] [--require-blake3] [--json]",
        "  unbound-engine-hub mod-bundle-verify <bundle_file> [--engine-version <semver>] [--game-id <id>] [--game-version <semver>] [--json]",
        "  unbound-engine-hub mod-unpack <bundle_file> --out <target_dir> [--overwrite] [--engine-version <semver>] [--game-id <id>] [--game-version <semver>] [--json]",
        "  unbound-engine-hub qa-farm <run|merge> [OPTIONS]",
        "  unbound-engine-hub cas <inspect|verify|gc|plan-reload> [OPTIONS]",
        "  unbound-engine-hub anim-check <file_or_dir> [--strict] [--json]",
        "  unbound-engine-hub i18n-audit (--base <base_csv_or_dir> --target <target_csv_or_dir> | <base_csv_or_dir> <target_csv_or_dir>) [--max-expansion-permille <u32>] [--min-base-chars <usize>] [--strict] [--fail-on-warnings] [--json]",
        "  unbound-engine-hub i18n-diff (<old_csv_or_dir> <new_csv_or_dir> | --old <old_csv_or_dir> --new <new_csv_or_dir>) [--fail-on-changes] [--json]",
        "  unbound-engine-hub i18n-pseudo (<base_csv_or_dir> | --base <base_csv_or_dir>) --out <out.csv> [--expansion-percent <u16>] [--prefix <str>] [--suffix <str>] [--pad <str>] [--json]",
        "  unbound-engine-hub i18n-delta-diff (--base <base.loc.ron> --target <target.loc.ron> | <base.loc.ron> <target.loc.ron>) [--out <patch.loc.patch.ron|json>] [--patch-format ron|json] [--format json|text] [--json]",
        "  unbound-engine-hub i18n-delta-apply (--target <target.loc.ron> --patch <patch.loc.patch.ron|json> | <target.loc.ron> <patch.loc.patch.ron|json>) [--out <out.loc.ron>] [--journal <rollback.loc.rollback.ron>] [--patch-format auto|ron|json] [--dry-run] [--fault none|before-write|after-write|post-verify] [--format json|text] [--json]",
        "  unbound-engine-hub i18n-delta-recover (--journal <rollback.loc.rollback.ron> | <rollback.loc.rollback.ron>) [--target <target.loc.ron>] [--format json|text] [--json]",
        "  unbound-engine-hub i18n-font-audit [audit|resolve] --registry <config.ron|json> [--input <loc_file_or_dir>]... [--locale <tag>]... [--format text|json|ron] [--out <path>] [--fail-on-warning] [--strict]",
        "  unbound-engine-hub i18n-font-fallback-store <inspect|verify|diff|audit|prune> (<store_dir> | --store <store_dir>) [--strict] [--seq <u64>] [--from <seq>] [--to <seq>] [--fail-on-change] [--fail-on-coverage-regression] [--min-coverage-bps <u32>] [--fail-on-missing-required] [--max-history <usize>] [--max-quarantine <usize>] [--clean-tmp] [--dry-run] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub i18n-font-fallback-delta-patch-store <inspect|verify|diff|audit|prune> (<store_dir> | --store <store_dir>) [--strict] [--seq <u64>] [--require-approved] [--from <seq>] [--to <seq>] [--fail-on-change] [--fail-on-font-removal] [--fail-on-chain-removal] [--fail-on-default-locale-change] [--fail-on-unapproved] [--fail-on-rollback] [--disallow-rollback] [--disallow-font-removal] [--disallow-chain-removal] [--disallow-default-locale-change] [--min-coverage-bps <u32>] [--max-total-deltas <u32>] [--max-history <usize>] [--max-quarantine <usize>] [--clean-tmp] [--dry-run] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub mod-profile-delta-patch-store <inspect|verify|diff|audit|prune> <store_dir> [--strict] [--require-active] [--require-contiguous-sequence] [--require-chain] [--from <seq|path|active>] [--to <seq|path|active>] [--fail-on-protected-change] [--fail-on-core-mod-change] [--fail-on-pointer-change] [--fail-on-blocked] [--max-deltas <n>] [--max-findings <n>] [--allow-warning] [--allow-blocked] [--allow-protected-change] [--allow-core-mod-change] [--allow-pointer-change] [--require-approval-notes] [--keep-history <n>] [--keep-quarantine <n>] [--remove-temp] [--remove-backup] [--apply | --dry-run] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub narrative-dialogue-delta-patch-store <inspect|verify|diff|audit|prune> (<store_dir> | --store <store_dir>) [--strict] [--require-active] [--require-contiguous-sequence] [--require-chain] [--from <seq|path|active>] [--to <seq|path|active>] [--fail-on-change] [--fail-on-locked-graph-change] [--fail-on-protected-node-change] [--fail-on-mainline-policy-change] [--fail-on-header-change] [--fail-on-rejected] [--max-deltas <n>] [--max-findings <n>] [--allow-requires-approval] [--allow-rejected] [--allow-locked-graph-change] [--allow-protected-node-change] [--allow-mainline-policy-change] [--allow-header-change] [--require-approval-notes] [--keep-history <n>] [--keep-quarantine <n>] [--remove-temp] [--remove-backup] [--apply | --dry-run] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub mod-quarantine-delta-patch-store <inspect|verify|diff|audit|prune> (<store_dir> | --store <store_dir>) [--strict] [--require-active] [--require-contiguous-sequence] [--require-chain] [--from <seq|path|active>] [--to <seq|path|active>] [--fail-on-change] [--fail-on-policy-epoch-regression] [--fail-on-policy-epoch-change] [--fail-on-locked-quarantine-change] [--fail-on-permanent-blocklist-relaxation] [--fail-on-protected-rule-change] [--fail-on-blocked] [--max-deltas <n>] [--max-findings <n>] [--allow-warning] [--allow-blocked] [--allow-policy-epoch-regression] [--allow-policy-epoch-change] [--allow-locked-quarantine-change] [--allow-permanent-blocklist-relaxation] [--allow-protected-rule-change] [--require-approval-notes] [--keep-history <n>] [--keep-quarantine <n>] [--remove-temp] [--remove-backup] [--apply | --dry-run] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub narrative-quest-delta-patch-store <inspect|verify|diff|audit|prune> (<store_dir> | --store <store_dir>) [--strict] [--require-active] [--require-contiguous-sequence] [--require-chain] [--from <seq|path|active>] [--to <seq|path|active>] [--fail-on-change] [--fail-on-locked-quest-change] [--fail-on-protected-stage-change] [--fail-on-mainline-policy-change] [--fail-on-default-locale-change] [--fail-on-blocked] [--max-deltas <n>] [--max-findings <n>] [--allow-requires-approval] [--allow-blocked] [--allow-locked-quest-change] [--allow-protected-stage-change] [--allow-mainline-policy-change] [--allow-default-locale-change] [--require-approval-notes] [--keep-history <n>] [--keep-quarantine <n>] [--remove-temp] [--remove-backup] [--apply | --dry-run] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub mod-manifest-lockfile-delta-patch-store <inspect|verify|diff|audit|prune> (<store_dir> | --store <store_dir>) [--strict] [--require-active] [--require-contiguous-sequence] [--require-chain] [--from <seq|path|active>] [--to <seq|path|active>] [--fail-on-change] [--fail-on-engine-version-change] [--fail-on-protected-entry-downgrade] [--fail-on-protected-entry-removal] [--fail-on-protected-mod-set-removal] [--fail-on-unsigned-or-revoked] [--fail-on-blocked] [--max-deltas <n>] [--max-findings <n>] [--allow-warning] [--allow-blocked] [--allow-engine-version-change] [--allow-protected-entry-downgrade] [--allow-protected-entry-removal] [--allow-protected-mod-set-removal] [--allow-unsigned-or-revoked] [--require-approval-notes] [--keep-history <n>] [--keep-quarantine <n>] [--remove-temp] [--remove-backup] [--apply | --dry-run] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub i18n-glossary-term-store <inspect|verify|diff|audit|prune> (<store_dir> | --store <store_dir>) [--strict] [--seq <u64>] [--from <seq>] [--to <seq>] [--fail-on-change] [--fail-on-verdict-regression] [--require-publishable] [--fail-on-rejected] [--fail-on-warnings] [--max-findings <usize>] [--max-history <usize>] [--max-quarantine <usize>] [--clean-tmp] [--dry-run] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub mod-capability-policy-store <inspect|verify|diff|audit|prune> (<store_dir> | --store <store_dir>) [--strict] [--seq <u64>] [--from <seq>] [--to <seq>] [--fail-on-change] [--fail-on-risk-escalation] [--fail-on-dangerous-grant] [--max-risk low|elevated|high|blocked] [--require-approved] [--fail-on-blocked] [--fail-on-warnings] [--max-history <usize>] [--max-quarantine <usize>] [--clean-tmp] [--dry-run] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub mod-load-order-delta-patch-store <inspect|verify|diff|audit|prune> (<store_dir> | --store <store_dir>) [--strict] [--seq <u64>] [--from <seq>] [--to <seq>] [--fail-on-change] [--fail-on-risk-escalation] [--fail-on-conflict-override] [--max-risk clean|advisory|conflict-resolved|blocked] [--require-approved] [--fail-on-blocked] [--fail-on-warnings] [--max-history <usize>] [--max-quarantine <usize>] [--clean-tmp] [--dry-run] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub mod-profile-store <inspect|verify|diff|audit|prune> (<store_dir> | --store <store_dir>) [--profile <id>] [--strict] [--seq <u64>] [--from <seq>] [--to <seq>] [--fail-on-change] [--fail-on-unpin] [--fail-on-lockfile-change] [--fail-on-order-change] [--max-risk clean|advisory|elevated|blocked] [--require-active] [--require-lockfile] [--require-all-pinned] [--disallow-disabled] [--disallow-prerelease] [--max-enabled <usize>] [--max-entries <usize>] [--forbid-mod <mod_id>]... [--require-mod <mod_id>]... [--max-history <usize>] [--max-quarantine <usize>] [--clean-tmp] [--dry-run] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub i18n-variant-audit [audit|resolve] --catalog <catalog.ron|json>... [--config <config.ron|json>] [--locale <tag>]... [--fallback-chain <l1,l2,...>]... [--policy allow-fallback|require-exact|require-language] [--format text|json|ron] [--out <path>] [--fail-on-default-fallback] [--fail-on-warning] [--strict]",
        "  unbound-engine-hub i18n-variant-store <inspect|diff|recover|rollback> (<store_dir> | --store <store_dir>) [--from <seq>] [--to <seq>] [--dry-run] [--max-quarantine <usize>] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub i18n-variant-delta-patch-store <inspect|verify|diff|audit|prune> (<store_dir> | --store <store_dir>) [--strict] [--seq <u64>] [--from <seq>] [--to <seq>] [--fail-on-change] [--fail-on-audit-regression] [--fail-on-blocked] [--fail-on-payload-increase] [--require-clean] [--fail-on-warnings] [--max-findings <usize>] [--max-payload-bytes <u64>] [--disallow-fallback-changes] [--disallow-default-locale-change] [--max-history <usize>] [--max-quarantine <usize>] [--clean-tmp] [--dry-run] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub i18n-locale-catalog-delta-patch-store <inspect|verify|diff|audit|prune> (<store_dir> | --store <store_dir>) [--strict] [--seq <u64>] [--from <seq>|--from-seq <seq>] [--to <seq>|--to-seq <seq>] [--fail-on-change] [--fail-on-removed] [--fail-on-protected-change] [--fail-on-placeholder-drift] [--fail-on-audit-regression] [--fail-on-blocked] [--require-clean] [--fail-on-warnings] [--disallow-protected-change] [--disallow-placeholder-drift] [--disallow-locale-change] [--disallow-fallback-locale-change] [--disallow-catalog-id-change] [--max-findings <usize>] [--max-char-width <u32>] [--max-history <usize>] [--max-quarantine <usize>] [--clean-tmp] [--dry-run] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub i18n-locale-pref-store <inspect|verify|diff|audit|recover> [OPTIONS]",
        "  unbound-engine-hub i18n-plural-rule-delta-patch-store <inspect|verify|diff|audit|replay|rollback|quarantine> (<store_dir> | --store <store_dir>) [OPTIONS]",
        "  unbound-engine-hub i18n-subtitle-timing-delta-patch-store <inspect|verify|diff|audit|replay|rollback|quarantine> (<store_dir> | --store <store_dir>) [OPTIONS]",
        "  unbound-engine-hub mod-hot-reload-plan-delta-patch-store <inspect|verify|diff|audit|replay|rollback|quarantine> (<store_dir> | --store <store_dir>) [OPTIONS]",
        "  unbound-engine-hub mod-sandbox-audit-store <inspect|verify|diff|audit|rollback|recover|export> (<store_dir> | --store <store_dir>) [OPTIONS]",
        "  unbound-engine-hub mod-save-policy <evaluate-slot|evaluate-dir|evaluate-audit|quarantine-generate|quarantine-verify|summary> [OPTIONS]",
        "  unbound-engine-hub narrative-checkpoint <inspect|diff|recover|rollback> (<store_dir> | --store <store_dir>) [--from <gen>] [--to <gen>] [--dry-run] [--max-checkpoints <usize>] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub narrative-dialogue-state <inspect|verify|diff|audit|prune> (<store_dir> | --store <store_dir>) [--strict] [--seq <u64>] [--from <seq>] [--to <seq>] [--fail-on-change] [--max-history <usize>] [--max-quarantine <usize>] [--clean-tmp] [--dry-run] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub narrative-media-audit [audit|resolve] --manifest <manifest.ron|json>... [--default-locale <tag>] [--locale <tag>]... [--fallback-chain <l1,l2,...>] [--line <line_key>]... [--scene <scene_id>]... [--policy allow-fallback|require-exact|require-language] [--fail-on-default-fallback] [--fail-on-conflict] [--fail-on-warning] [--strict] [--format text|json|ron] [--out <path>]",
        "  unbound-engine-hub narrative-media-bundle <inspect|diff|recover|rollback> (<store_dir> | --store <store_dir>) [--from <seq>] [--to <seq>] [--dry-run] [--max-quarantine <usize>] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub narrative-media-delta-patch-store <inspect|verify|diff|audit|prune> (<store_dir> | --store <store_dir>) [--strict] [--seq <u64>] [--from <seq>] [--to <seq>] [--fail-on-change] [--fail-on-audit-regression] [--fail-on-coverage-regression] [--require-passed] [--fail-on-failed] [--fail-on-pending] [--fail-on-warnings] [--max-blocking <usize>] [--max-warnings <usize>] [--min-voiceover-coverage-bps <u32>] [--min-subtitle-coverage-bps <u32>] [--max-history <usize>] [--max-quarantine <usize>] [--clean-tmp] [--dry-run] [--format text|json|ron] [--json] [--ron] [--out <path>]",
    ]
    .join("\n")
}

fn run_validate(args: &[String]) -> Result<String, HubError> {
    let mut asset_dir: Option<&str> = None;
    let mut mode = ValidationMode::Dev;
    let mut json_output = false;
    let mut idx = 0;

    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--mode" {
            let Some(value) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--mode` (expected `dev` or `ship-cook`)",
                )));
            };
            mode = parse_validation_mode(value)?;
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--mode=") {
            mode = parse_validation_mode(value)?;
            idx += 1;
        } else if arg == "--json" {
            json_output = true;
            idx += 1;
        } else if arg.starts_with('-') {
            return Err(HubError::InvalidArguments(format!(
                "unknown flag `{arg}` for `validate`"
            )));
        } else if asset_dir.is_none() {
            asset_dir = Some(arg);
            idx += 1;
        } else {
            return Err(HubError::InvalidArguments(format!(
                "unexpected positional argument `{arg}` for `validate`"
            )));
        }
    }

    let Some(dir) = asset_dir else {
        return Err(HubError::InvalidArguments(String::from(
            "usage: unbound-engine-hub validate <asset_dir> [--mode dev|ship-cook] [--json]",
        )));
    };

    let mode_label = match mode {
        ValidationMode::Dev => "dev",
        ValidationMode::ShipCook => "ship-cook",
    };

    let (base_failed, base_issues) = match validate_asset_directory(Path::new(dir), mode) {
        Ok(issues) => (false, issues),
        Err(AssetError::ValidationFailed { issues }) => (true, issues),
        Err(other) => return Err(HubError::Asset(other)),
    };

    let bundle_options = bundle_validation_options(mode);
    let (_, bundle_report) =
        AssetBundleValidator::validate_directory(Path::new(dir), &bundle_options)?;
    let merged_issues = merge_bundle_issues(&base_issues, &bundle_report);
    let failed = match mode {
        ValidationMode::ShipCook => base_failed || has_fatal_bundle_errors(&bundle_report),
        ValidationMode::Dev => false,
    };

    if failed {
        let report = if json_output {
            format_validate_json("failed", mode_label, dir, &merged_issues, &bundle_report)
        } else {
            format_validate_text("failed", mode_label, dir, &merged_issues, &bundle_report)
        };
        return Err(HubError::ValidationFailed {
            issues: merged_issues,
            report,
        });
    }

    if json_output {
        return Ok(format_validate_json(
            "ok",
            mode_label,
            dir,
            &merged_issues,
            &bundle_report,
        ));
    }

    Ok(format_validate_text(
        "ok",
        mode_label,
        dir,
        &merged_issues,
        &bundle_report,
    ))
}

fn run_cook(args: &[String]) -> Result<String, HubError> {
    let mut positional: Vec<&str> = Vec::new();
    let mut json_output = false;

    for arg in args {
        let arg = arg.as_str();
        if arg == "--json" {
            json_output = true;
        } else if arg.starts_with('-') {
            return Err(HubError::InvalidArguments(format!(
                "unknown flag `{arg}` for `cook`"
            )));
        } else {
            positional.push(arg);
        }
    }

    if positional.len() != 2 {
        return Err(HubError::InvalidArguments(String::from(
            "usage: unbound-engine-hub cook <asset_dir> <out.ubpk> [--json]",
        )));
    }
    let asset_dir = Path::new(positional[0]);
    let output_pak = Path::new(positional[1]);
    let bundle_options = bundle_validation_options(ValidationMode::ShipCook);
    let (_, bundle_report) = AssetBundleValidator::validate_directory(asset_dir, &bundle_options)?;
    if has_fatal_bundle_errors(&bundle_report) {
        let issues = bundle_report_error_issues(&bundle_report);
        let report = if json_output {
            format_cook_failure_json(positional[0], output_pak, &issues, &bundle_report)
        } else {
            format_cook_failure_text(positional[0], output_pak, &bundle_report)
        };
        return Err(HubError::ValidationFailed { issues, report });
    }

    let report = match cook_directory(asset_dir, output_pak, CookOptions::default()) {
        Ok(report) => report,
        Err(AssetError::ValidationFailed { mut issues }) => {
            sort_validation_issues_in_place(&mut issues);
            let rendered = if json_output {
                format_cook_failure_json(positional[0], output_pak, &issues, &bundle_report)
            } else {
                format_validation_failure(&issues)
            };
            return Err(HubError::ValidationFailed {
                issues,
                report: rendered,
            });
        }
        Err(other) => return Err(HubError::Asset(other)),
    };
    let blake3_hex = encode_hex(&report.archive_blake3);

    if json_output {
        let payload = JsonValue::object([
            ("asset_count", JsonValue::usize(report.asset_count)),
            ("blake3", JsonValue::string(blake3_hex)),
            ("bundle_validation", bundle_report_to_json(&bundle_report)),
            ("command", JsonValue::string("cook")),
            (
                "output",
                JsonValue::string(output_pak.display().to_string()),
            ),
            ("status", JsonValue::string("ok")),
            ("total_bytes", JsonValue::usize(report.total_bytes)),
        ]);
        return Ok(payload.to_pretty_string());
    }

    Ok([
        format!("cook: status=ok output={}", output_pak.display()),
        format!("assets: {}", report.asset_count),
        format!("bytes: {}", report.total_bytes),
        format!("blake3: {blake3_hex}"),
        format!(
            "bundle_graph: assets={} dependencies={} missing_references={} dependency_cycles={} orphan_assets={}",
            bundle_report.total_assets,
            bundle_report.total_dependencies,
            bundle_report.missing_references.len(),
            bundle_report.dependency_cycles.len(),
            bundle_report.orphan_assets.len()
        ),
    ]
    .join("\n"))
}

fn run_replay_inspect(args: &[String]) -> Result<String, HubError> {
    let mut replay_path: Option<&str> = None;
    let mut mod_baseline_path: Option<&str> = None;
    let mut mod_policy = ReplayModMismatchPolicy::Strict;
    let mut json_output = false;
    let mut idx = 0;

    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--json" {
            json_output = true;
            idx += 1;
        } else if arg == "--mod-baseline" {
            let Some(value) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--mod-baseline`",
                )));
            };
            mod_baseline_path = Some(value);
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--mod-baseline=") {
            mod_baseline_path = Some(value);
            idx += 1;
        } else if arg == "--mod-policy" {
            let Some(value) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--mod-policy` (expected `strict` or `warn`)",
                )));
            };
            mod_policy = parse_mod_mismatch_policy(value).map_err(HubError::InvalidArguments)?;
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--mod-policy=") {
            mod_policy = parse_mod_mismatch_policy(value).map_err(HubError::InvalidArguments)?;
            idx += 1;
        } else if arg.starts_with('-') {
            return Err(HubError::InvalidArguments(format!(
                "unknown flag `{arg}` for `replay-inspect`"
            )));
        } else if replay_path.is_none() {
            replay_path = Some(arg);
            idx += 1;
        } else {
            return Err(HubError::InvalidArguments(format!(
                "unexpected positional argument `{arg}` for `replay-inspect`"
            )));
        }
    }

    let Some(replay_path) = replay_path else {
        return Err(HubError::InvalidArguments(String::from(
            "usage: unbound-engine-hub replay-inspect <file.replay> [--mod-baseline <baseline.json|file.replay>] [--mod-policy strict|warn] [--json]",
        )));
    };

    if replay_path.trim().is_empty() || replay_path.contains('\0') {
        return Err(HubError::InvalidArguments(String::from(
            "replay path must not be empty or contain NUL bytes",
        )));
    }
    if let Some(baseline) = mod_baseline_path
        && (baseline.trim().is_empty() || baseline.contains('\0'))
    {
        return Err(HubError::InvalidArguments(String::from(
            "mod baseline path must not be empty or contain NUL bytes",
        )));
    }

    let path = Path::new(replay_path);
    let display_path = normalize_display_path(path);
    let meta = match fs::metadata(path) {
        Ok(meta) => meta,
        Err(err) => {
            if json_output {
                let message = err.to_string();
                return Err(HubError::ReplayFailed {
                    code: "IO_ERROR",
                    report: format_replay_inspect_failure_json(
                        &display_path,
                        "IO_ERROR",
                        EXIT_IO,
                        &message,
                    ),
                    is_io: true,
                });
            }
            return Err(HubError::Io {
                path: display_path,
                message: err.to_string(),
            });
        }
    };

    if meta.is_dir() {
        let message = "path is a directory, expected a `.replay` file";
        if json_output {
            return Err(HubError::ReplayFailed {
                code: "TARGET_IS_DIRECTORY",
                report: format_replay_inspect_failure_json(
                    &display_path,
                    "TARGET_IS_DIRECTORY",
                    EXIT_IO,
                    message,
                ),
                is_io: true,
            });
        }
        return Err(HubError::Io {
            path: display_path,
            message: String::from(message),
        });
    }

    if meta.len() > MAX_REPLAY_FILE_BYTES {
        let message = format!(
            "replay file size {} exceeds maximum allowed size of {MAX_REPLAY_FILE_BYTES} bytes",
            meta.len()
        );
        if json_output {
            return Err(HubError::ReplayFailed {
                code: "FILE_TOO_LARGE",
                report: format_replay_inspect_failure_json(
                    &display_path,
                    "FILE_TOO_LARGE",
                    EXIT_REPLAY_FAILED,
                    &message,
                ),
                is_io: false,
            });
        }
        return Err(HubError::ReplayLogInvalid {
            path: display_path,
            message,
        });
    }

    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(err) => {
            if json_output {
                let message = err.to_string();
                return Err(HubError::ReplayFailed {
                    code: "IO_ERROR",
                    report: format_replay_inspect_failure_json(
                        &display_path,
                        "IO_ERROR",
                        EXIT_IO,
                        &message,
                    ),
                    is_io: true,
                });
            }
            return Err(HubError::Io {
                path: display_path,
                message: err.to_string(),
            });
        }
    };

    let replay = match ReplayFile::from_bytes(&bytes) {
        Ok(replay) => replay,
        Err(err) => {
            if json_output {
                let code = if bytes.is_empty() {
                    "EMPTY_REPLAY"
                } else {
                    classify_input_error(&err)
                };
                let message = err.to_string();
                return Err(HubError::ReplayFailed {
                    code,
                    report: format_replay_inspect_failure_json(
                        &display_path,
                        code,
                        EXIT_REPLAY_FAILED,
                        &message,
                    ),
                    is_io: false,
                });
            }
            return Err(HubError::Replay(err));
        }
    };

    let mod_fingerprint_summary = match &replay.header.mod_fingerprint {
        Some(fp) => match ReplayModFingerprintSummary::from_fingerprint(fp) {
            Ok(summary) => Some(summary),
            Err(err) => {
                if json_output {
                    let code = classify_input_error(&err);
                    let message = err.to_string();
                    return Err(HubError::ReplayFailed {
                        code,
                        report: format_replay_inspect_failure_json(
                            &display_path,
                            code,
                            EXIT_REPLAY_FAILED,
                            &message,
                        ),
                        is_io: false,
                    });
                }
                return Err(HubError::Replay(err));
            }
        },
        None => None,
    };

    let mut mod_baseline_display: Option<String> = None;
    let mod_audit = if let Some(baseline_raw) = mod_baseline_path {
        let baseline_path = Path::new(baseline_raw);
        let baseline_display = normalize_display_path(baseline_path);
        mod_baseline_display = Some(baseline_display);
        let baseline_fp = match load_mod_baseline_from_path(baseline_path) {
            Ok(fp) => fp,
            Err(err) => {
                if json_output {
                    let (code, is_io) = classify_replay_hub_error(&err);
                    let exit_code = if is_io { EXIT_IO } else { EXIT_REPLAY_FAILED };
                    let message = err.to_string();
                    return Err(HubError::ReplayFailed {
                        code,
                        report: format_replay_inspect_failure_json(
                            &display_path,
                            code,
                            exit_code,
                            &message,
                        ),
                        is_io,
                    });
                }
                return Err(err);
            }
        };
        let raw_report = match replay
            .check_mod_compatibility(baseline_fp.as_ref(), ReplayModMismatchPolicy::Warn)
        {
            Ok(report) => report,
            Err(err) => {
                if json_output {
                    let code = classify_input_error(&err);
                    let message = err.to_string();
                    return Err(HubError::ReplayFailed {
                        code,
                        report: format_replay_inspect_failure_json(
                            &display_path,
                            code,
                            EXIT_REPLAY_FAILED,
                            &message,
                        ),
                        is_io: false,
                    });
                }
                return Err(HubError::Replay(err));
            }
        };
        match ReplayModAuditReport::from_mismatch_report(&raw_report) {
            Ok(audit) => Some(audit),
            Err(err) => {
                if json_output {
                    let code = classify_input_error(&err);
                    let message = err.to_string();
                    return Err(HubError::ReplayFailed {
                        code,
                        report: format_replay_inspect_failure_json(
                            &display_path,
                            code,
                            EXIT_REPLAY_FAILED,
                            &message,
                        ),
                        is_io: false,
                    });
                }
                return Err(HubError::Replay(err));
            }
        }
    } else {
        None
    };

    let mod_mismatch_failed = mod_policy == ReplayModMismatchPolicy::Strict
        && mod_audit.as_ref().is_some_and(|audit| !audit.compatible);
    let status_label = if mod_mismatch_failed {
        "mod_mismatch"
    } else {
        "ok"
    };
    let exit_code = if mod_mismatch_failed {
        EXIT_REPLAY_MOD_MISMATCH
    } else {
        EXIT_OK
    };

    let total_ticks = replay.final_tick.saturating_add(1);
    let rendered = if json_output {
        let layered_json = match &replay.final_layered_hash {
            Some(layered) => JsonValue::object([
                (
                    "animation",
                    JsonValue::string(encode_hex(&layered.animation_hash)),
                ),
                ("ecs", JsonValue::string(encode_hex(&layered.ecs_hash))),
                ("input", JsonValue::string(encode_hex(&layered.input_hash))),
                ("nav", JsonValue::string(encode_hex(&layered.nav_hash))),
                (
                    "physics",
                    JsonValue::string(encode_hex(&layered.physics_hash)),
                ),
                (
                    "rng_clock",
                    JsonValue::string(encode_hex(&layered.rng_clock_hash)),
                ),
                (
                    "world_hash",
                    JsonValue::string(encode_hex(&layered.world_hash)),
                ),
            ]),
            None => JsonValue::Null,
        };

        let mod_fp_json = match &mod_fingerprint_summary {
            Some(summary) => summary.to_json_value(),
            None => JsonValue::Null,
        };
        let mod_audit_json = match &mod_audit {
            Some(audit) => audit.to_json_value(),
            None => JsonValue::Null,
        };
        let mod_baseline_json = match &mod_baseline_display {
            Some(path_str) => JsonValue::string(path_str),
            None => JsonValue::Null,
        };

        let checkpoint_interval = replay.header.checkpoint_interval_ticks;
        let payload = JsonValue::object([
            (
                "checkpoint_interval_ticks",
                JsonValue::U64(checkpoint_interval),
            ),
            ("checkpoints", JsonValue::usize(replay.checkpoints.len())),
            ("command", JsonValue::string("replay-inspect")),
            ("delta_frames", JsonValue::usize(replay.frames.len())),
            (
                "engine_version",
                JsonValue::string(&replay.header.engine_version),
            ),
            ("exit_code", JsonValue::U64(u64::from(exit_code))),
            ("file", JsonValue::string(&display_path)),
            ("final_layered_hash", layered_json),
            ("final_tick", JsonValue::U64(replay.final_tick)),
            (
                "final_world_hash",
                JsonValue::string(format!("0x{:016x}", replay.final_world_hash)),
            ),
            (
                "format_version",
                JsonValue::U64(u64::from(replay.header.format_version)),
            ),
            (
                "initial_world_hash",
                JsonValue::string(format!("0x{:016x}", replay.header.initial_world_hash)),
            ),
            ("map_id", JsonValue::string(&replay.header.map_id)),
            ("mod_audit", mod_audit_json),
            ("mod_baseline", mod_baseline_json),
            ("mod_fingerprint", mod_fp_json),
            (
                "mod_policy",
                JsonValue::string(mod_mismatch_policy_name(mod_policy)),
            ),
            (
                "schema_version",
                JsonValue::U64(REPLAY_INSPECT_JSON_SCHEMA_VERSION),
            ),
            (
                "seed",
                JsonValue::string(format!("0x{:016x}", replay.header.seed)),
            ),
            ("status", JsonValue::string(status_label)),
            ("tick_hz", JsonValue::U64(u64::from(replay.header.tick_hz))),
            ("total_ticks", JsonValue::U64(total_ticks)),
        ]);
        payload.to_pretty_string()
    } else {
        let mut lines = vec![
            format!("replay-inspect: status={status_label} file={display_path}"),
            format!("format_version: {}", replay.header.format_version),
            format!("engine_version: {}", replay.header.engine_version),
            format!("map_id: {}", replay.header.map_id),
            format!("seed: 0x{:016x}", replay.header.seed),
            format!("tick_hz: {}", replay.header.tick_hz),
            format!("total_ticks: {total_ticks}"),
            format!("final_tick: {}", replay.final_tick),
            format!("delta_frames: {}", replay.frames.len()),
            format!("checkpoints: {}", replay.checkpoints.len()),
            format!(
                "checkpoint_interval_ticks: {}",
                replay.header.checkpoint_interval_ticks
            ),
            format!(
                "initial_world_hash: 0x{:016x}",
                replay.header.initial_world_hash
            ),
            format!("final_world_hash: 0x{:016x}", replay.final_world_hash),
        ];

        if let Some(layered) = &replay.final_layered_hash {
            let world_hex = encode_hex(&layered.world_hash);
            let ecs_hex = encode_hex(&layered.ecs_hash);
            let physics_hex = encode_hex(&layered.physics_hash);
            let nav_hex = encode_hex(&layered.nav_hash);
            let input_hex = encode_hex(&layered.input_hash);
            let rng_hex = encode_hex(&layered.rng_clock_hash);
            let anim_hex = encode_hex(&layered.animation_hash);

            lines.push(format!("final_layered_world_hash: {world_hex}"));
            lines.push(format!("final_layer_ecs: {ecs_hex}"));
            lines.push(format!("final_layer_physics: {physics_hex}"));
            lines.push(format!("final_layer_nav: {nav_hex}"));
            lines.push(format!("final_layer_input: {input_hex}"));
            lines.push(format!("final_layer_rng_clock: {rng_hex}"));
            lines.push(format!("final_layer_animation: {anim_hex}"));
        }

        if let Some(summary) = &mod_fingerprint_summary {
            lines.extend(summary.to_plain_lines("mod_fingerprint_"));
        } else {
            lines.push(String::from("mod_fingerprint: none (legacy)"));
        }

        if let Some(baseline_str) = &mod_baseline_display {
            lines.push(format!(
                "mod_baseline: {baseline_str} (policy={})",
                mod_mismatch_policy_name(mod_policy)
            ));
        }
        if let Some(audit) = &mod_audit {
            lines.extend(audit.to_plain_lines());
        }

        lines.join("\n")
    };

    if mod_mismatch_failed {
        let mismatch_count = mod_audit.as_ref().map_or(0, |audit| audit.mismatch_count);
        return Err(HubError::ReplayModMismatch {
            report: rendered,
            mismatch_count,
        });
    }

    Ok(rendered)
}

fn run_replay_diff(args: &[String]) -> Result<String, HubError> {
    let mut positional: Vec<&str> = Vec::new();
    let mut json_output = false;
    let mut strategy = DesyncSearchStrategy::Binary;
    let mut window_overlap = false;
    let mut mod_baseline_path: Option<&str> = None;
    let mut mod_policy = ReplayModMismatchPolicy::Strict;
    let mut idx = 0;

    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--json" {
            json_output = true;
            idx += 1;
        } else if arg == "--window-overlap" {
            window_overlap = true;
            idx += 1;
        } else if arg == "--strategy" {
            let Some(value) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--strategy` (expected `binary` or `linear`)",
                )));
            };
            strategy = parse_search_strategy(value).map_err(HubError::InvalidArguments)?;
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--strategy=") {
            strategy = parse_search_strategy(value).map_err(HubError::InvalidArguments)?;
            idx += 1;
        } else if arg == "--mod-baseline" {
            let Some(value) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--mod-baseline`",
                )));
            };
            mod_baseline_path = Some(value);
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--mod-baseline=") {
            mod_baseline_path = Some(value);
            idx += 1;
        } else if arg == "--mod-policy" {
            let Some(value) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--mod-policy` (expected `strict` or `warn`)",
                )));
            };
            mod_policy = parse_mod_mismatch_policy(value).map_err(HubError::InvalidArguments)?;
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--mod-policy=") {
            mod_policy = parse_mod_mismatch_policy(value).map_err(HubError::InvalidArguments)?;
            idx += 1;
        } else if arg.starts_with('-') {
            return Err(HubError::InvalidArguments(format!(
                "unknown flag `{arg}` for `replay-diff`"
            )));
        } else {
            positional.push(arg);
            idx += 1;
        }
    }

    if positional.len() != 2 {
        return Err(HubError::InvalidArguments(String::from(
            "usage: unbound-engine-hub replay-diff <expected> <actual> [--strategy binary|linear] [--window-overlap] [--mod-baseline <baseline.json|file.replay>] [--mod-policy strict|warn] [--json]",
        )));
    }

    let diff_options = ReplayDiffOptions {
        strategy,
        window_overlap,
    };

    if positional[0].trim().is_empty()
        || positional[0].contains('\0')
        || positional[1].trim().is_empty()
        || positional[1].contains('\0')
    {
        return Err(HubError::InvalidArguments(String::from(
            "replay-diff paths must not be empty or contain NUL bytes",
        )));
    }
    if let Some(baseline) = mod_baseline_path
        && (baseline.trim().is_empty() || baseline.contains('\0'))
    {
        return Err(HubError::InvalidArguments(String::from(
            "mod baseline path must not be empty or contain NUL bytes",
        )));
    }

    let expected_path = Path::new(positional[0]);
    let actual_path = Path::new(positional[1]);
    let exp_display = normalize_display_path(expected_path);
    let act_display = normalize_display_path(actual_path);

    let loaded_mod_baseline = if let Some(baseline_raw) = mod_baseline_path {
        match load_mod_baseline_from_path(Path::new(baseline_raw)) {
            Ok(fp) => Some(fp),
            Err(err) => {
                if json_output {
                    let (code, is_io) = classify_replay_hub_error(&err);
                    let exit_code = if is_io { EXIT_IO } else { EXIT_REPLAY_FAILED };
                    let message = err.to_string();
                    return Err(HubError::ReplayFailed {
                        code,
                        report: format_replay_diff_failure_json(
                            &exp_display,
                            &act_display,
                            "mod_baseline",
                            code,
                            exit_code,
                            &message,
                        ),
                        is_io,
                    });
                }
                return Err(err);
            }
        }
    } else {
        None
    };
    let mod_baseline_ref = loaded_mod_baseline.as_ref().map(Option::as_ref);

    let exp_is_dir = fs::metadata(expected_path).is_ok_and(|meta| meta.is_dir());
    let act_is_dir = fs::metadata(actual_path).is_ok_and(|meta| meta.is_dir());

    if exp_is_dir && act_is_dir {
        match diff_replay_directories_with_mod_audit(
            expected_path,
            actual_path,
            diff_options,
            mod_baseline_ref,
            mod_policy,
        ) {
            Ok(batch) => {
                let rendered = if json_output {
                    batch.to_json_string()
                } else {
                    batch.to_plain_text()
                };
                if batch.exit_code == EXIT_OK {
                    return Ok(rendered);
                } else if batch.exit_code == EXIT_REPLAY_MOD_MISMATCH {
                    return Err(HubError::ReplayModMismatch {
                        report: rendered,
                        mismatch_count: batch.diverged_count,
                    });
                } else if batch.exit_code == EXIT_REPLAY_DIVERGED {
                    return Err(HubError::ReplayDiverged {
                        report: rendered,
                        first_divergent_tick: batch.first_divergent_tick(),
                    });
                }
                return Err(HubError::ReplayFailed {
                    code: "BATCH_REPLAY_FAILED",
                    report: rendered,
                    is_io: false,
                });
            }
            Err(err) => {
                let (code, is_io) = classify_replay_hub_error(&err);
                let exit_code = if is_io { EXIT_IO } else { EXIT_REPLAY_FAILED };
                let message = err.to_string();
                let report = if json_output {
                    format_replay_diff_failure_json(
                        &exp_display,
                        &act_display,
                        "batch",
                        code,
                        exit_code,
                        &message,
                    )
                } else {
                    format!(
                        "replay-diff: status=failed code={code} exit_code={exit_code} expected={exp_display} actual={act_display} message={message}"
                    )
                };
                return Err(HubError::ReplayFailed {
                    code,
                    report,
                    is_io,
                });
            }
        }
    }

    if exp_is_dir != act_is_dir {
        let message =
            "cannot diff a directory against a regular file; pass two files or two directories";
        let report = if json_output {
            format_replay_diff_failure_json(
                &exp_display,
                &act_display,
                if exp_is_dir { "expected" } else { "actual" },
                "OPERAND_KIND_MISMATCH",
                EXIT_REPLAY_FAILED,
                message,
            )
        } else {
            format!(
                "replay-diff: status=failed code=OPERAND_KIND_MISMATCH exit_code={EXIT_REPLAY_FAILED} expected={exp_display} actual={act_display} message={message}"
            )
        };
        return Err(HubError::ReplayFailed {
            code: "OPERAND_KIND_MISMATCH",
            report,
            is_io: false,
        });
    }

    let expected = match ReplayTimeline::load_from_path(expected_path) {
        Ok(timeline) => timeline,
        Err(err) => {
            if json_output {
                let (code, is_io) = classify_replay_hub_error(&err);
                let exit_code = if is_io { EXIT_IO } else { EXIT_REPLAY_FAILED };
                let message = err.to_string();
                return Err(HubError::ReplayFailed {
                    code,
                    report: format_replay_diff_failure_json(
                        &exp_display,
                        &act_display,
                        "expected",
                        code,
                        exit_code,
                        &message,
                    ),
                    is_io,
                });
            }
            return Err(err);
        }
    };

    let actual = match ReplayTimeline::load_from_path(actual_path) {
        Ok(timeline) => timeline,
        Err(err) => {
            if json_output {
                let (code, is_io) = classify_replay_hub_error(&err);
                let exit_code = if is_io { EXIT_IO } else { EXIT_REPLAY_FAILED };
                let message = err.to_string();
                return Err(HubError::ReplayFailed {
                    code,
                    report: format_replay_diff_failure_json(
                        &exp_display,
                        &act_display,
                        "actual",
                        code,
                        exit_code,
                        &message,
                    ),
                    is_io,
                });
            }
            return Err(err);
        }
    };

    let report = diff_replay_timelines_with_mod_audit(
        &expected,
        &actual,
        &exp_display,
        &act_display,
        diff_options,
        mod_baseline_ref,
        mod_policy,
    );
    let rendered = if json_output {
        report.to_json_string()
    } else {
        report.to_plain_text()
    };

    if report.is_match() {
        Ok(rendered)
    } else if report.exit_code == EXIT_REPLAY_FAILED {
        Err(HubError::ReplayFailed {
            code: "NO_OVERLAPPING_WINDOW",
            report: rendered,
            is_io: false,
        })
    } else if report.exit_code == EXIT_REPLAY_MOD_MISMATCH {
        let mismatch_count = report
            .mod_audit
            .as_ref()
            .map_or(0, |audit| audit.mismatch_count);
        Err(HubError::ReplayModMismatch {
            report: rendered,
            mismatch_count,
        })
    } else {
        Err(HubError::ReplayDiverged {
            report: rendered,
            first_divergent_tick: report.first_divergent_tick,
        })
    }
}

fn format_replay_inspect_failure_json(
    file: &str,
    code: &'static str,
    exit_code: u8,
    message: &str,
) -> String {
    JsonValue::object([
        ("command", JsonValue::string("replay-inspect")),
        ("error_code", JsonValue::string(code)),
        ("exit_code", JsonValue::U64(u64::from(exit_code))),
        ("file", JsonValue::string(file)),
        ("message", JsonValue::string(message)),
        (
            "schema_version",
            JsonValue::U64(REPLAY_INSPECT_JSON_SCHEMA_VERSION),
        ),
        ("status", JsonValue::string("failed")),
    ])
    .to_pretty_string()
}

fn format_replay_diff_failure_json(
    expected_file: &str,
    actual_file: &str,
    operand: &'static str,
    code: &'static str,
    exit_code: u8,
    message: &str,
) -> String {
    JsonValue::object([
        ("actual_file", JsonValue::string(actual_file)),
        ("command", JsonValue::string("replay-diff")),
        ("error_code", JsonValue::string(code)),
        ("exit_code", JsonValue::U64(u64::from(exit_code))),
        ("expected_file", JsonValue::string(expected_file)),
        ("message", JsonValue::string(message)),
        ("operand", JsonValue::string(operand)),
        (
            "schema_version",
            JsonValue::U64(REPLAY_DIFF_JSON_SCHEMA_VERSION),
        ),
        ("status", JsonValue::string("failed")),
    ])
    .to_pretty_string()
}

fn run_examples(args: &[String]) -> Result<String, HubError> {
    let mut json_output = false;
    for arg in args {
        if arg == "--json" {
            json_output = true;
        } else {
            return Err(HubError::InvalidArguments(String::from(
                "usage: unbound-engine-hub examples [--json]",
            )));
        }
    }

    if json_output {
        return Ok(format_examples_json());
    }

    Ok([
        "unbound-engine headless vertical slices & acceptance commands:",
        "",
        "SLICES:",
        "  - swarm_slice: Genre A swarm / crowd survival headless slice (FlowField + ORCA + fixed-tick sim)",
        "    cargo run -p unbound-engine --example swarm_slice",
        "  - diorama_slice: Genre B 3D diorama headless slice (KCC + camera sweep + scene/prefab + replay)",
        "    cargo run -p unbound-engine --example diorama_slice",
        "",
        "ACCEPTANCE COMMANDS:",
        "  - Asset directory strict validation:",
        "    cargo run -p unbound-engine-hub -- validate <asset_dir> --mode ship-cook",
        "  - Asset directory dev diagnostic scan:",
        "    cargo run -p unbound-engine-hub -- validate <asset_dir> --mode dev",
        "  - Deterministic offline Ship Cook packaging:",
        "    cargo run -p unbound-engine-hub -- cook <asset_dir> <out.ubpk>",
        "  - Deterministic replay integrity & hash inspection:",
        "    cargo run -p unbound-engine-hub -- replay-inspect <file.replay>",
    ]
    .join("\n"))
}

fn run_doctor(args: &[String], force_project: bool) -> Result<String, HubError> {
    let command_name = if force_project { "preflight" } else { "doctor" };
    let mut root_dir: Option<&str> = None;
    let mut assets_dir: Option<PathBuf> = None;
    let mut scope: Option<DoctorScope> = force_project.then_some(DoctorScope::Project);
    let mut validation_mode = ValidationMode::ShipCook;
    let mut json_output = false;
    let mut idx = 0;

    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--json" {
            json_output = true;
            idx += 1;
        } else if arg == "--project" {
            if scope == Some(DoctorScope::Workspace) {
                return Err(HubError::InvalidArguments(format!(
                    "cannot combine `--project` and `--workspace` for `{command_name}`"
                )));
            }
            scope = Some(DoctorScope::Project);
            idx += 1;
        } else if arg == "--workspace" {
            if force_project || scope == Some(DoctorScope::Project) {
                return Err(HubError::InvalidArguments(format!(
                    "cannot combine `--workspace` with project mode for `{command_name}`"
                )));
            }
            scope = Some(DoctorScope::Workspace);
            idx += 1;
        } else if arg == "--root" {
            let Some(value) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--root`",
                )));
            };
            if root_dir.is_some() {
                return Err(HubError::InvalidArguments(format!(
                    "duplicate workspace root argument for `{command_name}`"
                )));
            }
            root_dir = Some(value);
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--root=") {
            if root_dir.is_some() {
                return Err(HubError::InvalidArguments(format!(
                    "duplicate workspace root argument for `{command_name}`"
                )));
            }
            root_dir = Some(value);
            idx += 1;
        } else if arg == "--assets" {
            let Some(value) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--assets`",
                )));
            };
            assets_dir = Some(PathBuf::from(value));
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--assets=") {
            assets_dir = Some(PathBuf::from(value));
            idx += 1;
        } else if arg == "--mode" {
            let Some(value) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--mode` (expected `dev` or `ship-cook`)",
                )));
            };
            validation_mode = parse_validation_mode(value)?;
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--mode=") {
            validation_mode = parse_validation_mode(value)?;
            idx += 1;
        } else if arg.starts_with('-') {
            return Err(HubError::InvalidArguments(format!(
                "unknown flag `{arg}` for `{command_name}`"
            )));
        } else if root_dir.is_none() {
            root_dir = Some(arg);
            idx += 1;
        } else {
            return Err(HubError::InvalidArguments(format!(
                "unexpected positional argument `{arg}` for `{command_name}`"
            )));
        }
    }

    let root = Path::new(root_dir.unwrap_or("."));
    let options = DoctorOptions {
        scope,
        assets_dir,
        validation_mode,
        command_name,
        environment: None,
    };
    let report = run_doctor_with_options(root, &options);
    let rendered = if json_output {
        report.to_json_string()
    } else {
        report.to_plain_text()
    };

    if report.healthy {
        Ok(rendered)
    } else {
        Err(HubError::DoctorFailed {
            report: rendered,
            missing_paths: report.missing_paths,
        })
    }
}

fn run_scaffold(args: &[String]) -> Result<String, HubError> {
    let mut target_dir: Option<&str> = None;
    let mut project_name: Option<String> = None;
    let mut template = ScaffoldTemplate::Minimal;
    let mut engine_path: Option<String> = None;
    let mut dry_run = false;
    let mut json_output = false;
    let mut idx = 0;

    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--json" {
            json_output = true;
            idx += 1;
        } else if arg == "--dry-run" {
            dry_run = true;
            idx += 1;
        } else if arg == "--name" {
            let Some(value) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--name`",
                )));
            };
            project_name = Some(value.to_owned());
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--name=") {
            project_name = Some(value.to_owned());
            idx += 1;
        } else if arg == "--template" {
            let Some(value) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--template` (expected `minimal`, `diorama`, or `swarm`)",
                )));
            };
            template = ScaffoldTemplate::parse(value).map_err(HubError::InvalidArguments)?;
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--template=") {
            template = ScaffoldTemplate::parse(value).map_err(HubError::InvalidArguments)?;
            idx += 1;
        } else if arg == "--engine-path" {
            let Some(value) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--engine-path`",
                )));
            };
            engine_path = Some(value.to_owned());
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--engine-path=") {
            engine_path = Some(value.to_owned());
            idx += 1;
        } else if arg.starts_with('-') {
            return Err(HubError::InvalidArguments(format!(
                "unknown flag `{arg}` for `scaffold`"
            )));
        } else if target_dir.is_none() {
            target_dir = Some(arg);
            idx += 1;
        } else {
            return Err(HubError::InvalidArguments(format!(
                "unexpected positional argument `{arg}` for `scaffold`"
            )));
        }
    }

    let Some(target) = target_dir else {
        return Err(HubError::InvalidArguments(String::from(
            "usage: unbound-engine-hub new|scaffold <target_dir> [--name <project_name>] [--template minimal|diorama|swarm] [--engine-path <path>] [--dry-run] [--json]",
        )));
    };

    let options = ScaffoldOptions {
        project_name,
        template,
        engine_path,
        dry_run,
    };

    match scaffold_project(Path::new(target), &options) {
        Ok(report) => Ok(if json_output {
            report.to_json_string()
        } else {
            report.to_plain_text()
        }),
        Err(failure) => {
            let report = if json_output {
                failure.to_json_string()
            } else {
                failure.to_plain_text()
            };
            Err(HubError::ScaffoldFailed {
                code: failure.code,
                report,
            })
        }
    }
}

fn format_examples_json() -> String {
    let slices = vec![
        JsonValue::object([
            (
                "command",
                JsonValue::string("cargo run -p unbound-engine --example diorama_slice"),
            ),
            (
                "description",
                JsonValue::string(
                    "Genre B 3D diorama headless slice (KCC + camera sweep + scene/prefab + replay)",
                ),
            ),
            ("id", JsonValue::string("diorama_slice")),
        ]),
        JsonValue::object([
            (
                "command",
                JsonValue::string("cargo run -p unbound-engine --example swarm_slice"),
            ),
            (
                "description",
                JsonValue::string(
                    "Genre A swarm / crowd survival headless slice (FlowField + ORCA + fixed-tick sim)",
                ),
            ),
            ("id", JsonValue::string("swarm_slice")),
        ]),
    ];

    let acceptance_commands = vec![
        JsonValue::object([
            (
                "command",
                JsonValue::string("cargo run -p unbound-engine-hub -- cook <asset_dir> <out.ubpk>"),
            ),
            ("id", JsonValue::string("cook")),
            (
                "label",
                JsonValue::string("Deterministic offline Ship Cook packaging"),
            ),
        ]),
        JsonValue::object([
            (
                "command",
                JsonValue::string("cargo run -p unbound-engine-hub -- doctor [<workspace_root>]"),
            ),
            ("id", JsonValue::string("doctor")),
            (
                "label",
                JsonValue::string("Static workspace health diagnostics"),
            ),
        ]),
        JsonValue::object([
            (
                "command",
                JsonValue::string(
                    "cargo run -p unbound-engine-hub -- replay-inspect <file.replay>",
                ),
            ),
            ("id", JsonValue::string("replay_inspect")),
            (
                "label",
                JsonValue::string("Deterministic replay integrity & hash inspection"),
            ),
        ]),
        JsonValue::object([
            (
                "command",
                JsonValue::string(
                    "cargo run -p unbound-engine-hub -- validate <asset_dir> --mode dev",
                ),
            ),
            ("id", JsonValue::string("validate_dev")),
            (
                "label",
                JsonValue::string("Asset directory dev diagnostic scan"),
            ),
        ]),
        JsonValue::object([
            (
                "command",
                JsonValue::string(
                    "cargo run -p unbound-engine-hub -- validate <asset_dir> --mode ship-cook",
                ),
            ),
            ("id", JsonValue::string("validate_ship_cook")),
            (
                "label",
                JsonValue::string("Asset directory strict validation"),
            ),
        ]),
    ];

    JsonValue::object([
        ("acceptance_commands", JsonValue::Array(acceptance_commands)),
        ("command", JsonValue::string("examples")),
        ("slices", JsonValue::Array(slices)),
        ("status", JsonValue::string("ok")),
    ])
    .to_pretty_string()
}

fn sort_validation_issues_in_place(issues: &mut [ValidationIssue]) {
    issues.sort_by(|a, b| {
        let sev_a = severity_rank(a.severity);
        let sev_b = severity_rank(b.severity);
        (a.path.as_str(), sev_a, a.uid, a.message.as_str()).cmp(&(
            b.path.as_str(),
            sev_b,
            b.uid,
            b.message.as_str(),
        ))
    });
}

fn contains_ascii_ignore_case(haystack: &str, needle: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() {
        return true;
    }
    if n.len() > h.len() {
        return false;
    }
    h.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n))
}

const fn severity_rank(severity: ValidationSeverity) -> u8 {
    match severity {
        ValidationSeverity::Error => 0,
        ValidationSeverity::Warning => 1,
    }
}

fn bundle_validation_options(mode: ValidationMode) -> AssetValidationOptions {
    AssetValidationOptions {
        mode,
        explicit_entry_points: BTreeSet::new(),
        treat_scenes_as_entry_points: true,
        orphan_severity: ValidationSeverity::Warning,
    }
}

fn has_fatal_bundle_errors(report: &AssetValidationReport) -> bool {
    report.has_errors()
        || !report.missing_references.is_empty()
        || !report.dependency_cycles.is_empty()
}

fn bundle_report_error_issues(report: &AssetValidationReport) -> Vec<ValidationIssue> {
    let mut issues = Vec::new();
    for diag in &report.diagnostics {
        if diag.severity != DiagnosticSeverity::Error {
            continue;
        }
        issues.push(ValidationIssue {
            severity: ValidationSeverity::Error,
            uid: diag.asset_uid,
            path: diag
                .asset_path
                .clone()
                .unwrap_or_else(|| String::from("<manifest>")),
            message: format!("[{}] {}", diag.code, diag.message),
        });
    }
    sort_validation_issues_in_place(&mut issues);
    issues
}

fn merge_bundle_issues(
    base_issues: &[ValidationIssue],
    bundle_report: &AssetValidationReport,
) -> Vec<ValidationIssue> {
    let mut merged = Vec::with_capacity(
        base_issues.len()
            + bundle_report.missing_references.len()
            + bundle_report.dependency_cycles.len(),
    );
    merged.extend_from_slice(base_issues);
    for missing in &bundle_report.missing_references {
        let target_desc = missing.target.describe();
        let already_present = merged.iter().any(|issue| {
            issue.path == missing.source_path
                && (issue.message.contains(&target_desc)
                    || contains_ascii_ignore_case(&issue.message, "not found")
                    || contains_ascii_ignore_case(&issue.message, "missing"))
        });
        if !already_present {
            merged.push(ValidationIssue {
                severity: ValidationSeverity::Error,
                uid: Some(missing.source_uid),
                path: missing.source_path.clone(),
                message: format!(
                    "asset `{}` references missing dependency `{target_desc}`",
                    missing.source_path
                ),
            });
        }
    }

    for cycle in &bundle_report.dependency_cycles {
        let chain = cycle.paths.join(" -> ");
        let first_path = cycle
            .paths
            .first()
            .cloned()
            .unwrap_or_else(|| String::from("<dependency-graph>"));
        let already_present = merged.iter().any(|issue| {
            contains_ascii_ignore_case(&issue.message, "cycle")
                && (issue.path == first_path || cycle.paths.contains(&issue.path))
        });
        if !already_present {
            merged.push(ValidationIssue {
                severity: ValidationSeverity::Error,
                uid: cycle.uids.first().copied(),
                path: first_path,
                message: format!("circular asset dependency detected: {chain}"),
            });
        }
    }

    sort_validation_issues_in_place(&mut merged);
    merged
}

fn asset_diagnostic_to_json(diag: &AssetDiagnostic) -> JsonValue {
    JsonValue::object([
        (
            "asset_path",
            match &diag.asset_path {
                Some(path) => JsonValue::string(path),
                None => JsonValue::Null,
            },
        ),
        (
            "asset_uid",
            match diag.asset_uid {
                Some(uid) => JsonValue::string(uid.to_hex()),
                None => JsonValue::Null,
            },
        ),
        ("category", JsonValue::string(diag.category.as_str())),
        ("code", JsonValue::string(&diag.code)),
        (
            "field",
            match &diag.field {
                Some(field) => JsonValue::string(field),
                None => JsonValue::Null,
            },
        ),
        ("hint", JsonValue::string(&diag.hint)),
        ("message", JsonValue::string(&diag.message)),
        (
            "related_assets",
            JsonValue::Array(diag.related_assets.iter().map(JsonValue::string).collect()),
        ),
        ("severity", JsonValue::string(diag.severity.as_str())),
    ])
}

fn bundle_report_to_json(report: &AssetValidationReport) -> JsonValue {
    let mode_label = match report.mode {
        ValidationMode::Dev => "dev",
        ValidationMode::ShipCook => "ship-cook",
    };
    let entry_points = report
        .entry_points
        .iter()
        .copied()
        .map(|uid| JsonValue::string(uid.to_hex()))
        .collect();
    let missing_references = report
        .missing_references
        .iter()
        .map(|item| {
            JsonValue::object([
                ("source_path", JsonValue::string(&item.source_path)),
                ("source_uid", JsonValue::string(item.source_uid.to_hex())),
                ("target", JsonValue::string(item.target.describe())),
            ])
        })
        .collect();
    let dependency_cycles = report
        .dependency_cycles
        .iter()
        .map(|cycle| {
            JsonValue::object([
                (
                    "paths",
                    JsonValue::Array(cycle.paths.iter().map(JsonValue::string).collect()),
                ),
                (
                    "uids",
                    JsonValue::Array(
                        cycle
                            .uids
                            .iter()
                            .copied()
                            .map(|uid| JsonValue::string(uid.to_hex()))
                            .collect(),
                    ),
                ),
            ])
        })
        .collect();
    let orphan_assets = report
        .orphan_assets
        .iter()
        .map(|orphan| {
            JsonValue::object([
                ("kind", JsonValue::string(format!("{:?}", orphan.kind))),
                ("path", JsonValue::string(&orphan.path)),
                ("uid", JsonValue::string(orphan.uid.to_hex())),
            ])
        })
        .collect();
    let diagnostics = report
        .diagnostics
        .iter()
        .map(asset_diagnostic_to_json)
        .collect();

    JsonValue::object([
        ("dependency_cycles", JsonValue::Array(dependency_cycles)),
        ("diagnostics", JsonValue::Array(diagnostics)),
        ("entry_points", JsonValue::Array(entry_points)),
        ("error_count", JsonValue::usize(report.error_count())),
        ("missing_references", JsonValue::Array(missing_references)),
        ("mode", JsonValue::string(mode_label)),
        ("orphan_assets", JsonValue::Array(orphan_assets)),
        ("total_assets", JsonValue::usize(report.total_assets)),
        (
            "total_dependencies",
            JsonValue::usize(report.total_dependencies),
        ),
        ("warning_count", JsonValue::usize(report.warning_count())),
    ])
}

fn append_bundle_validation_text(out: &mut String, report: &AssetValidationReport) {
    let _ = write!(
        out,
        "\nbundle_validation: assets={} dependencies={} missing_references={} dependency_cycles={} orphan_assets={} errors={} warnings={}",
        report.total_assets,
        report.total_dependencies,
        report.missing_references.len(),
        report.dependency_cycles.len(),
        report.orphan_assets.len(),
        report.error_count(),
        report.warning_count()
    );
    for missing in &report.missing_references {
        let _ = write!(
            out,
            "\n  - [error] code=E_MISSING_REF source={} uid={} target={}",
            missing.source_path,
            missing.source_uid.to_hex(),
            missing.target.describe()
        );
    }
    for cycle in &report.dependency_cycles {
        let _ = write!(
            out,
            "\n  - [error] code=E_DEP_CYCLE chain={}",
            cycle.paths.join(" -> ")
        );
    }
    for orphan in &report.orphan_assets {
        let _ = write!(
            out,
            "\n  - [warning] code=W_ORPHAN_ASSET path={} uid={} kind={:?}",
            orphan.path,
            orphan.uid.to_hex(),
            orphan.kind
        );
    }
}

fn format_validate_text(
    status: &str,
    mode_label: &str,
    dir: &str,
    issues: &[ValidationIssue],
    bundle_report: &AssetValidationReport,
) -> String {
    let error_count = issues
        .iter()
        .filter(|issue| issue.severity == ValidationSeverity::Error)
        .count();
    let warning_count = issues
        .iter()
        .filter(|issue| issue.severity == ValidationSeverity::Warning)
        .count();

    let extra_lines = issues.len()
        + bundle_report.missing_references.len()
        + bundle_report.dependency_cycles.len()
        + bundle_report.orphan_assets.len();
    let mut out = String::with_capacity(192 + extra_lines * 112);
    let _ = write!(
        out,
        "validate: status={status} mode={mode_label} dir={dir} issues={} warnings={warning_count} errors={error_count}",
        issues.len()
    );
    for issue in issues {
        out.push('\n');
        write_issue_line(&mut out, issue);
    }
    append_bundle_validation_text(&mut out, bundle_report);
    out
}

fn format_cook_failure_text(
    dir: &str,
    output_pak: &Path,
    bundle_report: &AssetValidationReport,
) -> String {
    let extra_lines = bundle_report.missing_references.len()
        + bundle_report.dependency_cycles.len()
        + bundle_report.orphan_assets.len();
    let mut out = String::with_capacity(192 + extra_lines * 112);
    let _ = write!(
        out,
        "cook: status=failed dir={dir} output={} errors={}",
        output_pak.display(),
        bundle_report.error_count()
    );
    append_bundle_validation_text(&mut out, bundle_report);
    out
}

fn format_cook_failure_json(
    dir: &str,
    output_pak: &Path,
    issues: &[ValidationIssue],
    bundle_report: &AssetValidationReport,
) -> String {
    let error_count = issues
        .iter()
        .filter(|issue| issue.severity == ValidationSeverity::Error)
        .count();
    let issues_json = issues
        .iter()
        .map(|issue| {
            let severity = match issue.severity {
                ValidationSeverity::Warning => "warning",
                ValidationSeverity::Error => "error",
            };
            let uid = match issue.uid {
                Some(id) => JsonValue::string(id.to_hex()),
                None => JsonValue::Null,
            };
            JsonValue::object([
                ("message", JsonValue::string(&issue.message)),
                ("path", JsonValue::string(&issue.path)),
                ("severity", JsonValue::string(severity)),
                ("uid", uid),
            ])
        })
        .collect();

    JsonValue::object([
        ("bundle_validation", bundle_report_to_json(bundle_report)),
        ("command", JsonValue::string("cook")),
        ("dir", JsonValue::string(dir)),
        ("error_count", JsonValue::usize(error_count)),
        ("issues", JsonValue::Array(issues_json)),
        (
            "output",
            JsonValue::string(output_pak.display().to_string()),
        ),
        ("status", JsonValue::string("failed")),
    ])
    .to_pretty_string()
}

fn format_validate_json(
    status: &str,
    mode_label: &str,
    dir: &str,
    issues: &[ValidationIssue],
    bundle_report: &AssetValidationReport,
) -> String {
    let error_count = issues
        .iter()
        .filter(|issue| issue.severity == ValidationSeverity::Error)
        .count();
    let warning_count = issues
        .iter()
        .filter(|issue| issue.severity == ValidationSeverity::Warning)
        .count();

    let issues_json = issues
        .iter()
        .map(|issue| {
            let severity = match issue.severity {
                ValidationSeverity::Warning => "warning",
                ValidationSeverity::Error => "error",
            };
            let uid = match issue.uid {
                Some(id) => JsonValue::string(id.to_hex()),
                None => JsonValue::Null,
            };
            JsonValue::object([
                ("message", JsonValue::string(&issue.message)),
                ("path", JsonValue::string(&issue.path)),
                ("severity", JsonValue::string(severity)),
                ("uid", uid),
            ])
        })
        .collect();

    JsonValue::object([
        ("bundle_validation", bundle_report_to_json(bundle_report)),
        ("command", JsonValue::string("validate")),
        ("dir", JsonValue::string(dir)),
        ("error_count", JsonValue::usize(error_count)),
        ("issue_count", JsonValue::usize(issues.len())),
        ("issues", JsonValue::Array(issues_json)),
        ("mode", JsonValue::string(mode_label)),
        ("status", JsonValue::string(status)),
        ("warning_count", JsonValue::usize(warning_count)),
    ])
    .to_pretty_string()
}

fn parse_validation_mode(raw: &str) -> Result<ValidationMode, HubError> {
    match raw {
        "dev" => Ok(ValidationMode::Dev),
        "ship-cook" | "ship_cook" => Ok(ValidationMode::ShipCook),
        other => Err(HubError::InvalidArguments(format!(
            "invalid validation mode `{other}` (expected `dev` or `ship-cook`)"
        ))),
    }
}

fn format_validation_failure(issues: &[ValidationIssue]) -> String {
    let mut out = String::with_capacity(64 + issues.len() * 112);
    let _ = write!(
        out,
        "validate: status=failed mode=ship-cook issues={}",
        issues.len()
    );
    for issue in issues {
        out.push('\n');
        write_issue_line(&mut out, issue);
    }
    out
}

fn write_issue_line(out: &mut String, issue: &ValidationIssue) {
    let severity = match issue.severity {
        ValidationSeverity::Warning => "warning",
        ValidationSeverity::Error => "error",
    };
    let _ = write!(out, "  - [{severity}] uid=");
    match issue.uid {
        Some(id) => {
            let _ = write!(out, "{:032x}", id.as_u128());
        }
        None => out.push_str("none"),
    }
    let _ = write!(out, " path={} reason={}", issue.path, issue.message);
}

pub(crate) fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::{
        EXIT_ANIM_CHECK_FAILED, EXIT_ASSET_AUDIT_IO_ERROR, EXIT_ASSET_AUDIT_MALFORMED,
        EXIT_ASSET_AUDIT_VIOLATION, EXIT_ASSET_GC_AUDIT_INVALID_INPUT, EXIT_ASSET_GC_AUDIT_PASSED,
        EXIT_ASSET_GC_AUDIT_VIOLATION, EXIT_ASSET_GRAPH_AUDIT_IO_ERROR,
        EXIT_ASSET_GRAPH_AUDIT_MALFORMED, EXIT_ASSET_GRAPH_AUDIT_VIOLATION, EXIT_BUNDLE_CHANGED,
        EXIT_BUNDLE_FAILED, EXIT_CAS_CORRUPTED, EXIT_CAS_GC_FAILED, EXIT_CRASH_INSPECT_FAILED,
        EXIT_CRASH_INSPECT_MISMATCH, EXIT_CTL_FAILED, EXIT_CTL_RPC_ERROR, EXIT_DOCTOR_FAILED,
        EXIT_I18N_AUDIT_FAILED, EXIT_I18N_DELTA_BASE_DRIFT, EXIT_I18N_DELTA_CONFLICT,
        EXIT_I18N_DELTA_FAILED, EXIT_I18N_DELTA_RECOVERY_FAILED, EXIT_I18N_DELTA_ROLLED_BACK,
        EXIT_I18N_FAILED, EXIT_I18N_FONT_AUDIT_CRITICAL, EXIT_I18N_FONT_AUDIT_FAILED,
        EXIT_I18N_FONT_AUDIT_WARNING, EXIT_I18N_FONT_FALLBACK_DELTA_PATCH_STORE_AUDIT_VIOLATION,
        EXIT_I18N_FONT_FALLBACK_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
        EXIT_I18N_FONT_FALLBACK_DELTA_PATCH_STORE_VERIFY_FAILED,
        EXIT_I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_AUDIT_VIOLATION,
        EXIT_I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
        EXIT_I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_VERIFY_FAILED,
        EXIT_I18N_LOCALE_PREF_STORE_AUDIT_VIOLATION,
        EXIT_I18N_LOCALE_PREF_STORE_IO_OR_FORMAT_ERROR, EXIT_I18N_LOCALE_PREF_STORE_VERIFY_FAILED,
        EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_AUDIT_VIOLATION,
        EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
        EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_VERIFY_FAILED,
        EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_AUDIT_VIOLATION,
        EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
        EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_VERIFY_FAILED,
        EXIT_I18N_VARIANT_AUDIT_CONFLICT, EXIT_I18N_VARIANT_AUDIT_COVERAGE,
        EXIT_I18N_VARIANT_AUDIT_FAILED, EXIT_I18N_VARIANT_DELTA_PATCH_STORE_AUDIT_VIOLATION,
        EXIT_I18N_VARIANT_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
        EXIT_I18N_VARIANT_DELTA_PATCH_STORE_VERIFY_FAILED, EXIT_I18N_VARIANT_STORE_CORRUPTED,
        EXIT_I18N_VARIANT_STORE_FAILED, EXIT_I18N_VARIANT_STORE_NOT_FOUND, EXIT_INVALID_ARGS,
        EXIT_IO, EXIT_MOD_COMPAT_CONFLICT, EXIT_MOD_COMPAT_IO_ERROR, EXIT_MOD_COMPAT_MALFORMED,
        EXIT_MOD_DELTA_BUNDLE_CHANGES, EXIT_MOD_DELTA_BUNDLE_FAILED,
        EXIT_MOD_DELTA_BUNDLE_REJECTED, EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_AUDIT_VIOLATION,
        EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
        EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_VERIFY_FAILED, EXIT_MOD_I18N_CONFLICT,
        EXIT_MOD_I18N_FAILED, EXIT_MOD_I18N_MISSING,
        EXIT_MOD_I18N_OVERLAY_DELTA_PATCH_STORE_AUDIT_VIOLATION,
        EXIT_MOD_I18N_OVERLAY_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
        EXIT_MOD_I18N_OVERLAY_DELTA_PATCH_STORE_VERIFY_FAILED, EXIT_MOD_I18N_PLACEHOLDER_MISMATCH,
        EXIT_MOD_INVALID, EXIT_MOD_LOAD_ORDER_DELTA_PATCH_STORE_CORRUPTED,
        EXIT_MOD_LOAD_ORDER_DELTA_PATCH_STORE_FAILED,
        EXIT_MOD_LOAD_ORDER_DELTA_PATCH_STORE_NOT_FOUND, EXIT_MOD_LOCKFILE_FAILED,
        EXIT_MOD_LOCKFILE_PROFILE_DRIFT, EXIT_MOD_LOCKFILE_VIOLATION,
        EXIT_MOD_MANIFEST_LOCKFILE_DELTA_PATCH_STORE_AUDIT_VIOLATION,
        EXIT_MOD_MANIFEST_LOCKFILE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
        EXIT_MOD_MANIFEST_LOCKFILE_DELTA_PATCH_STORE_VERIFY_FAILED, EXIT_MOD_MIGRATION_BREAKING,
        EXIT_MOD_MIGRATION_FAILED, EXIT_MOD_MIGRATION_MISSING, EXIT_MOD_OVERLAY_CONFLICT,
        EXIT_MOD_OVERLAY_FAILED, EXIT_MOD_OVERLAY_OWNER_FLIP,
        EXIT_MOD_PROFILE_DELTA_PATCH_STORE_AUDIT_VIOLATION,
        EXIT_MOD_PROFILE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
        EXIT_MOD_PROFILE_DELTA_PATCH_STORE_VERIFY_FAILED, EXIT_MOD_PROFILE_STORE_AUDIT_VIOLATION,
        EXIT_MOD_PROFILE_STORE_IO_OR_FORMAT_ERROR, EXIT_MOD_PROFILE_STORE_VERIFY_FAILED,
        EXIT_MOD_QUARANTINE_CONFLICT, EXIT_MOD_QUARANTINE_CORRUPTED,
        EXIT_MOD_QUARANTINE_CRASH_SIMULATED, EXIT_MOD_QUARANTINE_DELTA_PATCH_STORE_AUDIT_VIOLATION,
        EXIT_MOD_QUARANTINE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
        EXIT_MOD_QUARANTINE_DELTA_PATCH_STORE_VERIFY_FAILED, EXIT_MOD_QUARANTINE_FAILED,
        EXIT_MOD_QUARANTINE_NOT_FOUND, EXIT_MOD_QUARANTINE_RECOVERY_FAILED,
        EXIT_MOD_QUARANTINE_ROLLED_BACK, EXIT_MOD_RESOLVE_ERROR, EXIT_MOD_RESOLVE_FAILED,
        EXIT_MOD_RESOLVE_WARNING, EXIT_MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_AUDIT_VIOLATION,
        EXIT_MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
        EXIT_MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_VERIFY_FAILED,
        EXIT_MOD_SANDBOX_AUDIT_BLOCKED, EXIT_MOD_SANDBOX_AUDIT_FAILED,
        EXIT_MOD_SANDBOX_AUDIT_STORE_AUDIT_VIOLATION,
        EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
        EXIT_MOD_SANDBOX_AUDIT_STORE_VERIFY_FAILED, EXIT_MOD_SANDBOX_AUDIT_WARN,
        EXIT_MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_AUDIT_VIOLATION,
        EXIT_MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
        EXIT_MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_VERIFY_FAILED, EXIT_MOD_SAVE_POLICY_BLOCKED,
        EXIT_MOD_SAVE_POLICY_DEGRADED_OR_INVALID, EXIT_MOD_SAVE_POLICY_IO_OR_FORMAT_ERROR,
        EXIT_MOD_TAMPERED, EXIT_NARRATIVE_CHECKPOINT_CORRUPTED, EXIT_NARRATIVE_CHECKPOINT_FAILED,
        EXIT_NARRATIVE_CHECKPOINT_NOT_FOUND,
        EXIT_NARRATIVE_DIALOGUE_DELTA_PATCH_STORE_AUDIT_VIOLATION,
        EXIT_NARRATIVE_DIALOGUE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
        EXIT_NARRATIVE_DIALOGUE_DELTA_PATCH_STORE_VERIFY_FAILED, EXIT_NARRATIVE_MEDIA_AUDIT_FAILED,
        EXIT_NARRATIVE_MEDIA_AUDIT_REJECTED, EXIT_NARRATIVE_MEDIA_BUNDLE_CORRUPTED,
        EXIT_NARRATIVE_MEDIA_BUNDLE_FAILED, EXIT_NARRATIVE_MEDIA_BUNDLE_NOT_FOUND,
        EXIT_NARRATIVE_MEDIA_DELTA_PATCH_STORE_CORRUPTED,
        EXIT_NARRATIVE_MEDIA_DELTA_PATCH_STORE_FAILED,
        EXIT_NARRATIVE_MEDIA_DELTA_PATCH_STORE_NOT_FOUND, EXIT_NARRATIVE_MEDIA_RESOLVE_MISSING,
        EXIT_NARRATIVE_QUEST_DELTA_PATCH_STORE_AUDIT_VIOLATION,
        EXIT_NARRATIVE_QUEST_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
        EXIT_NARRATIVE_QUEST_DELTA_PATCH_STORE_VERIFY_FAILED, EXIT_NAV_BAKE_FAILED,
        EXIT_NAV_VERIFY_FAILED, EXIT_OK, EXIT_PACKAGE_FAILED, EXIT_PACKAGE_TAMPERED,
        EXIT_PERF_GATE_INVALID_INPUT, EXIT_PERF_GATE_REGRESSION, EXIT_PERF_GATE_SCHEMA_MISMATCH,
        EXIT_QA_FARM_BISECT_FAILED, EXIT_QA_FARM_CONFIG_INVALID, EXIT_QA_FARM_MATRIX_FAILED,
        EXIT_RELOAD_PLAN_FAILED, EXIT_REPLAY_DIVERGED, EXIT_REPLAY_FAILED,
        EXIT_REPLAY_PROFILE_ANOMALY, EXIT_REPLAY_PROFILE_IO_ERROR, EXIT_REPLAY_PROFILE_MALFORMED,
        EXIT_REPLAY_VERIFY_INCONSISTENT, EXIT_REPLAY_VERIFY_IO_ERROR, EXIT_REPLAY_VERIFY_MALFORMED,
        EXIT_SCAFFOLD_FAILED, EXIT_SNAPSHOT_DIFF_DETECTED, EXIT_SNAPSHOT_DIFF_IO_ERROR,
        EXIT_SNAPSHOT_DIFF_MALFORMED, EXIT_STRESS_DETERMINISM_FAILED, EXIT_STRESS_EXECUTION_FAILED,
        EXIT_STRESS_THRESHOLD_FAILED, EXIT_VALIDATION_FAILED, HubCli, HubError, run_hub_args,
    };

    #[test]
    fn hub_skeleton_compiles_headless() {
        let _hub = HubCli;
        let clock = unbound_engine_core::FixedTimestepClock::default();
        assert!(clock.fixed_dt() > 0.0);
    }

    #[test]
    fn examples_and_help_return_index() {
        let examples = run_hub_args(["examples"]).expect("examples command should succeed");
        assert!(examples.contains("swarm_slice"));
        assert!(examples.contains("diorama_slice"));

        let help = run_hub_args(["--help"]).expect("help flag should succeed");
        assert!(help.contains("validate"));
        assert!(help.contains("cook"));
        assert!(help.contains("bundle-verify"));
        assert!(help.contains("bundle-diff"));
        assert!(help.contains("replay-inspect"));
        assert!(help.contains("replay-diff"));
        assert!(help.contains("doctor"));
        assert!(help.contains("preflight"));
        assert!(help.contains("scaffold"));
        assert!(help.contains("--engine-path"));
        assert!(help.contains("package"));
        assert!(help.contains("package-verify"));
        assert!(help.contains("crash-inspect"));
        assert!(help.contains("--window-overlap"));
        assert!(help.contains("nav-bake"));
        assert!(help.contains("nav-verify"));
        assert!(help.contains("ctl"));
    }

    #[test]
    fn rejects_unknown_subcommand_and_invalid_mode() {
        let err = run_hub_args(["nonexistent"]).expect_err("unknown subcommand must fail");
        assert!(matches!(err, HubError::InvalidArguments(_)));
        assert_eq!(err.exit_code(), EXIT_INVALID_ARGS);

        assert!(matches!(
            run_hub_args(["validate", "assets", "--mode", "invalid"]),
            Err(HubError::InvalidArguments(_))
        ));
        assert!(matches!(
            run_hub_args(["doctor", "--unknown-flag"]),
            Err(HubError::InvalidArguments(_))
        ));
        assert!(matches!(
            run_hub_args(["doctor", "--project", "--workspace"]),
            Err(HubError::InvalidArguments(_))
        ));
        assert!(matches!(
            run_hub_args(["scaffold", "demo", "--template", "unknown"]),
            Err(HubError::InvalidArguments(_))
        ));
        assert!(matches!(
            run_hub_args(["new", "demo", "--engine-path"]),
            Err(HubError::InvalidArguments(_))
        ));
        assert!(matches!(
            run_hub_args(["replay-diff", "only_one.replay"]),
            Err(HubError::InvalidArguments(_))
        ));
        assert!(matches!(
            run_hub_args(["replay-diff", "--unknown"]),
            Err(HubError::InvalidArguments(_))
        ));
        assert!(matches!(
            run_hub_args(["bundle-verify"]),
            Err(HubError::InvalidArguments(_))
        ));
        assert!(matches!(
            run_hub_args(["bundle-verify", "--unknown"]),
            Err(HubError::InvalidArguments(_))
        ));
        assert!(matches!(
            run_hub_args(["bundle-diff", "only_one.ubpk"]),
            Err(HubError::InvalidArguments(_))
        ));
        assert!(matches!(
            run_hub_args(["bundle-diff", "a.ubpk", "b.ubpk", "--unknown"]),
            Err(HubError::InvalidArguments(_))
        ));
        assert!(matches!(
            run_hub_args(["ctl"]),
            Err(HubError::InvalidArguments(_))
        ));
        assert!(matches!(
            run_hub_args(["ctl", "--addr", "192.0.2.1:9000", "--method", "ping"]),
            Err(HubError::InvalidArguments(_))
        ));
    }

    #[test]
    fn error_exit_codes_are_distinct_and_nonzero() {
        let doctor_err = HubError::DoctorFailed {
            report: String::new(),
            missing_paths: Vec::new(),
        };
        let scaffold_err = HubError::ScaffoldFailed {
            code: "TARGET_NOT_EMPTY",
            report: String::new(),
        };
        let diverged_err = HubError::ReplayDiverged {
            report: String::new(),
            first_divergent_tick: Some(60),
        };
        assert_eq!(doctor_err.exit_code(), EXIT_DOCTOR_FAILED);
        assert_eq!(scaffold_err.exit_code(), EXIT_SCAFFOLD_FAILED);
        assert_eq!(diverged_err.exit_code(), EXIT_REPLAY_DIVERGED);
        assert_ne!(doctor_err.exit_code(), scaffold_err.exit_code());
        assert_ne!(doctor_err.exit_code(), diverged_err.exit_code());
        assert_ne!(scaffold_err.exit_code(), diverged_err.exit_code());

        let bundle_io_err = HubError::BundleFailed {
            code: "IO_ERROR",
            report: String::new(),
            is_io: true,
        };
        let bundle_failed_err = HubError::BundleFailed {
            code: "INVALID_MAGIC",
            report: String::new(),
            is_io: false,
        };
        let bundle_changed_err = HubError::BundleChanged {
            report: String::new(),
            changed_count: 2,
        };
        assert_eq!(bundle_io_err.exit_code(), EXIT_IO);
        assert_eq!(bundle_failed_err.exit_code(), EXIT_BUNDLE_FAILED);
        assert_eq!(bundle_changed_err.exit_code(), EXIT_BUNDLE_CHANGED);
        assert_ne!(
            bundle_failed_err.exit_code(),
            bundle_changed_err.exit_code()
        );
        assert_ne!(bundle_failed_err.exit_code(), diverged_err.exit_code());

        let package_failed_err = HubError::PackageFailed {
            code: "FORBIDDEN_ARTIFACT_PRESENT",
            report: String::new(),
        };
        let package_tampered_err = HubError::PackageTampered {
            code: "FILE_HASH_MISMATCH",
            report: String::new(),
        };
        assert_eq!(package_failed_err.exit_code(), EXIT_PACKAGE_FAILED);
        assert_eq!(package_tampered_err.exit_code(), EXIT_PACKAGE_TAMPERED);
        assert_eq!(EXIT_PACKAGE_FAILED, 17);
        assert_eq!(EXIT_PACKAGE_TAMPERED, 14);
        assert_ne!(EXIT_PACKAGE_FAILED, EXIT_STRESS_EXECUTION_FAILED);
        assert_ne!(
            package_failed_err.exit_code(),
            package_tampered_err.exit_code()
        );

        let crash_failed_err = HubError::CrashInspectFailed {
            code: "DIAGNOSTIC_INVALID",
            report: String::new(),
            is_io: false,
        };
        let crash_mismatch_err = HubError::CrashInspectMismatch {
            code: "TAIL_REPLAY_HASH_MISMATCH",
            report: String::new(),
        };
        assert_eq!(crash_failed_err.exit_code(), EXIT_CRASH_INSPECT_FAILED);
        assert_eq!(crash_mismatch_err.exit_code(), EXIT_CRASH_INSPECT_MISMATCH);

        let ctl_failed_err = HubError::CtlFailed {
            code: "CONNECT_FAILED",
            report: String::new(),
        };
        let ctl_rpc_err = HubError::CtlRpcError {
            code: "RPC_ERROR",
            report: String::new(),
        };
        assert_eq!(ctl_failed_err.exit_code(), EXIT_CTL_FAILED);
        assert_eq!(ctl_rpc_err.exit_code(), EXIT_CTL_RPC_ERROR);

        let qa_farm_matrix_err = HubError::QaFarmMatrixFailed {
            code: "QA_FARM_MATRIX_FAILED",
            report: String::new(),
        };
        let qa_farm_bisect_err = HubError::QaFarmBisectFailed {
            code: "QA_FARM_BISECT_FAILED",
            report: String::new(),
        };
        let qa_farm_config_err = HubError::QaFarmConfigInvalid {
            code: "MANIFEST_INVALID",
            report: String::new(),
        };
        assert_eq!(qa_farm_matrix_err.exit_code(), EXIT_QA_FARM_MATRIX_FAILED);
        assert_eq!(qa_farm_bisect_err.exit_code(), EXIT_QA_FARM_BISECT_FAILED);
        assert_eq!(qa_farm_config_err.exit_code(), EXIT_QA_FARM_CONFIG_INVALID);

        let cas_corrupted_err = HubError::CasCorrupted {
            code: "CAS_CORRUPTED",
            report: String::new(),
        };
        let cas_gc_err = HubError::CasGcFailed {
            code: "INVALID_RECIPE_HASH",
            report: String::new(),
            is_io: false,
        };
        let reload_plan_err = HubError::ReloadPlanFailed {
            code: "DEPENDENCY_CYCLE",
            report: String::new(),
            is_io: false,
        };
        assert_eq!(cas_corrupted_err.exit_code(), EXIT_CAS_CORRUPTED);
        assert_eq!(cas_gc_err.exit_code(), EXIT_CAS_GC_FAILED);
        assert_eq!(reload_plan_err.exit_code(), EXIT_RELOAD_PLAN_FAILED);

        let anim_check_err = HubError::AnimCheckFailed {
            code: "ANIM_CHECK_VALIDATION_FAILED",
            report: String::new(),
            is_io: false,
        };
        assert_eq!(anim_check_err.exit_code(), EXIT_ANIM_CHECK_FAILED);
        assert_eq!(EXIT_ANIM_CHECK_FAILED, 30);

        let all_error_codes = [
            EXIT_INVALID_ARGS,
            EXIT_IO,
            EXIT_VALIDATION_FAILED,
            EXIT_DOCTOR_FAILED,
            EXIT_SCAFFOLD_FAILED,
            EXIT_REPLAY_FAILED,
            EXIT_REPLAY_DIVERGED,
            EXIT_BUNDLE_FAILED,
            EXIT_BUNDLE_CHANGED,
            EXIT_STRESS_DETERMINISM_FAILED,
            EXIT_STRESS_THRESHOLD_FAILED,
            EXIT_STRESS_EXECUTION_FAILED,
            EXIT_PACKAGE_FAILED,
            EXIT_PACKAGE_TAMPERED,
            EXIT_NAV_BAKE_FAILED,
            EXIT_NAV_VERIFY_FAILED,
            EXIT_CRASH_INSPECT_FAILED,
            EXIT_CRASH_INSPECT_MISMATCH,
            EXIT_CTL_FAILED,
            EXIT_CTL_RPC_ERROR,
            EXIT_MOD_INVALID,
            EXIT_MOD_TAMPERED,
            EXIT_QA_FARM_MATRIX_FAILED,
            EXIT_QA_FARM_BISECT_FAILED,
            EXIT_QA_FARM_CONFIG_INVALID,
            EXIT_CAS_CORRUPTED,
            EXIT_CAS_GC_FAILED,
            EXIT_RELOAD_PLAN_FAILED,
            EXIT_ANIM_CHECK_FAILED,
            EXIT_I18N_AUDIT_FAILED,
            EXIT_I18N_FAILED,
            EXIT_MOD_OVERLAY_CONFLICT,
            EXIT_MOD_OVERLAY_OWNER_FLIP,
            EXIT_MOD_OVERLAY_FAILED,
            EXIT_MOD_MIGRATION_MISSING,
            EXIT_MOD_MIGRATION_BREAKING,
            EXIT_MOD_MIGRATION_FAILED,
            EXIT_MOD_RESOLVE_ERROR,
            EXIT_MOD_RESOLVE_WARNING,
            EXIT_MOD_RESOLVE_FAILED,
            EXIT_MOD_I18N_CONFLICT,
            EXIT_MOD_I18N_PLACEHOLDER_MISMATCH,
            EXIT_MOD_I18N_MISSING,
            EXIT_MOD_I18N_FAILED,
            EXIT_I18N_DELTA_BASE_DRIFT,
            EXIT_I18N_DELTA_CONFLICT,
            EXIT_I18N_DELTA_ROLLED_BACK,
            EXIT_I18N_DELTA_RECOVERY_FAILED,
            EXIT_I18N_DELTA_FAILED,
            EXIT_MOD_QUARANTINE_NOT_FOUND,
            EXIT_MOD_QUARANTINE_CONFLICT,
            EXIT_MOD_QUARANTINE_CORRUPTED,
            EXIT_MOD_QUARANTINE_ROLLED_BACK,
            EXIT_MOD_QUARANTINE_CRASH_SIMULATED,
            EXIT_MOD_QUARANTINE_RECOVERY_FAILED,
            EXIT_MOD_QUARANTINE_FAILED,
            EXIT_I18N_FONT_AUDIT_CRITICAL,
            EXIT_I18N_FONT_AUDIT_WARNING,
            EXIT_I18N_FONT_AUDIT_FAILED,
            EXIT_MOD_LOCKFILE_VIOLATION,
            EXIT_MOD_LOCKFILE_PROFILE_DRIFT,
            EXIT_MOD_LOCKFILE_FAILED,
            EXIT_I18N_VARIANT_AUDIT_CONFLICT,
            EXIT_I18N_VARIANT_AUDIT_COVERAGE,
            EXIT_I18N_VARIANT_AUDIT_FAILED,
            EXIT_MOD_DELTA_BUNDLE_REJECTED,
            EXIT_MOD_DELTA_BUNDLE_CHANGES,
            EXIT_MOD_DELTA_BUNDLE_FAILED,
            EXIT_NARRATIVE_MEDIA_AUDIT_REJECTED,
            EXIT_NARRATIVE_MEDIA_RESOLVE_MISSING,
            EXIT_NARRATIVE_MEDIA_AUDIT_FAILED,
            EXIT_MOD_SANDBOX_AUDIT_BLOCKED,
            EXIT_MOD_SANDBOX_AUDIT_WARN,
            EXIT_MOD_SANDBOX_AUDIT_FAILED,
            EXIT_I18N_VARIANT_STORE_CORRUPTED,
            EXIT_I18N_VARIANT_STORE_NOT_FOUND,
            EXIT_I18N_VARIANT_STORE_FAILED,
            EXIT_NARRATIVE_CHECKPOINT_CORRUPTED,
            EXIT_NARRATIVE_CHECKPOINT_NOT_FOUND,
            EXIT_NARRATIVE_CHECKPOINT_FAILED,
            EXIT_NARRATIVE_MEDIA_BUNDLE_CORRUPTED,
            EXIT_NARRATIVE_MEDIA_BUNDLE_NOT_FOUND,
            EXIT_NARRATIVE_MEDIA_BUNDLE_FAILED,
            EXIT_NARRATIVE_MEDIA_DELTA_PATCH_STORE_CORRUPTED,
            EXIT_NARRATIVE_MEDIA_DELTA_PATCH_STORE_NOT_FOUND,
            EXIT_NARRATIVE_MEDIA_DELTA_PATCH_STORE_FAILED,
            EXIT_MOD_LOAD_ORDER_DELTA_PATCH_STORE_CORRUPTED,
            EXIT_MOD_LOAD_ORDER_DELTA_PATCH_STORE_NOT_FOUND,
            EXIT_MOD_LOAD_ORDER_DELTA_PATCH_STORE_FAILED,
            EXIT_I18N_VARIANT_DELTA_PATCH_STORE_VERIFY_FAILED,
            EXIT_I18N_VARIANT_DELTA_PATCH_STORE_AUDIT_VIOLATION,
            EXIT_I18N_VARIANT_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            EXIT_MOD_PROFILE_STORE_VERIFY_FAILED,
            EXIT_MOD_PROFILE_STORE_AUDIT_VIOLATION,
            EXIT_MOD_PROFILE_STORE_IO_OR_FORMAT_ERROR,
            EXIT_I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_VERIFY_FAILED,
            EXIT_I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_AUDIT_VIOLATION,
            EXIT_I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            EXIT_MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_VERIFY_FAILED,
            EXIT_MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_AUDIT_VIOLATION,
            EXIT_MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            EXIT_MOD_I18N_OVERLAY_DELTA_PATCH_STORE_VERIFY_FAILED,
            EXIT_MOD_I18N_OVERLAY_DELTA_PATCH_STORE_AUDIT_VIOLATION,
            EXIT_MOD_I18N_OVERLAY_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            EXIT_MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_VERIFY_FAILED,
            EXIT_MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_AUDIT_VIOLATION,
            EXIT_MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            EXIT_I18N_FONT_FALLBACK_DELTA_PATCH_STORE_VERIFY_FAILED,
            EXIT_I18N_FONT_FALLBACK_DELTA_PATCH_STORE_AUDIT_VIOLATION,
            EXIT_I18N_FONT_FALLBACK_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            EXIT_MOD_PROFILE_DELTA_PATCH_STORE_VERIFY_FAILED,
            EXIT_MOD_PROFILE_DELTA_PATCH_STORE_AUDIT_VIOLATION,
            EXIT_MOD_PROFILE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            EXIT_NARRATIVE_DIALOGUE_DELTA_PATCH_STORE_VERIFY_FAILED,
            EXIT_NARRATIVE_DIALOGUE_DELTA_PATCH_STORE_AUDIT_VIOLATION,
            EXIT_NARRATIVE_DIALOGUE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            EXIT_MOD_QUARANTINE_DELTA_PATCH_STORE_VERIFY_FAILED,
            EXIT_MOD_QUARANTINE_DELTA_PATCH_STORE_AUDIT_VIOLATION,
            EXIT_MOD_QUARANTINE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            EXIT_NARRATIVE_QUEST_DELTA_PATCH_STORE_VERIFY_FAILED,
            EXIT_NARRATIVE_QUEST_DELTA_PATCH_STORE_AUDIT_VIOLATION,
            EXIT_NARRATIVE_QUEST_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            EXIT_MOD_MANIFEST_LOCKFILE_DELTA_PATCH_STORE_VERIFY_FAILED,
            EXIT_MOD_MANIFEST_LOCKFILE_DELTA_PATCH_STORE_AUDIT_VIOLATION,
            EXIT_MOD_MANIFEST_LOCKFILE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            EXIT_I18N_LOCALE_PREF_STORE_VERIFY_FAILED,
            EXIT_I18N_LOCALE_PREF_STORE_AUDIT_VIOLATION,
            EXIT_I18N_LOCALE_PREF_STORE_IO_OR_FORMAT_ERROR,
            EXIT_MOD_SAVE_POLICY_BLOCKED,
            EXIT_MOD_SAVE_POLICY_DEGRADED_OR_INVALID,
            EXIT_MOD_SAVE_POLICY_IO_OR_FORMAT_ERROR,
            EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_VERIFY_FAILED,
            EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_AUDIT_VIOLATION,
            EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_VERIFY_FAILED,
            EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_AUDIT_VIOLATION,
            EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_VERIFY_FAILED,
            EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_AUDIT_VIOLATION,
            EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            EXIT_MOD_SANDBOX_AUDIT_STORE_VERIFY_FAILED,
            EXIT_MOD_SANDBOX_AUDIT_STORE_AUDIT_VIOLATION,
            EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
            EXIT_REPLAY_PROFILE_MALFORMED,
            EXIT_REPLAY_PROFILE_IO_ERROR,
            EXIT_REPLAY_PROFILE_ANOMALY,
            EXIT_SNAPSHOT_DIFF_DETECTED,
            EXIT_SNAPSHOT_DIFF_IO_ERROR,
            EXIT_SNAPSHOT_DIFF_MALFORMED,
            EXIT_REPLAY_VERIFY_INCONSISTENT,
            EXIT_REPLAY_VERIFY_IO_ERROR,
            EXIT_REPLAY_VERIFY_MALFORMED,
            EXIT_ASSET_GRAPH_AUDIT_VIOLATION,
            EXIT_ASSET_GRAPH_AUDIT_IO_ERROR,
            EXIT_ASSET_GRAPH_AUDIT_MALFORMED,
            EXIT_ASSET_AUDIT_VIOLATION,
            EXIT_ASSET_AUDIT_IO_ERROR,
            EXIT_ASSET_AUDIT_MALFORMED,
            EXIT_MOD_COMPAT_CONFLICT,
            EXIT_MOD_COMPAT_IO_ERROR,
            EXIT_MOD_COMPAT_MALFORMED,
            EXIT_PERF_GATE_REGRESSION,
            EXIT_PERF_GATE_SCHEMA_MISMATCH,
            EXIT_PERF_GATE_INVALID_INPUT,
            EXIT_ASSET_GC_AUDIT_PASSED,
            EXIT_ASSET_GC_AUDIT_VIOLATION,
            EXIT_ASSET_GC_AUDIT_INVALID_INPUT,
        ];
        let mut unique = BTreeSet::new();
        for code in all_error_codes {
            assert_ne!(code, EXIT_OK, "error exit code must be nonzero");
            assert!(
                unique.insert(code),
                "duplicate hub error exit code detected: {code}"
            );
        }
        assert_eq!(unique.len(), all_error_codes.len());
    }
}

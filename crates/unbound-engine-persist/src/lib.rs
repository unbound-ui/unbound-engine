pub mod audit;
pub mod canonical_ron;
pub mod cloud_sync;
pub mod config;
pub mod diagnostics;
pub mod diff;
pub mod envelope;
pub mod error;
pub mod hot_reload;
pub mod i18n_delta_patch;
pub mod i18n_font_fallback_store;
pub mod i18n_glossary_term_store;
pub mod i18n_locale_catalog_delta_patch_store;
pub mod i18n_locale_pref_store;
pub mod i18n_ron_bundle;
pub mod i18n_variant_delta_patch_store;
pub mod i18n_variant_store;
pub mod id;
pub mod index;
pub mod mod_capability_policy_patch_store;
pub mod mod_dependency_lock_patch_store;
pub mod mod_fingerprint;
pub mod mod_load_order_delta_patch_store;
pub mod mod_lockfile_store;
pub mod mod_migration_audit;
pub mod mod_profile_store;
pub mod mod_quarantine_store;
pub mod mod_sandbox_attestation_store;
pub mod mod_sandbox_audit_store;
pub mod mod_save_policy;
pub mod narrative_checkpoint_store;
pub mod narrative_dialogue_state_store;
pub mod narrative_media_bundle_store;
pub mod narrative_media_delta_patch_store;
pub mod prefab_guard;
pub mod prefab_override;
pub mod save;
pub mod scene;
pub mod scene_patch;
pub mod scene_scope;
pub mod scene_streaming;
pub mod slot_manager;
pub mod storage;
pub mod value_bridge;

pub use audit::{
    BatchMigrationAuditReport, IndexAuditReport, IndexAuditStatus, IndexedMigrationAuditReport,
    SlotAuditEntry, SlotAuditStatus, SlotDryRunSummary, audit_envelopes_dry_run,
    audit_index_consistency, audit_slot_directory, audit_slot_directory_as,
    audit_slot_directory_with_codec, audit_slot_directory_with_index,
};
pub use canonical_ron::{
    CANONICAL_RON_INDENT, CANONICAL_RON_NEWLINE, CanonicalRonDocument, canonical_pretty_config,
    canonicalize_ron_typed, parse_ron_strict_bytes, parse_ron_strict_bytes_with_depth,
    parse_ron_strict_with_depth, to_canonical_ron, to_canonical_ron_string,
    verify_ron_roundtrip_stability,
};
pub use cloud_sync::{
    CONFLICT_FILE_EXTENSION, CONFLICTS_DIR_NAME, CloudSlotSnapshot, CloudSyncAdapter,
    CloudSyncDecision, CloudSyncSlotOutcome, ConflictComparison, ConflictRecommendation,
    ConflictResolution, ConflictResolutionReport, ConflictSideSummary, InMemoryCloudSyncAdapter,
    MAX_LINEAGE_ANCESTORS, SLOT_LINEAGE_TAG, SaveLineage, StagedCloudConflict, conflict_file_name,
    conflict_file_path, conflicts_dir_for, evaluate_cloud_sync, has_pending_conflicts,
    list_conflict_files_for_slot, validate_device_id,
};
pub use config::{
    DefId, DenseTable, ValidatableDb, ValidationError, ValidationErrorKind, ValidationReport,
    load_config_db, load_preferences_toml, parse_ron_strict, save_preferences_toml,
};
pub use diagnostics::{
    DiagnosticLocation, DiagnosticSeverity, RonDiagnostic, RonDiagnosticReport, SafeSlotLoadReport,
    diagnose_persist_error, load_slot_with_diagnostics, locate_token_in_ron, parse_ron_diagnosed,
};
pub use diff::{
    PersistDiffEntry, PersistDiffKind, PersistDiffReport, SnapshotDiff, SnapshotEntryDiff,
    apply_ron_patch, apply_serialized_patch, diff_ron_bytes, diff_ron_str, diff_serialized,
};
pub use envelope::{
    ChecksumKind, CompressionKind, DEFAULT_MAX_NESTING_DEPTH, DEFAULT_MAX_PAYLOAD_BYTES,
    ENVELOPE_FIXED_HEADER_LEN, ENVELOPE_MAGIC, ENVELOPE_VERSION, EnvelopeFrameRef, EnvelopeHeader,
    EnvelopeIntegrityReport, EnvelopeScratch, PayloadEncoding, SlotPreview, compute_content_digest,
    compute_content_digest_hex, compute_content_digest_hex_into, decode_envelope,
    decode_envelope_borrowed, decode_envelope_frame_borrowed, decode_envelope_with_limit,
    decode_payload, decode_payload_with_depth, encode_envelope, encode_envelope_into,
    encode_envelope_with_payload_into, encode_payload, encode_payload_into, peek_header,
    peek_header_with_limit, validate_payload_structure, verify_content_digest,
    verify_envelope_frame_integrity_with_limit, verify_envelope_integrity,
    verify_envelope_integrity_with_limit,
};
pub use error::{PersistError, PersistResult};
pub use hot_reload::{
    DEFAULT_HOT_RELOAD_MAX_FILE_BYTES, HotReloadOutcome, HotReloadPolicy, RonHotReloadError,
    RonHotReloader, SceneHotReloadOutcome, SceneHotReloader, ValidatedRonFile,
    atomic_write_ron_file, validate_ron_file_atomic,
};
pub use i18n_delta_patch::{
    LOC_DELTA_PATCH_DIGEST_DOMAIN, LOC_DELTA_PATCH_FILE_EXTENSION, LOC_DELTA_PATCH_SCHEMA_VERSION,
    LOC_ROLLBACK_JOURNAL_DIGEST_DOMAIN, LOC_ROLLBACK_JOURNAL_EXTENSION,
    LOC_ROLLBACK_JOURNAL_SCHEMA_VERSION, LocAtomicPatchReport, LocDeltaOp, LocDeltaPatch,
    LocDeltaPatchError, LocEntryModification, LocMetadataDelta, LocOptionalFieldDelta,
    LocPatchFaultInjection, LocRollbackJournal, LocRollbackJournalState,
    LocRollbackRecoveryOutcome, LocRollbackRecoveryReport, apply_loc_delta_patch,
    apply_loc_delta_patch_atomic, apply_loc_delta_patch_atomic_with_fault, compute_loc_delta_patch,
    compute_loc_delta_patch_digest, compute_loc_delta_patch_digest_hex,
    parse_loc_delta_patch_json_bytes, parse_loc_delta_patch_json_str,
    parse_loc_delta_patch_ron_bytes, parse_loc_delta_patch_ron_str,
    parse_loc_rollback_journal_ron_str, recover_loc_bundle_from_journal, rollback_journal_path_for,
    to_canonical_loc_delta_patch_json, to_canonical_loc_delta_patch_json_into,
    to_canonical_loc_delta_patch_ron, to_canonical_loc_delta_patch_ron_into,
    to_canonical_loc_rollback_journal_json, to_canonical_loc_rollback_journal_json_into,
    to_canonical_loc_rollback_journal_ron, to_canonical_loc_rollback_journal_ron_into,
    validate_loc_delta_patch_against_base,
};
pub use i18n_font_fallback_store::{
    I18N_FONT_FALLBACK_ACTIVE_FILE_NAME, I18N_FONT_FALLBACK_BACKUP_SUFFIX,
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
    I18N_FONT_FALLBACK_TEMP_SUFFIX, I18nFontFallbackDiffKind, I18nFontFallbackEntry,
    I18nFontFallbackFaultInjection, I18nFontFallbackPolicyDiff, I18nFontFallbackPolicySnapshot,
    I18nFontFallbackQuarantineRecord, I18nFontFallbackRecoveryReport,
    I18nFontFallbackRecoverySource, I18nFontFallbackRole, I18nFontFallbackRollbackReport,
    I18nFontFallbackSafeLoadOutcome, I18nFontFallbackSaveReport, I18nFontFallbackSnapshotSummary,
    I18nFontFallbackStore, I18nFontFallbackStoreConfig, I18nFontFallbackStoreError,
    I18nFontScriptProfile, I18nGlyphCoverageDiagnostic, I18nGlyphCoverageDiff,
    I18nGlyphCoverageStatus, I18nLocaleFontPolicy, I18nLocaleFontPolicyDiff,
    compute_glyph_coverage_bps, diff_i18n_font_fallback_snapshots,
    parse_i18n_font_fallback_snapshot_json_bytes, parse_i18n_font_fallback_snapshot_json_str,
    parse_i18n_font_fallback_snapshot_ron_bytes, parse_i18n_font_fallback_snapshot_ron_str,
    to_canonical_i18n_font_fallback_snapshot_json,
    to_canonical_i18n_font_fallback_snapshot_json_into,
    to_canonical_i18n_font_fallback_snapshot_ron,
    to_canonical_i18n_font_fallback_snapshot_ron_into, validate_i18n_font_virtual_path,
};
pub use i18n_glossary_term_store::{
    I18N_GLOSSARY_TERM_ACTIVE_FILE_NAME, I18N_GLOSSARY_TERM_BACKUP_SUFFIX,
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
    I18nGlossaryTermFaultInjection, I18nGlossaryTermQuarantineRecord,
    I18nGlossaryTermRecoveryReport, I18nGlossaryTermRecoverySource, I18nGlossaryTermRollbackReport,
    I18nGlossaryTermSafeLoadOutcome, I18nGlossaryTermSaveReport, I18nGlossaryTermSnapshot,
    I18nGlossaryTermSnapshotDiff, I18nGlossaryTermSnapshotSummary, I18nGlossaryTermStore,
    I18nGlossaryTermStoreConfig, I18nGlossaryTermStoreError, diff_i18n_glossary_term_snapshots,
    parse_i18n_glossary_term_snapshot_json_bytes, parse_i18n_glossary_term_snapshot_json_str,
    parse_i18n_glossary_term_snapshot_ron_bytes, parse_i18n_glossary_term_snapshot_ron_str,
    to_canonical_i18n_glossary_term_snapshot_json,
    to_canonical_i18n_glossary_term_snapshot_json_into,
    to_canonical_i18n_glossary_term_snapshot_ron,
    to_canonical_i18n_glossary_term_snapshot_ron_into, validate_glossary_identifier,
};
pub use i18n_locale_catalog_delta_patch_store::{
    I18N_LOCALE_CATALOG_DELTA_PATCH_ACTIVE_FILE_NAME,
    I18N_LOCALE_CATALOG_DELTA_PATCH_BACKUP_SUFFIX,
    I18N_LOCALE_CATALOG_DELTA_PATCH_CATALOG_DIGEST_DOMAIN,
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
    I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_DIR_NAME, I18N_LOCALE_CATALOG_DELTA_PATCH_TEMP_SUFFIX,
    I18nLocaleCatalogDeltaApprovalOptions, I18nLocaleCatalogDeltaAuditFinding,
    I18nLocaleCatalogDeltaAuditStatus, I18nLocaleCatalogDeltaOpKind,
    I18nLocaleCatalogDeltaPatchBuildParams, I18nLocaleCatalogDeltaPatchDiff,
    I18nLocaleCatalogDeltaPatchDiffChangeKind, I18nLocaleCatalogDeltaPatchDiffEntry,
    I18nLocaleCatalogDeltaPatchFaultInjection, I18nLocaleCatalogDeltaPatchQuarantineRecord,
    I18nLocaleCatalogDeltaPatchRecoveryReport, I18nLocaleCatalogDeltaPatchRecoverySource,
    I18nLocaleCatalogDeltaPatchRollbackReport, I18nLocaleCatalogDeltaPatchSafeLoadOutcome,
    I18nLocaleCatalogDeltaPatchSaveReport, I18nLocaleCatalogDeltaPatchSnapshot,
    I18nLocaleCatalogDeltaPatchStats, I18nLocaleCatalogDeltaPatchStore,
    I18nLocaleCatalogDeltaPatchStoreConfig, I18nLocaleCatalogDeltaPatchStoreError,
    I18nLocaleCatalogDeltaPatchSummary, I18nLocaleCatalogDeltaPreflightAudit,
    I18nLocaleCatalogSnapshot, I18nLocaleMessageDelta, I18nLocaleMessageProtectionPolicy,
    I18nLocaleMessageRecord, I18nLocaleMessageStatus, I18nLocalePlaceholderType,
    I18nLocalePluralCategory, apply_i18n_locale_catalog_delta_patch_to_catalog,
    apply_i18n_locale_catalog_delta_patch_to_catalog_with_options,
    diff_i18n_locale_catalog_delta_patch_snapshots,
    parse_i18n_locale_catalog_delta_patch_json_bytes,
    parse_i18n_locale_catalog_delta_patch_json_str,
    parse_i18n_locale_catalog_delta_patch_ron_bytes, parse_i18n_locale_catalog_delta_patch_ron_str,
    to_canonical_i18n_locale_catalog_delta_patch_json,
    to_canonical_i18n_locale_catalog_delta_patch_json_into,
    to_canonical_i18n_locale_catalog_delta_patch_ron,
    to_canonical_i18n_locale_catalog_delta_patch_ron_into,
    validate_i18n_locale_catalog_delta_patch_id, validate_i18n_locale_catalog_id,
    validate_i18n_locale_message_key,
};
pub use i18n_locale_pref_store::{
    LOCALE_PREF_DEFAULT_FILE_NAME, LOCALE_PREF_DIGEST_DOMAIN, LOCALE_PREF_FILE_EXTENSION,
    LOCALE_PREF_JOURNAL_DIGEST_DOMAIN, LOCALE_PREF_JOURNAL_EXTENSION,
    LOCALE_PREF_JOURNAL_SCHEMA_VERSION, LOCALE_PREF_SCHEMA_VERSION, LocaleFontWeightPreference,
    LocaleLayoutDirectionPreference, LocalePrefError, LocalePrefExpectedState,
    LocalePrefFaultInjection, LocalePrefJournalState, LocalePrefRecoveryOutcome,
    LocalePrefRecoveryReport, LocalePrefRollbackJournal, LocalePrefSaveReport, LocalePrefStore,
    LocalePreferenceRecord, LocaleTypographyPreferences, MAX_CUSTOM_FALLBACK_LOCALES,
    MAX_FONT_SCALE_PERCENT, MAX_LETTER_SPACING_MILLI_EM, MAX_LINE_HEIGHT_PERCENT,
    MIN_FONT_SCALE_PERCENT, MIN_LETTER_SPACING_MILLI_EM, MIN_LINE_HEIGHT_PERCENT,
    compute_locale_pref_digest, compute_locale_pref_digest_hex, load_locale_pref_file,
    locale_pref_journal_path_for, parse_locale_pref_journal_json_bytes,
    parse_locale_pref_journal_json_str, parse_locale_pref_journal_ron_bytes,
    parse_locale_pref_journal_ron_str, parse_locale_pref_json_bytes, parse_locale_pref_json_str,
    parse_locale_pref_ron_bytes, parse_locale_pref_ron_str, recover_locale_pref_from_journal,
    save_locale_pref_atomic, save_locale_pref_atomic_with_fault,
    to_canonical_locale_pref_journal_json, to_canonical_locale_pref_journal_json_into,
    to_canonical_locale_pref_journal_ron, to_canonical_locale_pref_journal_ron_into,
    to_canonical_locale_pref_json, to_canonical_locale_pref_json_into,
    to_canonical_locale_pref_ron, to_canonical_locale_pref_ron_into,
};
pub use i18n_ron_bundle::{
    LOC_RON_DIGEST_DOMAIN, LOC_RON_FILE_EXTENSION, LOC_RON_SCHEMA_VERSION, LocBundleDiffReport,
    LocConflictResolution, LocEntryDiff, LocEntryDiffKind, LocMergeAuditReport, LocMergePolicy,
    LocOverlayConflict, LocOverlayConflictKind, LocOverlayMergeOutcome, LocRonBundle, LocRonEntry,
    LocRonError, LocRonMetadata, LocRonReloadDiagnostic, LocRonReloadOutcome, LocRonStore,
    atomic_write_loc_ron_file, compute_digest as compute_loc_ron_digest,
    compute_digest_hex as compute_loc_ron_digest_hex, diff_loc_bundles, is_valid_bcp47_locale,
    merge_loc_overlay, parse_loc_ron_bytes, parse_loc_ron_str,
    to_canonical_ron as to_canonical_loc_ron, to_canonical_ron_into as to_canonical_loc_ron_into,
    validate_bcp47_locale,
};
pub use i18n_variant_delta_patch_store::{
    I18N_VARIANT_DELTA_PATCH_ACTIVE_FILE_NAME, I18N_VARIANT_DELTA_PATCH_BACKUP_SUFFIX,
    I18N_VARIANT_DELTA_PATCH_DEFAULT_MAX_HISTORY, I18N_VARIANT_DELTA_PATCH_DEFAULT_MAX_QUARANTINE,
    I18N_VARIANT_DELTA_PATCH_DIFF_DIGEST_DOMAIN, I18N_VARIANT_DELTA_PATCH_FILE_EXTENSION,
    I18N_VARIANT_DELTA_PATCH_HISTORY_DIR_NAME, I18N_VARIANT_DELTA_PATCH_MAX_AUDIT_FINDINGS,
    I18N_VARIANT_DELTA_PATCH_MAX_DELTAS, I18N_VARIANT_DELTA_PATCH_MAX_FALLBACK_CHAIN_LEN,
    I18N_VARIANT_DELTA_PATCH_MAX_HISTORY_LIMIT, I18N_VARIANT_DELTA_PATCH_MAX_PATCH_ID_LEN,
    I18N_VARIANT_DELTA_PATCH_MAX_PAYLOAD_BYTES, I18N_VARIANT_DELTA_PATCH_MAX_QUARANTINE_LIMIT,
    I18N_VARIANT_DELTA_PATCH_MIN_PATCH_ID_LEN, I18N_VARIANT_DELTA_PATCH_PAYLOAD_DIGEST_DOMAIN,
    I18N_VARIANT_DELTA_PATCH_QUARANTINE_DIR_NAME, I18N_VARIANT_DELTA_PATCH_QUARANTINE_SUFFIX,
    I18N_VARIANT_DELTA_PATCH_SCHEMA_VERSION, I18N_VARIANT_DELTA_PATCH_SNAPSHOT_DIGEST_DOMAIN,
    I18N_VARIANT_DELTA_PATCH_STORE_DIR_NAME, I18N_VARIANT_DELTA_PATCH_TEMP_SUFFIX,
    I18nFallbackChainDelta, I18nRegisteredAssetDelta, I18nVariantConstraintDelta,
    I18nVariantDeltaAuditFinding, I18nVariantDeltaAuditStatus, I18nVariantDeltaConstraint,
    I18nVariantDeltaKey, I18nVariantDeltaOpKind, I18nVariantDeltaPatchBuildParams,
    I18nVariantDeltaPatchDiff, I18nVariantDeltaPatchDiffChangeKind, I18nVariantDeltaPatchDiffEntry,
    I18nVariantDeltaPatchFaultInjection, I18nVariantDeltaPatchQuarantineRecord,
    I18nVariantDeltaPatchRecoveryReport, I18nVariantDeltaPatchRecoverySource,
    I18nVariantDeltaPatchRollbackReport, I18nVariantDeltaPatchSafeLoadOutcome,
    I18nVariantDeltaPatchSaveReport, I18nVariantDeltaPatchSnapshot, I18nVariantDeltaPatchStats,
    I18nVariantDeltaPatchStore, I18nVariantDeltaPatchStoreConfig, I18nVariantDeltaPatchStoreError,
    I18nVariantDeltaPatchSummary, I18nVariantDeltaPlatformTarget, I18nVariantDeltaPreflightAudit,
    I18nVariantDeltaQualityTier, I18nVariantEntryDelta, apply_i18n_variant_delta_patch_to_snapshot,
    diff_i18n_variant_delta_patch_snapshots, parse_i18n_variant_delta_patch_json_bytes,
    parse_i18n_variant_delta_patch_json_str, parse_i18n_variant_delta_patch_ron_bytes,
    parse_i18n_variant_delta_patch_ron_str, to_canonical_i18n_variant_delta_patch_json,
    to_canonical_i18n_variant_delta_patch_json_into, to_canonical_i18n_variant_delta_patch_ron,
    to_canonical_i18n_variant_delta_patch_ron_into, validate_i18n_variant_delta_patch_id,
};
pub use i18n_variant_store::{
    I18N_VARIANT_ACTIVE_FILE_NAME, I18N_VARIANT_BACKUP_SUFFIX, I18N_VARIANT_CATALOG_DIGEST_DOMAIN,
    I18N_VARIANT_COVERAGE_BPS_SCALE, I18N_VARIANT_DEFAULT_MAX_HISTORY,
    I18N_VARIANT_DEFAULT_MAX_QUARANTINE, I18N_VARIANT_DIFF_DIGEST_DOMAIN,
    I18N_VARIANT_FILE_EXTENSION, I18N_VARIANT_HISTORY_DIR_NAME, I18N_VARIANT_MAX_ENTRIES,
    I18N_VARIANT_MAX_HISTORY_LIMIT, I18N_VARIANT_MAX_MOUNT_ID_LEN, I18N_VARIANT_MAX_PAYLOAD_BYTES,
    I18N_VARIANT_MAX_QUARANTINE_LIMIT, I18N_VARIANT_QUARANTINE_DIR_NAME,
    I18N_VARIANT_QUARANTINE_SUFFIX, I18N_VARIANT_SNAPSHOT_DIGEST_DOMAIN,
    I18N_VARIANT_SNAPSHOT_SCHEMA_VERSION, I18N_VARIANT_STORE_DIR_NAME, I18N_VARIANT_TEMP_SUFFIX,
    I18nLocaleCoverageDiff, I18nLocaleCoverageMetrics, I18nVariantActiveRecoverySource,
    I18nVariantAssetKind, I18nVariantDiffKind, I18nVariantEntry, I18nVariantEntryDiff,
    I18nVariantFaultInjection, I18nVariantLayerTier, I18nVariantManifestDiff,
    I18nVariantManifestSnapshot, I18nVariantOrigin, I18nVariantQuarantineRecord,
    I18nVariantRecoveryReport, I18nVariantRollbackReport, I18nVariantSafeLoadOutcome,
    I18nVariantSaveReport, I18nVariantSnapshotSummary, I18nVariantStore, I18nVariantStoreConfig,
    I18nVariantStoreError, diff_i18n_variant_snapshots, parse_i18n_variant_snapshot_json_bytes,
    parse_i18n_variant_snapshot_json_str, parse_i18n_variant_snapshot_ron_bytes,
    parse_i18n_variant_snapshot_ron_str, to_canonical_i18n_variant_snapshot_json,
    to_canonical_i18n_variant_snapshot_json_into, to_canonical_i18n_variant_snapshot_ron,
    to_canonical_i18n_variant_snapshot_ron_into, validate_i18n_variant_virtual_path,
};
pub use id::{PersistentId, PersistentIdGenerator, PersistentIdMap};
pub use index::{
    DEFAULT_DEVICE_ID, IndexLoadOutcome, IndexLoadSource, IndexSlotHealth,
    SAVE_INDEX_BACKUP_FILE_NAME, SAVE_INDEX_FILE_NAME, SAVE_INDEX_SCHEMA_VERSION,
    SaveIndexDocument, SaveSlotIndexEntry, index_backup_path_for, index_path_for,
    is_index_in_sync_with_disk, read_index_with_backup, rebuild_index_from_disk,
    rebuild_index_from_disk_with_device, write_index_atomic,
};
pub use mod_capability_policy_patch_store::{
    MOD_CAPABILITY_DEFAULT_MAX_SCRIPT_CALL_DEPTH,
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
    MOD_CAPABILITY_POLICY_PATCH_TEMP_SUFFIX, ModCapabilityApprovalStatus,
    ModCapabilityBlockingFinding, ModCapabilityBudgetDelta, ModCapabilityDomainDelta,
    ModCapabilityHostApi, ModCapabilityHostApiDelta, ModCapabilityPatchOpKind,
    ModCapabilityPolicyBaselineEntry, ModCapabilityPolicyOpDiff, ModCapabilityPolicyPatchDiff,
    ModCapabilityPolicyPatchDiffKind, ModCapabilityPolicyPatchFaultInjection,
    ModCapabilityPolicyPatchOp, ModCapabilityPolicyPatchQuarantineRecord,
    ModCapabilityPolicyPatchRecoveryReport, ModCapabilityPolicyPatchRecoverySource,
    ModCapabilityPolicyPatchRollbackReport, ModCapabilityPolicyPatchSafeLoadOutcome,
    ModCapabilityPolicyPatchSaveReport, ModCapabilityPolicyPatchSnapshot,
    ModCapabilityPolicyPatchStore, ModCapabilityPolicyPatchStoreConfig,
    ModCapabilityPolicyPatchStoreError, ModCapabilityPolicyPatchSummary,
    ModCapabilityPreflightAudit, ModCapabilityRiskLevel, ModCapabilityScopeDelta,
    ModCapabilityScriptBudget, ModCapabilitySetOpKind, diff_mod_capability_policy_patch_snapshots,
    parse_mod_capability_policy_patch_snapshot_json_bytes,
    parse_mod_capability_policy_patch_snapshot_json_str,
    parse_mod_capability_policy_patch_snapshot_ron_bytes,
    parse_mod_capability_policy_patch_snapshot_ron_str,
    to_canonical_mod_capability_policy_patch_snapshot_json,
    to_canonical_mod_capability_policy_patch_snapshot_json_into,
    to_canonical_mod_capability_policy_patch_snapshot_ron,
    to_canonical_mod_capability_policy_patch_snapshot_ron_into, validate_capability_fs_scope,
    validate_capability_network_domain, validate_capability_policy_patch_id,
};
pub use mod_dependency_lock_patch_store::{
    MOD_DEPENDENCY_LOCK_PATCH_ACTIVE_FILE_NAME, MOD_DEPENDENCY_LOCK_PATCH_BACKUP_SUFFIX,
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
    ModDependencyLockPatchFaultInjection, ModDependencyLockPatchQuarantineRecord,
    ModDependencyLockPatchRecoveryReport, ModDependencyLockPatchRecoverySource,
    ModDependencyLockPatchRollbackReport, ModDependencyLockPatchSafeLoadOutcome,
    ModDependencyLockPatchSaveReport, ModDependencyLockPatchSnapshot, ModDependencyLockPatchStore,
    ModDependencyLockPatchStoreConfig, ModDependencyLockPatchStoreError,
    ModDependencyLockPatchSummary, ModDependencyOperationDiff, ModDependencyPatchOpKind,
    ModDependencyPatchOperation, ModDependencyRiskLevel, ModDependencyUpgradeAudit,
    ModDependencyUpgradeVerdict, diff_mod_dependency_lock_patch_snapshots,
    parse_mod_dependency_lock_patch_snapshot_json_bytes,
    parse_mod_dependency_lock_patch_snapshot_json_str,
    parse_mod_dependency_lock_patch_snapshot_ron_bytes,
    parse_mod_dependency_lock_patch_snapshot_ron_str,
    to_canonical_mod_dependency_lock_patch_snapshot_json,
    to_canonical_mod_dependency_lock_patch_snapshot_json_into,
    to_canonical_mod_dependency_lock_patch_snapshot_ron,
    to_canonical_mod_dependency_lock_patch_snapshot_ron_into, validate_patch_id,
};
pub use mod_fingerprint::{
    DIGEST_HEX_LEN, MAX_ACTIVE_MODS, MOD_FINGERPRINT_SCHEMA_VERSION, MOD_ID_MAX_LEN,
    MOD_ID_MIN_LEN, ModCompatibilityReport, ModFingerprintEntry, ModMismatchKind,
    ModMismatchPolicy, ModStackFingerprint, SLOT_MOD_FINGERPRINT_TAG,
    check_preview_mod_compatibility, compare_mod_fingerprints, format_digest_hex_32,
    parse_digest_hex_32, validate_mod_id, validate_mod_version,
};
pub use mod_load_order_delta_patch_store::{
    MOD_LOAD_ORDER_DELTA_PATCH_ACTIVE_FILE_NAME, MOD_LOAD_ORDER_DELTA_PATCH_BACKUP_SUFFIX,
    MOD_LOAD_ORDER_DELTA_PATCH_DEFAULT_MAX_HISTORY,
    MOD_LOAD_ORDER_DELTA_PATCH_DEFAULT_MAX_QUARANTINE,
    MOD_LOAD_ORDER_DELTA_PATCH_DIFF_DIGEST_DOMAIN,
    MOD_LOAD_ORDER_DELTA_PATCH_ENVELOPE_DIGEST_DOMAIN, MOD_LOAD_ORDER_DELTA_PATCH_FILE_EXTENSION,
    MOD_LOAD_ORDER_DELTA_PATCH_HISTORY_DIR_NAME, MOD_LOAD_ORDER_DELTA_PATCH_MAX_BASELINE_ENTRIES,
    MOD_LOAD_ORDER_DELTA_PATCH_MAX_HISTORY_LIMIT, MOD_LOAD_ORDER_DELTA_PATCH_MAX_OPERATIONS,
    MOD_LOAD_ORDER_DELTA_PATCH_MAX_PAYLOAD_BYTES, MOD_LOAD_ORDER_DELTA_PATCH_MAX_QUARANTINE_LIMIT,
    MOD_LOAD_ORDER_DELTA_PATCH_PAYLOAD_DIGEST_DOMAIN,
    MOD_LOAD_ORDER_DELTA_PATCH_QUARANTINE_DIR_NAME, MOD_LOAD_ORDER_DELTA_PATCH_QUARANTINE_SUFFIX,
    MOD_LOAD_ORDER_DELTA_PATCH_SCHEMA_VERSION, MOD_LOAD_ORDER_DELTA_PATCH_STORE_DIR_NAME,
    MOD_LOAD_ORDER_DELTA_PATCH_TEMP_SUFFIX, ModLoadOrderApprovalVerdict,
    ModLoadOrderConflictFinding, ModLoadOrderConflictKind, ModLoadOrderDeltaOp,
    ModLoadOrderDeltaOpKind, ModLoadOrderDeltaPatchDiff, ModLoadOrderDeltaPatchDiffKind,
    ModLoadOrderDeltaPatchFaultInjection, ModLoadOrderDeltaPatchQuarantineRecord,
    ModLoadOrderDeltaPatchRecoveryReport, ModLoadOrderDeltaPatchRecoverySource,
    ModLoadOrderDeltaPatchRollbackReport, ModLoadOrderDeltaPatchSafeLoadOutcome,
    ModLoadOrderDeltaPatchSaveReport, ModLoadOrderDeltaPatchSnapshot, ModLoadOrderDeltaPatchStore,
    ModLoadOrderDeltaPatchStoreConfig, ModLoadOrderDeltaPatchStoreError,
    ModLoadOrderDeltaPatchSummary, ModLoadOrderEntry, ModLoadOrderOpDiff,
    ModLoadOrderPreflightAudit, ModLoadOrderRiskLevel, audit_load_order_conflicts,
    diff_mod_load_order_delta_patch_snapshots,
    parse_mod_load_order_delta_patch_snapshot_json_bytes,
    parse_mod_load_order_delta_patch_snapshot_json_str,
    parse_mod_load_order_delta_patch_snapshot_ron_bytes,
    parse_mod_load_order_delta_patch_snapshot_ron_str,
    to_canonical_mod_load_order_delta_patch_snapshot_json,
    to_canonical_mod_load_order_delta_patch_snapshot_json_into,
    to_canonical_mod_load_order_delta_patch_snapshot_ron,
    to_canonical_mod_load_order_delta_patch_snapshot_ron_into, validate_load_order_override_domain,
    validate_load_order_patch_id,
};
pub use mod_lockfile_store::{
    MOD_LOCKFILE_ACTIVE_DIGEST_DOMAIN, MOD_LOCKFILE_ACTIVE_FILE_NAME,
    MOD_LOCKFILE_ACTIVE_SCHEMA_VERSION, MOD_LOCKFILE_BACKUP_SUFFIX,
    MOD_LOCKFILE_DEFAULT_MAX_HISTORY, MOD_LOCKFILE_FILE_EXTENSION, MOD_LOCKFILE_FINGERPRINT_DOMAIN,
    MOD_LOCKFILE_HISTORY_DIR_NAME, MOD_LOCKFILE_MAX_ENTRIES, MOD_LOCKFILE_MAX_HISTORY_LIMIT,
    MOD_LOCKFILE_SCHEMA_VERSION, MOD_LOCKFILE_SNAPSHOT_DIGEST_DOMAIN,
    MOD_LOCKFILE_SNAPSHOTS_DIR_NAME, MOD_LOCKFILE_STORE_DIR_NAME, MOD_LOCKFILE_TEMP_SUFFIX,
    ModLockfileActivePointer, ModLockfileBindingReport, ModLockfileDriftItem, ModLockfileDriftKind,
    ModLockfileEntry, ModLockfileFaultInjection, ModLockfileRecoveryReport,
    ModLockfileRollbackReport, ModLockfileSaveReport, ModLockfileSnapshot, ModLockfileStore,
    ModLockfileStoreConfig, ModLockfileStoreError, ModLockfileSummary,
    parse_mod_lockfile_json_bytes, parse_mod_lockfile_json_str, parse_mod_lockfile_ron_bytes,
    parse_mod_lockfile_ron_str, to_canonical_mod_lockfile_json,
    to_canonical_mod_lockfile_json_into, to_canonical_mod_lockfile_ron,
    to_canonical_mod_lockfile_ron_into, verify_lockfile_profile_binding,
};
pub use mod_migration_audit::{
    BatchCloudModSyncAuditReport, BatchModMigrationAuditReport, CloudModConflictAttribution,
    CloudModSyncAuditReport, CloudModSyncVerdict, DIAG_CLOUD_LINEAGE_AND_MOD_CONFLICT,
    DIAG_CLOUD_LINEAGE_CONFLICT, DIAG_CLOUD_METADATA_CORRUPTED, DIAG_CLOUD_MOD_STACK_INCOMPATIBLE,
    DIAG_CLOUD_RUNTIME_MOD_MISMATCH, DIAG_MOD_BACKUP_RECOVERED, DIAG_MOD_CORRUPTED_ENVELOPE,
    DIAG_MOD_CORRUPTED_METADATA, DIAG_MOD_EXTRA, DIAG_MOD_LEGACY_BASELINE,
    DIAG_MOD_LOAD_ORDER_CHANGED, DIAG_MOD_MANIFEST_DIGEST_MISMATCH, DIAG_MOD_MISSING,
    DIAG_MOD_VERSION_MISMATCH, DIAG_MOD_VFS_SNAPSHOT_MISMATCH, MOD_MIGRATION_AUDIT_SCHEMA_VERSION,
    ModAuditClassification, ModEntryChangeKind, ModEntryDiff, ModMigrationPlanStep,
    ModMigrationStrategy, ModStackEvolutionDiff, SlotModAuditEntry,
    audit_cloud_sync_mod_compatibility, audit_cloud_sync_snapshots_batch,
    audit_envelopes_mod_compatibility, audit_slot_directory_mod_compatibility,
    audit_slot_manager_cloud_mod_compatibility, diff_mod_load_order, diff_mod_stacks,
    map_mod_mismatch_diagnostic_code,
};
pub use mod_profile_store::{
    MOD_PROFILE_ACTIVE_DIGEST_DOMAIN, MOD_PROFILE_ACTIVE_FILE_NAME,
    MOD_PROFILE_ACTIVE_SCHEMA_VERSION, MOD_PROFILE_BACKUP_SUFFIX, MOD_PROFILE_DEFAULT_MAX_HISTORY,
    MOD_PROFILE_DIGEST_DOMAIN, MOD_PROFILE_FILE_EXTENSION, MOD_PROFILE_HISTORY_DIR_NAME,
    MOD_PROFILE_ID_MAX_LEN, MOD_PROFILE_ID_MIN_LEN, MOD_PROFILE_MAX_ENTRIES,
    MOD_PROFILE_MAX_HISTORY_LIMIT, MOD_PROFILE_NAME_MAX_LEN, MOD_PROFILE_PROFILES_DIR_NAME,
    MOD_PROFILE_SCHEMA_VERSION, MOD_PROFILE_STORE_DIR_NAME, MOD_PROFILE_TEMP_SUFFIX,
    ModProfileActivePointer, ModProfileDocument, ModProfileEntry, ModProfileFaultInjection,
    ModProfileRecoveryReport, ModProfileRollbackReport, ModProfileSaveReport, ModProfileStore,
    ModProfileStoreConfig, ModProfileStoreError, ModProfileSummary, parse_mod_profile_json_bytes,
    parse_mod_profile_json_str, parse_mod_profile_ron_bytes, parse_mod_profile_ron_str,
    to_canonical_mod_profile_json, to_canonical_mod_profile_json_into,
    to_canonical_mod_profile_ron, to_canonical_mod_profile_ron_into, validate_profile_id,
};
pub use mod_quarantine_store::{
    MOD_QUARANTINE_CATALOG_DIGEST_DOMAIN, MOD_QUARANTINE_CATALOG_FILE_NAME,
    MOD_QUARANTINE_DIR_NAME, MOD_QUARANTINE_ENTRIES_DIR_NAME, MOD_QUARANTINE_ENTRY_DIGEST_DOMAIN,
    MOD_QUARANTINE_ENTRY_FILE_EXTENSION, MOD_QUARANTINE_ID_DOMAIN,
    MOD_QUARANTINE_JOURNAL_DIGEST_DOMAIN, MOD_QUARANTINE_JOURNAL_FILE_EXTENSION,
    MOD_QUARANTINE_JOURNAL_SCHEMA_VERSION, MOD_QUARANTINE_JOURNALS_DIR_NAME,
    MOD_QUARANTINE_STORE_SCHEMA_VERSION, ModQuarantineBatchReport, ModQuarantineCatalog,
    ModQuarantineEntry, ModQuarantineEntryStatus, ModQuarantineError, ModQuarantineFaultInjection,
    ModQuarantineFilter, ModQuarantineJournalState, ModQuarantineOperation,
    ModQuarantinePrunePolicy, ModQuarantinePruneReport, ModQuarantineRecoveryJournal,
    ModQuarantineRecoveryOutcome, ModQuarantineRecoveryReport, ModQuarantineStore,
    ModQuarantineTxReport, derive_quarantine_entry_id,
};
pub use mod_sandbox_attestation_store::{
    MOD_SANDBOX_ATTESTATION_ACTIVE_FILE_NAME, MOD_SANDBOX_ATTESTATION_BACKUP_SUFFIX,
    MOD_SANDBOX_ATTESTATION_BUNDLE_RECORD_DIGEST_DOMAIN,
    MOD_SANDBOX_ATTESTATION_CATALOG_DIGEST_DOMAIN, MOD_SANDBOX_ATTESTATION_DEFAULT_MAX_HISTORY,
    MOD_SANDBOX_ATTESTATION_DEFAULT_MAX_QUARANTINE, MOD_SANDBOX_ATTESTATION_DIFF_DIGEST_DOMAIN,
    MOD_SANDBOX_ATTESTATION_FILE_EXTENSION, MOD_SANDBOX_ATTESTATION_HISTORY_DIR_NAME,
    MOD_SANDBOX_ATTESTATION_MAX_BUNDLES, MOD_SANDBOX_ATTESTATION_MAX_HISTORY_LIMIT,
    MOD_SANDBOX_ATTESTATION_MAX_PAYLOAD_BYTES, MOD_SANDBOX_ATTESTATION_MAX_QUARANTINE_LIMIT,
    MOD_SANDBOX_ATTESTATION_MAX_REVOCATIONS, MOD_SANDBOX_ATTESTATION_QUARANTINE_DIR_NAME,
    MOD_SANDBOX_ATTESTATION_QUARANTINE_SUFFIX,
    MOD_SANDBOX_ATTESTATION_REVOCATION_LIST_DIGEST_DOMAIN,
    MOD_SANDBOX_ATTESTATION_SNAPSHOT_DIGEST_DOMAIN, MOD_SANDBOX_ATTESTATION_STORE_DIR_NAME,
    MOD_SANDBOX_ATTESTATION_STORE_SCHEMA_VERSION, MOD_SANDBOX_ATTESTATION_TEMP_SUFFIX,
    MOD_SANDBOX_ATTESTATION_TOMBSTONE_DIGEST_DOMAIN, ModSandboxAttestationBundleDiff,
    ModSandboxAttestationComplianceDecision, ModSandboxAttestationDiff,
    ModSandboxAttestationDiffKind, ModSandboxAttestationEvaluation,
    ModSandboxAttestationFaultInjection, ModSandboxAttestationQuarantineRecord,
    ModSandboxAttestationRecord, ModSandboxAttestationRecoveryReport,
    ModSandboxAttestationRecoverySource, ModSandboxAttestationRollbackReport,
    ModSandboxAttestationSafeLoadOutcome, ModSandboxAttestationSaveReport,
    ModSandboxAttestationSnapshot, ModSandboxAttestationSnapshotSummary,
    ModSandboxAttestationStore, ModSandboxAttestationStoreConfig, ModSandboxAttestationStoreError,
    ModSandboxRevocationDiff, ModSandboxRevocationEnforcement, ModSandboxRevocationEntry,
    ModSandboxRevocationReason, ModSandboxRevocationTargetKind,
    diff_mod_sandbox_attestation_snapshots, parse_mod_sandbox_attestation_snapshot_json_bytes,
    parse_mod_sandbox_attestation_snapshot_json_str,
    parse_mod_sandbox_attestation_snapshot_ron_bytes,
    parse_mod_sandbox_attestation_snapshot_ron_str,
    to_canonical_mod_sandbox_attestation_snapshot_json,
    to_canonical_mod_sandbox_attestation_snapshot_json_into,
    to_canonical_mod_sandbox_attestation_snapshot_ron,
    to_canonical_mod_sandbox_attestation_snapshot_ron_into,
};
pub use mod_sandbox_audit_store::{
    MOD_SANDBOX_AUDIT_ACTIVE_FILE_NAME, MOD_SANDBOX_AUDIT_BACKUP_SUFFIX,
    MOD_SANDBOX_AUDIT_BPS_SCALE, MOD_SANDBOX_AUDIT_DEFAULT_MAX_HISTORY,
    MOD_SANDBOX_AUDIT_DEFAULT_MAX_QUARANTINE, MOD_SANDBOX_AUDIT_DIFF_DIGEST_DOMAIN,
    MOD_SANDBOX_AUDIT_FILE_EXTENSION, MOD_SANDBOX_AUDIT_HISTORY_DIR_NAME,
    MOD_SANDBOX_AUDIT_LEDGER_DIGEST_DOMAIN, MOD_SANDBOX_AUDIT_MAX_ENTRIES,
    MOD_SANDBOX_AUDIT_MAX_HISTORY_LIMIT, MOD_SANDBOX_AUDIT_MAX_PAYLOAD_BYTES,
    MOD_SANDBOX_AUDIT_MAX_QUARANTINE_LIMIT, MOD_SANDBOX_AUDIT_POLICY_DIGEST_DOMAIN,
    MOD_SANDBOX_AUDIT_QUARANTINE_DIR_NAME, MOD_SANDBOX_AUDIT_QUARANTINE_SUFFIX,
    MOD_SANDBOX_AUDIT_SCHEMA_VERSION, MOD_SANDBOX_AUDIT_SNAPSHOT_DIGEST_DOMAIN,
    MOD_SANDBOX_AUDIT_STORE_DIR_NAME, MOD_SANDBOX_AUDIT_TEMP_SUFFIX, ModSandboxAggregateQuotaDelta,
    ModSandboxAggregateQuotaMetrics, ModSandboxAuditDiff, ModSandboxAuditDiffKind,
    ModSandboxAuditEntryDiff, ModSandboxAuditFaultInjection, ModSandboxAuditLedgerEntry,
    ModSandboxAuditQuarantineRecord, ModSandboxAuditRecoveryReport, ModSandboxAuditRecoverySource,
    ModSandboxAuditRollbackReport, ModSandboxAuditSafeLoadOutcome, ModSandboxAuditSaveReport,
    ModSandboxAuditSnapshot, ModSandboxAuditSnapshotSummary, ModSandboxAuditStore,
    ModSandboxAuditStoreConfig, ModSandboxAuditStoreError, ModSandboxPackageKind,
    ModSandboxPolicyDiff, ModSandboxPolicyPreset, ModSandboxPolicyRecord, ModSandboxQuotaMetrics,
    ModSandboxStringSetDiff, ModSandboxUtilizationDelta, ModSandboxVerdict,
    diff_mod_sandbox_audit_snapshots, parse_mod_sandbox_audit_snapshot_json_bytes,
    parse_mod_sandbox_audit_snapshot_json_str, parse_mod_sandbox_audit_snapshot_ron_bytes,
    parse_mod_sandbox_audit_snapshot_ron_str, to_canonical_mod_sandbox_audit_snapshot_json,
    to_canonical_mod_sandbox_audit_snapshot_json_into, to_canonical_mod_sandbox_audit_snapshot_ron,
    to_canonical_mod_sandbox_audit_snapshot_ron_into,
};
pub use mod_save_policy::{
    BatchModSavePolicyReport, MOD_SAVE_POLICY_SCHEMA_VERSION, ModHazardKind, ModQuarantineManifest,
    ModSaveOpenDecision, ModSavePolicyConfig, ModSavePolicyMode, ModSlotHazard, ModVersionRelation,
    POLICY_DIAG_CORRUPTED_SLOT, POLICY_DIAG_EXTRA_MOD, POLICY_DIAG_MANIFEST_HASH_DRIFT,
    POLICY_DIAG_PROTECTED_MOD_MISSING, POLICY_DIAG_QUARANTINE_READ_ONLY,
    POLICY_DIAG_SOFT_DEGRADE_LIMIT_EXCEEDED, POLICY_DIAG_SOFT_DEGRADE_MISSING,
    POLICY_DIAG_STRICT_BLOCKED, POLICY_DIAG_VERSION_DOWNGRADE, POLICY_DIAG_VERSION_UPGRADE,
    POLICY_DIAG_VFS_HASH_DRIFT, QuarantineManifestEntry, SlotModPolicyEvaluation,
    compare_mod_versions, evaluate_audit_report_mod_policy, evaluate_envelopes_mod_policy,
    evaluate_slot_directory_mod_policy, evaluate_slot_mod_policy, evaluate_slots_mod_policy,
};
pub use narrative_checkpoint_store::{
    NARRATIVE_CHECKPOINT_BACKUP_SUFFIX, NARRATIVE_CHECKPOINT_DEFAULT_MAX_CHECKPOINTS,
    NARRATIVE_CHECKPOINT_DIGEST_DOMAIN, NARRATIVE_CHECKPOINT_DIR_NAME,
    NARRATIVE_CHECKPOINT_FILE_EXTENSION, NARRATIVE_CHECKPOINT_INDEX_DIGEST_DOMAIN,
    NARRATIVE_CHECKPOINT_INDEX_FILE_NAME, NARRATIVE_CHECKPOINT_INDEX_SCHEMA_VERSION,
    NARRATIVE_CHECKPOINT_MAX_ANCHORS, NARRATIVE_CHECKPOINT_MAX_LIMIT,
    NARRATIVE_CHECKPOINT_MAX_ORPHAN_AUDITS, NARRATIVE_CHECKPOINT_SCHEMA_VERSION,
    NARRATIVE_CHECKPOINT_TEMP_SUFFIX, NARRATIVE_ID_MAX_LEN, NarrativeAnchorState,
    NarrativeCheckpointError, NarrativeCheckpointFaultInjection, NarrativeCheckpointIndex,
    NarrativeCheckpointRecord, NarrativeCheckpointRecoveryReport,
    NarrativeCheckpointRollbackReport, NarrativeCheckpointSaveReport, NarrativeCheckpointStore,
    NarrativeCheckpointStoreConfig, NarrativeCheckpointSummary, OrphanAnchorAuditEntry,
    OrphanAnchorPolicy, parse_narrative_checkpoint_json_bytes, parse_narrative_checkpoint_json_str,
    parse_narrative_checkpoint_ron_bytes, parse_narrative_checkpoint_ron_str,
    to_canonical_narrative_checkpoint_json, to_canonical_narrative_checkpoint_json_into,
    to_canonical_narrative_checkpoint_ron, to_canonical_narrative_checkpoint_ron_into,
    validate_narrative_id,
};
pub use narrative_dialogue_state_store::{
    NARRATIVE_DIALOGUE_STATE_ACTIVE_FILE_NAME, NARRATIVE_DIALOGUE_STATE_BACKUP_SUFFIX,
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
    NARRATIVE_DIALOGUE_STATE_TEMP_SUFFIX, NarrativeDialogueDiffKind, NarrativeDialogueStateDiff,
    NarrativeDialogueStateFaultInjection, NarrativeDialogueStateQuarantineRecord,
    NarrativeDialogueStateRecoveryReport, NarrativeDialogueStateRecoverySource,
    NarrativeDialogueStateRollbackReport, NarrativeDialogueStateSafeLoadOutcome,
    NarrativeDialogueStateSaveReport, NarrativeDialogueStateSnapshot,
    NarrativeDialogueStateSnapshotSummary, NarrativeDialogueStateStore,
    NarrativeDialogueStateStoreConfig, NarrativeDialogueStateStoreError, NarrativeDialogueVarValue,
    NarrativeDialogueVariableDiff, diff_narrative_dialogue_state_snapshots,
    parse_narrative_dialogue_state_snapshot_json_bytes,
    parse_narrative_dialogue_state_snapshot_json_str,
    parse_narrative_dialogue_state_snapshot_ron_bytes,
    parse_narrative_dialogue_state_snapshot_ron_str,
    to_canonical_narrative_dialogue_state_snapshot_json,
    to_canonical_narrative_dialogue_state_snapshot_json_into,
    to_canonical_narrative_dialogue_state_snapshot_ron,
    to_canonical_narrative_dialogue_state_snapshot_ron_into, validate_dialogue_identifier,
};
pub use narrative_media_bundle_store::{
    NARRATIVE_MEDIA_BUNDLE_ACTIVE_FILE_NAME, NARRATIVE_MEDIA_BUNDLE_BACKUP_SUFFIX,
    NARRATIVE_MEDIA_BUNDLE_BPS_SCALE, NARRATIVE_MEDIA_BUNDLE_CATALOG_DIGEST_DOMAIN,
    NARRATIVE_MEDIA_BUNDLE_DEFAULT_MAX_HISTORY, NARRATIVE_MEDIA_BUNDLE_DEFAULT_MAX_QUARANTINE,
    NARRATIVE_MEDIA_BUNDLE_DIFF_DIGEST_DOMAIN, NARRATIVE_MEDIA_BUNDLE_FILE_EXTENSION,
    NARRATIVE_MEDIA_BUNDLE_HISTORY_DIR_NAME, NARRATIVE_MEDIA_BUNDLE_MAX_ENTRIES,
    NARRATIVE_MEDIA_BUNDLE_MAX_HISTORY_LIMIT, NARRATIVE_MEDIA_BUNDLE_MAX_ID_LEN,
    NARRATIVE_MEDIA_BUNDLE_MAX_LOCALES, NARRATIVE_MEDIA_BUNDLE_MAX_MOUNT_ID_LEN,
    NARRATIVE_MEDIA_BUNDLE_MAX_PAYLOAD_BYTES, NARRATIVE_MEDIA_BUNDLE_MAX_QUARANTINE_LIMIT,
    NARRATIVE_MEDIA_BUNDLE_QUARANTINE_DIR_NAME, NARRATIVE_MEDIA_BUNDLE_QUARANTINE_SUFFIX,
    NARRATIVE_MEDIA_BUNDLE_SNAPSHOT_DIGEST_DOMAIN, NARRATIVE_MEDIA_BUNDLE_SNAPSHOT_SCHEMA_VERSION,
    NARRATIVE_MEDIA_BUNDLE_STORE_DIR_NAME, NARRATIVE_MEDIA_BUNDLE_TEMP_SUFFIX,
    NarrativeMediaAuditStatus, NarrativeMediaBundleAuditDiff, NarrativeMediaBundleAuditSummary,
    NarrativeMediaBundleDiff, NarrativeMediaBundleFaultInjection,
    NarrativeMediaBundleQuarantineRecord, NarrativeMediaBundleRecoveryReport,
    NarrativeMediaBundleRecoverySource, NarrativeMediaBundleRollbackReport,
    NarrativeMediaBundleSafeLoadOutcome, NarrativeMediaBundleSaveReport,
    NarrativeMediaBundleSnapshot, NarrativeMediaBundleSnapshotSummary, NarrativeMediaBundleStore,
    NarrativeMediaBundleStoreConfig, NarrativeMediaBundleStoreError, NarrativeMediaDiffKind,
    NarrativeMediaEntryDiff, NarrativeMediaEntrySummary, NarrativeMediaLayerTier,
    NarrativeMediaLocaleCoverageDiff, NarrativeMediaLocaleMetrics, NarrativeMediaOrigin,
    diff_narrative_media_bundle_snapshots, parse_narrative_media_bundle_snapshot_json_bytes,
    parse_narrative_media_bundle_snapshot_json_str,
    parse_narrative_media_bundle_snapshot_ron_bytes, parse_narrative_media_bundle_snapshot_ron_str,
    to_canonical_narrative_media_bundle_snapshot_json,
    to_canonical_narrative_media_bundle_snapshot_json_into,
    to_canonical_narrative_media_bundle_snapshot_ron,
    to_canonical_narrative_media_bundle_snapshot_ron_into, validate_narrative_media_virtual_path,
};
pub use narrative_media_delta_patch_store::{
    NARRATIVE_MEDIA_DELTA_PATCH_ACTIVE_FILE_NAME, NARRATIVE_MEDIA_DELTA_PATCH_BACKUP_SUFFIX,
    NARRATIVE_MEDIA_DELTA_PATCH_BPS_SCALE, NARRATIVE_MEDIA_DELTA_PATCH_DEFAULT_MAX_HISTORY,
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
    NARRATIVE_MEDIA_DELTA_PATCH_SCHEMA_VERSION, NARRATIVE_MEDIA_DELTA_PATCH_STORE_DIR_NAME,
    NARRATIVE_MEDIA_DELTA_PATCH_TEMP_SUFFIX, NarrativeMediaAssetVariantDelta,
    NarrativeMediaDeltaAssetVariantKind, NarrativeMediaDeltaAuditFinding,
    NarrativeMediaDeltaAuditStatus, NarrativeMediaDeltaLayerTier, NarrativeMediaDeltaOpKind,
    NarrativeMediaDeltaPatchDiff, NarrativeMediaDeltaPatchDiffKind,
    NarrativeMediaDeltaPatchFaultInjection, NarrativeMediaDeltaPatchQuarantineRecord,
    NarrativeMediaDeltaPatchRecoveryReport, NarrativeMediaDeltaPatchRecoverySource,
    NarrativeMediaDeltaPatchRollbackReport, NarrativeMediaDeltaPatchSafeLoadOutcome,
    NarrativeMediaDeltaPatchSaveReport, NarrativeMediaDeltaPatchSnapshot,
    NarrativeMediaDeltaPatchStore, NarrativeMediaDeltaPatchStoreConfig,
    NarrativeMediaDeltaPatchStoreError, NarrativeMediaDeltaPatchSummary,
    NarrativeMediaDeltaPreflightAudit, NarrativeMediaLocaleCoverageDelta,
    NarrativeMediaLocaleCoverageDeltaDiff, NarrativeMediaSubtitleTrackDelta,
    NarrativeMediaTrackDeltaDiff, NarrativeMediaVariantDeltaDiff,
    NarrativeMediaVoiceoverTrackDelta, compute_narrative_media_coverage_bps,
    diff_narrative_media_delta_patch_snapshots,
    parse_narrative_media_delta_patch_snapshot_json_bytes,
    parse_narrative_media_delta_patch_snapshot_json_str,
    parse_narrative_media_delta_patch_snapshot_ron_bytes,
    parse_narrative_media_delta_patch_snapshot_ron_str,
    to_canonical_narrative_media_delta_patch_snapshot_json,
    to_canonical_narrative_media_delta_patch_snapshot_json_into,
    to_canonical_narrative_media_delta_patch_snapshot_ron,
    to_canonical_narrative_media_delta_patch_snapshot_ron_into,
    validate_narrative_media_delta_patch_id, validate_narrative_media_delta_virtual_path,
};
pub use prefab_guard::{
    PrefabCycleReport, PrefabDepthPolicy, PrefabDepthViolation, PrefabGraphAnalysis,
    PrefabReferenceEdge, analyze_prefab_library, guard_scene_prefab_instantiation,
};
pub use prefab_override::{
    OverrideOperation, OverrideTargetPath, PrefabOverrideEntry, PrefabOverridePatch,
};
pub use save::{
    BatchTransactionalMigrationReport, LoadedSave, MigrationChainDiagnostic,
    MigrationDiagnosticKind, MigrationOutcome, MigrationPlan, MigrationRegistry, MigrationReport,
    MigrationStepReport, MigrationValidationReport, SaveCodec, SaveData, SchemaMigrator,
    SubSchemaBundle, SubSchemaPolicy, TransactionalSaveMigrator, VersionedSubPayload,
    list_pre_migrate_archives,
};
pub use scene::{
    ComponentData, ComponentOverride, FieldOverride, MAX_PREFAB_INHERITANCE_DEPTH, NodeOverride,
    PREFAB_SCHEMA_VERSION, PrefabInstance, PrefabLibrary, PrefabTemplate, PropertyValue,
    ResolvedNode, ResolvedScene, RonDocumentMigrator, SCENE_SCHEMA_VERSION, SceneDocument,
    SceneNode, SceneTransform, extract_ron_schema_version,
};
pub use scene_patch::{
    ComponentPatch, NodeFieldPatch, PrefabInstancePatch, PrefabPropagationResult, PropertyPatch,
    ResolvedNodeChange, SceneNodePatch, ScenePatch, ScenePatchSummary, ValueChange,
    ValueEntryPatch, extract_prefab_instance_overrides, propagate_prefab_library_update,
};
pub use scene_scope::{
    PersistenceScope, ProtectedDetachEntry, SceneScopeError, SceneScopedPersistentRegistry,
    SceneUnloadPlan,
};
pub use scene_streaming::{
    CellCoord, SceneStreamingController, StreamingAnchor, StreamingBudgetPolicy,
    StreamingCellDescriptor, StreamingCellId, StreamingCellState, StreamingError,
    StreamingPlanStep, StreamingRegionId, StreamingTickScratch, StreamingTransitionEvent,
    StreamingTransitionReason,
};
pub use slot_manager::{
    AutosaveRing, AutosaveRotationReport, DEFAULT_AUTOSAVE_PREFIX, MAX_MIGRATION_ARCHIVES_PER_SLOT,
    MAX_QUARANTINE_FILES, MIGRATIONS_ARCHIVE_DIR_NAME, ModCheckedSlotLoadOutcome,
    QUARANTINE_DIR_NAME, QuarantineDiagnosticRecord, SLOT_ACTIVE_MODS_DIGEST_TAG, SLOT_KIND_TAG,
    SLOT_LOGICAL_VERSION_TAG, SLOT_MIGRATED_FROM_TAG, SLOT_MIGRATION_PATH_TAG, SaveSlotKind,
    SaveSlotManager, SaveSlotMeta, SlotHealReport, SlotHealth, SlotLoadSelfHealOutcome,
    SlotRecoveryAdvice, SlotSelfHealAction, SlotSelfHealEvent, SlotVerificationEntry,
    SlotVerificationSummary, TransactionalMigrationReport,
};
pub use storage::{
    AppStoragePaths, AtomicWriteReport, BACKUP_FILE_SUFFIX, DEFAULT_DIR_LOCK_MAX_ATTEMPTS,
    DEFAULT_DIR_LOCK_RETRY_BACKOFF_MS, LoadRecoveryOutcome, PRIMARY_BACKUP_FILE_SUFFIX, ReadSource,
    RecoveryStatus, SAVE_DIR_LOCK_FILE_NAME, SAVE_FILE_EXTENSION, SECONDARY_BACKUP_FILE_SUFFIX,
    SaveDirLock, SaveSlotStore, SlotPeekOutcome, SlotReadOutcome, TEMP_FILE_SUFFIX,
    atomic_write_with_backup, backup_path_for, cleanup_stale_temp_files, load_with_backup_fallback,
    lock_path_for, primary_backup_path_for, secondary_backup_path_for, temp_path_for,
    validate_slot_name,
};
pub use value_bridge::{
    ENUM_VARIANT_KEY, MAX_EXACT_F64_INT, MAX_EXACT_F64_UINT, ValueConversionError,
    f64_to_f32_finite, f64_to_i32_exact, f64_to_i64_exact, f64_to_u32_exact, f64_to_u64_exact,
    f64_to_usize_exact, validate_quat_components,
};

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PersistSubsystem;

#[cfg(test)]
mod tests {
    use super::PersistSubsystem;

    #[test]
    fn subsystem_skeleton_compiles_headless() {
        let _subsystem = PersistSubsystem;
        let clock = unbound_engine_core::FixedTimestepClock::default();
        assert!(clock.fixed_dt() > 0.0);
    }
}

use std::process::ExitCode;

use unbound_engine_hub::{EXIT_INVALID_ARGS, HubError};

fn main() -> ExitCode {
    let raw_os_args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    let wants_json = raw_os_args
        .iter()
        .any(|arg| arg.to_str().is_some_and(|s| s == "--json"));

    let mut utf8_args = Vec::with_capacity(raw_os_args.len());
    for os_arg in raw_os_args {
        match os_arg.into_string() {
            Ok(arg) => utf8_args.push(arg),
            Err(_) => {
                if wants_json {
                    println!(
                        "{{\n  \"command\": \"hub\",\n  \"error_code\": \"NON_UTF8_ARGUMENT\",\n  \"exit_code\": {EXIT_INVALID_ARGS},\n  \"message\": \"CLI arguments must be valid UTF-8\",\n  \"status\": \"failed\"\n}}"
                    );
                } else {
                    eprintln!("error: CLI arguments must be valid UTF-8");
                }
                return ExitCode::from(EXIT_INVALID_ARGS);
            }
        }
    }

    match unbound_engine_hub::run_hub_args(utf8_args) {
        Ok(output) => {
            println!("{output}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            let code = err.exit_code();
            if let Some(json_report) = structured_json_report(&err) {
                println!("{json_report}");
            } else if let HubError::AssetGcAuditPassed { report, .. }
            | HubError::AssetGcAuditViolation { report, .. }
            | HubError::ModI18nGatePassed { report, .. }
            | HubError::ModI18nGateViolation { report, .. }
            | HubError::SaveMigrationAuditGraphViolation { report, .. }
            | HubError::SaveMigrationAuditFixtureFailed { report, .. } = &err
            {
                println!("{report}");
            } else {
                eprintln!("error: {err}");
            }
            ExitCode::from(code)
        }
    }
}

fn structured_json_report(err: &HubError) -> Option<&str> {
    match err {
        HubError::DoctorFailed { report, .. }
        | HubError::ValidationFailed { report, .. }
        | HubError::ScaffoldFailed { report, .. }
        | HubError::ReplayFailed { report, .. }
        | HubError::ReplayDiverged { report, .. }
        | HubError::ReplayModMismatch { report, .. }
        | HubError::BundleFailed { report, .. }
        | HubError::BundleChanged { report, .. }
        | HubError::StressDeterminismFailed { report, .. }
        | HubError::StressThresholdFailed { report, .. }
        | HubError::StressExecutionFailed { report, .. }
        | HubError::PackageFailed { report, .. }
        | HubError::PackageTampered { report, .. }
        | HubError::NavBakeFailed { report, .. }
        | HubError::NavVerifyFailed { report, .. }
        | HubError::CrashInspectFailed { report, .. }
        | HubError::CrashInspectMismatch { report, .. }
        | HubError::CtlFailed { report, .. }
        | HubError::CtlRpcError { report, .. }
        | HubError::ModInvalid { report, .. }
        | HubError::ModTampered { report, .. }
        | HubError::ModAuditConflict { report, .. }
        | HubError::QaFarmMatrixFailed { report, .. }
        | HubError::QaFarmBisectFailed { report, .. }
        | HubError::QaFarmConfigInvalid { report, .. }
        | HubError::CasCorrupted { report, .. }
        | HubError::CasGcFailed { report, .. }
        | HubError::ReloadPlanFailed { report, .. }
        | HubError::AnimCheckFailed { report, .. }
        | HubError::I18nAuditFailed { report, .. }
        | HubError::I18nFailed { report, .. }
        | HubError::ModOverlayConflict { report, .. }
        | HubError::ModOverlayOwnerFlip { report, .. }
        | HubError::ModOverlayFailed { report, .. }
        | HubError::ModMigrationMissing { report, .. }
        | HubError::ModMigrationBreaking { report, .. }
        | HubError::ModMigrationFailed { report, .. }
        | HubError::ModResolveError { report, .. }
        | HubError::ModResolveWarning { report, .. }
        | HubError::ModResolveFailed { report, .. }
        | HubError::ModI18nConflict { report, .. }
        | HubError::ModI18nPlaceholderMismatch { report, .. }
        | HubError::ModI18nMissing { report, .. }
        | HubError::ModI18nFailed { report, .. }
        | HubError::I18nDeltaBaseDrift { report, .. }
        | HubError::I18nDeltaConflict { report, .. }
        | HubError::I18nDeltaRolledBack { report, .. }
        | HubError::I18nDeltaRecoveryFailed { report, .. }
        | HubError::I18nDeltaFailed { report, .. }
        | HubError::ModQuarantineNotFound { report, .. }
        | HubError::ModQuarantineConflict { report, .. }
        | HubError::ModQuarantineCorrupted { report, .. }
        | HubError::ModQuarantineRolledBack { report, .. }
        | HubError::ModQuarantineCrashSimulated { report, .. }
        | HubError::ModQuarantineRecoveryFailed { report, .. }
        | HubError::ModQuarantineFailed { report, .. }
        | HubError::I18nFontAuditCritical { report, .. }
        | HubError::I18nFontAuditWarning { report, .. }
        | HubError::I18nFontAuditFailed { report, .. }
        | HubError::ModLockfileViolation { report, .. }
        | HubError::ModLockfileProfileDrift { report, .. }
        | HubError::ModLockfileFailed { report, .. }
        | HubError::I18nVariantAuditConflict { report, .. }
        | HubError::I18nVariantAuditCoverage { report, .. }
        | HubError::I18nVariantAuditFailed { report, .. }
        | HubError::ModDeltaBundleRejected { report, .. }
        | HubError::ModDeltaBundleChanges { report, .. }
        | HubError::ModDeltaBundleFailed { report, .. }
        | HubError::NarrativeMediaAuditRejected { report, .. }
        | HubError::NarrativeMediaResolveMissing { report, .. }
        | HubError::NarrativeMediaAuditFailed { report, .. }
        | HubError::ModSandboxAuditBlocked { report, .. }
        | HubError::ModSandboxAuditWarn { report, .. }
        | HubError::ModSandboxAuditFailed { report, .. }
        | HubError::I18nVariantStoreCorrupted { report, .. }
        | HubError::I18nVariantStoreNotFound { report, .. }
        | HubError::I18nVariantStoreFailed { report, .. }
        | HubError::NarrativeCheckpointCorrupted { report, .. }
        | HubError::NarrativeCheckpointNotFound { report, .. }
        | HubError::NarrativeCheckpointFailed { report, .. }
        | HubError::NarrativeMediaBundleCorrupted { report, .. }
        | HubError::NarrativeMediaBundleNotFound { report, .. }
        | HubError::NarrativeMediaBundleFailed { report, .. }
        | HubError::ModSandboxAttestationDenied { report, .. }
        | HubError::ModSandboxAttestationNotFound { report, .. }
        | HubError::ModSandboxAttestationFailed { report, .. }
        | HubError::NarrativeDialogueStateCorrupted { report, .. }
        | HubError::NarrativeDialogueStateNotFound { report, .. }
        | HubError::NarrativeDialogueStateFailed { report, .. }
        | HubError::I18nFontFallbackStoreCorrupted { report, .. }
        | HubError::I18nFontFallbackStoreNotFound { report, .. }
        | HubError::I18nFontFallbackStoreFailed { report, .. }
        | HubError::ModDependencyLockPatchStoreCorrupted { report, .. }
        | HubError::ModDependencyLockPatchStoreNotFound { report, .. }
        | HubError::ModDependencyLockPatchStoreFailed { report, .. }
        | HubError::I18nGlossaryTermStoreCorrupted { report, .. }
        | HubError::I18nGlossaryTermStoreNotFound { report, .. }
        | HubError::I18nGlossaryTermStoreFailed { report, .. }
        | HubError::ModCapabilityPolicyStoreCorrupted { report, .. }
        | HubError::ModCapabilityPolicyStoreNotFound { report, .. }
        | HubError::ModCapabilityPolicyStoreFailed { report, .. }
        | HubError::NarrativeMediaDeltaPatchStoreCorrupted { report, .. }
        | HubError::NarrativeMediaDeltaPatchStoreNotFound { report, .. }
        | HubError::NarrativeMediaDeltaPatchStoreFailed { report, .. }
        | HubError::ModLoadOrderDeltaPatchStoreCorrupted { report, .. }
        | HubError::ModLoadOrderDeltaPatchStoreNotFound { report, .. }
        | HubError::ModLoadOrderDeltaPatchStoreFailed { report, .. }
        | HubError::I18nVariantDeltaPatchStoreVerifyFailed { report, .. }
        | HubError::I18nVariantDeltaPatchStoreAuditViolation { report, .. }
        | HubError::I18nVariantDeltaPatchStoreIoOrFormatError { report, .. }
        | HubError::ModProfileStoreVerifyFailed { report, .. }
        | HubError::ModProfileStoreAuditViolation { report, .. }
        | HubError::ModProfileStoreIoOrFormatError { report, .. }
        | HubError::I18nLocaleCatalogDeltaPatchStoreVerifyFailed { report, .. }
        | HubError::I18nLocaleCatalogDeltaPatchStoreAuditViolation { report, .. }
        | HubError::I18nLocaleCatalogDeltaPatchStoreIoOrFormatError { report, .. }
        | HubError::ModSandboxQuotaDeltaPatchStoreVerifyFailed { report, .. }
        | HubError::ModSandboxQuotaDeltaPatchStoreAuditViolation { report, .. }
        | HubError::ModSandboxQuotaDeltaPatchStoreIoOrFormatError { report, .. }
        | HubError::ModI18nOverlayDeltaPatchStoreVerifyFailed { report, .. }
        | HubError::ModI18nOverlayDeltaPatchStoreAuditViolation { report, .. }
        | HubError::ModI18nOverlayDeltaPatchStoreIoOrFormatError { report, .. }
        | HubError::ModSandboxAttestationDeltaPatchStoreVerifyFailed { report, .. }
        | HubError::ModSandboxAttestationDeltaPatchStoreAuditViolation { report, .. }
        | HubError::ModSandboxAttestationDeltaPatchStoreIoOrFormatError { report, .. }
        | HubError::I18nFontFallbackDeltaPatchStoreVerifyFailed { report, .. }
        | HubError::I18nFontFallbackDeltaPatchStoreAuditViolation { report, .. }
        | HubError::I18nFontFallbackDeltaPatchStoreIoOrFormatError { report, .. }
        | HubError::ModProfileDeltaPatchStoreVerifyFailed { report, .. }
        | HubError::ModProfileDeltaPatchStoreAuditViolation { report, .. }
        | HubError::ModProfileDeltaPatchStoreIoOrFormatError { report, .. }
        | HubError::NarrativeDialogueDeltaPatchStoreVerifyFailed { report, .. }
        | HubError::NarrativeDialogueDeltaPatchStoreAuditViolation { report, .. }
        | HubError::NarrativeDialogueDeltaPatchStoreIoOrFormatError { report, .. }
        | HubError::ModQuarantineDeltaPatchStoreVerifyFailed { report, .. }
        | HubError::ModQuarantineDeltaPatchStoreAuditViolation { report, .. }
        | HubError::ModQuarantineDeltaPatchStoreIoOrFormatError { report, .. }
        | HubError::NarrativeQuestDeltaPatchStoreVerifyFailed { report, .. }
        | HubError::NarrativeQuestDeltaPatchStoreAuditViolation { report, .. }
        | HubError::NarrativeQuestDeltaPatchStoreIoOrFormatError { report, .. }
        | HubError::ModManifestLockfileDeltaPatchStoreVerifyFailed { report, .. }
        | HubError::ModManifestLockfileDeltaPatchStoreAuditViolation { report, .. }
        | HubError::ModManifestLockfileDeltaPatchStoreIoOrFormatError { report, .. }
        | HubError::I18nLocalePrefStoreVerifyFailed { report, .. }
        | HubError::I18nLocalePrefStoreAuditViolation { report, .. }
        | HubError::I18nLocalePrefStoreIoOrFormatError { report, .. }
        | HubError::ModSavePolicyBlocked { report, .. }
        | HubError::ModSavePolicyDegradedOrInvalid { report, .. }
        | HubError::ModSavePolicyIoOrFormatError { report, .. }
        | HubError::I18nPluralRuleDeltaPatchStoreVerifyFailed { report, .. }
        | HubError::I18nPluralRuleDeltaPatchStoreAuditViolation { report, .. }
        | HubError::I18nPluralRuleDeltaPatchStoreIoOrFormatError { report, .. }
        | HubError::ModHotReloadPlanDeltaPatchStoreVerifyFailed { report, .. }
        | HubError::ModHotReloadPlanDeltaPatchStoreAuditViolation { report, .. }
        | HubError::ModHotReloadPlanDeltaPatchStoreIoOrFormatError { report, .. }
        | HubError::I18nSubtitleTimingDeltaPatchStoreVerifyFailed { report, .. }
        | HubError::I18nSubtitleTimingDeltaPatchStoreAuditViolation { report, .. }
        | HubError::I18nSubtitleTimingDeltaPatchStoreIoOrFormatError { report, .. }
        | HubError::ModSandboxAuditStoreVerifyFailed { report, .. }
        | HubError::ModSandboxAuditStoreAuditViolation { report, .. }
        | HubError::ModSandboxAuditStoreIoOrFormatError { report, .. }
        | HubError::ReplayProfileMalformed { report, .. }
        | HubError::ReplayProfileIoError { report, .. }
        | HubError::ReplayProfileAnomaly { report, .. }
        | HubError::SnapshotDiffDetected { report, .. }
        | HubError::SnapshotDiffIoError { report, .. }
        | HubError::SnapshotDiffMalformed { report, .. }
        | HubError::ReplayVerifyInconsistent { report, .. }
        | HubError::ReplayVerifyIoError { report, .. }
        | HubError::ReplayVerifyMalformed { report, .. }
        | HubError::AssetGraphAuditViolation { report, .. }
        | HubError::AssetGraphAuditIoError { report, .. }
        | HubError::AssetGraphAuditMalformed { report, .. }
        | HubError::AssetAuditViolation { report, .. }
        | HubError::AssetAuditIoError { report, .. }
        | HubError::AssetAuditMalformed { report, .. }
        | HubError::ModCompatConflict { report, .. }
        | HubError::ModCompatIoError { report, .. }
        | HubError::ModCompatMalformed { report, .. }
        | HubError::PerfGateRegression { report, .. }
        | HubError::PerfGateSchemaMismatch { report, .. }
        | HubError::PerfGateInvalidInput { report, .. }
        | HubError::AssetGcAuditPassed { report, .. }
        | HubError::AssetGcAuditViolation { report, .. }
        | HubError::AssetGcAuditInvalidInput { report, .. }
        | HubError::ModI18nGatePassed { report, .. }
        | HubError::ModI18nGateViolation { report, .. }
        | HubError::ModI18nGateInvalidInput { report, .. }
        | HubError::SaveMigrationAuditInvalidInput { report, .. }
        | HubError::SaveMigrationAuditGraphViolation { report, .. }
        | HubError::SaveMigrationAuditFixtureFailed { report, .. }
            if report.starts_with('{') =>
        {
            Some(report.as_str())
        }
        _ => None,
    }
}

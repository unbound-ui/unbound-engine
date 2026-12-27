use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::marker::PhantomData;
use std::path::{Path, PathBuf};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::canonical_ron::{to_canonical_ron_string, verify_ron_roundtrip_stability};
use crate::diagnostics::{RonDiagnosticReport, diagnose_persist_error};
use crate::envelope::{
    ChecksumKind, DEFAULT_MAX_NESTING_DEPTH, DEFAULT_MAX_PAYLOAD_BYTES, EnvelopeFrameRef,
    EnvelopeHeader, PayloadEncoding, SlotPreview, compute_content_digest, decode_envelope_borrowed,
    decode_envelope_frame_borrowed, decode_payload, digest_to_hex_stack, encode_envelope,
    encode_envelope_with_payload_into, encode_payload, validate_payload_structure,
    verify_envelope_frame_integrity_with_limit, verify_envelope_integrity,
};
use crate::error::{PersistError, PersistResult};
use crate::id::PersistentIdGenerator;
use crate::mod_fingerprint::{
    ModCompatibilityReport, ModMismatchPolicy, ModStackFingerprint,
    check_preview_mod_compatibility,
};
use crate::slot_manager::{
    MAX_MIGRATION_ARCHIVES_PER_SLOT, MIGRATIONS_ARCHIVE_DIR_NAME, SLOT_MIGRATED_FROM_TAG,
    SLOT_MIGRATION_PATH_TAG, SaveSlotManager, TransactionalMigrationReport,
    is_non_fallback_schema_error,
};
use crate::storage::{
    ReadSource, atomic_write_with_backup, validate_slot_name, write_verified_bytes_atomic,
};

const PRE_MIGRATE_FILE_SUFFIX: &str = ".pre-migrate.ubnd";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SaveData<T> {
    pub schema_version: u32,
    pub next_persistent_id: u64,
    pub payload: T,
}

impl<T> SaveData<T> {
    #[must_use]
    pub const fn new(
        schema_version: u32,
        id_generator: &PersistentIdGenerator,
        payload: T,
    ) -> Self {
        Self {
            schema_version,
            next_persistent_id: id_generator.peek_next(),
            payload,
        }
    }

    #[must_use]
    pub const fn restore_id_generator(&self) -> PersistentIdGenerator {
        PersistentIdGenerator::from_next(self.next_persistent_id)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationPlan {
    pub from_version: u32,
    pub target_version: u32,
    pub version_path: Vec<u32>,
    pub step_labels: Vec<Option<String>>,
}

impl MigrationPlan {
    #[must_use]
    pub fn is_noop(&self) -> bool {
        self.step_labels.is_empty()
    }

    #[must_use]
    pub fn hop_count(&self) -> usize {
        self.step_labels.len()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationStepReport {
    pub from_version: u32,
    pub to_version: u32,
    pub label: Option<String>,
    pub input_bytes: usize,
    pub output_bytes: usize,
    pub input_digest: [u8; 32],
    pub output_digest: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationReport {
    pub from_version: u32,
    pub target_version: u32,
    pub encoding: PayloadEncoding,
    pub dry_run: bool,
    pub version_path: Vec<u32>,
    pub steps: Vec<MigrationStepReport>,
    pub initial_digest: [u8; 32],
    pub final_digest: [u8; 32],
}

impl MigrationReport {
    #[must_use]
    pub fn is_noop(&self) -> bool {
        self.steps.is_empty()
    }

    #[must_use]
    pub fn step_count(&self) -> usize {
        self.steps.len()
    }

    #[must_use]
    pub fn initial_digest_hex(&self) -> String {
        digest_to_hex(&self.initial_digest)
    }

    #[must_use]
    pub fn final_digest_hex(&self) -> String {
        digest_to_hex(&self.final_digest)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationOutcome {
    pub bytes: Vec<u8>,
    pub report: MigrationReport,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MigrationDiagnosticKind {
    DuplicateRegistration {
        from: u32,
    },
    CycleDetected {
        entry_version: u32,
        cycle_path: Vec<u32>,
    },
    DowngradeEdge {
        from: u32,
        to: u32,
    },
    MissingStep {
        from: u32,
        expected_to: u32,
    },
    VersionTooNew {
        found: u32,
        target: u32,
    },
    OvershootsTarget {
        from: u32,
        to: u32,
        target: u32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationChainDiagnostic {
    pub kind: MigrationDiagnosticKind,
    pub code: &'static str,
    pub message: String,
    pub suggestion: String,
}

impl fmt::Display for MigrationChainDiagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}] {} (hint: {})",
            self.code, self.message, self.suggestion
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationValidationReport {
    pub from_version: u32,
    pub target_version: u32,
    pub resolved_path: Option<Vec<u32>>,
    pub diagnostics: Vec<MigrationChainDiagnostic>,
}

impl MigrationValidationReport {
    #[must_use]
    pub fn is_ok(&self) -> bool {
        self.diagnostics.is_empty()
    }

    #[must_use]
    pub fn error_count(&self) -> usize {
        self.diagnostics.len()
    }

    #[must_use]
    pub fn contains_code(&self, code: &str) -> bool {
        self.diagnostics.iter().any(|diag| diag.code == code)
    }
}

type MigrationFn =
    Box<dyn Fn(PayloadEncoding, &[u8]) -> PersistResult<Vec<u8>> + Send + Sync + 'static>;

struct MigrationStep {
    to_version: u32,
    label: Option<String>,
    func: MigrationFn,
}

#[derive(Default)]
pub struct MigrationRegistry {
    steps: BTreeMap<u32, MigrationStep>,
    duplicate_registrations: Vec<u32>,
}

impl MigrationRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn insert_step(
        &mut self,
        from_version: u32,
        to_version: u32,
        label: Option<String>,
        func: MigrationFn,
    ) {
        if self.steps.contains_key(&from_version) {
            self.duplicate_registrations.push(from_version);
        }
        self.steps.insert(
            from_version,
            MigrationStep {
                to_version,
                label,
                func,
            },
        );
    }

    fn build_typed_step<From, To, F>(from_version: u32, to_version: u32, migrate: F) -> MigrationFn
    where
        From: DeserializeOwned,
        To: Serialize,
        F: Fn(From) -> PersistResult<To> + Send + Sync + 'static,
    {
        Box::new(move |encoding, raw_bytes| {
            let old_val: From = decode_payload(raw_bytes, encoding).map_err(|err| {
                PersistError::MigrationFailed {
                    from: from_version,
                    to: to_version,
                    message: err.to_string(),
                }
            })?;
            let new_val = migrate(old_val)?;
            encode_payload(&new_val, encoding).map_err(|err| PersistError::MigrationFailed {
                from: from_version,
                to: to_version,
                message: err.to_string(),
            })
        })
    }

    pub fn register_typed<From, To, F>(&mut self, from_version: u32, migrate: F) -> &mut Self
    where
        From: DeserializeOwned,
        To: Serialize,
        F: Fn(From) -> PersistResult<To> + Send + Sync + 'static,
    {
        let to_version = from_version.saturating_add(1);
        let step = Self::build_typed_step(from_version, to_version, migrate);
        self.insert_step(from_version, to_version, None, step);
        self
    }

    pub fn register_typed_named<From, To, F>(
        &mut self,
        from_version: u32,
        label: impl Into<String>,
        migrate: F,
    ) -> &mut Self
    where
        From: DeserializeOwned,
        To: Serialize,
        F: Fn(From) -> PersistResult<To> + Send + Sync + 'static,
    {
        let to_version = from_version.saturating_add(1);
        let step = Self::build_typed_step(from_version, to_version, migrate);
        self.insert_step(from_version, to_version, Some(label.into()), step);
        self
    }

    pub fn try_register_typed<From, To, F>(
        &mut self,
        from_version: u32,
        to_version: u32,
        migrate: F,
    ) -> PersistResult<&mut Self>
    where
        From: DeserializeOwned,
        To: Serialize,
        F: Fn(From) -> PersistResult<To> + Send + Sync + 'static,
    {
        if self.steps.contains_key(&from_version) {
            return Err(PersistError::DuplicateMigration { from: from_version });
        }
        if to_version == from_version {
            return Err(PersistError::MigrationCycle {
                version: from_version,
            });
        }
        if to_version < from_version {
            return Err(PersistError::MigrationDowngrade {
                from: from_version,
                to: to_version,
            });
        }
        let step = Self::build_typed_step(from_version, to_version, migrate);
        self.steps.insert(
            from_version,
            MigrationStep {
                to_version,
                label: None,
                func: step,
            },
        );
        Ok(self)
    }

    pub fn try_register_typed_named<From, To, F>(
        &mut self,
        from_version: u32,
        to_version: u32,
        label: impl Into<String>,
        migrate: F,
    ) -> PersistResult<&mut Self>
    where
        From: DeserializeOwned,
        To: Serialize,
        F: Fn(From) -> PersistResult<To> + Send + Sync + 'static,
    {
        if self.steps.contains_key(&from_version) {
            return Err(PersistError::DuplicateMigration { from: from_version });
        }
        if to_version == from_version {
            return Err(PersistError::MigrationCycle {
                version: from_version,
            });
        }
        if to_version < from_version {
            return Err(PersistError::MigrationDowngrade {
                from: from_version,
                to: to_version,
            });
        }
        let step = Self::build_typed_step(from_version, to_version, migrate);
        self.steps.insert(
            from_version,
            MigrationStep {
                to_version,
                label: Some(label.into()),
                func: step,
            },
        );
        Ok(self)
    }

    pub fn register_raw<F>(&mut self, from_version: u32, migrate: F) -> &mut Self
    where
        F: Fn(PayloadEncoding, &[u8]) -> PersistResult<Vec<u8>> + Send + Sync + 'static,
    {
        let to_version = from_version.saturating_add(1);
        self.insert_step(from_version, to_version, None, Box::new(migrate));
        self
    }

    pub fn register_raw_named<F>(
        &mut self,
        from_version: u32,
        label: impl Into<String>,
        migrate: F,
    ) -> &mut Self
    where
        F: Fn(PayloadEncoding, &[u8]) -> PersistResult<Vec<u8>> + Send + Sync + 'static,
    {
        let to_version = from_version.saturating_add(1);
        self.insert_step(
            from_version,
            to_version,
            Some(label.into()),
            Box::new(migrate),
        );
        self
    }

    pub fn register_jump_raw<F>(
        &mut self,
        from_version: u32,
        to_version: u32,
        migrate: F,
    ) -> &mut Self
    where
        F: Fn(PayloadEncoding, &[u8]) -> PersistResult<Vec<u8>> + Send + Sync + 'static,
    {
        self.insert_step(from_version, to_version, None, Box::new(migrate));
        self
    }

    pub fn try_register_raw<F>(
        &mut self,
        from_version: u32,
        to_version: u32,
        migrate: F,
    ) -> PersistResult<&mut Self>
    where
        F: Fn(PayloadEncoding, &[u8]) -> PersistResult<Vec<u8>> + Send + Sync + 'static,
    {
        if self.steps.contains_key(&from_version) {
            return Err(PersistError::DuplicateMigration { from: from_version });
        }
        if to_version == from_version {
            return Err(PersistError::MigrationCycle {
                version: from_version,
            });
        }
        if to_version < from_version {
            return Err(PersistError::MigrationDowngrade {
                from: from_version,
                to: to_version,
            });
        }
        self.steps.insert(
            from_version,
            MigrationStep {
                to_version,
                label: None,
                func: Box::new(migrate),
            },
        );
        Ok(self)
    }

    pub fn try_register_raw_named<F>(
        &mut self,
        from_version: u32,
        to_version: u32,
        label: impl Into<String>,
        migrate: F,
    ) -> PersistResult<&mut Self>
    where
        F: Fn(PayloadEncoding, &[u8]) -> PersistResult<Vec<u8>> + Send + Sync + 'static,
    {
        if self.steps.contains_key(&from_version) {
            return Err(PersistError::DuplicateMigration { from: from_version });
        }
        if to_version == from_version {
            return Err(PersistError::MigrationCycle {
                version: from_version,
            });
        }
        if to_version < from_version {
            return Err(PersistError::MigrationDowngrade {
                from: from_version,
                to: to_version,
            });
        }
        self.steps.insert(
            from_version,
            MigrationStep {
                to_version,
                label: Some(label.into()),
                func: Box::new(migrate),
            },
        );
        Ok(self)
    }

    #[must_use]
    pub fn has_step(&self, from_version: u32) -> bool {
        self.steps.contains_key(&from_version)
    }

    #[must_use]
    pub fn target_of(&self, from_version: u32) -> Option<u32> {
        self.steps.get(&from_version).map(|step| step.to_version)
    }

    #[must_use]
    pub fn step_label(&self, from_version: u32) -> Option<&str> {
        self.steps
            .get(&from_version)
            .and_then(|step| step.label.as_deref())
    }

    fn detect_any_cycle(&self) -> PersistResult<()> {
        const INLINE_VISITED_CAP: usize = 32;
        for &start in self.steps.keys() {
            let mut inline = [0_u32; INLINE_VISITED_CAP];
            let mut inline_len = 0_usize;
            let mut overflow: Option<BTreeSet<u32>> = None;
            let mut cur = start;
            while let Some(step) = self.steps.get(&cur) {
                if inline[..inline_len].contains(&cur) {
                    return Err(PersistError::MigrationCycle { version: cur });
                }
                if inline_len < INLINE_VISITED_CAP {
                    inline[inline_len] = cur;
                    inline_len += 1;
                } else {
                    let set = overflow.get_or_insert_with(BTreeSet::new);
                    if !set.insert(cur) {
                        return Err(PersistError::MigrationCycle { version: cur });
                    }
                }
                cur = step.to_version;
            }
        }
        Ok(())
    }

    fn validate_registry_health(&self) -> PersistResult<()> {
        if let Some(&dup) = self.duplicate_registrations.first() {
            return Err(PersistError::DuplicateMigration { from: dup });
        }
        self.detect_any_cycle()
    }

    pub fn plan_chain(
        &self,
        from_version: u32,
        target_version: u32,
    ) -> PersistResult<MigrationPlan> {
        self.validate_registry_health()?;

        if from_version > target_version {
            return Err(PersistError::VersionTooNew {
                found: from_version,
                current: target_version,
            });
        }

        let mut version_path = vec![from_version];
        let mut step_labels = Vec::new();
        let mut visited = BTreeSet::new();
        let mut version = from_version;

        while version != target_version {
            if !visited.insert(version) {
                return Err(PersistError::MigrationCycle { version });
            }
            let step = self
                .steps
                .get(&version)
                .ok_or(PersistError::MissingMigration {
                    from: version,
                    to: version.saturating_add(1),
                })?;
            if step.to_version < version {
                return Err(PersistError::MigrationDowngrade {
                    from: version,
                    to: step.to_version,
                });
            }
            if step.to_version > target_version {
                return Err(PersistError::VersionTooNew {
                    found: step.to_version,
                    current: target_version,
                });
            }
            step_labels.push(step.label.clone());
            version = step.to_version;
            version_path.push(version);
        }

        Ok(MigrationPlan {
            from_version,
            target_version,
            version_path,
            step_labels,
        })
    }

    pub fn validate_chain(
        &self,
        from_version: u32,
        target_version: u32,
    ) -> PersistResult<Vec<u32>> {
        self.plan_chain(from_version, target_version)
            .map(|plan| plan.version_path)
    }

    pub fn validate_contiguous_range(
        &self,
        min_version: u32,
        target_version: u32,
    ) -> PersistResult<()> {
        if let Some(&dup) = self.duplicate_registrations.first() {
            return Err(PersistError::DuplicateMigration { from: dup });
        }
        self.detect_any_cycle()?;

        if min_version > target_version {
            return Err(PersistError::VersionTooNew {
                found: min_version,
                current: target_version,
            });
        }

        for version in min_version..target_version {
            let _ = self.validate_chain(version, target_version)?;
        }
        Ok(())
    }

    #[must_use]
    pub fn diagnose_chain(
        &self,
        from_version: u32,
        target_version: u32,
    ) -> MigrationValidationReport {
        let mut diagnostics = Vec::new();

        let unique_dups: BTreeSet<u32> = self.duplicate_registrations.iter().copied().collect();
        for from in unique_dups {
            diagnostics.push(MigrationChainDiagnostic {
                kind: MigrationDiagnosticKind::DuplicateRegistration { from },
                code: "MIGRATION_DUPLICATE_STEP",
                message: format!("duplicate migration step registered for schema v{from}"),
                suggestion: format!(
                    "keep exactly one deterministic migration step starting from v{from}"
                ),
            });
        }

        let mut reported_cycle_entries = BTreeSet::new();
        for &start in self.steps.keys() {
            let mut order = Vec::new();
            let mut positions = BTreeMap::new();
            let mut cur = start;
            while let Some(step) = self.steps.get(&cur) {
                if let Some(&idx) = positions.get(&cur) {
                    let mut cycle_path = order[idx..].to_vec();
                    cycle_path.push(cur);
                    let canonical_entry = cycle_path.iter().copied().min().unwrap_or(cur);
                    if reported_cycle_entries.insert(canonical_entry) {
                        let rendered = cycle_path
                            .iter()
                            .map(|v| format!("v{v}"))
                            .collect::<Vec<_>>()
                            .join(" -> ");
                        diagnostics.push(MigrationChainDiagnostic {
                            kind: MigrationDiagnosticKind::CycleDetected {
                                entry_version: cur,
                                cycle_path,
                            },
                            code: "MIGRATION_CYCLE",
                            message: format!("migration cycle detected: {rendered}"),
                            suggestion: String::from(
                                "ensure every migration step strictly increases schema version",
                            ),
                        });
                    }
                    break;
                }
                positions.insert(cur, order.len());
                order.push(cur);
                cur = step.to_version;
            }
        }

        for (&from, step) in &self.steps {
            if step.to_version < from {
                diagnostics.push(MigrationChainDiagnostic {
                    kind: MigrationDiagnosticKind::DowngradeEdge {
                        from,
                        to: step.to_version,
                    },
                    code: "MIGRATION_DOWNGRADE",
                    message: format!(
                        "migration edge v{from} -> v{} downgrades schema version",
                        step.to_version
                    ),
                    suggestion: format!(
                        "replace v{from} -> v{} with a strictly increasing version target",
                        step.to_version
                    ),
                });
            }
        }

        if from_version > target_version {
            diagnostics.push(MigrationChainDiagnostic {
                kind: MigrationDiagnosticKind::VersionTooNew {
                    found: from_version,
                    target: target_version,
                },
                code: "MIGRATION_VERSION_TOO_NEW",
                message: format!(
                    "save schema v{from_version} is newer than target schema v{target_version}"
                ),
                suggestion: format!(
                    "upgrade runtime codec to support at least v{from_version}; never downgrade"
                ),
            });
            return MigrationValidationReport {
                from_version,
                target_version,
                resolved_path: None,
                diagnostics,
            };
        }

        let mut path = vec![from_version];
        let mut visited = BTreeSet::new();
        let mut version = from_version;
        let mut reached_target = true;

        while version != target_version {
            if !visited.insert(version) {
                reached_target = false;
                break;
            }
            let Some(step) = self.steps.get(&version) else {
                let expected_to = version.saturating_add(1);
                diagnostics.push(MigrationChainDiagnostic {
                    kind: MigrationDiagnosticKind::MissingStep {
                        from: version,
                        expected_to,
                    },
                    code: "MIGRATION_MISSING_STEP",
                    message: format!("missing migration step from v{version} to v{expected_to}"),
                    suggestion: format!(
                        "register a deterministic migration step from v{version} toward v{target_version}"
                    ),
                });
                reached_target = false;
                break;
            };
            if step.to_version <= version {
                reached_target = false;
                break;
            }
            if step.to_version > target_version {
                diagnostics.push(MigrationChainDiagnostic {
                    kind: MigrationDiagnosticKind::OvershootsTarget {
                        from: version,
                        to: step.to_version,
                        target: target_version,
                    },
                    code: "MIGRATION_OVERSHOOTS_TARGET",
                    message: format!(
                        "migration step v{version} -> v{} overshoots target v{target_version}",
                        step.to_version
                    ),
                    suggestion: format!(
                        "adjust migration target from v{version} so it lands on or before v{target_version}"
                    ),
                });
                reached_target = false;
                break;
            }
            version = step.to_version;
            path.push(version);
        }

        let resolved_path = if diagnostics.is_empty() && reached_target {
            Some(path)
        } else {
            None
        };

        MigrationValidationReport {
            from_version,
            target_version,
            resolved_path,
            diagnostics,
        }
    }

    pub fn migrate_bytes(
        &self,
        from_version: u32,
        target_version: u32,
        encoding: PayloadEncoding,
        initial_bytes: Vec<u8>,
    ) -> PersistResult<Vec<u8>> {
        self.execute_migration(from_version, target_version, encoding, initial_bytes, false)
            .map(|outcome| outcome.bytes)
    }

    pub fn migrate_bytes_with_report(
        &self,
        from_version: u32,
        target_version: u32,
        encoding: PayloadEncoding,
        initial_bytes: Vec<u8>,
    ) -> PersistResult<MigrationOutcome> {
        self.execute_migration(from_version, target_version, encoding, initial_bytes, false)
    }

    pub fn dry_run_bytes(
        &self,
        from_version: u32,
        target_version: u32,
        encoding: PayloadEncoding,
        initial_bytes: &[u8],
    ) -> PersistResult<MigrationReport> {
        self.execute_migration(
            from_version,
            target_version,
            encoding,
            initial_bytes.to_vec(),
            true,
        )
        .map(|outcome| outcome.report)
    }

    fn execute_migration(
        &self,
        from_version: u32,
        target_version: u32,
        encoding: PayloadEncoding,
        initial_bytes: Vec<u8>,
        dry_run: bool,
    ) -> PersistResult<MigrationOutcome> {
        let plan = self.plan_chain(from_version, target_version)?;
        let initial_digest = compute_content_digest(&initial_bytes);

        let mut version = from_version;
        let mut current_bytes = initial_bytes;
        let mut current_digest = initial_digest;
        let mut step_reports = Vec::with_capacity(plan.hop_count());

        while version != target_version {
            let step = self
                .steps
                .get(&version)
                .ok_or(PersistError::MissingMigration {
                    from: version,
                    to: version.saturating_add(1),
                })?;
            let input_bytes = current_bytes.len();
            let input_digest = current_digest;
            let next_bytes = (step.func)(encoding, &current_bytes)?;
            let output_bytes = next_bytes.len();
            let output_digest = compute_content_digest(&next_bytes);

            step_reports.push(MigrationStepReport {
                from_version: version,
                to_version: step.to_version,
                label: step.label.clone(),
                input_bytes,
                output_bytes,
                input_digest,
                output_digest,
            });

            current_bytes = next_bytes;
            current_digest = output_digest;
            version = step.to_version;
        }

        let final_digest = current_digest;
        Ok(MigrationOutcome {
            bytes: current_bytes,
            report: MigrationReport {
                from_version,
                target_version,
                encoding,
                dry_run,
                version_path: plan.version_path,
                steps: step_reports,
                initial_digest,
                final_digest,
            },
        })
    }
}

pub struct SchemaMigrator<'a> {
    registry: &'a MigrationRegistry,
    target_version: u32,
}

impl<'a> SchemaMigrator<'a> {
    #[must_use]
    pub const fn new(registry: &'a MigrationRegistry, target_version: u32) -> Self {
        Self {
            registry,
            target_version,
        }
    }

    #[must_use]
    pub const fn target_version(&self) -> u32 {
        self.target_version
    }

    #[must_use]
    pub const fn registry(&self) -> &'a MigrationRegistry {
        self.registry
    }

    pub fn plan(&self, from_version: u32) -> PersistResult<MigrationPlan> {
        self.registry.plan_chain(from_version, self.target_version)
    }

    pub fn validate_range(&self, min_version: u32) -> PersistResult<()> {
        self.registry
            .validate_contiguous_range(min_version, self.target_version)
    }

    pub fn dry_run_payload(
        &self,
        from_version: u32,
        encoding: PayloadEncoding,
        payload_bytes: &[u8],
    ) -> PersistResult<MigrationReport> {
        self.registry
            .dry_run_bytes(from_version, self.target_version, encoding, payload_bytes)
    }

    pub fn migrate_payload(
        &self,
        from_version: u32,
        encoding: PayloadEncoding,
        payload_bytes: Vec<u8>,
    ) -> PersistResult<MigrationOutcome> {
        self.registry.migrate_bytes_with_report(
            from_version,
            self.target_version,
            encoding,
            payload_bytes,
        )
    }

    pub fn dry_run_envelope(&self, envelope_bytes: &[u8]) -> PersistResult<MigrationReport> {
        self.dry_run_envelope_with_limit(envelope_bytes, DEFAULT_MAX_PAYLOAD_BYTES)
    }

    fn noop_report_for_borrowed(
        &self,
        header: &EnvelopeHeader,
        payload_slice: &[u8],
        dry_run: bool,
    ) -> PersistResult<MigrationReport> {
        self.registry.validate_registry_health()?;
        let digest = compute_content_digest(payload_slice);
        Ok(MigrationReport {
            from_version: header.schema_version,
            target_version: self.target_version,
            encoding: header.encoding,
            dry_run,
            version_path: vec![header.schema_version],
            steps: Vec::new(),
            initial_digest: digest,
            final_digest: digest,
        })
    }

    pub fn dry_run_envelope_with_limit(
        &self,
        envelope_bytes: &[u8],
        max_payload_bytes: usize,
    ) -> PersistResult<MigrationReport> {
        let (header, payload_slice) = decode_envelope_borrowed(envelope_bytes, max_payload_bytes)?;
        if header.schema_version == self.target_version {
            let report = self.noop_report_for_borrowed(&header, payload_slice, true)?;
            validate_payload_structure(payload_slice, header.encoding, DEFAULT_MAX_NESTING_DEPTH)?;
            return Ok(report);
        }
        let outcome = self.registry.execute_migration(
            header.schema_version,
            self.target_version,
            header.encoding,
            payload_slice.to_vec(),
            true,
        )?;
        validate_payload_structure(&outcome.bytes, header.encoding, DEFAULT_MAX_NESTING_DEPTH)?;
        Ok(outcome.report)
    }

    pub fn dry_run_envelope_as<T: DeserializeOwned>(
        &self,
        envelope_bytes: &[u8],
    ) -> PersistResult<MigrationReport> {
        let (header, payload_slice) =
            decode_envelope_borrowed(envelope_bytes, DEFAULT_MAX_PAYLOAD_BYTES)?;
        if header.schema_version == self.target_version {
            let report = self.noop_report_for_borrowed(&header, payload_slice, true)?;
            let _: T = decode_payload(payload_slice, header.encoding)?;
            return Ok(report);
        }
        let outcome = self.registry.execute_migration(
            header.schema_version,
            self.target_version,
            header.encoding,
            payload_slice.to_vec(),
            true,
        )?;
        let _: T = decode_payload(&outcome.bytes, header.encoding)?;
        Ok(outcome.report)
    }

    pub fn migrate_envelope(
        &self,
        envelope_bytes: &[u8],
        checksum_kind: ChecksumKind,
    ) -> PersistResult<(Vec<u8>, MigrationReport)> {
        let (header, payload_slice) =
            decode_envelope_borrowed(envelope_bytes, DEFAULT_MAX_PAYLOAD_BYTES)?;
        if header.schema_version == self.target_version {
            let report = self.noop_report_for_borrowed(&header, payload_slice, false)?;
            let upgraded = encode_envelope(
                self.target_version,
                header.encoding,
                checksum_kind,
                &header.preview,
                payload_slice,
            )?;
            return Ok((upgraded, report));
        }
        let outcome = self.migrate_payload(
            header.schema_version,
            header.encoding,
            payload_slice.to_vec(),
        )?;
        let upgraded = encode_envelope(
            self.target_version,
            header.encoding,
            checksum_kind,
            &header.preview,
            &outcome.bytes,
        )?;
        Ok((upgraded, outcome.report))
    }

    #[must_use]
    pub fn diagnose_chain(&self, from_version: u32) -> MigrationValidationReport {
        self.registry
            .diagnose_chain(from_version, self.target_version)
    }

    #[must_use]
    pub fn diagnose_range(&self, min_version: u32) -> Vec<MigrationValidationReport> {
        if min_version > self.target_version {
            return vec![self.diagnose_chain(min_version)];
        }
        (min_version..=self.target_version)
            .map(|version| self.diagnose_chain(version))
            .collect()
    }

    pub fn migrate_envelope_as<T>(
        &self,
        envelope_bytes: &[u8],
        checksum_kind: ChecksumKind,
    ) -> PersistResult<(Vec<u8>, T, MigrationReport)>
    where
        T: Serialize + DeserializeOwned + PartialEq,
    {
        let (header, payload_slice) =
            decode_envelope_borrowed(envelope_bytes, DEFAULT_MAX_PAYLOAD_BYTES)?;
        if header.schema_version == self.target_version {
            let report = self.noop_report_for_borrowed(&header, payload_slice, false)?;
            let data: T = decode_payload(payload_slice, header.encoding)?;
            if header.encoding == PayloadEncoding::Ron {
                let _ = verify_ron_roundtrip_stability(&data, "migrated_save_payload")?;
            }
            let upgraded = encode_envelope(
                self.target_version,
                header.encoding,
                checksum_kind,
                &header.preview,
                payload_slice,
            )?;
            return Ok((upgraded, data, report));
        }
        let outcome = self.migrate_payload(
            header.schema_version,
            header.encoding,
            payload_slice.to_vec(),
        )?;
        let data: T = decode_payload(&outcome.bytes, header.encoding)?;
        if header.encoding == PayloadEncoding::Ron {
            let _ = verify_ron_roundtrip_stability(&data, "migrated_save_payload")?;
        }
        let upgraded = encode_envelope(
            self.target_version,
            header.encoding,
            checksum_kind,
            &header.preview,
            &outcome.bytes,
        )?;
        Ok((upgraded, data, outcome.report))
    }

    pub fn verify_deterministic_migration(
        &self,
        envelope_bytes: &[u8],
        iterations: usize,
    ) -> PersistResult<MigrationReport> {
        let runs = iterations.max(2);
        let baseline = self.dry_run_envelope(envelope_bytes)?;
        for _ in 1..runs {
            let candidate = self.dry_run_envelope(envelope_bytes)?;
            if candidate.final_digest != baseline.final_digest
                || candidate.steps.len() != baseline.steps.len()
                || candidate.version_path != baseline.version_path
            {
                return Err(PersistError::NonCanonicalOutput {
                    context: String::from("schema_migration_determinism"),
                    first_digest: baseline.final_digest_hex(),
                    second_digest: candidate.final_digest_hex(),
                });
            }
            for (lhs, rhs) in baseline.steps.iter().zip(candidate.steps.iter()) {
                if lhs.output_digest != rhs.output_digest || lhs.output_bytes != rhs.output_bytes {
                    return Err(PersistError::NonCanonicalOutput {
                        context: format!(
                            "schema_migration_step_v{}_to_v{}",
                            lhs.from_version, lhs.to_version
                        ),
                        first_digest: digest_to_hex(&lhs.output_digest),
                        second_digest: digest_to_hex(&rhs.output_digest),
                    });
                }
            }
        }
        Ok(baseline)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedSave<T> {
    pub header: EnvelopeHeader,
    pub data: T,
    pub migrated_from: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModCheckedLoadedSave<T> {
    pub loaded: LoadedSave<T>,
    pub mod_report: ModCompatibilityReport,
}

pub struct SaveCodec<T> {
    current_version: u32,
    default_encoding: PayloadEncoding,
    default_checksum: ChecksumKind,
    migrations: MigrationRegistry,
    marker: PhantomData<fn() -> T>,
}

impl<T> SaveCodec<T>
where
    T: Serialize + DeserializeOwned,
{
    #[must_use]
    pub fn new(
        current_version: u32,
        default_encoding: PayloadEncoding,
        default_checksum: ChecksumKind,
    ) -> Self {
        Self {
            current_version,
            default_encoding,
            default_checksum,
            migrations: MigrationRegistry::new(),
            marker: PhantomData,
        }
    }

    #[must_use]
    pub const fn current_version(&self) -> u32 {
        self.current_version
    }

    #[must_use]
    pub fn migrations(&self) -> &MigrationRegistry {
        &self.migrations
    }

    pub fn migrations_mut(&mut self) -> &mut MigrationRegistry {
        &mut self.migrations
    }

    #[must_use]
    pub fn migrator(&self) -> SchemaMigrator<'_> {
        SchemaMigrator::new(&self.migrations, self.current_version)
    }

    pub fn validate_migrations(&self, min_supported_version: u32) -> PersistResult<()> {
        self.migrations
            .validate_contiguous_range(min_supported_version, self.current_version)
    }

    pub fn dry_run_decode(&self, bytes: &[u8]) -> PersistResult<MigrationReport> {
        self.migrator().dry_run_envelope_as::<T>(bytes)
    }

    pub fn encode(&self, data: &T, preview: &SlotPreview) -> PersistResult<Vec<u8>> {
        self.encode_with(data, preview, self.default_encoding, self.default_checksum)
    }

    pub fn encode_with_mod_fingerprint(
        &self,
        data: &T,
        preview: &SlotPreview,
        fingerprint: &ModStackFingerprint,
    ) -> PersistResult<Vec<u8>> {
        let mut stamped = preview.clone();
        fingerprint.stamp_into_preview(&mut stamped)?;
        self.encode(data, &stamped)
    }

    pub fn encode_into(
        &self,
        data: &T,
        preview: &SlotPreview,
        out: &mut Vec<u8>,
    ) -> PersistResult<()> {
        self.encode_with_into(
            data,
            preview,
            self.default_encoding,
            self.default_checksum,
            out,
        )
    }

    pub fn encode_with(
        &self,
        data: &T,
        preview: &SlotPreview,
        encoding: PayloadEncoding,
        checksum_kind: ChecksumKind,
    ) -> PersistResult<Vec<u8>> {
        let mut out = Vec::new();
        self.encode_with_into(data, preview, encoding, checksum_kind, &mut out)?;
        Ok(out)
    }

    pub fn encode_with_into(
        &self,
        data: &T,
        preview: &SlotPreview,
        encoding: PayloadEncoding,
        checksum_kind: ChecksumKind,
        out: &mut Vec<u8>,
    ) -> PersistResult<()> {
        encode_envelope_with_payload_into(
            self.current_version,
            encoding,
            checksum_kind,
            preview,
            data,
            out,
        )
    }

    pub fn decode(&self, bytes: &[u8]) -> PersistResult<LoadedSave<T>> {
        self.decode_with_limit(bytes, DEFAULT_MAX_PAYLOAD_BYTES)
    }

    pub fn decode_with_mod_check(
        &self,
        bytes: &[u8],
        expected_mods: Option<&ModStackFingerprint>,
        policy: ModMismatchPolicy,
    ) -> PersistResult<ModCheckedLoadedSave<T>> {
        self.decode_with_limit_and_mod_check(
            bytes,
            DEFAULT_MAX_PAYLOAD_BYTES,
            expected_mods,
            policy,
        )
    }

    pub fn decode_with_limit_and_mod_check(
        &self,
        bytes: &[u8],
        max_payload_bytes: usize,
        expected_mods: Option<&ModStackFingerprint>,
        policy: ModMismatchPolicy,
    ) -> PersistResult<ModCheckedLoadedSave<T>> {
        let (header, payload_slice) = decode_envelope_borrowed(bytes, max_payload_bytes)?;
        let mod_report = check_preview_mod_compatibility(&header.preview, expected_mods, policy)?;
        let original_version = header.schema_version;

        if original_version > self.current_version {
            return Err(PersistError::VersionTooNew {
                found: original_version,
                current: self.current_version,
            });
        }

        if original_version == self.current_version {
            self.migrations.validate_registry_health()?;
            let data: T = decode_payload(payload_slice, header.encoding)?;
            return Ok(ModCheckedLoadedSave {
                loaded: LoadedSave {
                    header,
                    data,
                    migrated_from: None,
                },
                mod_report,
            });
        }

        let migrated_bytes = self.migrations.migrate_bytes(
            original_version,
            self.current_version,
            header.encoding,
            payload_slice.to_vec(),
        )?;
        let data: T = decode_payload(&migrated_bytes, header.encoding)?;
        Ok(ModCheckedLoadedSave {
            loaded: LoadedSave {
                header,
                data,
                migrated_from: Some(original_version),
            },
            mod_report,
        })
    }

    pub fn decode_with_report(
        &self,
        bytes: &[u8],
    ) -> PersistResult<(LoadedSave<T>, MigrationReport)> {
        self.decode_with_limit_and_report(bytes, DEFAULT_MAX_PAYLOAD_BYTES)
    }

    pub fn verify_deterministic_roundtrip(
        &self,
        data: &T,
        preview: &SlotPreview,
    ) -> PersistResult<[u8; 32]> {
        let mut first = Vec::new();
        let mut second = Vec::new();
        self.verify_deterministic_roundtrip_into(data, preview, &mut first, &mut second)
    }

    pub fn verify_deterministic_roundtrip_into(
        &self,
        data: &T,
        preview: &SlotPreview,
        first_buf: &mut Vec<u8>,
        second_buf: &mut Vec<u8>,
    ) -> PersistResult<[u8; 32]> {
        self.encode_into(data, preview, first_buf)?;
        let (_, first_digest) =
            verify_envelope_frame_integrity_with_limit(first_buf, DEFAULT_MAX_PAYLOAD_BYTES)?;
        let loaded = self.decode(first_buf)?;
        self.encode_into(&loaded.data, &loaded.header.preview, second_buf)?;
        let (_, second_digest) =
            verify_envelope_frame_integrity_with_limit(second_buf, DEFAULT_MAX_PAYLOAD_BYTES)?;
        if first_buf != second_buf || first_digest != second_digest {
            return Err(PersistError::NonCanonicalOutput {
                context: String::from("save_codec_roundtrip"),
                first_digest: digest_to_hex(&first_digest),
                second_digest: digest_to_hex(&second_digest),
            });
        }
        Ok(first_digest)
    }

    pub fn decode_payload_borrowed_with_limit<'a>(
        &self,
        bytes: &'a [u8],
        max_payload_bytes: usize,
    ) -> PersistResult<(EnvelopeFrameRef<'a>, T)> {
        let frame = decode_envelope_frame_borrowed(bytes, max_payload_bytes)?;
        let original_version = frame.schema_version;

        if original_version > self.current_version {
            return Err(PersistError::VersionTooNew {
                found: original_version,
                current: self.current_version,
            });
        }

        if original_version == self.current_version {
            self.migrations.validate_registry_health()?;
            let data: T = decode_payload(frame.payload_bytes, frame.encoding)?;
            return Ok((frame, data));
        }

        let migrated_bytes = self.migrations.migrate_bytes(
            original_version,
            self.current_version,
            frame.encoding,
            frame.payload_bytes.to_vec(),
        )?;
        let data: T = decode_payload(&migrated_bytes, frame.encoding)?;
        Ok((frame, data))
    }

    pub fn verify_deterministic_migration(
        &self,
        envelope_bytes: &[u8],
        iterations: usize,
    ) -> PersistResult<MigrationReport> {
        let report = self
            .migrator()
            .verify_deterministic_migration(envelope_bytes, iterations)?;
        let _ = self.decode(envelope_bytes)?;
        Ok(report)
    }

    pub fn decode_with_limit(
        &self,
        bytes: &[u8],
        max_payload_bytes: usize,
    ) -> PersistResult<LoadedSave<T>> {
        let (header, payload_slice) = decode_envelope_borrowed(bytes, max_payload_bytes)?;
        let original_version = header.schema_version;

        if original_version > self.current_version {
            return Err(PersistError::VersionTooNew {
                found: original_version,
                current: self.current_version,
            });
        }

        if original_version == self.current_version {
            self.migrations.validate_registry_health()?;
            let data: T = decode_payload(payload_slice, header.encoding)?;
            return Ok(LoadedSave {
                header,
                data,
                migrated_from: None,
            });
        }

        let migrated_bytes = self.migrations.migrate_bytes(
            original_version,
            self.current_version,
            header.encoding,
            payload_slice.to_vec(),
        )?;
        let data: T = decode_payload(&migrated_bytes, header.encoding)?;
        Ok(LoadedSave {
            header,
            data,
            migrated_from: Some(original_version),
        })
    }

    fn decode_with_limit_and_report(
        &self,
        bytes: &[u8],
        max_payload_bytes: usize,
    ) -> PersistResult<(LoadedSave<T>, MigrationReport)> {
        let (header, payload_slice) = decode_envelope_borrowed(bytes, max_payload_bytes)?;
        let original_version = header.schema_version;

        if original_version > self.current_version {
            return Err(PersistError::VersionTooNew {
                found: original_version,
                current: self.current_version,
            });
        }

        if original_version == self.current_version {
            self.migrations.validate_registry_health()?;
            let data: T = decode_payload(payload_slice, header.encoding)?;
            let digest = compute_content_digest(payload_slice);
            let report = MigrationReport {
                from_version: original_version,
                target_version: self.current_version,
                encoding: header.encoding,
                dry_run: false,
                version_path: vec![original_version],
                steps: Vec::new(),
                initial_digest: digest,
                final_digest: digest,
            };
            return Ok((
                LoadedSave {
                    header,
                    data,
                    migrated_from: None,
                },
                report,
            ));
        }

        let outcome = self.migrations.migrate_bytes_with_report(
            original_version,
            self.current_version,
            header.encoding,
            payload_slice.to_vec(),
        )?;
        let data: T = decode_payload(&outcome.bytes, header.encoding)?;
        Ok((
            LoadedSave {
                header,
                data,
                migrated_from: Some(original_version),
            },
            outcome.report,
        ))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SubSchemaPolicy {
    FailFast,
    PreserveOpaque,
}

mod payload_encoding_serde {
    use serde::{Deserialize, Deserializer, Serializer};

    use crate::envelope::PayloadEncoding;

    pub fn serialize<S>(value: &PayloadEncoding, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let tag = match value {
            PayloadEncoding::Ron => "Ron",
            PayloadEncoding::MsgPackNamed => "MsgPackNamed",
        };
        serializer.serialize_str(tag)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<PayloadEncoding, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        match raw.as_str() {
            "Ron" => Ok(PayloadEncoding::Ron),
            "MsgPackNamed" => Ok(PayloadEncoding::MsgPackNamed),
            other => Err(serde::de::Error::custom(format!(
                "unknown payload encoding: {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VersionedSubPayload {
    pub namespace: String,
    pub schema_version: u32,
    #[serde(with = "payload_encoding_serde")]
    pub encoding: PayloadEncoding,
    pub payload_bytes: Vec<u8>,
    pub blake3_hex: String,
}

impl VersionedSubPayload {
    pub fn encode_typed<T: Serialize>(
        namespace: impl Into<String>,
        schema_version: u32,
        encoding: PayloadEncoding,
        value: &T,
    ) -> PersistResult<Self> {
        let namespace = namespace.into();
        if namespace.trim().is_empty() {
            return Err(PersistError::MalformedPayload(String::from(
                "sub-schema namespace must not be empty",
            )));
        }
        let payload_bytes = encode_payload(value, encoding)?;
        let digest = compute_content_digest(&payload_bytes);
        Ok(Self {
            namespace,
            schema_version,
            encoding,
            payload_bytes,
            blake3_hex: digest_to_hex(&digest),
        })
    }

    pub fn verify_integrity(&self) -> PersistResult<[u8; 32]> {
        if self.namespace.trim().is_empty() {
            return Err(PersistError::MalformedPayload(String::from(
                "sub-schema namespace must not be empty",
            )));
        }
        let actual_digest = compute_content_digest(&self.payload_bytes);
        let actual_hex_bytes = digest_to_hex_stack(&actual_digest);
        if self.blake3_hex.as_bytes() != actual_hex_bytes.as_slice() {
            return Err(PersistError::ChecksumMismatch {
                kind: ChecksumKind::Blake3,
                expected: self.blake3_hex.clone(),
                actual: digest_to_hex(&actual_digest),
            });
        }
        validate_payload_structure(
            &self.payload_bytes,
            self.encoding,
            DEFAULT_MAX_NESTING_DEPTH,
        )?;
        Ok(actual_digest)
    }

    pub fn decode_typed<T: DeserializeOwned>(&self, expected_version: u32) -> PersistResult<T> {
        let _ = self.verify_integrity()?;
        if self.schema_version > expected_version {
            return Err(PersistError::VersionTooNew {
                found: self.schema_version,
                current: expected_version,
            });
        }
        if self.schema_version < expected_version {
            return Err(PersistError::MissingMigration {
                from: self.schema_version,
                to: expected_version,
            });
        }
        decode_payload(&self.payload_bytes, self.encoding)
    }

    pub fn migrate_with(
        &self,
        migrator: &SchemaMigrator<'_>,
    ) -> PersistResult<(Self, MigrationReport)> {
        let _ = self.verify_integrity()?;
        if self.schema_version == migrator.target_version() {
            let report = migrator.dry_run_payload(
                self.schema_version,
                self.encoding,
                &self.payload_bytes,
            )?;
            return Ok((self.clone(), report));
        }
        let outcome = migrator.migrate_payload(
            self.schema_version,
            self.encoding,
            self.payload_bytes.clone(),
        )?;
        validate_payload_structure(&outcome.bytes, self.encoding, DEFAULT_MAX_NESTING_DEPTH)?;
        let digest = compute_content_digest(&outcome.bytes);
        let upgraded = Self {
            namespace: self.namespace.clone(),
            schema_version: migrator.target_version(),
            encoding: self.encoding,
            payload_bytes: outcome.bytes,
            blake3_hex: digest_to_hex(&digest),
        };
        Ok((upgraded, outcome.report))
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubSchemaBundle {
    pub entries: BTreeMap<String, VersionedSubPayload>,
}

impl SubSchemaBundle {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert_typed<T: Serialize>(
        &mut self,
        namespace: impl Into<String>,
        schema_version: u32,
        encoding: PayloadEncoding,
        value: &T,
    ) -> PersistResult<()> {
        let ns = namespace.into();
        let entry = VersionedSubPayload::encode_typed(ns.clone(), schema_version, encoding, value)?;
        self.entries.insert(ns, entry);
        Ok(())
    }

    pub fn verify_all(&self) -> PersistResult<()> {
        for (key, entry) in &self.entries {
            if key != &entry.namespace {
                return Err(PersistError::MalformedPayload(format!(
                    "sub-schema key '{key}' does not match payload namespace '{}'",
                    entry.namespace
                )));
            }
            let _ = entry.verify_integrity()?;
        }
        Ok(())
    }

    pub fn decode_namespace<T: DeserializeOwned>(
        &self,
        namespace: &str,
        expected_version: u32,
        policy: SubSchemaPolicy,
    ) -> PersistResult<Option<T>> {
        let Some(entry) = self.entries.get(namespace) else {
            return Ok(None);
        };
        if entry.namespace != namespace {
            return Err(PersistError::MalformedPayload(format!(
                "sub-schema key '{namespace}' does not match payload namespace '{}'",
                entry.namespace
            )));
        }
        let _ = entry.verify_integrity()?;
        match entry.decode_typed::<T>(expected_version) {
            Ok(decoded) => Ok(Some(decoded)),
            Err(err) => match policy {
                SubSchemaPolicy::FailFast => Err(err),
                SubSchemaPolicy::PreserveOpaque => Ok(None),
            },
        }
    }

    #[must_use]
    pub fn opaque_namespaces(&self, active_namespaces: &BTreeSet<String>) -> Vec<String> {
        self.entries
            .keys()
            .filter(|ns| !active_namespaces.contains(*ns))
            .cloned()
            .collect()
    }

    pub fn migrate_namespace(
        &mut self,
        namespace: &str,
        migrator: &SchemaMigrator<'_>,
        policy: SubSchemaPolicy,
    ) -> PersistResult<Option<MigrationReport>> {
        let Some(entry) = self.entries.get(namespace) else {
            return Ok(None);
        };
        if entry.namespace != namespace {
            return Err(PersistError::MalformedPayload(format!(
                "sub-schema key '{namespace}' does not match payload namespace '{}'",
                entry.namespace
            )));
        }
        let _ = entry.verify_integrity()?;
        match entry.migrate_with(migrator) {
            Ok((upgraded, report)) => {
                self.entries.insert(namespace.to_owned(), upgraded);
                Ok(Some(report))
            }
            Err(err) => match policy {
                SubSchemaPolicy::FailFast => Err(err),
                SubSchemaPolicy::PreserveOpaque => Ok(None),
            },
        }
    }

    pub fn content_digest_hex(&self) -> PersistResult<String> {
        self.verify_all()?;
        let canonical = to_canonical_ron_string(self)?;
        let digest = compute_content_digest(canonical.as_bytes());
        Ok(digest_to_hex(&digest))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchTransactionalMigrationReport {
    pub target_version: u32,
    pub migrated: BTreeMap<String, TransactionalMigrationReport>,
    pub skipped_up_to_date: Vec<String>,
    pub failed: BTreeMap<String, String>,
}

impl BatchTransactionalMigrationReport {
    #[must_use]
    pub fn all_succeeded(&self) -> bool {
        self.failed.is_empty()
    }

    #[must_use]
    pub fn migrated_count(&self) -> usize {
        self.migrated.len()
    }

    #[must_use]
    pub fn skipped_count(&self) -> usize {
        self.skipped_up_to_date.len()
    }

    #[must_use]
    pub fn failed_count(&self) -> usize {
        self.failed.len()
    }
}

pub struct TransactionalSaveMigrator<'a, T> {
    codec: &'a SaveCodec<T>,
    max_archives_per_slot: usize,
    verify_determinism: bool,
}

impl<'a, T> TransactionalSaveMigrator<'a, T>
where
    T: Serialize + DeserializeOwned + PartialEq,
{
    #[must_use]
    pub const fn new(codec: &'a SaveCodec<T>) -> Self {
        Self {
            codec,
            max_archives_per_slot: MAX_MIGRATION_ARCHIVES_PER_SLOT,
            verify_determinism: false,
        }
    }

    #[must_use]
    pub fn with_max_archives_per_slot(mut self, max_archives: usize) -> Self {
        self.max_archives_per_slot = max_archives.max(1);
        self
    }

    #[must_use]
    pub const fn with_determinism_check(mut self, enabled: bool) -> Self {
        self.verify_determinism = enabled;
        self
    }

    #[must_use]
    pub const fn codec(&self) -> &'a SaveCodec<T> {
        self.codec
    }

    #[must_use]
    pub const fn max_archives_per_slot(&self) -> usize {
        self.max_archives_per_slot
    }

    pub fn validate_range(&self, min_supported_version: u32) -> PersistResult<()> {
        self.codec.validate_migrations(min_supported_version)
    }

    pub fn dry_run_slot(
        &self,
        manager: &SaveSlotManager,
        slot: &str,
    ) -> PersistResult<MigrationReport> {
        let (_, raw_bytes, _, report) = self.read_and_decode_slot(manager, slot)?;
        if self.verify_determinism {
            let det = self.codec.verify_deterministic_migration(&raw_bytes, 2)?;
            if det.final_digest != report.final_digest {
                return Err(PersistError::NonCanonicalOutput {
                    context: format!("transactional_dry_run:{slot}"),
                    first_digest: report.final_digest_hex(),
                    second_digest: det.final_digest_hex(),
                });
            }
        }
        Ok(MigrationReport {
            dry_run: true,
            ..report
        })
    }

    pub fn migrate_slot(
        &self,
        manager: &mut SaveSlotManager,
        slot: &str,
    ) -> PersistResult<TransactionalMigrationReport> {
        let primary = manager.primary_path(slot)?;
        let (source, raw_bytes, loaded, migration_report) =
            self.read_and_decode_slot(manager, slot)?;

        let from_version = loaded.header.schema_version;
        let target_version = self.codec.current_version();
        if loaded.migrated_from.is_none() {
            return Ok(TransactionalMigrationReport {
                slot_name: slot.to_owned(),
                from_version,
                target_version,
                migration_report,
                archive_path: None,
                write_report: None,
                source,
            });
        }

        if self.verify_determinism {
            let det = self.codec.verify_deterministic_migration(&raw_bytes, 2)?;
            if det.final_digest != migration_report.final_digest {
                return Err(PersistError::NonCanonicalOutput {
                    context: format!("transactional_migrate_determinism:{slot}"),
                    first_digest: migration_report.final_digest_hex(),
                    second_digest: det.final_digest_hex(),
                });
            }
        }

        if loaded.header.encoding == PayloadEncoding::Ron {
            let _ = verify_ron_roundtrip_stability(&loaded.data, "transactional_migrated_save")?;
        }
        let mut upgraded_preview = loaded.header.preview.clone();
        upgraded_preview.tags.insert(
            String::from(SLOT_MIGRATED_FROM_TAG),
            from_version.to_string(),
        );
        let rendered_path = migration_report
            .version_path
            .iter()
            .map(|version| format!("v{version}"))
            .collect::<Vec<_>>()
            .join("->");
        upgraded_preview
            .tags
            .insert(String::from(SLOT_MIGRATION_PATH_TAG), rendered_path);

        let upgraded_bytes = self.codec.encode_with(
            &loaded.data,
            &upgraded_preview,
            loaded.header.encoding,
            loaded.header.checksum_kind,
        )?;
        let expected_upgraded = verify_envelope_integrity(&upgraded_bytes)?;

        let _lock = manager.acquire_write_lock()?;
        let raw_digest = compute_content_digest(&raw_bytes);
        let digest_prefix = &digest_to_hex(&raw_digest)[..8];
        let archive_file_name =
            format!("{slot}.v{from_version}.{digest_prefix}{PRE_MIGRATE_FILE_SUFFIX}");
        let archive_path = manager.migrations_archive_dir().join(&archive_file_name);
        let _ = write_verified_bytes_atomic(&archive_path, &raw_bytes)?;
        manager.prune_migration_archives_with_limit(
            slot,
            &archive_file_name,
            self.max_archives_per_slot,
        )?;

        let write_report = atomic_write_with_backup(&primary, &upgraded_bytes)?;
        if write_report.content_digest != expected_upgraded.content_digest {
            return Err(PersistError::NonCanonicalOutput {
                context: format!("transactional_migrate:{slot}"),
                first_digest: digest_to_hex(&expected_upgraded.content_digest),
                second_digest: digest_to_hex(&write_report.content_digest),
            });
        }
        let _ = manager.sync_logical_version()?;
        manager.upsert_slot_index_unlocked(slot)?;

        Ok(TransactionalMigrationReport {
            slot_name: slot.to_owned(),
            from_version,
            target_version,
            migration_report,
            archive_path: Some(archive_path),
            write_report: Some(write_report),
            source,
        })
    }

    pub fn migrate_slot_with_diagnostics(
        &self,
        manager: &mut SaveSlotManager,
        slot: &str,
    ) -> Result<TransactionalMigrationReport, RonDiagnosticReport> {
        self.migrate_slot(manager, slot)
            .map_err(|err| RonDiagnosticReport::single(diagnose_persist_error(None, slot, &err)))
    }

    pub fn migrate_all_slots(
        &self,
        manager: &mut SaveSlotManager,
    ) -> PersistResult<BatchTransactionalMigrationReport> {
        let slot_names = manager.list_slot_names()?;
        let mut migrated = BTreeMap::new();
        let mut skipped_up_to_date = Vec::new();
        let mut failed = BTreeMap::new();

        for slot_name in slot_names {
            match self.migrate_slot(manager, &slot_name) {
                Ok(report) => {
                    if report.write_report.is_some() {
                        migrated.insert(slot_name, report);
                    } else {
                        skipped_up_to_date.push(slot_name);
                    }
                }
                Err(err) => {
                    failed.insert(slot_name, err.to_string());
                }
            }
        }

        Ok(BatchTransactionalMigrationReport {
            target_version: self.codec.current_version(),
            migrated,
            skipped_up_to_date,
            failed,
        })
    }

    fn read_and_decode_slot(
        &self,
        manager: &SaveSlotManager,
        slot: &str,
    ) -> PersistResult<(ReadSource, Vec<u8>, LoadedSave<T>, MigrationReport)> {
        let primary = manager.primary_path(slot)?;
        let backup = manager.backup_path(slot)?;
        let primary_backup_alias = manager.primary_backup_alias_path(slot)?;
        let secondary_backup = manager.secondary_backup_path(slot)?;

        let primary_attempt = fs::read(&primary)
            .map_err(|err| PersistError::io("read", &primary, err))
            .and_then(|bytes| {
                let (loaded, report) = self.codec.decode_with_report(&bytes)?;
                Ok((bytes, loaded, report))
            });

        match primary_attempt {
            Ok((bytes, loaded, report)) => Ok((ReadSource::Primary, bytes, loaded, report)),
            Err(err) if is_non_fallback_schema_error(&err) => Err(err),
            Err(primary_err) => {
                let mut last_backup_err = None;
                for candidate in [backup, primary_backup_alias, secondary_backup] {
                    if !candidate.exists() {
                        continue;
                    }
                    let attempt = fs::read(&candidate)
                        .map_err(|err| PersistError::io("read", &candidate, err))
                        .and_then(|bytes| {
                            let (loaded, report) = self.codec.decode_with_report(&bytes)?;
                            Ok((bytes, loaded, report))
                        });
                    match attempt {
                        Ok((bytes, loaded, report)) => {
                            return Ok((ReadSource::BackupFallback, bytes, loaded, report));
                        }
                        Err(err) if is_non_fallback_schema_error(&err) => return Err(err),
                        Err(backup_err) => {
                            last_backup_err = Some(backup_err);
                        }
                    }
                }
                match last_backup_err {
                    Some(backup_err) => Err(PersistError::BackupFallbackFailed {
                        primary: Box::new(primary_err),
                        backup: Box::new(backup_err),
                    }),
                    None => Err(primary_err),
                }
            }
        }
    }
}

pub fn list_pre_migrate_archives(root: &Path, slot: &str) -> PersistResult<Vec<PathBuf>> {
    validate_slot_name(slot)?;
    let dir = root.join(MIGRATIONS_ARCHIVE_DIR_NAME);
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let prefix = format!("{slot}.v");
    let entries = fs::read_dir(&dir).map_err(|err| PersistError::io("read_dir", &dir, err))?;
    let mut names = BTreeSet::new();
    for entry in entries {
        let entry = entry.map_err(|err| PersistError::io("read_dir_entry", &dir, err))?;
        let file_name = entry.file_name();
        let Some(name_str) = file_name.to_str() else {
            continue;
        };
        if name_str.starts_with(&prefix) && name_str.ends_with(PRE_MIGRATE_FILE_SUFFIX) {
            names.insert(name_str.to_owned());
        }
    }
    Ok(names.into_iter().map(|name| dir.join(name)).collect())
}

fn digest_to_hex(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &byte in bytes {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

#[cfg(test)]
mod tests {
    use serde::{Deserialize, Serialize};

    use super::{MigrationRegistry, SaveCodec, SaveData, SchemaMigrator};
    use crate::envelope::{ChecksumKind, PayloadEncoding, SlotPreview};
    use crate::error::PersistError;
    use crate::id::{PersistentId, PersistentIdGenerator};

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct SnapshotV1 {
        entity_id: PersistentId,
        score: u32,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct SnapshotV2 {
        entity_id: PersistentId,
        score: u64,
        tag: String,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct SnapshotV3 {
        entity_id: PersistentId,
        score: u64,
        tag: String,
        revision: u32,
    }

    #[test]
    fn multi_hop_migration_works_for_both_ron_and_msgpack_named() {
        let mut id_gen = PersistentIdGenerator::new();
        let Some(pid) = id_gen.next_id() else {
            panic!("failed to allocate persistent id");
        };

        let v1_dto = SaveData::new(
            1,
            &id_gen,
            SnapshotV1 {
                entity_id: pid,
                score: 150,
            },
        );
        let preview = SlotPreview {
            label: String::from("legacy_slot"),
            playtime_ticks: 600,
            saved_epoch_secs: 0,
            tags: Default::default(),
        };

        let mut v3_codec = SaveCodec::<SaveData<SnapshotV3>>::new(
            3,
            PayloadEncoding::MsgPackNamed,
            ChecksumKind::Blake3,
        );
        v3_codec
            .migrations_mut()
            .register_typed_named::<SaveData<SnapshotV1>, SaveData<SnapshotV2>, _>(
                1,
                "v1_to_v2_widen_score",
                |old| {
                    Ok(SaveData {
                        schema_version: 2,
                        next_persistent_id: old.next_persistent_id,
                        payload: SnapshotV2 {
                            entity_id: old.payload.entity_id,
                            score: u64::from(old.payload.score),
                            tag: String::from("migrated_v2"),
                        },
                    })
                },
            )
            .register_typed_named::<SaveData<SnapshotV2>, SaveData<SnapshotV3>, _>(
                2,
                "v2_to_v3_add_revision",
                |old| {
                    Ok(SaveData {
                        schema_version: 3,
                        next_persistent_id: old.next_persistent_id,
                        payload: SnapshotV3 {
                            entity_id: old.payload.entity_id,
                            score: old.payload.score,
                            tag: old.payload.tag,
                            revision: 3,
                        },
                    })
                },
            );

        assert!(v3_codec.validate_migrations(1).is_ok());

        for encoding in [PayloadEncoding::Ron, PayloadEncoding::MsgPackNamed] {
            let v1_codec = SaveCodec::<SaveData<SnapshotV1>>::new(1, encoding, ChecksumKind::Crc32);
            let Ok(encoded) = v1_codec.encode(&v1_dto, &preview) else {
                panic!("encode v1 failed");
            };

            let Ok(dry_report) = v3_codec.dry_run_decode(&encoded) else {
                panic!("dry_run_decode failed");
            };
            assert!(dry_report.dry_run);
            assert_eq!(dry_report.version_path, vec![1, 2, 3]);
            assert_eq!(dry_report.step_count(), 2);

            let loaded = v3_codec.decode_with_report(&encoded);
            assert!(loaded.is_ok());
            if let Ok((loaded, report)) = loaded {
                assert!(!report.dry_run);
                assert_eq!(report.final_digest, dry_report.final_digest);
                assert_eq!(loaded.migrated_from, Some(1));
                assert_eq!(loaded.data.schema_version, 3);
                assert_eq!(loaded.data.next_persistent_id, 2);
                assert_eq!(loaded.data.payload.entity_id, pid);
                assert_eq!(loaded.data.payload.score, 150);
                assert_eq!(loaded.data.payload.tag, "migrated_v2");
                assert_eq!(loaded.data.payload.revision, 3);
            }
        }
    }

    #[test]
    fn newer_schema_version_and_missing_migration_are_rejected() {
        let id_gen = PersistentIdGenerator::new();
        let preview = SlotPreview::default();

        let v5_codec = SaveCodec::<SaveData<SnapshotV1>>::new(
            5,
            PayloadEncoding::MsgPackNamed,
            ChecksumKind::Blake3,
        );
        let Some(pid) = PersistentId::new(1) else {
            return;
        };
        let Ok(future_bytes) = v5_codec.encode(
            &SaveData::new(
                5,
                &id_gen,
                SnapshotV1 {
                    entity_id: pid,
                    score: 1,
                },
            ),
            &preview,
        ) else {
            panic!("encode v5 failed");
        };

        let v3_codec = SaveCodec::<SaveData<SnapshotV1>>::new(
            3,
            PayloadEncoding::MsgPackNamed,
            ChecksumKind::Blake3,
        );
        assert!(matches!(
            v3_codec.decode(&future_bytes),
            Err(PersistError::VersionTooNew {
                found: 5,
                current: 3
            })
        ));

        let v1_codec = SaveCodec::<SaveData<SnapshotV1>>::new(
            1,
            PayloadEncoding::MsgPackNamed,
            ChecksumKind::Blake3,
        );
        let Ok(v1_bytes) = v1_codec.encode(
            &SaveData::new(
                1,
                &id_gen,
                SnapshotV1 {
                    entity_id: pid,
                    score: 1,
                },
            ),
            &preview,
        ) else {
            panic!("encode v1 failed");
        };
        assert!(matches!(
            v3_codec.decode(&v1_bytes),
            Err(PersistError::MissingMigration { from: 1, to: 2 })
        ));
    }

    #[test]
    fn migration_chain_validation_detects_cycles_gaps_downgrades_and_duplicates() {
        let mut cycle_reg = MigrationRegistry::new();
        cycle_reg
            .register_jump_raw(1, 2, |_, bytes| Ok(bytes.to_vec()))
            .register_jump_raw(2, 1, |_, bytes| Ok(bytes.to_vec()));
        assert!(matches!(
            cycle_reg.validate_chain(1, 3),
            Err(PersistError::MigrationCycle { .. })
        ));
        assert!(matches!(
            cycle_reg.migrate_bytes(1, 3, PayloadEncoding::MsgPackNamed, Vec::new()),
            Err(PersistError::MigrationCycle { .. })
        ));

        let mut downgrade_reg = MigrationRegistry::new();
        downgrade_reg.register_jump_raw(2, 1, |_, bytes| Ok(bytes.to_vec()));
        let migrator = SchemaMigrator::new(&downgrade_reg, 3);
        assert!(matches!(
            migrator.plan(2),
            Err(PersistError::MigrationDowngrade { from: 2, to: 1 })
        ));
        assert!(matches!(
            downgrade_reg.try_register_raw_named(3, 2, "bad_downgrade", |_, b| Ok(b.to_vec())),
            Err(PersistError::MigrationDowngrade { from: 3, to: 2 })
        ));

        let mut dup_reg = MigrationRegistry::new();
        assert!(
            dup_reg
                .try_register_raw(1, 2, |_, bytes| Ok(bytes.to_vec()))
                .is_ok()
        );
        assert!(matches!(
            dup_reg.try_register_raw(1, 3, |_, bytes| Ok(bytes.to_vec())),
            Err(PersistError::DuplicateMigration { from: 1 })
        ));

        let mut gap_reg = MigrationRegistry::new();
        gap_reg.register_raw(1, |_, bytes| Ok(bytes.to_vec()));
        assert!(matches!(
            gap_reg.validate_contiguous_range(1, 3),
            Err(PersistError::MissingMigration { from: 2, to: 3 })
        ));
    }
}

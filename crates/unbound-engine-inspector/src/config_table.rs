use std::fmt;
use std::path::Path;

use serde::Serialize;
use serde::de::DeserializeOwned;
use unbound_engine_persist::{
    CanonicalRonDocument, HotReloadOutcome, HotReloadPolicy, PersistError, RonDiagnostic,
    RonDiagnosticReport, RonHotReloadError, RonHotReloader, ValidatableDb, ValidationError,
    ValidationReport, atomic_write_ron_file, diagnose_persist_error, parse_ron_strict,
    to_canonical_ron, validate_ron_file_atomic,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigTableError {
    ValidationFailed(Vec<ValidationError>),
    RonDiagnostics(RonDiagnosticReport),
    Persist(String),
}

impl fmt::Display for ConfigTableError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ValidationFailed(errors) => {
                let messages: Vec<String> = errors.iter().map(ToString::to_string).collect();
                write!(f, "config table validation failed: {}", messages.join("; "))
            }
            Self::RonDiagnostics(report) => write!(f, "{report}"),
            Self::Persist(message) => write!(f, "config table persistence error: {message}"),
        }
    }
}

impl std::error::Error for ConfigTableError {}

impl From<PersistError> for ConfigTableError {
    fn from(value: PersistError) -> Self {
        match value {
            PersistError::ValidationFailed(errors) => Self::ValidationFailed(errors),
            other => Self::Persist(other.to_string()),
        }
    }
}

impl From<RonHotReloadError> for ConfigTableError {
    fn from(value: RonHotReloadError) -> Self {
        Self::RonDiagnostics(value.diagnostics)
    }
}

#[derive(Debug, Clone)]
pub struct ConfigTableSession<R>
where
    R: ValidatableDb,
{
    context: String,
    raw: R,
    compiled: R::Compiled,
    baseline_ron: CanonicalRonDocument,
    dirty: bool,
    undo_stack: Vec<R>,
    redo_stack: Vec<R>,
    reloader: RonHotReloader<R>,
    last_error: Option<String>,
}

impl<R> ConfigTableSession<R>
where
    R: Clone + PartialEq + Serialize + DeserializeOwned + ValidatableDb,
{
    pub fn new(
        context: impl Into<String>,
        raw: R,
        policy: HotReloadPolicy,
    ) -> Result<Self, ConfigTableError> {
        let context = context.into();
        let compiled = validate_and_compile(&raw)?;
        let baseline_ron = to_canonical_ron(&raw)?;
        let reloader = RonHotReloader::new(raw.clone(), baseline_ron.digest, policy);
        Ok(Self {
            context,
            raw,
            compiled,
            baseline_ron,
            dirty: false,
            undo_stack: Vec::new(),
            redo_stack: Vec::new(),
            reloader,
            last_error: None,
        })
    }

    pub fn from_file(path: &Path, policy: HotReloadPolicy) -> Result<Self, ConfigTableError> {
        let validated = validate_ron_file_atomic(path, policy, parse_and_validate_config_ron::<R>)?;
        let compiled = validate_and_compile(&validated.value)?;
        let baseline_ron = to_canonical_ron(&validated.value)?;
        let reloader = RonHotReloader::new(validated.value.clone(), validated.raw_digest, policy);
        Ok(Self {
            context: path.display().to_string(),
            raw: validated.value,
            compiled,
            baseline_ron,
            dirty: false,
            undo_stack: Vec::new(),
            redo_stack: Vec::new(),
            reloader,
            last_error: None,
        })
    }

    #[must_use]
    pub fn context(&self) -> &str {
        &self.context
    }

    #[must_use]
    pub const fn raw(&self) -> &R {
        &self.raw
    }

    #[must_use]
    pub const fn compiled(&self) -> &R::Compiled {
        &self.compiled
    }

    #[must_use]
    pub const fn baseline_ron(&self) -> &CanonicalRonDocument {
        &self.baseline_ron
    }

    #[must_use]
    pub const fn is_dirty(&self) -> bool {
        self.dirty
    }

    #[must_use]
    pub fn undo_len(&self) -> usize {
        self.undo_stack.len()
    }

    #[must_use]
    pub fn redo_len(&self) -> usize {
        self.redo_stack.len()
    }

    #[must_use]
    pub fn last_error(&self) -> Option<&str> {
        self.last_error.as_deref()
    }

    #[must_use]
    pub const fn reloader(&self) -> &RonHotReloader<R> {
        &self.reloader
    }

    pub fn apply_edit<F>(&mut self, edit: F) -> Result<CanonicalRonDocument, ConfigTableError>
    where
        F: FnOnce(&mut R),
    {
        let mut candidate = self.raw.clone();
        edit(&mut candidate);
        let next_compiled = match validate_and_compile(&candidate) {
            Ok(compiled) => compiled,
            Err(err) => {
                self.last_error = Some(err.to_string());
                return Err(err);
            }
        };
        let canonical = to_canonical_ron(&candidate)?;
        let previous = std::mem::replace(&mut self.raw, candidate);
        self.compiled = next_compiled;
        self.undo_stack.push(previous);
        self.redo_stack.clear();
        self.last_error = None;
        self.dirty = canonical.digest != self.baseline_ron.digest
            || canonical.text != self.baseline_ron.text;
        Ok(canonical)
    }

    pub fn undo(&mut self) -> Result<bool, ConfigTableError> {
        let Some(previous) = self.undo_stack.pop() else {
            return Ok(false);
        };
        let compiled = validate_and_compile(&previous)?;
        let canonical = to_canonical_ron(&previous)?;
        let current = std::mem::replace(&mut self.raw, previous);
        self.compiled = compiled;
        self.redo_stack.push(current);
        self.last_error = None;
        self.dirty = canonical.digest != self.baseline_ron.digest
            || canonical.text != self.baseline_ron.text;
        Ok(true)
    }

    pub fn redo(&mut self) -> Result<bool, ConfigTableError> {
        let Some(next) = self.redo_stack.pop() else {
            return Ok(false);
        };
        let compiled = validate_and_compile(&next)?;
        let canonical = to_canonical_ron(&next)?;
        let current = std::mem::replace(&mut self.raw, next);
        self.compiled = compiled;
        self.undo_stack.push(current);
        self.last_error = None;
        self.dirty = canonical.digest != self.baseline_ron.digest
            || canonical.text != self.baseline_ron.text;
        Ok(true)
    }

    pub fn save_atomic(&mut self, path: &Path) -> Result<CanonicalRonDocument, ConfigTableError> {
        let canonical = atomic_write_ron_file(path, &self.raw)?;
        self.baseline_ron = canonical.clone();
        self.dirty = false;
        self.last_error = None;
        let policy = self.reloader.policy();
        self.reloader = RonHotReloader::new(self.raw.clone(), canonical.digest, policy);
        Ok(canonical)
    }

    pub fn reload_from_file(&mut self, path: &Path) -> Result<HotReloadOutcome, ConfigTableError> {
        let outcome = self
            .reloader
            .reload_from_file(path, parse_and_validate_config_ron::<R>);
        match &outcome {
            HotReloadOutcome::Unchanged { .. } => {
                self.last_error = None;
                Ok(outcome)
            }
            HotReloadOutcome::Reloaded { .. } => {
                let next_raw = self.reloader.current().clone();
                let next_compiled = validate_and_compile(&next_raw)?;
                let canonical = to_canonical_ron(&next_raw)?;
                let previous = std::mem::replace(&mut self.raw, next_raw);
                self.compiled = next_compiled;
                self.baseline_ron = canonical;
                self.dirty = false;
                self.last_error = None;
                self.redo_stack.clear();
                self.undo_stack.push(previous);
                Ok(outcome)
            }
            HotReloadOutcome::Rejected { diagnostics, .. } => {
                self.last_error = Some(diagnostics.to_string());
                Ok(outcome)
            }
        }
    }
}

fn validate_and_compile<R>(raw: &R) -> Result<R::Compiled, ConfigTableError>
where
    R: Clone + ValidatableDb,
{
    let mut report = ValidationReport::new();
    raw.validate_db(&mut report);
    report.into_result()?;
    Ok(raw.clone().compile()?)
}

fn parse_and_validate_config_ron<R>(input: &str, context: &str) -> Result<R, RonDiagnosticReport>
where
    R: DeserializeOwned + ValidatableDb,
{
    let parsed: R = parse_ron_strict(input, context).map_err(|err| {
        RonDiagnosticReport::single(diagnose_persist_error(Some(input), context, &err))
    })?;
    let mut report = ValidationReport::new();
    parsed.validate_db(&mut report);
    if !report.is_ok() {
        let mut diag_report = RonDiagnosticReport::new();
        for err in report.errors() {
            diag_report.push(
                RonDiagnostic::error(
                    "CONFIG_VALIDATION_ERROR",
                    context,
                    err.to_string(),
                    "Fix the invalid config table field value or dangling reference.",
                )
                .with_field_path(format!("{}[{}].{}", err.table, err.entry_key, err.field)),
            );
        }
        return Err(diag_report);
    }
    Ok(parsed)
}

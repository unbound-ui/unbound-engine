use std::fmt;

use crate::uid::AssetUid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ValidationMode {
    #[default]
    Dev,
    ShipCook,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValidationSeverity {
    Warning,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationIssue {
    pub severity: ValidationSeverity,
    pub uid: Option<AssetUid>,
    pub path: String,
    pub message: String,
}

impl fmt::Display for ValidationIssue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let level = match self.severity {
            ValidationSeverity::Warning => "warning",
            ValidationSeverity::Error => "error",
        };
        if let Some(uid) = self.uid {
            write!(f, "[{level}] {} ({uid}): {}", self.path, self.message)
        } else {
            write!(f, "[{level}] {}: {}", self.path, self.message)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AssetError {
    Io {
        path: String,
        message: String,
    },
    NotFound {
        reference: String,
    },
    InvalidMeta {
        path: String,
        message: String,
    },
    DuplicateUid {
        uid: AssetUid,
        first_path: String,
        second_path: String,
    },
    InvalidPath {
        path: String,
        message: String,
    },
    TypeMismatch {
        uid: AssetUid,
        expected: &'static str,
        actual: &'static str,
    },
    MissingLoader {
        type_name: &'static str,
    },
    Deserialize {
        path: String,
        message: String,
    },
    Serialize {
        message: String,
    },
    UnsupportedSchemaVersion {
        kind: &'static str,
        expected: u32,
        found: u32,
    },
    InvalidCookArchive {
        message: String,
    },
    ChecksumMismatch {
        path: String,
        expected: u32,
        actual: u32,
    },
    PrefabCycle {
        chain: Vec<String>,
    },
    DependencyCycle {
        chain: Vec<AssetUid>,
    },
    UnknownOverrideTarget {
        local_id: u64,
        component: String,
    },
    Inspect {
        field: String,
        message: String,
    },
    ValidationFailed {
        issues: Vec<ValidationIssue>,
    },
}

impl AssetError {
    #[must_use]
    pub fn io(path: impl Into<String>, err: &std::io::Error) -> Self {
        Self::Io {
            path: path.into(),
            message: err.to_string(),
        }
    }
}

impl fmt::Display for AssetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, message } => write!(f, "asset io error at `{path}`: {message}"),
            Self::NotFound { reference } => write!(f, "asset not found: `{reference}`"),
            Self::InvalidMeta { path, message } => {
                write!(f, "invalid asset meta at `{path}`: {message}")
            }
            Self::DuplicateUid {
                uid,
                first_path,
                second_path,
            } => write!(
                f,
                "duplicate asset uid `{uid}` shared by `{first_path}` and `{second_path}`"
            ),
            Self::InvalidPath { path, message } => {
                write!(f, "invalid asset path `{path}`: {message}")
            }
            Self::TypeMismatch {
                uid,
                expected,
                actual,
            } => write!(
                f,
                "asset `{uid}` type mismatch: expected `{expected}`, got `{actual}`"
            ),
            Self::MissingLoader { type_name } => {
                write!(f, "no asset loader registered for `{type_name}`")
            }
            Self::Deserialize { path, message } => {
                write!(f, "failed to deserialize asset `{path}`: {message}")
            }
            Self::Serialize { message } => write!(f, "failed to serialize asset: {message}"),
            Self::UnsupportedSchemaVersion {
                kind,
                expected,
                found,
            } => write!(
                f,
                "unsupported {kind} schema version: expected {expected}, found {found}"
            ),
            Self::InvalidCookArchive { message } => {
                write!(f, "invalid ship cook archive: {message}")
            }
            Self::ChecksumMismatch {
                path,
                expected,
                actual,
            } => write!(
                f,
                "checksum mismatch for `{path}`: expected {expected:#010x}, got {actual:#010x}"
            ),
            Self::PrefabCycle { chain } => {
                write!(
                    f,
                    "cyclic prefab reference detected: {}",
                    chain.join(" -> ")
                )
            }
            Self::DependencyCycle { chain } => {
                let rendered: Vec<String> = chain.iter().map(ToString::to_string).collect();
                write!(
                    f,
                    "cyclic asset dependency detected: {}",
                    rendered.join(" -> ")
                )
            }
            Self::UnknownOverrideTarget {
                local_id,
                component,
            } => write!(
                f,
                "override target local_id `{local_id}` component `{component}` not found"
            ),
            Self::Inspect { field, message } => {
                write!(f, "inspectable field `{field}` error: {message}")
            }
            Self::ValidationFailed { issues } => {
                write!(f, "asset validation failed with {} issue(s)", issues.len())
            }
        }
    }
}

impl std::error::Error for AssetError {}

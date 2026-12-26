use std::fmt;

use unbound_engine_assets::AssetError;
use unbound_engine_core::InspectError;

#[derive(Debug, Clone, PartialEq)]
pub enum InspectorError {
    EntityNotFound {
        entity_bits: u64,
    },
    UnregisteredComponent {
        component: String,
    },
    MissingComponent {
        entity_bits: u64,
        component: String,
    },
    Inspect(InspectError),
    Asset(String),
    Serialization {
        format: &'static str,
        message: String,
    },
    InvalidPieState {
        expected: &'static str,
        actual: &'static str,
    },
    LayoutValidation {
        message: String,
    },
    BisectValidation {
        message: String,
    },
    TimelineCodec {
        kind: &'static str,
        message: String,
    },
}

impl fmt::Display for InspectorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EntityNotFound { entity_bits } => {
                write!(f, "entity {entity_bits} does not exist")
            }
            Self::UnregisteredComponent { component } => {
                write!(f, "component `{component}` is not registered in inspector")
            }
            Self::MissingComponent {
                entity_bits,
                component,
            } => write!(
                f,
                "entity {entity_bits} does not have component `{component}`"
            ),
            Self::Inspect(err) => write!(f, "inspect error: {err}"),
            Self::Asset(message) => write!(f, "asset error: {message}"),
            Self::Serialization { format, message } => {
                write!(f, "{format} serialization error: {message}")
            }
            Self::InvalidPieState { expected, actual } => {
                write!(f, "invalid PIE state: expected {expected}, got {actual}")
            }
            Self::LayoutValidation { message } => {
                write!(f, "dock layout validation error: {message}")
            }
            Self::BisectValidation { message } => {
                write!(f, "replay bisect validation error: {message}")
            }
            Self::TimelineCodec { kind, message } => {
                write!(f, "timeline codec error ({kind}): {message}")
            }
        }
    }
}

impl std::error::Error for InspectorError {}

impl From<InspectError> for InspectorError {
    fn from(value: InspectError) -> Self {
        Self::Inspect(value)
    }
}

impl From<AssetError> for InspectorError {
    fn from(value: AssetError) -> Self {
        Self::Asset(value.to_string())
    }
}

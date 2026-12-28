use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};
use unbound_engine_assets::SerializedFieldValue;
use unbound_engine_core::{FieldValue, PieParticipant, World, canonical_f64_bits};

use crate::error::InspectorError;
use crate::protocol::{deserialize_json, deserialize_ron, serialize_json, serialize_ron};
use crate::registry::{EntitySnapshot, InspectorComponentRegistry, find_entity_by_bits};
use crate::timeline::{TimelineMarker, TimelinePanel};

/// Schema version for serialized [`WatchpointAuditReport`] outputs.
pub const WATCHPOINT_DEBUGGER_SCHEMA_VERSION: u32 = 1;

/// Domain separator for [`WatchpointDebugger::state_hash`].
pub const WATCHPOINT_DEBUGGER_STATE_HASH_DOMAIN: &[u8] =
    b"unbound.inspector.watchpoint_debugger.state.v1";

/// Domain separator for [`WatchpointAuditReport::report_digest_hex`].
pub const WATCHPOINT_DEBUGGER_REPORT_DIGEST_DOMAIN: &[u8] =
    b"unbound.inspector.watchpoint_debugger.report.v1";

/// Domain separator for deterministic auto-derived [`WatchpointId`] values.
pub const WATCHPOINT_ID_DERIVATION_DOMAIN: &[u8] = b"unbound.inspector.watchpoint_debugger.id.v1";

/// Default bounded capacity for the change audit ring buffer and anomaly ring buffer.
pub const DEFAULT_WATCHPOINT_AUDIT_CAPACITY: usize = 256;

/// Upper bound on audit/anomaly ring buffer capacity to prevent unbounded memory growth.
pub const MAX_WATCHPOINT_AUDIT_CAPACITY: usize = 65_536;

/// Maximum allowed byte length of a `field_path` string.
pub const MAX_WATCHPOINT_PATH_LEN: usize = 512;

/// Maximum allowed dot-separated segments in a `field_path` string.
pub const MAX_WATCHPOINT_PATH_SEGMENTS: usize = 16;

/// Classification of non-finite floating-point values for JSON/RON-safe auditing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NonFiniteFloatKind {
    NaN,
    PosInfinity,
    NegInfinity,
}

impl NonFiniteFloatKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NaN => "nan",
            Self::PosInfinity => "pos_infinity",
            Self::NegInfinity => "neg_infinity",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::NaN => 1,
            Self::PosInfinity => 2,
            Self::NegInfinity => 3,
        }
    }
}

/// Deterministic, totally-ordered, JSON/RON-safe representation of a floating-point scalar.
///
/// Finite `-0.0` is normalized to `+0.0`, while `NaN`, `+Inf`, and `-Inf` are represented
/// explicitly via [`NonFiniteFloatKind`] so serialization never fails or loses fidelity.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CanonicalScalar {
    Finite(f64),
    NonFinite(NonFiniteFloatKind),
}

impl CanonicalScalar {
    #[must_use]
    pub fn from_f32(value: f32) -> Self {
        if value.is_nan() {
            Self::NonFinite(NonFiniteFloatKind::NaN)
        } else if value.is_infinite() {
            if value.is_sign_positive() {
                Self::NonFinite(NonFiniteFloatKind::PosInfinity)
            } else {
                Self::NonFinite(NonFiniteFloatKind::NegInfinity)
            }
        } else if value == 0.0 {
            Self::Finite(0.0)
        } else {
            Self::Finite(f64::from(value))
        }
    }

    #[must_use]
    pub fn from_f64(value: f64) -> Self {
        if value.is_nan() {
            Self::NonFinite(NonFiniteFloatKind::NaN)
        } else if value.is_infinite() {
            if value.is_sign_positive() {
                Self::NonFinite(NonFiniteFloatKind::PosInfinity)
            } else {
                Self::NonFinite(NonFiniteFloatKind::NegInfinity)
            }
        } else if value == 0.0 {
            Self::Finite(0.0)
        } else {
            Self::Finite(value)
        }
    }

    #[must_use]
    pub const fn as_finite(self) -> Option<f64> {
        match self {
            Self::Finite(v) => Some(v),
            Self::NonFinite(_) => None,
        }
    }

    #[must_use]
    pub const fn non_finite_kind(self) -> Option<NonFiniteFloatKind> {
        match self {
            Self::Finite(_) => None,
            Self::NonFinite(kind) => Some(kind),
        }
    }

    #[must_use]
    pub const fn is_finite(self) -> bool {
        matches!(self, Self::Finite(_))
    }

    fn canonical_sort_key(self) -> (u8, u64) {
        match self {
            Self::Finite(v) => {
                let normalized = if v == 0.0 { 0.0 } else { v };
                (0, canonical_f64_bits(normalized))
            }
            Self::NonFinite(kind) => (1, u64::from(kind.tag())),
        }
    }

    fn hash_into(self, hasher: &mut blake3::Hasher) {
        match self {
            Self::Finite(v) => {
                let normalized = if v == 0.0 { 0.0 } else { v };
                hasher.update(&[0u8]);
                hasher.update(&canonical_f64_bits(normalized).to_le_bytes());
            }
            Self::NonFinite(kind) => {
                hasher.update(&[1u8, kind.tag()]);
            }
        }
    }
}

impl PartialEq for CanonicalScalar {
    fn eq(&self, other: &Self) -> bool {
        self.canonical_sort_key() == other.canonical_sort_key()
    }
}

impl Eq for CanonicalScalar {}

impl PartialOrd for CanonicalScalar {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for CanonicalScalar {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::Finite(a), Self::Finite(b)) => {
                let na = if *a == 0.0 { 0.0 } else { *a };
                let nb = if *b == 0.0 { 0.0 } else { *b };
                na.total_cmp(&nb)
            }
            (Self::Finite(_), Self::NonFinite(_)) => Ordering::Less,
            (Self::NonFinite(_), Self::Finite(_)) => Ordering::Greater,
            (Self::NonFinite(a), Self::NonFinite(b)) => a.cmp(b),
        }
    }
}

/// Deterministic, totally-ordered, JSON/RON-safe field value snapshot used by watchpoints.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WatchpointValue {
    Bool(bool),
    I32(i32),
    I64(i64),
    U32(u32),
    U64(u64),
    Usize(usize),
    F32(CanonicalScalar),
    F64(CanonicalScalar),
    String(String),
    Vec2([CanonicalScalar; 2]),
    Vec3([CanonicalScalar; 3]),
    Quat([CanonicalScalar; 4]),
    Enum {
        variant: String,
        #[serde(default)]
        fields: BTreeMap<String, WatchpointValue>,
    },
}

impl WatchpointValue {
    #[must_use]
    pub fn from_f32(value: f32) -> Self {
        Self::F32(CanonicalScalar::from_f32(value))
    }

    #[must_use]
    pub fn from_f64(value: f64) -> Self {
        Self::F64(CanonicalScalar::from_f64(value))
    }

    /// Returns the first non-finite floating-point kind contained anywhere in this value.
    #[must_use]
    pub fn first_non_finite(&self) -> Option<NonFiniteFloatKind> {
        match self {
            Self::F32(s) | Self::F64(s) => s.non_finite_kind(),
            Self::Vec2(v) => v.iter().find_map(|s| s.non_finite_kind()),
            Self::Vec3(v) => v.iter().find_map(|s| s.non_finite_kind()),
            Self::Quat(v) => v.iter().find_map(|s| s.non_finite_kind()),
            Self::Enum { fields, .. } => fields.values().find_map(Self::first_non_finite),
            Self::Bool(_)
            | Self::I32(_)
            | Self::I64(_)
            | Self::U32(_)
            | Self::U64(_)
            | Self::Usize(_)
            | Self::String(_) => None,
        }
    }

    /// Extracts a finite scalar `f64` for threshold comparisons.
    ///
    /// For vectors/quaternions, returns the Euclidean length when all components are finite.
    #[must_use]
    pub fn as_finite_f64(&self) -> Option<f64> {
        match self {
            Self::I32(v) => Some(f64::from(*v)),
            Self::I64(v) => Some(*v as f64),
            Self::U32(v) => Some(f64::from(*v)),
            Self::U64(v) => Some(*v as f64),
            Self::Usize(v) => Some(*v as f64),
            Self::F32(s) | Self::F64(s) => s.as_finite(),
            Self::Vec2(v) => {
                let x = v[0].as_finite()?;
                let y = v[1].as_finite()?;
                let mag = x.hypot(y);
                mag.is_finite().then_some(mag)
            }
            Self::Vec3(v) => {
                let x = v[0].as_finite()?;
                let y = v[1].as_finite()?;
                let z = v[2].as_finite()?;
                let mag = (x * x + y * y + z * z).sqrt();
                mag.is_finite().then_some(mag)
            }
            Self::Quat(v) => {
                let x = v[0].as_finite()?;
                let y = v[1].as_finite()?;
                let z = v[2].as_finite()?;
                let w = v[3].as_finite()?;
                let mag = (x * x + y * y + z * z + w * w).sqrt();
                mag.is_finite().then_some(mag)
            }
            Self::Bool(_) | Self::String(_) | Self::Enum { .. } => None,
        }
    }

    fn hash_into(&self, hasher: &mut blake3::Hasher) {
        match self {
            Self::Bool(v) => {
                hasher.update(&[1u8, u8::from(*v)]);
            }
            Self::I32(v) => {
                hasher.update(&[2u8]);
                hasher.update(&v.to_le_bytes());
            }
            Self::I64(v) => {
                hasher.update(&[3u8]);
                hasher.update(&v.to_le_bytes());
            }
            Self::U32(v) => {
                hasher.update(&[4u8]);
                hasher.update(&v.to_le_bytes());
            }
            Self::U64(v) => {
                hasher.update(&[5u8]);
                hasher.update(&v.to_le_bytes());
            }
            Self::Usize(v) => {
                hasher.update(&[6u8]);
                hasher.update(&(*v as u64).to_le_bytes());
            }
            Self::F32(s) => {
                hasher.update(&[7u8]);
                s.hash_into(hasher);
            }
            Self::F64(s) => {
                hasher.update(&[8u8]);
                s.hash_into(hasher);
            }
            Self::String(s) => {
                hasher.update(&[9u8]);
                hash_str(hasher, s);
            }
            Self::Vec2(v) => {
                hasher.update(&[10u8]);
                for s in v {
                    s.hash_into(hasher);
                }
            }
            Self::Vec3(v) => {
                hasher.update(&[11u8]);
                for s in v {
                    s.hash_into(hasher);
                }
            }
            Self::Quat(v) => {
                hasher.update(&[12u8]);
                for s in v {
                    s.hash_into(hasher);
                }
            }
            Self::Enum { variant, fields } => {
                hasher.update(&[13u8]);
                hash_str(hasher, variant);
                hasher.update(&(fields.len() as u64).to_le_bytes());
                for (k, v) in fields {
                    hash_str(hasher, k);
                    v.hash_into(hasher);
                }
            }
        }
    }
}

impl From<&SerializedFieldValue> for WatchpointValue {
    fn from(value: &SerializedFieldValue) -> Self {
        match value {
            SerializedFieldValue::Bool(v) => Self::Bool(*v),
            SerializedFieldValue::I32(v) => Self::I32(*v),
            SerializedFieldValue::I64(v) => Self::I64(*v),
            SerializedFieldValue::U32(v) => Self::U32(*v),
            SerializedFieldValue::U64(v) => Self::U64(*v),
            SerializedFieldValue::Usize(v) => Self::Usize(*v),
            SerializedFieldValue::F32(v) => Self::F32(CanonicalScalar::from_f32(*v)),
            SerializedFieldValue::F64(v) => Self::F64(CanonicalScalar::from_f64(*v)),
            SerializedFieldValue::String(v) => Self::String(v.clone()),
            SerializedFieldValue::Vec2(v) => Self::Vec2([
                CanonicalScalar::from_f32(v[0]),
                CanonicalScalar::from_f32(v[1]),
            ]),
            SerializedFieldValue::Vec3(v) => Self::Vec3([
                CanonicalScalar::from_f32(v[0]),
                CanonicalScalar::from_f32(v[1]),
                CanonicalScalar::from_f32(v[2]),
            ]),
            SerializedFieldValue::Quat(v) => Self::Quat([
                CanonicalScalar::from_f32(v[0]),
                CanonicalScalar::from_f32(v[1]),
                CanonicalScalar::from_f32(v[2]),
                CanonicalScalar::from_f32(v[3]),
            ]),
            SerializedFieldValue::Enum { variant, fields } => Self::Enum {
                variant: variant.clone(),
                fields: fields
                    .iter()
                    .map(|(k, v)| (k.clone(), Self::from(v)))
                    .collect(),
            },
        }
    }
}

impl From<SerializedFieldValue> for WatchpointValue {
    fn from(value: SerializedFieldValue) -> Self {
        Self::from(&value)
    }
}

impl From<&FieldValue> for WatchpointValue {
    fn from(value: &FieldValue) -> Self {
        Self::from(&SerializedFieldValue::from(value))
    }
}

/// Deterministic identifier for a registered watchpoint.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct WatchpointId(pub String);

impl WatchpointId {
    #[must_use]
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Derives a deterministic, registration-order-independent ID from a watchpoint specification.
    #[must_use]
    pub fn derive_deterministic(
        entity_id: u64,
        field_path: &str,
        condition: &WatchpointCondition,
        one_shot: bool,
        max_hits: Option<u64>,
    ) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(WATCHPOINT_ID_DERIVATION_DOMAIN);
        hasher.update(&entity_id.to_le_bytes());
        hash_str(&mut hasher, field_path);
        condition.hash_into(&mut hasher);
        hasher.update(&[u8::from(one_shot)]);
        hash_opt_u64(&mut hasher, max_hits);
        let hex = hasher.finalize().to_hex();
        Self(format!("wp_{}", &hex[..16]))
    }
}

impl fmt::Display for WatchpointId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Deterministic trigger condition evaluated on a watched `(entity_id, field_path)`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WatchpointCondition {
    /// Fires whenever the observed field value changes compared to the previous tick.
    OnAnyChange,
    /// Fires whenever the observed field value canonically equals `expected`.
    Equals { expected: WatchpointValue },
    /// Fires when the numeric value exceeds `threshold` (strictly, or `>=` when `inclusive`).
    ThresholdAbove {
        threshold: CanonicalScalar,
        #[serde(default)]
        inclusive: bool,
    },
    /// Fires when the numeric value falls below `threshold` (strictly, or `<=` when `inclusive`).
    ThresholdBelow {
        threshold: CanonicalScalar,
        #[serde(default)]
        inclusive: bool,
    },
    /// Fires whenever `NaN`, `+Inf`, or `-Inf` is detected in the field value.
    NonFiniteDetected,
}

impl WatchpointCondition {
    #[must_use]
    pub const fn on_any_change() -> Self {
        Self::OnAnyChange
    }

    #[must_use]
    pub fn equals(expected: impl Into<WatchpointValue>) -> Self {
        Self::Equals {
            expected: expected.into(),
        }
    }

    #[must_use]
    pub fn threshold_above(threshold: f64) -> Self {
        Self::ThresholdAbove {
            threshold: CanonicalScalar::from_f64(threshold),
            inclusive: false,
        }
    }

    #[must_use]
    pub fn threshold_above_inclusive(threshold: f64) -> Self {
        Self::ThresholdAbove {
            threshold: CanonicalScalar::from_f64(threshold),
            inclusive: true,
        }
    }

    #[must_use]
    pub fn threshold_below(threshold: f64) -> Self {
        Self::ThresholdBelow {
            threshold: CanonicalScalar::from_f64(threshold),
            inclusive: false,
        }
    }

    #[must_use]
    pub fn threshold_below_inclusive(threshold: f64) -> Self {
        Self::ThresholdBelow {
            threshold: CanonicalScalar::from_f64(threshold),
            inclusive: true,
        }
    }

    #[must_use]
    pub const fn non_finite_detected() -> Self {
        Self::NonFiniteDetected
    }

    fn hash_into(&self, hasher: &mut blake3::Hasher) {
        match self {
            Self::OnAnyChange => {
                hasher.update(&[1u8]);
            }
            Self::Equals { expected } => {
                hasher.update(&[2u8]);
                expected.hash_into(hasher);
            }
            Self::ThresholdAbove {
                threshold,
                inclusive,
            } => {
                hasher.update(&[3u8, u8::from(*inclusive)]);
                threshold.hash_into(hasher);
            }
            Self::ThresholdBelow {
                threshold,
                inclusive,
            } => {
                hasher.update(&[4u8, u8::from(*inclusive)]);
                threshold.hash_into(hasher);
            }
            Self::NonFiniteDetected => {
                hasher.update(&[5u8]);
            }
        }
    }
}

/// Specification used to register a watchpoint on `(entity_id, field_path)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchpointSpec {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<WatchpointId>,
    pub entity_id: u64,
    pub field_path: String,
    pub condition: WatchpointCondition,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub one_shot: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_hits: Option<u64>,
    #[serde(default)]
    pub pause_on_hit: bool,
}

const fn default_true() -> bool {
    true
}

impl WatchpointSpec {
    #[must_use]
    pub fn new(
        entity_id: u64,
        field_path: impl Into<String>,
        condition: WatchpointCondition,
    ) -> Self {
        Self {
            id: None,
            entity_id,
            field_path: field_path.into(),
            condition,
            label: None,
            enabled: true,
            one_shot: false,
            max_hits: None,
            pause_on_hit: false,
        }
    }

    #[must_use]
    pub fn with_id(mut self, id: impl Into<String>) -> Self {
        self.id = Some(WatchpointId::new(id));
        self
    }

    #[must_use]
    pub fn with_label(mut self, label: impl Into<String>) -> Self {
        self.label = Some(label.into());
        self
    }

    #[must_use]
    pub const fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    #[must_use]
    pub const fn with_one_shot(mut self, one_shot: bool) -> Self {
        self.one_shot = one_shot;
        self
    }

    #[must_use]
    pub const fn with_max_hits(mut self, max_hits: u64) -> Self {
        self.max_hits = Some(max_hits);
        self
    }

    #[must_use]
    pub const fn with_pause_on_hit(mut self, pause_on_hit: bool) -> Self {
        self.pause_on_hit = pause_on_hit;
        self
    }
}

/// Validated, parsed representation of a `"Component.field(.subfield)*"` path.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ParsedFieldPath {
    pub component: String,
    pub field: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub subfields: Vec<String>,
}

impl ParsedFieldPath {
    /// Parses and validates a component field path with zero-panic guarantees.
    pub fn parse(raw: &str) -> Result<Self, WatchpointError> {
        if raw.is_empty() || raw.len() > MAX_WATCHPOINT_PATH_LEN {
            return Err(WatchpointError::InvalidFieldPath {
                path: raw.to_owned(),
                reason: if raw.is_empty() {
                    "field path must not be empty".to_owned()
                } else {
                    format!("field path exceeds maximum length of {MAX_WATCHPOINT_PATH_LEN} bytes")
                },
            });
        }
        if raw
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return Err(WatchpointError::InvalidFieldPath {
                path: raw.to_owned(),
                reason: "field path must not contain whitespace or control characters".to_owned(),
            });
        }

        let segments: Vec<&str> = raw.split('.').collect();
        if segments.len() < 2 {
            return Err(WatchpointError::InvalidFieldPath {
                path: raw.to_owned(),
                reason: "field path must have at least `Component.field` segments".to_owned(),
            });
        }
        if segments.len() > MAX_WATCHPOINT_PATH_SEGMENTS {
            return Err(WatchpointError::InvalidFieldPath {
                path: raw.to_owned(),
                reason: format!(
                    "field path exceeds maximum depth of {MAX_WATCHPOINT_PATH_SEGMENTS} segments"
                ),
            });
        }
        for seg in &segments {
            if seg.is_empty() {
                return Err(WatchpointError::InvalidFieldPath {
                    path: raw.to_owned(),
                    reason: "field path contains an empty segment".to_owned(),
                });
            }
            if !seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b':')
            {
                return Err(WatchpointError::InvalidFieldPath {
                    path: raw.to_owned(),
                    reason: format!("segment `{seg}` contains unsupported characters"),
                });
            }
        }

        Ok(Self {
            component: segments[0].to_owned(),
            field: segments[1].to_owned(),
            subfields: segments[2..].iter().map(|s| (*s).to_owned()).collect(),
        })
    }
}

/// Errors returned by [`WatchpointDebugger`] management operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WatchpointError {
    InvalidFieldPath { path: String, reason: String },
    InvalidWatchpointId { id: String, reason: String },
    DuplicateWatchpointId { id: WatchpointId },
    WatchpointNotFound { id: WatchpointId },
    NonFiniteThreshold { kind: NonFiniteFloatKind },
}

impl fmt::Display for WatchpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidFieldPath { path, reason } => {
                write!(f, "invalid watchpoint field path `{path}`: {reason}")
            }
            Self::InvalidWatchpointId { id, reason } => {
                write!(f, "invalid watchpoint id `{id}`: {reason}")
            }
            Self::DuplicateWatchpointId { id } => {
                write!(f, "watchpoint id `{id}` is already registered")
            }
            Self::WatchpointNotFound { id } => {
                write!(f, "watchpoint id `{id}` does not exist")
            }
            Self::NonFiniteThreshold { kind } => {
                write!(
                    f,
                    "watchpoint threshold must be finite, got {}",
                    kind.as_str()
                )
            }
        }
    }
}

impl std::error::Error for WatchpointError {}

/// Reason why a watchpoint fired on a given tick.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WatchpointHitReason {
    ValueChanged,
    MatchedEquals,
    ThresholdAboveExceeded {
        threshold: CanonicalScalar,
        inclusive: bool,
    },
    ThresholdBelowViolated {
        threshold: CanonicalScalar,
        inclusive: bool,
    },
    NonFiniteDetected {
        kind: NonFiniteFloatKind,
    },
}

impl WatchpointHitReason {
    #[must_use]
    pub const fn short_label(&self) -> &'static str {
        match self {
            Self::ValueChanged => "changed",
            Self::MatchedEquals => "equals",
            Self::ThresholdAboveExceeded { .. } => "threshold_above",
            Self::ThresholdBelowViolated { .. } => "threshold_below",
            Self::NonFiniteDetected { .. } => "non_finite",
        }
    }

    fn hash_into(&self, hasher: &mut blake3::Hasher) {
        match self {
            Self::ValueChanged => {
                hasher.update(&[1u8]);
            }
            Self::MatchedEquals => {
                hasher.update(&[2u8]);
            }
            Self::ThresholdAboveExceeded {
                threshold,
                inclusive,
            } => {
                hasher.update(&[3u8, u8::from(*inclusive)]);
                threshold.hash_into(hasher);
            }
            Self::ThresholdBelowViolated {
                threshold,
                inclusive,
            } => {
                hasher.update(&[4u8, u8::from(*inclusive)]);
                threshold.hash_into(hasher);
            }
            Self::NonFiniteDetected { kind } => {
                hasher.update(&[5u8, kind.tag()]);
            }
        }
    }
}

/// Structured anomaly alert emitted for malformed paths, missing targets, or `NaN`/`Inf` values.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WatchpointAnomalyKind {
    MalformedFieldPath,
    NonFiniteThreshold,
    MissingEntity,
    MissingComponent,
    MissingField,
    InvalidSubfieldAccess,
    NonNumericThresholdTarget,
    NonFiniteValue { kind: NonFiniteFloatKind },
}

impl WatchpointAnomalyKind {
    fn hash_into(&self, hasher: &mut blake3::Hasher) {
        match self {
            Self::MalformedFieldPath => hasher.update(&[1u8]),
            Self::NonFiniteThreshold => hasher.update(&[2u8]),
            Self::MissingEntity => hasher.update(&[3u8]),
            Self::MissingComponent => hasher.update(&[4u8]),
            Self::MissingField => hasher.update(&[5u8]),
            Self::InvalidSubfieldAccess => hasher.update(&[6u8]),
            Self::NonNumericThresholdTarget => hasher.update(&[7u8]),
            Self::NonFiniteValue { kind } => hasher.update(&[8u8, kind.tag()]),
        };
    }
}

/// Bounded anomaly diagnostic record captured without panicking.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchpointAnomaly {
    pub sequence: u64,
    pub tick: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub watchpoint_id: Option<WatchpointId>,
    pub entity_id: u64,
    pub field_path: String,
    pub kind: WatchpointAnomalyKind,
    pub detail: String,
}

impl WatchpointAnomaly {
    fn hash_into(&self, hasher: &mut blake3::Hasher) {
        hasher.update(&self.sequence.to_le_bytes());
        hash_opt_u64(hasher, self.tick);
        hash_opt_str(
            hasher,
            self.watchpoint_id.as_ref().map(WatchpointId::as_str),
        );
        hasher.update(&self.entity_id.to_le_bytes());
        hash_str(hasher, &self.field_path);
        self.kind.hash_into(hasher);
        hash_str(hasher, &self.detail);
    }
}

/// Single deterministic audit entry recorded in the bounded change ring buffer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchpointAuditEntry {
    pub sequence: u64,
    pub tick: u64,
    pub watchpoint_id: WatchpointId,
    pub entity_id: u64,
    pub field_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_value: Option<WatchpointValue>,
    pub new_value: WatchpointValue,
    pub reason: WatchpointHitReason,
    pub hit_index: u64,
    pub auto_disabled: bool,
    pub bookmark_label: String,
}

impl WatchpointAuditEntry {
    fn hash_into(&self, hasher: &mut blake3::Hasher) {
        hasher.update(&self.sequence.to_le_bytes());
        hasher.update(&self.tick.to_le_bytes());
        hash_str(hasher, self.watchpoint_id.as_str());
        hasher.update(&self.entity_id.to_le_bytes());
        hash_str(hasher, &self.field_path);
        match &self.old_value {
            Some(v) => {
                hasher.update(&[1u8]);
                v.hash_into(hasher);
            }
            None => {
                hasher.update(&[0u8]);
            }
        }
        self.new_value.hash_into(hasher);
        self.reason.hash_into(hasher);
        hasher.update(&self.hit_index.to_le_bytes());
        hasher.update(&[u8::from(self.auto_disabled)]);
        hash_str(hasher, &self.bookmark_label);
    }
}

/// Transient pause metadata set when a watchpoint with `pause_on_hit = true` fires.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchpointPauseState {
    pub tick: u64,
    pub watchpoint_id: WatchpointId,
    pub entity_id: u64,
    pub field_path: String,
    pub reason: WatchpointHitReason,
}

impl WatchpointPauseState {
    fn hash_into(&self, hasher: &mut blake3::Hasher) {
        hasher.update(&self.tick.to_le_bytes());
        hash_str(hasher, self.watchpoint_id.as_str());
        hasher.update(&self.entity_id.to_le_bytes());
        hash_str(hasher, &self.field_path);
        self.reason.hash_into(hasher);
    }
}

/// Registered watchpoint record and its runtime tracking state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchpointRecord {
    pub id: WatchpointId,
    pub entity_id: u64,
    pub field_path: String,
    pub parsed_path: ParsedFieldPath,
    pub condition: WatchpointCondition,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub enabled: bool,
    pub one_shot: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_hits: Option<u64>,
    pub pause_on_hit: bool,
    pub hit_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_value: Option<WatchpointValue>,
}

impl WatchpointRecord {
    #[must_use]
    pub const fn effective_hit_limit(&self) -> Option<u64> {
        match (self.one_shot, self.max_hits) {
            (true, Some(limit)) => Some(if limit < 1 { limit } else { 1 }),
            (true, None) => Some(1),
            (false, limit) => limit,
        }
    }

    #[must_use]
    pub const fn is_exhausted(&self) -> bool {
        match self.effective_hit_limit() {
            Some(limit) => self.hit_count >= limit,
            None => false,
        }
    }

    #[must_use]
    pub fn summary(&self) -> WatchpointSummary {
        WatchpointSummary {
            id: self.id.clone(),
            entity_id: self.entity_id,
            field_path: self.field_path.clone(),
            condition: self.condition.clone(),
            label: self.label.clone(),
            enabled: self.enabled,
            one_shot: self.one_shot,
            max_hits: self.max_hits,
            pause_on_hit: self.pause_on_hit,
            hit_count: self.hit_count,
            exhausted: self.is_exhausted(),
        }
    }

    fn hash_into(&self, hasher: &mut blake3::Hasher) {
        hash_str(hasher, self.id.as_str());
        hasher.update(&self.entity_id.to_le_bytes());
        hash_str(hasher, &self.field_path);
        self.condition.hash_into(hasher);
        hash_opt_str(hasher, self.label.as_deref());
        hasher.update(&[
            u8::from(self.enabled),
            u8::from(self.one_shot),
            u8::from(self.pause_on_hit),
        ]);
        hash_opt_u64(hasher, self.max_hits);
        hasher.update(&self.hit_count.to_le_bytes());
        match &self.last_value {
            Some(v) => {
                hasher.update(&[1u8]);
                v.hash_into(hasher);
            }
            None => {
                hasher.update(&[0u8]);
            }
        }
    }
}

/// Serializable summary of a registered watchpoint included in [`WatchpointAuditReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchpointSummary {
    pub id: WatchpointId,
    pub entity_id: u64,
    pub field_path: String,
    pub condition: WatchpointCondition,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub enabled: bool,
    pub one_shot: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_hits: Option<u64>,
    pub pause_on_hit: bool,
    pub hit_count: u64,
    pub exhausted: bool,
}

impl WatchpointSummary {
    fn hash_into(&self, hasher: &mut blake3::Hasher) {
        hash_str(hasher, self.id.as_str());
        hasher.update(&self.entity_id.to_le_bytes());
        hash_str(hasher, &self.field_path);
        self.condition.hash_into(hasher);
        hash_opt_str(hasher, self.label.as_deref());
        hasher.update(&[
            u8::from(self.enabled),
            u8::from(self.one_shot),
            u8::from(self.pause_on_hit),
            u8::from(self.exhausted),
        ]);
        hash_opt_u64(hasher, self.max_hits);
        hasher.update(&self.hit_count.to_le_bytes());
    }
}

/// Filter applied when querying audit entries, bookmarks, or exporting a [`WatchpointAuditReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchpointAuditFilter {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entity_ids: Option<BTreeSet<u64>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub watchpoint_ids: Option<BTreeSet<WatchpointId>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_tick: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_tick: Option<u64>,
    #[serde(default = "default_true")]
    pub include_anomalies: bool,
}

impl Default for WatchpointAuditFilter {
    fn default() -> Self {
        Self {
            entity_ids: None,
            watchpoint_ids: None,
            start_tick: None,
            end_tick: None,
            include_anomalies: true,
        }
    }
}

impl WatchpointAuditFilter {
    #[must_use]
    pub fn for_entity(entity_id: u64) -> Self {
        Self {
            entity_ids: Some(BTreeSet::from([entity_id])),
            ..Self::default()
        }
    }

    #[must_use]
    pub fn for_tick_range(start_tick: u64, end_tick: u64) -> Self {
        Self {
            start_tick: Some(start_tick),
            end_tick: Some(end_tick),
            ..Self::default()
        }
    }

    #[must_use]
    pub fn with_entity(mut self, entity_id: u64) -> Self {
        self.entity_ids
            .get_or_insert_with(BTreeSet::new)
            .insert(entity_id);
        self
    }

    #[must_use]
    pub fn with_watchpoint_id(mut self, id: WatchpointId) -> Self {
        self.watchpoint_ids
            .get_or_insert_with(BTreeSet::new)
            .insert(id);
        self
    }

    #[must_use]
    pub const fn with_tick_range(mut self, start_tick: u64, end_tick: u64) -> Self {
        self.start_tick = Some(start_tick);
        self.end_tick = Some(end_tick);
        self
    }

    #[must_use]
    pub const fn with_include_anomalies(mut self, include: bool) -> Self {
        self.include_anomalies = include;
        self
    }

    fn matches_entry(&self, entry: &WatchpointAuditEntry) -> bool {
        if let Some(entities) = &self.entity_ids
            && !entities.contains(&entry.entity_id)
        {
            return false;
        }
        if let Some(ids) = &self.watchpoint_ids
            && !ids.contains(&entry.watchpoint_id)
        {
            return false;
        }
        if let Some(start) = self.start_tick
            && entry.tick < start
        {
            return false;
        }
        if let Some(end) = self.end_tick
            && entry.tick > end
        {
            return false;
        }
        if let (Some(start), Some(end)) = (self.start_tick, self.end_tick)
            && start > end
        {
            return false;
        }
        true
    }

    fn matches_anomaly(&self, anomaly: &WatchpointAnomaly) -> bool {
        if !self.include_anomalies {
            return false;
        }
        if let Some(entities) = &self.entity_ids
            && !entities.contains(&anomaly.entity_id)
        {
            return false;
        }
        if let Some(ids) = &self.watchpoint_ids {
            match &anomaly.watchpoint_id {
                Some(id) if ids.contains(id) => {}
                _ => return false,
            }
        }
        if let (Some(start), Some(end)) = (self.start_tick, self.end_tick)
            && start > end
        {
            return false;
        }
        if let Some(start) = self.start_tick {
            match anomaly.tick {
                Some(t) if t >= start => {}
                _ => return false,
            }
        }
        if let Some(end) = self.end_tick {
            match anomaly.tick {
                Some(t) if t <= end => {}
                _ => return false,
            }
        }
        true
    }
}

/// Outcome of evaluating all enabled watchpoints on a single simulation tick.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchpointTickOutcome {
    pub tick: u64,
    pub hits: Vec<WatchpointAuditEntry>,
    pub anomalies: Vec<WatchpointAnomaly>,
    pub pause_triggered: bool,
    pub triggered_watchpoint_ids: BTreeSet<WatchpointId>,
}

/// Canonical, serializable audit report with domain-separated BLAKE3 digest and time-machine bookmarks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchpointAuditReport {
    pub schema_version: u32,
    pub state_hash_hex: String,
    pub report_digest_hex: String,
    pub audit_capacity: usize,
    pub total_hits_recorded: u64,
    pub evicted_hits: u64,
    pub total_anomalies_recorded: u64,
    pub evicted_anomalies: u64,
    pub paused: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pause_state: Option<WatchpointPauseState>,
    pub watchpoints: BTreeMap<WatchpointId, WatchpointSummary>,
    pub entries: Vec<WatchpointAuditEntry>,
    pub anomalies: Vec<WatchpointAnomaly>,
    pub bookmarks: Vec<TimelineMarker>,
}

impl WatchpointAuditReport {
    #[must_use]
    pub fn compute_digest_hex(&self) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(WATCHPOINT_DEBUGGER_REPORT_DIGEST_DOMAIN);
        hasher.update(&self.schema_version.to_le_bytes());
        hash_str(&mut hasher, &self.state_hash_hex);
        hasher.update(&(self.audit_capacity as u64).to_le_bytes());
        hasher.update(&self.total_hits_recorded.to_le_bytes());
        hasher.update(&self.evicted_hits.to_le_bytes());
        hasher.update(&self.total_anomalies_recorded.to_le_bytes());
        hasher.update(&self.evicted_anomalies.to_le_bytes());
        hasher.update(&[u8::from(self.paused)]);
        match &self.pause_state {
            Some(ps) => {
                hasher.update(&[1u8]);
                ps.hash_into(&mut hasher);
            }
            None => {
                hasher.update(&[0u8]);
            }
        }
        hasher.update(&(self.watchpoints.len() as u64).to_le_bytes());
        for (id, summary) in &self.watchpoints {
            hash_str(&mut hasher, id.as_str());
            summary.hash_into(&mut hasher);
        }
        hasher.update(&(self.entries.len() as u64).to_le_bytes());
        for entry in &self.entries {
            entry.hash_into(&mut hasher);
        }
        hasher.update(&(self.anomalies.len() as u64).to_le_bytes());
        for anomaly in &self.anomalies {
            anomaly.hash_into(&mut hasher);
        }
        hasher.update(&(self.bookmarks.len() as u64).to_le_bytes());
        for marker in &self.bookmarks {
            hasher.update(&marker.tick.to_le_bytes());
            hash_str(&mut hasher, &marker.label);
        }
        hasher.finalize().to_hex().to_string()
    }

    pub fn to_json(&self) -> Result<String, InspectorError> {
        serialize_json(self)
    }

    pub fn from_json(input: &str) -> Result<Self, InspectorError> {
        deserialize_json(input)
    }

    pub fn to_ron(&self) -> Result<String, InspectorError> {
        serialize_ron(self)
    }

    pub fn from_ron(input: &str) -> Result<Self, InspectorError> {
        deserialize_ron(input)
    }
}

/// Fixed-capacity bounded ring buffer preserving chronological order.
#[derive(Debug, Clone, PartialEq, Eq)]
struct BoundedRing<T> {
    slots: Vec<Option<T>>,
    write_cursor: usize,
    len: usize,
    total_recorded: u64,
}

impl<T> BoundedRing<T> {
    fn new(capacity: usize) -> Self {
        let cap = capacity.clamp(1, MAX_WATCHPOINT_AUDIT_CAPACITY);
        let mut slots = Vec::with_capacity(cap);
        for _ in 0..cap {
            slots.push(None);
        }
        Self {
            slots,
            write_cursor: 0,
            len: 0,
            total_recorded: 0,
        }
    }

    const fn capacity(&self) -> usize {
        self.slots.len()
    }

    const fn len(&self) -> usize {
        self.len
    }

    const fn is_empty(&self) -> bool {
        self.len == 0
    }

    const fn total_recorded(&self) -> u64 {
        self.total_recorded
    }

    const fn evicted_count(&self) -> u64 {
        self.total_recorded.saturating_sub(self.len as u64)
    }

    fn push(&mut self, item: T) {
        let cap = self.slots.len();
        self.slots[self.write_cursor] = Some(item);
        self.write_cursor = (self.write_cursor + 1) % cap;
        if self.len < cap {
            self.len += 1;
        }
        self.total_recorded = self.total_recorded.saturating_add(1);
    }

    fn clear(&mut self) {
        for slot in &mut self.slots {
            *slot = None;
        }
        self.write_cursor = 0;
        self.len = 0;
        self.total_recorded = 0;
    }

    fn iter_chronological(&self) -> impl Iterator<Item = &T> {
        let cap = self.slots.len();
        let start = if self.len == 0 {
            0
        } else {
            (self.write_cursor + cap - self.len) % cap
        };
        (0..self.len).filter_map(move |offset| {
            let idx = (start + offset) % cap;
            self.slots[idx].as_ref()
        })
    }
}

#[derive(Debug, Clone)]
struct WatchpointDebuggerPieSnapshot {
    watchpoints: BTreeMap<WatchpointId, WatchpointRecord>,
    audit_log: BoundedRing<WatchpointAuditEntry>,
    anomalies: BoundedRing<WatchpointAnomaly>,
    next_sequence: u64,
    pause_state: Option<WatchpointPauseState>,
}

/// Pure-Rust, headless, deterministic component-field watchpoint and state-change audit debugger.
///
/// Supports deterministic registration/enable/disable/removal of conditional watchpoints on
/// `(entity_id, field_path)`, bounded ring audit & anomaly logs, time-machine bookmark generation,
/// canonical JSON/RON report export, domain-separated BLAKE3 state hashing, and zero-leak
/// [`PieParticipant`] snapshot/reset/restore semantics.
#[derive(Debug, Clone)]
pub struct WatchpointDebugger {
    watchpoints: BTreeMap<WatchpointId, WatchpointRecord>,
    audit_log: BoundedRing<WatchpointAuditEntry>,
    anomalies: BoundedRing<WatchpointAnomaly>,
    next_sequence: u64,
    pause_state: Option<WatchpointPauseState>,
    pie_snapshot: Option<WatchpointDebuggerPieSnapshot>,
}

impl Default for WatchpointDebugger {
    fn default() -> Self {
        Self::new()
    }
}

impl PartialEq for WatchpointDebugger {
    fn eq(&self, other: &Self) -> bool {
        self.watchpoints == other.watchpoints
            && self.audit_log == other.audit_log
            && self.anomalies == other.anomalies
            && self.next_sequence == other.next_sequence
            && self.pause_state == other.pause_state
    }
}

impl Eq for WatchpointDebugger {}

impl WatchpointDebugger {
    /// Creates a new debugger with [`DEFAULT_WATCHPOINT_AUDIT_CAPACITY`].
    #[must_use]
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_WATCHPOINT_AUDIT_CAPACITY)
    }

    /// Creates a new debugger with a bounded ring capacity clamped to `1..=MAX_WATCHPOINT_AUDIT_CAPACITY`.
    #[must_use]
    pub fn with_capacity(audit_capacity: usize) -> Self {
        Self {
            watchpoints: BTreeMap::new(),
            audit_log: BoundedRing::new(audit_capacity),
            anomalies: BoundedRing::new(audit_capacity),
            next_sequence: 1,
            pause_state: None,
            pie_snapshot: None,
        }
    }

    /// Registers a conditional watchpoint on `(entity_id, field_path)`.
    ///
    /// Malformed paths and non-finite thresholds never panic: they record a structured
    /// [`WatchpointAnomaly`] and return an explicit [`WatchpointError`].
    pub fn register(&mut self, spec: WatchpointSpec) -> Result<WatchpointId, WatchpointError> {
        let parsed_path = match ParsedFieldPath::parse(&spec.field_path) {
            Ok(parsed) => parsed,
            Err(err) => {
                self.push_anomaly(
                    None,
                    spec.id.clone(),
                    spec.entity_id,
                    spec.field_path.clone(),
                    WatchpointAnomalyKind::MalformedFieldPath,
                    err.to_string(),
                );
                return Err(err);
            }
        };

        if let Some(non_finite_kind) = match &spec.condition {
            WatchpointCondition::ThresholdAbove { threshold, .. }
            | WatchpointCondition::ThresholdBelow { threshold, .. } => threshold.non_finite_kind(),
            _ => None,
        } {
            let err = WatchpointError::NonFiniteThreshold {
                kind: non_finite_kind,
            };
            self.push_anomaly(
                None,
                spec.id.clone(),
                spec.entity_id,
                spec.field_path.clone(),
                WatchpointAnomalyKind::NonFiniteThreshold,
                err.to_string(),
            );
            return Err(err);
        }

        let id = match spec.id {
            Some(explicit) => {
                if explicit.0.is_empty()
                    || explicit
                        .0
                        .bytes()
                        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
                {
                    return Err(WatchpointError::InvalidWatchpointId {
                        id: explicit.0,
                        reason: "watchpoint id must be non-empty and free of whitespace/control characters".to_owned(),
                    });
                }
                explicit
            }
            None => WatchpointId::derive_deterministic(
                spec.entity_id,
                &spec.field_path,
                &spec.condition,
                spec.one_shot,
                spec.max_hits,
            ),
        };

        if self.watchpoints.contains_key(&id) {
            return Err(WatchpointError::DuplicateWatchpointId { id });
        }

        let record = WatchpointRecord {
            id: id.clone(),
            entity_id: spec.entity_id,
            field_path: spec.field_path,
            parsed_path,
            condition: spec.condition,
            label: spec.label,
            enabled: spec.enabled,
            one_shot: spec.one_shot,
            max_hits: spec.max_hits,
            pause_on_hit: spec.pause_on_hit,
            hit_count: 0,
            last_value: None,
        };
        self.watchpoints.insert(id.clone(), record);
        Ok(id)
    }

    /// Removes a watchpoint by ID, returning `true` if it existed.
    pub fn remove(&mut self, id: &WatchpointId) -> bool {
        self.watchpoints.remove(id).is_some()
    }

    /// Enables or disables an existing watchpoint.
    pub fn set_enabled(&mut self, id: &WatchpointId, enabled: bool) -> Result<(), WatchpointError> {
        let record = self
            .watchpoints
            .get_mut(id)
            .ok_or_else(|| WatchpointError::WatchpointNotFound { id: id.clone() })?;
        record.enabled = enabled;
        Ok(())
    }

    /// Enables an existing watchpoint.
    pub fn enable(&mut self, id: &WatchpointId) -> Result<(), WatchpointError> {
        self.set_enabled(id, true)
    }

    /// Disables an existing watchpoint.
    pub fn disable(&mut self, id: &WatchpointId) -> Result<(), WatchpointError> {
        self.set_enabled(id, false)
    }

    #[must_use]
    pub fn get(&self, id: &WatchpointId) -> Option<&WatchpointRecord> {
        self.watchpoints.get(id)
    }

    #[must_use]
    pub const fn watchpoints(&self) -> &BTreeMap<WatchpointId, WatchpointRecord> {
        &self.watchpoints
    }

    #[must_use]
    pub fn watchpoint_count(&self) -> usize {
        self.watchpoints.len()
    }

    #[must_use]
    pub const fn audit_capacity(&self) -> usize {
        self.audit_log.capacity()
    }

    #[must_use]
    pub const fn audit_len(&self) -> usize {
        self.audit_log.len()
    }

    #[must_use]
    pub const fn audit_is_empty(&self) -> bool {
        self.audit_log.is_empty()
    }

    #[must_use]
    pub const fn total_hits_recorded(&self) -> u64 {
        self.audit_log.total_recorded()
    }

    #[must_use]
    pub const fn evicted_hits(&self) -> u64 {
        self.audit_log.evicted_count()
    }

    #[must_use]
    pub const fn anomaly_len(&self) -> usize {
        self.anomalies.len()
    }

    #[must_use]
    pub const fn total_anomalies_recorded(&self) -> u64 {
        self.anomalies.total_recorded()
    }

    #[must_use]
    pub const fn evicted_anomalies(&self) -> u64 {
        self.anomalies.evicted_count()
    }

    #[must_use]
    pub const fn is_paused(&self) -> bool {
        self.pause_state.is_some()
    }

    #[must_use]
    pub const fn pause_state(&self) -> Option<&WatchpointPauseState> {
        self.pause_state.as_ref()
    }

    /// Clears the transient pause flag while keeping registered watchpoints and audit logs intact.
    pub fn resume(&mut self) {
        self.pause_state = None;
    }

    /// Clears all runtime audit logs, anomalies, pause state, hit counters, and cached baselines
    /// while retaining the watchpoint definitions themselves.
    pub fn clear_runtime_state(&mut self) {
        self.audit_log.clear();
        self.anomalies.clear();
        self.next_sequence = 1;
        self.pause_state = None;
        for record in self.watchpoints.values_mut() {
            record.hit_count = 0;
            record.last_value = None;
        }
    }

    /// Evaluates all enabled watchpoints against a slice of [`EntitySnapshot`] values.
    ///
    /// Snapshot slice ordering does not affect determinism because entities are indexed into a
    /// [`BTreeMap`] by `entity_bits` and watchpoints are evaluated in deterministic [`BTreeMap`] order.
    pub fn evaluate_snapshots(
        &mut self,
        tick: u64,
        entities: &[EntitySnapshot],
    ) -> WatchpointTickOutcome {
        let mut entity_index: BTreeMap<u64, &EntitySnapshot> = BTreeMap::new();
        for entity in entities {
            entity_index.insert(entity.entity_bits, entity);
        }

        let ordered_ids: Vec<WatchpointId> = self.watchpoints.keys().cloned().collect();
        let mut hits = Vec::new();
        let mut anomalies = Vec::new();
        let mut pause_triggered = false;
        let mut triggered_watchpoint_ids = BTreeSet::new();

        for id in ordered_ids {
            let (entity_id, field_path, parsed_path, enabled, exhausted) = {
                let Some(record) = self.watchpoints.get(&id) else {
                    continue;
                };
                (
                    record.entity_id,
                    record.field_path.clone(),
                    record.parsed_path.clone(),
                    record.enabled,
                    record.is_exhausted(),
                )
            };

            if !enabled || exhausted {
                continue;
            }

            let Some(entity) = entity_index.get(&entity_id).copied() else {
                let anomaly = self.push_anomaly(
                    Some(tick),
                    Some(id),
                    entity_id,
                    field_path,
                    WatchpointAnomalyKind::MissingEntity,
                    format!("entity {entity_id} not present in tick {tick} snapshot"),
                );
                anomalies.push(anomaly);
                continue;
            };

            match resolve_entity_field_path(entity, &parsed_path) {
                Ok(value) => {
                    self.evaluate_resolved_value(
                        tick,
                        &id,
                        value,
                        &mut hits,
                        &mut anomalies,
                        &mut pause_triggered,
                        &mut triggered_watchpoint_ids,
                    );
                }
                Err((kind, detail)) => {
                    let anomaly = self.push_anomaly(
                        Some(tick),
                        Some(id),
                        entity_id,
                        field_path,
                        kind,
                        detail,
                    );
                    anomalies.push(anomaly);
                }
            }
        }

        WatchpointTickOutcome {
            tick,
            hits,
            anomalies,
            pause_triggered,
            triggered_watchpoint_ids,
        }
    }

    /// Evaluates all enabled watchpoints directly against an ECS [`World`] and
    /// [`InspectorComponentRegistry`].
    pub fn evaluate_world(
        &mut self,
        tick: u64,
        world: &World,
        registry: &InspectorComponentRegistry,
    ) -> WatchpointTickOutcome {
        let watched_entities: BTreeSet<u64> = self
            .watchpoints
            .values()
            .filter(|wp| wp.enabled && !wp.is_exhausted())
            .map(|wp| wp.entity_id)
            .collect();

        let mut snapshots = Vec::with_capacity(watched_entities.len());
        for entity_bits in watched_entities {
            if let Some(entity) = find_entity_by_bits(world, entity_bits)
                && let Ok(snapshot) = registry.inspect_entity(world, entity)
            {
                snapshots.push(snapshot);
            }
        }
        self.evaluate_snapshots(tick, &snapshots)
    }

    /// Evaluates all enabled watchpoints against a direct `(entity_id, field_path) -> value` map.
    pub fn evaluate_field_map(
        &mut self,
        tick: u64,
        values: &BTreeMap<(u64, String), SerializedFieldValue>,
    ) -> WatchpointTickOutcome {
        let ordered_ids: Vec<WatchpointId> = self.watchpoints.keys().cloned().collect();
        let mut hits = Vec::new();
        let mut anomalies = Vec::new();
        let mut pause_triggered = false;
        let mut triggered_watchpoint_ids = BTreeSet::new();

        for id in ordered_ids {
            let (entity_id, field_path, enabled, exhausted) = {
                let Some(record) = self.watchpoints.get(&id) else {
                    continue;
                };
                (
                    record.entity_id,
                    record.field_path.clone(),
                    record.enabled,
                    record.is_exhausted(),
                )
            };

            if !enabled || exhausted {
                continue;
            }

            if let Some(raw_value) = values.get(&(entity_id, field_path.clone())) {
                let value = WatchpointValue::from(raw_value);
                self.evaluate_resolved_value(
                    tick,
                    &id,
                    value,
                    &mut hits,
                    &mut anomalies,
                    &mut pause_triggered,
                    &mut triggered_watchpoint_ids,
                );
            } else {
                let anomaly = self.push_anomaly(
                    Some(tick),
                    Some(id),
                    entity_id,
                    field_path.clone(),
                    WatchpointAnomalyKind::MissingField,
                    format!(
                        "field `{field_path}` on entity {entity_id} not present in tick {tick} map"
                    ),
                );
                anomalies.push(anomaly);
            }
        }

        WatchpointTickOutcome {
            tick,
            hits,
            anomalies,
            pause_triggered,
            triggered_watchpoint_ids,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn evaluate_resolved_value(
        &mut self,
        tick: u64,
        id: &WatchpointId,
        new_value: WatchpointValue,
        hits: &mut Vec<WatchpointAuditEntry>,
        anomalies: &mut Vec<WatchpointAnomaly>,
        pause_triggered: &mut bool,
        triggered_watchpoint_ids: &mut BTreeSet<WatchpointId>,
    ) {
        let non_finite = new_value.first_non_finite();
        let (entity_id, field_path, condition, old_value, label, pause_on_hit) = {
            let Some(record) = self.watchpoints.get(id) else {
                return;
            };
            (
                record.entity_id,
                record.field_path.clone(),
                record.condition.clone(),
                record.last_value.clone(),
                record.label.clone(),
                record.pause_on_hit,
            )
        };

        // Always emit a structured non-finite anomaly when NaN/Inf is encountered on non-NonFinite
        // watchpoints so numerical corruption is never silently swallowed.
        if let Some(kind) = non_finite
            && !matches!(condition, WatchpointCondition::NonFiniteDetected)
        {
            let anomaly = self.push_anomaly(
                Some(tick),
                Some(id.clone()),
                entity_id,
                field_path.clone(),
                WatchpointAnomalyKind::NonFiniteValue { kind },
                format!(
                    "non-finite value ({}) detected at `{field_path}` on entity {entity_id} at tick {tick}",
                    kind.as_str()
                ),
            );
            anomalies.push(anomaly);
        }

        let mut hit_reason: Option<WatchpointHitReason> = None;
        match &condition {
            WatchpointCondition::OnAnyChange => {
                if let Some(prev) = &old_value
                    && prev != &new_value
                {
                    hit_reason = Some(WatchpointHitReason::ValueChanged);
                }
            }
            WatchpointCondition::Equals { expected } => {
                if &new_value == expected {
                    hit_reason = Some(WatchpointHitReason::MatchedEquals);
                }
            }
            WatchpointCondition::ThresholdAbove {
                threshold,
                inclusive,
            } => {
                if non_finite.is_none() {
                    match (new_value.as_finite_f64(), threshold.as_finite()) {
                        (Some(val), Some(limit)) => {
                            let crossed = if *inclusive {
                                val >= limit
                            } else {
                                val > limit
                            };
                            if crossed {
                                hit_reason = Some(WatchpointHitReason::ThresholdAboveExceeded {
                                    threshold: *threshold,
                                    inclusive: *inclusive,
                                });
                            }
                        }
                        (None, _) => {
                            let anomaly = self.push_anomaly(
                                Some(tick),
                                Some(id.clone()),
                                entity_id,
                                field_path.clone(),
                                WatchpointAnomalyKind::NonNumericThresholdTarget,
                                format!(
                                    "field `{field_path}` on entity {entity_id} is not numeric for ThresholdAbove"
                                ),
                            );
                            anomalies.push(anomaly);
                        }
                        (_, None) => {}
                    }
                }
            }
            WatchpointCondition::ThresholdBelow {
                threshold,
                inclusive,
            } => {
                if non_finite.is_none() {
                    match (new_value.as_finite_f64(), threshold.as_finite()) {
                        (Some(val), Some(limit)) => {
                            let crossed = if *inclusive {
                                val <= limit
                            } else {
                                val < limit
                            };
                            if crossed {
                                hit_reason = Some(WatchpointHitReason::ThresholdBelowViolated {
                                    threshold: *threshold,
                                    inclusive: *inclusive,
                                });
                            }
                        }
                        (None, _) => {
                            let anomaly = self.push_anomaly(
                                Some(tick),
                                Some(id.clone()),
                                entity_id,
                                field_path.clone(),
                                WatchpointAnomalyKind::NonNumericThresholdTarget,
                                format!(
                                    "field `{field_path}` on entity {entity_id} is not numeric for ThresholdBelow"
                                ),
                            );
                            anomalies.push(anomaly);
                        }
                        (_, None) => {}
                    }
                }
            }
            WatchpointCondition::NonFiniteDetected => {
                if let Some(kind) = non_finite {
                    hit_reason = Some(WatchpointHitReason::NonFiniteDetected { kind });
                }
            }
        }

        let Some(record) = self.watchpoints.get_mut(id) else {
            return;
        };
        record.last_value = Some(new_value.clone());

        if let Some(reason) = hit_reason {
            record.hit_count = record.hit_count.saturating_add(1);
            let hit_index = record.hit_count;
            let auto_disabled = record.is_exhausted();
            if auto_disabled {
                record.enabled = false;
            }

            let bookmark_label = match label {
                Some(custom) => format!(
                    "watchpoint:{}:{custom} ({})",
                    id.as_str(),
                    reason.short_label()
                ),
                None => format!(
                    "watchpoint:{}:e{entity_id}:{field_path} ({})",
                    id.as_str(),
                    reason.short_label()
                ),
            };

            let seq = self.alloc_sequence();
            let entry = WatchpointAuditEntry {
                sequence: seq,
                tick,
                watchpoint_id: id.clone(),
                entity_id,
                field_path: field_path.clone(),
                old_value,
                new_value,
                reason: reason.clone(),
                hit_index,
                auto_disabled,
                bookmark_label,
            };
            self.audit_log.push(entry.clone());
            hits.push(entry);
            triggered_watchpoint_ids.insert(id.clone());

            if pause_on_hit {
                *pause_triggered = true;
                if self.pause_state.is_none() {
                    self.pause_state = Some(WatchpointPauseState {
                        tick,
                        watchpoint_id: id.clone(),
                        entity_id,
                        field_path,
                        reason,
                    });
                }
            }
        }
    }

    /// Returns all currently retained audit entries matching `filter` in chronological order.
    #[must_use]
    pub fn query_audit_entries(&self, filter: &WatchpointAuditFilter) -> Vec<WatchpointAuditEntry> {
        self.audit_log
            .iter_chronological()
            .filter(|entry| filter.matches_entry(entry))
            .cloned()
            .collect()
    }

    /// Returns all currently retained anomalies matching `filter` in chronological order.
    #[must_use]
    pub fn query_anomalies(&self, filter: &WatchpointAuditFilter) -> Vec<WatchpointAnomaly> {
        self.anomalies
            .iter_chronological()
            .filter(|anomaly| filter.matches_anomaly(anomaly))
            .cloned()
            .collect()
    }

    /// Exports deterministic time-machine [`TimelineMarker`] bookmarks for matching audit entries.
    ///
    /// When multiple watchpoints fire on the same tick, their labels are merged deterministically
    /// in sequence order so each tick maps to one canonical bookmark.
    #[must_use]
    pub fn export_timeline_bookmarks(&self, filter: &WatchpointAuditFilter) -> Vec<TimelineMarker> {
        let mut by_tick: BTreeMap<u64, Vec<String>> = BTreeMap::new();
        for entry in self.audit_log.iter_chronological() {
            if filter.matches_entry(entry) {
                by_tick
                    .entry(entry.tick)
                    .or_default()
                    .push(entry.bookmark_label.clone());
            }
        }
        by_tick
            .into_iter()
            .map(|(tick, labels)| TimelineMarker {
                tick,
                label: labels.join(" | "),
            })
            .collect()
    }

    /// Applies filtered watchpoint bookmarks onto a [`TimelinePanel`] and returns the count added.
    pub fn apply_bookmarks_to_timeline(
        &self,
        timeline: &mut TimelinePanel,
        filter: &WatchpointAuditFilter,
    ) -> usize {
        let bookmarks = self.export_timeline_bookmarks(filter);
        let count = bookmarks.len();
        for marker in bookmarks {
            timeline.add_marker(marker.tick, marker.label);
        }
        count
    }

    /// Builds a canonical [`WatchpointAuditReport`] filtered by `filter`.
    #[must_use]
    pub fn export_report(&self, filter: &WatchpointAuditFilter) -> WatchpointAuditReport {
        let entries = self.query_audit_entries(filter);
        let anomalies = self.query_anomalies(filter);
        let bookmarks = self.export_timeline_bookmarks(filter);
        let watchpoints: BTreeMap<WatchpointId, WatchpointSummary> = self
            .watchpoints
            .iter()
            .filter(|(id, record)| {
                let entity_ok = filter
                    .entity_ids
                    .as_ref()
                    .is_none_or(|set| set.contains(&record.entity_id));
                let id_ok = filter
                    .watchpoint_ids
                    .as_ref()
                    .is_none_or(|set| set.contains(*id));
                entity_ok && id_ok
            })
            .map(|(id, record)| (id.clone(), record.summary()))
            .collect();

        let state_hash_hex = self.state_hash_hex();
        let mut report = WatchpointAuditReport {
            schema_version: WATCHPOINT_DEBUGGER_SCHEMA_VERSION,
            state_hash_hex,
            report_digest_hex: String::new(),
            audit_capacity: self.audit_log.capacity(),
            total_hits_recorded: self.audit_log.total_recorded(),
            evicted_hits: self.audit_log.evicted_count(),
            total_anomalies_recorded: self.anomalies.total_recorded(),
            evicted_anomalies: self.anomalies.evicted_count(),
            paused: self.pause_state.is_some(),
            pause_state: self.pause_state.clone(),
            watchpoints,
            entries,
            anomalies,
            bookmarks,
        };
        report.report_digest_hex = report.compute_digest_hex();
        report
    }

    /// Exports a filtered canonical JSON audit report.
    pub fn export_report_json(
        &self,
        filter: &WatchpointAuditFilter,
    ) -> Result<String, InspectorError> {
        self.export_report(filter).to_json()
    }

    /// Exports a filtered canonical RON audit report.
    pub fn export_report_ron(
        &self,
        filter: &WatchpointAuditFilter,
    ) -> Result<String, InspectorError> {
        self.export_report(filter).to_ron()
    }

    /// Computes a domain-separated BLAKE3 digest of all watchpoints, runtime counters, pause state,
    /// audit log entries, and anomaly records.
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(WATCHPOINT_DEBUGGER_STATE_HASH_DOMAIN);
        hasher.update(&self.next_sequence.to_le_bytes());

        match &self.pause_state {
            Some(ps) => {
                hasher.update(&[1u8]);
                ps.hash_into(&mut hasher);
            }
            None => {
                hasher.update(&[0u8]);
            }
        }

        hasher.update(&(self.watchpoints.len() as u64).to_le_bytes());
        for (id, record) in &self.watchpoints {
            hash_str(&mut hasher, id.as_str());
            record.hash_into(&mut hasher);
        }

        hasher.update(&(self.audit_log.capacity() as u64).to_le_bytes());
        hasher.update(&self.audit_log.total_recorded().to_le_bytes());
        hasher.update(&(self.audit_log.len() as u64).to_le_bytes());
        for entry in self.audit_log.iter_chronological() {
            entry.hash_into(&mut hasher);
        }

        hasher.update(&(self.anomalies.capacity() as u64).to_le_bytes());
        hasher.update(&self.anomalies.total_recorded().to_le_bytes());
        hasher.update(&(self.anomalies.len() as u64).to_le_bytes());
        for anomaly in self.anomalies.iter_chronological() {
            anomaly.hash_into(&mut hasher);
        }

        *hasher.finalize().as_bytes()
    }

    /// Hex-encoded [`Self::state_hash`].
    #[must_use]
    pub fn state_hash_hex(&self) -> String {
        blake3::Hash::from_bytes(self.state_hash())
            .to_hex()
            .to_string()
    }

    fn alloc_sequence(&mut self) -> u64 {
        let seq = self.next_sequence;
        self.next_sequence = self.next_sequence.saturating_add(1);
        seq
    }

    fn push_anomaly(
        &mut self,
        tick: Option<u64>,
        watchpoint_id: Option<WatchpointId>,
        entity_id: u64,
        field_path: String,
        kind: WatchpointAnomalyKind,
        detail: String,
    ) -> WatchpointAnomaly {
        let sequence = self.alloc_sequence();
        let anomaly = WatchpointAnomaly {
            sequence,
            tick,
            watchpoint_id,
            entity_id,
            field_path,
            kind,
            detail,
        };
        self.anomalies.push(anomaly.clone());
        anomaly
    }
}

impl PieParticipant for WatchpointDebugger {
    fn participant_name(&self) -> &'static str {
        "watchpoint_debugger"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(WatchpointDebuggerPieSnapshot {
            watchpoints: self.watchpoints.clone(),
            audit_log: self.audit_log.clone(),
            anomalies: self.anomalies.clone(),
            next_sequence: self.next_sequence,
            pause_state: self.pause_state.clone(),
        });
    }

    fn reset_pie_state(&mut self) {
        self.clear_runtime_state();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.watchpoints = snapshot.watchpoints;
            self.audit_log = snapshot.audit_log;
            self.anomalies = snapshot.anomalies;
            self.next_sequence = snapshot.next_sequence;
            self.pause_state = snapshot.pause_state;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

fn resolve_entity_field_path(
    entity: &EntitySnapshot,
    parsed: &ParsedFieldPath,
) -> Result<WatchpointValue, (WatchpointAnomalyKind, String)> {
    let component = entity
        .components
        .iter()
        .find(|c| c.name == parsed.component)
        .ok_or_else(|| {
            (
                WatchpointAnomalyKind::MissingComponent,
                format!(
                    "component `{}` not found on entity {}",
                    parsed.component, entity.entity_bits
                ),
            )
        })?;

    let field = component
        .fields
        .iter()
        .find(|f| f.name == parsed.field)
        .ok_or_else(|| {
            (
                WatchpointAnomalyKind::MissingField,
                format!(
                    "field `{}.{}` not found on entity {}",
                    parsed.component, parsed.field, entity.entity_bits
                ),
            )
        })?;

    let mut current = WatchpointValue::from(&field.value);
    for seg in &parsed.subfields {
        current = resolve_subfield(&current, seg).ok_or_else(|| {
            (
                WatchpointAnomalyKind::InvalidSubfieldAccess,
                format!(
                    "cannot traverse subfield `{seg}` on `{}.{}` of entity {}",
                    parsed.component, parsed.field, entity.entity_bits
                ),
            )
        })?;
    }
    Ok(current)
}

fn resolve_subfield(value: &WatchpointValue, seg: &str) -> Option<WatchpointValue> {
    match value {
        WatchpointValue::Vec2(v) => match seg {
            "x" | "0" => Some(WatchpointValue::F32(v[0])),
            "y" | "1" => Some(WatchpointValue::F32(v[1])),
            _ => None,
        },
        WatchpointValue::Vec3(v) => match seg {
            "x" | "0" => Some(WatchpointValue::F32(v[0])),
            "y" | "1" => Some(WatchpointValue::F32(v[1])),
            "z" | "2" => Some(WatchpointValue::F32(v[2])),
            _ => None,
        },
        WatchpointValue::Quat(v) => match seg {
            "x" | "0" => Some(WatchpointValue::F32(v[0])),
            "y" | "1" => Some(WatchpointValue::F32(v[1])),
            "z" | "2" => Some(WatchpointValue::F32(v[2])),
            "w" | "3" => Some(WatchpointValue::F32(v[3])),
            _ => None,
        },
        WatchpointValue::Enum { variant, fields } => {
            if seg == "variant" {
                Some(WatchpointValue::String(variant.clone()))
            } else {
                fields.get(seg).cloned()
            }
        }
        _ => None,
    }
}

fn hash_str(hasher: &mut blake3::Hasher, value: &str) {
    hasher.update(&(value.len() as u64).to_le_bytes());
    hasher.update(value.as_bytes());
}

fn hash_opt_str(hasher: &mut blake3::Hasher, value: Option<&str>) {
    match value {
        Some(s) => {
            hasher.update(&[1u8]);
            hash_str(hasher, s);
        }
        None => {
            hasher.update(&[0u8]);
        }
    }
}

fn hash_opt_u64(hasher: &mut blake3::Hasher, value: Option<u64>) {
    match value {
        Some(v) => {
            hasher.update(&[1u8]);
            hasher.update(&v.to_le_bytes());
        }
        None => {
            hasher.update(&[0u8]);
        }
    }
}

#[cfg(test)]
mod tests {
    use unbound_engine_core::canonical_f32_bits;

    use super::*;
    use crate::registry::{ComponentSnapshot, FieldSnapshot, SnapshotFieldKind};

    fn _verify_canonical_f32_helper(v: f32) -> u32 {
        canonical_f32_bits(v)
    }

    fn make_f32_field(name: &str, value: f32) -> FieldSnapshot {
        FieldSnapshot {
            name: name.to_owned(),
            type_name: "f32".to_owned(),
            kind: SnapshotFieldKind::F32,
            value: SerializedFieldValue::F32(value),
            read_only: false,
            min: None,
            max: None,
            step: None,
            label: None,
            group: None,
            tooltip: None,
            enum_variants: Vec::new(),
        }
    }

    fn make_vec3_field(name: &str, value: [f32; 3]) -> FieldSnapshot {
        FieldSnapshot {
            name: name.to_owned(),
            type_name: "Vec3".to_owned(),
            kind: SnapshotFieldKind::Vec3,
            value: SerializedFieldValue::Vec3(value),
            read_only: false,
            min: None,
            max: None,
            step: None,
            label: None,
            group: None,
            tooltip: None,
            enum_variants: Vec::new(),
        }
    }

    fn make_entity(entity_bits: u64, hp: f32, pos: [f32; 3]) -> EntitySnapshot {
        EntitySnapshot {
            entity_bits,
            name: Some(format!("Entity_{entity_bits}")),
            parent_bits: None,
            components: vec![
                ComponentSnapshot {
                    name: "Health".to_owned(),
                    fields: vec![make_f32_field("current", hp)],
                    active_variant: None,
                    enum_variants: Vec::new(),
                },
                ComponentSnapshot {
                    name: "Transform".to_owned(),
                    fields: vec![make_vec3_field("position", pos)],
                    active_variant: None,
                    enum_variants: Vec::new(),
                },
            ],
        }
    }

    #[test]
    fn canonical_scalar_normalizes_negative_zero_and_orders_non_finite() {
        assert_eq!(
            _verify_canonical_f32_helper(-0.0_f32),
            _verify_canonical_f32_helper(0.0_f32)
        );
        assert_eq!(
            CanonicalScalar::from_f32(-0.0),
            CanonicalScalar::from_f32(0.0)
        );
        assert_eq!(
            CanonicalScalar::from_f64(-0.0),
            CanonicalScalar::from_f64(0.0)
        );
        assert_eq!(
            CanonicalScalar::from_f32(f32::NAN),
            CanonicalScalar::NonFinite(NonFiniteFloatKind::NaN)
        );
        assert_eq!(
            CanonicalScalar::from_f64(f64::INFINITY),
            CanonicalScalar::NonFinite(NonFiniteFloatKind::PosInfinity)
        );
        assert_eq!(
            CanonicalScalar::from_f64(f64::NEG_INFINITY),
            CanonicalScalar::NonFinite(NonFiniteFloatKind::NegInfinity)
        );
        assert!(CanonicalScalar::from_f64(100.0) < CanonicalScalar::from_f64(f64::NAN));
    }

    #[test]
    fn malformed_paths_and_non_finite_thresholds_never_panic() {
        let mut dbg = WatchpointDebugger::new();
        for bad in [
            "",
            "NoDot",
            ".leading",
            "trailing.",
            "Transform..x",
            "Transform.pos with space",
            "Transform.pos\nnewline",
            "a.b.c.d.e.f.g.h.i.j.k.l.m.n.o.p.q",
        ] {
            let err = dbg
                .register(WatchpointSpec::new(
                    1,
                    bad,
                    WatchpointCondition::OnAnyChange,
                ))
                .expect_err("malformed path must be rejected");
            assert!(matches!(err, WatchpointError::InvalidFieldPath { .. }));
        }

        let nan_err = dbg
            .register(WatchpointSpec::new(
                1,
                "Health.current",
                WatchpointCondition::threshold_above(f64::NAN),
            ))
            .expect_err("NaN threshold must be rejected");
        assert_eq!(
            nan_err,
            WatchpointError::NonFiniteThreshold {
                kind: NonFiniteFloatKind::NaN
            }
        );

        let inf_err = dbg
            .register(WatchpointSpec::new(
                1,
                "Health.current",
                WatchpointCondition::threshold_below(f64::NEG_INFINITY),
            ))
            .expect_err("Inf threshold must be rejected");
        assert_eq!(
            inf_err,
            WatchpointError::NonFiniteThreshold {
                kind: NonFiniteFloatKind::NegInfinity
            }
        );

        assert_eq!(dbg.watchpoint_count(), 0);
        assert_eq!(dbg.anomaly_len(), 10);
    }

    #[test]
    fn all_condition_kinds_one_shot_max_hits_and_enable_disable() {
        let mut dbg = WatchpointDebugger::with_capacity(16);

        let wp_change = dbg
            .register(
                WatchpointSpec::new(10, "Health.current", WatchpointCondition::on_any_change())
                    .with_max_hits(2),
            )
            .expect("register OnAnyChange");
        let wp_eq = dbg
            .register(
                WatchpointSpec::new(
                    10,
                    "Health.current",
                    WatchpointCondition::equals(WatchpointValue::from_f32(50.0)),
                )
                .with_one_shot(true)
                .with_pause_on_hit(true),
            )
            .expect("register Equals");
        let wp_above = dbg
            .register(WatchpointSpec::new(
                10,
                "Transform.position.x",
                WatchpointCondition::threshold_above(10.0),
            ))
            .expect("register ThresholdAbove");
        let wp_below = dbg
            .register(WatchpointSpec::new(
                10,
                "Health.current",
                WatchpointCondition::threshold_below_inclusive(25.0),
            ))
            .expect("register ThresholdBelow");
        let wp_nan = dbg
            .register(WatchpointSpec::new(
                10,
                "Transform.position.y",
                WatchpointCondition::non_finite_detected(),
            ))
            .expect("register NonFiniteDetected");

        // Tick 1: baseline
        let out1 = dbg.evaluate_snapshots(1, &[make_entity(10, 100.0, [0.0, 0.0, 0.0])]);
        assert!(out1.hits.is_empty());
        assert!(!out1.pause_triggered);

        // Tick 2: hp -> 50.0 (fires OnAnyChange #1 and Equals one_shot + pause)
        let out2 = dbg.evaluate_snapshots(2, &[make_entity(10, 50.0, [5.0, 0.0, 0.0])]);
        assert_eq!(out2.hits.len(), 2);
        assert!(out2.pause_triggered);
        assert!(dbg.is_paused());
        assert!(!dbg.get(&wp_eq).expect("wp_eq").enabled);
        dbg.resume();
        assert!(!dbg.is_paused());

        // Tick 3: hp -> 25.0 (fires OnAnyChange #2 -> exhausted/auto-disabled, and ThresholdBelow)
        // position.x -> 12.0 (fires ThresholdAbove)
        let out3 = dbg.evaluate_snapshots(3, &[make_entity(10, 25.0, [12.0, 0.0, 0.0])]);
        assert_eq!(out3.hits.len(), 3);
        assert!(!dbg.get(&wp_change).expect("wp_change").enabled);
        assert!(dbg.get(&wp_change).expect("wp_change").is_exhausted());

        // Disable wp_above and verify it stops firing; inject NaN into position.y
        dbg.disable(&wp_above).expect("disable wp_above");
        let out4 = dbg.evaluate_snapshots(4, &[make_entity(10, 10.0, [99.0, f32::NAN, 0.0])]);
        assert!(!out4.triggered_watchpoint_ids.contains(&wp_above));
        assert!(out4.triggered_watchpoint_ids.contains(&wp_below));
        assert!(out4.triggered_watchpoint_ids.contains(&wp_nan));

        // Re-enable and remove
        dbg.enable(&wp_above).expect("enable wp_above");
        assert!(dbg.remove(&wp_above));
        assert!(!dbg.remove(&wp_above));
    }

    #[test]
    fn out_of_order_registration_is_bit_identical() {
        let specs = [
            WatchpointSpec::new(100, "Health.current", WatchpointCondition::on_any_change()),
            WatchpointSpec::new(
                100,
                "Transform.position.x",
                WatchpointCondition::threshold_above(5.0),
            ),
            WatchpointSpec::new(
                200,
                "Health.current",
                WatchpointCondition::threshold_below(20.0),
            ),
            WatchpointSpec::new(
                200,
                "Transform.position.y",
                WatchpointCondition::non_finite_detected(),
            ),
        ];

        let mut dbg_a = WatchpointDebugger::with_capacity(32);
        for spec in &specs {
            dbg_a.register(spec.clone()).expect("register forward");
        }

        let mut dbg_b = WatchpointDebugger::with_capacity(32);
        for spec in specs.iter().rev() {
            dbg_b.register(spec.clone()).expect("register reverse");
        }

        assert_eq!(dbg_a.state_hash(), dbg_b.state_hash());

        let frames = [
            vec![
                make_entity(100, 100.0, [1.0, 0.0, 0.0]),
                make_entity(200, 50.0, [0.0, 1.0, 0.0]),
            ],
            vec![
                make_entity(200, 15.0, [0.0, f32::INFINITY, 0.0]),
                make_entity(100, 80.0, [8.5, 0.0, 0.0]),
            ],
            vec![
                make_entity(100, 40.0, [12.0, 0.0, 0.0]),
                make_entity(200, 10.0, [0.0, f32::NAN, 0.0]),
            ],
        ];

        for (idx, frame) in frames.iter().enumerate() {
            let tick = (idx as u64) + 1;
            let mut rev_frame = frame.clone();
            rev_frame.reverse();
            let out_a = dbg_a.evaluate_snapshots(tick, frame);
            let out_b = dbg_b.evaluate_snapshots(tick, &rev_frame);
            assert_eq!(out_a, out_b);
        }

        assert_eq!(dbg_a.state_hash(), dbg_b.state_hash());
        let filter = WatchpointAuditFilter::default();
        assert_eq!(
            dbg_a.export_report_json(&filter).expect("json a"),
            dbg_b.export_report_json(&filter).expect("json b")
        );
        assert_eq!(
            dbg_a.export_report_ron(&filter).expect("ron a"),
            dbg_b.export_report_ron(&filter).expect("ron b")
        );
    }
}

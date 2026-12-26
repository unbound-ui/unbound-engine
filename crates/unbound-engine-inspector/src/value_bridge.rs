use std::collections::BTreeMap;
#[cfg(not(feature = "debug-overlay"))]
use std::fmt;

use unbound_engine_assets::SerializedFieldValue;
#[cfg(not(feature = "debug-overlay"))]
use unbound_engine_core::Quat;
#[cfg(any(not(feature = "debug-overlay"), feature = "editor"))]
use unbound_engine_core::inspect::FieldKind;
use unbound_engine_core::inspect::{FieldValue, VariantMeta};
use unbound_engine_core::{Vec2, Vec3};

#[cfg(feature = "debug-overlay")]
pub use unbound_engine_persist::{
    ENUM_VARIANT_KEY, MAX_EXACT_F64_INT, MAX_EXACT_F64_UINT, ValueConversionError,
    f64_to_f32_finite, f64_to_i32_exact, f64_to_i64_exact, f64_to_u32_exact, f64_to_u64_exact,
    f64_to_usize_exact, validate_quat_components,
};

#[cfg(feature = "editor")]
use unbound_engine_persist::PropertyValue as PersistPropertyValue;
#[cfg(feature = "editor")]
use unbound_ui::widgets::{
    PropertyDesc, PropertyKind as UiPropertyKind, PropertyValue as UiPropertyValue,
};

#[cfg(feature = "editor")]
use crate::registry::{FieldSnapshot, SnapshotFieldKind};

#[cfg(not(feature = "debug-overlay"))]
pub const ENUM_VARIANT_KEY: &str = "$variant";

#[cfg(not(feature = "debug-overlay"))]
pub const MAX_EXACT_F64_INT: i64 = 1_i64 << 53;

#[cfg(not(feature = "debug-overlay"))]
pub const MAX_EXACT_F64_UINT: u64 = 1_u64 << 53;

#[cfg(not(feature = "debug-overlay"))]
const I64_EXCLUSIVE_UPPER_F64: f64 = 9_223_372_036_854_775_808.0;

#[cfg(not(feature = "debug-overlay"))]
const U64_EXCLUSIVE_UPPER_F64: f64 = 18_446_744_073_709_551_616.0;

#[cfg(not(feature = "debug-overlay"))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValueConversionError {
    NonFiniteFloat,
    FractionNotAllowed,
    IntegerOverflow,
    IntegerPrecisionLoss,
    InvalidQuaternion,
    UnsupportedVariant(String),
    UnknownEnumVariant(String),
    TypeMismatch {
        expected: FieldKind,
        actual: &'static str,
    },
}

#[cfg(not(feature = "debug-overlay"))]
impl fmt::Display for ValueConversionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NonFiniteFloat => write!(f, "non-finite floating-point value (NaN or Inf)"),
            Self::FractionNotAllowed => {
                write!(
                    f,
                    "fractional floating-point value cannot convert to integer"
                )
            }
            Self::IntegerOverflow => write!(f, "integer value out of target range"),
            Self::IntegerPrecisionLoss => {
                write!(f, "integer value exceeds exact f64 safe integer range")
            }
            Self::InvalidQuaternion => {
                write!(f, "quaternion must be finite with non-zero norm")
            }
            Self::UnsupportedVariant(reason) => write!(f, "unsupported value variant: {reason}"),
            Self::UnknownEnumVariant(variant) => write!(f, "unknown enum variant `{variant}`"),
            Self::TypeMismatch { expected, actual } => {
                write!(
                    f,
                    "value type mismatch: expected {expected:?}, got {actual}"
                )
            }
        }
    }
}

#[cfg(not(feature = "debug-overlay"))]
impl std::error::Error for ValueConversionError {}

#[cfg(not(feature = "debug-overlay"))]
pub fn f64_to_f32_finite(value: f64) -> Result<f32, ValueConversionError> {
    if !value.is_finite() {
        return Err(ValueConversionError::NonFiniteFloat);
    }
    let narrowed = value as f32;
    if !narrowed.is_finite() {
        return Err(ValueConversionError::NonFiniteFloat);
    }
    Ok(narrowed)
}

#[cfg(not(feature = "debug-overlay"))]
pub fn f64_to_i32_exact(value: f64) -> Result<i32, ValueConversionError> {
    if !value.is_finite() {
        return Err(ValueConversionError::NonFiniteFloat);
    }
    if value.fract() != 0.0 {
        return Err(ValueConversionError::FractionNotAllowed);
    }
    if value < f64::from(i32::MIN) || value > f64::from(i32::MAX) {
        return Err(ValueConversionError::IntegerOverflow);
    }
    i32::try_from(value as i64).map_err(|_| ValueConversionError::IntegerOverflow)
}

#[cfg(not(feature = "debug-overlay"))]
pub fn f64_to_i64_exact(value: f64) -> Result<i64, ValueConversionError> {
    if !value.is_finite() {
        return Err(ValueConversionError::NonFiniteFloat);
    }
    if value.fract() != 0.0 {
        return Err(ValueConversionError::FractionNotAllowed);
    }
    if value < (i64::MIN as f64) || value >= I64_EXCLUSIVE_UPPER_F64 {
        return Err(ValueConversionError::IntegerOverflow);
    }
    if value.abs() >= (MAX_EXACT_F64_INT as f64) {
        return Err(ValueConversionError::IntegerPrecisionLoss);
    }
    Ok(value as i64)
}

#[cfg(not(feature = "debug-overlay"))]
pub fn f64_to_u32_exact(value: f64) -> Result<u32, ValueConversionError> {
    if !value.is_finite() {
        return Err(ValueConversionError::NonFiniteFloat);
    }
    if value.fract() != 0.0 {
        return Err(ValueConversionError::FractionNotAllowed);
    }
    if value < 0.0 || value > f64::from(u32::MAX) {
        return Err(ValueConversionError::IntegerOverflow);
    }
    u32::try_from(value as u64).map_err(|_| ValueConversionError::IntegerOverflow)
}

#[cfg(not(feature = "debug-overlay"))]
pub fn f64_to_u64_exact(value: f64) -> Result<u64, ValueConversionError> {
    if !value.is_finite() {
        return Err(ValueConversionError::NonFiniteFloat);
    }
    if value.fract() != 0.0 {
        return Err(ValueConversionError::FractionNotAllowed);
    }
    if value < 0.0 || value >= U64_EXCLUSIVE_UPPER_F64 {
        return Err(ValueConversionError::IntegerOverflow);
    }
    if value >= (MAX_EXACT_F64_UINT as f64) {
        return Err(ValueConversionError::IntegerPrecisionLoss);
    }
    Ok(value as u64)
}

#[cfg(not(feature = "debug-overlay"))]
pub fn f64_to_usize_exact(value: f64) -> Result<usize, ValueConversionError> {
    let wide = f64_to_u64_exact(value)?;
    usize::try_from(wide).map_err(|_| ValueConversionError::IntegerOverflow)
}

#[cfg(not(feature = "debug-overlay"))]
pub fn validate_quat_components(components: [f32; 4]) -> Result<Quat, ValueConversionError> {
    if !components.iter().all(|v| v.is_finite()) {
        return Err(ValueConversionError::NonFiniteFloat);
    }
    let quat = Quat::from_array(components);
    let len_sq = quat.length_squared();
    if !len_sq.is_finite() || len_sq <= f32::EPSILON {
        return Err(ValueConversionError::InvalidQuaternion);
    }
    Ok(quat)
}

pub fn field_value_to_serialized(
    value: &FieldValue,
) -> Result<SerializedFieldValue, ValueConversionError> {
    match value {
        FieldValue::Bool(v) => Ok(SerializedFieldValue::Bool(*v)),
        FieldValue::I32(v) => Ok(SerializedFieldValue::I32(*v)),
        FieldValue::I64(v) => Ok(SerializedFieldValue::I64(*v)),
        FieldValue::U32(v) => Ok(SerializedFieldValue::U32(*v)),
        FieldValue::U64(v) => Ok(SerializedFieldValue::U64(*v)),
        FieldValue::Usize(v) => Ok(SerializedFieldValue::Usize(*v)),
        FieldValue::F32(v) => {
            if !v.is_finite() {
                return Err(ValueConversionError::NonFiniteFloat);
            }
            Ok(SerializedFieldValue::F32(*v))
        }
        FieldValue::F64(v) => {
            if !v.is_finite() {
                return Err(ValueConversionError::NonFiniteFloat);
            }
            Ok(SerializedFieldValue::F64(*v))
        }
        FieldValue::String(v) => Ok(SerializedFieldValue::String(v.clone())),
        FieldValue::Vec2(v) => {
            let arr = v.to_array();
            if !arr.iter().all(|elem| elem.is_finite()) {
                return Err(ValueConversionError::NonFiniteFloat);
            }
            Ok(SerializedFieldValue::Vec2(arr))
        }
        FieldValue::Vec3(v) => {
            let arr = v.to_array();
            if !arr.iter().all(|elem| elem.is_finite()) {
                return Err(ValueConversionError::NonFiniteFloat);
            }
            Ok(SerializedFieldValue::Vec3(arr))
        }
        FieldValue::Quat(v) => {
            let arr = v.to_array();
            let _ = validate_quat_components(arr)?;
            Ok(SerializedFieldValue::Quat(arr))
        }
        FieldValue::Enum { variant, fields } => {
            let mut converted = BTreeMap::new();
            for (k, v) in fields {
                converted.insert(k.clone(), field_value_to_serialized(v)?);
            }
            Ok(SerializedFieldValue::Enum {
                variant: (*variant).to_owned(),
                fields: converted,
            })
        }
    }
}

pub fn serialized_to_field_value(
    value: &SerializedFieldValue,
    enum_variants: &[VariantMeta],
) -> Result<FieldValue, ValueConversionError> {
    match value {
        SerializedFieldValue::Bool(v) => Ok(FieldValue::Bool(*v)),
        SerializedFieldValue::I32(v) => Ok(FieldValue::I32(*v)),
        SerializedFieldValue::I64(v) => Ok(FieldValue::I64(*v)),
        SerializedFieldValue::U32(v) => Ok(FieldValue::U32(*v)),
        SerializedFieldValue::U64(v) => Ok(FieldValue::U64(*v)),
        SerializedFieldValue::Usize(v) => Ok(FieldValue::Usize(*v)),
        SerializedFieldValue::F32(v) => {
            if !v.is_finite() {
                return Err(ValueConversionError::NonFiniteFloat);
            }
            Ok(FieldValue::F32(*v))
        }
        SerializedFieldValue::F64(v) => {
            if !v.is_finite() {
                return Err(ValueConversionError::NonFiniteFloat);
            }
            Ok(FieldValue::F64(*v))
        }
        SerializedFieldValue::String(v) => Ok(FieldValue::String(v.clone())),
        SerializedFieldValue::Vec2(arr) => {
            if !arr.iter().all(|elem| elem.is_finite()) {
                return Err(ValueConversionError::NonFiniteFloat);
            }
            Ok(FieldValue::Vec2(Vec2::from_array(*arr)))
        }
        SerializedFieldValue::Vec3(arr) => {
            if !arr.iter().all(|elem| elem.is_finite()) {
                return Err(ValueConversionError::NonFiniteFloat);
            }
            Ok(FieldValue::Vec3(Vec3::from_array(*arr)))
        }
        SerializedFieldValue::Quat(arr) => validate_quat_components(*arr).map(FieldValue::Quat),
        SerializedFieldValue::Enum { variant, fields } => {
            let variant_meta = enum_variants
                .iter()
                .find(|meta| meta.name == variant.as_str())
                .ok_or_else(|| ValueConversionError::UnknownEnumVariant(variant.clone()))?;
            let mut converted = BTreeMap::new();
            for (k, v) in fields {
                converted.insert(k.clone(), serialized_to_field_value(v, &[])?);
            }
            Ok(FieldValue::Enum {
                variant: variant_meta.name,
                fields: converted,
            })
        }
    }
}

#[cfg(feature = "editor")]
pub fn field_value_to_persist(
    value: &FieldValue,
) -> Result<PersistPropertyValue, ValueConversionError> {
    PersistPropertyValue::try_from(value)
}

#[cfg(feature = "editor")]
pub fn persist_to_field_value(
    value: &PersistPropertyValue,
    expected: &FieldKind,
    enum_variants: &[VariantMeta],
) -> Result<FieldValue, ValueConversionError> {
    value.to_field_value(expected, enum_variants)
}

#[cfg(feature = "editor")]
fn ui_property_value_kind_name(value: &UiPropertyValue) -> &'static str {
    match value {
        UiPropertyValue::Text(_) => "Text",
        UiPropertyValue::Number(_) => "Number",
        UiPropertyValue::Bool(_) => "Bool",
        UiPropertyValue::Color(_) => "Color",
        UiPropertyValue::Vec2(_) => "Vec2",
        UiPropertyValue::Vec3(_) => "Vec3",
        UiPropertyValue::Vec4(_) => "Vec4",
        UiPropertyValue::Quat(_) => "Quat",
    }
}

#[cfg(feature = "editor")]
pub fn field_value_to_ui(value: &FieldValue) -> Result<UiPropertyValue, ValueConversionError> {
    match value {
        FieldValue::Bool(v) => Ok(UiPropertyValue::Bool(*v)),
        FieldValue::I32(v) => Ok(UiPropertyValue::Number(f64::from(*v))),
        FieldValue::U32(v) => Ok(UiPropertyValue::Number(f64::from(*v))),
        FieldValue::I64(v) => {
            if v.unsigned_abs() >= MAX_EXACT_F64_UINT {
                return Err(ValueConversionError::IntegerPrecisionLoss);
            }
            Ok(UiPropertyValue::Number(*v as f64))
        }
        FieldValue::U64(v) => {
            if *v >= MAX_EXACT_F64_UINT {
                return Err(ValueConversionError::IntegerPrecisionLoss);
            }
            Ok(UiPropertyValue::Number(*v as f64))
        }
        FieldValue::Usize(v) => {
            let wide = u64::try_from(*v).map_err(|_| ValueConversionError::IntegerOverflow)?;
            if wide >= MAX_EXACT_F64_UINT {
                return Err(ValueConversionError::IntegerPrecisionLoss);
            }
            Ok(UiPropertyValue::Number(wide as f64))
        }
        FieldValue::F32(v) => {
            if !v.is_finite() {
                return Err(ValueConversionError::NonFiniteFloat);
            }
            Ok(UiPropertyValue::Number(f64::from(*v)))
        }
        FieldValue::F64(v) => {
            if !v.is_finite() {
                return Err(ValueConversionError::NonFiniteFloat);
            }
            Ok(UiPropertyValue::Number(*v))
        }
        FieldValue::String(v) => Ok(UiPropertyValue::Text(v.clone())),
        FieldValue::Vec2(v) => {
            let arr = v.to_array();
            if !arr.iter().all(|elem| elem.is_finite()) {
                return Err(ValueConversionError::NonFiniteFloat);
            }
            Ok(UiPropertyValue::Vec2([
                f64::from(arr[0]),
                f64::from(arr[1]),
            ]))
        }
        FieldValue::Vec3(v) => {
            let arr = v.to_array();
            if !arr.iter().all(|elem| elem.is_finite()) {
                return Err(ValueConversionError::NonFiniteFloat);
            }
            Ok(UiPropertyValue::Vec3([
                f64::from(arr[0]),
                f64::from(arr[1]),
                f64::from(arr[2]),
            ]))
        }
        FieldValue::Quat(v) => {
            let arr = v.to_array();
            let _ = validate_quat_components(arr)?;
            Ok(UiPropertyValue::Quat([
                f64::from(arr[0]),
                f64::from(arr[1]),
                f64::from(arr[2]),
                f64::from(arr[3]),
            ]))
        }
        FieldValue::Enum { variant, .. } => Ok(UiPropertyValue::Text((*variant).to_owned())),
    }
}

#[cfg(feature = "editor")]
pub fn ui_to_field_value(
    value: &UiPropertyValue,
    expected: &FieldKind,
    enum_variants: &[VariantMeta],
) -> Result<FieldValue, ValueConversionError> {
    match (value, expected) {
        (UiPropertyValue::Bool(v), FieldKind::Bool) => Ok(FieldValue::Bool(*v)),
        (UiPropertyValue::Number(v), FieldKind::I32) => f64_to_i32_exact(*v).map(FieldValue::I32),
        (UiPropertyValue::Number(v), FieldKind::I64) => f64_to_i64_exact(*v).map(FieldValue::I64),
        (UiPropertyValue::Number(v), FieldKind::U32) => f64_to_u32_exact(*v).map(FieldValue::U32),
        (UiPropertyValue::Number(v), FieldKind::U64) => f64_to_u64_exact(*v).map(FieldValue::U64),
        (UiPropertyValue::Number(v), FieldKind::Usize) => {
            f64_to_usize_exact(*v).map(FieldValue::Usize)
        }
        (UiPropertyValue::Number(v), FieldKind::F32) => f64_to_f32_finite(*v).map(FieldValue::F32),
        (UiPropertyValue::Number(v), FieldKind::F64) => {
            if !v.is_finite() {
                return Err(ValueConversionError::NonFiniteFloat);
            }
            Ok(FieldValue::F64(*v))
        }
        (UiPropertyValue::Text(v), FieldKind::String) => Ok(FieldValue::String(v.clone())),
        (UiPropertyValue::Vec2([x, y]), FieldKind::Vec2) => Ok(FieldValue::Vec2(Vec2::new(
            f64_to_f32_finite(*x)?,
            f64_to_f32_finite(*y)?,
        ))),
        (UiPropertyValue::Vec3([x, y, z]), FieldKind::Vec3) => Ok(FieldValue::Vec3(Vec3::new(
            f64_to_f32_finite(*x)?,
            f64_to_f32_finite(*y)?,
            f64_to_f32_finite(*z)?,
        ))),
        (
            UiPropertyValue::Quat([x, y, z, w]) | UiPropertyValue::Vec4([x, y, z, w]),
            FieldKind::Quat,
        ) => {
            let components = [
                f64_to_f32_finite(*x)?,
                f64_to_f32_finite(*y)?,
                f64_to_f32_finite(*z)?,
                f64_to_f32_finite(*w)?,
            ];
            validate_quat_components(components).map(FieldValue::Quat)
        }
        (UiPropertyValue::Text(variant), FieldKind::Enum) => {
            let variant_meta = enum_variants
                .iter()
                .find(|meta| meta.name == variant.as_str())
                .ok_or_else(|| ValueConversionError::UnknownEnumVariant(variant.clone()))?;
            Ok(FieldValue::Enum {
                variant: variant_meta.name,
                fields: BTreeMap::new(),
            })
        }
        (UiPropertyValue::Color(_), _) => Err(ValueConversionError::UnsupportedVariant(
            String::from("Color"),
        )),
        (other, _) => Err(ValueConversionError::TypeMismatch {
            expected: *expected,
            actual: ui_property_value_kind_name(other),
        }),
    }
}

#[cfg(feature = "editor")]
#[must_use]
pub const fn snapshot_kind_to_field_kind(kind: SnapshotFieldKind) -> FieldKind {
    match kind {
        SnapshotFieldKind::Bool => FieldKind::Bool,
        SnapshotFieldKind::I32 => FieldKind::I32,
        SnapshotFieldKind::I64 => FieldKind::I64,
        SnapshotFieldKind::U32 => FieldKind::U32,
        SnapshotFieldKind::U64 => FieldKind::U64,
        SnapshotFieldKind::Usize => FieldKind::Usize,
        SnapshotFieldKind::F32 => FieldKind::F32,
        SnapshotFieldKind::F64 => FieldKind::F64,
        SnapshotFieldKind::String => FieldKind::String,
        SnapshotFieldKind::Vec2 => FieldKind::Vec2,
        SnapshotFieldKind::Vec3 => FieldKind::Vec3,
        SnapshotFieldKind::Quat => FieldKind::Quat,
    }
}

#[cfg(feature = "editor")]
pub fn field_snapshot_to_property_desc(
    field: &FieldSnapshot,
) -> Result<PropertyDesc, ValueConversionError> {
    let step = field.step.unwrap_or(0.1);
    if !step.is_finite() {
        return Err(ValueConversionError::NonFiniteFloat);
    }
    let (value, kind) = match &field.value {
        SerializedFieldValue::Bool(v) => (UiPropertyValue::Bool(*v), UiPropertyKind::Bool),
        SerializedFieldValue::I32(v) => (
            UiPropertyValue::Number(f64::from(*v)),
            UiPropertyKind::Number {
                unit: String::new(),
            },
        ),
        SerializedFieldValue::I64(v) => {
            if v.unsigned_abs() >= MAX_EXACT_F64_UINT {
                return Err(ValueConversionError::IntegerPrecisionLoss);
            }
            (
                UiPropertyValue::Number(*v as f64),
                UiPropertyKind::Number {
                    unit: String::new(),
                },
            )
        }
        SerializedFieldValue::U32(v) => (
            UiPropertyValue::Number(f64::from(*v)),
            UiPropertyKind::Number {
                unit: String::new(),
            },
        ),
        SerializedFieldValue::U64(v) => {
            if *v >= MAX_EXACT_F64_UINT {
                return Err(ValueConversionError::IntegerPrecisionLoss);
            }
            (
                UiPropertyValue::Number(*v as f64),
                UiPropertyKind::Number {
                    unit: String::new(),
                },
            )
        }
        SerializedFieldValue::Usize(v) => {
            let wide = u64::try_from(*v).map_err(|_| ValueConversionError::IntegerOverflow)?;
            if wide >= MAX_EXACT_F64_UINT {
                return Err(ValueConversionError::IntegerPrecisionLoss);
            }
            (
                UiPropertyValue::Number(wide as f64),
                UiPropertyKind::Number {
                    unit: String::new(),
                },
            )
        }
        SerializedFieldValue::F32(v) => {
            if !v.is_finite() {
                return Err(ValueConversionError::NonFiniteFloat);
            }
            (
                UiPropertyValue::Number(f64::from(*v)),
                UiPropertyKind::Number {
                    unit: String::new(),
                },
            )
        }
        SerializedFieldValue::F64(v) => {
            if !v.is_finite() {
                return Err(ValueConversionError::NonFiniteFloat);
            }
            (
                UiPropertyValue::Number(*v),
                UiPropertyKind::Number {
                    unit: String::new(),
                },
            )
        }
        SerializedFieldValue::String(v) => (UiPropertyValue::Text(v.clone()), UiPropertyKind::Text),
        SerializedFieldValue::Vec2(arr) => {
            if !arr.iter().all(|elem| elem.is_finite()) {
                return Err(ValueConversionError::NonFiniteFloat);
            }
            (
                UiPropertyValue::Vec2([f64::from(arr[0]), f64::from(arr[1])]),
                UiPropertyKind::Vec2 {
                    unit: String::new(),
                    step,
                },
            )
        }
        SerializedFieldValue::Vec3(arr) => {
            if !arr.iter().all(|elem| elem.is_finite()) {
                return Err(ValueConversionError::NonFiniteFloat);
            }
            (
                UiPropertyValue::Vec3([f64::from(arr[0]), f64::from(arr[1]), f64::from(arr[2])]),
                UiPropertyKind::Vec3 {
                    unit: String::new(),
                    step,
                },
            )
        }
        SerializedFieldValue::Quat(arr) => {
            let _ = validate_quat_components(*arr)?;
            (
                UiPropertyValue::Quat([
                    f64::from(arr[0]),
                    f64::from(arr[1]),
                    f64::from(arr[2]),
                    f64::from(arr[3]),
                ]),
                UiPropertyKind::Quat { step_deg: step },
            )
        }
        SerializedFieldValue::Enum { variant, .. } => {
            (UiPropertyValue::Text(variant.clone()), UiPropertyKind::Text)
        }
    };

    let display_label = field.label.clone().unwrap_or_else(|| field.name.clone());
    let description = field
        .tooltip
        .clone()
        .unwrap_or_else(|| field.type_name.clone());

    Ok(PropertyDesc::new(display_label, value)
        .with_kind(kind)
        .with_description(description))
}

#[cfg(feature = "editor")]
pub fn ui_property_to_snapshot_field_value(
    value: &UiPropertyValue,
    kind: SnapshotFieldKind,
) -> Result<FieldValue, ValueConversionError> {
    ui_to_field_value(value, &snapshot_kind_to_field_kind(kind), &[])
}

#[cfg(feature = "editor")]
pub fn ui_property_to_field_value_with_variants(
    value: &UiPropertyValue,
    kind: SnapshotFieldKind,
    is_enum: bool,
    enum_variants: &[VariantMeta],
) -> Result<FieldValue, ValueConversionError> {
    if is_enum {
        return ui_to_field_value(value, &FieldKind::Enum, enum_variants);
    }
    ui_to_field_value(value, &snapshot_kind_to_field_kind(kind), enum_variants)
}

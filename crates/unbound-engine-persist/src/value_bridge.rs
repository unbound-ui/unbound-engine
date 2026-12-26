use std::collections::BTreeMap;
use std::fmt;

use unbound_engine_core::inspect::{FieldKind, FieldValue, VariantMeta};
use unbound_engine_core::{Quat, Vec2, Vec3};

use crate::scene::PropertyValue;

pub const ENUM_VARIANT_KEY: &str = "$variant";

pub const MAX_EXACT_F64_INT: i64 = 1_i64 << 53;

pub const MAX_EXACT_F64_UINT: u64 = 1_u64 << 53;

const I64_EXCLUSIVE_UPPER_F64: f64 = 9_223_372_036_854_775_808.0;

const U64_EXCLUSIVE_UPPER_F64: f64 = 18_446_744_073_709_551_616.0;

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

impl std::error::Error for ValueConversionError {}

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

pub fn f64_to_usize_exact(value: f64) -> Result<usize, ValueConversionError> {
    let wide = f64_to_u64_exact(value)?;
    usize::try_from(wide).map_err(|_| ValueConversionError::IntegerOverflow)
}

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

fn property_value_kind_name(value: &PropertyValue) -> &'static str {
    match value {
        PropertyValue::Bool(_) => "Bool",
        PropertyValue::Int(_) => "Int",
        PropertyValue::Uint(_) => "Uint",
        PropertyValue::Float(_) => "Float",
        PropertyValue::String(_) => "String",
        PropertyValue::Vec2(_) => "Vec2",
        PropertyValue::Vec3(_) => "Vec3",
        PropertyValue::Vec4(_) => "Vec4",
        PropertyValue::List(_) => "List",
        PropertyValue::Map(_) => "Map",
    }
}

impl TryFrom<&FieldValue> for PropertyValue {
    type Error = ValueConversionError;

    fn try_from(value: &FieldValue) -> Result<Self, Self::Error> {
        match value {
            FieldValue::Bool(v) => Ok(Self::Bool(*v)),
            FieldValue::I32(v) => Ok(Self::Int(i64::from(*v))),
            FieldValue::I64(v) => Ok(Self::Int(*v)),
            FieldValue::U32(v) => Ok(Self::Uint(u64::from(*v))),
            FieldValue::U64(v) => Ok(Self::Uint(*v)),
            FieldValue::Usize(v) => u64::try_from(*v)
                .map(Self::Uint)
                .map_err(|_| ValueConversionError::IntegerOverflow),
            FieldValue::F32(v) => {
                if !v.is_finite() {
                    return Err(ValueConversionError::NonFiniteFloat);
                }
                Ok(Self::Float(f64::from(*v)))
            }
            FieldValue::F64(v) => {
                if !v.is_finite() {
                    return Err(ValueConversionError::NonFiniteFloat);
                }
                Ok(Self::Float(*v))
            }
            FieldValue::String(v) => Ok(Self::String(v.clone())),
            FieldValue::Vec2(v) => {
                let arr = v.to_array();
                if !arr.iter().all(|elem| elem.is_finite()) {
                    return Err(ValueConversionError::NonFiniteFloat);
                }
                Ok(Self::Vec2(arr))
            }
            FieldValue::Vec3(v) => {
                let arr = v.to_array();
                if !arr.iter().all(|elem| elem.is_finite()) {
                    return Err(ValueConversionError::NonFiniteFloat);
                }
                Ok(Self::Vec3(arr))
            }
            FieldValue::Quat(v) => {
                let arr = v.to_array();
                let _ = validate_quat_components(arr)?;
                Ok(Self::Vec4(arr))
            }
            FieldValue::Enum { variant, fields } => {
                let mut map = BTreeMap::new();
                map.insert(
                    ENUM_VARIANT_KEY.to_owned(),
                    Self::String((*variant).to_owned()),
                );
                for (field_name, field_value) in fields {
                    if field_name == ENUM_VARIANT_KEY {
                        return Err(ValueConversionError::UnsupportedVariant(format!(
                            "enum field name collides with reserved key `{ENUM_VARIANT_KEY}`"
                        )));
                    }
                    map.insert(field_name.clone(), Self::try_from(field_value)?);
                }
                Ok(Self::Map(map))
            }
        }
    }
}

impl TryFrom<FieldValue> for PropertyValue {
    type Error = ValueConversionError;

    fn try_from(value: FieldValue) -> Result<Self, Self::Error> {
        Self::try_from(&value)
    }
}

impl PropertyValue {
    pub fn to_field_value(
        &self,
        expected: &FieldKind,
        enum_variants: &[VariantMeta],
    ) -> Result<FieldValue, ValueConversionError> {
        match expected {
            FieldKind::Bool => match self {
                Self::Bool(v) => Ok(FieldValue::Bool(*v)),
                other => Err(ValueConversionError::TypeMismatch {
                    expected: *expected,
                    actual: property_value_kind_name(other),
                }),
            },
            FieldKind::I32 => match self {
                Self::Int(v) => i32::try_from(*v)
                    .map(FieldValue::I32)
                    .map_err(|_| ValueConversionError::IntegerOverflow),
                Self::Uint(v) => i32::try_from(*v)
                    .map(FieldValue::I32)
                    .map_err(|_| ValueConversionError::IntegerOverflow),
                Self::Float(v) => f64_to_i32_exact(*v).map(FieldValue::I32),
                other => Err(ValueConversionError::TypeMismatch {
                    expected: *expected,
                    actual: property_value_kind_name(other),
                }),
            },
            FieldKind::I64 => match self {
                Self::Int(v) => Ok(FieldValue::I64(*v)),
                Self::Uint(v) => i64::try_from(*v)
                    .map(FieldValue::I64)
                    .map_err(|_| ValueConversionError::IntegerOverflow),
                Self::Float(v) => f64_to_i64_exact(*v).map(FieldValue::I64),
                other => Err(ValueConversionError::TypeMismatch {
                    expected: *expected,
                    actual: property_value_kind_name(other),
                }),
            },
            FieldKind::U32 => match self {
                Self::Int(v) => u32::try_from(*v)
                    .map(FieldValue::U32)
                    .map_err(|_| ValueConversionError::IntegerOverflow),
                Self::Uint(v) => u32::try_from(*v)
                    .map(FieldValue::U32)
                    .map_err(|_| ValueConversionError::IntegerOverflow),
                Self::Float(v) => f64_to_u32_exact(*v).map(FieldValue::U32),
                other => Err(ValueConversionError::TypeMismatch {
                    expected: *expected,
                    actual: property_value_kind_name(other),
                }),
            },
            FieldKind::U64 => match self {
                Self::Int(v) => u64::try_from(*v)
                    .map(FieldValue::U64)
                    .map_err(|_| ValueConversionError::IntegerOverflow),
                Self::Uint(v) => Ok(FieldValue::U64(*v)),
                Self::Float(v) => f64_to_u64_exact(*v).map(FieldValue::U64),
                other => Err(ValueConversionError::TypeMismatch {
                    expected: *expected,
                    actual: property_value_kind_name(other),
                }),
            },
            FieldKind::Usize => match self {
                Self::Int(v) => usize::try_from(*v)
                    .map(FieldValue::Usize)
                    .map_err(|_| ValueConversionError::IntegerOverflow),
                Self::Uint(v) => usize::try_from(*v)
                    .map(FieldValue::Usize)
                    .map_err(|_| ValueConversionError::IntegerOverflow),
                Self::Float(v) => f64_to_usize_exact(*v).map(FieldValue::Usize),
                other => Err(ValueConversionError::TypeMismatch {
                    expected: *expected,
                    actual: property_value_kind_name(other),
                }),
            },
            FieldKind::F32 => match self {
                Self::Float(v) => f64_to_f32_finite(*v).map(FieldValue::F32),
                other => Err(ValueConversionError::TypeMismatch {
                    expected: *expected,
                    actual: property_value_kind_name(other),
                }),
            },
            FieldKind::F64 => match self {
                Self::Float(v) => {
                    if !v.is_finite() {
                        return Err(ValueConversionError::NonFiniteFloat);
                    }
                    Ok(FieldValue::F64(*v))
                }
                other => Err(ValueConversionError::TypeMismatch {
                    expected: *expected,
                    actual: property_value_kind_name(other),
                }),
            },
            FieldKind::String => match self {
                Self::String(v) => Ok(FieldValue::String(v.clone())),
                other => Err(ValueConversionError::TypeMismatch {
                    expected: *expected,
                    actual: property_value_kind_name(other),
                }),
            },
            FieldKind::Vec2 => match self {
                Self::Vec2(arr) => {
                    if !arr.iter().all(|elem| elem.is_finite()) {
                        return Err(ValueConversionError::NonFiniteFloat);
                    }
                    Ok(FieldValue::Vec2(Vec2::from_array(*arr)))
                }
                other => Err(ValueConversionError::TypeMismatch {
                    expected: *expected,
                    actual: property_value_kind_name(other),
                }),
            },
            FieldKind::Vec3 => match self {
                Self::Vec3(arr) => {
                    if !arr.iter().all(|elem| elem.is_finite()) {
                        return Err(ValueConversionError::NonFiniteFloat);
                    }
                    Ok(FieldValue::Vec3(Vec3::from_array(*arr)))
                }
                other => Err(ValueConversionError::TypeMismatch {
                    expected: *expected,
                    actual: property_value_kind_name(other),
                }),
            },
            FieldKind::Quat => match self {
                Self::Vec4(arr) => validate_quat_components(*arr).map(FieldValue::Quat),
                other => Err(ValueConversionError::TypeMismatch {
                    expected: *expected,
                    actual: property_value_kind_name(other),
                }),
            },
            FieldKind::Enum => match self {
                Self::Map(entries) => {
                    let variant_name = match entries.get(ENUM_VARIANT_KEY) {
                        Some(Self::String(name)) => name.as_str(),
                        Some(other) => {
                            return Err(ValueConversionError::UnsupportedVariant(format!(
                                "enum key `{ENUM_VARIANT_KEY}` must be String, got {}",
                                property_value_kind_name(other)
                            )));
                        }
                        None => {
                            return Err(ValueConversionError::UnsupportedVariant(format!(
                                "enum map missing required key `{ENUM_VARIANT_KEY}`"
                            )));
                        }
                    };
                    let variant_meta = enum_variants
                        .iter()
                        .find(|meta| meta.name == variant_name)
                        .ok_or_else(|| {
                            ValueConversionError::UnknownEnumVariant(variant_name.to_owned())
                        })?;
                    let mut fields = BTreeMap::new();
                    for (field_name, field_prop) in entries {
                        if field_name == ENUM_VARIANT_KEY {
                            continue;
                        }
                        let field_meta = variant_meta
                            .fields
                            .iter()
                            .find(|meta| meta.name == field_name.as_str())
                            .ok_or_else(|| {
                                ValueConversionError::UnsupportedVariant(format!(
                                    "unknown field `{field_name}` on enum variant `{}`",
                                    variant_meta.name
                                ))
                            })?;
                        let field_value = field_prop.to_field_value(&field_meta.kind, &[])?;
                        fields.insert(field_name.clone(), field_value);
                    }
                    Ok(FieldValue::Enum {
                        variant: variant_meta.name,
                        fields,
                    })
                }
                other => Err(ValueConversionError::TypeMismatch {
                    expected: *expected,
                    actual: property_value_kind_name(other),
                }),
            },
        }
    }
}

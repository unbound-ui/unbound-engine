#![cfg_attr(
    doctest,
    doc = r"
```compile_fail
use unbound_engine_core::Inspectable;

#[derive(Inspectable)]
enum BadEnum {
    A,
    B,
}
```

```compile_fail
use unbound_engine_core::Inspectable;

#[derive(Inspectable)]
struct BadTuple(f32, f32);
```

```compile_fail
use unbound_engine_core::Inspectable;

#[derive(Inspectable)]
struct BadRange {
    #[inspect(min = 10.0, max = 5.0)]
    speed: f32,
}
```

```compile_fail
use unbound_engine_core::Inspectable;

#[derive(Inspectable)]
struct BadStep {
    #[inspect(step = 0.0)]
    weight: f32,
}
```

```compile_fail
use unbound_engine_core::Inspectable;

#[derive(Inspectable)]
struct BadAttr {
    #[inspect(unknown_flag = 1)]
    value: i32,
}
```
"
)]

use std::fmt;

use crate::math::{Quat, Vec2, Vec3};

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct NumericRange {
    pub min: Option<f64>,
    pub max: Option<f64>,
    pub step: Option<f64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FieldKind {
    Bool,
    I32,
    I64,
    U32,
    U64,
    Usize,
    F32,
    F64,
    String,
    Vec2,
    Vec3,
    Quat,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FieldMeta {
    pub name: &'static str,
    pub type_name: &'static str,
    pub kind: FieldKind,
    pub range: Option<NumericRange>,
    pub read_only: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub enum FieldValue {
    Bool(bool),
    I32(i32),
    I64(i64),
    U32(u32),
    U64(u64),
    Usize(usize),
    F32(f32),
    F64(f64),
    String(String),
    Vec2(Vec2),
    Vec3(Vec3),
    Quat(Quat),
}

impl FieldValue {
    #[must_use]
    pub const fn kind(&self) -> FieldKind {
        match self {
            Self::Bool(_) => FieldKind::Bool,
            Self::I32(_) => FieldKind::I32,
            Self::I64(_) => FieldKind::I64,
            Self::U32(_) => FieldKind::U32,
            Self::U64(_) => FieldKind::U64,
            Self::Usize(_) => FieldKind::Usize,
            Self::F32(_) => FieldKind::F32,
            Self::F64(_) => FieldKind::F64,
            Self::String(_) => FieldKind::String,
            Self::Vec2(_) => FieldKind::Vec2,
            Self::Vec3(_) => FieldKind::Vec3,
            Self::Quat(_) => FieldKind::Quat,
        }
    }

    #[must_use]
    pub fn as_f64(&self) -> Option<f64> {
        match *self {
            Self::I32(v) => Some(f64::from(v)),
            Self::I64(v) => Some(v as f64),
            Self::U32(v) => Some(f64::from(v)),
            Self::U64(v) => Some(v as f64),
            Self::Usize(v) => Some(v as f64),
            Self::F32(v) => Some(f64::from(v)),
            Self::F64(v) => Some(v),
            Self::Bool(_) | Self::String(_) | Self::Vec2(_) | Self::Vec3(_) | Self::Quat(_) => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum InspectError {
    UnknownField(String),
    ReadOnly(String),
    TypeMismatch {
        field: String,
        expected: FieldKind,
        actual: FieldKind,
    },
    OutOfRange {
        field: String,
        value: f64,
        min: Option<f64>,
        max: Option<f64>,
    },
}

impl fmt::Display for InspectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownField(name) => write!(f, "unknown inspectable field `{name}`"),
            Self::ReadOnly(name) => write!(f, "field `{name}` is read-only"),
            Self::TypeMismatch {
                field,
                expected,
                actual,
            } => write!(
                f,
                "field `{field}` type mismatch: expected {expected:?}, got {actual:?}"
            ),
            Self::OutOfRange {
                field,
                value,
                min,
                max,
            } => write!(
                f,
                "field `{field}` value {value} out of range (min={min:?}, max={max:?})"
            ),
        }
    }
}

impl std::error::Error for InspectError {}

pub fn validate_field_range(
    field: &str,
    value: &FieldValue,
    min: Option<f64>,
    max: Option<f64>,
) -> Result<(), InspectError> {
    let Some(num) = value.as_f64() else {
        return Ok(());
    };
    if !num.is_finite() {
        return Err(InspectError::OutOfRange {
            field: field.to_string(),
            value: num,
            min,
            max,
        });
    }
    if let Some(lo) = min
        && num < lo
    {
        return Err(InspectError::OutOfRange {
            field: field.to_string(),
            value: num,
            min,
            max,
        });
    }
    if let Some(hi) = max
        && num > hi
    {
        return Err(InspectError::OutOfRange {
            field: field.to_string(),
            value: num,
            min,
            max,
        });
    }
    Ok(())
}

pub trait InspectField {
    const KIND: FieldKind;

    fn to_field_value(&self) -> FieldValue;

    fn set_from_field_value(&mut self, field: &str, value: FieldValue) -> Result<(), InspectError>;
}

macro_rules! impl_inspect_field_copy {
    ($ty:ty, $variant:ident) => {
        impl InspectField for $ty {
            const KIND: FieldKind = FieldKind::$variant;

            fn to_field_value(&self) -> FieldValue {
                FieldValue::$variant(*self)
            }

            fn set_from_field_value(
                &mut self,
                field: &str,
                value: FieldValue,
            ) -> Result<(), InspectError> {
                match value {
                    FieldValue::$variant(v) => {
                        *self = v;
                        Ok(())
                    }
                    other => Err(InspectError::TypeMismatch {
                        field: field.to_string(),
                        expected: Self::KIND,
                        actual: other.kind(),
                    }),
                }
            }
        }
    };
}

impl_inspect_field_copy!(bool, Bool);
impl_inspect_field_copy!(i32, I32);
impl_inspect_field_copy!(i64, I64);
impl_inspect_field_copy!(u32, U32);
impl_inspect_field_copy!(u64, U64);
impl_inspect_field_copy!(usize, Usize);
impl_inspect_field_copy!(f32, F32);
impl_inspect_field_copy!(f64, F64);
impl_inspect_field_copy!(Vec2, Vec2);
impl_inspect_field_copy!(Vec3, Vec3);
impl_inspect_field_copy!(Quat, Quat);

impl InspectField for String {
    const KIND: FieldKind = FieldKind::String;

    fn to_field_value(&self) -> FieldValue {
        FieldValue::String(self.clone())
    }

    fn set_from_field_value(&mut self, field: &str, value: FieldValue) -> Result<(), InspectError> {
        match value {
            FieldValue::String(v) => {
                *self = v;
                Ok(())
            }
            other => Err(InspectError::TypeMismatch {
                field: field.to_string(),
                expected: Self::KIND,
                actual: other.kind(),
            }),
        }
    }
}

pub trait Inspectable {
    fn type_name() -> &'static str
    where
        Self: Sized;

    fn fields() -> &'static [FieldMeta]
    where
        Self: Sized;

    fn field_metas(&self) -> &'static [FieldMeta];

    fn get_field(&self, name: &str) -> Result<FieldValue, InspectError>;

    fn set_field(&mut self, name: &str, value: FieldValue) -> Result<(), InspectError>;
}

#[cfg(test)]
mod tests {
    use unbound_engine_macros::Inspectable;

    use super::{FieldKind, FieldValue, InspectError, Inspectable, NumericRange};
    use crate::math::Vec3;

    #[derive(Debug, Inspectable)]
    #[inspect(crate = "crate")]
    struct MotorSpec {
        #[inspect(min = 0.0, max = 100.0, step = 0.5)]
        speed: f32,
        #[inspect(read_only)]
        serial_id: u64,
        label: String,
        offset: Vec3,
        #[inspect(skip)]
        internal_cache: u32,
    }

    #[test]
    fn derive_inspectable_exports_static_metadata_and_enforces_constraints() {
        assert_eq!(MotorSpec::type_name(), "MotorSpec");
        let fields = MotorSpec::fields();
        assert_eq!(fields.len(), 4);
        assert_eq!(fields[0].name, "speed");
        assert_eq!(fields[0].kind, FieldKind::F32);
        assert_eq!(
            fields[0].range,
            Some(NumericRange {
                min: Some(0.0),
                max: Some(100.0),
                step: Some(0.5),
            })
        );
        assert!(!fields[0].read_only);
        assert!(fields[1].read_only);
        assert!(fields.iter().all(|f| f.name != "internal_cache"));

        let mut spec = MotorSpec {
            speed: 12.5,
            serial_id: 77,
            label: "thruster".to_string(),
            offset: Vec3::new(1.0, 2.0, 3.0),
            internal_cache: 999,
        };

        assert_eq!(spec.get_field("speed"), Ok(FieldValue::F32(12.5)));
        assert_eq!(
            spec.get_field("offset"),
            Ok(FieldValue::Vec3(Vec3::new(1.0, 2.0, 3.0)))
        );
        assert!(matches!(
            spec.get_field("internal_cache"),
            Err(InspectError::UnknownField(_))
        ));

        spec.set_field("speed", FieldValue::F32(42.0))
            .expect("valid speed update");
        assert_eq!(spec.speed, 42.0);
        assert_eq!(spec.internal_cache, 999);

        assert!(matches!(
            spec.set_field("speed", FieldValue::F32(120.0)),
            Err(InspectError::OutOfRange { .. })
        ));
        assert!(matches!(
            spec.set_field("serial_id", FieldValue::U64(88)),
            Err(InspectError::ReadOnly(_))
        ));
        assert!(matches!(
            spec.set_field("label", FieldValue::Bool(true)),
            Err(InspectError::TypeMismatch { .. })
        ));
    }
}

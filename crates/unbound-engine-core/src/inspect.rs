#![cfg_attr(
    doctest,
    doc = r#"
```compile_fail
use unbound_engine_core::Inspectable;

#[derive(Inspectable)]
union BadUnion {
    a: i32,
    b: f32,
}
```

```
use std::collections::BTreeMap;
use unbound_engine_core::Inspectable;
use unbound_engine_core::inspect::{FieldKind, FieldValue, InspectField};

#[derive(Debug, PartialEq, Inspectable)]
enum BehaviorState {
    Idle,
    Patrol(#[inspect(min = 0.0, max = 50.0, label = "Speed")] f32),
    Attack {
        #[inspect(min = 1.0, group = "Combat", tooltip = "Base attack damage")]
        damage: f32,
    },
}

assert_eq!(BehaviorState::enum_variants().len(), 3);
let mut state = BehaviorState::Idle;
assert_eq!(state.active_variant(), Some("Idle"));
state
    .set_field(
        "",
        FieldValue::Enum {
            variant: "Attack",
            fields: BTreeMap::from([("damage".to_string(), FieldValue::F32(15.0))]),
        },
    )
    .expect("variant switch should succeed");
assert_eq!(state.active_variant(), Some("Attack"));
assert_eq!(state.get_field("damage"), Ok(FieldValue::F32(15.0)));
assert_eq!(<BehaviorState as InspectField>::KIND, FieldKind::Enum);
```

```
use unbound_engine_core::Inspectable;
use unbound_engine_core::inspect::FieldValue;

#[derive(Debug, PartialEq, Inspectable)]
struct TuplePair(
    #[inspect(min = 0.0, max = 100.0, label = "Primary")] f32,
    #[inspect(read_only)] f32,
);

assert_eq!(TuplePair::fields().len(), 2);
let mut pair = TuplePair(12.5, 4.0);
assert_eq!(pair.get_field("0"), Ok(FieldValue::F32(12.5)));
pair.set_field("0", FieldValue::F32(25.0))
    .expect("tuple field update should succeed");
assert_eq!(pair, TuplePair(25.0, 4.0));
assert!(pair.set_field("1", FieldValue::F32(9.0)).is_err());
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
"#
)]

use std::collections::BTreeMap;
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
    Enum,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FieldMeta {
    pub name: &'static str,
    pub type_name: &'static str,
    pub kind: FieldKind,
    pub range: Option<NumericRange>,
    pub read_only: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FieldUiMeta {
    pub field_name: &'static str,
    pub label: Option<&'static str>,
    pub group: Option<&'static str>,
    pub tooltip: Option<&'static str>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct VariantMeta {
    pub name: &'static str,
    pub fields: &'static [FieldMeta],
    pub ui_metas: &'static [FieldUiMeta],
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
    Enum {
        variant: &'static str,
        fields: BTreeMap<String, FieldValue>,
    },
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
            Self::Enum { .. } => FieldKind::Enum,
        }
    }

    #[must_use]
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Self::I32(v) => Some(f64::from(*v)),
            Self::I64(v) => Some(*v as f64),
            Self::U32(v) => Some(f64::from(*v)),
            Self::U64(v) => Some(*v as f64),
            Self::Usize(v) => Some(*v as f64),
            Self::F32(v) => Some(f64::from(*v)),
            Self::F64(v) => Some(*v),
            Self::Bool(_)
            | Self::String(_)
            | Self::Vec2(_)
            | Self::Vec3(_)
            | Self::Quat(_)
            | Self::Enum { .. } => None,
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

    fn field_ui_metas() -> &'static [FieldUiMeta]
    where
        Self: Sized,
    {
        &[]
    }

    fn enum_variants() -> &'static [VariantMeta]
    where
        Self: Sized,
    {
        &[]
    }

    fn active_variant(&self) -> Option<&'static str> {
        None
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use unbound_engine_macros::Inspectable;

    use super::{
        FieldKind, FieldUiMeta, FieldValue, InspectError, InspectField, Inspectable, NumericRange,
    };
    use crate::math::Vec3;

    #[derive(Debug, Inspectable)]
    #[inspect(crate = "crate")]
    struct MotorSpec {
        #[inspect(
            min = 0.0,
            max = 100.0,
            step = 0.5,
            label = "Motor Speed",
            group = "Propulsion",
            tooltip = "Target thrust speed"
        )]
        speed: f32,
        #[inspect(read_only, group = "Identity")]
        serial_id: u64,
        label: String,
        offset: Vec3,
        #[inspect(skip)]
        internal_cache: u32,
    }

    #[derive(Debug, PartialEq, Inspectable)]
    #[inspect(crate = "crate")]
    enum ActuatorMode {
        Off,
        Throttle(
            #[inspect(min = 0.0, max = 1.0, label = "Ratio")] f32,
            String,
        ),
        Vector {
            #[inspect(group = "Control", tooltip = "Desired direction")]
            dir: Vec3,
            #[inspect(read_only)]
            channel: u32,
        },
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

        assert_eq!(
            MotorSpec::field_ui_metas(),
            &[
                FieldUiMeta {
                    field_name: "speed",
                    label: Some("Motor Speed"),
                    group: Some("Propulsion"),
                    tooltip: Some("Target thrust speed"),
                },
                FieldUiMeta {
                    field_name: "serial_id",
                    label: None,
                    group: Some("Identity"),
                    tooltip: None,
                },
            ]
        );
        assert!(MotorSpec::enum_variants().is_empty());

        let mut spec = MotorSpec {
            speed: 12.5,
            serial_id: 77,
            label: "thruster".to_string(),
            offset: Vec3::new(1.0, 2.0, 3.0),
            internal_cache: 999,
        };
        assert_eq!(spec.active_variant(), None);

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

    #[test]
    fn derive_inspectable_enum_supports_unit_tuple_struct_and_switching() {
        assert_eq!(ActuatorMode::type_name(), "ActuatorMode");
        assert!(ActuatorMode::fields().is_empty());
        let variants = ActuatorMode::enum_variants();
        assert_eq!(variants.len(), 3);
        assert_eq!(variants[0].name, "Off");
        assert!(variants[0].fields.is_empty());
        assert_eq!(variants[1].name, "Throttle");
        assert_eq!(variants[1].fields.len(), 2);
        assert_eq!(variants[1].fields[0].name, "0");
        assert_eq!(variants[1].fields[1].name, "1");
        assert_eq!(
            variants[1].ui_metas,
            &[FieldUiMeta {
                field_name: "0",
                label: Some("Ratio"),
                group: None,
                tooltip: None,
            }]
        );
        assert_eq!(variants[2].name, "Vector");
        assert_eq!(variants[2].fields.len(), 2);

        let mut mode = ActuatorMode::Off;
        assert_eq!(mode.active_variant(), Some("Off"));
        assert!(mode.field_metas().is_empty());
        assert_eq!(<ActuatorMode as InspectField>::KIND, FieldKind::Enum);

        mode.set_field(
            "",
            FieldValue::Enum {
                variant: "Throttle",
                fields: BTreeMap::from([
                    ("0".to_string(), FieldValue::F32(0.75)),
                    ("1".to_string(), FieldValue::String("boost".to_string())),
                ]),
            },
        )
        .expect("switch to tuple variant");
        assert_eq!(mode, ActuatorMode::Throttle(0.75, "boost".to_string()));
        assert_eq!(mode.active_variant(), Some("Throttle"));
        assert_eq!(mode.get_field("0"), Ok(FieldValue::F32(0.75)));
        assert_eq!(
            mode.get_field("1"),
            Ok(FieldValue::String("boost".to_string()))
        );

        mode.set_field("0", FieldValue::F32(0.5))
            .expect("update tuple field");
        assert_eq!(mode, ActuatorMode::Throttle(0.5, "boost".to_string()));
        assert!(matches!(
            mode.set_field("0", FieldValue::F32(1.5)),
            Err(InspectError::OutOfRange { .. })
        ));

        mode.set_field(
            "",
            FieldValue::Enum {
                variant: "Vector",
                fields: BTreeMap::from([("dir".to_string(), FieldValue::Vec3(Vec3::Y))]),
            },
        )
        .expect("switch to struct variant");
        assert_eq!(
            mode,
            ActuatorMode::Vector {
                dir: Vec3::Y,
                channel: 0,
            }
        );
        assert!(matches!(
            mode.set_field("channel", FieldValue::U32(9)),
            Err(InspectError::ReadOnly(_))
        ));
    }
}

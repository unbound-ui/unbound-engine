use std::marker::PhantomData;

use unbound_engine_macros::Inspectable;

mod determinism_and_nesting;
mod deterministic_hash;
mod diagnostic_aggregation;
mod edge_cases;
mod enum_and_ui_meta;
mod extreme_syntax;
mod hygiene_no_prelude;
mod newtype_and_variant_meta;

#[allow(dead_code)]
mod mock_core {
    pub mod inspect {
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
            U64,
            F32,
            String,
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
            U64(u64),
            F32(f32),
            String(String),
        }

        impl FieldValue {
            pub const fn kind(&self) -> FieldKind {
                match self {
                    Self::Bool(_) => FieldKind::Bool,
                    Self::I32(_) => FieldKind::I32,
                    Self::U64(_) => FieldKind::U64,
                    Self::F32(_) => FieldKind::F32,
                    Self::String(_) => FieldKind::String,
                }
            }

            pub fn as_f64(&self) -> Option<f64> {
                match *self {
                    Self::I32(v) => Some(f64::from(v)),
                    Self::U64(v) => Some(v as f64),
                    Self::F32(v) => Some(f64::from(v)),
                    Self::Bool(_) | Self::String(_) => None,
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

            fn set_from_field_value(
                &mut self,
                field: &str,
                value: FieldValue,
            ) -> Result<(), InspectError>;
        }

        impl InspectField for bool {
            const KIND: FieldKind = FieldKind::Bool;

            fn to_field_value(&self) -> FieldValue {
                FieldValue::Bool(*self)
            }

            fn set_from_field_value(
                &mut self,
                field: &str,
                value: FieldValue,
            ) -> Result<(), InspectError> {
                match value {
                    FieldValue::Bool(v) => {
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

        impl InspectField for i32 {
            const KIND: FieldKind = FieldKind::I32;

            fn to_field_value(&self) -> FieldValue {
                FieldValue::I32(*self)
            }

            fn set_from_field_value(
                &mut self,
                field: &str,
                value: FieldValue,
            ) -> Result<(), InspectError> {
                match value {
                    FieldValue::I32(v) => {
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

        impl InspectField for u64 {
            const KIND: FieldKind = FieldKind::U64;

            fn to_field_value(&self) -> FieldValue {
                FieldValue::U64(*self)
            }

            fn set_from_field_value(
                &mut self,
                field: &str,
                value: FieldValue,
            ) -> Result<(), InspectError> {
                match value {
                    FieldValue::U64(v) => {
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

        impl InspectField for f32 {
            const KIND: FieldKind = FieldKind::F32;

            fn to_field_value(&self) -> FieldValue {
                FieldValue::F32(*self)
            }

            fn set_from_field_value(
                &mut self,
                field: &str,
                value: FieldValue,
            ) -> Result<(), InspectError> {
                match value {
                    FieldValue::F32(v) => {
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

        impl InspectField for String {
            const KIND: FieldKind = FieldKind::String;

            fn to_field_value(&self) -> FieldValue {
                FieldValue::String(self.clone())
            }

            fn set_from_field_value(
                &mut self,
                field: &str,
                value: FieldValue,
            ) -> Result<(), InspectError> {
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
    }
}

use mock_core::inspect::{FieldKind, FieldValue, InspectError, Inspectable, NumericRange};

#[derive(Debug, Inspectable)]
#[inspect(crate = "crate::mock_core")]
struct MultiFieldComponent {
    #[inspect(min = -10.0, max = 100.0, step = 0.5)]
    velocity: f32,
    #[inspect(read_only)]
    entity_id: u64,
    #[inspect(readonly)]
    revision: i32,
    enabled: bool,
    title: String,
    #[inspect(skip)]
    internal_tag: u64,
}

#[derive(Debug, Inspectable)]
#[inspect(crate = "crate::mock_core")]
struct EmptyBraced {}

#[derive(Debug, Inspectable)]
#[inspect(crate = "crate::mock_core")]
struct UnitMarker;

#[derive(Debug, Inspectable)]
#[inspect(crate = "crate::mock_core")]
struct AllSkipped {
    #[inspect(skip)]
    hidden_a: i32,
    #[inspect(skip)]
    hidden_b: String,
}

#[derive(Debug, Inspectable)]
#[inspect(crate = "crate::mock_core")]
struct AllReadOnly {
    #[inspect(read_only)]
    id: u64,
}

#[allow(non_camel_case_types)]
#[derive(Debug, Inspectable)]
#[inspect(crate = "crate::mock_core")]
struct r#type {
    #[inspect(min = 0, max = 10, step = 1)]
    r#match: i32,
    r#ref: String,
}

#[derive(Debug, Inspectable)]
#[inspect(crate = "crate::mock_core")]
struct GenericHolder<T, U> {
    primary: T,
    count: i32,
    #[inspect(skip)]
    marker: PhantomData<U>,
}

#[derive(Debug, Inspectable)]
#[inspect(crate = "crate::mock_core")]
struct LifetimeAndConst<'a, const N: usize> {
    value: f32,
    #[inspect(skip)]
    label: &'a str,
}

macro_rules! define_bounded_struct {
    ($name:ident, $min:expr, $max:expr, $step:expr) => {
        #[derive(Debug, Inspectable)]
        #[inspect(crate = "crate::mock_core")]
        struct $name {
            #[inspect(min = $min, max = $max, step = $step)]
            amount: f32,
        }
    };
}

define_bounded_struct!(MacroExpandedBounds, -5.0, 25.0, 0.5);

#[test]
fn normal_multi_field_order_and_accessors_are_deterministic() {
    assert_eq!(MultiFieldComponent::type_name(), "MultiFieldComponent");

    let expected_order = ["velocity", "entity_id", "revision", "enabled", "title"];
    let fields = MultiFieldComponent::fields();
    let names: Vec<&str> = fields.iter().map(|f| f.name).collect();
    assert_eq!(names, expected_order);

    assert_eq!(
        fields[0].range,
        Some(NumericRange {
            min: Some(-10.0),
            max: Some(100.0),
            step: Some(0.5),
        })
    );
    assert!(!fields[0].read_only);
    assert!(fields[1].read_only);
    assert!(fields[2].read_only);
    assert!(!fields[3].read_only);
    assert_eq!(fields[4].kind, FieldKind::String);

    let mut comp = MultiFieldComponent {
        velocity: 12.5,
        entity_id: 42,
        revision: 3,
        enabled: true,
        title: "hero".to_string(),
        internal_tag: 999,
    };

    assert_eq!(comp.field_metas(), fields);
    assert_eq!(comp.get_field("velocity"), Ok(FieldValue::F32(12.5)));
    assert_eq!(comp.get_field("entity_id"), Ok(FieldValue::U64(42)));
    assert_eq!(comp.get_field("revision"), Ok(FieldValue::I32(3)));
    assert_eq!(comp.get_field("enabled"), Ok(FieldValue::Bool(true)));
    assert_eq!(
        comp.get_field("title"),
        Ok(FieldValue::String("hero".to_string()))
    );
    assert_eq!(
        comp.get_field("internal_tag"),
        Err(InspectError::UnknownField("internal_tag".to_string()))
    );

    comp.set_field("velocity", FieldValue::F32(-10.0))
        .expect("lower bound should be accepted");
    assert_eq!(comp.velocity, -10.0);
    assert_eq!(comp.internal_tag, 999);

    assert!(matches!(
        comp.set_field("velocity", FieldValue::F32(-10.5)),
        Err(InspectError::OutOfRange { .. })
    ));
    assert_eq!(
        comp.set_field("entity_id", FieldValue::U64(99)),
        Err(InspectError::ReadOnly("entity_id".to_string()))
    );
    assert_eq!(
        comp.set_field("revision", FieldValue::I32(4)),
        Err(InspectError::ReadOnly("revision".to_string()))
    );
    assert!(matches!(
        comp.set_field("enabled", FieldValue::I32(1)),
        Err(InspectError::TypeMismatch { .. })
    ));
}

#[test]
fn empty_braced_unit_and_all_skipped_structs_work_cleanly() {
    assert_eq!(EmptyBraced::type_name(), "EmptyBraced");
    assert!(EmptyBraced::fields().is_empty());
    let mut empty = EmptyBraced {};
    assert!(empty.field_metas().is_empty());
    assert_eq!(
        empty.get_field("x"),
        Err(InspectError::UnknownField("x".to_string()))
    );
    assert_eq!(
        empty.set_field("x", FieldValue::Bool(true)),
        Err(InspectError::UnknownField("x".to_string()))
    );

    assert_eq!(UnitMarker::type_name(), "UnitMarker");
    assert!(UnitMarker::fields().is_empty());
    let mut unit = UnitMarker;
    assert!(unit.field_metas().is_empty());
    assert_eq!(
        unit.get_field("anything"),
        Err(InspectError::UnknownField("anything".to_string()))
    );
    assert_eq!(
        unit.set_field("anything", FieldValue::I32(1)),
        Err(InspectError::UnknownField("anything".to_string()))
    );

    assert_eq!(AllSkipped::type_name(), "AllSkipped");
    assert!(AllSkipped::fields().is_empty());
    let mut skipped = AllSkipped {
        hidden_a: 7,
        hidden_b: "secret".to_string(),
    };
    assert_eq!(skipped.hidden_a, 7);
    assert_eq!(skipped.hidden_b, "secret");
    assert_eq!(
        skipped.get_field("hidden_a"),
        Err(InspectError::UnknownField("hidden_a".to_string()))
    );
    assert_eq!(
        skipped.set_field("hidden_a", FieldValue::I32(8)),
        Err(InspectError::UnknownField("hidden_a".to_string()))
    );

    let mut ro = AllReadOnly { id: 5 };
    assert_eq!(ro.get_field("id"), Ok(FieldValue::U64(5)));
    assert_eq!(
        ro.set_field("id", FieldValue::U64(6)),
        Err(InspectError::ReadOnly("id".to_string()))
    );
}

#[test]
fn raw_identifier_struct_and_fields_strip_prefix_in_metadata() {
    assert_eq!(r#type::type_name(), "type");
    let fields = r#type::fields();
    assert_eq!(fields.len(), 2);
    assert_eq!(fields[0].name, "match");
    assert_eq!(fields[1].name, "ref");

    let mut item = r#type {
        r#match: 4,
        r#ref: "alpha".to_string(),
    };
    assert_eq!(item.get_field("match"), Ok(FieldValue::I32(4)));
    assert_eq!(
        item.get_field("ref"),
        Ok(FieldValue::String("alpha".to_string()))
    );
    assert_eq!(
        item.get_field("r#match"),
        Err(InspectError::UnknownField("r#match".to_string()))
    );

    item.set_field("match", FieldValue::I32(8))
        .expect("raw identifier field should be writable");
    item.set_field("ref", FieldValue::String("beta".to_string()))
        .expect("raw identifier string field should be writable");
    assert_eq!(item.r#match, 8);
    assert_eq!(item.r#ref, "beta");
    assert!(matches!(
        item.set_field("match", FieldValue::I32(11)),
        Err(InspectError::OutOfRange { .. })
    ));
}

#[test]
fn generic_lifetime_const_and_macro_expanded_structs_work_cleanly() {
    struct NonInspectable;

    let mut float_holder = GenericHolder::<f32, NonInspectable> {
        primary: 2.5,
        count: 1,
        marker: PhantomData,
    };
    assert_eq!(
        GenericHolder::<f32, NonInspectable>::type_name(),
        "GenericHolder"
    );
    assert_eq!(
        GenericHolder::<f32, NonInspectable>::fields()[0].kind,
        FieldKind::F32
    );
    assert_eq!(
        GenericHolder::<String, NonInspectable>::fields()[0].kind,
        FieldKind::String
    );
    float_holder
        .set_field("primary", FieldValue::F32(6.5))
        .expect("generic field update should succeed");
    assert_eq!(float_holder.primary, 6.5);
    assert_eq!(float_holder.count, 1);

    let mut lc = LifetimeAndConst::<4> {
        value: 3.5,
        label: "static",
    };
    assert_eq!(lc.label, "static");
    assert_eq!(lc.get_field("value"), Ok(FieldValue::F32(3.5)));
    lc.set_field("value", FieldValue::F32(7.5))
        .expect("lifetime+const struct field update should succeed");
    assert_eq!(lc.value, 7.5);

    let mut bounded = MacroExpandedBounds { amount: 0.0 };
    assert_eq!(
        MacroExpandedBounds::fields()[0].range,
        Some(NumericRange {
            min: Some(-5.0),
            max: Some(25.0),
            step: Some(0.5),
        })
    );
    bounded
        .set_field("amount", FieldValue::F32(12.5))
        .expect("macro-expanded bounds should accept in-range value");
    assert!(matches!(
        bounded.set_field("amount", FieldValue::F32(30.0)),
        Err(InspectError::OutOfRange { .. })
    ));
}

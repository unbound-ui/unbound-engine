//! Isolated `#![no_implicit_prelude]` hygiene verification for `#[derive(Inspectable)]`.
//!
//! Ensures every path emitted by `#[derive(Inspectable)]` resolves via absolute paths with zero
//! compiler warnings even when no prelude is in scope and common types/traits are locally shadowed.

#![no_implicit_prelude]
#![deny(warnings)]

mod isolated_core {
    pub mod inspect {
        #[derive(
            ::core::fmt::Debug, ::core::clone::Clone, ::core::marker::Copy, ::core::cmp::PartialEq,
        )]
        pub struct NumericRange {
            pub min: ::core::option::Option<f64>,
            pub max: ::core::option::Option<f64>,
            pub step: ::core::option::Option<f64>,
        }

        #[derive(
            ::core::fmt::Debug,
            ::core::clone::Clone,
            ::core::marker::Copy,
            ::core::cmp::PartialEq,
            ::core::cmp::Eq,
        )]
        pub enum FieldKind {
            Bool,
            I32,
            U64,
            F32,
            String,
        }

        #[derive(
            ::core::fmt::Debug, ::core::clone::Clone, ::core::marker::Copy, ::core::cmp::PartialEq,
        )]
        pub struct FieldMeta {
            pub name: &'static str,
            pub type_name: &'static str,
            pub kind: FieldKind,
            pub range: ::core::option::Option<NumericRange>,
            pub read_only: bool,
        }

        #[derive(::core::fmt::Debug, ::core::clone::Clone, ::core::cmp::PartialEq)]
        pub enum FieldValue {
            Bool(bool),
            I32(i32),
            U64(u64),
            F32(f32),
            String(::std::string::String),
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

            pub fn as_f64(&self) -> ::core::option::Option<f64> {
                match *self {
                    Self::I32(v) => ::core::option::Option::Some(::core::convert::From::from(v)),
                    Self::U64(v) => ::core::option::Option::Some(v as f64),
                    Self::F32(v) => ::core::option::Option::Some(::core::convert::From::from(v)),
                    Self::Bool(_) | Self::String(_) => ::core::option::Option::None,
                }
            }
        }

        #[derive(::core::fmt::Debug, ::core::clone::Clone, ::core::cmp::PartialEq)]
        pub enum InspectError {
            UnknownField(::std::string::String),
            ReadOnly(::std::string::String),
            TypeMismatch {
                field: ::std::string::String,
                expected: FieldKind,
                actual: FieldKind,
            },
            OutOfRange {
                field: ::std::string::String,
                value: f64,
                min: ::core::option::Option<f64>,
                max: ::core::option::Option<f64>,
            },
        }

        pub fn validate_field_range(
            field: &str,
            value: &FieldValue,
            min: ::core::option::Option<f64>,
            max: ::core::option::Option<f64>,
        ) -> ::core::result::Result<(), InspectError> {
            let ::core::option::Option::Some(num) = value.as_f64() else {
                return ::core::result::Result::Ok(());
            };
            if !num.is_finite() {
                return ::core::result::Result::Err(InspectError::OutOfRange {
                    field: ::std::string::ToString::to_string(field),
                    value: num,
                    min,
                    max,
                });
            }
            if let ::core::option::Option::Some(lo) = min
                && num < lo
            {
                return ::core::result::Result::Err(InspectError::OutOfRange {
                    field: ::std::string::ToString::to_string(field),
                    value: num,
                    min,
                    max,
                });
            }
            if let ::core::option::Option::Some(hi) = max
                && num > hi
            {
                return ::core::result::Result::Err(InspectError::OutOfRange {
                    field: ::std::string::ToString::to_string(field),
                    value: num,
                    min,
                    max,
                });
            }
            ::core::result::Result::Ok(())
        }

        pub trait InspectField {
            const KIND: FieldKind;

            fn to_field_value(&self) -> FieldValue;

            fn set_from_field_value(
                &mut self,
                field: &str,
                value: FieldValue,
            ) -> ::core::result::Result<(), InspectError>;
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
            ) -> ::core::result::Result<(), InspectError> {
                match value {
                    FieldValue::Bool(v) => {
                        *self = v;
                        ::core::result::Result::Ok(())
                    }
                    other => ::core::result::Result::Err(InspectError::TypeMismatch {
                        field: ::std::string::ToString::to_string(field),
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
            ) -> ::core::result::Result<(), InspectError> {
                match value {
                    FieldValue::I32(v) => {
                        *self = v;
                        ::core::result::Result::Ok(())
                    }
                    other => ::core::result::Result::Err(InspectError::TypeMismatch {
                        field: ::std::string::ToString::to_string(field),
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
            ) -> ::core::result::Result<(), InspectError> {
                match value {
                    FieldValue::U64(v) => {
                        *self = v;
                        ::core::result::Result::Ok(())
                    }
                    other => ::core::result::Result::Err(InspectError::TypeMismatch {
                        field: ::std::string::ToString::to_string(field),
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
            ) -> ::core::result::Result<(), InspectError> {
                match value {
                    FieldValue::F32(v) => {
                        *self = v;
                        ::core::result::Result::Ok(())
                    }
                    other => ::core::result::Result::Err(InspectError::TypeMismatch {
                        field: ::std::string::ToString::to_string(field),
                        expected: Self::KIND,
                        actual: other.kind(),
                    }),
                }
            }
        }

        impl InspectField for ::std::string::String {
            const KIND: FieldKind = FieldKind::String;

            fn to_field_value(&self) -> FieldValue {
                FieldValue::String(::core::clone::Clone::clone(self))
            }

            fn set_from_field_value(
                &mut self,
                field: &str,
                value: FieldValue,
            ) -> ::core::result::Result<(), InspectError> {
                match value {
                    FieldValue::String(v) => {
                        *self = v;
                        ::core::result::Result::Ok(())
                    }
                    other => ::core::result::Result::Err(InspectError::TypeMismatch {
                        field: ::std::string::ToString::to_string(field),
                        expected: Self::KIND,
                        actual: other.kind(),
                    }),
                }
            }
        }

        pub trait Inspectable {
            fn type_name() -> &'static str
            where
                Self: ::core::marker::Sized;

            fn fields() -> &'static [FieldMeta]
            where
                Self: ::core::marker::Sized;

            fn field_metas(&self) -> &'static [FieldMeta];

            fn get_field(&self, name: &str) -> ::core::result::Result<FieldValue, InspectError>;

            fn set_field(
                &mut self,
                name: &str,
                value: FieldValue,
            ) -> ::core::result::Result<(), InspectError>;
        }
    }
}

mod fully_shadowed {
    // Shadow prelude types, std collections, inspect types, and helper names.
    #[allow(dead_code)]
    pub struct Result;
    #[allow(dead_code)]
    pub struct Option;
    #[allow(dead_code)]
    pub struct Vec;
    #[allow(dead_code)]
    pub struct String;
    #[allow(dead_code)]
    pub struct Some;
    #[allow(dead_code)]
    pub struct None;
    #[allow(dead_code)]
    pub struct Ok;
    #[allow(dead_code)]
    pub struct Err;
    #[allow(dead_code)]
    pub struct FieldMeta;
    #[allow(dead_code)]
    pub struct FieldValue;
    #[allow(dead_code)]
    pub struct FieldKind;
    #[allow(dead_code)]
    pub struct NumericRange;
    #[allow(dead_code)]
    pub struct InspectError;
    #[allow(dead_code)]
    pub trait Inspectable {}
    #[allow(dead_code)]
    pub trait InspectField {}
    #[allow(dead_code)]
    pub trait ToString {}
    #[allow(dead_code)]
    pub trait Clone {}
    #[allow(dead_code)]
    pub trait Copy {}
    #[allow(dead_code)]
    pub trait Sized {}

    #[derive(::unbound_engine_macros::Inspectable)]
    #[inspect(crate = "crate::hygiene_no_prelude::isolated_core")]
    pub struct ShadowedNamed {
        #[inspect(min = -5.0, max = 5.0, step = 0.25)]
        pub ratio: f32,
        #[inspect(read_only)]
        pub id: u64,
        #[inspect(readonly)]
        pub version: i32,
        pub active: bool,
        pub r#type: ::std::string::String,
        #[inspect(skip)]
        pub hidden: i32,
    }

    #[derive(::unbound_engine_macros::Inspectable)]
    #[inspect(crate = "crate::hygiene_no_prelude::isolated_core")]
    pub struct ShadowedUnit;

    #[derive(::unbound_engine_macros::Inspectable)]
    #[inspect(crate = "crate::hygiene_no_prelude::isolated_core")]
    pub struct ShadowedEmpty {}

    #[derive(::unbound_engine_macros::Inspectable)]
    #[inspect(crate = "crate::hygiene_no_prelude::isolated_core")]
    pub struct ShadowedGeneric<'a, T, const N: usize> {
        pub payload: T,
        #[inspect(skip)]
        pub tag: &'a str,
        #[inspect(skip)]
        pub marker: ::core::marker::PhantomData<[u8; N]>,
    }

    #[derive(::unbound_engine_macros::Inspectable)]
    #[inspect(crate = "crate::hygiene_no_prelude::isolated_core")]
    pub struct ShadowedAllCfgDisabled {
        #[cfg(not(test))]
        pub never_enabled: f32,
    }
}

#[test]
fn no_prelude_and_full_shadowing_compile_and_execute_cleanly() {
    use self::isolated_core::inspect::{
        FieldKind, FieldValue, InspectError, Inspectable, NumericRange,
    };

    ::core::assert_eq!(
        <fully_shadowed::ShadowedNamed as Inspectable>::type_name(),
        "ShadowedNamed"
    );
    let metas = <fully_shadowed::ShadowedNamed as Inspectable>::fields();
    ::core::assert_eq!(metas.len(), 5);
    ::core::assert_eq!(metas[0].name, "ratio");
    ::core::assert_eq!(metas[0].kind, FieldKind::F32);
    ::core::assert_eq!(
        metas[0].range,
        ::core::option::Option::Some(NumericRange {
            min: ::core::option::Option::Some(-5.0),
            max: ::core::option::Option::Some(5.0),
            step: ::core::option::Option::Some(0.25),
        })
    );
    ::core::assert_eq!(metas[1].name, "id");
    ::core::assert!(metas[1].read_only);
    ::core::assert_eq!(metas[2].name, "version");
    ::core::assert!(metas[2].read_only);
    ::core::assert_eq!(metas[3].name, "active");
    ::core::assert_eq!(metas[4].name, "type");

    let mut item = fully_shadowed::ShadowedNamed {
        ratio: 1.0,
        id: 42,
        version: 3,
        active: true,
        r#type: ::std::string::ToString::to_string("actor"),
        hidden: 99,
    };
    ::core::assert_eq!(item.hidden, 99);
    ::core::assert_eq!(Inspectable::field_metas(&item), metas);
    ::core::assert_eq!(
        Inspectable::get_field(&item, "ratio"),
        ::core::result::Result::Ok(FieldValue::F32(1.0))
    );
    ::core::assert_eq!(
        Inspectable::set_field(&mut item, "ratio", FieldValue::F32(2.5)),
        ::core::result::Result::Ok(())
    );
    ::core::assert_eq!(item.ratio, 2.5);
    ::core::assert!(::core::matches!(
        Inspectable::set_field(&mut item, "ratio", FieldValue::F32(6.0)),
        ::core::result::Result::Err(InspectError::OutOfRange { .. })
    ));
    ::core::assert_eq!(
        Inspectable::set_field(&mut item, "id", FieldValue::U64(99)),
        ::core::result::Result::Err(InspectError::ReadOnly(::std::string::ToString::to_string(
            "id"
        )))
    );
    ::core::assert_eq!(
        Inspectable::get_field(&item, "hidden"),
        ::core::result::Result::Err(InspectError::UnknownField(
            ::std::string::ToString::to_string("hidden")
        ))
    );

    ::core::assert_eq!(
        <fully_shadowed::ShadowedUnit as Inspectable>::type_name(),
        "ShadowedUnit"
    );
    ::core::assert!(<fully_shadowed::ShadowedUnit as Inspectable>::fields().is_empty());

    ::core::assert_eq!(
        <fully_shadowed::ShadowedEmpty as Inspectable>::type_name(),
        "ShadowedEmpty"
    );
    ::core::assert!(<fully_shadowed::ShadowedEmpty as Inspectable>::fields().is_empty());

    let mut gen_item = fully_shadowed::ShadowedGeneric::<i32, 4> {
        payload: 10,
        tag: "borrowed",
        marker: ::core::marker::PhantomData,
    };
    ::core::assert_eq!(gen_item.tag, "borrowed");
    ::core::assert_eq!(
        Inspectable::set_field(&mut gen_item, "payload", FieldValue::I32(20)),
        ::core::result::Result::Ok(())
    );
    ::core::assert_eq!(gen_item.payload, 20);

    let mut cfg_disabled = fully_shadowed::ShadowedAllCfgDisabled {};
    ::core::assert!(<fully_shadowed::ShadowedAllCfgDisabled as Inspectable>::fields().is_empty());
    ::core::assert_eq!(
        Inspectable::get_field(&cfg_disabled, "never_enabled"),
        ::core::result::Result::Err(InspectError::UnknownField(
            ::std::string::ToString::to_string("never_enabled")
        ))
    );
    ::core::assert_eq!(
        Inspectable::set_field(&mut cfg_disabled, "never_enabled", FieldValue::F32(1.0)),
        ::core::result::Result::Err(InspectError::UnknownField(
            ::std::string::ToString::to_string("never_enabled")
        ))
    );
}

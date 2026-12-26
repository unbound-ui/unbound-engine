use std::collections::BTreeMap;
use std::marker::PhantomData;

use unbound_engine_macros::Inspectable;

#[allow(dead_code)]
pub mod full_mock_core {
    pub mod inspect {
        use std::collections::BTreeMap;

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
            U64(u64),
            F32(f32),
            String(String),
            Enum {
                variant: &'static str,
                fields: BTreeMap<String, FieldValue>,
            },
        }

        impl FieldValue {
            pub const fn kind(&self) -> FieldKind {
                match self {
                    Self::Bool(_) => FieldKind::Bool,
                    Self::I32(_) => FieldKind::I32,
                    Self::U64(_) => FieldKind::U64,
                    Self::F32(_) => FieldKind::F32,
                    Self::String(_) => FieldKind::String,
                    Self::Enum { .. } => FieldKind::Enum,
                }
            }

            pub fn as_f64(&self) -> Option<f64> {
                match self {
                    Self::I32(v) => Some(f64::from(*v)),
                    Self::U64(v) => Some(*v as f64),
                    Self::F32(v) => Some(f64::from(*v)),
                    Self::Bool(_) | Self::String(_) | Self::Enum { .. } => None,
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
    }
}

use full_mock_core::inspect::{
    FieldKind, FieldUiMeta, FieldValue, InspectError, InspectField, Inspectable,
};

#[derive(Debug, PartialEq, Inspectable)]
#[inspect(crate = "crate::enum_and_ui_meta::full_mock_core")]
struct UiMetaComponent {
    #[inspect(
        min = 0.0,
        max = 100.0,
        label = "Health",
        group = "Stats",
        tooltip = "Current hit points"
    )]
    hp: f32,
    #[inspect(read_only, group = "Identity")]
    id: u64,
    plain: bool,
    #[inspect(tooltip = "Display tag")]
    tag: String,
    #[inspect(skip)]
    internal: i32,
}

#[derive(Debug, Default, PartialEq, Inspectable)]
#[inspect(crate = "crate::enum_and_ui_meta::full_mock_core")]
enum AiBehavior {
    #[default]
    Idle,
    Patrol(
        #[inspect(min = 0.0, max = 20.0, label = "Patrol Speed", group = "Movement")] f32,
        #[inspect(tooltip = "Waypoint label")] String,
        #[inspect(skip)] i32,
    ),
    Combat {
        #[inspect(min = 1, max = 999, label = "Damage", group = "Offense")]
        damage: i32,
        #[inspect(read_only)]
        combo_id: u64,
        aggro: bool,
        #[inspect(skip)]
        secret: String,
    },
}

#[derive(Debug, PartialEq, Inspectable)]
#[inspect(crate = "crate::enum_and_ui_meta::full_mock_core")]
struct EnemyConfig {
    #[inspect(label = "Behavior", group = "AI", tooltip = "Active state machine")]
    behavior: AiBehavior,
}

#[derive(Debug, PartialEq, Inspectable)]
#[inspect(crate = "crate::enum_and_ui_meta::full_mock_core")]
enum GenericChoice<T> {
    Empty,
    Wrapped(T),
}

#[derive(Debug, PartialEq, Inspectable)]
#[inspect(crate = "crate::enum_and_ui_meta::full_mock_core")]
enum GenericLifecycle<'a, T, U, const N: usize> {
    Dormant,
    Active(
        #[inspect(min = 0.0, max = 10.0, step = 0.5, label = "Weight")] f32,
        T,
        #[inspect(skip)] PhantomData<(&'a str, U)>,
    ),
    Locked {
        #[inspect(read_only, group = "Meta")]
        tag: u64,
        payload: T,
    },
}

#[allow(non_camel_case_types)]
#[derive(Debug, PartialEq, Inspectable)]
#[inspect(crate = "crate::enum_and_ui_meta::full_mock_core")]
enum r#match {
    r#type,
    r#loop(#[inspect(min = 0, max = 10)] i32),
    r#fn {
        #[inspect(min = 0, max = 10, label = "Ref Value")]
        r#ref: i32,
    },
}

mod no_prelude_enum_hygiene {
    #![no_implicit_prelude]

    #[allow(dead_code)]
    pub struct BTreeMap;
    #[allow(dead_code)]
    pub struct Option;
    #[allow(dead_code)]
    pub struct Result;
    #[allow(dead_code)]
    pub struct String;

    #[derive(::unbound_engine_macros::Inspectable)]
    #[inspect(crate = "crate::enum_and_ui_meta::full_mock_core")]
    pub enum HygieneEnum {
        Alpha,
        Beta(#[inspect(label = "Ratio", min = 0.0, max = 1.0)] f32),
        Gamma {
            #[inspect(group = "Core", tooltip = "Enabled flag")]
            enabled: bool,
        },
    }
}

#[test]
fn struct_ui_metadata_preserves_declaration_order_and_omits_plain_fields() {
    assert_eq!(UiMetaComponent::type_name(), "UiMetaComponent");
    assert!(UiMetaComponent::enum_variants().is_empty());

    let ui_metas = UiMetaComponent::field_ui_metas();
    assert_eq!(
        ui_metas,
        &[
            FieldUiMeta {
                field_name: "hp",
                label: Some("Health"),
                group: Some("Stats"),
                tooltip: Some("Current hit points"),
            },
            FieldUiMeta {
                field_name: "id",
                label: None,
                group: Some("Identity"),
                tooltip: None,
            },
            FieldUiMeta {
                field_name: "tag",
                label: None,
                group: None,
                tooltip: Some("Display tag"),
            },
        ]
    );
}

#[test]
fn enum_unit_tuple_struct_variants_support_metadata_read_write_and_switching() {
    assert_eq!(AiBehavior::type_name(), "AiBehavior");
    assert!(AiBehavior::fields().is_empty());

    let variants = AiBehavior::enum_variants();
    let variant_names: Vec<&str> = variants.iter().map(|v| v.name).collect();
    assert_eq!(variant_names, ["Idle", "Patrol", "Combat"]);

    assert!(variants[0].fields.is_empty());
    assert!(variants[0].ui_metas.is_empty());

    let patrol_field_names: Vec<&str> = variants[1].fields.iter().map(|f| f.name).collect();
    assert_eq!(patrol_field_names, ["0", "1"]);
    assert_eq!(
        variants[1].ui_metas,
        &[
            FieldUiMeta {
                field_name: "0",
                label: Some("Patrol Speed"),
                group: Some("Movement"),
                tooltip: None,
            },
            FieldUiMeta {
                field_name: "1",
                label: None,
                group: None,
                tooltip: Some("Waypoint label"),
            },
        ]
    );

    let combat_field_names: Vec<&str> = variants[2].fields.iter().map(|f| f.name).collect();
    assert_eq!(combat_field_names, ["damage", "combo_id", "aggro"]);
    assert!(variants[2].fields[1].read_only);

    let mut ai = AiBehavior::Idle;
    assert_eq!(ai.active_variant(), Some("Idle"));
    assert!(ai.field_metas().is_empty());
    assert_eq!(
        ai.get_field(""),
        Ok(FieldValue::Enum {
            variant: "Idle",
            fields: BTreeMap::new(),
        })
    );

    ai.set_field(
        "",
        FieldValue::Enum {
            variant: "Patrol",
            fields: BTreeMap::from([
                ("0".to_string(), FieldValue::F32(6.5)),
                ("1".to_string(), FieldValue::String("north".to_string())),
            ]),
        },
    )
    .expect("switch Idle -> Patrol should succeed");
    assert_eq!(ai, AiBehavior::Patrol(6.5, "north".to_string(), 0));
    assert_eq!(ai.active_variant(), Some("Patrol"));
    assert_eq!(ai.field_metas().len(), 2);
    assert_eq!(ai.get_field("0"), Ok(FieldValue::F32(6.5)));
    assert_eq!(
        ai.get_field("1"),
        Ok(FieldValue::String("north".to_string()))
    );
    assert_eq!(
        ai.get_field("2"),
        Err(InspectError::UnknownField("2".to_string()))
    );

    ai.set_field(
        "self",
        FieldValue::Enum {
            variant: "Patrol",
            fields: BTreeMap::from([("0".to_string(), FieldValue::F32(12.0))]),
        },
    )
    .expect("same-variant partial update should preserve other fields");
    assert_eq!(ai, AiBehavior::Patrol(12.0, "north".to_string(), 0));

    assert!(matches!(
        ai.set_field("0", FieldValue::F32(25.0)),
        Err(InspectError::OutOfRange { .. })
    ));
    assert_eq!(ai, AiBehavior::Patrol(12.0, "north".to_string(), 0));

    ai.set_field(
        "",
        FieldValue::Enum {
            variant: "Combat",
            fields: BTreeMap::from([
                ("damage".to_string(), FieldValue::I32(42)),
                ("aggro".to_string(), FieldValue::Bool(true)),
            ]),
        },
    )
    .expect("switch Patrol -> Combat should succeed");
    assert_eq!(
        ai,
        AiBehavior::Combat {
            damage: 42,
            combo_id: 0,
            aggro: true,
            secret: String::new(),
        }
    );
    assert_eq!(
        ai.set_field("combo_id", FieldValue::U64(7)),
        Err(InspectError::ReadOnly("combo_id".to_string()))
    );

    let err = ai.set_field(
        "",
        FieldValue::Enum {
            variant: "UnknownVariant",
            fields: BTreeMap::new(),
        },
    );
    assert_eq!(
        err,
        Err(InspectError::UnknownField("UnknownVariant".to_string()))
    );
    assert_eq!(ai.active_variant(), Some("Combat"));

    let bad_field_err = ai.set_field(
        "",
        FieldValue::Enum {
            variant: "Idle",
            fields: BTreeMap::from([("extra".to_string(), FieldValue::Bool(true))]),
        },
    );
    assert_eq!(
        bad_field_err,
        Err(InspectError::UnknownField("extra".to_string()))
    );
    assert_eq!(ai.active_variant(), Some("Combat"));
}

#[test]
fn enum_nested_in_struct_and_generic_enum_and_no_prelude_work_deterministically() {
    let fields = EnemyConfig::fields();
    assert_eq!(fields.len(), 1);
    assert_eq!(fields[0].name, "behavior");
    assert_eq!(fields[0].kind, FieldKind::Enum);
    assert_eq!(EnemyConfig::field_ui_metas().len(), 1);

    let mut enemy = EnemyConfig {
        behavior: AiBehavior::Idle,
    };
    enemy
        .set_field(
            "behavior",
            FieldValue::Enum {
                variant: "Patrol",
                fields: BTreeMap::from([("0".to_string(), FieldValue::F32(3.5))]),
            },
        )
        .expect("nested enum field switch should succeed");
    assert_eq!(enemy.behavior, AiBehavior::Patrol(3.5, String::new(), 0));

    let snapshot = enemy
        .get_field("behavior")
        .expect("nested enum read should succeed");
    let FieldValue::Enum { variant, fields } = snapshot else {
        panic!("expected FieldValue::Enum");
    };
    assert_eq!(variant, "Patrol");
    let keys: Vec<&str> = fields.keys().map(String::as_str).collect();
    assert_eq!(keys, ["0", "1"]);

    let mut generic = GenericChoice::<i32>::Empty;
    assert_eq!(<GenericChoice<i32> as InspectField>::KIND, FieldKind::Enum);
    generic
        .set_field(
            "",
            FieldValue::Enum {
                variant: "Wrapped",
                fields: BTreeMap::from([("0".to_string(), FieldValue::I32(99))]),
            },
        )
        .expect("generic enum switch should succeed");
    assert_eq!(generic, GenericChoice::Wrapped(99));

    let mut hygiene = no_prelude_enum_hygiene::HygieneEnum::Alpha;
    assert_eq!(hygiene.active_variant(), Some("Alpha"));
    hygiene
        .set_field(
            "",
            FieldValue::Enum {
                variant: "Gamma",
                fields: BTreeMap::from([("enabled".to_string(), FieldValue::Bool(true))]),
            },
        )
        .expect("no-prelude enum switch should succeed");
    assert_eq!(hygiene.active_variant(), Some("Gamma"));
    assert_eq!(hygiene.get_field("enabled"), Ok(FieldValue::Bool(true)));
}

#[test]
fn generic_enum_with_lifetimes_const_and_skipped_phantom_and_raw_enum_work_cleanly() {
    #[derive(Debug, PartialEq)]
    struct OpaqueMarker;

    let mut state: GenericLifecycle<'_, i32, OpaqueMarker, 4> = GenericLifecycle::Dormant;
    assert_eq!(
        GenericLifecycle::<'_, i32, OpaqueMarker, 4>::type_name(),
        "GenericLifecycle"
    );
    assert_eq!(state.active_variant(), Some("Dormant"));

    state
        .set_field(
            "",
            FieldValue::Enum {
                variant: "Active",
                fields: BTreeMap::from([
                    ("0".to_string(), FieldValue::F32(4.5)),
                    ("1".to_string(), FieldValue::I32(12)),
                ]),
            },
        )
        .expect("switch Dormant -> Active should succeed");
    assert_eq!(state, GenericLifecycle::Active(4.5, 12, PhantomData));
    assert_eq!(state.field_metas().len(), 2);
    assert!(matches!(
        state.set_field("0", FieldValue::F32(11.0)),
        Err(InspectError::OutOfRange { .. })
    ));

    state
        .set_field(
            "",
            FieldValue::Enum {
                variant: "Locked",
                fields: BTreeMap::from([("payload".to_string(), FieldValue::I32(77))]),
            },
        )
        .expect("switch Active -> Locked should succeed");
    assert_eq!(
        state,
        GenericLifecycle::Locked {
            tag: 0,
            payload: 77
        }
    );
    assert_eq!(
        state.set_field("tag", FieldValue::U64(9)),
        Err(InspectError::ReadOnly("tag".to_string()))
    );

    assert_eq!(r#match::type_name(), "match");
    let raw_variants: Vec<&str> = r#match::enum_variants().iter().map(|v| v.name).collect();
    assert_eq!(raw_variants, ["type", "loop", "fn"]);

    let mut raw_enum = r#match::r#type;
    assert_eq!(raw_enum.active_variant(), Some("type"));
    raw_enum
        .set_field(
            "",
            FieldValue::Enum {
                variant: "fn",
                fields: BTreeMap::from([("ref".to_string(), FieldValue::I32(6))]),
            },
        )
        .expect("raw identifier enum switch should succeed");
    assert_eq!(raw_enum, r#match::r#fn { r#ref: 6 });
    assert_eq!(raw_enum.get_field("ref"), Ok(FieldValue::I32(6)));
}

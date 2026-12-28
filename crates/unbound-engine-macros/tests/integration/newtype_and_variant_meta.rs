use std::collections::BTreeMap;
use std::marker::PhantomData;

use unbound_engine_macros::Inspectable;

use crate::enum_and_ui_meta::full_mock_core::inspect::{
    FieldKind, FieldUiMeta, FieldValue, InspectError, Inspectable, NumericRange,
};

#[derive(Debug, PartialEq, Inspectable)]
#[inspect(crate = "crate::enum_and_ui_meta::full_mock_core")]
struct Speed(
    #[inspect(
        min = 0.0,
        max = 100.0,
        step = 0.5,
        label = "Linear Speed",
        group = "Motion",
        tooltip = "Forward velocity in m/s"
    )]
    f32,
);

#[derive(Debug, PartialEq, Inspectable)]
#[inspect(crate = "crate::enum_and_ui_meta::full_mock_core")]
struct TupleSpec(
    #[inspect(min = -10.0, max = 10.0, label = "X")] f32,
    #[inspect(read_only)] u64,
    #[inspect(skip)] i32,
    #[inspect(tooltip = "Tag")] String,
    bool,
);

#[derive(Debug, PartialEq, Inspectable)]
#[inspect(crate = "crate::enum_and_ui_meta::full_mock_core")]
struct EmptyTuple();

#[derive(Debug, PartialEq, Inspectable)]
#[inspect(crate = "crate::enum_and_ui_meta::full_mock_core")]
struct AllSkippedTuple(#[inspect(skip)] i32, #[inspect(skip)] String);

#[derive(Debug, PartialEq, Inspectable)]
#[inspect(crate = "crate::enum_and_ui_meta::full_mock_core")]
struct GenericNewtype<T, U>(T, #[inspect(skip)] PhantomData<U>);

#[derive(Debug, PartialEq)]
struct OpaquePayload(u128);

#[derive(Debug, PartialEq, Inspectable)]
#[inspect(crate = "crate::enum_and_ui_meta::full_mock_core")]
enum ToolMode {
    #[inspect(label = "Select Tool", tooltip = "Select and move entities")]
    Select,
    #[inspect(label = "Brush")]
    Brush(#[inspect(min = 1.0, max = 64.0, step = 1.0, label = "Radius")] f32),
    #[inspect(tooltip = "Internal debug mode")]
    Erase {
        #[inspect(label = "Strength", min = 0.0, max = 1.0)]
        strength: f32,
    },
    #[inspect(skip)]
    Internal(OpaquePayload),
    Plain,
}

#[test]
fn newtype_struct_supports_numeric_bounds_ui_meta_and_accessors() {
    assert_eq!(Speed::type_name(), "Speed");
    let fields = Speed::fields();
    assert_eq!(fields.len(), 1);
    assert_eq!(fields[0].name, "0");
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

    assert_eq!(
        Speed::field_ui_metas(),
        &[FieldUiMeta {
            field_name: "0",
            label: Some("Linear Speed"),
            group: Some("Motion"),
            tooltip: Some("Forward velocity in m/s"),
        }]
    );

    let mut speed = Speed(12.5);
    assert_eq!(speed.field_metas(), fields);
    assert_eq!(speed.get_field("0"), Ok(FieldValue::F32(12.5)));
    assert_eq!(
        speed.get_field("1"),
        Err(InspectError::UnknownField("1".to_string()))
    );

    speed
        .set_field("0", FieldValue::F32(42.0))
        .expect("in-range newtype update should succeed");
    assert_eq!(speed, Speed(42.0));

    assert!(matches!(
        speed.set_field("0", FieldValue::F32(101.0)),
        Err(InspectError::OutOfRange { .. })
    ));
    assert!(matches!(
        speed.set_field("0", FieldValue::Bool(true)),
        Err(InspectError::TypeMismatch { .. })
    ));
}

#[test]
fn multi_field_empty_all_skipped_and_generic_tuple_structs_work_cleanly() {
    let fields = TupleSpec::fields();
    let names: Vec<&str> = fields.iter().map(|f| f.name).collect();
    assert_eq!(names, ["0", "1", "3", "4"]);
    assert!(fields[1].read_only);

    let mut spec = TupleSpec(1.5, 77, 999, "hero".to_string(), true);
    assert_eq!(spec.get_field("0"), Ok(FieldValue::F32(1.5)));
    assert_eq!(spec.get_field("1"), Ok(FieldValue::U64(77)));
    assert_eq!(
        spec.get_field("2"),
        Err(InspectError::UnknownField("2".to_string()))
    );
    assert_eq!(
        spec.get_field("3"),
        Ok(FieldValue::String("hero".to_string()))
    );
    assert_eq!(spec.get_field("4"), Ok(FieldValue::Bool(true)));

    spec.set_field("0", FieldValue::F32(-5.0))
        .expect("tuple index 0 update should succeed");
    spec.set_field("3", FieldValue::String("boss".to_string()))
        .expect("tuple index 3 update should succeed");
    spec.set_field("4", FieldValue::Bool(false))
        .expect("tuple index 4 update should succeed");
    assert_eq!(
        spec.set_field("1", FieldValue::U64(88)),
        Err(InspectError::ReadOnly("1".to_string()))
    );
    assert_eq!(spec, TupleSpec(-5.0, 77, 999, "boss".to_string(), false));

    assert_eq!(EmptyTuple::type_name(), "EmptyTuple");
    assert!(EmptyTuple::fields().is_empty());
    let mut empty = EmptyTuple();
    assert_eq!(
        empty.get_field("0"),
        Err(InspectError::UnknownField("0".to_string()))
    );
    assert_eq!(
        empty.set_field("0", FieldValue::Bool(false)),
        Err(InspectError::UnknownField("0".to_string()))
    );

    assert_eq!(AllSkippedTuple::type_name(), "AllSkippedTuple");
    assert!(AllSkippedTuple::fields().is_empty());
    let mut skipped = AllSkippedTuple(1, "secret".to_string());
    assert_eq!(
        skipped.get_field("0"),
        Err(InspectError::UnknownField("0".to_string()))
    );
    assert_eq!(
        skipped.set_field("0", FieldValue::I32(2)),
        Err(InspectError::UnknownField("0".to_string()))
    );

    let mut generic = GenericNewtype::<i32, OpaquePayload>(10, PhantomData);
    assert_eq!(generic.get_field("0"), Ok(FieldValue::I32(10)));
    generic
        .set_field("0", FieldValue::I32(25))
        .expect("generic newtype update should succeed");
    assert_eq!(generic.0, 25);
}

#[test]
fn enum_variant_metadata_and_skip_behave_deterministically() {
    let variants = ToolMode::enum_variants();
    let names: Vec<&str> = variants.iter().map(|v| v.name).collect();
    assert_eq!(names, ["Select", "Brush", "Erase", "Plain"]);

    assert_eq!(
        variants[0].ui_metas,
        &[FieldUiMeta {
            field_name: "",
            label: Some("Select Tool"),
            group: None,
            tooltip: Some("Select and move entities"),
        }]
    );

    assert_eq!(
        variants[1].ui_metas,
        &[
            FieldUiMeta {
                field_name: "",
                label: Some("Brush"),
                group: None,
                tooltip: None,
            },
            FieldUiMeta {
                field_name: "0",
                label: Some("Radius"),
                group: None,
                tooltip: None,
            },
        ]
    );

    assert_eq!(
        variants[2].ui_metas,
        &[
            FieldUiMeta {
                field_name: "",
                label: None,
                group: None,
                tooltip: Some("Internal debug mode"),
            },
            FieldUiMeta {
                field_name: "strength",
                label: Some("Strength"),
                group: None,
                tooltip: None,
            },
        ]
    );

    assert!(variants[3].ui_metas.is_empty());

    let mut mode = ToolMode::Internal(OpaquePayload(12345));
    assert_eq!(mode.active_variant(), None);
    assert!(mode.field_metas().is_empty());
    assert_eq!(
        mode.get_field(""),
        Err(InspectError::UnknownField(String::new()))
    );
    assert_eq!(
        mode.get_field("self"),
        Err(InspectError::UnknownField("self".to_string()))
    );
    assert_eq!(
        mode.get_field("0"),
        Err(InspectError::UnknownField("0".to_string()))
    );
    assert_eq!(
        mode.set_field(
            "",
            FieldValue::Enum {
                variant: "Internal",
                fields: BTreeMap::new(),
            }
        ),
        Err(InspectError::UnknownField(String::new()))
    );

    let mut active = ToolMode::Select;
    assert_eq!(active.active_variant(), Some("Select"));
    assert_eq!(
        active.set_field(
            "",
            FieldValue::Enum {
                variant: "Internal",
                fields: BTreeMap::new(),
            },
        ),
        Err(InspectError::UnknownField("Internal".to_string()))
    );
    assert_eq!(active.active_variant(), Some("Select"));

    active
        .set_field(
            "",
            FieldValue::Enum {
                variant: "Brush",
                fields: BTreeMap::from([("0".to_string(), FieldValue::F32(16.0))]),
            },
        )
        .expect("switching to visible variant should succeed");
    assert_eq!(active, ToolMode::Brush(16.0));
}

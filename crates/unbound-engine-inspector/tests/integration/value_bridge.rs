use std::collections::BTreeMap;

use unbound_engine_assets::SerializedFieldValue;
use unbound_engine_core::inspect::{FieldKind, FieldMeta, FieldValue, VariantMeta};
use unbound_engine_core::{Quat, Vec2, Vec3};
use unbound_engine_inspector::{
    ValueConversionError, field_value_to_serialized, serialized_to_field_value,
};

const PATROL_FIELDS: &[FieldMeta] = &[FieldMeta {
    name: "speed",
    type_name: "f32",
    kind: FieldKind::F32,
    range: None,
    read_only: false,
}];

const STATE_VARIANTS: &[VariantMeta] = &[
    VariantMeta {
        name: "Idle",
        fields: &[],
        ui_metas: &[],
    },
    VariantMeta {
        name: "Patrol",
        fields: PATROL_FIELDS,
        ui_metas: &[],
    },
];

#[test]
fn inspector_serialized_bridge_validates_finite_quat_and_enum() {
    let valid_enum = FieldValue::Enum {
        variant: "Patrol",
        fields: BTreeMap::from([(String::from("speed"), FieldValue::F32(12.5))]),
    };
    let ser = field_value_to_serialized(&valid_enum).expect("serialize enum");
    let back = serialized_to_field_value(&ser, STATE_VARIANTS).expect("restore enum");
    assert_eq!(back, valid_enum);

    assert_eq!(
        field_value_to_serialized(&FieldValue::F32(f32::NAN)),
        Err(ValueConversionError::NonFiniteFloat)
    );
    assert_eq!(
        field_value_to_serialized(&FieldValue::Quat(Quat::from_xyzw(0.0, 0.0, 0.0, 0.0))),
        Err(ValueConversionError::InvalidQuaternion)
    );
    assert_eq!(
        serialized_to_field_value(
            &SerializedFieldValue::Enum {
                variant: String::from("Rogue"),
                fields: BTreeMap::new(),
            },
            STATE_VARIANTS,
        ),
        Err(ValueConversionError::UnknownEnumVariant(String::from(
            "Rogue"
        )))
    );

    let vec_ser =
        field_value_to_serialized(&FieldValue::Vec2(Vec2::new(1.0, 2.0))).expect("serialize vec2");
    assert_eq!(
        serialized_to_field_value(&vec_ser, &[]),
        Ok(FieldValue::Vec2(Vec2::new(1.0, 2.0)))
    );
    let vec3_ser = field_value_to_serialized(&FieldValue::Vec3(Vec3::new(3.0, 4.0, 5.0)))
        .expect("serialize vec3");
    assert_eq!(
        serialized_to_field_value(&vec3_ser, &[]),
        Ok(FieldValue::Vec3(Vec3::new(3.0, 4.0, 5.0)))
    );
}

#[cfg(feature = "editor")]
#[test]
fn editor_ui_and_persist_bridges_enforce_fail_fast_contract() {
    use unbound_engine_inspector::{
        MAX_EXACT_F64_INT, MAX_EXACT_F64_UINT, field_value_to_persist, field_value_to_ui,
        persist_to_field_value, ui_to_field_value,
    };
    use unbound_ui::widgets::PropertyValue as UiPropertyValue;

    for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, 1e300_f64] {
        assert_eq!(
            ui_to_field_value(&UiPropertyValue::Number(bad), &FieldKind::F32, &[]),
            Err(ValueConversionError::NonFiniteFloat)
        );
    }

    assert_eq!(
        field_value_to_ui(&FieldValue::I64(MAX_EXACT_F64_INT + 1)),
        Err(ValueConversionError::IntegerPrecisionLoss)
    );
    assert_eq!(
        field_value_to_ui(&FieldValue::U64(MAX_EXACT_F64_UINT + 1)),
        Err(ValueConversionError::IntegerPrecisionLoss)
    );
    assert_eq!(
        ui_to_field_value(
            &UiPropertyValue::Number(((1_i64 << 53) + 1) as f64),
            &FieldKind::I64,
            &[],
        ),
        Err(ValueConversionError::IntegerPrecisionLoss)
    );
    assert_eq!(
        ui_to_field_value(&UiPropertyValue::Number(1.5), &FieldKind::I32, &[]),
        Err(ValueConversionError::FractionNotAllowed)
    );
    assert_eq!(
        ui_to_field_value(&UiPropertyValue::Number(-1.0), &FieldKind::U32, &[]),
        Err(ValueConversionError::IntegerOverflow)
    );
    assert_eq!(
        ui_to_field_value(
            &UiPropertyValue::Quat([0.0, 0.0, 0.0, 0.0]),
            &FieldKind::Quat,
            &[],
        ),
        Err(ValueConversionError::InvalidQuaternion)
    );
    assert!(matches!(
        ui_to_field_value(
            &UiPropertyValue::Color(String::from("#ff00ff")),
            &FieldKind::String,
            &[],
        ),
        Err(ValueConversionError::UnsupportedVariant(_))
    ));
    assert_eq!(
        ui_to_field_value(
            &UiPropertyValue::Text(String::from("Unknown")),
            &FieldKind::Enum,
            STATE_VARIANTS,
        ),
        Err(ValueConversionError::UnknownEnumVariant(String::from(
            "Unknown"
        )))
    );
    assert_eq!(
        ui_to_field_value(
            &UiPropertyValue::Text(String::from("Idle")),
            &FieldKind::Enum,
            STATE_VARIANTS,
        ),
        Ok(FieldValue::Enum {
            variant: "Idle",
            fields: BTreeMap::new(),
        })
    );

    let patrol = FieldValue::Enum {
        variant: "Patrol",
        fields: BTreeMap::from([(String::from("speed"), FieldValue::F32(7.5))]),
    };
    let persist = field_value_to_persist(&patrol).expect("field to persist");
    let restored =
        persist_to_field_value(&persist, &FieldKind::Enum, STATE_VARIANTS).expect("persist back");
    assert_eq!(restored, patrol);
}

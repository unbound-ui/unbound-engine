use std::collections::BTreeMap;

use ron::ser::PrettyConfig;
use unbound_engine_core::inspect::{FieldKind, FieldMeta, FieldValue, VariantMeta};
use unbound_engine_core::{Quat, Vec2, Vec3};
use unbound_engine_persist::{
    ENUM_VARIANT_KEY, MAX_EXACT_F64_INT, MAX_EXACT_F64_UINT, PropertyValue, ValueConversionError,
    f64_to_f32_finite, f64_to_i32_exact, f64_to_i64_exact, f64_to_u32_exact, f64_to_u64_exact,
    f64_to_usize_exact, validate_quat_components,
};

const ATTACK_FIELDS: &[FieldMeta] = &[
    FieldMeta {
        name: "damage",
        type_name: "f32",
        kind: FieldKind::F32,
        range: None,
        read_only: false,
    },
    FieldMeta {
        name: "tag",
        type_name: "String",
        kind: FieldKind::String,
        range: None,
        read_only: false,
    },
];

const TEST_VARIANTS: &[VariantMeta] = &[
    VariantMeta {
        name: "Idle",
        fields: &[],
        ui_metas: &[],
    },
    VariantMeta {
        name: "Attack",
        fields: ATTACK_FIELDS,
        ui_metas: &[],
    },
];

#[test]
fn non_finite_and_f32_overflow_fail_fast_across_all_paths() {
    for bad in [
        f64::NAN,
        f64::INFINITY,
        f64::NEG_INFINITY,
        1e300_f64,
        -1e300_f64,
    ] {
        assert_eq!(
            f64_to_f32_finite(bad),
            Err(ValueConversionError::NonFiniteFloat)
        );
        assert_eq!(
            PropertyValue::Float(bad).to_field_value(&FieldKind::F32, &[]),
            Err(ValueConversionError::NonFiniteFloat)
        );
    }

    for bad_f32 in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
        assert_eq!(
            PropertyValue::try_from(&FieldValue::F32(bad_f32)),
            Err(ValueConversionError::NonFiniteFloat)
        );
        assert_eq!(
            PropertyValue::try_from(&FieldValue::Vec2(Vec2::new(bad_f32, 0.0))),
            Err(ValueConversionError::NonFiniteFloat)
        );
        assert_eq!(
            PropertyValue::try_from(&FieldValue::Vec3(Vec3::new(0.0, bad_f32, 0.0))),
            Err(ValueConversionError::NonFiniteFloat)
        );
        assert_eq!(
            PropertyValue::try_from(&FieldValue::Quat(Quat::from_xyzw(bad_f32, 0.0, 0.0, 1.0))),
            Err(ValueConversionError::NonFiniteFloat)
        );
    }

    for bad_f64 in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        assert_eq!(
            PropertyValue::try_from(&FieldValue::F64(bad_f64)),
            Err(ValueConversionError::NonFiniteFloat)
        );
        assert_eq!(
            PropertyValue::Float(bad_f64).to_field_value(&FieldKind::F64, &[]),
            Err(ValueConversionError::NonFiniteFloat)
        );
    }
}

#[test]
fn integer_precision_fraction_and_overflow_checks_fail_fast() {
    let precision_loss_f64 = ((1_i64 << 53) + 1) as f64;
    assert_eq!(
        f64_to_i64_exact(precision_loss_f64),
        Err(ValueConversionError::IntegerPrecisionLoss)
    );
    assert_eq!(
        f64_to_i64_exact(-(MAX_EXACT_F64_INT as f64)),
        Err(ValueConversionError::IntegerPrecisionLoss)
    );
    assert_eq!(
        f64_to_u64_exact(MAX_EXACT_F64_UINT as f64),
        Err(ValueConversionError::IntegerPrecisionLoss)
    );
    assert_eq!(
        f64_to_usize_exact(MAX_EXACT_F64_UINT as f64),
        Err(ValueConversionError::IntegerPrecisionLoss)
    );
    assert_eq!(
        f64_to_i64_exact((MAX_EXACT_F64_INT - 1) as f64),
        Ok(MAX_EXACT_F64_INT - 1)
    );
    assert_eq!(
        f64_to_u64_exact((MAX_EXACT_F64_UINT - 1) as f64),
        Ok(MAX_EXACT_F64_UINT - 1)
    );

    assert_eq!(
        f64_to_i32_exact(1.5),
        Err(ValueConversionError::FractionNotAllowed)
    );
    assert_eq!(
        f64_to_i64_exact(-2.25),
        Err(ValueConversionError::FractionNotAllowed)
    );
    assert_eq!(
        f64_to_u32_exact(0.5),
        Err(ValueConversionError::FractionNotAllowed)
    );
    assert_eq!(
        f64_to_u64_exact(3.25),
        Err(ValueConversionError::FractionNotAllowed)
    );
    assert_eq!(
        f64_to_usize_exact(4.75),
        Err(ValueConversionError::FractionNotAllowed)
    );

    assert_eq!(
        f64_to_u32_exact(-1.0),
        Err(ValueConversionError::IntegerOverflow)
    );
    assert_eq!(
        f64_to_u64_exact(-1.0),
        Err(ValueConversionError::IntegerOverflow)
    );
    assert_eq!(
        f64_to_usize_exact(-1.0),
        Err(ValueConversionError::IntegerOverflow)
    );
    assert_eq!(
        f64_to_i32_exact(f64::from(i32::MAX) + 1.0),
        Err(ValueConversionError::IntegerOverflow)
    );
    assert_eq!(
        PropertyValue::Int(-1).to_field_value(&FieldKind::U32, &[]),
        Err(ValueConversionError::IntegerOverflow)
    );
    assert_eq!(
        PropertyValue::Uint(u64::MAX).to_field_value(&FieldKind::I64, &[]),
        Err(ValueConversionError::IntegerOverflow)
    );
}

#[test]
fn quaternion_and_enum_validation_roundtrip_without_leak() {
    assert_eq!(
        validate_quat_components([0.0, 0.0, 0.0, 0.0]),
        Err(ValueConversionError::InvalidQuaternion)
    );
    assert_eq!(
        PropertyValue::try_from(&FieldValue::Quat(Quat::from_xyzw(0.0, 0.0, 0.0, 0.0))),
        Err(ValueConversionError::InvalidQuaternion)
    );
    assert_eq!(
        PropertyValue::Vec4([0.0, 0.0, 0.0, 0.0]).to_field_value(&FieldKind::Quat, &[]),
        Err(ValueConversionError::InvalidQuaternion)
    );

    let attack = FieldValue::Enum {
        variant: "Attack",
        fields: BTreeMap::from([
            (String::from("damage"), FieldValue::F32(25.5)),
            (
                String::from("tag"),
                FieldValue::String(String::from("crit")),
            ),
        ]),
    };
    let prop = PropertyValue::try_from(&attack).expect("enum to PropertyValue");
    let restored = prop
        .to_field_value(&FieldKind::Enum, TEST_VARIANTS)
        .expect("PropertyValue to enum");
    assert_eq!(restored, attack);

    let mut unknown_map = BTreeMap::new();
    unknown_map.insert(
        ENUM_VARIANT_KEY.to_owned(),
        PropertyValue::String(String::from("UnknownState")),
    );
    assert_eq!(
        PropertyValue::Map(unknown_map).to_field_value(&FieldKind::Enum, TEST_VARIANTS),
        Err(ValueConversionError::UnknownEnumVariant(String::from(
            "UnknownState"
        )))
    );

    let colliding = FieldValue::Enum {
        variant: "Attack",
        fields: BTreeMap::from([(ENUM_VARIANT_KEY.to_owned(), FieldValue::I32(1))]),
    };
    assert!(matches!(
        PropertyValue::try_from(&colliding),
        Err(ValueConversionError::UnsupportedVariant(_))
    ));
}

#[test]
fn field_value_to_persist_canonical_ron_dual_run_is_byte_identical() {
    let samples = vec![
        (FieldKind::Bool, FieldValue::Bool(true)),
        (FieldKind::I32, FieldValue::I32(-42)),
        (FieldKind::I64, FieldValue::I64(123_456_789_012)),
        (FieldKind::U32, FieldValue::U32(99)),
        (FieldKind::U64, FieldValue::U64(987_654_321_098)),
        (FieldKind::Usize, FieldValue::Usize(512)),
        (FieldKind::F32, FieldValue::F32(3.5)),
        (FieldKind::F64, FieldValue::F64(6.25)),
        (FieldKind::String, FieldValue::String(String::from("hero"))),
        (FieldKind::Vec2, FieldValue::Vec2(Vec2::new(1.0, -2.5))),
        (FieldKind::Vec3, FieldValue::Vec3(Vec3::new(1.0, 2.0, 3.0))),
        (
            FieldKind::Quat,
            FieldValue::Quat(Quat::from_xyzw(0.0, 0.0, 0.0, 1.0)),
        ),
        (
            FieldKind::Enum,
            FieldValue::Enum {
                variant: "Attack",
                fields: BTreeMap::from([
                    (String::from("damage"), FieldValue::F32(18.0)),
                    (
                        String::from("tag"),
                        FieldValue::String(String::from("slash")),
                    ),
                ]),
            },
        ),
    ];

    let config = PrettyConfig::new()
        .struct_names(true)
        .separate_tuple_members(true)
        .enumerate_arrays(false);

    for (kind, original) in samples {
        let prop_a = PropertyValue::try_from(&original).expect("encode run A");
        let prop_b = PropertyValue::try_from(&original).expect("encode run B");
        let ron_a = ron::ser::to_string_pretty(&prop_a, config.clone()).expect("ron A");
        let ron_b = ron::ser::to_string_pretty(&prop_b, config.clone()).expect("ron B");
        assert_eq!(ron_a, ron_b);

        let decoded: PropertyValue = ron::from_str(&ron_a).expect("parse ron");
        let restored = decoded
            .to_field_value(&kind, TEST_VARIANTS)
            .expect("restore FieldValue");
        assert_eq!(restored, original);
    }
}

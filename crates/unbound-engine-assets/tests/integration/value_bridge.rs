use std::collections::BTreeMap;

use unbound_engine_assets::{AssetError, ComponentData, SceneAsset, SerializedFieldValue};
use unbound_engine_core::inspect::FieldValue;
use unbound_engine_core::{Inspectable, Quat};

#[derive(Debug, Default, Clone, PartialEq, Inspectable)]
enum CombatPose {
    #[default]
    Idle,
    Strike {
        power: f32,
        label: String,
    },
}

#[test]
fn serialized_field_value_enum_roundtrip_and_strict_validation() {
    let strike_val = FieldValue::Enum {
        variant: "Strike",
        fields: BTreeMap::from([
            (String::from("power"), FieldValue::F32(42.0)),
            (
                String::from("label"),
                FieldValue::String(String::from("heavy")),
            ),
        ]),
    };

    let serialized = SerializedFieldValue::try_from_field_value(&strike_val)
        .expect("finite enum should serialize");
    let restored = serialized
        .try_to_field_value(CombatPose::enum_variants())
        .expect("known variant should restore without leak");
    assert_eq!(restored, strike_val);

    let unknown = SerializedFieldValue::Enum {
        variant: String::from("NonExistent"),
        fields: BTreeMap::new(),
    };
    assert!(matches!(
        unknown.try_to_field_value(CombatPose::enum_variants()),
        Err(AssetError::Inspect { .. })
    ));

    let bad_nan = FieldValue::F32(f32::NAN);
    assert!(matches!(
        SerializedFieldValue::try_from_field_value(&bad_nan),
        Err(AssetError::Serialize { .. })
    ));
    let bad_quat = FieldValue::Quat(Quat::from_xyzw(0.0, 0.0, 0.0, 0.0));
    assert!(matches!(
        SerializedFieldValue::try_from_field_value(&bad_quat),
        Err(AssetError::Serialize { .. })
    ));

    let mut comp = ComponentData::new();
    comp.fields.insert(String::from(""), serialized);
    let mut pose = CombatPose::Idle;
    comp.apply_to_inspectable(&mut pose)
        .expect("apply enum to inspectable");
    assert_eq!(
        pose,
        CombatPose::Strike {
            power: 42.0,
            label: String::from("heavy"),
        }
    );

    let mut scene = SceneAsset::new("enum_scene");
    scene.entities.push(unbound_engine_assets::EntityBlueprint {
        local_id: unbound_engine_assets::LocalId(1),
        name: String::from("fighter"),
        parent: None,
        components: BTreeMap::from([(String::from("CombatPose"), comp)]),
    });
    let ron_a = scene.to_ron_pretty().expect("ron A");
    let ron_b = scene.to_ron_pretty().expect("ron B");
    assert_eq!(ron_a, ron_b);
    let parsed = SceneAsset::from_ron_str("enum.scene.ron", &ron_a).expect("parse ron");
    assert_eq!(parsed, scene);
}

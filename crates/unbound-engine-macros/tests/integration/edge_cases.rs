//! Edge-case integration tests for `#[derive(Inspectable)]`:
//! hygiene under shadowed prelude items, visibility modifiers, complex generics/lifetimes/where
//! clauses, `#[cfg]` / `#[cfg_attr]`, numeric edge cases, parameter name collisions, deprecated
//! items, and deterministic trait-object dispatch.

use std::marker::PhantomData;

use unbound_engine_macros::Inspectable;

use crate::mock_core::inspect::{
    FieldKind, FieldValue, InspectError, InspectField, Inspectable, NumericRange,
};

mod shadowed_prelude {
    #![allow(dead_code, non_camel_case_types)]

    // Shadow common prelude types, variants, and trait names to verify macro hygiene.
    pub struct Option;
    pub struct Result;
    pub struct Some;
    pub struct None;
    pub struct Ok;
    pub struct Err;
    pub struct String;
    pub trait ToString {}
    pub trait Inspectable {}
    pub trait InspectField {}

    #[derive(::unbound_engine_macros::Inspectable)]
    #[inspect(crate = "crate::mock_core")]
    pub struct HygieneTarget {
        #[inspect(min = 0.0, max = 10.0, step = 0.5)]
        pub value: f32,
        #[inspect(read_only)]
        pub id: u64,
        pub r#type: ::std::string::String,
        #[inspect(skip)]
        pub ignored: i32,
    }

    #[derive(::unbound_engine_macros::Inspectable)]
    #[inspect(crate = "crate::mock_core")]
    pub struct HygieneUnit;
}

mod vis_scope {
    use unbound_engine_macros::Inspectable;

    #[derive(Debug, Inspectable)]
    #[inspect(crate = "crate::mock_core")]
    pub struct PublicStruct {
        private_val: i32,
        pub(crate) crate_val: f32,
        pub(super) super_val: bool,
        pub public_val: String,
    }

    #[derive(Debug, Inspectable)]
    #[inspect(crate = "crate::mock_core")]
    pub(crate) struct CrateVisibleStruct {
        pub(in crate::edge_cases::vis_scope) scoped_val: i32,
    }

    #[derive(Debug, Inspectable)]
    #[inspect(crate = "crate::mock_core")]
    pub(super) struct SuperVisibleStruct {
        val: u64,
    }

    #[derive(Debug, Inspectable)]
    #[inspect(crate = "crate::mock_core")]
    pub(in crate::edge_cases) struct PathVisibleStruct {
        flag: bool,
    }

    pub fn make_samples() -> (
        PublicStruct,
        CrateVisibleStruct,
        SuperVisibleStruct,
        PathVisibleStruct,
    ) {
        (
            PublicStruct {
                private_val: 1,
                crate_val: 2.5,
                super_val: true,
                public_val: "ok".to_string(),
            },
            CrateVisibleStruct { scoped_val: 7 },
            SuperVisibleStruct { val: 99 },
            PathVisibleStruct { flag: false },
        )
    }
}

trait ValueProvider {
    type Output;
}

struct I32Provider;

impl ValueProvider for I32Provider {
    type Output = i32;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ConstSlot<const N: usize>(i32);

impl InspectField for ConstSlot<4> {
    const KIND: FieldKind = FieldKind::I32;

    fn to_field_value(&self) -> FieldValue {
        FieldValue::I32(self.0)
    }

    fn set_from_field_value(
        &mut self,
        field: &str,
        value: FieldValue,
    ) -> Result<(), InspectError> {
        match value {
            FieldValue::I32(v) => {
                self.0 = v;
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

#[derive(Debug, Inspectable)]
#[inspect(crate = "crate::mock_core")]
struct ComplexGeneric<'a, 'b: 'a, P: ValueProvider, T = f32, U = (), const N: usize = 4>
where
    T: Clone,
    U: Default,
{
    first: T,
    second: T,
    concrete: i32,
    slot: ConstSlot<N>,
    assoc: <P as ValueProvider>::Output,
    #[inspect(skip)]
    borrows: (&'a str, &'b str, PhantomData<U>),
}

#[derive(Debug, Inspectable)]
#[inspect(crate = "crate::mock_core")]
struct CfgCombination {
    #[cfg(all())]
    #[inspect(min = 0.0, max = 10.0, step = 1.0)]
    active_cfg: f32,
    #[cfg(any())]
    inactive_cfg: f32,
    #[cfg_attr(all(), inspect(read_only))]
    cfg_read_only: u64,
    #[cfg_attr(any(), inspect(skip))]
    not_skipped: bool,
    #[cfg_attr(all(), inspect(skip))]
    cfg_skipped: i32,
}

#[derive(Debug, Inspectable)]
#[inspect(crate = "crate::mock_core")]
struct AllWritableCfgDisabled {
    #[cfg(any())]
    disabled_writable: f32,
    #[inspect(read_only)]
    id: u64,
}

#[derive(Debug, Inspectable)]
#[inspect(crate = "crate::mock_core")]
struct NumericEdgeCases {
    #[inspect(min = -0.0, max = 0.0)]
    zero_only: f32,
    #[inspect(min = 5.0, max = 5.0)]
    single_point: f32,
    #[inspect(min = (-(-2.0)), max = (10.0), step = (0.5))]
    grouped_bounds: f32,
    #[inspect(min = -1_000, max = 1_000, step = 10)]
    underscored_ints: i32,
    #[inspect(min = 1.0)]
    #[inspect(max = 9.0)]
    #[inspect(step = 2.0)]
    split_attrs: f32,
}

#[derive(Debug, Inspectable)]
#[inspect(crate = "crate::mock_core")]
struct NameCollisionStruct {
    name: String,
    value: i32,
    fields: bool,
    r#struct: u64,
    r#fn: f32,
}

#[deprecated(note = "legacy test struct")]
#[derive(Debug, Inspectable)]
#[inspect(crate = "crate::mock_core")]
struct DeprecatedStruct {
    #[deprecated(note = "legacy test field")]
    legacy: i32,
}

#[test]
fn hygiene_shadowed_prelude_compiles_without_caller_imports() {
    assert_eq!(
        <shadowed_prelude::HygieneTarget as Inspectable>::type_name(),
        "HygieneTarget"
    );
    let metas = <shadowed_prelude::HygieneTarget as Inspectable>::fields();
    let names: Vec<&str> = metas.iter().map(|m| m.name).collect();
    assert_eq!(names, ["value", "id", "type"]);

    let mut target = shadowed_prelude::HygieneTarget {
        value: 2.0,
        id: 11,
        r#type: "node".to_string(),
        ignored: 99,
    };
    assert_eq!(target.get_field("value"), Ok(FieldValue::F32(2.0)));
    assert_eq!(target.get_field("id"), Ok(FieldValue::U64(11)));
    assert_eq!(
        target.get_field("type"),
        Ok(FieldValue::String("node".to_string()))
    );
    assert_eq!(
        target.get_field("ignored"),
        Err(InspectError::UnknownField("ignored".to_string()))
    );

    target
        .set_field("value", FieldValue::F32(7.5))
        .expect("hygiene writable field should accept valid value");
    assert_eq!(target.value, 7.5);
    assert_eq!(
        target.set_field("id", FieldValue::U64(12)),
        Err(InspectError::ReadOnly("id".to_string()))
    );

    assert_eq!(
        <shadowed_prelude::HygieneUnit as Inspectable>::type_name(),
        "HygieneUnit"
    );
    assert!(<shadowed_prelude::HygieneUnit as Inspectable>::fields().is_empty());
}

#[test]
fn visibility_modifiers_and_private_fields_work_across_modules() {
    let (mut pub_s, mut crate_s, mut super_s, mut path_s) = vis_scope::make_samples();

    assert_eq!(vis_scope::PublicStruct::type_name(), "PublicStruct");
    let pub_names: Vec<&str> = vis_scope::PublicStruct::fields()
        .iter()
        .map(|f| f.name)
        .collect();
    assert_eq!(
        pub_names,
        ["private_val", "crate_val", "super_val", "public_val"]
    );
    pub_s
        .set_field("private_val", FieldValue::I32(42))
        .expect("private field should be writable through Inspectable");
    assert_eq!(pub_s.get_field("private_val"), Ok(FieldValue::I32(42)));

    assert_eq!(crate_s.get_field("scoped_val"), Ok(FieldValue::I32(7)));
    crate_s
        .set_field("scoped_val", FieldValue::I32(19))
        .expect("pub(in path) field should be writable");
    assert_eq!(crate_s.get_field("scoped_val"), Ok(FieldValue::I32(19)));

    assert_eq!(super_s.get_field("val"), Ok(FieldValue::U64(99)));
    super_s
        .set_field("val", FieldValue::U64(100))
        .expect("pub(super) struct field should be writable");
    assert_eq!(super_s.get_field("val"), Ok(FieldValue::U64(100)));

    assert_eq!(path_s.get_field("flag"), Ok(FieldValue::Bool(false)));
    path_s
        .set_field("flag", FieldValue::Bool(true))
        .expect("pub(in path) struct field should be writable");
    assert_eq!(path_s.get_field("flag"), Ok(FieldValue::Bool(true)));
}

#[test]
fn complex_generics_lifetimes_defaults_where_and_const_generic_fields() {
    #[derive(Default)]
    struct NonInspectableDefault;

    type Target<'a, 'b> = ComplexGeneric<'a, 'b, I32Provider, f32, NonInspectableDefault, 4>;

    assert_eq!(Target::type_name(), "ComplexGeneric");
    let metas = Target::fields();
    let names: Vec<&str> = metas.iter().map(|m| m.name).collect();
    assert_eq!(names, ["first", "second", "concrete", "slot", "assoc"]);
    assert_eq!(metas[0].kind, FieldKind::F32);
    assert_eq!(metas[1].kind, FieldKind::F32);
    assert_eq!(metas[2].kind, FieldKind::I32);
    assert_eq!(metas[3].kind, FieldKind::I32);
    assert_eq!(metas[4].kind, FieldKind::I32);

    let mut item: Target<'_, '_> = ComplexGeneric {
        first: 1.5,
        second: 2.5,
        concrete: 3,
        slot: ConstSlot(4),
        assoc: 5,
        borrows: ("a", "b", PhantomData),
    };
    assert_eq!(item.borrows.0, "a");
    assert_eq!(item.borrows.1, "b");

    item.set_field("first", FieldValue::F32(9.0))
        .expect("generic field update should succeed");
    item.set_field("slot", FieldValue::I32(44))
        .expect("const-generic field update should succeed");
    item.set_field("assoc", FieldValue::I32(55))
        .expect("associated type field update should succeed");
    assert_eq!(item.first, 9.0);
    assert_eq!(item.slot, ConstSlot(44));
    assert_eq!(item.assoc, 55);
}

#[test]
fn cfg_and_cfg_attr_field_combinations_work_cleanly() {
    let metas = CfgCombination::fields();
    let names: Vec<&str> = metas.iter().map(|m| m.name).collect();
    assert_eq!(names, ["active_cfg", "cfg_read_only", "not_skipped"]);
    assert!(metas[1].read_only);
    assert!(!metas[2].read_only);

    let mut combo = CfgCombination {
        active_cfg: 3.0,
        cfg_read_only: 7,
        not_skipped: false,
        cfg_skipped: 123,
    };
    assert_eq!(combo.cfg_skipped, 123);
    combo
        .set_field("active_cfg", FieldValue::F32(8.0))
        .expect("active cfg field should be writable");
    assert_eq!(combo.active_cfg, 8.0);
    assert_eq!(
        combo.set_field("cfg_read_only", FieldValue::U64(9)),
        Err(InspectError::ReadOnly("cfg_read_only".to_string()))
    );
    assert_eq!(
        combo.get_field("inactive_cfg"),
        Err(InspectError::UnknownField("inactive_cfg".to_string()))
    );
    assert_eq!(
        combo.get_field("cfg_skipped"),
        Err(InspectError::UnknownField("cfg_skipped".to_string()))
    );

    let mut disabled = AllWritableCfgDisabled { id: 5 };
    assert_eq!(AllWritableCfgDisabled::fields().len(), 1);
    assert_eq!(disabled.get_field("id"), Ok(FieldValue::U64(5)));
    assert_eq!(
        disabled.set_field("id", FieldValue::U64(6)),
        Err(InspectError::ReadOnly("id".to_string()))
    );
}

#[test]
fn numeric_edge_cases_and_split_inspect_attributes() {
    let metas = NumericEdgeCases::fields();
    assert_eq!(metas.len(), 5);

    let zero_range = metas[0].range.expect("zero_only range should exist");
    assert_eq!(zero_range.min, Some(0.0));
    assert_eq!(zero_range.max, Some(0.0));
    assert!(zero_range.min.expect("min").is_sign_positive());
    assert!(zero_range.max.expect("max").is_sign_positive());

    assert_eq!(
        metas[2].range,
        Some(NumericRange {
            min: Some(2.0),
            max: Some(10.0),
            step: Some(0.5),
        })
    );
    assert_eq!(
        metas[3].range,
        Some(NumericRange {
            min: Some(-1000.0),
            max: Some(1000.0),
            step: Some(10.0),
        })
    );
    assert_eq!(
        metas[4].range,
        Some(NumericRange {
            min: Some(1.0),
            max: Some(9.0),
            step: Some(2.0),
        })
    );

    let mut item = NumericEdgeCases {
        zero_only: 0.0,
        single_point: 5.0,
        grouped_bounds: 4.0,
        underscored_ints: 0,
        split_attrs: 3.0,
    };
    item.set_field("single_point", FieldValue::F32(5.0))
        .expect("single-point exact value should be accepted");
    assert!(matches!(
        item.set_field("single_point", FieldValue::F32(5.1)),
        Err(InspectError::OutOfRange { .. })
    ));
    assert!(matches!(
        item.set_field("grouped_bounds", FieldValue::F32(1.5)),
        Err(InspectError::OutOfRange { .. })
    ));
    item.set_field("split_attrs", FieldValue::F32(9.0))
        .expect("split attr upper bound should be accepted");
    assert!(matches!(
        item.set_field("split_attrs", FieldValue::F32(9.5)),
        Err(InspectError::OutOfRange { .. })
    ));
}

#[test]
fn parameter_name_collision_and_raw_identifiers() {
    let mut item = NameCollisionStruct {
        name: "alpha".to_string(),
        value: 1,
        fields: false,
        r#struct: 2,
        r#fn: 3.5,
    };
    let names: Vec<&str> = NameCollisionStruct::fields()
        .iter()
        .map(|f| f.name)
        .collect();
    assert_eq!(names, ["name", "value", "fields", "struct", "fn"]);

    item.set_field("name", FieldValue::String("beta".to_string()))
        .expect("field named `name` should be writable");
    item.set_field("value", FieldValue::I32(10))
        .expect("field named `value` should be writable");
    item.set_field("fields", FieldValue::Bool(true))
        .expect("field named `fields` should be writable");
    item.set_field("struct", FieldValue::U64(20))
        .expect("raw `struct` field should be writable");
    item.set_field("fn", FieldValue::F32(4.5))
        .expect("raw `fn` field should be writable");

    assert_eq!(item.name, "beta");
    assert_eq!(item.value, 10);
    assert!(item.fields);
    assert_eq!(item.r#struct, 20);
    assert_eq!(item.r#fn, 4.5);
}

#[test]
#[allow(deprecated)]
fn deprecated_struct_and_fields_compile_and_work_cleanly() {
    let mut dep = DeprecatedStruct { legacy: 7 };
    assert_eq!(DeprecatedStruct::type_name(), "DeprecatedStruct");
    assert_eq!(dep.get_field("legacy"), Ok(FieldValue::I32(7)));
    dep.set_field("legacy", FieldValue::I32(8))
        .expect("deprecated field should still be writable");
    assert_eq!(dep.legacy, 8);
}

#[test]
fn deterministic_reflection_metadata_and_trait_object_dispatch() {
    let mut item = NameCollisionStruct {
        name: "det".to_string(),
        value: 11,
        fields: true,
        r#struct: 22,
        r#fn: 33.0,
    };
    let dyn_ref: &mut dyn Inspectable = &mut item;
    let first = dyn_ref.field_metas();
    let second = dyn_ref.field_metas();
    assert_eq!(first, second);
    assert_eq!(first, NameCollisionStruct::fields());

    dyn_ref
        .set_field("value", FieldValue::I32(99))
        .expect("trait object set_field should succeed");
    assert_eq!(dyn_ref.get_field("value"), Ok(FieldValue::I32(99)));
}

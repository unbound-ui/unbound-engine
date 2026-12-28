use std::collections::BTreeMap;
use std::marker::PhantomData;

use unbound_engine_macros::Inspectable;

use crate::enum_and_ui_meta::full_mock_core::inspect::{
    FieldKind, FieldUiMeta, FieldValue, InspectError, InspectField, Inspectable, NumericRange,
};

#[derive(Debug, Default, Clone, Copy, PartialEq)]
struct BoxedLayer<T>(T);

impl<T: InspectField> InspectField for BoxedLayer<T> {
    const KIND: FieldKind = T::KIND;

    fn to_field_value(&self) -> FieldValue {
        self.0.to_field_value()
    }

    fn set_from_field_value(&mut self, field: &str, value: FieldValue) -> Result<(), InspectError> {
        self.0.set_from_field_value(field, value)
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq)]
struct GridCell<T, const ROWS: usize, const COLS: usize>(T);

impl<T: InspectField, const ROWS: usize, const COLS: usize> InspectField
    for GridCell<T, ROWS, COLS>
{
    const KIND: FieldKind = T::KIND;

    fn to_field_value(&self) -> FieldValue {
        self.0.to_field_value()
    }

    fn set_from_field_value(&mut self, field: &str, value: FieldValue) -> Result<(), InspectError> {
        self.0.set_from_field_value(field, value)
    }
}

trait MidSpec {
    type Leaf;
}

trait DeepSpec {
    type Mid: MidSpec;
}

#[derive(Debug, PartialEq)]
struct InnerSpec;

impl MidSpec for InnerSpec {
    type Leaf = i32;
}

#[derive(Debug, PartialEq)]
struct RootSpec;

impl DeepSpec for RootSpec {
    type Mid = InnerSpec;
}

trait BorrowProbe<'r> {
    fn probe(&self, input: &'r str) -> usize;
}

#[derive(Debug, PartialEq)]
struct LenProbe;

impl<'r> BorrowProbe<'r> for LenProbe {
    fn probe(&self, input: &'r str) -> usize {
        input.len()
    }
}

#[derive(Debug, PartialEq)]
struct NonInspectableA(usize);

#[derive(Debug, PartialEq)]
struct NonInspectableB(&'static str);

#[derive(Debug, PartialEq, Inspectable)]
#[inspect(crate = "crate::enum_and_ui_meta::full_mock_core")]
struct DeepNestedStruct<T, U, const R: usize, const C: usize> {
    #[inspect(
        min = -100.0,
        max = 100.0,
        step = 0.5,
        label = "Triple",
        group = "Nested"
    )]
    triple: BoxedLayer<BoxedLayer<BoxedLayer<T>>>,
    duplicate_triple: BoxedLayer<BoxedLayer<BoxedLayer<T>>>,
    grid: GridCell<BoxedLayer<T>, R, C>,
    #[inspect(skip)]
    opaque: PhantomData<U>,
}

#[derive(Debug, PartialEq, Inspectable)]
#[inspect(crate = "crate::enum_and_ui_meta::full_mock_core")]
enum DeepNestedEnum<T, U, const R: usize, const C: usize> {
    Empty,
    Layered(
        #[inspect(min = 0.0, max = 50.0, label = "Depth")] BoxedLayer<BoxedLayer<T>>,
        #[inspect(skip)] PhantomData<U>,
    ),
    Matrix {
        #[inspect(group = "Grid", tooltip = "Nested grid cell")]
        cell: GridCell<BoxedLayer<T>, R, C>,
        #[inspect(read_only)]
        tag: u64,
    },
}

#[derive(Debug, PartialEq, Inspectable)]
#[inspect(crate = "crate::enum_and_ui_meta::full_mock_core")]
struct StructHoldingNestedEnum<T, U> {
    #[inspect(label = "Nested State", group = "State")]
    state: DeepNestedEnum<T, U, 2, 3>,
}

#[derive(Debug, PartialEq, Inspectable)]
#[inspect(crate = "crate::enum_and_ui_meta::full_mock_core")]
struct DefaultParamsStruct<T = f32, W = BoxedLayer<T>, M = (), const N: usize = 4> {
    #[inspect(min = 0.0, max = 10.0, label = "Primary")]
    primary: T,
    wrapped: W,
    grid: GridCell<T, N, 2>,
    #[inspect(skip)]
    marker: PhantomData<M>,
}

#[derive(Debug, PartialEq, Inspectable)]
#[inspect(crate = "crate::enum_and_ui_meta::full_mock_core")]
enum DefaultParamsEnum<T = i32, W = BoxedLayer<T>, const N: usize = 3> {
    Idle,
    Scalar(#[inspect(min = -10, max = 10, label = "Val")] T),
    Layered {
        #[inspect(group = "Defaults")]
        inner: W,
        cell: GridCell<T, N, 1>,
    },
}

#[derive(Debug, Inspectable)]
#[inspect(crate = "crate::enum_and_ui_meta::full_mock_core")]
struct ComplexWhereStruct<'a, 'b, 'c, P, B, T = f32>
where
    'c: 'b,
    'b: 'a,
    P: DeepSpec,
    P::Mid: MidSpec<Leaf = i32>,
    <P::Mid as MidSpec>::Leaf: Copy,
    for<'r> B: BorrowProbe<'r>,
    T: 'a + Clone + PartialEq,
{
    #[inspect(min = 0.0, max = 100.0, label = "Score")]
    score: T,
    leaf: <P::Mid as MidSpec>::Leaf,
    #[inspect(skip)]
    refs: (&'a str, &'b str, &'c str, PhantomData<(P, B)>),
}

#[derive(Debug, PartialEq, Inspectable)]
#[inspect(crate = "crate::enum_and_ui_meta::full_mock_core")]
enum ComplexWhereEnum<'a, 'b, P, B, T = i32>
where
    'b: 'a,
    P: DeepSpec,
    P::Mid: MidSpec<Leaf = i32>,
    for<'r> B: BorrowProbe<'r>,
    T: 'a + Clone,
{
    Off,
    Running {
        #[inspect(min = 0, max = 50, label = "Leaf")]
        leaf: <P::Mid as MidSpec>::Leaf,
        #[inspect(group = "Payload")]
        payload: T,
        #[inspect(skip)]
        ctx: PhantomData<(&'a &'b (), P, B)>,
    },
}

#[allow(non_camel_case_types)]
#[derive(Debug, PartialEq, Inspectable)]
#[inspect(crate = "crate::enum_and_ui_meta::full_mock_core")]
struct RawTypeFields<r#in = f32> {
    #[inspect(
        min = 0.0,
        max = 10.0,
        step = 0.5,
        label = "Type Value",
        group = "Raw",
        tooltip = "Raw r#type field"
    )]
    r#type: r#in,
    #[inspect(read_only, label = "Async Id", group = "Raw")]
    r#async: u64,
    #[inspect(tooltip = "Raw match flag")]
    r#match: bool,
    #[inspect(skip)]
    r#where: String,
}

#[allow(non_camel_case_types, clippy::enum_variant_names)]
#[derive(Debug, PartialEq, Inspectable)]
#[inspect(crate = "crate::enum_and_ui_meta::full_mock_core")]
enum r#type {
    r#type,
    r#async(
        #[inspect(min = 0.0, max = 1.0, label = "Ratio", tooltip = "Async ratio")] f32,
        #[inspect(skip)] i32,
    ),
    r#match {
        #[inspect(
            min = 1,
            max = 100,
            label = "Type Code",
            group = "Keywords",
            tooltip = "Raw field inside raw variant"
        )]
        r#type: i32,
        #[inspect(read_only, group = "Keywords")]
        r#fn: u64,
        #[inspect(skip)]
        r#where: String,
    },
}

#[derive(Debug, PartialEq, Inspectable)]
#[inspect(crate = "crate::enum_and_ui_meta::full_mock_core")]
struct UiMetaAndSkipMatrix {
    #[inspect(skip)]
    leading_skip: NonInspectableA,
    #[inspect(label = "Only Label")]
    only_label: i32,
    plain_mid: bool,
    #[inspect(group = "Only Group")]
    only_group: f32,
    #[inspect(skip)]
    mid_skip: NonInspectableB,
    #[inspect(tooltip = "Only Tooltip")]
    only_tooltip: String,
    #[inspect(label = "Label+Group", group = "Pairs")]
    label_group: i32,
    #[inspect(label = "Label+Tooltip", tooltip = "Pair tip")]
    label_tooltip: f32,
    #[inspect(group = "Pairs", tooltip = "Group tip")]
    group_tooltip: u64,
    #[inspect(min = -5.0)]
    #[inspect(max = 5.0)]
    #[inspect(step = 0.25)]
    #[inspect(label = "Split Full")]
    #[inspect(group = "Split")]
    #[inspect(tooltip = "All split attrs")]
    split_all: f32,
    #[inspect(
        read_only,
        label = "RO Full",
        group = "ReadOnly",
        tooltip = "Immutable id"
    )]
    ro_full: u64,
    #[inspect(readonly, tooltip = "Alias RO")]
    ro_alias: i32,
    #[cfg(test)]
    #[inspect(label = "Cfg Active", group = "Cfg", tooltip = "Enabled under test")]
    cfg_active_ui: bool,
    #[cfg(not(test))]
    #[inspect(label = "Cfg Inactive")]
    cfg_inactive_ui: bool,
    #[cfg_attr(test, inspect(skip))]
    cfg_attr_skipped: NonInspectableA,
    #[cfg_attr(not(test), inspect(skip))]
    #[cfg_attr(test, inspect(label = "Not Skipped", tooltip = "Visible"))]
    cfg_attr_visible_ui: i32,
    #[inspect(skip)]
    trailing_skip: NonInspectableB,
}

#[derive(Debug, PartialEq, Inspectable)]
#[inspect(crate = "crate::enum_and_ui_meta::full_mock_core")]
enum EnumUiMetaAndSkipMatrix {
    TupleMix(
        #[inspect(skip)] i32,
        #[inspect(label = "First Visible")] f32,
        bool,
        #[inspect(group = "TupleGrp")]
        #[inspect(tooltip = "Tuple tip")]
        String,
        #[inspect(skip)] u64,
    ),
    NamedMix {
        #[inspect(skip)]
        hidden_head: i32,
        #[inspect(label = "Alpha", group = "Named", tooltip = "Alpha tip")]
        alpha: i32,
        plain: bool,
        #[inspect(read_only, group = "Named")]
        id: u64,
        #[inspect(skip)]
        hidden_tail: String,
    },
}

#[test]
fn deeply_nested_generics_and_nested_generic_enum_fields_work() {
    let mut nested = DeepNestedStruct::<f32, NonInspectableA, 2, 3> {
        triple: BoxedLayer(BoxedLayer(BoxedLayer(1.5))),
        duplicate_triple: BoxedLayer(BoxedLayer(BoxedLayer(2.5))),
        grid: GridCell(BoxedLayer(3.5)),
        opaque: PhantomData,
    };

    assert_eq!(
        DeepNestedStruct::<f32, NonInspectableA, 2, 3>::type_name(),
        "DeepNestedStruct"
    );
    let metas = DeepNestedStruct::<f32, NonInspectableA, 2, 3>::fields();
    let names: Vec<&str> = metas.iter().map(|m| m.name).collect();
    assert_eq!(names, ["triple", "duplicate_triple", "grid"]);
    assert_eq!(metas[0].kind, FieldKind::F32);
    assert_eq!(metas[1].kind, FieldKind::F32);
    assert_eq!(metas[2].kind, FieldKind::F32);
    assert_eq!(
        DeepNestedStruct::<f32, NonInspectableA, 2, 3>::field_ui_metas(),
        &[FieldUiMeta {
            field_name: "triple",
            label: Some("Triple"),
            group: Some("Nested"),
            tooltip: None,
        }]
    );

    nested
        .set_field("triple", FieldValue::F32(-100.0))
        .expect("triple nested generic lower bound should succeed");
    assert_eq!(nested.triple, BoxedLayer(BoxedLayer(BoxedLayer(-100.0))));
    assert!(matches!(
        nested.set_field("triple", FieldValue::F32(100.5)),
        Err(InspectError::OutOfRange { .. })
    ));
    nested
        .set_field("grid", FieldValue::F32(7.25))
        .expect("const-generic nested wrapper should be writable");
    assert_eq!(nested.grid, GridCell(BoxedLayer(7.25)));
    assert_eq!(
        nested.get_field("opaque"),
        Err(InspectError::UnknownField("opaque".to_string()))
    );

    let mut holder = StructHoldingNestedEnum::<f32, NonInspectableB> {
        state: DeepNestedEnum::Empty,
    };
    assert_eq!(
        StructHoldingNestedEnum::<f32, NonInspectableB>::fields()[0].kind,
        FieldKind::Enum
    );
    holder
        .set_field(
            "state",
            FieldValue::Enum {
                variant: "Layered",
                fields: BTreeMap::from([("0".to_string(), FieldValue::F32(12.5))]),
            },
        )
        .expect("nested generic enum switch to Layered should succeed");
    assert_eq!(
        holder.state,
        DeepNestedEnum::Layered(BoxedLayer(BoxedLayer(12.5)), PhantomData)
    );
    assert!(matches!(
        holder.set_field(
            "state",
            FieldValue::Enum {
                variant: "Layered",
                fields: BTreeMap::from([("0".to_string(), FieldValue::F32(55.0))]),
            },
        ),
        Err(InspectError::OutOfRange { .. })
    ));

    holder
        .set_field(
            "state",
            FieldValue::Enum {
                variant: "Matrix",
                fields: BTreeMap::from([("cell".to_string(), FieldValue::F32(9.0))]),
            },
        )
        .expect("nested generic enum switch to Matrix should succeed");
    assert_eq!(
        holder.state,
        DeepNestedEnum::Matrix {
            cell: GridCell(BoxedLayer(9.0)),
            tag: 0,
        }
    );
}

#[test]
fn default_type_and_const_parameters_work_when_omitted_or_overridden() {
    let mut default_inst: DefaultParamsStruct = DefaultParamsStruct {
        primary: 2.5,
        wrapped: BoxedLayer(3.5),
        grid: GridCell(4.5),
        marker: PhantomData,
    };
    assert_eq!(
        <DefaultParamsStruct as Inspectable>::type_name(),
        "DefaultParamsStruct"
    );
    assert_eq!(
        <DefaultParamsStruct as Inspectable>::fields()[0].kind,
        FieldKind::F32
    );
    assert_eq!(
        <DefaultParamsStruct as Inspectable>::fields()[1].kind,
        FieldKind::F32
    );
    assert_eq!(
        <DefaultParamsStruct as Inspectable>::fields()[2].kind,
        FieldKind::F32
    );
    default_inst
        .set_field("primary", FieldValue::F32(9.5))
        .expect("default f32 param should accept in-range value");
    assert_eq!(default_inst.primary, 9.5);
    assert!(matches!(
        default_inst.set_field("primary", FieldValue::F32(10.5)),
        Err(InspectError::OutOfRange { .. })
    ));

    let mut partial_inst: DefaultParamsStruct<i32> = DefaultParamsStruct {
        primary: 3,
        wrapped: BoxedLayer(4),
        grid: GridCell(5),
        marker: PhantomData,
    };
    assert_eq!(
        <DefaultParamsStruct<i32> as Inspectable>::fields()[0].kind,
        FieldKind::I32
    );
    assert_eq!(
        <DefaultParamsStruct<i32> as Inspectable>::fields()[1].kind,
        FieldKind::I32
    );
    partial_inst
        .set_field("wrapped", FieldValue::I32(19))
        .expect("chained default W = BoxedLayer<i32> should be writable");
    assert_eq!(partial_inst.wrapped, BoxedLayer(19));

    let mut custom_marker: DefaultParamsStruct<f32, BoxedLayer<f32>, NonInspectableA, 8> =
        DefaultParamsStruct {
            primary: 1.0,
            wrapped: BoxedLayer(2.0),
            grid: GridCell(3.0),
            marker: PhantomData,
        };
    custom_marker
        .set_field("grid", FieldValue::F32(8.0))
        .expect("overridden const default should be writable");
    assert_eq!(custom_marker.grid, GridCell(8.0));

    let mut default_enum: DefaultParamsEnum = DefaultParamsEnum::Idle;
    assert_eq!(
        <DefaultParamsEnum as Inspectable>::type_name(),
        "DefaultParamsEnum"
    );
    assert_eq!(default_enum.active_variant(), Some("Idle"));
    default_enum
        .set_field(
            "",
            FieldValue::Enum {
                variant: "Scalar",
                fields: BTreeMap::from([("0".to_string(), FieldValue::I32(-5))]),
            },
        )
        .expect("default enum switch to Scalar should succeed");
    assert_eq!(default_enum, DefaultParamsEnum::Scalar(-5));
    assert!(matches!(
        default_enum.set_field("0", FieldValue::I32(11)),
        Err(InspectError::OutOfRange { .. })
    ));

    default_enum
        .set_field(
            "",
            FieldValue::Enum {
                variant: "Layered",
                fields: BTreeMap::from([
                    ("inner".to_string(), FieldValue::I32(42)),
                    ("cell".to_string(), FieldValue::I32(7)),
                ]),
            },
        )
        .expect("default enum switch to Layered should succeed");
    assert_eq!(
        default_enum,
        DefaultParamsEnum::Layered {
            inner: BoxedLayer(42),
            cell: GridCell(7),
        }
    );

    let mut float_enum: DefaultParamsEnum<f32> = DefaultParamsEnum::Idle;
    float_enum
        .set_field(
            "",
            FieldValue::Enum {
                variant: "Layered",
                fields: BTreeMap::from([("inner".to_string(), FieldValue::F32(6.25))]),
            },
        )
        .expect("partial override enum should use BoxedLayer<f32>");
    assert_eq!(
        float_enum,
        DefaultParamsEnum::Layered {
            inner: BoxedLayer(6.25),
            cell: GridCell(0.0),
        }
    );
}

#[test]
fn complex_where_clauses_with_hrtb_associated_equality_and_lifetimes_work() {
    let probe = LenProbe;
    assert_eq!(probe.probe("hello"), 5);

    let mut s: ComplexWhereStruct<'_, '_, '_, RootSpec, LenProbe> = ComplexWhereStruct {
        score: 40.0,
        leaf: 7,
        refs: ("a", "b", "c", PhantomData),
    };
    assert_eq!(s.refs.0, "a");
    assert_eq!(s.refs.1, "b");
    assert_eq!(s.refs.2, "c");
    assert_eq!(
        <ComplexWhereStruct<'_, '_, '_, RootSpec, LenProbe> as Inspectable>::type_name(),
        "ComplexWhereStruct"
    );
    let metas = <ComplexWhereStruct<'_, '_, '_, RootSpec, LenProbe> as Inspectable>::fields();
    let names: Vec<&str> = metas.iter().map(|m| m.name).collect();
    assert_eq!(names, ["score", "leaf"]);
    assert_eq!(metas[0].kind, FieldKind::F32);
    assert_eq!(metas[1].kind, FieldKind::I32);

    s.set_field("score", FieldValue::F32(88.5))
        .expect("score update should succeed");
    s.set_field("leaf", FieldValue::I32(99))
        .expect("associated type leaf update should succeed");
    assert_eq!(s.score, 88.5);
    assert_eq!(s.leaf, 99);
    assert!(matches!(
        s.set_field("score", FieldValue::F32(101.0)),
        Err(InspectError::OutOfRange { .. })
    ));

    let mut e: ComplexWhereEnum<'_, '_, RootSpec, LenProbe> = ComplexWhereEnum::Off;
    assert_eq!(e.active_variant(), Some("Off"));
    e.set_field(
        "",
        FieldValue::Enum {
            variant: "Running",
            fields: BTreeMap::from([
                ("leaf".to_string(), FieldValue::I32(25)),
                ("payload".to_string(), FieldValue::I32(100)),
            ]),
        },
    )
    .expect("complex where enum switch should succeed");
    assert_eq!(
        e,
        ComplexWhereEnum::Running {
            leaf: 25,
            payload: 100,
            ctx: PhantomData,
        }
    );
    assert!(matches!(
        e.set_field("leaf", FieldValue::I32(51)),
        Err(InspectError::OutOfRange { .. })
    ));
}

#[test]
fn raw_identifiers_strip_prefix_in_field_meta_ui_meta_and_enum_variants() {
    let metas = <RawTypeFields as Inspectable>::fields();
    let names: Vec<&str> = metas.iter().map(|m| m.name).collect();
    assert_eq!(names, ["type", "async", "match"]);
    assert_eq!(
        <RawTypeFields as Inspectable>::field_ui_metas(),
        &[
            FieldUiMeta {
                field_name: "type",
                label: Some("Type Value"),
                group: Some("Raw"),
                tooltip: Some("Raw r#type field"),
            },
            FieldUiMeta {
                field_name: "async",
                label: Some("Async Id"),
                group: Some("Raw"),
                tooltip: None,
            },
            FieldUiMeta {
                field_name: "match",
                label: None,
                group: None,
                tooltip: Some("Raw match flag"),
            },
        ]
    );

    let mut raw_struct: RawTypeFields = RawTypeFields {
        r#type: 2.5,
        r#async: 7,
        r#match: false,
        r#where: "hidden".to_string(),
    };
    assert_eq!(raw_struct.r#where, "hidden");
    assert_eq!(raw_struct.get_field("type"), Ok(FieldValue::F32(2.5)));
    assert_eq!(
        raw_struct.get_field("r#type"),
        Err(InspectError::UnknownField("r#type".to_string()))
    );
    assert_eq!(
        raw_struct.get_field("where"),
        Err(InspectError::UnknownField("where".to_string()))
    );
    raw_struct
        .set_field("type", FieldValue::F32(9.5))
        .expect("r#type field should be writable via `type`");
    assert_eq!(raw_struct.r#type, 9.5);
    assert_eq!(
        raw_struct.set_field("async", FieldValue::U64(8)),
        Err(InspectError::ReadOnly("async".to_string()))
    );

    assert_eq!(r#type::type_name(), "type");
    let variants = r#type::enum_variants();
    let variant_names: Vec<&str> = variants.iter().map(|v| v.name).collect();
    assert_eq!(variant_names, ["type", "async", "match"]);
    assert_eq!(
        variants[1].ui_metas,
        &[FieldUiMeta {
            field_name: "0",
            label: Some("Ratio"),
            group: None,
            tooltip: Some("Async ratio"),
        }]
    );
    let match_field_names: Vec<&str> = variants[2].fields.iter().map(|f| f.name).collect();
    assert_eq!(match_field_names, ["type", "fn"]);
    assert_eq!(
        variants[2].ui_metas,
        &[
            FieldUiMeta {
                field_name: "type",
                label: Some("Type Code"),
                group: Some("Keywords"),
                tooltip: Some("Raw field inside raw variant"),
            },
            FieldUiMeta {
                field_name: "fn",
                label: None,
                group: Some("Keywords"),
                tooltip: None,
            },
        ]
    );

    let mut raw_enum = r#type::r#type;
    assert_eq!(raw_enum.active_variant(), Some("type"));
    raw_enum
        .set_field(
            "",
            FieldValue::Enum {
                variant: "match",
                fields: BTreeMap::from([("type".to_string(), FieldValue::I32(42))]),
            },
        )
        .expect("switch to raw r#match variant should succeed");
    assert_eq!(
        raw_enum,
        r#type::r#match {
            r#type: 42,
            r#fn: 0,
            r#where: String::new(),
        }
    );
    assert_eq!(raw_enum.get_field("type"), Ok(FieldValue::I32(42)));
    assert_eq!(
        raw_enum.set_field("fn", FieldValue::U64(9)),
        Err(InspectError::ReadOnly("fn".to_string()))
    );
    assert_eq!(
        raw_enum.get_field("where"),
        Err(InspectError::UnknownField("where".to_string()))
    );
}

#[test]
fn multi_field_skip_and_ui_meta_combinations_preserve_order_and_semantics() {
    let metas = UiMetaAndSkipMatrix::fields();
    let names: Vec<&str> = metas.iter().map(|m| m.name).collect();
    assert_eq!(
        names,
        [
            "only_label",
            "plain_mid",
            "only_group",
            "only_tooltip",
            "label_group",
            "label_tooltip",
            "group_tooltip",
            "split_all",
            "ro_full",
            "ro_alias",
            "cfg_active_ui",
            "cfg_attr_visible_ui",
        ]
    );

    assert_eq!(
        metas[7].range,
        Some(NumericRange {
            min: Some(-5.0),
            max: Some(5.0),
            step: Some(0.25),
        })
    );
    assert!(metas[8].read_only);
    assert!(metas[9].read_only);

    assert_eq!(
        UiMetaAndSkipMatrix::field_ui_metas(),
        &[
            FieldUiMeta {
                field_name: "only_label",
                label: Some("Only Label"),
                group: None,
                tooltip: None,
            },
            FieldUiMeta {
                field_name: "only_group",
                label: None,
                group: Some("Only Group"),
                tooltip: None,
            },
            FieldUiMeta {
                field_name: "only_tooltip",
                label: None,
                group: None,
                tooltip: Some("Only Tooltip"),
            },
            FieldUiMeta {
                field_name: "label_group",
                label: Some("Label+Group"),
                group: Some("Pairs"),
                tooltip: None,
            },
            FieldUiMeta {
                field_name: "label_tooltip",
                label: Some("Label+Tooltip"),
                group: None,
                tooltip: Some("Pair tip"),
            },
            FieldUiMeta {
                field_name: "group_tooltip",
                label: None,
                group: Some("Pairs"),
                tooltip: Some("Group tip"),
            },
            FieldUiMeta {
                field_name: "split_all",
                label: Some("Split Full"),
                group: Some("Split"),
                tooltip: Some("All split attrs"),
            },
            FieldUiMeta {
                field_name: "ro_full",
                label: Some("RO Full"),
                group: Some("ReadOnly"),
                tooltip: Some("Immutable id"),
            },
            FieldUiMeta {
                field_name: "ro_alias",
                label: None,
                group: None,
                tooltip: Some("Alias RO"),
            },
            FieldUiMeta {
                field_name: "cfg_active_ui",
                label: Some("Cfg Active"),
                group: Some("Cfg"),
                tooltip: Some("Enabled under test"),
            },
            FieldUiMeta {
                field_name: "cfg_attr_visible_ui",
                label: Some("Not Skipped"),
                group: None,
                tooltip: Some("Visible"),
            },
        ]
    );

    let mut matrix = UiMetaAndSkipMatrix {
        leading_skip: NonInspectableA(1),
        only_label: 10,
        plain_mid: true,
        only_group: 2.0,
        mid_skip: NonInspectableB("mid"),
        only_tooltip: "tip".to_string(),
        label_group: 3,
        label_tooltip: 4.0,
        group_tooltip: 5,
        split_all: 0.0,
        ro_full: 100,
        ro_alias: 200,
        cfg_active_ui: false,
        cfg_attr_skipped: NonInspectableA(2),
        cfg_attr_visible_ui: 30,
        trailing_skip: NonInspectableB("tail"),
    };
    assert_eq!(matrix.leading_skip, NonInspectableA(1));
    assert_eq!(matrix.mid_skip, NonInspectableB("mid"));
    assert_eq!(matrix.cfg_attr_skipped, NonInspectableA(2));
    assert_eq!(matrix.trailing_skip, NonInspectableB("tail"));

    for skipped_name in [
        "leading_skip",
        "mid_skip",
        "cfg_inactive_ui",
        "cfg_attr_skipped",
        "trailing_skip",
    ] {
        assert_eq!(
            matrix.get_field(skipped_name),
            Err(InspectError::UnknownField(skipped_name.to_string()))
        );
    }

    matrix
        .set_field("split_all", FieldValue::F32(-5.0))
        .expect("split attr lower bound should be accepted");
    assert_eq!(matrix.split_all, -5.0);
    assert!(matches!(
        matrix.set_field("split_all", FieldValue::F32(5.5)),
        Err(InspectError::OutOfRange { .. })
    ));
    assert_eq!(
        matrix.set_field("ro_full", FieldValue::U64(101)),
        Err(InspectError::ReadOnly("ro_full".to_string()))
    );
    assert_eq!(
        matrix.set_field("ro_alias", FieldValue::I32(201)),
        Err(InspectError::ReadOnly("ro_alias".to_string()))
    );

    let variants = EnumUiMetaAndSkipMatrix::enum_variants();
    assert_eq!(variants.len(), 2);
    let tuple_fields: Vec<&str> = variants[0].fields.iter().map(|f| f.name).collect();
    assert_eq!(tuple_fields, ["1", "2", "3"]);
    assert_eq!(
        variants[0].ui_metas,
        &[
            FieldUiMeta {
                field_name: "1",
                label: Some("First Visible"),
                group: None,
                tooltip: None,
            },
            FieldUiMeta {
                field_name: "3",
                label: None,
                group: Some("TupleGrp"),
                tooltip: Some("Tuple tip"),
            },
        ]
    );

    let named_fields: Vec<&str> = variants[1].fields.iter().map(|f| f.name).collect();
    assert_eq!(named_fields, ["alpha", "plain", "id"]);
    assert_eq!(
        variants[1].ui_metas,
        &[
            FieldUiMeta {
                field_name: "alpha",
                label: Some("Alpha"),
                group: Some("Named"),
                tooltip: Some("Alpha tip"),
            },
            FieldUiMeta {
                field_name: "id",
                label: None,
                group: Some("Named"),
                tooltip: None,
            },
        ]
    );
}

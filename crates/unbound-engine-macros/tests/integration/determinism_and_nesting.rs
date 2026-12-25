//! Deterministic reflection metadata hashing and complex nested generic/lifetime regression tests
//! for `#[derive(Inspectable)]`.

use std::marker::PhantomData;

use unbound_engine_macros::Inspectable;

use crate::mock_core::inspect::{
    FieldKind, FieldMeta, FieldValue, InspectError, InspectField, Inspectable,
};

fn fnv1a_update(mut hash: u64, bytes: &[u8]) -> u64 {
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

fn hash_opt_f64(mut hash: u64, value: Option<f64>) -> u64 {
    match value {
        Some(v) => {
            hash = fnv1a_update(hash, &[1]);
            fnv1a_update(hash, &v.to_bits().to_le_bytes())
        }
        None => fnv1a_update(hash, &[0]),
    }
}

/// Computes a deterministic, bit-exact FNV-1a 64-bit digest over reflection metadata.
fn deterministic_metadata_hash(type_name: &str, metas: &[FieldMeta]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    hash = fnv1a_update(hash, type_name.as_bytes());
    hash = fnv1a_update(hash, &(metas.len() as u64).to_le_bytes());

    for meta in metas {
        hash = fnv1a_update(hash, meta.name.as_bytes());
        hash = fnv1a_update(hash, &[0xff]);
        hash = fnv1a_update(hash, meta.type_name.as_bytes());
        hash = fnv1a_update(hash, &[0xff]);
        let kind_tag: u8 = match meta.kind {
            FieldKind::Bool => 1,
            FieldKind::I32 => 2,
            FieldKind::U64 => 3,
            FieldKind::F32 => 4,
            FieldKind::String => 5,
        };
        hash = fnv1a_update(hash, &[kind_tag, u8::from(meta.read_only)]);
        match meta.range {
            Some(range) => {
                hash = fnv1a_update(hash, &[1]);
                hash = hash_opt_f64(hash, range.min);
                hash = hash_opt_f64(hash, range.max);
                hash = hash_opt_f64(hash, range.step);
            }
            None => {
                hash = fnv1a_update(hash, &[0]);
            }
        }
    }
    hash
}

#[derive(Debug, Clone, PartialEq)]
struct WrappedSlot<T>(T);

impl<T: InspectField> InspectField for WrappedSlot<T> {
    const KIND: FieldKind = T::KIND;

    fn to_field_value(&self) -> FieldValue {
        self.0.to_field_value()
    }

    fn set_from_field_value(&mut self, field: &str, value: FieldValue) -> Result<(), InspectError> {
        self.0.set_from_field_value(field, value)
    }
}

#[derive(Debug, Clone, PartialEq)]
struct TaggedConstSlot<T, const N: usize>(T);

impl<T: InspectField, const N: usize> InspectField for TaggedConstSlot<T, N> {
    const KIND: FieldKind = T::KIND;

    fn to_field_value(&self) -> FieldValue {
        self.0.to_field_value()
    }

    fn set_from_field_value(&mut self, field: &str, value: FieldValue) -> Result<(), InspectError> {
        self.0.set_from_field_value(field, value)
    }
}

#[derive(Debug, Inspectable)]
#[inspect(crate = "crate::mock_core")]
struct NestedGenericComponent<'a, 'b: 'a, T, U, const N: usize>
where
    T: Clone,
{
    #[inspect(min = -10.0, max = 10.0, step = 0.5)]
    nested_wrapped: WrappedSlot<WrappedSlot<T>>,
    tagged: TaggedConstSlot<T, N>,
    #[inspect(read_only)]
    id: u64,
    label: String,
    #[inspect(skip)]
    borrowed: (&'a str, &'b str, PhantomData<U>),
}

#[derive(Debug, Inspectable)]
#[inspect(crate = "crate::mock_core")]
struct DeterministicMatrixStruct {
    #[inspect(min = -0.0, max = 100.0, step = 0.25)]
    alpha: f32,
    #[inspect(min = -50, max = 50, step = 5)]
    beta: i32,
    #[inspect(read_only)]
    gamma: u64,
    #[inspect(readonly)]
    delta: bool,
    epsilon: String,
    #[inspect(skip)]
    skipped_runtime: u64,
}

#[derive(Debug, Inspectable)]
#[inspect(crate = "crate::mock_core")]
struct DeterministicUnit;

#[test]
fn nested_generics_and_lifetimes_preserve_order_and_behavior() {
    struct OpaqueTag;

    type Comp<'a, 'b> = NestedGenericComponent<'a, 'b, f32, OpaqueTag, 8>;

    assert_eq!(Comp::type_name(), "NestedGenericComponent");
    let metas = Comp::fields();
    let names: Vec<&str> = metas.iter().map(|m| m.name).collect();
    assert_eq!(names, ["nested_wrapped", "tagged", "id", "label"]);
    assert_eq!(metas[0].kind, FieldKind::F32);
    assert_eq!(metas[1].kind, FieldKind::F32);
    assert_eq!(metas[2].kind, FieldKind::U64);
    assert!(metas[2].read_only);
    assert_eq!(metas[3].kind, FieldKind::String);

    let mut comp: Comp<'_, '_> = NestedGenericComponent {
        nested_wrapped: WrappedSlot(WrappedSlot(1.5)),
        tagged: TaggedConstSlot(2.5),
        id: 77,
        label: "nested".to_string(),
        borrowed: ("outer", "inner", PhantomData),
    };
    assert_eq!(comp.borrowed.0, "outer");
    assert_eq!(comp.borrowed.1, "inner");

    comp.set_field("nested_wrapped", FieldValue::F32(-10.0))
        .expect("lower bound on nested generic wrapper should be accepted");
    assert_eq!(comp.nested_wrapped, WrappedSlot(WrappedSlot(-10.0)));
    assert!(matches!(
        comp.set_field("nested_wrapped", FieldValue::F32(10.5)),
        Err(InspectError::OutOfRange { .. })
    ));

    comp.set_field("tagged", FieldValue::F32(99.0))
        .expect("const-generic nested wrapper should be writable");
    assert_eq!(comp.tagged, TaggedConstSlot(99.0));
    assert_eq!(
        comp.set_field("id", FieldValue::U64(88)),
        Err(InspectError::ReadOnly("id".to_string()))
    );
    assert_eq!(
        comp.get_field("borrowed"),
        Err(InspectError::UnknownField("borrowed".to_string()))
    );
}

#[test]
fn metadata_field_order_and_hashes_are_bit_identical_across_repeated_runs() {
    let baseline_metas = DeterministicMatrixStruct::fields();
    let baseline_names: Vec<&str> = baseline_metas.iter().map(|m| m.name).collect();
    assert_eq!(
        baseline_names,
        ["alpha", "beta", "gamma", "delta", "epsilon"]
    );

    // `-0.0` in `alpha`'s min bound must normalize to `+0.0` bit-for-bit.
    let alpha_min = baseline_metas[0]
        .range
        .expect("alpha range should exist")
        .min
        .expect("alpha min should exist");
    assert_eq!(alpha_min.to_bits(), 0.0_f64.to_bits());

    let baseline_hash =
        deterministic_metadata_hash(DeterministicMatrixStruct::type_name(), baseline_metas);
    let mut instance = DeterministicMatrixStruct {
        alpha: 1.0,
        beta: 2,
        gamma: 3,
        delta: false,
        epsilon: "stable".to_string(),
        skipped_runtime: 42,
    };
    assert_eq!(instance.skipped_runtime, 42);

    for _ in 0..16 {
        let static_metas = DeterministicMatrixStruct::fields();
        let dyn_ref: &dyn Inspectable = &instance;
        let dyn_metas = dyn_ref.field_metas();

        assert_eq!(static_metas, baseline_metas);
        assert_eq!(dyn_metas, baseline_metas);
        assert_eq!(
            deterministic_metadata_hash(DeterministicMatrixStruct::type_name(), static_metas),
            baseline_hash
        );
        assert_eq!(
            deterministic_metadata_hash(DeterministicMatrixStruct::type_name(), dyn_metas),
            baseline_hash
        );
    }

    // Mutating runtime fields must never perturb static metadata hash or order.
    instance
        .set_field("alpha", FieldValue::F32(55.5))
        .expect("alpha update should succeed");
    assert_eq!(
        deterministic_metadata_hash(
            DeterministicMatrixStruct::type_name(),
            instance.field_metas()
        ),
        baseline_hash
    );

    // Unit struct metadata hash is also deterministic and distinct from multi-field structs.
    let unit_hash_a =
        deterministic_metadata_hash(DeterministicUnit::type_name(), DeterministicUnit::fields());
    let unit_hash_b = deterministic_metadata_hash(
        DeterministicUnit::type_name(),
        DeterministicUnit.field_metas(),
    );
    assert_eq!(unit_hash_a, unit_hash_b);
    assert_ne!(unit_hash_a, baseline_hash);
}

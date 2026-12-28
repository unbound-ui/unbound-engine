use std::marker::PhantomData;

use unbound_engine_macros::{DeterministicHash, Inspectable};

#[allow(dead_code)]
mod mock_core {
    pub mod hash {
        const CANONICAL_F32_NAN_BITS: u32 = 0x7FC0_0000;
        const CANONICAL_F64_NAN_BITS: u64 = 0x7FF8_0000_0000_0000;

        pub fn canonical_f32_bits(value: f32) -> u32 {
            if value.is_nan() {
                CANONICAL_F32_NAN_BITS
            } else if value == 0.0 {
                0.0_f32.to_bits()
            } else {
                value.to_bits()
            }
        }

        pub fn canonical_f64_bits(value: f64) -> u64 {
            if value.is_nan() {
                CANONICAL_F64_NAN_BITS
            } else if value == 0.0 {
                0.0_f64.to_bits()
            } else {
                value.to_bits()
            }
        }

        #[derive(Debug, Clone)]
        pub struct Blake3Hasher {
            buf: Vec<u8>,
        }

        impl Default for Blake3Hasher {
            fn default() -> Self {
                Self::new()
            }
        }

        impl Blake3Hasher {
            pub fn new() -> Self {
                Self { buf: Vec::new() }
            }

            pub fn write_bytes(&mut self, bytes: &[u8]) {
                self.buf.extend_from_slice(bytes);
            }

            pub fn write_bool(&mut self, value: bool) {
                self.write_bytes(&[u8::from(value)]);
            }

            pub fn write_u32(&mut self, value: u32) {
                self.write_bytes(&value.to_le_bytes());
            }

            pub fn write_i32(&mut self, value: i32) {
                self.write_bytes(&value.to_le_bytes());
            }

            pub fn write_u64(&mut self, value: u64) {
                self.write_bytes(&value.to_le_bytes());
            }

            pub fn write_str(&mut self, value: &str) {
                self.write_u64(value.len() as u64);
                self.write_bytes(value.as_bytes());
            }

            pub fn raw_bytes(&self) -> &[u8] {
                &self.buf
            }

            pub fn finalize(&self) -> [u8; 32] {
                let mut out = [0_u8; 32];
                for lane in 0..4_usize {
                    let mut h: u64 = 0xCBF2_9CE4_8422_2325_u64
                        ^ ((lane as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15));
                    for &byte in &self.buf {
                        h ^= u64::from(byte);
                        h = h.wrapping_mul(0x0100_0000_01B3);
                    }
                    h ^= self.buf.len() as u64;
                    h = h.wrapping_mul(0x0100_0000_01B3);
                    out[lane * 8..(lane + 1) * 8].copy_from_slice(&h.to_le_bytes());
                }
                out
            }
        }
    }

    pub mod det_hash {
        use super::hash::{Blake3Hasher, canonical_f32_bits, canonical_f64_bits};

        pub trait DeterministicHash {
            fn deterministic_hash(&self, hasher: &mut Blake3Hasher);

            fn deterministic_digest(&self) -> [u8; 32] {
                let mut hasher = Blake3Hasher::new();
                self.deterministic_hash(&mut hasher);
                hasher.finalize()
            }
        }

        impl DeterministicHash for bool {
            fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
                hasher.write_bool(*self);
            }
        }

        impl DeterministicHash for i32 {
            fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
                hasher.write_i32(*self);
            }
        }

        impl DeterministicHash for u32 {
            fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
                hasher.write_u32(*self);
            }
        }

        impl DeterministicHash for u64 {
            fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
                hasher.write_u64(*self);
            }
        }

        impl DeterministicHash for f32 {
            fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
                hasher.write_u32(canonical_f32_bits(*self));
            }
        }

        impl DeterministicHash for f64 {
            fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
                hasher.write_u64(canonical_f64_bits(*self));
            }
        }

        impl DeterministicHash for String {
            fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
                hasher.write_str(self);
            }
        }

        impl<T: DeterministicHash, const N: usize> DeterministicHash for [T; N] {
            fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
                hasher.write_u64(N as u64);
                for item in self {
                    item.deterministic_hash(hasher);
                }
            }
        }
    }
}

use mock_core::det_hash::DeterministicHash as DetHashTrait;
use mock_core::hash::Blake3Hasher;

#[allow(dead_code)]
#[derive(Debug, Default)]
struct NonHashableCache {
    transient_ptr_like: usize,
}

#[allow(dead_code)]
#[derive(DeterministicHash)]
#[det_hash(crate = "self::mock_core")]
struct NamedState {
    tick: u64,
    speed: f32,
    precision: f64,
    label: String,
    #[det_hash(skip)]
    cache: NonHashableCache,
}

#[derive(DeterministicHash)]
#[det_hash(crate = "self::mock_core")]
struct NewtypeSpeed(f32);

#[allow(dead_code)]
#[derive(DeterministicHash)]
#[det_hash(crate = "self::mock_core")]
struct TupleState(u32, #[det_hash(skip)] NonHashableCache, f64);

#[derive(DeterministicHash)]
#[det_hash(crate = "self::mock_core")]
struct EmptyTuple();

#[derive(DeterministicHash)]
#[det_hash(crate = "self::mock_core")]
struct EmptyNamed {}

#[derive(DeterministicHash)]
#[det_hash(crate = "self::mock_core")]
struct UnitMarker;

#[allow(dead_code)]
#[derive(DeterministicHash)]
#[det_hash(crate = "self::mock_core")]
struct AllSkipped {
    #[det_hash(skip)]
    a: NonHashableCache,
    #[det_hash(skip)]
    b: usize,
}

#[allow(dead_code)]
#[derive(DeterministicHash)]
#[det_hash(crate = "self::mock_core")]
enum CollisionCheckEnum {
    UnitA,
    UnitB,
    EmptyTuple(),
    EmptyNamed {},
    TupleA(u32),
    TupleB(u32),
    NamedA {
        value: u32,
        #[det_hash(skip)]
        cache: NonHashableCache,
    },
    NamedB {
        value: u32,
        #[det_hash(skip)]
        cache: NonHashableCache,
    },
    FloatTuple(f32, f64, #[det_hash(skip)] NonHashableCache),
}

#[derive(DeterministicHash)]
#[det_hash(crate = "self::mock_core")]
enum NeverEnum {}

trait AssocSource {
    type Output;
}

struct I32Source;

impl AssocSource for I32Source {
    type Output = i32;
}

#[allow(dead_code)]
#[derive(DeterministicHash)]
#[det_hash(crate = "self::mock_core")]
struct GenericRecord<'a, T, U, const N: usize>
where
    T: AssocSource,
{
    items: [T::Output; N],
    #[det_hash(skip)]
    marker: PhantomData<U>,
    #[det_hash(skip)]
    non_hashed_cache: U,
    #[det_hash(skip)]
    tag: &'a str,
}

#[allow(dead_code)]
#[derive(DeterministicHash)]
#[det_hash(crate = "self::mock_core")]
enum GenericEvent<T, Cache> {
    Empty,
    Payload(T, #[det_hash(skip)] Cache),
    Named {
        item: T,
        #[det_hash(skip)]
        cache: Cache,
    },
}

#[allow(dead_code, non_camel_case_types)]
#[derive(DeterministicHash)]
#[det_hash(crate = "self::mock_core")]
struct r#type {
    r#match: u32,
    #[det_hash(skip)]
    r#ref: NonHashableCache,
}

#[allow(dead_code)]
#[derive(Debug, Inspectable, DeterministicHash)]
#[inspect(crate = "crate::mock_core")]
#[det_hash(crate = "self::mock_core")]
struct OrthogonalComponent {
    #[inspect(min = 0.0, max = 100.0, step = 0.5)]
    health: f32,
    #[inspect(read_only)]
    entity_id: u64,
    #[inspect(skip)]
    hidden_from_inspector_but_hashed: i32,
    #[det_hash(skip)]
    inspectable_but_not_hashed: String,
    #[inspect(skip)]
    #[det_hash(skip)]
    both_skipped: NonHashableCache,
}

#[test]
fn named_tuple_newtype_and_unit_structs_hash_deterministically_and_skip_ignored_fields() {
    let a = NamedState {
        tick: 120,
        speed: 4.5,
        precision: 1.25,
        label: "hero".to_string(),
        cache: NonHashableCache {
            transient_ptr_like: 1,
        },
    };
    let b = NamedState {
        tick: 120,
        speed: 4.5,
        precision: 1.25,
        label: "hero".to_string(),
        cache: NonHashableCache {
            transient_ptr_like: 999_999,
        },
    };
    let c = NamedState {
        tick: 121,
        speed: 4.5,
        precision: 1.25,
        label: "hero".to_string(),
        cache: NonHashableCache {
            transient_ptr_like: 1,
        },
    };

    assert_eq!(a.deterministic_digest(), b.deterministic_digest());
    assert_ne!(a.deterministic_digest(), c.deterministic_digest());

    let mut manual = Blake3Hasher::new();
    120_u64.deterministic_hash(&mut manual);
    4.5_f32.deterministic_hash(&mut manual);
    1.25_f64.deterministic_hash(&mut manual);
    "hero".to_string().deterministic_hash(&mut manual);
    assert_eq!(a.deterministic_digest(), manual.finalize());

    let t1 = TupleState(
        7,
        NonHashableCache {
            transient_ptr_like: 10,
        },
        2.5,
    );
    let t2 = TupleState(
        7,
        NonHashableCache {
            transient_ptr_like: 20,
        },
        2.5,
    );
    let t3 = TupleState(
        8,
        NonHashableCache {
            transient_ptr_like: 10,
        },
        2.5,
    );
    assert_eq!(t1.deterministic_digest(), t2.deterministic_digest());
    assert_ne!(t1.deterministic_digest(), t3.deterministic_digest());

    assert_eq!(
        NewtypeSpeed(3.0).deterministic_digest(),
        3.0_f32.deterministic_digest()
    );
    assert_eq!(
        UnitMarker.deterministic_digest(),
        EmptyNamed {}.deterministic_digest()
    );
    assert_eq!(
        UnitMarker.deterministic_digest(),
        EmptyTuple().deterministic_digest()
    );

    let all_skipped_a = AllSkipped {
        a: NonHashableCache {
            transient_ptr_like: 1,
        },
        b: 100,
    };
    let all_skipped_b = AllSkipped {
        a: NonHashableCache {
            transient_ptr_like: 2,
        },
        b: 200,
    };
    assert_eq!(
        all_skipped_a.deterministic_digest(),
        all_skipped_b.deterministic_digest()
    );
}

#[test]
fn enum_discriminants_prevent_cross_variant_collisions_and_ignore_skipped_fields() {
    let unit_a = CollisionCheckEnum::UnitA.deterministic_digest();
    let unit_b = CollisionCheckEnum::UnitB.deterministic_digest();
    let empty_tuple = CollisionCheckEnum::EmptyTuple().deterministic_digest();
    let empty_named = CollisionCheckEnum::EmptyNamed {}.deterministic_digest();

    let distinct_empty = [unit_a, unit_b, empty_tuple, empty_named];
    for i in 0..distinct_empty.len() {
        for j in (i + 1)..distinct_empty.len() {
            assert_ne!(
                distinct_empty[i], distinct_empty[j],
                "variants {i} and {j} collided"
            );
        }
    }

    assert_ne!(
        CollisionCheckEnum::TupleA(42).deterministic_digest(),
        CollisionCheckEnum::TupleB(42).deterministic_digest()
    );

    let named_a_1 = CollisionCheckEnum::NamedA {
        value: 99,
        cache: NonHashableCache {
            transient_ptr_like: 1,
        },
    };
    let named_a_2 = CollisionCheckEnum::NamedA {
        value: 99,
        cache: NonHashableCache {
            transient_ptr_like: 2,
        },
    };
    let named_b = CollisionCheckEnum::NamedB {
        value: 99,
        cache: NonHashableCache {
            transient_ptr_like: 1,
        },
    };
    assert_eq!(
        named_a_1.deterministic_digest(),
        named_a_2.deterministic_digest()
    );
    assert_ne!(
        named_a_1.deterministic_digest(),
        named_b.deterministic_digest()
    );

    let mut raw = Blake3Hasher::new();
    CollisionCheckEnum::TupleA(42).deterministic_hash(&mut raw);
    let mut expected = Blake3Hasher::new();
    expected.write_u32(4);
    42_u32.deterministic_hash(&mut expected);
    assert_eq!(raw.raw_bytes(), expected.raw_bytes());

    fn assert_impl_never<T: DetHashTrait>() {}
    assert_impl_never::<NeverEnum>();
}

#[test]
fn float_canonicalization_normalizes_negative_zero_and_nan_variants() {
    let pos_zero = NamedState {
        tick: 1,
        speed: 0.0_f32,
        precision: 0.0_f64,
        label: "z".to_string(),
        cache: NonHashableCache::default(),
    };
    let neg_zero = NamedState {
        tick: 1,
        speed: -0.0_f32,
        precision: -0.0_f64,
        label: "z".to_string(),
        cache: NonHashableCache::default(),
    };
    assert_eq!(
        pos_zero.deterministic_digest(),
        neg_zero.deterministic_digest()
    );

    let nan_a = CollisionCheckEnum::FloatTuple(
        f32::from_bits(0x7FC0_0001),
        f64::from_bits(0x7FF8_0000_0000_0001),
        NonHashableCache {
            transient_ptr_like: 11,
        },
    );
    let nan_b = CollisionCheckEnum::FloatTuple(
        f32::from_bits(0xFFC0_7777),
        f64::from_bits(0xFFF8_0000_0000_9999),
        NonHashableCache {
            transient_ptr_like: 22,
        },
    );
    let finite = CollisionCheckEnum::FloatTuple(1.0, 2.0, NonHashableCache::default());
    assert_eq!(nan_a.deterministic_digest(), nan_b.deterministic_digest());
    assert_ne!(nan_a.deterministic_digest(), finite.deterministic_digest());

    assert_eq!(
        NewtypeSpeed(0.0).deterministic_digest(),
        NewtypeSpeed(-0.0).deterministic_digest()
    );
}

#[test]
fn generic_structs_enums_and_raw_identifiers_work_with_non_hashable_skipped_params() {
    let rec_a = GenericRecord::<I32Source, NonHashableCache, 3> {
        items: [1, 2, 3],
        marker: PhantomData,
        non_hashed_cache: NonHashableCache {
            transient_ptr_like: 1,
        },
        tag: "first",
    };
    let rec_b = GenericRecord::<I32Source, NonHashableCache, 3> {
        items: [1, 2, 3],
        marker: PhantomData,
        non_hashed_cache: NonHashableCache {
            transient_ptr_like: 99,
        },
        tag: "second",
    };
    assert_eq!(rec_a.deterministic_digest(), rec_b.deterministic_digest());

    let ev_a = GenericEvent::Payload(
        42_u32,
        NonHashableCache {
            transient_ptr_like: 1,
        },
    );
    let ev_b = GenericEvent::Payload(
        42_u32,
        NonHashableCache {
            transient_ptr_like: 2,
        },
    );
    let ev_named = GenericEvent::Named {
        item: 42_u32,
        cache: NonHashableCache {
            transient_ptr_like: 1,
        },
    };
    assert_eq!(ev_a.deterministic_digest(), ev_b.deterministic_digest());
    assert_ne!(ev_a.deterministic_digest(), ev_named.deterministic_digest());
    assert_ne!(
        GenericEvent::<u32, NonHashableCache>::Empty.deterministic_digest(),
        ev_a.deterministic_digest()
    );

    let raw_a = r#type {
        r#match: 77,
        r#ref: NonHashableCache {
            transient_ptr_like: 1,
        },
    };
    let raw_b = r#type {
        r#match: 77,
        r#ref: NonHashableCache {
            transient_ptr_like: 2,
        },
    };
    assert_eq!(raw_a.deterministic_digest(), raw_b.deterministic_digest());
}

#[test]
fn orthogonal_with_inspectable_derive_on_same_type() {
    use crate::mock_core::inspect::{FieldValue, Inspectable as _};

    let mut comp = OrthogonalComponent {
        health: 80.0,
        entity_id: 7,
        hidden_from_inspector_but_hashed: 11,
        inspectable_but_not_hashed: "v1".to_string(),
        both_skipped: NonHashableCache {
            transient_ptr_like: 1,
        },
    };

    let digest_before = comp.deterministic_digest();

    comp.set_field(
        "inspectable_but_not_hashed",
        FieldValue::String("v2".to_string()),
    )
    .expect("inspectable field should update");
    assert_eq!(comp.inspectable_but_not_hashed, "v2");
    assert_eq!(
        comp.deterministic_digest(),
        digest_before,
        "modifying #[det_hash(skip)] field must not change deterministic digest"
    );

    comp.set_field("health", FieldValue::F32(55.0))
        .expect("health should update");
    assert_ne!(comp.deterministic_digest(), digest_before);

    assert!(comp.get_field("hidden_from_inspector_but_hashed").is_err());
    let digest_after_health = comp.deterministic_digest();
    comp.hidden_from_inspector_but_hashed = 12;
    assert_ne!(comp.deterministic_digest(), digest_after_health);
}

#[allow(dead_code)]
mod no_prelude_hygiene {
    #![no_implicit_prelude]

    use ::unbound_engine_macros::DeterministicHash;

    #[derive(DeterministicHash)]
    #[det_hash(crate = "super::mock_core")]
    pub struct CleanStruct {
        pub count: ::core::primitive::u32,
        #[det_hash(skip)]
        pub ignored: ::core::primitive::u64,
    }

    #[derive(DeterministicHash)]
    #[det_hash(crate = "super::mock_core")]
    pub struct CleanTuple(
        pub ::core::primitive::f32,
        #[det_hash(skip)] pub ::core::primitive::u64,
    );

    #[derive(DeterministicHash)]
    #[det_hash(crate = "super::mock_core")]
    pub struct CleanUnit;

    #[derive(DeterministicHash)]
    #[det_hash(crate = "super::mock_core")]
    pub enum CleanEnum {
        Unit,
        Tuple(::core::primitive::u32),
        Named {
            value: ::core::primitive::f32,
            #[det_hash(skip)]
            skipped: ::core::primitive::u64,
        },
    }
}

#[test]
fn no_implicit_prelude_module_compiles_and_hashes_cleanly() {
    let s1 = no_prelude_hygiene::CleanStruct {
        count: 5,
        ignored: 1,
    };
    let s2 = no_prelude_hygiene::CleanStruct {
        count: 5,
        ignored: 2,
    };
    assert_eq!(s1.deterministic_digest(), s2.deterministic_digest());

    assert_eq!(
        no_prelude_hygiene::CleanTuple(0.0, 1).deterministic_digest(),
        no_prelude_hygiene::CleanTuple(-0.0, 2).deterministic_digest()
    );
    assert_eq!(
        no_prelude_hygiene::CleanUnit.deterministic_digest(),
        UnitMarker.deterministic_digest()
    );
    assert_ne!(
        no_prelude_hygiene::CleanEnum::Unit.deterministic_digest(),
        no_prelude_hygiene::CleanEnum::Tuple(0).deterministic_digest()
    );
    assert_eq!(
        no_prelude_hygiene::CleanEnum::Named {
            value: 0.0,
            skipped: 1,
        }
        .deterministic_digest(),
        no_prelude_hygiene::CleanEnum::Named {
            value: -0.0,
            skipped: 99,
        }
        .deterministic_digest()
    );
}

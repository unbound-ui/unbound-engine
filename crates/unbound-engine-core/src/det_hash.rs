use std::collections::{BTreeMap, BTreeSet};

use crate::ecs::Entity;
use crate::hash::{Blake3Hasher, canonical_f32_bits, canonical_f64_bits};
use crate::math::{
    GlobalTransform, Mat3, Mat4, PreviousTransform, Quat, Transform, Vec2, Vec3, Vec4,
};
use crate::modifier::{
    GameplayTag, GameplayTagSet, ModifierId, ModifierOp, StatId, StatModifier, StatSet,
};

pub trait DeterministicHash {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher);

    #[must_use]
    fn deterministic_digest(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        self.deterministic_hash(&mut hasher);
        hasher.finalize()
    }
}

impl<T: DeterministicHash + ?Sized> DeterministicHash for &T {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        (**self).deterministic_hash(hasher);
    }
}

impl<T: DeterministicHash + ?Sized> DeterministicHash for &mut T {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        (**self).deterministic_hash(hasher);
    }
}

impl<T: DeterministicHash + ?Sized> DeterministicHash for Box<T> {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        (**self).deterministic_hash(hasher);
    }
}

impl DeterministicHash for () {
    fn deterministic_hash(&self, _hasher: &mut Blake3Hasher) {}
}

impl DeterministicHash for bool {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_bool(*self);
    }
}

impl DeterministicHash for u8 {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_bytes(&[*self]);
    }
}

impl DeterministicHash for i8 {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_bytes(&self.to_le_bytes());
    }
}

impl DeterministicHash for u16 {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_bytes(&self.to_le_bytes());
    }
}

impl DeterministicHash for i16 {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_bytes(&self.to_le_bytes());
    }
}

impl DeterministicHash for u32 {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u32(*self);
    }
}

impl DeterministicHash for i32 {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_i32(*self);
    }
}

impl DeterministicHash for u64 {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(*self);
    }
}

impl DeterministicHash for i64 {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_i64(*self);
    }
}

impl DeterministicHash for u128 {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_bytes(&self.to_le_bytes());
    }
}

impl DeterministicHash for i128 {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_bytes(&self.to_le_bytes());
    }
}

impl DeterministicHash for usize {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(*self as u64);
    }
}

impl DeterministicHash for isize {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_i64(*self as i64);
    }
}

impl DeterministicHash for char {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u32(u32::from(*self));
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

impl DeterministicHash for str {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_str(self);
    }
}

impl DeterministicHash for String {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        self.as_str().deterministic_hash(hasher);
    }
}

impl<T: DeterministicHash> DeterministicHash for Option<T> {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        match self {
            None => hasher.write_bytes(&[0]),
            Some(value) => {
                hasher.write_bytes(&[1]);
                value.deterministic_hash(hasher);
            }
        }
    }
}

impl<T: DeterministicHash> DeterministicHash for [T] {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.len() as u64);
        for item in self {
            item.deterministic_hash(hasher);
        }
    }
}

impl<T: DeterministicHash, const N: usize> DeterministicHash for [T; N] {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        self.as_slice().deterministic_hash(hasher);
    }
}

impl<T: DeterministicHash> DeterministicHash for Vec<T> {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        self.as_slice().deterministic_hash(hasher);
    }
}

impl<K: DeterministicHash, V: DeterministicHash> DeterministicHash for BTreeMap<K, V> {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.len() as u64);
        for (key, value) in self {
            key.deterministic_hash(hasher);
            value.deterministic_hash(hasher);
        }
    }
}

impl<T: DeterministicHash> DeterministicHash for BTreeSet<T> {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.len() as u64);
        for item in self {
            item.deterministic_hash(hasher);
        }
    }
}

impl<A: DeterministicHash, B: DeterministicHash> DeterministicHash for (A, B) {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        self.0.deterministic_hash(hasher);
        self.1.deterministic_hash(hasher);
    }
}

impl<A: DeterministicHash, B: DeterministicHash, C: DeterministicHash> DeterministicHash
    for (A, B, C)
{
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        self.0.deterministic_hash(hasher);
        self.1.deterministic_hash(hasher);
        self.2.deterministic_hash(hasher);
    }
}

impl<A: DeterministicHash, B: DeterministicHash, C: DeterministicHash, D: DeterministicHash>
    DeterministicHash for (A, B, C, D)
{
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        self.0.deterministic_hash(hasher);
        self.1.deterministic_hash(hasher);
        self.2.deterministic_hash(hasher);
        self.3.deterministic_hash(hasher);
    }
}

impl DeterministicHash for Vec2 {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        self.x.deterministic_hash(hasher);
        self.y.deterministic_hash(hasher);
    }
}

impl DeterministicHash for Vec3 {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        self.x.deterministic_hash(hasher);
        self.y.deterministic_hash(hasher);
        self.z.deterministic_hash(hasher);
    }
}

impl DeterministicHash for Vec4 {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        self.x.deterministic_hash(hasher);
        self.y.deterministic_hash(hasher);
        self.z.deterministic_hash(hasher);
        self.w.deterministic_hash(hasher);
    }
}

impl DeterministicHash for Quat {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        self.x.deterministic_hash(hasher);
        self.y.deterministic_hash(hasher);
        self.z.deterministic_hash(hasher);
        self.w.deterministic_hash(hasher);
    }
}

impl DeterministicHash for Mat3 {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        for element in self.to_cols_array() {
            element.deterministic_hash(hasher);
        }
    }
}

impl DeterministicHash for Mat4 {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        for element in self.to_cols_array() {
            element.deterministic_hash(hasher);
        }
    }
}

impl DeterministicHash for Transform {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        self.translation.deterministic_hash(hasher);
        self.rotation.deterministic_hash(hasher);
        self.scale.deterministic_hash(hasher);
    }
}

impl DeterministicHash for GlobalTransform {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        self.to_transform().deterministic_hash(hasher);
    }
}

impl DeterministicHash for PreviousTransform {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        self.0.deterministic_hash(hasher);
    }
}

impl DeterministicHash for Entity {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.to_bits().get());
    }
}

impl DeterministicHash for GameplayTag {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        self.as_str().deterministic_hash(hasher);
    }
}

impl DeterministicHash for GameplayTagSet {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        self.tags().deterministic_hash(hasher);
    }
}

impl DeterministicHash for StatId {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        self.as_str().deterministic_hash(hasher);
    }
}

impl DeterministicHash for ModifierId {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        self.raw().deterministic_hash(hasher);
    }
}

impl DeterministicHash for ModifierOp {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        let discriminant: u32 = match *self {
            Self::Additive => 1,
            Self::Multiplicative => 2,
            Self::Override => 3,
        };
        discriminant.deterministic_hash(hasher);
    }
}

impl DeterministicHash for StatModifier {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        self.id.deterministic_hash(hasher);
        self.stat.deterministic_hash(hasher);
        self.op.deterministic_hash(hasher);
        self.value.deterministic_hash(hasher);
        self.priority.deterministic_hash(hasher);
        self.remaining_duration.deterministic_hash(hasher);
        self.source_tag.deterministic_hash(hasher);
    }
}

impl DeterministicHash for StatSet {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_bytes(&self.state_hash());
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use super::DeterministicHash;
    use crate::hash::Blake3Hasher;
    use crate::math::{Mat3, Mat4, Quat, Transform, Vec2, Vec3, Vec4};
    use crate::modifier::{
        GameplayTag, GameplayTagSet, ModifierId, ModifierOp, StatId, StatModifier, StatSet,
    };

    #[test]
    fn float_canonicalization_matches_across_zero_and_nan_variants() {
        assert_eq!(
            0.0_f32.deterministic_digest(),
            (-0.0_f32).deterministic_digest()
        );
        assert_eq!(
            f32::from_bits(0x7FC0_0001).deterministic_digest(),
            f32::from_bits(0xFFC0_7777).deterministic_digest()
        );
        assert_eq!(
            0.0_f64.deterministic_digest(),
            (-0.0_f64).deterministic_digest()
        );
        assert_eq!(
            f64::from_bits(0x7FF8_0000_0000_0001).deterministic_digest(),
            f64::from_bits(0xFFF8_0000_0000_9999).deterministic_digest()
        );
        assert_ne!(
            0.0_f32.deterministic_digest(),
            1.0_f32.deterministic_digest()
        );
    }

    #[test]
    fn prefix_collision_is_prevented_for_strings_slices_and_options() {
        assert_ne!(
            ("ab", "c").deterministic_digest(),
            ("a", "bc").deterministic_digest()
        );
        assert_ne!(
            (vec![1_u32, 2], vec![3_u32]).deterministic_digest(),
            (vec![1_u32], vec![2_u32, 3]).deterministic_digest()
        );
        assert_ne!(
            None::<u32>.deterministic_digest(),
            Some(0_u32).deterministic_digest()
        );
        assert_ne!(
            None::<Option<u32>>.deterministic_digest(),
            Some(None::<u32>).deterministic_digest()
        );
    }

    #[test]
    fn btree_collections_are_insertion_order_independent() {
        let mut map_a = BTreeMap::new();
        map_a.insert("alpha", 1_i32);
        map_a.insert("beta", 2_i32);
        map_a.insert("gamma", 3_i32);

        let mut map_b = BTreeMap::new();
        map_b.insert("gamma", 3_i32);
        map_b.insert("alpha", 1_i32);
        map_b.insert("beta", 2_i32);

        assert_eq!(map_a.deterministic_digest(), map_b.deterministic_digest());

        let mut set_a = BTreeSet::new();
        set_a.insert(10_u64);
        set_a.insert(20_u64);
        set_a.insert(30_u64);

        let mut set_b = BTreeSet::new();
        set_b.insert(30_u64);
        set_b.insert(10_u64);
        set_b.insert(20_u64);

        assert_eq!(set_a.deterministic_digest(), set_b.deterministic_digest());
    }

    #[test]
    fn glam_and_transform_hash_canonically() {
        assert_eq!(
            Vec2::new(0.0, -0.0).deterministic_digest(),
            Vec2::new(-0.0, 0.0).deterministic_digest()
        );
        assert_eq!(
            Vec3::new(1.0, -0.0, f32::NAN).deterministic_digest(),
            Vec3::new(1.0, 0.0, f32::from_bits(0xFFC0_1234)).deterministic_digest()
        );
        assert_eq!(
            Vec4::new(0.0, 1.0, -0.0, 2.0).deterministic_digest(),
            Vec4::new(-0.0, 1.0, 0.0, 2.0).deterministic_digest()
        );
        assert_eq!(
            Quat::from_xyzw(0.0, -0.0, 0.0, 1.0).deterministic_digest(),
            Quat::IDENTITY.deterministic_digest()
        );
        assert_eq!(
            Mat3::from_cols_array(&[0.0, -0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 1.0])
                .deterministic_digest(),
            Mat3::from_cols_array(&[-0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 1.0])
                .deterministic_digest()
        );
        assert_eq!(
            Mat4::IDENTITY.deterministic_digest(),
            Mat4::from_cols_array(&[
                1.0, -0.0, 0.0, 0.0, 0.0, 1.0, -0.0, 0.0, 0.0, 0.0, 1.0, -0.0, -0.0, 0.0, 0.0, 1.0,
            ])
            .deterministic_digest()
        );

        let tf = Transform::from_xyz(1.0, -2.0, 3.5)
            .with_rotation(Quat::from_rotation_y(0.5))
            .with_scale(Vec3::splat(2.0));
        let mut manual = Blake3Hasher::new();
        manual.write_transform(&tf);
        assert_eq!(tf.deterministic_digest(), manual.finalize());
    }

    #[test]
    fn gameplay_tags_and_stat_set_hash_deterministically() {
        let mut tags = GameplayTagSet::new();
        tags.insert(GameplayTag::new("status.buff.haste").expect("tag"));
        tags.insert(GameplayTag::new("state.alive").expect("tag"));
        assert_eq!(tags.deterministic_digest(), tags.state_hash());

        let mut stats = StatSet::new();
        let atk = StatId::new("attack").expect("stat");
        stats.set_base(atk.clone(), 50.0).expect("base");
        stats
            .add_modifier(
                StatModifier::permanent(ModifierId::new(1), atk, ModifierOp::Additive, 15.0)
                    .expect("modifier"),
            )
            .expect("add");
        assert_eq!(stats.deterministic_digest(), stats.deterministic_digest());
    }
}

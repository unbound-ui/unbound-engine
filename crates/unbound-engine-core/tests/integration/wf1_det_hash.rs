use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_core::{
    Blake3Hasher, DeterministicHash, Entity, GameplayTag, GameplayTagSet, GlobalTransform, Mat3,
    Mat4, ModifierId, ModifierOp, PieParticipant, PreviousTransform, Quat, StatId, StatModifier,
    StatSet, Transform, Vec2, Vec3, Vec4, World,
};

#[test]
fn primitive_and_string_deterministic_hashing_is_stable_and_collision_free() {
    assert_eq!(true.deterministic_digest(), true.deterministic_digest());
    assert_ne!(true.deterministic_digest(), false.deterministic_digest());
    assert_ne!(0_u8.deterministic_digest(), 1_u8.deterministic_digest());
    assert_ne!((-1_i8).deterministic_digest(), 1_i8.deterministic_digest());
    assert_ne!(10_u16.deterministic_digest(), 11_u16.deterministic_digest());
    assert_ne!(
        (-10_i16).deterministic_digest(),
        10_i16.deterministic_digest()
    );
    assert_ne!(
        100_u32.deterministic_digest(),
        101_u32.deterministic_digest()
    );
    assert_ne!(
        (-100_i32).deterministic_digest(),
        100_i32.deterministic_digest()
    );
    assert_ne!(
        1000_u64.deterministic_digest(),
        1001_u64.deterministic_digest()
    );
    assert_ne!(
        (-1000_i64).deterministic_digest(),
        1000_i64.deterministic_digest()
    );
    assert_ne!(1_u128.deterministic_digest(), 2_u128.deterministic_digest());
    assert_ne!(
        (-1_i128).deterministic_digest(),
        1_i128.deterministic_digest()
    );
    assert_ne!(
        42_usize.deterministic_digest(),
        43_usize.deterministic_digest()
    );
    assert_ne!(
        (-42_isize).deterministic_digest(),
        42_isize.deterministic_digest()
    );
    assert_ne!('a'.deterministic_digest(), 'b'.deterministic_digest());

    let s = String::from("unbound-engine");
    assert_eq!(
        s.deterministic_digest(),
        "unbound-engine".deterministic_digest()
    );
    assert_ne!(
        ("foo", "bar").deterministic_digest(),
        ("fo", "obar").deterministic_digest()
    );
    assert_ne!(
        ("", "abc").deterministic_digest(),
        ("abc", "").deterministic_digest()
    );
}

#[test]
fn float_normalization_collapses_negative_zero_and_all_nan_payloads() {
    assert_eq!(
        0.0_f32.deterministic_digest(),
        (-0.0_f32).deterministic_digest()
    );
    assert_eq!(
        f32::NAN.deterministic_digest(),
        f32::from_bits(0xFFC0_ABCD).deterministic_digest()
    );
    assert_eq!(
        f32::from_bits(0x7FC0_0001).deterministic_digest(),
        f32::from_bits(0x7FA0_0002).deterministic_digest()
    );
    assert_ne!(
        f32::INFINITY.deterministic_digest(),
        f32::NEG_INFINITY.deterministic_digest()
    );

    assert_eq!(
        0.0_f64.deterministic_digest(),
        (-0.0_f64).deterministic_digest()
    );
    assert_eq!(
        f64::NAN.deterministic_digest(),
        f64::from_bits(0xFFF8_0000_DEAD_BEEF).deterministic_digest()
    );
    assert_ne!(
        f64::INFINITY.deterministic_digest(),
        f64::NEG_INFINITY.deterministic_digest()
    );
}

#[test]
fn option_slice_vec_and_btree_prevent_prefix_collisions_and_preserve_order_invariance() {
    assert_ne!(
        None::<u64>.deterministic_digest(),
        Some(0_u64).deterministic_digest()
    );
    assert_ne!(
        Some(None::<u32>).deterministic_digest(),
        None::<Option<u32>>.deterministic_digest()
    );
    assert_eq!(
        Some(42_u32).deterministic_digest(),
        Some(42_u32).deterministic_digest()
    );

    let vec_a = vec![1_u32, 2, 3];
    let slice_a: &[u32] = &[1, 2, 3];
    let array_a: [u32; 3] = [1, 2, 3];
    assert_eq!(vec_a.deterministic_digest(), slice_a.deterministic_digest());
    assert_eq!(vec_a.deterministic_digest(), array_a.deterministic_digest());

    assert_ne!(
        (vec!["a", "bc"], vec!["d"]).deterministic_digest(),
        (vec!["a"], vec!["bc", "d"]).deterministic_digest()
    );

    let mut map_forward = BTreeMap::new();
    for i in 0_u32..16 {
        map_forward.insert(format!("key_{i:02}"), (i as f32) * 0.25);
    }
    let mut map_reverse = BTreeMap::new();
    for i in (0_u32..16).rev() {
        map_reverse.insert(format!("key_{i:02}"), (i as f32) * 0.25);
    }
    assert_eq!(
        map_forward.deterministic_digest(),
        map_reverse.deterministic_digest()
    );

    let mut set_forward = BTreeSet::new();
    let mut set_reverse = BTreeSet::new();
    for i in 0_u64..16 {
        set_forward.insert(i * 3);
        set_reverse.insert((15 - i) * 3);
    }
    assert_eq!(
        set_forward.deterministic_digest(),
        set_reverse.deterministic_digest()
    );
}

#[test]
fn glam_transform_and_entity_hash_consistently() {
    let v2_a = Vec2::new(0.0, -0.0);
    let v2_b = Vec2::new(-0.0, 0.0);
    assert_eq!(v2_a.deterministic_digest(), v2_b.deterministic_digest());

    let v3_a = Vec3::new(1.0, 2.0, -0.0);
    let v3_b = Vec3::new(1.0, 2.0, 0.0);
    assert_eq!(v3_a.deterministic_digest(), v3_b.deterministic_digest());

    let v4_a = Vec4::new(1.0, -0.0, 3.0, f32::NAN);
    let v4_b = Vec4::new(1.0, 0.0, 3.0, f32::from_bits(0xFFC0_9999));
    assert_eq!(v4_a.deterministic_digest(), v4_b.deterministic_digest());

    let q_a = Quat::from_xyzw(0.0, -0.0, 0.0, 1.0);
    let q_b = Quat::IDENTITY;
    assert_eq!(q_a.deterministic_digest(), q_b.deterministic_digest());

    let m3_a = Mat3::from_scale(Vec2::new(2.0, 3.0));
    let m3_b = Mat3::from_scale(Vec2::new(2.0, 4.0));
    assert_ne!(m3_a.deterministic_digest(), m3_b.deterministic_digest());

    let m4_a = Mat4::from_translation(Vec3::new(1.0, -0.0, 3.0));
    let m4_b = Mat4::from_translation(Vec3::new(1.0, 0.0, 3.0));
    assert_eq!(m4_a.deterministic_digest(), m4_b.deterministic_digest());

    let tf_a = Transform::from_xyz(3.0, -0.0, 9.0)
        .with_rotation(Quat::from_rotation_y(0.75))
        .with_scale(Vec3::new(1.0, 2.0, 3.0));
    let tf_b = Transform::from_xyz(3.0, 0.0, 9.0)
        .with_rotation(Quat::from_rotation_y(0.75))
        .with_scale(Vec3::new(1.0, 2.0, 3.0));
    assert_eq!(tf_a.deterministic_digest(), tf_b.deterministic_digest());
    assert_eq!(
        GlobalTransform::from_transform(tf_a).deterministic_digest(),
        tf_a.deterministic_digest()
    );
    assert_eq!(
        PreviousTransform(tf_a).deterministic_digest(),
        tf_a.deterministic_digest()
    );

    let mut world = World::new();
    let e1: Entity = world.spawn((tf_a,));
    let e2: Entity = world.spawn((tf_b,));
    assert_eq!(e1.deterministic_digest(), e1.deterministic_digest());
    assert_ne!(e1.deterministic_digest(), e2.deterministic_digest());

    let mut streamed = Blake3Hasher::new();
    e1.deterministic_hash(&mut streamed);
    tf_a.deterministic_hash(&mut streamed);
    assert_eq!(streamed.finalize(), (e1, tf_a).deterministic_digest());
}

#[test]
fn gameplay_tag_set_and_stat_set_deterministic_hash_tracks_mutations_and_ignores_pie_snapshot() {
    let tag_a = GameplayTag::new("status.buff.haste").expect("tag");
    let tag_b = GameplayTag::new("status.debuff.chill").expect("tag");
    assert_ne!(tag_a.deterministic_digest(), tag_b.deterministic_digest());

    let mut set_a = GameplayTagSet::new();
    set_a.insert(tag_a.clone());
    set_a.insert(tag_b.clone());

    let mut set_b = GameplayTagSet::new();
    set_b.insert(tag_b);
    set_b.insert(tag_a.clone());

    assert_eq!(set_a.deterministic_digest(), set_b.deterministic_digest());
    assert_eq!(set_a.deterministic_digest(), set_a.state_hash());

    set_a.capture_pie_snapshot();
    assert_eq!(set_a.deterministic_digest(), set_b.deterministic_digest());

    let atk = StatId::new("attack").expect("stat");
    let mut stats_a = StatSet::new();
    stats_a.set_base(atk.clone(), 100.0).expect("base");
    let mod_1 =
        StatModifier::permanent(ModifierId::new(1), atk.clone(), ModifierOp::Additive, 25.0)
            .expect("mod1")
            .with_source_tag(tag_a.clone());
    let mod_2 = StatModifier::timed(
        ModifierId::new(2),
        atk.clone(),
        ModifierOp::Multiplicative,
        1.2,
        5.0,
    )
    .expect("mod2");
    stats_a.add_modifier(mod_1.clone()).expect("add1");
    stats_a.add_modifier(mod_2.clone()).expect("add2");

    let mut stats_b = StatSet::new();
    stats_b.set_base(atk, 100.0).expect("base");
    stats_b.add_modifier(mod_2).expect("add2");
    stats_b.add_modifier(mod_1).expect("add1");

    assert_eq!(
        stats_a.deterministic_digest(),
        stats_b.deterministic_digest()
    );

    stats_a.capture_pie_snapshot();
    assert_eq!(
        stats_a.deterministic_digest(),
        stats_b.deterministic_digest()
    );

    let _ = stats_a.tick(1.0).expect("tick");
    assert_ne!(
        stats_a.deterministic_digest(),
        stats_b.deterministic_digest()
    );
}

use unbound_engine_animation::{
    BoneId, BoneImpulseRule, EulerMilliDeg, HIT_REACTION_HASH_DOMAIN, HitImpulseRequest,
    HitReactionConfig, HitReactionImpulseBlender, HitZoneId, PoiseState,
};
use unbound_engine_core::PieParticipant;

fn make_standard_blender(
    cooldown_ms: u32,
    epsilon_mdeg: i32,
    base_impulse_mdeg: i32,
) -> HitReactionImpulseBlender {
    let mut blender = HitReactionImpulseBlender::new(HitReactionConfig::new(
        cooldown_ms,
        epsilon_mdeg,
        base_impulse_mdeg,
    ));
    blender.register_zone_rule(
        HitZoneId(1),
        BoneImpulseRule::new(BoneId(10), 10_000, 6_000, 4_000, 25_000, 5_000),
    );
    blender.register_zone_rule(
        HitZoneId(1),
        BoneImpulseRule::new(BoneId(11), -5_000, 8_000, 2_000, 15_000, 6_000),
    );
    blender.register_zone_rule(
        HitZoneId(2),
        BoneImpulseRule::new(BoneId(12), 12_000, 10_000, 10_000, 30_000, 4_000),
    );
    blender
}

#[test]
fn directional_impulse_clamping_holds_under_repeated_hits_and_negative_limit() {
    let mut blender = make_standard_blender(0, 50, 40_000);
    for _ in 0..20 {
        assert!(blender.trigger_hit(HitImpulseRequest::new(
            HitZoneId(1),
            1_000,
            1_000,
            1_000,
            10_000,
            false,
        )));
    }
    let out = blender.tick(0);
    let spine = out.get(&BoneId(10)).copied().expect("bone 10 active");
    let head = out.get(&BoneId(11)).copied().expect("bone 11 active");
    assert!(spine.pitch.abs() <= 25_000);
    assert!(spine.yaw.abs() <= 25_000);
    assert!(spine.roll.abs() <= 25_000);
    assert_eq!(spine.pitch, 25_000);
    assert!(head.pitch.abs() <= 15_000);
    assert!(head.yaw.abs() <= 15_000);
    assert!(head.roll.abs() <= 15_000);
    assert_eq!(head.pitch, -15_000);

    let mut neg_limit_blender =
        HitReactionImpulseBlender::new(HitReactionConfig::new(0, 10, 40_000));
    neg_limit_blender.register_zone_rule(
        HitZoneId(9),
        BoneImpulseRule::new(BoneId(99), 10_000, 10_000, 10_000, -5_000, 5_000),
    );
    assert!(!neg_limit_blender.trigger_hit(HitImpulseRequest::new(
        HitZoneId(9),
        1_000,
        1_000,
        1_000,
        10_000,
        false,
    )));
    assert_eq!(neg_limit_blender.active_bone_count(), 0);
}

#[test]
fn damping_decays_monotonically_and_evicts_below_epsilon_deadzone() {
    let mut blender = make_standard_blender(0, 200, 20_000);
    assert!(blender.trigger_hit(HitImpulseRequest::new(
        HitZoneId(1),
        0,
        0,
        1_000,
        10_000,
        false,
    )));
    assert_eq!(blender.active_bone_count(), 2);

    let mut prev_abs = blender
        .bone_offset(BoneId(10))
        .expect("bone 10 present")
        .pitch
        .abs();
    assert_eq!(prev_abs, 20_000);

    for _ in 0..120 {
        let out = blender.tick(100);
        if let Some(bone) = out.get(&BoneId(10)) {
            assert!(bone.pitch.abs() <= prev_abs);
            assert!(bone.pitch.abs() >= 200 || bone.yaw.abs() >= 200 || bone.roll.abs() >= 200);
            prev_abs = bone.pitch.abs();
        }
    }

    assert_eq!(blender.active_bone_count(), 0);
    assert!(blender.tick(100).is_empty());
}

#[test]
fn poise_states_intercept_scale_and_allow_pierce() {
    let mut normal = make_standard_blender(0, 50, 40_000);
    let mut armor = make_standard_blender(0, 50, 40_000);
    let mut invuln = make_standard_blender(0, 50, 40_000);

    armor.set_poise(PoiseState::HyperArmor { damp_bps: 7_500 });
    invuln.set_poise(PoiseState::Invulnerable);

    let req = HitImpulseRequest::new(HitZoneId(1), 0, 0, 1_000, 10_000, false);
    assert!(normal.trigger_hit(req));
    assert!(armor.trigger_hit(req));
    assert!(!invuln.trigger_hit(req));
    assert_eq!(invuln.active_bone_count(), 0);

    let normal_pitch = normal.bone_offset(BoneId(10)).expect("normal bone").pitch;
    let armor_pitch = armor.bone_offset(BoneId(10)).expect("armor bone").pitch;
    assert_eq!(normal_pitch, 25_000);
    assert_eq!(armor_pitch, 10_000);

    let pierce_req = HitImpulseRequest::new(HitZoneId(1), 0, 0, 1_000, 10_000, true);
    assert!(invuln.trigger_hit(pierce_req));
    assert_eq!(
        invuln
            .bone_offset(BoneId(10))
            .expect("pierced invuln")
            .pitch,
        25_000
    );

    let mut full_damp = make_standard_blender(0, 50, 40_000);
    full_damp.set_poise(PoiseState::HyperArmor { damp_bps: 10_000 });
    assert!(!full_damp.trigger_hit(req));
    assert_eq!(full_damp.active_bone_count(), 0);
}

#[test]
fn zone_cooldown_debounces_same_zone_without_blocking_other_zones() {
    let mut blender = make_standard_blender(120, 50, 20_000);
    let hit_z1 = HitImpulseRequest::new(HitZoneId(1), 0, 0, 1_000, 5_000, false);
    let hit_z2 = HitImpulseRequest::new(HitZoneId(2), 1_000, 0, 0, 5_000, false);

    assert!(blender.trigger_hit(hit_z1));
    assert_eq!(blender.zone_cooldown_remaining_ms(HitZoneId(1)), 120);
    assert!(!blender.trigger_hit(hit_z1));
    assert!(blender.trigger_hit(hit_z2));

    let _ = blender.tick(60);
    assert_eq!(blender.zone_cooldown_remaining_ms(HitZoneId(1)), 60);
    assert!(!blender.trigger_hit(hit_z1));

    let _ = blender.tick(60);
    assert_eq!(blender.zone_cooldown_remaining_ms(HitZoneId(1)), 0);
    assert!(blender.trigger_hit(hit_z1));
}

#[test]
fn boundary_inputs_are_panic_free_and_side_effect_free() {
    let mut blender = make_standard_blender(100, 50, 30_000);
    let baseline = blender.state_hash();

    assert!(!blender.trigger_hit(HitImpulseRequest::new(HitZoneId(1), 0, 0, 0, 10_000, false,)));
    assert!(!blender.trigger_hit(HitImpulseRequest::new(
        HitZoneId(999),
        1_000,
        0,
        0,
        10_000,
        false,
    )));
    assert!(!blender.trigger_hit(HitImpulseRequest::new(HitZoneId(1), 1_000, 0, 0, 0, false,)));
    assert_eq!(blender.state_hash(), baseline);
    assert!(blender.tick(0).is_empty());
    assert_eq!(blender.state_hash(), baseline);

    assert!(blender.trigger_hit(HitImpulseRequest::new(
        HitZoneId(1),
        i32::MAX,
        i32::MIN,
        i32::MAX,
        u16::MAX,
        true,
    )));
    let before_zero_dt = blender.state_hash();
    let out_zero = blender.tick(0);
    assert!(!out_zero.is_empty());
    assert_eq!(blender.state_hash(), before_zero_dt);

    let out_max_dt = blender.tick(u32::MAX);
    assert!(out_max_dt.is_empty());
    assert_eq!(blender.active_bone_count(), 0);
    assert_eq!(blender.zone_cooldown_remaining_ms(HitZoneId(1)), 0);
}

#[test]
fn deterministic_hash_and_pie_rollback_leave_zero_residue() {
    assert_eq!(
        HIT_REACTION_HASH_DOMAIN,
        b"unbound.animation.hit_reaction_impulse_blender.v1"
    );
    let fresh = make_standard_blender(100, 80, 45_000);
    let fresh_hash = fresh.state_hash();

    let mut run_a = make_standard_blender(100, 80, 45_000);
    let mut run_b = make_standard_blender(100, 80, 45_000);

    run_a.capture_pie_snapshot();
    for step in 0..12u32 {
        let dir_x = if step % 2 == 0 { 800 } else { -600 };
        let dir_z = if step % 3 == 0 { 1_000 } else { -700 };
        let req = HitImpulseRequest::new(HitZoneId(1), dir_x, 300, dir_z, 8_000, false);
        let _ = run_a.trigger_hit(req);
        let _ = run_b.trigger_hit(req);
        let out_a = run_a.tick(50);
        let out_b = run_b.tick(50);
        assert_eq!(out_a, out_b);
        assert_eq!(run_a.state_hash(), run_b.state_hash());
    }

    run_a.set_poise(PoiseState::HyperArmor { damp_bps: 4_000 });
    assert_ne!(run_a.state_hash(), fresh_hash);

    run_a.reset_for_pie();
    assert_eq!(run_a.active_bone_count(), 0);
    assert_eq!(run_a.poise(), PoiseState::Normal);
    assert_eq!(run_a.zone_cooldown_remaining_ms(HitZoneId(1)), 0);
    assert_eq!(run_a.state_hash(), fresh_hash);

    run_a.set_poise(PoiseState::Invulnerable);
    run_a.restore_pie_snapshot();
    assert_eq!(run_a.state_hash(), fresh_hash);
    assert_eq!(PieParticipant::state_hash(&run_a), fresh_hash);
    assert_eq!(run_a.bone_offset(BoneId(10)), None);
    assert_eq!(EulerMilliDeg::zero(), EulerMilliDeg::new(0, 0, 0));
}

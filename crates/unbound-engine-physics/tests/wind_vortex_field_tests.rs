use unbound_engine_core::pie::PieParticipant;
use unbound_engine_physics::wind_vortex_field::{
    FalloffModel, FieldSampleResult, ForceFieldEmitter, ForceFieldKind, MAX_FORCE_FIELDS, Vec3Mm,
    WIND_VORTEX_FIELD_HASH_DOMAIN, WindVortexField, WindVortexFieldError, evaluate_falloff_bps,
    evaluate_gust_multiplier_bps, isqrt_u128,
};

fn make_wind(
    field_id: u64,
    origin_mm: Vec3Mm,
    radius_mm: i64,
    dir_bps: [i32; 3],
    strength: i64,
    falloff: FalloffModel,
) -> ForceFieldEmitter {
    ForceFieldEmitter {
        field_id,
        origin_mm,
        radius_mm,
        layer_mask: 0b0001,
        enabled: true,
        falloff,
        kind: ForceFieldKind::DirectionalWind { dir_bps, strength },
        gust_phase_ms: 0,
        gust_period_ms: 0,
        gust_amplitude_bps: 0,
    }
}

#[test]
fn directional_wind_constant_linear_and_inverse_square_falloff() {
    let mut field = WindVortexField::default();
    field
        .register_field(make_wind(
            1,
            Vec3Mm::ZERO,
            10_000,
            [10_000, 0, 0],
            1_000,
            FalloffModel::Constant,
        ))
        .expect("register constant wind");

    let at_origin = field.sample_force(Vec3Mm::ZERO, 0b0001);
    assert_eq!(at_origin.net_force, Vec3Mm::new(1_000, 0, 0));
    assert_eq!(at_origin.contributing_fields, 1);
    assert!(!at_origin.clamped);

    let at_edge = field.sample_force(Vec3Mm::new(10_000, 0, 0), 0b0001);
    assert_eq!(at_edge.net_force, Vec3Mm::new(1_000, 0, 0));
    assert_eq!(at_edge.contributing_fields, 1);

    let outside = field.sample_force(Vec3Mm::new(10_001, 0, 0), 0b0001);
    assert_eq!(outside, FieldSampleResult::default());

    let mut linear = WindVortexField::default();
    linear
        .register_field(make_wind(
            1,
            Vec3Mm::ZERO,
            10_000,
            [0, 10_000, 0],
            2_000,
            FalloffModel::Linear,
        ))
        .expect("register linear wind");
    assert_eq!(
        linear.sample_force(Vec3Mm::ZERO, 0b0001).net_force,
        Vec3Mm::new(0, 2_000, 0)
    );
    assert_eq!(
        linear
            .sample_force(Vec3Mm::new(5_000, 0, 0), 0b0001)
            .net_force,
        Vec3Mm::new(0, 1_000, 0)
    );
    assert_eq!(
        linear
            .sample_force(Vec3Mm::new(10_000, 0, 0), 0b0001)
            .net_force,
        Vec3Mm::ZERO
    );

    let mut inv_sq = WindVortexField::default();
    inv_sq
        .register_field(make_wind(
            1,
            Vec3Mm::ZERO,
            20_000,
            [0, 0, -10_000],
            4_000,
            FalloffModel::InverseSquareClamped {
                core_radius_mm: 2_000,
            },
        ))
        .expect("register inverse square wind");
    assert_eq!(
        inv_sq
            .sample_force(Vec3Mm::new(1_000, 0, 0), 0b0001)
            .net_force,
        Vec3Mm::new(0, 0, -4_000)
    );
    assert_eq!(
        inv_sq
            .sample_force(Vec3Mm::new(4_000, 0, 0), 0b0001)
            .net_force,
        Vec3Mm::new(0, 0, -1_000)
    );
    assert_eq!(
        inv_sq
            .sample_force(Vec3Mm::new(8_000, 0, 0), 0b0001)
            .net_force,
        Vec3Mm::new(0, 0, -250)
    );
}

#[test]
fn radial_pulse_repulsion_attraction_and_origin_safety() {
    let mut field = WindVortexField::default();
    field
        .register_field(ForceFieldEmitter {
            field_id: 10,
            origin_mm: Vec3Mm::new(1_000, 2_000, 3_000),
            radius_mm: 5_000,
            layer_mask: 0b0010,
            enabled: true,
            falloff: FalloffModel::Constant,
            kind: ForceFieldKind::RadialPulse { strength: 5_000 },
            gust_phase_ms: 0,
            gust_period_ms: 0,
            gust_amplitude_bps: 0,
        })
        .expect("register radial repulsor");

    let push_x = field.sample_force(Vec3Mm::new(4_000, 2_000, 3_000), 0b0010);
    assert_eq!(push_x.net_force, Vec3Mm::new(5_000, 0, 0));
    assert_eq!(push_x.contributing_fields, 1);

    let at_center = field.sample_force(Vec3Mm::new(1_000, 2_000, 3_000), 0b0010);
    assert_eq!(at_center.net_force, Vec3Mm::ZERO);
    assert_eq!(at_center.contributing_fields, 1);

    field
        .upsert_field(ForceFieldEmitter {
            field_id: 10,
            origin_mm: Vec3Mm::ZERO,
            radius_mm: 10_000,
            layer_mask: 0b0010,
            enabled: true,
            falloff: FalloffModel::Constant,
            kind: ForceFieldKind::RadialPulse { strength: -3_000 },
            gust_phase_ms: 0,
            gust_period_ms: 0,
            gust_amplitude_bps: 0,
        })
        .expect("upsert radial attractor");

    let pull = field.sample_force(Vec3Mm::new(0, 6_000, 0), 0b0010);
    assert_eq!(pull.net_force, Vec3Mm::new(0, -3_000, 0));
}

#[test]
fn vortex_tangential_inward_and_updraft_components_follow_right_hand_rule() {
    let mut field = WindVortexField::default();
    field
        .register_field(ForceFieldEmitter {
            field_id: 7,
            origin_mm: Vec3Mm::ZERO,
            radius_mm: 10_000,
            layer_mask: u32::MAX,
            enabled: true,
            falloff: FalloffModel::Constant,
            kind: ForceFieldKind::Vortex {
                axis_bps: [0, 10_000, 0],
                tangential_strength: 1_200,
                inward_strength: 800,
                updraft_strength: 500,
            },
            gust_phase_ms: 0,
            gust_period_ms: 0,
            gust_amplitude_bps: 0,
        })
        .expect("register vortex");

    let sample_pos_x = field.sample_force(Vec3Mm::new(3_000, 1_500, 0), 1);
    assert_eq!(sample_pos_x.net_force, Vec3Mm::new(-800, 500, -1_200));
    assert_eq!(sample_pos_x.contributing_fields, 1);

    let sample_pos_z = field.sample_force(Vec3Mm::new(0, 0, 3_000), 1);
    assert_eq!(sample_pos_z.net_force, Vec3Mm::new(1_200, 500, -800));

    let on_axis = field.sample_force(Vec3Mm::new(0, 4_000, 0), 1);
    assert_eq!(on_axis.net_force, Vec3Mm::new(0, 500, 0));
    assert_eq!(on_axis.contributing_fields, 1);
}

#[test]
fn layer_mask_enabled_flag_superposition_and_magnitude_clamping() {
    let mut field = WindVortexField::try_new(1_000).expect("valid max net force");
    assert_eq!(
        WindVortexField::try_new(-1).err(),
        Some(WindVortexFieldError::NegativeMaxForceMagnitude(-1))
    );

    let mut e1 = make_wind(
        20,
        Vec3Mm::ZERO,
        5_000,
        [10_000, 0, 0],
        800,
        FalloffModel::Constant,
    );
    e1.layer_mask = 0b0001;

    let mut e2 = make_wind(
        10,
        Vec3Mm::ZERO,
        5_000,
        [10_000, 0, 0],
        700,
        FalloffModel::Constant,
    );
    e2.layer_mask = 0b0011;

    let mut e3 = make_wind(
        30,
        Vec3Mm::ZERO,
        5_000,
        [0, 10_000, 0],
        900,
        FalloffModel::Constant,
    );
    e3.layer_mask = 0b0100;
    e3.enabled = false;

    field.register_field(e1).expect("register e1");
    field.register_field(e2).expect("register e2");
    field.register_field(e3).expect("register e3");

    let mask_1 = field.sample_force(Vec3Mm::ZERO, 0b0001);
    assert_eq!(mask_1.contributing_fields, 2);
    assert!(mask_1.clamped);
    assert_eq!(mask_1.net_force, Vec3Mm::new(1_000, 0, 0));

    let mask_2 = field.sample_force(Vec3Mm::ZERO, 0b0010);
    assert_eq!(mask_2.contributing_fields, 1);
    assert!(!mask_2.clamped);
    assert_eq!(mask_2.net_force, Vec3Mm::new(700, 0, 0));

    let mask_4_disabled = field.sample_force(Vec3Mm::ZERO, 0b0100);
    assert_eq!(mask_4_disabled, FieldSampleResult::default());

    field.set_field_enabled(30, true).expect("enable e3");
    let mask_4_enabled = field.sample_force(Vec3Mm::ZERO, 0b0100);
    assert_eq!(mask_4_enabled.net_force, Vec3Mm::new(0, 900, 0));
    assert!(!mask_4_enabled.clamped);

    assert_eq!(
        field.set_field_enabled(999, true),
        Err(WindVortexFieldError::UnknownFieldId(999))
    );
}

#[test]
fn gust_triangle_wave_modulation_and_phase_offset_are_deterministic() {
    let mut field = WindVortexField::default();
    field
        .register_field(ForceFieldEmitter {
            field_id: 1,
            origin_mm: Vec3Mm::ZERO,
            radius_mm: 10_000,
            layer_mask: 1,
            enabled: true,
            falloff: FalloffModel::Constant,
            kind: ForceFieldKind::DirectionalWind {
                dir_bps: [10_000, 0, 0],
                strength: 1_000,
            },
            gust_phase_ms: 250,
            gust_period_ms: 1_000,
            gust_amplitude_bps: 4_000,
        })
        .expect("register gust wind");

    assert_eq!(field.sample_force(Vec3Mm::ZERO, 1).net_force.x, 1_400);
    field.advance_time_ms(250);
    assert_eq!(field.sample_force(Vec3Mm::ZERO, 1).net_force.x, 1_000);
    field.advance_time_ms(250);
    assert_eq!(field.sample_force(Vec3Mm::ZERO, 1).net_force.x, 600);
    field.advance_time_ms(250);
    assert_eq!(field.sample_force(Vec3Mm::ZERO, 1).net_force.x, 1_000);
    field.advance_time_ms(250);
    assert_eq!(field.sample_force(Vec3Mm::ZERO, 1).net_force.x, 1_400);
}

#[test]
fn capacity_limit_and_duplicate_id_guards_enforced() {
    let mut field = WindVortexField::default();
    for id in 0..MAX_FORCE_FIELDS as u64 {
        field
            .register_field(make_wind(
                id,
                Vec3Mm::ZERO,
                1_000,
                [10_000, 0, 0],
                10,
                FalloffModel::Constant,
            ))
            .expect("register within capacity");
    }
    assert_eq!(field.len(), MAX_FORCE_FIELDS);

    assert_eq!(
        field.register_field(make_wind(
            0,
            Vec3Mm::ZERO,
            1_000,
            [10_000, 0, 0],
            10,
            FalloffModel::Constant,
        )),
        Err(WindVortexFieldError::DuplicateFieldId(0))
    );

    assert_eq!(
        field.register_field(make_wind(
            MAX_FORCE_FIELDS as u64,
            Vec3Mm::ZERO,
            1_000,
            [10_000, 0, 0],
            10,
            FalloffModel::Constant,
        )),
        Err(WindVortexFieldError::CapacityExceeded {
            max_fields: MAX_FORCE_FIELDS,
        })
    );

    let replaced = field
        .upsert_field(make_wind(
            5,
            Vec3Mm::ZERO,
            1_000,
            [0, 10_000, 0],
            20,
            FalloffModel::Constant,
        ))
        .expect("upsert existing id succeeds at capacity");
    assert!(replaced.is_some());
    assert_eq!(field.len(), MAX_FORCE_FIELDS);

    assert!(field.remove_field(5).is_some());
    assert_eq!(field.len(), MAX_FORCE_FIELDS - 1);
}

#[test]
fn zero_panic_under_extreme_i64_coordinates_forces_and_degenerate_inputs() {
    let mut field = WindVortexField::new(i64::MAX);

    let cases = [
        ForceFieldEmitter {
            field_id: 1,
            origin_mm: Vec3Mm::new(i64::MIN, i64::MIN, i64::MIN),
            radius_mm: i64::MAX,
            layer_mask: u32::MAX,
            enabled: true,
            falloff: FalloffModel::InverseSquareClamped {
                core_radius_mm: i64::MIN,
            },
            kind: ForceFieldKind::RadialPulse { strength: i64::MAX },
            gust_phase_ms: u64::MAX,
            gust_period_ms: 0,
            gust_amplitude_bps: u16::MAX,
        },
        ForceFieldEmitter {
            field_id: 2,
            origin_mm: Vec3Mm::new(i64::MAX, i64::MAX, i64::MAX),
            radius_mm: i64::MAX,
            layer_mask: u32::MAX,
            enabled: true,
            falloff: FalloffModel::Linear,
            kind: ForceFieldKind::DirectionalWind {
                dir_bps: [i32::MAX, i32::MIN, i32::MAX],
                strength: i64::MIN,
            },
            gust_phase_ms: u64::MAX,
            gust_period_ms: u64::MAX,
            gust_amplitude_bps: u16::MAX,
        },
        ForceFieldEmitter {
            field_id: 3,
            origin_mm: Vec3Mm::ZERO,
            radius_mm: 0,
            layer_mask: u32::MAX,
            enabled: true,
            falloff: FalloffModel::Constant,
            kind: ForceFieldKind::DirectionalWind {
                dir_bps: [0, 0, 0],
                strength: i64::MAX,
            },
            gust_phase_ms: 0,
            gust_period_ms: 1,
            gust_amplitude_bps: u16::MAX,
        },
        ForceFieldEmitter {
            field_id: 4,
            origin_mm: Vec3Mm::ZERO,
            radius_mm: -1_000,
            layer_mask: u32::MAX,
            enabled: true,
            falloff: FalloffModel::Linear,
            kind: ForceFieldKind::Vortex {
                axis_bps: [0, 0, 0],
                tangential_strength: i64::MAX,
                inward_strength: i64::MIN,
                updraft_strength: i64::MAX,
            },
            gust_phase_ms: 0,
            gust_period_ms: 0,
            gust_amplitude_bps: 0,
        },
        ForceFieldEmitter {
            field_id: 5,
            origin_mm: Vec3Mm::ZERO,
            radius_mm: i64::MAX,
            layer_mask: u32::MAX,
            enabled: true,
            falloff: FalloffModel::InverseSquareClamped { core_radius_mm: 0 },
            kind: ForceFieldKind::Vortex {
                axis_bps: [i32::MAX, i32::MAX, i32::MAX],
                tangential_strength: i64::MAX,
                inward_strength: i64::MAX,
                updraft_strength: i64::MAX,
            },
            gust_phase_ms: u64::MAX,
            gust_period_ms: 3,
            gust_amplitude_bps: u16::MAX,
        },
    ];

    for emitter in cases {
        field
            .register_field(emitter)
            .expect("register extreme emitter");
    }

    let probe_points = [
        Vec3Mm::ZERO,
        Vec3Mm::new(i64::MAX, i64::MAX, i64::MAX),
        Vec3Mm::new(i64::MIN, i64::MIN, i64::MIN),
        Vec3Mm::new(i64::MAX, i64::MIN, 0),
        Vec3Mm::new(1, -1, 1),
    ];

    for time_ms in [0_u64, 1, 2, u64::MAX - 1, u64::MAX] {
        field.set_time_ms(time_ms);
        for pos in probe_points {
            let _ = field.sample_force(pos, u32::MAX);
        }
    }

    field.set_max_net_force_magnitude(0);
    let clamped_zero = field.sample_force(Vec3Mm::new(100, 200, 300), u32::MAX);
    assert_eq!(clamped_zero.net_force, Vec3Mm::ZERO);

    assert_eq!(isqrt_u128(0), 0);
    assert_eq!(evaluate_falloff_bps(FalloffModel::Linear, 0, 0), 0);
    assert_eq!(
        evaluate_gust_multiplier_bps(u64::MAX, u64::MAX, 1, u16::MAX),
        10_000
    );
}

#[test]
fn insertion_order_independence_state_hash_and_pie_zero_residue() {
    assert_eq!(
        WIND_VORTEX_FIELD_HASH_DOMAIN,
        b"unbound.physics.wind_vortex_field.v1"
    );

    let baseline = WindVortexField::new(50_000);
    let baseline_hash = baseline.state_hash();

    let e_a = make_wind(
        100,
        Vec3Mm::new(100, 200, 300),
        5_000,
        [10_000, 0, 0],
        1_500,
        FalloffModel::Linear,
    );
    let e_b = ForceFieldEmitter {
        field_id: 2,
        origin_mm: Vec3Mm::new(-200, 0, 100),
        radius_mm: 8_000,
        layer_mask: 0b0011,
        enabled: true,
        falloff: FalloffModel::InverseSquareClamped {
            core_radius_mm: 500,
        },
        kind: ForceFieldKind::Vortex {
            axis_bps: [0, 10_000, 0],
            tangential_strength: 900,
            inward_strength: 300,
            updraft_strength: 400,
        },
        gust_phase_ms: 100,
        gust_period_ms: 2_000,
        gust_amplitude_bps: 2_000,
    };

    let mut field_1 = WindVortexField::new(50_000);
    field_1.register_field(e_a).expect("register a");
    field_1.register_field(e_b).expect("register b");
    field_1.advance_time_ms(350);

    let mut field_2 = WindVortexField::new(50_000);
    field_2.register_field(e_b).expect("register b");
    field_2.register_field(e_a).expect("register a");
    field_2.advance_time_ms(350);

    assert_eq!(field_1.state_hash(), field_2.state_hash());
    assert_eq!(field_1.state_hash_hex(), field_2.state_hash_hex());
    assert_eq!(
        field_1.sample_batch(&[
            (Vec3Mm::new(50, 100, 50), 0b0001),
            (Vec3Mm::new(-100, 0, 200), 0b0010),
        ]),
        field_2.sample_batch(&[
            (Vec3Mm::new(50, 100, 50), 0b0001),
            (Vec3Mm::new(-100, 0, 200), 0b0010),
        ])
    );

    let populated_hash = field_1.state_hash();
    assert_ne!(populated_hash, baseline_hash);

    assert_eq!(field_1.participant_name(), "physics.wind_vortex_field");
    field_1.capture_pie_snapshot();

    field_1.advance_time_ms(9_999);
    field_1.set_max_net_force_magnitude(123);
    field_1
        .register_field(make_wind(
            999,
            Vec3Mm::ZERO,
            1_000,
            [0, 0, 10_000],
            500,
            FalloffModel::Constant,
        ))
        .expect("register transient pie field");
    assert_ne!(field_1.state_hash(), populated_hash);

    field_1.restore_pie_snapshot();
    assert_eq!(field_1.state_hash(), populated_hash);

    field_1.reset_for_pie();
    assert!(field_1.is_empty());
    assert_eq!(field_1.sim_time_ms(), 0);
    assert_eq!(field_1.max_net_force_magnitude(), 50_000);
    assert_eq!(field_1.state_hash(), baseline_hash);

    field_1.register_field(e_a).expect("re-register");
    field_1.advance_time_ms(42);
    field_1.reset_pie_state();
    assert_eq!(PieParticipant::state_hash(&field_1), baseline_hash);
}

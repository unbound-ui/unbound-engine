use unbound_engine_core::PieParticipant;
use unbound_engine_core::math::Vec2;
use unbound_engine_nav::{
    ChannelValueRange, DiffusionNeighborhood, GridCoord, GridRect, INFLUENCE_SCALE,
    InfluenceChannelConfig, InfluenceChannelId, InfluenceEmitter, InfluenceEmitterId,
    InfluenceEmitterShape, MAX_INFLUENCE_RADIUS_CELLS, MAX_INFLUENCE_VALUE, MAX_QUERY_WEIGHT,
    MIN_INFLUENCE_VALUE, MIN_QUERY_WEIGHT, TacticalInfluenceError, TacticalInfluenceGrid,
    TacticalQuerySpec,
};

#[test]
fn tactical_influence_multi_channel_cover_scoring_and_wall_occlusion() {
    let mut grid = TacticalInfluenceGrid::new(16, 12)
        .unwrap_or_else(|err| panic!("failed to create grid: {err}"));

    let threat_cfg = InfluenceChannelConfig::new(DiffusionNeighborhood::EightWay, 3_500, 1_500)
        .unwrap_or_else(|err| panic!("invalid threat config: {err}"));
    let fire_cfg = InfluenceChannelConfig::new(DiffusionNeighborhood::FourWay, 2_000, 2_500)
        .unwrap_or_else(|err| panic!("invalid fire config: {err}"));
    let cover_cfg = InfluenceChannelConfig::new(DiffusionNeighborhood::FourWay, 0, 0)
        .unwrap_or_else(|err| panic!("invalid cover config: {err}"));

    grid.register_channel(InfluenceChannelId::THREAT, threat_cfg)
        .unwrap_or_else(|err| panic!("register threat failed: {err}"));
    grid.register_channel(InfluenceChannelId::FIRE_COVERAGE, fire_cfg)
        .unwrap_or_else(|err| panic!("register fire failed: {err}"));
    grid.register_channel(InfluenceChannelId::COVER, cover_cfg)
        .unwrap_or_else(|err| panic!("register cover failed: {err}"));

    let cover_wall = GridRect::new(GridCoord::new(8, 3), GridCoord::new(8, 8))
        .unwrap_or_else(|err| panic!("invalid wall rect: {err}"));
    assert_eq!(
        grid.fill_blocked_rect(cover_wall, true)
            .unwrap_or_else(|err| panic!("fill wall failed: {err}")),
        6
    );

    for y in 4..=7 {
        grid.set_cell_value(
            InfluenceChannelId::COVER,
            GridCoord::new(9, y),
            INFLUENCE_SCALE,
        )
        .unwrap_or_else(|err| panic!("set cover failed: {err}"));
        grid.set_cell_value(
            InfluenceChannelId::COVER,
            GridCoord::new(7, y),
            INFLUENCE_SCALE,
        )
        .unwrap_or_else(|err| panic!("set exposed cover failed: {err}"));
    }

    let enemy_threat = InfluenceEmitter::new(
        InfluenceEmitterId::new(10),
        InfluenceChannelId::THREAT,
        GridCoord::new(4, 5),
        INFLUENCE_SCALE,
        InfluenceEmitterShape::circle(6)
            .unwrap_or_else(|err| panic!("invalid circle shape: {err}")),
    )
    .unwrap_or_else(|err| panic!("invalid threat emitter: {err}"));

    let enemy_fire_cone = InfluenceEmitter::new(
        InfluenceEmitterId::new(20),
        InfluenceChannelId::FIRE_COVERAGE,
        GridCoord::new(3, 5),
        2 * INFLUENCE_SCALE,
        InfluenceEmitterShape::cone_from_vec2(
            10,
            Vec2::new(1.0, 0.0),
            std::f32::consts::FRAC_1_SQRT_2,
        )
        .unwrap_or_else(|err| panic!("invalid cone shape: {err}")),
    )
    .unwrap_or_else(|err| panic!("invalid cone emitter: {err}"));

    grid.upsert_emitter(enemy_threat)
        .unwrap_or_else(|err| panic!("upsert threat failed: {err}"));
    grid.upsert_emitter(enemy_fire_cone)
        .unwrap_or_else(|err| panic!("upsert fire cone failed: {err}"));

    grid.step_ticks(4);

    let exposed_fire = grid
        .cell_value(InfluenceChannelId::FIRE_COVERAGE, GridCoord::new(7, 5))
        .unwrap_or(0);
    let sheltered_fire = grid
        .cell_value(InfluenceChannelId::FIRE_COVERAGE, GridCoord::new(9, 5))
        .unwrap_or(0);
    assert!(
        exposed_fire > sheltered_fire,
        "sheltered cell behind wall must have strictly lower fire coverage: exposed={exposed_fire}, sheltered={sheltered_fire}"
    );

    let spec = TacticalQuerySpec::new(4)
        .with_weight(InfluenceChannelId::COVER, 20_000)
        .unwrap_or_else(|err| panic!("cover weight failed: {err}"))
        .with_weight(InfluenceChannelId::THREAT, -15_000)
        .unwrap_or_else(|err| panic!("threat weight failed: {err}"))
        .with_weight(InfluenceChannelId::FIRE_COVERAGE, -15_000)
        .unwrap_or_else(|err| panic!("fire weight failed: {err}"))
        .with_channel_bound(
            InfluenceChannelId::COVER,
            ChannelValueRange::at_least(INFLUENCE_SCALE),
        );

    let result = grid
        .query_top_k(&spec)
        .unwrap_or_else(|err| panic!("query_top_k failed: {err}"));
    assert_eq!(result.candidates.len(), 4);
    for candidate in &result.candidates {
        assert_eq!(
            candidate.coord.x, 9,
            "top-4 cover positions must all lie behind the protective wall: {candidate:?}"
        );
    }

    let sheltered_region = GridRect::new(GridCoord::new(9, 4), GridCoord::new(9, 7))
        .unwrap_or_else(|err| panic!("invalid region: {err}"));
    let exposed_region = GridRect::new(GridCoord::new(7, 4), GridCoord::new(7, 7))
        .unwrap_or_else(|err| panic!("invalid region: {err}"));

    let sheltered_stats = grid
        .query_weighted_region_stats(&spec, sheltered_region)
        .unwrap_or_else(|err| panic!("sheltered stats failed: {err}"));
    let exposed_stats = grid
        .query_weighted_region_stats(&spec, exposed_region)
        .unwrap_or_else(|err| panic!("exposed stats failed: {err}"));
    assert_eq!(sheltered_stats.sample_count, 4);
    assert_eq!(exposed_stats.sample_count, 4);
    assert!(
        sheltered_stats.mean > exposed_stats.mean,
        "sheltered region mean ({}) must exceed exposed region mean ({})",
        sheltered_stats.mean,
        exposed_stats.mean
    );

    let cover_stats = grid
        .query_region_stats(InfluenceChannelId::COVER, sheltered_region, true)
        .unwrap_or_else(|err| panic!("cover stats failed: {err}"));
    assert_eq!(cover_stats.sample_count, 4);
    assert_eq!(cover_stats.mean, INFLUENCE_SCALE);
    assert_eq!(cover_stats.min_value, Some(INFLUENCE_SCALE));
    assert_eq!(cover_stats.max_value, Some(INFLUENCE_SCALE));
    assert_eq!(cover_stats.min_coord, Some(GridCoord::new(9, 4)));
    assert_eq!(cover_stats.max_coord, Some(GridCoord::new(9, 4)));

    let wall_stats = grid
        .query_region_stats(InfluenceChannelId::COVER, cover_wall, true)
        .unwrap_or_else(|err| panic!("wall stats failed: {err}"));
    assert_eq!(wall_stats.sample_count, 0);
    assert_eq!(wall_stats.mean, 0);
    assert_eq!(wall_stats.min_value, None);
    assert_eq!(wall_stats.max_value, None);
}

#[test]
fn tactical_influence_diagonal_wall_blocks_eight_way_corner_leak_and_decay_rates_work() {
    let mut grid = TacticalInfluenceGrid::new(6, 6)
        .unwrap_or_else(|err| panic!("failed to create grid: {err}"));
    let cfg = InfluenceChannelConfig::new(DiffusionNeighborhood::EightWay, 8_000, 0)
        .unwrap_or_else(|err| panic!("invalid config: {err}"));
    grid.register_channel(InfluenceChannelId::THREAT, cfg)
        .unwrap_or_else(|err| panic!("register failed: {err}"));

    for (x, y) in [(1, 0), (0, 1)] {
        grid.set_blocked(GridCoord::new(x, y), true)
            .unwrap_or_else(|err| panic!("set blocked failed: {err}"));
    }
    grid.set_cell_value(
        InfluenceChannelId::THREAT,
        GridCoord::new(0, 0),
        10 * INFLUENCE_SCALE,
    )
    .unwrap_or_else(|err| panic!("set cell failed: {err}"));

    grid.step_ticks(15);

    assert_eq!(
        grid.cell_value(InfluenceChannelId::THREAT, GridCoord::new(1, 1)),
        Some(0),
        "8-way diffusion must not leak diagonally through sealed corner walls"
    );
    assert_eq!(
        grid.cell_value(InfluenceChannelId::THREAT, GridCoord::new(0, 0)),
        Some(10 * INFLUENCE_SCALE),
        "isolated cell with zero decay must retain exact value"
    );

    let full_decay_cfg = InfluenceChannelConfig::new(
        DiffusionNeighborhood::FourWay,
        5_000,
        INFLUENCE_SCALE as u32,
    )
    .unwrap_or_else(|err| panic!("invalid full decay config: {err}"));
    grid.register_channel(InfluenceChannelId::ALLY_PRESENCE, full_decay_cfg)
        .unwrap_or_else(|err| panic!("register ally channel failed: {err}"));
    grid.set_cell_value(
        InfluenceChannelId::ALLY_PRESENCE,
        GridCoord::new(3, 3),
        50_000,
    )
    .unwrap_or_else(|err| panic!("set ally value failed: {err}"));
    grid.step_tick();
    assert_eq!(
        grid.cell_value(InfluenceChannelId::ALLY_PRESENCE, GridCoord::new(3, 3)),
        Some(0)
    );
}

#[test]
fn tactical_influence_top_k_strict_tie_break_order_and_filtering() {
    let mut grid = TacticalInfluenceGrid::new(5, 5)
        .unwrap_or_else(|err| panic!("failed to create grid: {err}"));
    let cfg = InfluenceChannelConfig::new(DiffusionNeighborhood::FourWay, 0, 0)
        .unwrap_or_else(|err| panic!("invalid config: {err}"));
    grid.register_channel(InfluenceChannelId::COVER, cfg)
        .unwrap_or_else(|err| panic!("register cover failed: {err}"));
    grid.register_channel(InfluenceChannelId::THREAT, cfg)
        .unwrap_or_else(|err| panic!("register threat failed: {err}"));

    let high_tier = [
        GridCoord::new(4, 3),
        GridCoord::new(1, 3),
        GridCoord::new(3, 1),
        GridCoord::new(0, 1),
    ];
    for coord in high_tier {
        grid.set_cell_value(InfluenceChannelId::COVER, coord, 8_000)
            .unwrap_or_else(|err| panic!("set high cover failed: {err}"));
    }
    grid.set_cell_value(InfluenceChannelId::COVER, GridCoord::new(2, 2), 12_000)
        .unwrap_or_else(|err| panic!("set top cover failed: {err}"));
    grid.set_cell_value(InfluenceChannelId::THREAT, GridCoord::new(0, 1), 9_000)
        .unwrap_or_else(|err| panic!("set high threat failed: {err}"));

    let spec = TacticalQuerySpec::new(4)
        .with_weight(InfluenceChannelId::COVER, INFLUENCE_SCALE)
        .unwrap_or_else(|err| panic!("weight failed: {err}"))
        .with_channel_bound(
            InfluenceChannelId::THREAT,
            ChannelValueRange::at_most(1_000),
        )
        .with_score_bounds(Some(8_000), None);

    let result = grid
        .query_top_k(&spec)
        .unwrap_or_else(|err| panic!("query_top_k failed: {err}"));
    let coords: Vec<GridCoord> = result.candidates.iter().map(|c| c.coord).collect();
    assert_eq!(
        coords,
        vec![
            GridCoord::new(2, 2),
            GridCoord::new(3, 1),
            GridCoord::new(1, 3),
            GridCoord::new(4, 3),
        ]
    );
    assert_eq!(
        grid.query_hash(&spec)
            .unwrap_or_else(|err| panic!("query_hash failed: {err}")),
        result.query_hash()
    );
    assert_ne!(result.query_hash(), grid.state_hash());
}

#[test]
fn tactical_influence_unordered_emitters_and_dual_run_500_ticks_bit_exact() {
    let emitters = [
        InfluenceEmitter::new(
            InfluenceEmitterId::new(101),
            InfluenceChannelId::THREAT,
            GridCoord::new(4, 4),
            12_000,
            InfluenceEmitterShape::point(),
        )
        .unwrap_or_else(|err| panic!("emitter 101 failed: {err}")),
        InfluenceEmitter::new(
            InfluenceEmitterId::new(205),
            InfluenceChannelId::THREAT,
            GridCoord::new(14, 9),
            18_000,
            InfluenceEmitterShape::circle(5)
                .unwrap_or_else(|err| panic!("circle emitter failed: {err}")),
        )
        .unwrap_or_else(|err| panic!("emitter 205 failed: {err}")),
        InfluenceEmitter::new(
            InfluenceEmitterId::new(309),
            InfluenceChannelId::FIRE_COVERAGE,
            GridCoord::new(2, 11),
            15_000,
            InfluenceEmitterShape::cone(7, 8_000, -6_000, 7_071)
                .unwrap_or_else(|err| panic!("cone emitter failed: {err}")),
        )
        .unwrap_or_else(|err| panic!("emitter 309 failed: {err}")),
        InfluenceEmitter::new(
            InfluenceEmitterId::new(412),
            InfluenceChannelId::ALLY_PRESENCE,
            GridCoord::new(18, 15),
            9_500,
            InfluenceEmitterShape::circle(4)
                .unwrap_or_else(|err| panic!("ally circle failed: {err}")),
        )
        .unwrap_or_else(|err| panic!("emitter 412 failed: {err}")),
    ];

    let spec = TacticalQuerySpec::new(10)
        .with_weight(InfluenceChannelId::ALLY_PRESENCE, 12_000)
        .unwrap_or_else(|err| panic!("ally weight failed: {err}"))
        .with_weight(InfluenceChannelId::THREAT, -10_000)
        .unwrap_or_else(|err| panic!("threat weight failed: {err}"))
        .with_weight(InfluenceChannelId::FIRE_COVERAGE, -8_000)
        .unwrap_or_else(|err| panic!("fire weight failed: {err}"));

    let run_500_ticks = |order: &[usize]| -> ([u8; 32], [u8; 32]) {
        let mut grid = TacticalInfluenceGrid::new(24, 20)
            .unwrap_or_else(|err| panic!("create grid failed: {err}"));
        let threat_cfg = InfluenceChannelConfig::new(DiffusionNeighborhood::EightWay, 3_000, 1_200)
            .unwrap_or_else(|err| panic!("threat cfg failed: {err}"));
        let fire_cfg = InfluenceChannelConfig::new(DiffusionNeighborhood::FourWay, 2_500, 2_000)
            .unwrap_or_else(|err| panic!("fire cfg failed: {err}"));
        let ally_cfg = InfluenceChannelConfig::new(DiffusionNeighborhood::EightWay, 2_000, 1_000)
            .unwrap_or_else(|err| panic!("ally cfg failed: {err}"));

        grid.register_channel(InfluenceChannelId::THREAT, threat_cfg)
            .unwrap_or_else(|err| panic!("register threat failed: {err}"));
        grid.register_channel(InfluenceChannelId::FIRE_COVERAGE, fire_cfg)
            .unwrap_or_else(|err| panic!("register fire failed: {err}"));
        grid.register_channel(InfluenceChannelId::ALLY_PRESENCE, ally_cfg)
            .unwrap_or_else(|err| panic!("register ally failed: {err}"));

        let wall = GridRect::new(GridCoord::new(10, 4), GridCoord::new(10, 14))
            .unwrap_or_else(|err| panic!("wall rect failed: {err}"));
        grid.fill_blocked_rect(wall, true)
            .unwrap_or_else(|err| panic!("fill wall failed: {err}"));

        for &idx in order {
            grid.upsert_emitter(emitters[idx])
                .unwrap_or_else(|err| panic!("upsert emitter failed: {err}"));
        }

        grid.step_ticks(500);
        assert_eq!(grid.tick_count(), 500);
        assert_eq!(grid.decay_step_count(), 500);

        let qhash = grid
            .query_hash(&spec)
            .unwrap_or_else(|err| panic!("query_hash failed: {err}"));
        (grid.state_hash(), qhash)
    };

    let (state_a, query_a) = run_500_ticks(&[0, 1, 2, 3]);
    let (state_b, query_b) = run_500_ticks(&[3, 1, 0, 2]);
    let (state_c, query_c) = run_500_ticks(&[2, 3, 1, 0]);

    assert_eq!(state_a, state_b);
    assert_eq!(state_a, state_c);
    assert_eq!(query_a, query_b);
    assert_eq!(query_a, query_c);
    assert_ne!(state_a, query_a);
}

#[test]
fn tactical_influence_pie_participant_snapshot_reset_and_restore_zero_residue() {
    let mut grid = TacticalInfluenceGrid::new(12, 12)
        .unwrap_or_else(|err| panic!("create grid failed: {err}"));
    let threat_cfg = InfluenceChannelConfig::new(DiffusionNeighborhood::EightWay, 4_000, 1_500)
        .unwrap_or_else(|err| panic!("threat cfg failed: {err}"));
    grid.register_channel(InfluenceChannelId::THREAT, threat_cfg)
        .unwrap_or_else(|err| panic!("register threat failed: {err}"));

    grid.set_blocked(GridCoord::new(6, 6), true)
        .unwrap_or_else(|err| panic!("set blocked failed: {err}"));
    let authored_emitter = InfluenceEmitter::new(
        InfluenceEmitterId::new(1),
        InfluenceChannelId::THREAT,
        GridCoord::new(3, 3),
        INFLUENCE_SCALE,
        InfluenceEmitterShape::circle(3).unwrap_or_else(|err| panic!("circle failed: {err}")),
    )
    .unwrap_or_else(|err| panic!("authored emitter failed: {err}"));
    grid.upsert_emitter(authored_emitter)
        .unwrap_or_else(|err| panic!("upsert authored failed: {err}"));
    grid.step_ticks(5);

    let spec = TacticalQuerySpec::new(5)
        .with_weight(InfluenceChannelId::THREAT, -INFLUENCE_SCALE)
        .unwrap_or_else(|err| panic!("weight failed: {err}"));

    let pre_pie_state = grid.state_hash();
    let pre_pie_query = grid
        .query_hash(&spec)
        .unwrap_or_else(|err| panic!("pre pie query failed: {err}"));
    assert_eq!(
        grid.participant_name(),
        "unbound_engine_nav::tactical_influence"
    );

    grid.capture_pie_snapshot();

    let runtime_emitter = InfluenceEmitter::new(
        InfluenceEmitterId::new(999),
        InfluenceChannelId::THREAT,
        GridCoord::new(9, 9),
        5 * INFLUENCE_SCALE,
        InfluenceEmitterShape::circle(4)
            .unwrap_or_else(|err| panic!("runtime circle failed: {err}")),
    )
    .unwrap_or_else(|err| panic!("runtime emitter failed: {err}"));
    grid.upsert_emitter(runtime_emitter)
        .unwrap_or_else(|err| panic!("upsert runtime failed: {err}"));
    grid.set_blocked(GridCoord::new(2, 2), true)
        .unwrap_or_else(|err| panic!("runtime block failed: {err}"));
    grid.step_ticks(60);

    assert_eq!(grid.emitter_count(), 2);
    assert_eq!(grid.tick_count(), 65);
    assert_eq!(grid.decay_step_count(), 65);
    assert_ne!(grid.state_hash(), pre_pie_state);
    assert_ne!(
        grid.query_hash(&spec)
            .unwrap_or_else(|err| panic!("runtime query failed: {err}")),
        pre_pie_query
    );

    grid.reset_pie_state();
    assert_eq!(grid.emitter_count(), 0);
    assert_eq!(grid.tick_count(), 0);
    assert_eq!(grid.decay_step_count(), 0);
    assert_eq!(
        grid.cell_value(InfluenceChannelId::THREAT, GridCoord::new(3, 3)),
        Some(0)
    );
    assert_eq!(
        grid.cell_value(InfluenceChannelId::THREAT, GridCoord::new(9, 9)),
        Some(0)
    );

    grid.restore_pie_snapshot();
    assert_eq!(grid.state_hash(), pre_pie_state);
    assert_eq!(
        grid.query_hash(&spec)
            .unwrap_or_else(|err| panic!("restored query failed: {err}")),
        pre_pie_query
    );
    assert_eq!(grid.emitter_count(), 1);
    assert!(grid.emitter(InfluenceEmitterId::new(999)).is_none());
    assert_eq!(grid.tick_count(), 5);
    assert_eq!(grid.decay_step_count(), 5);
    assert_eq!(grid.is_blocked(GridCoord::new(6, 6)), Some(true));
    assert_eq!(grid.is_blocked(GridCoord::new(2, 2)), Some(false));
}

#[test]
fn tactical_influence_boundary_defenses_reject_malformed_inputs_without_panic() {
    assert_eq!(
        TacticalInfluenceGrid::new(0, 10).err(),
        Some(TacticalInfluenceError::InvalidDimensions {
            width: 0,
            height: 10,
        })
    );
    assert_eq!(
        TacticalInfluenceGrid::new(10, 0).err(),
        Some(TacticalInfluenceError::InvalidDimensions {
            width: 10,
            height: 0,
        })
    );
    assert!(matches!(
        TacticalInfluenceGrid::new(2048, 2048),
        Err(TacticalInfluenceError::GridTooLarge { .. })
    ));

    assert!(matches!(
        InfluenceChannelConfig::new(
            DiffusionNeighborhood::FourWay,
            INFLUENCE_SCALE as u32 + 1,
            0,
        ),
        Err(TacticalInfluenceError::InvalidRate { .. })
    ));
    assert!(matches!(
        InfluenceChannelConfig::new(
            DiffusionNeighborhood::FourWay,
            0,
            INFLUENCE_SCALE as u32 + 1,
        ),
        Err(TacticalInfluenceError::InvalidRate { .. })
    ));
    assert!(matches!(
        InfluenceChannelConfig::new(DiffusionNeighborhood::FourWay, 0, 0)
            .and_then(|cfg| cfg.with_clamp_range(100, -100)),
        Err(TacticalInfluenceError::InvalidClampRange { .. })
    ));

    assert!(matches!(
        InfluenceEmitterShape::circle(MAX_INFLUENCE_RADIUS_CELLS + 1),
        Err(TacticalInfluenceError::InvalidRadius { .. })
    ));
    assert!(matches!(
        InfluenceEmitterShape::cone(4, 0, 0, 5_000),
        Err(TacticalInfluenceError::InvalidDirection { .. })
    ));
    assert!(matches!(
        InfluenceEmitterShape::cone(4, 10_000, 0, 10_001),
        Err(TacticalInfluenceError::InvalidConeCosine(10_001))
    ));
    assert!(matches!(
        InfluenceEmitterShape::cone_from_vec2(4, Vec2::new(f32::NAN, 0.0), 0.5),
        Err(TacticalInfluenceError::InvalidDirection { .. })
    ));
    assert!(matches!(
        InfluenceEmitterShape::cone_from_vec2(4, Vec2::new(1.0, 0.0), f32::INFINITY),
        Err(TacticalInfluenceError::InvalidConeCosine(_))
    ));

    assert!(matches!(
        InfluenceEmitter::from_f32_strength(
            InfluenceEmitterId::new(1),
            InfluenceChannelId::THREAT,
            GridCoord::new(0, 0),
            f32::NAN,
            InfluenceEmitterShape::point(),
        ),
        Err(TacticalInfluenceError::NonFiniteStrength(_))
    ));
    assert!(matches!(
        InfluenceEmitter::new(
            InfluenceEmitterId::new(1),
            InfluenceChannelId::THREAT,
            GridCoord::new(0, 0),
            MAX_INFLUENCE_VALUE + 1,
            InfluenceEmitterShape::point(),
        ),
        Err(TacticalInfluenceError::StrengthOutOfRange(_))
    ));
    assert!(matches!(
        InfluenceEmitter::new(
            InfluenceEmitterId::new(1),
            InfluenceChannelId::THREAT,
            GridCoord::new(0, 0),
            MIN_INFLUENCE_VALUE - 1,
            InfluenceEmitterShape::point(),
        ),
        Err(TacticalInfluenceError::StrengthOutOfRange(_))
    ));

    assert!(matches!(
        TacticalQuerySpec::new(4).with_weight_f32(InfluenceChannelId::THREAT, f32::NAN),
        Err(TacticalInfluenceError::NonFiniteWeight(_))
    ));
    assert!(matches!(
        TacticalQuerySpec::new(4).with_weight_f32(InfluenceChannelId::THREAT, f32::INFINITY),
        Err(TacticalInfluenceError::NonFiniteWeight(_))
    ));
    assert!(matches!(
        TacticalQuerySpec::new(4).with_weight_f32(InfluenceChannelId::THREAT, f32::NEG_INFINITY),
        Err(TacticalInfluenceError::NonFiniteWeight(_))
    ));
    assert!(matches!(
        TacticalQuerySpec::new(4).with_weight(InfluenceChannelId::THREAT, MAX_QUERY_WEIGHT + 1),
        Err(TacticalInfluenceError::WeightOutOfRange(_))
    ));
    assert!(matches!(
        TacticalQuerySpec::new(4).with_weight(InfluenceChannelId::THREAT, MIN_QUERY_WEIGHT - 1),
        Err(TacticalInfluenceError::WeightOutOfRange(_))
    ));

    let mut grid = TacticalInfluenceGrid::new(4, 4)
        .unwrap_or_else(|err| panic!("create 4x4 grid failed: {err}"));
    let cfg = InfluenceChannelConfig::new(DiffusionNeighborhood::FourWay, 1_000, 1_000)
        .unwrap_or_else(|err| panic!("cfg failed: {err}"));
    grid.register_channel(InfluenceChannelId::THREAT, cfg)
        .unwrap_or_else(|err| panic!("register failed: {err}"));

    assert!(matches!(
        grid.set_blocked(GridCoord::new(4, 0), true),
        Err(TacticalInfluenceError::OutOfBounds { .. })
    ));
    assert!(matches!(
        grid.set_cell_value(InfluenceChannelId::THREAT, GridCoord::new(0, 9), 100),
        Err(TacticalInfluenceError::OutOfBounds { .. })
    ));
    assert!(matches!(
        grid.set_cell_value(InfluenceChannelId::COVER, GridCoord::new(0, 0), 100),
        Err(TacticalInfluenceError::ChannelNotFound(
            InfluenceChannelId::COVER
        ))
    ));
    let oob_emitter = InfluenceEmitter::new(
        InfluenceEmitterId::new(7),
        InfluenceChannelId::THREAT,
        GridCoord::new(8, 8),
        1_000,
        InfluenceEmitterShape::point(),
    )
    .unwrap_or_else(|err| panic!("oob emitter creation failed: {err}"));
    assert!(matches!(
        grid.upsert_emitter(oob_emitter),
        Err(TacticalInfluenceError::OutOfBounds { .. })
    ));
    assert!(matches!(
        GridRect::new(GridCoord::new(3, 3), GridCoord::new(1, 1)),
        Err(TacticalInfluenceError::InvalidRegion { .. })
    ));
    let oob_rect = GridRect {
        min: GridCoord::new(0, 0),
        max_inclusive: GridCoord::new(10, 10),
    };
    assert!(matches!(
        grid.query_region_stats(InfluenceChannelId::THREAT, oob_rect, true),
        Err(TacticalInfluenceError::OutOfBounds { .. })
    ));
    let spec_oob = TacticalQuerySpec::new(2).with_region(oob_rect);
    assert!(matches!(
        grid.query_top_k(&spec_oob),
        Err(TacticalInfluenceError::OutOfBounds { .. })
    ));
    assert_eq!(grid.is_blocked(GridCoord::new(99, 99)), None);
    assert_eq!(
        grid.cell_value(InfluenceChannelId::THREAT, GridCoord::new(99, 99)),
        None
    );
}

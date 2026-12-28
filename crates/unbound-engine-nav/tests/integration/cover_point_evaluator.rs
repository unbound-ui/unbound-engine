use unbound_engine_core::PieParticipant;
use unbound_engine_core::math::Vec3;
use unbound_engine_nav::{
    CoverEvalConfig, CoverHeight, CoverOccupantId, CoverPoint, CoverPointError,
    CoverPointEvaluator, CoverPointId, CoverQueryFilter, ThreatId, ThreatSource,
};

fn make_cover(id: u32, pos: Vec3, normal: Vec3, height: CoverHeight) -> CoverPoint {
    CoverPoint::new(CoverPointId::new(id), pos, normal, height, 0.5).expect("valid cover point")
}

#[test]
fn multi_threat_scoring_and_deterministic_id_tie_break() {
    let mut eval_a = CoverPointEvaluator::new();
    let mut eval_b = CoverPointEvaluator::new();

    // Two identical cover slots with different IDs (tie-break must choose smaller ID first),
    // plus a lower-scoring exposed slot and a low-height slot at the same position.
    let points = [
        make_cover(42, Vec3::new(0.0, 0.0, 4.0), Vec3::Z, CoverHeight::High),
        make_cover(7, Vec3::new(0.0, 0.0, 4.0), Vec3::Z, CoverHeight::High),
        make_cover(15, Vec3::new(0.0, 0.0, 4.0), Vec3::Z, CoverHeight::Low),
        make_cover(3, Vec3::new(0.0, 0.0, 4.0), -Vec3::Z, CoverHeight::High),
    ];

    for p in points {
        eval_a.register_cover_point(p).expect("register a");
    }
    for p in points.into_iter().rev() {
        eval_b.register_cover_point(p).expect("register b");
    }

    assert_eq!(eval_a.state_hash(), eval_b.state_hash());

    let threats = [
        ThreatSource::new(ThreatId::new(1), Vec3::new(-4.0, 0.0, 20.0), 2.0),
        ThreatSource::new(ThreatId::new(2), Vec3::new(4.0, 0.0, 20.0), 1.0),
    ];

    let ranked_a = eval_a.evaluate_cover_points(Vec3::ZERO, &threats, &CoverQueryFilter::default());
    let ranked_b = eval_b.evaluate_cover_points(Vec3::ZERO, &threats, &CoverQueryFilter::default());

    assert_eq!(ranked_a, ranked_b);
    let ids: Vec<u32> = ranked_a.iter().map(|r| r.cover_id.raw()).collect();
    assert_eq!(ids, vec![7, 42, 15, 3]);

    // Tied top two have identical scores, full occlusion, and ascending ID tie-break.
    assert_eq!(ranked_a[0].total_score, ranked_a[1].total_score);
    assert_eq!(ranked_a[0].occluded_threats, 2);
    assert_eq!(ranked_a[0].exposed_threats, 0);
    assert_eq!(ranked_a[0].occlusion_ratio, 1.0);

    // Low cover gets smaller height bonus than high cover.
    assert!(ranked_a[0].height_bonus > ranked_a[2].height_bonus);
    // Exposed cover facing away from threats gets exposed penalty.
    assert_eq!(ranked_a[3].exposed_threats, 2);
    assert!(ranked_a[3].exposed_penalty > 0.0);

    // Filter requiring full occlusion excludes the exposed slot (#3).
    let strict_filter = CoverQueryFilter {
        require_full_occlusion: true,
        ..CoverQueryFilter::default()
    };
    let occluded_only = eval_a.evaluate_cover_points(Vec3::ZERO, &threats, &strict_filter);
    let occluded_ids: Vec<u32> = occluded_only.iter().map(|r| r.cover_id.raw()).collect();
    assert_eq!(occluded_ids, vec![7, 42, 15]);
}

#[test]
fn visibility_sector_index_filters_directional_threats_deterministically() {
    let mut eval = CoverPointEvaluator::new();
    // Cover 1 is in front of threat (+Z) and faces back toward threat (-Z) -> occluded.
    eval.register_cover_point(make_cover(
        1,
        Vec3::new(0.0, 0.0, 10.0),
        -Vec3::Z,
        CoverHeight::High,
    ))
    .expect("reg 1");
    // Cover 2 is in front of threat (+Z) but faces away (+Z) -> exposed.
    eval.register_cover_point(make_cover(
        2,
        Vec3::new(1.0, 0.0, 10.0),
        Vec3::Z,
        CoverHeight::High,
    ))
    .expect("reg 2");
    // Cover 3 is behind the threat (-Z), outside the threat's forward cone.
    eval.register_cover_point(make_cover(
        3,
        Vec3::new(0.0, 0.0, -10.0),
        Vec3::Z,
        CoverHeight::High,
    ))
    .expect("reg 3");

    let threat = ThreatSource::with_sector(
        ThreatId::new(99),
        Vec3::ZERO,
        Vec3::Z,
        1.0,
        25.0,
        0.5, // 60-degree half-angle cone facing +Z
    );

    let hash_before = eval.state_hash();
    let hits = eval.evaluate_visibility_sector(&threat, 30.0);
    // Read-only visibility caching must not alter authoritative state_hash.
    assert_eq!(eval.state_hash(), hash_before);
    assert_eq!(eval.visibility_cache_len(), 1);

    let hit_ids: Vec<u32> = hits.iter().map(|h| h.cover_id.raw()).collect();
    assert_eq!(hit_ids, vec![1, 2]);
    assert!(hits[0].occludes_los);
    assert!(!hits[1].occludes_los);

    // Cached repeat call returns identical results.
    assert_eq!(eval.evaluate_visibility_sector(&threat, 30.0), hits);

    // Cover 3 is outside the directional threat's sector so it is considered safe/occluded.
    assert_eq!(
        eval.is_cover_occluded_from_threat(CoverPointId::new(3), &threat),
        Some(true)
    );
    assert_eq!(
        eval.is_cover_occluded_from_threat(CoverPointId::new(2), &threat),
        Some(false)
    );
}

#[test]
fn occupancy_conflict_rejection_release_validation_and_ttl_expiry() {
    let mut eval = CoverPointEvaluator::new();
    let c1 = CoverPointId::new(1);
    let c2 = CoverPointId::new(2);
    let missing = CoverPointId::new(999);
    let agent_a = CoverOccupantId::new(100);
    let agent_b = CoverOccupantId::new(200);

    eval.register_cover_point(make_cover(
        1,
        Vec3::new(2.0, 0.0, 0.0),
        Vec3::Z,
        CoverHeight::High,
    ))
    .expect("reg c1");
    eval.register_cover_point(make_cover(
        2,
        Vec3::new(4.0, 0.0, 0.0),
        Vec3::Z,
        CoverHeight::High,
    ))
    .expect("reg c2");

    // Reserving non-existent cover fails explicitly.
    assert_eq!(
        eval.reserve_cover(missing, agent_a, 1),
        Err(CoverPointError::CoverPointNotFound(missing))
    );

    // Releasing unreserved cover fails explicitly.
    assert_eq!(
        eval.release_cover(c1, agent_a),
        Err(CoverPointError::OccupancyNotFound(c1))
    );
    assert_eq!(
        eval.force_release_cover(c1),
        Err(CoverPointError::OccupancyNotFound(c1))
    );

    // Agent A reserves c1.
    let occ = eval.reserve_cover(c1, agent_a, 10).expect("reserve c1");
    assert_eq!(occ.occupant, agent_a);
    assert_eq!(eval.occupancy_count(), 1);

    // Duplicate reservation by same occupant or another occupant is rejected.
    assert_eq!(
        eval.reserve_cover(c1, agent_a, 11),
        Err(CoverPointError::AlreadyOccupied {
            cover_id: c1,
            holder: agent_a,
        })
    );
    assert_eq!(
        eval.reserve_cover(c1, agent_b, 11),
        Err(CoverPointError::AlreadyOccupied {
            cover_id: c1,
            holder: agent_a,
        })
    );

    // Agent B cannot release Agent A's lock.
    assert_eq!(
        eval.release_cover(c1, agent_b),
        Err(CoverPointError::OccupantMismatch {
            cover_id: c1,
            expected: agent_a,
            actual: agent_b,
        })
    );

    // Query with requester = agent_b excludes c1; requester = agent_a still sees c1.
    let threats = [ThreatSource::new(
        ThreatId::new(1),
        Vec3::new(0.0, 0.0, 20.0),
        1.0,
    )];
    let for_b = eval.evaluate_cover_points(
        Vec3::ZERO,
        &threats,
        &CoverQueryFilter {
            requester: Some(agent_b),
            exclude_occupied: true,
            ..CoverQueryFilter::default()
        },
    );
    assert_eq!(for_b.len(), 1);
    assert_eq!(for_b[0].cover_id, c2);

    let for_a = eval.evaluate_cover_points(
        Vec3::ZERO,
        &threats,
        &CoverQueryFilter {
            requester: Some(agent_a),
            exclude_occupied: true,
            ..CoverQueryFilter::default()
        },
    );
    assert_eq!(for_a.len(), 2);
    assert_eq!(for_a[0].cover_id, c1);
    assert!(for_a[0].is_occupied);
    assert_eq!(for_a[0].occupied_by, Some(agent_a));

    // TTL reservation expires deterministically at tick >= reserved + ttl.
    eval.reserve_cover_with_ttl(c2, agent_b, 10, 5)
        .expect("reserve c2 ttl");
    assert_eq!(eval.expire_occupancies(14), 0);
    assert_eq!(eval.expire_occupancies(15), 1);
    assert!(eval.occupancy(c2).is_none());

    // Release by holder succeeds.
    eval.release_cover(c1, agent_a).expect("release c1");
    assert_eq!(eval.occupancy_count(), 0);
}

#[test]
fn zero_panic_defense_on_extreme_and_malformed_inputs() {
    let mut eval = CoverPointEvaluator::new();

    // Empty cover set + empty threat set -> safe empty output.
    assert!(
        eval.evaluate_cover_points(Vec3::ZERO, &[], &CoverQueryFilter::default())
            .is_empty()
    );
    assert!(
        eval.best_cover_point(Vec3::ZERO, &[], &CoverQueryFilter::default())
            .is_none()
    );

    // Invalid config rejected.
    let bad_cfg = CoverEvalConfig {
        alignment_weight: f32::NAN,
        ..CoverEvalConfig::default()
    };
    assert_eq!(
        CoverPointEvaluator::with_config(bad_cfg).unwrap_err(),
        CoverPointError::InvalidConfig("alignment_weight")
    );
    let inf_cfg = CoverEvalConfig {
        max_search_distance: f32::INFINITY,
        ..CoverEvalConfig::default()
    };
    assert_eq!(
        eval.set_config(inf_cfg),
        Err(CoverPointError::InvalidConfig("max_search_distance"))
    );

    // Zero-length normal / NaN / Inf inputs rejected on registration.
    assert_eq!(
        CoverPoint::new(
            CoverPointId::new(1),
            Vec3::ZERO,
            Vec3::ZERO,
            CoverHeight::Low,
            0.5
        ),
        Err(CoverPointError::InvalidNormal)
    );
    assert_eq!(
        CoverPoint::new(
            CoverPointId::new(2),
            Vec3::new(f32::INFINITY, 0.0, 0.0),
            Vec3::Z,
            CoverHeight::High,
            0.5
        ),
        Err(CoverPointError::InvalidPosition)
    );

    // Register one valid cover point at origin.
    eval.register_cover_point(make_cover(1, Vec3::ZERO, Vec3::Z, CoverHeight::Low))
        .expect("register valid");

    // Empty threat list evaluates safely with finite score and occlusion_ratio = 1.0.
    let no_threat = eval.evaluate_cover_points(Vec3::ZERO, &[], &CoverQueryFilter::default());
    assert_eq!(no_threat.len(), 1);
    assert!(no_threat[0].total_score.is_finite());
    assert_eq!(no_threat[0].occlusion_ratio, 1.0);

    // Co-located threat (zero vector from cover to threat), NaN/Inf weights, zero threat direction.
    let extreme_threats = [
        ThreatSource::new(ThreatId::new(1), Vec3::ZERO, 1.0),
        ThreatSource::new(ThreatId::new(2), Vec3::new(5.0, 0.0, 5.0), f32::NAN),
        ThreatSource::new(ThreatId::new(3), Vec3::new(5.0, 0.0, 5.0), f32::INFINITY),
        ThreatSource::new(ThreatId::new(4), Vec3::new(f32::NAN, 0.0, 0.0), 1.0),
        ThreatSource::with_sector(
            ThreatId::new(5),
            Vec3::new(0.0, 0.0, 10.0),
            Vec3::ZERO,
            1.0,
            20.0,
            f32::NAN,
        ),
    ];

    // Strict API reports error on malformed threats or seeker position.
    assert_eq!(
        eval.try_evaluate_cover_points(Vec3::ZERO, &extreme_threats, &CoverQueryFilter::default()),
        Err(CoverPointError::InvalidWeight)
    );
    assert_eq!(
        eval.try_evaluate_cover_points(
            Vec3::new(f32::NAN, 0.0, 0.0),
            &[],
            &CoverQueryFilter::default()
        ),
        Err(CoverPointError::InvalidPosition)
    );

    // Tolerant API never panics and produces strictly finite scores.
    let tolerant =
        eval.evaluate_cover_points(Vec3::ZERO, &extreme_threats, &CoverQueryFilter::default());
    assert_eq!(tolerant.len(), 1);
    assert!(tolerant[0].total_score.is_finite());
    assert!(tolerant[0].alignment_score.is_finite());
    assert!(tolerant[0].occlusion_ratio.is_finite());

    // Non-finite seeker or visibility sector query returns empty without panic.
    assert!(
        eval.evaluate_cover_points(
            Vec3::new(f32::INFINITY, 0.0, 0.0),
            &extreme_threats,
            &CoverQueryFilter::default()
        )
        .is_empty()
    );
    assert!(
        eval.evaluate_visibility_sector(&extreme_threats[3], f32::NAN)
            .is_empty()
    );
}

#[test]
fn pie_participant_zero_residue_reset_and_snapshot_restore() {
    let mut eval = CoverPointEvaluator::new();
    eval.register_cover_point(make_cover(
        1,
        Vec3::new(1.0, 0.0, 2.0),
        Vec3::Z,
        CoverHeight::High,
    ))
    .expect("reg 1");
    eval.register_cover_point(make_cover(
        2,
        Vec3::new(-2.0, 0.0, 3.0),
        Vec3::X,
        CoverHeight::Low,
    ))
    .expect("reg 2");

    assert_eq!(
        eval.participant_name(),
        "unbound_engine_nav::cover_point_evaluator"
    );

    let baseline_hash = eval.state_hash();
    eval.capture_pie_snapshot();

    // Mutate everything during PIE: add cover, disable existing, change config, reserve locks, populate cache.
    eval.register_cover_point(make_cover(
        99,
        Vec3::new(10.0, 0.0, 10.0),
        Vec3::Z,
        CoverHeight::High,
    ))
    .expect("reg 99");
    eval.set_cover_enabled(CoverPointId::new(2), false)
        .expect("disable 2");
    eval.reserve_cover(CoverPointId::new(1), CoverOccupantId::new(50), 100)
        .expect("reserve 1");
    eval.reserve_cover_with_ttl(CoverPointId::new(99), CoverOccupantId::new(51), 100, 30)
        .expect("reserve 99");
    let _ = eval.evaluate_visibility_sector(
        &ThreatSource::new(ThreatId::new(7), Vec3::new(0.0, 0.0, 15.0), 1.0),
        30.0,
    );
    assert_ne!(eval.state_hash(), baseline_hash);
    assert_eq!(eval.occupancy_count(), 2);
    assert_eq!(eval.visibility_cache_len(), 1);

    // PIE reset clears all transient occupancies and caches.
    eval.reset_pie_state();
    assert_eq!(eval.occupancy_count(), 0);
    assert_eq!(eval.visibility_cache_len(), 0);
    assert!(eval.occupancies_for(CoverOccupantId::new(50)).is_empty());

    // PIE restore recovers pre-PIE cover points, config, and exact BLAKE3 state_hash.
    eval.restore_pie_snapshot();
    assert_eq!(eval.cover_point_count(), 2);
    assert!(eval.get_cover_point(CoverPointId::new(99)).is_none());
    assert!(
        eval.get_cover_point(CoverPointId::new(2))
            .expect("cover 2")
            .enabled
    );
    assert_eq!(eval.occupancy_count(), 0);
    assert_eq!(eval.visibility_cache_len(), 0);
    assert_eq!(eval.state_hash(), baseline_hash);
}

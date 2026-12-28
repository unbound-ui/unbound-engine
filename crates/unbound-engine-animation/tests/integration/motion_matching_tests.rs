use unbound_engine_animation::{
    FeatureWeights, MOTION_FEATURE_DIM, MOTION_MATCHING_HASH_DOMAIN, MotionDatabaseConfig,
    MotionFeatureVector, MotionFrameKey, MotionFrameSample, MotionMatchError, MotionMatcher,
    MotionMatchingDatabase, MotionQuery,
};
use unbound_engine_core::PieParticipant;

const TAG_LOCOMOTION: u64 = 1 << 0;
const TAG_SPRINT: u64 = 1 << 1;
const TAG_CROUCH: u64 = 1 << 2;
const TAG_UNMATCHED: u64 = 1 << 10;

fn make_feature(speed_z: f32, turn_x: f32, foot_phase: f32) -> MotionFeatureVector {
    MotionFeatureVector::new(
        [
            [turn_x * 0.2, speed_z * 0.2],
            [turn_x * 0.4, speed_z * 0.4],
            [turn_x * 0.6, speed_z * 0.6],
        ],
        [[turn_x, 1.0], [turn_x * 1.1, 1.0], [turn_x * 1.2, 1.0]],
        [-0.15, 0.0, foot_phase],
        [0.15, 0.0, -foot_phase],
        [0.0, 0.0, speed_z + foot_phase],
        [0.0, 0.0, speed_z - foot_phase],
    )
}

fn build_locomotion_db(config: MotionDatabaseConfig) -> MotionMatchingDatabase {
    let mut samples = Vec::new();
    // Clip 1: Walk forward (frames 0..10), TAG_LOCOMOTION
    for frame in 0..10u32 {
        let phase = (frame as f32) * 0.05;
        samples.push(MotionFrameSample::new(
            MotionFrameKey::new(1, frame),
            make_feature(1.5, 0.0, phase),
            TAG_LOCOMOTION,
        ));
    }
    // Clip 2: Sprint forward (frames 0..10), TAG_LOCOMOTION | TAG_SPRINT
    for frame in 0..10u32 {
        let phase = (frame as f32) * 0.08;
        samples.push(MotionFrameSample::new(
            MotionFrameKey::new(2, frame),
            make_feature(5.0, 0.0, phase),
            TAG_LOCOMOTION | TAG_SPRINT,
        ));
    }
    // Clip 3: Crouch strafe right (frames 0..8), TAG_CROUCH
    for frame in 0..8u32 {
        let phase = (frame as f32) * 0.03;
        samples.push(MotionFrameSample::new(
            MotionFrameKey::new(3, frame),
            make_feature(0.8, 1.5, phase),
            TAG_CROUCH,
        ));
    }

    MotionMatchingDatabase::build(config, &samples).expect("locomotion db should build")
}

#[test]
fn database_z_score_normalization_order_invariance_and_limits() {
    assert_eq!(
        MOTION_MATCHING_HASH_DOMAIN,
        b"unbound.animation.motion_matching.v1"
    );

    let f_a = make_feature(1.0, 0.0, 0.1);
    let f_b = make_feature(3.0, 0.0, 0.5);
    let f_c = make_feature(5.0, 0.0, 0.9);

    let ordered_samples = [
        MotionFrameSample::new(MotionFrameKey::new(1, 0), f_a, TAG_LOCOMOTION),
        MotionFrameSample::new(MotionFrameKey::new(1, 1), f_b, TAG_LOCOMOTION),
        MotionFrameSample::new(MotionFrameKey::new(2, 0), f_c, TAG_SPRINT),
    ];
    let reversed_samples = [ordered_samples[2], ordered_samples[1], ordered_samples[0]];

    let cfg = MotionDatabaseConfig::default();
    let db_a = MotionMatchingDatabase::build(cfg, &ordered_samples).expect("db_a");
    let db_b = MotionMatchingDatabase::build(cfg, &reversed_samples).expect("db_b");

    assert_eq!(db_a.len(), 3);
    assert_eq!(db_a.clip_count(), 2);
    assert_eq!(db_a.database_hash(), db_b.database_hash());
    assert_eq!(db_a.mean(), db_b.mean());
    assert_eq!(db_a.std_dev(), db_b.std_dev());

    // Constant dimensions (e.g., dim 0 = turn_x * 0.2 == 0.0) must fall back to std_dev == 1.0
    assert_eq!(db_a.std_dev()[0], 1.0);
    // Varying dimensions must have non-unit computed std_dev or positive finite value
    for d in 0..MOTION_FEATURE_DIM {
        assert!(db_a.mean()[d].is_finite());
        assert!(db_a.std_dev()[d].is_finite() && db_a.std_dev()[d] > 0.0);
    }

    // max_clips enforcement
    let tight_cfg = MotionDatabaseConfig::new(5, 2, 1);
    assert_eq!(
        MotionMatchingDatabase::build(tight_cfg, &ordered_samples),
        Err(MotionMatchError::MaxClipsExceeded {
            clip_count: 2,
            max_clips: 1,
        })
    );

    // duplicate key enforcement
    let dup_samples = [ordered_samples[0], ordered_samples[0]];
    assert_eq!(
        MotionMatchingDatabase::build(cfg, &dup_samples),
        Err(MotionMatchError::DuplicateFrameKey(MotionFrameKey::new(
            1, 0
        )))
    );
}

#[test]
fn equal_cost_tie_breaking_strictly_picks_lowest_clip_id_then_frame_index() {
    let identical = make_feature(2.0, 0.5, 0.25);

    // Deliberately insert out of order across multiple clips and frames.
    let samples = [
        MotionFrameSample::new(MotionFrameKey::new(5, 3), identical, TAG_LOCOMOTION),
        MotionFrameSample::new(MotionFrameKey::new(2, 4), identical, TAG_LOCOMOTION),
        MotionFrameSample::new(MotionFrameKey::new(2, 1), identical, TAG_LOCOMOTION),
        MotionFrameSample::new(MotionFrameKey::new(7, 0), identical, TAG_LOCOMOTION),
        MotionFrameSample::new(MotionFrameKey::new(2, 10), identical, TAG_LOCOMOTION),
    ];

    let db = MotionMatchingDatabase::build(MotionDatabaseConfig::default(), &samples)
        .expect("identical db");
    let mut matcher = MotionMatcher::new(
        db,
        FeatureWeights {
            responsiveness_bias: 0.0,
            ..FeatureWeights::default()
        },
    )
    .expect("matcher");

    let query = MotionQuery::from_feature(identical, TAG_LOCOMOTION);
    let res = matcher.query(&query).expect("tie break query");
    assert_eq!(res.selected, MotionFrameKey::new(2, 1));
    assert!(res.total_cost.abs() <= 1e-6);
    assert!(!res.switched);
    assert!(!res.trigger_inertialize);
}

#[test]
fn tag_mask_filtering_and_mismatch_error() {
    let db = build_locomotion_db(MotionDatabaseConfig::new(0, 0, 16));
    let mut matcher = MotionMatcher::new(
        db,
        FeatureWeights {
            responsiveness_bias: 0.0,
            ..FeatureWeights::default()
        },
    )
    .expect("matcher");

    // Query looks like walk, but tag_mask restricts to TAG_SPRINT -> must select clip 2
    let walk_query_sprint_only = MotionQuery::from_feature(make_feature(1.5, 0.0, 0.0), TAG_SPRINT);
    let res = matcher
        .query(&walk_query_sprint_only)
        .expect("sprint filtered query");
    assert_eq!(res.selected.clip_id, 2);

    // Query restricts to TAG_CROUCH -> must select clip 3 and trigger switch/inertialize
    let crouch_query = MotionQuery::from_feature(make_feature(0.8, 1.5, 0.0), TAG_CROUCH);
    let res_crouch = matcher.query(&crouch_query).expect("crouch filtered query");
    assert_eq!(res_crouch.selected.clip_id, 3);
    assert!(res_crouch.switched);
    assert!(res_crouch.trigger_inertialize);

    // Unmatched tag_mask -> explicit error, zero panic
    let bad_tag_query = MotionQuery::from_feature(make_feature(1.5, 0.0, 0.0), TAG_UNMATCHED);
    assert_eq!(
        matcher.query(&bad_tag_query),
        Err(MotionMatchError::NoMatchingFrames {
            tag_mask: TAG_UNMATCHED,
        })
    );
}

#[test]
fn same_clip_skip_window_prevents_local_jitter_jumps() {
    // Build a single clip with 12 frames where frame 2 has a slightly closer feature to our query
    // than frame 0/1, while frame 9 is outside the skip window (window = 4).
    let mut samples = Vec::new();
    for frame in 0..12u32 {
        let feat = match frame {
            0 => make_feature(1.0, 0.0, 0.0),
            1 => make_feature(1.0, 0.0, 0.1),
            2 => make_feature(3.0, 0.0, 0.0), // inside skip window of frame 0 (dist 2 <= 4)
            9 => make_feature(3.05, 0.0, 0.0), // outside skip window of frame 0 (dist 9 > 4)
            _ => make_feature(10.0, 5.0, frame as f32),
        };
        samples.push(MotionFrameSample::new(
            MotionFrameKey::new(1, frame),
            feat,
            TAG_LOCOMOTION,
        ));
    }

    let cfg = MotionDatabaseConfig::new(0, 4, 16);
    let db = MotionMatchingDatabase::build(cfg, &samples).expect("db");
    let mut matcher = MotionMatcher::new(db, FeatureWeights::default()).expect("matcher");

    // Lock onto (1, 0)
    let init = matcher
        .query(&MotionQuery::from_feature(
            make_feature(1.0, 0.0, 0.0),
            TAG_LOCOMOTION,
        ))
        .expect("init");
    assert_eq!(init.selected, MotionFrameKey::new(1, 0));

    // Query near (3.0, 0.0, 0.0): frame 2 is closer but inside same_clip_skip_window_frames=4,
    // so matcher must skip frame 2 and select frame 9 instead.
    let jump = matcher
        .query(&MotionQuery::from_feature(
            make_feature(3.0, 0.0, 0.0),
            TAG_LOCOMOTION,
        ))
        .expect("jump");
    assert_eq!(jump.selected, MotionFrameKey::new(1, 9));
    assert!(jump.switched);
    assert!(jump.trigger_inertialize);
}

#[test]
fn switch_cooldown_suppresses_thrashing_and_signals_inertialize() {
    let cfg = MotionDatabaseConfig::new(3, 2, 16);
    let db = build_locomotion_db(cfg);
    let mut matcher = MotionMatcher::new(
        db,
        FeatureWeights {
            responsiveness_bias: 0.05,
            ..FeatureWeights::default()
        },
    )
    .expect("matcher");

    let walk_q = MotionQuery::from_feature(make_feature(1.5, 0.0, 0.0), 0);
    let sprint_q = MotionQuery::from_feature(make_feature(5.0, 0.0, 0.0), 0);

    // Tick 1: initial lock onto walk (clip 1)
    let r0 = matcher.query(&walk_q).expect("t0");
    assert_eq!(r0.selected.clip_id, 1);
    assert!(!r0.switched);
    assert!(!r0.trigger_inertialize);
    assert_eq!(matcher.total_switches(), 0);

    // Tick 2: switch to sprint (clip 2) -> cooldown set to 3
    let r1 = matcher.query(&sprint_q).expect("t1");
    assert_eq!(r1.selected.clip_id, 2);
    assert!(r1.switched);
    assert!(r1.trigger_inertialize);
    assert_eq!(matcher.total_switches(), 1);
    assert_eq!(matcher.cooldown_remaining_ticks(), 3);

    // Ticks 3, 4, 5: request walk again during cooldown -> suppressed, stays in clip 2 advancing naturally
    for expected_cd in [2u32, 1, 0] {
        let suppressed = matcher.query(&walk_q).expect("during cooldown");
        assert_eq!(suppressed.selected.clip_id, 2);
        assert!(!suppressed.switched);
        assert!(!suppressed.trigger_inertialize);
        assert_eq!(matcher.cooldown_remaining_ticks(), expected_cd);
    }

    // Tick 6: cooldown is now 0 -> allowed to switch back to clip 1
    let r_back = matcher.query(&walk_q).expect("after cooldown");
    assert_eq!(r_back.selected.clip_id, 1);
    assert!(r_back.switched);
    assert!(r_back.trigger_inertialize);
    assert_eq!(matcher.total_switches(), 2);
    assert_eq!(matcher.cooldown_remaining_ticks(), 3);
}

#[test]
fn boundary_empty_nan_inf_and_negative_weights_never_panic() {
    let cfg = MotionDatabaseConfig::default();

    // Empty build rejected
    assert_eq!(
        MotionMatchingDatabase::build(cfg, &[]),
        Err(MotionMatchError::EmptyDatabase)
    );

    // Empty database handle query rejected without panic
    let empty_db = MotionMatchingDatabase::empty(cfg);
    let mut empty_matcher =
        MotionMatcher::new(empty_db, FeatureWeights::default()).expect("empty matcher");
    assert_eq!(
        empty_matcher.query(&MotionQuery::from_feature(MotionFeatureVector::ZERO, 0)),
        Err(MotionMatchError::EmptyDatabase)
    );

    // NaN / Inf in build sample rejected
    let mut nan_feat = make_feature(1.0, 0.0, 0.0);
    nan_feat.left_foot_pos[1] = f32::NAN;
    assert_eq!(
        MotionMatchingDatabase::build(
            cfg,
            &[MotionFrameSample::new(
                MotionFrameKey::new(1, 0),
                nan_feat,
                0
            )]
        ),
        Err(MotionMatchError::NonFiniteFeature { dim: 13 })
    );

    let mut inf_feat = make_feature(1.0, 0.0, 0.0);
    inf_feat.trajectory_directions[2][0] = f32::INFINITY;
    assert_eq!(
        MotionMatchingDatabase::build(
            cfg,
            &[MotionFrameSample::new(
                MotionFrameKey::new(1, 0),
                inf_feat,
                0
            )]
        ),
        Err(MotionMatchError::NonFiniteFeature { dim: 10 })
    );

    // Sanitized feature is guaranteed finite
    assert!(nan_feat.sanitized().is_finite());
    assert!(inf_feat.sanitized().is_finite());

    // Negative / NaN / Inf weights rejected at construction & mutation
    let db = build_locomotion_db(cfg);
    assert_eq!(
        MotionMatcher::new(db.clone(), FeatureWeights::new(-1.0, 1.0, 1.0, 1.0, 0.1)),
        Err(MotionMatchError::NegativeWeight {
            field: "trajectory_position"
        })
    );
    assert_eq!(
        MotionMatcher::new(
            db.clone(),
            FeatureWeights::new(1.0, f32::NEG_INFINITY, 1.0, 1.0, 0.1)
        ),
        Err(MotionMatchError::NonFiniteWeight {
            field: "trajectory_direction"
        })
    );

    // Sanitized weights clamp invalid values to 0.0 and succeed
    let dirty_weights = FeatureWeights::new(f32::NAN, -2.0, f32::INFINITY, 1.0, -0.5);
    let clean_weights = dirty_weights.sanitized();
    assert!(clean_weights.validate().is_ok());

    let mut matcher = MotionMatcher::new(db, clean_weights).expect("clean matcher");
    assert_eq!(
        matcher.set_weights(FeatureWeights::new(1.0, 1.0, 1.0, 1.0, -0.01)),
        Err(MotionMatchError::NegativeWeight {
            field: "responsiveness_bias"
        })
    );

    // NaN / Inf in query rejected without mutating state
    let before_hash = matcher.state_hash();
    let bad_query = MotionQuery::from_feature(nan_feat, 0);
    assert_eq!(
        matcher.query(&bad_query),
        Err(MotionMatchError::NonFiniteFeature { dim: 13 })
    );
    assert_eq!(matcher.state_hash(), before_hash);
}

#[test]
fn deterministic_blake3_state_hash_and_pie_zero_residue() {
    let run_sequence = || -> (Vec<MotionFrameKey>, [u8; 32], [u8; 32], [u8; 32]) {
        let cfg = MotionDatabaseConfig::new(2, 3, 32);
        let db = build_locomotion_db(cfg);
        let mut matcher = MotionMatcher::new(db, FeatureWeights::default()).expect("matcher");

        let initial_hash = PieParticipant::state_hash(&matcher);
        assert_eq!(matcher.participant_name(), "motion_matcher");

        // Capture PIE snapshot at initial state
        matcher.capture_pie_snapshot();

        let queries = [
            MotionQuery::from_feature(make_feature(1.5, 0.0, 0.0), TAG_LOCOMOTION),
            MotionQuery::from_feature(make_feature(1.5, 0.0, 0.05), TAG_LOCOMOTION),
            MotionQuery::from_feature(make_feature(5.0, 0.0, 0.0), TAG_LOCOMOTION | TAG_SPRINT),
            MotionQuery::from_feature(make_feature(5.0, 0.0, 0.08), TAG_LOCOMOTION | TAG_SPRINT),
            MotionQuery::from_feature(make_feature(0.8, 1.5, 0.0), TAG_CROUCH),
            MotionQuery::from_feature(make_feature(1.5, 0.0, 0.1), 0),
        ];

        let mut selected = Vec::with_capacity(queries.len());
        for q in &queries {
            let res = matcher.query(q).expect("sequence query");
            selected.push(res.selected);
        }

        let after_run_hash = PieParticipant::state_hash(&matcher);
        assert_ne!(after_run_hash, initial_hash);
        assert!(matcher.tick_count() == queries.len() as u64);
        assert!(matcher.current_frame().is_some());

        // Restore PIE snapshot -> exact initial hash & zero residue
        matcher.restore_pie_snapshot();
        let restored_hash = PieParticipant::state_hash(&matcher);
        assert_eq!(restored_hash, initial_hash);
        assert_eq!(matcher.current_frame(), None);
        assert_eq!(matcher.cooldown_remaining_ticks(), 0);
        assert_eq!(matcher.total_switches(), 0);
        assert_eq!(matcher.tick_count(), 0);
        assert_eq!(matcher.last_result(), None);

        // Run again and test explicit reset_pie_state()
        for q in &queries {
            matcher.query(q).expect("second run query");
        }
        assert_eq!(PieParticipant::state_hash(&matcher), after_run_hash);

        matcher.reset_pie_state();
        assert_eq!(PieParticipant::state_hash(&matcher), initial_hash);

        (selected, initial_hash, after_run_hash, restored_hash)
    };

    let (sel_a, init_a, run_a, rest_a) = run_sequence();
    let (sel_b, init_b, run_b, rest_b) = run_sequence();

    assert_eq!(sel_a, sel_b);
    assert_eq!(init_a, init_b);
    assert_eq!(run_a, run_b);
    assert_eq!(rest_a, rest_b);
}

use unbound_engine_animation::{
    SyncGroup, SyncGroupConfig, SyncMarker, SyncMarkerKind, SyncMemberConfig, SyncMemberId,
    SyncMode, SyncTrack, circular_weighted_mean_phase, lerp_phase_wrapped, shortest_phase_delta,
    wrap_unit_phase,
};

fn build_locomotion_track(duration_sec: f32, left_down: f32, right_down: f32) -> SyncTrack {
    SyncTrack::new(
        duration_sec,
        vec![
            SyncMarker::left_foot_down(left_down),
            SyncMarker::right_foot_down(right_down),
            SyncMarker::custom("MidStride", wrap_unit_phase(left_down + 0.25)),
        ],
    )
}

#[test]
fn walk_to_run_leader_switch_maintains_phase_continuity() {
    let walk_id = SyncMemberId::new(1);
    let run_id = SyncMemberId::new(2);
    let dt = 1.0 / 60.0;

    for mode in [
        SyncMode::LeaderDriven,
        SyncMode::WeightedAveragePhase,
        SyncMode::MarkerAligned,
    ] {
        let mut group = SyncGroup::new(SyncGroupConfig {
            mode,
            phase_blend_rate: 0.0,
        });
        group.upsert_member(SyncMemberConfig {
            id: walk_id,
            name: "walk".to_owned(),
            track: build_locomotion_track(1.0, 0.0, 0.5),
            initial_phase: 0.15,
            weight: 0.9,
            playback_rate: 1.0,
        });
        group.upsert_member(SyncMemberConfig {
            id: run_id,
            name: "run".to_owned(),
            track: build_locomotion_track(0.6, 0.0, 0.5),
            initial_phase: 0.15,
            weight: 0.1,
            playback_rate: 1.0,
        });

        let mut prev_phase = group.step(dt).group_phase;
        let mut saw_switch = false;

        for frame in 1..=60 {
            let alpha = frame as f32 / 60.0;
            group.set_member_weight(walk_id, 1.0 - alpha);
            group.set_member_weight(run_id, alpha);

            let out = group.step(dt);
            assert!(out.group_phase.is_finite());
            if out.leader_changed {
                saw_switch = true;
                assert_eq!(out.leader, Some(run_id));
            }

            let step_jump = shortest_phase_delta(prev_phase, out.group_phase).abs();
            let max_expected_step = (dt / 0.6) + 1e-3;
            assert!(
                step_jump <= max_expected_step,
                "mode={mode:?} frame={frame} step_jump={step_jump} max={max_expected_step}"
            );

            for eval in &out.members {
                assert!(eval.phase.is_finite());
                assert!(eval.time_sec.is_finite());
                assert!((0.0..1.0).contains(&eval.phase));
            }
            prev_phase = out.group_phase;
        }

        assert!(saw_switch, "mode={mode:?} expected walk->run leader switch");
    }
}

#[test]
fn wrap_around_interpolation_from_0_95_to_0_05_crosses_zero() {
    let delta = shortest_phase_delta(0.95, 0.05);
    assert!((delta - 0.10).abs() < 1e-5);

    let p25 = lerp_phase_wrapped(0.95, 0.05, 0.25);
    let p50 = lerp_phase_wrapped(0.95, 0.05, 0.50);
    let p75 = lerp_phase_wrapped(0.95, 0.05, 0.75);
    assert!((p25 - 0.975).abs() < 1e-5);
    assert!(p50 < 1e-5 || (1.0 - p50) < 1e-5);
    assert!((p75 - 0.025).abs() < 1e-5);

    let mean = circular_weighted_mean_phase(&[(0.95, 0.5), (0.05, 0.5)], 0.5);
    assert!(mean < 1e-5 || (1.0 - mean) < 1e-5);

    let mut group = SyncGroup::new(SyncGroupConfig {
        mode: SyncMode::LeaderDriven,
        phase_blend_rate: 15.0,
    });
    let leader_id = SyncMemberId::new(1);
    let follower_id = SyncMemberId::new(2);
    group.upsert_member(SyncMemberConfig {
        id: leader_id,
        name: "leader".to_owned(),
        track: SyncTrack::with_duration(1.0),
        initial_phase: 0.05,
        weight: 0.8,
        playback_rate: 0.0,
    });
    group.upsert_member(SyncMemberConfig {
        id: follower_id,
        name: "follower".to_owned(),
        track: SyncTrack::with_duration(1.0),
        initial_phase: 0.95,
        weight: 0.2,
        playback_rate: 0.0,
    });

    let mut prev_follower = 0.95_f32;
    for _ in 0..30 {
        let out = group.step(1.0 / 60.0);
        let follower_phase = out
            .members
            .iter()
            .find(|m| m.id == follower_id)
            .map(|m| m.phase)
            .unwrap_or(-1.0);
        let step_delta = shortest_phase_delta(prev_follower, follower_phase);
        assert!(
            step_delta >= -1e-6,
            "follower moved backward across wrap: prev={prev_follower} next={follower_phase}"
        );
        prev_follower = follower_phase;
    }
    assert!(shortest_phase_delta(prev_follower, 0.05).abs() < 5e-3);
}

#[test]
fn marker_aligned_mode_aligns_foot_contacts_and_emits_crossings() {
    let walk_id = SyncMemberId::new(10);
    let sprint_id = SyncMemberId::new(20);

    let walk_track = SyncTrack::new(
        1.0,
        vec![
            SyncMarker::new(SyncMarkerKind::LeftFootDown, 0.10),
            SyncMarker::new(SyncMarkerKind::RightFootDown, 0.60),
        ],
    );
    let sprint_track = SyncTrack::new(
        0.5,
        vec![
            SyncMarker::new(SyncMarkerKind::LeftFootDown, 0.30),
            SyncMarker::new(SyncMarkerKind::RightFootDown, 0.75),
        ],
    );

    let mut group = SyncGroup::new(SyncGroupConfig {
        mode: SyncMode::MarkerAligned,
        phase_blend_rate: 0.0,
    });
    group.upsert_member(SyncMemberConfig {
        id: walk_id,
        name: "walk".to_owned(),
        track: walk_track,
        initial_phase: 0.05,
        weight: 0.75,
        playback_rate: 1.0,
    });
    group.upsert_member(SyncMemberConfig {
        id: sprint_id,
        name: "sprint".to_owned(),
        track: sprint_track,
        initial_phase: 0.0,
        weight: 0.25,
        playback_rate: 1.0,
    });

    let out_left = group.step(0.05);
    let walk_eval = &out_left.members[0];
    let sprint_eval = &out_left.members[1];
    assert!((walk_eval.phase - 0.10).abs() < 1e-5);
    assert!((sprint_eval.phase - 0.30).abs() < 1e-5);
    assert!(
        walk_eval
            .crossed_markers
            .iter()
            .any(|name| name == "LeftFootDown")
    );

    let out_right = group.step(0.50);
    let walk_eval_r = &out_right.members[0];
    let sprint_eval_r = &out_right.members[1];
    assert!((walk_eval_r.phase - 0.60).abs() < 1e-5);
    assert!((sprint_eval_r.phase - 0.75).abs() < 1e-5);
    assert!(
        sprint_eval_r
            .crossed_markers
            .iter()
            .any(|name| name == "RightFootDown")
    );
}

#[test]
fn zero_weight_empty_group_and_non_finite_inputs_degrade_safely() {
    let mut empty = SyncGroup::new(SyncGroupConfig {
        mode: SyncMode::WeightedAveragePhase,
        phase_blend_rate: f32::NAN,
    });
    let out = empty.step(f32::NAN);
    assert_eq!(out.leader, None);
    assert_eq!(out.total_weight, 0.0);
    assert!(out.group_phase.is_finite());
    assert!(out.members.is_empty());

    empty.upsert_member(SyncMemberConfig {
        id: SyncMemberId::new(9),
        name: "bad".to_owned(),
        track: SyncTrack::new(
            f32::NEG_INFINITY,
            vec![SyncMarker::left_foot_down(f32::NAN)],
        ),
        initial_phase: f32::INFINITY,
        weight: -2.0,
        playback_rate: f32::NAN,
    });
    let out2 = empty.step(1.0 / 60.0);
    assert_eq!(out2.leader, None);
    assert_eq!(out2.total_weight, 0.0);
    assert_eq!(out2.members.len(), 1);
    assert_eq!(out2.members[0].phase, 0.0);
    assert_eq!(out2.members[0].time_sec, 0.0);
    assert_eq!(out2.members[0].effective_weight, 0.0);
}

#[test]
fn double_run_blake3_determinism_independent_of_insertion_order() {
    let simulate = |reverse_insert: bool| {
        let mut group = SyncGroup::new(SyncGroupConfig {
            mode: SyncMode::MarkerAligned,
            phase_blend_rate: 10.0,
        });
        let configs = [
            SyncMemberConfig {
                id: SyncMemberId::new(101),
                name: "walk".to_owned(),
                track: build_locomotion_track(1.1, 0.12, 0.62),
                initial_phase: 0.92,
                weight: 0.65,
                playback_rate: 1.0,
            },
            SyncMemberConfig {
                id: SyncMemberId::new(202),
                name: "jog".to_owned(),
                track: build_locomotion_track(0.8, 0.20, 0.70),
                initial_phase: 0.08,
                weight: 0.25,
                playback_rate: 1.1,
            },
            SyncMemberConfig {
                id: SyncMemberId::new(303),
                name: "run".to_owned(),
                track: build_locomotion_track(0.55, 0.25, 0.75),
                initial_phase: 0.45,
                weight: 0.10,
                playback_rate: 1.25,
            },
        ];

        if reverse_insert {
            for cfg in configs.into_iter().rev() {
                group.upsert_member(cfg);
            }
        } else {
            for cfg in configs {
                group.upsert_member(cfg);
            }
        }

        let mut mid_snapshot = None;
        for tick in 0..90 {
            let t = tick as f32 / 90.0;
            group.set_member_weight(SyncMemberId::new(101), (1.0 - t).max(0.0));
            group.set_member_weight(SyncMemberId::new(202), 0.3 + 0.2 * (t * 6.0).sin().abs());
            group.set_member_weight(SyncMemberId::new(303), t);
            let _ = group.step(1.0 / 60.0);
            if tick == 45 {
                mid_snapshot = Some(group.capture_snapshot());
            }
        }

        let final_hash = group.blake3_state_hash();
        let snap = mid_snapshot.expect("mid snapshot captured");
        let mut replayed = SyncGroup::default();
        replayed.restore_snapshot(&snap);
        for tick in 46..90 {
            let t = tick as f32 / 90.0;
            replayed.set_member_weight(SyncMemberId::new(101), (1.0 - t).max(0.0));
            replayed.set_member_weight(SyncMemberId::new(202), 0.3 + 0.2 * (t * 6.0).sin().abs());
            replayed.set_member_weight(SyncMemberId::new(303), t);
            let _ = replayed.step(1.0 / 60.0);
        }
        assert_eq!(replayed.blake3_state_hash(), final_hash);
        final_hash
    };

    let hash_a = simulate(false);
    let hash_b = simulate(true);
    assert_eq!(hash_a, hash_b);
}

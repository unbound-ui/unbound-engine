use std::collections::BTreeMap;
use std::f32::consts::FRAC_PI_2;

use glam::{Mat4, Quat, Vec3};
use unbound_engine_animation::{
    AnimEventPayload, AnimNotifyPhase, AnimationClip, AnimationEvent, AnimationEventTrack,
    AnimationNotifyState, Interpolation, Joint, JointChannel, JointTransform, QuatTrack,
    RootMotionAccumulator, RootMotionBlendMode, RootMotionConfig, RootMotionExtractionPolicy,
    RootMotionRotationMode, RootMotionTimelineConfig, RootMotionTimelineError,
    RootMotionTimelineSolver, RootMotionTransformDelta, Skeleton, TimelineStepInput, Vec3Track,
    WeightedRootMotionContribution, blend_weighted_root_motion,
    extract_clip_root_motion_with_policy, unwrap_yaw_sequence,
};

fn build_test_skeleton() -> Skeleton {
    let default_root =
        JointTransform::from_trs(Vec3::new(0.0, 1.0, 0.0), Quat::IDENTITY, Vec3::ONE);
    Skeleton::new(vec![Joint::new("root", None, default_root, Mat4::IDENTITY)])
        .expect("valid root skeleton")
}

fn build_locomotion_clip() -> AnimationClip {
    let mut channels = BTreeMap::new();
    let mut root_ch = JointChannel::new(0);
    root_ch.translation = Some(
        Vec3Track::new_linear_or_step(
            vec![0.0, 1.0],
            vec![Vec3::new(0.0, 1.0, 0.0), Vec3::new(0.0, 1.25, 2.0)],
            Interpolation::Linear,
        )
        .expect("translation track"),
    );
    root_ch.rotation = Some(
        QuatTrack::new_linear_or_step(
            vec![0.0, 0.5, 1.0],
            vec![
                Quat::from_rotation_y(0.0),
                Quat::from_rotation_y(0.4),
                Quat::from_rotation_y(0.8),
            ],
            Interpolation::Linear,
        )
        .expect("rotation track"),
    );
    channels.insert(0, root_ch);
    AnimationClip::new("locomotion_rm", 1.0, channels).expect("locomotion clip")
}

fn build_combat_event_track() -> AnimationEventTrack {
    let mut track = AnimationEventTrack::new(1.0);
    track.add_event(
        AnimationEvent::new(0.15, "footstep_left").with_payload(AnimEventPayload::tag("left")),
    );
    track.add_event(
        AnimationEvent::new(0.50, "attack_apex").with_payload(AnimEventPayload::from_f32(1.5)),
    );
    track.add_event(
        AnimationEvent::new(0.85, "footstep_right").with_payload(AnimEventPayload::tag("right")),
    );
    track.add_notify_state(
        AnimationNotifyState::new(101, 0.30, 0.70, "hitbox_window")
            .with_payload(AnimEventPayload::tag("sword")),
    );
    track
}

#[test]
fn root_motion_timeline_multi_loop_conservation_and_world_integration() {
    let skeleton = build_test_skeleton();
    let clip = build_locomotion_clip();
    let track = build_combat_event_track();

    for mode in [
        RootMotionRotationMode::YawOnly,
        RootMotionRotationMode::Full3D,
    ] {
        let policy = RootMotionExtractionPolicy::from_config(
            RootMotionConfig::new(0).with_extract_translation_y(false),
        )
        .with_rotation_mode(mode);

        for (dt, ticks) in [(1.0_f32 / 60.0_f32, 180usize), (0.1_f32, 30usize)] {
            let config = RootMotionTimelineConfig::new(0)
                .with_policy(policy)
                .with_looping(true)
                .with_max_history_ticks(256)
                .with_initial_world_pose(Vec3::new(1.0, 0.0, -2.0), Quat::IDENTITY);
            let mut solver = RootMotionTimelineSolver::new(config);

            for _ in 0..ticks {
                let out = solver.step_clip(&clip, &skeleton, &track, dt, 1.0);
                assert!(out.root_motion.is_finite());
                assert!(out.kcc_handoff.is_finite());
            }

            assert_eq!(solver.current_tick(), ticks as u64);
            assert!(
                (solver.accumulator().total_local_translation().z - 6.0).abs() <= 2e-3,
                "mode={mode:?} dt={dt} expected z=6.0, got {}",
                solver.accumulator().total_local_translation().z
            );
            assert!(
                (solver.accumulator().total_yaw() - 2.4).abs() <= 2e-3,
                "mode={mode:?} dt={dt} expected yaw=2.4, got {}",
                solver.accumulator().total_yaw()
            );
            assert!(
                (solver.accumulator().total_path_length() - 6.0).abs() <= 2e-3,
                "path length should match integrated local horizontal travel"
            );
        }
    }
}

#[test]
fn root_motion_accumulator_multi_layer_blending_order_independence_and_sanitization() {
    let d1 = RootMotionTransformDelta::from_yaw(Vec3::new(0.0, 0.0, 2.0), 0.2);
    let d2 = RootMotionTransformDelta::from_yaw(Vec3::new(1.0, 0.0, 0.0), -0.4);
    let d3 = RootMotionTransformDelta::from_yaw(Vec3::new(0.0, 0.5, 1.0), 0.6);

    let items_a = [
        WeightedRootMotionContribution::new(1, 0.5, d1),
        WeightedRootMotionContribution::new(2, 0.3, d2),
        WeightedRootMotionContribution::new(3, 0.2, d3),
    ];
    let items_b = [items_a[2], items_a[0], items_a[1]];

    let norm_a = blend_weighted_root_motion(&items_a, RootMotionBlendMode::NormalizedWeighted);
    let norm_b = blend_weighted_root_motion(&items_b, RootMotionBlendMode::NormalizedWeighted);
    assert_eq!(norm_a, norm_b);

    let add_a = blend_weighted_root_motion(&items_a, RootMotionBlendMode::Additive);
    let add_b = blend_weighted_root_motion(&items_b, RootMotionBlendMode::Additive);
    assert_eq!(add_a, add_b);
    assert!((add_a.delta_translation - Vec3::new(0.3, 0.1, 1.2)).length() < 1e-5);

    let mut acc_a =
        RootMotionAccumulator::at_world_pose(Vec3::ZERO, Quat::from_rotation_y(FRAC_PI_2));
    acc_a.push_contribution(1, 0.5, d1);
    acc_a.push_contribution(2, 0.3, d2);
    acc_a.push_contribution(3, 0.2, d3);
    acc_a.push_contribution(99, f32::NAN, d3);
    acc_a.push_contribution(100, -5.0, d3);
    let resolved_a = acc_a.resolve_contributions(RootMotionBlendMode::NormalizedWeighted);

    let mut acc_b =
        RootMotionAccumulator::at_world_pose(Vec3::ZERO, Quat::from_rotation_y(FRAC_PI_2));
    acc_b.push_contribution(100, -5.0, d3);
    acc_b.push_contribution(3, 0.2, d3);
    acc_b.push_contribution(99, f32::NAN, d3);
    acc_b.push_contribution(1, 0.5, d1);
    acc_b.push_contribution(2, 0.3, d2);
    let resolved_b = acc_b.resolve_contributions(RootMotionBlendMode::NormalizedWeighted);

    assert_eq!(resolved_a, resolved_b);
    assert_eq!(acc_a.blake3_hash(), acc_b.blake3_hash());
    assert_eq!(acc_a.pending_contribution_count(), 0);

    let drained = acc_a.take_pending_step_delta();
    assert_eq!(drained, resolved_a);
    assert!(acc_a.pending_step_delta().is_zero());
}

#[test]
fn timeline_rollback_rewind_and_resimulation_with_notify_states_and_events() {
    let skeleton = build_test_skeleton();
    let clip = build_locomotion_clip();
    let track = build_combat_event_track();

    let config = RootMotionTimelineConfig::new(0)
        .with_looping(true)
        .with_max_history_ticks(64);
    let mut solver = RootMotionTimelineSolver::new(config);

    let mut hashes = Vec::new();
    let mut saw_notify_begin = false;
    let mut saw_notify_end = false;
    for _ in 0..15 {
        let out = solver.step_clip(&clip, &skeleton, &track, 0.1, 1.0);
        for rec in &out.events {
            if rec.event.name == "hitbox_window" {
                match rec.event.phase {
                    AnimNotifyPhase::Begin { notify_id: 101 } => saw_notify_begin = true,
                    AnimNotifyPhase::End { notify_id: 101, .. } => saw_notify_end = true,
                    _ => {}
                }
            }
        }
        hashes.push(out.state_hash);
    }
    assert!(saw_notify_begin);
    assert!(saw_notify_end);
    assert_eq!(solver.current_tick(), 15);
    assert_eq!(solver.loop_count(), 1);

    let hash_at_4 = hashes[3];
    let hash_at_15 = hashes[14];

    // Roll back to tick 4 (inside hitbox_window active notify state: clip_time == 0.4)
    let report = solver.rollback_to_tick(4).expect("rollback to tick 4");
    assert_eq!(report.from_tick, 15);
    assert_eq!(report.to_tick, 4);
    assert_eq!(report.reverted_ticks, 11);
    assert!(report.reverted_event_count >= 4);
    assert_eq!(report.restored_state_hash, hash_at_4);
    assert!(solver.event_cursor().active_notifies().contains(&101));

    // Re-simulate with identical inputs -> must match tick 15 bit-for-bit
    let identical_inputs = vec![TimelineStepInput::new(0.1, 1.0); 11];
    let (_, replay_same) = solver
        .rollback_and_resimulate_clip(4, &clip, &skeleton, &track, &identical_inputs)
        .expect("resimulate identical");
    assert_eq!(
        replay_same.last().expect("last output").state_hash,
        hash_at_15
    );

    // Rewind 5 ticks and diverge with double speed
    let rewind_report = solver.rewind_by_ticks(5).expect("rewind 5 ticks");
    assert_eq!(rewind_report.to_tick, 10);
    let fast_inputs = vec![TimelineStepInput::new(0.1, 2.0); 5];
    let (_, replay_fast) = solver
        .rollback_and_resimulate_clip(10, &clip, &skeleton, &track, &fast_inputs)
        .expect("resimulate double speed");
    assert_ne!(
        replay_fast.last().expect("fast last").state_hash,
        hash_at_15
    );
    assert!(solver.accumulator().total_local_translation().z > 3.5);
}

#[test]
fn timeline_snapshot_restore_and_dual_run_blake3_determinism() {
    let skeleton = build_test_skeleton();
    let clip = build_locomotion_clip();
    let track = build_combat_event_track();

    let run_scenario = || {
        let config = RootMotionTimelineConfig::new(0)
            .with_looping(true)
            .with_max_history_ticks(64);
        let mut solver = RootMotionTimelineSolver::new(config);

        for _ in 0..8 {
            solver.step_clip(&clip, &skeleton, &track, 0.1, 1.0);
        }
        let snap = solver.capture_snapshot();
        let snap_hash = snap.blake3_hash();
        assert_eq!(snap_hash, solver.blake3_state_hash());

        for _ in 0..6 {
            solver.step_clip(&clip, &skeleton, &track, 0.1, 1.25);
        }
        assert_ne!(solver.blake3_state_hash(), snap_hash);

        solver.restore_snapshot(&snap);
        assert_eq!(solver.blake3_state_hash(), snap_hash);
        assert_eq!(solver.current_tick(), 8);

        for _ in 0..7 {
            solver.step_clip(&clip, &skeleton, &track, 0.1, 1.0);
        }

        let range_events = solver.query_events_in_tick_range(1, 15);
        let window_events = solver.query_events_in_time_window(0.4, 0.9);
        assert!(!range_events.is_empty());
        assert!(!window_events.is_empty());

        (solver.blake3_state_hash(), range_events, window_events)
    };

    let (hash_a, range_a, win_a) = run_scenario();
    let (hash_b, range_b, win_b) = run_scenario();
    assert_eq!(hash_a, hash_b);
    assert_eq!(range_a, range_b);
    assert_eq!(win_a, win_b);
}

#[test]
fn timeline_reverse_playback_and_degenerate_input_zero_panic_guardrails() {
    let skeleton = build_test_skeleton();
    let clip = build_locomotion_clip();
    let track = build_combat_event_track();

    let policy = RootMotionExtractionPolicy::new(0)
        .with_rotation_mode(RootMotionRotationMode::Full3D)
        .with_translation_scale(Vec3::new(1.0, 1.0, 1.0));
    let rev_delta =
        extract_clip_root_motion_with_policy(&clip, &skeleton, &policy, 0.2, 0.5, -1.0, true);
    assert!(rev_delta.is_finite());
    assert!((rev_delta.delta_translation.z + 1.0).abs() <= 1e-4);

    let config = RootMotionTimelineConfig::new(0)
        .with_policy(
            RootMotionExtractionPolicy::new(0)
                .with_translation_scale(Vec3::new(f32::NAN, f32::INFINITY, 1.0))
                .with_rotation_scale(f32::NAN)
                .with_max_linear_step(Some(-1.0))
                .with_max_angular_step_rad(Some(f32::NAN)),
        )
        .with_max_history_ticks(3);
    let mut solver = RootMotionTimelineSolver::new(config);

    for _ in 0..6 {
        let out = solver.step_clip(&clip, &skeleton, &track, f32::NAN, f32::INFINITY);
        assert!(out.root_motion.is_finite());
        assert!(out.kcc_handoff.is_finite());
    }
    assert_eq!(solver.oldest_history_tick(), 3);
    assert_eq!(
        solver.rollback_to_tick(7),
        Err(RootMotionTimelineError::TargetTickInFuture {
            target_tick: 7,
            current_tick: 6,
        })
    );
    assert_eq!(
        solver.rollback_to_tick(1),
        Err(RootMotionTimelineError::TargetTickOutOfHistory {
            target_tick: 1,
            oldest_tick: 3,
            current_tick: 6,
        })
    );

    let unwrapped = unwrap_yaw_sequence(&[f32::NAN, 3.0, -3.0, -2.5]);
    assert_eq!(unwrapped.len(), 4);
    assert!(unwrapped.iter().all(|v| v.is_finite()));
}

use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind};

use glam::{Mat4, Quat, Vec2, Vec3, Vec4};
use unbound_engine_animation::{
    AnimEventPayload, AnimNotifyPhase, AnimatedSkeleton, AnimationClip, AnimationCurve,
    AnimationEvent, AnimationEventMarker, AnimationEventTrack, AnimationNotifyState,
    AnimationPlayer, AnimationPlugin, CurveExtrapolation, CurveInterpolation, EntityAnimationEvent,
    EventTriggerCursor, Joint, JointTransform, Keyframe, NotifyEndReason, PlaybackMode,
    ScalarCurve, Skeleton, Vec3Curve, reset_animation_pie_state_with_events,
};
use unbound_engine_core::{EngineApp, FixedTimestepClock, PieParticipant, Transform};

fn count_events(events: &[AnimationEvent]) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
    for ev in events {
        *counts.entry(ev.name.clone()).or_insert(0) += 1;
    }
    counts
}

struct PieScopeGuard<'a, P: PieParticipant> {
    participant: &'a mut P,
}

impl<'a, P: PieParticipant> PieScopeGuard<'a, P> {
    fn enter(participant: &'a mut P) -> Self {
        participant.capture_pie_snapshot();
        Self { participant }
    }

    fn get(&self) -> &P {
        self.participant
    }

    fn get_mut(&mut self) -> &mut P {
        self.participant
    }
}

impl<P: PieParticipant> Drop for PieScopeGuard<'_, P> {
    fn drop(&mut self) {
        self.participant.reset_pie_state();
        self.participant.restore_pie_snapshot();
    }
}

#[test]
fn event_track_multi_cycle_loop_wrap_and_exact_boundaries_zero_miss_zero_dup() {
    let mut track = AnimationEventTrack::new(1.0);
    track
        .push(0.0, "ev_start")
        .push(0.5, "ev_mid_a")
        .push(0.5, "ev_mid_b")
        .push(1.0, "ev_end");

    let mut cursor = EventTriggerCursor::new(true);
    let mut fired_all = Vec::new();
    for _ in 0..16 {
        fired_all.extend(cursor.advance(&track, 0.25));
    }
    let counts = count_events(&fired_all);
    assert_eq!(counts.get("ev_start"), Some(&4));
    assert_eq!(counts.get("ev_mid_a"), Some(&4));
    assert_eq!(counts.get("ev_mid_b"), Some(&4));
    assert_eq!(counts.get("ev_end"), Some(&4));
    assert_eq!(cursor.wrap_count(), 4);
    assert_eq!(cursor.current_time(), 0.0);

    let mid_seq: Vec<&str> = fired_all
        .iter()
        .filter(|e| e.name.starts_with("ev_mid_"))
        .map(|e| e.name.as_str())
        .collect();
    assert_eq!(
        mid_seq,
        vec![
            "ev_mid_a", "ev_mid_b", "ev_mid_a", "ev_mid_b", "ev_mid_a", "ev_mid_b", "ev_mid_a",
            "ev_mid_b",
        ]
    );

    let mut multi_cursor = EventTriggerCursor::new(true);
    let burst = multi_cursor.advance(&track, 3.5);
    let burst_counts = count_events(&burst);
    assert_eq!(burst_counts.get("ev_start"), Some(&4));
    assert_eq!(burst_counts.get("ev_mid_a"), Some(&4));
    assert_eq!(burst_counts.get("ev_mid_b"), Some(&4));
    assert_eq!(burst_counts.get("ev_end"), Some(&3));
    assert_eq!(multi_cursor.wrap_count(), 3);
    assert!((multi_cursor.current_time() - 0.5).abs() < 1e-6);

    let tail = multi_cursor.advance(&track, 0.5);
    let tail_names: Vec<&str> = tail.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(tail_names, vec!["ev_end"]);
    assert_eq!(multi_cursor.wrap_count(), 4);
    assert_eq!(multi_cursor.current_time(), 0.0);

    let mut exact_cursor = EventTriggerCursor::new(true);
    let exact_3 = exact_cursor.advance(&track, 3.0);
    let exact_counts = count_events(&exact_3);
    assert_eq!(exact_counts.get("ev_start"), Some(&3));
    assert_eq!(exact_counts.get("ev_mid_a"), Some(&3));
    assert_eq!(exact_counts.get("ev_mid_b"), Some(&3));
    assert_eq!(exact_counts.get("ev_end"), Some(&3));
}

#[test]
fn event_track_reverse_playback_order_seek_and_direction_reversal() {
    let mut track = AnimationEventTrack::new(1.0);
    track
        .push(0.0, "start")
        .push(0.25, "quarter")
        .push(0.5, "mid_first")
        .push(0.5, "mid_second")
        .push(0.75, "three_quarter")
        .push(1.0, "end");

    let mut cursor = EventTriggerCursor::new(false);
    cursor.seek(&track, 1.0);
    let mut rev_names = Vec::new();
    for _ in 0..4 {
        let fired = cursor.advance(&track, -0.25);
        rev_names.extend(fired.into_iter().map(|e| e.name));
    }
    assert_eq!(
        rev_names,
        vec![
            "end",
            "three_quarter",
            "mid_first",
            "mid_second",
            "quarter",
            "start",
        ]
    );
    assert!(cursor.advance(&track, -0.5).is_empty());

    let mut loop_rev = EventTriggerCursor::new(true);
    loop_rev.seek(&track, 0.25);
    let mut back_events = loop_rev.advance(&track, -2.5);
    back_events.extend(loop_rev.advance(&track, -0.5));
    let back_counts = count_events(&back_events);
    assert_eq!(back_counts.get("start"), Some(&3));
    assert_eq!(back_counts.get("quarter"), Some(&3));
    assert_eq!(back_counts.get("mid_first"), Some(&3));
    assert_eq!(back_counts.get("mid_second"), Some(&3));
    assert_eq!(back_counts.get("three_quarter"), Some(&3));
    assert_eq!(back_counts.get("end"), Some(&3));

    let mut bounce = EventTriggerCursor::new(false);
    bounce.seek(&track, 0.1);
    let f1 = bounce.advance(&track, 0.4);
    assert_eq!(
        f1.iter().map(|e| e.name.as_str()).collect::<Vec<_>>(),
        vec!["quarter", "mid_first", "mid_second"]
    );
    let b1 = bounce.advance(&track, -0.25);
    assert_eq!(
        b1.iter().map(|e| e.name.as_str()).collect::<Vec<_>>(),
        vec!["quarter"]
    );
    let f2 = bounce.advance(&track, 0.5);
    assert_eq!(
        f2.iter().map(|e| e.name.as_str()).collect::<Vec<_>>(),
        vec!["mid_first", "mid_second", "three_quarter"]
    );
}

#[test]
fn out_of_order_registration_dual_run_bit_for_bit_determinism() {
    let mut track_a = AnimationEventTrack::new(2.0);
    track_a
        .add_event(AnimationEvent::new(0.0, "ev_0").with_payload(AnimEventPayload::tag("p0")))
        .add_event(AnimationEvent::new(0.35, "ev_1").with_payload(AnimEventPayload::int(1)))
        .add_event(AnimationEvent::new(1.1, "ev_2").with_payload(AnimEventPayload::from_f32(-0.0)))
        .add_event(
            AnimationEvent::new(1.75, "ev_3").with_payload(AnimEventPayload::from_vec3([
                1.0,
                f32::NAN,
                -0.0,
            ])),
        )
        .add_event(
            AnimationEvent::new(2.0, "ev_4")
                .with_payload(AnimEventPayload::pairs([("k2", "v2"), ("k1", "v1")])),
        )
        .add_notify_state(
            AnimationNotifyState::new(2, 0.5, 1.5, "combo_window")
                .with_payload(AnimEventPayload::pairs([("b", "2"), ("a", "1")])),
        )
        .add_notify_state(
            AnimationNotifyState::new(1, 0.2, 0.9, "hit_box")
                .with_payload(AnimEventPayload::from_f32(12.5)),
        );

    let mut track_b = AnimationEventTrack::new(2.0);
    track_b
        .add_notify_state(
            AnimationNotifyState::new(1, 0.2, 0.9, "hit_box")
                .with_payload(AnimEventPayload::from_f32(12.5)),
        )
        .add_notify_state(
            AnimationNotifyState::new(2, 0.5, 1.5, "combo_window")
                .with_payload(AnimEventPayload::pairs([("a", "1"), ("b", "2")])),
        )
        .add_event(
            AnimationEvent::new(2.0, "ev_4")
                .with_payload(AnimEventPayload::pairs([("k1", "v1"), ("k2", "v2")])),
        )
        .add_event(
            AnimationEvent::new(1.1, "ev_2").with_payload(AnimEventPayload::from_f32(f32::NAN)),
        )
        .add_event(AnimationEvent::new(0.0, "ev_0").with_payload(AnimEventPayload::tag("p0")))
        .add_event(
            AnimationEvent::new(1.75, "ev_3")
                .with_payload(AnimEventPayload::from_vec3([1.0, 0.0, 0.0])),
        )
        .add_event(AnimationEvent::new(0.35, "ev_1").with_payload(AnimEventPayload::int(1)));

    assert_eq!(track_a.events(), track_b.events());
    assert_eq!(track_a.blake3_hash(), track_b.blake3_hash());

    let mut cursor_a = EventTriggerCursor::new(true);
    let mut cursor_b = EventTriggerCursor::new(true);

    let script = [
        0.2_f32,
        0.5,
        1.8,
        -0.9,
        f32::NAN,
        3.25,
        -2.75,
        f32::INFINITY,
        0.0,
        -0.0,
        0.4,
    ];
    for (step_idx, &dt) in script.iter().enumerate() {
        let fired_a = cursor_a.advance(&track_a, dt);
        let fired_b = cursor_b.advance(&track_b, dt);
        assert_eq!(fired_a, fired_b, "step {step_idx}: fired events diverged");
        assert_eq!(
            cursor_a.blake3_hash(),
            cursor_b.blake3_hash(),
            "step {step_idx}: cursor BLAKE3 hash diverged"
        );
    }

    let curve_a = ScalarCurve::from_keyframes([
        Keyframe::cubic_hermite(0.0, 0.0, 0.0, 2.0),
        Keyframe::cubic_hermite(1.0, 1.5, 1.0, 1.0),
        Keyframe::cubic_hermite(2.5, 0.5, -1.0, 0.0),
    ])
    .with_extrapolation(CurveExtrapolation::PingPong, CurveExtrapolation::Loop);

    let curve_b = ScalarCurve::from_keyframes([
        Keyframe::cubic_hermite(2.5, 0.5, -1.0, 0.0),
        Keyframe::cubic_hermite(0.0, 0.0, 0.0, 2.0),
        Keyframe::cubic_hermite(1.0, 1.5, 1.0, 1.0),
    ])
    .with_extrapolation(CurveExtrapolation::PingPong, CurveExtrapolation::Loop);

    assert_eq!(curve_a.state_hash(), curve_b.state_hash());
    for i in -20..=40 {
        let t = i as f32 * 0.125;
        assert_eq!(
            curve_a.sample(t).to_bits(),
            curve_b.sample(t).to_bits(),
            "curve sample bit mismatch at t={t}"
        );
    }
}

#[test]
fn curve_interpolation_continuity_and_pre_post_extrapolation_boundaries() {
    let step_curve = ScalarCurve::from_keyframes([
        Keyframe::step(0.0, 10.0),
        Keyframe::step(1.0, 20.0),
        Keyframe::step(2.0, 30.0),
    ]);
    assert_eq!(
        step_curve.keyframes()[0].interpolation,
        CurveInterpolation::Step
    );
    assert_eq!(step_curve.sample(0.0), 10.0);
    assert_eq!(step_curve.sample(0.999), 10.0);
    assert_eq!(step_curve.sample(1.0), 20.0);
    assert_eq!(step_curve.sample(1.5), 20.0);
    assert_eq!(step_curve.sample(2.0), 30.0);

    let linear_curve = ScalarCurve::from_keyframes([
        Keyframe::linear(1.0, 999.0),
        Keyframe::linear(0.0, 0.0),
        Keyframe::linear(1.0, 4.0),
        Keyframe::linear(2.0, 8.0),
    ]);
    assert_eq!(linear_curve.len(), 3);
    assert!((linear_curve.sample(0.5) - 2.0).abs() < 1e-6);
    assert!((linear_curve.sample(1.5) - 6.0).abs() < 1e-6);

    let hermite = ScalarCurve::from_keyframes([
        Keyframe::cubic_hermite(0.0, 0.0, 2.0, 2.0),
        Keyframe::cubic_hermite(2.0, 4.0, 2.0, 2.0),
        Keyframe::cubic_hermite(4.0, 4.0, 0.0, 0.0),
    ]);
    assert!((hermite.sample(1.0) - 2.0).abs() < 1e-5);
    let eps = 1e-4_f32;
    let left_val = hermite.sample(2.0 - eps);
    let mid_val = hermite.sample(2.0);
    let right_val = hermite.sample(2.0 + eps);
    assert!((mid_val - 4.0).abs() < 1e-6);
    assert!((left_val - mid_val).abs() < 1e-3);
    assert!((right_val - mid_val).abs() < 1e-3);
    let left_slope = (mid_val - left_val) / eps;
    let right_slope = (right_val - mid_val) / eps;
    assert!((left_slope - 2.0).abs() < 1e-2, "left_slope={left_slope}");
    assert!(
        (right_slope - 2.0).abs() < 1e-2,
        "right_slope={right_slope}"
    );

    let base_keys = [
        Keyframe::linear(1.0, 0.0_f32),
        Keyframe::linear(3.0, 10.0_f32),
    ];

    let clamped = AnimationCurve::from_keyframes(base_keys)
        .with_extrapolation(CurveExtrapolation::Clamp, CurveExtrapolation::Clamp);
    assert_eq!(clamped.sample(-5.0), 0.0);
    assert_eq!(clamped.sample(9.0), 10.0);

    let looped = AnimationCurve::from_keyframes(base_keys)
        .with_extrapolation(CurveExtrapolation::Loop, CurveExtrapolation::Loop);
    assert!((looped.sample(0.5) - 7.5).abs() < 1e-5);
    assert!((looped.sample(3.5) - 2.5).abs() < 1e-5);
    assert!((looped.sample(5.5) - 2.5).abs() < 1e-5);

    let ping_pong = AnimationCurve::from_keyframes(base_keys)
        .with_extrapolation(CurveExtrapolation::PingPong, CurveExtrapolation::PingPong);
    assert!((ping_pong.sample(0.5) - 2.5).abs() < 1e-5);
    assert!((ping_pong.sample(3.5) - 7.5).abs() < 1e-5);
    assert!((ping_pong.sample(5.0) - 0.0).abs() < 1e-5);

    let v3_curve = Vec3Curve::from_keyframes([
        Keyframe::cubic_hermite(0.0, Vec3::ZERO, Vec3::ZERO, Vec3::new(0.0, 4.0, 0.0)),
        Keyframe::cubic_hermite(
            2.0,
            Vec3::new(10.0, 0.0, 0.0),
            Vec3::new(0.0, -4.0, 0.0),
            Vec3::ZERO,
        ),
    ])
    .with_post_extrapolation(CurveExtrapolation::PingPong);
    let v3_mid = v3_curve.sample(1.0);
    assert!((v3_mid - Vec3::new(5.0, 2.0, 0.0)).length() < 1e-4);
    assert!((v3_curve.sample(3.0) - v3_mid).length() < 1e-4);

    let v2_curve = AnimationCurve::<Vec2>::from_keyframes([
        Keyframe::linear(0.0, Vec2::new(1.0, 2.0)),
        Keyframe::linear(1.0, Vec2::new(3.0, 6.0)),
    ]);
    assert!((v2_curve.sample(0.5) - Vec2::new(2.0, 4.0)).length() < 1e-6);

    let v4_curve = AnimationCurve::<Vec4>::from_keyframes([
        Keyframe::linear(0.0, Vec4::new(0.0, 1.0, 2.0, 3.0)),
        Keyframe::linear(1.0, Vec4::new(4.0, 5.0, 6.0, 7.0)),
    ]);
    assert!((v4_curve.sample(0.5) - Vec4::new(2.0, 3.0, 4.0, 5.0)).length() < 1e-6);
}

#[test]
fn malformed_nan_inf_negative_zero_and_empty_curves_zero_panic() {
    let empty_f32 = ScalarCurve::new();
    let empty_v3 = Vec3Curve::new();
    for &t in &[
        f32::NAN,
        f32::INFINITY,
        f32::NEG_INFINITY,
        -0.0,
        0.0,
        -100.0,
        100.0,
    ] {
        assert_eq!(empty_f32.sample(t).to_bits(), 0.0_f32.to_bits());
        assert_eq!(empty_v3.sample(t), Vec3::ZERO);
    }

    let dirty_curve = Vec3Curve::from_keyframes([
        Keyframe::cubic_hermite(
            f32::NAN,
            Vec3::new(f32::NAN, f32::INFINITY, -0.0),
            Vec3::new(f32::INFINITY, f32::NEG_INFINITY, f32::NAN),
            Vec3::new(f32::NEG_INFINITY, f32::NAN, f32::INFINITY),
        ),
        Keyframe::cubic_hermite(
            -0.0,
            Vec3::new(1.0, -0.0, 2.0),
            Vec3::new(f32::NAN, 3.0, f32::INFINITY),
            Vec3::new(4.0, f32::NEG_INFINITY, -0.0),
        ),
        Keyframe::cubic_hermite(
            1.0,
            Vec3::new(3.0, 4.0, 5.0),
            Vec3::new(f32::INFINITY, f32::NAN, 1.0),
            Vec3::new(1.0, f32::NEG_INFINITY, f32::NAN),
        ),
    ])
    .with_extrapolation(CurveExtrapolation::Loop, CurveExtrapolation::PingPong);

    assert_eq!(dirty_curve.len(), 2);
    assert_eq!(dirty_curve.keyframes()[0].time.to_bits(), 0.0_f32.to_bits());
    for &t in &[
        f32::NAN,
        f32::INFINITY,
        f32::NEG_INFINITY,
        -0.0,
        -3.5,
        0.5,
        4.25,
    ] {
        let v = dirty_curve.sample(t);
        assert!(v.is_finite(), "non-finite Vec3 sampled at t={t}: {v:?}");
    }

    let mut dirty_track = AnimationEventTrack::new(f32::INFINITY);
    assert_eq!(dirty_track.duration(), 0.0);
    dirty_track
        .push(f32::NAN, "nan_ev")
        .push(f32::NEG_INFINITY, "neg_inf_ev")
        .push(-0.0, "neg_zero_ev");
    let mut cursor = EventTriggerCursor::new(true);
    cursor.seek(&dirty_track, f32::NAN);
    assert!(cursor.advance(&dirty_track, f32::NAN).is_empty());
    assert!(cursor.advance(&dirty_track, f32::INFINITY).is_empty());
    assert!(cursor.advance(&dirty_track, f32::NEG_INFINITY).is_empty());
    assert!(cursor.advance(&dirty_track, -0.0).is_empty());

    let finite_track = AnimationEventTrack::new(1.0);
    let mut huge_cursor = EventTriggerCursor::new(true);
    let _ = huge_cursor.advance(&finite_track, f32::MAX);
    assert!(huge_cursor.current_time().is_finite());
}

#[test]
fn pie_normal_and_panic_exit_zero_residual_hash_verification() {
    let mut track = AnimationEventTrack::new(1.0);
    track
        .add_event(AnimationEvent::new(0.0, "start").with_payload(AnimEventPayload::tag("init")))
        .add_event(AnimationEvent::new(0.5, "hit").with_payload(AnimEventPayload::tag("dmg")))
        .add_event(AnimationEvent::new(1.0, "finish"));

    let mut cursor = EventTriggerCursor::new(true);
    cursor.seek(&track, 0.25);

    let pre_track_hash = track.state_hash();
    let pre_cursor_hash = cursor.state_hash();

    for cycle in 0..2 {
        {
            let mut track_guard = PieScopeGuard::enter(&mut track);
            let mut cursor_guard = PieScopeGuard::enter(&mut cursor);

            track_guard
                .get_mut()
                .push(0.75, format!("runtime_only_{cycle}"));
            let fired = cursor_guard.get_mut().advance(track_guard.get(), 2.4);
            assert!(!fired.is_empty());
            assert_ne!(track_guard.get().state_hash(), pre_track_hash);
            assert_ne!(cursor_guard.get().state_hash(), pre_cursor_hash);
        }

        assert_eq!(track.state_hash(), pre_track_hash);
        assert_eq!(cursor.state_hash(), pre_cursor_hash);
        assert_eq!(cursor.total_triggered_count(), 0);
        assert_eq!(cursor.wrap_count(), 0);
        assert!(cursor.last_fired().is_empty());
        assert_eq!(track.len(), 3);
    }

    let panic_result = catch_unwind(AssertUnwindSafe(|| {
        let mut track_guard = PieScopeGuard::enter(&mut track);
        let mut cursor_guard = PieScopeGuard::enter(&mut cursor);

        track_guard.get_mut().push(0.9, "leaked_before_panic");
        let _ = cursor_guard.get_mut().advance(track_guard.get(), 4.75);
        assert!(cursor_guard.get().total_triggered_count() > 0);
        panic!("simulated PIE runtime panic");
    }));
    assert!(panic_result.is_err(), "expected simulated panic to unwind");

    assert_eq!(track.participant_name(), "animation_event_track");
    assert_eq!(cursor.participant_name(), "animation_event_trigger_cursor");
    assert_eq!(track.state_hash(), pre_track_hash);
    assert_eq!(cursor.state_hash(), pre_cursor_hash);
    assert_eq!(track.len(), 3);
    assert_eq!(cursor.total_triggered_count(), 0);
    assert_eq!(cursor.wrap_count(), 0);
    assert!(cursor.last_fired().is_empty());
    assert!((cursor.current_time() - 0.25).abs() < 1e-6);
}

fn assert_begin_end_paired(phases: &[AnimNotifyPhase]) {
    let mut begin_counts: BTreeMap<u64, usize> = BTreeMap::new();
    let mut end_counts: BTreeMap<u64, usize> = BTreeMap::new();
    for phase in phases {
        match *phase {
            AnimNotifyPhase::Begin { notify_id } => {
                *begin_counts.entry(notify_id).or_insert(0) += 1;
            }
            AnimNotifyPhase::End { notify_id, .. } => {
                *end_counts.entry(notify_id).or_insert(0) += 1;
            }
            AnimNotifyPhase::Instant | AnimNotifyPhase::Tick { .. } => {}
        }
    }
    assert!(!begin_counts.is_empty());
    assert_eq!(begin_counts, end_counts);
}

#[test]
fn notify_state_strict_begin_end_pairing_across_all_interruption_scenarios() {
    let mut track = AnimationEventTrack::new(1.0);
    track
        .add_notify_state(
            AnimationNotifyState::new(30, 0.2, 0.7, "attack_active")
                .with_payload(AnimEventPayload::int(42)),
        )
        .add_notify_state(
            AnimationNotifyState::new(10, 0.5, 1.0, "tail_window")
                .with_payload(AnimEventPayload::tag("tail")),
        );

    let mut completed_cursor = EventTriggerCursor::new(false);
    let mut completed_events = Vec::new();
    for _ in 0..10 {
        completed_events.extend(completed_cursor.advance(&track, 0.1));
    }
    let completed_phases: Vec<AnimNotifyPhase> = completed_events.iter().map(|e| e.phase).collect();
    assert_begin_end_paired(&completed_phases);
    assert!(completed_phases.contains(&AnimNotifyPhase::End {
        notify_id: 30,
        reason: NotifyEndReason::Completed,
    }));
    assert!(completed_phases.contains(&AnimNotifyPhase::End {
        notify_id: 10,
        reason: NotifyEndReason::Completed,
    }));
    assert!(completed_cursor.active_notifies().is_empty());

    let mut seek_cursor = EventTriggerCursor::new(false);
    let mut seek_events = seek_cursor.advance(&track, 0.6);
    assert_eq!(seek_cursor.active_notifies().len(), 2);
    let seek_ends = seek_cursor.seek(&track, 0.0);
    assert_eq!(
        seek_ends.iter().map(|e| e.phase).collect::<Vec<_>>(),
        vec![
            AnimNotifyPhase::End {
                notify_id: 10,
                reason: NotifyEndReason::Seeked,
            },
            AnimNotifyPhase::End {
                notify_id: 30,
                reason: NotifyEndReason::Seeked,
            },
        ]
    );
    seek_events.extend(seek_ends);
    assert_begin_end_paired(&seek_events.iter().map(|e| e.phase).collect::<Vec<_>>());
    assert!(seek_cursor.active_notifies().is_empty());

    let mut loop_cursor = EventTriggerCursor::new(true);
    let mut loop_events = Vec::new();
    for _ in 0..20 {
        loop_events.extend(loop_cursor.advance(&track, 0.1));
    }
    let loop_phases: Vec<AnimNotifyPhase> = loop_events.iter().map(|e| e.phase).collect();
    assert_begin_end_paired(&loop_phases);
    assert!(loop_phases.contains(&AnimNotifyPhase::End {
        notify_id: 10,
        reason: NotifyEndReason::LoopWrapped,
    }));
    assert!(loop_cursor.active_notifies().is_empty());

    let mut exit_cursor = EventTriggerCursor::new(false);
    let mut exit_events = exit_cursor.advance(&track, 0.6);
    let exited = exit_cursor.notify_state_exited(&track);
    assert_eq!(
        exited.iter().map(|e| e.phase).collect::<Vec<_>>(),
        vec![
            AnimNotifyPhase::End {
                notify_id: 10,
                reason: NotifyEndReason::StateExited,
            },
            AnimNotifyPhase::End {
                notify_id: 30,
                reason: NotifyEndReason::StateExited,
            },
        ]
    );
    exit_events.extend(exited);
    assert_begin_end_paired(&exit_events.iter().map(|e| e.phase).collect::<Vec<_>>());
    assert!(exit_cursor.active_notifies().is_empty());

    let mut pie_cursor = EventTriggerCursor::new(false);
    let mut pie_events = pie_cursor.advance(&track, 0.6);
    let pie_ends = pie_cursor.reset_pie_state_collecting(&track);
    assert_eq!(
        pie_ends.iter().map(|e| e.phase).collect::<Vec<_>>(),
        vec![
            AnimNotifyPhase::End {
                notify_id: 10,
                reason: NotifyEndReason::Cancelled,
            },
            AnimNotifyPhase::End {
                notify_id: 30,
                reason: NotifyEndReason::Cancelled,
            },
        ]
    );
    pie_events.extend(pie_ends);
    assert_begin_end_paired(&pie_events.iter().map(|e| e.phase).collect::<Vec<_>>());
    assert!(pie_cursor.active_notifies().is_empty());
}

#[test]
fn animation_plugin_fixed_step_propagates_payload_and_notify_phases_end_to_end() {
    let skeleton = Skeleton::new(vec![Joint::new(
        "root",
        None,
        JointTransform::from_trs(Vec3::ZERO, Quat::IDENTITY, Vec3::ONE),
        Mat4::IDENTITY,
    )])
    .expect("valid skeleton");

    let mut attack_clip = AnimationClip::new("attack", 1.0, BTreeMap::new()).expect("attack clip");
    attack_clip.add_event(AnimationEventMarker::new(0.2, "sfx_swing").with_payload(
        AnimEventPayload::pairs([("bone", "hand_r"), ("cue", "slash")]),
    ));
    attack_clip.add_notify_state(
        AnimationNotifyState::new(7, 0.1, 0.8, "melee_hitbox")
            .with_payload(AnimEventPayload::from_vec3([0.0, 1.0, 2.0])),
    );

    let idle_clip = AnimationClip::new("idle", 1.0, BTreeMap::new()).expect("idle clip");

    let mut player = AnimationPlayer::new(vec![attack_clip, idle_clip]);
    player
        .play(0, 0, PlaybackMode::OnceClamp, 1.0)
        .expect("play attack");

    let animated = AnimatedSkeleton::new(skeleton, player);
    let mut app = EngineApp::with_clock(FixedTimestepClock::new(0.1, 0.5));
    app.add_plugin(AnimationPlugin);
    let entity = app.world_mut().spawn((Transform::IDENTITY, animated));
    app.initialize();

    let mut recorded: Vec<EntityAnimationEvent> = Vec::new();
    for _ in 0..4 {
        app.step_frame(0.1);
        recorded.extend(
            app.events()
                .read::<EntityAnimationEvent>()
                .into_iter()
                .cloned(),
        );
    }

    assert!(recorded.iter().any(|ev| {
        ev.entity == entity
            && ev.event_id == "sfx_swing"
            && ev.phase == AnimNotifyPhase::Instant
            && ev.payload == AnimEventPayload::pairs([("bone", "hand_r"), ("cue", "slash")])
    }));
    assert!(recorded.iter().any(|ev| {
        ev.entity == entity
            && ev.event_id == "melee_hitbox"
            && ev.phase == AnimNotifyPhase::Begin { notify_id: 7 }
            && ev.payload == AnimEventPayload::from_vec3([0.0, 1.0, 2.0])
    }));
    assert!(recorded.iter().any(|ev| {
        ev.entity == entity
            && ev.event_id == "melee_hitbox"
            && matches!(ev.phase, AnimNotifyPhase::Tick { notify_id: 7, .. })
    }));

    if let Ok(mut anim) = app.world_mut().get_mut::<AnimatedSkeleton>(entity) {
        anim.player
            .play(0, 1, PlaybackMode::Loop, 1.0)
            .expect("switch to idle");
    }
    app.step_frame(0.1);
    recorded.extend(
        app.events()
            .read::<EntityAnimationEvent>()
            .into_iter()
            .cloned(),
    );

    assert!(recorded.iter().any(|ev| {
        ev.entity == entity
            && ev.event_id == "melee_hitbox"
            && ev.phase
                == AnimNotifyPhase::End {
                    notify_id: 7,
                    reason: NotifyEndReason::StateExited,
                }
            && ev.payload == AnimEventPayload::from_vec3([0.0, 1.0, 2.0])
    }));
    assert_begin_end_paired(&recorded.iter().map(|e| e.phase).collect::<Vec<_>>());

    if let Ok(mut anim) = app.world_mut().get_mut::<AnimatedSkeleton>(entity) {
        anim.player
            .play(0, 0, PlaybackMode::OnceClamp, 1.0)
            .expect("replay attack");
    }
    let mut pie_recorded: Vec<EntityAnimationEvent> = Vec::new();
    for _ in 0..3 {
        app.step_frame(0.1);
        pie_recorded.extend(
            app.events()
                .read::<EntityAnimationEvent>()
                .into_iter()
                .cloned(),
        );
    }
    let pie_reset_events = reset_animation_pie_state_with_events(app.world_mut(), 99);
    assert_eq!(pie_reset_events.len(), 1);
    assert_eq!(
        pie_reset_events[0].phase,
        AnimNotifyPhase::End {
            notify_id: 7,
            reason: NotifyEndReason::Cancelled,
        }
    );
    pie_recorded.extend(pie_reset_events);
    assert_begin_end_paired(&pie_recorded.iter().map(|e| e.phase).collect::<Vec<_>>());
}

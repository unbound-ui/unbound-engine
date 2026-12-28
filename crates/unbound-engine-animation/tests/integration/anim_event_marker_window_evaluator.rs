use std::panic::{AssertUnwindSafe, catch_unwind};

use unbound_engine_animation::{
    ANIM_EVENT_MARKER_WINDOW_EVALUATOR_HASH_DOMAIN, AnimEventMarkerWindowEvaluator,
    EVENT_WINDOW_WEIGHT_BPS_SCALE, EventClipId, EventClipSpec, EventMarkerId, EventMarkerKind,
    EventMarkerSpec, EventPlaybackDirection, EventPlaybackMode, EventTagId, EventTrackConfig,
    EventTrackId, EventTrackStep, EventTriggerPhase, EventWindowEvaluatorConfig,
    EventWindowEvaluatorError,
};
use unbound_engine_core::PieParticipant;

fn build_combat_evaluator() -> AnimEventMarkerWindowEvaluator {
    let mut eval = AnimEventMarkerWindowEvaluator::new(EventWindowEvaluatorConfig::default())
        .expect("valid default config");

    let slash_clip = EventClipId(10);
    let walk_clip = EventClipId(20);
    eval.register_clip(EventClipSpec {
        clip_id: slash_clip,
        duration_ticks: 100,
    })
    .expect("register slash clip");
    eval.register_clip(EventClipSpec {
        clip_id: walk_clip,
        duration_ticks: 120,
    })
    .expect("register walk clip");

    eval.register_marker(
        slash_clip,
        EventMarkerSpec {
            marker_id: EventMarkerId(100),
            tag_id: EventTagId(1),
            payload_code: 11,
            priority: 10,
            min_weight_bps: 3_000,
            kind: EventMarkerKind::Instant { trigger_tick: 20 },
            allow_reverse_trigger: true,
        },
    )
    .expect("register windup marker");
    eval.register_marker(
        slash_clip,
        EventMarkerSpec {
            marker_id: EventMarkerId(101),
            tag_id: EventTagId(2),
            payload_code: 22,
            priority: 30,
            min_weight_bps: 5_000,
            kind: EventMarkerKind::Window {
                start_tick: 30,
                end_tick: 70,
            },
            allow_reverse_trigger: true,
        },
    )
    .expect("register hitbox window");
    eval.register_marker(
        slash_clip,
        EventMarkerSpec {
            marker_id: EventMarkerId(102),
            tag_id: EventTagId(3),
            payload_code: 33,
            priority: 20,
            min_weight_bps: 5_000,
            kind: EventMarkerKind::Instant { trigger_tick: 80 },
            allow_reverse_trigger: false,
        },
    )
    .expect("register forward-only recovery marker");

    eval.register_marker(
        walk_clip,
        EventMarkerSpec {
            marker_id: EventMarkerId(200),
            tag_id: EventTagId(4),
            payload_code: 44,
            priority: 20,
            min_weight_bps: 2_500,
            kind: EventMarkerKind::Instant { trigger_tick: 0 },
            allow_reverse_trigger: true,
        },
    )
    .expect("register footstep left");
    eval.register_marker(
        walk_clip,
        EventMarkerSpec {
            marker_id: EventMarkerId(201),
            tag_id: EventTagId(5),
            payload_code: 55,
            priority: 20,
            min_weight_bps: 2_500,
            kind: EventMarkerKind::Instant { trigger_tick: 60 },
            allow_reverse_trigger: true,
        },
    )
    .expect("register footstep right");

    eval.register_track(EventTrackConfig {
        track_id: EventTrackId(1),
        clip_id: slash_clip,
        playback_mode: EventPlaybackMode::Clamp,
        initial_tick: 0,
        blend_weight_bps: EVENT_WINDOW_WEIGHT_BPS_SCALE,
        enabled: true,
    })
    .expect("register slash track");
    eval.register_track(EventTrackConfig {
        track_id: EventTrackId(2),
        clip_id: walk_clip,
        playback_mode: EventPlaybackMode::Loop,
        initial_tick: 0,
        blend_weight_bps: 6_000,
        enabled: true,
    })
    .expect("register walk track");

    eval
}

#[test]
fn multi_track_window_lifecycle_priority_sorting_and_weight_gating() {
    let mut eval = build_combat_evaluator();
    assert_eq!(eval.clip_count(), 2);
    assert_eq!(eval.track_count(), 2);

    let step1 = eval
        .evaluate_step(&[
            EventTrackStep {
                track_id: EventTrackId(1),
                delta_ticks: 40,
                blend_weight_bps: 8_000,
                enabled: true,
            },
            EventTrackStep {
                track_id: EventTrackId(2),
                delta_ticks: 70,
                blend_weight_bps: 6_000,
                enabled: true,
            },
        ])
        .expect("step 1");

    assert_eq!(step1.evaluated_track_count, 2);
    assert_eq!(step1.events.len(), 4);
    assert_eq!(step1.events[0].marker_id, EventMarkerId(101));
    assert_eq!(step1.events[0].phase, EventTriggerPhase::WindowEnter);
    assert_eq!(step1.events[0].priority, 30);
    assert_eq!(step1.events[1].marker_id, EventMarkerId(200));
    assert_eq!(step1.events[1].phase, EventTriggerPhase::Instant);
    assert_eq!(step1.events[2].marker_id, EventMarkerId(201));
    assert_eq!(step1.events[2].phase, EventTriggerPhase::Instant);
    assert_eq!(step1.events[3].marker_id, EventMarkerId(100));
    assert_eq!(step1.events[3].phase, EventTriggerPhase::Instant);

    let step2 = eval
        .evaluate_step(&[EventTrackStep {
            track_id: EventTrackId(1),
            delta_ticks: 15,
            blend_weight_bps: 8_000,
            enabled: true,
        }])
        .expect("step 2");
    assert_eq!(step2.events.len(), 1);
    assert_eq!(step2.events[0].marker_id, EventMarkerId(101));
    assert_eq!(step2.events[0].phase, EventTriggerPhase::WindowActive);
    assert_eq!(step2.events[0].trigger_tick, 55);

    let step3 = eval
        .evaluate_step(&[EventTrackStep {
            track_id: EventTrackId(1),
            delta_ticks: 5,
            blend_weight_bps: 4_000,
            enabled: true,
        }])
        .expect("step 3 weight drop");
    assert_eq!(step3.events.len(), 1);
    assert_eq!(step3.events[0].marker_id, EventMarkerId(101));
    assert_eq!(step3.events[0].phase, EventTriggerPhase::WindowExit);
    assert_eq!(step3.suppressed_by_weight_count, 1);

    let step4 = eval
        .evaluate_step(&[EventTrackStep {
            track_id: EventTrackId(1),
            delta_ticks: 5,
            blend_weight_bps: 8_000,
            enabled: true,
        }])
        .expect("step 4 dedup in same cycle");
    assert!(step4.events.is_empty());
    assert_eq!(step4.deduplicated_count, 1);

    let step5 = eval
        .evaluate_step(&[EventTrackStep {
            track_id: EventTrackId(1),
            delta_ticks: 35,
            blend_weight_bps: 8_000,
            enabled: true,
        }])
        .expect("step 5 hit recovery");
    assert_eq!(step5.events.len(), 1);
    assert_eq!(step5.events[0].marker_id, EventMarkerId(102));
    assert_eq!(step5.events[0].trigger_tick, 80);
}

#[test]
fn loop_wrap_forward_and_reverse_intersection_and_deduplication() {
    let mut eval = AnimEventMarkerWindowEvaluator::new(EventWindowEvaluatorConfig::default())
        .expect("valid config");
    let clip_id = EventClipId(1);
    let track_id = EventTrackId(1);
    eval.register_clip(EventClipSpec {
        clip_id,
        duration_ticks: 100,
    })
    .expect("register clip");
    eval.register_marker(
        clip_id,
        EventMarkerSpec {
            marker_id: EventMarkerId(1),
            tag_id: EventTagId(1),
            payload_code: 1,
            priority: 10,
            min_weight_bps: 1_000,
            kind: EventMarkerKind::Instant { trigger_tick: 25 },
            allow_reverse_trigger: true,
        },
    )
    .expect("register instant");
    eval.register_marker(
        clip_id,
        EventMarkerSpec {
            marker_id: EventMarkerId(2),
            tag_id: EventTagId(2),
            payload_code: 2,
            priority: 5,
            min_weight_bps: 1_000,
            kind: EventMarkerKind::Window {
                start_tick: 60,
                end_tick: 90,
            },
            allow_reverse_trigger: true,
        },
    )
    .expect("register window");
    eval.register_track(EventTrackConfig {
        track_id,
        clip_id,
        playback_mode: EventPlaybackMode::Loop,
        initial_tick: 10,
        blend_weight_bps: 10_000,
        enabled: true,
    })
    .expect("register loop track");

    let fwd_multi = eval
        .evaluate_step(&[EventTrackStep {
            track_id,
            delta_ticks: 220,
            blend_weight_bps: 10_000,
            enabled: true,
        }])
        .expect("forward multi-loop");

    let instant_cycles: Vec<i64> = fwd_multi
        .events
        .iter()
        .filter(|e| e.marker_id == EventMarkerId(1))
        .map(|e| e.cycle_index)
        .collect();
    assert_eq!(instant_cycles, vec![0, 1, 2]);

    let window_enters = fwd_multi
        .events
        .iter()
        .filter(|e| e.marker_id == EventMarkerId(2) && e.phase == EventTriggerPhase::WindowEnter)
        .count();
    let window_exits = fwd_multi
        .events
        .iter()
        .filter(|e| e.marker_id == EventMarkerId(2) && e.phase == EventTriggerPhase::WindowExit)
        .count();
    assert_eq!(window_enters, 2);
    assert_eq!(window_exits, 2);

    let state = eval.track_state(track_id).expect("track state");
    assert_eq!(state.cursor_tick, 30);
    assert_eq!(state.cycle_index, 2);

    let rev_wrap = eval
        .evaluate_step(&[EventTrackStep {
            track_id,
            delta_ticks: -60,
            blend_weight_bps: 10_000,
            enabled: true,
        }])
        .expect("reverse wrap");

    assert_eq!(rev_wrap.deduplicated_count, 1);
    assert_eq!(rev_wrap.events.len(), 1);
    assert_eq!(rev_wrap.events[0].marker_id, EventMarkerId(2));
    assert_eq!(rev_wrap.events[0].phase, EventTriggerPhase::WindowEnter);
    assert_eq!(
        rev_wrap.events[0].direction,
        EventPlaybackDirection::Reverse
    );
    assert_eq!(rev_wrap.events[0].cycle_index, 1);

    let rev_state = eval.track_state(track_id).expect("track state after rev");
    assert_eq!(rev_state.cursor_tick, 70);
    assert_eq!(rev_state.cycle_index, 1);
    assert_eq!(rev_state.active_windows, vec![EventMarkerId(2)]);
}

#[test]
fn reverse_only_blocking_and_loop_budget_and_capacity_errors() {
    let config = EventWindowEvaluatorConfig {
        max_tracks: 1,
        max_clips: 1,
        max_markers_per_clip: 1,
        max_loops_per_step: 2,
    };
    let mut eval = AnimEventMarkerWindowEvaluator::new(config).expect("valid config");
    let c1 = EventClipId(1);
    let c2 = EventClipId(2);
    eval.register_clip(EventClipSpec {
        clip_id: c1,
        duration_ticks: 50,
    })
    .expect("register c1");
    assert_eq!(
        eval.register_clip(EventClipSpec {
            clip_id: c2,
            duration_ticks: 50,
        }),
        Err(EventWindowEvaluatorError::ClipCapacityExceeded { max_clips: 1 })
    );

    eval.register_marker(
        c1,
        EventMarkerSpec {
            marker_id: EventMarkerId(1),
            tag_id: EventTagId(1),
            payload_code: 0,
            priority: 0,
            min_weight_bps: 0,
            kind: EventMarkerKind::Instant { trigger_tick: 25 },
            allow_reverse_trigger: false,
        },
    )
    .expect("register m1");
    assert_eq!(
        eval.register_marker(
            c1,
            EventMarkerSpec {
                marker_id: EventMarkerId(2),
                tag_id: EventTagId(2),
                payload_code: 0,
                priority: 0,
                min_weight_bps: 0,
                kind: EventMarkerKind::Instant { trigger_tick: 30 },
                allow_reverse_trigger: true,
            },
        ),
        Err(EventWindowEvaluatorError::MarkerCapacityExceeded {
            clip_id: c1,
            max_markers: 1,
        })
    );

    let t1 = EventTrackId(1);
    let t2 = EventTrackId(2);
    eval.register_track(EventTrackConfig {
        track_id: t1,
        clip_id: c1,
        playback_mode: EventPlaybackMode::Loop,
        initial_tick: 40,
        blend_weight_bps: 10_000,
        enabled: true,
    })
    .expect("register t1");
    assert_eq!(
        eval.register_track(EventTrackConfig {
            track_id: t2,
            clip_id: c1,
            playback_mode: EventPlaybackMode::Loop,
            initial_tick: 0,
            blend_weight_bps: 10_000,
            enabled: true,
        }),
        Err(EventWindowEvaluatorError::TrackCapacityExceeded { max_tracks: 1 })
    );

    let rev_blocked = eval
        .evaluate_step(&[EventTrackStep {
            track_id: t1,
            delta_ticks: -30,
            blend_weight_bps: 10_000,
            enabled: true,
        }])
        .expect("reverse blocked");
    assert!(rev_blocked.events.is_empty());

    assert_eq!(
        eval.evaluate_step(&[EventTrackStep {
            track_id: t1,
            delta_ticks: 200,
            blend_weight_bps: 10_000,
            enabled: true,
        }]),
        Err(EventWindowEvaluatorError::LoopStepLimitExceeded {
            track_id: t1,
            loops_crossed: 4,
            max_loops_per_step: 2,
        })
    );
}

#[test]
fn pie_participant_normal_and_panic_rollback_and_deterministic_hash_replay() {
    assert_eq!(
        ANIM_EVENT_MARKER_WINDOW_EVALUATOR_HASH_DOMAIN,
        b"unbound.animation.anim_event_marker_window_evaluator.v1"
    );

    let run_replay = || -> ([u8; 32], [u8; 32], [u8; 32], [u8; 32]) {
        let mut eval = build_combat_evaluator();
        assert_eq!(
            eval.participant_name(),
            "anim_event_marker_window_evaluator"
        );

        let _ = eval
            .evaluate_step(&[
                EventTrackStep {
                    track_id: EventTrackId(1),
                    delta_ticks: 35,
                    blend_weight_bps: 9_000,
                    enabled: true,
                },
                EventTrackStep {
                    track_id: EventTrackId(2),
                    delta_ticks: 40,
                    blend_weight_bps: 7_000,
                    enabled: true,
                },
            ])
            .expect("pre-pie step");

        let pre_pie_hash = eval.state_digest();
        assert_eq!(pre_pie_hash, eval.state_hash());
        assert_eq!(pre_pie_hash, PieParticipant::state_hash(&eval));

        eval.capture_pie_snapshot();

        let _ = eval
            .evaluate_step(&[
                EventTrackStep {
                    track_id: EventTrackId(1),
                    delta_ticks: 55,
                    blend_weight_bps: 9_000,
                    enabled: true,
                },
                EventTrackStep {
                    track_id: EventTrackId(2),
                    delta_ticks: 150,
                    blend_weight_bps: 7_000,
                    enabled: true,
                },
            ])
            .expect("in-pie mutation");
        let mid_pie_hash = eval.state_digest();
        assert_ne!(mid_pie_hash, pre_pie_hash);

        eval.reset_pie_state();
        let fresh_hash = AnimEventMarkerWindowEvaluator::new(EventWindowEvaluatorConfig::default())
            .expect("fresh")
            .state_digest();
        assert_eq!(eval.clip_count(), 0);
        assert_eq!(eval.track_count(), 0);
        assert_eq!(eval.tick_counter(), 0);
        assert_eq!(eval.state_digest(), fresh_hash);

        eval.restore_pie_snapshot();
        let restored_normal_hash = PieParticipant::state_hash(&eval);
        assert_eq!(restored_normal_hash, pre_pie_hash);
        assert_eq!(eval.clip_count(), 2);
        assert_eq!(eval.track_count(), 2);

        eval.capture_pie_snapshot();
        let panic_res = catch_unwind(AssertUnwindSafe(|| {
            let _ = eval
                .evaluate_step(&[EventTrackStep {
                    track_id: EventTrackId(1),
                    delta_ticks: 40,
                    blend_weight_bps: 1_000,
                    enabled: false,
                }])
                .expect("mutating before panic");
            eval.unregister_track(EventTrackId(2));
            panic!("simulated pie panic");
        }));
        assert!(panic_res.is_err());
        assert_ne!(eval.state_digest(), pre_pie_hash);

        eval.restore_pie_snapshot();
        let restored_panic_hash = PieParticipant::state_hash(&eval);
        assert_eq!(restored_panic_hash, pre_pie_hash);
        assert_eq!(eval.track_count(), 2);
        let t1_state = eval
            .track_state(EventTrackId(1))
            .expect("track 1 restored after panic");
        assert!(t1_state.enabled);
        assert_eq!(t1_state.cursor_tick, 35);
        assert_eq!(t1_state.active_windows, vec![EventMarkerId(101)]);

        (
            pre_pie_hash,
            mid_pie_hash,
            restored_normal_hash,
            restored_panic_hash,
        )
    };

    let run_a = run_replay();
    let run_b = run_replay();
    assert_eq!(run_a, run_b);
}

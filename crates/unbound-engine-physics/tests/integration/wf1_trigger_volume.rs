use glam::Vec3;
use unbound_engine_core::World;
use unbound_engine_physics::{
    CollisionFilterMask, CollisionMask, FilterMatchMode, TriggerEntity, TriggerEntityId,
    TriggerShape, TriggerVolumeConfig, TriggerVolumeEvent, TriggerVolumeEventKind, TriggerVolumeId,
    TriggerVolumeStateMachine, TriggerVolumeStepReport, TriggerVolumeSummaryStats,
    digest_trigger_volume_events, digest_trigger_volume_events_hex,
};

fn build_and_run_scenario(
    reverse_registration: bool,
) -> (Vec<TriggerVolumeStepReport>, TriggerVolumeSummaryStats) {
    let mut sm = TriggerVolumeStateMachine::new();

    let triggers = [
        (
            TriggerVolumeId::new(100),
            TriggerVolumeConfig::new(TriggerShape::aabb(
                Vec3::new(-3.0, -1.0, -3.0),
                Vec3::new(3.0, 2.0, 3.0),
            ))
            .with_filter_mask(CollisionFilterMask::new(
                CollisionMask::SENSOR,
                CollisionMask::PLAYER | CollisionMask::ENEMY,
            ))
            .with_cooldown_ticks(2),
        ),
        (
            TriggerVolumeId::new(200),
            TriggerVolumeConfig::new(TriggerShape::sphere(Vec3::new(2.0, 0.0, 0.0), 2.5))
                .with_filter_mask(CollisionFilterMask::new(
                    CollisionMask::SENSOR,
                    CollisionMask::PLAYER,
                ))
                .with_filter_mode(FilterMatchMode::OneWay)
                .with_cooldown_ticks(0),
        ),
        (
            TriggerVolumeId::new(300),
            TriggerVolumeConfig::new(TriggerShape::capsule_y(
                Vec3::new(-1.0, 0.5, 1.0),
                1.5,
                0.75,
            ))
            .with_filter_mask(CollisionFilterMask::all())
            .with_cooldown_ticks(1),
        ),
    ];

    let entities = [
        (
            TriggerEntityId::new(1),
            TriggerEntity::new(TriggerShape::sphere(Vec3::new(-4.0, 0.0, 0.0), 0.5))
                .with_filter_mask(CollisionFilterMask::new(
                    CollisionMask::PLAYER,
                    CollisionMask::SENSOR | CollisionMask::ENVIRONMENT,
                )),
        ),
        (
            TriggerEntityId::new(2),
            TriggerEntity::new(TriggerShape::capsule(
                Vec3::new(0.0, 0.0, 0.0),
                Vec3::new(0.0, 1.0, 0.0),
                0.4,
            ))
            .with_filter_mask(CollisionFilterMask::new(
                CollisionMask::ENEMY,
                CollisionMask::SENSOR,
            )),
        ),
        (
            TriggerEntityId::new(3),
            TriggerEntity::new(TriggerShape::aabb_from_center_half_extents(
                Vec3::new(1.5, 0.5, 0.5),
                Vec3::splat(0.5),
            ))
            .with_filter_mask(CollisionFilterMask::new(
                CollisionMask::DYNAMIC_PROP,
                CollisionMask::ENVIRONMENT,
            )),
        ),
    ];

    if reverse_registration {
        for &(tid, cfg) in triggers.iter().rev() {
            sm.upsert_trigger(tid, cfg);
        }
        for &(eid, ent) in entities.iter().rev() {
            sm.upsert_entity(eid, ent);
        }
    } else {
        for &(tid, cfg) in &triggers {
            sm.upsert_trigger(tid, cfg);
        }
        for &(eid, ent) in &entities {
            sm.upsert_entity(eid, ent);
        }
    }

    let mut reports = Vec::with_capacity(20);
    for frame in 0..20_u32 {
        let x1 = -4.0 + (frame as f32) * 0.5;
        let p1 = TriggerShape::sphere(Vec3::new(x1, 0.0, 0.0), 0.5);
        let p2 = TriggerShape::capsule(
            Vec3::new(-1.0 + (frame as f32) * 0.15, 0.0, 1.0),
            Vec3::new(-1.0 + (frame as f32) * 0.15, 1.0, 1.0),
            0.4,
        );
        let p3 = if frame == 10 {
            TriggerShape::aabb(Vec3::new(f32::NAN, 0.0, 0.0), Vec3::ONE)
        } else {
            TriggerShape::aabb_from_center_half_extents(Vec3::new(-0.8, 0.5, 1.0), Vec3::splat(0.4))
        };

        if reverse_registration {
            sm.set_entity_shape(TriggerEntityId::new(3), p3);
            sm.set_entity_shape(TriggerEntityId::new(2), p2);
            sm.set_entity_shape(TriggerEntityId::new(1), p1);
        } else {
            sm.set_entity_shape(TriggerEntityId::new(1), p1);
            sm.set_entity_shape(TriggerEntityId::new(2), p2);
            sm.set_entity_shape(TriggerEntityId::new(3), p3);
        }

        if frame == 6 {
            sm.set_trigger_enabled(TriggerVolumeId::new(100), false);
        } else if frame == 8 {
            sm.set_trigger_enabled(TriggerVolumeId::new(100), true);
        }

        if frame == 14 {
            sm.remove_entity(TriggerEntityId::new(2));
        }

        reports.push(sm.step());
    }

    (reports, sm.summary_report())
}

#[test]
fn out_of_order_registration_and_double_run_are_bit_identical() {
    let (reports_a, summary_a) = build_and_run_scenario(false);
    let (reports_b, summary_b) = build_and_run_scenario(true);
    let (reports_c, summary_c) = build_and_run_scenario(false);

    assert_eq!(reports_a, reports_b);
    assert_eq!(reports_a, reports_c);
    assert_eq!(summary_a, summary_b);
    assert_eq!(summary_a, summary_c);
    assert_eq!(
        summary_a.cumulative_stream_digest_hex(),
        summary_b.cumulative_stream_digest_hex()
    );
    assert_eq!(summary_a.total_steps, 20);
    assert!(summary_a.total_enter_events > 0);
    assert!(summary_a.total_stay_events > 0);
    assert!(summary_a.total_exit_events > 0);
    assert!(summary_a.total_invalid_entity_skips >= 1);
    assert!(summary_a.peak_active_overlaps >= 2);

    for report in &reports_a {
        let mut sorted = report.events.clone();
        sorted.sort();
        assert_eq!(report.events, sorted);
        assert_eq!(
            report.events_digest,
            digest_trigger_volume_events(&report.events)
        );
        assert_eq!(
            report.events_digest_hex(),
            digest_trigger_volume_events_hex(&report.events)
        );
    }
}

#[test]
fn invalid_nan_transition_emits_exit_and_recovers_cleanly() {
    let mut sm = TriggerVolumeStateMachine::new();
    let tid = TriggerVolumeId::new(10);
    let eid = TriggerEntityId::new(20);

    sm.upsert_trigger(
        tid,
        TriggerVolumeConfig::new(TriggerShape::aabb(Vec3::splat(-2.0), Vec3::splat(2.0))),
    );
    sm.upsert_entity(
        eid,
        TriggerEntity::new(TriggerShape::sphere(Vec3::ZERO, 0.5)),
    );

    let r1 = sm.step();
    assert_eq!(r1.events.len(), 1);
    assert_eq!(r1.events[0].kind, TriggerVolumeEventKind::Enter);
    assert_eq!(r1.stats.invalid_entity_count, 0);

    sm.set_entity_shape(
        eid,
        TriggerShape::sphere(Vec3::new(0.0, f32::NAN, 0.0), 0.5),
    );
    let r2 = sm.step();
    assert_eq!(r2.stats.invalid_entity_count, 1);
    assert_eq!(r2.events.len(), 1);
    assert_eq!(r2.events[0].kind, TriggerVolumeEventKind::Exit);
    assert_eq!(r2.events[0].dwell_ticks, 1);
    assert!(!sm.is_overlapping(tid, eid));

    sm.set_entity_shape(eid, TriggerShape::sphere(Vec3::ZERO, 0.5));
    let r3 = sm.step();
    assert_eq!(r3.stats.invalid_entity_count, 0);
    assert_eq!(r3.events.len(), 1);
    assert_eq!(r3.events[0].kind, TriggerVolumeEventKind::Enter);

    sm.set_trigger_shape(tid, TriggerShape::aabb(Vec3::ONE, Vec3::NEG_ONE));
    let r4 = sm.step();
    assert_eq!(r4.stats.invalid_trigger_count, 1);
    assert_eq!(r4.events.len(), 1);
    assert_eq!(r4.events[0].kind, TriggerVolumeEventKind::Exit);
    assert_eq!(sm.active_overlap_count(), 0);
}

#[test]
fn trigger_removal_and_entity_despawn_emit_exit_and_clean_cooldowns() {
    let mut world = World::new();
    let e_trigger = world.spawn(());
    let e_actor = world.spawn(());

    let tid = TriggerVolumeId::from_entity(e_trigger);
    let eid = TriggerEntityId::from_entity(e_actor);
    assert_eq!(tid.to_entity(), Some(e_trigger));
    assert_eq!(eid.to_entity(), Some(e_actor));

    let mut sm = TriggerVolumeStateMachine::new();
    sm.upsert_trigger(
        tid,
        TriggerVolumeConfig::new(TriggerShape::capsule_y(Vec3::ZERO, 1.0, 1.0))
            .with_cooldown_ticks(5),
    );
    sm.upsert_entity(
        eid,
        TriggerEntity::new(TriggerShape::sphere(Vec3::new(0.0, 0.5, 0.0), 0.3)),
    );

    let r1 = sm.step();
    assert_eq!(r1.stats.enter_count, 1);
    assert_eq!(sm.active_entities_in_trigger(tid), vec![eid]);
    assert_eq!(sm.active_triggers_for_entity(eid), vec![tid]);

    let r2 = sm.step();
    assert_eq!(r2.stats.stay_count, 1);
    assert_eq!(sm.dwell_ticks(tid, eid), Some(2));

    let removed_entity = sm.remove_entity(eid);
    assert!(removed_entity.is_some());
    let r3 = sm.step();
    assert_eq!(
        r3.events,
        vec![TriggerVolumeEvent {
            trigger_id: tid,
            entity_id: eid,
            kind: TriggerVolumeEventKind::Exit,
            tick: 3,
            dwell_ticks: 2,
        }]
    );
    assert_eq!(sm.cooldown_remaining_ticks(tid, eid), 0);

    let eid2 = TriggerEntityId::new(777);
    sm.upsert_entity(
        eid2,
        TriggerEntity::new(TriggerShape::sphere(Vec3::ZERO, 0.5)),
    );
    let r4 = sm.step();
    assert_eq!(r4.stats.enter_count, 1);

    let removed_trigger = sm.remove_trigger(tid);
    assert!(removed_trigger.is_some());
    let r5 = sm.step();
    assert_eq!(r5.stats.exit_count, 1);
    assert_eq!(r5.events[0].trigger_id, tid);
    assert_eq!(r5.events[0].entity_id, eid2);
    assert_eq!(r5.events[0].kind, TriggerVolumeEventKind::Exit);
    assert_eq!(sm.active_overlap_count(), 0);
}

#[test]
fn cooldown_ticks_and_toggle_behavior_prevent_boundary_chatter() {
    let mut sm = TriggerVolumeStateMachine::new();
    let tid = TriggerVolumeId::new(42);
    let eid = TriggerEntityId::new(84);

    sm.upsert_trigger(
        tid,
        TriggerVolumeConfig::new(TriggerShape::sphere(Vec3::ZERO, 1.0)).with_cooldown_ticks(3),
    );
    sm.upsert_entity(
        eid,
        TriggerEntity::new(TriggerShape::sphere(Vec3::ZERO, 0.25)),
    );

    let r1 = sm.step();
    assert_eq!(r1.stats.enter_count, 1);

    sm.set_trigger_enabled(tid, false);
    let r2 = sm.step();
    assert_eq!(r2.stats.exit_count, 1);
    assert_eq!(sm.cooldown_remaining_ticks(tid, eid), 3);

    sm.set_trigger_enabled(tid, true);
    let r3 = sm.step();
    let r4 = sm.step();
    let r5 = sm.step();
    assert_eq!(r3.stats.cooldown_suppressed_count, 1);
    assert_eq!(r4.stats.cooldown_suppressed_count, 1);
    assert_eq!(r5.stats.cooldown_suppressed_count, 1);
    assert!(r3.events.is_empty() && r4.events.is_empty() && r5.events.is_empty());

    let r6 = sm.step();
    assert_eq!(r6.stats.enter_count, 1);
    assert_eq!(r6.events[0].kind, TriggerVolumeEventKind::Enter);
    assert_eq!(r6.events[0].tick, 6);
    assert_eq!(sm.summary_report().total_cooldown_suppressed, 3);
}

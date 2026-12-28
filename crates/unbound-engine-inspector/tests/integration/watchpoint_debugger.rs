use std::collections::BTreeMap;

use unbound_engine_assets::{ComponentRegistry, SerializedFieldValue};
use unbound_engine_core::{EngineApp, Inspectable, PieParticipant, Stage, Vec3};
use unbound_engine_inspector::{
    CanonicalScalar, EntityName, InspectorComponentRegistry, NonFiniteFloatKind, PieSession,
    PieStepOutcome, TimelinePanel, WATCHPOINT_DEBUGGER_SCHEMA_VERSION, WatchpointAnomalyKind,
    WatchpointAuditFilter, WatchpointAuditReport, WatchpointCondition, WatchpointDebugger,
    WatchpointError, WatchpointHitReason, WatchpointSpec, WatchpointValue,
};

#[derive(Debug, Default, Clone, PartialEq, Inspectable)]
struct CombatStats {
    hp: f32,
    shield: i32,
    velocity: Vec3,
    alive: bool,
}

fn build_watchpoint_registries() -> (InspectorComponentRegistry, ComponentRegistry) {
    let mut inspector_reg = InspectorComponentRegistry::new();
    inspector_reg.register::<CombatStats>();

    let mut asset_reg = ComponentRegistry::new();
    asset_reg.register::<CombatStats>();

    (inspector_reg, asset_reg)
}

#[test]
fn watchpoint_debugger_world_evaluation_bounded_ring_filtering_bookmarks_and_json_ron_roundtrip() {
    let (registry, _) = build_watchpoint_registries();
    let mut app = EngineApp::new();

    let hero = app.world_mut().spawn((
        EntityName::new("Hero"),
        CombatStats {
            hp: 100.0,
            shield: 20,
            velocity: Vec3::new(0.0, 0.0, 0.0),
            alive: true,
        },
    ));
    let boss = app.world_mut().spawn((
        EntityName::new("Boss"),
        CombatStats {
            hp: 500.0,
            shield: 50,
            velocity: Vec3::new(0.0, 0.0, 0.0),
            alive: true,
        },
    ));

    let hero_bits = hero.to_bits().get();
    let boss_bits = boss.to_bits().get();

    // Small bounded ring capacity (4) to verify deterministic FIFO eviction.
    let mut dbg = WatchpointDebugger::with_capacity(4);

    let wp_hero_change = dbg
        .register(
            WatchpointSpec::new(
                hero_bits,
                "CombatStats.hp",
                WatchpointCondition::on_any_change(),
            )
            .with_label("hero_hp_delta"),
        )
        .expect("register hero hp change");
    let wp_hero_low = dbg
        .register(
            WatchpointSpec::new(
                hero_bits,
                "CombatStats.hp",
                WatchpointCondition::threshold_below_inclusive(30.0),
            )
            .with_one_shot(true)
            .with_pause_on_hit(true)
            .with_label("hero_low_hp"),
        )
        .expect("register hero low hp");
    let wp_boss_vel = dbg
        .register(
            WatchpointSpec::new(
                boss_bits,
                "CombatStats.velocity.x",
                WatchpointCondition::threshold_above(10.0),
            )
            .with_max_hits(2)
            .with_label("boss_dash"),
        )
        .expect("register boss velocity");
    let wp_boss_nan = dbg
        .register(
            WatchpointSpec::new(
                boss_bits,
                "CombatStats.velocity.y",
                WatchpointCondition::non_finite_detected(),
            )
            .with_label("boss_nan_guard"),
        )
        .expect("register boss nan guard");

    // Tick 1: baseline observation
    let out1 = dbg.evaluate_world(1, app.world(), &registry);
    assert!(out1.hits.is_empty());

    // Tick 2: hero hp 100 -> 60 (1 hit: hero_change)
    app.world_mut()
        .get_mut::<CombatStats>(hero)
        .expect("hero stats")
        .hp = 60.0;
    let out2 = dbg.evaluate_world(2, app.world(), &registry);
    assert_eq!(out2.hits.len(), 1);
    assert_eq!(out2.hits[0].watchpoint_id, wp_hero_change);
    assert_eq!(
        out2.hits[0].old_value,
        Some(WatchpointValue::from_f32(100.0))
    );
    assert_eq!(out2.hits[0].new_value, WatchpointValue::from_f32(60.0));
    assert_eq!(out2.hits[0].reason, WatchpointHitReason::ValueChanged);

    // Tick 3: hero hp 60 -> 25 (2 hits: hero_change + hero_low one_shot + pause)
    app.world_mut()
        .get_mut::<CombatStats>(hero)
        .expect("hero stats")
        .hp = 25.0;
    let out3 = dbg.evaluate_world(3, app.world(), &registry);
    assert_eq!(out3.hits.len(), 2);
    assert!(out3.pause_triggered);
    assert!(dbg.is_paused());
    assert!(!dbg.get(&wp_hero_low).expect("hero low").enabled);
    dbg.resume();

    // Tick 4: boss velocity.x -> 15.0, velocity.y -> +Inf (2 hits: boss_vel + boss_nan)
    {
        let mut stats = app
            .world_mut()
            .get_mut::<CombatStats>(boss)
            .expect("boss stats");
        stats.velocity.x = 15.0;
        stats.velocity.y = f32::INFINITY;
    }
    let out4 = dbg.evaluate_world(4, app.world(), &registry);
    assert_eq!(out4.hits.len(), 2);
    assert!(out4.triggered_watchpoint_ids.contains(&wp_boss_vel));
    assert!(out4.triggered_watchpoint_ids.contains(&wp_boss_nan));

    // Tick 5: boss velocity.x -> 20.0 (2nd and final hit for max_hits=2), velocity.y -> NaN
    {
        let mut stats = app
            .world_mut()
            .get_mut::<CombatStats>(boss)
            .expect("boss stats");
        stats.velocity.x = 20.0;
        stats.velocity.y = f32::NAN;
    }
    let out5 = dbg.evaluate_world(5, app.world(), &registry);
    assert_eq!(out5.hits.len(), 2);
    assert!(!dbg.get(&wp_boss_vel).expect("boss vel").enabled);
    assert!(dbg.get(&wp_boss_vel).expect("boss vel").is_exhausted());

    // Total hits recorded = 1 + 2 + 2 + 2 = 7; ring capacity = 4 -> 3 evicted.
    assert_eq!(dbg.audit_capacity(), 4);
    assert_eq!(dbg.audit_len(), 4);
    assert_eq!(dbg.total_hits_recorded(), 7);
    assert_eq!(dbg.evicted_hits(), 3);

    // Filter by entity (boss) and tick range [4, 5]
    let boss_filter = WatchpointAuditFilter::for_entity(boss_bits).with_tick_range(4, 5);
    let report = dbg.export_report(&boss_filter);
    assert_eq!(report.schema_version, WATCHPOINT_DEBUGGER_SCHEMA_VERSION);
    assert_eq!(report.entries.len(), 4);
    assert!(report.entries.iter().all(|e| e.entity_id == boss_bits));
    assert!(report.entries.iter().all(|e| e.tick >= 4 && e.tick <= 5));
    assert_eq!(report.report_digest_hex, report.compute_digest_hex());
    assert_eq!(report.bookmarks.len(), 2);
    assert_eq!(report.bookmarks[0].tick, 4);
    assert_eq!(report.bookmarks[1].tick, 5);

    // Verify JSON & RON round-trip even with +Inf and NaN values present in entries!
    let json = report
        .to_json()
        .expect("report to_json must succeed with NaN/Inf");
    let parsed_json = WatchpointAuditReport::from_json(&json).expect("report from_json");
    assert_eq!(parsed_json, report);

    let ron = report
        .to_ron()
        .expect("report to_ron must succeed with NaN/Inf");
    let parsed_ron = WatchpointAuditReport::from_ron(&ron).expect("report from_ron");
    assert_eq!(parsed_ron, report);

    // Apply time-machine bookmarks directly onto TimelinePanel
    let mut timeline = TimelinePanel::new();
    let added = dbg.apply_bookmarks_to_timeline(&mut timeline, &boss_filter);
    assert_eq!(added, 2);
    assert_eq!(timeline.markers().len(), 2);
    assert_eq!(timeline.markers()[0].tick, 4);
    assert_eq!(timeline.markers()[1].tick, 5);
}

#[test]
fn watchpoint_debugger_pie_participant_zero_leak_on_normal_and_panic_exit() {
    let (inspector_reg, asset_reg) = build_watchpoint_registries();
    let mut editing_app = EngineApp::new();
    let hero = editing_app.world_mut().spawn((
        EntityName::new("PieHero"),
        CombatStats {
            hp: 100.0,
            shield: 10,
            velocity: Vec3::new(0.0, 0.0, 0.0),
            alive: true,
        },
    ));
    let hero_bits = hero.to_bits().get();

    let mut debugger = WatchpointDebugger::with_capacity(32);
    let wp_hp = debugger
        .register(
            WatchpointSpec::new(
                hero_bits,
                "CombatStats.hp",
                WatchpointCondition::threshold_below(50.0),
            )
            .with_pause_on_hit(true)
            .with_one_shot(true),
        )
        .expect("register pre-pie watchpoint");

    let hash_before_pie = PieParticipant::state_hash(&debugger);
    assert_eq!(debugger.participant_name(), "watchpoint_debugger");
    assert_eq!(debugger.audit_len(), 0);
    assert!(!debugger.is_paused());

    let mut pie = PieSession::new();
    let undo_len = 2;

    // 1) Normal PIE session: mutate state, fire watchpoint, pause, register extra runtime watchpoint,
    //    and inject malformed path anomaly during play.
    let mut play_app = pie
        .enter(
            &editing_app,
            &inspector_reg,
            &asset_reg,
            &mut [&mut debugger],
            undo_len,
        )
        .expect("enter pie");

    let play_entity = play_app.world().entities_sorted()[0];
    let play_bits = play_entity.to_bits().get();

    // Simulate runtime mutations and debugger hits inside PIE
    let _ = debugger.register(WatchpointSpec::new(
        play_bits,
        "CombatStats.shield",
        WatchpointCondition::equals(WatchpointValue::I32(0)),
    ));
    let _ = debugger.register(WatchpointSpec::new(
        play_bits,
        "Bad..Path",
        WatchpointCondition::on_any_change(),
    ));

    let step_ok = pie
        .step_play_guarded(&mut play_app, |app| {
            app.world_mut()
                .get_mut::<CombatStats>(play_entity)
                .expect("play stats")
                .hp = 10.0;
            app.world_mut()
                .get_mut::<CombatStats>(play_entity)
                .expect("play stats")
                .shield = 0;
        })
        .expect("step play");
    assert_eq!(step_ok, PieStepOutcome::Completed);

    let mut map = BTreeMap::new();
    map.insert(
        (hero_bits, "CombatStats.hp".to_owned()),
        SerializedFieldValue::F32(10.0),
    );
    map.insert(
        (play_bits, "CombatStats.shield".to_owned()),
        SerializedFieldValue::I32(0),
    );
    let outcome = debugger.evaluate_field_map(1, &map);
    assert!(!outcome.hits.is_empty());
    assert!(debugger.is_paused());
    assert!(debugger.audit_len() > 0);
    assert!(debugger.anomaly_len() > 0);
    assert_ne!(PieParticipant::state_hash(&debugger), hash_before_pie);

    // Exit PIE: all runtime hits, pause flags, extra watchpoints, and audit/anomaly logs must vanish!
    let report = pie
        .exit(
            &mut editing_app,
            play_app,
            &inspector_reg,
            &asset_reg,
            &mut [&mut debugger],
            undo_len,
        )
        .expect("exit pie");
    assert!(report.is_zero_leak());
    assert!(report.participants_clean);
    assert!(report.leaked_participants.is_empty());
    assert_eq!(PieParticipant::state_hash(&debugger), hash_before_pie);
    assert_eq!(debugger.watchpoint_count(), 1);
    assert_eq!(debugger.audit_len(), 0);
    assert_eq!(debugger.anomaly_len(), 0);
    assert!(!debugger.is_paused());
    assert_eq!(debugger.get(&wp_hp).expect("wp_hp restored").hit_count, 0);
    assert!(debugger.get(&wp_hp).expect("wp_hp restored").enabled);

    // 2) Panic PIE session: verify zero leak even after catch_unwind abort!
    let mut play_app_2 = pie
        .enter(
            &editing_app,
            &inspector_reg,
            &asset_reg,
            &mut [&mut debugger],
            undo_len,
        )
        .expect("re-enter pie");
    let _ = debugger.evaluate_field_map(2, &map);
    assert!(debugger.is_paused());

    let panic_step = pie
        .step_play_guarded(&mut play_app_2, |_app| {
            panic!("simulated crash with active watchpoint pause");
        })
        .expect("catch_unwind");
    assert!(matches!(panic_step, PieStepOutcome::Panicked { .. }));

    let panic_report = pie
        .exit(
            &mut editing_app,
            play_app_2,
            &inspector_reg,
            &asset_reg,
            &mut [&mut debugger],
            undo_len,
        )
        .expect("exit pie after panic");
    assert!(panic_report.recovered_from_panic);
    assert!(panic_report.is_zero_leak());
    assert!(panic_report.participants_clean);
    assert_eq!(PieParticipant::state_hash(&debugger), hash_before_pie);
    assert!(!debugger.is_paused());
    assert_eq!(debugger.audit_len(), 0);
    assert_eq!(debugger.get(&wp_hp).expect("wp_hp").hit_count, 0);
}

#[test]
fn watchpoint_debugger_zero_panic_on_missing_targets_bad_subfields_and_nan_inf_across_conditions() {
    let (registry, _) = build_watchpoint_registries();
    let mut app = EngineApp::new();
    app.add_system(Stage::FixedUpdate, "noop", |_ctx| {});

    let entity = app.world_mut().spawn((
        EntityName::new("Target"),
        CombatStats {
            hp: f32::NAN,
            shield: 5,
            velocity: Vec3::new(f32::NEG_INFINITY, 1.0, 2.0),
            alive: true,
        },
    ));
    let bits = entity.to_bits().get();

    let mut dbg = WatchpointDebugger::new();

    // Malformed path rejected cleanly without panic
    assert!(matches!(
        dbg.register(WatchpointSpec::new(
            bits,
            "CombatStats..hp",
            WatchpointCondition::on_any_change()
        )),
        Err(WatchpointError::InvalidFieldPath { .. })
    ));

    // Missing entity, missing component, missing field, invalid subfield, non-numeric threshold,
    // and NaN/Inf on ThresholdAbove + NonFiniteDetected
    let _ = dbg
        .register(WatchpointSpec::new(
            999_999,
            "CombatStats.hp",
            WatchpointCondition::on_any_change(),
        ))
        .expect("missing entity wp");
    let _ = dbg
        .register(WatchpointSpec::new(
            bits,
            "NoSuchComponent.hp",
            WatchpointCondition::on_any_change(),
        ))
        .expect("missing component wp");
    let _ = dbg
        .register(WatchpointSpec::new(
            bits,
            "CombatStats.no_such_field",
            WatchpointCondition::on_any_change(),
        ))
        .expect("missing field wp");
    let _ = dbg
        .register(WatchpointSpec::new(
            bits,
            "CombatStats.velocity.w",
            WatchpointCondition::on_any_change(),
        ))
        .expect("invalid subfield wp");
    let _ = dbg
        .register(WatchpointSpec::new(
            bits,
            "CombatStats.alive",
            WatchpointCondition::threshold_above(0.5),
        ))
        .expect("non-numeric threshold wp");
    let _ = dbg
        .register(WatchpointSpec::new(
            bits,
            "CombatStats.hp",
            WatchpointCondition::threshold_above(10.0),
        ))
        .expect("threshold above on NaN wp");
    let wp_non_finite_vel = dbg
        .register(WatchpointSpec::new(
            bits,
            "CombatStats.velocity.x",
            WatchpointCondition::non_finite_detected(),
        ))
        .expect("non-finite vel wp");

    let outcome = dbg.evaluate_world(1, app.world(), &registry);
    // Only wp_non_finite_vel should produce a hit; ThresholdAbove on NaN must NOT fire a false threshold hit
    assert_eq!(outcome.hits.len(), 1);
    assert_eq!(outcome.hits[0].watchpoint_id, wp_non_finite_vel);
    assert_eq!(
        outcome.hits[0].reason,
        WatchpointHitReason::NonFiniteDetected {
            kind: NonFiniteFloatKind::NegInfinity
        }
    );
    assert_eq!(
        outcome.hits[0].new_value,
        WatchpointValue::F32(CanonicalScalar::NonFinite(NonFiniteFloatKind::NegInfinity))
    );

    // Every malformed/missing/non-finite edge case emitted a structured anomaly without panicking
    let kinds: Vec<WatchpointAnomalyKind> =
        outcome.anomalies.iter().map(|a| a.kind.clone()).collect();
    assert!(kinds.contains(&WatchpointAnomalyKind::MissingEntity));
    assert!(kinds.contains(&WatchpointAnomalyKind::MissingComponent));
    assert!(kinds.contains(&WatchpointAnomalyKind::MissingField));
    assert!(kinds.contains(&WatchpointAnomalyKind::InvalidSubfieldAccess));
    assert!(kinds.contains(&WatchpointAnomalyKind::NonNumericThresholdTarget));
    assert!(kinds.contains(&WatchpointAnomalyKind::NonFiniteValue {
        kind: NonFiniteFloatKind::NaN
    }));
}
